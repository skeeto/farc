#include "tarzst_engine.h"
#include "zstd.h"

#define ZST_IN_BUF_SIZE     (512U * 1024U)
#define ZST_OUT_BUF_SIZE    (256U * 1024U)
#define ZST_BW_BUF_SIZE     (512U * 1024U)
#define ZST_DEC_IN_SIZE     (256U * 1024U)
#define ZST_DEC_OUT_SIZE    (512U * 1024U)
#define TAR_BLOCK_SIZE      512U

#define SMALL_EXTRACT_LIMIT (256U * 1024U)
#define SMALL_PACK_LIMIT    (512U * 1024U)
#define ASYNC_RING_SLOTS    3
#define ASYNC_CHUNK_SIZE    (1024U * 1024U)
#define SMALL_QUEUE_CAP     64

/* Official Zstandard Seekable Format constants */
#define ZSTD_SEEK_SKIPPABLE_MAGIC 0x184D2A5EU
#define ZSTD_SEEK_MAGIC_NUMBER    0x8F92EAB1U
#define ZSTD_SEEK_FRAME_SIZE      (2U * 1024U * 1024U)

/* =========================================================================
 * SEEKABLE ZSTD TABLE PARSER
 * ========================================================================= */

typedef struct {
    uint64_t comp_off;
    uint32_t comp_size;
    uint32_t decomp_size;
} seek_frame_info;

typedef struct {
    seek_frame_info *frames;
    uint32_t num_frames;
    uint64_t total_decomp;
} seek_table;

static void seek_table_free(seek_table *st) {
    free(st->frames);
    memset(st, 0, sizeof(*st));
}

static bool seek_table_parse(const uint8_t *base, uint64_t size, seek_table *out) {
    memset(out, 0, sizeof(*out));
    if (!base || size < 17) return false;
    if (farc_rd32(base + size - 4) != ZSTD_SEEK_MAGIC_NUMBER) return false;

    uint8_t desc = base[size - 5];
    if ((desc & 0x7C) != 0) return false; /* reserved bits must be 0 */
    bool has_csum = (desc & 0x80) != 0;
    uint32_t nframes = farc_rd32(base + size - 9);
    size_t entry_sz = has_csum ? 12 : 8;
    uint64_t table_payload = (uint64_t)nframes * entry_sz + 9ULL;
    if (table_payload + 8ULL > size) return false;

    uint64_t skip_off = size - (table_payload + 8ULL);
    if (farc_rd32(base + skip_off) != ZSTD_SEEK_SKIPPABLE_MAGIC) return false;
    if (farc_rd32(base + skip_off + 4) != (uint32_t)table_payload) return false;

    if (nframes == 0) return false;
    out->frames = (seek_frame_info *)malloc((size_t)nframes * sizeof(seek_frame_info));
    if (!out->frames) return false;

    uint64_t coff = 0;
    uint64_t total_d = 0;
    const uint8_t *p = base + skip_off + 8;
    for (uint32_t i = 0; i < nframes; i++) {
        uint32_t csz = farc_rd32(p);
        uint32_t dsz = farc_rd32(p + 4);
        if (coff + csz > skip_off) {
            seek_table_free(out);
            return false;
        }
        out->frames[i].comp_off = coff;
        out->frames[i].comp_size = csz;
        out->frames[i].decomp_size = dsz;
        coff += csz;
        total_d += dsz;
        p += entry_sz;
    }
    out->num_frames = nframes;
    out->total_decomp = total_d;
    return true;
}

/* =========================================================================
 * PARALLEL SEEKABLE ZSTD FRAME WRITER
 * ========================================================================= */

typedef struct {
    uint8_t *raw;
    size_t raw_len;
    uint8_t *comp;
    size_t comp_cap;
    size_t comp_len;
    int state; /* 0=free, 1=queued, 2=done */
    bool error;
} seek_enc_slot;

typedef struct {
    seek_enc_slot *ring;
    int ring_size;
    int level;
    int n_workers;
    HANDLE *workers;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_work;
    CONDITION_VARIABLE cv_done;
    size_t head;        /* next slot to write out */
    size_t next_worker; /* next slot for a worker to compress */
    size_t tail;        /* next slot producer will fill */
    bool stop;
    volatile LONG abort_flag;
    uint32_t *rec_comp;
    uint32_t *rec_decomp;
    size_t rec_count;
    size_t rec_cap;
} seek_enc_ctx;

static DWORD WINAPI seek_enc_worker(LPVOID arg) {
    seek_enc_ctx *ctx = (seek_enc_ctx *)arg;
    ZSTD_CCtx *cctx = ZSTD_createCCtx();
    if (!cctx) {
        InterlockedExchange(&ctx->abort_flag, 1);
        return 0;
    }
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, ctx->level);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 1);

    for (;;) {
        size_t idx = 0;
        EnterCriticalSection(&ctx->cs);
        while (!ctx->stop && !ctx->abort_flag && ctx->next_worker == ctx->tail) {
            SleepConditionVariableCS(&ctx->cv_work, &ctx->cs, INFINITE);
        }
        if (ctx->abort_flag || (ctx->stop && ctx->next_worker == ctx->tail)) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        idx = ctx->next_worker++;
        LeaveCriticalSection(&ctx->cs);

        seek_enc_slot *s = &ctx->ring[idx % (size_t)ctx->ring_size];
        size_t zrc = ZSTD_compress2(cctx, s->comp, s->comp_cap, s->raw, s->raw_len);
        if (ZSTD_isError(zrc)) {
            s->error = true;
            InterlockedExchange(&ctx->abort_flag, 1);
        } else {
            s->comp_len = zrc;
            s->error = false;
        }

        EnterCriticalSection(&ctx->cs);
        s->state = 2;
        WakeAllConditionVariable(&ctx->cv_done);
        LeaveCriticalSection(&ctx->cs);
    }

    ZSTD_freeCCtx(cctx);
    return 0;
}

static int seek_enc_init(seek_enc_ctx *ctx, int level, int threads) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->level = level;
    ctx->n_workers = threads > 0 ? threads : 1;
    ctx->ring_size = ctx->n_workers * 2;
    if (ctx->ring_size < 4) ctx->ring_size = 4;

    ctx->ring = (seek_enc_slot *)calloc((size_t)ctx->ring_size, sizeof(seek_enc_slot));
    ctx->workers = (HANDLE *)malloc((size_t)ctx->n_workers * sizeof(HANDLE));
    if (!ctx->ring || !ctx->workers) {
        free(ctx->ring); free(ctx->workers);
        return -1;
    }
    size_t cbound = ZSTD_compressBound(ZSTD_SEEK_FRAME_SIZE);
    for (int i = 0; i < ctx->ring_size; i++) {
        ctx->ring[i].raw = (uint8_t *)malloc(ZSTD_SEEK_FRAME_SIZE);
        ctx->ring[i].comp = (uint8_t *)malloc(cbound);
        ctx->ring[i].comp_cap = cbound;
        if (!ctx->ring[i].raw || !ctx->ring[i].comp) {
            for (int k = 0; k <= i; k++) { free(ctx->ring[k].raw); free(ctx->ring[k].comp); }
            free(ctx->ring); free(ctx->workers);
            return -1;
        }
    }

    InitializeCriticalSection(&ctx->cs);
    InitializeConditionVariable(&ctx->cv_work);
    InitializeConditionVariable(&ctx->cv_done);
    for (int i = 0; i < ctx->n_workers; i++) {
        ctx->workers[i] = CreateThread(NULL, 0, seek_enc_worker, ctx, 0, NULL);
    }
    return 0;
}

static int seek_enc_drain(seek_enc_ctx *ctx, farc_buf_writer *bw, bool drain_all) {
    int rc = 0;
    for (;;) {
        EnterCriticalSection(&ctx->cs);
        if (ctx->head == ctx->tail) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        seek_enc_slot *s = &ctx->ring[ctx->head % (size_t)ctx->ring_size];
        if (!drain_all && s->state != 2 && (ctx->tail - ctx->head) < (size_t)ctx->ring_size) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        while (s->state != 2 && !ctx->abort_flag) {
            SleepConditionVariableCS(&ctx->cv_done, &ctx->cs, INFINITE);
        }
        bool err = s->error || (ctx->abort_flag != 0);
        LeaveCriticalSection(&ctx->cs);

        if (err) { rc = -1; break; }

        if (farc_bw_write(bw, s->comp, s->comp_len) != 0) {
            InterlockedExchange(&ctx->abort_flag, 1);
            rc = -1;
            break;
        }
        if (ctx->rec_count == ctx->rec_cap) {
            size_t ncap = ctx->rec_cap ? ctx->rec_cap * 2 : 64;
            uint32_t *nc = (uint32_t *)realloc(ctx->rec_comp, ncap * sizeof(uint32_t));
            uint32_t *nd = (uint32_t *)realloc(ctx->rec_decomp, ncap * sizeof(uint32_t));
            if (!nc || !nd) { free(nc); free(nd); rc = -1; break; }
            ctx->rec_comp = nc;
            ctx->rec_decomp = nd;
            ctx->rec_cap = ncap;
        }
        ctx->rec_comp[ctx->rec_count] = (uint32_t)s->comp_len;
        ctx->rec_decomp[ctx->rec_count] = (uint32_t)s->raw_len;
        ctx->rec_count++;

        EnterCriticalSection(&ctx->cs);
        s->state = 0;
        s->raw_len = 0;
        ctx->head++;
        LeaveCriticalSection(&ctx->cs);
    }
    return rc;
}

static int seek_enc_submit_current(seek_enc_ctx *ctx, farc_buf_writer *bw) {
    seek_enc_slot *cur = &ctx->ring[ctx->tail % (size_t)ctx->ring_size];
    if (cur->raw_len == 0) return 0;

    EnterCriticalSection(&ctx->cs);
    cur->state = 1;
    ctx->tail++;
    WakeConditionVariable(&ctx->cv_work);
    LeaveCriticalSection(&ctx->cs);

    return seek_enc_drain(ctx, bw, false);
}

static int seek_enc_finish(seek_enc_ctx *ctx, farc_buf_writer *bw, bool had_error) {
    int rc = had_error ? -1 : 0;
    if (rc == 0) rc = seek_enc_submit_current(ctx, bw);
    if (rc == 0) rc = seek_enc_drain(ctx, bw, true);

    EnterCriticalSection(&ctx->cs);
    ctx->stop = true;
    WakeAllConditionVariable(&ctx->cv_work);
    LeaveCriticalSection(&ctx->cs);

    WaitForMultipleObjects((DWORD)ctx->n_workers, ctx->workers, TRUE, INFINITE);
    for (int i = 0; i < ctx->n_workers; i++) CloseHandle(ctx->workers[i]);

    /* Write official Zstandard Seek Table skippable frame */
    if (rc == 0 && ctx->rec_count > 0) {
        uint32_t payload_sz = (uint32_t)(ctx->rec_count * 8 + 9);
        uint8_t hdr[8];
        farc_wr32(hdr + 0, ZSTD_SEEK_SKIPPABLE_MAGIC);
        farc_wr32(hdr + 4, payload_sz);
        if (farc_bw_write(bw, hdr, 8) != 0) rc = -1;
        for (size_t i = 0; i < ctx->rec_count && rc == 0; i++) {
            uint8_t ent[8];
            farc_wr32(ent + 0, ctx->rec_comp[i]);
            farc_wr32(ent + 4, ctx->rec_decomp[i]);
            if (farc_bw_write(bw, ent, 8) != 0) rc = -1;
        }
        if (rc == 0) {
            uint8_t ftr[9];
            farc_wr32(ftr + 0, (uint32_t)ctx->rec_count);
            ftr[4] = 0x00; /* descriptor: Checksum_Flag=0 (each Zstd frame carries XXH64) */
            farc_wr32(ftr + 5, ZSTD_SEEK_MAGIC_NUMBER);
            if (farc_bw_write(bw, ftr, 9) != 0) rc = -1;
        }
    }

    DeleteCriticalSection(&ctx->cs);
    for (int i = 0; i < ctx->ring_size; i++) {
        free(ctx->ring[i].raw);
        free(ctx->ring[i].comp);
    }
    free(ctx->ring);
    free(ctx->workers);
    free(ctx->rec_comp);
    free(ctx->rec_decomp);
    return rc;
}

/* =========================================================================
 * UNIFIED STREAMING ZSTD WRITER (monolithic MT OR official Seekable Zstd)
 * ========================================================================= */

typedef struct {
    bool seekable;
    ZSTD_CCtx *cctx;
    seek_enc_ctx seek;
    farc_buf_writer bw;
    uint8_t *in_buf;
    size_t in_cap;
    size_t in_used;
    uint8_t *out_buf;
    size_t out_cap;
    bool error;
} zst_writer;

static int zst_writer_init(zst_writer *zw, HANDLE hout, int level, int threads,
                           uint64_t est_bytes, bool seekable) {
    memset(zw, 0, sizeof(*zw));
    zw->seekable = seekable;
    if (farc_bw_init(&zw->bw, hout, ZST_BW_BUF_SIZE) != 0) return -1;

    if (seekable) {
        if (seek_enc_init(&zw->seek, level, threads) != 0) {
            farc_bw_free(&zw->bw);
            return -1;
        }
        return 0;
    }

    zw->cctx = ZSTD_createCCtx();
    zw->in_cap = ZST_IN_BUF_SIZE;
    zw->out_cap = FARC_MAX(ZSTD_CStreamOutSize(), ZST_OUT_BUF_SIZE);
    zw->in_buf = (uint8_t *)malloc(zw->in_cap);
    zw->out_buf = (uint8_t *)malloc(zw->out_cap);
    if (!zw->cctx || !zw->in_buf || !zw->out_buf) {
        free(zw->in_buf); free(zw->out_buf);
        if (zw->cctx) ZSTD_freeCCtx(zw->cctx);
        farc_bw_free(&zw->bw);
        return -1;
    }

    ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_checksumFlag, 1);

    if (est_bytes >= (2ULL * 1024ULL * 1024ULL)) {
        int wlog = (level >= 5) ? 25 : 23;
        if (est_bytes <= (8ULL * 1024ULL * 1024ULL) && wlog > 23) wlog = 23;
        ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_windowLog, wlog);
        if (level >= 5) {
            ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_enableLongDistanceMatching, 1);
            ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_ldmHashLog, 19);
        }
    }

    if (threads > 1 && est_bytes >= (1024ULL * 1024ULL)) {
        ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_nbWorkers, threads);
        uint64_t target_job = est_bytes / (uint64_t)(threads * 2);
        if (target_job < (2ULL * 1024ULL * 1024ULL)) target_job = 2ULL * 1024ULL * 1024ULL;
        if (target_job > (8ULL * 1024ULL * 1024ULL)) target_job = 8ULL * 1024ULL * 1024ULL;
        ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_jobSize, (int)target_job);
        ZSTD_CCtx_setParameter(zw->cctx, ZSTD_c_overlapLog, 7);
    }

    return 0;
}

static int zst_writer_feed(zst_writer *zw, const void *data, size_t len, ZSTD_EndDirective mode) {
    if (zw->error) return -1;
    ZSTD_inBuffer zin = { data, len, 0 };
    for (;;) {
        ZSTD_outBuffer zout = { zw->out_buf, zw->out_cap, 0 };
        size_t rc = ZSTD_compressStream2(zw->cctx, &zout, &zin, mode);
        if (ZSTD_isError(rc)) {
            fprintf(stderr, "farc: zstd compress error: %s\n", ZSTD_getErrorName(rc));
            zw->error = true;
            return -1;
        }
        if (zout.pos > 0 && farc_bw_write(&zw->bw, zw->out_buf, zout.pos) != 0) {
            zw->error = true;
            return -1;
        }
        if (mode == ZSTD_e_end ? (rc == 0) : (zin.pos == zin.size)) break;
    }
    return 0;
}

static int zst_writer_flush_in(zst_writer *zw) {
    if (zw->in_used == 0) return 0;
    int rc = zst_writer_feed(zw, zw->in_buf, zw->in_used, ZSTD_e_continue);
    zw->in_used = 0;
    return rc;
}

static int zst_writer_write(zst_writer *zw, const void *data, size_t len) {
    if (zw->error) return -1;
    if (len == 0) return 0;
    const uint8_t *p = (const uint8_t *)data;

    if (zw->seekable) {
        while (len > 0) {
            seek_enc_slot *cur = &zw->seek.ring[zw->seek.tail % (size_t)zw->seek.ring_size];
            size_t space = ZSTD_SEEK_FRAME_SIZE - cur->raw_len;
            size_t take = FARC_MIN(len, space);
            memcpy(cur->raw + cur->raw_len, p, take);
            cur->raw_len += take;
            p += take;
            len -= take;
            if (cur->raw_len == ZSTD_SEEK_FRAME_SIZE) {
                if (seek_enc_submit_current(&zw->seek, &zw->bw) != 0) {
                    zw->error = true;
                    return -1;
                }
            }
        }
        return 0;
    }

    if (zw->in_used + len <= zw->in_cap) {
        memcpy(zw->in_buf + zw->in_used, p, len);
        zw->in_used += len;
        return 0;
    }
    if (zw->in_used > 0) {
        if (zst_writer_flush_in(zw) != 0) return -1;
    }
    if (len >= zw->in_cap) {
        return zst_writer_feed(zw, p, len, ZSTD_e_continue);
    }
    memcpy(zw->in_buf, p, len);
    zw->in_used = len;
    return 0;
}

/* Async double-buffered reader for large files (>= 4 MB) */
typedef struct {
    HANDLE hin;
    uint64_t total_len;
    uint8_t *buf[ASYNC_RING_SLOTS];
    size_t len[ASYNC_RING_SLOTS];
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_ready;
    CONDITION_VARIABLE cv_free;
    size_t head;
    size_t tail;
    bool eof;
    bool error;
    volatile LONG abort_flag;
} async_big_reader;

static DWORD WINAPI async_big_reader_proc(LPVOID arg) {
    async_big_reader *ar = (async_big_reader *)arg;
    uint64_t rem = ar->total_len;
    while (rem > 0 && !ar->abort_flag) {
        EnterCriticalSection(&ar->cs);
        while (!ar->abort_flag && (ar->tail - ar->head) >= ASYNC_RING_SLOTS) {
            SleepConditionVariableCS(&ar->cv_free, &ar->cs, INFINITE);
        }
        if (ar->abort_flag) { LeaveCriticalSection(&ar->cs); break; }
        size_t idx = ar->tail % ASYNC_RING_SLOTS;
        uint8_t *dst = ar->buf[idx];
        LeaveCriticalSection(&ar->cs);

        size_t want = (size_t)FARC_MIN(rem, (uint64_t)ASYNC_CHUNK_SIZE);
        size_t got = 0;
        bool ok = farc_read_all(ar->hin, dst, want, &got) && (got > 0);

        EnterCriticalSection(&ar->cs);
        if (!ok) { ar->error = true; ar->eof = true; }
        else {
            ar->len[idx] = got;
            ar->tail++;
            rem -= got;
            if (rem == 0) ar->eof = true;
        }
        WakeConditionVariable(&ar->cv_ready);
        LeaveCriticalSection(&ar->cs);
        if (!ok) break;
    }
    EnterCriticalSection(&ar->cs);
    ar->eof = true;
    WakeConditionVariable(&ar->cv_ready);
    LeaveCriticalSection(&ar->cs);
    return 0;
}

static int zst_writer_copy_from_handle(zst_writer *zw, HANDLE hf, uint64_t len) {
    if (zw->seekable) {
        while (len > 0) {
            seek_enc_slot *cur = &zw->seek.ring[zw->seek.tail % (size_t)zw->seek.ring_size];
            size_t space = ZSTD_SEEK_FRAME_SIZE - cur->raw_len;
            size_t want = (size_t)FARC_MIN(len, (uint64_t)space);
            size_t got = 0;
            if (!farc_read_all(hf, cur->raw + cur->raw_len, want, &got) || got == 0) {
                zw->error = true;
                return -1;
            }
            cur->raw_len += got;
            len -= got;
            if (cur->raw_len == ZSTD_SEEK_FRAME_SIZE) {
                if (seek_enc_submit_current(&zw->seek, &zw->bw) != 0) {
                    zw->error = true;
                    return -1;
                }
            }
        }
        return 0;
    }

    if (len >= (4ULL * 1024ULL * 1024ULL)) {
        async_big_reader ar;
        memset(&ar, 0, sizeof(ar));
        ar.hin = hf;
        ar.total_len = len;
        bool alloc_ok = true;
        for (int i = 0; i < ASYNC_RING_SLOTS; i++) {
            ar.buf[i] = (uint8_t *)malloc(ASYNC_CHUNK_SIZE);
            if (!ar.buf[i]) alloc_ok = false;
        }
        if (alloc_ok) {
            InitializeCriticalSection(&ar.cs);
            InitializeConditionVariable(&ar.cv_ready);
            InitializeConditionVariable(&ar.cv_free);
            HANDLE th = CreateThread(NULL, 0, async_big_reader_proc, &ar, 0, NULL);
            if (th) {
                int rc = (zw->in_used > 0) ? zst_writer_flush_in(zw) : 0;
                for (;;) {
                    EnterCriticalSection(&ar.cs);
                    while (ar.head == ar.tail && !ar.eof) {
                        SleepConditionVariableCS(&ar.cv_ready, &ar.cs, INFINITE);
                    }
                    if (ar.head == ar.tail && ar.eof) {
                        if (ar.error) rc = -1;
                        LeaveCriticalSection(&ar.cs);
                        break;
                    }
                    size_t idx = ar.head % ASYNC_RING_SLOTS;
                    uint8_t *p = ar.buf[idx];
                    size_t n = ar.len[idx];
                    LeaveCriticalSection(&ar.cs);

                    if (rc == 0 && zst_writer_feed(zw, p, n, ZSTD_e_continue) != 0) {
                        rc = -1;
                        InterlockedExchange(&ar.abort_flag, 1);
                    }

                    EnterCriticalSection(&ar.cs);
                    ar.head++;
                    WakeConditionVariable(&ar.cv_free);
                    LeaveCriticalSection(&ar.cs);
                    if (rc != 0) break;
                }
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
                DeleteCriticalSection(&ar.cs);
                for (int i = 0; i < ASYNC_RING_SLOTS; i++) free(ar.buf[i]);
                return rc;
            }
            DeleteCriticalSection(&ar.cs);
        }
        for (int i = 0; i < ASYNC_RING_SLOTS; i++) free(ar.buf[i]);
    }

    while (len > 0) {
        if (zw->in_used == zw->in_cap) {
            if (zst_writer_flush_in(zw) != 0) return -1;
        }
        size_t space = zw->in_cap - zw->in_used;
        size_t want = (size_t)FARC_MIN(len, (uint64_t)space);
        size_t got = 0;
        if (!farc_read_all(hf, zw->in_buf + zw->in_used, want, &got) || got == 0) {
            return -1;
        }
        zw->in_used += got;
        len -= got;
    }
    return 0;
}

static int zst_writer_finish(zst_writer *zw) {
    int rc = 0;
    if (zw->seekable) {
        rc = seek_enc_finish(&zw->seek, &zw->bw, zw->error);
        if (rc == 0) rc = farc_bw_flush(&zw->bw);
        farc_bw_free(&zw->bw);
        return rc;
    }
    if (!zw->error) {
        rc = zst_writer_feed(zw, zw->in_buf, zw->in_used, ZSTD_e_end);
        zw->in_used = 0;
        if (rc == 0) rc = farc_bw_flush(&zw->bw);
    } else {
        rc = -1;
    }
    free(zw->in_buf);
    free(zw->out_buf);
    if (zw->cctx) ZSTD_freeCCtx(zw->cctx);
    farc_bw_free(&zw->bw);
    return rc;
}

/* =========================================================================
 * PARALLEL SEEKABLE ZSTD FRAME PRE-DECODER RING
 * ========================================================================= */

typedef struct {
    bool done;
    bool error;
    uint8_t *buf;
    size_t cap;
    size_t len;
} seek_dec_slot;

typedef struct {
    const uint8_t *mmap_base;
    seek_table table;
    seek_dec_slot *ring;
    int ring_size;
    int n_workers;
    HANDLE *workers;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_ready;
    CONDITION_VARIABLE cv_free;
    uint32_t next_assign;
    uint32_t next_consume;
    bool held_active;
    volatile LONG abort_flag;
} seek_dec_ctx;

static DWORD WINAPI seek_dec_worker(LPVOID arg) {
    seek_dec_ctx *ctx = (seek_dec_ctx *)arg;
    ZSTD_DCtx *dctx = ZSTD_createDCtx();
    if (!dctx) {
        InterlockedExchange(&ctx->abort_flag, 1);
        EnterCriticalSection(&ctx->cs);
        WakeConditionVariable(&ctx->cv_ready);
        LeaveCriticalSection(&ctx->cs);
        return 0;
    }

    for (;;) {
        uint32_t fidx = 0;
        EnterCriticalSection(&ctx->cs);
        while (!ctx->abort_flag && ctx->next_assign < ctx->table.num_frames &&
               (ctx->next_assign - ctx->next_consume) >= (uint32_t)ctx->ring_size) {
            SleepConditionVariableCS(&ctx->cv_free, &ctx->cs, INFINITE);
        }
        if (ctx->abort_flag || ctx->next_assign >= ctx->table.num_frames) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        fidx = ctx->next_assign++;
        LeaveCriticalSection(&ctx->cs);

        const seek_frame_info *fi = &ctx->table.frames[fidx];
        seek_dec_slot *s = &ctx->ring[fidx % (uint32_t)ctx->ring_size];
        s->error = false;
        s->len = 0;

        if (fi->decomp_size > 0) {
            if (s->cap < fi->decomp_size) {
                uint8_t *nb = (uint8_t *)realloc(s->buf, fi->decomp_size);
                if (!nb) { s->error = true; }
                else { s->buf = nb; s->cap = fi->decomp_size; }
            }
            if (!s->error) {
                size_t zrc = ZSTD_decompressDCtx(dctx, s->buf, fi->decomp_size,
                                                 ctx->mmap_base + fi->comp_off, fi->comp_size);
                if (ZSTD_isError(zrc) || zrc != fi->decomp_size) {
                    s->error = true;
                } else {
                    s->len = zrc;
                }
            }
        }

        EnterCriticalSection(&ctx->cs);
        if (s->error) InterlockedExchange(&ctx->abort_flag, 1);
        s->done = true;
        WakeConditionVariable(&ctx->cv_ready);
        LeaveCriticalSection(&ctx->cs);
    }

    ZSTD_freeDCtx(dctx);
    return 0;
}

static bool seek_dec_start(seek_dec_ctx *ctx, const uint8_t *mmap_base,
                           const seek_table *st, int threads) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->mmap_base = mmap_base;
    ctx->table = *st; /* takes ownership of st->frames */
    ctx->n_workers = (int)FARC_MIN((uint32_t)(threads > 0 ? threads : 1), st->num_frames);
    if (ctx->n_workers < 1) ctx->n_workers = 1;
    ctx->ring_size = ctx->n_workers * 2;
    if (ctx->ring_size < 4) ctx->ring_size = 4;

    ctx->ring = (seek_dec_slot *)calloc((size_t)ctx->ring_size, sizeof(seek_dec_slot));
    ctx->workers = (HANDLE *)malloc((size_t)ctx->n_workers * sizeof(HANDLE));
    if (!ctx->ring || !ctx->workers) {
        free(ctx->ring); free(ctx->workers);
        return false;
    }
    InitializeCriticalSection(&ctx->cs);
    InitializeConditionVariable(&ctx->cv_ready);
    InitializeConditionVariable(&ctx->cv_free);
    for (int i = 0; i < ctx->n_workers; i++) {
        ctx->workers[i] = CreateThread(NULL, 0, seek_dec_worker, ctx, 0, NULL);
    }
    return true;
}

static void seek_dec_stop(seek_dec_ctx *ctx) {
    InterlockedExchange(&ctx->abort_flag, 1);
    EnterCriticalSection(&ctx->cs);
    WakeAllConditionVariable(&ctx->cv_free);
    LeaveCriticalSection(&ctx->cs);

    WaitForMultipleObjects((DWORD)ctx->n_workers, ctx->workers, TRUE, INFINITE);
    for (int i = 0; i < ctx->n_workers; i++) CloseHandle(ctx->workers[i]);
    free(ctx->workers);
    DeleteCriticalSection(&ctx->cs);
    for (int i = 0; i < ctx->ring_size; i++) free(ctx->ring[i].buf);
    free(ctx->ring);
    seek_table_free(&ctx->table);
    memset(ctx, 0, sizeof(*ctx));
}

/* =========================================================================
 * ASYNC DOUBLE-BUFFERED LARGE-FILE WRITER & SMALL-FILE NTFS POOL
 * ========================================================================= */

typedef struct {
    uint8_t *buf;
    size_t len;
    bool ready;
} async_chunk_slot;

typedef struct {
    HANDLE hout;
    HANDLE thread;
    async_chunk_slot slots[ASYNC_RING_SLOTS];
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_ready;
    CONDITION_VARIABLE cv_free;
    size_t head;
    size_t tail;
    bool stop;
    bool error;
} async_big_writer;

static DWORD WINAPI async_big_writer_proc(LPVOID arg) {
    async_big_writer *aw = (async_big_writer *)arg;
    for (;;) {
        EnterCriticalSection(&aw->cs);
        while (!aw->stop && aw->head == aw->tail) {
            SleepConditionVariableCS(&aw->cv_ready, &aw->cs, INFINITE);
        }
        if (aw->head == aw->tail && aw->stop) {
            LeaveCriticalSection(&aw->cs);
            break;
        }
        size_t idx = aw->head % ASYNC_RING_SLOTS;
        uint8_t *buf = aw->slots[idx].buf;
        size_t len = aw->slots[idx].len;
        bool err = aw->error;
        LeaveCriticalSection(&aw->cs);

        if (!err && len > 0) {
            if (!farc_write_all(aw->hout, buf, len)) err = true;
        }

        EnterCriticalSection(&aw->cs);
        if (err) aw->error = true;
        aw->slots[idx].ready = false;
        aw->head++;
        WakeConditionVariable(&aw->cv_free);
        LeaveCriticalSection(&aw->cs);
    }
    return 0;
}

static int async_bw_start(async_big_writer *aw, HANDLE hout) {
    memset(aw, 0, sizeof(*aw));
    aw->hout = hout;
    for (int i = 0; i < ASYNC_RING_SLOTS; i++) {
        aw->slots[i].buf = (uint8_t *)malloc(ASYNC_CHUNK_SIZE);
        if (!aw->slots[i].buf) {
            for (int k = 0; k < i; k++) free(aw->slots[k].buf);
            return -1;
        }
    }
    InitializeCriticalSection(&aw->cs);
    InitializeConditionVariable(&aw->cv_ready);
    InitializeConditionVariable(&aw->cv_free);
    aw->thread = CreateThread(NULL, 0, async_big_writer_proc, aw, 0, NULL);
    if (!aw->thread) {
        DeleteCriticalSection(&aw->cs);
        for (int i = 0; i < ASYNC_RING_SLOTS; i++) free(aw->slots[i].buf);
        return -1;
    }
    return 0;
}

static uint8_t *async_bw_acquire(async_big_writer *aw) {
    EnterCriticalSection(&aw->cs);
    while (!aw->error && (aw->tail - aw->head) >= ASYNC_RING_SLOTS) {
        SleepConditionVariableCS(&aw->cv_free, &aw->cs, INFINITE);
    }
    bool err = aw->error;
    size_t idx = aw->tail % ASYNC_RING_SLOTS;
    LeaveCriticalSection(&aw->cs);
    return err ? NULL : aw->slots[idx].buf;
}

static int async_bw_submit(async_big_writer *aw, size_t len) {
    EnterCriticalSection(&aw->cs);
    bool err = aw->error;
    if (!err) {
        size_t idx = aw->tail % ASYNC_RING_SLOTS;
        aw->slots[idx].len = len;
        aw->slots[idx].ready = true;
        aw->tail++;
        WakeConditionVariable(&aw->cv_ready);
    }
    LeaveCriticalSection(&aw->cs);
    return err ? -1 : 0;
}

static int async_bw_finish(async_big_writer *aw) {
    EnterCriticalSection(&aw->cs);
    aw->stop = true;
    WakeConditionVariable(&aw->cv_ready);
    LeaveCriticalSection(&aw->cs);

    WaitForSingleObject(aw->thread, INFINITE);
    CloseHandle(aw->thread);
    bool err = aw->error;
    DeleteCriticalSection(&aw->cs);
    for (int i = 0; i < ASYNC_RING_SLOTS; i++) free(aw->slots[i].buf);
    return err ? -1 : 0;
}

typedef struct {
    char *out_path;
    uint8_t *data;
    size_t cap;
    size_t len;
    uint64_t mtime;
} small_write_job;

typedef struct {
    small_write_job jobs[SMALL_QUEUE_CAP];
    HANDLE *workers;
    int n_workers;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_not_empty;
    CONDITION_VARIABLE cv_not_full;
    size_t head;
    size_t tail;
    bool stop;
    volatile LONG errors;
} small_write_pool;

static DWORD WINAPI small_write_worker(LPVOID arg) {
    small_write_pool *p = (small_write_pool *)arg;
    for (;;) {
        char *path = NULL;
        uint8_t *data = NULL;
        size_t len = 0;
        uint64_t mtime = 0;

        EnterCriticalSection(&p->cs);
        while (!p->stop && p->head == p->tail) {
            SleepConditionVariableCS(&p->cv_not_empty, &p->cs, INFINITE);
        }
        if (p->head == p->tail && p->stop) {
            LeaveCriticalSection(&p->cs);
            break;
        }
        size_t idx = p->head % SMALL_QUEUE_CAP;
        path = p->jobs[idx].out_path; p->jobs[idx].out_path = NULL;
        len = p->jobs[idx].len;
        mtime = p->jobs[idx].mtime;
        if (len > 0) {
            data = p->jobs[idx].data;
            p->jobs[idx].data = NULL;
            p->jobs[idx].cap = 0;
        }
        p->head++;
        WakeConditionVariable(&p->cv_not_full);
        LeaveCriticalSection(&p->cs);

        if (p->errors == 0 && path) {
            wchar_t *wp = farc_utf8_to_wide_path(path);
            HANDLE hf = wp ? CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL)
                           : INVALID_HANDLE_VALUE;
            free(wp);
            if (hf == INVALID_HANDLE_VALUE) {
                fprintf(stderr, "farc: cannot create '%s' (err=%lu)\n",
                        path, (unsigned long)GetLastError());
                InterlockedIncrement(&p->errors);
            } else {
                if (len > 0 && !farc_write_all(hf, data, len)) {
                    InterlockedIncrement(&p->errors);
                } else if (mtime > 0) {
                    farc_set_file_mtime_ft(hf, farc_unix_to_filetime(mtime));
                }
                CloseHandle(hf);
            }
        }
        free(path);
        free(data);
    }
    return 0;
}

static int small_pool_init(small_write_pool *p, int n_workers) {
    memset(p, 0, sizeof(*p));
    if (n_workers < 1) n_workers = 1;
    p->n_workers = n_workers;
    p->workers = (HANDLE *)malloc((size_t)n_workers * sizeof(HANDLE));
    if (!p->workers) return -1;
    InitializeCriticalSection(&p->cs);
    InitializeConditionVariable(&p->cv_not_empty);
    InitializeConditionVariable(&p->cv_not_full);
    for (int i = 0; i < n_workers; i++) {
        p->workers[i] = CreateThread(NULL, 0, small_write_worker, p, 0, NULL);
    }
    return 0;
}

static int small_pool_push(small_write_pool *p, char *owned_path, uint8_t *owned_data,
                           size_t len, uint64_t mtime) {
    EnterCriticalSection(&p->cs);
    while (p->errors == 0 && (p->tail - p->head) >= SMALL_QUEUE_CAP) {
        SleepConditionVariableCS(&p->cv_not_full, &p->cs, INFINITE);
    }
    if (p->errors > 0) {
        LeaveCriticalSection(&p->cs);
        free(owned_path); free(owned_data);
        return -1;
    }
    size_t idx = p->tail % SMALL_QUEUE_CAP;
    p->jobs[idx].out_path = owned_path;
    p->jobs[idx].data = owned_data;
    p->jobs[idx].cap = len;
    p->jobs[idx].len = len;
    p->jobs[idx].mtime = mtime;
    p->tail++;
    WakeConditionVariable(&p->cv_not_empty);
    LeaveCriticalSection(&p->cs);
    return 0;
}

static int small_pool_finish(small_write_pool *p) {
    EnterCriticalSection(&p->cs);
    p->stop = true;
    WakeAllConditionVariable(&p->cv_not_empty);
    LeaveCriticalSection(&p->cs);

    WaitForMultipleObjects((DWORD)p->n_workers, p->workers, TRUE, INFINITE);
    for (int i = 0; i < p->n_workers; i++) CloseHandle(p->workers[i]);
    free(p->workers);
    DeleteCriticalSection(&p->cs);
    for (int i = 0; i < SMALL_QUEUE_CAP; i++) {
        free(p->jobs[i].out_path);
        free(p->jobs[i].data);
    }
    return p->errors ? -1 : 0;
}

/* =========================================================================
 * UNIFIED ZSTD READER (auto-detects Seekable Zstd for parallel decode!)
 * ========================================================================= */

typedef struct {
    HANDLE hin;
    HANDLE hmap;
    const uint8_t *mmap_base;
    uint64_t mmap_size;
    uint64_t mmap_off;
    bool parallel_seek;
    seek_dec_ctx seek_dec;
    ZSTD_DCtx *dctx;
    uint8_t *in_buf;
    size_t in_cap;
    ZSTD_inBuffer zin;
    uint8_t *out_buf; /* points to owned buffer OR active seek_dec ring slot */
    size_t out_cap;
    size_t out_pos;
    size_t out_len;
    bool eof_in;
    bool error;
} zst_reader;

static int zst_reader_init(zst_reader *zr, HANDLE hin, int threads) {
    memset(zr, 0, sizeof(*zr));
    zr->hin = hin;

    LARGE_INTEGER fsz;
    if (GetFileSizeEx(hin, &fsz) && fsz.QuadPart > 0 && (uint64_t)fsz.QuadPart <= (1ULL << 34)) {
        zr->hmap = CreateFileMappingW(hin, NULL, PAGE_READONLY, 0, 0, NULL);
        if (zr->hmap) {
            zr->mmap_base = (const uint8_t *)MapViewOfFile(zr->hmap, FILE_MAP_READ, 0, 0, 0);
            if (zr->mmap_base) {
                zr->mmap_size = (uint64_t)fsz.QuadPart;
                /* Auto-detect official Zstd Seekable Format -> parallel decode! */
                seek_table st;
                if (threads > 1 && seek_table_parse(zr->mmap_base, zr->mmap_size, &st)) {
                    if (st.num_frames >= 2 && seek_dec_start(&zr->seek_dec, zr->mmap_base, &st, threads)) {
                        zr->parallel_seek = true;
                        return 0;
                    }
                    seek_table_free(&st);
                }
            } else {
                CloseHandle(zr->hmap);
                zr->hmap = NULL;
            }
        }
    }

    zr->dctx = ZSTD_createDCtx();
    zr->out_cap = FARC_MAX(ZSTD_DStreamOutSize(), ZST_DEC_OUT_SIZE);
    zr->out_buf = (uint8_t *)malloc(zr->out_cap);
    if (!zr->dctx || !zr->out_buf) {
        free(zr->out_buf);
        if (zr->dctx) ZSTD_freeDCtx(zr->dctx);
        if (zr->mmap_base) UnmapViewOfFile(zr->mmap_base);
        if (zr->hmap) CloseHandle(zr->hmap);
        return -1;
    }

    if (zr->mmap_base) {
        zr->zin.src = zr->mmap_base;
        zr->zin.size = 0;
        zr->zin.pos = 0;
        return 0;
    }

    zr->in_cap = FARC_MAX(ZSTD_DStreamInSize(), ZST_DEC_IN_SIZE);
    zr->in_buf = (uint8_t *)malloc(zr->in_cap);
    if (!zr->in_buf) {
        free(zr->out_buf);
        ZSTD_freeDCtx(zr->dctx);
        return -1;
    }
    zr->zin.src = zr->in_buf;
    zr->zin.size = 0;
    zr->zin.pos = 0;
    return 0;
}

static void zst_reader_free(zst_reader *zr) {
    if (zr->parallel_seek) {
        seek_dec_stop(&zr->seek_dec);
    } else {
        free(zr->out_buf);
        free(zr->in_buf);
        if (zr->dctx) ZSTD_freeDCtx(zr->dctx);
    }
    if (zr->mmap_base) UnmapViewOfFile(zr->mmap_base);
    if (zr->hmap) CloseHandle(zr->hmap);
}

static int zst_reader_refill(zst_reader *zr) {
    if (zr->parallel_seek) {
        seek_dec_ctx *ctx = &zr->seek_dec;
        if (ctx->held_active) {
            EnterCriticalSection(&ctx->cs);
            ctx->ring[ctx->next_consume % (uint32_t)ctx->ring_size].done = false;
            ctx->next_consume++;
            ctx->held_active = false;
            WakeAllConditionVariable(&ctx->cv_free);
            LeaveCriticalSection(&ctx->cs);
        }
        while (ctx->next_consume < ctx->table.num_frames) {
            seek_dec_slot *s = &ctx->ring[ctx->next_consume % (uint32_t)ctx->ring_size];
            EnterCriticalSection(&ctx->cs);
            while (!s->done && !ctx->abort_flag) {
                SleepConditionVariableCS(&ctx->cv_ready, &ctx->cs, INFINITE);
            }
            bool err = s->error || (ctx->abort_flag != 0);
            LeaveCriticalSection(&ctx->cs);
            if (err) { zr->error = true; return -1; }

            if (s->len == 0) {
                EnterCriticalSection(&ctx->cs);
                s->done = false;
                ctx->next_consume++;
                WakeAllConditionVariable(&ctx->cv_free);
                LeaveCriticalSection(&ctx->cs);
                continue;
            }
            ctx->held_active = true;
            zr->out_buf = s->buf;
            zr->out_pos = 0;
            zr->out_len = s->len;
            return 1;
        }
        zr->out_pos = zr->out_len = 0;
        return 0;
    }

    zr->out_pos = 0;
    zr->out_len = 0;
    while (zr->out_len == 0) {
        if (zr->zin.pos >= zr->zin.size) {
            if (zr->eof_in) return 0;
            if (zr->mmap_base) {
                if (zr->mmap_off >= zr->mmap_size) { zr->eof_in = true; return 0; }
                size_t chunk = (size_t)FARC_MIN(zr->mmap_size - zr->mmap_off, (uint64_t)(16U * 1024U * 1024U));
                zr->zin.src = zr->mmap_base + zr->mmap_off;
                zr->zin.size = chunk;
                zr->zin.pos = 0;
                zr->mmap_off += chunk;
            } else {
                DWORD got = 0;
                if (!ReadFile(zr->hin, zr->in_buf, (DWORD)zr->in_cap, &got, NULL)) {
                    zr->error = true;
                    return -1;
                }
                if (got == 0) { zr->eof_in = true; return 0; }
                zr->zin.src = zr->in_buf;
                zr->zin.size = got;
                zr->zin.pos = 0;
            }
        }
        ZSTD_outBuffer zout = { zr->out_buf, zr->out_cap, 0 };
        size_t rc = ZSTD_decompressStream(zr->dctx, &zout, &zr->zin);
        if (ZSTD_isError(rc)) {
            fprintf(stderr, "farc: zstd decompress error: %s\n", ZSTD_getErrorName(rc));
            zr->error = true;
            return -1;
        }
        zr->out_len = zout.pos;
    }
    return 1;
}

static int zst_reader_decode_into(zst_reader *zr, uint8_t *dst, size_t dst_cap, size_t *out_got) {
    *out_got = 0;
    if (zr->parallel_seek) {
        if (zr->out_pos >= zr->out_len) {
            int r = zst_reader_refill(zr);
            if (r <= 0) return r;
        }
        size_t take = FARC_MIN(zr->out_len - zr->out_pos, dst_cap);
        memcpy(dst, zr->out_buf + zr->out_pos, take);
        zr->out_pos += take;
        *out_got = take;
        return 1;
    }
    while (*out_got == 0) {
        if (zr->zin.pos >= zr->zin.size) {
            if (zr->eof_in) return 0;
            if (zr->mmap_base) {
                if (zr->mmap_off >= zr->mmap_size) { zr->eof_in = true; return 0; }
                size_t chunk = (size_t)FARC_MIN(zr->mmap_size - zr->mmap_off, (uint64_t)(16U * 1024U * 1024U));
                zr->zin.src = zr->mmap_base + zr->mmap_off;
                zr->zin.size = chunk;
                zr->zin.pos = 0;
                zr->mmap_off += chunk;
            } else {
                DWORD got = 0;
                if (!ReadFile(zr->hin, zr->in_buf, (DWORD)zr->in_cap, &got, NULL)) {
                    zr->error = true;
                    return -1;
                }
                if (got == 0) { zr->eof_in = true; return 0; }
                zr->zin.src = zr->in_buf;
                zr->zin.size = got;
                zr->zin.pos = 0;
            }
        }
        ZSTD_outBuffer zout = { dst, dst_cap, 0 };
        size_t rc = ZSTD_decompressStream(zr->dctx, &zout, &zr->zin);
        if (ZSTD_isError(rc)) {
            fprintf(stderr, "farc: zstd decompress error: %s\n", ZSTD_getErrorName(rc));
            zr->error = true;
            return -1;
        }
        *out_got = zout.pos;
    }
    return 1;
}

static int zst_reader_read_exact(zst_reader *zr, void *dst, size_t len, bool *hit_eof) {
    uint8_t *p = (uint8_t *)dst;
    size_t got = 0;
    if (hit_eof) *hit_eof = false;
    while (got < len) {
        size_t avail = zr->out_len - zr->out_pos;
        if (avail == 0) {
            int r = zst_reader_refill(zr);
            if (r < 0) return -1;
            if (r == 0) {
                if (got == 0 && hit_eof) { *hit_eof = true; return 0; }
                return -1;
            }
            avail = zr->out_len - zr->out_pos;
        }
        size_t take = FARC_MIN(avail, len - got);
        memcpy(p + got, zr->out_buf + zr->out_pos, take);
        zr->out_pos += take;
        got += take;
    }
    return 0;
}

static int zst_reader_skip(zst_reader *zr, uint64_t len) {
    while (len > 0) {
        size_t avail = zr->out_len - zr->out_pos;
        if (avail == 0) {
            int r = zst_reader_refill(zr);
            if (r <= 0) return -1;
            avail = zr->out_len - zr->out_pos;
        }
        size_t take = (size_t)FARC_MIN(len, (uint64_t)avail);
        zr->out_pos += take;
        len -= take;
    }
    return 0;
}

static int zst_reader_copy_large_async(zst_reader *zr, HANDLE hout, uint64_t len) {
    async_big_writer aw;
    if (async_bw_start(&aw, hout) != 0) return -1;

    int rc = 0;
    while (zr->out_len > zr->out_pos && len > 0 && rc == 0) {
        size_t avail = zr->out_len - zr->out_pos;
        size_t take = (size_t)FARC_MIN(FARC_MIN(len, (uint64_t)avail), (uint64_t)ASYNC_CHUNK_SIZE);
        uint8_t *slot = async_bw_acquire(&aw);
        if (!slot) { rc = -1; break; }
        memcpy(slot, zr->out_buf + zr->out_pos, take);
        zr->out_pos += take;
        len -= take;
        if (async_bw_submit(&aw, take) != 0) rc = -1;
    }

    while (len > 0 && rc == 0) {
        uint8_t *slot = async_bw_acquire(&aw);
        if (!slot) { rc = -1; break; }
        size_t want = (size_t)FARC_MIN(len, (uint64_t)ASYNC_CHUNK_SIZE);
        size_t filled = 0;
        while (filled < want) {
            size_t got = 0;
            int r = zst_reader_decode_into(zr, slot + filled, want - filled, &got);
            if (r <= 0) { rc = -1; break; }
            filled += got;
        }
        if (rc == 0) {
            len -= filled;
            if (async_bw_submit(&aw, filled) != 0) rc = -1;
        }
    }

    int frc = async_bw_finish(&aw);
    return (rc == 0 && frc == 0) ? 0 : -1;
}

/* =========================================================================
 * TAR (USTAR + PAX) HELPERS
 * ========================================================================= */

static void tar_write_octal(char *dst, size_t width, uint64_t val) {
    if (width == 0) return;
    dst[width - 1] = '\0';
    for (size_t i = width - 1; i > 0; i--) {
        dst[i - 1] = (char)('0' + (val & 7ULL));
        val >>= 3;
    }
}

static void tar_finalize_checksum(uint8_t hdr[TAR_BLOCK_SIZE]) {
    memset(hdr + 148, ' ', 8);
    uint32_t sum = 0;
    for (size_t i = 0; i < TAR_BLOCK_SIZE; i++) sum += hdr[i];
    snprintf((char *)(hdr + 148), 7, "%06o", sum);
    hdr[154] = '\0';
    hdr[155] = ' ';
}

static bool tar_has_non_ascii(const char *s) {
    while (*s) { if ((unsigned char)*s >= 0x80) return true; s++; }
    return false;
}

static size_t pax_format_record(char *out, size_t cap, const char *key, const char *val) {
    size_t kv_len = strlen(key) + 1 + strlen(val) + 1;
    size_t total = kv_len + 2;
    for (int iter = 0; iter < 5; iter++) {
        char digits[32];
        int dlen = snprintf(digits, sizeof(digits), "%zu", total);
        size_t actual = (size_t)dlen + 1 + kv_len;
        if (actual == total) {
            if (actual > cap) return 0;
            memcpy(out, digits, (size_t)dlen);
            size_t p = (size_t)dlen;
            out[p++] = ' ';
            size_t klen = strlen(key);
            memcpy(out + p, key, klen); p += klen;
            out[p++] = '=';
            size_t vlen = strlen(val);
            memcpy(out + p, val, vlen); p += vlen;
            out[p++] = '\n';
            return p;
        }
        total = actual;
    }
    return 0;
}

static int tar_write_entry_header(zst_writer *zw, const farc_file_entry *fe) {
    static const uint8_t zero_pad[TAR_BLOCK_SIZE] = {0};
    size_t plen = strlen(fe->arc_path);
    bool need_pax = (plen > 99) || tar_has_non_ascii(fe->arc_path) || (fe->size >= 0x200000000ULL);

    if (need_pax) {
        char pax_buf[8192];
        size_t pax_len = pax_format_record(pax_buf, sizeof(pax_buf), "path", fe->arc_path);
        if (pax_len == 0) return -1;
        if (fe->size >= 0x200000000ULL) {
            char sz_str[32];
            snprintf(sz_str, sizeof(sz_str), "%llu", (unsigned long long)fe->size);
            size_t add = pax_format_record(pax_buf + pax_len, sizeof(pax_buf) - pax_len, "size", sz_str);
            if (add == 0) return -1;
            pax_len += add;
        }

        uint8_t phdr[TAR_BLOCK_SIZE];
        memset(phdr, 0, sizeof(phdr));
        snprintf((char *)phdr, 100, "PaxHeader");
        tar_write_octal((char *)(phdr + 100), 8, 0644);
        tar_write_octal((char *)(phdr + 108), 8, 0);
        tar_write_octal((char *)(phdr + 116), 8, 0);
        tar_write_octal((char *)(phdr + 124), 12, pax_len);
        tar_write_octal((char *)(phdr + 136), 12, fe->mtime_unix);
        phdr[156] = 'x';
        memcpy(phdr + 257, "ustar", 6);
        memcpy(phdr + 263, "00", 2);
        tar_finalize_checksum(phdr);

        if (zst_writer_write(zw, phdr, TAR_BLOCK_SIZE) != 0) return -1;
        if (zst_writer_write(zw, pax_buf, pax_len) != 0) return -1;
        size_t rem = pax_len & (TAR_BLOCK_SIZE - 1);
        if (rem && zst_writer_write(zw, zero_pad, TAR_BLOCK_SIZE - rem) != 0) return -1;
    }

    uint8_t hdr[TAR_BLOCK_SIZE];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, fe->arc_path, FARC_MIN(plen, (size_t)99));
    tar_write_octal((char *)(hdr + 100), 8, fe->is_dir ? 0755 : 0644);
    tar_write_octal((char *)(hdr + 108), 8, 0);
    tar_write_octal((char *)(hdr + 116), 8, 0);
    tar_write_octal((char *)(hdr + 124), 12, fe->size < 0x200000000ULL ? fe->size : 0ULL);
    tar_write_octal((char *)(hdr + 136), 12, fe->mtime_unix);
    hdr[156] = fe->is_dir ? '5' : '0';
    memcpy(hdr + 257, "ustar", 6);
    memcpy(hdr + 263, "00", 2);
    tar_finalize_checksum(hdr);

    return zst_writer_write(zw, hdr, TAR_BLOCK_SIZE);
}

static bool tar_is_zero_block(const uint8_t blk[TAR_BLOCK_SIZE]) {
    for (size_t i = 0; i < TAR_BLOCK_SIZE; i++) if (blk[i] != 0) return false;
    return true;
}

static uint64_t tar_parse_num(const uint8_t *p, size_t width) {
    if (p[0] & 0x80) {
        uint64_t v = p[0] & 0x7F;
        for (size_t i = 1; i < width; i++) v = (v << 8) | p[i];
        return v;
    }
    uint64_t v = 0;
    size_t i = 0;
    while (i < width && (p[i] == ' ' || p[i] == '\0')) i++;
    while (i < width && p[i] >= '0' && p[i] <= '7') {
        v = (v << 3) | (uint64_t)(p[i] - '0');
        i++;
    }
    return v;
}

static bool tar_verify_checksum(const uint8_t hdr[TAR_BLOCK_SIZE]) {
    uint64_t expected = tar_parse_num(hdr + 148, 8);
    uint64_t usum = 0;
    int64_t ssum = 0;
    for (size_t i = 0; i < TAR_BLOCK_SIZE; i++) {
        uint8_t b = (i >= 148 && i < 156) ? (uint8_t)' ' : hdr[i];
        usum += b;
        ssum += (int8_t)b;
    }
    return (expected == usum) || ((int64_t)expected == ssum);
}

static void pax_parse_records(const char *data, size_t len,
                              char **out_path, uint64_t *out_size, bool *has_size) {
    size_t pos = 0;
    while (pos < len) {
        size_t rlen = 0, p = pos;
        while (p < len && data[p] >= '0' && data[p] <= '9') {
            /* Cap accumulation: a record longer than the whole buffer can
             * never be valid, and unchecked rlen*10 wraps around 2^64 */
            if (rlen > len) { rlen = len + 1; p = len; break; }
            rlen = rlen * 10 + (size_t)(data[p] - '0');
            p++;
        }
        /* rlen > len - pos rejects wrap-around lengths without overflow */
        if (rlen == 0 || p >= len || data[p] != ' ' || rlen > len - pos) break;
        p++;
        const char *rec = data + p;
        size_t rec_len = (pos + rlen) - p;
        if (rec_len > 0 && rec[rec_len - 1] == '\n') rec_len--;
        const char *eq = (const char *)memchr(rec, '=', rec_len);
        if (eq) {
            size_t klen = (size_t)(eq - rec);
            const char *val = eq + 1;
            size_t vlen = rec_len - klen - 1;
            if (klen == 4 && memcmp(rec, "path", 4) == 0) {
                free(*out_path);
                *out_path = farc_strndup(val, vlen);
            } else if (klen == 4 && memcmp(rec, "size", 4) == 0) {
                uint64_t sv = 0;
                for (size_t i = 0; i < vlen && val[i] >= '0' && val[i] <= '9'; i++)
                    sv = sv * 10 + (uint64_t)(val[i] - '0');
                *out_size = sv;
                *has_size = true;
            }
        }
        pos += rlen;
    }
}

/* =========================================================================
 * SOLID SORTER & PARALLEL SMALL-FILE PREFETCH READER
 * ========================================================================= */

static const char *get_basename_ptr(const char *p) {
    const char *b = p;
    for (const char *q = p; *q; q++) if (*q == '/' || *q == '\\') b = q + 1;
    return b;
}
static const char *get_ext_ptr(const char *base) {
    const char *dot = strrchr(base, '.');
    return dot ? dot + 1 : "";
}

static const farc_file_entry *g_tar_sort_items = NULL;
static int cmp_tar_solid(const void *a, const void *b) {
    const farc_file_entry *ea = &g_tar_sort_items[*(const size_t *)a];
    const farc_file_entry *eb = &g_tar_sort_items[*(const size_t *)b];
    if (ea->is_dir != eb->is_dir) return ea->is_dir ? -1 : 1;
    if (ea->is_dir) return strcmp(ea->arc_path, eb->arc_path);
    const char *ba = get_basename_ptr(ea->arc_path);
    const char *bb = get_basename_ptr(eb->arc_path);
    int c = _stricmp(get_ext_ptr(ba), get_ext_ptr(bb));
    if (c != 0) return c;
    c = _stricmp(ba, bb);
    if (c != 0) return c;
    return strcmp(ea->arc_path, eb->arc_path);
}

typedef struct {
    bool done;
    bool error;
    uint8_t *data;
    size_t cap;
    size_t len;
} prefetch_slot;

typedef struct {
    const farc_file_entry *const *files;
    size_t count;
    int ring_size;
    prefetch_slot *ring;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_ready;
    CONDITION_VARIABLE cv_free;
    size_t next_assign;
    size_t next_consume;
    volatile LONG abort_flag;
} prefetch_ctx;

static DWORD WINAPI prefetch_reader_worker(LPVOID arg) {
    prefetch_ctx *ctx = (prefetch_ctx *)arg;
    for (;;) {
        size_t idx = 0;
        EnterCriticalSection(&ctx->cs);
        while (!ctx->abort_flag && ctx->next_assign < ctx->count &&
               (ctx->next_assign - ctx->next_consume) >= (size_t)ctx->ring_size) {
            SleepConditionVariableCS(&ctx->cv_free, &ctx->cs, INFINITE);
        }
        if (ctx->abort_flag || ctx->next_assign >= ctx->count) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        idx = ctx->next_assign++;
        LeaveCriticalSection(&ctx->cs);

        const farc_file_entry *fe = ctx->files[idx];
        prefetch_slot *slot = &ctx->ring[idx % (size_t)ctx->ring_size];
        slot->error = false;
        slot->len = 0;

        if (fe->size > 0) {
            size_t sz = (size_t)fe->size;
            if (slot->cap < sz) {
                uint8_t *nb = (uint8_t *)realloc(slot->data, sz);
                if (!nb) { slot->error = true; goto pub; }
                slot->data = nb;
                slot->cap = sz;
            }
            wchar_t *wp = farc_utf8_to_wide_path(fe->disk_path);
            HANDLE hf = wp ? CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL)
                           : INVALID_HANDLE_VALUE;
            free(wp);
            if (hf == INVALID_HANDLE_VALUE) { slot->error = true; goto pub; }
            size_t got = 0;
            bool ok = farc_read_all(hf, slot->data, sz, &got);
            CloseHandle(hf);
            if (!ok) { slot->error = true; goto pub; }
            slot->len = got;
        }

    pub:
        EnterCriticalSection(&ctx->cs);
        if (slot->error) InterlockedExchange(&ctx->abort_flag, 1);
        slot->done = true;
        WakeConditionVariable(&ctx->cv_ready);
        LeaveCriticalSection(&ctx->cs);
    }
    return 0;
}

/* =========================================================================
 * TAR.ZST CREATE / EXTRACT / TEST / LIST / CAT / GREP
 * ========================================================================= */

int farc_tarzst_create(const char *archive_path, const farc_file_list *files, const farc_opts *opts) {
    int threads = opts->threads > 0 ? opts->threads : farc_get_cpu_count();
    int level = opts->level >= 0 ? opts->level : 3;
    if (level < 1) level = 1;
    if (level > 19) level = 19;

    wchar_t *warc = farc_utf8_to_wide_path(archive_path);
    if (!warc) return -1;
    HANDLE hout = CreateFileW(warc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(warc);
    if (hout == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "farc: cannot create '%s' (err=%lu)\n",
                archive_path, (unsigned long)GetLastError());
        return -1;
    }

    uint64_t est_tar_bytes = files->total_bytes + (uint64_t)files->count * 1024ULL;
    zst_writer zw;
    if (zst_writer_init(&zw, hout, level, threads, est_tar_bytes, opts->seekable != 0) != 0) {
        CloseHandle(hout);
        return -1;
    }

    size_t *order = (size_t *)malloc((files->count ? files->count : 1) * sizeof(size_t));
    const farc_file_entry **small_list = (const farc_file_entry **)malloc((files->count ? files->count : 1) * sizeof(*small_list));
    const farc_file_entry **large_list = (const farc_file_entry **)malloc((files->count ? files->count : 1) * sizeof(*large_list));
    if (!order || !small_list || !large_list) {
        free(order); free(small_list); free(large_list);
        zst_writer_finish(&zw); CloseHandle(hout);
        return -1;
    }

    for (size_t i = 0; i < files->count; i++) order[i] = i;
    if (files->count > 1) {
        g_tar_sort_items = files->items;
        qsort(order, files->count, sizeof(size_t), cmp_tar_solid);
    }

    static const uint8_t zero_pad[TAR_BLOCK_SIZE * 2] = {0};
    int rc = 0;
    size_t n_small = 0, n_large = 0;

    for (size_t i = 0; i < files->count && rc == 0; i++) {
        const farc_file_entry *fe = &files->items[order[i]];
        if (fe->is_dir) {
            if (tar_write_entry_header(&zw, fe) != 0) rc = -1;
        } else if (fe->size <= SMALL_PACK_LIMIT) {
            small_list[n_small++] = fe;
        } else {
            large_list[n_large++] = fe;
        }
    }

    if (rc == 0 && n_small > 0) {
        if (n_small >= 16 && threads > 1) {
            int nthreads = (int)FARC_MIN((size_t)threads, n_small);
            int ring_size = nthreads * 8;
            if ((size_t)ring_size > n_small) ring_size = (int)n_small;

            prefetch_ctx pctx;
            memset(&pctx, 0, sizeof(pctx));
            pctx.files = small_list;
            pctx.count = n_small;
            pctx.ring_size = ring_size;
            pctx.ring = (prefetch_slot *)calloc((size_t)ring_size, sizeof(prefetch_slot));
            InitializeCriticalSection(&pctx.cs);
            InitializeConditionVariable(&pctx.cv_ready);
            InitializeConditionVariable(&pctx.cv_free);

            HANDLE *workers = (HANDLE *)malloc((size_t)nthreads * sizeof(HANDLE));
            if (!pctx.ring || !workers) { rc = -1; }
            else {
                for (int i = 0; i < nthreads; i++)
                    workers[i] = CreateThread(NULL, 0, prefetch_reader_worker, &pctx, 0, NULL);
                while (pctx.next_consume < n_small) {
                    size_t cidx = pctx.next_consume;
                    prefetch_slot *slot = &pctx.ring[cidx % (size_t)ring_size];
                    EnterCriticalSection(&pctx.cs);
                    while (!slot->done && !pctx.abort_flag)
                        SleepConditionVariableCS(&pctx.cv_ready, &pctx.cs, INFINITE);
                    bool aborted = (pctx.abort_flag != 0) || slot->error;
                    LeaveCriticalSection(&pctx.cs);

                    if (aborted) {
                        rc = -1;
                        InterlockedExchange(&pctx.abort_flag, 1);
                        EnterCriticalSection(&pctx.cs);
                        WakeAllConditionVariable(&pctx.cv_free);
                        LeaveCriticalSection(&pctx.cs);
                        break;
                    }

                    farc_file_entry cur = *small_list[cidx];
                    cur.size = slot->len;
                    if (tar_write_entry_header(&zw, &cur) != 0 ||
                        (slot->len > 0 && zst_writer_write(&zw, slot->data, slot->len) != 0)) {
                        rc = -1;
                    }
                    if (rc == 0) {
                        size_t tail = slot->len & (TAR_BLOCK_SIZE - 1);
                        if (tail && zst_writer_write(&zw, zero_pad, TAR_BLOCK_SIZE - tail) != 0) rc = -1;
                    }

                    EnterCriticalSection(&pctx.cs);
                    slot->done = false;
                    pctx.next_consume++;
                    if (rc != 0) InterlockedExchange(&pctx.abort_flag, 1);
                    WakeAllConditionVariable(&pctx.cv_free);
                    LeaveCriticalSection(&pctx.cs);
                    if (rc != 0) break;
                }
                WaitForMultipleObjects((DWORD)nthreads, workers, TRUE, INFINITE);
                for (int i = 0; i < nthreads; i++) CloseHandle(workers[i]);
            }
            if (pctx.ring) {
                for (int i = 0; i < ring_size; i++) free(pctx.ring[i].data);
                free(pctx.ring);
            }
            free(workers);
            DeleteCriticalSection(&pctx.cs);
        } else {
            for (size_t i = 0; i < n_small && rc == 0; i++) large_list[n_large++] = small_list[i];
        }
    }

    for (size_t i = 0; i < n_large && rc == 0; i++) {
        const farc_file_entry *fe = large_list[i];
        wchar_t *wp = farc_utf8_to_wide_path(fe->disk_path);
        if (!wp) { rc = -1; break; }
        HANDLE hf = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        free(wp);
        if (hf == INVALID_HANDLE_VALUE) { rc = -1; break; }
        LARGE_INTEGER fsz_li;
        GetFileSizeEx(hf, &fsz_li);
        farc_file_entry cur = *fe;
        cur.size = (uint64_t)fsz_li.QuadPart;

        if (tar_write_entry_header(&zw, &cur) != 0 ||
            (cur.size > 0 && zst_writer_copy_from_handle(&zw, hf, cur.size) != 0)) {
            rc = -1;
        }
        CloseHandle(hf);
        if (rc == 0) {
            size_t tail = (size_t)(cur.size & (TAR_BLOCK_SIZE - 1));
            if (tail != 0 && zst_writer_write(&zw, zero_pad, TAR_BLOCK_SIZE - tail) != 0) rc = -1;
        }
    }

    if (rc == 0) rc = zst_writer_write(&zw, zero_pad, TAR_BLOCK_SIZE * 2);

    free(order);
    free(small_list);
    free(large_list);
    int frc = zst_writer_finish(&zw);
    CloseHandle(hout);
    return (rc == 0 && frc == 0) ? 0 : -1;
}

typedef enum {
    TAR_OP_EXTRACT = 0,
    TAR_OP_TEST,
    TAR_OP_LIST,
    TAR_OP_CAT,
    TAR_OP_GREP
} tar_walk_op;

static int tarzst_walk(const char *archive_path, const char *out_dir,
                       const char *arg_str, const farc_opts *opts, tar_walk_op op) {
    double t0 = farc_now_sec();
    wchar_t *warc = farc_utf8_to_wide_path(archive_path);
    if (!warc) return -1;
    HANDLE hin = CreateFileW(warc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(warc);
    if (hin == INVALID_HANDLE_VALUE) {
        if (!opts || !opts->json_mode)
            fprintf(stderr, "farc: cannot open '%s' (err=%lu)\n", archive_path, (unsigned long)GetLastError());
        return -1;
    }

    int threads = (opts && opts->threads > 0) ? opts->threads : farc_get_cpu_count();
    zst_reader zr;
    if (zst_reader_init(&zr, hin, threads) != 0) {
        CloseHandle(hin);
        return -1;
    }

    bool json_mode = opts && opts->json_mode != 0;
    size_t max_lim = opts ? opts->max_matches : 0;

    farc_dir_cache dcache;
    farc_dir_cache_init(&dcache);
    if (op == TAR_OP_EXTRACT && out_dir && out_dir[0]) {
        if (farc_mkdir_p_cached(out_dir, &dcache) != 0) {
            farc_dir_cache_free(&dcache);
            zst_reader_free(&zr);
            CloseHandle(hin);
            return -1;
        }
    }

    small_write_pool spool;
    bool spool_active = false;

    if (op == TAR_OP_LIST) {
        if (json_mode) {
            fputs("{\"ok\":true,\"format\":\"tar.zst\",\"seekable\":", stdout);
            fputs(zr.parallel_seek ? "true" : "false", stdout);
            fputs(",\"archive\":", stdout);
            farc_json_print_str(stdout, archive_path);
            fputs(",\"entries\":[", stdout);
        } else {
            printf("%-4s %12s  %s\n", "Type", "Size", "Name");
            printf("---- ------------  ------------------------------\n");
        }
    } else if (op == TAR_OP_GREP && json_mode) {
        fputs("{\"ok\":true,\"format\":\"tar.zst\",\"seekable\":", stdout);
        fputs(zr.parallel_seek ? "true" : "false", stdout);
        fputs(",\"archive\":", stdout);
        farc_json_print_str(stdout, archive_path);
        fputs(",\"pattern\":", stdout);
        farc_json_print_str(stdout, arg_str ? arg_str : "");
        fputs(",\"matches\":[", stdout);
    }

    char *pax_path = NULL;
    char *gnu_longname = NULL;
    uint64_t pax_size = 0;
    bool has_pax_size = false;
    uint64_t total_raw = 0;
    size_t entry_count = 0;
    size_t shown_count = 0;
    size_t files_scanned = 0;
    size_t match_count = 0;
    bool cat_found = false;
    bool truncated = false;
    int rc = 0;

    const uint8_t *needle = (op == TAR_OP_GREP && arg_str) ? (const uint8_t *)arg_str : NULL;
    size_t needle_len = needle ? strlen(arg_str) : 0;
    bool ignore_case = opts && opts->ignore_case != 0;

    for (;;) {
        uint8_t hdr[TAR_BLOCK_SIZE];
        bool eof = false;
        if (zst_reader_read_exact(&zr, hdr, TAR_BLOCK_SIZE, &eof) != 0) { rc = -1; break; }
        if (eof || tar_is_zero_block(hdr)) {
            if (op == TAR_OP_EXTRACT || op == TAR_OP_TEST) {
                while (zst_reader_refill(&zr) > 0) {}
                if (zr.error) rc = -1;
            }
            break;
        }
        if (!tar_verify_checksum(hdr)) {
            if (!json_mode) fprintf(stderr, "farc: invalid TAR header checksum\n");
            rc = -1;
            break;
        }

        char typeflag = (char)hdr[156];
        uint64_t size = tar_parse_num(hdr + 124, 12);
        uint64_t mtime = tar_parse_num(hdr + 136, 12);
        uint64_t padded = (size + TAR_BLOCK_SIZE - 1) & ~(uint64_t)(TAR_BLOCK_SIZE - 1);
        uint64_t pad_bytes = padded - size;

        if (typeflag == 'x' || typeflag == 'g') {
            if (size > (1024ULL * 1024ULL)) { rc = -1; break; }
            char *pbuf = (char *)malloc((size_t)size + 1);
            if (!pbuf || zst_reader_read_exact(&zr, pbuf, (size_t)size, NULL) != 0 ||
                zst_reader_skip(&zr, pad_bytes) != 0) { free(pbuf); rc = -1; break; }
            pbuf[size] = '\0';
            if (typeflag == 'x') pax_parse_records(pbuf, (size_t)size, &pax_path, &pax_size, &has_pax_size);
            free(pbuf);
            continue;
        }

        if (typeflag == 'L') {
            if (size > (1024ULL * 1024ULL)) { rc = -1; break; }
            free(gnu_longname);
            gnu_longname = (char *)malloc((size_t)size + 1);
            if (!gnu_longname || zst_reader_read_exact(&zr, gnu_longname, (size_t)size, NULL) != 0 ||
                zst_reader_skip(&zr, pad_bytes) != 0) { rc = -1; break; }
            gnu_longname[size] = '\0';
            continue;
        }

        if (has_pax_size) {
            size = pax_size;
            padded = (size + TAR_BLOCK_SIZE - 1) & ~(uint64_t)(TAR_BLOCK_SIZE - 1);
            pad_bytes = padded - size;
        }

        char raw_name[512];
        const char *name = NULL;
        if (pax_path) name = pax_path;
        else if (gnu_longname) name = gnu_longname;
        else {
            char prefix[156], base[101];
            memcpy(prefix, hdr + 345, 155); prefix[155] = '\0';
            memcpy(base, hdr, 100); base[100] = '\0';
            if (prefix[0]) snprintf(raw_name, sizeof(raw_name), "%s/%s", prefix, base);
            else snprintf(raw_name, sizeof(raw_name), "%s", base);
            name = raw_name;
        }

        bool is_dir = (typeflag == '5') || (name[0] && name[strlen(name) - 1] == '/');
        bool is_reg = (typeflag == '0' || typeflag == '\0') && !is_dir;

        entry_count++;
        total_raw += is_reg ? size : 0;

        if (op == TAR_OP_LIST) {
            if (max_lim == 0 || shown_count < max_lim) {
                if (json_mode) {
                    if (shown_count > 0) fputc(',', stdout);
                    fputs("{\"name\":", stdout);
                    farc_json_print_str(stdout, name);
                    fprintf(stdout, ",\"is_dir\":%s,\"size\":%llu}",
                            is_dir ? "true" : "false",
                            (unsigned long long)(is_reg ? size : 0));
                } else {
                    printf("%-4s %12llu  %s\n",
                           is_dir ? "DIR" : (is_reg ? "FILE" : "OTH"),
                           (unsigned long long)(is_reg ? size : 0), name);
                }
                shown_count++;
            } else {
                truncated = true;
            }
            if (padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
        } else if (op == TAR_OP_TEST) {
            if (padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
        } else if (op == TAR_OP_CAT) {
            if (is_reg && farc_arc_path_match(name, arg_str)) {
                if (size > (512ULL * 1024ULL * 1024ULL)) {
                    if (!json_mode) fprintf(stderr, "farc: entry '%s' exceeds 512 MB in-memory cat limit\n", name);
                    rc = -1;
                    break;
                }
                uint8_t *buf = size > 0 ? (uint8_t *)VirtualAlloc(NULL, (SIZE_T)size,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) : NULL;
                if (size > 0 && (!buf || zst_reader_read_exact(&zr, buf, (size_t)size, NULL) != 0)) {
                    rc = -1;
                } else {
                    farc_emit_cat_output(name, buf ? buf : (const uint8_t *)"", (size_t)size, opts);
                    cat_found = true;
                }
                if (buf) VirtualFree(buf, 0, MEM_RELEASE);
                free(pax_path); pax_path = NULL;
                free(gnu_longname); gnu_longname = NULL;
                break; /* early exit without decoding the rest! */
            } else {
                if (padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
            }
        } else if (op == TAR_OP_GREP) {
            if (is_reg && size > 0 && !truncated && size <= (256ULL * 1024ULL * 1024ULL)) {
                uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)size,
                                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (!buf || zst_reader_read_exact(&zr, buf, (size_t)size, NULL) != 0 ||
                    (pad_bytes > 0 && zst_reader_skip(&zr, pad_bytes) != 0)) {
                    if (buf) VirtualFree(buf, 0, MEM_RELEASE);
                    rc = -1;
                } else {
                    files_scanned++;
                    if (!farc_is_binary_buf(buf, (size_t)size) &&
                        farc_memmem_ci(buf, (size_t)size, needle, needle_len, ignore_case)) {
                        uint64_t line_no = 1;
                        size_t cur = 0, slen = (size_t)size;
                        while (cur < slen && !truncated) {
                            const uint8_t *nl = (const uint8_t *)memchr(buf + cur, '\n', slen - cur);
                            size_t line_end = nl ? (size_t)(nl - buf) : slen;
                            size_t tlen = line_end - cur;
                            if (tlen > 0 && buf[cur + tlen - 1] == '\r') tlen--;
                            if (farc_memmem_ci(buf + cur, tlen, needle, needle_len, ignore_case)) {
                                if (max_lim > 0 && match_count >= max_lim) {
                                    truncated = true;
                                } else {
                                    size_t cap_len = FARC_MIN(tlen, (size_t)400);
                                    if (json_mode) {
                                        if (match_count > 0) fputc(',', stdout);
                                        fputs("{\"file\":", stdout);
                                        farc_json_print_str(stdout, name);
                                        fprintf(stdout, ",\"line\":%llu,\"text\":", (unsigned long long)line_no);
                                        farc_json_print_str_n(stdout, (const char *)(buf + cur), cap_len);
                                        fputc('}', stdout);
                                    } else {
                                        printf("%s:%llu:", name, (unsigned long long)line_no);
                                        fwrite(buf + cur, 1, cap_len, stdout);
                                        putchar('\n');
                                    }
                                    match_count++;
                                }
                            }
                            cur = nl ? line_end + 1 : slen;
                            line_no++;
                        }
                    }
                    VirtualFree(buf, 0, MEM_RELEASE);
                }
                if (truncated) {
                    free(pax_path); pax_path = NULL;
                    free(gnu_longname); gnu_longname = NULL;
                    break;
                }
            } else {
                if (padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
            }
        } else {
            /* TAR_OP_EXTRACT */
            char safe_rel[4096];
            if (!farc_sanitize_arc_path(name, safe_rel, sizeof(safe_rel))) {
                if (!is_dir) {
                    if (!json_mode) fprintf(stderr, "farc: unsafe TAR path rejected: '%s'\n", name);
                    rc = -1;
                } else if (padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
            } else {
                char *out_path = farc_join_path(out_dir, safe_rel);
                if (!out_path) { rc = -1; }
                else if (is_dir) {
                    if (farc_mkdir_p_cached(out_path, &dcache) != 0) rc = -1;
                    if (rc == 0 && padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
                    free(out_path);
                } else if (is_reg) {
                    if (farc_ensure_parent_dirs(out_path, &dcache) != 0) {
                        free(out_path); rc = -1;
                    } else if (size <= SMALL_EXTRACT_LIMIT && threads > 1) {
                        if (!spool_active) {
                            if (small_pool_init(&spool, threads) != 0) { free(out_path); rc = -1; }
                            else spool_active = true;
                        }
                        if (rc == 0) {
                            uint8_t *fbuf = NULL;
                            if (size > 0) {
                                fbuf = (uint8_t *)malloc((size_t)size);
                                if (!fbuf || zst_reader_read_exact(&zr, fbuf, (size_t)size, NULL) != 0) {
                                    free(fbuf); free(out_path); rc = -1;
                                }
                            }
                            if (rc == 0 && pad_bytes > 0 && zst_reader_skip(&zr, pad_bytes) != 0) {
                                free(fbuf); free(out_path); rc = -1;
                            }
                            if (rc == 0 && small_pool_push(&spool, out_path, fbuf, (size_t)size, mtime) != 0) {
                                rc = -1;
                            }
                        }
                    } else {
                        wchar_t *wp = farc_utf8_to_wide_path(out_path);
                        HANDLE hf = wp ? CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL)
                                       : INVALID_HANDLE_VALUE;
                        free(wp);
                        if (hf == INVALID_HANDLE_VALUE) { rc = -1; }
                        else {
                            if (size >= SMALL_EXTRACT_LIMIT) {
                                if (zst_reader_copy_large_async(&zr, hf, size) != 0) rc = -1;
                            } else if (size > 0) {
                                uint8_t *tmp = (uint8_t *)malloc((size_t)size);
                                if (!tmp || zst_reader_read_exact(&zr, tmp, (size_t)size, NULL) != 0 ||
                                    !farc_write_all(hf, tmp, (size_t)size)) rc = -1;
                                free(tmp);
                            }
                            if (rc == 0 && mtime > 0) farc_set_file_mtime_ft(hf, farc_unix_to_filetime(mtime));
                            CloseHandle(hf);
                            if (rc == 0 && pad_bytes > 0 && zst_reader_skip(&zr, pad_bytes) != 0) rc = -1;
                        }
                        free(out_path);
                    }
                } else {
                    if (padded > 0 && zst_reader_skip(&zr, padded) != 0) rc = -1;
                    free(out_path);
                }
            }
        }

        free(pax_path); pax_path = NULL;
        free(gnu_longname); gnu_longname = NULL;
        has_pax_size = false; pax_size = 0;
        if (rc != 0) break;
    }

    if (spool_active) {
        if (small_pool_finish(&spool) != 0) rc = -1;
    }

    if (op == TAR_OP_LIST && rc == 0) {
        if (json_mode) {
            fprintf(stdout, "],\"total_entries\":%zu,\"shown_entries\":%zu,\"truncated\":%s,\"total_raw_bytes\":%llu}\n",
                    entry_count, shown_count, truncated ? "true" : "false", (unsigned long long)total_raw);
        } else {
            if (truncated) printf("... (%zu more entries omitted)\n", entry_count - shown_count);
            printf("---- ------------  ------------------------------\n");
            printf("Total: %zu entries, %llu bytes uncompressed\n", entry_count, (unsigned long long)total_raw);
        }
    } else if (op == TAR_OP_GREP && rc == 0 && json_mode) {
        double dt_ms = (farc_now_sec() - t0) * 1000.0;
        fprintf(stdout, "],\"matches_found\":%zu,\"files_scanned\":%zu,\"truncated\":%s,\"elapsed_ms\":%.2f}\n",
                match_count, files_scanned, truncated ? "true" : "false", dt_ms);
    } else if (op == TAR_OP_CAT && !cat_found && rc == 0) {
        if (json_mode) {
            fputs("{\"ok\":false,\"error\":\"entry not found\",\"file\":", stdout);
            farc_json_print_str(stdout, arg_str ? arg_str : "");
            fputs("}\n", stdout);
        } else {
            fprintf(stderr, "farc: entry '%s' not found in '%s'\n", arg_str ? arg_str : "", archive_path);
        }
        rc = -1;
    }

    free(pax_path);
    free(gnu_longname);
    farc_dir_cache_free(&dcache);
    zst_reader_free(&zr);
    CloseHandle(hin);
    return rc;
}

int farc_tarzst_extract(const char *archive_path, const char *out_dir,
                        const farc_opts *opts, bool test_only) {
    return tarzst_walk(archive_path, out_dir, NULL, opts, test_only ? TAR_OP_TEST : TAR_OP_EXTRACT);
}

int farc_tarzst_list(const char *archive_path, const farc_opts *opts) {
    return tarzst_walk(archive_path, NULL, NULL, opts, TAR_OP_LIST);
}

int farc_tarzst_cat(const char *archive_path, const char *entry_path, const farc_opts *opts) {
    return tarzst_walk(archive_path, NULL, entry_path, opts, TAR_OP_CAT);
}

int farc_tarzst_grep(const char *archive_path, const char *pattern, const farc_opts *opts) {
    return tarzst_walk(archive_path, NULL, pattern, opts, TAR_OP_GREP);
}

/* =========================================================================
 * SINGLE-FILE .ZST COMPRESS / DECOMPRESS / CAT / PARALLEL SEEKABLE GREP
 * ========================================================================= */

int farc_zst_compress_file(const char *archive_path, const char *input_path, const farc_opts *opts) {
    int threads = opts->threads > 0 ? opts->threads : farc_get_cpu_count();
    int level = opts->level >= 0 ? opts->level : 3;
    if (level < 1) level = 1;
    if (level > 19) level = 19;

    wchar_t *win = farc_utf8_to_wide_path(input_path);
    wchar_t *wout = farc_utf8_to_wide_path(archive_path);
    if (!win || !wout) { free(win); free(wout); return -1; }

    HANDLE hin = CreateFileW(win, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(win);
    if (hin == INVALID_HANDLE_VALUE) { free(wout); return -1; }
    HANDLE hout = CreateFileW(wout, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(wout);
    if (hout == INVALID_HANDLE_VALUE) { CloseHandle(hin); return -1; }

    LARGE_INTEGER fsz_li;
    GetFileSizeEx(hin, &fsz_li);
    uint64_t fsz = (uint64_t)fsz_li.QuadPart;

    zst_writer zw;
    if (zst_writer_init(&zw, hout, level, threads, fsz, opts->seekable != 0) != 0) {
        CloseHandle(hin); CloseHandle(hout);
        return -1;
    }
    if (!opts->seekable) ZSTD_CCtx_setPledgedSrcSize(zw.cctx, fsz);

    int rc = zst_writer_copy_from_handle(&zw, hin, fsz);
    int frc = zst_writer_finish(&zw);
    CloseHandle(hin);
    CloseHandle(hout);
    return (rc == 0 && frc == 0) ? 0 : -1;
}

int farc_zst_decompress_file(const char *archive_path, const char *out_dir,
                             const farc_opts *opts, bool test_only) {
    int threads = (opts && opts->threads > 0) ? opts->threads : farc_get_cpu_count();
    wchar_t *warc = farc_utf8_to_wide_path(archive_path);
    if (!warc) return -1;
    HANDLE hin = CreateFileW(warc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(warc);
    if (hin == INVALID_HANDLE_VALUE) return -1;

    HANDLE hout = INVALID_HANDLE_VALUE;
    if (!test_only) {
        const char *base = archive_path;
        for (const char *p = archive_path; *p; p++) if (*p == '\\' || *p == '/') base = p + 1;
        size_t blen = strlen(base);
        if (blen > 4 && _stricmp(base + blen - 4, ".zst") == 0) blen -= 4;
        char *fname = farc_strndup(base, blen);
        char *out_path = farc_join_path(out_dir, fname);
        free(fname);

        farc_dir_cache dcache;
        farc_dir_cache_init(&dcache);
        if (out_dir && out_dir[0]) farc_mkdir_p_cached(out_dir, &dcache);
        farc_dir_cache_free(&dcache);

        wchar_t *wout = farc_utf8_to_wide_path(out_path);
        free(out_path);
        if (!wout) { CloseHandle(hin); return -1; }
        hout = CreateFileW(wout, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        free(wout);
        if (hout == INVALID_HANDLE_VALUE) { CloseHandle(hin); return -1; }
    }

    zst_reader zr;
    if (zst_reader_init(&zr, hin, threads) != 0) {
        if (hout != INVALID_HANDLE_VALUE) CloseHandle(hout);
        CloseHandle(hin);
        return -1;
    }

    int rc = 0;
    if (hout == INVALID_HANDLE_VALUE) {
        for (;;) {
            int r = zst_reader_refill(&zr);
            if (r < 0) { rc = -1; break; }
            if (r == 0) break;
        }
    } else {
        async_big_writer aw;
        if (async_bw_start(&aw, hout) != 0) { rc = -1; }
        else {
            for (;;) {
                uint8_t *slot = async_bw_acquire(&aw);
                if (!slot) { rc = -1; break; }
                size_t got = 0;
                int r = zst_reader_decode_into(&zr, slot, ASYNC_CHUNK_SIZE, &got);
                if (r < 0) { rc = -1; break; }
                if (r == 0) break;
                if (async_bw_submit(&aw, got) != 0) { rc = -1; break; }
            }
            if (async_bw_finish(&aw) != 0) rc = -1;
        }
    }

    zst_reader_free(&zr);
    if (hout != INVALID_HANDLE_VALUE) CloseHandle(hout);
    CloseHandle(hin);
    return rc;
}

int farc_zst_cat_file(const char *archive_path, const farc_opts *opts) {
    int threads = (opts && opts->threads > 0) ? opts->threads : farc_get_cpu_count();
    wchar_t *warc = farc_utf8_to_wide_path(archive_path);
    if (!warc) return -1;
    HANDLE hin = CreateFileW(warc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(warc);
    if (hin == INVALID_HANDLE_VALUE) return -1;

    zst_reader zr;
    if (zst_reader_init(&zr, hin, threads) != 0) { CloseHandle(hin); return -1; }

    /* Stream line-by-line (or accumulate for JSON) without ever touching disk! */
    uint64_t lstart = opts && opts->line_start > 0 ? opts->line_start : 1;
    uint64_t lend   = opts ? opts->line_end : 0;
    bool json_mode  = opts && opts->json_mode != 0;

    if (json_mode) {
        size_t cap = 64 * 1024, len = 0;
        uint8_t *acc = (uint8_t *)malloc(cap);
        uint64_t cur_line = 1;
        bool done = false;
        int rc = acc ? 0 : -1;
        while (rc == 0 && !done) {
            int r = zst_reader_refill(&zr);
            if (r < 0) { rc = -1; break; }
            if (r == 0) break;
            for (size_t i = 0; i < zr.out_len; i++) {
                uint8_t c = zr.out_buf[i];
                if (cur_line >= lstart && (lend == 0 || cur_line <= lend)) {
                    if (len + 1 > cap) {
                        cap *= 2;
                        uint8_t *nb = (uint8_t *)realloc(acc, cap);
                        if (!nb) { rc = -1; break; }
                        acc = nb;
                    }
                    acc[len++] = c;
                }
                if (c == '\n') {
                    cur_line++;
                    if (lend > 0 && cur_line > lend) { done = true; break; }
                }
            }
        }
        if (rc == 0) {
            fputs("{\"ok\":true,\"file\":", stdout);
            farc_json_print_str(stdout, archive_path);
            fprintf(stdout, ",\"returned_bytes\":%zu,\"content\":", len);
            farc_json_print_str_n(stdout, (const char *)acc, len);
            fputs("}\n", stdout);
        }
        free(acc);
        zst_reader_free(&zr);
        CloseHandle(hin);
        return rc;
    }

    uint64_t cur_line = 1;
    bool done = false;
    int rc = 0;
    while (!done) {
        int r = zst_reader_refill(&zr);
        if (r < 0) { rc = -1; break; }
        if (r == 0) break;
        if (lstart == 1 && lend == 0) {
            fwrite(zr.out_buf, 1, zr.out_len, stdout);
        } else {
            size_t pos = 0;
            while (pos < zr.out_len) {
                const uint8_t *nl = (const uint8_t *)memchr(zr.out_buf + pos, '\n', zr.out_len - pos);
                size_t next_pos = nl ? (size_t)(nl - zr.out_buf) + 1 : zr.out_len;
                if (cur_line >= lstart && (lend == 0 || cur_line <= lend)) {
                    fwrite(zr.out_buf + pos, 1, next_pos - pos, stdout);
                }
                if (nl) {
                    cur_line++;
                    if (lend > 0 && cur_line > lend) { done = true; break; }
                }
                pos = next_pos;
            }
        }
    }
    fflush(stdout);
    zst_reader_free(&zr);
    CloseHandle(hin);
    return rc;
}

int farc_zst_grep_file(const char *archive_path, const char *pattern, const farc_opts *opts) {
    double t0 = farc_now_sec();
    int threads = (opts && opts->threads > 0) ? opts->threads : farc_get_cpu_count();
    wchar_t *warc = farc_utf8_to_wide_path(archive_path);
    if (!warc) return -1;
    HANDLE hin = CreateFileW(warc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(warc);
    if (hin == INVALID_HANDLE_VALUE) return -1;

    zst_reader zr;
    if (zst_reader_init(&zr, hin, threads) != 0) { CloseHandle(hin); return -1; }

    bool json_mode = opts && opts->json_mode != 0;
    bool ignore_case = opts && opts->ignore_case != 0;
    size_t max_lim = opts ? opts->max_matches : 0;
    const uint8_t *needle = (const uint8_t *)pattern;
    size_t needle_len = strlen(pattern);

    if (json_mode) {
        fputs("{\"ok\":true,\"format\":\"zst\",\"seekable\":", stdout);
        fputs(zr.parallel_seek ? "true" : "false", stdout);
        fputs(",\"archive\":", stdout);
        farc_json_print_str(stdout, archive_path);
        fputs(",\"pattern\":", stdout);
        farc_json_print_str(stdout, pattern);
        fputs(",\"matches\":[", stdout);
    }

    size_t carry_cap = 65536, carry_len = 0;
    uint8_t *carry = (uint8_t *)malloc(carry_cap);
    uint64_t line_no = 1;
    size_t match_count = 0;
    bool truncated = false;
    int rc = carry ? 0 : -1;

    while (rc == 0 && !truncated) {
        int r = zst_reader_refill(&zr);
        if (r < 0) { rc = -1; break; }
        if (r == 0) break;

        size_t pos = 0;
        /* Fast path: if no carry and pattern not in entire decoded chunk, just count newlines! */
        if (carry_len == 0 &&
            !farc_memmem_ci(zr.out_buf, zr.out_len, needle, needle_len, ignore_case)) {
            const uint8_t *p = zr.out_buf;
            size_t rem = zr.out_len;
            while (rem > 0) {
                const uint8_t *nl = (const uint8_t *)memchr(p, '\n', rem);
                if (!nl) {
                    /* Keep trailing partial line in carry in case pattern spans boundary */
                    if (rem <= carry_cap) { memcpy(carry, p, rem); carry_len = rem; }
                    break;
                }
                line_no++;
                size_t adv = (size_t)(nl - p) + 1;
                p += adv;
                rem -= adv;
            }
            continue;
        }

        while (pos < zr.out_len && !truncated) {
            const uint8_t *nl = (const uint8_t *)memchr(zr.out_buf + pos, '\n', zr.out_len - pos);
            if (!nl) {
                size_t tail = zr.out_len - pos;
                if (carry_len + tail > carry_cap) {
                    size_t ncap = (carry_len + tail) * 2;
                    uint8_t *nb = (uint8_t *)realloc(carry, ncap);
                    if (nb) { carry = nb; carry_cap = ncap; }
                }
                if (carry_len + tail <= carry_cap) {
                    memcpy(carry + carry_len, zr.out_buf + pos, tail);
                    carry_len += tail;
                }
                break;
            }
            size_t seg_len = (size_t)(nl - (zr.out_buf + pos));
            const uint8_t *line_ptr = NULL;
            size_t line_len = 0;
            if (carry_len > 0) {
                if (carry_len + seg_len > carry_cap) {
                    size_t ncap = (carry_len + seg_len) * 2;
                    uint8_t *nb = (uint8_t *)realloc(carry, ncap);
                    if (nb) { carry = nb; carry_cap = ncap; }
                }
                if (carry_len + seg_len <= carry_cap) {
                    memcpy(carry + carry_len, zr.out_buf + pos, seg_len);
                    line_ptr = carry;
                    line_len = carry_len + seg_len;
                }
                carry_len = 0;
            } else {
                line_ptr = zr.out_buf + pos;
                line_len = seg_len;
            }
            if (line_len > 0 && line_ptr[line_len - 1] == '\r') line_len--;
            if (line_ptr && farc_memmem_ci(line_ptr, line_len, needle, needle_len, ignore_case)) {
                if (max_lim > 0 && match_count >= max_lim) {
                    truncated = true;
                } else {
                    size_t cap_len = FARC_MIN(line_len, (size_t)400);
                    if (json_mode) {
                        if (match_count > 0) fputc(',', stdout);
                        fprintf(stdout, "{\"line\":%llu,\"text\":", (unsigned long long)line_no);
                        farc_json_print_str_n(stdout, (const char *)line_ptr, cap_len);
                        fputc('}', stdout);
                    } else {
                        printf("%llu:", (unsigned long long)line_no);
                        fwrite(line_ptr, 1, cap_len, stdout);
                        putchar('\n');
                    }
                    match_count++;
                }
            }
            pos = (size_t)(nl - zr.out_buf) + 1;
            line_no++;
        }
    }

    /* Check final line without trailing newline */
    if (rc == 0 && !truncated && carry_len > 0) {
        if (carry[carry_len - 1] == '\r') carry_len--;
        if (farc_memmem_ci(carry, carry_len, needle, needle_len, ignore_case)) {
            if (max_lim > 0 && match_count >= max_lim) {
                truncated = true;
            } else {
                size_t cap_len = FARC_MIN(carry_len, (size_t)400);
                if (json_mode) {
                    if (match_count > 0) fputc(',', stdout);
                    fprintf(stdout, "{\"line\":%llu,\"text\":", (unsigned long long)line_no);
                    farc_json_print_str_n(stdout, (const char *)carry, cap_len);
                    fputc('}', stdout);
                } else {
                    printf("%llu:", (unsigned long long)line_no);
                    fwrite(carry, 1, cap_len, stdout);
                    putchar('\n');
                }
                match_count++;
            }
        }
    }

    if (rc == 0 && json_mode) {
        double dt_ms = (farc_now_sec() - t0) * 1000.0;
        fprintf(stdout, "],\"matches_found\":%zu,\"truncated\":%s,\"elapsed_ms\":%.2f}\n",
                match_count, truncated ? "true" : "false", dt_ms);
    }

    free(carry);
    zst_reader_free(&zr);
    CloseHandle(hin);
    return rc;
}
