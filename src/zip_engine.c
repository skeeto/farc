#include "zip_engine.h"
#include "libdeflate.h"
#include "zstd.h"

#define ZIP_SIG_LFH       0x04034B50U
#define ZIP_SIG_CDH       0x02014B50U
#define ZIP_SIG_EOCD      0x06054B50U
#define ZIP_SIG_ZIP64_EOCD 0x06064B50U
#define ZIP_SIG_ZIP64_LOC  0x07064B50U

#define ZIP_FLAG_UTF8     0x0800U
#define ZIP_FLAG_DATA_DESC 0x0008U

#define LARGE_FILE_THRESHOLD (4ULL * 1024ULL * 1024ULL)
#define DEFLATE_CHUNK_SIZE   (1024ULL * 1024ULL)
#define SCRATCH_BUF_SIZE     (4U * 1024U * 1024U)
#define WRITER_BUF_SIZE      (4U * 1024U * 1024U)

/* =========================================================================
 * ZIP CREATION
 * ========================================================================= */

typedef struct {
    const farc_file_entry *src;
    uint64_t lfh_offset;
    uint64_t comp_size;
    uint64_t uncomp_size;
    uint32_t crc32;
    uint16_t method;
    uint16_t version_needed;
} zip_cd_record;

typedef struct {
    bool done;
    bool error;
    uint16_t method;
    uint32_t crc32;
    uint64_t uncomp_size;
    uint64_t comp_size;
    uint8_t *data;      /* heap buffer holding compressed or raw payload */
    size_t data_cap;
} small_ring_slot;

typedef struct {
    const farc_file_entry *const *files;
    size_t count;
    int level;
    int method;
    int ring_size;
    small_ring_slot *ring;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_ready;
    CONDITION_VARIABLE cv_free;
    size_t next_assign;
    size_t next_write;
    volatile LONG abort_flag;
} small_pool_ctx;

static DWORD WINAPI small_compress_worker(LPVOID arg) {
    small_pool_ctx *ctx = (small_pool_ctx *)arg;
    struct libdeflate_compressor *ld = NULL;
    ZSTD_CCtx *zc = NULL;
    if (ctx->method == FARC_ZIP_DEFLATE && ctx->level > 0) {
        ld = libdeflate_alloc_compressor(ctx->level);
    } else if (ctx->method == FARC_ZIP_ZSTD && ctx->level > 0) {
        zc = ZSTD_createCCtx();
        if (zc) ZSTD_CCtx_setParameter(zc, ZSTD_c_compressionLevel, ctx->level);
    }

    size_t raw_cap = 256 * 1024;
    uint8_t *raw_buf = (uint8_t *)malloc(raw_cap);

    for (;;) {
        size_t idx = 0;
        EnterCriticalSection(&ctx->cs);
        while (!ctx->abort_flag && ctx->next_assign < ctx->count &&
               (ctx->next_assign - ctx->next_write) >= (size_t)ctx->ring_size) {
            SleepConditionVariableCS(&ctx->cv_free, &ctx->cs, INFINITE);
        }
        if (ctx->abort_flag || ctx->next_assign >= ctx->count) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        idx = ctx->next_assign++;
        LeaveCriticalSection(&ctx->cs);

        const farc_file_entry *fe = ctx->files[idx];
        small_ring_slot *slot = &ctx->ring[idx % (size_t)ctx->ring_size];
        slot->error = false;
        slot->uncomp_size = fe->size;
        slot->comp_size = 0;
        slot->crc32 = 0;
        slot->method = FARC_ZIP_STORE;

        if (!fe->is_dir && fe->size > 0) {
            size_t sz = (size_t)fe->size;
            if (sz > raw_cap) {
                uint8_t *nb = (uint8_t *)realloc(raw_buf, sz);
                if (!nb) {
                    slot->error = true;
                    goto publish;
                }
                raw_buf = nb;
                raw_cap = sz;
            }
            wchar_t *wp = farc_utf8_to_wide_path(fe->disk_path);
            if (!wp) { slot->error = true; goto publish; }
            HANDLE hf = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
            free(wp);
            if (hf == INVALID_HANDLE_VALUE) {
                fprintf(stderr, "farc: cannot open '%s' (err=%lu)\n",
                        fe->disk_path, (unsigned long)GetLastError());
                slot->error = true;
                goto publish;
            }
            size_t got = 0;
            bool ok = farc_read_all(hf, raw_buf, sz, &got);
            CloseHandle(hf);
            if (!ok) {
                slot->error = true;
                goto publish;
            }
            sz = got; /* handle file truncated between scan and read */
            slot->uncomp_size = sz;
            slot->crc32 = libdeflate_crc32(0, raw_buf, sz);

            if (sz > 0) {
                if (slot->data_cap < sz) {
                    uint8_t *nb = (uint8_t *)realloc(slot->data, sz);
                    if (!nb) { slot->error = true; goto publish; }
                    slot->data = nb;
                    slot->data_cap = sz;
                }

                bool compressed = false;
                if (ctx->method == FARC_ZIP_DEFLATE && ld && sz > 16) {
                    /* Only accept compressed output if strictly smaller than raw */
                    size_t csz = libdeflate_deflate_compress(ld, raw_buf, sz, slot->data, sz - 1);
                    if (csz > 0) {
                        slot->method = FARC_ZIP_DEFLATE;
                        slot->comp_size = csz;
                        compressed = true;
                    }
                } else if (ctx->method == FARC_ZIP_ZSTD && zc && sz > 16) {
                    size_t bound = ZSTD_compressBound(sz);
                    if (slot->data_cap < bound) {
                        uint8_t *nb = (uint8_t *)realloc(slot->data, bound);
                        if (nb) { slot->data = nb; slot->data_cap = bound; }
                    }
                    if (slot->data_cap >= bound) {
                        size_t csz = ZSTD_compress2(zc, slot->data, slot->data_cap, raw_buf, sz);
                        if (!ZSTD_isError(csz) && csz < sz) {
                            slot->method = FARC_ZIP_ZSTD;
                            slot->comp_size = csz;
                            compressed = true;
                        }
                    }
                }
                if (!compressed) {
                    memcpy(slot->data, raw_buf, sz);
                    slot->method = FARC_ZIP_STORE;
                    slot->comp_size = sz;
                }
            }
        }

    publish:
        EnterCriticalSection(&ctx->cs);
        if (slot->error) InterlockedExchange(&ctx->abort_flag, 1);
        slot->done = true;
        WakeConditionVariable(&ctx->cv_ready);
        LeaveCriticalSection(&ctx->cs);
    }

    free(raw_buf);
    if (ld) libdeflate_free_compressor(ld);
    if (zc) ZSTD_freeCCtx(zc);
    return 0;
}

/* Parallel single-file Deflate chunking context */
typedef struct {
    bool done;
    bool error;
    uint32_t crc32;
    size_t raw_len;
    size_t comp_len;
    uint8_t *comp_buf;
    size_t comp_cap;
} chunk_ring_slot;

typedef struct {
    const char *disk_path;
    uint64_t file_size;
    size_t total_chunks;
    int level;
    int ring_size;
    chunk_ring_slot *ring;
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv_ready;
    CONDITION_VARIABLE cv_free;
    size_t next_assign;
    size_t next_write;
    volatile LONG abort_flag;
} big_deflate_ctx;

static DWORD WINAPI big_deflate_worker(LPVOID arg) {
    big_deflate_ctx *ctx = (big_deflate_ctx *)arg;
    struct libdeflate_compressor *ld = libdeflate_alloc_compressor(ctx->level);
    uint8_t *raw = (uint8_t *)malloc(DEFLATE_CHUNK_SIZE);
    wchar_t *wp = farc_utf8_to_wide_path(ctx->disk_path);
    HANDLE hf = wp ? CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL)
                   : INVALID_HANDLE_VALUE;
    free(wp);

    if (!ld || !raw || hf == INVALID_HANDLE_VALUE) {
        InterlockedExchange(&ctx->abort_flag, 1);
        EnterCriticalSection(&ctx->cs);
        WakeConditionVariable(&ctx->cv_ready);
        LeaveCriticalSection(&ctx->cs);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        free(raw);
        if (ld) libdeflate_free_compressor(ld);
        return 0;
    }

    size_t max_out = libdeflate_deflate_compress_bound(ld, DEFLATE_CHUNK_SIZE) + 16;

    for (;;) {
        size_t cidx = 0;
        EnterCriticalSection(&ctx->cs);
        while (!ctx->abort_flag && ctx->next_assign < ctx->total_chunks &&
               (ctx->next_assign - ctx->next_write) >= (size_t)ctx->ring_size) {
            SleepConditionVariableCS(&ctx->cv_free, &ctx->cs, INFINITE);
        }
        if (ctx->abort_flag || ctx->next_assign >= ctx->total_chunks) {
            LeaveCriticalSection(&ctx->cs);
            break;
        }
        cidx = ctx->next_assign++;
        LeaveCriticalSection(&ctx->cs);

        uint64_t off = (uint64_t)cidx * DEFLATE_CHUNK_SIZE;
        size_t to_read = (size_t)FARC_MIN(DEFLATE_CHUNK_SIZE, ctx->file_size - off);

        chunk_ring_slot *slot = &ctx->ring[cidx % (size_t)ctx->ring_size];
        slot->error = false;
        slot->raw_len = to_read;
        slot->comp_len = 0;

        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)off;
        size_t got = 0;
        if (!SetFilePointerEx(hf, li, NULL, FILE_BEGIN) ||
            !farc_read_all(hf, raw, to_read, &got) || got != to_read) {
            slot->error = true;
        }

        if (!slot->error) {
            if (slot->comp_cap < max_out) {
                uint8_t *nb = (uint8_t *)realloc(slot->comp_buf, max_out);
                if (!nb) {
                    slot->error = true;
                } else {
                    slot->comp_buf = nb;
                    slot->comp_cap = max_out;
                }
            }
        }

        if (!slot->error) {
            slot->crc32 = libdeflate_crc32(0, raw, to_read);
            bool is_last = (cidx + 1 == ctx->total_chunks);
            size_t csz = is_last
                ? libdeflate_deflate_compress(ld, raw, to_read, slot->comp_buf, slot->comp_cap)
                : libdeflate_deflate_compress_sync(ld, raw, to_read, slot->comp_buf, slot->comp_cap);
            if (csz == 0) {
                slot->error = true;
            } else {
                slot->comp_len = csz;
            }
        }

        EnterCriticalSection(&ctx->cs);
        if (slot->error) InterlockedExchange(&ctx->abort_flag, 1);
        slot->done = true;
        WakeConditionVariable(&ctx->cv_ready);
        LeaveCriticalSection(&ctx->cs);
    }

    CloseHandle(hf);
    free(raw);
    libdeflate_free_compressor(ld);
    return 0;
}

static uint16_t zip_version_needed(uint16_t method, bool need_zip64) {
    uint16_t v = 20;
    if (need_zip64 && v < 45) v = 45;
    if (method == FARC_ZIP_ZSTD && v < 63) v = 63;
    return v;
}

static int write_lfh(farc_buf_writer *bw, const farc_file_entry *fe,
                     uint16_t method, uint32_t crc32,
                     uint64_t comp_size, uint64_t uncomp_size,
                     bool force_zip64, uint16_t *out_ver) {
    size_t name_len = strlen(fe->arc_path);
    if (name_len > 0xFFFF) return -1;
    bool z64 = force_zip64 || comp_size >= 0xFFFFFFFFULL || uncomp_size >= 0xFFFFFFFFULL;
    uint16_t ver = zip_version_needed(method, z64);
    if (out_ver) *out_ver = ver;

    uint8_t hdr[30];
    farc_wr32(hdr + 0, ZIP_SIG_LFH);
    farc_wr16(hdr + 4, ver);
    farc_wr16(hdr + 6, ZIP_FLAG_UTF8);
    farc_wr16(hdr + 8, method);
    farc_wr16(hdr + 10, (uint16_t)(fe->dos_time & 0xFFFF));
    farc_wr16(hdr + 12, (uint16_t)(fe->dos_time >> 16));
    farc_wr32(hdr + 14, crc32);
    farc_wr32(hdr + 18, z64 ? 0xFFFFFFFFU : (uint32_t)comp_size);
    farc_wr32(hdr + 22, z64 ? 0xFFFFFFFFU : (uint32_t)uncomp_size);
    farc_wr16(hdr + 26, (uint16_t)name_len);
    farc_wr16(hdr + 28, z64 ? 20 : 0);

    if (farc_bw_write(bw, hdr, 30) != 0) return -1;
    if (farc_bw_write(bw, fe->arc_path, name_len) != 0) return -1;
    if (z64) {
        uint8_t ex[20];
        farc_wr16(ex + 0, 0x0001);
        farc_wr16(ex + 2, 16);
        farc_wr64(ex + 4, uncomp_size);
        farc_wr64(ex + 12, comp_size);
        if (farc_bw_write(bw, ex, 20) != 0) return -1;
    }
    return 0;
}

static int patch_lfh(farc_buf_writer *bw, uint64_t lfh_offset,
                     const farc_file_entry *fe, uint16_t method,
                     uint32_t crc32, uint64_t comp_size, uint64_t uncomp_size,
                     bool reserved_zip64) {
    size_t name_len = strlen(fe->arc_path);
    uint16_t ver = zip_version_needed(method, reserved_zip64);

    uint8_t hdr[30];
    farc_wr32(hdr + 0, ZIP_SIG_LFH);
    farc_wr16(hdr + 4, ver);
    farc_wr16(hdr + 6, ZIP_FLAG_UTF8);
    farc_wr16(hdr + 8, method);
    farc_wr16(hdr + 10, (uint16_t)(fe->dos_time & 0xFFFF));
    farc_wr16(hdr + 12, (uint16_t)(fe->dos_time >> 16));
    farc_wr32(hdr + 14, crc32);
    farc_wr32(hdr + 18, reserved_zip64 ? 0xFFFFFFFFU : (uint32_t)comp_size);
    farc_wr32(hdr + 22, reserved_zip64 ? 0xFFFFFFFFU : (uint32_t)uncomp_size);
    farc_wr16(hdr + 26, (uint16_t)name_len);
    farc_wr16(hdr + 28, reserved_zip64 ? 20 : 0);

    if (farc_bw_pwrite(bw, lfh_offset, hdr, 30) != 0) return -1;
    if (reserved_zip64) {
        uint8_t ex[20];
        farc_wr16(ex + 0, 0x0001);
        farc_wr16(ex + 2, 16);
        farc_wr64(ex + 4, uncomp_size);
        farc_wr64(ex + 12, comp_size);
        if (farc_bw_pwrite(bw, lfh_offset + 30 + name_len, ex, 20) != 0) return -1;
    }
    return 0;
}

static int write_large_file_entry(farc_buf_writer *bw, const farc_file_entry *fe,
                                  int method, int level, int threads,
                                  zip_cd_record *rec) {
    wchar_t *wp = farc_utf8_to_wide_path(fe->disk_path);
    if (!wp) return -1;
    HANDLE hf = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(wp);
    if (hf == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "farc: cannot open '%s' (err=%lu)\n",
                fe->disk_path, (unsigned long)GetLastError());
        return -1;
    }

    LARGE_INTEGER fsz_li;
    if (!GetFileSizeEx(hf, &fsz_li)) { CloseHandle(hf); return -1; }
    uint64_t fsz = (uint64_t)fsz_li.QuadPart;

    uint16_t actual_method = (level == 0) ? FARC_ZIP_STORE : (uint16_t)method;
    bool reserve_z64 = (fsz >= 0xFF000000ULL);
    uint64_t lfh_off = bw->file_pos;
    uint16_t ver = 20;

    /* Write placeholder LFH */
    if (write_lfh(bw, fe, actual_method, 0, 0, fsz, reserve_z64, &ver) != 0) {
        CloseHandle(hf);
        return -1;
    }

    uint64_t payload_start = bw->file_pos;
    uint32_t total_crc = 0;
    int rc = 0;

    if (actual_method == FARC_ZIP_STORE) {
        size_t bsz = 4U * 1024U * 1024U;
        uint8_t *buf = (uint8_t *)malloc(bsz);
        if (!buf) { CloseHandle(hf); return -1; }
        uint64_t rem = fsz;
        while (rem > 0) {
            size_t want = (size_t)FARC_MIN(rem, bsz);
            size_t got = 0;
            if (!farc_read_all(hf, buf, want, &got) || got == 0) { rc = -1; break; }
            total_crc = libdeflate_crc32(total_crc, buf, got);
            if (farc_bw_write(bw, buf, got) != 0) { rc = -1; break; }
            rem -= got;
        }
        free(buf);
    } else if (actual_method == FARC_ZIP_ZSTD) {
        ZSTD_CCtx *zc = ZSTD_createCCtx();
        size_t in_cap = 4U * 1024U * 1024U;
        size_t out_cap = ZSTD_CStreamOutSize() * 8;
        uint8_t *in_buf = (uint8_t *)malloc(in_cap);
        uint8_t *out_buf = (uint8_t *)malloc(out_cap);
        if (!zc || !in_buf || !out_buf) {
            rc = -1;
        } else {
            ZSTD_CCtx_setParameter(zc, ZSTD_c_compressionLevel, level);
            ZSTD_CCtx_setParameter(zc, ZSTD_c_nbWorkers, threads > 1 ? threads : 0);
            ZSTD_CCtx_setPledgedSrcSize(zc, fsz);
            uint64_t rem = fsz;
            while (rem > 0 && rc == 0) {
                size_t want = (size_t)FARC_MIN(rem, in_cap);
                size_t got = 0;
                if (!farc_read_all(hf, in_buf, want, &got) || got == 0) { rc = -1; break; }
                total_crc = libdeflate_crc32(total_crc, in_buf, got);
                rem -= got;

                ZSTD_inBuffer zin = { in_buf, got, 0 };
                ZSTD_EndDirective mode = (rem == 0) ? ZSTD_e_end : ZSTD_e_continue;
                for (;;) {
                    ZSTD_outBuffer zout = { out_buf, out_cap, 0 };
                    size_t zrc = ZSTD_compressStream2(zc, &zout, &zin, mode);
                    if (ZSTD_isError(zrc)) { rc = -1; break; }
                    if (zout.pos > 0 && farc_bw_write(bw, out_buf, zout.pos) != 0) { rc = -1; break; }
                    if (mode == ZSTD_e_end ? (zrc == 0) : (zin.pos == zin.size)) break;
                }
            }
        }
        free(in_buf);
        free(out_buf);
        if (zc) ZSTD_freeCCtx(zc);
    } else {
        /* Parallel single-file Deflate using libdeflate_deflate_compress_sync! */
        size_t total_chunks = (size_t)((fsz + DEFLATE_CHUNK_SIZE - 1) / DEFLATE_CHUNK_SIZE);
        int nthreads = (int)FARC_MIN((size_t)threads, total_chunks);
        if (nthreads < 1) nthreads = 1;
        int ring_size = nthreads * 4;
        if (ring_size < 4) ring_size = 4;

        big_deflate_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.disk_path = fe->disk_path;
        ctx.file_size = fsz;
        ctx.total_chunks = total_chunks;
        ctx.level = level;
        ctx.ring_size = ring_size;
        ctx.ring = (chunk_ring_slot *)calloc((size_t)ring_size, sizeof(chunk_ring_slot));
        InitializeCriticalSection(&ctx.cs);
        InitializeConditionVariable(&ctx.cv_ready);
        InitializeConditionVariable(&ctx.cv_free);

        HANDLE *workers = (HANDLE *)malloc((size_t)nthreads * sizeof(HANDLE));
        if (!ctx.ring || !workers) {
            rc = -1;
        } else {
            for (int i = 0; i < nthreads; i++) {
                workers[i] = CreateThread(NULL, 0, big_deflate_worker, &ctx, 0, NULL);
            }

            while (ctx.next_write < total_chunks) {
                size_t widx = ctx.next_write;
                chunk_ring_slot *slot = &ctx.ring[widx % (size_t)ring_size];

                EnterCriticalSection(&ctx.cs);
                while (!slot->done && !ctx.abort_flag) {
                    SleepConditionVariableCS(&ctx.cv_ready, &ctx.cs, INFINITE);
                }
                bool aborted = (ctx.abort_flag != 0) || slot->error;
                LeaveCriticalSection(&ctx.cs);

                if (aborted) {
                    rc = -1;
                    InterlockedExchange(&ctx.abort_flag, 1);
                    EnterCriticalSection(&ctx.cs);
                    WakeAllConditionVariable(&ctx.cv_free);
                    LeaveCriticalSection(&ctx.cs);
                    break;
                }

                if (farc_bw_write(bw, slot->comp_buf, slot->comp_len) != 0) {
                    rc = -1;
                    InterlockedExchange(&ctx.abort_flag, 1);
                    EnterCriticalSection(&ctx.cs);
                    WakeAllConditionVariable(&ctx.cv_free);
                    LeaveCriticalSection(&ctx.cs);
                    break;
                }

                if (widx == 0) {
                    total_crc = slot->crc32;
                } else {
                    total_crc = farc_crc32_combine(total_crc, slot->crc32, slot->raw_len);
                }

                EnterCriticalSection(&ctx.cs);
                slot->done = false;
                ctx.next_write++;
                WakeAllConditionVariable(&ctx.cv_free);
                LeaveCriticalSection(&ctx.cs);
            }

            WaitForMultipleObjects((DWORD)nthreads, workers, TRUE, INFINITE);
            for (int i = 0; i < nthreads; i++) CloseHandle(workers[i]);
        }

        if (ctx.ring) {
            for (int i = 0; i < ring_size; i++) free(ctx.ring[i].comp_buf);
            free(ctx.ring);
        }
        free(workers);
        DeleteCriticalSection(&ctx.cs);
    }

    CloseHandle(hf);
    if (rc != 0) return -1;

    uint64_t comp_size = bw->file_pos - payload_start;
    if (patch_lfh(bw, lfh_off, fe, actual_method, total_crc, comp_size, fsz, reserve_z64) != 0) {
        return -1;
    }

    rec->src = fe;
    rec->lfh_offset = lfh_off;
    rec->comp_size = comp_size;
    rec->uncomp_size = fsz;
    rec->crc32 = total_crc;
    rec->method = actual_method;
    rec->version_needed = ver;
    return 0;
}

int farc_zip_create(const char *archive_path, const farc_file_list *files, const farc_opts *opts) {
    int threads = opts->threads > 0 ? opts->threads : farc_get_cpu_count();
    int method = opts->zip_method;
    int level = opts->level;
    if (level < 0) {
        level = (method == FARC_ZIP_ZSTD) ? 3 : 6;
    }
    if (method == FARC_ZIP_STORE) level = 0;
    if (method == FARC_ZIP_DEFLATE && level > 12) level = 12;
    if (method == FARC_ZIP_ZSTD && level > 19) level = 19;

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

    farc_buf_writer bw;
    if (farc_bw_init(&bw, hout, WRITER_BUF_SIZE) != 0) {
        CloseHandle(hout);
        return -1;
    }

    zip_cd_record *records = (zip_cd_record *)calloc(files->count ? files->count : 1, sizeof(zip_cd_record));
    const farc_file_entry **small_files = (const farc_file_entry **)malloc((files->count ? files->count : 1) * sizeof(*small_files));
    const farc_file_entry **large_files = (const farc_file_entry **)malloc((files->count ? files->count : 1) * sizeof(*large_files));
    if (!records || !small_files || !large_files) {
        free(records); free(small_files); free(large_files);
        farc_bw_free(&bw); CloseHandle(hout);
        return -1;
    }

    size_t n_small = 0, n_large = 0, rec_count = 0;
    for (size_t i = 0; i < files->count; i++) {
        const farc_file_entry *fe = &files->items[i];
        if (!fe->is_dir && fe->size > LARGE_FILE_THRESHOLD) {
            large_files[n_large++] = fe;
        } else {
            small_files[n_small++] = fe;
        }
    }

    int rc = 0;

    /* Phase 1: Parallel compression across small/medium files & directories */
    if (n_small > 0) {
        int nthreads = (int)FARC_MIN((size_t)threads, n_small);
        if (nthreads < 1) nthreads = 1;
        int ring_size = nthreads * 8;
        if (ring_size < 16) ring_size = 16;
        if ((size_t)ring_size > n_small) ring_size = (int)n_small;

        small_pool_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.files = small_files;
        ctx.count = n_small;
        ctx.level = level;
        ctx.method = method;
        ctx.ring_size = ring_size;
        ctx.ring = (small_ring_slot *)calloc((size_t)ring_size, sizeof(small_ring_slot));
        InitializeCriticalSection(&ctx.cs);
        InitializeConditionVariable(&ctx.cv_ready);
        InitializeConditionVariable(&ctx.cv_free);

        HANDLE *workers = (HANDLE *)malloc((size_t)nthreads * sizeof(HANDLE));
        if (!ctx.ring || !workers) {
            rc = -1;
        } else {
            for (int i = 0; i < nthreads; i++) {
                workers[i] = CreateThread(NULL, 0, small_compress_worker, &ctx, 0, NULL);
            }

            while (ctx.next_write < n_small) {
                size_t widx = ctx.next_write;
                small_ring_slot *slot = &ctx.ring[widx % (size_t)ring_size];

                EnterCriticalSection(&ctx.cs);
                while (!slot->done && !ctx.abort_flag) {
                    SleepConditionVariableCS(&ctx.cv_ready, &ctx.cs, INFINITE);
                }
                bool aborted = (ctx.abort_flag != 0) || slot->error;
                LeaveCriticalSection(&ctx.cs);

                if (aborted) {
                    rc = -1;
                    InterlockedExchange(&ctx.abort_flag, 1);
                    EnterCriticalSection(&ctx.cs);
                    WakeAllConditionVariable(&ctx.cv_free);
                    LeaveCriticalSection(&ctx.cs);
                    break;
                }

                const farc_file_entry *fe = small_files[widx];
                uint64_t lfh_off = bw.file_pos;
                uint16_t ver = 20;
                if (write_lfh(&bw, fe, slot->method, slot->crc32,
                              slot->comp_size, slot->uncomp_size, false, &ver) != 0 ||
                    (slot->comp_size > 0 && farc_bw_write(&bw, slot->data, (size_t)slot->comp_size) != 0)) {
                    rc = -1;
                    InterlockedExchange(&ctx.abort_flag, 1);
                    EnterCriticalSection(&ctx.cs);
                    WakeAllConditionVariable(&ctx.cv_free);
                    LeaveCriticalSection(&ctx.cs);
                    break;
                }

                zip_cd_record *r = &records[rec_count++];
                r->src = fe;
                r->lfh_offset = lfh_off;
                r->comp_size = slot->comp_size;
                r->uncomp_size = slot->uncomp_size;
                r->crc32 = slot->crc32;
                r->method = slot->method;
                r->version_needed = ver;

                EnterCriticalSection(&ctx.cs);
                slot->done = false;
                ctx.next_write++;
                WakeAllConditionVariable(&ctx.cv_free);
                LeaveCriticalSection(&ctx.cs);
            }

            WaitForMultipleObjects((DWORD)nthreads, workers, TRUE, INFINITE);
            for (int i = 0; i < nthreads; i++) CloseHandle(workers[i]);
        }

        if (ctx.ring) {
            for (int i = 0; i < ring_size; i++) free(ctx.ring[i].data);
            free(ctx.ring);
        }
        free(workers);
        DeleteCriticalSection(&ctx.cs);
    }

    /* Phase 2: Parallel single-file compression for large files (>4 MB) */
    for (size_t i = 0; i < n_large && rc == 0; i++) {
        if (write_large_file_entry(&bw, large_files[i], method, level, threads,
                                   &records[rec_count]) != 0) {
            rc = -1;
            break;
        }
        rec_count++;
    }

    /* Phase 3: Write Central Directory + ZIP64 EOCD (if needed) + EOCD */
    if (rc == 0) {
        uint64_t cd_offset = bw.file_pos;
        for (size_t i = 0; i < rec_count; i++) {
            const zip_cd_record *r = &records[i];
            const farc_file_entry *fe = r->src;
            size_t name_len = strlen(fe->arc_path);

            bool z64_uncomp = (r->uncomp_size >= 0xFFFFFFFFULL);
            bool z64_comp   = (r->comp_size >= 0xFFFFFFFFULL);
            bool z64_off    = (r->lfh_offset >= 0xFFFFFFFFULL);
            uint8_t z64_extra[32];
            uint16_t z64_extra_len = 0;
            if (z64_uncomp || z64_comp || z64_off) {
                uint16_t dlen = 0;
                if (z64_uncomp) { farc_wr64(z64_extra + 4 + dlen, r->uncomp_size); dlen += 8; }
                if (z64_comp)   { farc_wr64(z64_extra + 4 + dlen, r->comp_size);   dlen += 8; }
                if (z64_off)    { farc_wr64(z64_extra + 4 + dlen, r->lfh_offset);  dlen += 8; }
                farc_wr16(z64_extra + 0, 0x0001);
                farc_wr16(z64_extra + 2, dlen);
                z64_extra_len = (uint16_t)(4 + dlen);
            }

            uint16_t ver_need = r->version_needed;
            if (z64_extra_len > 0 && ver_need < 45) ver_need = 45;

            uint32_t ext_attr = fe->is_dir ? FILE_ATTRIBUTE_DIRECTORY : (fe->win_attrs & 0x3FU);
            uint8_t cd[46];
            farc_wr32(cd + 0, ZIP_SIG_CDH);
            farc_wr16(cd + 4, (uint16_t)((0U << 8) | ver_need)); /* DOS/Windows */
            farc_wr16(cd + 6, ver_need);
            farc_wr16(cd + 8, ZIP_FLAG_UTF8);
            farc_wr16(cd + 10, r->method);
            farc_wr16(cd + 12, (uint16_t)(fe->dos_time & 0xFFFF));
            farc_wr16(cd + 14, (uint16_t)(fe->dos_time >> 16));
            farc_wr32(cd + 16, r->crc32);
            farc_wr32(cd + 20, z64_comp ? 0xFFFFFFFFU : (uint32_t)r->comp_size);
            farc_wr32(cd + 24, z64_uncomp ? 0xFFFFFFFFU : (uint32_t)r->uncomp_size);
            farc_wr16(cd + 28, (uint16_t)name_len);
            farc_wr16(cd + 30, z64_extra_len);
            farc_wr16(cd + 32, 0); /* comment len */
            farc_wr16(cd + 34, 0); /* disk start */
            farc_wr16(cd + 36, 0); /* internal attrs */
            farc_wr32(cd + 38, ext_attr);
            farc_wr32(cd + 42, z64_off ? 0xFFFFFFFFU : (uint32_t)r->lfh_offset);

            if (farc_bw_write(&bw, cd, 46) != 0 ||
                farc_bw_write(&bw, fe->arc_path, name_len) != 0 ||
                (z64_extra_len > 0 && farc_bw_write(&bw, z64_extra, z64_extra_len) != 0)) {
                rc = -1;
                break;
            }
        }

        if (rc == 0) {
            uint64_t cd_size = bw.file_pos - cd_offset;
            bool need_z64_eocd = (rec_count >= 0xFFFFULL ||
                                  cd_size >= 0xFFFFFFFFULL ||
                                  cd_offset >= 0xFFFFFFFFULL);
            if (need_z64_eocd) {
                uint64_t z64_eocd_off = bw.file_pos;
                uint8_t z64[56];
                farc_wr32(z64 + 0, ZIP_SIG_ZIP64_EOCD);
                farc_wr64(z64 + 4, 44);
                farc_wr16(z64 + 12, 45);
                farc_wr16(z64 + 14, 45);
                farc_wr32(z64 + 16, 0);
                farc_wr32(z64 + 20, 0);
                farc_wr64(z64 + 24, rec_count);
                farc_wr64(z64 + 32, rec_count);
                farc_wr64(z64 + 40, cd_size);
                farc_wr64(z64 + 48, cd_offset);

                uint8_t loc[20];
                farc_wr32(loc + 0, ZIP_SIG_ZIP64_LOC);
                farc_wr32(loc + 4, 0);
                farc_wr64(loc + 8, z64_eocd_off);
                farc_wr32(loc + 16, 1);

                if (farc_bw_write(&bw, z64, 56) != 0 || farc_bw_write(&bw, loc, 20) != 0) {
                    rc = -1;
                }
            }

            if (rc == 0) {
                uint8_t eocd[22];
                farc_wr32(eocd + 0, ZIP_SIG_EOCD);
                farc_wr16(eocd + 4, 0);
                farc_wr16(eocd + 6, 0);
                farc_wr16(eocd + 8, rec_count >= 0xFFFFULL ? 0xFFFF : (uint16_t)rec_count);
                farc_wr16(eocd + 10, rec_count >= 0xFFFFULL ? 0xFFFF : (uint16_t)rec_count);
                farc_wr32(eocd + 12, cd_size >= 0xFFFFFFFFULL ? 0xFFFFFFFFU : (uint32_t)cd_size);
                farc_wr32(eocd + 16, cd_offset >= 0xFFFFFFFFULL ? 0xFFFFFFFFU : (uint32_t)cd_offset);
                farc_wr16(eocd + 20, 0);
                if (farc_bw_write(&bw, eocd, 22) != 0) rc = -1;
            }
        }
    }

    if (rc == 0 && farc_bw_flush(&bw) != 0) rc = -1;
    farc_bw_free(&bw);
    CloseHandle(hout);
    free(records);
    free(small_files);
    free(large_files);
    return rc;
}

/* =========================================================================
 * ZIP PARSING, LISTING, TESTING & PARALLEL EXTRACTION
 * ========================================================================= */

typedef struct {
    char *name_utf8;
    char *out_path;
    uint64_t lfh_offset;
    uint64_t comp_size;
    uint64_t uncomp_size;
    uint32_t crc32;
    uint32_t dos_time;
    uint16_t method;
    uint16_t flags;
    bool is_dir;
} zip_parsed_entry;

typedef struct {
    HANDLE file_h;
    HANDLE map_h;
    const uint8_t *base;
    uint64_t size;
    zip_parsed_entry *entries;
    size_t count;
} zip_reader;

static void zip_reader_close(zip_reader *zr) {
    if (zr->entries) {
        for (size_t i = 0; i < zr->count; i++) {
            free(zr->entries[i].name_utf8);
            free(zr->entries[i].out_path);
        }
        free(zr->entries);
    }
    if (zr->base) UnmapViewOfFile(zr->base);
    if (zr->map_h) CloseHandle(zr->map_h);
    if (zr->file_h && zr->file_h != INVALID_HANDLE_VALUE) CloseHandle(zr->file_h);
    memset(zr, 0, sizeof(*zr));
}

static int zip_reader_open(zip_reader *zr, const char *archive_path) {
    memset(zr, 0, sizeof(*zr));
    zr->file_h = INVALID_HANDLE_VALUE;

    wchar_t *wpath = farc_utf8_to_wide_path(archive_path);
    if (!wpath) return -1;
    zr->file_h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(wpath);
    if (zr->file_h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "farc: cannot open '%s' (err=%lu)\n",
                archive_path, (unsigned long)GetLastError());
        return -1;
    }

    LARGE_INTEGER fsz;
    if (!GetFileSizeEx(zr->file_h, &fsz) || fsz.QuadPart < 22) {
        fprintf(stderr, "farc: '%s' is not a valid ZIP archive\n", archive_path);
        zip_reader_close(zr);
        return -1;
    }
    zr->size = (uint64_t)fsz.QuadPart;

    zr->map_h = CreateFileMappingW(zr->file_h, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!zr->map_h) {
        zip_reader_close(zr);
        return -1;
    }
    zr->base = (const uint8_t *)MapViewOfFile(zr->map_h, FILE_MAP_READ, 0, 0, 0);
    if (!zr->base) {
        zip_reader_close(zr);
        return -1;
    }

    /* Locate EOCD signature scanning backwards */
    uint64_t max_scan = FARC_MIN(zr->size, 65557ULL);
    int64_t eocd_pos = -1;
    for (int64_t pos = (int64_t)(zr->size - 22); pos >= (int64_t)(zr->size - max_scan); pos--) {
        if (farc_rd32(zr->base + pos) == ZIP_SIG_EOCD) {
            uint16_t clen = farc_rd16(zr->base + pos + 20);
            if ((uint64_t)pos + 22 + clen == zr->size) {
                eocd_pos = pos;
                break;
            }
        }
    }
    if (eocd_pos < 0) {
        fprintf(stderr, "farc: ZIP EOCD not found in '%s'\n", archive_path);
        zip_reader_close(zr);
        return -1;
    }

    const uint8_t *eocd = zr->base + eocd_pos;
    uint64_t total_entries = farc_rd16(eocd + 10);
    uint64_t cd_size       = farc_rd32(eocd + 12);
    uint64_t cd_offset     = farc_rd32(eocd + 16);

    /* Check ZIP64 EOCD Locator immediately before EOCD */
    if (eocd_pos >= 20 && farc_rd32(zr->base + eocd_pos - 20) == ZIP_SIG_ZIP64_LOC) {
        uint64_t z64_off = farc_rd64(zr->base + eocd_pos - 20 + 8);
        /* Overflow-safe bounds check: the whole 56-byte ZIP64 EOCD must lie
         * inside the mapped file (z64_off + 56 could wrap on crafted input) */
        if (z64_off <= zr->size && zr->size - z64_off >= 56 &&
            farc_rd32(zr->base + z64_off) == ZIP_SIG_ZIP64_EOCD) {
            const uint8_t *z64 = zr->base + z64_off;
            total_entries = farc_rd64(z64 + 32);
            cd_size       = farc_rd64(z64 + 40);
            cd_offset     = farc_rd64(z64 + 48);
        }
    }

    if (cd_offset > zr->size || cd_size > zr->size - cd_offset) {
        fprintf(stderr, "farc: corrupt ZIP central directory\n");
        zip_reader_close(zr);
        return -1;
    }

    /* Every central-directory header occupies at least 46 bytes, so a claimed
     * entry count above cd_size/46 is impossible. Clamping keeps the table
     * allocation bounded for attacker-controlled ZIP64 counts (a crafted
     * 98-byte archive previously forced a multi-GB calloc). */
    if (total_entries > cd_size / 46) total_entries = cd_size / 46;

    zr->entries = (zip_parsed_entry *)calloc((size_t)(total_entries ? total_entries : 1),
                                             sizeof(zip_parsed_entry));
    if (!zr->entries) { zip_reader_close(zr); return -1; }

    uint64_t pos = cd_offset;
    uint64_t cd_end = cd_offset + cd_size;
    size_t idx = 0;

    while (pos + 46 <= cd_end && idx < (size_t)total_entries) {
        const uint8_t *p = zr->base + pos;
        if (farc_rd32(p) != ZIP_SIG_CDH) {
            fprintf(stderr, "farc: invalid CDH signature at offset %llu\n", (unsigned long long)pos);
            zr->count = idx; /* already-parsed entry names must be freed */
            zip_reader_close(zr);
            return -1;
        }
        uint16_t flags       = farc_rd16(p + 8);
        uint16_t method      = farc_rd16(p + 10);
        uint16_t dtime       = farc_rd16(p + 12);
        uint16_t ddate       = farc_rd16(p + 14);
        uint32_t crc32       = farc_rd32(p + 16);
        uint64_t comp_size   = farc_rd32(p + 20);
        uint64_t uncomp_size = farc_rd32(p + 24);
        uint16_t name_len    = farc_rd16(p + 28);
        uint16_t extra_len   = farc_rd16(p + 30);
        uint16_t comm_len    = farc_rd16(p + 32);
        uint32_t ext_attr    = farc_rd32(p + 38);
        uint64_t lfh_offset  = farc_rd32(p + 42);

        if (pos + 46 + name_len + extra_len + comm_len > cd_end) {
            fprintf(stderr, "farc: truncated CDH entry\n");
            zr->count = idx; /* already-parsed entry names must be freed */
            zip_reader_close(zr);
            return -1;
        }

        const char *raw_name = (const char *)(p + 46);
        const uint8_t *extra = p + 46 + name_len;

        /* Parse ZIP64 extra field if needed */
        if (comp_size == 0xFFFFFFFFULL || uncomp_size == 0xFFFFFFFFULL || lfh_offset == 0xFFFFFFFFULL) {
            size_t ep = 0;
            while (ep + 4 <= extra_len) {
                uint16_t eid = farc_rd16(extra + ep);
                uint16_t esz = farc_rd16(extra + ep + 2);
                ep += 4;
                if (ep + esz > extra_len) break;
                if (eid == 0x0001) {
                    size_t zp = 0;
                    if (uncomp_size == 0xFFFFFFFFULL && zp + 8 <= esz) {
                        uncomp_size = farc_rd64(extra + ep + zp); zp += 8;
                    }
                    if (comp_size == 0xFFFFFFFFULL && zp + 8 <= esz) {
                        comp_size = farc_rd64(extra + ep + zp); zp += 8;
                    }
                    if (lfh_offset == 0xFFFFFFFFULL && zp + 8 <= esz) {
                        lfh_offset = farc_rd64(extra + ep + zp); zp += 8;
                    }
                    break;
                }
                ep += esz;
            }
        }

        zip_parsed_entry *e = &zr->entries[idx++];
        if (flags & ZIP_FLAG_UTF8) {
            e->name_utf8 = farc_strndup(raw_name, name_len);
        } else {
            e->name_utf8 = farc_oem_to_utf8(raw_name, name_len);
        }
        e->lfh_offset  = lfh_offset;
        e->comp_size   = comp_size;
        e->uncomp_size = uncomp_size;
        e->crc32       = crc32;
        e->dos_time    = ((uint32_t)ddate << 16) | dtime;
        e->method      = method;
        e->flags       = flags;
        e->is_dir      = (name_len > 0 && (raw_name[name_len - 1] == '/' || raw_name[name_len - 1] == '\\')) ||
                         ((ext_attr & FILE_ATTRIBUTE_DIRECTORY) != 0 && uncomp_size == 0);

        pos += 46 + name_len + extra_len + comm_len;
    }

    zr->count = idx;
    return 0;
}

static const char *zip_method_name(uint16_t m) {
    switch (m) {
        case 0:  return "Store";
        case 8:  return "Deflate";
        case 93: return "Zstd";
        default: return "Other";
    }
}

int farc_zip_list(const char *archive_path, const farc_opts *opts) {
    zip_reader zr;
    if (zip_reader_open(&zr, archive_path) != 0) return -1;

    uint64_t total_raw = 0, total_comp = 0;
    size_t limit = (opts && opts->max_matches > 0 && opts->max_matches < zr.count)
        ? opts->max_matches : zr.count;

    for (size_t i = 0; i < zr.count; i++) {
        total_raw += zr.entries[i].uncomp_size;
        total_comp += zr.entries[i].comp_size;
    }

    if (opts && opts->json_mode) {
        fputs("{\"ok\":true,\"format\":\"zip\",\"archive\":", stdout);
        farc_json_print_str(stdout, archive_path);
        fprintf(stdout, ",\"total_entries\":%zu,\"shown_entries\":%zu,\"truncated\":%s,"
                        "\"total_raw_bytes\":%llu,\"total_packed_bytes\":%llu,\"entries\":[",
                zr.count, limit, (limit < zr.count) ? "true" : "false",
                (unsigned long long)total_raw, (unsigned long long)total_comp);
        for (size_t i = 0; i < limit; i++) {
            const zip_parsed_entry *e = &zr.entries[i];
            if (i > 0) fputc(',', stdout);
            fputs("{\"name\":", stdout);
            farc_json_print_str(stdout, e->name_utf8 ? e->name_utf8 : "");
            fprintf(stdout, ",\"is_dir\":%s,\"size\":%llu,\"packed\":%llu,\"method\":\"%s\"}",
                    e->is_dir ? "true" : "false",
                    (unsigned long long)e->uncomp_size,
                    (unsigned long long)e->comp_size,
                    zip_method_name(e->method));
        }
        fputs("]}\n", stdout);
    } else {
        printf("%-8s %12s %12s  %s\n", "Method", "Size", "Packed", "Name");
        printf("-------- ------------ ------------  ------------------------------\n");
        for (size_t i = 0; i < limit; i++) {
            const zip_parsed_entry *e = &zr.entries[i];
            printf("%-8s %12llu %12llu  %s\n",
                   zip_method_name(e->method),
                   (unsigned long long)e->uncomp_size,
                   (unsigned long long)e->comp_size,
                   e->name_utf8 ? e->name_utf8 : "");
        }
        if (limit < zr.count) {
            printf("... (%zu more entries omitted; use --max 0 to show all)\n", zr.count - limit);
        }
        printf("-------- ------------ ------------  ------------------------------\n");
        printf("Total: %zu entries, %llu bytes -> %llu bytes (%.1f%%)\n",
               zr.count,
               (unsigned long long)total_raw,
               (unsigned long long)total_comp,
               total_raw ? (100.0 * (double)total_comp / (double)total_raw) : 100.0);
    }

    zip_reader_close(&zr);
    return 0;
}

#define ZIP_INMEM_MAX_BYTES  (512ULL * 1024ULL * 1024ULL)

/* Decompress a single ZIP entry into memory (returns buffer; *owned_valloc tells how to free) */
static int zip_decompress_to_mem(const zip_reader *zr, const zip_parsed_entry *e,
                                 struct libdeflate_decompressor *ld, ZSTD_DCtx *zd,
                                 uint8_t *scratch, size_t scratch_cap,
                                 const uint8_t **out_ptr, bool *out_valloc) {
    *out_ptr = NULL;
    *out_valloc = false;
    if (e->lfh_offset > zr->size || zr->size - e->lfh_offset < 30) return -1;
    const uint8_t *lfh = zr->base + e->lfh_offset;
    if (farc_rd32(lfh) != ZIP_SIG_LFH) return -1;
    uint16_t lfh_nlen = farc_rd16(lfh + 26);
    uint16_t lfh_elen = farc_rd16(lfh + 28);
    uint64_t hdr_total = 30ULL + (uint64_t)lfh_nlen + (uint64_t)lfh_elen;
    if (hdr_total > zr->size - e->lfh_offset) return -1;
    uint64_t data_off = e->lfh_offset + hdr_total;
    if (e->comp_size > zr->size - data_off) return -1;
    if (e->flags & 0x0001U) return -1;
    /* Zip-bomb OOM guard for in-memory inspection (cat / grep) */
    if (e->uncomp_size > ZIP_INMEM_MAX_BYTES) return -1;

    const uint8_t *src = zr->base + data_off;
    if (e->uncomp_size == 0) {
        *out_ptr = src;
        return 0;
    }
    if (e->method == FARC_ZIP_STORE) {
        if (e->comp_size != e->uncomp_size) return -1;
        if (libdeflate_crc32(0, src, (size_t)e->uncomp_size) != e->crc32) return -1;
        *out_ptr = src;
        return 0;
    }
    if (e->method != FARC_ZIP_DEFLATE && e->method != FARC_ZIP_ZSTD) return -1;

    uint8_t *dst = NULL;
    if (scratch && e->uncomp_size <= scratch_cap) {
        dst = scratch;
    } else {
        dst = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)e->uncomp_size,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!dst) return -1;
        *out_valloc = true;
    }

    int rc = 0;
    if (e->method == FARC_ZIP_DEFLATE) {
        size_t actual_out = 0;
        enum libdeflate_result res = libdeflate_deflate_decompress(
            ld, src, (size_t)e->comp_size, dst, (size_t)e->uncomp_size, &actual_out);
        if (res != LIBDEFLATE_SUCCESS || actual_out != (size_t)e->uncomp_size) rc = -1;
    } else {
        size_t zrc = ZSTD_decompressDCtx(zd, dst, (size_t)e->uncomp_size,
                                         src, (size_t)e->comp_size);
        if (ZSTD_isError(zrc) || zrc != (size_t)e->uncomp_size) rc = -1;
    }
    if (rc == 0 && libdeflate_crc32(0, dst, (size_t)e->uncomp_size) != e->crc32) rc = -1;
    if (rc != 0) {
        if (*out_valloc) { VirtualFree(dst, 0, MEM_RELEASE); *out_valloc = false; }
        return -1;
    }
    *out_ptr = dst;
    return 0;
}

int farc_zip_cat(const char *archive_path, const char *entry_path, const farc_opts *opts) {
    zip_reader zr;
    if (zip_reader_open(&zr, archive_path) != 0) return -1;

    const zip_parsed_entry *found = NULL;
    for (size_t i = 0; i < zr.count; i++) {
        if (!zr.entries[i].is_dir && farc_arc_path_match(zr.entries[i].name_utf8, entry_path)) {
            found = &zr.entries[i];
            break;
        }
    }
    if (!found) {
        if (opts && opts->json_mode) {
            fputs("{\"ok\":false,\"error\":\"entry not found\",\"file\":", stdout);
            farc_json_print_str(stdout, entry_path);
            fputs("}\n", stdout);
        } else {
            fprintf(stderr, "farc: entry '%s' not found in '%s'\n", entry_path, archive_path);
        }
        zip_reader_close(&zr);
        return -1;
    }

    struct libdeflate_decompressor *ld = libdeflate_alloc_decompressor();
    ZSTD_DCtx *zd = ZSTD_createDCtx();
    const uint8_t *data = NULL;
    bool valloc = false;
    int rc = zip_decompress_to_mem(&zr, found, ld, zd, NULL, 0, &data, &valloc);
    if (rc == 0) {
        farc_emit_cat_output(found->name_utf8, data, (size_t)found->uncomp_size, opts);
    } else if (!opts || !opts->json_mode) {
        fprintf(stderr, "farc: failed to decompress '%s'\n", found->name_utf8);
    }
    if (valloc) VirtualFree((void *)data, 0, MEM_RELEASE);
    if (ld) libdeflate_free_decompressor(ld);
    if (zd) ZSTD_freeDCtx(zd);
    zip_reader_close(&zr);
    return rc;
}

typedef struct {
    const zip_reader *zr;
    const size_t *file_indices;
    size_t n_files;
    const uint8_t *needle;
    size_t needle_len;
    bool ignore_case;
    bool json_mode;
    size_t max_matches;
    volatile LONG64 next_idx;
    volatile LONG64 files_scanned;
    volatile LONG64 match_count;
    volatile LONG truncated;
    CRITICAL_SECTION out_cs;
} zip_grep_ctx;

static DWORD WINAPI zip_grep_worker(LPVOID arg) {
    zip_grep_ctx *ctx = (zip_grep_ctx *)arg;
    struct libdeflate_decompressor *ld = libdeflate_alloc_decompressor();
    ZSTD_DCtx *zd = ZSTD_createDCtx();
    uint8_t *scratch = (uint8_t *)malloc(SCRATCH_BUF_SIZE);
    if (!ld || !zd || !scratch) {
        free(scratch);
        if (ld) libdeflate_free_decompressor(ld);
        if (zd) ZSTD_freeDCtx(zd);
        return 0;
    }

    for (;;) {
        if (ctx->truncated) break;
        LONG64 pos = InterlockedIncrement64(&ctx->next_idx) - 1;
        if (pos >= (LONG64)ctx->n_files) break;

        const zip_parsed_entry *e = &ctx->zr->entries[ctx->file_indices[pos]];
        if (e->uncomp_size == 0) continue;

        const uint8_t *buf = NULL;
        bool valloc = false;
        if (zip_decompress_to_mem(ctx->zr, e, ld, zd, scratch, SCRATCH_BUF_SIZE,
                                  &buf, &valloc) != 0) {
            continue;
        }
        InterlockedIncrement64(&ctx->files_scanned);

        if (!farc_is_binary_buf(buf, (size_t)e->uncomp_size)) {
            size_t len = (size_t)e->uncomp_size;
            /* Fast whole-buffer pre-check: skip line scanning if pattern absent! */
            if (farc_memmem_ci(buf, len, ctx->needle, ctx->needle_len, ctx->ignore_case)) {
                uint64_t line_no = 1;
                size_t cur = 0;
                while (cur < len && !ctx->truncated) {
                    const uint8_t *nl = (const uint8_t *)memchr(buf + cur, '\n', len - cur);
                    size_t line_end = nl ? (size_t)(nl - buf) : len;
                    size_t text_len = line_end - cur;
                    if (text_len > 0 && buf[cur + text_len - 1] == '\r') text_len--;

                    if (farc_memmem_ci(buf + cur, text_len, ctx->needle, ctx->needle_len,
                                       ctx->ignore_case)) {
                        EnterCriticalSection(&ctx->out_cs);
                        if (ctx->max_matches > 0 && (size_t)ctx->match_count >= ctx->max_matches) {
                            ctx->truncated = 1;
                        } else {
                            LONG64 prev = ctx->match_count++;
                            size_t cap_len = FARC_MIN(text_len, (size_t)400);
                            if (ctx->json_mode) {
                                if (prev > 0) fputc(',', stdout);
                                fputs("{\"file\":", stdout);
                                farc_json_print_str(stdout, e->name_utf8);
                                fprintf(stdout, ",\"line\":%llu,\"text\":", (unsigned long long)line_no);
                                farc_json_print_str_n(stdout, (const char *)(buf + cur), cap_len);
                                fputc('}', stdout);
                            } else {
                                printf("%s:%llu:", e->name_utf8, (unsigned long long)line_no);
                                fwrite(buf + cur, 1, cap_len, stdout);
                                putchar('\n');
                            }
                        }
                        LeaveCriticalSection(&ctx->out_cs);
                    }
                    cur = nl ? line_end + 1 : len;
                    line_no++;
                }
            }
        }
        if (valloc) VirtualFree((void *)buf, 0, MEM_RELEASE);
    }

    free(scratch);
    libdeflate_free_decompressor(ld);
    ZSTD_freeDCtx(zd);
    return 0;
}

int farc_zip_grep(const char *archive_path, const char *pattern, const farc_opts *opts) {
    double t0 = farc_now_sec();
    zip_reader zr;
    if (zip_reader_open(&zr, archive_path) != 0) return -1;

    size_t *file_idx = (size_t *)malloc((zr.count ? zr.count : 1) * sizeof(size_t));
    if (!file_idx) { zip_reader_close(&zr); return -1; }
    size_t n_files = 0;
    for (size_t i = 0; i < zr.count; i++) {
        if (!zr.entries[i].is_dir && zr.entries[i].uncomp_size > 0) {
            file_idx[n_files++] = i;
        }
    }

    int threads = (opts && opts->threads > 0) ? opts->threads : farc_get_cpu_count();
    int nthreads = (int)FARC_MIN((size_t)threads, n_files);
    if (nthreads < 1) nthreads = 1;

    zip_grep_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.zr = &zr;
    ctx.file_indices = file_idx;
    ctx.n_files = n_files;
    ctx.needle = (const uint8_t *)pattern;
    ctx.needle_len = strlen(pattern);
    ctx.ignore_case = opts && opts->ignore_case != 0;
    ctx.json_mode = opts && opts->json_mode != 0;
    ctx.max_matches = opts ? opts->max_matches : 0;
    InitializeCriticalSection(&ctx.out_cs);

    if (ctx.json_mode) {
        fputs("{\"ok\":true,\"format\":\"zip\",\"archive\":", stdout);
        farc_json_print_str(stdout, archive_path);
        fputs(",\"pattern\":", stdout);
        farc_json_print_str(stdout, pattern);
        fputs(",\"matches\":[", stdout);
    }

    if (n_files > 0) {
        if (nthreads == 1) {
            zip_grep_worker(&ctx);
        } else {
            HANDLE *workers = (HANDLE *)malloc((size_t)nthreads * sizeof(HANDLE));
            if (workers) {
                for (int i = 0; i < nthreads; i++) {
                    workers[i] = CreateThread(NULL, 0, zip_grep_worker, &ctx, 0, NULL);
                }
                WaitForMultipleObjects((DWORD)nthreads, workers, TRUE, INFINITE);
                for (int i = 0; i < nthreads; i++) CloseHandle(workers[i]);
                free(workers);
            }
        }
    }

    if (ctx.json_mode) {
        double dt_ms = (farc_now_sec() - t0) * 1000.0;
        fprintf(stdout, "],\"matches_found\":%lld,\"files_scanned\":%lld,\"truncated\":%s,\"elapsed_ms\":%.2f}\n",
                (long long)ctx.match_count, (long long)ctx.files_scanned,
                ctx.truncated ? "true" : "false", dt_ms);
    }

    DeleteCriticalSection(&ctx.out_cs);
    free(file_idx);
    zip_reader_close(&zr);
    return 0;
}

typedef struct {
    const zip_reader *zr;
    const size_t *order;
    size_t n_files;
    bool test_only;
    volatile LONG64 next_idx;
    volatile LONG errors;
} zip_extract_ctx;

static int extract_one_entry(const zip_reader *zr, const zip_parsed_entry *e,
                             bool test_only, struct libdeflate_decompressor *ld,
                             ZSTD_DCtx *zd, uint8_t *scratch, size_t scratch_cap) {
    if (e->lfh_offset > zr->size || zr->size - e->lfh_offset < 30) {
        fprintf(stderr, "farc: LFH out of bounds for '%s'\n", e->name_utf8);
        return -1;
    }
    const uint8_t *lfh = zr->base + e->lfh_offset;
    if (farc_rd32(lfh) != ZIP_SIG_LFH) {
        fprintf(stderr, "farc: invalid LFH signature for '%s'\n", e->name_utf8);
        return -1;
    }
    uint16_t lfh_nlen = farc_rd16(lfh + 26);
    uint16_t lfh_elen = farc_rd16(lfh + 28);
    uint64_t hdr_total = 30ULL + (uint64_t)lfh_nlen + (uint64_t)lfh_elen;
    if (hdr_total > zr->size - e->lfh_offset) {
        fprintf(stderr, "farc: LFH header out of bounds for '%s'\n", e->name_utf8);
        return -1;
    }
    uint64_t data_off = e->lfh_offset + hdr_total;
    if (e->comp_size > zr->size - data_off) {
        fprintf(stderr, "farc: compressed payload out of bounds for '%s'\n", e->name_utf8);
        return -1;
    }
    const uint8_t *src = zr->base + data_off;

    if (e->flags & 0x0001U) {
        fprintf(stderr, "farc: encrypted ZIP entry not supported: '%s'\n", e->name_utf8);
        return -1;
    }

    /* Empty file fast path */
    if (e->uncomp_size == 0) {
        if (e->crc32 != 0) {
            fprintf(stderr, "farc: CRC mismatch on empty file '%s'\n", e->name_utf8);
            return -1;
        }
        if (!test_only) {
            wchar_t *wp = farc_utf8_to_wide_path(e->out_path);
            if (!wp) return -1;
            HANDLE hf = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, NULL);
            free(wp);
            if (hf == INVALID_HANDLE_VALUE) return -1;
            farc_set_file_mtime_ft(hf, farc_dos_to_filetime(e->dos_time));
            CloseHandle(hf);
        }
        return 0;
    }

    /* STORE (method 0) fast path: zero-copy directly from mmap! */
    if (e->method == FARC_ZIP_STORE) {
        if (e->comp_size != e->uncomp_size) {
            fprintf(stderr, "farc: STORE size mismatch for '%s'\n", e->name_utf8);
            return -1;
        }
        uint32_t crc = libdeflate_crc32(0, src, (size_t)e->uncomp_size);
        if (crc != e->crc32) {
            fprintf(stderr, "farc: CRC32 mismatch for '%s' (got %08X, expected %08X)\n",
                    e->name_utf8, crc, e->crc32);
            return -1;
        }
        if (!test_only) {
            wchar_t *wp = farc_utf8_to_wide_path(e->out_path);
            if (!wp) return -1;
            HANDLE hf = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
            free(wp);
            if (hf == INVALID_HANDLE_VALUE) return -1;
            bool ok = farc_write_all(hf, src, (size_t)e->uncomp_size);
            if (ok) farc_set_file_mtime_ft(hf, farc_dos_to_filetime(e->dos_time));
            CloseHandle(hf);
            if (!ok) return -1;
        }
        return 0;
    }

    /* ZSTD streaming path for huge (>256 MB) files */
    if (e->method == FARC_ZIP_ZSTD && e->uncomp_size > (256ULL * 1024ULL * 1024ULL)) {
        HANDLE hf = INVALID_HANDLE_VALUE;
        if (!test_only) {
            wchar_t *wp = farc_utf8_to_wide_path(e->out_path);
            if (!wp) return -1;
            hf = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
            free(wp);
            if (hf == INVALID_HANDLE_VALUE) return -1;
        }
        ZSTD_DCtx_reset(zd, ZSTD_reset_session_only);
        ZSTD_inBuffer zin = { src, (size_t)e->comp_size, 0 };
        uint32_t crc = 0;
        uint64_t total_out = 0;
        int rc = 0;
        while (zin.pos < zin.size) {
            ZSTD_outBuffer zout = { scratch, scratch_cap, 0 };
            size_t zrc = ZSTD_decompressStream(zd, &zout, &zin);
            if (ZSTD_isError(zrc)) { rc = -1; break; }
            if (zout.pos > 0) {
                crc = libdeflate_crc32(crc, scratch, zout.pos);
                total_out += zout.pos;
                if (!test_only && !farc_write_all(hf, scratch, zout.pos)) { rc = -1; break; }
            }
        }
        if (hf != INVALID_HANDLE_VALUE) {
            if (rc == 0) farc_set_file_mtime_ft(hf, farc_dos_to_filetime(e->dos_time));
            CloseHandle(hf);
        }
        if (rc != 0 || total_out != e->uncomp_size || crc != e->crc32) {
            fprintf(stderr, "farc: Zstd stream integrity error for '%s'\n", e->name_utf8);
            return -1;
        }
        return 0;
    }

    if (e->method != FARC_ZIP_DEFLATE && e->method != FARC_ZIP_ZSTD) {
        fprintf(stderr, "farc: unsupported ZIP method %u for '%s'\n", e->method, e->name_utf8);
        return -1;
    }

    /* Test-only verification buffers the whole entry in memory: apply the
     * same 512 MB per-entry cap as in-memory cat/grep. The CD-controlled
     * uncomp_size is attacker-controlled and could claim gigabytes from a
     * tiny archive. Real extraction is unaffected (file-backed mapping). */
    if (test_only && e->uncomp_size > ZIP_INMEM_MAX_BYTES) {
        fprintf(stderr, "farc: entry '%s' exceeds %llu MB in-memory test limit\n",
                e->name_utf8 ? e->name_utf8 : "",
                (unsigned long long)(ZIP_INMEM_MAX_BYTES >> 20));
        return -1;
    }

    /* Direct buffer or file-backed mapping for DEFLATE / ZSTD */
    uint8_t *dst = NULL;
    bool used_valloc = false;
    bool used_fmap = false;
    HANDLE hf = INVALID_HANDLE_VALUE;
    HANDLE hmap = NULL;

    if (e->uncomp_size <= scratch_cap) {
        dst = scratch;
    } else if (!test_only && e->uncomp_size > (256ULL * 1024ULL * 1024ULL)) {
        wchar_t *wp = farc_utf8_to_wide_path(e->out_path);
        if (!wp) return -1;
        hf = CreateFileW(wp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
        free(wp);
        if (hf == INVALID_HANDLE_VALUE) return -1;
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)e->uncomp_size;
        if (!SetFilePointerEx(hf, li, NULL, FILE_BEGIN) || !SetEndOfFile(hf)) {
            CloseHandle(hf);
            return -1;
        }
        hmap = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 0, NULL);
        if (!hmap) { CloseHandle(hf); return -1; }
        dst = (uint8_t *)MapViewOfFile(hmap, FILE_MAP_WRITE, 0, 0, 0);
        if (!dst) { CloseHandle(hmap); CloseHandle(hf); return -1; }
        used_fmap = true;
    } else {
        dst = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)e->uncomp_size,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!dst) return -1;
        used_valloc = true;
    }

    int rc = 0;
    if (e->method == FARC_ZIP_DEFLATE) {
        size_t actual_out = 0;
        enum libdeflate_result res = libdeflate_deflate_decompress(
            ld, src, (size_t)e->comp_size, dst, (size_t)e->uncomp_size, &actual_out);
        if (res != LIBDEFLATE_SUCCESS || actual_out != (size_t)e->uncomp_size) {
            fprintf(stderr, "farc: Deflate decompress failed for '%s' (res=%d)\n",
                    e->name_utf8, (int)res);
            rc = -1;
        }
    } else {
        size_t zrc = ZSTD_decompressDCtx(zd, dst, (size_t)e->uncomp_size,
                                         src, (size_t)e->comp_size);
        if (ZSTD_isError(zrc) || zrc != (size_t)e->uncomp_size) {
            fprintf(stderr, "farc: Zstd decompress failed for '%s'\n", e->name_utf8);
            rc = -1;
        }
    }

    if (rc == 0) {
        uint32_t crc = libdeflate_crc32(0, dst, (size_t)e->uncomp_size);
        if (crc != e->crc32) {
            fprintf(stderr, "farc: CRC32 mismatch for '%s' (got %08X, expected %08X)\n",
                    e->name_utf8, crc, e->crc32);
            rc = -1;
        }
    }

    if (used_fmap) {
        UnmapViewOfFile(dst);
        CloseHandle(hmap);
        if (rc == 0) farc_set_file_mtime_ft(hf, farc_dos_to_filetime(e->dos_time));
        CloseHandle(hf);
    } else {
        if (rc == 0 && !test_only) {
            wchar_t *wp = farc_utf8_to_wide_path(e->out_path);
            if (!wp) { rc = -1; }
            else {
                hf = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
                free(wp);
                if (hf == INVALID_HANDLE_VALUE) {
                    fprintf(stderr, "farc: cannot create '%s' (err=%lu)\n",
                            e->out_path, (unsigned long)GetLastError());
                    rc = -1;
                } else {
                    if (!farc_write_all(hf, dst, (size_t)e->uncomp_size)) rc = -1;
                    else farc_set_file_mtime_ft(hf, farc_dos_to_filetime(e->dos_time));
                    CloseHandle(hf);
                }
            }
        }
        if (used_valloc) VirtualFree(dst, 0, MEM_RELEASE);
    }
    return rc;
}

static DWORD WINAPI zip_extract_worker(LPVOID arg) {
    zip_extract_ctx *ctx = (zip_extract_ctx *)arg;
    struct libdeflate_decompressor *ld = libdeflate_alloc_decompressor();
    ZSTD_DCtx *zd = ZSTD_createDCtx();
    uint8_t *scratch = (uint8_t *)malloc(SCRATCH_BUF_SIZE);
    if (!ld || !zd || !scratch) {
        InterlockedIncrement(&ctx->errors);
        free(scratch);
        if (ld) libdeflate_free_decompressor(ld);
        if (zd) ZSTD_freeDCtx(zd);
        return 0;
    }

    for (;;) {
        LONG64 pos = InterlockedIncrement64(&ctx->next_idx) - 1;
        if (pos >= (LONG64)ctx->n_files || ctx->errors > 0) break;
        const zip_parsed_entry *e = &ctx->zr->entries[ctx->order[pos]];
        if (extract_one_entry(ctx->zr, e, ctx->test_only, ld, zd,
                              scratch, SCRATCH_BUF_SIZE) != 0) {
            InterlockedIncrement(&ctx->errors);
            break;
        }
    }

    free(scratch);
    libdeflate_free_decompressor(ld);
    ZSTD_freeDCtx(zd);
    return 0;
}

/* LPT sort: largest files first for optimal multi-core load balancing */
static const zip_parsed_entry *g_sort_entries = NULL;
static int cmp_entry_desc(const void *a, const void *b) {
    size_t ia = *(const size_t *)a;
    size_t ib = *(const size_t *)b;
    uint64_t sa = g_sort_entries[ia].uncomp_size;
    uint64_t sb = g_sort_entries[ib].uncomp_size;
    if (sa < sb) return 1;
    if (sa > sb) return -1;
    return 0;
}

int farc_zip_extract(const char *archive_path, const char *out_dir, const farc_opts *opts, bool test_only) {
    zip_reader zr;
    if (zip_reader_open(&zr, archive_path) != 0) return -1;

    int threads = opts->threads > 0 ? opts->threads : farc_get_cpu_count();
    size_t *file_order = (size_t *)malloc((zr.count ? zr.count : 1) * sizeof(size_t));
    if (!file_order) { zip_reader_close(&zr); return -1; }

    farc_dir_cache dcache;
    farc_dir_cache_init(&dcache);
    if (!test_only && out_dir && out_dir[0]) {
        if (farc_mkdir_p_cached(out_dir, &dcache) != 0) {
            farc_dir_cache_free(&dcache);
            free(file_order);
            zip_reader_close(&zr);
            return -1;
        }
    }

    size_t n_files = 0;
    int rc = 0;
    char safe_rel[4096];

    /* Pass 1: sanitize paths and pre-create all directories on main thread */
    for (size_t i = 0; i < zr.count; i++) {
        zip_parsed_entry *e = &zr.entries[i];
        if (!farc_sanitize_arc_path(e->name_utf8, safe_rel, sizeof(safe_rel))) {
            if (!e->is_dir) {
                fprintf(stderr, "farc: unsafe path skipped/rejected: '%s'\n",
                        e->name_utf8 ? e->name_utf8 : "");
                rc = -1;
                break;
            }
            continue;
        }
        if (!test_only) {
            e->out_path = farc_join_path(out_dir, safe_rel);
            if (!e->out_path) { rc = -1; break; }
            if (e->is_dir) {
                if (farc_mkdir_p_cached(e->out_path, &dcache) != 0) { rc = -1; break; }
            } else {
                if (farc_ensure_parent_dirs(e->out_path, &dcache) != 0) { rc = -1; break; }
            }
        }
        if (!e->is_dir) {
            file_order[n_files++] = i;
        }
    }
    farc_dir_cache_free(&dcache);

    /* Pass 2: Extract / verify files in parallel */
    if (rc == 0 && n_files > 0) {
        g_sort_entries = zr.entries;
        qsort(file_order, n_files, sizeof(size_t), cmp_entry_desc);

        int nthreads = (int)FARC_MIN((size_t)threads, n_files);
        if (nthreads < 1) nthreads = 1;

        zip_extract_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.zr = &zr;
        ctx.order = file_order;
        ctx.n_files = n_files;
        ctx.test_only = test_only;

        if (nthreads == 1) {
            zip_extract_worker(&ctx);
        } else {
            HANDLE *workers = (HANDLE *)malloc((size_t)nthreads * sizeof(HANDLE));
            if (!workers) {
                rc = -1;
            } else {
                for (int i = 0; i < nthreads; i++) {
                    workers[i] = CreateThread(NULL, 0, zip_extract_worker, &ctx, 0, NULL);
                }
                WaitForMultipleObjects((DWORD)nthreads, workers, TRUE, INFINITE);
                for (int i = 0; i < nthreads; i++) CloseHandle(workers[i]);
                free(workers);
            }
        }
        if (ctx.errors > 0) rc = -1;
    }

    free(file_order);
    zip_reader_close(&zr);
    return rc;
}
