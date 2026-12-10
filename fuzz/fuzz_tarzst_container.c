/*
 * libFuzzer target: drive farc's TAR.ZST parser (USTAR/PAX/GNU longname,
 * checksum verify, octal fields, path sanitize, cat/grep/line logic).
 *
 * The fuzzer input is the *TAR byte stream*; the harness wraps it in a
 * genuine zstd frame (produced by libzstd, so zstd internals are not the
 * fuzz subject) and feeds the .tar.zst to farc's public read paths.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common.h"
#include "tarzst_engine.h"
#include "zstd.h"

static char g_dir[256];
static uint8_t *g_zbuf;
static size_t g_zcap;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    if (!getenv("FARC_FUZZ_VERBOSE")) {
        freopen("/dev/null", "w", stdout);
    }
    snprintf(g_dir, sizeof(g_dir), "/tmp/farc-fuzz-tarzst-XXXXXX");
    if (!mkdtemp(g_dir)) g_dir[0] = '\0';
    g_zcap = 2u << 20;
    g_zbuf = (uint8_t *)malloc(g_zcap);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 512 || size > (1u << 20) || !g_dir[0]) return 0;

    /* Wrap the TAR bytes in one real zstd frame (checksum on). */
    size_t zcap = ZSTD_compressBound(size) + 32;
    if (zcap > g_zcap) {
        free(g_zbuf);
        g_zcap = zcap;
        g_zbuf = (uint8_t *)malloc(g_zcap);
    }
    size_t zlen = ZSTD_compress(g_zbuf, zcap, data, size, 1);
    if (ZSTD_isError(zlen)) return 0;

    char apath[512];
    snprintf(apath, sizeof(apath), "%s/fuzz.tar.zst", g_dir);
    FILE *f = fopen(apath, "wb");
    if (!f) return 0;
    fwrite(g_zbuf, 1, zlen, f);
    fclose(f);

    char query[48];
    size_t qn = size < 40 ? size : 40;
    for (size_t i = 0; i < qn; i++) query[i] = (char)(data[i] & 0x7F);
    query[qn] = '\0';

    farc_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.level = -1;
    opts.threads = 1;
    opts.max_matches = 16;
    opts.json_mode = 1;

    farc_tarzst_list(apath, &opts);
    farc_tarzst_cat(apath, query, &opts);
    farc_tarzst_grep(apath, query, &opts);
    farc_tarzst_extract(apath, g_dir, &opts, true);

    unlink(apath);
    return 0;
}
