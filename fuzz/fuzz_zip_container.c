/*
 * libFuzzer target: drive farc's ZIP parser with arbitrary container bytes.
 * The fuzzer input is written to a temp file and fed to farc's public
 * ZIP entry points (list / cat / grep / test-extract), all read-only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common.h"
#include "zip_engine.h"
#include "tarzst_engine.h"

static char g_dir[256];

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    /* farc prints per-exec diagnostics; stdout is silenced. The stderr FILE*
     * must stay live: libFuzzer's banners share it (sanitizer reports use
     * fd 2 directly and would survive, but libFuzzer's would not). farc's
     * stderr noise lands in the per-worker fuzz-N.log files instead. */
    if (!getenv("FARC_FUZZ_VERBOSE")) {
        freopen("/dev/null", "w", stdout);
    }
    snprintf(g_dir, sizeof(g_dir), "/tmp/farc-fuzz-zip-XXXXXX");
    if (!mkdtemp(g_dir)) g_dir[0] = '\0';
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 22 || size > (1u << 20) || !g_dir[0]) return 0;

    char apath[512];
    snprintf(apath, sizeof(apath), "%s/fuzz.zip", g_dir);
    FILE *f = fopen(apath, "wb");
    if (!f) return 0;
    fwrite(data, 1, size, f);
    fclose(f);

    /* A query/pattern derived from the input exercises cat/grep matching. */
    char query[48];
    size_t qn = size < 40 ? size : 40;
    for (size_t i = 0; i < qn; i++) query[i] = (char)(data[i] & 0x7F);
    query[qn] = '\0';

    farc_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.level = -1;
    opts.zip_method = FARC_ZIP_DEFLATE;
    opts.threads = 1; /* single-threaded: deterministic, reproducible */
    opts.max_matches = 16;
    opts.json_mode = 1;

    farc_zip_list(apath, &opts);
    farc_zip_cat(apath, query, &opts);
    farc_zip_grep(apath, query, &opts);
    farc_zip_extract(apath, g_dir, &opts, true); /* test_only: no disk writes */

    unlink(apath);
    return 0;
}
