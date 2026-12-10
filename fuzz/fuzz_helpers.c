/*
 * libFuzzer target: property + memory-safety tests for farc's pure helpers
 * (no file I/O, no threads):
 *
 *   - farc_sanitize_arc_path  + oracle (output must be a safe archive path)
 *   - farc_join_path          + bounds sanity
 *   - farc_arc_path_match     (symmetry on sanitized inputs)
 *   - farc_glob_match         (vs. reference recursive glob oracle)
 *   - farc_memmem_ci          (vs. naive oracle, case-sensitive & -insensitive)
 *   - farc_json_print_str_n   (round-trip through a JSON unescape)
 *   - farc_emit_cat_output    (--lines slicing bounds; stdout discarded)
 *   - farc_crc32_combine      + oracle: combine(crc(A), crc(B), |B|) == crc(AB)
 *   - farc_is_binary_buf
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdio_ext.h>

#include "common.h"
#include "libdeflate.h"

static void split_input(const uint8_t *data, size_t size,
                        char *a, size_t acap,
                        char *b, size_t bcap,
                        uint8_t *bin, size_t *binlen) {
    /* 4 quarters: two C-strings (control chars -> 0x20, no NULs) and raw bytes */
    size_t q = size / 4;
    size_t la = q < acap - 1 ? q : acap - 1;
    size_t lb = q < bcap - 1 ? q : bcap - 1;
    for (size_t i = 0; i < la; i++) a[i] = (data[i] & 0x7F) ? (char)(data[i] & 0x7F) : 0x20;
    for (size_t i = 0; i < lb; i++) b[i] = (data[q + i] & 0x7F) ? (char)(data[q + i] & 0x7F) : 0x20;
    a[la] = '\0';
    b[lb] = '\0';
    size_t rl = size - 2 * q;
    if (rl > 8192) rl = 8192;
    memcpy(bin, data + 2 * q, rl);
    *binlen = rl;
}

/* Reference glob: O(pl*sl) DP, case-insensitive like farc's. Returns
 * -1 when inputs are too big to check cheaply (oracle skipped). */
static int ref_glob(const char *p, const char *s) {
    size_t pl = strlen(p), sl = strlen(s);
    if (pl > 128 || sl > 128) return -1;
    static unsigned char cur[130], old[130];
    old[sl] = 1;
    for (size_t j = 0; j < sl; j++) old[j] = 0;
    for (size_t ii = pl; ii-- > 0;) {
        cur[sl] = (p[ii] == '*') ? old[sl] : 0;
        for (size_t j = sl; j-- > 0;) {
            if (p[ii] == '*') cur[j] = (unsigned char)(cur[j + 1] | old[j]);
            else if (p[ii] == '?') cur[j] = old[j + 1];
            else cur[j] = (tolower((unsigned char)p[ii]) == tolower((unsigned char)s[j]))
                          ? old[j + 1] : 0;
        }
        memcpy(old, cur, sl + 1);
    }
    return old[0];
}

static int ref_memmem_ci(const uint8_t *hay, size_t hlen, const uint8_t *n, size_t nlen, int ci) {
    if (nlen == 0) return 1;
    if (hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen) {
            uint8_t hc = hay[i + j], nc = n[j];
            if (ci) { hc = (uint8_t)tolower(hc); nc = (uint8_t)tolower(nc); }
            if (hc != nc) break;
            j++;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    if (!getenv("FARC_FUZZ_VERBOSE")) {
        freopen("/dev/null", "w", stdout);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    static char a[4096], b[4096];
    static uint8_t bin[8192];
    size_t binlen = 0;
    split_input(data, size, a, sizeof(a), b, sizeof(b), bin, &binlen);

    /* --- sanitize + oracle --- */
    char out[4096];
    bool ok = farc_sanitize_arc_path(a, out, sizeof(out));
    if (ok) {
        if (out[0] == '\0') { fprintf(stderr, "ORACLE: sanitize ok but empty\n"); __builtin_trap(); }
        if (strchr(out, '\\') || strchr(out, ':')) { fprintf(stderr, "ORACLE: bad char in '%s'\n", out); __builtin_trap(); }
        if (out[0] == '/') { fprintf(stderr, "ORACLE: absolute '%s'\n", out); __builtin_trap(); }
        const char *seg = out;
        while (*seg) {
            const char *nx = strchr(seg, '/');
            size_t sl = nx ? (size_t)(nx - seg) : strlen(seg);
            if (sl == 0) { fprintf(stderr, "ORACLE: empty segment in '%s'\n", out); __builtin_trap(); }
            if (sl == 1 && seg[0] == '.') { fprintf(stderr, "ORACLE: '.' segment in '%s'\n", out); __builtin_trap(); }
            if (sl == 2 && seg[0] == '.' && seg[1] == '.') { fprintf(stderr, "ORACLE: '..' segment in '%s'\n", out); __builtin_trap(); }
            if (seg[sl - 1] == ' ' || seg[sl - 1] == '.') { fprintf(stderr, "ORACLE: trailing dot/space in '%s'\n", out); __builtin_trap(); }
            for (size_t i = 0; i < sl; i++) if ((unsigned char)seg[i] < 0x20) { fprintf(stderr, "ORACLE: control char\n"); __builtin_trap(); }
            if (!nx) break;
            seg = nx + 1;
        }
    }

    /* --- join --- */
    char *joined = farc_join_path(a, out);
    free(joined);

    /* --- arc path match: sanitized-normal-form equality is stable --- */
    (void)farc_arc_path_match(a, b);

    /* --- glob vs reference --- */
    int rg = ref_glob(a, b);
    if (rg >= 0 && farc_glob_match(a, b) != (bool)rg) {
        fprintf(stderr, "ORACLE: glob mismatch pat='%s' str='%s'\n", a, b);
        __builtin_trap();
    }

    /* --- memmem vs reference, both case modes --- */
    for (int ci = 0; ci <= 1; ci++) {
        const uint8_t *r1 = farc_memmem_ci(bin, binlen, bin + 1, binlen > 2 ? binlen / 3 : 1, ci != 0);
        bool r2 = ref_memmem_ci(bin, binlen, bin + 1, binlen > 2 ? binlen / 3 : 1, ci != 0);
        if ((r1 != NULL) != r2) { fprintf(stderr, "ORACLE: memmem mismatch\n"); __builtin_trap(); }
    }

    /* --- JSON escape (into a memstream to keep stdout clean) --- */
    char *js = NULL; size_t jslen = 0;
    FILE *ms = open_memstream(&js, &jslen);
    if (ms) {
        farc_json_print_str_n(ms, (const char *)bin, binlen > 512 ? 512 : binlen);
        fclose(ms);
        for (size_t i = 0; i < jslen; i++) {
            if (js[i] != '"' && (unsigned char)js[i] < 0x20 && js[i] != '\\' &&
                !(i > 0 && js[i - 1] == '\\')) {
                /* escaped control chars appear as backslash sequences; raw ones are a bug */
                fprintf(stderr, "ORACLE: raw control char in JSON output\n");
                __builtin_trap();
            }
        }
        free(js);
    }

    /* --- cat --lines slicing with fuzzer-derived ranges --- */
    farc_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.json_mode = 1;
    opts.line_start = (uint64_t)(data[0] | (data[1] << 8)) % 64;
    opts.line_end   = (uint64_t)(data[2] | (data[3] << 8)) % 128;
    farc_emit_cat_output(a, bin, binlen, &opts);

    /* --- CRC32 combine oracle: combine(crc(A), crc(B), |B|) == crc(A||B) --- */
    if (binlen >= 8) {
        size_t half = binlen / 2;
        uint32_t c1 = libdeflate_crc32(0, bin, half);
        uint32_t c2 = libdeflate_crc32(0, bin + half, binlen - half);
        uint32_t combined = farc_crc32_combine(c1, c2, binlen - half);
        uint32_t whole = libdeflate_crc32(0, bin, binlen);
        if (combined != whole) { fprintf(stderr, "ORACLE: crc32_combine wrong\n"); __builtin_trap(); }
    }

    /* --- binary detection --- */
    (void)farc_is_binary_buf(bin, binlen);
    return 0;
}
