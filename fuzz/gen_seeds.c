/* Seed generator: uses farc's own create paths (under the shim) to produce
 * valid seed archives for every fuzz target. Standalone main(), no libFuzzer. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "common.h"
#include "zip_engine.h"
#include "tarzst_engine.h"

static void write_file(const char *dir, const char *name, const char *content, size_t len) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    if (!f) { perror(p); exit(1); }
    fwrite(content, 1, len, f);
    fclose(f);
}

static void build_list(farc_file_list *fl, const char *dir) {
    static const char txt1[] = "hello world\nsecond line\nthird line\n";
    static const char txt2[] = "The quick brown fox jumps over the lazy dog.\n";
    static const char txt3[] = "log line with timeout=500 status\nlog line ok\n";
    write_file(dir, "a.txt", txt1, sizeof(txt1) - 1);
    write_file(dir, "b.log", txt2, sizeof(txt2) - 1);
    write_file(dir, "c.log", txt3, sizeof(txt3) - 1);

    static char disks[3][512];
    static char arcs[3][64];
    const char *names[3] = { "a.txt", "sub/b.log", "c.log" };
    const char *files[3] = { "a.txt", "b.log", "c.log" };
    uint64_t sizes[3] = { sizeof(txt1) - 1, sizeof(txt2) - 1, sizeof(txt3) - 1 };
    fl->cap = 8;
    fl->items = (farc_file_entry *)calloc(fl->cap, sizeof(farc_file_entry));
    for (int i = 0; i < 3; i++) {
        snprintf(disks[i], sizeof(disks[i]), "%s/%s", dir, files[i]);
        snprintf(arcs[i], sizeof(arcs[i]), "%s", names[i]);
        farc_file_entry *e = &fl->items[fl->count++];
        e->disk_path = farc_strdup(disks[i]);
        e->arc_path = farc_strdup(arcs[i]);
        e->size = sizes[i];
        e->mtime_unix = 1700000000;
        e->dos_time = 0x5A000000;
        e->win_attrs = 0x80;
        e->is_dir = false;
        fl->total_bytes += sizes[i];
    }
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <seed_out_dir>\n", argv[0]); return 1; }
    const char *dir = argv[1];
    mkdir(dir, 0777);
    char tmpdir[512];
    snprintf(tmpdir, sizeof(tmpdir), "%s/_in", dir);
    mkdir(tmpdir, 0777);

    farc_file_list fl;
    farc_file_list_init(&fl);
    build_list(&fl, tmpdir);

    farc_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.level = 3;
    opts.threads = 1;

    char apath[512];

    snprintf(apath, sizeof(apath), "%s/seed.zip", dir);
    if (farc_zip_create(apath, &fl, &opts) != 0) fprintf(stderr, "zip seed failed\n");

    opts.level = 3;
    snprintf(apath, sizeof(apath), "%s/seed.tar.zst", dir);
    if (farc_tarzst_create(apath, &fl, &opts) != 0) fprintf(stderr, "tarzst seed failed\n");

    opts.seekable = 1;
    snprintf(apath, sizeof(apath), "%s/seed_seek.tar.zst", dir);
    if (farc_tarzst_create(apath, &fl, &opts) != 0) fprintf(stderr, "seek tarzst seed failed\n");

    /* single-file .zst, monolithic + seekable */
    farc_file_list one;
    farc_file_list_init(&one);
    one.cap = 2;
    one.items = (farc_file_entry *)calloc(one.cap, sizeof(farc_file_entry));
    one.items[0].disk_path = farc_strdup("x");
    {
        char p[512];
        snprintf(p, sizeof(p), "%s/b.log", tmpdir);
        free(one.items[0].disk_path);
        one.items[0].disk_path = farc_strdup(p);
    }
    one.items[0].arc_path = farc_strdup("b.log");
    one.items[0].size = 45;
    one.items[0].mtime_unix = 1700000000;
    one.items[0].dos_time = 0x5A000000;
    one.items[0].win_attrs = 0x80;
    one.count = 1;

    opts.seekable = 0;
    snprintf(apath, sizeof(apath), "%s/seed.zst", dir);
    if (farc_zst_compress_file(apath, one.items[0].disk_path, &opts) != 0)
        fprintf(stderr, "zst seed failed\n");

    opts.seekable = 1;
    snprintf(apath, sizeof(apath), "%s/seed_seek.zst", dir);
    if (farc_zst_compress_file(apath, one.items[0].disk_path, &opts) != 0)
        fprintf(stderr, "seek zst seed failed\n");

    farc_file_list_free(&fl);
    farc_file_list_free(&one);
    printf("seeds written to %s\n", dir);
    return 0;
}
