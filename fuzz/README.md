# farc fuzzing (libFuzzer + ASan + UBSan)

libFuzzer targets that exercise **farc's own code** — the ZIP parser
(`src/zip_engine.c`), the TAR/PAX + Seekable-Zstd handling
(`src/tarzst_engine.c`), and the pure helpers in `src/win_fs.c` — **not** the
bundled `third_party/libdeflate` / `third_party/zstd` (those are fuzzed
upstream; this campaign treats them as trusted building blocks).

farc is a Windows C11 program, but the campaign runs on POSIX: `shim/` maps
the Win32 API surface farc uses onto pthreads/POSIX I/O, so the *unmodified*
farc sources build under clang with `-fsanitize=fuzzer,address,undefined`.
`MapViewOfFile` is emulated with `malloc`+`pread` so that out-of-bounds reads
on archive buffers land in ASan redzones instead of silently reading adjacent
mappings.

## Build & run

```sh
fuzz/build.sh                  # builds fuzz_zip fuzz_tarzst fuzz_zst fuzz_helpers gen_seeds
fuzz/run_campaign.sh 900       # ~15 min per target, then regression replay
```

Requirements: clang with libFuzzer/ASan/UBSan runtimes (`apt install clang` on
Ubuntu); POSIX host. Objects/corpora land in `build_obj/`, `corpus/`,
`crashes/` (gitignored).

## Targets

| Binary | Input | farc surface exercised |
|---|---|---|
| `fuzz_zip` | raw ZIP container bytes | `farc_zip_list/cat/grep/extract(test_only)`: EOCD backward scan, ZIP64 locator/EOCD, central-directory parse + ZIP64 extra fields, LFH bounds, CRC32 checks, path sanitize + extraction logic |
| `fuzz_tarzst` | raw TAR bytes (harness wraps them in a real zstd frame) | TAR header + checksum verify, octal fields, PAX `x`/`g` records, GNU longname `L`, entry padding, sanitize, cat/grep/extract logic |
| `fuzz_zst` | raw `.zst` file bytes (seeds: farc-made monolithic + `--seekable`) | farc's own Seekable-Zstd table parser (skippable `0x184D2A5E` / `0x8F92EAB1`), parallel frame pre-decoder ring (`threads=2`), streaming fallback, `.zst` cat/grep `--lines` slicing |
| `fuzz_helpers` | raw bytes | property/oracle tests: `farc_sanitize_arc_path` (output must be a safe relative archive path), `farc_glob_match` vs DP reference, `farc_memmem_ci` vs naive reference, `farc_crc32_combine` vs `crc32(A‖B)`, `farc_json_print_str_n` escaping, `farc_emit_cat_output` line slicing, `farc_join_path` |

`gen_seeds` builds the seed archives **with farc's own create APIs** (under
the shim), so every campaign starts from valid containers produced by the
code under test.

Harness conventions: `threads=1` (deterministic; `fuzz_zst` uses 2 to reach
the parallel seek-decoder), `test_only` extraction (farc writes no files),
stdout silenced unless `FARC_FUZZ_VERBOSE=1` (stderr stays live — libFuzzer
banners share it; farc's per-exec diagnostics end up in the per-worker
`fuzz-N.log` files).

## Scope policy / triage

- Crash/leak reports with a top frame in `third_party/` and farc passing sane
  arguments → **out of scope** (upstream). farc passing an out-of-bounds
  pointer/size into a library → farc bug.
- OOM reports are triaged against farc's documented 512 MB in-memory
  `cat`/`grep` cap; allocations beyond that cap are findings.
- LeakSanitizer is on by default (a leak on an error path is a finding);
  `FARC_FUZZ_NO_LEAKS=1 fuzz/run_campaign.sh` disables it for pure
  coverage runs.

Workflow per finding: reproduce → `./fuzz_<t> -minimize_crash=1 artifact` →
diagnose → fix in `src/` → commit the fix **with** the minimized input as
`fuzz/crashes_regress/<target>-<desc>.<ext>` → verify regress replay is green.

## Finding log

| Date | Input (regress) | Bug | Fix |
|---|---|---|---|
| 2026-12-10 | `crashes_regress/zip-zip64-locator-overflow.zip` | `zip_reader_open` accepted a ZIP64 EOCD locator whose `offset + 56` wrapped (offset ≈ 2^64−56) → OOB read of the archive mapping (ASan OOB read; UBSan pointer-overflow, `zip_engine.c:912`) | overflow-safe bounds check before dereferencing |
| 2026-12-10 | `crashes_regress/tarzst-pax-rlen-overflow.tar` | `pax_parse_records` accumulated PAX record lengths unbounded: `rlen*10+digit` and `pos+rlen` wrap → huge `rec_len` → `memchr` runs off the PAX buffer (SEGV, `tarzst_engine.c:1421`) | reject `rlen` that exceeds the remaining PAX bytes; cap digit accumulation |
| 2026-12-10 | `crashes_regress/zip-cdh-truncation-leak.zip` | `zip_reader_open` leaked already-parsed entry names when it aborted mid central-directory parse (`zr->count` was only set after the loop) | set `zr->count` before the mid-loop error exits |
| 2026-12-10 | `crashes_regress/zip-test-uncomp-size-oom.zip` | `extract_one_entry` allocated the CD-claimed `uncomp_size` (2–4 GB) in the `farc t` test path with no cap — a 413-byte archive forces a multi-GB allocation (libFuzzer malloc-limit OOM, `zip_engine.c:1504`) | test-only path now enforces the same 512 MB per-entry in-memory cap as `cat`/`grep`; real extraction (file-backed mapping) unchanged |
| 2026-12-10 | `crashes/zip/zip64-entrycount-calloc.zip` (crafted after campaign) | `zip_reader_open` trusted the ZIP64 EOCD 64-bit entry count for `calloc` — a 98-byte archive claiming 50M entries forced a 2.8 GB allocation (`zip_engine.c:929`) | entry count clamped to `cd_size / 46` (each CDH needs ≥ 46 bytes) before allocating |

Validation campaigns before these fixes: ≈55M execs across the four targets
(2.46M on the oracle-heavy helpers target alone) plus targeted crafted inputs.
**Final verification** (2026-12-10, all fixes in): 4 targets × 15 min × 8
workers under ASan+UBSan+LeakSanitizer — 80k+ corpus units, **zero artifacts**,
all five regression inputs pass (`fuzz/run_campaign.sh 900` exits clean); farc's
own archive output is byte-identical before vs. after the fixes.
