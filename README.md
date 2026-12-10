# farc

**farc** (*Fast Archiver*) is a **742.0 KB, zero-DLL** Windows CLI archiver written in C11 (MinGW-w64 / GCC) on top of open-source **`libdeflate`** (MIT, AVX2/PCLMULQDQ, upstream commit `d168ceb`) and **full `zstd`** (BSD, upstream commit `328e415`, all levels `1..19`, LDM, runtime BMI2, and official Seekable Zstd Format).

It focuses on fast `.zip`, `.tar.zst`, and `.zst` workflows on Windows, native Win32 I/O throughput, and script/agent-friendly CLI ergonomics (`--json`, `--code`/`--gitignore`, `--dry-run`, zero-unpack `cat --lines`, and parallel zero-unpack `grep`).

---

## Highlights

- **Single 742.0 KB static `.exe` (`759,808 bytes`), zero third-party DLLs:** Links only to Windows system DLLs (`KERNEL32.dll`, `msvcrt.dll`, `SHELL32.dll`) while compiling **all** `libdeflate` levels (`0..12`) and **all** `zstd` levels (`1..19` + LDM + runtime BMI2) with `-O3` on hot codecs, `-Os` on cold paths, and `-Wl,--gc-sections`.
  - Smaller than `Rar.exe` (816.2 KB), **3.25x smaller** than `7z.exe + 7z.dll` (2.36 MB), **4.41x smaller** than `WinRAR.exe` (3.20 MB).
- **Standard RFC 1951 `.zip` with parallel single-file Deflate:**
  - Multi-file compression uses a bounded reorder ring across all cores.
  - Files >4 MB are split into 1 MB chunks, compressed in parallel via a ~60-line extension (`libdeflate_deflate_compress_sync`, isolated in [`patches/libdeflate_sync_flush.patch`](patches/libdeflate_sync_flush.patch)) emitting `BFINAL=0` + byte-aligned empty stored blocks (`000` + pad + `00 00 FF FF`), concatenated verbatim, and CRC32-combined in `O(log N)` via GF(2) matrix squaring. Output is standard `.zip` verified bit-for-bit by 7-Zip, WinRAR 7.23, and .NET `Expand-Archive`.
  - Memory-mapped parallel extraction with LPT (largest-first) scheduling, cached directory creation, automatic `\\?\` / `\\?\UNC\` long-path support (`>= 240` chars), `SetFileTime` mtime restore, ZIP64, UTF-8 (bit 11 + OEM fallback), ZIP-Zstd (PKWARE method 93), and automatic `STORE` fallback for incompressible files.
- **High-throughput `.tar.zst` and Official Seekable Zstd (`--seekable`):**
  - Sorts TAR entries by extension + basename (clustering similar files inside Zstd's default 8 MB `windowLog=23` window, similar to solid `.7z`), with `overlapLog=7` (LDM at `-l 5+`), xxHash64 frame checksums, async double-buffered I/O for large files, and parallel Win32 reader/writer worker pools for many small files.
  - `--seekable` writes independent 2 MB frames in parallel followed by the official **Zstandard Seekable Format** skippable seek table (`0x184D2A5E` / `0x8F92EAB1`). Standard `tar.exe`, `WinRAR 7+`, and `zstd -d` extract it normally, while `farc` auto-detects the seek table and spins up a multi-core frame pre-decoder ring (1.45 GB/s parallel verify, 2.43 GB/s compressed grep).
- **Zero-unpack inspection & script/agent CLI (`--json`, `cat`, `grep`, `--code`, `--dry-run`):**
  - `farc grep` searches directly inside `.zip`, `.tar.zst`, and `.zst` in RAM (multi-threaded, skips binary files, supports `-i`, `--max N`, `--json`) with 0 bytes written to disk.
  - `farc cat --lines A:B --json` reads exact line slices from archived files without extracting.
  - Standalone `.zst` / `--seekable` `.zst` `cat` and `grep` stream chunk-by-chunk with bounded RAM (handles multi-GB `.jsonl.zst` logs cleanly).
  - `--code` / `--gitignore` excludes `.git/`, `node_modules/`, `.venv/`, `target/`, and `.gitignore` rules. Ships with [`SKILL.md`](SKILL.md) for coding agents (Claude Code, Codex CLI, Antigravity).

---

## Benchmarks

Measured on **Intel Core i5-7300HQ** (4 physical cores, AVX2/BMI2, Windows, warm OS page cache, default Windows Defender active, best-of-2 v1.0 run via [`test_and_bench.ps1`](test_and_bench.ps1); script also supports `-Runs N` median mode). Full tables and optimization notes are in [`BENCHMARKS.md`](BENCHMARKS.md).

### 1. Binary Size (Zero Third-Party DLLs)

| Tool | Size on Disk | Relative to `farc` |
| --- | ---: | ---: |
| **`farc.exe` v1.0.0 (Full ZIP + Full Zstd `1..19`)** | **742.0 KB** | **1.00x** |
| `Rar.exe` (WinRAR 7.23 CLI) | 816.2 KB | 1.10x |
| `7z.exe + 7z.dll` (7-Zip CLI) | 2,414.5 KB (2.36 MB) | 3.25x |
| `WinRAR.exe` (GUI) | 3,275.7 KB (3.20 MB) | 4.41x |
| `7-Zip` CLI+GUI (`7zFM + 7z.dll + 7z`) | 3,392.5 KB (3.31 MB) | 4.57x |

### 2. Source Tree (`SourceTree`: 36.28 MB, 1,250 `.c/.h/.S` files, 10 module copies of `zstd`/`libdeflate` sources)

| Tool | Pack | Pack MB/s | Unpack | Unpack MB/s | Archive | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`farc .tar.zst` (`-l 3`)** | **0.085 s** | **427.6** | **0.366 s** | **99.1** | **0.76 MB** | **2.1%** |
| **`farc .tar.zst` (`--seekable`)** | **0.086 s** | **420.9** | **0.376 s** | **96.4** | **1.29 MB** | **3.5%** |
| **`farc .zip` (Deflate `-l 6`)** | **0.237 s** | **152.9** | **0.282 s** | **128.8** | 8.95 MB | 24.7% |
| `Win tar.exe .tar.zst` | 0.441 s | 82.3 | 0.665 s | 54.5 | 7.04 MB | 19.4% |
| `WinRAR .rar` (RAR5) | 1.799 s | 20.2 | 0.986 s | 36.8 | 8.34 MB | 23.0% |
| `7-Zip .zip` (`-mx=5`) | 1.919 s | 18.9 | 1.168 s | 31.1 | 8.72 MB | 24.0% |
| `WinRAR .zip` (`-afzip`) | 2.033 s | 17.8 | 2.029 s | 17.9 | 8.86 MB | 24.4% |
| `7-Zip .7z` (LZMA2) | 8.728 s | 4.2 | 0.877 s | 41.4 | **0.52 MB** | **1.4%** |

*Note: `farc .tar.zst` achieves 0.76 MB vs `tar.exe`'s 7.04 MB primarily because sorting entries by extension+basename clusters similar module files inside Zstd's 8 MB sliding window (similar to solid `.7z`).*

### 3. Single 100 MB C-Source Stream (`Big100MB_Real`: randomly sampled 4 KB slices from `zstd_compress.c`)

| Tool | Pack | Pack MB/s | Unpack | Unpack MB/s | Archive | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`farc .tar.zst` (`-l 3`)** | **0.124 s** | **805.8** | **0.103 s** | **968.7** | **1.17 MB** | **1.2%** |
| **`farc .tar.zst` (`--seekable`)** | **0.152 s** | **657.8** | **0.103 s** | **971.5** | 4.99 MB | 5.0% |
| `Win tar.exe .tar.zst` | 0.193 s | 517.1 | 0.117 s | 858.3 | 3.18 MB | 3.2% |
| **`farc .zip` (Deflate `-l 1`)** | **0.185 s** | **541.7** | **0.272 s** | **368.0** | 24.77 MB | 24.8% |
| **`farc .zip` (Deflate `-l 6`)** | **0.403 s** | **248.0** | **0.244 s** | **410.3** | 21.94 MB | 21.9% |
| `WinRAR .zip` (`-afzip`) | 2.043 s | 48.9 | 1.029 s | 97.2 | 21.46 MB | 21.5% |
| `Win tar.exe .zip` | 5.102 s | 19.6 | 0.433 s | 230.9 | 21.63 MB | 21.6% |
| `7-Zip .zip` (`-mx=5`)* | 16.005 s | 6.2 | 0.614 s | 162.9 | 20.79 MB | 20.8% |
| `WinRAR .rar` (RAR5) | 2.881 s | 34.7 | 0.159 s | 629.9 | **0.31 MB** | **0.3%** |
| `7-Zip .7z` (LZMA2) | 15.941 s | 6.3 | 0.197 s | 508.9 | 0.45 MB | 0.5% |

*\*7-Zip does not parallelize Deflate within a single file, so on a single 100 MB file `farc .zip` compares 4-core `libdeflate` chunks against 1-core 7-Zip Deflate.*

### 4. Mixed Project Backup (`Mixed60MB`: 51.77 MB, 765 files: source code + 30 MB incompressible random binary)

| Tool | Pack | Pack MB/s | Unpack | Unpack MB/s | Archive | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`farc .tar.zst` (`--seekable`)** | **0.107 s** | **484.0** | **0.307 s** | **168.5** | 30.97 MB | 59.8% |
| **`farc .tar.zst` (`-l 3`)** | **0.152 s** | **340.7** | **0.340 s** | **152.4** | **30.75 MB** | **59.4%** |
| `Win tar.exe .tar.zst` | 0.451 s | 114.9 | 0.684 s | 75.7 | 34.23 MB | 66.1% |
| `WinRAR .rar` (RAR5) | 3.233 s | 16.0 | 0.914 s | 56.6 | 35.00 MB | 67.6% |
| `7-Zip .7z` (LZMA2) | 9.576 s | 5.4 | 0.679 s | 76.2 | **30.52 MB** | **59.0%** |
| **`farc .zip` (Deflate `-l 6`)** | **0.398 s** | **130.0** | **0.190 s** | **273.0** | 35.37 MB | 68.3% |
| `7-Zip .zip` (`-mx=5`) | 1.339 s | 38.7 | 0.802 s | 64.6 | 35.23 MB | 68.1% |

### 5. Zero-Unpack Inspection Workflows (0 Bytes Written to Disk)

| Operation | Time | Effective Throughput |
| --- | ---: | ---: |
| **`farc grep --json` inside 36 MB `.zip` (1,250 files, 0 disk I/O)** | **0.057 s** | **632 MB/s** |
| **`farc grep --json` inside 36 MB Seekable `.tar.zst` (0 disk I/O)** | **0.058 s** | **621 MB/s** |
| Windows baseline: `7z x` to disk + PowerShell `Select-String` | 1.985 s | 18 MB/s (writes 36 MB temp) |
| **`farc cat --lines 1:50 --json` (1 file from 36 MB `.zip`)** | **0.041 s** | O(1) instant |
| **`farc t` on 100 MB Seekable `.zst` (4-core parallel XXH64 verify)** | **0.069 s** | **1,452 MB/s** |
| **`farc grep --json` inside 100 MB Seekable `.zst` (0 disk I/O)** | **0.041 s** | **2,435 MB/s** |

*(On Linux, `rg -z` and `ugrep -z` already cover compressed grep well; `farc` targets Windows workflows where those are not installed by default.)*

---

## Usage Examples

```powershell
# Standard ZIP (parallel AVX2 libdeflate + parallel single-file chunks)
.\farc.exe a backup.zip .\my_project

# Code-aware snapshot skipping .git, node_modules, .venv & .gitignore rules + JSON report
.\farc.exe a --code --json snapshot.tar.zst .\my_repo

# Dry-run plan before writing anything
.\farc.exe a --code --dry-run --json snapshot.tar.zst .\my_repo

# Official Seekable Zstd (parallel multi-core decode + fast grep, compatible with tar.exe / WinRAR / zstd)
.\farc.exe a --seekable logs.tar.zst .\logs
.\farc.exe a --seekable huge.jsonl.zst .\huge.jsonl

# Zero-unpack inspection directly in RAM (no temp files)
.\farc.exe l --json --max 50 backup.zip
.\farc.exe cat --lines 100:150 --json backup.zip my_project/src/main.c
.\farc.exe grep -i --max 20 --json logs.tar.zst "timeout"
.\farc.exe grep --max 10 --json huge.jsonl.zst '\"status\":500'

# Extract & verify integrity
.\farc.exe x backup.zip -o .\restored
.\farc.exe t --json logs.tar.zst
```

---

## Security, Caveats & Limitations

- **Fuzzed with libFuzzer under ASan+UBSan (`fuzz/`), scoped to farc's own parsers.** A Win32-on-POSIX shim (`fuzz/shim/`) lets the unmodified sources run on Linux; targets drive ZIP/TAR+PAX/Seekable-Zstd parsing and the pure helpers (with oracles). Findings are fixed and their crashing inputs kept in `fuzz/crashes_regress/` as permanent regression tests (see [`fuzz/README.md`](fuzz/README.md) for the finding log): ZIP64 EOCD-locator offset overflow (OOB read), PAX record-length integer overflow (SEGV), and an entry-name leak on truncated central directories — all fixed. Run `fuzz/run_campaign.sh 900` to re-verify. Third-party `libdeflate`/`zstd` are treated as trusted (fuzzed upstream). `test_and_bench.ps1` additionally runs **26 / 26** automated SHA-256, interop, and security tests (Zip-Slip `../`, NTFS ADS `:`, Win32 reserved device names, trailing dots/spaces, 1-byte corruption, 512 MB per-entry in-memory cap).
- **Supported formats:** `.zip` (Deflate / Zstd method 93 / Store), `.tar.zst`, and `.zst`. No `.7z`, `.rar` extraction, `.iso`, encryption, multi-volume archives, or GUI.
- **Platform:** Windows-only for now (`src/win_fs.c`). Unsigned MinGW binaries may trigger Windows SmartScreen until signed. Porting the OS/threading wrapper to POSIX (`pthreads`, `opendir`, `mmap`) is the planned next step.

---

## Build & Reproduce

Requires MinGW-w64 GCC on `PATH` (e.g., [w64devkit](https://github.com/skeeto/w64devkit) or MSYS2), or pass `-Gcc` / `-Ar` explicitly:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -RebuildLibs
powershell -ExecutionPolicy Bypass -File .\test_and_bench.ps1 -SkipBench     # 26 correctness/security/interop tests
powershell -ExecutionPolicy Bypass -File .\test_and_bench.ps1 -Runs 5        # Full benchmark suite (median of 5 runs)
```

## License

MIT License (see [`LICENSE`](LICENSE)). Bundles open-source `libdeflate` (MIT, see [`third_party/libdeflate/COPYING`](third_party/libdeflate/COPYING)) and `zstd` (BSD 3-Clause / GPLv2, see [`third_party/zstd/LICENSE`](third_party/zstd/LICENSE)).
