#!/bin/sh
# Build the farc libFuzzer targets (ASan + UBSan + libFuzzer) on POSIX.
#
# farc's own sources and the Win32-on-POSIX shim are instrumented with
# ASan + UBSan + coverage; the bundled third_party libs (libdeflate, zstd)
# get ASan + coverage only (no UBSan) — the fuzz focus is farc's own code.
#
# Usage: ./build.sh            (objects into fuzz/build_obj, gitignored)
# Env:   CC=clang (default), extra flags via CFLAGS_EXTRA.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
obj="$here/build_obj"
CC=${CC:-clang}

command -v "$CC" >/dev/null 2>&1 || { echo "error: $CC not found (clang 14+ with libFuzzer runtime needed)" >&2; exit 1; }
mkdir -p "$obj"

# Sanitizer/instrumentation flags
APPF="-fsanitize=fuzzer-no-link,address,undefined"   # farc + shim
TPF="-fsanitize=fuzzer-no-link,address"              # third_party (no UBSan)
LINKF="-fsanitize=fuzzer,address,undefined"
CAPP="-std=c11 -O1 -g $APPF -fno-omit-frame-pointer"
CSHIM="-std=gnu11 -O1 -g $APPF -fno-omit-frame-pointer"
CTP="-O1 -g $TPF -DNDEBUG -fno-omit-frame-pointer"

INC="-I$here/shim -I$root/src -I$root/third_party/libdeflate -I$root/third_party/zstd/lib"

# ---- farc's own code (the fuzz subject) ----
for f in win_fs zip_engine tarzst_engine; do
    $CC $CAPP $INC -c "$root/src/$f.c" -o "$obj/app_$f.o"
done
$CC $CSHIM -I"$here/shim" -c "$here/shim/win_shim.c" -o "$obj/shim.o"

# ---- third_party: libdeflate ----
# build.ps1 uses x86/cpu_features.c on Windows/x64; pick the right arch here.
case "$(uname -m)" in
    aarch64|arm64) ldsuf=arm ;;
    *)             ldsuf=x86 ;;
esac
for f in deflate_compress deflate_decompress crc32 utils; do
    $CC $CTP -I"$root/third_party/libdeflate" -c "$root/third_party/libdeflate/lib/$f.c" -o "$obj/ld_$f.o"
done
$CC $CTP -I"$root/third_party/libdeflate" -c "$root/third_party/libdeflate/lib/$ldsuf/cpu_features.c" -o "$obj/ld_cpu_features.o"

# ---- third_party: zstd (same defines as build.ps1) ----
ZDEFS="-DZSTD_MULTITHREAD -DZSTD_LEGACY_SUPPORT=0 -DZSTD_DISABLE_ASM \
-DZSTD_NO_UNUSED_FUNCTIONS -DZSTD_STRIP_ERROR_STRINGS -DZSTD_NO_TRACE"
ZINC="-I$root/third_party/zstd/lib -I$root/third_party/zstd/lib/common"
for f in "$root"/third_party/zstd/lib/common/*.c \
         "$root"/third_party/zstd/lib/compress/*.c \
         "$root"/third_party/zstd/lib/decompress/*.c; do
    b=$(basename "$f" .c)
    $CC $CTP $ZDEFS $ZINC -c "$f" -o "$obj/zstd_$b.o"
done

CORE="$obj/shim.o $obj/app_win_fs.o $obj/app_zip_engine.o $obj/app_tarzst_engine.o \
$obj/ld_*.o $obj/zstd_*.o"

# ---- harnesses + seed generator ----
HARNESS_F="-std=gnu11 -O1 -g -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer $INC"
$CC $HARNESS_F -c "$here/fuzz_zip_container.c"    -o "$obj/harness_zip.o"
$CC $HARNESS_F -c "$here/fuzz_tarzst_container.c" -o "$obj/harness_tarzst.o"
$CC $HARNESS_F -c "$here/fuzz_zst_seekable.c"     -o "$obj/harness_zst.o"
$CC $HARNESS_F -c "$here/fuzz_helpers.c"          -o "$obj/harness_helpers.o"
$CC -std=c11 -O1 -g -fsanitize=address,undefined $INC -c "$here/gen_seeds.c" -o "$obj/gen_seeds.o"

$CC $LINKF -o "$here/fuzz_zip"     "$obj/harness_zip.o"     $CORE -lpthread
$CC $LINKF -o "$here/fuzz_tarzst"  "$obj/harness_tarzst.o"  $CORE -lpthread
$CC $LINKF -o "$here/fuzz_zst"     "$obj/harness_zst.o"     $CORE -lpthread
$CC $LINKF -o "$here/fuzz_helpers" "$obj/harness_helpers.o" $CORE -lpthread
$CC -fsanitize=address,undefined -o "$here/gen_seeds" "$obj/gen_seeds.o" $CORE -lpthread

echo "Built: fuzz_zip fuzz_tarzst fuzz_zst fuzz_helpers gen_seeds (in $here)"
