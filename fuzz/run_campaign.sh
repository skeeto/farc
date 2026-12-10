#!/bin/sh
# Run a libFuzzer campaign for every farc fuzz target, then replay all
# regression inputs and any crash artifacts found.
#
# Usage: ./run_campaign.sh [seconds_per_target] [target ...]
#   seconds_per_target  default 900 (15 min per target)
#   targets             default: zip tarzst zst helpers
#
# Targets run sequentially (concurrent -jobs runs collide on fuzz-N.log
# names and console output). Each target uses -workers=W -jobs=2W.
#
# Env:
#   FARC_FUZZ_NO_LEAKS=1  run with -detect_leaks=0 (leaks are findings by default)
#   WORKERS=N             override worker count (default: half the cores)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

SECS=${1:-900}
shift 2>/dev/null || true
TARGETS=${@:-"zip tarzst zst helpers"}

WORKERS=${WORKERS:-$(( $(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc) / 2 ))}
[ "$WORKERS" -ge 1 ] || WORKERS=1

# Build if binaries are missing
if [ ! -x ./gen_seeds ]; then sh ./build.sh; fi

# Fresh seeds (deterministic archives made by farc's own create paths)
rm -rf seeds
./gen_seeds seeds

# Per-target libFuzzer limits
max_len() {
    case "$1" in
        zip)     echo 65536 ;;
        tarzst)  echo 131072 ;;
        zst)     echo 65536 ;;
        helpers) echo 16384 ;;
    esac
}

LEAK_FLAG=""
[ "${FARC_FUZZ_NO_LEAKS:-0}" = "1" ] && LEAK_FLAG="-detect_leaks=0"

for t in $TARGETS; do
    bin="./fuzz_$t"
    [ -x "$bin" ] || { echo "missing binary $bin; run ./build.sh" >&2; exit 1; }
    mkdir -p "corpus/$t" "crashes/$t"
    # seed the corpus once with the valid archives
    for s in seeds/seed*; do [ -f "$s" ] && cp -n "$s" "corpus/$t/" 2>/dev/null || true; done
    case "$t" in
        helpers) ;;  # helpers target takes raw helper bytes, not archives
        zip)     rm -f "corpus/$t/seed.tar.zst" "corpus/$t/seed_seek.tar.zst" "corpus/$t/seed.zst" "corpus/$t/seed_seek.zst" ;;
        tarzst)  rm -f "corpus/$t/seed.zip" "corpus/$t/seed.zst" "corpus/$t/seed_seek.zst" ;;
        zst)     rm -f "corpus/$t/seed.zip" "corpus/$t/seed.tar.zst" "corpus/$t/seed_seek.tar.zst" ;;
    esac
    echo "=== campaign: $t (${SECS}s, workers=$WORKERS) ==="
    "$bin" "corpus/$t" "crashes/$t" \
        -max_len="$(max_len "$t")" -timeout=10 \
        -rss_limit_mb=2560 -malloc_limit_mb=1024 \
        $LEAK_FLAG \
        -max_total_time="$SECS" -workers="$WORKERS" -jobs=$((WORKERS * 2)) \
        -print_final_stats=1 || true
done

echo
echo "=== regression replay (fuzz/crashes_regress + new artifacts) ==="
fail=0
for f in crashes_regress/*; do
    [ -f "$f" ] || continue
    case "$(basename "$f")" in
        zip-*)    bin=./fuzz_zip ;;
        tarzst-*) bin=./fuzz_tarzst ;;
        zst-*)    bin=./fuzz_zst ;;
        helpers-*) bin=./fuzz_helpers ;;
        *) echo "SKIP (unknown target prefix): $f"; continue ;;
    esac
    if "$bin" "$f" >/dev/null 2>&1; then
        echo "PASS $f"
    else
        echo "FAIL $f  <-- still crashes; triage this first"
        fail=1
    fi
done

found=$(find crashes -type f 2>/dev/null | wc -l)
if [ "$found" -gt 0 ]; then
    echo
    echo "$found crash artifact(s) under fuzz/crashes/ — triage:"
    find crashes -type f | while read -r c; do
        echo "--- $c"
        # print the SUMMARY line of a replay for quick attribution
        case "$c" in
            */zip/*)     ./fuzz_zip "$c" 2>&1 | grep -m1 -aE "SUMMARY:|ERROR:" || true ;;
            */tarzst/*)  ./fuzz_tarzst "$c" 2>&1 | grep -m1 -aE "SUMMARY:|ERROR:" || true ;;
            */zst/*)     ./fuzz_zst "$c" 2>&1 | grep -m1 -aE "SUMMARY:|ERROR:" || true ;;
            */helpers/*) ./fuzz_helpers "$c" 2>&1 | grep -m1 -aE "SUMMARY:|ERROR:" || true ;;
        esac
    done
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    echo "RESULT: findings present (see above)"
    exit 1
fi
echo "RESULT: clean — no crashes, all regressions pass"
