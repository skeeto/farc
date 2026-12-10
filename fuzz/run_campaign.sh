#!/bin/sh
# Run a libFuzzer campaign for every farc fuzz target, then replay all
# regression inputs and any crash artifacts found.
#
# Usage: ./run_campaign.sh [seconds_per_target] [target ...]
#   seconds_per_target  default 900 (15 min per target)
#   targets             default: zip tarzst zst helpers
#
# Each target runs WORKERS libFuzzer instances in parallel (shared corpus,
# per-instance artifact dir + log), targets sequentially — concurrent
# -jobs runs collide on fuzz-N.log names and console output.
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

if [ ! -x ./gen_seeds ]; then sh ./build.sh; fi

# Leaks are findings: LeakSanitizer on by default, opt out for coverage runs
LEAK_FLAG=""
[ "${FARC_FUZZ_NO_LEAKS:-0}" = "1" ] && LEAK_FLAG="-detect_leaks=0"

# Fresh seeds (deterministic archives made by farc's own create paths)
rm -rf seeds
./gen_seeds seeds >/dev/null

max_len() {
    case "$1" in
        zip)     echo 65536 ;;
        tarzst)  echo 131072 ;;
        zst)     echo 65536 ;;
        helpers) echo 16384 ;;
    esac
}

# Copy the seed archives relevant to a target into its corpus (once).
seed_corpus() {
    t=$1
    mkdir -p "corpus/$t"
    for s in seeds/seed*; do
        [ -f "$s" ] || continue
        case "$t" in
            zip)     case "$s" in *seed.zip) cp -n "$s" "corpus/$t/" 2>/dev/null || true ;; esac ;;
            tarzst)  case "$s" in *seed.tar.zst) cp -n "$s" "corpus/$t/" 2>/dev/null || true ;; esac ;;
            zst)     case "$s" in *seed.zst) cp -n "$s" "corpus/$t/" 2>/dev/null || true ;; esac ;;
            helpers) ;;
        esac
    done
}

for t in $TARGETS; do
    bin="./fuzz_$t"
    [ -x "$bin" ] || { echo "missing binary $bin; run ./build.sh" >&2; exit 1; }
    mkdir -p "crashes/$t"
    seed_corpus "$t"
    echo "=== campaign: $t (${SECS}s x ${WORKERS} workers) ==="
    i=0
    while [ "$i" -lt "$WORKERS" ]; do
        "$bin" "corpus/$t" "crashes/$t" \
            -artifact_prefix="crashes/$t/" \
            -max_len="$(max_len "$t")" -timeout=10 \
            -rss_limit_mb=2560 -malloc_limit_mb=1024 \
            ${LEAK_FLAG} \
            -max_total_time="$SECS" -print_final_stats=1 \
            >"fuzz_${t}_$i.log" 2>&1 &
        i=$((i + 1))
    done
    wait
    n=$(find "crashes/$t" -type f 2>/dev/null | wc -l)
    echo "=== $t done: $(ls corpus/$t | wc -l) corpus files, $n artifact(s) ==="
done

echo
echo "=== regression replay (fuzz/crashes_regress + saved artifacts) ==="
fail=0
replay() { # $1 = binary, $2 = input file
    if "$1" "$2" >/dev/null 2>&1; then
        echo "PASS $2"
    else
        echo "FAIL $2  <-- still crashes; triage this first"
        fail=1
    fi
}
for f in crashes_regress/*; do
    [ -f "$f" ] || continue
    case "$(basename "$f")" in
        zip-*)     replay ./fuzz_zip "$f" ;;
        tarzst-*)  replay ./fuzz_tarzst "$f" ;;
        zst-*)     replay ./fuzz_zst "$f" ;;
        helpers-*) replay ./fuzz_helpers "$f" ;;
        *) echo "SKIP (unknown target prefix): $f" ;;
    esac
done

for c in $(find crashes -type f 2>/dev/null); do
    case "$c" in
        */zip/*)     replay ./fuzz_zip "$c" ;;
        */tarzst/*)  replay ./fuzz_tarzst "$c" ;;
        */zst/*)     replay ./fuzz_zst "$c" ;;
        */helpers/*) replay ./fuzz_helpers "$c" ;;
    esac
done

if [ "$fail" -ne 0 ]; then
    echo "RESULT: findings present (see crashes/ and the FAIL lines above)"
    exit 1
fi
echo "RESULT: clean — no crashes, all regressions pass"
