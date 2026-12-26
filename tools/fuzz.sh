#!/bin/bash
# Fuzz every target (or the named ones) for a number of seconds each, one after the other.
#
#   tools/fuzz.sh SECONDS OUTDIR [TARGET...]
#
# PYTHON names the interpreter that has Atheris (default: python3). OUTDIR gets one directory a target: `crashes/` with
# the inputs that broke it, `corpus/` with what the fuzzer found worth keeping, and `log`. A target that breaks does not
# keep the others from running; the exit status is 1 when any did.
set -euo pipefail
[ $# -ge 2 ] || { sed -n '4p' "$0" >&2; exit 2; }
seconds=$1
out=$(realpath -m "$2")
shift 2
cd "$(dirname "$0")/.."
python=${PYTHON:-python3}
[ $# -gt 0 ] || mapfile -t targets < <("$python" -c 'from fuzz import engine; print(*engine.targets(), sep="\n")')
[ $# -eq 0 ] || targets=("$@")
[ "${#targets[@]}" -gt 0 ] || { echo "no targets" >&2; exit 1; }
# Some targets write their input to a file for the reader: in memory that costs nothing.
if [ -z "${TMPDIR:-}" ] && [ -w /dev/shm ]; then export TMPDIR=/dev/shm; fi

broken=()
for t in "${targets[@]}"; do
    dir=$out/$t
    mkdir -p "$dir/crashes" "$dir/corpus"
    echo "== $t, $seconds s"
    # -timeout: an input that takes 10 s is a hang. The outer limit is for a fuzzer that does not stop by itself.
    if timeout -k 10 $((seconds + 120)) "$python" -m "fuzz.$t" "$dir/corpus" "fuzz/corpus/$t" \
            "-dict=fuzz/dictionaries/$t.dict" "-max_total_time=$seconds" -timeout=10 -max_len=8192 \
            "-artifact_prefix=$dir/crashes/" -print_final_stats=1 > "$dir/log" 2>&1; then
        grep -a '^stat::number_of_executed_units' "$dir/log"
    else
        echo "$t broke (exit $?):"
        tail -n 60 "$dir/log"
        broken+=("$t")
    fi
done
[ "${#broken[@]}" -eq 0 ] || { echo "broken: ${broken[*]}"; exit 1; }
