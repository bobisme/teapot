#!/usr/bin/env bash
# notes/m4-perf.md, part A: the lua-bench proxied scenarios, before and after,
# interleaved A, B, A, B, ... (release test binaries that contain lua_bench).
# Usage: notes/m4-perf/ab.sh <pairs> [out-dir]   (from the repository root)
# Env: BIN (dir holding lab-before and lab-after, default target/scratch/m4-perf/bin),
# LUA_BENCH_ONLY, LUA_BENCH_ROUNDS, LUA_BENCH_SECS (defaults below). Needs `oha`.
set -euo pipefail
pairs=${1:-6}
out=${2:-target/scratch/m4-perf/ab}
bin=${BIN:-target/scratch/m4-perf/bin}
test_name=lua_bench::proxied_requests
if [[ ! $pairs =~ ^[1-9][0-9]*$ ]]; then
  echo "ab.sh: pairs must be a positive integer" >&2
  exit 2
fi

for side in before after; do
  binary="$bin/lab-$side"
  if ! selection=$("$binary" "$test_name" --ignored --list --format terse --exact) ||
    [[ $selection != "$test_name: test" ]]; then
    echo "ab.sh: $binary must contain exactly one ignored $test_name test" >&2
    exit 1
  fi
done

mkdir -p "$out"
export LUA_BENCH_ONLY=${LUA_BENCH_ONLY:-no-script,five-unmatched,edits-header}
export LUA_BENCH_ROUNDS=${LUA_BENCH_ROUNDS:-1}
export LUA_BENCH_SECS=${LUA_BENCH_SECS:-4}
for i in $(seq 1 "$pairs"); do
  for side in before after; do
    log="$out/$side-$i.log"
    if ! "$bin/lab-$side" "$test_name" --exact --ignored --nocapture --test-threads=1 > "$log" 2>&1 ||
      ! grep -Eq '^  round [0-9]+ .+ req/s' "$log"; then
      echo "ab.sh: pair $i $side did not produce a benchmark result; see $log" >&2
      exit 1
    fi
    echo "pair $i $side exit=0"
  done
done
echo "exit=done"
