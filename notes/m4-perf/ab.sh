#!/usr/bin/env bash
# notes/m4-perf.md, part A: the lua-bench proxied scenarios, before and after,
# interleaved A, B, A, B, ... (release lab test binaries).
# Usage: notes/m4-perf/ab.sh <pairs> [out-dir]   (from the repository root)
# Env: BIN (dir holding lab-before and lab-after, default target/scratch/m4-perf/bin),
# LUA_BENCH_ONLY, LUA_BENCH_ROUNDS, LUA_BENCH_SECS (defaults below). Needs `oha`.
set -u
pairs=${1:-6}
out=${2:-target/scratch/m4-perf/ab}
bin=${BIN:-target/scratch/m4-perf/bin}
mkdir -p "$out"
export LUA_BENCH_ONLY=${LUA_BENCH_ONLY:-no-script,five-unmatched,edits-header}
export LUA_BENCH_ROUNDS=${LUA_BENCH_ROUNDS:-1}
export LUA_BENCH_SECS=${LUA_BENCH_SECS:-4}
for i in $(seq 1 "$pairs"); do
  for side in before after; do
    "$bin/lab-$side" lua_bench::proxied --ignored --nocapture --test-threads=1 \
      > "$out/$side-$i.log" 2>&1
    echo "pair $i $side exit=$?"
  done
done
echo "exit=done"
