#!/usr/bin/env bash
# notes/m4-perf.md, part B: time a teapot command N times.
# Usage: notes/m4-perf/t.sh <runs> <teapot args...>   (from the repository root)
# Prints the load average, then per run: wall seconds, peak RSS in KB, exit code;
# then the shape of the last JSON answer.
# Env: S (scratch dir, default target/scratch/m4-perf), TEAPOT (the binary,
# default target/release/teapot), RUNTIME_DIR (a SHORT path: the control
# socket path is at most 107 bytes; default /tmp/tp-perf-rt, an empty dir).
set -u
S=${S:-target/scratch/m4-perf}
T=${TEAPOT:-target/release/teapot}
X=$S/xdg
mkdir -p "$S" "$X"
export XDG_CONFIG_HOME=$X/config XDG_DATA_HOME=$X/data XDG_STATE_HOME=$X/state XDG_CACHE_HOME=$X/cache
export XDG_RUNTIME_DIR=${RUNTIME_DIR:-/tmp/tp-perf-rt}
mkdir -p -m 700 "$XDG_RUNTIME_DIR"
runs=$1; shift
echo "load: $(cut -d' ' -f1-3 /proc/loadavg)"
for i in $(seq "$runs"); do
  /usr/bin/time -f "%e %M" -o "$S/time.txt" "$T" "$@" --json > "$S/out.json" 2> "$S/err.txt"
  rc=$?
  echo "run $i: $(cat "$S/time.txt") (s, KB) exit=$rc"
done
python3 -I -c '
import json,sys
d=json.load(open(sys.argv[1]))
def summ(v):
    if isinstance(v,list): return f"list[{len(v)}]"
    if isinstance(v,dict): return {k:summ(x) for k,x in v.items()}
    return v
print(json.dumps(summ(d))[:1500])' "$S/out.json"
