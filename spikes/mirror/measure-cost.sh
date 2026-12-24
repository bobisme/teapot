#!/usr/bin/env bash
# What the impersonate feature costs a cold release build of teapot today:
# CPU time, wall time, target size and the size of the program. The builds go
# one after the other into directories of their own under target/cost, which must
# not be there yet. sccache is off: with it the CPU time is that of its daemon.
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD/target/cost
mkdir "$out"
cd ../..
for features in none impersonate; do
    args=()
    if [ "$features" = impersonate ]; then args=(--features impersonate); fi
    printf '%s: ' "$features"
    CARGO_TARGET_DIR="$out/$features" RUSTC_WRAPPER="" /usr/bin/time -f '%e s wall, %U + %S s CPU, %M KiB largest process' \
        nice cargo build --offline --locked --release -p teapot -j 16 --timings "${args[@]}" \
        2>"$out/$features.log" || { tail -5 "$out/$features.log"; exit 1; }
    tail -1 "$out/$features.log"
    strip -o "$out/$features.stripped" "$out/$features/release/teapot"
    stat -c '    program %s bytes' "$out/$features/release/teapot"
    stat -c '    stripped %s bytes' "$out/$features.stripped"
    du -sm "$out/$features" | awk '{ print "    target " $1 " MB" }'
done
