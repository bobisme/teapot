#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p artifacts
target=$(mktemp -d)
cleanup() {
    rm -rf "$target"
}
trap cleanup EXIT

rss_log="$PWD/artifacts/rustc-rss.log"
build_log="$PWD/artifacts/cold-build.log"
time_log="$PWD/artifacts/cold-build-time.log"
: >"$rss_log"

/usr/bin/time -f 'elapsed=%e cargo_max_rss_kib=%M' -o "$time_log" \
    env CARGO_TARGET_DIR="$target" \
    RUSTC_WRAPPER="$PWD/rustc-time-wrapper.sh" \
    RUSTC_RSS_LOG="$rss_log" \
    cargo build --release --offline --bins >"$build_log" 2>&1

peak=$(sort -k2,2n "$rss_log" | tail -1)
printf 'cold build: %s\n' "$(cat "$time_log")"
printf 'peak rustc: crate=%s rss_kib=%s\n' ${peak:-unknown 0}
printf 'Evidence copied to spikes/impersonate/artifacts/ (gitignored).\n'


