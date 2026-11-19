#!/usr/bin/env bash
# Spike 2 measurement runs, exactly as recorded in RESULTS.md.
# Each harness run writes runs/<name>.{txt,samples.csv,proc.csv,screen.txt,stderr}
# and the TUI writes runs/<name>.stats on exit.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
mkdir -p runs
H=./target/release/harness
T=./target/release/s2

# Mark 1 and 2: 5,000 events/s, list following the tail, 40 s window.
$H --warmup 5 --duration 40 --keys cursor --out runs/A-cursor -- $T --rate 5000 --tick-ms 33 --stats runs/A-cursor.stats
$H --warmup 5 --duration 40 --keys filter --out runs/A-filter -- $T --rate 5000 --tick-ms 33 --stats runs/A-filter.stats
$H --cols 320 --rows 90 --warmup 5 --duration 40 --keys cursor --out runs/A-cursor-320x90 -- $T --rate 5000 --tick-ms 33 --stats runs/A-cursor-320x90.stats

# Mark 3: stalls (10 s, starting 10 s into a 30 s window).
for k in ui noread writer; do
  $H --warmup 5 --duration 30 --keys cursor --stall $k --stall-at 10 --out runs/B-stall-$k -- $T --rate 5000 --tick-ms 33 --stats runs/B-stall-$k.stats
done
# Contrast: one message per event (no acknowledgement), UI stalled.
$H --warmup 5 --duration 30 --keys cursor --stall ui --stall-at 10 --out runs/C-naive-stall-ui -- $T --rate 5000 --tick-ms 33 --naive --prefill 0 --stats runs/C-naive-stall-ui.stats
# Ring smaller than the stall's backlog: exercises the snapshot reload path.
$H --warmup 5 --duration 30 --keys cursor --stall ui --stall-at 10 --out runs/D-gap-stall-ui -- $T --rate 5000 --tick-ms 33 --store-cap 20000 --prefill 20000 --stats runs/D-gap-stall-ui.stats

# Does a subscription message wake the loop? Sparse events, no input.
for t in 0 33; do
  $H --warmup 2 --duration 30 --keys none --wake --trace runs/E-wake-tick$t.trace --out runs/E-wake-tick$t -- $T --sparse --prefill 50 --tick-ms $t --trace runs/E-wake-tick$t.trace --stats runs/E-wake-tick$t.stats
done
# Experiment: SIGWINCH to self after each Dirty (ftui-tty polls a SIGWINCH pipe).
$H --warmup 2 --duration 30 --keys none --wake --trace runs/E-wake-tick0-winch.trace --out runs/E-wake-tick0-winch -- $T --sparse --prefill 50 --tick-ms 0 --winch-wake --trace runs/E-wake-tick0-winch.trace --stats runs/E-wake-tick0-winch.stats
