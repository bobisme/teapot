# M2 adaptive tick: measurements and decision (bn-381)

Decision of 2026-11-19 (owner): the TUI tick is **33 ms** while flows are arriving or within one second of input, and **250 ms** when idle. This note confirms the numbers by measurement. They hold: idle CPU at 250 ms is 0.2 to 0.3 % of one core, under the 1 % mark, so nothing goes back to the owner.

## Implementation

- `crates/teapot-tui/src/app/tick.rs`: `Tick`, a pure state machine over `Instant` and the bridge's Dirty count; `around` wraps every `Msg::Event` in `App::update`.
- First period: `init` returns `Cmd::Tick(250 ms)`.
- Any key, mouse or paste event starts a one-second hold at 33 ms. A Dirty (`app.bridge().dirties()` moved) switches to 33 ms on the event itself, so the first engine event does not wait for another tick.
- Only a tick switches back to 250 ms, and only when no Dirty came since the previous tick and the hold is over. So a Dirty between every pair of ticks keeps 33 ms, and the last burst costs one extra 33 ms tick.
- `Cmd::Tick` is sent only when the period changes, because the runtime restarts its tick timer on every `Cmd::Tick`.
- Each tick also calls `app.keymap.tick(now)`, so a half-typed chord expires without a next key (comment from bn-1vd). An action a tick fires is sent back as `Msg::Action`.
- Not done: the old description's extra 33 ms triggers (a request in flight, intercept with paused flows, a live job). The 2026-11-19 decision replaced them with "arriving or within one second of input". Intercept pauses and jobs already produce Dirty through the bridge when their rows change. Toast timing (`tick(dt)`) belongs to bn-2kd, which reads the tick from the same `Event::Tick`.

## Can a tick skip the redraw?

No, not in 0.7.0. `ftui-runtime-0.7.0/src/program.rs` (around line 5951) calls `update(Event::Tick)` and then `mark_dirty()` unconditionally, whatever `update` returns. The model cannot say "nothing changed". The only lever is the tick period, which is why the idle period matters. A later ftui may allow it.

## Method

- Harness: spike 2's pty harness, `--wake` mode (`spikes/s2/src/bin/harness.rs`, built release from `spikes/s2`). It runs the TUI on a pseudo-terminal, reads the output through an independent `vt100` emulator, and takes produce-to-paint as the time from an engine event's birth (CLOCK_MONOTONIC, written to a trace file) to the first complete DEC 2026 frame that shows its id.
- Load: sparse engine events, one every 300 to 700 ms (random), no input, 40 s window after 2 s warm-up, n = 85 per run. CPU from `/proc/<pid>/stat` over the window, whole process.
- Machine: AMD Ryzen Threadripper 9970X (32 cores), Linux 7.2.8-arch1-2, rustc 1.100.0, release build, `TERM_PROGRAM=Ghostty` (DEC 2026 on). Other workers were building at the same time, so the machine was not quiet; CPU is per process.
- Sizes: 160x48 and 320x90.
- **What was measured on.** The M2 binary (`bin/tui.rs`, bn-1nb) and the flow table (bn-3gx) were not merged when this ran, so the numbers come from the spike 2 TUI (a flow table with a status line, redrawn on every tick) with a fixed `--tick-ms`. That TUI draws a list at the same size as the real Flows view, but not the real message pane. The adaptive switching itself is tested in the simulator (`tests/sim/tick.rs`) and with virtual time (`src/app/tick.rs`). Re-run the commands below on the real binary once it exists; the CPU figure at 250 ms has a margin of three to five times.

Commands (from `spikes/s2`, after `cargo build --release`):

```sh
H=./target/release/harness; T=./target/release/s2
$H --cols 160 --rows 48 --warmup 2 --duration 40 --keys none --wake --trace X.trace --out X -- $T --sparse --prefill 50 --tick-ms <0|33|100|250|500> --trace X.trace --stats X.stats
```

`--tick-ms 0` is no tick: the loop wakes on its 100 ms poll timeout.

## Results

Idle CPU is % of one core, whole process. Latency is engine event to complete frame, in ms.

| Size | Tick | Idle CPU | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| 160x48 | none (100 ms poll) | 0.7 % | 53.8 | 96.1 | 100.4 | 101.5 |
| 160x48 | 33 ms | 2.2 % | 17.6 | 31.8 | 34.1 | 34.2 |
| 160x48 | 100 ms | 0.6 % | 53.3 | 95.0 | 97.5 | 99.6 |
| 160x48 | **250 ms** | **0.2 %** | 144.9 | 244.7 | 248.1 | **248.2** |
| 160x48 | 500 ms | 0.1 % | 260.4 | 499.9 | 501.5 | 502.2 |
| 320x90 | none (100 ms poll) | 0.7 % | 56.7 | 94.4 | 96.6 | 100.4 |
| 320x90 | 33 ms | 2.6 % | 16.8 | 31.9 | 32.9 | 33.7 |
| 320x90 | 100 ms | 0.7 % | 59.0 | 98.6 | 102.8 | 104.9 |
| 320x90 | **250 ms** | **0.3 %** | 141.5 | 245.8 | 248.5 | **248.7** |
| 320x90 | 500 ms | 0.2 % | 231.1 | 453.9 | 487.1 | 491.0 |

## Reading

- Idle CPU at 250 ms: 0.2 % (160x48) and 0.3 % (320x90). The mark is under 1 %. Met. Active CPU at 33 ms is 2.2 and 2.6 %.
- Worst-case delay from an engine event to the screen while idle equals the idle period: max 248.2 ms at 160x48 and 248.7 ms at 320x90 for a 250 ms tick. Latency is uniform between 0 and the period, as spike 2 found. With the adaptive rule the first event is handled at the next wake (at most 250 ms away) and the loop is at 33 ms from then on, so only the first event of a burst waits that long. A key wakes the loop at once.
- 250 ms costs about a tenth of the 33 ms tick (0.2 versus 2.2 %) and is cheaper than the no-tick 100 ms poll (0.7 %), because the poll timeout also redraws.
- 500 ms would save 0.1 point more and double the wait; not worth it.

## Plan edit to file (sections 10.3 and 16.4)

Replace "idle tick period: open" with: "Tick 33 ms while flows arrive or within 1 s of input, 250 ms otherwise (bn-381, notes/m2-tick.md): idle CPU 0.2 to 0.3 % of one core, worst-case engine-to-paint delay while idle 249 ms. 0.7.0 marks every tick dirty, so a tick cannot skip the redraw." The lead files the plan edit; this worker does not edit `notes/plan.md`.
