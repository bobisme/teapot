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

## Real TUI key-to-paint attempt (bn-3ae3, 2026-11-23)

The real release binary can now be measured with the spike PTY harness's
`--paint-marker` option. It sets `TEAPOT_DEBUG_PAINT=1` only for the child;
the TUI shows a fixed-width key counter in the status row after drawing all
overlays. It is absent by default. Each terminal key event increments the
counter before routing (including overlay keys); a complete DEC 2026 frame
carrying the counter is the observation. The harness stops after a timeout
rather than associating a late key with a later write. It also retains split
frame terminators across reads. The driver sends one key at a time, so these
measurements do not characterize queued-key throughput.

**Result: the 100k-row / sustained 5,000 events/s acceptance is not met.**
The project began with 100,000 persisted flows, but the real attachment's
`SNAPSHOT_ROWS` limits the initial view to 10,000 rows. This run did not
establish that the TUI held 100,000 rows; gaps may replace its view with a
fresh 10,000-row snapshot. An independent `flows tail --json` observer saw
179,717 completed-flow rows over 45.02 s, approximately 3,992/s, with no gap
item reported to that observer. That is not proof that the TUI received all
those rows. Traffic was 179,885 successful HTTP 200 requests in 45 s (oha
3,999 requests/s); the requested sustained 5,000 events/s for 30 seconds was
not established. The machine was shared (the preceding corpus generation
reported load 42 and CPU pressure some avg10 1.67%).

At 160x48, 231 serialized cursor-key samples during the load window had
p50 20.74 ms, p95 51.47 ms, p99 107.68 ms and max 223.15 ms; no key
timed out. Of these, 72 had at least 5,000 independently observed flow rows
in the one second immediately preceding the key write: p95 35.07 ms, max
37.50 ms. These qualifying samples are intermittent, not a sustained
30-second run, and are not evidence of the full acceptance condition. The
observer's timestamp is when its CLI receives a row; key timestamps have
1 ms precision in the CSV. The same real binary and persisted project with
no offered traffic had 292 samples, p50 1.04 ms, p95 1.43 ms, p99 2.08 ms
and max 6.61 ms. This is an idle reference, not a before/after comparison:
before this change the real TUI exposed no counter. The earlier 6.876 ms
simulator p95 in `notes/m6-perf-baseline.md` is a different test and cannot
be compared as a real-PTY baseline.

### Paginated 100k replay (2026-11-25)

On main `9c7a78eb3faf` with `bn-zff1` merged, all sampled real release paints
had 100,000 rows resident. The measurements used a 160×48 PTY, alternating
cursor keys one at a time with a 50–149 ms gap, and DEC 2026 synchronized
frame endings. The driver sent ordinary loopback GETs at 128 concurrent
connections for 45 seconds, starting 10 seconds before the 30-second sampling
window. The idle run used the same fixture and sampling window with zero
offered requests. The fixture has 100,000 persisted summary rows and no seeded
bodies. The host was a shared AMD Ryzen Threadripper 9970X running Linux
7.2.8-arch1-2, with `oha 1.14.0`. One-minute load averages at launch were 19.35,
9.33, and 9.87 for the three runs, respectively.

| Run | Keys | p50 | p95 | p99 | Max | Missed | Independently observed completions/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Load | 291 | 0.95 ms | 5.59 ms | 5.92 ms | 8.47 ms | 0 | 5,000–7,068 for all 30 bins |
| Diagnostic repeat | 290 | 0.93 ms | 5.80 ms | 7.95 ms | 8.65 ms | 0 | 5,000 or more in 28 of 30 bins, 3,631 and 3,967 in the other two |
| Idle | 292 | 0.95 ms | 1.22 ms | 1.32 ms | 1.81 ms | 0 | 0 |

The first run's `flows tail` observer saw all 286,733 HTTP 200 completions and
reported zero gaps. During the keyed window, the TUI's store stayed on the
same epoch and advanced only 3,648 sequence positions, then plateaued. The
diagnostic repeat recorded 70 source gaps and saw the TUI reloading during
235 of 290 sampled paints, with the old 100,000-row store still resident.
That store advanced 3,072 positions, about 103 fresh positions/s across the
sampled interval. The independent observer saw 288,796 completions with zero
reported gaps out of 289,124 generator HTTP 200 responses. The idle run
held steady at epoch 1 with zero gaps and no sampling during loading.

The 50 ms p95 target was met while the engine captured at the requested rate
in the first run. The 5,000 applied rows/s through the TUI bridge target was
**not met**. Low paint latency on a resident snapshot cannot qualify the live
update workload. The attach code bounds its change queue and restarts after a
gap. This run does not isolate the bottleneck among the change stream, lookup
batches, and view-store apply. `bn-1xjo` tracks measuring and fixing that
path before repeating the latency test under qualified bridge load.

Reproduce in the measurement workspace. Use new directories on disk for the
disposable project and evidence. The script runs local child processes and
retains the project, samples, completion timestamps, and diagnostics.

```sh
cargo build --release --locked -p teapot -p teapot-testbed
cargo build --release --locked --manifest-path spikes/s2/Cargo.toml --bin harness
python3 notes/m6-paint-measure.py . target/paint-project target/paint-run
python3 notes/m6-paint-measure.py . target/paint-idle-project target/paint-idle --idle
```

The optional marker reports the key counter, row count, store epoch, end of
the store sequence, source gaps, and loading flag. The report counts unique
completed rows using the independent observer's receipt timestamp and
reports the same-epoch bridge advance separately. Per-second bridge bins
use the first and last paints inside each bin and therefore give a lower
bound. A new epoch can advance the sequence by a full snapshot, so deltas
across epochs cannot qualify live throughput. Terminal frame receipt is the
endpoint, so these figures exclude a physical emulator's display latency.

The diagnostic and idle runs used release `teapot` SHA-256
`889fed7c6a681699e141c1bbfc2d2dcb23db91b0f257e39f8c904648c8d090ba`,
testbed SHA-256
`abfbe5edbed6d0dac15ffcc766cac3b6f26ec4dc86c0fdf105af834cd85b476f`,
and harness SHA-256
`48265fcc04231fcf8b861dadc5ff86ae2417211d519452c21e63483c2f2ff322`.
The first witness used the initial row/sequence marker without gap and
loading fields, with `teapot` SHA-256
`2be66961322a37547e56aaa1b2989a94b88c64c003807f86fcaa3a0b7703d77a`.
