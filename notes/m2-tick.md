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

### Store fast-path follow-up (2026-11-25; unqualified)

On main `1efe0bdfb095` with the `bn-1xjo` workspace patch, the store avoids
scanning both ID indexes on every append and avoids a row scan for an empty
removal set. An oversized append also drops all older rows before skipping
sequence numbers; otherwise their positions and index entries can disagree.
The store's focused tests cover trimming, duplicate IDs, empty removals,
oversized batches and cursor behavior. The stalled-refilter generation,
gap/overflow invalidation, and recovery-during-page tests passed; the gap
tests use controlled seams and do not establish recovery under live load.
These changes do not by themselves establish bridge throughput.

For a store-only release measurement, set `TEAPOT_STORE_BENCH_LOG` to a new
file such as `target/bridge-store-bench.txt` and run
`cargo test --locked -j 2 --release -p teapot-tui --lib bridge::store::tests::measure_monotone_apply_at_100k -- --ignored`.
With 100,000 initial rows and 1,500 preconstructed batches of 100 increasing
IDs, this run applied 150,000 rows in 35.269 ms (4.25 million rows/s). It
checks final IDs, sequence, epoch, and index sizes. It excludes allocation of
the input rows, stream transport, engine lookup, fencing, out-of-order IDs,
and UI work, and therefore is not an end-to-end throughput result.

The same release PTY procedure above was repeated with the existing 45-second
loopback fixture. The host load average at startup was 16.0; test compilation
overlapped warmup. The observed 30 one-second completion bins ranged from
2,067 to 7,035/s and several fell below 5,000/s. The independent tail saw
251,721 distinct completions and no tail gaps. The TUI held 100,000 sampled
rows but reported 59 source gaps, 230 of 290 key paints while loading, and an
end sequence of 105,300 to 108,564 in the one sampled epoch. The latter is
not a count of distinct applied IDs. The sampled TUI RSS peaked at 184,848
KiB; this is a one-second sampled peak, not a process high-water measurement.
The 290 key-to-paint samples were p50 0.81 ms, p95 6.17 ms, p99 9.62 ms,
max 10.60 ms, with zero missed keys. Neither throughput nor latency under
qualified bridge load passed. The run did not measure backlog or separately
exercise intentional gap recovery. Results and per-second bins are retained
in `target/bn-1xjo-paint-run/`; they are local build artifacts.

The release binaries had SHA-256 `e18fe0bade9c5a94dfcaa0e64acc935b2242037824b4a4b2f77424f84a33efbb`
(teapot), `6fdf677dea29e082f376207514f9912567bc8b8188a749460571976e47bc06a4`
(testbed), and `31799dc435e7e0abd925167516c215697394cb099854326236504eac5e6e879f`
(harness). Reproduce using the commands above and fresh project/output paths.
This evidence does not isolate stream, lookup, and apply costs; additional
stage counters and distinct-ID evidence remain necessary before qualification.

### Instrumented live bridge baseline (2026-11-25)

With the same `1efe0bdfb095` store changes and the opt-in trace enabled,
the independent tail observed 5,537–7,537 completions/s in all 30 seconds.
The persisted fixture later confirmed all 300,497 HTTP 200 responses,
with 5,534–7,541 recorded completions/s in those bins.
The display received 62 socket outbox gaps and one pending-ID overflow in
the window. Neither follower saw a bus-ring gap. Both followers reported
77 socket gaps and one pending-ID overflow across the full run. This
explains why restarts persisted after the first 100,000-ID pending overflow.
The display kept 100,000 rows visible and showed loading on 214 of 291
key paints. The uninterrupted prefix applied 448–512 distinct final IDs/s
in the first eight bins and none in the remaining bins.

The display's 64-ID lookup p50/p95 was 134.54/174.28 ms including the
socket request and decode. Dial p50/p95 was 0.08/0.76 ms; apply p50/p95
was 0.08/0.12 ms. The pending queue reached 99,476 IDs between batches.
Startup settled 1.11 s after the `ready` event, with 0.42 ms from fence
request to settlement under no load. The stream exploded each committed
writer batch into one outbox frame per ID. Every ID lookup waited on the
writer again and separately loaded the filter input, the full flow, the
summary and the lead mark. At 5,000 rows/s one 64-ID batch has about 12.8 ms
of service time available, even before repeated IDs and frame overhead.

Key-to-paint p50/p95/p99/max was 0.77/5.58/6.57/9.50 ms with zero misses.
Sampled TUI RSS reached 181,640 KiB during the 30-second window and 339,712
KiB when both followers settled fresh snapshots after capture. The release
binary SHA-256 was
`22658bc63b57ca46138ee5d91edbe0b95d79538a70fcc5e705724d07b1c69e2f`.
The trace, PTY artifacts, and bins are retained in `target/bn-1xjo-trace-before/`.

### Live bridge after batching and indexed lookup (2026-11-25)

The engine sends ordered groups of up to 256 committed IDs to clients that
send both `watch_changes` and `batch_changes` on the control socket. The
JSON schema marks `batch_changes` as socket-only. New followers request it
only when the engine advertises `attach-change-batches-v1` in its attach
probe response, and accept both forms. Clients that omit `batch_changes`
still receive single `change` items when watching changes. The subscriber
and socket queue bounds are unchanged. Attach lookups use a primary-key
summary query for up to 64 already-committed IDs. They read stored flow
details when a residual filter or scope mark needs them. Lead marks use
one query per lookup. The loader validates its filter generation while
publishing the snapshot and live rows. An invalidated generation cannot
finish an in-flight lookup into the next view.

The first optimized run had zero bridge gaps or loading paints. The CLI
tail observer reported just 158,376 of 256,069 successful completions while
the engine counted drops on its separate bus subscription. Re-reading the
stopped fixture confirmed 256,069 persisted HTTP 200 completions. The
persisted-flow bins and display apply bins both cleared 5,000/s in 29 of
30 seconds. The remaining bins had 4,900 completions and 4,885 final applies.

The qualified run started at host load average 7.73, used 192 connections
for 45 seconds, and measured the same 30-second window after warmup. Oha
recorded 304,687 HTTP 200 responses, exactly matching the committed
`ended_at`/ID rows read from SQLite after engine shutdown. This observer
does no work while capture runs and shares neither follower's queues. The
bridge trace counts an ID only when a live batch moves its displayed row
to a final state or inserts a final row. Snapshot rows and repeat updates
to final rows are excluded. The harness pairs the monotonic PTY window
with the capture and bridge wall-clock timestamps, and retains another 10
seconds to check that completions from the measurement window reach the
bridge before shutdown.

| 30-second run | Minimum/s | Maximum/s | Total |
| --- | ---: | ---: | ---: |
| Persisted HTTP 200 completions | 5,935 | 7,399 | 196,992 |
| Distinct display final applies | 5,900 | 7,436 | 196,943 |
| Distinct certified-source final applies | 5,900 | 7,403 | 197,004 |

All 262 sampled display paints held 100,000 rows at store epoch 1. Neither
follower reloaded or saw a gap in the measured window. Neither applied a
duplicate final ID. Display pending IDs peaked at 335 between batches and
were zero after the last batch sampled in the window. At the clock boundary,
1,372 of the window's persisted completions had yet to reach the display.
Every one was applied by the end of the drain. The certified source peaked
at 80 pending IDs and also applied all observed IDs by the end of the drain.
Each counted final ID matched a persisted HTTP 200 completion.

Display lookup p50/p95 fell from 134.54/174.28 ms to 1.80/2.75 ms.
Display apply, including time waiting for the store lock, was 0.05/8.86 ms
p50/p95. The certified source's apply p50/p95 was 0.04/0.08 ms. The 262
key paints were p50 12.88 ms, p95 21.16 ms, p99 25.29 ms, max 27.44 ms,
with zero misses. Sampled TUI RSS peaked at 201,248 KiB in the measured
window and 201,660 KiB over the entire process run.

The trace and per-second bins are in `target/bn-1xjo-steady/`. The tested
`teapot` SHA-256 was
`ecb414728a9da4331c2cf7861061973b94be2b54b12a84ad283c303f6c6d56bd`.
The testbed and PTY harness were the builds listed for the store fast-path
run above. Use new output and project directories for each run.

```sh
cargo build --locked -j 2 --release -p teapot -p teapot-testbed
cargo build --locked -j 2 --release --manifest-path spikes/s2/Cargo.toml --bin harness
python3 notes/m6-paint-measure.py . target/bridge-steady-project target/bridge-steady --concurrency 192
python3 notes/m6-paint-measure.py . target/bridge-reset-project target/bridge-reset --intentional-gap
```

The separate reset run used a real `scope add example.test` command on the
disposable project to emit the engine's reset gap, while 128 connections
continued sending traffic. Each follower saw one bus reset gap, changed
streams, and completed a new fenced load. Display recovery took 16.56 s
from the gap to settlement, including 5.31 s from the fence request while
earlier changes were reconciled. The certified source took 15.43 s. The
scope change also added scope marking work to the 100,000-row replacement.
The display held 100,000 rows at every sampled paint, moved from epoch 1 to 2,
and observed at most 90,524 pending IDs with no additional gap. After
settlement it applied all 24,535 persisted HTTP 200 IDs ending in the
remaining measurement window by the end of the drain, with no duplicate
final applies. The certified follower also covered all 32,768 completions
after its earlier settlement. Peak sampled TUI RSS during the reset was
369,136 KiB while the streams replaced their views. The reset evidence is
retained in `target/bn-1xjo-reset/`.

The final source rebuild (`teapot` SHA-256
`37ab666e442f97171cc2a20ff0052088e732182cd7f6d46aef94f48b13d2946f`)
repeated the steady run. The 30 one-second bins held 6,392–7,463 persisted
completions and 6,285–7,472 distinct display final applies. Both followers
stayed on their settled streams. The display stayed at epoch 1 and 100,000
rows, with no gaps, reloads, missing IDs after drain, duplicate IDs or
unmatched IDs. Oha's 308,743 HTTP 200 responses agreed with the persisted
IDs. The display's pending queue peaked at 325 sampled IDs and had six
after the last batch in the window. All 1,286 completions still in flight
at the window boundary reached the display during the drain. The 262 key
paints were p50 12.96 ms, p95 21.56 ms, p99 25.42 ms, max 27.96 ms, with
zero misses. Sampled peak TUI RSS was 202,504 KiB. Display lookup p50/p95
was 1.88/2.91 ms. The repeat is retained in `target/bn-1xjo-final-steady/`.

That binary also repeated the reset. Each follower saw exactly one gap.
The display settled after 16.18 s, with 87,890 pending IDs at the observed
peak. It applied all 24,944 HTTP 200 IDs that finished after its settlement
in the measurement window, without duplicates. The certified follower
settled after 15.24 s and applied all 30,499 completions after its own
settlement. Peak sampled TUI RSS was 374,692 KiB. Both traces are retained
in `target/bn-1xjo-final-reset/`.
