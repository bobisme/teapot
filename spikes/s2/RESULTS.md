# Spike 2 (bn-1lr): frankentui 0.7.0 widgets and the engine bridge under load

**Verdict: GO for frankentui `=0.7.0` on stable.** All three pass marks pass, with
a wide margin. The ftui runtime met every mark, so the "seal approach" (our own loop on
the lower-layer crates) was not built. The brief asks for it only after a miss. The
fallback stays as it is in plan 1.2: option B, behind the `render_backend` facade.

Two findings change the plan. Neither blocks GO:

1. **A subscription message does not wake the 0.7.0 event loop.** The loop wakes only
   on terminal input, on its tick, or when its 100 ms poll timeout expires. So the
   engine-to-screen latency floor is the tick period. Measured, with no input:
   p95 33 ms with a 33 ms tick, and p95 99 ms (max 100 ms) with no tick.
2. **The runtime's `Frame` has no hit grid.** `register_hit` does nothing and
   `hit_test` returns `None` in a running `Program`. The widget mouse helpers that
   take a hit result (scrollbar, modal stack, table, tabs, panes) therefore cannot be
   fed from a `Model`. Mouse hit testing is ours to build, from geometry that the
   `view` records.

## Pass marks (set in advance, not tuned)

| # | Mark | Result | Verdict |
|---|---|---|---|
| 1 | p95 key-to-paint ≤ 50 ms at 5,000 events/s for ≥ 30 s, list following the tail | cursor keys: **p50 0.38 / p95 0.59 / p99 0.64 ms** (n=392, 40 s). Filter keys (each one refilters 100k rows): p50 1.58 / **p95 2.29** / p99 3.47 ms (n=389). At 320x90: p95 1.16 ms | **PASS** |
| 2 | CPU of the TUI process ≤ 15 % of one core at that rate | **3.7 %** whole process (3.2 % without the synthetic producer and writer threads). Filter keys: 4.5 %. At 320x90: 4.4 % | **PASS** |
| 3 | RSS flat while (a) the UI is stalled and (b) the store consumer is stalled | (a) UI thread blocked 10 s: 14,864 → 14,864 → 14,864 KiB. (a′) harness stops reading the pty for 10 s: 14,864 → 14,864 → 14,864 KiB. (b) store writer stopped 10 s: 14,832 → 14,836 → 14,836 KiB. Before / end of stall / +5 s in each case; numbers below | **PASS** |

The numbers are from `runs/*.txt` (produced by `./run-all.sh`). Every sample was
captured, and no timeouts occurred (`timeouts>3s: 0` in every run).

## Machine and method

- **Machine.** AMD Ryzen Threadripper 9970X (32 cores / 64 threads, up to 5.49 GHz,
  `powersave` governor), 125 GiB RAM. Linux 7.2.8-arch1-2. glibc 2.44. rustc
  1.100.0 stable (from the workspace `rust-toolchain.toml`). `CLK_TCK` = 100. This is
  a fast CPU. On hardware three times slower the CPU figure would be about 11 %,
  which still passes.
- **Terminal.** A pseudo-terminal that the harness creates with `openpty`. The TUI is
  started with `setsid` + `TIOCSCTTY`, because ftui's native backend opens
  `/dev/tty`. Size: **160x48** for all runs, plus one run at 320x90. The environment
  is cleared to `PATH HOME LANG TERM=xterm-256color TERM_PROGRAM=Ghostty`. Ghostty
  makes ftui use DEC 2026 synchronized output, so frames are delimited. The
  surrounding session's `ZELLIJ` variable would otherwise disable that (see the
  notes). Nothing ran on the desktop or the GPU.
- **Key-to-paint.** The status line shows `K:<n>`, the number of key presses
  handled. The harness writes the key bytes (`ESC [ A` / `ESC [ B` alternating, or
  `a` / DEL alternating with the filter focused), timestamped with CLOCK_MONOTONIC.
  It then reads the pty through an independent emulator (`vt100` 0.16). It splits the
  stream at DEC 2026 end-of-update markers, so a key counts as painted only when the
  frame that contains the new `K` is **complete**, at the timestamp of the `read()`
  that completes it. There is one key every 50–150 ms (uniform), and the harness
  waits for each paint before sending the next key. What this does not include: a
  real terminal's own parse and draw time.
- **Load.** The producer thread is paced to 5,000 events/s, sent in 1 ms bursts. It
  feeds a `sync_channel(4096)` (a blocking send gives backpressure) to a store-writer
  thread. The writer applies batches of up to 512 events to a 100,000-entry ring
  under a short lock and bumps a revision. Before the window starts, the store is
  prefilled to 100k, so the list always holds 100k+ rows. The list follows the tail:
  the view is pinned to the newest row, and the cursor keys move a cursor relative to
  the tail, so the list keeps following while the keys move it.
- **CPU.** `/proc/<pid>/stat` utime+stime, sampled once a second, as the difference
  across the measurement window divided by the window's wall time. Per-thread figures
  come from `/proc/<pid>/task/*/stat`; the threads are named `s2-ui`, `s2-bridge`,
  `s2-producer`, `s2-writer` and ftui's own `ftui-tty-term-s`.
- **RSS.** `VmRSS` from `/proc/<pid>/status`, once a second.
- **Stalls.** Each stall lasts 10 s and starts 10 s into a 30 s window.
  - `ui`: the key `S` makes `update` sleep for 10 s.
  - `noread`: the harness stops reading the pty, so the UI blocks in `write`.
  - `writer`: the key `W` stops the store writer for 10 s.
  - During `ui` and `noread` no keys are sent. During `writer`, keys continue.

### Exact commands

```sh
cd spikes/s2
./run-all.sh          # builds, then runs every measurement below into runs/
cargo test --release --test inventory     # the 10.2 inventory, by use (23 tests)
```

`run-all.sh` contains, verbatim:

```sh
H=./target/release/harness; T=./target/release/s2
$H --warmup 5 --duration 40 --keys cursor --out runs/A-cursor -- $T --rate 5000 --tick-ms 33 --stats runs/A-cursor.stats
$H --warmup 5 --duration 40 --keys filter --out runs/A-filter -- $T --rate 5000 --tick-ms 33 --stats runs/A-filter.stats
$H --cols 320 --rows 90 --warmup 5 --duration 40 --keys cursor --out runs/A-cursor-320x90 -- $T --rate 5000 --tick-ms 33 --stats runs/A-cursor-320x90.stats
for k in ui noread writer; do
  $H --warmup 5 --duration 30 --keys cursor --stall $k --stall-at 10 --out runs/B-stall-$k -- $T --rate 5000 --tick-ms 33 --stats runs/B-stall-$k.stats
done
$H --warmup 5 --duration 30 --keys cursor --stall ui --stall-at 10 --out runs/C-naive-stall-ui -- $T --rate 5000 --tick-ms 33 --naive --prefill 0 --stats runs/C-naive-stall-ui.stats
$H --warmup 5 --duration 30 --keys cursor --stall ui --stall-at 10 --out runs/D-gap-stall-ui -- $T --rate 5000 --tick-ms 33 --store-cap 20000 --prefill 20000 --stats runs/D-gap-stall-ui.stats
for t in 0 33; do
  $H --warmup 2 --duration 30 --keys none --wake --trace runs/E-wake-tick$t.trace --out runs/E-wake-tick$t -- $T --sparse --prefill 50 --tick-ms $t --trace runs/E-wake-tick$t.trace --stats runs/E-wake-tick$t.stats
done
$H --warmup 2 --duration 30 --keys none --wake --trace runs/E-wake-tick0-winch.trace --out runs/E-wake-tick0-winch -- $T --sparse --prefill 50 --tick-ms 0 --winch-wake --trace runs/E-wake-tick0-winch.trace --stats runs/E-wake-tick0-winch.stats
```

## All numbers

Key-to-paint is in ms. CPU is % of one core over the window: the first figure is the
whole process; the figure in brackets excludes the synthetic producer and writer.

| Run | n | p50 | p95 | p99 | max | CPU | Notes |
|---|---|---|---|---|---|---|---|
| A-cursor 160x48, 40 s | 392 | 0.38 | 0.59 | 0.64 | 0.85 | 3.7 (3.2) | 1,805 frames ≈ 30 fps; 9.7 MB output; avg `view` 210 µs |
| A-filter 160x48, 40 s | 389 | 1.58 | 2.29 | 3.47 | 3.59 | 4.5 (4.0) | each key refilters a 100k ring |
| A-cursor 320x90, 40 s | 391 | 0.77 | 1.16 | 1.26 | 1.60 | 4.4 (3.9) | 28.9 MB output; avg `view` 433 µs |
| B-stall-ui | 197 | 0.40 | 0.59 | 0.70 | 11.31 | 2.7 | max is the first key after the stall (catch-up frame) |
| B-stall-noread | 197 | 0.38 | 0.58 | 0.66 | 3.09 | 2.6 | |
| B-stall-writer | 294 | 0.35 | 0.56 | 0.60 | 0.68 | 3.4 | during the stall: p95 0.40; producer blocked 9,179 ms (backpressure) |

### RSS (KiB, from `runs/*.proc.csv`)

| Run | t=12 s | stall start (15 s) | 20 s | stall end (25 s) | 30 s |
|---|---|---|---|---|---|
| B-stall-ui (UI thread blocked) | 14,856 | 14,864 | 14,864 | 14,864 | 14,868 |
| B-stall-noread (pty not read) | 14,860 | 14,864 | 14,864 | 14,864 | 14,864 |
| B-stall-writer (store consumer stopped) | 14,828 | 14,832 | 14,836 | 14,836 | 14,840 |
| D-gap-stall-ui (20k ring < 50k backlog) | 9,200 | 9,204 | 9,204 | 9,204 | 9,208 |
| **C-naive-stall-ui** (one message per event: what *not* to do) | 13,884 | 13,888 | 15,060 | 16,244 | 17,268 |

- The bridge keeps exactly one `Dirty` outstanding. `dirty_sent` − `dirty_acked` = 1
  at exit in every run, which is the one message in flight.
- **D** exercises the gap path. The UI fell more than a ring behind, detected the gap
  (`gaps=1`) and reloaded the snapshot. Memory stayed flat.
- **C** is a contrast run, not a pass/fail run. 0.7.0's subscription channel is an
  **unbounded** `std::sync::mpsc::channel`, so one message per event grows memory by
  ~236 KiB/s at 5,000 events/s while the UI is stalled: +2.4 MiB in 10 s, growing
  linearly with the stall. The one-outstanding-`Dirty` design is therefore required,
  not just tidy.
- **A spike bug that was found and fixed** (before it could affect any recorded run).
  The UI view first grew by a one-time +2 MiB after a stall. Cause: `Vec::extend`
  with the post-stall burst went past the reserved capacity, and the old code trimmed
  the front only after extending. The fix trims before extending. All recorded runs
  use the fixed code.

### Does a subscription message wake the loop? No.

Test: sparse events, one every 300–700 ms (random), and no input. The producer logs
each flow's birth time. The harness timestamps the first complete frame that shows
that flow id. n=65 per run.

| Tick | p50 | p95 | p99 | max | Idle CPU |
|---|---|---|---|---|---|
| none (`--tick-ms 0`) | 58.7 ms | 98.7 ms | 99.6 ms | **100.2 ms** | 1.0 % |
| 33 ms | 19.1 ms | 32.9 ms | 33.1 ms | **33.1 ms** | 2.9 % |
| none + SIGWINCH to self after each Dirty | 58.6 ms | 95.2 ms | 99.9 ms | 100.4 ms | 0.9 % |

The latency is uniform between 0 and the poll period. This matches the code:
`run_event_loop` calls `events.poll_event(timeout)`, where the timeout is the time
left until the next tick, or `ProgramConfig::poll_timeout` (100 ms) when there is no
tick. Only after that does it call `process_subscription_messages()`, which drains
*all* queued messages with `try_recv`. `Cmd::task` results go through the same
`try_recv` after the poll, so they have the same floor (that part is from reading
the code, not measured). I also tried a SIGWINCH self-signal: ftui-tty polls a
SIGWINCH self-pipe next to the tty. It does not help, because `poll_event` swallows a
resize that does not change the size and keeps waiting until its deadline.

**The latency floor for engine events is the tick period.** Key input is not
affected: a key wakes the poll at once, and that frame also picks up any pending
`Dirty`. With a 33 ms tick, every tick calls `update(Tick)`, marks the model dirty
and redraws. That redraw costs about 2.9 % of one core at 160x48 even when nothing
changes. That is why the plan's "slow tick when idle" matters.

## 0.7.0 API as used

- **Model**: the same shape as the plan says. `type Message: From<Event> + Send`, plus
  `init`, `update`, `view(&self, &mut Frame)`, `subscriptions(&self)`. Because `view`
  takes `&self` but `StatefulWidget::render` takes `&mut State`, widget state that a
  render mutates (such as `VirtualizedListState` scroll clamping) has to sit in a
  `RefCell`/`Cell`, or be cloned per frame (ftui's own example clones it).
- **Subscription** (`ftui_runtime::subscription`):
  ```rust
  pub type SubId = u64;
  pub trait Subscription<M: Send + 'static>: Send {
      fn id(&self) -> SubId;
      fn run(&self, sender: std::sync::mpsc::Sender<M>, stop: StopSignal);
  }
  // StopSignal: is_stopped(), wait_timeout(Duration) -> bool
  ```
  The channel is unbounded. `send` never blocks. All queued messages are drained on
  each loop pass, with no 64-per-pass cap. `subscriptions()` is called after every
  `update` and reconciled by `SubId`, so a fresh `Box` each time does not restart the
  thread. (0.10.0 instead has `SubscriptionSender<M>`, a bounded `SyncSender` with
  256 slots.)
- **Cmd**: `None, Quit, Batch(Vec), Sequence(Vec), Msg(M), Tick(Duration),
  Log(String), Task(TaskSpec, Box<dyn FnOnce() -> M + Send>), SaveState,
  RestoreState, SetMouseCapture(bool), SetTickStrategy(Box<dyn TickStrategy>)`.
  `Cmd::log(impl Into<String>)` builds `Log(String)`; in 0.10.0 it is
  `Log { text, mode: SanitizeMode }`. `Cmd::tick(d)` sets the tick rate.
- **App**: `ftui_runtime::App::new(model).screen_mode(ScreenMode::AltScreen).with_mouse().run()`.
  `run` consumes the model; the spike gets its final statistics back through `Drop`.
- **How the bridge was done** (`src/bridge.rs`, `src/app.rs`): the chain is
  producer → bounded queue → store writer → ring + revision counter (Mutex + Condvar).
  The `BridgeSub::run` thread waits until `rev != last_sent && !outstanding`, then
  sets `outstanding` and sends `Msg::Dirty`. `update(Dirty)` first acks (clears
  `outstanding` and notifies), and only then locks the store and copies the rows
  newer than its last sequence number. Acking first means a commit that races the
  read produces a fresh Dirty instead of being lost. If the UI's last sequence number
  is older than the ring's first entry, it reloads the snapshot.

## Corrected 10.2 inventory for 0.7.0

Every row was checked by use in `tests/inventory.rs` (23 tests, all passing) and/or
in the running app (`src/app.rs`).

| Plan item | 0.7.0 status | Where (path) | Differences / what's missing |
|---|---|---|---|
| Virtualized list | ✅ | `ftui_widgets::{VirtualizedList, VirtualizedListState, RenderItem}` | `VirtualizedList::new(&[T])` needs a **contiguous slice** with `T: RenderItem`, and there is no "len + fetch row i" form. The view store must be a `Vec` for the current filter (a ring/`VecDeque` will not do). Fixed-height rendering is O(visible). Follow, selection, page and scrollbar are on the state. `handle_mouse` needs a hit result (see mouse) |
| Table (plan: unsuitable at 100k) | ✅ confirmed unsuitable | `ftui_widgets::table::{Table, Row, TableState}` | `Table::new(rows, widths)` takes every `Row` up front. `TableState::set_sort/set_filter` act on cell text. The plan is right |
| Tree | ✅ | `ftui_widgets::tree::{Tree, TreeNode}` | Owns the whole node tree. Has lazy children and `handle_key` |
| Tabs bar | ✅ | `ftui_widgets::{Tabs, Tab, TabsState}` | `Tabs` implements both `Widget` and `StatefulWidget`, so calls need `StatefulWidget::render(&tabs, ..)` to disambiguate |
| Text input with history | ✅ | `ftui_widgets::input::TextInput` (`with_history(n)`, `push_history`) | Up/Down recall works inside the widget |
| Text area (rope, undo, highlighter hook) | ✅ | `ftui_widgets::textarea::{TextArea, LineHighlighter}` | `LineHighlighter = Arc<dyn Fn(usize, &str) -> Vec<(Range<usize>, Style)>>`. Undo/redo, soft wrap, line numbers. Editor is `ftui_text::editor::Editor` |
| Scrollable wrapped text view | ✅ | `ftui_widgets::paragraph::Paragraph` (`.wrap(WrapMode::..)`, `.scroll((y,x))`) | `WrapMode` is in `ftui_text`: None, Word, Char, WordChar, and Knuth-Plass. Also `LogViewer` |
| Styled spans | ✅ | `ftui_text::{Text, Line, Span}` | |
| Syntax tokenizers JSON/HTML/JS/CSS | ✅, **different crate** | `ftui_extras::syntax::SyntaxHighlighter` (feature **`syntax`**) | Not in ftui-widgets. `highlight(code, "json")` returns `Text`. No HTTP or XML tokenizer, as the plan already says |
| JSON view | ✅ | `ftui_widgets::json_view::{JsonView, JsonViewState}` | Folding works |
| Command palette | ✅ | `ftui_widgets::command_palette::{CommandPalette, ActionItem, PaletteAction}` | Fuzzy ranking; `handle_event` returns `Execute(id)` or `Dismiss` |
| Modal stack | ✅ (keyboard) | `ftui_widgets::modal::{ModalStack, WidgetModalEntry, Dialog}` | `handle_event(&Event, Option<HitTestResult>)`: Escape works with `None`. Mouse routing needs a hit result the runtime does not give |
| Toasts | ✅ | `ftui_widgets::{NotificationQueue, Toast}` + `notification_queue::NotificationStack` | Needs `tick(dt)` from the model's tick |
| Help overlay from the keymap | ✅ | `ftui_widgets::help::Help::from_keymap(&KeyMap, &[ContextId])` | Lists only bindings that have a label (`KeyMap::set_label`) |
| Key map with chords + TOML | ✅, **needs feature** | `ftui_core::keybinding::{KeyMap, Chord, KeyDispatcher, Dispatch}` | TOML/JSON needs ftui-core feature **`serde`** and our own `toml` dependency. `KeyDispatcher::feed(&KeyEvent, Instant)` returns `Pending`, `Action` or `Unbound` |
| Pane splitting | ✅ (model only) | `ftui_layout::pane::{PaneTree, PaneOperation, ..}` | Split, close, move, swap and ratios, plus `solve_layout(Rect)`. Splitter dragging uses `register_pane_terminal_splitter_hits`, which needs a hit grid (see mouse) |
| Layout constraints | ✅ | `ftui_layout::{Flex, Constraint}` | `Fixed`, `Percentage(f32)`, `Fill`, … |
| Scrollbar | ✅ | `ftui_widgets::scrollbar::{Scrollbar, ScrollbarState}` | |
| Status line | ✅ | `ftui_widgets::{StatusLine, StatusItem}` | Items borrow `&str`, so format the strings before building the line |
| **Mouse hit testing** | ⚠️ **not usable through the runtime** | `Frame::with_hit_grid`, `register_hit`, `hit_test` | It works on a frame built with a hit grid. The runtime builds frames with `Frame::from_buffer`, which has none, and does not give `update` any hit information. Confirmed at runtime: `hit_grid_in_runtime_frame=Some(false)` in every run. **Move to "to build":** hit testing from rects recorded during `view`, which is how the spike handles clicks and the scroll wheel |
| Focus management | ✅ | `ftui_widgets::focus::{FocusManager, FocusNode, FocusGraph}` | |
| OSC 52 clipboard | ✅, **different crate** | `ftui_extras::clipboard::Clipboard` (feature **`clipboard`**) | `set(text, selection, &mut impl Write)`; gated on capability |
| Headless `ProgramSimulator` | ✅ | `ftui_runtime::simulator::ProgramSimulator` | Drove the spike's real `Model`: `inject_events`, then `capture_frame(160, 48)` |
| Snapshot harness | ✅, **separate crate** | `ftui-harness = "=0.7.0"` (dev-dependency): `assert_buffer_snapshot`, `BLESS=1` | Not in the `ftui` facade. It pulls in crossterm and proptest, but only in the test build. Snapshot at `tests/snapshots/tabs_bar.snap` |

Packaging note: the `ftui` facade's default features include **crossterm**. The spike
depends on the `ftui-*` crates directly, with `ftui-runtime/native-backend`. That
gives no crossterm, no tokio and no ratatui in the normal build: 75 crates in the
dependency tree. Without a backend feature, `App::run` returns "no terminal backend
compiled" at run time, not at compile time.

## Build time and binary size

- Clean build of the `s2` binary (release, `debug = 1`, all `ftui-*` 0.7.0 + extras
  `syntax`, `clipboard`) into an empty target dir: **10.5 s wall, 66 s CPU** on this
  machine. Incremental build after touching `app.rs`: 1.4 s.
- Binary: 33.3 MB unstripped (`debug = 1`); **2.3 MB stripped**.

## Recommendation: GO, frankentui `=0.7.0`

Reasons:

- Responsiveness has headroom of about two orders of magnitude: p95 0.6 ms against a
  50 ms budget, and 2.3 ms even when every keystroke refilters 100k rows.
- CPU is a quarter of the budget: 3.7 % against 15 %.
- Memory stays flat through UI, terminal and consumer stalls.
- Every 10.2 item exists, except usable runtime hit testing.

Conditions:

1. Keep the one-outstanding-`Dirty` bridge. 0.7.0's subscription channel is unbounded
   (run C).
2. Accept that engine updates reach the screen only on the next tick, input or poll.
   Run a 33 ms tick while there is activity, and a slow tick when idle (one at
   250–500 ms would cost well under 1 %). Engine updates then show within one tick
   period: ≤ 33 ms while active.
3. Build mouse hit testing ourselves, inside `render_backend`.

**Fallback, unchanged from plan 1.2:** option B, the lower-layer crates with our own
loop behind the facade. Its one concrete advantage, shown by this spike, is that an
own loop can `poll` the tty fd **and** a wake pipe/eventfd, so engine events would
wake it with no tick. Note that seal's loop (`seal-tui/src/lib.rs`) does not do this
today: it also polls with a fixed 100 ms timeout.

## Edits plan.md section 10 needs

1. **Section 10, intro paragraph.** Replace "0.8 changed the `Subscription::run` and
   `Cmd::Log` signatures, so spike 2 … re-checks this section" with the result: the
   0.7.0 signatures are `fn run(&self, sender: std::sync::mpsc::Sender<M>, stop: StopSignal)`
   and `Cmd::Log(String)` (0.10.0: `SubscriptionSender<M>` and `Log { text, mode }`).
   The section has been checked against 0.7.0 by spike 2 (`spikes/s2/RESULTS.md`).
2. **10.2 "Provided".**
   - Remove **mouse hit testing**. Add to "To build": *"Mouse hit testing from rects
     recorded during `view`; the 0.7.0 runtime's frame carries no hit grid, so widget
     `handle_mouse(.., hit, ..)` helpers (scrollbar, modal stack, panes, tabs) are
     driven by our hit tests or not at all."*
   - Note the crates and features: syntax tokenizers and OSC 52 are in **ftui-extras**
     (features `syntax`, `clipboard`); the keymap TOML format needs ftui-core feature
     `serde`; the snapshot harness is the separate **`ftui-harness`** crate, a
     dev-dependency.
   - Use the `ftui-*` crates with `ftui-runtime/native-backend`, not the `ftui`
     facade, whose defaults pull in crossterm.
3. **10.2 "To build", flow table.** Add: *"`VirtualizedList` takes a contiguous `&[T]`,
   so the view store keeps the current filter's summaries in a bounded `Vec` (trimmed
   from the front before appending), not a ring."* Also note that widget states
   mutated in `view(&self)` live in `RefCell`s inside `render_backend`.
4. **10.3, second bullet.** Replace "Whether 0.7.0 behaves the same is for spike 2 to
   establish" with: *"In 0.7.0 the channel is unbounded (`send` never blocks) and each
   loop pass drains all of it. A message does **not** wake the loop: the loop wakes on
   input, on its tick, or after `poll_timeout` (100 ms). Measured engine-to-paint with
   no input: ≤ 33 ms with a 33 ms tick, ≤ 100 ms without one. `Cmd::task` results are
   polled the same way. A per-event message design grew memory by ~236 KiB/s at
   5,000 events/s during a UI stall; the one-outstanding-Dirty design held RSS flat."*
5. **10.3, design bullets.** Add the ordering rule: *"The UI acknowledges a Dirty
   **before** reading the store, so a commit that races the read raises a fresh
   Dirty."* Make the tick rule concrete: *"33 ms tick while flows are arriving or a job
   is live (each tick redraws, ~3 % of one core at 160x48 on the M0 machine); a slow
   tick of 250–500 ms when idle, which is then also the worst-case delay before an
   engine event is shown."*
6. **10.3, "Alt-screen mode only" bullet.** Add: *"ftui disables synchronized output
   (DEC 2026) inside tmux, screen, zellij and the WezTerm mux (by environment
   variable), so expect tearing there. This is cosmetic."*
7. **1.2 option B row** (optional). The claimed advantage, "a loop that can wake on
   engine events directly", is real but not what seal does today (seal also uses a
   100 ms poll). It needs a wake fd polled next to the tty.

## What was not measured

- **A real terminal emulator's draw time.** Paint is measured to the moment the
  complete frame's bytes reach the reading side of the pty, as parsed by `vt100`.
  Ghostty or kitty would add their own render time, which teapot cannot control.
- **Slower hardware.** Only this machine was measured. The CPU figure scales with
  single-core speed; the latency figures have about 80x headroom.
- **Mouse input through the pty.** Not injected. Mouse handling was checked only to
  the point of showing that the runtime frame has no hit grid (a runtime probe and a
  test).
- **Cmd::task wake behaviour.** Established from the code (the same post-poll
  `try_recv` path as subscriptions), not measured.
- **The seal approach.** Not built, because no mark missed.

## Files

- `src/flow.rs`: synthetic `Flow` (a 32-byte `Copy` record) and row rendering.
- `src/bridge.rs`: producer, bounded queue, store writer, ring store, and the
  one-outstanding-Dirty signal.
- `src/app.rs`: the ftui `Model`, `BridgeSub` (`Subscription`) and `RenderItem` for
  `Flow`.
- `src/main.rs`: the `s2` binary (`--rate --tick-ms --store-cap --prefill --sparse
  --naive --trace --stats --winch-wake`).
- `src/bin/harness.rs`: the pty harness.
- `tests/inventory.rs`: the 10.2 inventory, by use.
  `tests/snapshots/tabs_bar.snap` is the ftui-harness snapshot.
- `run-all.sh`: all measurement runs. `runs/`: raw outputs. For each run:
  `.txt` (report), `.samples.csv` (every key latency), `.proc.csv` (CPU ticks and RSS
  per second), `.screen.txt` (the emulated screen at the end of the window),
  `.stats` (the app's own counters) and `.trace` (wake runs).
