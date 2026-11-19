# Spike 3: two Lua states with yielding checks (bn-35w)

Throwaway measurement code for the M0 go/no-go on the Lua design in plan
sections 5.4 and 8. It is its own Cargo workspace; it does not touch the root
workspace.

## Verdict

| Mark (set in advance) | Result | Verdict |
|---|---|---|
| 1. p95 hook round trip ≤ 200 µs, ≥ 100,000 calls, idle | p95 11.1–13.4 µs (back to back, 6 runs), 25–33 µs (paced 1 ms) | **PASS** |
| 2. No measurable hook delay while 50 checks wait on 2 s responses | Mean loaded p95 minus idle p95: −0.5 µs (run A), +0.7 µs (run B); noise floor (idle p95 spread) 2.0 and 1.5 µs | **PASS** |
| 3. Cancel drops coroutines cleanly; late completion ignored | Test passes: 10 cancel cycles, 500 late completions ignored, Lua coroutine count 0 after GC, no Lua heap growth | **PASS** |
| 4. A hook that tries a network call gets an error, not a block | Test passes: `t.http.send` and `t.cmd` raise at once (both calls < 100 ms against a 5 s deadline; the test itself finishes in under 10 ms) | **PASS** |
| Real reactor active, not timer-polling fallback | `Runtime::io_reactor_capability_snapshot().backend()` = `Epoll`; `metrics::snapshot().timer_threads_spawned` = 0 | **Confirmed** |

Go for mlua 0.12 with two states and yielding check coroutines on asupersync 0.6.2.

## Machine

- CPU: AMD Ryzen Threadripper 9970X 32-Cores, 64 hardware threads, `powersave` governor
- RAM: 125 GiB
- Kernel: Linux 7.2.8-arch1-2 (Arch)
- rustc 1.100.0 (stable; the root `rust-toolchain.toml` pin applies because this directory sits under it)
- Desktop session running (the GPU drives the display). Load average about 2.2–2.9 on 64 threads during the runs; no other benchmark was running.

## How to run

```sh
cd spikes/s3
cargo test --release                       # the tests (about 4 s)
cargo run --release                        # the benchmark (about 50 s)
cargo run --release -- 100000 3 10000      # calls per run (min), rounds, paced calls
```

## Method

Dependencies: `asupersync =0.6.2` (default features plus `runtime-metrics`,
for the counters only) and `mlua 0.12.2` with `lua54` and `vendored`. No tokio
anywhere in the normal dependency tree (`cargo tree -e normal | grep -c tokio` = 0).

**Hook state** (`src/hook.rs`). A `std::thread` named `lua-hook` creates its own
`mlua::Lua`, loads the script, and loops on a bounded `std::sync::mpsc::sync_channel`
(1,024 deep). An asupersync task makes a call by creating an asupersync
`oneshot`, `try_send`ing `{flow, reply}` into the queue (never blocks; full →
`Busy`), and awaiting `asupersync::time::timeout(cx.now(), 100 ms, rx.recv(cx))`.
The hook thread builds a flow table (method, URL, 4 headers as `{name, value}`
pairs), calls the Lua `request` hook (which appends `X-Debug: 1`), reads the flow
back into Rust, and replies with `oneshot::Sender::send_blocking`. An
instruction hook (`Lua::set_hook`, every 1,000 instructions, 10 M budget per
call) is installed, so its cost is inside the measurement. The hook state's
`t.http.send` and `t.cmd` are Rust functions that return `Err(mlua::Error::runtime(..))`.

**Check state** (`src/check.rs`). A second `std::thread` (`lua-check`) with its
own `Lua`. Checks are registered with `t.check.active{ id, run }`. The thread
creates one `mlua::Thread` (coroutine) per check run and resumes it. In this
state `t.http.send` is a Lua function that calls `coroutine.yield(req)`. When a
resume returns with the thread still resumable, the host gives the operation an
id, parks the coroutine in a `HashMap<op, {job, Thread}>`, and starts the I/O on
the runtime with `RuntimeHandle::spawn_with_cx`: the task does
`asupersync::time::sleep(cx.now(), 2 s)` and then posts `Complete{op, ..}` back to
the check thread's std channel. On `Complete` the host removes the entry and
resumes the coroutine with `{status = 200, body = ..}`. A `Cancel{job}` removes
every entry of that job; a `Complete` whose op is not in the map is counted as
`late_ignored` and dropped. A weak-keyed Lua table records every coroutine so
the test can count how many Lua still holds after a full GC.

**Benchmark** (`src/main.rs`). A 4-worker asupersync runtime. All hook calls are
made from one task spawned with `Cx::spawn` (not the `block_on` root), one at a
time; the round trip is `Instant::now()` before the call to after the reply,
covering task → queue → hook thread → Lua → oneshot → task wake. 20,000 warm-up
calls, then 3 rounds of: an idle run, then start a job of 50 `probe` checks with
relaunch (each finished check is replaced, so 50 are always waiting on a 2 s
response; verified by `waiting before=50 after=50` and about 100 relaunches per
run), a loaded run, and cancel the job. Each run makes at least 100,000 calls
and lasts at least 6 s, so each loaded run spans three waves of 50 completions
and relaunches. Then a paced pair (1 ms asupersync sleep between calls), which
is closer to real traffic, where nothing is spinning when a call arrives.
The noise floor is the spread of the idle p95 across the three idle runs.

## Numbers

Run A: `cargo run --release` (defaults: 100,000 min calls, 3 rounds, 5,000 paced).

```
asupersync reactor backend: Epoll (selection fallback: Some(FeatureDisabled))
round 0 idle                 n= 807663 p50=    6.4us p95=   12.4us p99=   16.0us max=    743.6us
round 0 50 checks waiting    n= 862239 p50=    5.9us p95=   12.3us p99=   16.5us max=    850.6us
    checks during run: waiting before=50 after=50 finished+relaunched=111 errors=0
round 1 idle                 n= 748572 p50=    6.4us p95=   13.4us p99=   18.0us max=    674.2us
round 1 50 checks waiting    n= 871693 p50=    5.9us p95=   11.9us p99=   16.2us max=    943.9us
    checks during run: waiting before=50 after=50 finished+relaunched=120 errors=0
round 2 idle                 n= 854045 p50=    6.2us p95=   11.4us p99=   15.8us max=    234.0us
round 2 50 checks waiting    n= 886386 p50=    5.9us p95=   11.5us p99=   16.0us max=    920.0us
    checks during run: waiting before=50 after=50 finished+relaunched=106 errors=0
paced 1ms idle               n=   5000 p50=   11.5us p95=   25.1us p99=   38.5us max=    105.3us
paced 1ms 50 checks waiting  n=   5000 p50=   11.2us p95=   21.8us p99=   30.8us max=     81.9us
mean p95 idle=12.4us loaded=11.9us diff=-0.5us; noise floor (idle p95 spread)=2.0us
checks: finished=550 ops_issued=750 late_ignored=150 errors=0 waiting=0 lua_live_coroutines=0
hook late replies: 0
asupersync metrics: timer_threads_spawned=0 ... timers_registered=5070615 timers_fired=10700 timers_cancelled=5059865 active_timers=50
```

Run B: `cargo run --release -- 100000 3 10000`, straight after.

```
round 0 idle                 n= 821506 p50=    6.4us p95=   12.6us p99=   16.0us max=   1040.6us
round 0 50 checks waiting    n= 876973 p50=    5.8us p95=   12.5us p99=   16.2us max=    406.6us
round 1 idle                 n= 875834 p50=    6.1us p95=   11.1us p99=   15.7us max=    437.8us
round 1 50 checks waiting    n= 860033 p50=    5.9us p95=   12.5us p99=   16.6us max=    734.7us
round 2 idle                 n= 851981 p50=    6.2us p95=   12.0us p99=   16.0us max=   1738.8us
round 2 50 checks waiting    n= 861165 p50=    5.8us p95=   12.7us p99=   16.0us max=   1029.5us
paced 1ms idle               n=  10000 p50=   13.6us p95=   33.3us p99=   58.8us max=   1627.4us
paced 1ms 50 checks waiting  n=  10000 p50=   12.6us p95=   24.8us p99=   39.0us max=    214.3us
mean p95 idle=11.9us loaded=12.6us diff=+0.7us; noise floor (idle p95 spread)=1.5us
checks: finished=700 ops_issued=900 late_ignored=150 errors=0 waiting=0 lua_live_coroutines=0
hook late replies: 0
```

Two earlier runs, made before one `Box::pin` was removed from the hook call
path, gave the same picture (back-to-back p95 8.8–13.0 µs, paced p95 25–30 µs,
loaded minus idle −1.0 and −0.3 µs).

All calls succeeded (`fail=0`; the reply was checked to carry the edited header).
No hook missed its 100 ms deadline (`hook late replies: 0`).

Reading the numbers:

- Mark 1: the worst p95 in any run was 13.4 µs back to back and 33.3 µs paced,
  against a 200 µs budget: about 6× headroom on the paced (realistic) figure,
  15× back to back.
- Mark 2: the loaded-minus-idle p95 difference was −0.5 µs and +0.7 µs, each
  smaller than that run's noise floor (2.0 and 1.5 µs). The loaded p50 was
  consistently 0.3–0.5 µs *lower* than idle, probably because the extra activity
  keeps cores out of deep idle under the `powersave` governor. No measurable delay.
- Tails: the max in every run, idle or loaded, is 0.1–1.7 ms. They appear just as
  often without checks, so they are scheduling noise on a desktop machine, not
  the check state. They matter for the choice of hook deadline (see below).

## Tests (`tests/spike.rs`, `cargo test --release`)

| Test | What it shows |
|---|---|
| `reactor_is_platform_backend` | Reactor backend is `Epoll` or `IoUring`; a task's sleep spawns no fallback timer thread |
| `hook_round_trip_edits_flow` | A hook call from an asupersync task edits the flow and the edit comes back |
| `hook_network_call_is_an_error_not_a_block` | Mark 4. `pcall(t.http.send, ..)` and `pcall(t.cmd, ..)` return `false` with "not available in hooks"; an uncaught `t.http.send` makes the hook fail with that message; both return within 100 ms of a 5 s deadline |
| `hook_deadline_times_out_and_late_reply_is_dropped` | A 150 ms hook against a 20 ms deadline returns `TimedOut` in < 100 ms; the next call queues behind it and succeeds; the late reply is counted and dropped |
| `hook_instruction_limit_stops_runaway_hook` | `while true do end` in a hook ends with "instruction limit exceeded" |
| `fifty_checks_wait_concurrently` | 50 checks each waiting 300 ms all finish in < 900 ms (concurrent, not serial) |
| `cancel_drops_coroutines_and_ignores_late_completions` | Mark 3. Ten cycles of: start 50 two-step checks (job A) and 3 (job B); cancel A while all 53 wait; at once only B's 3 coroutines are waiting and Lua holds exactly 3 coroutines after GC; then A's 50 late completions are ignored without error while B finishes both steps (result 400); Lua heap after the ten cycles within 16 KiB of the start |

## How the real reactor was confirmed

1. `Runtime::io_reactor_capability_snapshot().backend()` returns `IoReactorBackend::Epoll`.
   `RuntimeBuilder::build()` (src/runtime/builder.rs) falls back to "timer-paced I/O
   polling" only when `create_reactor_with_policy` fails, and records that as
   backend `Unavailable` in the same snapshot. `selection_fallback: FeatureDisabled`
   refers to io_uring (the `io-uring` feature is off), not to the reactor.
2. With the `runtime-metrics` feature, `metrics::snapshot().timer_threads_spawned`
   stays 0: no sleep fell back to the process-global fallback timer thread.

This spike does no socket I/O, so it shows the reactor is constructed and the
timer driver is used; it does not show socket readiness wakeups (spike 1's job).

## Observations that should change the plan

1. **Thread hand-off works with plain std channels plus one asupersync call.**
   Engine → Lua thread: `std::sync::mpsc::SyncSender::try_send` (never blocks an
   async worker). Lua thread → engine: `asupersync::channel::oneshot::Sender::send_blocking`,
   which, despite its name, does not block; it commits the value and wakes the
   receiver without a `Cx`. The normal `send`/`reserve` need a `&Cx`, which a
   plain thread does not have. Check I/O is started from the check thread with
   `RuntimeHandle::spawn_with_cx`. Section 5.4 can name these.
2. **Send/Sync.** `mlua::Lua` is `!Send` without the `send` feature. Creating each
   state on its own thread and never moving it means the `send` feature is not
   needed, and should not be enabled (it adds locking). Everything crossing the
   boundary is plain owned data (`String`s), so nothing Lua-typed is shared.
3. **Yielding needs no mlua `async` feature.** `t.http.send` in the check state is
   a short Lua wrapper around `coroutine.yield(req)`; the host drives coroutines
   with `Thread::resume` and `Thread::status`. This keeps the check thread's loop
   a plain blocking `recv`, with no executor inside it. mlua's `async` feature
   (`Thread::into_async`, `create_async_function`) would need a waker-driven
   executor on the check thread and was not needed.
4. **Section 8 wording.** The hook-state `t.http.send` / `t.cmd` *raise* a Lua error
   (catchable with `pcall`), rather than return one. The plan says "return a
   documented error"; say "raise". Calling the check-state `t.http.send` outside a
   coroutine also needs a defined error (done here with `coroutine.isyieldable()`).
5. **Cancelling a job must also cancel its I/O.** Here the I/O tasks were spawned
   into the root region and deliberately left running, to exercise the late
   path; that is why `active_timers=50` at exit. In teapot each job's I/O should
   live in the job's own asupersync region/scope so cancel stops the sockets too.
   The late-completion guard (op id not found → ignore) is still required,
   because a completion can already be queued when the cancel arrives.
6. **The check thread holds a sender to its own queue** (for completions), so
   closing the queue never ends it. It needs an explicit stop message on the
   control path. (Found as a test hang.) This fits 5.4's "stop and cancel travel
   on their own path".
7. **Hook deadline.** With p95 ≈ 10–35 µs but tails of up to about 2.7 ms from OS
   scheduling on a loaded desktop, a hook deadline in the low milliseconds would
   produce false timeouts. Something like 50–100 ms for the default seems right;
   the spike used 100 ms and never hit it.
8. **Instruction limit.** `Lua::set_hook(HookTriggers::new().every_nth_instruction(1000), ..)`
   works and is cheap enough to leave on (it is inside the numbers above). The
   check state needs the same per-resume limit; not tested here.
9. **API surprises.** mlua 0.12: `ThreadStatus` is not re-exported at the crate
   root; it is `mlua::thread::ThreadStatus`. The plan's `serialize` feature still
   exists as an alias for `serde`. asupersync 0.6.2: `time::timeout(now, dur, fut)`
   takes the current time explicitly (`cx.now()`); `oneshot::Receiver::recv`
   takes `&Cx`. Every hook call registers and cancels one timer for its
   deadline (5.1 M of each in run A, `active_timers` back to the 50 left by
   observation 5, so no leak).
10. **Idle CPU.** asupersync workers spin, then `sched_yield`, then park before
    sleeping (about 10 M `sched_yield` calls in a 47 s run; the process used about 108% of one core).
    That makes back-to-back calls fast (5–6 µs) but costs CPU under light, bursty
    load. Not part of this spike's marks; worth measuring idle CPU in spike 1.
