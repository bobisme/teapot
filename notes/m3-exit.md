# M3 exit

This note collects what M3 measured and delivered. bn-35lx writes the exit
review; this section is bn-26qc's (the hook throughput benchmark).

## Hook throughput against spike 3 (bn-26qc)

Spike 3 (`spikes/s3/RESULTS.md`) measured the hook hand-off alone: p95 round
trip 11 to 13 us back to back and 25 to 33 us paced at 1 ms, with a flow
table built in Lua. This benchmark measures the same hand-off in the shipped
host, and then the whole proxied request with the Lua stage in the
pipeline, which spike 3 could not.

### How to run

```sh
just lua-bench          # about 15 minutes; needs `oha`; never part of `just check`
```

or the pieces (all `#[ignore]`d, release mode, they assert nothing about
time):

```sh
cargo test -p teapot-lua --release --test limiter_bench -- --ignored --nocapture
cargo test -p teapot-engine --release --test lab lua_bench::hook_round_trip -- --ignored --nocapture
LUA_BENCH_ROUNDS=5 LUA_BENCH_SECS=4 \
  cargo test -p teapot-engine --release --test lab lua_bench::proxied -- --ignored --nocapture --test-threads=1
```

Knobs: `LUA_BENCH_SECS`, `LUA_BENCH_ROUNDS`, `LUA_BENCH_ONLY=<scenario>`,
`LUA_BENCH_CALLS`, `LUA_BENCH_PACED`, `LUA_BENCH_CONFIG` (extra
`config.toml` text, e.g. a `[lua]` section), `OHA`. Code:
`crates/teapot-engine/tests/lab/lua_bench.rs` and
`crates/teapot-lua/tests/limiter_bench.rs`.

### Method

- **Round trip** (`hook_round_trip`): `HookCaller::call` from one asupersync
  task (4 workers), one call at a time, an empty hook, real hook thread,
  real instruction limiter, 100,000 calls back to back and 10,000 paced at
  1 ms, 5,000 warm-up calls. Same shape as spike 3, but the call carries no
  flow (spike 3 built a flow table with 4 headers and appended one), so it
  measures the hand-off, not the flow object. Instant-based, from the task.
- **Proxied requests** (`proxied_requests`): a whole engine
  (`engine::run`, 4 proxy workers, a project with `127.0.0.1` in scope, the
  capture writer and SQLite on), scripts in the user script directory
  loaded by the real loader, the testbed as origin on loopback, `oha`
  sending `GET http://127.0.0.1:<port>/hello` through the proxy
  (`-x`). Per scenario and round: a fresh engine, one warm-up second, then
  `oha` at 50 keep-alive connections for throughput (and process CPU per
  request from `/proc/self/stat`), then at one connection for latency. The
  scenarios run interleaved, and the order rotates each round. Sanity
  requests before the timing prove the hooks ran (the edit scenarios show
  the header or body at the origin or client; the unmatched scenario shows
  the header is absent). Loopback only; scratch data under `target/tmp`,
  removed per run.
- **Limiter** (`limiter_cost`): the same Lua loop in a bare `mlua::Lua` and
  in one with `Limiter::install`, each call bracketed by `fresh` and
  `settle` as the hook host does; median of 7 runs.
- Scenarios: `no-script`; `five-unmatched` (5 request hooks with filter
  `host:nope.test`); `empty-1` (one matching empty request hook);
  `reads-headers` (method, path, 3 headers); `edits-header` (request header
  set: the request is re-serialised and goes through the edit scope
  decision); `edits-body` (a response hook replaces the body);
  `five-empty` (5 scripts, one matching empty hook each); `five-edit`
  (5 scripts, each sets its own header).
- Machine: AMD Ryzen Threadripper 9970X, 64 hardware threads, `powersave`
  governor, Linux 7.2.8, rustc 1.100.0, release profile.

### The machine was not quiet

Nine other workers were building and testing the whole time. The 1-minute
load average on 64 threads was **13 to 59, mostly 25 to 45** (spike 3's runs:
2.2 to 2.9). Throughput at 50 connections swung by **70 to 190 percent
between rounds of the same scenario** (for example `no-script` ran 3,715 to
10,548 requests per second in one 5-round run), so a difference of a few
percent in throughput cannot be read from these runs. What the numbers can
show: the best round (the least disturbed one), latency at one connection
(steadier), and a CPU profile (which does not depend on contention). Treat
anything below about 10 percent in the throughput columns as unresolved. A
re-run on a quiet machine is worth doing before the exit review; the
benchmark is built for it.

### Results

**Hook round trip** (empty hook, no flow; three rounds, two repeats; load
average 20 to 37 at the start):

| | p50 | p95 | p99 |
|---|---|---|---|
| back to back | 2.9 to 3.8 us | 3.9 to 7.1 us | 4.5 to 8.3 us |
| paced 1 ms | 7.8 to 11.7 us | 12.6 to 27.9 us (one noisy round: 119 us) | 17.5 to 304 us |

Spike 3: p95 11 to 13 us back to back, 25 to 33 us paced. The shipped hand-off
is at least as fast as the spike's (it does less per call: no flow). It is
well under the 200 us mark of spike 3's pass criterion.

**Proxied requests**, latency at one connection (microseconds), best round
and median over the rounds, and the added p95 against `no-script` (second
repeat: 5 rounds of 4 s, load average 24 to 44):

| scenario | p50 median | p95 median | p95 best | added p95, median | added p95, best |
|---|---|---|---|---|---|
| no-script | 39 | 76 | 74 | 0 | 0 |
| five-unmatched | 45 | 100 | 76 | +23 | +2 |
| empty-1 | 52 | 106 | 92 | +29 | +18 |
| reads-headers | 55 | 106 | 95 | +29 | +21 |
| edits-header | 62 | 130 | 109 | +54 | +35 |
| edits-body | 60 | 114 | 86 | +38 | +12 |
| five-empty | 58 | 207 | 97 | +131 | +22 |
| five-edit | 74 | 137 | 129 | +61 | +55 |

First repeat (7 rounds of 4 s, load 19 to 48), added p95 median / best:
five-unmatched +4 / +7, empty-1 +46 / +23, reads-headers +32 / +28,
edits-header +151 / +53, edits-body +35 / +31, five-empty +20 / +20,
five-edit +82 / +55. The no-script p99 is 0.8 to 1.3 ms in every run (the
loaded machine, not the hooks: it is the same in every scenario).

A matching hook adds about 12 to 30 us at p50 (a round trip of 3 to 8 us
plus building the snapshot and the flow object) and about 20 to 55 us at
p95 in the best rounds. Five matching hooks on one flow cost little more
than one, because the five run in one hand-off on one flow object.

**Throughput at 50 connections**, requests per second (the same two
repeats; the best round of each scenario, then the median):

| scenario | best, 7 rounds | median, 7 rounds | best, 5 rounds | median, 5 rounds |
|---|---|---|---|---|
| no-script | 10,181 | 8,258 | 10,548 | 6,691 |
| five-unmatched | 9,048 | 6,418 | 9,633 | 5,101 |
| empty-1 | 10,154 | 8,346 | 10,398 | 8,014 |
| reads-headers | 10,535 | 8,928 | 10,001 | 7,942 |
| edits-header | 9,056 | 7,330 | 9,211 | 7,398 |
| edits-body | 9,751 | 4,806 | 10,485 | 8,238 |
| five-empty | 8,432 | 6,721 | 10,158 | 8,533 |
| five-edit | 7,794 | 7,088 | 8,877 | 6,159 |

The best rounds put `empty-1`, `reads-headers`, `edits-body` and
`five-empty` within 6 percent of `no-script` in one run or the other, and
`five-unmatched` 9 to 11 percent below; but the medians (which are the ones
that disagree with each other) show the noise is larger than any of these
gaps, and `five-unmatched` is below `empty-1`, which does strictly more
work, in the same runs. The ordering is noise. The CPU per request (process
CPU time over the 50-connection run, 4 s) was 168 us for `no-script`, 191 to
200 us for the three trivial hook scenarios and the unmatched one, 212 us for
`edits-body`, and 252 to 261 us for the two request-edit scenarios, with
about 20 percent spread between rounds of one scenario: also not precise,
and it includes the workers' idle spinning.

**CPU profile** (`perf record -F 499`, user space, 10 s at 50 connections,
one run per scenario; shares of samples):

| | no-script | five-unmatched | edits-header |
|---|---|---|---|
| Lua stage, hook table, filters, scope, noise class, mlua, Lua VM | 0.5 % | 1.0 % | 1.7 % |
| SQLite, rusqlite, the capture writer | 36 % | 36 % | 31 % |

In `edits-header`, an edit adds `idna::uts46` and `names::canonical::canonicalize`
(about 1 % together: the edited destination is canonicalised again for the
scope decision). The proxy's own CPU is dominated by the capture writes, not
by Lua.

**Instruction limiter** (`limiter_cost`, bare `mlua` against the limiter
installed, loop of integer arithmetic; two runs, same result):

| loop iterations (about 4 VM instructions each) | bare | limited | overhead |
|---|---|---|---|
| 10 (a tiny hook) | 69 to 75 ns | 140 to 155 ns | +70 to +80 ns |
| 250 (about 1,000 instructions) | 960 to 1,060 ns | 2.4 to 2.6 us | +147 to +148 % |
| 25,000 | 91 us | 228 to 231 us | +152 to +154 % |
| 250,000 (about 1 M instructions) | 873 to 909 us | 2.2 to 2.3 ms | +152 to +154 % |

### Against the acceptance criteria

1. **Non-matching hooks cost under 2 % throughput: not shown by the
   throughput runs, and probably met.** Five unmatched hooks cost 0.5
   percentage points of CPU samples in the profile (1.0 % against 0.5 % for
   the Lua stage, the filters, the scope and the noise class, with the
   machine's contention not in it), which is about 1 us of a 190 us request.
   Latency at one connection shows +4 to +23 us at the median p95 and +2 to +7
   us at the best. But throughput at 50 connections on this machine varies
   70 to 190 percent between rounds, so a 2 percent difference cannot be
   measured here and the best-round figure (9 to 11 percent below
   `no-script`) is noise of the same size. This criterion needs a re-run on
   a quiet machine to be closed; the profile says it will pass.
2. **One matching trivial hook, p95 added latency under 200 us: met.**
   `empty-1` adds +18 us (best round) and +29 to +46 us (median), `reads-headers`
   +21 to +32 us, `edits-header` +35 to +54 us (one noisy median: +151 us).
   Every scenario's best added p95 is under 60 us; the largest single median
   (+151 us, `edits-header`, first repeat; +131 us for `five-empty` in the
   second) is still under 200 us and comes from rounds with load above 40.
   Spike 3's own mark (round trip p95 200 us or less) holds with a wide margin
   (4 to 7 us back to back, 13 to 28 us paced).
3. **A number that misses gets a bone with the profile: nothing missed
   outright**, so no bone is filed for the two criteria. Two findings for
   the lead are below.

### Findings for the lead

- **The per-instruction limiter makes Lua code 2.5 times slower
  (+150 %).** Lua 5.4 runs every instruction through its
  slow path once any count hook is set, so the hook every 1,000 instructions
  costs about 1.4 ns on every instruction, not 1 hit in 1,000. For hooks of
  tens of instructions (what hooks mostly are) the cost is a fixed 70 to
  80 ns a call: nothing. A CPU-bound hook is about 2.5 times slower than it
  needs to be: 10 M instructions (the default budget) take 9 ms bare and
  about 23 ms limited, which is under the 100 ms deadline either way. Spike
  3 left the limiter on and measured only tiny hooks, so this was not seen
  there. Options, none urgent: leave it (the deadline already bounds a
  hook, and the budget is a second guard), raise `INSTRUCTION_STEP` (does
  not help: the slow path is per instruction, not per hit), or make the
  instruction budget optional per script. Worth a decision before bn-s57n and
  bn-2nel put more hooks on the same thread. No bone filed; say if you want
  one.
- **The proxied path is bound by capture, not Lua.** About a third of the
  CPU is SQLite and the writer; the whole Lua side is 0.5 to 2 %. If hook
  throughput ever matters, the profile says to look at the writer first.
- **A request edit costs about 90 us of CPU more than a header read** in
  the CPU column (261 against 200 us), and the profile shows part of it in
  IDNA canonicalisation of the destination on every edited request (about
  1 % of CPU). A cache or a skip for an unchanged host would remove it. Not
  done: a measurement bone does not tune production code.
- The stage builds a full flow snapshot (a clone of the request, the
  connection facts, the scope and noise class) before it evaluates the
  hook filters, so a flow with unmatched hooks still pays the snapshot and
  buffers the body (`wants_request_body`). It is cheap today (0.5 points),
  but a host or method filter could be answered without a snapshot.

### Where this is not comparable with spike 3

- The spike built a flow table (method, URL, 4 headers) and appended a
  header in Lua; the round-trip test sends an empty call with no flow. The
  real flow object cost is in the proxied numbers, not the round trip.
- The spike ran one task spawned with `Cx::spawn`; the benchmark runs the
  loop in the `block_on` root task on a 4-worker runtime.
- The spike's load average was about 2.5; these runs were at 13 to 59.
- The spike had no proxy: the proxied numbers are new and include the
  capture writer, the relay and the pass and scope decisions.
