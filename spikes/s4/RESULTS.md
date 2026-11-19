# Spike 4: the proxy path under asupersync 0.6.2's lab runtime

Bone bn-1uu. This is throwaway code. Its purpose is to decide whether deterministic tests of the proxy path are practical (plan section 14, "Engine"), and what the M1 test harness needs.

**Verdict: PASS.** Both pass marks are met.

There is one condition. The determinism holds only after the TLS byte lengths are made independent of OS randomness. With spike 1's ECDSA certificates, two runs with the same seed diverged in 28 of 100 seeds once reads and writes were short. With Ed25519 certificates and fixed-length serial numbers, no run diverged: not the HTTP trace, not the lab's schedule, and not even the ciphertext byte counts. This held across processes too. Details are under "Determinism".

| Mark | Result |
|---|---|
| 1. For each of 100 seeds, two runs with the same seed give an identical HTTP-level trace | **PASS.** 0 mismatches in 100 seeds. Wall time for the 200 runs: **0.45 s** (4 clients × 5 keep-alive requests, CONNECT plus TLS on both legs). A harder variant also had 0 mismatches in 100 seeds: 4 virtual workers, with every read and write on every leg cut to 1 to 7 bytes. Wall time 1.2 s. |
| 1b. Different seeds give different interleavings | **Yes.** 99 distinct completion orders in 100 seeds, and 49 distinct lab trace fingerprints. The 4-worker short-I/O variant gave 70 distinct orders. |
| 2. Fault injection for reset, stall and partial write | **PASS.** Each has a test, listed below. Each fault scenario is also checked for same-seed determinism over 20 seeds. A 2-second virtual stall runs in **3 ms** of wall time. A 7-virtual-second run also takes 3 ms. |

`cargo test --release` in `spikes/s4` runs 10 tests in 3.5 s wall. One more test is `#[ignore]`d: it is the measurement matrix below.

## What was built (`spikes/s4`, its own Cargo workspace)

- Dependencies: `asupersync =0.6.2` with feature `tls` only, plus `rustls 0.23` (ring), `rcgen 0.14`, `httparse` and spike 1 by path. `Cargo.lock` started as a copy of spike 1's. `cargo tree -i tokio` prints nothing. No real sockets are opened.
- `src/lib.rs`, `run_scenario(seed, &Scenario) -> RunOutput`. It runs one scenario inside `asupersync::lab::run_async_under_lab_with_config`. The root task does the following:
  - Spawns an **origin** accept loop on a `VirtualTcpListener`. Each origin connection is its own task, running `TlsAcceptor` with its own CA and leaf, keep-alive and Content-Length bodies. The origin has fault paths: `/reset`, `/close`, `/stall-head` and `/stall-body`.
  - Spawns N **client** tasks. Each client does the following:
    1. Makes a `VirtualTcpStream::pair`.
    2. Spawns **spike 1's `handle_client`, unchanged**, on the proxy end.
    3. Sends `CONNECT`, does TLS through the proxy, and sends M keep-alive GETs.
    4. Records each response.
    5. Waits a virtual grace period for its handler task, cancels the task with `TaskHandle::abort` if it is still running, and records the handler's result.
  - The upstream `Dialer` (`VirtualDialer`) makes a pair for each dial and records the connection: id, host and port. It injects the far end into the origin's listener.
- `src/wire.rs`, `Wire<S>`: a stream wrapper on **every** connection end. It provides byte counters, an injected RST, and short reads and partial writes at seeded split points. asupersync has no equivalent for virtual TCP (see below).
- The trace (`Trace`) records the following:
  - Per request: client, index, outcome, status, body length, FNV-1a body hash, global completion order and virtual time.
  - Per handler: the result, and whether the harness had to cancel it.
  - Per upstream connection, at the origin: host, port, requests parsed, and plaintext request bytes received.
  - The root task's end time.
- Separately, `RunOutput` carries the ciphertext byte counts at all four ends of every connection, and the lab's `LabRunReport` (seed, steps, trace fingerprint).
- Tests:
  - `tests/determinism.rs`: the two 100-seed pass-mark tests, plus the ignored ECDSA/Ed25519 matrix.
  - `tests/faults.rs`: the fault, byte-counting and hang tests.

### Changes to `spikes/s1` (both in `src/ca.rs`, both needed for determinism)

1. Added `SpikeCa::generate_with_alg(name, &'static rcgen::SignatureAlgorithm)`. The CA's key algorithm now also applies to every leaf it mints. `SpikeCa::generate` is unchanged in behaviour and still uses ECDSA P-256.
   - Why: ECDSA signatures are DER-encoded with a random nonce, so they are 70 to 72 bytes. The certificate and CertificateVerify sizes therefore vary per run, and that perturbs lab schedules under short reads. Ed25519 signatures are a fixed 64 bytes.
2. Certificates now get an explicit 20-byte serial: `0x40` followed by 19 bytes of the public key.
   - Why: rcgen's default serial is a key hash with leading zero bytes stripped. That makes it one byte shorter about 1 time in 128, so certificate lengths still varied with Ed25519. In 500 same-seed run pairs, this caused 20 ciphertext-count mismatches and 2 trace mismatches. After the fix there were 0 and 0.
   - This change also applies to spike 1's ECDSA path. It is harmless there: serials are still unique per key.

The spike 1 binaries rebuild cleanly. The handler (`handler.rs`) needed **no change**. The generic `C: AsyncRead+AsyncWrite+Unpin+Send` client stream and `D: Dialer` seams were enough.

## asupersync 0.6.2 API, as used (read from `~/.cargo/registry/src/*/asupersync-0.6.2/src`)

`pub mod lab` and the virtual TCP types are **not feature-gated** (`lib.rs:214`). The only feature this spike needs is `tls`.

### Lab runtime

| What | Where / signature | Notes |
|---|---|---|
| `LabConfig` | `asupersync::lab::LabConfig` (`lab/config.rs:123`). `LabConfig::new(seed: u64)`, `.worker_count(usize)`, `.max_steps(u64)`, `.no_step_limit()`, `.entropy_seed(u64)`, `.with_chaos(ChaosConfig)`. The pub field `auto_advance_time: bool` has no builder method. | Defaults: 1 worker, `max_steps` 100,000, `auto_advance_time = false`, oracles on, panic on obligation leak and on futurelock. |
| One-shot runner | `asupersync::lab::run_async_under_lab_with_config<F, Fut, T>(config: LabConfig, task: F) -> (T, LabRunReport)` where `F: FnOnce(Cx) -> Fut + Send + 'static`, `Fut: Future<Output = T> + Send + 'static` (`lab/runtime.rs:6253`). Also `run_async_under_lab(seed, f)`. | Runs on the **calling thread**. It panics if the root task does not finish, if any oracle fails (task leak, obligation leak, quiescence and others), or if the run is not quiescent. Every passing run here therefore also proves that no task was left over. On failure it writes a crashpack to `target/test-artifacts/` unless `ASUPERSYNC_AUTO_ARTIFACTS=0`. |
| Runtime object | `asupersync::lab::LabRuntime` (`lab/runtime.rs:2407`). `new(LabConfig)`, `with_seed(u64)`, `run_until_quiescent() -> u64`, `run_until_idle()`, `run_with_auto_advance() -> VirtualTimeReport`, `advance_time(nanos)`, `advance_time_to(Time)`, `next_timer_deadline()`, `is_quiescent()`, `report() -> LabRunReport`. | Not used directly here. The one-shot runner wraps it. |
| Report | `LabRunReport { seed, steps_total, quiescent, now_nanos, trace_fingerprint, trace_certificate, oracle_report, invariant_violations, .. }` | `trace_fingerprint` and `steps_total` work as a schedule-level determinism check. |
| Spawning, joining, cancelling | `Cx::spawn(|cx| fut) -> Result<TaskHandle<T>, SpawnError>` (`cx/cx.rs:5123`). `TaskHandle::{join(&cx).await, is_finished(), try_join(), abort(), abort_with_reason(..)}` (`runtime/task_handle.rs`). `asupersync::runtime::{TaskHandle, JoinError, yield_now}`. | `abort()` on a parked task wakes it. The task's next virtual-TCP poll then returns `io::ErrorKind::Interrupted` "cancelled", which is spike 1's friction item 7. |

Environment overrides: `run_async_under_lab_with_config` applies `ASUPERSYNC_LAB_TEST_SEED`, `ASUPERSYNC_WORKERS` and `ASUPERSYNC_MAX_STEPS` to **every** run. With the seed variable set, a 100-seed loop silently tests one seed. `run_scenario` now asserts `report.seed == seed`. The assertion was checked: with `ASUPERSYNC_LAB_TEST_SEED=5`, both 100-seed tests fail.

### Virtual TCP (`asupersync::net::tcp`, file `net/tcp/virtual_tcp.rs`)

- `VirtualTcpStream::pair(a: SocketAddr, b: SocketAddr) -> (VirtualTcpStream, VirtualTcpStream)`.
  - Implements asupersync's `AsyncRead`, `AsyncWrite` and `Unpin`, and `traits::TcpStreamApi`. `connect` returns `Unsupported`.
  - Each direction has an in-memory 64 KiB buffer with real backpressure. A write is only partial when the buffer is full. `poll_flush` does nothing. `poll_shutdown` gives the peer EOF.
  - On `Drop`, the peer's reads get EOF and its writes get `BrokenPipe`.
  - Every read and write first checks `Cx::current()` for cancellation and returns `Interrupted` if it is set.
  - Wakeups go directly through wakers. No reactor is involved.
- `VirtualTcpListener::new(SocketAddr)`, `.inject_connection(stream, remote)`, `.injector() -> VirtualConnectionInjector` (`Clone`, `inject(stream, remote)`), and `.close()`. After `close`, `accept` errors, which is how the origin loop ends. `accept` is the `TcpListenerApi` trait method, from `asupersync::net::tcp::traits`. The accept queue holds 16 connections.

### Virtual clock

- `Cx::now() -> asupersync::types::Time` (`cx/cx.rs:3158`). This is the timer driver's time. In the lab it is virtual and **starts at 0**. `Time::as_nanos()` and `Time::from_nanos()`.
- `asupersync::time::sleep(now: Time, d: Duration)`, `sleep_until(Time)`, and `timeout(now: Time, d: Duration, fut) -> TimeoutFuture` (output `Result<T, Elapsed>`). `asupersync::time::wall_now()` routes through the current `Cx`'s driver.
- TLS handshake timeouts use the same driver (`tls::timeout_now`, `tls/mod.rs:89`), so they would follow virtual time.
- Virtual time moves only when you move it:
  - Set `LabConfig.auto_advance_time = true`. `run_until_quiescent` then jumps to the next timer whenever nothing is runnable.
  - Or call `run_with_auto_advance()`, `advance_time()` or `advance_time_to()`.
  - The scheduler does not advance time per step.

### Fault injection: what asupersync has, and why none of it reaches virtual TCP

- **`asupersync::lab::chaos::ChaosConfig`** (`.with_cancel_probability`, `.with_delay_probability`, `.with_io_error_probability`, `.with_io_error_kinds`, `.with_wakeup_storm_probability`, `.with_budget_exhaust_probability`, `light()`, `heavy()`), set with `LabConfig::with_chaos`.
  - Cancellation, wakeup storms and budget exhaustion act on tasks.
  - **I/O errors and I/O delays act only on readiness events of sources registered with the `LabReactor`** (`runtime/reactor/lab.rs` around line 900). `VirtualTcpStream` never registers with it, so chaos cannot reset, stall or split a virtual TCP connection.
  - Not used here. Random cancellation is the wrong tool for a scripted reset.
- **`asupersync::lab::network::DeterministicNetwork`** with `Fault::{Partition, Heal, HostCrash, HostRestart}` and `NetworkConditions`. It is a packet/message simulator for the distributed-remote harness (`lab/network/harness.rs`) and has **no byte-stream API**. It does not apply to a proxy.
- **`asupersync::lab::injection::LabInjectionRunner`** with `InstrumentedFuture` and `InjectionStrategy::AllPoints`. It injects cancellation at every await point of a future, with oracles. Not tried here. It is a good later fit for "cancel the connection task at every await point and check that nothing leaks".
- **Missing in 0.6.2:** connection reset (RST), half-open or stalled peers, short reads and partial writes at chosen points, per-connection byte counters, connection identity, and a virtual resolver. The spike wrote `Wire` for the first five, and `VirtualDialer`/`ConnInfo` for connection identity.

### Resolver

There is nothing virtual.
- `asupersync::net::{lookup_one, lookup_all}` run std `ToSocketAddrs` on a blocking thread (`net/resolve.rs`). In the lab that is a real thread and a real lookup.
- `asupersync::net::dns::Resolver` is a concrete UDP/TCP DNS client. It has `with_time_getter` and `with_entropy`, but no trait to substitute answers.

teapot needs its own resolver trait.

## The fault tests (`tests/faults.rs`)

| Test | Fault and mechanism | Observed (deterministic over 20 seeds) |
|---|---|---|
| `reset_mid_response` | The origin sends the head and 300 of 2,000 body bytes, waits 1 ms (virtual), then sets `reset` on the proxy's end of the wire and drops its own end. The proxy's next read returns `ConnectionReset` and unread bytes are discarded, which models an RST. | The handler ends with `Err(injected reset)`, without being cancelled. The client gets **no** bytes of the response: the handler buffers whole responses, so the client sees `UnexpectedEof` (TLS closed without close_notify). Requests 3 and 4 of that client never run. The other 3 clients are unaffected. |
| `abrupt_close_mid_response` | The origin sends a partial body and drops its end: EOF with no close_notify. | The handler returns `Err(tls connection closed without close_notify)` and the client gets `UnexpectedEof`. |
| `stall_before_response_head_two_virtual_seconds` | The origin reads the request and never answers, but keeps reading. The client's `asupersync::time::timeout` of 2 s fires. | The client records `timeout` at virtual time **2.001 s** (exactly 1 ms of think time plus 2 s). The handler is in spike 1's `watch_client`, sees the client go, and returns `ClientGoneMidUpstream`. The upstream end is dropped and the origin task ends. **Wall time 3 ms.** |
| `stall_mid_body_needs_cancellation` | The origin sends the head and 100 of 5,000 body bytes, then stops sending. The client times out at 2 s and leaves. | **Gap found in the handler:** it is in `fill_to`, reading the body, and does **not** watch the client there. It stays parked after the client has gone. After the 5 s virtual grace, the harness calls `TaskHandle::abort()`. The handler then ends with `Err(cancelled)`, the upstream end is dropped, and the run reaches quiescence with every oracle passing. End time 7.001 s virtual, 3 ms wall. |
| `short_io_at_random_split_points_changes_nothing_at_http_level` | `Wire` with a maximum of 1, 2, 3, 7, 64 or 1,000 bytes per poll on all four ends of every connection, 10 seeds each. Split sizes come from a seeded SplitMix64. | Outcomes, statuses, body lengths and body hashes are identical to the clean run, and every handler ends `Clean`. |
| `connect_head_split_at_every_byte` | The `CONNECT` head is written in two writes, split at every position 1..len with a `yield_now` between them. This is done with whole-buffer I/O and again with 1-byte I/O. | All requests succeed. |
| `refused_request_reaches_no_peer` | A byte-counting peer. A chunked request is refused by spike 1 with 501. | As the first request: the origin saw **no connection and no byte**. As the second request on a live upstream: the origin parsed exactly 1 request and exactly that request's 53 bytes. Ciphertext at the origin end was 408 bytes in and 1,287 out. |
| `parked_handler_without_cancellation_is_reported_as_a_hang` | The same mid-body stall, with no cancel. | The lab runs to `max_steps` and panics with `quiescent=false` and a rerun hint (`ASUPERSYNC_LAB_TEST_SEED=3 cargo test ...`). At `max_steps(200_000)` this takes 80 ms. At 20,000,000 it took 7 s. The scenarios need at most about 3,100 steps (1-byte I/O). |

## Determinism: what is and is not deterministic

**Deterministic:**
- The lab scheduler. It runs on one OS thread. `worker_count` is a simulation, and no threads are spawned. The scheduler draws from a seeded `DetRng` each step, and its sets use a seeded `DetHashSet`.
- The virtual TCP wakeups.
- Virtual time.
- With Ed25519 and fixed-length serials, everything this spike measures:
  - the HTTP trace;
  - `steps_total`;
  - `trace_fingerprint`;
  - the ciphertext byte counts at every connection end.
- **Across processes:** a digest over all 100 seeds' traces was identical in 3 separate `cargo test` processes (`3390759107515f70` default, `9395aa3ed21f7223` 4 workers with short I/O). This means std `HashMap` random seeds per process do not leak into the path.

**Not deterministic, and how each is handled:**
- **TLS content.** rustls and ring draw OS randomness: client and server randoms, key shares, ECDSA nonces and ticket keys. No `CryptoProvider` seeding was attempted. ring's key exchange and ECDSA signing call ring's own `SystemRandom` directly, not the provider's `secure_random`, so seeding the provider would not cover them. The spike makes **lengths** fixed instead of content. Ciphertext bytes differ every run, but the number of bytes and of polls does not.
- **Measured hazard (ignored test `measure_ecdsa_vs_ed25519_matrix`, 100 seeds × 2 runs per cell):**

  | Keys | Workers, max bytes per I/O | Same-seed trace mismatches | Schedule mismatches | Ciphertext-count mismatches |
  |---|---|---:|---:|---:|
  | ECDSA P-256 | 1, whole | 0 | 0 | 100 |
  | ECDSA P-256 | 4, whole | 0 | 0 | 100 |
  | ECDSA P-256 | 1, 64 | 0 | 0 | 100 |
  | ECDSA P-256 | **4, 7** | **28** | **31** | 100 |
  | ECDSA P-256 | 1, 1 | 0 | 0 | 100 |
  | Ed25519 + fixed serial | every row above | 0 | 0 | 0 |

  With ECDSA, the result depends on luck: whole-buffer I/O hides the problem, and short I/O exposes it.
- **Wall clock in the path.**
  - Spike 1's `Minter` uses `OffsetDateTime::now_utc()` for certificate validity and `Instant::now()` for mint statistics.
  - rustls checks certificate validity against its default (wall-clock) time provider.
  - None of these affects the trace. But a virtual jump of days does **not** expire a certificate. To test expiry, the harness must give rustls a `TimeProvider`, and the minter a clock, that read virtual time.
- **Thread counts.** None in the lab. `spawn_blocking`, and with it `net::lookup_*`, would bring in real threads. Keep both out of lab-tested paths.
- **Hashing.** Only spike 1's minter cache uses std `HashMap`, and it is never iterated. Engine code whose iteration order affects what is sent must use `BTreeMap` or a fixed hasher.
- **Environment.** The `ASUPERSYNC_*` overrides described above.

## What did not work or is missing

- **asupersync's chaos does not reach virtual TCP**, and virtual TCP has no fault hooks. Reset, stall, short I/O and byte counting are all teapot's own wrapper. The wrapper is about 150 lines and was straightforward.
- **No virtual resolver** in asupersync.
- **A hang costs `max_steps` of spinning before it is reported.** The lab does not stop on "nothing runnable, no timers, not quiescent". A harness built on `LabRuntime` directly (`run_until_idle()`, then `next_timer_deadline().is_none() && !is_quiescent()`) can report a deadlock at once and list the parked tasks.
- **Spike 1 handler gaps found by the faults.** These are not harness problems:
  - The client is not watched during the body read or relay, so a mid-body stall parks the task until it is cancelled.
  - There are no timeouts.
  - An upstream reset mid-response gives the client a bare TLS EOF and no 502.
- **Not attempted:**
  - Early ClientHello in the same segment as `CONNECT` (`Prefixed`). asupersync's `TlsConnector` cannot produce that, so it needs a hand-written ClientHello.
  - `LabInjectionRunner` (cancellation at every await point).
  - `ChildRegion` cancellation in the lab. `TaskHandle::abort` was used instead.
  - A seeded rustls `CryptoProvider` (see above).

## What the M1 harness needs

| Need | asupersync provides? | teapot builds | Effort guess |
|---|---|---|---|
| **Lab runtime driver**: seed loop, `auto_advance_time`, small `max_steps`, seed-override guard, fast deadlock detection | Partly: `run_async_under_lab_with_config`, `LabRuntime` | A wrapper on `LabRuntime` that asserts the seed, detects "idle with no timers and not quiescent" at once, and returns trace plus report. Pattern: `run_scenario` here. | 0.5 day |
| **Virtual resolver** whose answers a test scripts and can change between requests | **No.** `net::lookup_*` use real threads and the system resolver. `dns::Resolver` is concrete UDP. | A `Resolve` trait in the upstream connector, e.g. `fn resolve(&self, host: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send`. Production: pins, then the system resolver. Test: `ScriptedResolver` with a per-name queue of answers, which records every query with its virtual time. The gate then dials a **`SocketAddr`**, not a name. That needs a dialer signature change from spike 1's `dial(host, port)`, so that no library can resolve again (plan 9.5 step 3). | 0.5 day |
| **Virtual clock** usable with hallpass's injected `now: OffsetDateTime` | Partly. `Cx::now()` and `time::{sleep, timeout}` are virtual in the lab and start at 0. There is no UTC epoch. | A `Clock` trait: `now_utc() -> OffsetDateTime`. Production returns `OffsetDateTime::now_utc()`. Lab returns a fixed base date + `Cx::now().as_nanos()`. Read it inside the task and pass it to `Pass::permits_named(.., now, ..)`. Use the same clock for the minter's validity dates and a rustls `TimeProvider`, so expiry and window cases move with virtual time. | 0.5 day |
| **Byte-counting peers** with connection identity ("sent nothing" = the peer received zero bytes) | **No.** `VirtualTcpStream` has no counters or ids. `pair()` takes addresses but nothing records them. | A `VirtualNet` mapping `SocketAddr` to peer. Every connect is logged as (conn id, address, port, name used for SNI/Host, virtual time). Connecting to an address with no peer is `ConnectionRefused` and is logged as an attempt. Each peer end is wrapped in a counting `Wire`. Test peers parse plaintext and count requests and request bytes. Pattern: `VirtualDialer`, `ConnInfo` and `Wire` here. Assertions read only the peer's counters, never teapot's. | 1 day |
| **Fault injection**: reset, stall, abrupt close, short I/O at chosen or seeded points | **No** for virtual TCP. **Yes** for cancellation: `TaskHandle::abort`, region cancel, and `LabInjectionRunner` at every await point. | Make `Wire` a library type with a scripted control: reset now, reset after N bytes, stall after N bytes (no further delivery, but a cancel still wakes the task), and a split schedule (seeded or explicit list). Add a hand-written early-ClientHello client. | 1 day |
| **Deterministic TLS lengths** | n/a | A test PKI with **Ed25519** CA and leaves and fixed-length serials, through a minter seam for the key algorithm. Production keeps ECDSA P-256 (plan 6.3). Keep ECDSA out of lab tests that use short I/O, or accept that they are not reproducible. | Small, done here for the spike |

Total: about 3.5 days for a reusable harness, on top of making the engine generic over stream, dialer, resolver and clock.

## Recommendations for `notes/plan.md` and the M1 bones

1. **Section 14, "Engine":** add that fault injection on virtual TCP is teapot's own wrapper. asupersync 0.6.2's lab chaos only reaches reactor-registered sources, and `VirtualTcpStream` has no fault hooks. The lab runtime itself is confirmed: deterministic, fast (about 2 ms per run with 2 TLS legs per connection), with virtual timers and cancellation that behave.
2. **Section 14, new rule:** lab tests use an Ed25519 test PKI with fixed-length serial numbers. Determinism is asserted at three levels:
   - the HTTP trace;
   - the lab `trace_fingerprint` and `steps_total`;
   - ciphertext byte counts.

   Without that PKI, short-I/O tests are not reproducible: 28 of 100 seeds diverged.
3. **Section 14, "Pass gate":** state that the virtual resolver and the virtual clock are teapot-written (a `Resolve` trait and a `Clock` trait). Also state that the connector dials a checked `SocketAddr`. The byte-counting peer belongs to the test `VirtualNet`, keyed by address, so "reached no peer" also covers "attempted no connection".
4. **Section 11 M0, spike 4 pass mark wording:** "identical results across 100 seeds" should read "for each of 100 seeds, two runs give identical traces, and different seeds give different interleavings". The second clause catches a seed that does nothing.
5. **Section 6.3 minter:** use fixed-length serials in production too. It is harmless and keeps certificate sizes stable. The minter should take its key algorithm and clock as parameters, for tests.
6. **M1 connection-task bone** (findings from the faults):
   - Watch the client for the **whole** upstream wait, body included, not only the head. Alternatively, give every upstream read an idle timeout from the `Cx` timer, which the lab can test in virtual time.
   - Decide what the client sees when the upstream resets mid-response: 502 before any byte is relayed, or an abort after streaming has started.
   - Add a lab test for each of these. The spike's `stall_mid_body_needs_cancellation` should become "handler ends by itself".
7. **M1 test-harness bone** (new, or part of the engine bone): build the harness from the table above, about 3.5 days. Seed loops are cheap enough to run 100 to 1,000 seeds in normal `cargo test`. Guard against `ASUPERSYNC_LAB_TEST_SEED` and `ASUPERSYNC_WORKERS` leaking from the environment.
8. **Later:** use `lab::injection::LabInjectionRunner` (cancellation at every await point) on the connection task to check that cancellation leaks nothing.

## Method and machine

- Same machine as spike 1: Threadripper 9970X, Linux 7.2.8-arch1-2, rustc 1.100.0 stable (pinned), release profile.
- Commands:
  - `cd spikes/s4 && cargo test --release -- --nocapture`
  - The matrix: `cargo test --release --test determinism measure -- --ignored --nocapture`
- Wall times are from `std::time::Instant` in the tests. Tests run in parallel threads, and the lab runs on each test's own thread.
- No sockets were opened and no processes were started, so nothing was left running.
