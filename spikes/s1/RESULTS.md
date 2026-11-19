# Spike 1: TLS interception end to end on asupersync 0.6.2

Bone bn-1qr. This is throwaway code. Its purpose is evidence for the go/no-go on asupersync (plan section 11, M0).

**Verdict: GO.** All three pass marks are met. Each asupersync capability the design needs worked, and I did not have to work around any of them in a way that needs another runtime. The friction points are listed below, and each has a cheap fix.

| Mark | Result |
|---|---|
| 1. The real reactor is active, not the timer fallback | **PASS**: `backend=epoll`. The check is given below. |
| 2. At least 1,000 req/s, and no slower than mitmdump | **PASS**: 131,611 req/s with keep-alive, 12,837 req/s with a new connection per request. mitmdump: 1,628 and 284. |
| 3. Nothing left over after 10,000 requests | **PASS**: after 21,000 requests and 10,600 connections, open fds = 10 (the baseline), 0 open clients, 0 open upstreams, 3 tasks (the baseline). |

## Machine

- CPU: AMD Ryzen Threadripper 9970X, 32 cores / 64 threads. RAM: 125 GiB.
- Kernel: Linux 7.2.8-arch1-2 (Arch).
- Toolchain: rustc 1.100.0 stable (pinned by `rust-toolchain.toml`), with no nightly or `RUSTC_BOOTSTRAP`.
- The load generator is `oha 1.14.0`, which was already installed. It ran on the same machine, so it competes with the proxy for CPU. The comparison proxy is `mitmdump 12.2.1` (Python 3.14, OpenSSL 3.5.4).
- The desktop was running on the same machine, so the numbers have some noise. The ratios are far larger than that noise.

## What was built (`spikes/s1`, its own Cargo workspace)

- `src/handler.rs`: the connection handler. It is generic over the client stream type and an upstream `Dialer` (see "For spike 4" below). It does the following:
  - Reads the `CONNECT host:port` request with httparse and replies `200`.
  - Terminates TLS with `asupersync::tls::TlsAcceptor::new(ServerConfig)` over the client stream. The `ServerConfig` has a custom `ResolvesServerCert`. The certificate name is the SNI, or the `CONNECT` host when the client sends no SNI.
  - Reads HTTP/1.1 requests in a keep-alive loop.
  - Dials the upstream lazily on the first request, using `asupersync::tls::TlsConnector` with native roots plus, in test mode, the origin's CA.
  - Forwards the **original request bytes** and relays the original response bytes.
  - While it waits for the response head, it also reads the client. If the client disconnects, the handler returns and the upstream connection is dropped.
- `src/ca.rs`: an ECDSA P-256 spike CA built with rcgen 0.14. It mints ECDSA P-256 leaves with a DNS or IP SAN, not-CA, serverAuth, `not_before` one day back, and validity under 398 days. Leaves go in a bounded cache, or the cache can be turned off with `--no-cert-cache` to force a mint on every handshake.
- `src/prefixed.rs`: replays bytes that were read past the `CONNECT` head (for example an early ClientHello) before reading the socket.
- `src/bin/proxy.rs`: the runtime set-up, the reactor check, and the accept loop.
  - Every client connection is a task in one `ChildRegion` (`cx.open_child_region`).
  - A plain-HTTP admin port serves `GET /stats`, which returns counters, task-inspector totals, `/proc/self/fd` count, VmRSS and VmHWM.
  - The admin port also serves `GET /cancel-conns`, which cancels the connection region, waits for it with `close_within`, and opens a new one.
- `src/bin/origin.rs`: the TLS origin used for the load tests.
  - It uses **plain std threads with rustls, not asupersync**, so the only async runtime under test is the proxy's.
  - It runs one thread per connection and supports keep-alive and Content-Length bodies.
  - `GET /hang` never answers. `GET /__origin_stats` returns its open connection counts.
  - Its CA is written to a file. The proxy trusts that CA with `--extra-root`, and mitmdump trusts it with `ssl_verify_upstream_trusted_ca`. Upstream verification therefore stays on in both proxies.
- `src/bin/probe.rs`: opens N intercepted connections that each wait on `/hang`, for the cancellation tests.
- `bench.sh`: the load test, described under Method.

**Skipped, on purpose:**

- Chunked bodies. A chunked request gets a 501, and a chunked response is replaced by a 502.
- `100-continue`, upgrades and WebSocket.
- Plain-HTTP proxying (non-`CONNECT` requests get a 501).
- Pass-through of non-TLS traffic after `CONNECT`.
- Upstream connection pooling across client connections.
- ALPN other than `http/1.1`.
- A real LRU. The cache is cleared when it reaches 2,000 entries.
- The full 6.2 framing rules. The handler rejects conflicting Content-Length values and nothing else.

Connections from oha go client → proxy (CONNECT) → TLS → proxy → TLS → origin, all on loopback.

## Method and exact commands

```
cd spikes/s1
cargo build --release
./bench.sh 4 10000 50          # workers=4, n=10000, 50 concurrent connections
MITM=0 CACHE_MODES=on ./bench.sh 1 10000 50                                       # 1 worker
PROXY_EXTRA=--no-platform-reactor TAG=noreactor MITM=0 CACHE_MODES=on ./bench.sh 4 10000 50
```

`bench.sh` starts the origin (1 KiB body). For each cert-cache mode it does the following:

1. Starts `proxy --workers W --extra-root origin-ca.pem [--no-cert-cache]`.
2. Runs a warm-up of 500 requests.
3. Runs `oha --no-tui -n 10000 -c 50 -x http://127.0.0.1:18080 --cacert ca.pem https://localhost:19443/`, which is **keep-alive**.
4. Runs the same command with `--disable-keepalive`, which is **one new connection per request**: a new TCP connection to the proxy, CONNECT, a TLS handshake (with a mint when the cache is off), and a new upstream TCP + TLS connection.
5. Reads `/stats` one second after each shape.

It then repeats both shapes through:

```
mitmdump -q --listen-host 127.0.0.1 -p 18090 --set confdir=scratch/mitm-conf \
  --set ssl_verify_upstream_trusted_ca=scratch/origin-ca.pem
```

mitmdump uses its default flow handling with no stream file, and oha trusts mitmdump's CA. Request: `GET /` with no body. Response: 200 with a 1,024-byte Content-Length body. Both ends use HTTP/1.1.

**Binding note.** Proxy, admin and mitmdump always listened on 127.0.0.1. The origin did not:

- **Earlier runs bound the origin to `[::]:19443`, which is every interface, not only loopback.** This covers every run reported here except the last one: the main and final benchmark runs, the 1-worker run, the no-reactor run, the reactor latency check, the cancellation tests and the c=500 run.
- The origin and `bench.sh` were then changed to bind only `127.0.0.1:19443` and `[::1]:19443`. A confirming run with the loopback-only binding (`ss -ltnp` showed only loopback listeners) gave 145,378 req/s keep-alive and 14,370 req/s with a new connection per request, with the same clean leak check. The earlier measurements were not repeated.

The internet was used for one thing only: two requests to `https://example.com/` through the proxy, to prove upstream TLS against the system roots (see section 15 below).

## Numbers (final run, workers=4, c=50, n=10,000 per shape)

| Proxy | Shape | req/s | p50 | p99 | OK |
|---|---|---:|---:|---:|---|
| spike, cert cache on | keep-alive | **131,611** | 0.24 ms | 0.49 ms | 10000/10000 |
| spike, cert cache on | new conn per request | **12,837** | 3.75 ms | 5.42 ms | 10000/10000 |
| spike, cert cache off (mint per handshake) | keep-alive | 123,218 | 0.28 ms | 0.54 ms | 10000/10000 |
| spike, cert cache off (mint per handshake) | new conn per request | **11,575** | 4.18 ms | 5.84 ms | 10000/10000 |
| mitmdump | keep-alive | 1,628 | 28.0 ms | 45.0 ms | 10000/10000 |
| mitmdump | new conn per request | 284 | 173.8 ms | 213.3 ms | 10000/10000 |

More runs:

- **1 worker** (`--workers 1`), for a closer like-for-like with single-threaded mitmdump: 62,145 req/s keep-alive and 4,100 req/s with a new connection per request. Both are still more than 14 times mitmdump.
- **c=500, new connection per request, 20,000 requests:** 13,054 req/s and 100% OK, but p99 was 1,056 ms. That is SYN retransmission. `TcpExtListenOverflows` rose, because both the proxy and the origin listen with the std default backlog of 128 (see friction item 8).
- **Mint cost:** about 44 µs per leaf (P-256 key generation plus signing) when not cached. With the cache on, 4 mints served 10,600 handshakes.

Peak RSS (VmHWM):

| Process | Peak RSS |
|---|---:|
| spike proxy, after 21,000 requests at c=50 | 17.1–17.6 MiB |
| spike proxy, at c=500 | 45 MiB |
| spike proxy, idle | 8.1 MiB |
| mitmdump (the worker process, not its 2 MiB launcher) | 263 MiB |

Build, measured with `/usr/bin/time` after `cargo clean`:

| Measure | Value |
|---|---:|
| Cold `cargo build --release` | **113 s wall** (446 s user CPU) |
| Peak rustc RSS during the cold build | 11.5 GB |
| Warm rebuild after touching `handler.rs` | **1.8 s** |
| No-op rebuild | 0.06 s |
| `target/release/proxy` | **9.1 MiB** (`debug = false`, unstripped) |
| `target/release/proxy`, stripped | 6.3 MiB |

## Mark 1: the reactor check (for `teapot doctor`)

asupersync reports which reactor it chose through the runtime itself:

```rust
let rt = asupersync::runtime::RuntimeBuilder::new().worker_threads(n).build()?;
let snap = rt.io_reactor_capability_snapshot();      // or RuntimeHandle::io_reactor_capability_snapshot() -> Option<_>
use asupersync::runtime::reactor::IoReactorBackend;  // pub enum in pub mod runtime::reactor
match snap.backend() {
    IoReactorBackend::Epoll | IoReactorBackend::IoUring => ok,   // real readiness reactor
    IoReactorBackend::Unavailable => FAIL,                        // timer-paced 1 ms re-poll fallback
    other => warn,                                                // Injected/Kqueue/Iocp/Browser
}
// diagnostics: snap.backend().as_str() -> "epoll" | "io_uring" | "unavailable" | ...
//              snap.selection_fallback() -> why io_uring was not chosen (FeatureDisabled = not compiled in)
```

The spike prints this result at start-up and serves it in `/stats`:

- Normal run: `reactor backend=epoll selection_fallback=Some(FeatureDisabled)`. `FeatureDisabled` only means the `io-uring` cargo feature was not compiled in. Epoll is the intended backend.
- With `RuntimeBuilder::enable_platform_reactor(false)` (spike flag `--no-platform-reactor`): `backend=unavailable selection_fallback=None`. This shows the check tells the two cases apart.

**Checks that do NOT work and must not go into `doctor`:**

- **The epoll fd in `/proc/PID/fd`.** An `anon_inode:[eventpoll]` fd is present in **both** modes. Some other part of the runtime opens one even when the platform reactor is off.
- **Throughput.** The fallback is not visibly slower under saturating load (125,898 and 15,176 req/s, against 131,611 and 12,837 with epoll). It shows in unloaded latency: c=1 keep-alive p50 was 41 µs against 17 µs (19.3k against 37.5k req/s). Idle CPU was 0 in both modes.
- **Logs.** When the reactor fails to start, asupersync logs `runtime_builder_platform_reactor_unavailable`, but only when the `tracing-integration` feature is on. Without that feature the fallback is completely silent.

## Mark 3: leak verification

Four sources were read through the proxy's admin port, one second after each 10,000-request shape:

- Our own counters, which go up on creation and down in `Drop`: `clients_open` and `upstreams_open`. The upstream counter is decremented when the upstream TCP stream is dropped.
- `/proc/self/fd` count.
- asupersync's `RuntimeHandle::task_inspector(..).summary()`.
- VmRSS.

Results:

- **Baseline:** 10 fds and 3 tasks (the admin accept loop, the admin connection serving `/stats`, and one more runtime task).
- **After 21,000 requests and 10,600 connections, in every mode:** 10 fds, `clients_open=0`, `upstreams_open=0`, tasks total=3 running=3 cancelling=0, and `errors=0`.

The task counter is not vacuous: with 50 connections parked on `/hang` it read `total=53`, `regions_with_tasks=2`, and 110 fds.

## Section 15 items, and related plan claims: confirmed or corrected

| Plan claim | Status |
|---|---|
| End-to-end TLS interception on asupersync (15, "not yet verified") | **Confirmed.** The full path, from CONNECT to response relay, was run with curl and oha. Both SNI and no-SNI (IP target `https://127.0.0.1:19443/`, which gets an IP SAN leaf from the CONNECT authority) work. |
| "asupersync TLS accepts raw rustls configs and arbitrary streams" (15; 5.3 "Both accept a raw rustls config and any stream") | **Confirmed.** `TlsAcceptor::new(rustls::ServerConfig)` worked with a custom `ResolvesServerCert` over our `Prefixed<TcpStream>`. `TlsConnector` worked over our `Counted<TcpStream>`. Both only need `AsyncRead + AsyncWrite + Unpin`. Caveats are in friction items 3 and 6. |
| Upstream TLS with system roots | **Confirmed.** `TlsConnectorBuilder::with_native_roots()` against `https://example.com/` (Cloudflare) validated. `HEAD` returned 200. `GET` was chunked, so the spike correctly answered 502. |
| "No public upgrade/CONNECT handoff" in asupersync's HTTP stack, and the strict parser (15, 1.3) | **Not re-exercised.** The spike did not use asupersync's HTTP stack. The CONNECT path built on raw TCP plus httparse needed nothing from it, which supports 1.3's decision. |
| asupersync builds on stable 1.100 (1.2, 15) | **Confirmed** with `tls` and `tls-native-roots` (no `compression`). `tokio` is listed in `Cargo.lock` as an optional dependency of asupersync but is **not** in the build graph: `cargo tree -i tokio` prints nothing. |
| System-resolver path (15, `to_socket_addrs`) | **Exercised.** `TcpStream::connect(("localhost", port))` goes through `net::lookup_all(ToSocketAddrs)` and resolved `localhost` with no pinning in every benchmark. I did not check which thread the resolution runs on. |
| 5.4: "each connection is a region, and closing it cancels its upstream work" | **Confirmed, with one correction.** See the next table. |
| 1.2: "`cargo check` from cold took about a minute" | A cold **release build** of this spike takes 113 s wall and up to 11.5 GB RSS in one rustc process, nearly all of it asupersync. |

Cancellation tests (`probe`, 50 connections each parked on upstream `GET /hang`):

| Test | Result |
|---|---|
| **Client drop** (`probe --mode drop`) | All 50 were detected (`client_gone_mid_upstream=50`). `upstreams_open` went to 0 and the origin's `hang_open` went from 50 to 0, so the origin saw the upstream close. fds went from 110 to 10 and tasks from 53 to 3. **Correction:** the runtime does not do this on its own. The handler only notices the client leaving because it reads the client while it waits for upstream (`watch_client`). The upstream connection then closes because its future is dropped. That is an engine design rule, not a runtime feature. |
| **Region cancel** (`probe --mode hold` plus `GET /cancel-conns`, which calls `ChildRegion::cancel` then `close_within(10 s)`) | Result was `Quiescent`, with 0 stragglers, in 1 ms. 50 of 50 clients saw EOF, the origin's `hang_open` went to 0, fds went to 10 and tasks to 3. The new region served traffic immediately afterwards. Mechanism: once the task's `Cx` is cancelled, `TcpStream::poll_read` returns `io::ErrorKind::Interrupted` with the message "cancelled". The handler ended with that error (counted as `errors=50`), and the streams were dropped. |

## API surprises and friction in asupersync 0.6.2

1. **The default worker count is a fixed 4.** It does not scale with the host (`RuntimeConfig::DEFAULT_WORKER_THREADS`, an intentional "no ambient authority" choice). teapot must call `.worker_threads(..)` explicitly, for example with `ambient_default_worker_threads()` or a configured value.
2. **The reactor fallback is silent** unless `tracing-integration` is on (see Mark 1). `doctor` must call the snapshot API.
3. **There is no ClientHello-first hook.** asupersync's `TlsAcceptor` has no equivalent of rustls `LazyConfigAcceptor`. To use the CONNECT authority as the fallback certificate name, I clone the base `ServerConfig` for each connection and swap in a per-connection resolver. This is cheap (Arc clones) but it is a workaround. Choosing anything else from the ClientHello (pass-through by SNI, plan 6.3 step 3) has to go through the resolver callback, or we peek and parse the ClientHello ourselves.
4. **You cannot pass read-ahead bytes to `accept`.** The only input is a stream. Bytes read past the CONNECT head need a replaying wrapper (`Prefixed`). The M1 codec should return its leftover buffer explicitly so this cannot be forgotten.
5. **A peer that closes without close_notify is an error.** `TlsStream` returns `io::ErrorKind::UnexpectedEof` "tls connection closed without close_notify". Browsers and oha do this routinely. The engine must treat it as a clean EOF at a message boundary. Before that fix, 32 of 55 connections were counted as errors.
6. **`TlsConnectorBuilder` quietly drops trust anchors.**
   - `add_root_certificate` silently ignores any certificate without `BasicConstraints CA:TRUE`. It returns `self` and only logs with tracing.
   - `build()` fails if no roots are left.
   - `with_native_roots()` ignores `SSL_CERT_FILE` and `SSL_CERT_DIR` unless `enable_env_cert_loading()` is called.

   For the plan's `--insecure` mode and the verifier that records the presented chain (6.3), teapot should build its own `rustls::ClientConfig` with a wrapping `ServerCertVerifier` and use `TlsConnector::new(config)`. That route is supported.
7. **`Interrupted` means cancelled.** Contrary to std conventions, I/O code must treat `Interrupted` as terminal, not retry it. A retry-on-`Interrupted` loop, as is common in std-style code, would hang a cancelled task.
8. **`TcpListener::bind` uses the std backlog of 128.** At c=500 this caused listen overflows and a p99 of about 1 s. The engine listener should be built with `net::tcp::socket` / `TcpSocket::listen(backlog)` and a larger backlog.
9. **Ambient context.** I/O calls find the task's `Cx` through `Cx::current()` (`TcpStream::connect` calls `require_ambient_io`). `TaskHandle` drop detaches: the task keeps running, owned by its region. Both fit an accept loop. `Cx::spawn` returns a `Result` that must be handled. `RuntimeHandle::task_inspector(...)` is a cheap, useful live-task counter for `proxy status`.
10. **Docs against the published crate.**
    - The crates.io package ships no `examples/` or `tests/`, although the README links `examples/onramp_level0.rs` and others. I learned the API from the source.
    - `Cx::scope()` is documented as "Phase 0 … in later phases will create child regions". For server-style code the working tool is `Cx::open_child_region` plus `ChildRegion::{cancel, close_within}`.
11. **Send and Sync.** Nothing got in the way. The handler future is `Send` with `TlsStream<Prefixed<TcpStream>>` and `TlsStream<Counted<TcpStream>>`. A `Dialer` trait method returning `impl Future + Send`, implemented with `async fn`, compiled on stable.
12. **The build is heavy.** One rustc process peaked at 11.5 GB during the cold build. CI runners with 7 GB will likely need `-j` limits or `codegen-units` tuning. Check before relying on hosted runners.

## Recommendations for `notes/plan.md` and the M1 engine bones

1. **`doctor` / `proxy status`:** report `io_reactor_capability_snapshot().backend().as_str()` and refuse to start (or warn loudly) on `unavailable`. Do not rely on `/proc` or on logs (Mark 1).
2. **5.4:** reword "closing it cancels its upstream work". Region cancellation does stop parked I/O: it was measured at 1 ms for 50 connections. A client **disconnect**, though, is only seen if the connection task reads the client while it waits on upstream. Make "watch the client during upstream wait, bounded pipelining buffer" part of the M1 connection-task bone. Keep one `ChildRegion` for the listener, as tested. Per-connection regions were not measured; measure them before adopting them, since opening a region is an extra scheduler command.
3. **Engine I/O rules for M1:**
   - Treat `UnexpectedEof` at a message boundary as clean.
   - Treat `Interrupted` as cancellation.
   - Have the codec return its read-ahead bytes.
   - Build listeners with an explicit backlog (1,024 or more).
   - Set `worker_threads` explicitly.
4. **6.3 Upstream:** build the rustls `ClientConfig` ourselves (native roots plus a recording, optionally permissive verifier) and pass it to `TlsConnector::new`. Do not rely on `TlsConnectorBuilder`'s silent filtering.
5. **6.3 Interception:** the per-connection `ServerConfig` clone with a resolver that knows the CONNECT authority works and is cheap. Put it in the M1 bone. Mint cost is about 44 µs, so the planned LRU of about 2,000 entries is plenty. A cache miss is not a performance problem.
6. **Performance budget:** the 1,000 req/s mark is met by a factor of more than 10 even on one worker, and the proxy uses about 15 times less memory than mitmdump. No performance contingency is needed for M1.
7. **Section 15:** move "asupersync TLS accepts raw rustls configs and arbitrary streams" and "end-to-end TLS interception" to verified, with this file as the source. Add the build-cost figures.

## For spike 4 (lab runtime, virtual TCP)

The entry point is:

```rust
pub async fn handle_client<C, D>(cx: &Cx, client: C, ctx: Arc<ProxyCtx<D>>) -> Result<Ended, BoxError>
where C: AsyncRead + AsyncWrite + Unpin + Send,   // asupersync::io traits
      D: Dialer;                                    // trait Dialer { type Stream: AsyncRead+AsyncWrite+Unpin+Send+'static;
                                                    //   fn dial(&self, host, port) -> impl Future<Output=io::Result<Stream>> + Send; }
```

To plug in virtual TCP, spike 4 needs four things:

1. **Client side:** pass a `asupersync::net::tcp::VirtualTcpStream`, which implements asupersync's `AsyncRead`, `AsyncWrite` and `Unpin`. Get it from `VirtualTcpListener` or `VirtualTcpStream::pair`. Add `Send` only if the lab spawns need it.
2. **Upstream:** a `Dialer` whose `dial` returns the client half of a `VirtualTcpStream::pair`, after handing the other half to an in-lab origin task.
3. **An async origin.** The threaded `origin` binary cannot run in the lab. Write a small origin on asupersync with `TlsAcceptor` over `VirtualTcpStream`; the `/hang` and keep-alive behaviour is easy to port. `ProxyCtx` is built as in `bin/proxy.rs`, minus `TcpDialer`.
4. **Determinism hazards:**
   - rustls (ephemeral keys, randoms, session tickets) and rcgen key generation draw OS randomness, so the bytes on the wire differ per run even with the same seed. Compare results at the HTTP level (status, body, counters, task states), not as byte traces. Alternatively, give rustls a deterministic `CryptoProvider` with a seeded `SecureRandom` and pre-mint the leaves.
   - `Minter` reads `Instant::now()` for its mint-time statistics and `OffsetDateTime::now_utc()` for certificate validity, and uses a std `Mutex`.
   - TLS handshake timeouts use the `Cx` timer driver when one is installed (`tls::timeout_now`), so they follow virtual time. The spike sets no timeouts.

## Processes

After every run, `pgrep` showed no `proxy`, `origin`, `probe`, `mitmdump` or `oha` process left. `bench.sh` kills what it starts through a trap.
