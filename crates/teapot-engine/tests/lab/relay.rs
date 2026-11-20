//! Relay: 502 on reset before the head, interrupted after, stall mid-body,
//! timeouts in virtual time (bn-2g9).
//!
//! Every scenario runs the engine's real `listener::serve` with the
//! production `Dispatcher` (so the proxy loop, `relay::http1`) on a
//! `VirtualNet` listener, dialling scripted peers through the same net, with
//! the gate in front. What reached each peer and each client is compared
//! byte for byte; where capture matters, flows are read back from a real
//! store (a capture supervisor in a small temporary directory).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig, StatsSnapshot};
use teapot_engine::obs::counters::CountersSnapshot;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{HttpPeer, Peer, Step};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(7);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(9);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(11);
const UPSTREAM_IDLE: Duration = Duration::from_secs(13);
/// A virtual-time tolerance for "fired at": the loop's own steps.
const SLACK: Duration = Duration::from_millis(100);

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const GET: &[u8] = b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n";
/// [`GET`] as the proxy sends it: unchanged (origin form already).
const GET_SENT: &[u8] = GET;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).expect("small")
}

/// Virtual nanoseconds since `t0`.
fn since(cx: &Cx, t0: u64) -> Duration {
    Duration::from_nanos(cx.now().as_nanos() - t0)
}

fn about(got: Duration, want: Duration) -> bool {
    got >= want && got < want + SLACK
}

// ---- the store -----------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("relay-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                // /tmp is small: the lowest free-space floor, a small ceiling.
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer (every record committed) and reads every flow.
    fn flows(&mut self) -> Vec<FlowRow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare("SELECT id, state, method, path, status FROM flows ORDER BY id")
            .expect("prepare");
        let rows: Vec<(i64, FlowRow)> = stmt
            .query_map((), |r| {
                Ok((
                    r.get(0)?,
                    FlowRow {
                        state: r.get(1)?,
                        method: r.get(2)?,
                        path: r.get(3)?,
                        status: r.get(4)?,
                        messages: Vec::new(),
                    },
                ))
            })
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut kinds = conn
            .prepare("SELECT kind FROM messages WHERE flow_id = ?1 ORDER BY id")
            .expect("prepare");
        rows.into_iter()
            .map(|(id, mut row)| {
                row.messages = kinds
                    .query_map([id], |r| r.get(0))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows");
                row
            })
            .collect()
    }
}

/// One flow as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRow {
    state: String,
    method: Option<String>,
    path: Option<String>,
    status: Option<i64>,
    messages: Vec<String>,
}

// ---- the proxy ------------------------------------------------------------------

#[derive(Clone)]
struct Opts {
    gate: GateSettings,
    capture: Option<CaptureHandle>,
    workers: usize,
    tls: Option<Pki>,
}

/// TLS for `CONNECT` scenarios: teapot's CA (the minter) and the origins'
/// CA (what the connector trusts).
#[derive(Clone)]
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    /// Both made at the lab clock's base date (no task yet), so the bytes
    /// repeat per seed.
    fn new(seed: u64) -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(seed, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(seed + 1, clock).expect("origin pki"),
        }
    }
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            gate: GateSettings::default(),
            capture: None,
            workers: 2,
            tls: None,
        }
    }
}

/// What a run gave: the client's result, the listener's and the health
/// counters, and whether everything stopped by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ran<T> {
    out: T,
    stats: StatsSnapshot,
    counters: CountersSnapshot,
}

/// Runs the engine on `net` with `opts`, the client scenario `client`, then
/// shuts down; asserts the listener stopped quiescent.
fn run<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    run_lab(seed, net, opts, client).output
}

/// [`run`], with the lab's report (for the seed loop).
fn run_lab<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> LabRun<Ran<T>>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let net = net.clone();
    Lab::new("relay")
        .workers(opts.workers)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = Arc::new(Gate::unbound(opts.gate, clock.clone()));
            let tls = opts.tls.as_ref().map(|pki| {
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
                )
                .expect("upstream tls")
            });
            let minter = Arc::new(opts.tls.as_ref().map_or_else(MinterSlot::default, |pki| {
                MinterSlot::new(pki.teapot.minter())
            }));
            let ctx = ConnContext {
                capture: opts.capture,
                minter,
                relay: RelayTimeouts {
                    upstream_response: RESPONSE_TIMEOUT,
                    upstream_idle: UPSTREAM_IDLE,
                    capture_give_up: Duration::from_secs(30),
                },
                ..ConnContext::new(
                    clock,
                    Arc::new(NoResolver),
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: CONNECT_TIMEOUT,
                        ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
                    },
                )
            }
            .with_relay(RelayParts {
                tls,
                ..RelayParts::new(gate, vec![addr(PROXY)])
            });
            let counters = Arc::clone(&ctx.counters);
            let stats = Arc::new(ListenerStats::default());
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let serve_stats = Arc::clone(&stats);
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        Arc::new(ctx),
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        serve_stats,
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let out = client(cx.clone(), net.clone()).await;
            // Let connections the client left end by themselves first.
            sleep(cx.now(), Duration::from_millis(50)).await;
            let stats_before = stats.snapshot();
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            assert_eq!(report.stragglers, 0);
            peers.stop(&cx).await;
            Ran {
                out,
                stats: stats_before,
                counters: counters.snapshot(),
            }
        })
}

fn client(net: &VirtualNet) -> NetStream {
    net.client(addr(PROXY)).expect("client")
}

/// Reads until end of stream (or an error).
async fn read_all(stream: &mut NetStream) -> Vec<u8> {
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got).await;
    got
}

/// Reads until `got` ends with `end` (or end of stream).
async fn read_until(stream: &mut NetStream, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    while !got.ends_with(end) {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The status line of a reply.
fn status_line(bytes: &[u8]) -> String {
    text(bytes).lines().next().unwrap_or_default().to_owned()
}

/// The body of a local reply.
fn body(bytes: &[u8]) -> String {
    text(bytes)
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned())
}

fn origin_ok(net: &VirtualNet) {
    net.peer(addr(ORIGIN), Peer::http(HttpPeer::new().respond(OK)));
}

// ---- simple exchanges -------------------------------------------------------------

#[test]
fn a_get_is_relayed_byte_exact_and_captured() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let ran = run(1, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let reply = read_until(&mut c, b"ok").await;
        drop(c);
        reply
    });
    assert_eq!(ran.out, OK);
    let origin = net.handle(addr(ORIGIN));
    assert_eq!(origin.connections()[0].far.received, GET_SENT);
    assert_eq!(ran.counters.flows.completed, 1);
    assert_eq!(ran.counters.upstream.dials, 1);
    let flows = store.flows();
    assert_eq!(
        flows,
        [FlowRow {
            state: "complete".to_owned(),
            method: Some("GET".to_owned()),
            path: Some("/a".to_owned()),
            status: Some(200),
            messages: ["request", "request_sent", "response", "response_sent"]
                .map(str::to_owned)
                .to_vec(),
        }]
    );
}

const POST: &[u8] =
    b"POST http://192.0.2.10/submit HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 11\r\n\r\nhello world";

#[test]
fn a_post_body_reaches_the_server_exactly() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run(2, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(POST).await.expect("write");
        read_until(&mut c, b"ok").await
    });
    assert_eq!(ran.out, OK);
    let requests = net.handle(addr(ORIGIN)).requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].head,
        b"POST /submit HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 11\r\n\r\n"
    );
    assert_eq!(requests[0].body, b"hello world");
}

/// Three requests on one kept-alive client connection: three answers, one
/// dial (the upstream connection is reused).
fn keep_alive(seed: u64) -> LabRun<Ran<Vec<Vec<u8>>>> {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run_lab(seed, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        let mut replies = Vec::new();
        for _ in 0..3 {
            c.write_all(GET).await.expect("write");
            replies.push(read_until(&mut c, b"ok").await);
        }
        replies
    });
    assert_eq!(net.dials_to(addr(ORIGIN)).len(), 1, "{:?}", net.dials());
    let origin = net.handle(addr(ORIGIN));
    assert_eq!(origin.connections().len(), 1);
    assert_eq!(origin.requests().len(), 3);
    ran
}

#[test]
fn keep_alive_requests_reuse_one_upstream_connection() {
    let ran = keep_alive(3).output;
    assert_eq!(ran.out, vec![OK.to_vec(); 3]);
    assert_eq!(ran.counters.upstream.dials, 1);
    assert_eq!(ran.counters.flows.completed, 3);
}

#[test]
fn the_keep_alive_scenario_is_deterministic_per_seed() {
    let summary = SeedLoop::new(0..8).check(keep_alive);
    assert!(summary.distinct_schedules >= 1, "{summary:?}");
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::handler(|_cx, conn| async move {
            let mut stream = conn.stream;
            // Answers each request with its own path, slowest first.
            let mut buffered = Vec::new();
            let mut buf = [0_u8; 1024];
            let mut n = 0;
            loop {
                while let Some(end) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = buffered.drain(..end + 4).collect::<Vec<u8>>();
                    let path = text(&head).split(' ').nth(1).unwrap_or_default().to_owned();
                    n += 1;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{path}",
                        path.len()
                    );
                    if stream.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
                let _ = n;
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(k) => buffered.extend_from_slice(&buf[..k]),
                }
            }
        }),
    );
    let ran = run(4, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        let mut all = Vec::new();
        for path in ["/1", "/2", "/3"] {
            all.extend_from_slice(
                format!("GET {path} HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n").as_bytes(),
            );
        }
        c.write_all(&all).await.expect("write");
        read_until(&mut c, b"/3").await
    });
    assert_eq!(
        text(&ran.out),
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n/1\
         HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n/2\
         HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n/3"
    );
    assert_eq!(ran.counters.flows.completed, 3);
    assert_eq!(net.dials().len(), 1);
}

#[test]
fn an_http_1_0_client_gets_its_answer_and_the_connection_closes() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run(5, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"GET /a HTTP/1.0\r\nhost: 192.0.2.10\r\n\r\n")
            .await
            .expect("write");
        read_all(&mut c).await
    });
    let reply = text(&ran.out);
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.ends_with("\r\n\r\nok"), "{reply}");
    assert_eq!(ran.stats.ended_clean, 1, "{:?}", ran.stats);
}

#[test]
fn connection_close_ends_the_client_connection_after_the_answer() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run(6, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: close\r\n\r\n")
            .await
            .expect("write");
        read_all(&mut c).await
    });
    let reply = text(&ran.out);
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(
        reply.contains("\r\nconnection: close\r\n") || reply.contains("\r\nConnection: close\r\n"),
        "{reply}"
    );
    assert!(reply.ends_with("\r\n\r\nok"), "{reply}");
    assert_eq!(ran.stats.ended_clean, 1);
}

#[test]
fn a_one_byte_at_a_time_client_is_served() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let one = FaultPlan::one_byte_at_a_time();
    net.fault_dialer(addr(PROXY), one.clone());
    net.fault_peer(addr(PROXY), one);
    let ran = run(7, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        read_until(&mut c, b"ok").await
    });
    assert_eq!(ran.out, OK);
    let conns = net.connections();
    assert_eq!(conns[0].far.received, GET);
    assert_eq!(conns[0].far.reads, GET.len() as u64, "one byte per read");
    assert_eq!(net.handle(addr(ORIGIN)).requests()[0].head, GET_SENT);
}

// ---- local replies ----------------------------------------------------------------

/// Sends `request` alone and reads the whole answer; no peer is reached.
fn local(seed: u64, opts: Opts, request: &'static [u8]) -> (String, String) {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run(seed, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(request).await.expect("write");
        read_all(&mut c).await
    });
    net.assert_no_peer_reached();
    (status_line(&ran.out), body(&ran.out))
}

#[test]
fn conflicting_length_headers_get_400_and_reach_nothing() {
    let (status, body) = local(
        10,
        Opts::default(),
        b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    );
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert!(
        body.starts_with("teapot: 400 Bad Request\ncode: bad-request\n"),
        "{body}"
    );
    assert!(body.contains("\nfix: "), "{body}");
}

#[test]
fn an_oversized_head_gets_431_and_reaches_nothing() {
    static BIG: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        let mut head = b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nx-big: ".to_vec();
        head.extend(std::iter::repeat_n(b'a', 70 * 1024));
        head.extend_from_slice(b"\r\n\r\n");
        head
    });
    let (status, body) = local(11, Opts::default(), &BIG);
    assert_eq!(status, "HTTP/1.1 431 Request Header Fields Too Large");
    assert!(body.contains("code: head-too-large"), "{body}");
}

#[test]
fn a_version_other_than_1_0_or_1_1_gets_505_and_reaches_nothing() {
    let (status, body) = local(
        12,
        Opts::default(),
        b"GET /a HTTP/1.2\r\nhost: 192.0.2.10\r\n\r\n",
    );
    assert_eq!(status, "HTTP/1.1 505 HTTP Version Not Supported");
    assert!(body.contains("code: version-not-supported"), "{body}");
}

#[test]
fn a_request_to_the_proxy_itself_is_refused_with_403() {
    let (status, body) = local(
        13,
        Opts::default(),
        b"GET http://127.0.0.1:8080/ HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n",
    );
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert!(body.contains("code: loop-detected"), "{body}");
    assert!(body.contains("127.0.0.1:8080"), "{body}");
}

#[test]
fn a_pass_gate_refusal_is_403_with_code_and_fix_and_reaches_nothing() {
    let opts = Opts {
        gate: GateSettings {
            required: true,
            ..GateSettings::default()
        },
        ..Opts::default()
    };
    let (status, body) = local(14, opts, GET);
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert!(body.contains("code: pass-required"), "{body}");
    assert!(body.contains("fix: "), "{body}");
}

#[test]
fn hostile_bytes_are_never_echoed_in_a_local_reply() {
    let (status, body) = local(
        15,
        Opts::default(),
        b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 1\r\ncontent-length: 2\x1b[31m\r\n\r\nab",
    );
    assert!(status.starts_with("HTTP/1.1 400"), "{status}");
    assert!(!body.contains('\u{1b}'), "{body:?}");
    assert!(body.lines().count() <= 4, "{body}");
}

#[test]
fn a_malformed_request_is_captured_and_not_forwarded() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let ran = run(16, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(
            b"POST /m HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n",
        )
        .await
        .expect("write");
        read_all(&mut c).await
    });
    assert_eq!(status_line(&ran.out), "HTTP/1.1 400 Bad Request");
    net.assert_no_peer_reached();
    let flows = store.flows();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_eq!(flows[0].state, "malformed");
    assert_eq!(flows[0].path.as_deref(), Some("/m"));
    assert!(
        !flows[0].messages.iter().any(|k| k == "request_sent"),
        "{flows:?}"
    );
    assert_eq!(flows[0].messages, ["request", "response_sent"]);
}

// ---- the upstream failing -----------------------------------------------------------

#[test]
fn an_upstream_that_closes_before_the_head_gives_502() {
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::script([Step::read_until("\r\n\r\n")]));
    let ran = run(20, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        read_all(&mut c).await
    });
    assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway");
    assert!(body(&ran.out).contains("code: bad-gateway"));
}

#[test]
fn an_upstream_reset_before_the_head_gives_502() {
    let net = VirtualNet::new();
    origin_ok(&net);
    net.fault_peer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().reset_after(0)),
    );
    let ran = run(21, &net, Opts::default(), |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        read_all(&mut c).await
    });
    assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway");
}

/// The server sends the head and part of the body, then closes (no plan)
/// or is cut by `plan`.
fn cut_mid_response(seed: u64, plan: Option<FaultPlan>) -> (Vec<u8>, Vec<FlowRow>) {
    let net = VirtualNet::new();
    let mut steps = vec![
        Step::read_until("\r\n\r\n"),
        Step::write(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial"),
    ];
    if let Some(plan) = plan {
        steps.push(Step::Sleep(Duration::from_secs(1)));
        net.fault_peer(addr(ORIGIN), plan);
    }
    net.peer(addr(ORIGIN), Peer::script(steps));
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let ran = run(seed, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        read_all(&mut c).await
    });
    (ran.out, store.flows())
}

#[test]
fn an_upstream_that_closes_mid_response_closes_the_client_and_interrupts_the_flow() {
    let (got, flows) = cut_mid_response(22, None);
    assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"), "{}", text(&got));
    assert!(got.ends_with(b"\r\n\r\npartial"), "{}", text(&got));
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].state, "interrupted", "{flows:?}");
}

#[test]
fn an_upstream_reset_after_the_head_closes_the_client_and_interrupts_the_flow() {
    let head_len = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n".len() as u64;
    let plan = FaultPlan::new().write(DirPlan::new().ordered_reset_after(head_len + 7));
    let (got, flows) = cut_mid_response(23, Some(plan));
    assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"), "{}", text(&got));
    assert!(got.ends_with(b"\r\n\r\npartial"), "{}", text(&got));
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].state, "interrupted", "{flows:?}");
}

#[test]
fn a_status_outside_100_to_599_is_malformed_and_gets_502() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::http(HttpPeer::new().respond(b"HTTP/1.1 999 Odd\r\ncontent-length: 0\r\n\r\n")),
    );
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let ran = run(24, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        read_all(&mut c).await
    });
    assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway");
    let flows = store.flows();
    assert_eq!(flows[0].state, "malformed", "{flows:?}");
}

// ---- the client leaving ---------------------------------------------------------------

#[test]
fn a_client_leaving_mid_request_closes_the_upstream_and_leaves_no_task() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::script([Step::read_until("\r\n\r\n"), Step::ReadToEnd]),
    );
    let ran = run(30, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        c.write_all(
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 100\r\n\r\nfirst ten.",
        )
        .await
        .expect("write");
        // The head and the first bytes reach the server, then the client
        // goes.
        sleep(cx.now(), Duration::from_millis(10)).await;
        drop(c);
        sleep(cx.now(), Duration::from_millis(10)).await;
    });
    let conns = net.handle(addr(ORIGIN)).connections();
    assert_eq!(conns.len(), 1);
    assert!(
        conns[0].near.dropped,
        "the engine dropped the upstream connection"
    );
    assert!(conns[0].far.eof_at.is_some(), "the server saw it close");
    assert_eq!(ran.stats.active, 0, "{:?}", ran.stats);
    assert_eq!(ran.counters.flows.client_gone, 1, "{:?}", ran.counters);
}

#[test]
fn a_client_leaving_mid_response_closes_the_upstream_and_leaves_no_task() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::script([
            Step::read_until("\r\n\r\n"),
            Step::write(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npart"),
            Step::ReadToEnd,
        ]),
    );
    let ran = run(31, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let got = read_until(&mut c, b"part").await;
        let left = cx.now().as_nanos();
        drop(c);
        sleep(cx.now(), Duration::from_millis(10)).await;
        (got, left)
    });
    assert!(ran.out.0.ends_with(b"part"));
    let conns = net.handle(addr(ORIGIN)).connections();
    assert!(
        conns[0].near.dropped,
        "the engine dropped the upstream connection"
    );
    let eof = conns[0].far.eof_at.expect("the server saw it close");
    // Within the loop's own steps: long before any timeout.
    assert!(eof.as_nanos() - ran.out.1 < nanos(SLACK));
    assert_eq!(ran.stats.ended_client_gone, 1, "{:?}", ran.stats);
    assert_eq!(ran.stats.active, 0);
}

// ---- timeouts in virtual time -------------------------------------------------------------

#[test]
fn the_header_timeout_fires_at_its_virtual_time_with_408() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run(40, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        let t0 = cx.now().as_nanos();
        c.write_all(b"GET /a HTTP/1.1\r\nhost: 19")
            .await
            .expect("write");
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    });
    assert_eq!(status_line(&ran.out.0), "HTTP/1.1 408 Request Timeout");
    assert!(about(ran.out.1, HEADER_TIMEOUT), "{:?}", ran.out.1);
    net.assert_no_peer_reached();
    assert_eq!(ran.stats.ended_timeout, 1);
}

#[test]
fn the_idle_timeout_fires_at_its_virtual_time_after_the_answer() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = run(41, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let reply = read_until(&mut c, b"ok").await;
        let t0 = cx.now().as_nanos();
        let rest = read_all(&mut c).await;
        (reply, rest, since(&cx, t0))
    });
    assert_eq!(ran.out.0, OK);
    assert_eq!(ran.out.1, b"");
    assert!(about(ran.out.2, IDLE_TIMEOUT), "{:?}", ran.out.2);
    assert_eq!(ran.stats.ended_timeout, 1);
}

#[test]
fn the_upstream_connect_timeout_fires_at_its_virtual_time_with_504() {
    let net = VirtualNet::new();
    net.blackhole(addr(ORIGIN));
    let ran = run(42, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        let t0 = cx.now().as_nanos();
        c.write_all(GET).await.expect("write");
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    });
    assert_eq!(status_line(&ran.out.0), "HTTP/1.1 504 Gateway Timeout");
    assert!(about(ran.out.1, CONNECT_TIMEOUT), "{:?}", ran.out.1);
}

#[test]
fn the_upstream_response_timeout_fires_at_its_virtual_time_with_504() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::script([Step::read_until("\r\n\r\n"), Step::ReadToEnd]),
    );
    let ran = run(43, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        let t0 = cx.now().as_nanos();
        c.write_all(GET).await.expect("write");
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    });
    assert_eq!(status_line(&ran.out.0), "HTTP/1.1 504 Gateway Timeout");
    assert!(body(&ran.out.0).contains("code: upstream-timeout"));
    assert!(about(ran.out.1, RESPONSE_TIMEOUT), "{:?}", ran.out.1);
    assert!(net.handle(addr(ORIGIN)).connections()[0].near.dropped);
}

#[test]
fn an_upstream_stalling_mid_body_ends_the_task_at_the_idle_timeout_by_itself() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::script([
            Step::read_until("\r\n\r\n"),
            Step::write(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npart"),
            Step::ReadToEnd,
        ]),
    );
    let ran = run(44, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let head = read_until(&mut c, b"part").await;
        let t0 = cx.now().as_nanos();
        // Nothing from outside: the connection ends by itself.
        let rest = read_all(&mut c).await;
        (head, rest, since(&cx, t0))
    });
    assert!(ran.out.0.ends_with(b"part"));
    assert_eq!(
        ran.out.1, b"",
        "nothing more, and no local reply after a head"
    );
    assert!(about(ran.out.2, UPSTREAM_IDLE), "{:?}", ran.out.2);
    assert!(net.handle(addr(ORIGIN)).connections()[0].near.dropped);
    assert_eq!(ran.stats.ended_timeout, 1, "{:?}", ran.stats);
    assert_eq!(ran.stats.active, 0);
}

// ---- a pooled connection the server closed -------------------------------------------

#[test]
fn a_pooled_connection_closed_by_the_server_is_replaced_for_the_next_request() {
    let net = VirtualNet::new();
    // Answers one request, then closes without saying so in the response.
    net.peer(
        addr(ORIGIN),
        Peer::script([Step::read_until("\r\n\r\n"), Step::write(OK)]),
    );
    let ran = run(50, &net, Opts::default(), |cx, net| async move {
        let mut c = client(&net);
        let mut replies = Vec::new();
        for _ in 0..2 {
            c.write_all(GET).await.expect("write");
            replies.push(read_until(&mut c, b"ok").await);
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        replies
    });
    assert_eq!(ran.out, vec![OK.to_vec(); 2]);
    assert_eq!(net.dials_to(addr(ORIGIN)).len(), 2, "{:?}", net.dials());
    assert_eq!(ran.counters.flows.completed, 2, "{:?}", ran.counters);
}

// ---- CONNECT ----------------------------------------------------------------------

const TLS_ORIGIN: &str = "192.0.2.10:443";

/// CONNECT, `200`, TLS to teapot's minted leaf, one GET inside the tunnel
/// through the loop and the connector (TLS again) to the origin; the flow is
/// in the store as `https`.
#[test]
fn a_get_inside_an_intercepted_connect_reaches_the_origin_and_is_stored() {
    let pki = Pki::new(70);
    let net = VirtualNet::new();
    net.peer(
        addr(TLS_ORIGIN),
        Peer::http(
            HttpPeer::new().respond(OK).tls(
                pki.origin
                    .acceptor("192.0.2.10", Variant::Valid)
                    .expect("acceptor"),
            ),
        ),
    );
    let mut store = Store::start();
    let client_config = pki.teapot.client_config().expect("client config");
    let opts = Opts {
        capture: Some(store.handle()),
        tls: Some(pki),
        ..Opts::default()
    };
    let ran = run(70, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n")
            .await
            .expect("write connect");
        let established = read_until(&mut c, b"\r\n\r\n").await;
        let mut tls = TlsConnector::new(client_config)
            .connect("192.0.2.10", c)
            .await
            .expect("handshake with teapot's leaf");
        tls.write_all(b"GET /in HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: close\r\n\r\n")
            .await
            .expect("write get");
        let mut reply = Vec::new();
        let _ = tls.read_to_end(&mut reply).await;
        (established, reply)
    });
    let (established, reply) = ran.out;
    assert_eq!(established, ESTABLISHED);
    // The client asked to close: the loop says so.
    assert_eq!(
        text(&reply),
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nConnection: close\r\n\r\nok"
    );
    assert_eq!(net.dials_to(addr(TLS_ORIGIN)).len(), 1, "{:?}", net.dials());
    let flows = store.flows();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_eq!(
        (
            flows[0].state.as_str(),
            flows[0].method.as_deref(),
            flows[0].path.as_deref(),
            flows[0].status
        ),
        ("complete", Some("GET"), Some("/in"), Some(200)),
        "{flows:?}"
    );
    let conn = open_read(&store.dir).expect("reader");
    let (scheme, port): (String, i64) = conn
        .query_row("SELECT scheme, port FROM flows", (), |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .expect("flow");
    assert_eq!((scheme.as_str(), port), ("https", 443));
}

// ---- real loopback ------------------------------------------------------------------------

/// The engine on real loopback sockets with the testbed as the origin: one
/// GET end to end, and the flow is in the project's store afterwards.
#[test]
fn a_get_through_the_real_engine_reaches_the_testbed_and_is_stored() {
    use std::io::{Read, Write};

    use teapot_core::dirs::Env;
    use teapot_engine::engine::{self, EngineOptions};

    let tmp = tempfile::tempdir().expect("tempdir");
    let project = tmp.path().join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(tmp.path().join("run")).expect("runtime dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        "[proxy]\nport = 0\nworkers = 2\n",
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .with("XDG_DATA_HOME", tmp.path().join("data"))
        .with("XDG_STATE_HOME", tmp.path().join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;

    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    assert!(origin.ip().is_loopback());

    let (tx, rx) = std::sync::mpsc::channel();
    let engine = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // Hang guard only, never a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the engine started");

    let mut stream = std::net::TcpStream::connect(started.listener).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("hang guard");
    write!(
        stream,
        "GET http://{origin}/hello HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    drop(stream);
    let reply = text(&reply);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");

    started.shutdown.request();
    let stopped = engine
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
    assert!(stopped.proxy.quiescent, "{stopped:?}");
    testbed.shutdown();

    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let row: (String, String, String, i64, i64) = conn
        .query_row(
            "SELECT state, method, path, status, port FROM flows",
            (),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .expect("one flow");
    assert_eq!(
        row,
        (
            "complete".to_owned(),
            "GET".to_owned(),
            "/hello".to_owned(),
            200,
            i64::from(origin.port())
        )
    );
}

/// Real loopback through the production dispatcher: CONNECT to the
/// testbed's TLS origin, TLS to teapot's minted leaf, one GET through the
/// loop and the connector (TLS again, trusting the testbed's CA) to the
/// testbed; the flow is in the store as `https`. The engine's own start-up
/// trusts only the system roots, which do not include the testbed's CA, so
/// the dispatcher and listener run here on a real runtime instead.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: server thread, real client, assertions"
)]
fn a_get_inside_a_real_connect_reaches_the_testbed_and_is_stored() {
    use std::io::{Read, Write};

    use teapot_engine::clock::SystemClock;
    use teapot_engine::runtime::{self, RuntimeSettings};
    use teapot_engine::upstream::dial::TcpDialer;

    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.https_addr();
    assert!(origin.ip().is_loopback());
    let origin_root = testbed.ca_der().to_vec();
    let clock = SystemClock::shared();
    let pki = LabPki::new(71, clock.clone()).expect("teapot pki");
    let minter = pki.minter();
    let mut store = Store::start();
    let capture = store.handle();

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let shutdown = Arc::new(ShutdownController::new());
    let stop = Arc::clone(&shutdown);
    let server_clock = clock.clone();
    let server = std::thread::spawn(move || {
        let rt = runtime::build(RuntimeSettings::new(2)).expect("runtime");
        rt.runtime.block_on(async move {
            let cx = Cx::current().expect("cx");
            let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let proxy = listener.local_addr().expect("addr");
            let gate = Arc::new(Gate::unbound(GateSettings::default(), server_clock.clone()));
            let tls = UpstreamTls::new(
                server_clock.clone(),
                &TrustSettings::only(vec![origin_root]),
            )
            .expect("upstream tls");
            let ctx = ConnContext {
                capture: Some(capture),
                minter: Arc::new(MinterSlot::new(minter)),
                ..ConnContext::new(
                    server_clock,
                    Arc::new(NoResolver),
                    Arc::new(TcpDialer),
                    ConnSettings::new(Duration::from_secs(30), Duration::from_secs(30)),
                )
            }
            .with_relay(RelayParts {
                tls: Some(tls),
                ..RelayParts::new(gate, vec![proxy])
            });
            let counters = Arc::clone(&ctx.counters);
            addr_tx.send(proxy).expect("send addr");
            let mut rx = stop.subscribe();
            let report = Box::pin(listener::serve(
                &cx,
                listener,
                Arc::new(Dispatcher),
                Arc::new(ctx),
                ServeConfig {
                    max_connections: 4,
                    shutdown_grace: Duration::from_secs(1),
                    regions: RegionMode::Shared,
                },
                Arc::new(ListenerStats::default()),
                async move { rx.wait().await },
            ))
            .await
            .expect("serve");
            (report, counters.snapshot())
        })
    });

    // Hang guards only (30 s), never performance bounds.
    let proxy = addr_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("proxy address");
    let mut tcp = std::net::TcpStream::connect(proxy).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("hang guard");
    write!(tcp, "CONNECT {origin} HTTP/1.1\r\nhost: {origin}\r\n\r\n").expect("write connect");
    let mut established = Vec::new();
    let mut byte = [0_u8; 1];
    while !established.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).expect("reply");
        established.push(byte[0]);
    }
    assert_eq!(established, ESTABLISHED);
    let name = rustls::pki_types::ServerName::IpAddress(origin.ip().into());
    let mut conn =
        rustls::ClientConnection::new(Arc::new(pki.client_config().expect("client config")), name)
            .expect("client");
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    write!(
        tls,
        "GET /hello HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write get");
    let mut reply = Vec::new();
    match tls.read_to_end(&mut reply) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => panic!("read: {e}"),
    }
    drop(tcp);
    let reply = text(&reply);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");

    shutdown.shutdown();
    let (report, counters) = server.join().expect("server thread");
    assert!(report.quiescent, "{report:?}");
    assert_eq!(counters.tls.client_handshakes, 1, "{counters:?}");
    testbed.shutdown();

    let flows = store.flows();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_eq!(
        (
            flows[0].state.as_str(),
            flows[0].method.as_deref(),
            flows[0].path.as_deref(),
            flows[0].status
        ),
        ("complete", Some("GET"), Some("/hello"), Some(200)),
        "{flows:?}"
    );
    let conn = open_read(&store.dir).expect("reader");
    let (scheme, port): (String, i64) = conn
        .query_row("SELECT scheme, port FROM flows", (), |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .expect("flow");
    assert_eq!((scheme.as_str(), port), ("https", i64::from(origin.port())));
}
