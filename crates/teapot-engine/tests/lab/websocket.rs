//! WebSocket relay and capture (bn-qap).
//!
//! Every scenario runs the engine's real `listener::serve` with the
//! production `Dispatcher` on a `VirtualNet` listener; the origin is a
//! scripted WebSocket echo peer on the same net (frame parsing from the
//! testbed's `/ws` endpoint). What each side received is compared byte for
//! byte with what the other sent; messages are read back from a real store.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::websocket::compute_accept_key;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use teapot_core::flow::{FlowId, WsDirection, WsOpcode};
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::websocket::WsLimits;
use teapot_engine::websocket::frames::close_code_and_reason;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{Peer, Step};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{ConnSel, End, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::websocket::{encode_frame, parse_frame};
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";
const TLS_ORIGIN: &str = "192.0.2.10:443";
const TIMEOUT: Duration = Duration::from_secs(30);
/// RFC 6455 section 1.3's key and its accept value.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---- frames ------------------------------------------------------------------------

/// A masked client frame.
fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let unmasked = encode_frame(fin, opcode, payload);
    let header = unmasked.len() - payload.len();
    let mut out = unmasked[..header].to_vec();
    out[1] |= 0x80;
    out.extend_from_slice(&MASK);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
    out
}

fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(reason.as_bytes());
    p
}

/// The upgrade request in proxy form, with the extension offer of a
/// browser.
fn upgrade(origin_form: bool) -> Vec<u8> {
    let target = if origin_form {
        "/ws"
    } else {
        "http://192.0.2.10/ws"
    };
    format!(
        "GET {target} HTTP/1.1\r\nhost: 192.0.2.10\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\nsec-websocket-extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    )
    .into_bytes()
}

/// The upgrade request as the origin must receive it: origin form,
/// everything else unchanged.
fn upgrade_sent() -> Vec<u8> {
    format!(
        "GET /ws HTTP/1.1\r\nhost: 192.0.2.10\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\nsec-websocket-extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    )
    .into_bytes()
}

fn switching(accept: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    .into_bytes()
}

// ---- the origin ----------------------------------------------------------------------

/// How the origin answers the upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// A valid `101`, then a frame echo.
    Echo,
    /// A `101` with a wrong accept value, then a raw byte echo.
    BadAccept,
}

/// Reads until `\r\n\r\n`; returns the head and whatever came after it.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = got.split_off(at + 4);
            return Some((got, rest));
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

/// The key of a request head.
fn key_of(head: &[u8]) -> String {
    text(head)
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default()
}

/// The echo origin on one stream (see [`Answer`]).
async fn origin<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, answer: Answer) {
    let Some((head, mut buf)) = read_head(&mut stream).await else {
        return;
    };
    let accept = match answer {
        Answer::Echo => compute_accept_key(&key_of(&head)),
        Answer::BadAccept => "AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
    };
    if stream.write_all(&switching(&accept)).await.is_err() {
        return;
    }
    let mut chunk = [0_u8; 4096];
    loop {
        if answer == Answer::BadAccept {
            if !buf.is_empty() && stream.write_all(&std::mem::take(&mut buf)).await.is_err() {
                return;
            }
        } else {
            match parse_frame(&buf) {
                Ok(Some((frame, used))) => {
                    buf.drain(..used);
                    let reply = match frame.opcode {
                        9 => encode_frame(true, 10, &frame.payload),
                        10 => continue,
                        op => encode_frame(frame.fin, op, &frame.payload),
                    };
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                    if frame.opcode == 8 {
                        let _ = stream.shutdown().await;
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                        return;
                    }
                    continue;
                }
                Ok(None) => {}
                Err(_) => return,
            }
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn echo_origin(net: &VirtualNet, answer: Answer) {
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |_cx, conn| origin(conn.stream, answer)),
    );
}

// ---- the store -----------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

/// One stored message: seq, direction, opcode, payload, completeness,
/// captured and observed length.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    seq: i64,
    direction: String,
    opcode: String,
    payload: Vec<u8>,
    completeness: String,
    captured: i64,
    observed: i64,
}

fn row(seq: i64, direction: &str, opcode: &str, payload: &[u8]) -> Row {
    Row {
        seq,
        direction: direction.to_owned(),
        opcode: opcode.to_owned(),
        payload: payload.to_vec(),
        completeness: "complete".to_owned(),
        captured: i64::try_from(payload.len()).expect("small"),
        observed: i64::try_from(payload.len()).expect("small"),
    }
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("websocket-test").expect("acquire");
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

    /// Stops the writer, so every record is committed.
    fn stop(&mut self) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
    }

    /// Every stored WebSocket message, in order.
    fn rows(&mut self) -> Vec<Row> {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT w.seq, w.direction, w.opcode, b.inline, w.payload_completeness, \
                 w.payload_captured, w.payload_observed FROM ws_messages AS w \
                 JOIN blobs AS b ON b.hash = w.payload_hash ORDER BY w.seq",
            )
            .expect("prepare");
        stmt.query_map((), |r| {
            Ok(Row {
                seq: r.get(0)?,
                direction: r.get(1)?,
                opcode: r.get(2)?,
                payload: r.get(3)?,
                completeness: r.get(4)?,
                captured: r.get(5)?,
                observed: r.get(6)?,
            })
        })
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
    }

    /// The flow's tags, sorted.
    fn tags(&mut self) -> Vec<String> {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare("SELECT tag FROM flow_tags ORDER BY tag")
            .expect("prepare");
        stmt.query_map((), |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("tags")
    }

    /// An integer column of the only flow.
    fn flow_int(&mut self, column: &str) -> i64 {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        conn.query_row(&format!("SELECT {column} FROM flows"), (), |r| r.get(0))
            .expect("one flow")
    }

    /// A text column of the only flow.
    fn flow_text(&mut self, column: &str) -> String {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        conn.query_row(&format!("SELECT {column} FROM flows"), (), |r| r.get(0))
            .expect("one flow")
    }
}

// ---- the proxy ----------------------------------------------------------------------

#[derive(Clone, Default)]
struct Opts {
    capture: Option<CaptureHandle>,
    websocket: WsLimits,
    tls: Option<Pki>,
}

/// teapot's CA (the minter) and the origin's CA (what the connector trusts).
#[derive(Clone)]
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    fn new(seed: u64) -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(seed, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(seed + 1, clock).expect("origin pki"),
        }
    }
}

/// Runs the engine on `net`, the client scenario, then shuts down; asserts
/// the listener stopped quiescent.
fn run_lab<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> LabRun<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let net = net.clone();
    Lab::new("websocket")
        .workers(2)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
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
                websocket: opts.websocket,
                relay: RelayTimeouts {
                    upstream_response: TIMEOUT,
                    upstream_idle: TIMEOUT,
                    capture_give_up: TIMEOUT,
                },
                ..ConnContext::new(
                    clock,
                    Arc::new(NoResolver),
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: TIMEOUT,
                        ..ConnSettings::new(TIMEOUT, TIMEOUT)
                    },
                )
            }
            .with_relay(RelayParts {
                tls,
                ..RelayParts::new(gate, vec![addr(PROXY)])
            });
            let stats = Arc::new(ListenerStats::default());
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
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
                        stats,
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let out = client(cx.clone(), net.clone()).await;
            // Let connections the client left end by themselves first.
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            assert_eq!(report.stragglers, 0);
            peers.stop(&cx).await;
            out
        })
}

fn run<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> T
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    run_lab(seed, net, opts, client).output
}

fn client(net: &VirtualNet) -> NetStream {
    net.client(addr(PROXY)).expect("client")
}

async fn read_exact<S: AsyncRead + Unpin>(stream: &mut S, n: usize) -> Vec<u8> {
    let mut got = vec![0_u8; n];
    let mut at = 0;
    while at < n {
        match stream.read(&mut got[at..]).await {
            Ok(0) | Err(_) => break,
            Ok(k) => at += k,
        }
    }
    got.truncate(at);
    got
}

async fn read_all<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got).await;
    got
}

/// What the client sent and received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Wire {
    sent: Vec<u8>,
    received: Vec<u8>,
}

/// Writes `bytes`, one byte per write when `bytewise`.
async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &mut Wire,
    bytes: &[u8],
    bytewise: bool,
) {
    if bytewise {
        for b in bytes {
            stream
                .write_all(std::slice::from_ref(b))
                .await
                .expect("write");
        }
    } else {
        stream.write_all(bytes).await.expect("write");
    }
    wire.sent.extend_from_slice(bytes);
}

/// Sends `frame`, then reads `expect.len()` bytes and checks they are
/// `expect`.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &mut Wire,
    frame: &[u8],
    expect: &[u8],
    bytewise: bool,
) {
    send(stream, wire, frame, bytewise).await;
    let got = read_exact(stream, expect.len()).await;
    assert_eq!(got, expect, "{}", text(&got));
    wire.received.extend_from_slice(&got);
}

/// The echo conversation: text, binary, ping, close with a code; each
/// waits for its answer.
async fn conversation<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    origin_form: bool,
    bytewise: bool,
) -> Wire {
    let mut wire = Wire::default();
    let head = switching(ACCEPT);
    exchange(
        &mut stream,
        &mut wire,
        &upgrade(origin_form),
        &head,
        bytewise,
    )
    .await;
    for (opcode, payload, answer) in [
        (1, b"hello".to_vec(), 1),
        (2, vec![0, 1, 2, 255], 2),
        (9, b"p1".to_vec(), 10),
        (8, close_payload(1001, "going away"), 8),
    ] {
        let frame = masked(true, opcode, &payload);
        exchange(
            &mut stream,
            &mut wire,
            &frame,
            &encode_frame(true, answer, &payload),
            bytewise,
        )
        .await;
    }
    let _ = stream.shutdown().await;
    let rest = read_all(&mut stream).await;
    assert!(rest.is_empty(), "{}", text(&rest));
    wire
}

/// The rows the conversation leaves.
fn conversation_rows() -> Vec<Row> {
    let close = close_payload(1001, "going away");
    vec![
        row(0, "client_to_server", "text", b"hello"),
        row(1, "server_to_client", "text", b"hello"),
        row(2, "client_to_server", "binary", &[0, 1, 2, 255]),
        row(3, "server_to_client", "binary", &[0, 1, 2, 255]),
        row(4, "client_to_server", "ping", b"p1"),
        row(5, "server_to_client", "pong", b"p1"),
        row(6, "client_to_server", "close", &close),
        row(7, "server_to_client", "close", &close),
    ]
}

/// The bytes the origin must have received for `wire`: the forwarded
/// handshake, then every client frame exactly as the client sent it.
fn origin_must_receive(wire: &Wire, origin_form: bool) -> Vec<u8> {
    let mut want = upgrade_sent();
    want.extend_from_slice(&wire.sent[upgrade(origin_form).len()..]);
    want
}

// ---- scenarios -------------------------------------------------------------------------

#[test]
fn an_echo_is_relayed_byte_exact_and_its_messages_are_stored_in_order() {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::Echo);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let wire = run(1, &net, opts, |_cx, net| {
        conversation(client(&net), false, false)
    });
    let origin = net.handle(addr(ORIGIN));
    assert_eq!(
        text(&origin.connections()[0].far.received),
        text(&origin_must_receive(&wire, false))
    );
    // The origin's bytes reached the client unchanged.
    assert_eq!(origin.connections()[0].far.sent, wire.received);
    // Masked client frames are stored unmasked; every message in order.
    assert_eq!(store.rows(), conversation_rows());
    assert_eq!(
        close_code_and_reason(&store.rows()[6].payload),
        Some((1001, "going away".to_owned()))
    );
    assert_eq!(store.flow_int("websocket"), 1);
    assert_eq!(store.flow_int("status"), 101);
    assert_eq!(store.flow_text("state"), "complete");
    // Only the gate's tag (no pass bound in these tests).
    assert_eq!(store.tags(), ["unbound"]);
    // The flow API reads them back, and the offer went on as it came.
    let reader = FlowReader::open(&store.dir).expect("reader");
    let flow = reader.get(FlowId(1)).expect("read").expect("flow 1");
    let messages = flow.websocket.expect("a WebSocket flow");
    assert_eq!(messages.len(), 8);
    assert_eq!(
        (messages[0].direction, messages[0].opcode),
        (WsDirection::ClientToServer, WsOpcode::Text)
    );
    let received = flow.request;
    assert!(received.headers.contains(b"sec-websocket-extensions"));
    let sent = flow.request_sent.expect("request as sent");
    assert!(sent.headers.contains(b"sec-websocket-extensions"));
}

#[test]
fn a_fragmented_message_is_stored_whole_with_a_ping_between_fragments_first() {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::Echo);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let frames = [
        masked(false, 1, b"hel"),
        masked(true, 9, b"between"),
        masked(false, 0, b"lo "),
        masked(true, 0, b"world"),
    ]
    .concat();
    let echoed = [
        encode_frame(false, 1, b"hel"),
        encode_frame(true, 10, b"between"),
        encode_frame(false, 0, b"lo "),
        encode_frame(true, 0, b"world"),
    ]
    .concat();
    let expect = [switching(ACCEPT), echoed].concat();
    let got = run(2, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(&upgrade(false)).await.expect("write");
        let head = read_exact(&mut c, switching(ACCEPT).len()).await;
        c.write_all(&frames).await.expect("frames");
        let rest = read_exact(&mut c, expect.len() - head.len()).await;
        [head, rest].concat()
    });
    assert_eq!(
        got,
        [
            switching(ACCEPT),
            encode_frame(false, 1, b"hel"),
            encode_frame(true, 10, b"between"),
            encode_frame(false, 0, b"lo "),
            encode_frame(true, 0, b"world"),
        ]
        .concat()
    );
    assert_eq!(
        store.rows(),
        [
            row(0, "client_to_server", "ping", b"between"),
            row(1, "client_to_server", "text", b"hello world"),
            row(2, "server_to_client", "pong", b"between"),
            row(3, "server_to_client", "text", b"hello world"),
        ]
    );
}

#[test]
fn a_message_over_the_cap_is_relayed_whole_and_stored_truncated() {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::Echo);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        websocket: WsLimits {
            message_cap: 1024,
            ..WsLimits::default()
        },
        ..Opts::default()
    };
    let payload: Vec<u8> = (0..64 * 1024)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    let frame = masked(true, 2, &payload);
    let echoed = encode_frame(true, 2, &payload);
    let sent = frame.clone();
    let want = echoed.clone();
    let got = run(3, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(&upgrade(false)).await.expect("write");
        let _ = read_exact(&mut c, switching(ACCEPT).len()).await;
        c.write_all(&sent).await.expect("frame");
        read_exact(&mut c, want.len()).await
    });
    assert_eq!(got, echoed, "the client got the whole message");
    let origin = net.handle(addr(ORIGIN));
    assert!(
        origin.connections()[0].far.received.ends_with(&frame),
        "the server got it whole"
    );
    let rows = store.rows();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for (seq, r) in rows.iter().enumerate() {
        assert_eq!(r.seq, i64::try_from(seq).expect("small"));
        assert_eq!(r.payload, payload[..1024]);
        assert_eq!(
            (r.completeness.as_str(), r.captured, r.observed),
            ("truncated", 1024, 64 * 1024)
        );
    }
}

#[test]
fn a_101_without_a_valid_handshake_is_relayed_raw_and_tagged() {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::BadAccept);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let frame = masked(true, 1, b"not parsed");
    let sent = frame.clone();
    let got = run(4, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(&upgrade(false)).await.expect("write");
        let head = read_exact(&mut c, switching("AAAAAAAAAAAAAAAAAAAAAAAAAAA=").len()).await;
        c.write_all(&sent).await.expect("bytes");
        let echoed = read_exact(&mut c, sent.len()).await;
        (head, echoed)
    });
    assert_eq!(got.0, switching("AAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    assert_eq!(got.1, frame, "raw bytes both ways");
    assert_eq!(store.rows(), []);
    assert_eq!(
        store.tags(),
        [
            "unbound",
            "upgrade-raw",
            "websocket-handshake:accept-mismatch"
        ]
    );
    assert_eq!(store.flow_int("websocket"), 0);
}

#[test]
fn a_server_reset_mid_message_stores_the_message_as_interrupted() {
    let net = VirtualNet::new();
    let head = switching(ACCEPT);
    // A text frame declaring 100 bytes; ten arrive, then the server resets.
    let mut partial = vec![0x81, 100];
    partial.extend_from_slice(b"0123456789");
    net.peer(
        addr(ORIGIN),
        Peer::script([
            Step::read_until("\r\n\r\n"),
            Step::write([head.clone(), partial.clone()].concat()),
            Step::Sleep(Duration::from_secs(1)),
            Step::write(b"never"),
        ]),
    );
    let cut = (head.len() + partial.len()) as u64;
    net.fault_peer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().ordered_reset_after(cut)),
    );
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let got = run(5, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(&upgrade(false)).await.expect("write");
        read_all(&mut c).await
    });
    assert_eq!(got, [head, partial].concat());
    let rows = store.rows();
    assert_eq!(
        rows,
        [Row {
            completeness: "interrupted".to_owned(),
            ..row(0, "server_to_client", "text", b"0123456789")
        }]
    );
}

#[test]
fn one_byte_at_a_time_both_ways_gives_the_same_bytes_and_messages() {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::Echo);
    net.fault_peer(addr(ORIGIN), FaultPlan::one_byte_at_a_time());
    net.fault(
        addr(PROXY),
        End::Far,
        ConnSel::All,
        FaultPlan::one_byte_at_a_time(),
    );
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let wire = run(6, &net, opts, |_cx, net| {
        conversation(client(&net), false, true)
    });
    let origin = net.handle(addr(ORIGIN));
    assert_eq!(
        origin.connections()[0].far.received,
        origin_must_receive(&wire, false)
    );
    assert_eq!(store.rows(), conversation_rows());
}

#[test]
fn a_wss_echo_through_an_intercepted_connect_is_stored() {
    let pki = Pki::new(70);
    let acceptor = pki
        .origin
        .acceptor("192.0.2.10", Variant::Valid)
        .expect("acceptor");
    let net = VirtualNet::new();
    net.peer(
        addr(TLS_ORIGIN),
        Peer::handler(move |_cx, conn| {
            let acceptor = acceptor.clone();
            async move {
                if let Ok(tls) = acceptor.accept(conn.stream).await {
                    origin(tls, Answer::Echo).await;
                }
            }
        }),
    );
    let mut store = Store::start();
    let client_config = pki.teapot.client_config().expect("client config");
    let opts = Opts {
        capture: Some(store.handle()),
        tls: Some(pki),
        ..Opts::default()
    };
    let (established, _wire) = run(7, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n")
            .await
            .expect("write connect");
        let established = read_exact(&mut c, ESTABLISHED.len()).await;
        let tls = TlsConnector::new(client_config)
            .connect("192.0.2.10", c)
            .await
            .expect("handshake with teapot's leaf");
        (established, conversation(tls, true, false).await)
    });
    assert_eq!(established, ESTABLISHED);
    assert_eq!(store.rows(), conversation_rows());
    assert_eq!(store.flow_text("scheme"), "https");
}

#[test]
fn a_protocol_violation_stops_capture_for_that_direction_only_and_the_relay_goes_on() {
    let net = VirtualNet::new();
    // A masked server frame is a violation; the frame after it is not parsed.
    let server_bytes = [
        switching(ACCEPT),
        masked(true, 1, b"masked by the server"),
        encode_frame(true, 1, b"after"),
    ]
    .concat();
    let from_client = masked(true, 1, b"still captured");
    net.peer(
        addr(ORIGIN),
        Peer::script([
            Step::read_until("\r\n\r\n"),
            Step::write(&server_bytes),
            Step::Read(from_client.len()),
        ]),
    );
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let sent = from_client.clone();
    let want = server_bytes.len();
    let got = run(8, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(&upgrade(false)).await.expect("write");
        let got = read_exact(&mut c, want).await;
        c.write_all(&sent).await.expect("frame");
        let _ = read_all(&mut c).await;
        got
    });
    assert_eq!(got, server_bytes, "relayed unchanged");
    let origin = net.handle(addr(ORIGIN));
    assert!(origin.connections()[0].far.received.ends_with(&from_client));
    assert_eq!(
        store.rows(),
        [row(0, "client_to_server", "text", b"still captured")]
    );
    assert_eq!(
        store.tags(),
        [
            "unbound",
            "websocket-capture-stopped:server_to_client:masked-server-frame"
        ]
    );
}

#[test]
fn a_quiet_websocket_ends_at_the_idle_timeout_and_is_still_a_websocket_flow() {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::Echo);
    let idle = Duration::from_secs(7);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        websocket: WsLimits {
            idle,
            ..WsLimits::default()
        },
        ..Opts::default()
    };
    let (rest, waited) = run(9, &net, opts, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(&upgrade(false)).await.expect("write");
        let _ = read_exact(&mut c, switching(ACCEPT).len()).await;
        let t0 = cx.now().as_nanos();
        let rest = read_all(&mut c).await;
        (rest, Duration::from_nanos(cx.now().as_nanos() - t0))
    });
    assert_eq!(rest, b"");
    assert!(
        waited >= idle && waited < idle + Duration::from_millis(100),
        "{waited:?}"
    );
    // No message, still a WebSocket flow (`is:websocket`).
    assert_eq!(store.rows(), []);
    assert_eq!(store.flow_int("websocket"), 1);
    let reader = FlowReader::open(&store.dir).expect("reader");
    let flow = reader.get(FlowId(1)).expect("read").expect("flow 1");
    assert_eq!(flow.websocket, Some(Vec::new()));
}

/// The conversation as a seed-loop trace: the client's bytes and the stored
/// messages.
fn seeded(seed: u64) -> LabRun<(Wire, Vec<Row>)> {
    let net = VirtualNet::new();
    echo_origin(&net, Answer::Echo);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let lab = run_lab(seed, &net, opts, |_cx, net| {
        conversation(client(&net), false, false)
    });
    LabRun {
        output: (lab.output, store.rows()),
        report: lab.report,
    }
}

#[test]
fn the_echo_scenario_is_deterministic_per_seed() {
    let summary = SeedLoop::new(0..6).check(seeded);
    assert!(summary.distinct_schedules >= 1, "{summary:?}");
}

// ---- real loopback -----------------------------------------------------------------------

/// The engine on real loopback sockets with the testbed's `/ws` echo as the
/// origin: an echo through the proxy works and its messages are listed in
/// the project's store.
#[test]
fn an_echo_through_the_real_engine_to_the_testbed_is_stored() {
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
    // Hang guards only (30 s), never performance bounds.
    let started = rx.recv_timeout(TIMEOUT).expect("the engine started");
    let mut stream = bounded_within(
        std::net::TcpStream::connect(started.listener).expect("connect"),
        TIMEOUT,
    );
    write!(
        stream,
        "GET http://{origin}/ws HTTP/1.1\r\nhost: {origin}\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\n\r\n"
    )
    .expect("write");
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("head");
        head.push(byte[0]);
    }
    assert!(text(&head).starts_with("HTTP/1.1 101"), "{}", text(&head));
    assert!(text(&head).contains(ACCEPT), "{}", text(&head));
    stream
        .write_all(&masked(true, 1, b"over loopback"))
        .expect("frame");
    let want = encode_frame(true, 1, b"over loopback");
    let mut got = vec![0_u8; want.len()];
    stream.read_exact(&mut got).expect("echo");
    assert_eq!(got, want);
    stream
        .write_all(&masked(true, 8, &1000_u16.to_be_bytes()))
        .expect("close");
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert_eq!(rest, encode_frame(true, 8, &1000_u16.to_be_bytes()));
    drop(stream);

    started.shutdown.request();
    let stopped = engine
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
    assert!(stopped.proxy.quiescent, "{stopped:?}");
    testbed.shutdown();

    let reader = FlowReader::open(&ProjectDir::new(&project)).expect("reader");
    let flow = reader.get(FlowId(1)).expect("read").expect("flow 1");
    let messages: Vec<(WsDirection, WsOpcode)> = flow
        .websocket
        .expect("a WebSocket flow")
        .iter()
        .map(|m| (m.direction, m.opcode))
        .collect();
    assert_eq!(
        messages,
        [
            (WsDirection::ClientToServer, WsOpcode::Text),
            (WsDirection::ServerToClient, WsOpcode::Text),
            (WsDirection::ClientToServer, WsOpcode::Close),
            (WsDirection::ServerToClient, WsOpcode::Close),
        ]
    );
}
