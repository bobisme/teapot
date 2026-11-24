//! bn-cad7: live WebSocket injection scope, accounting and shutdown.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::websocket::compute_accept_key;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::{FlowId, WsDirection, WsOpcode};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::websocket::WsLimits;
use teapot_engine::websocket::inject::{InjectError, Registry};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::peer::Peer;
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::websocket::{encode_frame, parse_frame};
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";
const TIMEOUT: Duration = Duration::from_secs(30);
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("socket address")
}

fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let plain = encode_frame(fin, opcode, payload);
    let header = plain.len() - payload.len();
    let mut out = plain[..header].to_vec();
    out[1] |= 0x80;
    out.extend_from_slice(&MASK);
    out.extend(
        payload
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ MASK[i % 4]),
    );
    out
}

fn upgrade() -> Vec<u8> {
    format!(
        "GET http://192.0.2.10/ws HTTP/1.1\r\nhost: 192.0.2.10\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\n\r\n"
    )
    .into_bytes()
}

fn switching() -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n"
    )
    .into_bytes()
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(at) = got.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = got.split_off(at + 4);
            return Some((got, rest));
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

fn key_of(head: &[u8]) -> String {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default()
}

async fn origin<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let Some((head, mut buffered)) = read_head(&mut stream).await else {
        return;
    };
    assert_eq!(compute_accept_key(&key_of(&head)), ACCEPT);
    if stream.write_all(&switching()).await.is_err() {
        return;
    }
    let mut chunk = [0_u8; 4096];
    loop {
        match parse_frame(&buffered) {
            Ok(Some((frame, used))) => {
                buffered.drain(..used);
                let opcode = if frame.opcode == 9 { 10 } else { frame.opcode };
                if frame.opcode != 10
                    && stream
                        .write_all(&encode_frame(frame.fin, opcode, &frame.payload))
                        .await
                        .is_err()
                {
                    return;
                }
                if frame.opcode == 8 {
                    let _ = stream.shutdown().await;
                    return;
                }
            }
            Ok(None) => match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffered.extend_from_slice(&chunk[..n]),
            },
            Err(_) => return,
        }
    }
}

fn echo_origin(net: &VirtualNet) {
    net.peer(addr(ORIGIN), Peer::handler(|_cx, conn| origin(conn.stream)));
}

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredWs {
    seq: i64,
    direction: String,
    payload: Vec<u8>,
    provenance: String,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("m6-ws-inject").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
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
        .expect("capture supervisor");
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

    fn rows(&mut self) -> Vec<StoredWs> {
        self.supervisor
            .take()
            .expect("running")
            .shutdown()
            .expect("writer shutdown");
        let connection = open_read(&self.dir).expect("reader");
        let mut query = connection
            .prepare(
                "SELECT w.seq, w.direction, b.inline, w.provenance \
                 FROM ws_messages AS w JOIN blobs AS b ON b.hash = w.payload_hash \
                 ORDER BY w.seq",
            )
            .expect("query");
        query
            .query_map((), |row| {
                Ok(StoredWs {
                    seq: row.get(0)?,
                    direction: row.get(1)?,
                    payload: row.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default(),
                    provenance: row.get(3)?,
                })
            })
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("WebSocket rows")
    }
}

#[derive(Clone)]
struct Opts {
    capture: CaptureHandle,
    registry: Registry,
    gate: Arc<Gate>,
    stop: StopController,
}

fn run_lab<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> LabRun<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let net = net.clone();
    Lab::new("m6-ws-inject")
        .workers(2)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let ctx = ConnContext {
                capture: Some(opts.capture),
                websocket_inject: opts.registry,
                stop: Some(opts.stop),
                relay: RelayTimeouts {
                    upstream_response: TIMEOUT,
                    upstream_idle: TIMEOUT,
                    capture_give_up: TIMEOUT,
                },
                websocket: WsLimits {
                    message_cap: 1024 * 1024,
                    idle: TIMEOUT,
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
            .with_relay(RelayParts::new(opts.gate, vec![addr(PROXY)]));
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
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn listener");
            let output = client(cx.clone(), net.clone()).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = serve
                .join(&cx)
                .await
                .expect("listener task")
                .expect("serve");
            assert!(report.quiescent, "{report:?}");
            assert_eq!(report.stragglers, 0);
            peers.stop(&cx).await;
            output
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

fn setup(store: &Store, in_scope: bool) -> (Opts, Registry, StopController) {
    let clock = LabClock::default().shared();
    let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
    if in_scope {
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse("192.0.2.10").expect("scope entry")),
            Ok(true)
        );
        gate.scope().replace(scope);
    }
    let registry = Registry::default();
    let stop = StopController::new((*gate).clone(), clock);
    (
        Opts {
            capture: store.handle(),
            registry: registry.clone(),
            gate,
            stop: stop.clone(),
        },
        registry,
        stop,
    )
}

fn client(net: &VirtualNet) -> NetStream {
    net.client(addr(PROXY)).expect("client")
}

async fn read_exact<S: AsyncRead + Unpin>(stream: &mut S, len: usize) -> Vec<u8> {
    let mut got = vec![0_u8; len];
    let mut at = 0;
    while at < len {
        match stream.read(&mut got[at..]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => at += n,
        }
    }
    got.truncate(at);
    got
}

async fn handshake(stream: &mut NetStream) {
    stream.write_all(&upgrade()).await.expect("write upgrade");
    let expected = switching();
    assert_eq!(read_exact(stream, expected.len()).await, expected);
}

async fn wait_flow(cx: &Cx, registry: &Registry) -> FlowId {
    for _ in 0..200 {
        if let Some(flow) = registry.list().into_iter().next() {
            return flow;
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("WebSocket injection lane was not registered");
}

async fn wait_closed(cx: &Cx, registry: &Registry) {
    for _ in 0..200 {
        if registry.list().is_empty() {
            return;
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("WebSocket injection lane outlived its relay");
}

async fn close(stream: &mut NetStream) {
    let close = masked(true, 8, &[]);
    stream.write_all(&close).await.expect("close write");
    let expected = encode_frame(true, 8, &[]);
    assert_eq!(read_exact(stream, expected.len()).await, expected);
    let _ = stream.shutdown().await;
}

fn received_frames(bytes: &[u8]) -> Vec<(bool, bool, u8, Vec<u8>)> {
    let at = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
        .expect("request head");
    let mut rest = &bytes[at..];
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let masked = rest[1] & 0x80 != 0;
        let (frame, used) = parse_frame(rest)
            .expect("valid frame")
            .expect("complete frame");
        frames.push((masked, frame.fin, frame.opcode, frame.payload));
        rest = &rest[used..];
    }
    frames
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered peer/store scenario covers the fragmentation and both directions"
)]
fn injections_wait_for_a_message_boundary_are_masked_and_audited_in_order() {
    let net = VirtualNet::new();
    echo_origin(&net);
    let mut store = Store::start();
    let (opts, registry, _stop) = setup(&store, true);
    run(301, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;

        stream
            .write_all(&masked(false, 1, b"frag "))
            .await
            .expect("first fragment");
        let first_echo = encode_frame(false, 1, b"frag ");
        assert_eq!(read_exact(&mut stream, first_echo.len()).await, first_echo);

        let inject = registry.clone();
        let mut pending = cx
            .spawn(move |icx| async move {
                inject
                    .inject(
                        &icx,
                        flow,
                        WsDirection::ClientToServer,
                        WsOpcode::Text,
                        b"server injection".to_vec(),
                    )
                    .await
            })
            .expect("spawn injection");
        sleep(cx.now(), Duration::from_millis(10)).await;
        assert_eq!(
            received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received),
            vec![(true, false, 1, b"frag ".to_vec())],
            "the injection must not split a fragmented message"
        );

        stream
            .write_all(&masked(true, 0, b"end"))
            .await
            .expect("last fragment");
        let suffix = [
            encode_frame(true, 0, b"end"),
            encode_frame(true, 1, b"server injection"),
        ]
        .concat();
        assert_eq!(read_exact(&mut stream, suffix.len()).await, suffix);
        let receipt = pending
            .join(&cx)
            .await
            .expect("injection task")
            .expect("server injection");
        assert_eq!(receipt.direction, WsDirection::ClientToServer);

        let receipt = registry
            .inject(
                &cx,
                flow,
                WsDirection::ServerToClient,
                WsOpcode::Binary,
                b"client injection".to_vec(),
            )
            .await
            .expect("client injection");
        assert_eq!(receipt.direction, WsDirection::ServerToClient);
        let client_frame = encode_frame(true, 2, b"client injection");
        assert_eq!(
            read_exact(&mut stream, client_frame.len()).await,
            client_frame
        );

        close(&mut stream).await;
        wait_closed(&cx, &registry).await;
        assert!(matches!(
            registry
                .inject(
                    &cx,
                    flow,
                    WsDirection::ClientToServer,
                    WsOpcode::Text,
                    b"late".to_vec(),
                )
                .await,
            Err(InjectError::NotLive(id)) if id == flow
        ));
    });

    let frames = received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received);
    assert_eq!(frames[0], (true, false, 1, b"frag ".to_vec()));
    assert_eq!(frames[1], (true, true, 0, b"end".to_vec()));
    assert_eq!(
        frames[2],
        (true, true, 1, b"server injection".to_vec()),
        "server-bound injection is masked and arrives once"
    );
    assert_eq!(
        frames
            .iter()
            .filter(|(_, _, _, payload)| payload == b"server injection")
            .count(),
        1
    );
    assert!(
        !frames
            .iter()
            .any(|(_, _, _, payload)| payload == b"client injection"),
        "client-bound injection never reaches the server"
    );

    let rows = store.rows();
    let injected: Vec<_> = rows
        .iter()
        .filter(|row| row.provenance == "injected")
        .collect();
    assert_eq!(injected.len(), 2, "{rows:#?}");
    assert_eq!(injected[0].direction, "client_to_server");
    assert_eq!(injected[0].payload, b"server injection");
    assert_eq!(injected[1].direction, "server_to_client");
    assert_eq!(injected[1].payload, b"client injection");
    assert!(injected[0].seq < injected[1].seq);
}

#[test]
fn scope_refusal_and_stop_both_fail_before_server_enqueue() {
    let net = VirtualNet::new();
    echo_origin(&net);
    let mut store = Store::start();
    let (opts, registry, _stop) = setup(&store, false);
    run(302, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        assert!(matches!(
            registry
                .inject(
                    &cx,
                    flow,
                    WsDirection::ClientToServer,
                    WsOpcode::Text,
                    b"refused".to_vec(),
                )
                .await,
            Err(InjectError::Refused(refusal)) if refusal.code() == "out-of-scope"
        ));
        sleep(cx.now(), Duration::from_millis(10)).await;
        assert!(
            received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received).is_empty(),
            "scope refusal reached the peer"
        );

        registry
            .inject(
                &cx,
                flow,
                WsDirection::ServerToClient,
                WsOpcode::Text,
                b"client-only".to_vec(),
            )
            .await
            .expect("client-bound spends and checks nothing");
        let expected = encode_frame(true, 1, b"client-only");
        assert_eq!(read_exact(&mut stream, expected.len()).await, expected);
        close(&mut stream).await;
    });
    let rows = store.rows();
    assert!(
        rows.iter().all(|row| row.payload != b"refused"),
        "refused injection was audited as sent: {rows:#?}"
    );

    let net = VirtualNet::new();
    echo_origin(&net);
    let mut stopped_store = Store::start();
    let (opts, registry, stop) = setup(&stopped_store, true);
    run(303, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        stream
            .write_all(&masked(false, 1, b"open"))
            .await
            .expect("open fragment");
        let echo = encode_frame(false, 1, b"open");
        assert_eq!(read_exact(&mut stream, echo.len()).await, echo);

        let inject = registry.clone();
        let mut pending = cx
            .spawn(move |icx| async move {
                inject
                    .inject(
                        &icx,
                        flow,
                        WsDirection::ClientToServer,
                        WsOpcode::Text,
                        b"after stop".to_vec(),
                    )
                    .await
            })
            .expect("spawn injection");
        sleep(cx.now(), Duration::from_millis(10)).await;
        stop.stop(StopReason::Operator, "test stop");
        stream
            .write_all(&masked(true, 0, b"close message"))
            .await
            .expect("finish fragment");
        let echo = encode_frame(true, 0, b"close message");
        assert_eq!(read_exact(&mut stream, echo.len()).await, echo);
        assert!(matches!(
            pending.join(&cx).await.expect("injection task"),
            Err(InjectError::Interrupted(interruption))
                if interruption.reason == StopReason::Operator
        ));
        sleep(cx.now(), Duration::from_millis(10)).await;
        let _ = stream.shutdown().await;
    });
    let frames = received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received);
    assert!(
        !frames
            .iter()
            .any(|(_, _, _, payload)| payload == b"after stop"),
        "stop allowed queued originated bytes: {frames:?}"
    );
    let rows = stopped_store.rows();
    assert!(
        rows.iter().all(|row| row.payload != b"after stop"),
        "zero-byte stopped injection was recorded as sent: {rows:#?}"
    );
}
