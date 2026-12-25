//! M6 WebSocket interception: direction-local decisions and exact evidence.
//!
//! These scenarios run the production listener and WebSocket relay on the
//! deterministic virtual network. The peer parses the actual masked client
//! frames; the store assertions read the two payload columns written by the
//! production capture path.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::websocket::compute_accept_key;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::{WsDirection, WsOpcode};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::browser::gate::{CloseCause, SandboxGate};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::intercept::Intercept;
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::events::LuaEvents;
use teapot_engine::lua::stage::{HookFuture, HookService};
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::streaming::StreamSettings;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::websocket::WsLimits;
use teapot_engine::websocket::intercept::{
    BYTE_BUDGET_TAG, QUEUE_FULL_TAG, TIMED_OUT_TAG, WebSocketEditError,
};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::Peer;
use teapot_lab::split::Split;
use teapot_lab::vnet::{End, NetStream, VirtualNet};
use teapot_lua::handoff::HookOutcome;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::intercept::{
    Intercept as Section, OnTimeout, WebSocketDirection, WebSocketOpcode, WebSocketRule,
};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::websocket::{encode_frame, parse_frame};
use time::OffsetDateTime;

use crate::lua_stage::{HANG_GUARD, ScriptHost, wait_for_hook};

#[path = "m6_ws_intercept/compressed.rs"]
mod compressed;
#[path = "m6_ws_intercept/later_hooks.rs"]
mod later_hooks;
#[path = "m6_ws_intercept/unseen.rs"]
mod unseen;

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
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
    out
}

fn upgrade() -> Vec<u8> {
    format!(
        "GET http://192.0.2.10/ws HTTP/1.1\r\nhost: 192.0.2.10\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\nsec-websocket-extensions: permessage-deflate\r\n\r\n"
    )
    .into_bytes()
}

fn switching(extension: bool) -> Vec<u8> {
    let extension = if extension {
        "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    } else {
        ""
    };
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n{extension}\r\n"
    )
    .into_bytes()
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if got.windows(4).any(|window| window == b"\r\n\r\n") {
            return Some(got);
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

/// A frame echo that can also send one unsolicited server message. An
/// extension response deliberately ignores teapot's stripped offer: that is
/// the production handshake's compressed/opaque boundary.
async fn origin<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    extension: bool,
    initial: Option<Vec<u8>>,
) {
    let Some(mut head) = read_head(&mut stream).await else {
        return;
    };
    let split = head
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
        .expect("complete head");
    let mut buf = head.split_off(split);
    let accept = compute_accept_key(&key_of(&head));
    let mut response = switching(extension);
    assert_eq!(accept, ACCEPT);
    if let Some(frame) = initial {
        response.extend(frame);
    }
    if stream.write_all(&response).await.is_err() {
        return;
    }
    let mut chunk = [0_u8; 4096];
    loop {
        match parse_frame(&buf) {
            Ok(Some((frame, used))) => {
                buf.drain(..used);
                let reply = match frame.opcode {
                    9 => encode_frame(true, 10, &frame.payload),
                    10 => continue,
                    opcode => encode_frame(frame.fin, opcode, &frame.payload),
                };
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                if frame.opcode == 8 {
                    let _ = stream.shutdown().await;
                    return;
                }
            }
            Ok(None) => match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            },
            Err(_) => return,
        }
    }
}

fn echo_origin(net: &VirtualNet, extension: bool, initial: Option<Vec<u8>>) {
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |_cx, conn| origin(conn.stream, extension, initial.clone())),
    );
}

/// Waits for the test to say the client-to-server message is visibly held,
/// then pushes a server message and continues as an echo peer.
fn pushing_origin(net: &VirtualNet, go: Arc<AtomicBool>) {
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |cx, conn| {
            let go = Arc::clone(&go);
            async move {
                let mut stream = conn.stream;
                let Some(mut head) = read_head(&mut stream).await else {
                    return;
                };
                let split = head
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|at| at + 4)
                    .expect("complete head");
                let mut buf = head.split_off(split);
                assert_eq!(compute_accept_key(&key_of(&head)), ACCEPT);
                if stream.write_all(&switching(false)).await.is_err() {
                    return;
                }
                while !go.load(Ordering::Acquire) {
                    sleep(cx.now(), Duration::from_millis(1)).await;
                }
                if stream
                    .write_all(&encode_frame(true, 1, b"server push"))
                    .await
                    .is_err()
                {
                    return;
                }
                let mut chunk = [0_u8; 4096];
                loop {
                    match parse_frame(&buf) {
                        Ok(Some((frame, used))) => {
                            buf.drain(..used);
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
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        },
                        Err(_) => return,
                    }
                }
            }
        }),
    );
}

fn section(direction: WebSocketDirection, capacity: usize, timeout_secs: u64) -> Section {
    Section {
        on_timeout: OnTimeout::Forward,
        websocket_timeout_secs: timeout_secs,
        websocket_queue_capacity: capacity,
        websocket_rules: vec![WebSocketRule {
            name: "pause".to_owned(),
            filter: Some("host:192.0.2.10".to_owned()),
            direction,
            opcode: WebSocketOpcode::Text,
            payload_contains: Some("pause".to_owned()),
            enabled: true,
        }],
        ..Section::default()
    }
}

fn intercept(section: &Section) -> Intercept {
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse("192.0.2.10").expect("scope entry")),
        Ok(true)
    );
    let intercept = Intercept::load(
        section,
        ScopeSnapshot::new(scope),
        LabClock::default().shared(),
        None,
    );
    assert!(intercept.bind_stop(test_stop()));
    intercept
}

fn test_stop() -> teapot_engine::stop::StopController {
    let clock = LabClock::default().shared();
    let gate = Gate::unbound(GateSettings::default(), clock.clone());
    teapot_engine::stop::StopController::new(gate, clock)
}

fn scope(entries: &[&str]) -> ScopeSnapshot {
    let mut scope = Scope::default();
    for entry in entries {
        assert_eq!(
            scope.add(ScopeEntry::parse(entry).expect("scope entry")),
            Ok(true)
        );
    }
    ScopeSnapshot::new(scope)
}

/// Hold virtual time while the real hook thread works, with the caller's
/// deadline registered before the thread can answer.
struct Frozen(Arc<Lua>);

impl HookService for Frozen {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        let reply = wait_for_hook(&self.0, cx, request);
        Box::pin(std::future::ready(reply))
    }

    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        let (tx, rx) = mpsc::channel();
        self.0.hook().notify(
            request,
            Box::new(move |outcome| {
                let _ = tx.send(outcome);
            }),
        );
        done(
            rx.recv_timeout(HANG_GUARD)
                .expect("the hook thread never answered"),
        );
    }
}

fn lua_events(host: &ScriptHost) -> LuaEvents {
    host.lua
        .events(scope(&["192.0.2.10"]))
        .with_service(Arc::new(Frozen(Arc::clone(&host.lua))))
}

#[derive(Clone)]
struct Opts {
    capture: Option<CaptureHandle>,
    intercept: Intercept,
    gate: Option<Arc<Gate>>,
    lua: LuaEvents,
    /// bn-23vf: the browser sandbox gate the listener holds.
    sandbox: Option<SandboxGate>,
    /// bn-23vf: the pipeline's stages (a Lua stage).
    stages: Option<Stages>,
    /// The most captured of one WebSocket message; `None` is 1 MiB.
    message_cap: Option<u64>,
}

fn run_lab<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> LabRun<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    run_lab_controlled(seed, net, opts, move |cx, net, _shutdown| client(cx, net))
}

fn run_lab_controlled<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> LabRun<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet, Arc<ShutdownController>) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let net = net.clone();
    Lab::new("m6-ws-intercept")
        .workers(2)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = opts
                .gate
                .unwrap_or_else(|| Arc::new(Gate::unbound(GateSettings::default(), clock.clone())));
            let ctx = ConnContext {
                capture: opts.capture,
                sandbox_gate: opts.sandbox,
                streaming: StreamSettings {
                    stages: opts.stages.unwrap_or_default(),
                    ..StreamSettings::default()
                },
                intercept: opts.intercept,
                lua: opts.lua,
                relay: RelayTimeouts {
                    upstream_response: TIMEOUT,
                    upstream_idle: TIMEOUT,
                    capture_give_up: TIMEOUT,
                },
                websocket: WsLimits {
                    message_cap: opts.message_cap.unwrap_or(1024 * 1024),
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
            .with_relay(RelayParts::new(gate, vec![addr(PROXY)]));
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
            let output = client(cx.clone(), net.clone(), Arc::clone(&shutdown)).await;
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

async fn handshake(stream: &mut NetStream, extension: bool) {
    stream.write_all(&upgrade()).await.expect("write upgrade");
    let expected = switching(extension);
    assert_eq!(read_exact(stream, expected.len()).await, expected);
}

async fn exchange(stream: &mut NetStream, frame: &[u8], expected: &[u8]) {
    stream.write_all(frame).await.expect("write frame");
    assert_eq!(read_exact(stream, expected.len()).await, expected);
}

async fn wait_paused(
    cx: &Cx,
    intercept: &Intercept,
) -> teapot_engine::intercept::queue::PausedWebSocket {
    for _ in 0..200 {
        if let Some(paused) = intercept.queue().websocket_list().into_iter().next() {
            return paused;
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("WebSocket message was not paused");
}

async fn wait_paused_count(cx: &Cx, intercept: &Intercept, count: usize) {
    for _ in 0..200 {
        if intercept.queue().websocket_len() == count {
            return;
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("expected {count} paused WebSocket messages");
}

async fn close(stream: &mut NetStream) {
    exchange(stream, &masked(true, 8, &[]), &encode_frame(true, 8, &[])).await;
    let _ = stream.shutdown().await;
}

fn frames_after_head(bytes: &[u8]) -> Vec<(bool, u8, Vec<u8>)> {
    let at = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
        .expect("request head");
    let mut rest = &bytes[at..];
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let (frame, used) = parse_frame(rest)
            .expect("valid client frame")
            .expect("complete client frame");
        frames.push((frame.fin, frame.opcode, frame.payload));
        rest = &rest[used..];
    }
    frames
}

fn pace_origin_writes(net: &VirtualNet) {
    net.fault_dialer(
        addr(ORIGIN),
        FaultPlan::new().write(
            DirPlan::new()
                .split(Split::one_byte())
                .pace(Duration::from_millis(1)),
        ),
    );
}

async fn wait_origin_frame_prefix(cx: &Cx, net: &VirtualNet, minimum: usize) -> (usize, usize) {
    loop {
        let received = net.handle(addr(ORIGIN)).connections()[0]
            .far
            .received
            .clone();
        let Some(head_end) = received
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|at| at + 4)
        else {
            sleep(cx.now(), Duration::from_millis(1)).await;
            continue;
        };
        let crossed = received.len().saturating_sub(head_end);
        if crossed >= minimum {
            return (head_end, crossed);
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
}

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredWs {
    direction: String,
    opcode: String,
    sent: Vec<u8>,
    completeness: String,
    provenance: String,
    received: Option<Vec<u8>>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("m6-ws-intercept").expect("acquire");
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

    fn stop(&mut self) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer shutdown");
        }
    }

    fn websocket(&mut self) -> Vec<StoredWs> {
        self.stop();
        let connection = open_read(&self.dir).expect("reader");
        let mut query = connection
            .prepare(
                "SELECT w.direction, w.opcode, sent.inline, w.payload_completeness, \
                 w.provenance, received.inline \
                 FROM ws_messages AS w JOIN blobs AS sent ON sent.hash = w.payload_hash \
                 LEFT JOIN blobs AS received ON received.hash = w.received_hash \
                 ORDER BY w.seq",
            )
            .expect("query");
        query
            .query_map((), |row| {
                Ok(StoredWs {
                    direction: row.get(0)?,
                    opcode: row.get(1)?,
                    sent: row.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default(),
                    completeness: row.get(3)?,
                    provenance: row.get(4)?,
                    received: row.get(5)?,
                })
            })
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("WebSocket rows")
    }

    /// bn-23vf: every flow's state and error, in order.
    fn flows(&mut self) -> Vec<(String, Option<String>)> {
        self.stop();
        let connection = open_read(&self.dir).expect("reader");
        let mut query = connection
            .prepare("SELECT state, error FROM flows ORDER BY id")
            .expect("query");
        query
            .query_map((), |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("flows")
    }

    fn tags(&mut self) -> Vec<String> {
        self.stop();
        let connection = open_read(&self.dir).expect("reader");
        let mut query = connection
            .prepare("SELECT tag FROM flow_tags ORDER BY tag")
            .expect("query");
        query
            .query_map((), |row| row.get(0))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("tags")
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered wire scenario proves fragment, control, decisions and evidence together"
)]
fn fragmented_edit_releases_control_first_and_store_keeps_both_payloads() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 8, 10));
    let opts = Opts {
        sandbox: None,
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept.clone(),
        gate: None,
        lua: LuaEvents::off(),
    };
    run(201, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;

        let wire = [
            masked(false, 1, b"pause "),
            masked(true, 9, b"still-live"),
            masked(true, 0, b"me"),
        ]
        .concat();
        stream.write_all(&wire).await.expect("fragmented write");
        let paused = wait_paused(&cx, &intercept).await;
        assert_eq!(paused.direction, WsDirection::ClientToServer);
        assert_eq!(paused.opcode, WsOpcode::Text);
        assert_eq!(paused.payload_len, 8);
        let summary = serde_json::to_string(&paused).expect("summary JSON");
        assert!(!summary.contains("pause me"), "redacted summary: {summary}");
        assert_eq!(
            intercept
                .queue()
                .websocket_get(paused.id)
                .expect("explicit show")
                .snapshot
                .payload,
            b"pause me"
        );

        assert_eq!(
            read_exact(&mut stream, encode_frame(true, 10, b"still-live").len()).await,
            encode_frame(true, 10, b"still-live")
        );
        assert!(matches!(
            intercept.websocket_edit(paused.id, vec![0xff]),
            Err(WebSocketEditError::InvalidUtf8)
        ));
        assert_eq!(intercept.queue().websocket_len(), 1);
        intercept
            .websocket_edit(paused.id, b"edited".to_vec())
            .expect("edit");
        assert_eq!(
            read_exact(&mut stream, encode_frame(true, 1, b"edited").len()).await,
            encode_frame(true, 1, b"edited")
        );

        let forward_wire = [
            masked(false, 1, b"pause "),
            masked(true, 9, b"forward-control"),
            masked(true, 0, b"forward"),
        ]
        .concat();
        stream
            .write_all(&forward_wire)
            .await
            .expect("fragmented forward candidate");
        let paused = wait_paused(&cx, &intercept).await;
        assert_eq!(
            read_exact(
                &mut stream,
                encode_frame(true, 10, b"forward-control").len()
            )
            .await,
            encode_frame(true, 10, b"forward-control")
        );
        intercept
            .websocket_forward(paused.id)
            .expect("forward unchanged");
        assert_eq!(
            read_exact(&mut stream, encode_frame(true, 1, b"pause forward").len()).await,
            encode_frame(true, 1, b"pause forward")
        );

        stream
            .write_all(&masked(true, 1, b"pause drop"))
            .await
            .expect("drop candidate");
        let paused = wait_paused(&cx, &intercept).await;
        intercept.websocket_drop(paused.id).expect("drop");
        exchange(
            &mut stream,
            &masked(true, 1, b"after"),
            &encode_frame(true, 1, b"after"),
        )
        .await;

        let invalid = [0xff, b'p', b'a', b'u', b's', b'e'];
        exchange(
            &mut stream,
            &masked(true, 1, &invalid),
            &encode_frame(true, 1, &invalid),
        )
        .await;
        exchange(
            &mut stream,
            &masked(true, 2, b"pause binary"),
            &encode_frame(true, 2, b"pause binary"),
        )
        .await;

        intercept
            .replace(&Section {
                websocket_queue_capacity: 8,
                websocket_timeout_secs: 10,
                websocket_rules: vec![WebSocketRule {
                    name: "binary".to_owned(),
                    filter: Some("host:192.0.2.10".to_owned()),
                    direction: WebSocketDirection::ClientToServer,
                    opcode: WebSocketOpcode::Binary,
                    payload_contains: None,
                    enabled: true,
                }],
                ..Section::default()
            })
            .expect("replace with binary rule");
        let received_binary = [0xff, 0x00, 0x80];
        stream
            .write_all(&masked(true, 2, &received_binary))
            .await
            .expect("binary candidate");
        let paused = wait_paused(&cx, &intercept).await;
        let sent_binary = [0x00, 0xff, 0x01];
        intercept
            .websocket_edit(paused.id, sent_binary.to_vec())
            .expect("binary edit accepts arbitrary bytes");
        assert_eq!(
            read_exact(&mut stream, encode_frame(true, 2, &sent_binary).len()).await,
            encode_frame(true, 2, &sent_binary)
        );
        assert_eq!(intercept.queue().websocket_len(), 0);
        close(&mut stream).await;
    });

    let origin = net.handle(addr(ORIGIN));
    let frames = frames_after_head(&origin.connections()[0].far.received);
    assert_eq!(frames[0], (true, 9, b"still-live".to_vec()));
    assert_eq!(frames[1], (true, 1, b"edited".to_vec()));
    assert!(
        !frames
            .iter()
            .any(|(_, _, payload)| payload == b"pause drop")
    );
    assert!(
        frames
            .iter()
            .any(|(_, opcode, payload)| *opcode == 2 && payload == b"pause binary")
    );
    assert!(frames.contains(&(true, 1, b"pause forward".to_vec())));
    assert!(frames.contains(&(true, 2, vec![0x00, 0xff, 0x01])));

    let rows = store.websocket();
    assert!(
        rows.contains(&StoredWs {
            direction: "client_to_server".to_owned(),
            opcode: "text".to_owned(),
            sent: b"edited".to_vec(),
            completeness: "complete".to_owned(),
            provenance: "edited".to_owned(),
            received: Some(b"pause me".to_vec()),
        }),
        "{rows:#?}"
    );
    assert!(
        rows.contains(&StoredWs {
            direction: "client_to_server".to_owned(),
            opcode: "text".to_owned(),
            sent: b"after".to_vec(),
            completeness: "complete".to_owned(),
            provenance: "relayed".to_owned(),
            received: None,
        }),
        "{rows:#?}"
    );
    assert!(
        rows.contains(&StoredWs {
            direction: "client_to_server".to_owned(),
            opcode: "text".to_owned(),
            sent: b"pause forward".to_vec(),
            completeness: "complete".to_owned(),
            provenance: "relayed".to_owned(),
            received: None,
        }),
        "{rows:#?}"
    );
    assert!(
        rows.contains(&StoredWs {
            direction: "client_to_server".to_owned(),
            opcode: "text".to_owned(),
            sent: b"pause drop".to_vec(),
            completeness: "complete".to_owned(),
            provenance: "dropped".to_owned(),
            received: None,
        }),
        "{rows:#?}"
    );
    assert!(
        rows.contains(&StoredWs {
            direction: "client_to_server".to_owned(),
            opcode: "binary".to_owned(),
            sent: vec![0x00, 0xff, 0x01],
            completeness: "complete".to_owned(),
            provenance: "edited".to_owned(),
            received: Some(vec![0xff, 0x00, 0x80]),
        }),
        "{rows:#?}"
    );
}

#[test]
fn server_to_client_edit_uses_the_right_direction_and_is_never_masked() {
    let net = VirtualNet::new();
    echo_origin(&net, false, Some(encode_frame(true, 1, b"server pause")));
    let intercept = intercept(&section(WebSocketDirection::ServerToClient, 4, 10));
    let opts = Opts {
        sandbox: None,
        stages: None,
        message_cap: None,
        capture: None,
        intercept: intercept.clone(),
        gate: None,
        lua: LuaEvents::off(),
    };
    run(202, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        let paused = wait_paused(&cx, &intercept).await;
        assert_eq!(paused.direction, WsDirection::ServerToClient);
        intercept
            .websocket_edit(paused.id, b"server edited".to_vec())
            .expect("server edit");
        let expected = encode_frame(true, 1, b"server edited");
        let got = read_exact(&mut stream, expected.len()).await;
        assert_eq!(got, expected);
        assert_eq!(got[1] & 0x80, 0, "server frames are never masked");
        close(&mut stream).await;
    });
}

#[test]
fn saturation_fails_open_without_blocking_the_existing_pause() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 1, 10));
    let opts = Opts {
        sandbox: None,
        stages: None,
        message_cap: None,
        capture: None,
        intercept: intercept.clone(),
        gate: None,
        lua: LuaEvents::off(),
    };
    run(203, &net, opts, move |cx, net| async move {
        let mut first = client(&net);
        handshake(&mut first, false).await;
        first
            .write_all(&masked(true, 1, b"pause one"))
            .await
            .expect("first");
        let held = wait_paused(&cx, &intercept).await;

        let mut second = client(&net);
        handshake(&mut second, false).await;
        exchange(
            &mut second,
            &masked(true, 1, b"pause two"),
            &encode_frame(true, 1, b"pause two"),
        )
        .await;
        assert_eq!(intercept.queue().websocket_len(), 1);

        intercept
            .websocket_edit(held.id, b"one".to_vec())
            .expect("release first");
        assert_eq!(
            read_exact(&mut first, encode_frame(true, 1, b"one").len()).await,
            encode_frame(true, 1, b"one")
        );
        close(&mut first).await;
        close(&mut second).await;
    });
}

#[test]
fn one_read_keeps_later_messages_and_controls_behind_the_first_pause() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 8, 10));
    run(
        212,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            let miss = [
                masked(false, 1, b"no "),
                masked(true, 9, b"middle"),
                masked(true, 0, b"match"),
            ]
            .concat();
            let first_wire = masked(true, 1, b"pause one");
            let second_wire = masked(true, 1, b"pause two");
            let ping_wire = masked(true, 9, b"after-two");
            let retained_wire = first_wire.len() + second_wire.len() + ping_wire.len();
            stream
                .write_all(&[miss.clone(), first_wire, second_wire, ping_wire].concat())
                .await
                .expect("one coalesced write");

            let miss_echo = [
                encode_frame(false, 1, b"no "),
                encode_frame(true, 10, b"middle"),
                encode_frame(true, 0, b"match"),
            ]
            .concat();
            assert_eq!(read_exact(&mut stream, miss_echo.len()).await, miss_echo);
            let first = wait_paused(&cx, &intercept).await;
            assert_eq!(
                first.retained_bytes,
                (retained_wire + 4 * b"pause one".len()) as u64
            );
            let held = intercept
                .queue()
                .websocket_get(first.id)
                .expect("first held");
            assert_eq!(held.snapshot.payload, b"pause one");
            sleep(cx.now(), Duration::from_millis(10)).await;
            let peer = net.handle(addr(ORIGIN)).connections();
            let wire = &peer[0].far.received;
            let head_end = wire
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .expect("request head")
                + 4;
            assert_eq!(
                &wire[head_end..],
                miss,
                "the miss must keep its exact fragments, mask and interleaved control"
            );

            intercept
                .websocket_forward(first.id)
                .expect("forward first");
            let first_echo = encode_frame(true, 1, b"pause one");
            assert_eq!(read_exact(&mut stream, first_echo.len()).await, first_echo);

            let second = wait_paused(&cx, &intercept).await;
            let held = intercept
                .queue()
                .websocket_get(second.id)
                .expect("second held");
            assert_eq!(held.snapshot.payload, b"pause two");
            sleep(cx.now(), Duration::from_millis(10)).await;
            assert_eq!(
                frames_after_head(&net.handle(addr(ORIGIN)).connections()[0].far.received)[3..],
                [(true, 1, b"pause one".to_vec())],
                "the later ping must remain after the second data decision"
            );

            intercept
                .websocket_edit(second.id, b"two edited".to_vec())
                .expect("edit second");
            let second_echo = encode_frame(true, 1, b"two edited");
            assert_eq!(
                read_exact(&mut stream, second_echo.len()).await,
                second_echo
            );
            let pong = encode_frame(true, 10, b"after-two");
            assert_eq!(read_exact(&mut stream, pong.len()).await, pong);
            assert_eq!(intercept.queue().websocket_len(), 0);
            close(&mut stream).await;
        },
    );

    let frames = frames_after_head(&net.handle(addr(ORIGIN)).connections()[0].far.received);
    assert_eq!(frames[3], (true, 1, b"pause one".to_vec()));
    assert_eq!(frames[4], (true, 1, b"two edited".to_vec()));
    assert_eq!(frames[5], (true, 9, b"after-two".to_vec()));
}

#[test]
fn enabling_rules_after_upgrade_registers_the_existing_connection_safely() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let intercept = intercept(&Section::default());
    run(
        213,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            exchange(
                &mut stream,
                &masked(true, 1, b"before activation"),
                &encode_frame(true, 1, b"before activation"),
            )
            .await;

            intercept
                .replace(&section(WebSocketDirection::ClientToServer, 4, 10))
                .expect("activate rules");
            stream
                .write_all(&masked(true, 1, b"pause existing"))
                .await
                .expect("post-activation candidate");
            let paused = wait_paused(&cx, &intercept).await;
            intercept
                .websocket_edit(paused.id, b"activated".to_vec())
                .expect("edit after activation");
            let edited = encode_frame(true, 1, b"activated");
            assert_eq!(read_exact(&mut stream, edited.len()).await, edited);
            close(&mut stream).await;
        },
    );
}

#[test]
fn aggregate_byte_saturation_fails_open_and_releases_accounting() {
    const PAYLOAD_LEN: usize = 64 * 1024;
    // A 64 KiB masked frame is 14 wire-header bytes. The conservative charge is
    // the exact wire bytes plus four payload buffers.
    const CHARGE: usize = PAYLOAD_LEN * 5 + 14;

    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let mut limited = section(WebSocketDirection::ClientToServer, 8, 10);
    limited.websocket_message_retained_bytes = CHARGE;
    limited.websocket_connection_retained_bytes = CHARGE;
    limited.websocket_queue_retained_bytes = CHARGE;
    let intercept = intercept(&limited);
    run(
        214,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: Some(store.handle()),
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut payload = vec![b'x'; PAYLOAD_LEN];
            payload[..6].copy_from_slice(b"pause ");
            let mut first = client(&net);
            handshake(&mut first, false).await;
            first
                .write_all(&masked(true, 1, &payload))
                .await
                .expect("fill byte budget");
            let held = wait_paused(&cx, &intercept).await;
            assert_eq!(held.retained_bytes, CHARGE as u64);
            assert_eq!(intercept.queue().websocket_retained_bytes(), CHARGE);

            let mut second = client(&net);
            handshake(&mut second, false).await;
            exchange(
                &mut second,
                &masked(true, 1, b"pause overflow"),
                &encode_frame(true, 1, b"pause overflow"),
            )
            .await;
            assert_eq!(intercept.queue().websocket_len(), 1);
            assert_eq!(intercept.queue().websocket_retained_bytes(), CHARGE);

            intercept
                .websocket_forward(held.id)
                .expect("release reservation");
            let echoed = encode_frame(true, 1, &payload);
            assert_eq!(read_exact(&mut first, echoed.len()).await, echoed);
            assert_eq!(intercept.queue().websocket_retained_bytes(), 0);
            close(&mut first).await;
            close(&mut second).await;
        },
    );
    assert!(store.tags().contains(&BYTE_BUDGET_TAG.to_owned()));
}

#[test]
fn a_client_pause_does_not_block_a_server_push() {
    let net = VirtualNet::new();
    let push = Arc::new(AtomicBool::new(false));
    pushing_origin(&net, Arc::clone(&push));
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 4, 10));
    run(
        208,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause client"))
                .await
                .expect("pause candidate");
            let paused = wait_paused(&cx, &intercept).await;
            push.store(true, Ordering::Release);
            let server = encode_frame(true, 1, b"server push");
            assert_eq!(read_exact(&mut stream, server.len()).await, server);
            assert_eq!(intercept.queue().websocket_len(), 1);
            intercept
                .websocket_edit(paused.id, b"client edited".to_vec())
                .expect("release client direction");
            let echoed = encode_frame(true, 1, b"client edited");
            assert_eq!(read_exact(&mut stream, echoed.len()).await, echoed);
            close(&mut stream).await;
        },
    );
}

#[test]
fn stop_after_edit_admission_prevents_the_queued_replacement() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let stop = test_stop();
    let section = section(WebSocketDirection::ClientToServer, 4, 10);
    let intercept = Intercept::load(
        &section,
        scope(&["192.0.2.10"]),
        LabClock::default().shared(),
        None,
    );
    assert!(intercept.bind_stop(stop.clone()));
    run(
        210,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: Some(store.handle()),
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause original"))
                .await
                .expect("pause");
            let held = wait_paused(&cx, &intercept).await;
            intercept
                .websocket_edit(held.id, b"replacement must not arrive".to_vec())
                .expect("edit admitted");
            stop.stop(
                teapot_engine::stop::StopReason::Operator,
                "race after admission",
            );
            sleep(cx.now(), Duration::from_millis(10)).await;
            let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
            let end = received
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("upgrade head")
                + 4;
            assert_eq!(
                &received[end..],
                b"",
                "no replacement frame bytes may reach the origin"
            );
            let _ = stream.shutdown().await;
        },
    );
    let rows = store.websocket();
    let edited = rows
        .iter()
        .find(|row| row.provenance == "edited")
        .expect("the stopped edit has truthful interrupted evidence");
    assert_eq!(edited.sent, b"", "zero peer bytes means zero sent payload");
    assert_eq!(edited.completeness, "interrupted");
    assert_eq!(edited.received.as_deref(), Some(&b"pause original"[..]));
}

#[test]
fn partial_operator_edit_write_failure_records_only_the_interrupted_sent_prefix() {
    let net = VirtualNet::new();
    pace_origin_writes(&net);
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let section = section(WebSocketDirection::ClientToServer, 4, 10);
    let intercept = intercept(&section);
    let replacement = b"replacement payload must remain incomplete".to_vec();
    let expected = replacement.clone();
    let expected_in_run = expected.clone();
    run(
        211,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: Some(store.handle()),
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause partial"))
                .await
                .expect("pause");
            let held = wait_paused(&cx, &intercept).await;
            intercept
                .websocket_edit(held.id, replacement)
                .expect("edit admitted");

            let (head_end, crossed) = wait_origin_frame_prefix(&cx, &net, 16).await;
            assert!(crossed < encode_frame(true, 1, &expected_in_run).len());
            let connection = net.handle(addr(ORIGIN)).connections()[0].clone();
            net.fault_handle(connection.id, End::Near)
                .expect("engine dial fault handle")
                .ordered_reset_now(io::ErrorKind::BrokenPipe);
            sleep(cx.now(), Duration::from_millis(20)).await;
            let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
            assert!(
                received.len() - head_end < encode_frame(true, 1, &expected_in_run).len(),
                "the write failure must cut the replacement frame"
            );
            let _ = stream.shutdown().await;
        },
    );

    let rows = store.websocket();
    let edited = rows
        .iter()
        .find(|row| row.provenance == "edited")
        .expect("the partial edit has interrupted evidence");
    assert_eq!(edited.completeness, "interrupted");
    assert!(!edited.sent.is_empty(), "some payload bytes crossed");
    assert!(edited.sent.len() < expected.len(), "not the complete edit");
    assert!(expected.starts_with(&edited.sent), "exact sent prefix");
    assert_eq!(edited.received.as_deref(), Some(&b"pause partial"[..]));
}

#[test]
fn listener_cancellation_settles_a_partial_edit_as_interrupted() {
    let net = VirtualNet::new();
    pace_origin_writes(&net);
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 4, 10));
    let replacement = (0_u8..26)
        .cycle()
        .take(4096)
        .map(|n| b'a' + n)
        .collect::<Vec<_>>();
    let expected = replacement.clone();
    let expected_in_run = expected.clone();
    run_lab_controlled(
        212,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: Some(store.handle()),
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net, shutdown| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause cancellation"))
                .await
                .expect("pause");
            let held = wait_paused(&cx, &intercept).await;
            intercept
                .websocket_edit(held.id, replacement)
                .expect("edit admitted");
            let (head_end, crossed) = wait_origin_frame_prefix(&cx, &net, 16).await;
            assert!(crossed < encode_frame(true, 1, &expected_in_run).len());

            shutdown.shutdown();
            sleep(cx.now(), Duration::from_millis(1_500)).await;
            let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
            assert!(
                received.len() - head_end < encode_frame(true, 1, &expected_in_run).len(),
                "listener cancellation must cut the replacement frame"
            );
            let _ = stream.shutdown().await;
        },
    );

    let rows = store.websocket();
    let edited = rows
        .iter()
        .find(|row| row.provenance == "edited")
        .expect("cancelled edit has interrupted evidence");
    assert_eq!(edited.completeness, "interrupted");
    assert!(!edited.sent.is_empty(), "a payload prefix crossed");
    assert!(edited.sent.len() < expected.len(), "not the complete edit");
    assert!(expected.starts_with(&edited.sent), "exact sent prefix");
    assert_eq!(edited.received.as_deref(), Some(&b"pause cancellation"[..]));
}

#[test]
fn lease_revocation_settles_a_partial_edit_as_interrupted() {
    let dir = tempfile::tempdir().expect("pass dir");
    let path = dir.path().join("engagement.pass.toml");
    let pass = "format = 1\nid = \"ws-edit-revoke\"\nname = \"ws edit revoke\"\n\n[approval]\nowner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\nvalid_from = \"2029-12-31T00:00:00Z\"\nvalid_until = \"2030-01-01T01:00:00Z\"\nrevoked = false\n\n[[destination]]\nlabel = \"origin\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = [80]\n".to_owned();
    std::fs::write(&path, &pass).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let gate = Arc::new(Gate::bound(
        hallpass::load(&path).expect("load pass"),
        GateSettings::default(),
        LabClock::default().shared(),
    ));

    let net = VirtualNet::new();
    pace_origin_writes(&net);
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 4, 10));
    let replacement = (0_u8..26)
        .cycle()
        .take(4096)
        .map(|n| b'A' + n)
        .collect::<Vec<_>>();
    let expected = replacement.clone();
    let expected_in_run = expected.clone();
    let gate_for_client = Arc::clone(&gate);
    run(
        213,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: Some(store.handle()),
            intercept: intercept.clone(),
            gate: Some(gate),
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause revocation"))
                .await
                .expect("pause");
            let held = wait_paused(&cx, &intercept).await;
            intercept
                .websocket_edit(held.id, replacement)
                .expect("edit admitted");
            let (head_end, crossed) = wait_origin_frame_prefix(&cx, &net, 16).await;
            assert!(crossed < encode_frame(true, 1, &expected_in_run).len());

            std::fs::write(&path, pass.replace("revoked = false", "revoked = true"))
                .expect("revoke pass");
            assert!(matches!(
                gate_for_client.recheck(),
                teapot_engine::gate::watch::Recheck::Stopped(_)
            ));
            sleep(cx.now(), Duration::from_millis(20)).await;
            let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
            assert!(
                received.len() - head_end < encode_frame(true, 1, &expected_in_run).len(),
                "revocation must cut the replacement frame"
            );
            let _ = stream.shutdown().await;
        },
    );

    let rows = store.websocket();
    let edited = rows
        .iter()
        .find(|row| row.provenance == "edited")
        .expect("revoked edit has interrupted evidence");
    assert_eq!(edited.completeness, "interrupted");
    assert!(!edited.sent.is_empty(), "a payload prefix crossed");
    assert!(edited.sent.len() < expected.len(), "not the complete edit");
    assert!(expected.starts_with(&edited.sent), "exact sent prefix");
    assert_eq!(edited.received.as_deref(), Some(&b"pause revocation"[..]));
}

#[test]
fn latched_stop_refuses_edit_and_keeps_the_message_held() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let clock = LabClock::default().shared();
    let gate = Gate::failed(
        "missing-pass".into(),
        teapot_engine::gate::Refusal::new(
            teapot_engine::gate::RefusalCode::PassUnreadable,
            "pass unreadable",
        ),
        GateSettings::default(),
        clock.clone(),
    );
    let stop = teapot_engine::stop::StopController::new(gate, clock);
    let section = section(WebSocketDirection::ClientToServer, 4, 10);
    let scope = scope(&["192.0.2.10"]);
    let intercept = Intercept::load(&section, scope, LabClock::default().shared(), None);
    assert!(intercept.bind_stop(stop));
    run(
        211,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause original"))
                .await
                .expect("pause");
            let held = wait_paused(&cx, &intercept).await;
            assert!(matches!(
                intercept.websocket_edit(held.id, b"replacement".to_vec()),
                Err(WebSocketEditError::Stopped(_))
            ));
            assert_eq!(intercept.queue().websocket_len(), 1);
            let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
            let end = received
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("upgrade head")
                + 4;
            assert_eq!(&received[end..], b"");
            intercept
                .websocket_forward(held.id)
                .expect("explicit unchanged forward");
            assert_eq!(
                read_exact(&mut stream, encode_frame(true, 1, b"pause original").len()).await,
                encode_frame(true, 1, b"pause original")
            );
            close(&mut stream).await;
        },
    );
}

#[test]
fn scope_refusal_keeps_the_original_held_until_explicit_forward() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let section = section(WebSocketDirection::ClientToServer, 4, 10);
    let intercept = Intercept::load(
        &section,
        ScopeSnapshot::new(Scope::default()),
        LabClock::default().shared(),
        None,
    );
    run(
        209,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause original"))
                .await
                .expect("pause candidate");
            let paused = wait_paused(&cx, &intercept).await;
            assert!(matches!(
                intercept.websocket_edit(paused.id, b"edited".to_vec()),
                Err(WebSocketEditError::Refused(_))
            ));
            assert_eq!(intercept.queue().websocket_len(), 1);
            sleep(cx.now(), Duration::from_millis(10)).await;
            let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
            assert!(
                frames_after_head(received).is_empty(),
                "nothing sent on refusal"
            );
            intercept
                .websocket_forward(paused.id)
                .expect("operator explicitly forwards original");
            let original = encode_frame(true, 1, b"pause original");
            assert_eq!(read_exact(&mut stream, original.len()).await, original);
            close(&mut stream).await;
        },
    );
}

#[test]
fn shutdown_release_forwards_held_and_future_messages_unchanged() {
    let net = VirtualNet::new();
    echo_origin(
        &net,
        false,
        Some(encode_frame(true, 1, b"server pause at stop")),
    );
    let intercept = intercept(&section(WebSocketDirection::Both, 4, 10));
    run(
        210,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"client pause at stop"))
                .await
                .expect("pause candidate");
            wait_paused_count(&cx, &intercept, 2).await;
            assert_eq!(intercept.queue().release_for_stop(), 2);
            let server = encode_frame(true, 1, b"server pause at stop");
            let client = encode_frame(true, 1, b"client pause at stop");
            assert_eq!(
                read_exact(&mut stream, server.len() + client.len()).await,
                [server, client].concat()
            );
            exchange(
                &mut stream,
                &masked(true, 1, b"pause after stop"),
                &encode_frame(true, 1, b"pause after stop"),
            )
            .await;
            assert_eq!(intercept.queue().websocket_len(), 0);
            close(&mut stream).await;
        },
    );
}

const LUA_FIRST: &str = r"local t = require('teapot')
t.on('websocket_message', function(flow)
  if flow.message.direction == 'client_to_server' and flow.message.text == 'raw' then
    flow.message.text = 'pause from lua'
  end
end)
";

#[test]
fn lua_edits_before_the_operator_rule_matches() {
    let host = ScriptHost::load(&[("first", LUA_FIRST)]);
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 4, 10));
    run(
        211,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: None,
            lua: lua_events(&host),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"raw"))
                .await
                .expect("raw message");
            let paused = wait_paused(&cx, &intercept).await;
            assert_eq!(
                intercept
                    .queue()
                    .websocket_get(paused.id)
                    .expect("post-hook snapshot")
                    .snapshot
                    .payload,
                b"pause from lua"
            );
            intercept
                .websocket_forward(paused.id)
                .expect("forward post-hook message");
            let hooked = encode_frame(true, 1, b"pause from lua");
            assert_eq!(read_exact(&mut stream, hooked.len()).await, hooked);
            close(&mut stream).await;
        },
    );
    assert_eq!(host.lua.event_stats().ws_edited, 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one lifecycle matrix shares the production harness and bound-pass fixture"
)]
fn timeout_compression_disconnect_and_revocation_leave_no_orphaned_holds() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut timeout_store = Store::start();
    let timed = intercept(&section(WebSocketDirection::ClientToServer, 2, 1));
    run(
        204,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: Some(timeout_store.handle()),
            intercept: timed.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        |_cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            exchange(
                &mut stream,
                &masked(true, 1, b"pause timeout"),
                &encode_frame(true, 1, b"pause timeout"),
            )
            .await;
            close(&mut stream).await;
        },
    );
    assert_eq!(timed.queue().websocket_len(), 0);
    assert!(timeout_store.tags().contains(&TIMED_OUT_TAG.to_owned()));

    let net = VirtualNet::new();
    echo_origin(
        &net,
        true,
        Some(encode_frame(true, 1, b"server pause compressed")),
    );
    let compressed = intercept(&section(WebSocketDirection::Both, 2, 10));
    run(
        205,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: compressed.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        |_cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, true).await;
            let initial = encode_frame(true, 1, b"server pause compressed");
            assert_eq!(read_exact(&mut stream, initial.len()).await, initial);
            exchange(
                &mut stream,
                &masked(true, 1, b"pause compressed"),
                &encode_frame(true, 1, b"pause compressed"),
            )
            .await;
            close(&mut stream).await;
        },
    );
    assert_eq!(compressed.queue().websocket_len(), 0);

    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let disconnected = intercept(&section(WebSocketDirection::ClientToServer, 2, 10));
    let disconnected_for_client = disconnected.clone();
    run(
        206,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: disconnected.clone(),
            gate: None,
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause disconnect"))
                .await
                .expect("write");
            let _ = wait_paused(&cx, &disconnected_for_client).await;
            drop(stream);
        },
    );
    assert_eq!(disconnected.queue().websocket_len(), 0);

    let dir = tempfile::tempdir().expect("pass dir");
    let path = dir.path().join("engagement.pass.toml");
    let pass = "format = 1\nid = \"ws-lab\"\nname = \"ws lab\"\n\n[approval]\nowner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\nvalid_from = \"2029-12-31T00:00:00Z\"\nvalid_until = \"2030-01-01T01:00:00Z\"\nrevoked = false\n\n[[destination]]\nlabel = \"origin\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = [80]\n".to_owned();
    std::fs::write(&path, &pass).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let gate = Arc::new(Gate::bound(
        hallpass::load(&path).expect("load pass"),
        GateSettings::default(),
        LabClock::default().shared(),
    ));
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let revoked = intercept(&section(WebSocketDirection::ClientToServer, 2, 10));
    let gate_for_client = Arc::clone(&gate);
    let revoked_for_client = revoked.clone();
    run(
        207,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: revoked.clone(),
            gate: Some(gate),
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause revoke"))
                .await
                .expect("write");
            let _ = wait_paused(&cx, &revoked_for_client).await;
            std::fs::write(&path, pass.replace("revoked = false", "revoked = true"))
                .expect("revoke pass");
            assert!(matches!(
                gate_for_client.recheck(),
                teapot_engine::gate::watch::Recheck::Stopped(_)
            ));
            assert_eq!(read_exact(&mut stream, 1).await, Vec::<u8>::new());
        },
    );
    assert_eq!(revoked.queue().websocket_len(), 0);
    assert_eq!(QUEUE_FULL_TAG, "intercept-ws-skipped:queue-full");
}

#[derive(Clone, Copy, Debug)]
enum EditWithdrawal {
    Scope,
    Pass,
}

const WITHDRAWAL_BASE_PASS: &str = r#"format = 1
id = "ws-edit-withdrawal"
name = "WebSocket edit withdrawal"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "other-peer"
address = "192.0.2.20"
protocol = "tcp"
ports = 80
"#;

const WITHDRAWAL_ORIGIN_GRANT: &str = r#"
[[destination]]
label = "origin"
address = "192.0.2.10"
protocol = "tcp"
ports = 80
"#;

fn edit_withdrawal_before_first_write(withdrawal: EditWithdrawal) {
    let dir = tempfile::tempdir().expect("pass directory");
    let path = dir.path().join("engagement.pass.toml");
    std::fs::write(
        &path,
        format!("{WITHDRAWAL_BASE_PASS}{WITHDRAWAL_ORIGIN_GRANT}"),
    )
    .expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let clock = LabClock::default().shared();
    let gate = Arc::new(Gate::bound(
        hallpass::load(&path).expect("load pass"),
        GateSettings::default(),
        clock.clone(),
    ));
    let scope = scope(&["192.0.2.10"]);
    let intercept = Intercept::load(
        &section(WebSocketDirection::ClientToServer, 4, 10),
        scope.clone(),
        clock.clone(),
        None,
    );
    assert!(
        intercept.bind_stop(teapot_engine::stop::StopController::new(
            (*gate).clone(),
            clock
        ))
    );

    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let live_gate = Arc::clone(&gate);
    run(
        216,
        &net,
        Opts {
            sandbox: None,
            stages: None,
            message_cap: None,
            capture: None,
            intercept: intercept.clone(),
            gate: Some(gate),
            lua: LuaEvents::off(),
        },
        move |cx, net| async move {
            let mut stream = client(&net);
            handshake(&mut stream, false).await;
            stream
                .write_all(&masked(true, 1, b"pause original"))
                .await
                .expect("pause message");
            let hold = wait_paused(&cx, &intercept).await;
            intercept
                .websocket_edit(hold.id, b"edited".to_vec())
                .expect("edit admitted while policy permits it");
            assert_eq!(intercept.queue().websocket_len(), 0);
            let peer = net.handle(addr(ORIGIN));
            let received = &peer.connections()[0].far.received;
            assert!(received.ends_with(b"\r\n\r\n"));
            let handshake_bytes = received.len();

            // The virtual scheduler cannot run the woken relay until this
            // task yields. Withdraw authorization before its first write.
            match withdrawal {
                EditWithdrawal::Scope => {
                    scope.replace(Scope::default());
                }
                EditWithdrawal::Pass => {
                    std::fs::write(&path, WITHDRAWAL_BASE_PASS).expect("withdraw origin grant");
                    assert!(matches!(
                        live_gate.recheck(),
                        teapot_engine::gate::watch::Recheck::Applied { .. }
                    ));
                    assert!(live_gate.latched_stop().is_none());
                }
            }
            assert_eq!(read_exact(&mut stream, 1).await, Vec::<u8>::new());
            assert_eq!(
                peer.connections()[0].far.received.len(),
                handshake_bytes,
                "{withdrawal:?}: the upstream peer must receive zero edited frame bytes"
            );
        },
    );
}

#[test]
fn scope_removed_after_edit_admission_prevents_first_wire_byte() {
    edit_withdrawal_before_first_write(EditWithdrawal::Scope);
}

#[test]
fn pass_narrowed_after_edit_admission_prevents_first_wire_byte() {
    edit_withdrawal_before_first_write(EditWithdrawal::Pass);
}

// ---- bn-23vf: waits no I/O ends, cut by the browser's sandbox gate -------------------

/// A hook call that never answers (a script still running, up to
/// `lua.hook-deadline-ms`); `called` once it is waited on.
struct Hangs(Arc<AtomicBool>);

impl HookService for Hangs {
    fn call<'a>(&'a self, _cx: &'a Cx, _request: HookRequest) -> HookFuture<'a> {
        self.0.store(true, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

/// `script`'s hooks, each call hanging ([`Hangs`]).
fn hanging(script: &str, called: &Arc<AtomicBool>) -> (ScriptHost, LuaEvents) {
    let host = ScriptHost::load(&[("hangs", script)]);
    let events = host
        .lua
        .events(scope(&["192.0.2.10"]))
        .with_service(Arc::new(Hangs(Arc::clone(called))));
    (host, events)
}

async fn until(cx: &Cx, what: &str, done: impl Fn() -> bool) {
    for _ in 0..20_000 {
        if done() {
            return;
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("never: {what}");
}

/// Closes `gate`, then reads the client to its end: how long that took.
async fn close_and_read_to_end(cx: &Cx, gate: &SandboxGate, stream: &mut NetStream) -> Duration {
    let t0 = cx.now().as_nanos();
    gate.close();
    let _ = stream.read_to_end(&mut Vec::new()).await;
    Duration::from_nanos(cx.now().as_nanos() - t0)
}

/// The flow ended as the gate's cut: tagged `browser-sandbox-unverified`,
/// not left `live`.
fn assert_gate_s_cut(store: &mut Store) -> (String, Option<String>) {
    let tags = store.tags();
    assert!(
        tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{tags:?}"
    );
    let flows = store.flows();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_ne!(flows[0].0, "live", "{flows:?}");
    flows[0].clone()
}

/// bn-23vf (review cr-1btk0z): the gate closes while a WebSocket message
/// waits on its Lua hook (up to `lua.hook-deadline-ms`), with no other I/O
/// going on. The relay ends at once as the gate's cut, tagged, not dropped
/// at the end of the drain.
#[test]
fn a_close_during_a_websocket_hook_ends_the_relay_as_the_gate_s_cut() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let called = Arc::new(AtomicBool::new(false));
    let (_host, lua) = hanging(
        "local t = require('teapot')\nt.on('websocket_message', function(flow) end)\n",
        &called,
    );
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept(&Section::default()),
        gate: None,
        lua,
    };
    let took = run(213, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        stream
            .write_all(&masked(true, 1, b"held for the hook"))
            .await
            .expect("frame");
        until(&cx, "the hook is waited on", || {
            called.load(Ordering::SeqCst)
        })
        .await;
        close_and_read_to_end(&cx, &gate, &mut stream).await
    });
    assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
    assert_gate_s_cut(&mut store);
    // bn-23vf (review cr-1btk0z): held, never sent, and stored so.
    assert_never_sent(&net, &mut store, b"held for the hook");
}

/// The message with payload `payload` never reached the origin, and its
/// record says it was not sent (not `relayed`).
fn assert_never_sent(net: &VirtualNet, store: &mut Store, payload: &[u8]) {
    let received = net.handle(addr(ORIGIN)).connections()[0]
        .far
        .received
        .clone();
    let frames = frames_after_head(&received);
    assert!(
        frames.iter().all(|(_, _, p)| p != payload),
        "the origin got it: {frames:?}"
    );
    let rows = store.websocket();
    let row = rows
        .iter()
        .find(|row| row.direction == "client_to_server" && row.sent == payload)
        .unwrap_or_else(|| panic!("no record of it: {rows:#?}"));
    assert_eq!(row.provenance, "dropped", "{rows:#?}");
}

/// The length of the upgrade request the relay sends the origin for
/// [`handshake`] (no frame yet), so a fault can stop the origin's side of
/// the wire right after it.
fn upgrade_request_len(seed: u64) -> u64 {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let opts = Opts {
        sandbox: None,
        stages: None,
        message_cap: None,
        capture: None,
        intercept: intercept(&Section::default()),
        gate: None,
        lua: LuaEvents::off(),
    };
    run(seed, &net, opts, move |_cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        close(&mut stream).await;
    });
    let received = net.handle(addr(ORIGIN)).connections()[0]
        .far
        .received
        .clone();
    let end = received
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("upgrade request");
    (end + 4) as u64
}

/// bn-23vf (review cr-1btk0z): the operator forwards a paused message, the
/// relay puts it on the wire to the origin, which takes no byte of it yet;
/// then the gate closes. The relay ends as the gate's cut, and the message
/// is stored as not sent (`dropped`), not as relayed.
#[test]
fn a_close_before_a_forwarded_message_is_written_stores_it_as_not_sent() {
    let head = upgrade_request_len(216);
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    net.fault_dialer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().stall_at(head, Duration::from_secs(60))),
    );
    let mut store = Store::start();
    let intercept = intercept(&section(WebSocketDirection::ClientToServer, 8, 300));
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept.clone(),
        gate: None,
        lua: LuaEvents::off(),
    };
    let took = run(216, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        stream
            .write_all(&masked(true, 1, b"pause then forward"))
            .await
            .expect("frame");
        let paused = wait_paused(&cx, &intercept).await;
        intercept
            .websocket_forward(paused.id)
            .expect("forward unchanged");
        // The relay takes the decision and writes: the origin's side
        // takes nothing.
        sleep(cx.now(), Duration::from_millis(100)).await;
        close_and_read_to_end(&cx, &gate, &mut stream).await
    });
    assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
    assert_gate_s_cut(&mut store);
    assert_never_sent(&net, &mut store, b"pause then forward");
}

/// bn-23vf (review cr-1btk0z): the store takes no record from before the
/// gate closes until 20 s after; a message's record has waited for room
/// 15 s by the close. The relay ends as the gate's cut, its tag first with
/// a budget of its own, and the tag is stored once the store frees: past
/// the message's own wait, which would have turned capture off.
#[test]
fn a_saturated_capture_still_records_a_websocket_s_cut() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept(&Section::default()),
        gate: None,
        lua: LuaEvents::off(),
    };
    run(217, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        sleep(cx.now(), Duration::from_millis(100)).await;
        stall::hold();
        stream
            .write_all(&masked(true, 1, b"evidence"))
            .await
            .expect("frame");
        sleep(cx.now(), Duration::from_secs(15)).await;
        gate.close();
        sleep(cx.now(), Duration::from_secs(20)).await;
        stall::release();
        let _ = stream.read_to_end(&mut Vec::new()).await;
    });
    assert_gate_s_cut(&mut store);
}

/// An operator pause in each direction of a WebSocket, so neither reads:
/// the close ends the relay at once as the gate's cut, tagged.
#[test]
fn a_close_during_operator_pauses_both_ways_ends_the_relay_as_the_gate_s_cut() {
    let net = VirtualNet::new();
    echo_origin(
        &net,
        false,
        Some(encode_frame(true, 1, b"pause from the server")),
    );
    let mut store = Store::start();
    let intercept = intercept(&section(WebSocketDirection::Both, 8, 300));
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept.clone(),
        gate: None,
        lua: LuaEvents::off(),
    };
    let took = run(215, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        stream
            .write_all(&masked(true, 1, b"pause from the client"))
            .await
            .expect("frame");
        wait_paused_count(&cx, &intercept, 2).await;
        close_and_read_to_end(&cx, &gate, &mut stream).await
    });
    assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
    assert_gate_s_cut(&mut store);
}

/// bn-23vf (review cr-1btk0z): the gate closes while an exchange waits on
/// a long Lua `request` hook, with no other I/O going on. The wait ends at
/// once, and the flow is the gate's cut (`error`: nothing was sent), not
/// dropped at the end of the drain and left `live`.
#[test]
fn a_close_during_a_long_http_lua_hook_ends_the_flow_as_the_gate_s_cut() {
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let called = Arc::new(AtomicBool::new(false));
    let host = ScriptHost::load(&[(
        "hangs",
        "local t = require('teapot')\nt.on('request', function(flow) end)\n",
    )]);
    let stage = host
        .lua
        .stage(scope(&["192.0.2.10"]))
        .with_service(Arc::new(Hangs(Arc::clone(&called))));
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: Some(Stages::new(vec![(
            StageSlot::Lua,
            Arc::new(stage) as Arc<dyn Stage>,
        )])),
        capture: Some(store.handle()),
        intercept: intercept(&Section::default()),
        gate: None,
        lua: LuaEvents::off(),
        message_cap: None,
    };
    let took = run(211, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        stream
            .write_all(b"GET http://192.0.2.10/a HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n")
            .await
            .expect("request");
        until(&cx, "the hook is waited on", || {
            called.load(Ordering::SeqCst)
        })
        .await;
        close_and_read_to_end(&cx, &gate, &mut stream).await
    });
    assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
    let (flow_state, error) = assert_gate_s_cut(&mut store);
    assert_eq!(flow_state, "error");
    let error = error.unwrap_or_default();
    assert!(error.contains("sandbox gate closed"), "{error}");
}

/// bn-23vf (review cr-1btk0z): a WebSocket's handshake is relayed; the
/// store has room for every record of its flow but the end the switch
/// records, which waits (the relay with it); the gate closes as the
/// browser ends, and the store frees 5 s later. The upgraded flow ends as
/// the gate's cut, naming the ending it interrupted, never `live` and
/// never the ordinary end committed after the close.
#[test]
fn a_websocket_whose_end_alone_waits_as_the_gate_closes_ends_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    echo_origin(&net, false, None);
    let mut store = Store::start();
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: None,
        message_cap: None,
        capture: Some(store.handle()),
        intercept: intercept(&Section::default()),
        gate: None,
        lua: LuaEvents::off(),
    };
    run(218, &net, opts, move |cx, net| async move {
        stall::hold_ends();
        let mut stream = client(&net);
        handshake(&mut stream, false).await;
        sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        sleep(cx.now(), Duration::from_secs(5)).await;
        stall::release();
        let _ = stream.read_to_end(&mut Vec::new()).await;
    });
    let (state, error) = assert_gate_s_cut(&mut store);
    let error = error.unwrap_or_default();
    assert_eq!(state, "interrupted", "{error}");
    assert!(error.contains("the browser is ending"), "{error}");
    assert!(
        error.contains("as the exchange was ending (complete)"),
        "{error}"
    );
}
