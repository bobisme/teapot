//! bn-cad7: live WebSocket injection scope, accounting and shutdown.

use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::websocket::compute_accept_key;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::{FlowId, WsDirection, WsOpcode};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::browser::gate::SandboxGate;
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
use teapot_lab::fault::{DirPlan, FaultPlan};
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

struct JobWorld {
    gate: Gate,
    stop: StopController,
    allocator: teapot_engine::allocator::Allocator,
}

/// A real writer runs on another OS thread; prevent the virtual scheduler
/// from jumping past its acknowledgement deadline before it can respond.
#[derive(Debug)]
struct FrozenRecords(teapot_engine::jobs::record::WriterRecords);

impl teapot_engine::jobs::JobRecords for FrozenRecords {
    fn ready(&self) -> Result<(), String> {
        self.0.ready()
    }
    fn write(&self, op: teapot_engine::jobs::RecordOp) {
        self.0.write(op);
    }
    fn write_acked(&self, op: teapot_engine::jobs::RecordOp) -> teapot_engine::jobs::RowAck {
        let ack = self.0.write_acked(op);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while ack.result().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        ack
    }
    fn flush(&self, within: Duration) -> bool {
        self.0.flush(within)
    }
    fn failures(&self) -> u64 {
        self.0.failures()
    }
}

fn job_world(dir: &std::path::Path) -> JobWorld {
    use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
    use teapot_engine::gate::RelayPolicy;
    use teapot_engine::gate::load::{self, PassLocation, PassSource};
    let path = dir.join("engagement.pass.toml");
    std::fs::write(
        &path,
        r#"format = 1
id = "jobs-lab"
name = "jobs lab"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false
[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [80, 81]
[ceilings]
requests = 20
"#,
    )
    .expect("pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let clock = LabClock::default().shared();
    let gate = load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let stop = StopController::new(gate.clone(), clock.clone());
    let allocator = Allocator::with(
        &gate,
        &stop,
        &clock,
        Arc::new(StateDirSpender(hallpass::StateDir::new(
            dir.join("state").join("hallpass"),
        ))),
        SpendOn::Caller,
    );
    JobWorld {
        gate,
        stop,
        allocator,
    }
}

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

impl Store {
    /// bn-23vf: the reasons the injection intents were settled with, in
    /// order. After [`Self::rows`] (the writer is shut down).
    fn intents(&self) -> Vec<String> {
        let connection = open_read(&self.dir).expect("reader");
        let mut query = connection
            .prepare("SELECT reason FROM events WHERE command = 'flows.ws.send.intent' ORDER BY id")
            .expect("query");
        query
            .query_map((), |row| row.get::<_, Option<String>>(0))
            .expect("intents")
            .map(|reason| reason.expect("intent row").unwrap_or_default())
            .collect()
    }
}

#[derive(Clone)]
struct Opts {
    capture: CaptureHandle,
    registry: Registry,
    gate: Arc<Gate>,
    stop: StopController,
    job: Option<(
        teapot_engine::jobs::Jobs,
        teapot_engine::jobs::JobSpec,
        Arc<std::sync::atomic::AtomicU64>,
    )>,
    /// bn-23vf: the browser sandbox gate the listener holds.
    sandbox: Option<SandboxGate>,
    /// bn-168tn: the pass's request units; `None` meters nothing.
    allocator: Option<teapot_engine::allocator::Allocator>,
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
            let job = if let Some((jobs, spec, id)) = opts.job {
                let job = jobs.start(&cx, spec).await.expect("job start");
                id.store(job.id().0, Ordering::Release);
                Some(job)
            } else {
                None
            };
            let defaults = ConnContext::new(
                clock,
                Arc::new(NoResolver),
                Arc::new(net.clone()),
                ConnSettings {
                    upstream_timeout: TIMEOUT,
                    ..ConnSettings::new(TIMEOUT, TIMEOUT)
                },
            );
            let ctx = ConnContext {
                allocator: opts.allocator.unwrap_or_else(|| defaults.allocator.clone()),
                capture: Some(opts.capture),
                sandbox_gate: opts.sandbox,
                simulated_evidence_scheduler: true,
                websocket_inject: opts.registry,
                stop: Some(opts.stop),
                job: job.as_ref().map(|job| {
                    Arc::new(teapot_engine::jobs::listener::JobTraffic::new(
                        job.job_ref(),
                        teapot_core::flow::Origin::Crawl,
                    ))
                }),
                relay: RelayTimeouts {
                    upstream_response: TIMEOUT,
                    upstream_idle: TIMEOUT,
                    capture_give_up: TIMEOUT,
                },
                websocket: WsLimits {
                    message_cap: 1024 * 1024,
                    idle: TIMEOUT,
                },
                ..defaults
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
            if let Some(job) = job {
                let _ = job.finish(serde_json::json!({}));
            }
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
            job: None,
            sandbox: None,
            allocator: None,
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
    assert!(
        opts.registry.shares_instance(&registry),
        "the listener and command handles must be the same Registry instance"
    );
    run(301, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        assert_eq!(
            registry.list(),
            vec![flow],
            "commands see the listener lane"
        );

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
        assert!(registry.list().is_empty(), "relay cleanup reaches commands");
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
#[allow(
    clippy::too_many_lines,
    reason = "one live scenario proves charge commit before relay visibility"
)]
fn referenced_job_charge_is_durable_before_injection_is_relay_visible() {
    use teapot_engine::gate::window::{RequestTime, Window};
    use teapot_engine::jobs::record::WriterRecords;
    use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts};
    use teapot_store::config::jobs::JobLimits;
    let net = VirtualNet::new();
    echo_origin(&net);
    let store = Store::start();
    let pass_dir = tempfile::tempdir().expect("pass dir");
    let world = job_world(pass_dir.path());
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse("192.0.2.10").expect("scope")),
        Ok(true)
    );
    world.gate.scope().replace(scope);
    let clock = LabClock::default().shared();
    let records = Arc::new(FrozenRecords(
        WriterRecords::start(store.handle()).expect("writer records"),
    ));
    let jobs = Jobs::new(JobsParts {
        stop: world.stop.clone(),
        window: Window::new(
            world.gate.clone(),
            world.stop.clone(),
            clock.clone(),
            RequestTime::default(),
        ),
        allocator: world.allocator.clone(),
        clock,
        gate: world.gate.clone(),
        scope: world.gate.scope().clone(),
        instance: "ws-job-test".to_owned(),
        limits: JobLimits::default(),
        records: records as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: false,
    });
    let (mut opts, registry, _) = setup(&store, true);
    opts.gate = Arc::new(world.gate.clone());
    opts.stop = world.stop;
    let job_id = Arc::new(std::sync::atomic::AtomicU64::new(0));
    opts.job = Some((
        jobs,
        JobSpec::new("crawl", serde_json::json!({}))
            .reference("0123456789abcdef0123456789abcdef", "ws-job"),
        job_id.clone(),
    ));
    #[allow(
        clippy::redundant_clone,
        reason = "retain the store owner and its writer for the full scenario"
    )]
    let project = store.dir.clone();
    run(303, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        stream
            .write_all(&masked(false, 1, b"fragment"))
            .await
            .expect("fragment");
        assert_eq!(
            read_exact(&mut stream, encode_frame(false, 1, b"fragment").len()).await,
            encode_frame(false, 1, b"fragment")
        );
        let inject = registry.clone();
        let mut pending = cx
            .spawn(move |icx| async move {
                inject
                    .inject(
                        &icx,
                        flow,
                        WsDirection::ClientToServer,
                        WsOpcode::Text,
                        b"job-injection".to_vec(),
                    )
                    .await
            })
            .expect("spawn");
        let mut charged = false;
        for _ in 0..500 {
            let conn = open_read(&project).expect("read store");
            let row =
                teapot_store::jobs::get(&conn, job_id.load(Ordering::Acquire)).expect("job query");
            if let Some(row) = row
                && row.charges.len() >= 2
            {
                assert_eq!(row.charge_next, 2);
                assert_eq!(row.charges.len(), 2, "one upgrade and one injection debit");
                assert!(row.charges[1].reference.contains("/job/ws-job/"));
                charged = true;
                break;
            }
            sleep(cx.now(), Duration::from_millis(1)).await;
        }
        assert!(
            charged,
            "the injection's dedicated charge must commit before relay visibility"
        );
        assert!(
            received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received)
                .iter()
                .all(|(_, _, _, payload)| payload != b"job-injection")
        );
        stream
            .write_all(&masked(true, 0, b"end"))
            .await
            .expect("finish fragment");
        let expected = [
            encode_frame(true, 0, b"end"),
            encode_frame(true, 1, b"job-injection"),
        ]
        .concat();
        assert_eq!(read_exact(&mut stream, expected.len()).await, expected);
        pending.join(&cx).await.expect("join").expect("injection");
        close(&mut stream).await;
    });
    let frames = received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received);
    assert_eq!(
        frames
            .iter()
            .filter(|(_, _, _, payload)| payload == b"job-injection")
            .count(),
        1
    );
}

#[test]
fn failed_referenced_job_charge_prevents_websocket_enqueue() {
    use teapot_engine::gate::window::{RequestTime, Window};
    use teapot_engine::jobs::record::WriterRecords;
    use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts, RecordOp, RowAck};
    use teapot_store::config::jobs::JobLimits;

    #[derive(Debug)]
    struct FailCharge {
        armed: Arc<std::sync::atomic::AtomicBool>,
        inner: FrozenRecords,
    }
    impl JobRecords for FailCharge {
        fn ready(&self) -> Result<(), String> {
            self.inner.ready()
        }
        fn write(&self, op: RecordOp) {
            self.inner.write(op);
        }
        fn write_acked(&self, op: RecordOp) -> RowAck {
            if self.armed.load(Ordering::Acquire) && matches!(&op, RecordOp::Charge { .. }) {
                return RowAck::settled(Err("forced durable charge failure".to_owned()));
            }
            self.inner.write_acked(op)
        }
        fn flush(&self, within: Duration) -> bool {
            self.inner.flush(within)
        }
        fn failures(&self) -> u64 {
            self.inner.failures()
        }
    }

    let net = VirtualNet::new();
    echo_origin(&net);
    let store = Store::start();
    let pass_dir = tempfile::tempdir().expect("pass dir");
    let world = job_world(pass_dir.path());
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse("192.0.2.10").expect("scope")),
        Ok(true)
    );
    world.gate.scope().replace(scope);
    let clock = LabClock::default().shared();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let records = Arc::new(FailCharge {
        armed: armed.clone(),
        inner: FrozenRecords(WriterRecords::start(store.handle()).expect("writer records")),
    });
    let jobs = Jobs::new(JobsParts {
        stop: world.stop.clone(),
        window: Window::new(
            world.gate.clone(),
            world.stop.clone(),
            clock.clone(),
            RequestTime::default(),
        ),
        allocator: world.allocator.clone(),
        clock,
        gate: world.gate.clone(),
        scope: world.gate.scope().clone(),
        instance: "ws-fail-test".to_owned(),
        limits: JobLimits::default(),
        records: records as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: false,
    });
    let (mut opts, registry, _) = setup(&store, true);
    opts.gate = Arc::new(world.gate.clone());
    opts.stop = world.stop;
    opts.job = Some((
        jobs,
        JobSpec::new("crawl", serde_json::json!({}))
            .reference("0123456789abcdef0123456789abcdef", "ws-fail"),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
    ));
    run(304, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        armed.store(true, Ordering::Release);
        assert!(
            registry
                .inject(
                    &cx,
                    flow,
                    WsDirection::ClientToServer,
                    WsOpcode::Text,
                    b"must-not-send".to_vec()
                )
                .await
                .is_err()
        );
        sleep(cx.now(), Duration::from_millis(10)).await;
        let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
        assert!(
            received_frames(received).is_empty(),
            "no frame may reach the peer after a charge failure"
        );
        close(&mut stream).await;
    });
}

#[test]
fn capture_shutdown_before_intent_prevents_any_injection_bytes() {
    let net = VirtualNet::new();
    echo_origin(&net);
    let mut store = Store::start();
    let (opts, registry, _) = setup(&store, true);
    let supervisor = store.supervisor.take().expect("capture");
    run(305, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        supervisor.shutdown().expect("capture shutdown");
        assert!(matches!(
            registry
                .inject(
                    &cx,
                    flow,
                    WsDirection::ClientToServer,
                    WsOpcode::Text,
                    b"never-write".to_vec()
                )
                .await,
            Err(InjectError::IntentUnavailable(_))
        ));
        sleep(cx.now(), Duration::from_millis(10)).await;
        let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
        let end = received
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("upgrade")
            + 4;
        assert_eq!(&received[end..], b"", "no frame bytes after intent failure");
        let _ = stream.shutdown().await;
    });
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

// ---- bn-23vf (review cr-1btk0z): the gate's cut settles an injection --------------

/// The length of the upgrade request the relay sends the origin, so a fault
/// can stop the origin's side of the wire right after it.
fn upgrade_request_len(seed: u64) -> u64 {
    let net = VirtualNet::new();
    echo_origin(&net);
    let mut store = Store::start();
    let (opts, _registry, _stop) = setup(&store, true);
    run(seed, &net, opts, move |_cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        close(&mut stream).await;
    });
    let _ = store.rows();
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

/// What a gate's cut left of an injection: its answer was the gate's
/// cut, the bytes the origin got after the upgrade, the stored rows and the
/// intents' settled reasons.
struct InjectionCut {
    cut: bool,
    after: Vec<u8>,
    rows: Vec<StoredWs>,
    intents: Vec<String>,
}

/// An operator injection (`opcode`) toward the origin, which takes `taken`
/// bytes of its frame and then nothing; the gate closes.
fn gate_closes_mid_injection(seed: u64, opcode: WsOpcode, taken: u64) -> InjectionCut {
    let head = upgrade_request_len(seed);
    let net = VirtualNet::new();
    echo_origin(&net);
    net.fault_dialer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().stall_at(head + taken, Duration::from_secs(60))),
    );
    let mut store = Store::start();
    let (mut opts, registry, _stop) = setup(&store, true);
    let gate = SandboxGate::new();
    gate.open();
    opts.sandbox = Some(gate.clone());
    let cut = run(seed, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        let inject = registry.clone();
        let mut pending = cx
            .spawn(move |icx| async move {
                inject
                    .inject(
                        &icx,
                        flow,
                        WsDirection::ClientToServer,
                        opcode,
                        b"injected words".to_vec(),
                    )
                    .await
            })
            .expect("spawn injection");
        sleep(cx.now(), Duration::from_millis(100)).await;
        gate.close();
        let answer = pending.join(&cx).await.expect("injection task");
        let _ = stream.read_to_end(&mut Vec::new()).await;
        matches!(answer, Err(InjectError::SandboxGate))
    });
    let received = net.handle(addr(ORIGIN)).connections()[0]
        .far
        .received
        .clone();
    let after = received[usize::try_from(head).expect("head")..].to_vec();
    let rows = store.rows();
    InjectionCut {
        cut,
        after,
        rows,
        intents: store.intents(),
    }
}

/// bn-23vf (review cr-1btk0z): the gate closes while an admitted injection
/// waits to write its first byte. The operator is told it was the gate's
/// cut, and nothing is stored as sent.
#[test]
fn a_close_before_an_injection_s_first_byte_settles_it_as_the_gate_s_cut() {
    let ran = gate_closes_mid_injection(311, WsOpcode::Text, 0);
    assert!(ran.cut, "the injection was not answered as the gate's cut");
    assert!(ran.after.is_empty(), "the origin got {:?}", ran.after);
    assert!(
        ran.rows.iter().all(|row| row.provenance != "injected"),
        "{:#?}",
        ran.rows
    );
    assert_eq!(
        ran.intents,
        ["interrupted:browser-sandbox-unverified"],
        "the intent"
    );
}

/// bn-23vf (review cr-1btk0z): the gate closes after an injection wrote
/// part of its frame (its 6-byte masked header and 2 payload bytes). The
/// operator is told it was the gate's cut, and the prefix that went out is
/// stored as the injected message, interrupted.
#[test]
fn a_close_after_part_of_an_injection_settles_it_with_its_prefix() {
    let ran = gate_closes_mid_injection(312, WsOpcode::Text, 8);
    assert!(ran.cut, "the injection was not answered as the gate's cut");
    assert_eq!(ran.after.len(), 8, "the origin got {:?}", ran.after);
    let injected: Vec<_> = ran
        .rows
        .iter()
        .filter(|row| row.provenance == "injected")
        .collect();
    assert_eq!(injected.len(), 1, "{:#?}", ran.rows);
    assert_eq!(injected[0].payload, b"in", "{:#?}", ran.rows);
    assert_eq!(
        ran.intents,
        ["interrupted:browser-sandbox-unverified:wire-bytes=8/20"],
        "the intent"
    );
}

/// bn-23vf (review cr-1btk0z): the gate closes with the write of an
/// injection's frame cut inside its 6-byte masked header (no payload byte
/// went): the operator is told it was the gate's cut, the message is stored
/// as injected and interrupted with no payload, and its intent keeps the
/// exact count of the frame's bytes that went. Text and binary frames, at
/// the start, middle and end of the header.
#[test]
fn a_close_inside_an_injection_s_frame_header_keeps_the_bytes_that_went() {
    for (seed, opcode, taken) in [
        (313, WsOpcode::Text, 1),
        (314, WsOpcode::Binary, 3),
        (315, WsOpcode::Text, 5),
        (316, WsOpcode::Binary, 6),
    ] {
        let ran = gate_closes_mid_injection(seed, opcode, taken);
        assert!(ran.cut, "{opcode:?} at {taken}: not the gate's cut");
        assert_eq!(
            ran.after.len() as u64,
            taken,
            "{opcode:?} at {taken}: the origin got {:?}",
            ran.after
        );
        let injected: Vec<_> = ran
            .rows
            .iter()
            .filter(|row| row.provenance == "injected")
            .collect();
        assert_eq!(injected.len(), 1, "{opcode:?} at {taken}: {:#?}", ran.rows);
        assert_eq!(injected[0].payload, b"", "{opcode:?} at {taken}");
        assert_eq!(
            ran.intents,
            [format!(
                "interrupted:browser-sandbox-unverified:wire-bytes={taken}/20"
            )],
            "{opcode:?} at {taken}"
        );
    }
}

/// bn-23vf (review cr-1btk0z): an injection queued behind a message the
/// browser has not finished (its first fragment went, its last did not),
/// so not started, when the gate closes: the operator is told it was the
/// gate's cut (not that the connection ended without an answer), its
/// intent is settled so, and nothing of it reaches the origin or is stored.
#[test]
fn a_close_with_an_injection_queued_behind_an_open_message_settles_it_as_the_gate_s_cut() {
    let net = VirtualNet::new();
    echo_origin(&net);
    let mut store = Store::start();
    let (mut opts, registry, _stop) = setup(&store, true);
    let gate = SandboxGate::new();
    gate.open();
    opts.sandbox = Some(gate.clone());
    let answer = run(317, &net, opts, move |cx, net| async move {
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
                        WsOpcode::Binary,
                        b"queued words".to_vec(),
                    )
                    .await
            })
            .expect("spawn injection");
        sleep(cx.now(), Duration::from_millis(100)).await;
        gate.close();
        let answer = pending.join(&cx).await.expect("injection task");
        let _ = stream.read_to_end(&mut Vec::new()).await;
        answer
            .map(|receipt| receipt.seq)
            .map_err(|e| e.reason().to_owned())
    });
    assert_eq!(answer, Err("browser-sandbox-unverified".to_owned()));
    let frames = received_frames(&net.handle(addr(ORIGIN)).connections()[0].far.received);
    assert_eq!(frames, vec![(true, false, 1, b"frag ".to_vec())]);
    let rows = store.rows();
    assert!(
        rows.iter().all(|row| row.provenance != "injected"),
        "{rows:#?}"
    );
    assert_eq!(store.intents(), ["interrupted:browser-sandbox-unverified"]);
}

// ---- bn-168tn: an injection that waits while its host is withdrawn ---------------

/// What happens while the injection waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Nothing,
    /// The host leaves the scope.
    Scope,
    /// The host leaves the pass. The browser's own messages may still go
    /// (off-pass), so the connection stays.
    PassNarrowed,
    PassRevoked,
    PassExpired,
    Stop,
}

/// What the injection waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// The origin's side of the wire takes nothing.
    Wire,
    /// The browser has sent part of a fragmented message.
    OpenMessage,
    /// Another injection, of which the wire took 8 bytes.
    Injection,
}

const ORIGIN_GRANT: &str = r#"
[[destination]]
label = "origin"
address = "192.0.2.10"
protocol = "tcp"
ports = [80]
"#;

fn waiting_pass(change: Change) -> String {
    let until = if change == Change::PassExpired {
        "2030-01-01T00:00:04Z"
    } else {
        "2030-01-02T00:00:00Z"
    };
    format!(
        r#"format = 1
id = "ws-wait"
name = "ws wait"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{until}"
revoked = false

[ceilings]
requests = 20

[[destination]]
label = "other"
address = "192.0.2.20"
protocol = "tcp"
ports = [80]
{ORIGIN_GRANT}"#
    )
}

/// How [`change_while_waiting`] ended.
#[derive(Debug, PartialEq, Eq)]
struct Waited {
    /// The waiting injection's answer.
    answer: Result<(), String>,
    /// The browser's next message went to the origin and came back.
    goes_on: bool,
    /// The data payloads the origin got.
    origin: Vec<String>,
    /// The stored injected payloads.
    injected: Vec<String>,
    /// What the injections' intents were settled with.
    intents: Vec<String>,
    /// The request units used.
    units: u64,
}

/// Reads until `end` has come; false when the stream ends or 10 s (longer
/// than the wire stalls) pass.
async fn echoed(cx: &Cx, stream: &mut NetStream, end: &[u8]) -> bool {
    let read = async {
        let mut got = Vec::new();
        let mut byte = [0_u8; 1];
        while !got.ends_with(end) {
            match stream.read(&mut byte).await {
                Ok(1) => got.push(byte[0]),
                _ => return false,
            }
        }
        true
    };
    asupersync::time::timeout(cx.now(), Duration::from_secs(10), std::pin::pin!(read))
        .await
        .unwrap_or(false)
}

/// The injection "waiting" waits for `wait` when `change` comes; then the
/// wait ends and the browser sends one more message.
#[allow(
    clippy::too_many_lines,
    reason = "one ordered scenario: the wait, the change, what went out"
)]
fn change_while_waiting(seed: u64, wait: Wait, change: Change) -> Waited {
    use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
    use teapot_engine::gate::watch::Recheck;
    let head = upgrade_request_len(seed);
    let net = VirtualNet::new();
    echo_origin(&net);
    let taken = match wait {
        Wait::Wire => Some(0),
        Wait::OpenMessage => None,
        Wait::Injection => Some(8),
    };
    if let Some(taken) = taken {
        net.fault_dialer(
            addr(ORIGIN),
            FaultPlan::new().write(DirPlan::new().stall_at(head + taken, Duration::from_secs(6))),
        );
    }
    let dir = tempfile::tempdir().expect("pass dir");
    let path = dir.path().join("engagement.pass.toml");
    let pass = waiting_pass(change);
    std::fs::write(&path, &pass).expect("pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let clock = LabClock::default().shared();
    let gate = Arc::new(Gate::bound(
        hallpass::load(&path).expect("load pass"),
        GateSettings {
            relay: teapot_engine::gate::RelayPolicy::Allow,
            ..GateSettings::default()
        },
        clock.clone(),
    ));
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse("192.0.2.10").expect("scope entry")),
        Ok(true)
    );
    gate.scope().replace(scope);
    let stop = StopController::new((*gate).clone(), clock.clone());
    let allocator = Allocator::with(
        &gate,
        &stop,
        &clock,
        Arc::new(StateDirSpender(hallpass::StateDir::new(
            dir.path().join("state").join("hallpass"),
        ))),
        SpendOn::Caller,
    );
    let mut store = Store::start();
    let (mut opts, registry, _) = setup(&store, true);
    opts.gate = Arc::clone(&gate);
    opts.stop = stop.clone();
    opts.allocator = Some(allocator.clone());
    let (answer, goes_on) = run(seed, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        if wait == Wait::OpenMessage {
            stream
                .write_all(&masked(false, 1, b"open"))
                .await
                .expect("first fragment");
        }
        let inject = |payload: &'static [u8]| {
            let registry = registry.clone();
            cx.spawn(move |icx| async move {
                registry
                    .inject(
                        &icx,
                        flow,
                        WsDirection::ClientToServer,
                        WsOpcode::Text,
                        payload.to_vec(),
                    )
                    .await
            })
            .expect("spawn injection")
        };
        let mut started = (wait == Wait::Injection).then(|| inject(b"started"));
        sleep(cx.now(), Duration::from_millis(100)).await;
        let mut pending = inject(b"waiting");
        sleep(cx.now(), Duration::from_millis(100)).await;
        match change {
            Change::Nothing => {}
            Change::Scope => {
                gate.scope().replace(Scope::default());
            }
            Change::PassNarrowed => {
                std::fs::write(&path, pass.replace(ORIGIN_GRANT, "")).expect("narrow");
                assert!(matches!(gate.recheck(), Recheck::Applied { .. }));
            }
            Change::PassRevoked => {
                std::fs::write(&path, pass.replace("revoked = false", "revoked = true"))
                    .expect("revoke");
                assert!(matches!(gate.recheck(), Recheck::Stopped(_)));
            }
            Change::PassExpired => sleep(cx.now(), Duration::from_secs(4)).await,
            Change::Stop => {
                stop.stop(StopReason::Operator, "test stop");
            }
        }
        if wait == Wait::OpenMessage {
            let _ = stream.write_all(&masked(true, 0, b" closed")).await;
        }
        let answer = pending.join(&cx).await.expect("injection task");
        if let Some(started) = &mut started {
            let _ = started.join(&cx).await.expect("started injection task");
        }
        let _ = stream.write_all(&masked(true, 1, b"browser")).await;
        let goes_on = echoed(&cx, &mut stream, &encode_frame(true, 1, b"browser")).await;
        let _ = stream.shutdown().await;
        (
            answer.map(|_| ()).map_err(|e| e.reason().to_owned()),
            goes_on,
        )
    });
    let text = |payload: Vec<u8>| String::from_utf8(payload).expect("text");
    let rows = store.rows();
    let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
    Waited {
        answer,
        goes_on,
        origin: received_frames(received)
            .into_iter()
            .filter(|(_, _, opcode, _)| *opcode < 8)
            .map(|(_, _, _, payload)| text(payload))
            .collect(),
        injected: rows
            .into_iter()
            .filter(|row| row.provenance == "injected")
            .map(|row| text(row.payload))
            .collect(),
        intents: store.intents(),
        units: allocator.status().expect("metered").handed,
    }
}

/// bn-168tn: the host leaves the scope while an injection waits. It is
/// refused with nothing sent or recorded as sent and its unit given back;
/// what has started finishes, and the browser's own messages go on.
#[test]
fn an_injection_that_waits_is_withdrawn_when_its_host_leaves_the_scope() {
    for (seed, wait, before) in [
        (330, Wait::Wire, &[][..]),
        (331, Wait::OpenMessage, &["open", " closed"][..]),
        (332, Wait::Injection, &["started"][..]),
    ] {
        let started = usize::from(wait == Wait::Injection);
        let texts = |parts: &[&str]| parts.iter().map(ToString::to_string).collect::<Vec<_>>();
        let unchanged = change_while_waiting(seed, wait, Change::Nothing);
        assert_eq!(unchanged.answer, Ok(()), "{wait:?}: {unchanged:?}");
        assert_eq!(
            unchanged.origin,
            texts(&[before, &["waiting", "browser"]].concat()),
            "{wait:?}"
        );
        assert_eq!(unchanged.units, started as u64 + 1, "{wait:?}");
        assert_eq!(
            change_while_waiting(seed, wait, Change::Scope),
            Waited {
                answer: Err("out-of-scope".to_owned()),
                goes_on: true,
                origin: texts(&[before, &["browser"]].concat()),
                injected: texts(&["started"][..started]),
                intents: texts(&["sent:0", "interrupted:out-of-scope"][1 - started..]),
                units: started as u64,
            },
            "{wait:?}"
        );
    }
}

/// bn-168tn: the same for a stop and for a pass that is narrowed, revoked or
/// ends. The browser's messages go on after a stop; the pass's end is the
/// connection's too.
#[test]
fn an_injection_that_waits_is_not_sent_after_a_stop_or_the_pass_s_end() {
    for (seed, change, answer) in [
        (340, Change::Stop, "operator"),
        (341, Change::PassNarrowed, "not-live"),
        (342, Change::PassRevoked, "not-live"),
        (343, Change::PassExpired, "not-live"),
    ] {
        for wait in [Wait::Wire, Wait::OpenMessage] {
            let waited = change_while_waiting(seed, wait, change);
            let case = format!("{change:?} {wait:?}: {waited:?}");
            assert_eq!(waited.answer, Err(answer.to_owned()), "{case}");
            assert_eq!(waited.goes_on, change == Change::Stop, "{case}");
            assert!(!waited.origin.iter().any(|p| p == "waiting"), "{case}");
            assert!(waited.injected.is_empty(), "{case}");
            assert_eq!(waited.intents, [format!("interrupted:{answer}")], "{case}");
            assert_eq!(waited.units, 0, "{case}");
        }
    }
}

// ---- bn-168tn (review cr-1qov29): how an unsent injection settles in its job -----

/// What ends a job's injection before a byte of it is out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobEnd {
    /// The host leaves the scope while two wait behind an open message.
    ScopeAtWrite,
    /// The host leaves the scope while one waits for its turn on the host.
    ScopeAtCommit,
    /// The pass is edited during that wait.
    PassAtCommit,
    /// The pass drops the host: the connection ends.
    PassAtWrite,
    Stop,
    /// The browser goes away.
    Closed,
    /// The first write fails.
    WriteFails,
}

#[derive(Debug, PartialEq, Eq)]
struct JobSettled {
    answers: Vec<String>,
    /// `reason what` of each refusal the job's result lists.
    refused: Vec<String>,
    counted: u64,
    ended: Option<String>,
    /// Sent in the job's count, and the pass's units used: the upgrade is 1.
    sent: u64,
    units: u64,
}

#[allow(
    clippy::too_many_lines,
    reason = "one ordered scenario: the job, the wait, its end, what was counted"
)]
fn job_injection_ends(seed: u64, end: JobEnd) -> JobSettled {
    use teapot_engine::gate::window::{RequestTime, Window};
    use teapot_engine::jobs::record::WriterRecords;
    use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts};
    let head = upgrade_request_len(seed);
    let net = VirtualNet::new();
    echo_origin(&net);
    if end == JobEnd::WriteFails {
        net.fault_dialer(
            addr(ORIGIN),
            FaultPlan::new().write(DirPlan::new().close_after(head)),
        );
    }
    let mut store = Store::start();
    let pass_dir = tempfile::tempdir().expect("pass dir");
    let world = job_world(pass_dir.path());
    let path = pass_dir.path().join("engagement.pass.toml");
    let (mut opts, registry, _) = setup(&store, true);
    let in_scope = opts.gate.scope().current();
    world.gate.scope().replace((*in_scope).clone());
    let clock = LabClock::default().shared();
    let at_commit = matches!(end, JobEnd::ScopeAtCommit | JobEnd::PassAtCommit);
    let jobs = Jobs::new(JobsParts {
        stop: world.stop.clone(),
        window: Window::new(
            world.gate.clone(),
            world.stop.clone(),
            clock.clone(),
            RequestTime::default(),
        ),
        allocator: world.allocator.clone(),
        clock,
        gate: world.gate.clone(),
        scope: world.gate.scope().clone(),
        instance: "ws-job-end".to_owned(),
        limits: teapot_store::config::jobs::JobLimits {
            max_refused: 1,
            // The upgrade has the first turn; the next comes a second later.
            rate: if at_commit { 1 } else { 10 },
            ..Default::default()
        },
        records: Arc::new(FrozenRecords(
            WriterRecords::start(store.handle()).expect("writer records"),
        )) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: false,
    });
    let job_id = Arc::new(std::sync::atomic::AtomicU64::new(0));
    opts.gate = Arc::new(world.gate.clone());
    opts.stop = world.stop.clone();
    opts.allocator = Some(world.allocator.clone());
    opts.job = Some((
        jobs,
        JobSpec::new("crawl", serde_json::json!({})),
        Arc::clone(&job_id),
    ));
    let (gate, stop) = (world.gate.clone(), world.stop.clone());
    let answers = run(seed, &net, opts, move |cx, net| async move {
        let mut stream = client(&net);
        handshake(&mut stream).await;
        let flow = wait_flow(&cx, &registry).await;
        let behind = !at_commit && end != JobEnd::WriteFails;
        if behind {
            stream
                .write_all(&masked(false, 1, b"open"))
                .await
                .expect("first fragment");
            sleep(cx.now(), Duration::from_millis(10)).await;
        }
        let count = if end == JobEnd::ScopeAtWrite { 2 } else { 1 };
        let mut pending: Vec<_> = (0..count)
            .map(|_| {
                let registry = registry.clone();
                cx.spawn(move |icx| async move {
                    registry
                        .inject(
                            &icx,
                            flow,
                            WsDirection::ClientToServer,
                            WsOpcode::Text,
                            b"job words".to_vec(),
                        )
                        .await
                })
                .expect("spawn injection")
            })
            .collect();
        sleep(cx.now(), Duration::from_millis(500)).await;
        let edit = |from: &str, to: &str| {
            let pass = std::fs::read_to_string(&path).expect("pass");
            std::fs::write(&path, pass.replace(from, to)).expect("edit the pass");
            let _ = gate.recheck();
        };
        match end {
            JobEnd::ScopeAtWrite | JobEnd::ScopeAtCommit => {
                gate.scope().replace(Scope::default());
            }
            JobEnd::PassAtCommit => edit("requests = 20", "requests = 19"),
            JobEnd::PassAtWrite => edit("192.0.2.10", "192.0.2.20"),
            JobEnd::Stop => {
                stop.stop(StopReason::Operator, "test stop");
            }
            JobEnd::Closed => {
                let _ = stream.shutdown().await;
            }
            JobEnd::WriteFails => {}
        }
        if behind && end != JobEnd::Closed {
            let _ = stream.write_all(&masked(true, 0, b" closed")).await;
        }
        let mut answers = Vec::new();
        for task in &mut pending {
            let answer = task.join(&cx).await.expect("injection task");
            answers.push(answer.expect_err("not sent").reason().to_owned());
        }
        let _ = stream.shutdown().await;
        answers
    });
    let received = &net.handle(addr(ORIGIN)).connections()[0].far.received;
    assert!(
        received_frames(received)
            .iter()
            .all(|(_, _, _, payload)| payload != b"job words"),
        "{end:?}: the origin got it"
    );
    let _ = store.rows();
    let conn = open_read(&store.dir).expect("reader");
    let row = teapot_store::jobs::get(&conn, job_id.load(Ordering::Acquire))
        .expect("job query")
        .expect("job row");
    let listed = row.result.as_ref().and_then(|r| r["refused"].as_array());
    JobSettled {
        answers,
        refused: listed.map_or_else(Vec::new, |all| {
            all.iter()
                .map(|one| {
                    let text = |key: &str| one[key].as_str().unwrap_or_default().to_owned();
                    format!("{} {}", text("reason"), text("what"))
                })
                .collect()
        }),
        counted: row.counters.refused,
        ended: row.end_reason,
        sent: row.counters.sent,
        units: world.allocator.status().expect("metered").handed,
    }
}

/// A refusal by scope or pass after the job admitted the injection counts
/// once toward `[jobs] max-refused`, listed with its code, at the first
/// write and when it would be queued. At the cap the others are answered.
#[test]
fn a_job_s_injection_refused_after_its_admission_counts_as_a_refusal() {
    for (seed, end, code, count) in [
        (350, JobEnd::ScopeAtWrite, "out-of-scope", 2),
        (351, JobEnd::ScopeAtCommit, "out-of-scope", 1),
        (352, JobEnd::PassAtCommit, "intent-pass-changed", 1),
    ] {
        let settled = job_injection_ends(seed, end);
        assert_eq!(settled.answers, vec![code; count], "{end:?}: {settled:?}");
        assert_eq!(settled.counted, count as u64, "{end:?}: {settled:?}");
        assert_eq!(settled.refused.len(), count, "{end:?}: {settled:?}");
        for line in &settled.refused {
            assert!(
                line.starts_with(&format!("{code} http://192.0.2.10:80/")),
                "{end:?}: {settled:?}"
            );
        }
        assert_eq!(settled.ended.as_deref(), Some("refused-limit"), "{end:?}");
        assert_eq!((settled.sent, settled.units), (1, 1), "{end:?}");
    }
}

/// No other end of an unsent injection is a refusal of its job, and none
/// uses a unit: also a first write that fails.
#[test]
fn a_job_s_injection_that_ends_unsent_for_another_reason_is_no_refusal() {
    for (seed, end, answer) in [
        (360, JobEnd::PassAtWrite, "not-live"),
        (361, JobEnd::Stop, "operator"),
        (362, JobEnd::Closed, "not-live"),
        (363, JobEnd::WriteFails, "not-live"),
    ] {
        let settled = job_injection_ends(seed, end);
        assert_eq!(settled.answers, [answer], "{end:?}: {settled:?}");
        assert_eq!(settled.counted, 0, "{end:?}: {settled:?}");
        assert!(settled.refused.is_empty(), "{end:?}: {settled:?}");
        assert_eq!((settled.sent, settled.units), (1, 1), "{end:?}");
    }
}
