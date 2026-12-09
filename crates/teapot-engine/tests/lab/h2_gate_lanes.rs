//! bn-3a3c (review cr-11s8az, th-b0achi): upstream HTTP/2 connections are
//! pooled per sandbox-gate lane.
//!
//! A browser listener and the main listener share one connector and its
//! pools. A connection opened for a gated (browser) connection is reused
//! only by connections holding a ticket of the same gate and generation, so
//! every stream an owner carries stops with the owner when the gate closes.
//! Each scenario relays through `serve_http1` on a shared `ConnContext`; a
//! gated client runs as the listener runs it, inside `gate::gated`, its
//! stream gate-checked, and the dialer's streams are gate-checked as
//! `upstream::dial::TcpDialer`'s are.

use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::runtime::TaskHandle;
use asupersync::tls::TlsAcceptor;
use teapot_core::flow::ConnectionFacts;
use teapot_core::flow::{Flow, FlowId, FlowState};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::browser::gate::{CloseCause, GateChecked, SandboxGate, Ticket, gated};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::h2::upstream::open_pause;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetListener, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;

use super::h2_upstream::{ALLOWED, PASS, PEER, SHORT};

const PROXY: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8080);

/// Upstream writes park (a full send buffer) while armed.
#[derive(Clone)]
struct Pausing {
    net: VirtualNet,
    armed: Arc<AtomicBool>,
    waiting: Arc<AtomicBool>,
    parked: Arc<Mutex<Vec<Waker>>>,
}

impl Pausing {
    fn new(net: VirtualNet) -> Self {
        Self {
            net,
            armed: Arc::new(AtomicBool::new(false)),
            waiting: Arc::new(AtomicBool::new(false)),
            parked: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.armed.store(false, Ordering::SeqCst);
        let parked = std::mem::take(&mut *self.parked.lock().expect("lock"));
        for waker in parked {
            waker.wake();
        }
    }

    fn waiting(&self) -> bool {
        self.waiting.load(Ordering::SeqCst)
    }
}

struct Paused {
    stream: NetStream,
    pause: Pausing,
}

impl AsyncRead for Paused {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Paused {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.pause.armed.load(Ordering::SeqCst) {
            self.pause.waiting.store(true, Ordering::SeqCst);
            self.pause
                .parked
                .lock()
                .expect("lock")
                .push(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Dial for Pausing {
    type Stream = GateChecked<Paused>;

    async fn dial(
        &self,
        cx: &Cx,
        addr: std::net::SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        Ok(GateChecked(Paused {
            stream: self.net.dial(cx, addr, timeout).await?,
            pause: self.clone(),
        }))
    }
}

/// What the origin saw on one of its connections.
#[derive(Debug, Default, Clone)]
struct OriginConn {
    paths: Vec<String>,
    body: usize,
    ended: bool,
}

type OriginLog = Arc<Mutex<Vec<OriginConn>>>;

/// An HTTP/2 origin: answers `204` to every request except `/upload`, whose
/// HEADERS arm `pause` (the relay's DATA then parks mid-write).
fn spawn_origin(
    cx: &Cx,
    origin: Arc<NetListener>,
    tls: rustls::ServerConfig,
    clock: teapot_engine::clock::SharedClock,
    pause: Pausing,
    log: OriginLog,
) {
    let acceptor = TlsAcceptor::new(tls);
    cx.spawn(move |ocx| async move {
        loop {
            let Ok((socket, _)) = origin.accept().await else {
                return;
            };
            let index = {
                let mut log = log.lock().expect("lock");
                log.push(OriginConn::default());
                log.len() - 1
            };
            let (acceptor, clock, pause, log) = (
                acceptor.clone(),
                clock.clone(),
                pause.clone(),
                Arc::clone(&log),
            );
            let _ = ocx.spawn(move |_| async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut driver =
                    Driver::server(tls, Limits::default(), clock, NoopRecorder, AllowAll);
                if driver.handshake().await.is_ok() {
                    while let Ok(Some(event)) = driver.next_event().await {
                        match event {
                            Event::Head {
                                stream_id, headers, ..
                            } => {
                                let path = headers
                                    .iter()
                                    .find(|h| h.name == ":path")
                                    .map_or_else(String::new, |h| h.value.clone());
                                log.lock().expect("lock")[index].paths.push(path.clone());
                                if path == "/upload" {
                                    pause.arm();
                                } else if path == "/hold" {
                                    // bn-23vf: never answered.
                                } else if driver
                                    .send_headers(
                                        stream_id,
                                        vec![Header::new(":status", "204")],
                                        true,
                                    )
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Event::BodyChunk { bytes, .. } => {
                                log.lock().expect("lock")[index].body += bytes.len();
                            }
                            _ => {}
                        }
                    }
                }
                log.lock().expect("lock")[index].ended = true;
            });
        }
    })
    .expect("spawn origin");
}

/// One relayed client connection: `request` in, the reply out. With a
/// ticket it runs as a browser listener runs it.
fn relay_one(
    cx: &Cx,
    net: &VirtualNet,
    proxy: &Arc<NetListener>,
    ctx: &Arc<ConnContext<ScriptedResolver, Pausing>>,
    ticket: Option<Ticket>,
    request: Vec<u8>,
    body_once_armed: Option<(Pausing, Vec<u8>)>,
) -> (TaskHandle<()>, TaskHandle<Vec<u8>>) {
    let mut client = net.client(PROXY).expect("downstream client");
    let (proxy, ctx) = (Arc::clone(proxy), Arc::clone(ctx));
    let server = cx
        .spawn(move |scx| async move {
            let (server, _) = proxy.accept().await.expect("accept downstream");
            let info = ConnInfo {
                facts: ConnectionFacts::default(),
                role: ListenerRole::Main,
                first: Vec::new(),
                inside_tunnel: false,
            };
            let relay: Pin<Box<dyn Future<Output = _> + Send + '_>> =
                Box::pin(serve_http1(&scx, &ctx, GateChecked(server), info));
            let _ = gated(ticket, relay).await;
        })
        .expect("relay task");
    let reply = cx
        .spawn(move |ccx| async move {
            let _ = client.write_all(&request).await;
            // The body follows only once the origin has the HEADERS (and
            // has armed the pause): its DATA is then a later write.
            if let Some((pause, body)) = body_once_armed {
                while !pause.armed.load(Ordering::SeqCst) {
                    asupersync::time::sleep(ccx.now(), Duration::from_millis(1)).await;
                }
                let _ = client.write_all(&body).await;
            }
            let mut reply = Vec::new();
            let mut buf = [0_u8; 1024];
            loop {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => return reply,
                    Ok(n) => reply.extend_from_slice(&buf[..n]),
                }
            }
        })
        .expect("client task");
    (server, reply)
}

fn get(path: &str) -> Vec<u8> {
    format!("GET https://{ALLOWED}{path} HTTP/1.1\r\nHost: {ALLOWED}\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

async fn exchange(cx: &Cx, rig: &Rig, ticket: Option<Ticket>, path: &str) -> Vec<u8> {
    let (mut server, mut reply) =
        relay_one(cx, &rig.net, &rig.proxy, &rig.ctx, ticket, get(path), None);
    let reply = reply.join(cx).await.expect("client");
    server.join(cx).await.expect("relay");
    reply
}

async fn until(cx: &Cx, what: &str, done: impl Fn() -> bool) {
    for _ in 0..20_000 {
        if done() {
            return;
        }
        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("never: {what}");
}

struct Rig {
    net: VirtualNet,
    proxy: Arc<NetListener>,
    /// The main listener's context; a browser listener's is its sibling.
    ctx: Arc<ConnContext<ScriptedResolver, Pausing>>,
    browser: Arc<ConnContext<ScriptedResolver, Pausing>>,
    pause: Pausing,
    origin: OriginLog,
}

impl Rig {
    fn dials(&self) -> usize {
        self.net.dials_to(PEER).len()
    }

    fn origin(&self) -> Vec<OriginConn> {
        self.origin.lock().expect("lock").clone()
    }
}

/// Runs `scenario` against a relay whose main and browser contexts share
/// one connector (`ConnContext::sibling`), in front of an HTTP/2 origin.
fn with_rig<F, Fut>(name: &'static str, seed: u64, scenario: F)
where
    F: FnOnce(Cx, Rig, SandboxGate) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    with_rig_capturing(name, seed, None, scenario);
}

/// [`with_rig`], the browser context capturing into `capture`.
fn with_rig_capturing<F, Fut>(
    name: &'static str,
    seed: u64,
    capture: Option<CaptureHandle>,
    scenario: F,
) where
    F: FnOnce(Cx, Rig, SandboxGate) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let fixture = tempfile::tempdir().expect("fixture");
    let pass = fixture.path().join("engagement.toml");
    std::fs::write(&pass, PASS).expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let state = fixture.path().join("ledger");
    std::fs::create_dir(&state).expect("ledger");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("ledger mode");
    let run = Lab::new(name).workers(4).run(seed, move |cx| async move {
        let net = VirtualNet::new();
        let proxy = Arc::new(net.listen(PROXY));
        let origin = Arc::new(net.listen(PEER));
        let clock = LabClock::default().shared();
        let pki = LabPki::new(seed, clock.clone()).expect("lab PKI");
        let mut tls = pki
            .server_config(ALLOWED, Variant::Valid)
            .expect("origin TLS");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let gate = Arc::new(load::open(
            Some(&PassLocation {
                path: pass,
                source: PassSource::Flag,
            }),
            GateSettings {
                relay: RelayPolicy::Block,
                required: true,
            },
            clock.clone(),
        ));
        let mut scope = Scope::default();
        scope
            .add(ScopeEntry::parse(ALLOWED).expect("scope"))
            .expect("scope entry");
        gate.scope().replace(scope);
        let stop = StopController::new((*gate).clone(), clock.clone());
        let allocator = Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(hallpass::StateDir::new(state))),
            SpendOn::Caller,
        );
        let pause = Pausing::new(net.clone());
        let mut ctx = ConnContext::new(
            clock.clone(),
            Arc::new(ScriptedResolver::new().script(ALLOWED, [Step::answer([PEER.ip()])])),
            Arc::new(pause.clone()),
            ConnSettings::new(SHORT, SHORT),
        );
        let mut parts = RelayParts::new(gate, vec![PROXY]);
        parts.tls = Some(
            UpstreamTls::new(
                clock.clone(),
                &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
            )
            .expect("origin trust"),
        );
        ctx = ctx.with_relay(parts);
        ctx.allocator = allocator;
        ctx.interception = Arc::new(Interception::default().with_http2(Some(Limits::default())));
        ctx.relay.upstream_response = SHORT;
        let browser_gate = SandboxGate::new();
        let mut browser = ctx.sibling(None);
        browser.sandbox_gate = Some(browser_gate.clone());
        browser.capture = capture;
        let log = OriginLog::default();
        let listeners = (Arc::clone(&origin), Arc::clone(&proxy));
        spawn_origin(&cx, origin, tls, clock, pause.clone(), Arc::clone(&log));
        let rig = Rig {
            net,
            proxy,
            ctx: Arc::new(ctx),
            browser: Arc::new(browser),
            pause,
            origin: log,
        };
        scenario(cx, rig, browser_gate).await;
        // Quiesce: no more connections; pooled owners end when their
        // connector is dropped with the scenario's contexts.
        listeners.0.close();
        listeners.1.close();
    });
    drop(run);
}

/// Upstream HTTP/2 connections are never shared across lanes: an ungated
/// prewarm, two browser gates and a reopened gate each get their own, and
/// connections of one lane are reused within it.
#[test]
fn h2_owners_are_reused_only_within_their_sandbox_gate_lane() {
    with_rig("h2 gate lanes", 31, |cx, rig, gate| async move {
        let ok = |reply: &[u8]| reply.starts_with(b"HTTP/1.1 204");
        // The main listener prewarms the pool.
        assert!(ok(&exchange(&cx, &rig, None, "/main-1").await));
        assert!(ok(&exchange(&cx, &rig, None, "/main-2").await));
        assert_eq!(rig.dials(), 1, "the main listener reuses its own owner");
        // A browser connection never takes the main listener's owner.
        gate.open();
        assert!(ok(&exchange(&cx, &rig, gate.ticket(), "/browser-1").await));
        assert_eq!(rig.dials(), 2, "a gated stream reused an ungated owner");
        // Another connection of the same generation reuses the browser's.
        assert!(ok(&exchange(&cx, &rig, gate.ticket(), "/browser-2").await));
        assert_eq!(rig.dials(), 2);
        // A second browser gate shares with neither.
        let other = SandboxGate::new();
        other.open();
        assert!(ok(&exchange(&cx, &rig, other.ticket(), "/other-1").await));
        assert_eq!(rig.dials(), 3, "two browser gates shared an owner");
        // A close ends the generation's owner; a reopen opens a new one.
        gate.close();
        let origin = Arc::clone(&rig.origin);
        until(&cx, "the closed generation's owner ended", || {
            origin.lock().expect("lock")[1].ended
        })
        .await;
        gate.open();
        assert!(ok(&exchange(&cx, &rig, gate.ticket(), "/browser-3").await));
        assert_eq!(rig.dials(), 4, "a reopen reused an old-generation owner");
        // The main listener still has its own.
        assert!(ok(&exchange(&cx, &rig, None, "/main-3").await));
        assert_eq!(rig.dials(), 4);
        let paths: Vec<_> = rig.origin().into_iter().map(|c| c.paths).collect();
        assert_eq!(
            paths,
            [
                vec!["/main-1", "/main-2", "/main-3"],
                vec!["/browser-1", "/browser-2"],
                vec!["/other-1"],
                vec!["/browser-3"],
            ]
        );
        let _ = rig.browser;
    });
}

/// A browser stream parked mid-HEADERS (its owner's write is pending) on a
/// shared relay: the close ends it, and nothing more reaches the origin
/// when the write could go on.
#[test]
fn a_close_stops_a_browser_stream_parked_mid_headers() {
    with_rig("h2 gate mid-headers", 33, |cx, rig, gate| async move {
        assert!(
            exchange(&cx, &rig, None, "/main")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        gate.open();
        assert!(
            exchange(&cx, &rig, gate.ticket(), "/browser-warm")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        rig.pause.arm();
        let (mut server, mut reply) = relay_one(
            &cx,
            &rig.net,
            &rig.proxy,
            &rig.browser,
            gate.ticket(),
            get("/parked"),
            None,
        );
        let pause = rig.pause.clone();
        until(&cx, "the HEADERS write parked", || pause.waiting()).await;
        let before = rig.net.handle(PEER).bytes_received();
        gate.close();
        rig.pause.disarm();
        assert_eq!(reply.join(&cx).await.expect("client"), b"");
        server.join(&cx).await.expect("relay");
        asupersync::time::sleep(cx.now(), Duration::from_millis(200)).await;
        assert_eq!(
            rig.net.handle(PEER).bytes_received(),
            before,
            "bytes reached the origin after the close"
        );
        let origin = rig.origin();
        assert!(
            origin
                .iter()
                .all(|c| !c.paths.iter().any(|p| p == "/parked")),
            "{origin:?}"
        );
        // The main listener's owner is untouched.
        assert!(
            exchange(&cx, &rig, None, "/main-after")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
    });
}

/// A browser upload parked mid-DATA: the close ends it, and no DATA reaches
/// the origin when the write could go on.
#[test]
fn a_close_stops_a_browser_upload_parked_mid_data() {
    with_rig("h2 gate mid-data", 35, |cx, rig, gate| async move {
        assert!(
            exchange(&cx, &rig, None, "/main")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
        gate.open();
        let body = vec![b'x'; 4096];
        let request = format!(
            "POST https://{ALLOWED}/upload HTTP/1.1\r\nHost: {ALLOWED}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let (mut server, mut reply) = relay_one(
            &cx,
            &rig.net,
            &rig.proxy,
            &rig.browser,
            gate.ticket(),
            request,
            Some((rig.pause.clone(), body)),
        );
        // The origin arms the pause on the upload's HEADERS: the DATA parks.
        let pause = rig.pause.clone();
        until(&cx, "the DATA write parked", || pause.waiting()).await;
        let before = rig.net.handle(PEER).bytes_received();
        gate.close();
        rig.pause.disarm();
        assert_eq!(reply.join(&cx).await.expect("client"), b"");
        server.join(&cx).await.expect("relay");
        asupersync::time::sleep(cx.now(), Duration::from_millis(200)).await;
        assert_eq!(
            rig.net.handle(PEER).bytes_received(),
            before,
            "bytes reached the origin after the close"
        );
        let origin = rig.origin();
        assert!(origin.iter().all(|c| c.body == 0), "{origin:?}");
    });
}

/// A capture store in a temporary directory (bn-23vf).
struct Store {
    dir: ProjectDir,
    supervisor: CaptureSupervisor,
    _acquired: Acquired,
    _tmp: tempfile::TempDir,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("project"));
        let acquired = dir.acquire("h2-gate-lanes").expect("project lock");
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
                clock: Arc::new(|| time::OffsetDateTime::UNIX_EPOCH),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("capture supervisor");
        Self {
            dir,
            supervisor,
            _acquired: acquired,
            _tmp: tmp,
        }
    }

    /// Every record committed, then the only flow.
    fn flow(self) -> Flow {
        let mut flows = self.flows();
        assert_eq!(flows.len(), 1, "{flows:?}");
        flows.remove(0)
    }

    /// Every record committed, then every flow.
    fn flows(self) -> Vec<Flow> {
        self.supervisor.shutdown().expect("commit capture records");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        (1..)
            .map_while(|id| reader.get(FlowId(id)).expect("read flow"))
            .collect()
    }
}

/// The flow whose request went to `path`.
fn flow_to(flows: &[Flow], path: &str) -> Flow {
    flows
        .iter()
        .find(|f| {
            f.request
                .line
                .as_ref()
                .is_some_and(|l| l.target.0.ends_with(path.as_bytes()))
        })
        .unwrap_or_else(|| panic!("no flow to {path}: {flows:#?}"))
        .clone()
}

/// bn-23vf: `flow` ended as the gate's cut before any byte of its request
/// was sent: an error tagged `browser-sandbox-unverified`, with the gate's
/// reason, not an ordinary upstream failure.
fn assert_cut_before_sending(flow: &Flow) -> String {
    assert_eq!(flow.state, FlowState::Error, "{flow:#?}");
    assert!(
        flow.annotations
            .tags
            .iter()
            .any(|t| t == "browser-sandbox-unverified"),
        "{flow:#?}"
    );
    let error = flow.error.clone().unwrap_or_default();
    assert!(error.contains("sandbox gate closed"), "{error}");
    assert!(!error.contains("may have reached the server"), "{error}");
    error
}

/// A browser exchange on `rig`'s browser context whose HTTP/2 open pauses
/// at `phase` on the lane's pooled owner; the gate closes for `cause`
/// while it waits, and the owner ends (its next read is the gate's
/// refusal). Then `meanwhile` runs, and the open goes on.
async fn open_across_a_close<M, MFut>(
    cx: &Cx,
    rig: &Rig,
    gate: &SandboxGate,
    phase: open_pause::Phase,
    cause: &CloseCause,
    meanwhile: M,
) where
    M: FnOnce() -> MFut,
    MFut: Future<Output = ()>,
{
    gate.open();
    // The lane's owner, pooled.
    let reply = exchange_on(cx, rig, gate.ticket(), "/warm").await;
    assert!(reply.starts_with(b"HTTP/1.1 204"), "{reply:?}");
    let pause = open_pause::next(phase);
    // A keep-alive request, and behind it more of the browser's pipelined
    // requests than the relay holds (`max_pipelined`, 64 KiB): while the
    // open waits the relay's watch on the client fills its buffer and
    // stops reading. From then on the task does no gated I/O, and no
    // refusal marks it.
    let mut pipelined =
        format!("GET https://{ALLOWED}/after-close HTTP/1.1\r\nHost: {ALLOWED}\r\n\r\n")
            .into_bytes();
    let body = 80 * 1024;
    pipelined.extend(
        format!(
            "POST https://{ALLOWED}/pipelined HTTP/1.1\r\nHost: {ALLOWED}\r\nContent-Length: {body}\r\n\r\n"
        )
        .into_bytes(),
    );
    pipelined.resize(pipelined.len() + body, b'x');
    let (mut server, mut reply) = relay_one(
        cx,
        &rig.net,
        &rig.proxy,
        &rig.browser,
        gate.ticket(),
        pipelined,
        None,
    );
    let reached = pause.clone();
    until(cx, "the open paused", || reached.reached()).await;
    asupersync::time::sleep(cx.now(), Duration::from_millis(50)).await;
    gate.close_for(cause);
    let origin = Arc::clone(&rig.origin);
    until(cx, "the lane's owner ended", || {
        origin.lock().expect("lock").iter().all(|c| c.ended)
    })
    .await;
    // The owner task is gone with its receiver.
    asupersync::time::sleep(cx.now(), Duration::from_millis(50)).await;
    meanwhile().await;
    pause.release();
    assert_eq!(reply.join(cx).await.expect("client"), b"");
    server.join(cx).await.expect("relay");
    let origin = rig.origin();
    assert!(
        origin.iter().all(|c| !c
            .paths
            .iter()
            .any(|p| p == "/after-close" || p == "/pipelined")),
        "{origin:?}"
    );
}

/// [`exchange`] on the browser context.
async fn exchange_on(cx: &Cx, rig: &Rig, ticket: Option<Ticket>, path: &str) -> Vec<u8> {
    let (mut server, mut reply) = relay_one(
        cx,
        &rig.net,
        &rig.proxy,
        &rig.browser,
        ticket,
        get(path),
        None,
    );
    let reply = reply.join(cx).await.expect("client");
    server.join(cx).await.expect("relay");
    reply
}

/// bn-23vf (review cr-1btk0z): a revoked browser task, draining, takes a
/// request it had already read to the lane's pooled HTTP/2 owner after the
/// owner saw the gate's cut. It does no gated I/O there, so no refusal
/// marks it; the connection itself says the gate cut it, and the flow is
/// the gate's cut, not an ordinary upstream failure.
#[test]
fn a_buffered_request_reaching_a_retired_pooled_owner_is_the_gate_s_cut() {
    let store = Store::start();
    let capture = Some(store.supervisor.handle());
    with_rig_capturing(
        "h2 gate retired owner",
        39,
        capture,
        |cx, rig, gate| async move {
            open_across_a_close(
                &cx,
                &rig,
                &gate,
                open_pause::Phase::Admission,
                &CloseCause::Unstated,
                || async {},
            )
            .await;
        },
    );
    let flows = store.flows();
    assert_cut_before_sending(&flow_to(&flows, "/after-close"));
}

/// The same, the close coming after the open was admitted on the owner
/// and before it was sent there: the owner's queue is gone, and that too
/// is the gate's cut.
#[test]
fn a_close_after_an_open_s_admission_before_its_send_is_the_gate_s_cut() {
    let store = Store::start();
    let capture = Some(store.supervisor.handle());
    with_rig_capturing(
        "h2 gate before send",
        41,
        capture,
        |cx, rig, gate| async move {
            open_across_a_close(
                &cx,
                &rig,
                &gate,
                open_pause::Phase::Send,
                &CloseCause::Unstated,
                || async {},
            )
            .await;
        },
    );
    let flows = store.flows();
    assert_cut_before_sending(&flow_to(&flows, "/after-close"));
}

/// An open queued on an owner parked mid-write (its DATA) when the gate
/// closes: the owner answers it, as it ends, as the gate's cut.
#[test]
fn an_open_queued_on_an_owner_the_gate_cuts_is_the_gate_s_cut() {
    let store = Store::start();
    let capture = Some(store.supervisor.handle());
    with_rig_capturing(
        "h2 gate queued open",
        43,
        capture,
        |cx, rig, gate| async move {
            gate.open();
            let body = vec![b'x'; 4096];
            let request = format!(
                "POST https://{ALLOWED}/upload HTTP/1.1\r\nHost: {ALLOWED}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            let (mut upload, mut upload_reply) = relay_one(
                &cx,
                &rig.net,
                &rig.proxy,
                &rig.browser,
                gate.ticket(),
                request,
                Some((rig.pause.clone(), body)),
            );
            let pause = rig.pause.clone();
            until(&cx, "the DATA write parked", || pause.waiting()).await;
            // A second browser connection takes the same owner; its open
            // waits in the owner's queue behind the parked write.
            let (mut queued, mut queued_reply) = relay_one(
                &cx,
                &rig.net,
                &rig.proxy,
                &rig.browser,
                gate.ticket(),
                get("/queued"),
                None,
            );
            asupersync::time::sleep(cx.now(), Duration::from_millis(200)).await;
            assert_eq!(rig.dials(), 1, "the second request took its own connection");
            gate.close();
            rig.pause.disarm();
            assert_eq!(queued_reply.join(&cx).await.expect("client"), b"");
            queued.join(&cx).await.expect("relay");
            assert_eq!(upload_reply.join(&cx).await.expect("client"), b"");
            upload.join(&cx).await.expect("relay");
            let origin = rig.origin();
            assert!(
                origin
                    .iter()
                    .all(|c| !c.paths.iter().any(|p| p == "/queued")),
                "{origin:?}"
            );
        },
    );
    let flows = store.flows();
    assert_cut_before_sending(&flow_to(&flows, "/queued"));
}

/// bn-23vf (review cr-1btk0z): a cut flow's reason names its own
/// generation's close, even when the next generation opened and closed for
/// another cause before the flow got to record it (here its open waits;
/// a stalled capture is the same delay).
#[test]
fn a_cut_flow_keeps_its_own_generation_s_close_cause() {
    let store = Store::start();
    let capture = Some(store.supervisor.handle());
    with_rig_capturing(
        "h2 gate own cause",
        45,
        capture,
        |cx, rig, gate| async move {
            let next = gate.clone();
            open_across_a_close(
                &cx,
                &rig,
                &gate,
                open_pause::Phase::Admission,
                &CloseCause::Census("pid 9: a renderer in seccomp mode 0".to_owned()),
                move || async move {
                    next.open();
                    next.close_for(&CloseCause::Ended);
                },
            )
            .await;
        },
    );
    let flows = store.flows();
    let error = assert_cut_before_sending(&flow_to(&flows, "/after-close"));
    assert!(
        error.contains("pid 9: a renderer in seccomp mode 0"),
        "{error}"
    );
    assert!(!error.contains("the browser is ending"), "{error}");
}

/// bn-23vf: a browser stream waits for its answer on an upstream HTTP/2
/// connection when the gate closes. The connection ends at once, and so
/// does the flow: `interrupted` (its HEADERS reached the origin), tagged
/// `browser-sandbox-unverified`, with the gate's reason; never left `live`.
#[test]
fn a_close_ends_a_browser_stream_awaiting_its_answer_as_the_gate_s_cut() {
    let store = Store::start();
    let capture = Some(store.supervisor.handle());
    with_rig_capturing(
        "h2 gate awaiting",
        37,
        capture,
        |cx, rig, gate| async move {
            gate.open();
            let (mut server, mut reply) = relay_one(
                &cx,
                &rig.net,
                &rig.proxy,
                &rig.browser,
                gate.ticket(),
                get("/hold"),
                None,
            );
            let origin = Arc::clone(&rig.origin);
            until(&cx, "the origin has the request", || {
                origin
                    .lock()
                    .expect("lock")
                    .iter()
                    .any(|c| c.paths.iter().any(|p| p == "/hold"))
            })
            .await;
            let t0 = cx.now().as_nanos();
            gate.close();
            assert_eq!(reply.join(&cx).await.expect("client"), b"");
            server.join(&cx).await.expect("relay");
            let took = Duration::from_nanos(cx.now().as_nanos() - t0);
            assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
        },
    );
    let flow = store.flow();
    assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
    assert!(
        flow.annotations
            .tags
            .iter()
            .any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    let error = flow.error.unwrap_or_default();
    assert!(error.contains("sandbox gate closed"), "{error}");
    assert!(error.contains("may have reached the server"), "{error}");
}

/// bn-23vf (review cr-1btk0z): a browser stream over an upstream HTTP/2
/// connection is answered whole; the store has room for every record of
/// its flow but its end, which waits; the gate closes as the browser ends,
/// and the store frees 5 s later. The flow ends as the gate's cut, naming
/// the ending it interrupted, never `live` and never the ordinary end
/// committed after the close.
#[test]
fn a_browser_stream_whose_end_alone_waits_as_the_gate_closes_ends_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let store = Store::start();
    let capture = Some(store.supervisor.handle());
    with_rig_capturing(
        "h2 gate end waits",
        38,
        capture,
        |cx, rig, gate| async move {
            gate.open();
            stall::hold_ends();
            let (mut server, mut reply) = relay_one(
                &cx,
                &rig.net,
                &rig.proxy,
                &rig.browser,
                gate.ticket(),
                get("/ok"),
                None,
            );
            asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
            gate.close_for(&CloseCause::Ended);
            asupersync::time::sleep(cx.now(), Duration::from_secs(5)).await;
            stall::release();
            let _ = reply.join(&cx).await.expect("client");
            server.join(&cx).await.expect("relay");
        },
    );
    let flow = store.flow();
    assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
    assert!(
        flow.annotations
            .tags
            .iter()
            .any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    let error = flow.error.unwrap_or_default();
    assert!(error.contains("the browser is ending"), "{error}");
    assert!(error.contains("may have reached the server"), "{error}");
    assert!(
        error.contains("as the exchange was ending (complete)"),
        "{error}"
    );
}
