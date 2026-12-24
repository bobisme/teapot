//! CONNECT, interception, tunnel, early `ClientHello`, close without `close_notify`
//! (bn-3cn).
//!
//! Every lab scenario runs `connect::serve` on the lab runtime with virtual
//! time: the client and the origins are on teapot-lab's `VirtualNet` (byte
//! counting, every dial in its ledger, faults per connection end), names come
//! from `ScriptedResolver`, the connector and the gate are the production
//! ones, the teapot CA and the origin's CA are Ed25519 roots minted by the
//! engine's own minter (fixed sizes, so schedules are seed-determined). A
//! small front reads the `CONNECT` head with teapot-core's parser, as the
//! HTTP/1 loop (bn-2g9) will, and hands the request and its leftover bytes
//! to `connect::serve`. What runs inside the tunnel is [`Forward`], a test
//! stand-in for the HTTP/1 loop behind the `InnerHttp` seam that forwards
//! each request through the connector, or the production `Http1Loop`.
//!
//! A run that leaves a task behind fails: the lab driver requires every task
//! to finish and the runtime to be quiescent.
//!
//! The last test is the real one: loopback sockets, a real rustls client on
//! a std thread, and the testbed's TLS origin.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::tls::{TlsAcceptor, TlsConnector, TlsStream};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind as HeadKind};
use teapot_core::codec::limits::Limits;
use teapot_core::flow::{
    ConnectionFacts, FlowId, FlowState, Provenance, Scheme, Timing, TunnelSummary,
};
use teapot_core::names::canonical::WireHost;
use teapot_engine::browser::gate::{GateChecked, SandboxGate, gated};
use teapot_engine::ca::authority::{CaSubject, CertificateAuthority};
use teapot_engine::ca::mint::{LeafName, RingKeys};
use teapot_engine::ca::resolver::{Minter, MinterParts};
use teapot_engine::ca::serial::OsRandom;
use teapot_engine::clock::{ClockTimeProvider, SharedClock};
use teapot_engine::connect::{
    self, ConnectEnv, ConnectOutcome, ConnectRequest, InnerConn, InnerHttp, Route,
};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Ended, MinterSlot};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::pipeline::capture::{CaptureSource, RecordSink, SinkClosed};
use teapot_engine::relay::http1::Http1Loop;
use teapot_engine::stream::{
    ConnStream, Position, ReadVerdict, classify_read_error, read_some, write_all,
};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::{FailureKind, InterceptSettings, Interception};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::tunnel::TunnelEnd;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings, Target};
use teapot_engine::upstream::dial::Dial;
use teapot_engine::upstream::gate_hook::Admit;
use teapot_engine::upstream::resolve::{PinTable, PinnedFirst, Resolve};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{ConnSel, End, NetListener, VirtualNet};
use teapot_store::record::{FlowStart, Record};
use teapot_test_support::sock::bounded_within;

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const STRANGER_IP: &str = "198.51.100.9";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(7);
const IDLE_TIMEOUT: Duration = Duration::from_secs(11);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(13);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
/// Lab steps for one scenario: TLS on both legs costs more than the default.
const MAX_STEPS: u64 = 400_000;

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().expect("ip"), port)
}

fn proxy_addr() -> SocketAddr {
    sock("127.0.0.1", 8080)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lab(name: &str) -> Lab {
    Lab::new(name).max_steps(MAX_STEPS)
}

// ---- capture ------------------------------------------------------------------

/// Everything recorded, in order.
#[derive(Debug, Clone)]
enum Captured {
    Start(FlowId, Box<FlowStart>),
    Record(Box<Record>),
}

/// An in-memory store queue.
#[derive(Debug, Clone, Default)]
struct MemCapture {
    log: Arc<Mutex<Vec<Captured>>>,
    next: Arc<AtomicU64>,
}

impl RecordSink for MemCapture {
    fn start_flow(
        &self,
        start: FlowStart,
    ) -> impl Future<Output = Result<FlowId, SinkClosed>> + std::marker::Send + '_ {
        let id = FlowId(self.next.fetch_add(1, Ordering::SeqCst) + 1);
        lock(&self.log).push(Captured::Start(id, Box::new(start)));
        std::future::ready(Ok(id))
    }

    fn send(
        &self,
        record: Record,
    ) -> impl Future<Output = Result<(), SinkClosed>> + std::marker::Send + '_ {
        lock(&self.log).push(Captured::Record(Box::new(record)));
        std::future::ready(Ok(()))
    }
}

impl CaptureSource for MemCapture {
    type Sink = Self;

    fn flow_sink(&self) -> Option<Self> {
        Some(self.clone())
    }
}

/// One recorded `CONNECT` flow, folded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Flow {
    destination: Option<String>,
    request_line: String,
    tags: Vec<String>,
    state: Option<FlowState>,
    error: Option<String>,
    tunnel: Option<TunnelSummary>,
    server_addr: Option<SocketAddr>,
}

impl MemCapture {
    fn flows(&self) -> Vec<Flow> {
        let mut flows: Vec<(FlowId, Flow)> = Vec::new();
        for item in lock(&self.log).iter() {
            match item {
                Captured::Start(id, start) => flows.push((
                    *id,
                    Flow {
                        destination: start
                            .destination
                            .as_ref()
                            .map(|d| format!("{}://{}:{}", d.scheme, d.host, d.port)),
                        ..Flow::default()
                    },
                )),
                Captured::Record(record) => {
                    let Some(id) = record.flow() else { continue };
                    let Some((_, flow)) = flows.iter_mut().find(|(i, _)| *i == id) else {
                        continue;
                    };
                    match &**record {
                        Record::Head(head) => {
                            let raw = String::from_utf8_lossy(&head.raw_head).into_owned();
                            raw.lines()
                                .next()
                                .unwrap_or_default()
                                .clone_into(&mut flow.request_line);
                        }
                        Record::Annotate(a) => {
                            if let teapot_store::record::AnnotationChange::AddTag(t) = &a.change {
                                flow.tags.push(t.clone());
                            }
                        }
                        Record::FlowUpdate(u) => {
                            if let Some(c) = &u.connection {
                                flow.server_addr = c.server_addr;
                            }
                        }
                        Record::FlowEnd(end) => {
                            flow.state = Some(end.state);
                            flow.error.clone_from(&end.error);
                            flow.tunnel = end.tunnel;
                        }
                        _ => {}
                    }
                }
            }
        }
        flows.into_iter().map(|(_, f)| f).collect()
    }
}

// ---- the HTTP/1 loop stand-in ------------------------------------------------------

/// Reads one head from `stream` with teapot-core's parser. `None` on end of
/// stream or error before a head.
async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    kind: HeadKind,
    pending: &mut Vec<u8>,
) -> Result<Option<teapot_core::codec::head::Head>, io::Error> {
    let mut parser = HeadParser::new(kind, Limits::default());
    let mut chunk = vec![0_u8; 8192];
    loop {
        if !pending.is_empty() {
            match parser.feed(pending) {
                Feed::NeedMore => pending.clear(),
                Feed::Done(done) => {
                    *pending = done.leftover;
                    return match done.event {
                        Event::Head(head) => Ok(Some(*head)),
                        other => Err(io::Error::other(format!("not a head: {other:?}"))),
                    };
                }
            }
        }
        match read_some(stream, &mut chunk).await? {
            0 => return Ok(None),
            n => pending.extend_from_slice(&chunk[..n]),
        }
    }
}

fn content_length(head: &teapot_core::codec::head::Head) -> usize {
    head.headers
        .get(b"content-length")
        .and_then(|v| std::str::from_utf8(v.trim_ascii()).ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Reads a response: status and body (`Content-Length` only).
async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<(u16, Vec<u8>)> {
    let mut pending = Vec::new();
    let head = read_head(stream, HeadKind::Response, &mut pending)
        .await?
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    let status = head
        .start
        .status_line()
        .map(|s| s.status)
        .ok_or_else(|| io::Error::other("no status line"))?;
    let length = content_length(&head);
    let mut chunk = vec![0_u8; 4096];
    while pending.len() < length {
        match read_some(stream, &mut chunk).await? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => pending.extend_from_slice(&chunk[..n]),
        }
    }
    pending.truncate(length);
    Ok((status, pending))
}

/// What runs inside the tunnel: a minimal HTTP/1 loop that forwards each
/// request (head only) through the connector to the tunnel's target, and
/// records the connection facts it was given.
struct Forward<R, D: Dial> {
    connector: Arc<Connector<R, D>>,
    seen: Mutex<Vec<InnerConn>>,
}

impl<R: Resolve, D: Dial> Forward<R, D> {
    async fn run<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        cx: &Cx,
        mut stream: S,
        conn: &InnerConn,
    ) -> Ended {
        let target = Target::new(conn.scheme, conn.target.host.clone(), conn.target.port);
        let mut pending = Vec::new();
        loop {
            let head = match read_head(&mut stream, HeadKind::Request, &mut pending).await {
                Ok(Some(head)) => head,
                Ok(None) => return Ended::Clean,
                Err(e) => {
                    return match classify_read_error(&e, Position::Boundary) {
                        ReadVerdict::CleanEnd => Ended::Clean,
                        ReadVerdict::Cancelled => Ended::Cancelled,
                        _ => Ended::ClientGone,
                    };
                }
            };
            let Ok(mut upstream) = self.connector.connect(cx, &target).await else {
                let _ = write_all(
                    &mut stream,
                    b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n",
                )
                .await;
                return Ended::Clean;
            };
            if write_all(&mut upstream.stream, &head.raw).await.is_err() {
                return Ended::Clean;
            }
            let Ok((status, body)) = read_response(&mut upstream.stream).await else {
                return Ended::Clean;
            };
            // Not pooled: a pooled connection would keep the origin
            // waiting after the scenario ends.
            drop(upstream);
            let reply = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            if write_all(&mut stream, reply.as_bytes()).await.is_err()
                || write_all(&mut stream, &body).await.is_err()
            {
                return Ended::ClientGone;
            }
        }
    }
}

/// The inner loop of a scenario.
enum Inner<R, D: Dial> {
    Forward(Forward<R, D>),
    Standin,
}

impl<R2: Resolve + 'static, D2: Dial> InnerHttp for Inner<R2, D2> {
    async fn serve_http1<S, R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        stream: S,
        conn: InnerConn,
    ) -> Ended
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        match self {
            Self::Forward(f) => {
                lock(&f.seen).push(conn.clone());
                f.run(cx, stream, &conn).await
            }
            Self::Standin => Http1Loop.serve_http1(cx, ctx, stream, conn).await,
        }
    }
}

impl<R, D: Dial> Inner<R, D> {
    fn seen(&self) -> Vec<InnerConn> {
        match self {
            Self::Forward(f) => lock(&f.seen).clone(),
            Self::Standin => Vec::new(),
        }
    }
}

// ---- the world ----------------------------------------------------------------

/// A root and a minter for it, Ed25519.
fn ed_minter(clock: &LabClock) -> (Arc<Minter>, CertificateDer<'static>) {
    let ca = CertificateAuthority::generate(
        &CaSubject::new("lab"),
        &RingKeys::ed25519(),
        &OsRandom,
        teapot_engine::clock::Clock::now_utc(clock),
    )
    .expect("root");
    let root = ca.cert_der().clone();
    let parts = MinterParts {
        keys: RingKeys::ed25519().shared(),
        ..MinterParts::production(clock.shared())
    };
    (Arc::new(Minter::new(Arc::new(ca), parts)), root)
}

/// The origin's TLS acceptor: leaves for any name, or `APP_IP` with no SNI.
fn origin_acceptor(minter: &Arc<Minter>) -> TlsAcceptor {
    let mut config = minter.base_server_config().expect("base");
    config.cert_resolver = minter.resolver(Some(LeafName::Ip(APP_IP.parse().expect("ip"))));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::new(config)
}

fn client_config(root: Option<&CertificateDer<'static>>, clock: &SharedClock) -> Arc<ClientConfig> {
    client_config_with(teapot_tls::provider(), root, clock)
}

fn client_config_with(
    provider: Arc<CryptoProvider>,
    root: Option<&CertificateDer<'static>>,
    clock: &SharedClock,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    if let Some(root) = root {
        roots.add(root.clone()).expect("root");
    }
    let time = ClockTimeProvider::new(clock.clone()).into_provider();
    let mut config = ClientConfig::builder_with_details(provider, time)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// A pass valid around the lab's base date: `APP_IP` port 443, for `APP`
/// only.
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "connect-lab"
name = "connect lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = [443]
names = ["{APP}"]
"#
    )
}

type LabResolver = PinnedFirst<ScriptedResolver>;

struct World {
    net: VirtualNet,
    clock: LabClock,
    ctx: ConnContext<LabResolver, VirtualNet>,
    gate: Gate,
    connector: Arc<Connector<LabResolver, VirtualNet>>,
    interception: Interception,
    capture: MemCapture,
    inner: Inner<LabResolver, VirtualNet>,
    minter: Arc<Minter>,
    teapot_root: CertificateDer<'static>,
    _dir: Option<tempfile::TempDir>,
}

#[derive(Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a test world, each read once"
)]
struct Setup {
    /// Attach the pass, with relay `block`.
    pass: bool,
    /// `pass.required` with no pass.
    required: bool,
    /// Put a minter in the slot.
    ca: bool,
    /// Inside: [`Forward`] or the production stand-in.
    standin: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            pass: false,
            required: false,
            ca: true,
            standin: false,
        }
    }
}

impl World {
    #[allow(
        clippy::too_many_lines,
        reason = "builds one test world in order; splitting it hides the wiring"
    )]
    fn new(setup: Setup) -> Arc<Self> {
        let net = VirtualNet::new();
        let clock = LabClock::default();
        let (minter, teapot_root) = ed_minter(&clock);
        let (origin_minter, origin_root) = ed_minter(&clock);
        net.peer(
            sock(APP_IP, 443),
            Peer::http(
                HttpPeer::new()
                    .respond(OK)
                    .tls(origin_acceptor(&origin_minter)),
            ),
        );
        net.peer(sock(APP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
        net.peer(
            sock(APP_IP, 22),
            Peer::handler(|_cx, conn| async move {
                // Echo, then close when the client does.
                let mut s = conn.stream;
                let mut buf = vec![0_u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            }),
        );
        let app: IpAddr = APP_IP.parse().expect("ip");
        let scripted = ScriptedResolver::new()
            .script(APP, [Step::answer([app])])
            .script("api.example.test", [Step::answer([app])])
            .script("other.example.test", [Step::answer([app])])
            .script(
                "stranger.example.test",
                [Step::answer([STRANGER_IP.parse().expect("ip")])],
            );
        let resolver = Arc::new(PinnedFirst::new(PinTable::new(), scripted));
        let settings = if setup.pass {
            GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            }
        } else {
            GateSettings {
                required: setup.required,
                ..GateSettings::default()
            }
        };
        let (gate, dir) = if setup.pass {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("lab.pass.toml");
            std::fs::write(&path, pass_text()).expect("write pass");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            let loaded = hallpass::load(&path).expect("load pass");
            (Gate::bound(loaded, settings, clock.shared()), Some(dir))
        } else {
            (Gate::unbound(settings, clock.shared()), None)
        };
        let admit: Arc<dyn Admit> = Arc::new(gate.clone());
        let connector = Arc::new(Connector::new(ConnectorParts {
            resolver: Arc::clone(&resolver),
            dialer: Arc::new(net.clone()),
            admit,
            tls: Some(
                UpstreamTls::new(
                    clock.shared(),
                    &TrustSettings::only(vec![origin_root.to_vec()]),
                )
                .expect("upstream tls"),
            ),
            insecure: InsecurePolicy::strict(),
            clock: clock.shared(),
            settings: ConnectorSettings::default(),
        }));
        let ctx = ConnContext {
            // The production loop inside the tunnel relays through the
            // scenario's gate and connector.
            gate: Arc::new(gate.clone()),
            connector: Arc::clone(&connector),
            minter: Arc::new(if setup.ca {
                MinterSlot::new(Arc::clone(&minter))
            } else {
                MinterSlot::default()
            }),
            ..ConnContext::new(
                clock.shared(),
                resolver,
                Arc::new(net.clone()),
                ConnSettings {
                    upstream_timeout: UPSTREAM_TIMEOUT,
                    ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
                },
            )
        };
        let inner = if setup.standin {
            Inner::Standin
        } else {
            Inner::Forward(Forward {
                connector: Arc::clone(&connector),
                seen: Mutex::new(Vec::new()),
            })
        };
        Arc::new(Self {
            net,
            clock,
            ctx,
            gate,
            connector,
            interception: Interception::new(InterceptSettings {
                handshake_timeout: HANDSHAKE_TIMEOUT,
            }),
            capture: MemCapture::default(),
            inner,
            minter,
            teapot_root,
            _dir: dir,
        })
    }

    fn client_config(&self, trusting: bool) -> Arc<ClientConfig> {
        client_config(trusting.then_some(&self.teapot_root), &self.clock.shared())
    }
}

/// What the proxy side of one connection saw.
#[derive(Debug, Clone)]
struct ProxySide {
    leftover: usize,
    outcome: ConnectOutcome,
    /// Virtual time from the head to the end, in milliseconds.
    millis: u64,
}

/// The front: reads the `CONNECT` head as the HTTP/1 loop would, then hands
/// it over.
async fn front<S: ConnStream>(cx: &Cx, w: &World, mut stream: S, remote: SocketAddr) -> ProxySide {
    let mut leftover = Vec::new();
    let head = read_head(&mut stream, HeadKind::Request, &mut leftover)
        .await
        .expect("read head")
        .expect("a head");
    let started = cx.now();
    let request = head.into_request(Timing::starting(teapot_engine::clock::Clock::now_utc(
        &w.clock,
    )));
    let facts = ConnectionFacts {
        client_addr: Some(remote),
        listener_addr: Some(proxy_addr()),
        ..ConnectionFacts::default()
    };
    let env = ConnectEnv {
        gate: &w.gate,
        tunnels: &*w.connector,
        interception: &w.interception,
        inner: &w.inner,
        capture: &w.capture,
    };
    let left = leftover.len();
    let outcome = connect::serve(
        cx,
        &w.ctx,
        &env,
        stream,
        ConnectRequest {
            request,
            leftover,
            facts,
            provenance: Provenance::Relayed,
        },
    )
    .await;
    ProxySide {
        leftover: left,
        outcome,
        millis: cx.now().duration_since(started) / 1_000_000,
    }
}

/// Serves `connections` connections on the proxy listener, one after the
/// other, as a task.
fn spawn_proxy(
    cx: &Cx,
    w: &Arc<World>,
    listener: NetListener,
    connections: usize,
) -> asupersync::runtime::TaskHandle<Vec<ProxySide>> {
    let w = Arc::clone(w);
    cx.spawn(move |scx| async move {
        name_task(&scx, "proxy");
        let mut out = Vec::new();
        for _ in 0..connections {
            let (stream, remote) = listener.accept().await.expect("accept");
            out.push(Box::pin(front(&scx, &w, stream, remote)).await);
        }
        out
    })
    .expect("spawn proxy")
}

// ---- the client ---------------------------------------------------------------

fn connect_head(authority: &str, host: bool) -> Vec<u8> {
    let host = if host {
        format!("Host: {authority}\r\n")
    } else {
        String::new()
    };
    format!("CONNECT {authority} HTTP/1.1\r\n{host}\r\n").into_bytes()
}

/// A client stream that sends the `CONNECT` head in the same write as its
/// first bytes (the `ClientHello`) and swallows the proxy's `200` reply
/// before handing reads to TLS. With no head it is a pass-through.
struct Early<S> {
    inner: S,
    head: Option<Vec<u8>>,
    backlog: Vec<u8>,
    reply: Option<Vec<u8>>,
    rest: Vec<u8>,
}

impl<S> Early<S> {
    fn new(inner: S, head: Option<Vec<u8>>) -> Self {
        let reply = head.as_ref().map(|_| Vec::new());
        Self {
            inner,
            head,
            backlog: Vec::new(),
            reply,
            rest: Vec::new(),
        }
    }
}

impl<S: AsyncWrite + Unpin> Early<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.backlog.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.backlog) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => drop(self.backlog.drain(..n)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Early<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(acc) = &mut this.reply {
            if let Some(end) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                if !acc.starts_with(b"HTTP/1.1 200 ") {
                    return Poll::Ready(Err(io::Error::other(
                        String::from_utf8_lossy(acc).into_owned(),
                    )));
                }
                this.rest = acc.split_off(end + 4);
                this.reply = None;
                break;
            }
            let mut tmp = [0_u8; 512];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                Poll::Ready(Ok(())) => acc.extend_from_slice(rb.filled()),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.rest.is_empty() {
            let n = this.rest.len().min(buf.remaining());
            buf.put_slice(&this.rest[..n]);
            this.rest.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Early<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(mut head) = this.head.take() {
            head.extend_from_slice(buf);
            this.backlog = head;
            return match this.drain(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Ready(Ok(buf.len())),
            };
        }
        match this.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_write(cx, buf),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// How the client sends its `CONNECT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Send {
    /// Head, wait for `200`, then TLS.
    Waiting,
    /// Head and `ClientHello` in one write.
    Early,
}

/// Writes the head and reads the proxy's answer head; returns it.
async fn send_connect<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, head: &[u8]) -> Vec<u8> {
    write_all(stream, head).await.expect("write CONNECT");
    let mut got = Vec::new();
    let mut byte = [0_u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        match read_some(stream, &mut byte).await {
            Ok(1) => got.push(byte[0]),
            _ => break,
        }
    }
    got
}

type ClientTls = TlsStream<Early<teapot_lab::vnet::NetStream>>;

/// Opens a tunnel to `authority` and runs TLS in it for `sni`.
async fn tls_client(
    w: &World,
    authority: &str,
    sni: &str,
    config: Arc<ClientConfig>,
    send: Send,
    host_header: bool,
) -> Result<ClientTls, asupersync::tls::TlsError> {
    let mut stream = w.net.client(proxy_addr()).expect("client");
    let head = connect_head(authority, host_header);
    let early = match send {
        Send::Waiting => {
            let reply = send_connect(&mut stream, &head).await;
            assert_eq!(reply, connect::ESTABLISHED, "the reply is exactly the 200");
            Early::new(stream, None)
        }
        Send::Early => Early::new(stream, Some(head)),
    };
    TlsConnector::new((*config).clone())
        .connect(sni, early)
        .await
}

async fn get<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str) -> (u16, Vec<u8>) {
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    write_all(stream, request.as_bytes())
        .await
        .expect("write GET");
    read_response(stream).await.expect("response")
}

/// The DNS (or IP) names of the client's view of the leaf.
fn leaf_names(tls: &ClientTls) -> Vec<String> {
    let chain = tls.peer_certificate_chain_der().expect("chain");
    let (_, leaf) = x509_parser::parse_x509_certificate(&chain[0]).expect("leaf");
    let san = leaf
        .subject_alternative_name()
        .expect("san ext")
        .expect("san");
    san.value
        .general_names
        .iter()
        .map(|n| match n {
            x509_parser::extensions::GeneralName::DNSName(d) => (*d).to_owned(),
            x509_parser::extensions::GeneralName::IPAddress(ip) => format!("ip:{ip:?}"),
            other => format!("{other:?}"),
        })
        .collect()
}

// ---- the core scenario ----------------------------------------------------------

/// What the core scenario shows, compared across runs of one seed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CoreTrace {
    status: u16,
    body: Vec<u8>,
    leaf: Vec<String>,
    route: Route,
    ended: Ended,
    scheme: Scheme,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    authority: Option<Vec<u8>>,
    handshakes: (u64, u64),
    minted: u64,
    origin_sni: Option<String>,
    origin_requests: usize,
}

/// CONNECT, TLS, GET, close without `close_notify`.
async fn core(cx: Cx, authority: &'static str, sni: &'static str) -> CoreTrace {
    let w = World::new(Setup::default());
    let peers = w.net.start(&cx).expect("peers");
    let listener = w.net.listen(proxy_addr());
    let mut proxy = spawn_proxy(&cx, &w, listener, 1);
    let mut tls = tls_client(
        &w,
        authority,
        sni,
        w.client_config(true),
        Send::Waiting,
        true,
    )
    .await
    .expect("handshake");
    let leaf = leaf_names(&tls);
    let (status, body) = get(&mut tls, sni).await;
    // Close without close_notify: drop the stream.
    drop(tls);
    let side = proxy.join(&cx).await.expect("proxy").remove(0);
    peers.stop(&cx).await;
    let seen = w.inner.seen().remove(0);
    let tls_facts = seen.facts.client_tls.clone().expect("client tls facts");
    let counts = w.ctx.counters.snapshot().tls;
    let origin = w.net.handle(sock(APP_IP, 443)).connections();
    CoreTrace {
        status,
        body,
        leaf,
        route: side.outcome.route,
        ended: side.outcome.ended,
        scheme: seen.scheme,
        sni: tls_facts.sni,
        alpn: tls_facts.alpn.map(teapot_core::flow::WireBytes::into_vec),
        authority: seen
            .facts
            .connect_authority
            .map(teapot_core::flow::WireBytes::into_vec),
        handshakes: (counts.client_handshakes, counts.client_failures),
        minted: w.minter.minted(),
        origin_sni: origin.first().and_then(|c| c.sni.clone()),
        origin_requests: origin.iter().map(|c| c.requests.len()).sum(),
    }
}

#[test]
fn https_through_connect_for_a_name() {
    let run = lab("connect name").run(1, |cx| core(cx, "app.example.test:443", APP));
    let t = run.output;
    assert_eq!((t.status, t.body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(t.leaf, vec![APP.to_owned()], "the leaf names the host");
    assert_eq!(t.route, Route::Intercepted);
    assert_eq!(
        t.ended,
        Ended::Clean,
        "no close_notify between requests is clean"
    );
    assert_eq!(t.scheme, Scheme::Https);
    assert_eq!(t.sni.as_deref(), Some(APP));
    assert_eq!(t.alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(t.authority.as_deref(), Some(&b"app.example.test:443"[..]));
    assert_eq!(t.handshakes, (1, 0));
    assert_eq!(t.minted, 1);
    assert_eq!(
        t.origin_sni.as_deref(),
        Some(APP),
        "the origin was asked for the host"
    );
    assert_eq!(t.origin_requests, 1);
}

#[test]
fn https_through_connect_for_a_bare_ip() {
    let run = lab("connect ip").run(2, |cx| core(cx, "192.0.2.10:443", APP_IP));
    let t = run.output;
    assert_eq!((t.status, t.body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(t.leaf.len(), 1);
    assert!(
        t.leaf[0].starts_with("ip:"),
        "an IP SAN, not DNS: {:?}",
        t.leaf
    );
    assert_eq!(t.route, Route::Intercepted);
    assert_eq!(t.sni, None, "TLS carries no address as SNI");
    assert_eq!(t.origin_sni, None);
    assert_eq!(t.origin_requests, 1);
}

#[test]
fn the_core_scenario_is_decided_by_the_seed() {
    let lab = lab("connect core").workers(2);
    SeedLoop::new(0..6).check(|seed| lab.run(seed, |cx| core(cx, "app.example.test:443", APP)));
}

// ---- early ClientHello ----------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Variant {
    OneWrite,
    SplitInHead,
    SplitInHello,
}

#[test]
fn every_early_hello_variant_completes_the_handshake() {
    let head_len = connect_head("app.example.test:443", true).len() as u64;
    for (seed, variant) in [
        Variant::OneWrite,
        Variant::SplitInHead,
        Variant::SplitInHello,
    ]
    .into_iter()
    .enumerate()
    {
        let run = lab("early hello").run(seed as u64, move |cx| async move {
            let w = World::new(Setup::default());
            let cut = match variant {
                Variant::OneWrite => None,
                Variant::SplitInHead => Some(head_len / 2),
                Variant::SplitInHello => Some(head_len + 10),
            };
            if let Some(cut) = cut {
                // The proxy's reads end exactly at the cut.
                let plan = FaultPlan::new().read(DirPlan::new().cut_at(cut));
                w.net.fault(proxy_addr(), End::Far, ConnSel::Nth(0), plan);
            }
            let peers = w.net.start(&cx).expect("peers");
            let listener = w.net.listen(proxy_addr());
            let mut proxy = spawn_proxy(&cx, &w, listener, 1);
            let mut tls = tls_client(
                &w,
                "app.example.test:443",
                APP,
                w.client_config(true),
                Send::Early,
                true,
            )
            .await
            .expect("handshake");
            let (status, _) = get(&mut tls, APP).await;
            drop(tls);
            let side = proxy.join(&cx).await.expect("proxy").remove(0);
            peers.stop(&cx).await;
            (status, side)
        });
        let (status, side) = run.output;
        assert_eq!(status, 200, "{variant:?}");
        assert_eq!(side.outcome.route, Route::Intercepted, "{variant:?}");
        match variant {
            // The whole hello came with the head.
            Variant::OneWrite | Variant::SplitInHead => {
                assert!(side.leftover > 100, "{variant:?}: {}", side.leftover);
            }
            Variant::SplitInHello => assert_eq!(side.leftover, 10, "{variant:?}"),
        }
    }
}

// ---- the key exchange (bn-3mmjy) -------------------------------------------------

/// One intercepted request from a client with only `groups`, in that order,
/// sent as `how`, the proxy's reads cut as `plan` says, on a browser's gated
/// listener when `browser`: the status, and the group the client agreed on
/// with teapot.
fn intercepted_with(
    seed: u64,
    groups: Vec<NamedGroup>,
    how: Send,
    plan: Option<DirPlan>,
    browser: bool,
) -> (u16, Option<NamedGroup>) {
    let run = lab("client key exchange").run(seed, move |cx| async move {
        let w = World::new(Setup::default());
        if let Some(plan) = plan {
            let plan = FaultPlan::new().read(plan);
            w.net.fault(proxy_addr(), End::Far, ConnSel::Nth(0), plan);
        }
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let served = Arc::clone(&w);
        // As the engine's listener serves a browser: the stream behind the
        // open gate, the task under its ticket.
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket();
        let mut proxy = cx
            .spawn(move |scx| async move {
                name_task(&scx, "proxy");
                let (stream, remote) = listener.accept().await.expect("accept");
                if browser {
                    let front = front(&scx, &served, GateChecked(stream), remote);
                    gated(ticket, Box::pin(front))
                        .await
                        .expect("the gate stays open")
                } else {
                    Box::pin(front(&scx, &served, stream, remote)).await
                }
            })
            .expect("spawn proxy");
        let mut provider = (*teapot_tls::provider()).clone();
        provider.kx_groups = groups
            .iter()
            .map(|name| {
                let all = teapot_tls::provider();
                let found = all.kx_groups.iter().find(|g| g.name() == *name);
                *found.expect("a group the provider has")
            })
            .collect();
        let config =
            client_config_with(Arc::new(provider), Some(&w.teapot_root), &w.clock.shared());
        let mut tls = tls_client(&w, "app.example.test:443", APP, config, how, true)
            .await
            .expect("handshake");
        let group = tls.negotiated_key_exchange_group();
        let (status, _) = get(&mut tls, APP).await;
        drop(tls);
        let side = proxy.join(&cx).await.expect("proxy");
        assert_eq!(side.outcome.route, Route::Intercepted);
        peers.stop(&cx).await;
        (status, group)
    });
    run.output
}

/// A client that offers the post-quantum group to teapot gets it, whatever
/// else it offers first; a client without it is served with what it has.
#[test]
fn a_client_gets_the_strongest_group_it_offers() {
    use NamedGroup::{X25519, X25519MLKEM768, secp256r1, secp384r1};
    for (seed, offers, agreed) in [
        (1, vec![X25519MLKEM768, X25519], X25519MLKEM768),
        (2, vec![X25519, X25519MLKEM768], X25519MLKEM768),
        (3, vec![X25519], X25519),
        (4, vec![secp256r1], secp256r1),
        (5, vec![secp384r1], secp384r1),
        // The first hello has a share for X25519 only: a HelloRetryRequest.
        (6, vec![X25519, secp256r1, secp384r1], secp384r1),
    ] {
        for browser in [false, true] {
            assert_eq!(
                intercepted_with(seed, offers.clone(), Send::Waiting, None, browser),
                (200, Some(agreed)),
                "a client with {offers:?}, a gated browser: {browser}"
            );
        }
    }
}

/// A hello with a post-quantum share is larger than one TCP segment (1460
/// bytes on Ethernet), so it often arrives in parts. Cut at each boundary a
/// reader could trip on, and byte by byte, after the head and on its own.
#[test]
fn a_post_quantum_hello_in_pieces_is_read_whole() {
    let head = connect_head("app.example.test:443", true).len() as u64;
    let offers = || vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519];
    let agreed = (200, Some(NamedGroup::X25519MLKEM768));
    // Into the hello: the record header, the handshake header, the random,
    // one segment, and just past it.
    for (seed, at) in [1, 4, 5, 6, 9, 11, 43, 1000, 1220, 1459, 1460]
        .into_iter()
        .enumerate()
    {
        for send in [Send::Early, Send::Waiting] {
            let plan = DirPlan::new().cut_at(head + at);
            assert_eq!(
                intercepted_with(seed as u64, offers(), send, Some(plan), false),
                agreed,
                "cut {at} bytes into the hello, {send:?}"
            );
        }
    }
    let plan = DirPlan::new().one_byte_at_a_time();
    assert_eq!(
        intercepted_with(99, offers(), Send::Early, Some(plan), true),
        agreed,
        "one byte at a time, through a browser's gate"
    );
}

// ---- plain HTTP and raw tunnels -----------------------------------------------------

#[test]
fn plain_http_inside_connect_goes_to_the_http_loop() {
    let run = lab("plain http").run(3, |cx| async move {
        let w = World::new(Setup::default());
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut stream = w.net.client(proxy_addr()).expect("client");
        // Head and request in one write: the request is the leftover.
        let mut bytes = connect_head("app.example.test:80", true);
        bytes.extend_from_slice(b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
        write_all(&mut stream, &bytes).await.expect("write");
        let mut early = Early::new(stream, Some(Vec::new()));
        let (status, body) = read_response(&mut early).await.expect("response");
        drop(early);
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        let seen = w.inner.seen();
        let origin = w.net.handle(sock(APP_IP, 80)).requests();
        (
            status,
            body,
            side,
            seen,
            origin.len(),
            w.ctx.counters.snapshot().tls.client_handshakes,
        )
    });
    let (status, body, side, seen, origin_requests, handshakes) = run.output;
    assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(side.outcome.route, Route::PlainHttp);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].scheme, Scheme::Http);
    assert!(seen[0].facts.client_tls.is_none());
    assert_eq!(origin_requests, 1);
    assert_eq!(handshakes, 0);
}

#[test]
fn other_bytes_inside_connect_are_tunnelled_and_summarised() {
    let run = lab("raw tunnel").run(4, |cx| async move {
        let w = World::new(Setup::default());
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut stream = w.net.client(proxy_addr()).expect("client");
        let reply = send_connect(&mut stream, &connect_head("app.example.test:22", true)).await;
        assert_eq!(reply, connect::ESTABLISHED);
        write_all(&mut stream, b"SSH-2.0-lab\r\n")
            .await
            .expect("write");
        let mut echoed = vec![0_u8; 13];
        stream.read_exact(&mut echoed).await.expect("echo");
        stream.shutdown().await.expect("half-close");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.expect("end");
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (echoed, rest, side, w.capture.flows())
    });
    let (echoed, rest, side, flows) = run.output;
    assert_eq!(echoed, b"SSH-2.0-lab\r\n");
    assert_eq!(rest, b"");
    let Route::Tunnel(report) = side.outcome.route else {
        panic!("not a tunnel: {:?}", side.outcome.route);
    };
    assert_eq!(report.end, TunnelEnd::Closed);
    let summary = TunnelSummary {
        client_to_server: 13,
        server_to_client: 13,
    };
    assert_eq!(report.summary, summary);
    assert_eq!(side.outcome.ended, Ended::Clean);
    assert_eq!(flows.len(), 1, "{flows:?}");
    let flow = &flows[0];
    assert_eq!(flow.request_line, "CONNECT app.example.test:22 HTTP/1.1");
    assert_eq!(flow.tags, vec![connect::RAW_TUNNEL_TAG.to_owned()]);
    assert_eq!(flow.state, Some(FlowState::Passthrough));
    assert_eq!(flow.tunnel, Some(summary));
    assert_eq!(flow.server_addr, Some(sock(APP_IP, 22)));
}

#[test]
fn tls_without_a_ca_is_tunnelled_not_intercepted() {
    let run = lab("no ca").run(5, |cx| async move {
        let w = World::new(Setup {
            ca: false,
            ..Setup::default()
        });
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        // The client reaches the origin itself: it must trust the origin's
        // root, which it does not, so its handshake fails; the tunnel ran.
        let result = tls_client(
            &w,
            "app.example.test:443",
            APP,
            w.client_config(true),
            Send::Waiting,
            true,
        )
        .await;
        drop(result);
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (
            side,
            w.capture.flows(),
            w.net.handle(sock(APP_IP, 443)).accepted(),
        )
    });
    let (side, flows, accepted) = run.output;
    assert!(
        matches!(side.outcome.route, Route::Tunnel(_)),
        "{:?}",
        side.outcome.route
    );
    assert_eq!(accepted, 1, "the origin itself saw the handshake");
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].tags, vec![connect::NO_CA_TAG.to_owned()]);
}

#[test]
fn a_tunnel_opens_only_from_a_usable_connect() {
    for (seed, head) in [
        &b"CONNECT app.example.test:443 HTTP/1.1\r\nHost: app.example.test:443\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"CONNECT app.example.test HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
        b"CONNECT app.example.test:99999 HTTP/1.1\r\n\r\n",
        b"CONNECT /x HTTP/1.1\r\n\r\n",
    ]
    .into_iter()
    .enumerate()
    {
        let run = lab("bad connect").run(seed as u64, move |cx| async move {
            let w = World::new(Setup::default());
            let peers = w.net.start(&cx).expect("peers");
            let listener = w.net.listen(proxy_addr());
            let mut proxy = spawn_proxy(&cx, &w, listener, 1);
            let mut stream = w.net.client(proxy_addr()).expect("client");
            let reply = send_connect(&mut stream, head).await;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            let side = proxy.join(&cx).await.expect("proxy").remove(0);
            peers.stop(&cx).await;
            w.net.assert_no_dials();
            (reply, side, w.capture.flows())
        });
        let (reply, side, flows) = run.output;
        assert!(reply.starts_with(b"HTTP/1.1 400 "), "{}", String::from_utf8_lossy(&reply));
        assert!(matches!(side.outcome.route, Route::BadRequest(_)), "{:?}", side.outcome.route);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].state, Some(FlowState::Malformed));
    }
}

// ---- the gate ---------------------------------------------------------------------

/// Sends a `CONNECT` and returns the answer head and body, and what the
/// proxy and the capture saw.
fn refused_connect(
    setup: Setup,
    authority: &'static str,
    seed: u64,
) -> (String, ProxySide, Vec<Flow>) {
    let run = lab("refused connect").run(seed, move |cx| async move {
        let w = World::new(setup);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut stream = w.net.client(proxy_addr()).expect("client");
        write_all(&mut stream, &connect_head(authority, true))
            .await
            .expect("write");
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer).await;
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        w.net.assert_no_dials();
        w.net.assert_no_peer_reached();
        (
            String::from_utf8_lossy(&answer).into_owned(),
            side,
            w.capture.flows(),
        )
    });
    run.output
}

#[test]
fn a_connect_the_gate_refuses_gets_the_refusal_and_reaches_no_peer() {
    let pass = Setup {
        pass: true,
        ..Setup::default()
    };
    let (answer, side, flows) = refused_connect(pass, "stranger.example.test:443", 6);
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
    assert!(answer.contains("refused (address-not-listed)"), "{answer}");
    assert_eq!(side.outcome.route, Route::Refused("address-not-listed"));
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].state, Some(FlowState::Error));
    assert!(
        flows[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("address-not-listed"))
    );

    let required = Setup {
        required: true,
        ..Setup::default()
    };
    let (answer, side, _) = refused_connect(required, "app.example.test:443", 7);
    assert!(answer.contains("refused (pass-required)"), "{answer}");
    assert_eq!(side.outcome.route, Route::Refused("pass-required"));

    // A listed address on an unlisted port.
    let (answer, side, _) = refused_connect(pass, "app.example.test:8443", 8);
    assert!(answer.contains("port-not-listed"), "{answer}");
    assert_eq!(side.outcome.route, Route::Refused("port-not-listed"));
}

/// CONNECT to `APP` with SNI `sni`, then a GET: the answer and what the
/// proxy saw.
fn sni_case(
    setup: Setup,
    sni: &'static str,
    host_header: bool,
    seed: u64,
) -> (u16, String, ProxySide, Vec<Flow>, usize) {
    let run = lab("sni").run(seed, move |cx| async move {
        let w = World::new(setup);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut tls = tls_client(
            &w,
            "app.example.test:443",
            sni,
            w.client_config(true),
            Send::Waiting,
            host_header,
        )
        .await
        .expect("handshake: the leaf is minted for the SNI");
        let (status, body) = get(&mut tls, sni).await;
        drop(tls);
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        let origin = w.net.handle(sock(APP_IP, 443)).accepted();
        (
            status,
            String::from_utf8_lossy(&body).into_owned(),
            side,
            w.capture.flows(),
            origin,
        )
    });
    run.output
}

#[test]
fn a_server_name_that_disagrees_with_the_connect_is_decided_by_the_names_rules() {
    // No pass: the CONNECT's Host names one host and the SNI another, a
    // conflict the gate refuses whatever the pass says.
    let (status, body, side, flows, origin) =
        sni_case(Setup::default(), "other.example.test", true, 9);
    assert_eq!(status, 403);
    assert!(body.contains("host-disagrees"), "{body}");
    assert_eq!(side.outcome.route, Route::RefusedInside("host-disagrees"));
    assert_eq!(origin, 0, "nothing reached the origin");
    assert_eq!(flows.len(), 1);
    assert_eq!(
        flows[0].destination.as_deref(),
        Some("https://app.example.test:443")
    );

    // A pass that lists only APP on the address: an SNI it does not list is
    // refused, even with no Host header to disagree.
    let pass = Setup {
        pass: true,
        ..Setup::default()
    };
    let (status, body, side, _, origin) = sni_case(pass, "api.example.test", false, 10);
    assert_eq!(status, 403);
    assert!(body.contains("name-not-listed"), "{body}");
    assert_eq!(side.outcome.route, Route::RefusedInside("name-not-listed"));
    assert_eq!(origin, 0);

    // The same pass with the SNI it lists: through.
    let (status, _, side, _, origin) = sni_case(pass, APP, false, 11);
    assert_eq!(status, 200);
    assert_eq!(side.outcome.route, Route::Intercepted);
    assert_eq!(origin, 1);
}

// ---- failed handshakes ------------------------------------------------------------

#[test]
fn a_client_that_rejects_the_certificate_is_counted_and_recorded() {
    let run = lab("untrusted").run(12, |cx| async move {
        let w = World::new(Setup::default());
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let result = tls_client(
            &w,
            "app.example.test:443",
            APP,
            w.client_config(false),
            Send::Waiting,
            true,
        )
        .await;
        assert!(result.is_err(), "the client does not trust the teapot CA");
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        let host = LeafName::from_server_name(APP.as_bytes()).expect("name");
        (
            side,
            w.capture.flows(),
            w.ctx.counters.snapshot().tls,
            w.interception.failures().get(&host),
            w.net.handle(sock(APP_IP, 443)).accepted(),
        )
    });
    let (side, flows, tls, failures, origin) = run.output;
    assert_eq!(
        side.outcome.route,
        Route::HandshakeFailed(FailureKind::CertificateRejected)
    );
    assert_eq!(
        (tls.client_handshakes, tls.client_failures),
        (0, 1),
        "counted as failed, not completed"
    );
    let failures = failures.expect("noted for the host");
    assert_eq!(failures.rejected_in_a_row, 1);
    assert_eq!(origin, 0);
    assert_eq!(flows.len(), 1);
    let flow = &flows[0];
    assert_eq!(flow.state, Some(FlowState::Error));
    assert_eq!(flow.tags, vec![connect::CLIENT_TLS_FAILED_TAG.to_owned()]);
    assert_eq!(
        flow.destination.as_deref(),
        Some("https://app.example.test:443")
    );
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(error.contains("client-rejected-certificate"), "{error}");
    assert!(error.contains("alert UnknownCA"), "{error}");
    assert!(error.contains("teapot ca install"), "{error}");
}

#[test]
fn a_stalled_handshake_times_out_in_virtual_time() {
    let run = lab("handshake timeout").run(13, |cx| async move {
        let w = World::new(Setup::default());
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut stream = w.net.client(proxy_addr()).expect("client");
        let reply = send_connect(&mut stream, &connect_head("app.example.test:443", true)).await;
        assert_eq!(reply, connect::ESTABLISHED);
        // The start of a TLS record, and then nothing.
        write_all(&mut stream, &[0x16, 0x03, 0x01, 0x00])
            .await
            .expect("write");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (
            side,
            w.ctx.counters.snapshot().tls.client_failures,
            w.capture.flows(),
        )
    });
    let (side, failures, flows) = run.output;
    assert_eq!(
        side.outcome.route,
        Route::HandshakeFailed(FailureKind::TimedOut)
    );
    let want = u64::try_from(HANDSHAKE_TIMEOUT.as_millis()).expect("ms");
    assert!(
        (want..want + 50).contains(&side.millis),
        "ended after {} ms of virtual time",
        side.millis
    );
    assert_eq!(failures, 1);
    assert!(
        flows[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("client-handshake-timeout"))
    );
}

#[test]
fn a_reset_mid_handshake_is_a_counted_failure() {
    let head_len = connect_head("app.example.test:443", true).len() as u64;
    let run = lab("reset handshake").run(14, move |cx| async move {
        let w = World::new(Setup::default());
        let plan = FaultPlan::new().read(DirPlan::new().reset_after(head_len + 20));
        w.net.fault(proxy_addr(), End::Far, ConnSel::Nth(0), plan);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let result = tls_client(
            &w,
            "app.example.test:443",
            APP,
            w.client_config(true),
            Send::Waiting,
            true,
        )
        .await;
        assert!(result.is_err());
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (side, w.ctx.counters.snapshot().tls.client_failures)
    });
    let (side, failures) = run.output;
    assert_eq!(
        side.outcome.route,
        Route::HandshakeFailed(FailureKind::Closed)
    );
    assert_eq!(side.outcome.ended, Ended::ClientGone);
    assert_eq!(failures, 1);
}

// ---- leaf cache, closing ------------------------------------------------------------

#[test]
fn two_connections_to_one_name_mint_one_leaf() {
    let run = lab("leaf cache").run(15, |cx| async move {
        let w = World::new(Setup::default());
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 2);
        let mut statuses = Vec::new();
        for _ in 0..2 {
            let mut tls = tls_client(
                &w,
                "app.example.test:443",
                APP,
                w.client_config(true),
                Send::Waiting,
                true,
            )
            .await
            .expect("handshake");
            statuses.push(get(&mut tls, APP).await.0);
            let _ = tls.shutdown().await;
            drop(tls);
        }
        let sides = proxy.join(&cx).await.expect("proxy");
        peers.stop(&cx).await;
        (
            statuses,
            sides,
            w.minter.minted(),
            w.ctx.counters.snapshot().tls.client_handshakes,
        )
    });
    let (statuses, sides, minted, handshakes) = run.output;
    assert_eq!(statuses, vec![200, 200]);
    assert!(sides.iter().all(|s| s.outcome.route == Route::Intercepted));
    assert_eq!(handshakes, 2);
    assert_eq!(minted, 1, "the second handshake used the cached leaf");
}

#[test]
fn the_production_loop_serves_inside_and_a_close_without_close_notify_is_clean() {
    let run = lab("standin").run(16, |cx| async move {
        let w = World::new(Setup {
            standin: true,
            ..Setup::default()
        });
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut tls = tls_client(
            &w,
            "app.example.test:443",
            APP,
            w.client_config(true),
            Send::Early,
            true,
        )
        .await
        .expect("handshake");
        let (status, _) = get(&mut tls, APP).await;
        // Drop the TCP connection with no close_notify.
        drop(tls);
        let side = proxy.join(&cx).await.expect("proxy").remove(0);
        // The loop pooled its origin connection: close it so the origin
        // peer ends.
        w.connector.pool().flush();
        peers.stop(&cx).await;
        (status, side)
    });
    let (status, side) = run.output;
    assert_eq!(status, 200, "bn-2g9's loop relayed to the origin");
    assert_eq!(side.outcome.route, Route::Intercepted);
    assert_eq!(side.outcome.ended, Ended::Clean);
}

// ---- real loopback ---------------------------------------------------------------

/// A real rustls client on loopback, through teapot's CONNECT handling and
/// interception, to the testbed's TLS origin.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: engine thread, real client, assertions"
)]
fn loopback_https_through_connect_to_the_testbed() {
    use std::io::{Read, Write};

    use teapot_engine::ca::mint::RingKeys as Keys;
    use teapot_engine::clock::SystemClock;
    use teapot_engine::engine::NoResolver;
    use teapot_engine::runtime::{self, RuntimeSettings};
    use teapot_engine::upstream::dial::TcpDialer;
    use teapot_testbed::server::Testbed;

    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.https_addr();
    let origin_root = testbed.ca_der().clone();
    let clock = SystemClock::shared();
    let ca = CertificateAuthority::generate(
        &CaSubject::new("loopback"),
        &Keys::ecdsa_p256(),
        &OsRandom,
        clock.now_utc(),
    )
    .expect("root");
    let root = ca.cert_der().clone();
    let minter = Arc::new(Minter::new(
        Arc::new(ca),
        MinterParts::production(clock.clone()),
    ));

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let engine_clock = clock.clone();
    let server = std::thread::spawn(move || {
        let rt = runtime::build(RuntimeSettings::new(2)).expect("runtime");
        rt.runtime.block_on(async move {
            let cx = Cx::current().expect("cx");
            let mut pins = PinTable::new();
            pins.pin("localhost", vec!["127.0.0.1".parse().expect("ip")]);
            let resolver = Arc::new(PinnedFirst::new(pins, NoResolver));
            let gate = Gate::unbound(GateSettings::default(), engine_clock.clone());
            let connector = Arc::new(Connector::new(ConnectorParts {
                resolver: Arc::clone(&resolver),
                dialer: Arc::new(TcpDialer),
                admit: Arc::new(gate.clone()),
                tls: Some(
                    UpstreamTls::new(
                        engine_clock.clone(),
                        &TrustSettings::only(vec![origin_root.to_vec()]),
                    )
                    .expect("upstream tls"),
                ),
                insecure: InsecurePolicy::strict(),
                clock: engine_clock.clone(),
                settings: ConnectorSettings::default(),
            }));
            let ctx = ConnContext {
                minter: Arc::new(MinterSlot::new(minter)),
                ..ConnContext::new(
                    engine_clock.clone(),
                    resolver,
                    Arc::new(TcpDialer),
                    ConnSettings::new(Duration::from_secs(30), Duration::from_secs(30)),
                )
            };
            let inner = Inner::Forward(Forward {
                connector: Arc::clone(&connector),
                seen: Mutex::new(Vec::new()),
            });
            let interception = Interception::default();
            let capture = MemCapture::default();
            let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            addr_tx
                .send(listener.local_addr().expect("addr"))
                .expect("send addr");
            let (mut stream, remote) = listener.accept().await.expect("accept");
            let mut leftover = Vec::new();
            let head = read_head(&mut stream, HeadKind::Request, &mut leftover)
                .await
                .expect("head")
                .expect("a head");
            let env = ConnectEnv {
                gate: &gate,
                tunnels: &*connector,
                interception: &interception,
                inner: &inner,
                capture: &capture,
            };
            let outcome = Box::pin(connect::serve(
                &cx,
                &ctx,
                &env,
                stream,
                ConnectRequest {
                    request: head.into_request(Timing::starting(engine_clock.now_utc())),
                    leftover,
                    facts: ConnectionFacts {
                        client_addr: Some(remote),
                        ..ConnectionFacts::default()
                    },
                    provenance: Provenance::Relayed,
                },
            ))
            .await;
            (outcome, inner.seen(), ctx.counters.snapshot().tls)
        })
    });

    let proxy = addr_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("proxy address");
    let mut tcp = bounded_within(
        std::net::TcpStream::connect(proxy).expect("connect"),
        Duration::from_secs(30),
    );
    // Hang guard only (30 s), never a performance bound.
    let authority = format!("localhost:{}", origin.port());
    // The CONNECT head and, at once, the ClientHello (no wait for the 200).
    let mut config = (*client_config(Some(&root), &clock)).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).expect("client");
    let mut first = connect_head(&authority, true);
    conn.write_tls(&mut first).expect("hello");
    tcp.write_all(&first).expect("write");
    let mut reply = Vec::new();
    let mut byte = [0_u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).expect("reply");
        reply.push(byte[0]);
    }
    assert_eq!(reply, connect::ESTABLISHED);
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("request");
    let mut response = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&chunk[..n]);
                if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&response[..end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok());
                    if length.is_some_and(|n| response.len() >= end + 4 + n) {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => panic!("read: {e}"),
        }
    }
    let leaf = conn.peer_certificates().expect("chain")[0].clone();
    drop(tcp);
    let (outcome, seen, tls_counts) = server.join().expect("engine thread");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 "), "{text}");
    assert_eq!(outcome.route, Route::Intercepted);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].scheme, Scheme::Https);
    assert_eq!(
        seen[0]
            .facts
            .client_tls
            .as_ref()
            .and_then(|t| t.sni.as_deref()),
        Some("localhost")
    );
    assert!(matches!(seen[0].target.host, WireHost::Name(_)));
    assert_eq!(tls_counts.client_handshakes, 1);
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf).expect("leaf");
    let issuer = x509_parser::parse_x509_certificate(&root).expect("root").1;
    assert_eq!(
        cert.issuer(),
        issuer.subject(),
        "the leaf is the teapot CA's"
    );
    assert!(
        testbed.recorder().request_count() >= 1,
        "the testbed served it"
    );
    testbed.shutdown();
}
