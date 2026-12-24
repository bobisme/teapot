//! Ignored host tunnels; automatic switch rules (bn-1v0).
//!
//! Every scenario runs `connect::serve` on the lab runtime with virtual time,
//! as `connect.rs` does: the client and the origins are on teapot-lab's
//! `VirtualNet`, names come from `ScriptedResolver`, the connector, the gate
//! and the interception are the production ones, and the CAs are Ed25519
//! roots. Inside an intercepted tunnel runs [`Answer501`]: these tests care
//! whether a tunnel is intercepted, not what the loop does inside it.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind as HeadKind};
use teapot_core::codec::limits::Limits;
use teapot_core::flow::{ConnectionFacts, FlowId, FlowState, Provenance, Timing, TunnelSummary};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::browser::gate::{Census, gated};
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::ca::authority::{CaSubject, CertificateAuthority};
use teapot_engine::ca::mint::{LeafName, RingKeys};
use teapot_engine::ca::resolver::{Minter, MinterParts};
use teapot_engine::ca::serial::OsRandom;
use teapot_engine::clock::{Clock, ClockTimeProvider, SharedClock};
use teapot_engine::connect::{
    self, ConnectEnv, ConnectOutcome, ConnectRequest, InnerConn, InnerHttp, Route,
};
use teapot_engine::dispatch::{ConnContext, ConnSettings, MinterSlot};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::passthrough::{
    AUTO_OFF_CODE, AUTO_SWITCH_AFTER, IGNORED_TAG, IN_SCOPE_CODE, PASSTHROUGH_REFUSED_TAG,
    PINNED_CLIENT_TAG, Passthrough, SUGGESTED_TAG, SWITCHED_CODE, SWITCHED_TAG,
};
use teapot_engine::pipeline::capture::{CaptureSource, RecordSink, SinkClosed};
use teapot_engine::stream::{ConnStream, read_some, write_all};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::{FailureKind, InterceptSettings, Interception};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::tunnel::TunnelEnd;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings};
use teapot_engine::upstream::gate_hook::Admit;
use teapot_engine::upstream::resolve::{PinTable, PinnedFirst};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{NetListener, VirtualNet};
use teapot_store::config::ignore::IgnoreHosts;
use teapot_store::record::{AnnotationChange, FlowStart, Record};
use teapot_test_support::sock::{bounded, bounded_within};
use time::OffsetDateTime;

/// On a destination that lists names (`APP` only), port 443.
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// On a destination that lists no names, port 443: an echo server.
const OPEN_IP: &str = "192.0.2.20";
/// In no destination.
const STRANGER_IP: &str = "198.51.100.9";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(7);
const IDLE_TIMEOUT: Duration = Duration::from_secs(11);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(13);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
/// Lab steps for one scenario.
const MAX_STEPS: u64 = 600_000;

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

/// One recorded flow, folded.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Flow {
    request_line: String,
    tags: Vec<String>,
    state: Option<FlowState>,
    error: Option<String>,
    tunnel: Option<TunnelSummary>,
    server_addr: Option<SocketAddr>,
    started_at: OffsetDateTime,
    ended_at: Option<OffsetDateTime>,
    /// The client's server name as the flow's start recorded it.
    client_sni: Option<String>,
    /// Kinds of every record of the flow, in order.
    kinds: Vec<&'static str>,
}

impl MemCapture {
    fn flows(&self) -> Vec<Flow> {
        let mut flows: Vec<(FlowId, Flow)> = Vec::new();
        for item in lock(&self.log).iter() {
            match item {
                Captured::Start(id, start) => flows.push((
                    *id,
                    Flow {
                        request_line: String::new(),
                        tags: Vec::new(),
                        state: None,
                        error: None,
                        tunnel: None,
                        server_addr: None,
                        started_at: start.started_at,
                        ended_at: None,
                        client_sni: start
                            .connection
                            .client_tls
                            .as_ref()
                            .and_then(|t| t.sni.clone()),
                        kinds: Vec::new(),
                    },
                )),
                Captured::Record(record) => {
                    let Some(id) = record.flow() else { continue };
                    let Some((_, flow)) = flows.iter_mut().find(|(i, _)| *i == id) else {
                        continue;
                    };
                    match &**record {
                        Record::Head(head) => {
                            flow.kinds.push("head");
                            let raw = String::from_utf8_lossy(&head.raw_head).into_owned();
                            raw.lines()
                                .next()
                                .unwrap_or_default()
                                .clone_into(&mut flow.request_line);
                        }
                        Record::Annotate(a) => {
                            flow.kinds.push("annotate");
                            if let AnnotationChange::AddTag(t) = &a.change {
                                flow.tags.push(t.clone());
                            }
                        }
                        Record::FlowUpdate(u) => {
                            flow.kinds.push("update");
                            if let Some(c) = &u.connection {
                                flow.server_addr = c.server_addr;
                            }
                        }
                        Record::FlowEnd(end) => {
                            flow.kinds.push("end");
                            flow.state = Some(end.state);
                            flow.error.clone_from(&end.error);
                            flow.tunnel = end.tunnel;
                            flow.ended_at = Some(end.ended_at);
                        }
                        _ => flow.kinds.push("other"),
                    }
                }
            }
        }
        flows.into_iter().map(|(_, f)| f).collect()
    }
}

// ---- the world ----------------------------------------------------------------

/// A root and a minter for it, Ed25519. Distinct subjects, so a client that
/// trusts one root rejects the other's leaf as from an unknown issuer.
fn ed_minter(clock: &LabClock, subject: &str) -> (Arc<Minter>, CertificateDer<'static>) {
    let ca = CertificateAuthority::generate(
        &CaSubject::new(subject),
        &RingKeys::ed25519(),
        &OsRandom,
        Clock::now_utc(clock),
    )
    .expect("root");
    let root = ca.cert_der().clone();
    let parts = MinterParts {
        keys: RingKeys::ed25519().shared(),
        ..MinterParts::production(clock.shared())
    };
    (Arc::new(Minter::new(Arc::new(ca), parts)), root)
}

fn client_config(root: Option<&CertificateDer<'static>>, clock: &SharedClock) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    if let Some(root) = root {
        roots.add(root.clone()).expect("root");
    }
    let time = ClockTimeProvider::new(clock.clone()).into_provider();
    let mut config = ClientConfig::builder_with_details(teapot_tls::provider(), time)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// `APP_IP:443` for `APP` only; `OPEN_IP:443` for any name.
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "passthrough-lab"
name = "passthrough lab"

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

[[destination]]
label = "open"
address = "{OPEN_IP}"
protocol = "tcp"
ports = [443]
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
    minter: Arc<Minter>,
    teapot_root: CertificateDer<'static>,
    origin_root: CertificateDer<'static>,
    _dir: Option<tempfile::TempDir>,
}

impl World {
    /// `ignore`: the `ignore-hosts` entries. `pass`: attach the pass, relay
    /// `block`. `proxy.auto-passthrough` off, its default.
    fn new(ignore: &[&str], pass: bool) -> Arc<Self> {
        Self::with_auto(ignore, pass, false)
    }

    /// [`World::new`] with `proxy.auto-passthrough` set to `auto`.
    #[allow(
        clippy::too_many_lines,
        reason = "builds one test world in order; splitting it hides the wiring"
    )]
    fn with_auto(ignore: &[&str], pass: bool, auto: bool) -> Arc<Self> {
        let net = VirtualNet::new();
        let clock = LabClock::default();
        let (minter, teapot_root) = ed_minter(&clock, "teapot lab");
        let (origin_minter, origin_root) = ed_minter(&clock, "origin lab");
        let mut origin = origin_minter.base_server_config().expect("base");
        origin.cert_resolver =
            origin_minter.resolver(Some(LeafName::Ip(APP_IP.parse().expect("ip"))));
        origin.alpn_protocols = vec![b"http/1.1".to_vec()];
        net.peer(
            sock(APP_IP, 443),
            Peer::http(HttpPeer::new().respond(OK).tls(TlsAcceptor::new(origin))),
        );
        net.peer(
            sock(OPEN_IP, 443),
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
        let open: IpAddr = OPEN_IP.parse().expect("ip");
        let mut scripted = ScriptedResolver::new();
        for name in [
            APP,
            "pinned.example.test",
            "api.pinned.example.test",
            "notpinned.example.test",
            "pinned.example.test.evil.test",
        ] {
            scripted = scripted.script(name, [Step::answer([app])]);
        }
        let scripted = scripted
            .script("open-alias.example.test", [Step::answer([open])])
            .script(
                "stranger.example.test",
                [Step::answer([STRANGER_IP.parse().expect("ip")])],
            );
        let resolver = Arc::new(PinnedFirst::new(PinTable::new(), scripted));
        let (gate, dir) = if pass {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("lab.pass.toml");
            std::fs::write(&path, pass_text()).expect("write pass");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            let loaded = hallpass::load(&path).expect("load pass");
            let settings = GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            };
            (Gate::bound(loaded, settings, clock.shared()), Some(dir))
        } else {
            (Gate::unbound(GateSettings::default(), clock.shared()), None)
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
            minter: Arc::new(MinterSlot::new(Arc::clone(&minter))),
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
        let section = IgnoreHosts(ignore.iter().map(|s| (*s).to_owned()).collect());
        let interception = Interception::new(InterceptSettings {
            handshake_timeout: HANDSHAKE_TIMEOUT,
        })
        .with_passthrough(
            Passthrough::from_config(&section)
                .expect("ignore-hosts")
                .with_auto_passthrough(auto),
        );
        Arc::new(Self {
            net,
            clock,
            ctx,
            gate,
            connector,
            interception,
            capture: MemCapture::default(),
            minter,
            teapot_root,
            origin_root,
            _dir: dir,
        })
    }

    /// A client that trusts teapot's CA, the origin's, or neither.
    fn client(&self, trusts: Trusts) -> Arc<ClientConfig> {
        let root = match trusts {
            Trusts::Teapot => Some(&self.teapot_root),
            Trusts::Origin => Some(&self.origin_root),
            Trusts::Nothing => None,
        };
        client_config(root, &self.clock.shared())
    }
}

#[derive(Debug, Clone, Copy)]
enum Trusts {
    Teapot,
    /// Pins the real server: rejects teapot's leaf.
    Origin,
    Nothing,
}

/// What runs inside an intercepted tunnel: one `501`, then the end.
struct Answer501;

impl InnerHttp for Answer501 {
    async fn serve_http1<S, R, D>(
        &self,
        _cx: &Cx,
        _ctx: &ConnContext<R, D>,
        mut stream: S,
        _conn: InnerConn,
    ) -> teapot_engine::dispatch::Ended
    where
        S: ConnStream,
        R: teapot_engine::upstream::resolve::Resolve + 'static,
        D: teapot_engine::upstream::dial::Dial,
    {
        let mut chunk = vec![0_u8; 4096];
        let _ = read_some(&mut stream, &mut chunk).await;
        let _ = write_all(
            &mut stream,
            b"HTTP/1.1 501 Not Implemented\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .await;
        let _ = stream.shutdown().await;
        teapot_engine::dispatch::Ended::Clean
    }
}

/// The front: reads the `CONNECT` head as the HTTP/1 loop would, then hands
/// it over.
async fn front<S: ConnStream>(
    cx: &Cx,
    w: &World,
    mut stream: S,
    remote: SocketAddr,
) -> ConnectOutcome {
    let mut parser = HeadParser::new(HeadKind::Request, Limits::default());
    let mut chunk = vec![0_u8; 8192];
    let (head, leftover) = loop {
        let n = read_some(&mut stream, &mut chunk).await.expect("read head");
        assert_ne!(n, 0, "a head");
        if let Feed::Done(done) = parser.feed(&chunk[..n]) {
            let Event::Head(head) = done.event else {
                panic!("not a head");
            };
            break (*head, done.leftover);
        }
    };
    let request = head.into_request(Timing::starting(Clock::now_utc(&w.clock)));
    let facts = ConnectionFacts {
        client_addr: Some(remote),
        listener_addr: Some(proxy_addr()),
        ..ConnectionFacts::default()
    };
    let env = ConnectEnv {
        gate: &w.gate,
        tunnels: &*w.connector,
        interception: &w.interception,
        inner: &Answer501,
        capture: &w.capture,
    };
    connect::serve(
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
    .await
}

/// Serves `connections` connections on the proxy listener, one after the
/// other, as a task.
fn spawn_proxy(
    cx: &Cx,
    w: &Arc<World>,
    listener: NetListener,
    connections: usize,
) -> asupersync::runtime::TaskHandle<Vec<ConnectOutcome>> {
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

fn connect_head(authority: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes()
}

/// Writes the head and reads the proxy's answer head; returns it.
async fn send_connect<S: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
) -> Vec<u8> {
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

/// One `CONNECT` to `authority`, then TLS for `sni` with `config`, a `GET`
/// and a close after `linger` of virtual time. The status of the `GET`, or
/// `None` when the handshake failed.
async fn tls_visit(
    cx: &Cx,
    w: &World,
    authority: &str,
    sni: &str,
    config: Arc<ClientConfig>,
    linger: Duration,
) -> Option<Vec<u8>> {
    let mut stream = w.net.client(proxy_addr()).expect("client");
    let reply = send_connect(&mut stream, &connect_head(authority)).await;
    assert_eq!(reply, connect::ESTABLISHED, "the reply is exactly the 200");
    let mut tls = TlsConnector::new((*config).clone())
        .connect(sni, stream)
        .await
        .ok()?;
    let request = format!("GET / HTTP/1.1\r\nHost: {sni}\r\n\r\n");
    write_all(&mut tls, request.as_bytes()).await.expect("GET");
    let mut answer = Vec::new();
    let mut chunk = vec![0_u8; 4096];
    while !answer.windows(4).any(|w| w == b"\r\n\r\n") {
        match read_some(&mut tls, &mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => answer.extend_from_slice(&chunk[..n]),
        }
    }
    asupersync::time::sleep(cx.now(), linger).await;
    let _ = tls.shutdown().await;
    Some(answer)
}

fn route_tags(flow: &Flow) -> Vec<&str> {
    flow.tags.iter().map(String::as_str).collect()
}

// ---- the core scenario ----------------------------------------------------------

/// What the core scenario shows, compared across runs of one seed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CoreTrace {
    answer: Option<Vec<u8>>,
    route: Route,
    flows: Vec<Flow>,
    minted: u64,
    handshakes: (u64, u64),
    origin_sni: Option<String>,
    origin_bytes: (u64, u64),
}

/// A client that pins the origin's certificate, to a subdomain of an
/// ignored name: TLS end to end with the origin through the tunnel.
async fn core(cx: Cx) -> CoreTrace {
    let w = World::new(&["pinned.example.test"], false);
    let peers = w.net.start(&cx).expect("peers");
    let listener = w.net.listen(proxy_addr());
    let mut proxy = spawn_proxy(&cx, &w, listener, 1);
    let answer = tls_visit(
        &cx,
        &w,
        "api.pinned.example.test:443",
        "api.pinned.example.test",
        w.client(Trusts::Origin),
        Duration::from_secs(2),
    )
    .await;
    let outcome = proxy.join(&cx).await.expect("proxy").remove(0);
    peers.stop(&cx).await;
    let origin = w.net.handle(sock(APP_IP, 443));
    let counts = w.ctx.counters.snapshot().tls;
    CoreTrace {
        answer,
        route: outcome.route,
        flows: w.capture.flows(),
        minted: w.minter.minted(),
        handshakes: (counts.client_handshakes, counts.client_failures),
        origin_sni: origin.connections().first().and_then(|c| c.sni.clone()),
        origin_bytes: (origin.bytes_received(), origin.bytes_sent()),
    }
}

#[test]
fn an_ignored_host_is_tunnelled_untouched_and_summarised() {
    let t = lab("ignored tunnel").run(1, core).output;
    let answer = t.answer.expect("the client's handshake with the origin");
    assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{answer:?}");
    assert_eq!(t.minted, 0, "no leaf minted");
    assert_eq!(t.handshakes, (0, 0), "no TLS on teapot's side");
    assert_eq!(
        t.origin_sni.as_deref(),
        Some("api.pinned.example.test"),
        "the origin saw the client's own hello"
    );
    let Route::Tunnel(report) = t.route else {
        panic!("not a tunnel: {:?}", t.route);
    };
    assert_eq!(report.end, TunnelEnd::Closed);
    let summary = TunnelSummary {
        client_to_server: t.origin_bytes.0,
        server_to_client: t.origin_bytes.1,
    };
    assert_eq!(report.summary, summary, "every byte, counted both ways");
    assert_eq!(t.flows.len(), 1, "{:?}", t.flows);
    let flow = &t.flows[0];
    assert_eq!(
        flow.request_line,
        "CONNECT api.pinned.example.test:443 HTTP/1.1"
    );
    assert_eq!(route_tags(flow), [IGNORED_TAG, "tunnel-closed"]);
    assert_eq!(flow.state, Some(FlowState::Passthrough));
    assert_eq!(flow.error, None);
    assert_eq!(flow.tunnel, Some(summary));
    assert_eq!(flow.server_addr, Some(sock(APP_IP, 443)));
    // The CONNECT head, the tags, the server address, the end: no content.
    assert_eq!(
        flow.kinds,
        ["head", "annotate", "update", "annotate", "end"],
        "nothing from inside the tunnel is recorded"
    );
    let lasted = flow.ended_at.expect("ended") - flow.started_at;
    assert!(
        (Duration::from_secs(2)..Duration::from_secs(3)).contains(&lasted.unsigned_abs()),
        "the flow lasted {lasted} on the engine's clock"
    );
}

#[test]
fn the_ignored_tunnel_is_decided_by_the_seed() {
    let lab = lab("ignored tunnel seeds").workers(2);
    SeedLoop::new(0..6).check(|seed| lab.run(seed, core));
}

// ---- matching -------------------------------------------------------------------

/// Bytes sent with the `CONNECT` head (the codec's leftover), then more,
/// echoed back exactly; the echo server is at `OPEN_IP:443`.
#[test]
fn an_ignored_address_relays_bytes_exactly_both_ways() {
    let first: &[u8] = b"\x16\x03\x01\x00\x05early";
    let later: &[u8] = b"\x00\xffsecond write\r\n";
    let run = lab("ignored address").run(2, move |cx| async move {
        let w = World::new(&["192.0.2.20"], false);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let mut stream = w.net.client(proxy_addr()).expect("client");
        let mut head = connect_head("192.0.2.20:443");
        head.extend_from_slice(first);
        let reply = send_connect(&mut stream, &head).await;
        assert_eq!(reply, connect::ESTABLISHED);
        write_all(&mut stream, later).await.expect("write");
        let mut echoed = vec![0_u8; first.len() + later.len()];
        stream.read_exact(&mut echoed).await.expect("echo");
        stream.shutdown().await.expect("half-close");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.expect("end");
        let outcome = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (echoed, rest, outcome, w.capture.flows(), w.minter.minted())
    });
    let (echoed, rest, outcome, flows, minted) = run.output;
    assert_eq!(echoed, [first, later].concat(), "byte for byte");
    assert_eq!(rest, b"");
    assert_eq!(minted, 0, "a TLS record inside is not intercepted");
    let n = (first.len() + later.len()) as u64;
    let summary = TunnelSummary {
        client_to_server: n,
        server_to_client: n,
    };
    assert!(
        matches!(outcome.route, Route::Tunnel(r) if r.summary == summary),
        "{:?}",
        outcome.route
    );
    assert_eq!(route_tags(&flows[0]), [IGNORED_TAG, "tunnel-closed"]);
    assert_eq!(flows[0].tunnel, Some(summary));
}

/// One `CONNECT` to `authority` with a client that trusts teapot: the route
/// and the leaves minted.
fn visit_trusting(
    ignore: &'static [&'static str],
    authority: &'static str,
    sni: &'static str,
    seed: u64,
) -> (Route, u64, Vec<Flow>) {
    let run = lab("near miss").run(seed, move |cx| async move {
        let w = World::new(ignore, false);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let answer = tls_visit(
            &cx,
            &w,
            authority,
            sni,
            w.client(Trusts::Teapot),
            Duration::ZERO,
        )
        .await
        .expect("intercepted: the client trusts teapot");
        assert!(
            answer.starts_with(b"HTTP/1.1 501 "),
            "the stand-in answered"
        );
        let outcome = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (outcome.route, w.minter.minted(), w.capture.flows())
    });
    run.output
}

#[test]
fn near_miss_names_and_names_of_ignored_addresses_are_intercepted() {
    let ignore: &[&str] = &["pinned.example.test", "192.0.2.20"];
    for (seed, (authority, sni)) in [
        ("notpinned.example.test:443", "notpinned.example.test"),
        (
            "pinned.example.test.evil.test:443",
            "pinned.example.test.evil.test",
        ),
        // Resolves to an ignored address: a name never matches an address.
        ("open-alias.example.test:443", "open-alias.example.test"),
        // Another address.
        ("192.0.2.10:443", "192.0.2.10"),
    ]
    .into_iter()
    .enumerate()
    {
        let (route, minted, flows) = visit_trusting(ignore, authority, sni, 10 + seed as u64);
        assert_eq!(route, Route::Intercepted, "{authority}");
        assert_eq!(minted, 1, "{authority}");
        assert!(flows.is_empty(), "{authority}: {flows:?}");
    }
}

// ---- the gate -------------------------------------------------------------------

#[test]
fn an_ignored_host_outside_the_pass_is_refused_and_reaches_no_peer() {
    let run = lab("ignored refused").run(3, |cx| async move {
        let w = World::new(&["stranger.example.test", "198.51.100.9"], true);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 2);
        let mut answers = Vec::new();
        for authority in ["stranger.example.test:443", "198.51.100.9:443"] {
            let mut stream = w.net.client(proxy_addr()).expect("client");
            write_all(&mut stream, &connect_head(authority))
                .await
                .expect("write");
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer).await;
            answers.push(String::from_utf8_lossy(&answer).into_owned());
        }
        let outcomes = proxy.join(&cx).await.expect("proxy");
        peers.stop(&cx).await;
        w.net.assert_no_dials();
        w.net.assert_no_peer_reached();
        (answers, outcomes, w.capture.flows(), w.minter.minted())
    });
    let (answers, outcomes, flows, minted) = run.output;
    for (answer, outcome) in answers.iter().zip(&outcomes) {
        assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
        assert!(answer.contains("refused (address-not-listed)"), "{answer}");
        assert_eq!(outcome.route, Route::Refused("address-not-listed"));
    }
    assert_eq!(minted, 0);
    assert_eq!(flows.len(), 2);
    for flow in &flows {
        assert_eq!(flow.state, Some(FlowState::Error));
        assert!(flow.tags.is_empty(), "{flow:?}");
    }
}

#[test]
fn an_ignored_host_on_a_listed_address_passes_the_gate_and_tunnels() {
    // Under the pass the ignore entry is applied on the destination that
    // lists names too: the CONNECT authority was checked against the list.
    let run = lab("ignored under pass").run(4, |cx| async move {
        let w = World::new(&[APP], true);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let answer = tls_visit(
            &cx,
            &w,
            "app.example.test:443",
            APP,
            w.client(Trusts::Origin),
            Duration::ZERO,
        )
        .await;
        let outcome = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        (answer, outcome, w.capture.flows(), w.minter.minted())
    });
    let (answer, outcome, flows, minted) = run.output;
    assert!(answer.is_some_and(|a| a.starts_with(b"HTTP/1.1 200 ")));
    assert!(
        matches!(outcome.route, Route::Tunnel(_)),
        "{:?}",
        outcome.route
    );
    assert_eq!(minted, 0);
    assert_eq!(route_tags(&flows[0]), [IGNORED_TAG, "tunnel-closed"]);
}

// ---- pinned clients ---------------------------------------------------------------

/// What a run of pinned-client visits shows.
#[derive(Debug)]
struct PinnedTrace {
    outcomes: Vec<ConnectOutcome>,
    flows: Vec<Flow>,
    minted_before_last: u64,
    minted: u64,
    status_before_last: teapot_engine::passthrough::PassthroughStatus,
    status: teapot_engine::passthrough::PassthroughStatus,
    last_answer: Option<Vec<u8>>,
    /// The `ClientHello` sent on the last visit to `OPEN_IP`.
    sent_hello: Option<Vec<u8>>,
}

/// A scope of host entries.
fn scope_of(hosts: &[&str]) -> Scope {
    Scope::from_entries(
        hosts
            .iter()
            .map(|h| ScopeEntry::parse(h).expect("scope entry"))
            .collect(),
    )
    .expect("scope")
}

/// `AUTO_SWITCH_AFTER` visits by a client that rejects teapot's
/// certificate, then one more by `last` (the same pinning client for a
/// name, an echo exchange for `OPEN_IP`).
///
/// With `trusted`, a client that trusts teapot's CA first completes a
/// handshake for another host (`open-alias.example.test`): the evidence that
/// the CA is installed, without which nothing is switched.
/// `proxy.auto-passthrough` is on: these runs are about the switch and its
/// holds.
fn pinned_run(
    pass: bool,
    trusted: bool,
    authority: &'static str,
    sni: &'static str,
    seed: u64,
) -> PinnedTrace {
    let scoped = Scoped {
        auto: true,
        ..Scoped::default()
    };
    pinned_run_scoped(scoped, pass, trusted, authority, sni, seed)
}

/// The scope of a pinned run: from the start, and put in force (as the
/// gate's snapshot, nothing else told) just before the last visit; and
/// `proxy.auto-passthrough`.
#[derive(Debug, Clone, Copy, Default)]
struct Scoped {
    from_start: &'static [&'static str],
    before_last: Option<&'static [&'static str]>,
    auto: bool,
}

fn pinned_run_scoped(
    scoped: Scoped,
    pass: bool,
    trusted: bool,
    authority: &'static str,
    sni: &'static str,
    seed: u64,
) -> PinnedTrace {
    let visits = AUTO_SWITCH_AFTER as usize;
    let run = lab("pinned").run(seed, move |cx| async move {
        let w = World::with_auto(&[], pass, scoped.auto);
        w.gate.scope().replace(scope_of(scoped.from_start));
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, visits + 1 + usize::from(trusted));
        if trusted {
            let answer = tls_visit(
                &cx,
                &w,
                "open-alias.example.test:443",
                "open-alias.example.test",
                w.client(Trusts::Teapot),
                Duration::ZERO,
            )
            .await
            .expect("a trusting client");
            assert!(answer.starts_with(b"HTTP/1.1 501 "));
        }
        for _ in 0..visits {
            let got = tls_visit(
                &cx,
                &w,
                authority,
                sni,
                w.client(Trusts::Nothing),
                Duration::ZERO,
            )
            .await;
            assert!(got.is_none(), "the client rejects teapot's leaf");
        }
        if scoped.before_last.is_some() {
            // The client sees its handshake fail before the proxy has
            // judged the failure: wait for the judgement (its finding), so
            // the scope changes after the switch, not during it.
            for _ in 0..1000 {
                if !w.interception.passthrough().status().findings.is_empty() {
                    break;
                }
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
        }
        let status_before_last = w.interception.passthrough().status();
        if let Some(hosts) = scoped.before_last {
            w.gate.scope().replace(scope_of(hosts));
        }
        let minted_before_last = w.minter.minted();
        let mut sent_hello = None;
        let last_answer = if authority.starts_with(OPEN_IP) {
            let mut stream = w.net.client(proxy_addr()).expect("client");
            let reply = send_connect(&mut stream, &connect_head(authority)).await;
            assert_eq!(reply, connect::ESTABLISHED);
            // A real ClientHello for the address (no server name: TLS
            // names no address): intercepted unless switched, and a switch
            // relays it only as a hello (bn-zir9).
            let hello = open_hello(&w);
            write_all(&mut stream, &hello).await.expect("write");
            sent_hello = Some(hello);
            stream.shutdown().await.expect("half-close");
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            Some(rest)
        } else {
            tls_visit(
                &cx,
                &w,
                authority,
                sni,
                w.client(Trusts::Origin),
                Duration::ZERO,
            )
            .await
        };
        let mut outcomes = proxy.join(&cx).await.expect("proxy");
        if trusted {
            assert_eq!(outcomes.remove(0).route, Route::Intercepted);
        }
        peers.stop(&cx).await;
        PinnedTrace {
            outcomes,
            flows: w.capture.flows(),
            minted_before_last,
            minted: w.minter.minted(),
            status_before_last,
            status: w.interception.passthrough().status(),
            last_answer,
            sent_hello,
        }
    });
    run.output
}

fn assert_rejections(t: &PinnedTrace, notice: &str, fix: &str) {
    let visits = AUTO_SWITCH_AFTER as usize;
    for (i, (outcome, flow)) in t.outcomes.iter().zip(&t.flows).take(visits).enumerate() {
        assert_eq!(
            outcome.route,
            Route::HandshakeFailed(FailureKind::CertificateRejected),
            "visit {i}"
        );
        let error = flow.error.as_deref().unwrap_or_default();
        if i + 1 < visits {
            assert_eq!(
                route_tags(flow),
                [connect::CLIENT_TLS_FAILED_TAG],
                "visit {i}"
            );
            assert!(!error.contains("ignore-hosts"), "visit {i}: {error}");
        } else {
            assert_eq!(
                route_tags(flow),
                [connect::CLIENT_TLS_FAILED_TAG, notice],
                "visit {i}"
            );
            assert!(error.contains(fix), "visit {i}: {error}");
        }
    }
}

#[test]
fn a_pinned_client_switches_an_ordinary_host_after_the_threshold() {
    let t = pinned_run(false, true, "app.example.test:443", APP, 20);
    let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
    assert_rejections(&t, SWITCHED_TAG, fix);
    let last = t.outcomes.last().expect("last");
    assert!(matches!(last.route, Route::Tunnel(_)), "{:?}", last.route);
    assert_eq!(
        t.minted, t.minted_before_last,
        "no leaf for the switched host"
    );
    assert!(
        t.last_answer
            .is_some_and(|a| a.starts_with(b"HTTP/1.1 200 ")),
        "the pinning client reached the origin itself"
    );
    let flow = t.flows.last().expect("flow");
    assert_eq!(route_tags(flow), [PINNED_CLIENT_TAG, "tunnel-closed"]);
    assert_eq!(flow.state, Some(FlowState::Passthrough));
    assert_eq!(t.status.switched, [APP]);
    assert!(t.status.client_trusts_ca);
    assert_eq!(t.status.findings.len(), 1);
    assert_eq!(t.status.findings[0].code, "pinned-client-switched");
    assert_eq!(t.status.findings[0].fix, fix);
}

#[test]
fn under_a_pass_an_unrestricted_destination_is_switched() {
    let t = pinned_run(true, true, "192.0.2.20:443", OPEN_IP, 21);
    assert_rejections(
        &t,
        SWITCHED_TAG,
        "teapot config set ignore-hosts '[\"192.0.2.20\"]'",
    );
    let last = t.outcomes.last().expect("last");
    assert!(matches!(last.route, Route::Tunnel(_)), "{:?}", last.route);
    assert!(t.sent_hello.is_some());
    assert_eq!(t.last_answer, t.sent_hello, "the hello was echoed whole");
    assert_eq!(t.status.switched, [OPEN_IP]);
}

#[test]
fn a_name_restricted_destination_is_never_switched_and_gets_the_command() {
    let t = pinned_run(true, true, "app.example.test:443", APP, 22);
    let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
    assert_rejections(&t, SUGGESTED_TAG, fix);
    let last = t.outcomes.last().expect("last");
    assert_eq!(
        last.route,
        Route::HandshakeFailed(FailureKind::CertificateRejected),
        "still intercepted"
    );
    assert!(t.last_answer.is_none());
    let flow = t.flows.last().expect("flow");
    assert_eq!(
        route_tags(flow),
        [connect::CLIENT_TLS_FAILED_TAG, SUGGESTED_TAG],
        "every later failure carries the command"
    );
    assert_eq!(t.status.switched, Vec::<String>::new());
    assert_eq!(t.status.findings.len(), 1);
    let finding = &t.status.findings[0];
    assert_eq!(finding.code, "pinned-client-suggested");
    assert_eq!(finding.host, APP);
    assert_eq!(finding.fix, fix);
    assert_eq!(finding.rejected_in_a_row, AUTO_SWITCH_AFTER + 1);
}

#[test]
fn without_a_client_that_trusts_the_ca_nothing_is_switched() {
    // A user who has not installed the CA: every client rejects the leaf.
    let t = pinned_run(false, false, "app.example.test:443", APP, 23);
    assert_rejections(&t, SUGGESTED_TAG, "`teapot ca install`");
    let last = t.outcomes.last().expect("last");
    assert_eq!(
        last.route,
        Route::HandshakeFailed(FailureKind::CertificateRejected),
        "still intercepted: nothing switched"
    );
    let error = t
        .flows
        .last()
        .and_then(|f| f.error.clone())
        .unwrap_or_default();
    let ca = error.find("teapot ca install").expect("the CA first");
    let ignore = error.find("ignore-hosts").expect("then ignore-hosts");
    assert!(ca < ignore, "{error}");
    assert!(!t.status.client_trusts_ca);
    assert_eq!(t.status.switched, Vec::<String>::new());
    let finding = &t.status.findings[0];
    assert_eq!(finding.code, "client-does-not-trust-ca");
    assert_eq!(finding.fix, "teapot ca install");
    assert_eq!(
        finding.then.as_deref(),
        Some("teapot config set ignore-hosts '[\"app.example.test\"]'")
    );
}

// ---- scope (bn-zir9) ------------------------------------------------------------------

/// Plan 4: the engagement target is never passed through by itself. The
/// same pinning client as in the switch test above, the host in scope: it
/// stays intercepted, and every failure past the threshold carries the
/// command that passes it through by hand.
#[test]
fn a_pinned_client_of_an_in_scope_host_is_suggested_never_switched() {
    let scoped = Scoped {
        from_start: &["app.example.test"],
        before_last: None,
        auto: true,
    };
    let t = pinned_run_scoped(scoped, false, true, "app.example.test:443", APP, 24);
    let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
    assert_rejections(&t, SUGGESTED_TAG, fix);
    let last = t.outcomes.last().expect("last");
    assert_eq!(
        last.route,
        Route::HandshakeFailed(FailureKind::CertificateRejected),
        "still intercepted"
    );
    assert!(
        t.last_answer.is_none(),
        "the client never reached the origin"
    );
    let flow = t.flows.last().expect("flow");
    assert_eq!(
        route_tags(flow),
        [connect::CLIENT_TLS_FAILED_TAG, SUGGESTED_TAG],
        "every later failure carries the command"
    );
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(error.contains("is in scope"), "{error}");
    assert!(error.contains(fix), "{error}");
    assert!(
        t.flows
            .iter()
            .all(|f| f.state != Some(FlowState::Passthrough)),
        "nothing was passed through"
    );
    assert_eq!(t.status.switched, Vec::<String>::new());
    assert!(t.status.client_trusts_ca);
    assert_eq!(t.status.findings.len(), 1);
    let finding = &t.status.findings[0];
    assert_eq!(finding.code, IN_SCOPE_CODE);
    assert_eq!(finding.host, APP);
    assert_eq!(finding.fix, fix);
    assert_eq!(finding.rejected_in_a_row, AUTO_SWITCH_AFTER + 1);
}

/// A scope that covers other hosts changes nothing for this one: it is out
/// of scope, so it is switched as before.
#[test]
fn a_pinned_client_of_an_out_of_scope_host_is_still_switched() {
    let scoped = Scoped {
        from_start: &["notpinned.example.test", "*.app.example.test"],
        before_last: None,
        auto: true,
    };
    let t = pinned_run_scoped(scoped, false, true, "app.example.test:443", APP, 25);
    assert_rejections(
        &t,
        SWITCHED_TAG,
        "teapot config set ignore-hosts '[\"app.example.test\"]'",
    );
    let last = t.outcomes.last().expect("last");
    assert!(matches!(last.route, Route::Tunnel(_)), "{:?}", last.route);
    assert!(
        t.last_answer
            .is_some_and(|a| a.starts_with(b"HTTP/1.1 200 ")),
        "the pinning client reached the origin itself"
    );
    assert_eq!(t.status.switched, [APP]);
    assert_eq!(t.status.findings[0].code, SWITCHED_CODE);
}

/// The host was switched while out of scope; then the scope came to cover
/// it (the gate's snapshot replaced, nothing else told). Its next `CONNECT`
/// is intercepted again, and the status says it is in scope, with the
/// command.
#[test]
fn a_switched_host_that_comes_into_scope_is_intercepted_again() {
    let scoped = Scoped {
        from_start: &[],
        before_last: Some(&["app.example.test"]),
        auto: true,
    };
    let t = pinned_run_scoped(scoped, false, true, "app.example.test:443", APP, 26);
    let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
    assert_rejections(&t, SWITCHED_TAG, fix);
    assert_eq!(t.status_before_last.switched, [APP], "switched first");
    let last = t.outcomes.last().expect("last");
    assert_eq!(
        last.route,
        Route::HandshakeFailed(FailureKind::CertificateRejected),
        "intercepted again"
    );
    assert!(t.last_answer.is_none());
    let flow = t.flows.last().expect("flow");
    assert_eq!(
        route_tags(flow),
        [connect::CLIENT_TLS_FAILED_TAG, SUGGESTED_TAG]
    );
    assert_eq!(t.status.switched, Vec::<String>::new());
    let finding = &t.status.findings[0];
    assert_eq!(finding.code, IN_SCOPE_CODE);
    assert_eq!(finding.fix, fix);
}

// ---- a switch holds for its own server name only (bn-zir9) --------------------------

/// How a client reaches the proxy: an HTTP `CONNECT`, or SOCKS5 (the shared
/// handoff, `socks::serve_with`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Http,
    Socks,
}

/// The proxy side for `via`: one connection.
async fn front_via<S: ConnStream>(
    cx: &Cx,
    w: &World,
    stream: S,
    remote: SocketAddr,
    via: Via,
) -> Option<ConnectOutcome> {
    match via {
        Via::Http => Some(front(cx, w, stream, remote).await),
        Via::Socks => {
            let env = ConnectEnv {
                gate: &w.gate,
                tunnels: &*w.connector,
                interception: &w.interception,
                inner: &Answer501,
                capture: &w.capture,
            };
            let facts = ConnectionFacts {
                client_addr: Some(remote),
                listener_addr: Some(proxy_addr()),
                ..ConnectionFacts::default()
            };
            let _ = teapot_engine::socks::serve_with(cx, &w.ctx, &env, stream, facts).await;
            None
        }
    }
}

/// [`spawn_proxy`] for `via`.
fn spawn_proxy_via(
    cx: &Cx,
    w: &Arc<World>,
    listener: NetListener,
    connections: usize,
    via: Via,
) -> asupersync::runtime::TaskHandle<Vec<Option<ConnectOutcome>>> {
    let w = Arc::clone(w);
    cx.spawn(move |scx| async move {
        name_task(&scx, "proxy");
        let mut out = Vec::new();
        for _ in 0..connections {
            let (stream, remote) = listener.accept().await.expect("accept");
            out.push(Box::pin(front_via(&scx, &w, stream, remote, via)).await);
        }
        out
    })
    .expect("spawn proxy")
}

/// Opens a tunnel to `authority` (`name:port`) through the proxy by `via`.
async fn open_via(w: &World, via: Via, authority: &str) -> teapot_lab::vnet::NetStream {
    let mut stream = w.net.client(proxy_addr()).expect("client");
    match via {
        Via::Http => {
            let reply = send_connect(&mut stream, &connect_head(authority)).await;
            assert_eq!(reply, connect::ESTABLISHED, "the reply is exactly the 200");
        }
        Via::Socks => {
            let (name, port) = authority.rsplit_once(':').expect("name:port");
            let port: u16 = port.parse().expect("port");
            write_all(&mut stream, &[5, 1, 0]).await.expect("greeting");
            let mut method = [0_u8; 2];
            stream.read_exact(&mut method).await.expect("method");
            assert_eq!(method, [5, 0], "no authentication");
            let mut request = vec![5, 1, 0, 3, u8::try_from(name.len()).expect("short name")];
            request.extend_from_slice(name.as_bytes());
            request.extend_from_slice(&port.to_be_bytes());
            write_all(&mut stream, &request).await.expect("request");
            let mut reply = [0_u8; 10];
            stream.read_exact(&mut reply).await.expect("reply");
            assert_eq!(reply[..2], [5, 0], "succeeded");
        }
    }
    stream
}

/// [`tls_visit`] by `via`, without lingering.
async fn tls_visit_via(
    w: &World,
    via: Via,
    authority: &str,
    sni: &str,
    config: Arc<ClientConfig>,
) -> Option<Vec<u8>> {
    let stream = open_via(w, via, authority).await;
    let mut tls = TlsConnector::new((*config).clone())
        .connect(sni, stream)
        .await
        .ok()?;
    let request = format!("GET / HTTP/1.1\r\nHost: {sni}\r\n\r\n");
    write_all(&mut tls, request.as_bytes()).await.expect("GET");
    let mut answer = Vec::new();
    let mut chunk = vec![0_u8; 4096];
    while !answer.windows(4).any(|w| w == b"\r\n\r\n") {
        match read_some(&mut tls, &mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => answer.extend_from_slice(&chunk[..n]),
        }
    }
    let _ = tls.shutdown().await;
    Some(answer)
}

/// The switched authority: out of scope, on the same address as `APP`.
const SWITCHED: &str = "notpinned.example.test";

/// What a two-connection SNI run shows.
#[derive(Debug)]
struct SniTrace {
    outcomes: Vec<Option<ConnectOutcome>>,
    flows: Vec<Flow>,
    /// The answer to a client naming the in-scope `APP` under the switched
    /// authority (it trusts teapot's CA, so interception can complete).
    in_scope_answer: Option<Vec<u8>>,
    /// The finding's last hello after that connection.
    after_in_scope: Option<teapot_engine::passthrough::HelloSeen>,
    /// The answer to a client pinning the origin and naming the switched
    /// host itself.
    same_answer: Option<Vec<u8>>,
    after_same: Option<teapot_engine::passthrough::HelloSeen>,
    /// What the client got after bytes that are no `ClientHello`.
    garbage_answer: Vec<u8>,
    status: teapot_engine::passthrough::PassthroughStatus,
}

/// `APP` in scope, `proxy.auto-passthrough` on. `SWITCHED` (same address,
/// out of scope) is switched by a pinning client; then, by `via`: a `CONNECT` to `SWITCHED` whose hello
/// names `APP`; one whose hello names `SWITCHED`; one whose first bytes are
/// no hello.
fn sni_run(via: Via, seed: u64) -> SniTrace {
    let visits = AUTO_SWITCH_AFTER as usize;
    let run = lab("pinned-sni").run(seed, move |cx| async move {
        let w = World::with_auto(&[], false, true);
        w.gate.scope().replace(scope_of(&[APP]));
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy_via(&cx, &w, listener, 1 + visits + 3, via);
        let switched = format!("{SWITCHED}:443");
        let trusted = tls_visit_via(
            &w,
            via,
            "open-alias.example.test:443",
            "open-alias.example.test",
            w.client(Trusts::Teapot),
        )
        .await;
        assert!(trusted.is_some(), "a trusting client");
        for _ in 0..visits {
            let got = tls_visit_via(&w, via, &switched, SWITCHED, w.client(Trusts::Nothing)).await;
            assert!(got.is_none(), "the client rejects teapot's leaf");
        }
        // The client sees its handshake fail before the proxy judges it.
        for _ in 0..1000 {
            if !w.interception.passthrough().status().switched.is_empty() {
                break;
            }
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        assert_eq!(
            w.interception.passthrough().status().switched,
            [SWITCHED],
            "switched"
        );
        let last_hello = |w: &World| {
            w.interception
                .passthrough()
                .status()
                .findings
                .into_iter()
                .find(|f| f.host == SWITCHED)
                .and_then(|f| f.last_hello)
        };
        let in_scope_answer =
            tls_visit_via(&w, via, &switched, APP, w.client(Trusts::Teapot)).await;
        let after_in_scope = last_hello(&w);
        let same_answer =
            tls_visit_via(&w, via, &switched, SWITCHED, w.client(Trusts::Origin)).await;
        let after_same = last_hello(&w);
        let mut stream = open_via(&w, via, &switched).await;
        write_all(&mut stream, b"\x16\x03\x01ping")
            .await
            .expect("write");
        stream.shutdown().await.expect("half-close");
        let mut garbage_answer = Vec::new();
        let _ = stream.read_to_end(&mut garbage_answer).await;
        let outcomes = proxy.join(&cx).await.expect("proxy");
        peers.stop(&cx).await;
        SniTrace {
            outcomes,
            flows: w.capture.flows(),
            in_scope_answer,
            after_in_scope,
            same_answer,
            after_same,
            garbage_answer,
            status: w.interception.passthrough().status(),
        }
    });
    run.output
}

fn assert_sni_bound(t: &SniTrace) {
    // The in-scope name under the switched authority was intercepted: the
    // client finished a handshake with teapot's leaf, and the gate's name
    // check refused the request inside (the names disagree). Not raw.
    let answer = t
        .in_scope_answer
        .as_deref()
        .expect("intercepted: handshake done");
    assert!(
        !answer.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(answer)
    );
    let seen = t.after_in_scope.as_ref().expect("hello recorded");
    assert_eq!(seen.server_name.as_deref(), Some(APP));
    assert!(!seen.passed_through);
    // The switched host's own name is still relayed raw, end to end.
    assert!(
        t.same_answer
            .as_deref()
            .is_some_and(|a| a.starts_with(b"HTTP/1.1 200 ")),
        "the pinning client reached the origin: {:?}",
        t.same_answer
    );
    let seen = t.after_same.as_ref().expect("hello recorded");
    assert_eq!(seen.server_name.as_deref(), Some(SWITCHED));
    assert!(seen.passed_through);
    // Exactly one raw tunnel: that one, with its server name recorded.
    let raw: Vec<&Flow> = t
        .flows
        .iter()
        .filter(|f| f.state == Some(FlowState::Passthrough))
        .collect();
    assert_eq!(raw.len(), 1, "{:?}", t.flows);
    assert_eq!(raw[0].client_sni.as_deref(), Some(SWITCHED));
    assert!(route_tags(raw[0]).contains(&PINNED_CLIENT_TAG));
    // Bytes that are no ClientHello: refused, never relayed.
    let refused = t.flows.last().expect("flow");
    assert!(
        route_tags(refused).contains(&PASSTHROUGH_REFUSED_TAG),
        "{refused:?}"
    );
    assert_eq!(refused.state, Some(FlowState::Error));
    assert!(
        t.garbage_answer.is_empty(),
        "nothing came back from a server"
    );
    assert_eq!(t.status.switched, [SWITCHED], "the switch itself stays");
}

#[test]
fn a_switched_authority_relays_only_its_own_server_name_over_http_connect() {
    let t = sni_run(Via::Http, 30);
    assert_sni_bound(&t);
    let routes: Vec<&Route> = t.outcomes.iter().flatten().map(|o| &o.route).collect();
    let n = routes.len();
    assert!(
        matches!(routes[n - 3], Route::RefusedInside(_)),
        "in-scope name: intercepted and refused inside: {:?}",
        routes[n - 3]
    );
    assert!(
        matches!(routes[n - 2], Route::Tunnel(_)),
        "{:?}",
        routes[n - 2]
    );
    assert!(
        matches!(routes[n - 1], Route::RefusedInside(_)),
        "no hello: refused: {:?}",
        routes[n - 1]
    );
}

#[test]
fn a_switched_authority_relays_only_its_own_server_name_over_socks() {
    let t = sni_run(Via::Socks, 31);
    assert_sni_bound(&t);
}

// ---- automatic switches are the operator's choice (bn-zir9) -----------------------

/// What a run with `proxy.auto-passthrough` at its default shows.
#[derive(Debug)]
struct UnswitchedTrace {
    outcomes: Vec<Option<ConnectOutcome>>,
    flows: Vec<Flow>,
    /// What the pinning client got on the visit after the threshold.
    last_answer: Option<Vec<u8>>,
    status: teapot_engine::passthrough::PassthroughStatus,
}

/// `proxy.auto-passthrough` off (the default), nothing in scope. A client
/// that trusts teapot's CA visits another host (so a switch would be
/// allowed), a pinning client rejects `APP`'s leaf `AUTO_SWITCH_AFTER`
/// times, its finding is waited for, and then the same pinning client (it
/// trusts the origin only) visits `APP` once more, all by `via`.
fn unswitched_run(via: Via, seed: u64) -> UnswitchedTrace {
    let visits = AUTO_SWITCH_AFTER as usize;
    let run = lab("pinned-off").run(seed, move |cx| async move {
        let w = World::new(&[], false);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy_via(&cx, &w, listener, 1 + visits + 1, via);
        let app = format!("{APP}:443");
        let trusted = tls_visit_via(
            &w,
            via,
            "open-alias.example.test:443",
            "open-alias.example.test",
            w.client(Trusts::Teapot),
        )
        .await;
        assert!(trusted.is_some(), "a trusting client");
        for _ in 0..visits {
            let got = tls_visit_via(&w, via, &app, APP, w.client(Trusts::Nothing)).await;
            assert!(got.is_none(), "the client rejects teapot's leaf");
        }
        // The client sees its handshake fail before the proxy judges it:
        // wait for the judgement, so the last visit comes after it.
        for _ in 0..1000 {
            if !w.interception.passthrough().status().findings.is_empty() {
                break;
            }
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        let last_answer = tls_visit_via(&w, via, &app, APP, w.client(Trusts::Origin)).await;
        let outcomes = proxy.join(&cx).await.expect("proxy");
        peers.stop(&cx).await;
        UnswitchedTrace {
            outcomes,
            flows: w.capture.flows(),
            last_answer,
            status: w.interception.passthrough().status(),
        }
    });
    run.output
}

fn assert_not_switched(t: &UnswitchedTrace) {
    let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
    assert!(
        t.last_answer.is_none(),
        "the pinning client never reached the origin: {:?}",
        t.last_answer
    );
    assert!(
        t.flows
            .iter()
            .all(|f| f.state != Some(FlowState::Passthrough)),
        "nothing was passed through: {:?}",
        t.flows
    );
    // Intercepted: teapot served its leaf, the pinning client rejected it,
    // and the failure carries the command.
    let last = t.flows.last().expect("flow");
    assert_eq!(
        route_tags(last),
        [connect::CLIENT_TLS_FAILED_TAG, SUGGESTED_TAG],
        "the failure carries the command"
    );
    let error = last.error.as_deref().unwrap_or_default();
    assert!(error.contains(fix), "{error}");
    assert!(error.contains("proxy.auto-passthrough is off"), "{error}");
    assert!(!t.status.auto_passthrough);
    assert_eq!(t.status.switched, Vec::<String>::new());
    assert_eq!(t.status.findings.len(), 1, "{:?}", t.status.findings);
    let finding = &t.status.findings[0];
    assert_eq!(finding.code, AUTO_OFF_CODE);
    assert_eq!(finding.host, APP);
    assert_eq!(finding.fix, fix);
    assert_eq!(finding.allowed_by, None);
}

#[test]
fn by_default_a_pinned_client_is_not_switched_over_http_connect() {
    let t = unswitched_run(Via::Http, 32);
    assert_not_switched(&t);
    let last = t.outcomes.last().and_then(Option::as_ref).expect("outcome");
    assert_eq!(
        last.route,
        Route::HandshakeFailed(FailureKind::CertificateRejected),
        "still intercepted"
    );
}

#[test]
fn by_default_a_pinned_client_is_not_switched_over_socks() {
    let t = unswitched_run(Via::Socks, 33);
    assert_not_switched(&t);
}

// ---- ClientHello screening on a name-restricted destination -----------------------

/// The `ClientHello` a client sends for `sni`, produced sans-io.
/// A `ClientHello` for `OPEN_IP` from a client that pins the origin.
fn open_hello(w: &World) -> Vec<u8> {
    client_hello(&w.client(Trusts::Origin), OPEN_IP)
}

fn client_hello(config: &Arc<ClientConfig>, sni: &str) -> Vec<u8> {
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
    let mut conn = rustls::ClientConnection::new(Arc::clone(config), name).expect("client");
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).expect("hello");
    }
    out
}

fn bare_connect_head(authority: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\n\r\n").into_bytes()
}

/// What a screened tunnel shows.
#[derive(Debug)]
struct Screened {
    outcome: ConnectOutcome,
    flows: Vec<Flow>,
    minted: u64,
    origin_sni: Vec<Option<String>>,
    /// Bytes the origin received.
    origin_received: u64,
    dials: usize,
    millis: u64,
}

/// Under the pass, `ignore-hosts = [APP]`: `CONNECT app.example.test:443`
/// (with or without `Host`), the `200`, then `pieces` written with a second
/// of virtual time between them, then whatever the proxy sends back.
fn screened(host_header: bool, pieces: Vec<Vec<u8>>, seed: u64) -> Screened {
    let run = lab("screened").run(seed, move |cx| async move {
        let w = World::new(&[APP], true);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let started = cx.now();
        let mut stream = w.net.client(proxy_addr()).expect("client");
        let head = if host_header {
            connect_head("app.example.test:443")
        } else {
            bare_connect_head("app.example.test:443")
        };
        let reply = send_connect(&mut stream, &head).await;
        assert_eq!(reply, connect::ESTABLISHED);
        for (i, piece) in pieces.iter().enumerate() {
            if i > 0 {
                asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
            }
            write_all(&mut stream, piece).await.expect("write");
        }
        // The origin's answer (ServerHello) when tunnelled; the close when
        // refused.
        let mut chunk = vec![0_u8; 4096];
        let _ = read_some(&mut stream, &mut chunk).await;
        let _ = stream.shutdown().await;
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        drop(stream);
        let outcome = proxy.join(&cx).await.expect("proxy").remove(0);
        let millis = cx.now().duration_since(started) / 1_000_000;
        peers.stop(&cx).await;
        Screened {
            outcome,
            flows: w.capture.flows(),
            minted: w.minter.minted(),
            origin_sni: w
                .net
                .handle(sock(APP_IP, 443))
                .connections()
                .iter()
                .map(|c| c.sni.clone())
                .collect(),
            origin_received: w.net.handle(sock(APP_IP, 443)).bytes_received(),
            dials: w.net.dials().len(),
            millis,
        }
    });
    run.output
}

#[test]
fn a_restricted_destination_tunnels_a_listed_server_name_byte_exact() {
    let run = lab("screened ok").run(30, |cx| async move {
        let w = World::new(&[APP], true);
        let peers = w.net.start(&cx).expect("peers");
        let listener = w.net.listen(proxy_addr());
        let mut proxy = spawn_proxy(&cx, &w, listener, 1);
        let answer = tls_visit(
            &cx,
            &w,
            "app.example.test:443",
            APP,
            w.client(Trusts::Origin),
            Duration::ZERO,
        )
        .await;
        let outcome = proxy.join(&cx).await.expect("proxy").remove(0);
        peers.stop(&cx).await;
        let origin = w.net.handle(sock(APP_IP, 443));
        (
            answer,
            outcome,
            w.capture.flows(),
            w.minter.minted(),
            (origin.bytes_received(), origin.bytes_sent()),
            origin.connections().first().and_then(|c| c.sni.clone()),
        )
    });
    let (answer, outcome, flows, minted, origin_bytes, origin_sni) = run.output;
    assert!(answer.is_some_and(|a| a.starts_with(b"HTTP/1.1 200 ")));
    let Route::Tunnel(report) = outcome.route else {
        panic!("not a tunnel: {:?}", outcome.route);
    };
    assert_eq!(
        (
            report.summary.client_to_server,
            report.summary.server_to_client
        ),
        origin_bytes,
        "the hello read for the check reached the origin unchanged, and all after it"
    );
    assert_eq!(minted, 0);
    assert_eq!(origin_sni.as_deref(), Some(APP));
    assert_eq!(route_tags(&flows[0]), [IGNORED_TAG, "tunnel-closed"]);
}

#[test]
fn a_restricted_destination_refuses_another_tenants_server_name() {
    let hello = |sni| client_hello(&client_config(None, &LabClock::default().shared()), sni);
    // The CONNECT's Host names APP, the hello another tenant: a conflict.
    let s = screened(true, vec![hello("api.example.test")], 31);
    assert_eq!(s.outcome.route, Route::RefusedInside("host-disagrees"));
    // No Host to disagree: the name is not listed for the address.
    let s2 = screened(false, vec![hello("api.example.test")], 32);
    assert_eq!(s2.outcome.route, Route::RefusedInside("name-not-listed"));
    for s in [s, s2] {
        assert_eq!(s.dials, 0, "nothing dialled");
        assert!(s.origin_sni.is_empty(), "no peer reached");
        assert_eq!(s.minted, 0);
        assert_eq!(s.flows.len(), 1);
        assert_eq!(route_tags(&s.flows[0]), [PASSTHROUGH_REFUSED_TAG]);
        assert_eq!(s.flows[0].state, Some(FlowState::Error));
    }
}

#[test]
fn a_restricted_destination_refuses_bytes_that_are_not_tls_or_never_come() {
    let s = screened(true, vec![b"SSH-2.0-lab\r\n".to_vec()], 33);
    assert_eq!(s.outcome.route, Route::RefusedInside("passthrough-not-tls"));
    assert_eq!(s.dials, 0);
    assert!(
        s.flows[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("does not start with a TLS ClientHello"))
    );

    // Nothing at all: refused after the header timeout, in virtual time.
    let s = screened(true, Vec::new(), 34);
    assert_eq!(
        s.outcome.route,
        Route::RefusedInside("passthrough-no-hello")
    );
    assert_eq!(s.dials, 0);
    let want = u64::try_from(HEADER_TIMEOUT.as_millis()).expect("ms");
    assert!((want..want + 50).contains(&s.millis), "{} ms", s.millis);
}

#[test]
fn a_client_hello_split_across_reads_is_still_parsed() {
    let hello = client_hello(&client_config(None, &LabClock::default().shared()), APP);
    assert!(hello.len() > 60, "{}", hello.len());
    let pieces = vec![
        hello[..3].to_vec(),
        hello[3..40].to_vec(),
        hello[40..].to_vec(),
    ];
    let s = screened(true, pieces, 35);
    assert!(
        matches!(s.outcome.route, Route::Tunnel(_)),
        "{:?}",
        s.outcome.route
    );
    assert_eq!(s.origin_sni.len(), 1, "the origin was reached");
    assert_eq!(
        s.origin_received,
        hello.len() as u64,
        "the whole hello reached it, unchanged in length"
    );
    assert_eq!(s.minted, 0);
    assert_eq!(route_tags(&s.flows[0])[0], IGNORED_TAG);
    assert!(
        s.millis >= 2000,
        "three reads, a second apart: {} ms",
        s.millis
    );
}

/// bn-3mmjy: a hello with a post-quantum key share is over one TCP segment
/// (1460 bytes on Ethernet), so a client's often comes in two reads. Cut at
/// each boundary the reader could trip on, it is read and relayed whole.
#[test]
fn a_post_quantum_client_hello_in_two_parts_is_read_whole() {
    let hello = client_hello(&client_config(None, &LabClock::default().shared()), APP);
    assert!(hello.len() > 1200, "it has the key share: {}", hello.len());
    // The record header, the handshake header, the random, inside the key
    // share, and the last byte.
    for (seed, at) in [1, 3, 5, 6, 9, 11, 43, 700, hello.len() - 1]
        .into_iter()
        .enumerate()
    {
        let pieces = vec![hello[..at].to_vec(), hello[at..].to_vec()];
        let s = screened(true, pieces, 100 + seed as u64);
        assert!(
            matches!(s.outcome.route, Route::Tunnel(_)),
            "cut at {at}: {:?}",
            s.outcome.route
        );
        assert_eq!(s.origin_sni.len(), 1, "cut at {at}: the origin was reached");
        assert_eq!(s.origin_received, hello.len() as u64, "cut at {at}");
    }
}

// ---- the real engine ----------------------------------------------------------------

/// `ignore-hosts` in `config.toml` takes effect in a real engine on loopback:
/// a tunnel to the listed address that starts like TLS is relayed to a
/// loopback echo server untouched (interception would answer it with a
/// handshake), and the flow in the store is a tagged pass-through summary.
#[test]
fn an_ignore_hosts_entry_in_config_toml_takes_effect_in_the_engine() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use teapot_core::dirs::Env;
    use teapot_engine::engine::{self, EngineOptions};
    use teapot_store::open::open_read;
    use teapot_store::project::ProjectDir;

    let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
    let echo_addr = echo.local_addr().expect("addr");
    let echo_thread = std::thread::spawn(move || {
        let mut s = bounded(echo.accept().expect("accept").0);
        let mut buf = [0_u8; 1024];
        while let Ok(n) = s.read(&mut buf) {
            if n == 0 || s.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = s.shutdown(std::net::Shutdown::Write);
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let project = tmp.path().join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(tmp.path().join("run")).expect("runtime dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        "ignore-hosts = [\"127.0.0.1\"]\n\n[proxy]\nport = 0\nworkers = 2\n",
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .with("XDG_DATA_HOME", tmp.path().join("data"))
        .with("XDG_STATE_HOME", tmp.path().join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;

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

    let mut stream = bounded_within(
        TcpStream::connect(started.listener).expect("connect"),
        Duration::from_secs(30),
    );
    let hello: &[u8] = b"\x16\x03\x01\x00\x05hello";
    write!(
        stream,
        "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n"
    )
    .expect("write");
    let mut reply = vec![0_u8; connect::ESTABLISHED.len()];
    stream.read_exact(&mut reply).expect("200");
    assert_eq!(reply, connect::ESTABLISHED);
    stream.write_all(hello).expect("write");
    let mut echoed = vec![0_u8; hello.len()];
    stream.read_exact(&mut echoed).expect("echo");
    assert_eq!(echoed, hello, "relayed untouched");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("half-close");
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).expect("end");
    drop(stream);
    echo_thread.join().expect("echo thread");

    started.shutdown.request();
    let stopped = engine
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
    assert!(stopped.proxy.quiescent, "{stopped:?}");

    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let (state, up, down): (String, i64, i64) = conn
        .query_row("SELECT state, tunnel_up, tunnel_down FROM flows", (), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("one flow");
    assert_eq!(state, "passthrough");
    let n = i64::try_from(hello.len()).expect("len");
    assert_eq!((up, down), (n, n));
    let mut tags: Vec<String> = conn
        .prepare("SELECT tag FROM flow_tags ORDER BY tag")
        .expect("tags")
        .query_map((), |r| r.get(0))
        .expect("query")
        .map(|t| t.expect("tag"))
        .collect();
    tags.sort();
    assert_eq!(tags, [IGNORED_TAG, "tunnel-closed"]);
}

/// bn-zir9, in a real engine: a host switched to pass-through is advised by
/// `flows list` and `proxy status` with the command that keeps it so; a
/// `scope add` that covers it ends the switch and says so in its advice,
/// with the command that passes it through by hand. The switch is made
/// through the engine's own pass-through state (the lab tests above drive
/// it with real handshakes); the commands go through the engine's registry.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one story: switch, advice, scope add, advice after"
)]
fn scope_add_ends_a_switch_and_says_so_in_the_engine() {
    use serde_json::json;
    use teapot_api::registry::{Advice, Client, ClientKind, CollectItems, Envelope, Request};
    use teapot_core::dirs::Env;
    use teapot_core::names::canonical::canonicalize_authority;
    use teapot_engine::engine::{self, EngineOptions};
    use teapot_engine::passthrough::Hold;
    use teapot_engine::tls::client_failures::HostFailures;
    use teapot_store::project::ProjectDir;

    let tmp = tempfile::tempdir().expect("tempdir");
    let project = tmp.path().join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(tmp.path().join("run")).expect("runtime dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        // bn-zir9: automatic switches are the operator's choice.
        "[proxy]\nport = 0\nworkers = 2\nauto-passthrough = true\n",
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .with("XDG_DATA_HOME", tmp.path().join("data"))
        .with("XDG_STATE_HOME", tmp.path().join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // Hang guard only, never a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the engine started");
    let registry = teapot_engine::commands::engine_registry(&started.engine).expect("registry");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("command runtime");
    let call = |command: &str, args: serde_json::Value| -> Envelope {
        let request = Request::new(
            command,
            args,
            Client::new(ClientKind::Cli),
            OffsetDateTime::UNIX_EPOCH,
        );
        runtime
            .block_on(registry.invoke(&started.engine, &request, &mut CollectItems::default()))
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
    };
    let of_kind = |env: &Envelope, kind: &str| -> Vec<Advice> {
        env.advice
            .iter()
            .filter(|a| a.kind == kind)
            .cloned()
            .collect()
    };
    let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";

    // Switched: another host's client trusts the CA, this one's rejected
    // the certificate three times in a row.
    let passthrough = started.engine.interception.passthrough();
    let host = |s: &str| canonicalize_authority(s.as_bytes()).expect("host");
    passthrough.note_success(&host("other.example.test"));
    let counts = HostFailures {
        rejected_in_a_row: AUTO_SWITCH_AFTER,
        failures: u64::from(AUTO_SWITCH_AFTER),
        ..HostFailures::default()
    };
    let notice = passthrough
        .after_failure(
            &host("app.example.test"),
            FailureKind::CertificateRejected,
            Some(counts),
            Hold::default(),
            OffsetDateTime::UNIX_EPOCH,
        )
        .expect("switched");
    assert_eq!(notice.tag, SWITCHED_TAG);
    assert!(
        passthrough.status().auto_passthrough,
        "read from [proxy] auto-passthrough"
    );

    for command in ["flows.list", "proxy.status"] {
        let env = call(command, json!({}));
        let advice = of_kind(&env, SWITCHED_CODE);
        assert_eq!(advice.len(), 1, "{command}: {:?}", env.advice);
        assert!(
            advice[0].message.starts_with("app.example.test: "),
            "{command}: {}",
            advice[0].message
        );
        assert_eq!(advice[0].command.as_deref(), Some(fix), "{command}");
    }

    // `scope add` covers it: the switch ends, and the reply says so.
    let added = call("scope.add", json!({"target": "app.example.test"}));
    let advice = of_kind(&added, IN_SCOPE_CODE);
    assert_eq!(advice.len(), 1, "{:?}", added.advice);
    assert!(
        advice[0]
            .message
            .contains("passed app.example.test through")
            && advice[0].message.contains("intercepts it again"),
        "{}",
        advice[0].message
    );
    assert_eq!(advice[0].command.as_deref(), Some(fix));
    assert_eq!(passthrough.status().switched, Vec::<String>::new());
    assert_eq!(
        passthrough.choose(
            &host("app.example.test"),
            Hold::default(),
            OffsetDateTime::UNIX_EPOCH
        ),
        None,
        "intercepted again"
    );

    // Afterwards: `flows list` has no switch to tell; `proxy status` tells
    // the in-scope finding.
    let listed = call("flows.list", json!({}));
    assert!(
        of_kind(&listed, SWITCHED_CODE).is_empty(),
        "{:?}",
        listed.advice
    );
    let status = call("proxy.status", json!({}));
    assert!(
        of_kind(&status, SWITCHED_CODE).is_empty(),
        "{:?}",
        status.advice
    );
    assert_eq!(
        of_kind(&status, IN_SCOPE_CODE).len(),
        1,
        "{:?}",
        status.advice
    );

    drop(registry);
    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}

// ---- bn-23vf (review cr-1btk0z): a close between the ClientHello and the recheck --------

/// A census that holds until `broken` is set.
struct HoldsUntil(Arc<std::sync::atomic::AtomicBool>);

impl Census for HoldsUntil {
    fn holds(&self, _full: bool) -> bool {
        !self.0.load(Ordering::SeqCst)
    }
}

/// What a gated tunnel whose hello the gate cut shows.
struct HelloCut {
    outcome: Option<ConnectOutcome>,
    flow: Flow,
    dials: usize,
}

/// `CONNECT app.example.test:443` (with `Host`) on a connection the browser's
/// sandbox gate gates; after the `200` a census stops holding, then the
/// client's `ClientHello` names `api.example.test`, which the hello's lane
/// refuses: with `pinned`, a host switched for a pinning client and no CA
/// left (bn-zir9, `pinned-client-sni-not-passed`); else a name-restricted
/// destination under `ignore-hosts` (bn-1v0, `host-disagrees`).
fn gate_closes_between_hello_and_recheck(seed: u64, pinned: bool) -> HelloCut {
    let run = lab("hello cut").run(seed, move |cx| async move {
        let w = if pinned {
            World::with_auto(&[], false, true)
        } else {
            World::new(&[APP], true)
        };
        let peers = w.net.start(&cx).expect("peers");
        if pinned {
            let visits = AUTO_SWITCH_AFTER as usize;
            let listener = w.net.listen(proxy_addr());
            let mut proxy = spawn_proxy(&cx, &w, listener, visits + 1);
            let trusting = tls_visit(
                &cx,
                &w,
                "open-alias.example.test:443",
                "open-alias.example.test",
                w.client(Trusts::Teapot),
                Duration::ZERO,
            )
            .await;
            assert!(trusting.is_some(), "a trusting client");
            for _ in 0..visits {
                let got = tls_visit(
                    &cx,
                    &w,
                    "app.example.test:443",
                    APP,
                    w.client(Trusts::Nothing),
                    Duration::ZERO,
                )
                .await;
                assert!(got.is_none(), "the client rejects teapot's leaf");
            }
            proxy.join(&cx).await.expect("proxy");
            assert_eq!(w.interception.passthrough().status().switched, [APP]);
            assert!(w.ctx.minter.take().is_some(), "no CA from now on");
        }
        let dials_before = w.net.dials().len();
        let gate = SandboxGate::new();
        gate.open();
        let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
        gate.set_census(Some(Arc::new(HoldsUntil(Arc::clone(&broken)))));
        let gated_addr = sock("127.0.0.1", 8081);
        let listener = w.net.listen(gated_addr);
        let served = Arc::clone(&w);
        let ticket = gate.ticket();
        let mut proxy = cx
            .spawn(move |scx| async move {
                name_task(&scx, "gated proxy");
                let (stream, remote) = listener.accept().await.expect("accept");
                gated(ticket, Box::pin(front(&scx, &served, stream, remote))).await
            })
            .expect("spawn gated proxy");
        let mut stream = w.net.client(gated_addr).expect("client");
        let reply = send_connect(&mut stream, &connect_head("app.example.test:443")).await;
        assert_eq!(reply, connect::ESTABLISHED);
        broken.store(true, Ordering::SeqCst);
        let hello = client_hello(&w.client(Trusts::Origin), "api.example.test");
        write_all(&mut stream, &hello).await.expect("hello");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        assert_eq!(rest, b"", "bytes reached the browser");
        let outcome = proxy.join(&cx).await.expect("gated proxy");
        peers.stop(&cx).await;
        HelloCut {
            outcome,
            flow: w.capture.flows().pop().expect("a flow"),
            dials: w.net.dials().len() - dials_before,
        }
    });
    run.output
}

/// The gate's cut recorded with the hello's facts, not the lane's refusal.
fn assert_hello_cut(cut: &HelloCut) {
    if let Some(outcome) = &cut.outcome {
        assert_eq!(
            outcome.route,
            Route::Refused("browser-sandbox-unverified"),
            "{outcome:?}"
        );
    }
    assert_eq!(cut.dials, 0, "dialled");
    let flow = &cut.flow;
    assert_eq!(route_tags(flow), ["browser-sandbox-unverified"], "{flow:?}");
    assert_eq!(flow.state, Some(FlowState::Error), "{flow:?}");
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("before the tunnel to app.example.test:443 was opened"),
        "{error}"
    );
    assert!(error.contains("a census reading did not hold"), "{error}");
    assert_eq!(
        flow.client_sni.as_deref(),
        Some("api.example.test"),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): on a name-restricted pass-through
/// destination, the gate stops allowing the task between the `ClientHello`
/// and the names' recheck: the gate's cut, not `host-disagrees`.
#[test]
fn a_close_before_a_screened_hello_s_recheck_records_the_gate_s_cut() {
    assert_hello_cut(&gate_closes_between_hello_and_recheck(40, false));
}

/// bn-23vf (review cr-1btk0z): on a host switched for a pinning client with
/// no CA left, the gate stops allowing the task between the `ClientHello`
/// (another server's name) and its judgement: the gate's cut, not
/// `pinned-client-sni-not-passed`.
#[test]
fn a_close_before_a_pinned_hello_s_judgement_records_the_gate_s_cut() {
    assert_hello_cut(&gate_closes_between_hello_and_recheck(41, true));
}
