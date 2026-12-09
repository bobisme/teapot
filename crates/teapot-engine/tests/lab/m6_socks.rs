//! SOCKS5 dispatch, admission, checked-address containment and refusals
//! (bn-rii2).

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::tls::TlsConnector;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use teapot_core::flow::{ConnectionFacts, FlowId, FlowState, Provenance, Scheme};
use teapot_engine::browser::gate::{Census, CloseCause, GateChecked, gated};
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::ca::authority::{CaSubject, CertificateAuthority};
use teapot_engine::ca::mint::RingKeys;
use teapot_engine::ca::resolver::{Minter, MinterParts};
use teapot_engine::ca::serial::OsRandom;
use teapot_engine::clock::{ClockTimeProvider, SharedClock};
use teapot_engine::connect::{ConnectEnv, InnerConn, InnerHttp};
use teapot_engine::dispatch::{
    ConnContext, ConnSettings, Dispatcher, Ended, Failure, Handler, MinterSlot, SocksDispatch,
    TimeoutKind,
};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::pipeline::capture::{CaptureSource, RecordSink, SinkClosed};
use teapot_engine::socks;
use teapot_engine::stream::ConnStream;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings};
use teapot_engine::upstream::gate_hook::Admit;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{Peer, Peers};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::record::{Annotation, AnnotationChange, FlowStart, Record};

const PROXY: &str = "127.0.0.1:8080";
const V4: &str = "192.0.2.11:2222";
const NAMED: &str = "192.0.2.10:2222";
const REBIND_FIRST: &str = "192.0.2.12:2222";
const V6: &str = "[2001:db8::10]:2222";
const STRANGER: &str = "198.51.100.9:2222";
const APP: &str = "app.example.test";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(7);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(11);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("address")
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("ip")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Default)]
struct MemCapture {
    next: Arc<AtomicU64>,
    starts: Arc<Mutex<Vec<FlowStart>>>,
    records: Arc<Mutex<Vec<Record>>>,
}

impl RecordSink for MemCapture {
    fn start_flow(
        &self,
        start: FlowStart,
    ) -> impl Future<Output = Result<FlowId, SinkClosed>> + Send + '_ {
        let id = FlowId(self.next.fetch_add(1, Ordering::SeqCst) + 1);
        lock(&self.starts).push(start);
        std::future::ready(Ok(id))
    }

    /// Queued when polled, as a store's queue does: a send dropped
    /// unpolled (a wait the gate's cut ended) queues nothing.
    #[allow(
        clippy::unused_async_trait_impl,
        reason = "queued when polled, not when the future is made"
    )]
    async fn send(&self, record: Record) -> Result<(), SinkClosed> {
        lock(&self.records).push(record);
        Ok(())
    }
}

impl CaptureSource for MemCapture {
    type Sink = Self;

    fn flow_sink(&self) -> Option<Self> {
        Some(self.clone())
    }
}

impl MemCapture {
    fn starts(&self) -> Vec<FlowStart> {
        lock(&self.starts).clone()
    }

    /// bn-23vf: the tags the records added, in order.
    fn tags(&self) -> Vec<String> {
        lock(&self.records)
            .iter()
            .filter_map(|record| match record {
                Record::Annotate(Annotation {
                    change: AnnotationChange::AddTag(tag),
                    ..
                }) => Some(tag.clone()),
                _ => None,
            })
            .collect()
    }

    fn endings(&self) -> Vec<(FlowState, Option<String>)> {
        lock(&self.records)
            .iter()
            .filter_map(|record| match record {
                Record::FlowEnd(end) => Some((end.state, end.error.clone())),
                _ => None,
            })
            .collect()
    }
}

fn pass_text() -> String {
    r#"format = 1
id = "socks-lab"
name = "socks lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "named"
address = "192.0.2.10"
protocol = "tcp"
ports = [443, 2222]
names = ["app.example.test"]

[[destination]]
label = "v4"
address = "192.0.2.11"
protocol = "tcp"
ports = [2222]

[[destination]]
label = "rebind-first"
address = "192.0.2.12"
protocol = "tcp"
ports = [2222]
names = ["rebind.test"]

[[destination]]
label = "v6"
address = "2001:db8::10"
protocol = "tcp"
ports = [2222]
"#
    .to_owned()
}

fn echo_peer() -> Peer {
    Peer::handler(|_cx, conn| async move {
        let mut stream = conn.stream;
        let mut bytes = [0_u8; 256];
        loop {
            match stream.read(&mut bytes).await {
                Ok(0) | Err(_) => return,
                Ok(n) if stream.write_all(&bytes[..n]).await.is_err() => return,
                Ok(_) => {}
            }
        }
    })
}

#[derive(Debug, Default)]
struct Answer {
    seen: Mutex<Vec<InnerConn>>,
}

impl Answer {
    fn seen(&self) -> Vec<InnerConn> {
        lock(&self.seen).clone()
    }
}

impl InnerHttp for Answer {
    async fn serve_http1<S, R, D>(
        &self,
        _cx: &Cx,
        _ctx: &ConnContext<R, D>,
        mut stream: S,
        conn: InnerConn,
    ) -> Ended
    where
        S: ConnStream,
        R: teapot_engine::upstream::resolve::Resolve + 'static,
        D: teapot_engine::upstream::dial::Dial,
    {
        lock(&self.seen).push(conn);
        let mut request = Vec::new();
        let mut bytes = [0_u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut bytes).await {
                Ok(0) => return Ended::Failed(Failure::ClientInterrupted),
                Ok(n) => request.extend_from_slice(&bytes[..n]),
                Err(error) => return Ended::Failed(Failure::ClientIo(error.kind())),
            }
            if request.len() > 8 * 1024 {
                return Ended::Failed(Failure::Unusable("socks-lab-inner-head"));
            }
        }
        match stream.write_all(OK).await {
            Ok(()) => Ended::Clean,
            Err(error) => Ended::Failed(Failure::ClientIo(error.kind())),
        }
    }
}

struct World {
    _pass: tempfile::TempDir,
    net: VirtualNet,
    clock: LabClock,
    resolver: ScriptedResolver,
    gate: Gate,
    connector: Arc<Connector<ScriptedResolver, VirtualNet>>,
    ctx: ConnContext<ScriptedResolver, VirtualNet>,
    capture: MemCapture,
    inner: Answer,
    minter: Arc<Minter>,
    teapot_root: CertificateDer<'static>,
}

impl World {
    fn new() -> Arc<Self> {
        Self::answering(Step::answer([ip("192.0.2.10")]))
    }

    /// bn-23vf: `app` is how `app.example.test` resolves.
    fn answering(app: Step) -> Arc<Self> {
        let net = VirtualNet::new();
        for peer in [addr(V4), addr(NAMED), addr(REBIND_FIRST), addr(V6)] {
            net.peer(peer, echo_peer());
        }
        let resolver = ScriptedResolver::new()
            .script("app.example.test", [app])
            .script(
                "rebind.test",
                [
                    Step::answer([ip("192.0.2.12")]),
                    Step::answer([ip("198.51.100.9")]),
                ],
            );
        let clock = LabClock::default();
        let ca = CertificateAuthority::generate(
            &CaSubject::new("socks-lab"),
            &RingKeys::ed25519(),
            &OsRandom,
            teapot_engine::clock::Clock::now_utc(&clock),
        )
        .expect("root");
        let teapot_root = ca.cert_der().clone();
        let minter = Arc::new(Minter::new(
            Arc::new(ca),
            MinterParts {
                keys: RingKeys::ed25519().shared(),
                ..MinterParts::production(clock.shared())
            },
        ));
        let shared_clock = clock.shared();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("socks.pass.toml");
        std::fs::write(&path, pass_text()).expect("write pass");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let loaded = hallpass::load(&path).expect("load pass");
        let gate = Gate::bound(
            loaded,
            GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            },
            shared_clock.clone(),
        );
        let admit: Arc<dyn Admit> = Arc::new(gate.clone());
        let connector = Arc::new(Connector::new(ConnectorParts {
            resolver: Arc::new(resolver.clone()),
            dialer: Arc::new(net.clone()),
            admit,
            tls: None,
            insecure: teapot_engine::tls::verify::InsecurePolicy::strict(),
            clock: shared_clock.clone(),
            settings: ConnectorSettings {
                overall_timeout: UPSTREAM_TIMEOUT,
                ..ConnectorSettings::default()
            },
        }));
        let ctx = ConnContext {
            gate: Arc::new(gate.clone()),
            connector: Arc::clone(&connector),
            minter: Arc::new(MinterSlot::new(Arc::clone(&minter))),
            ..ConnContext::new(
                shared_clock,
                Arc::new(resolver.clone()),
                Arc::new(net.clone()),
                ConnSettings {
                    upstream_timeout: UPSTREAM_TIMEOUT,
                    ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
                },
            )
        };
        Arc::new(Self {
            _pass: dir,
            net,
            clock,
            resolver,
            gate,
            connector,
            ctx,
            capture: MemCapture::default(),
            inner: Answer::default(),
            minter,
            teapot_root,
        })
    }

    fn env(&self) -> ConnectEnv<'_, Connector<ScriptedResolver, VirtualNet>, Answer, MemCapture> {
        ConnectEnv {
            gate: &self.gate,
            tunnels: &*self.connector,
            interception: &self.ctx.interception,
            inner: &self.inner,
            capture: &self.capture,
        }
    }

    fn client_config(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.teapot_root.clone()).expect("teapot root");
        let time = ClockTimeProvider::new(self.clock.shared()).into_provider();
        let mut config = ClientConfig::builder_with_details(
            Arc::new(rustls::crypto::ring::default_provider()),
            time,
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }
}

fn pair() -> (VirtualTcpStream, VirtualTcpStream) {
    VirtualTcpStream::pair(addr("127.0.0.1:50000"), addr(PROXY))
}

fn facts() -> ConnectionFacts {
    ConnectionFacts {
        client_addr: Some(addr("127.0.0.1:50000")),
        listener_addr: Some(addr(PROXY)),
        ..ConnectionFacts::default()
    }
}

fn spawn_socks(
    cx: &Cx,
    world: &Arc<World>,
    server: VirtualTcpStream,
) -> asupersync::runtime::TaskHandle<Ended> {
    let world = Arc::clone(world);
    cx.spawn(move |scx| async move {
        name_task(&scx, "socks server");
        let env = world.env();
        socks::serve_with(&scx, &world.ctx, &env, server, facts()).await
    })
    .expect("spawn socks")
}

fn greeting(methods: &[u8]) -> Vec<u8> {
    let mut out = vec![5, u8::try_from(methods.len()).expect("few methods")];
    out.extend_from_slice(methods);
    out
}

fn request_v4(command: u8, target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("v4")
    };
    let mut out = vec![5, command, 0, 1];
    out.extend_from_slice(&target.ip().octets());
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

fn request_v6(command: u8, target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V6(target) = target else {
        panic!("v6")
    };
    let mut out = vec![5, command, 0, 4];
    out.extend_from_slice(&target.ip().octets());
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

fn request_domain(command: u8, name: &str, port: u16) -> Vec<u8> {
    request_domain_bytes(command, name.as_bytes(), port)
}

fn request_domain_bytes(command: u8, name: &[u8], port: u16) -> Vec<u8> {
    let mut out = vec![
        5,
        command,
        0,
        3,
        u8::try_from(name.len()).expect("short name"),
    ];
    out.extend_from_slice(name);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

async fn read_array<const N: usize>(stream: &mut VirtualTcpStream) -> [u8; N] {
    let mut out = [0_u8; N];
    stream.read_exact(&mut out).await.expect("reply");
    out
}

async fn connect_echo(
    cx: &Cx,
    world: &Arc<World>,
    request: Vec<u8>,
    fragmented: bool,
    coalesced: bool,
) -> Ended {
    let (mut client, server) = pair();
    let mut task = spawn_socks(cx, world, server);
    let payload = b"hello";
    if coalesced {
        let mut all = greeting(&[0]);
        all.extend_from_slice(&request);
        all.extend_from_slice(payload);
        client.write_all(&all).await.expect("coalesced write");
    } else if fragmented {
        client.write_all(&[5]).await.expect("greeting first byte");
        client.write_all(&[1, 0]).await.expect("greeting rest");
    } else {
        client.write_all(&greeting(&[0])).await.expect("greeting");
    }
    assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
    if !coalesced {
        if fragmented {
            for byte in request {
                client.write_all(&[byte]).await.expect("request byte");
            }
        } else {
            client.write_all(&request).await.expect("request");
        }
    }
    assert_eq!(read_array::<10>(&mut client).await[1], 0);
    if !coalesced {
        client.write_all(payload).await.expect("payload");
    }
    assert_eq!(read_array::<5>(&mut client).await, *payload);
    client.shutdown().await.expect("client shutdown");
    task.join(cx).await.expect("server task")
}

#[test]
fn ipv4_ipv6_and_domain_connects_share_the_checked_relay_with_fragmented_and_coalesced_input() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks address forms").run(7, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");
        let v4 = connect_echo(&cx, &lab_world, request_v4(1, addr(V4)), false, true).await;
        let v6 = connect_echo(&cx, &lab_world, request_v6(1, addr(V6)), true, false).await;
        let domain = connect_echo(
            &cx,
            &lab_world,
            request_domain(1, "app.example.test", 2222),
            false,
            false,
        )
        .await;
        peers.stop(&cx).await;
        (v4, v6, domain)
    });
    assert_eq!(run.output, (Ended::Clean, Ended::Clean, Ended::Clean));
    assert_eq!(
        world
            .net
            .dials()
            .iter()
            .map(|dial| dial.addr)
            .collect::<Vec<_>>(),
        [addr(V4), addr(V6), addr(NAMED)]
    );
    let starts = world.capture.starts();
    assert_eq!(starts.len(), 3);
    assert!(
        starts
            .iter()
            .all(|start| start.provenance == Provenance::Relayed)
    );
    assert!(
        world
            .capture
            .endings()
            .iter()
            .all(|(state, _)| { *state == FlowState::Passthrough })
    );
    assert!(world.gate.status().questions >= 4);
    assert!(
        world.connector.proxy().is_none(),
        "SOCKS never adds an upstream chain"
    );
}

#[test]
fn curl_style_domain_request_is_intercepted_by_the_shared_connect_path() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks tls interception")
        .max_steps(400_000)
        .run(8, move |cx| async move {
            let peers = lab_world.net.start(&cx).expect("peers");
            let (mut client, server) = pair();
            let mut task = spawn_socks(&cx, &lab_world, server);
            client.write_all(&greeting(&[0])).await.expect("greeting");
            assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
            client
                .write_all(&request_domain(1, APP, 443))
                .await
                .expect("CONNECT request");
            assert_eq!(read_array::<10>(&mut client).await[1], 0);

            let mut tls = TlsConnector::new((*lab_world.client_config()).clone())
                .connect(APP, client)
                .await
                .expect("intercepted TLS handshake");
            tls.write_all(b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
                .await
                .expect("request through SOCKS tunnel");
            let mut response = vec![0_u8; OK.len()];
            tls.read_exact(&mut response).await.expect("HTTP response");
            drop(tls);
            let ended = task.join(&cx).await.expect("server");
            peers.stop(&cx).await;
            (response, ended)
        });
    assert_eq!(run.output.0, OK);
    assert_eq!(run.output.1, Ended::Clean);
    let seen = world.inner.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].scheme, Scheme::Https);
    assert_eq!(seen[0].provenance, Provenance::Relayed);
    assert_eq!(
        seen[0]
            .facts
            .connect_authority
            .as_ref()
            .map(teapot_core::flow::WireBytes::as_bytes),
        Some(&b"app.example.test:443"[..])
    );
    assert_eq!(
        seen[0]
            .facts
            .client_tls
            .as_ref()
            .and_then(|facts| facts.sni.as_deref()),
        Some(APP)
    );
    assert_eq!(world.ctx.counters.snapshot().tls.client_handshakes, 1);
    assert_eq!(world.minter.minted(), 1);
}

async fn rejected_request(cx: &Cx, world: &Arc<World>, request: &[u8]) -> (u8, Ended) {
    let (mut client, server) = pair();
    let mut task = spawn_socks(cx, world, server);
    client.write_all(&greeting(&[0])).await.expect("greeting");
    assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
    client.write_all(request).await.expect("request");
    let code = read_array::<10>(&mut client).await[1];
    client.shutdown().await.expect("shutdown");
    (code, task.join(cx).await.expect("server"))
}

#[test]
fn unsupported_auth_commands_address_forms_and_truncation_are_bounded_and_dial_nothing() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks negative handshake").run(11, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");

        let (mut auth_client, auth_server) = pair();
        let mut auth_task = spawn_socks(&cx, &lab_world, auth_server);
        auth_client
            .write_all(&greeting(&[2]))
            .await
            .expect("auth greeting");
        let auth = read_array::<2>(&mut auth_client).await;
        auth_client.shutdown().await.expect("auth shutdown");
        let auth_end = auth_task.join(&cx).await.expect("auth server");

        let (bad_atyp, bad_atyp_end) = rejected_request(&cx, &lab_world, &[5, 1, 0, 0x7f]).await;

        let (mut short_client, short_server) = pair();
        let mut short_task = spawn_socks(&cx, &lab_world, short_server);
        short_client
            .write_all(&[5, 1, 0, 5, 1, 0, 3, 16, b'a'])
            .await
            .expect("truncated frames");
        assert_eq!(read_array::<2>(&mut short_client).await, [5, 0]);
        short_client.shutdown().await.expect("short shutdown");
        let short_end = short_task.join(&cx).await.expect("short server");

        peers.stop(&cx).await;
        (auth, auth_end, bad_atyp, bad_atyp_end, short_end)
    });
    assert_eq!(run.output.0, [5, 0xff]);
    assert_eq!(
        run.output.1,
        Ended::Failed(Failure::Unusable("socks-auth-method"))
    );
    assert_eq!(run.output.2, 8);
    assert_eq!(
        run.output.3,
        Ended::Failed(Failure::Unusable("socks-request"))
    );
    assert_eq!(run.output.4, Ended::Failed(Failure::ClientInterrupted));
    world.net.assert_no_dials();
    assert_eq!(world.capture.endings(), Vec::new());
}

#[test]
fn bind_and_udp_are_audited_before_canonicalizing_every_address_form() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks unsupported commands").run(12, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");
        let requests = [
            request_domain_bytes(2, &[0xff], 2222),
            request_domain(2, APP, 2222),
            request_v4(2, addr(V4)),
            request_v6(2, addr(V6)),
            request_domain_bytes(3, &[0xff], 2222),
            request_domain(3, APP, 2222),
            request_v4(3, addr(V4)),
            request_v6(3, addr(V6)),
        ];
        let mut outcomes = Vec::with_capacity(requests.len());
        for request in requests {
            outcomes.push(rejected_request(&cx, &lab_world, &request).await);
        }
        peers.stop(&cx).await;
        outcomes
    });
    assert_eq!(run.output, vec![(7, Ended::Clean); 8]);
    assert_eq!(world.capture.starts().len(), 8);
    let endings = world.capture.endings();
    assert_eq!(endings.len(), 8);
    assert!(endings.iter().all(|(state, error)| {
        *state == FlowState::Error
            && error
                .as_deref()
                .is_some_and(|text| text.contains("socks-command-not-supported"))
    }));
    assert_eq!(world.resolver.queries_for(APP), Vec::new());
    world.net.assert_no_dials();
    world.net.assert_no_peer_reached();
}

#[test]
fn gate_refusals_and_mapped_ipv6_reply_not_allowed_before_any_dial() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks gate refusal").run(13, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");
        let stranger = rejected_request(&cx, &lab_world, &request_v4(1, addr(STRANGER))).await;
        let mapped = SocketAddr::new(
            IpAddr::V6("::ffff:198.51.100.9".parse::<Ipv6Addr>().expect("mapped")),
            2222,
        );
        let mapped = rejected_request(&cx, &lab_world, &request_v6(1, mapped)).await;
        peers.stop(&cx).await;
        (stranger, mapped)
    });
    assert_eq!(run.output.0, (2, Ended::Clean));
    assert_eq!(run.output.1, (2, Ended::Clean));
    assert!(
        world.net.dials().is_empty(),
        "a refused target is never dialled"
    );
    world.net.assert_no_peer_reached();
    assert_eq!(world.capture.endings().len(), 2);
    assert!(world.gate.status().refusals_total >= 2);
}

#[test]
fn a_rebound_domain_is_checked_again_and_the_alternate_address_is_never_dialled() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks dns rebinding").run(17, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");
        let (mut client, server) = pair();
        let mut task = spawn_socks(&cx, &lab_world, server);
        client.write_all(&greeting(&[0])).await.expect("greeting");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        client
            .write_all(&request_domain(1, "rebind.test", 2222))
            .await
            .expect("request");
        assert_eq!(read_array::<10>(&mut client).await[1], 0);
        client.write_all(b"hello").await.expect("tunnel bytes");
        client.shutdown().await.expect("shutdown");
        let ended = task.join(&cx).await.expect("server");
        peers.stop(&cx).await;
        ended
    });
    assert!(matches!(run.output, Ended::Failed(Failure::Upstream(_))));
    assert_eq!(world.resolver.queries_for("rebind.test").len(), 2);
    world.net.assert_no_dials();
    world.net.assert_untouched(addr(REBIND_FIRST));
    assert!(world.capture.endings().iter().any(|(state, error)| {
        *state == FlowState::Error
            && error
                .as_deref()
                .is_some_and(|text| text.contains("every address was refused"))
    }));
}

#[test]
fn dispatcher_routes_a_0x05_greeting_and_only_mode_refuses_http_as_socks() {
    let run = Lab::new("socks dispatch").run(19, move |cx| async move {
        let clock: SharedClock = LabClock::default().shared();
        let resolver = Arc::new(ScriptedResolver::new());
        let net = Arc::new(VirtualNet::new());
        let ctx = ConnContext::new(
            clock,
            resolver,
            net,
            ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT),
        );
        let (mut client, server) = pair();
        let mut task = cx
            .spawn(move |scx| async move {
                Box::pin(Dispatcher.handle(
                    &scx,
                    teapot_engine::dispatch::Connection {
                        stream: server,
                        facts: facts(),
                    },
                    &ctx,
                ))
                .await
            })
            .expect("dispatcher");
        let mut bytes = greeting(&[0]);
        bytes.extend_from_slice(&request_v4(2, addr(V4)));
        client.write_all(&bytes).await.expect("coalesced");
        let method = read_array::<2>(&mut client).await;
        let command = read_array::<10>(&mut client).await;
        client.shutdown().await.expect("shutdown");
        let auto = (
            method,
            command[1],
            task.join(&cx).await.expect("dispatcher task"),
        );

        let mut ctx = ConnContext::new(
            LabClock::default().shared(),
            Arc::new(ScriptedResolver::new()),
            Arc::new(VirtualNet::new()),
            ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT),
        );
        ctx.socks = SocksDispatch::Only;
        let (mut client, server) = pair();
        let mut task = cx
            .spawn(move |scx| async move {
                Box::pin(Dispatcher.handle(
                    &scx,
                    teapot_engine::dispatch::Connection {
                        stream: server,
                        facts: facts(),
                    },
                    &ctx,
                ))
                .await
            })
            .expect("only-mode dispatcher");
        client
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .expect("HTTP in only mode");
        let refused = read_array::<2>(&mut client).await;
        client.shutdown().await.expect("shutdown");
        let only = task.join(&cx).await.expect("only-mode dispatcher task");
        (auto, refused, only)
    });
    assert_eq!(run.output.0, ([5, 0], 7, Ended::Clean));
    assert_eq!(run.output.1, [5, 0xff]);
    assert_eq!(
        run.output.2,
        Ended::Failed(Failure::Unusable("socks-greeting"))
    );
}

#[test]
fn closed_shutdown_admission_rejects_late_socks_and_connect_before_any_dial() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("closed protocol admission").run(29, move |cx| async move {
        assert_eq!(
            lab_world
                .ctx
                .intercept
                .queue()
                .release_for_stop_with_forwarding(true),
            0
        );

        // A connection accepted before shutdown may finish its SOCKS greeting,
        // but its target is not admitted after shutdown has begun.
        let (mut socks_client, socks_server) = pair();
        let mut socks_task = spawn_socks(&cx, &lab_world, socks_server);
        socks_client
            .write_all(&greeting(&[0]))
            .await
            .expect("SOCKS greeting");
        assert_eq!(read_array::<2>(&mut socks_client).await, [5, 0]);
        socks_client
            .write_all(&request_v4(1, addr(V4)))
            .await
            .expect("late SOCKS target");
        let mut socks_reply = [0_u8; 10];
        assert_eq!(
            socks_client
                .read(&mut socks_reply)
                .await
                .expect("SOCKS close"),
            0,
            "shutdown must not answer target admission with success"
        );
        let socks_ended = socks_task.join(&cx).await.expect("SOCKS task");

        // The HTTP CONNECT handoff re-checks the same admission boundary.
        let (mut connect_client, connect_server) = pair();
        let connect_world = Arc::clone(&lab_world);
        let mut connect_task = cx
            .spawn(move |scx| async move {
                Box::pin(Dispatcher.handle(
                    &scx,
                    teapot_engine::dispatch::Connection {
                        stream: connect_server,
                        facts: facts(),
                    },
                    &connect_world.ctx,
                ))
                .await
            })
            .expect("CONNECT dispatcher");
        connect_client
            .write_all(b"CONNECT 192.0.2.11:2222 HTTP/1.1\r\nhost: 192.0.2.11:2222\r\n\r\n")
            .await
            .expect("late CONNECT");
        let mut connect_reply = [0_u8; 64];
        assert_eq!(
            connect_client
                .read(&mut connect_reply)
                .await
                .expect("CONNECT close"),
            0,
            "shutdown must not answer CONNECT admission with 200"
        );
        let connect_ended = connect_task.join(&cx).await.expect("CONNECT task");
        (socks_ended, connect_ended)
    });
    assert_eq!(run.output, (Ended::Cancelled, Ended::Cancelled));
    world.net.assert_no_dials();
}

#[test]
fn an_incomplete_request_times_out_on_virtual_time_without_a_dial() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks timeout").run(23, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");
        let (mut client, server) = pair();
        let mut task = spawn_socks(&cx, &lab_world, server);
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 3, 16, b'a'])
            .await
            .expect("partial");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        let ended = task.join(&cx).await.expect("server");
        peers.stop(&cx).await;
        ended
    });
    assert_eq!(run.output, Ended::Timeout(TimeoutKind::Header));
    assert_eq!(Duration::from_nanos(run.report.now_nanos), HEADER_TIMEOUT);
    world.net.assert_no_dials();
}

// ---- bn-23vf (review cr-1btk0z): the browser's sandbox gate ------------------------

/// Far longer than a gated task's drain (30 s).
const LONG_WAIT: Duration = Duration::from_secs(60);

/// Serves one SOCKS5 connection as a browser session's listener does: in a
/// task the sandbox gate's ticket gates. `None` when the gate cut it.
fn spawn_gated_socks(
    cx: &Cx,
    world: &Arc<World>,
    gate: &SandboxGate,
    server: VirtualTcpStream,
) -> asupersync::runtime::TaskHandle<Option<Ended>> {
    let world = Arc::clone(world);
    let ticket = gate.ticket();
    cx.spawn(move |scx| async move {
        name_task(&scx, "gated socks server");
        let env = world.env();
        gated(
            ticket,
            socks::serve_with(&scx, &world.ctx, &env, server, facts()),
        )
        .await
    })
    .expect("spawn socks")
}

/// The flow's one ending, tagged as the gate's cut.
fn gate_cut_ending(world: &World) -> (FlowState, String) {
    assert!(
        world
            .capture
            .tags()
            .iter()
            .any(|t| t == "browser-sandbox-unverified"),
        "{:?}",
        world.capture.tags()
    );
    let endings = world.capture.endings();
    assert_eq!(endings.len(), 1, "{endings:?}");
    let (state, error) = endings[0].clone();
    (state, error.unwrap_or_default())
}

/// bn-23vf (review cr-1btk0z): the gate closes while the SOCKS admission
/// waits on a resolve far longer than the drain's grace. The wait ends at
/// once as the gate's cut: recorded `error`, tagged, with the gate's cause,
/// and nothing dialled.
#[test]
fn a_close_during_a_long_socks_resolve_ends_it_as_the_gate_s_cut() {
    let world = World::answering(Step::answer([ip("192.0.2.10")]).after(LONG_WAIT));
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks gate resolve").run(31, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");
        let gate = SandboxGate::new();
        gate.open();
        let (mut client, server) = pair();
        let mut task = spawn_gated_socks(&cx, &lab_world, &gate, server);
        client.write_all(&greeting(&[0])).await.expect("greeting");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        client
            .write_all(&request_domain(1, APP, 2222))
            .await
            .expect("request");
        asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
        let t0 = cx.now().as_nanos();
        gate.close_for(&CloseCause::Ended);
        let ended = task.join(&cx).await.expect("server task");
        let took = Duration::from_nanos(cx.now().as_nanos() - t0);
        peers.stop(&cx).await;
        (ended, took)
    });
    let (ended, took) = run.output;
    assert_eq!(ended, None, "the gate's cut");
    assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
    world.net.assert_no_dials();
    let (state, error) = gate_cut_ending(&world);
    assert_eq!(state, FlowState::Error, "{error}");
    assert!(error.contains("before the tunnel to"), "{error}");
    assert!(error.contains("the browser is ending"), "{error}");
}

/// A SOCKS5 raw tunnel to the echo peer, open and echoing; then the gate
/// closes for `cause`. The flow's ending.
fn gate_closes_a_socks_tunnel(seed: u64, cause: CloseCause) -> (FlowState, String) {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks gate tunnel").run(seed, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");
        let gate = SandboxGate::new();
        gate.open();
        let (mut client, server) = pair();
        let mut task = spawn_gated_socks(&cx, &lab_world, &gate, server);
        client.write_all(&greeting(&[0])).await.expect("greeting");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        client
            .write_all(&request_v4(1, addr(V4)))
            .await
            .expect("request");
        assert_eq!(read_array::<10>(&mut client).await[1], 0);
        client.write_all(b"hello").await.expect("payload");
        assert_eq!(read_array::<5>(&mut client).await, *b"hello");
        gate.close_for(&cause);
        let ended = task.join(&cx).await.expect("server task");
        peers.stop(&cx).await;
        ended
    });
    assert_eq!(run.output, None, "the gate's cut");
    gate_cut_ending(&world)
}

/// bn-23vf (review cr-1btk0z): an open SOCKS5 tunnel the gate cuts as the
/// browser ends: `interrupted`, and the reason names the end, not a
/// sandbox failure.
#[test]
fn a_socks_tunnel_cut_as_the_browser_ends_names_the_end() {
    let (state, error) = gate_closes_a_socks_tunnel(32, CloseCause::Ended);
    assert_eq!(state, FlowState::Interrupted, "{error}");
    assert!(error.contains("the browser is ending"), "{error}");
    assert!(!error.contains("renderer"), "{error}");
    assert!(error.contains("took 5 bytes"), "{error}");
}

/// bn-23vf (review cr-1btk0z): as above, closed by a census reading that
/// did not hold: a sandbox failure, saying what the census read.
#[test]
fn a_socks_tunnel_cut_by_a_census_names_what_it_read() {
    let cause = CloseCause::Census("pid 7 not verified".to_owned());
    let (state, error) = gate_closes_a_socks_tunnel(33, cause);
    assert_eq!(state, FlowState::Interrupted, "{error}");
    assert!(
        error.contains(
            "browser-sandbox-unverified: a census reading did not hold: pid 7 not verified"
        ),
        "{error}"
    );
}

/// A census that holds until `broken` is set.
struct HoldsUntil(Arc<std::sync::atomic::AtomicBool>);

impl Census for HoldsUntil {
    fn holds(&self, _full: bool) -> bool {
        !self.0.load(Ordering::SeqCst)
    }
}

/// bn-23vf (review cr-1btk0z): the gate closes as the admitted request's
/// success reply is written (a census that stops holding after the
/// greeting): the refused write is the gate's cut, recorded `error` and
/// tagged with the census's cause, not dropped as a client that went away.
#[test]
fn a_close_at_the_socks_success_reply_records_the_gate_s_cut() {
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks gate reply").run(34, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");
        let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = SandboxGate::new();
        gate.open();
        gate.set_census(Some(Arc::new(HoldsUntil(Arc::clone(&broken)))));
        let (mut client, server) = pair();
        let world = Arc::clone(&lab_world);
        let ticket = gate.ticket();
        let mut task = cx
            .spawn(move |scx| async move {
                name_task(&scx, "gated socks server");
                let env = world.env();
                let server = GateChecked(server);
                gated(
                    ticket,
                    socks::serve_with(&scx, &world.ctx, &env, server, facts()),
                )
                .await
            })
            .expect("spawn socks");
        client.write_all(&greeting(&[0])).await.expect("greeting");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        broken.store(true, Ordering::SeqCst);
        client
            .write_all(&request_v4(1, addr(V4)))
            .await
            .expect("request");
        let mut rest = Vec::new();
        let _ = client.read_to_end(&mut rest).await;
        let ended = task.join(&cx).await.expect("server task");
        peers.stop(&cx).await;
        (ended, rest)
    });
    let (ended, rest) = run.output;
    // The census closes the gate inside the task's own poll, which then
    // ends: its own outcome, the gate's cut, or the drain's `None`.
    assert!(
        matches!(
            ended,
            None | Some(Ended::Failed(Failure::Unusable(
                "browser-sandbox-unverified"
            )))
        ),
        "{ended:?}"
    );
    assert_eq!(rest, b"", "the reply reached the client");
    world.net.assert_no_dials();
    let (state, error) = gate_cut_ending(&world);
    assert_eq!(state, FlowState::Error, "{error}");
    assert!(error.contains("before the tunnel to"), "{error}");
    assert!(
        error.contains("browser-sandbox-unverified: a census reading did not hold"),
        "{error}"
    );
}

/// bn-23vf (review cr-1btk0z): a SOCKS5 `BIND` is refused while the
/// capture queue has room for every record of its flow but the end, which
/// waits; the gate closes as the browser ends, and the queue frees 5 s
/// later. The refusal's flow ends as the gate's cut, naming the refusal it
/// interrupted, never the refusal committed after the close.
#[test]
fn a_socks_refusal_whose_end_alone_waits_as_the_gate_closes_ends_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks end waits").run(33, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");
        let gate = SandboxGate::new();
        gate.open();
        let (mut client, server) = pair();
        let mut task = spawn_gated_socks(&cx, &lab_world, &gate, server);
        client.write_all(&greeting(&[0])).await.expect("greeting");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        stall::hold_ends();
        client
            .write_all(&request_domain(2, APP, 2222))
            .await
            .expect("request");
        asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        asupersync::time::sleep(cx.now(), Duration::from_secs(5)).await;
        stall::release();
        let ended = task.join(&cx).await.expect("server task");
        peers.stop(&cx).await;
        ended
    });
    if let Some(ended) = run.output {
        assert_eq!(
            ended,
            Ended::Failed(Failure::Unusable("browser-sandbox-unverified")),
            "the gate's cut"
        );
    }
    world.net.assert_no_dials();
    let (state, error) = gate_cut_ending(&world);
    assert_eq!(state, FlowState::Error, "{error}");
    assert!(error.contains("the browser is ending"), "{error}");
    assert!(
        error.contains("as the CONNECT was ending (refused (socks-command-not-supported)"),
        "{error}"
    );
}

/// bn-23vf (review cr-1btk0z): a SOCKS5 `BIND` is refused while the
/// capture queue has no room; the gate closes and the queue frees together,
/// with no poll between. The refusal's flow is the gate's cut, naming the
/// refusal it interrupted, never the refusal committed after the close.
#[test]
fn a_close_and_room_seen_in_the_same_poll_record_a_socks_refusal_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let world = World::new();
    let lab_world = Arc::clone(&world);
    let run = Lab::new("socks same poll").run(32, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");
        let gate = SandboxGate::new();
        gate.open();
        let (mut client, server) = pair();
        let mut task = spawn_gated_socks(&cx, &lab_world, &gate, server);
        client.write_all(&greeting(&[0])).await.expect("greeting");
        assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
        stall::hold();
        client
            .write_all(&request_domain(2, APP, 2222))
            .await
            .expect("request");
        asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        stall::release();
        let ended = task.join(&cx).await.expect("server task");
        peers.stop(&cx).await;
        ended
    });
    let ended = run.output;
    if let Some(ended) = ended {
        assert_eq!(
            ended,
            Ended::Failed(Failure::Unusable("browser-sandbox-unverified")),
            "the gate's cut"
        );
    }
    world.net.assert_no_dials();
    let (state, error) = gate_cut_ending(&world);
    assert_eq!(state, FlowState::Error, "{error}");
    assert!(error.contains("the browser is ending"), "{error}");
    assert!(
        error.contains("as the CONNECT was ending (refused (socks-command-not-supported)"),
        "{error}"
    );
}
