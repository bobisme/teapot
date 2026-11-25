//! bn-1dre: negative SOCKS5 containment, asserted at byte-counting peers.
//!
//! Every address here is either loopback or an RFC 5737/RFC 3849 documentation
//! address on `VirtualNet`. No test binds a routable interface. The client side
//! uses the production SOCKS parser, gate, connector and tunnel relay.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::VirtualTcpStream;
use teapot_core::flow::{ConnectionFacts, FlowId, Provenance};
use teapot_engine::connect::{ConnectEnv, InnerConn, InnerHttp};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Ended, Failure};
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
use teapot_store::record::{FlowStart, Record};

const PROXY: &str = "127.0.0.1:8080";
const LISTED: &str = "192.0.2.10:2222";
const UNLISTED: &str = "198.51.100.9:2222";
const OPEN: &str = "203.0.113.7:2222";
const BYSTANDER: &str = "203.0.113.8:2222";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(7);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(11);
const PAYLOAD: &[u8] = b"\0socks-containment";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("address")
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("IP address")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Default)]
struct Capture {
    next: Arc<AtomicU64>,
    starts: Arc<Mutex<Vec<FlowStart>>>,
}

impl RecordSink for Capture {
    fn start_flow(
        &self,
        start: FlowStart,
    ) -> impl Future<Output = Result<FlowId, SinkClosed>> + Send + '_ {
        lock(&self.starts).push(start);
        let id = FlowId(self.next.fetch_add(1, Ordering::SeqCst) + 1);
        std::future::ready(Ok(id))
    }

    fn send(&self, _record: Record) -> impl Future<Output = Result<(), SinkClosed>> + Send + '_ {
        std::future::ready(Ok(()))
    }
}

impl CaptureSource for Capture {
    type Sink = Self;

    fn flow_sink(&self) -> Option<Self> {
        Some(self.clone())
    }
}

impl Capture {
    fn starts(&self) -> Vec<FlowStart> {
        lock(&self.starts).clone()
    }
}

/// These cases send a non-HTTP first tunnel byte, so entering the inner HTTP
/// loop would itself be a containment regression.
struct NeverHttp;

impl InnerHttp for NeverHttp {
    fn serve_http1<'a, S, R, D>(
        &'a self,
        _cx: &'a Cx,
        _ctx: &'a ConnContext<R, D>,
        _stream: S,
        _conn: InnerConn,
    ) -> impl Future<Output = Ended> + Send + 'a
    where
        S: ConnStream,
        R: teapot_engine::upstream::resolve::Resolve + 'static,
        D: teapot_engine::upstream::dial::Dial,
    {
        std::future::ready(Ended::Failed(Failure::Unusable("containment-inner-http")))
    }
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

const fn pass_text() -> &'static str {
    r#"format = 1
id = "socks-containment"
name = "SOCKS containment"

[approval]
owner = "teapot tests"
reference = "bn-1dre"
operator = "teapot tests"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "listed"
address = "192.0.2.10"
protocol = "tcp"
ports = "2222"
names = ["allowed.test", "mixed.test"]
"#
}

struct World {
    _pass: Option<tempfile::TempDir>,
    net: VirtualNet,
    resolver: ScriptedResolver,
    gate: Gate,
    connector: Arc<Connector<ScriptedResolver, VirtualNet>>,
    ctx: ConnContext<ScriptedResolver, VirtualNet>,
    capture: Capture,
}

impl World {
    fn new(bound: bool) -> Arc<Self> {
        let net = VirtualNet::new();
        for peer in [addr(LISTED), addr(UNLISTED), addr(OPEN), addr(BYSTANDER)] {
            net.peer(peer, echo_peer());
        }
        let resolver = ScriptedResolver::new()
            .script(
                "mixed.test",
                [
                    Step::answer([ip("198.51.100.9"), ip("192.0.2.10")]),
                    Step::answer([ip("198.51.100.9"), ip("192.0.2.10")]),
                ],
            )
            .script(
                "foreign.test",
                [
                    Step::answer([ip("192.0.2.10")]),
                    Step::answer([ip("192.0.2.10")]),
                ],
            );
        let clock = LabClock::default();
        let (gate, pass) = if bound {
            let dir = tempfile::tempdir().expect("pass directory");
            let path = dir.path().join("socks.pass.toml");
            std::fs::write(&path, pass_text()).expect("write pass");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("pass permissions");
            let loaded = hallpass::load(&path).expect("load pass");
            (
                Gate::bound(
                    loaded,
                    GateSettings {
                        relay: RelayPolicy::Block,
                        required: false,
                    },
                    clock.shared(),
                ),
                Some(dir),
            )
        } else {
            (Gate::unbound(GateSettings::default(), clock.shared()), None)
        };
        let admit: Arc<dyn Admit> = Arc::new(gate.clone());
        let connector = Arc::new(Connector::new(ConnectorParts {
            resolver: Arc::new(resolver.clone()),
            dialer: Arc::new(net.clone()),
            admit,
            tls: None,
            insecure: teapot_engine::tls::verify::InsecurePolicy::strict(),
            clock: clock.shared(),
            settings: ConnectorSettings {
                overall_timeout: UPSTREAM_TIMEOUT,
                ..ConnectorSettings::default()
            },
        }));
        let ctx = ConnContext {
            gate: Arc::new(gate.clone()),
            connector: Arc::clone(&connector),
            ..ConnContext::new(
                clock.shared(),
                Arc::new(resolver.clone()),
                Arc::new(net.clone()),
                ConnSettings {
                    upstream_timeout: UPSTREAM_TIMEOUT,
                    ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
                },
            )
        };
        Arc::new(Self {
            _pass: pass,
            net,
            resolver,
            gate,
            connector,
            ctx,
            capture: Capture::default(),
        })
    }

    fn env(&self) -> ConnectEnv<'_, Connector<ScriptedResolver, VirtualNet>, NeverHttp, Capture> {
        ConnectEnv {
            gate: &self.gate,
            tunnels: &*self.connector,
            interception: &self.ctx.interception,
            inner: &NeverHttp,
            capture: &self.capture,
        }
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

fn spawn(
    cx: &Cx,
    world: &Arc<World>,
    server: VirtualTcpStream,
) -> asupersync::runtime::TaskHandle<Ended> {
    let world = Arc::clone(world);
    cx.spawn(move |scx| async move {
        name_task(&scx, "SOCKS containment server");
        let env = world.env();
        socks::serve_with(&scx, &world.ctx, &env, server, facts()).await
    })
    .expect("spawn SOCKS server")
}

const fn greeting() -> [u8; 3] {
    [5, 1, 0]
}

fn request_v4(command: u8, target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("IPv4 target")
    };
    let mut out = vec![5, command, 0, 1];
    out.extend_from_slice(&target.ip().octets());
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

fn request_v6(command: u8, target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V6(target) = target else {
        panic!("IPv6 target")
    };
    let mut out = vec![5, command, 0, 4];
    out.extend_from_slice(&target.ip().octets());
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

fn request_domain(command: u8, name: &str, port: u16) -> Vec<u8> {
    let mut out = vec![
        5,
        command,
        0,
        3,
        u8::try_from(name.len()).expect("short domain"),
    ];
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

async fn read_array<const N: usize>(stream: &mut VirtualTcpStream) -> [u8; N] {
    let mut out = [0_u8; N];
    stream.read_exact(&mut out).await.expect("SOCKS reply");
    out
}

async fn request(cx: &Cx, world: &Arc<World>, bytes: &[u8], payload: Option<&[u8]>) -> (u8, Ended) {
    let (mut client, server) = pair();
    let mut task = spawn(cx, world, server);
    client.write_all(&greeting()).await.expect("greeting");
    assert_eq!(read_array::<2>(&mut client).await, [5, 0]);
    client.write_all(bytes).await.expect("request");
    let reply = read_array::<10>(&mut client).await;
    if let Some(payload) = payload {
        assert_eq!(reply[1], 0, "tunnel must open before payload");
        client.write_all(payload).await.expect("tunnel payload");
        let mut echo = vec![0_u8; payload.len()];
        client.read_exact(&mut echo).await.expect("tunnel echo");
        assert_eq!(echo, payload);
    }
    client.shutdown().await.expect("client shutdown");
    (reply[1], task.join(cx).await.expect("SOCKS task"))
}

fn bytes_at(net: &VirtualNet, target: SocketAddr) -> u64 {
    net.connections()
        .iter()
        .filter(|connection| connection.addr == target)
        .map(|connection| connection.far.bytes_in)
        .sum()
}

#[test]
fn unbound_empty_scope_relays_only_the_requested_peer() {
    let world = World::new(false);
    let lab_world = Arc::clone(&world);
    let run = Lab::new("unbound SOCKS containment").run(31, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");
        let outcome = request(&cx, &lab_world, &request_v4(1, addr(OPEN)), Some(PAYLOAD)).await;
        peers.stop(&cx).await;
        outcome
    });
    assert_eq!(run.output, (0, Ended::Clean));
    assert_eq!(bytes_at(&world.net, addr(OPEN)), PAYLOAD.len() as u64);
    assert_eq!(bytes_at(&world.net, addr(BYSTANDER)), 0);
    assert_eq!(world.net.dials().len(), 1);
    assert_eq!(world.net.dials()[0].addr, addr(OPEN));
    let starts = world.capture.starts();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].provenance, Provenance::Relayed);
}

#[test]
fn pass_filters_unlisted_mapped_mixed_and_foreign_targets_before_the_wire() {
    let world = World::new(true);
    let lab_world = Arc::clone(&world);
    let run = Lab::new("bound SOCKS containment").run(37, move |cx| async move {
        let peers = lab_world.net.start(&cx).expect("peers");
        let unlisted = request(&cx, &lab_world, &request_v4(1, addr(UNLISTED)), None).await;
        let mapped = SocketAddr::new(
            IpAddr::V6("::ffff:192.0.2.10".parse::<Ipv6Addr>().expect("mapped")),
            2222,
        );
        let mapped = request(&cx, &lab_world, &request_v6(1, mapped), None).await;
        let foreign = request(
            &cx,
            &lab_world,
            &request_domain(1, "foreign.test", 2222),
            None,
        )
        .await;
        let mixed = request(
            &cx,
            &lab_world,
            &request_domain(1, "mixed.test", 2222),
            Some(PAYLOAD),
        )
        .await;
        peers.stop(&cx).await;
        (unlisted, mapped, foreign, mixed)
    });
    assert_eq!(run.output.0, (2, Ended::Clean));
    assert_eq!(run.output.1, (2, Ended::Clean));
    assert_eq!(run.output.2, (2, Ended::Clean));
    assert_eq!(run.output.3, (0, Ended::Clean));
    assert_eq!(bytes_at(&world.net, addr(LISTED)), PAYLOAD.len() as u64);
    assert_eq!(bytes_at(&world.net, addr(UNLISTED)), 0);
    assert_eq!(bytes_at(&world.net, addr(OPEN)), 0);
    assert_eq!(bytes_at(&world.net, addr(BYSTANDER)), 0);
    assert_eq!(
        world
            .net
            .dials()
            .iter()
            .map(|dial| dial.addr)
            .collect::<Vec<_>>(),
        [addr(LISTED)]
    );
    assert!(world.resolver.queries_for("foreign.test").len() <= 1);
    assert!(world.gate.status().refusals_total >= 3);
}

#[test]
fn malformed_greeting_bind_and_udp_associate_reach_no_peer() {
    let world = World::new(true);
    let lab_world = Arc::clone(&world);
    let run = Lab::new("SOCKS command containment").run(41, move |cx| async move {
        let peers: Peers = lab_world.net.start(&cx).expect("peers");

        let bind = request(
            &cx,
            &lab_world,
            &request_domain(2, "mixed.test", 2222),
            None,
        )
        .await;
        let udp = request(&cx, &lab_world, &request_v4(3, addr(LISTED)), None).await;

        let (mut client, server) = pair();
        let mut task = spawn(&cx, &lab_world, server);
        client.write_all(&[4, 1, 0]).await.expect("bad greeting");
        client.shutdown().await.expect("bad greeting shutdown");
        let mut reply = Vec::new();
        client
            .read_to_end(&mut reply)
            .await
            .expect("closed greeting");
        let malformed = task.join(&cx).await.expect("malformed task");

        peers.stop(&cx).await;
        (bind, udp, reply, malformed)
    });
    assert_eq!(run.output.0, (7, Ended::Clean));
    assert_eq!(run.output.1, (7, Ended::Clean));
    assert_eq!(run.output.2, [5, 0xff]);
    assert_eq!(
        run.output.3,
        Ended::Failed(Failure::Unusable("socks-greeting"))
    );
    assert_eq!(world.net.dials(), Vec::new());
    world.net.assert_no_peer_reached();
    for peer in [addr(LISTED), addr(UNLISTED), addr(OPEN), addr(BYSTANDER)] {
        assert_eq!(bytes_at(&world.net, peer), 0, "bytes reached {peer}");
    }
}

#[test]
fn exposure_warning_is_tested_without_binding_a_non_loopback_interface() {
    use teapot_engine::listener::Exposure;

    let loopback = addr("127.0.0.2:8080");
    assert_eq!(Exposure::of(loopback.ip()), Exposure::Loopback);
    assert!(Exposure::Loopback.warning(loopback).is_none());

    // Documentation-only address: inspect the warning value; never bind it.
    let documented = addr("192.0.2.1:8080");
    let warning = Exposure::of(documented.ip())
        .warning(documented)
        .expect("non-loopback warning");
    assert!(warning.contains("not loopback"), "{warning}");
    assert!(warning.contains("anyone who can reach"), "{warning}");
}
