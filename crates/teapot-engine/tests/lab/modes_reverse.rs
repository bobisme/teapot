//! Lab tests of bn-arg6 (M4, notes/m4-layout.md), at the peer: plain and TLS
//! clients reach the target; the target must be on the pass; a target that
//! is teapot's own listener is refused; `http://teapot.invalid/` is
//! forwarded; `--keep-host` with an unlisted Host is refused.
//!
//! Every scenario runs the engine's real `listener::serve` with the
//! production `Dispatcher` on a `VirtualNet` listener whose `ConnContext`
//! carries a reverse route, a real gate (with and without a pass) and a real
//! store. What the target received is its request record; "nothing dialled"
//! is the net's ledger; the flows are read back from the store. Virtual time
//! only: no wall clock.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use teapot_core::mode::Mode;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::modes::reverse::{
    ReverseRoute, StartRefused, check_target, refuse_own_listener,
};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer, RequestRecord};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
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
/// The plain target.
const TARGET: &str = "127.0.0.1:9000";
/// The HTTPS target's address (`app.example.test` resolves to it).
const TLS_TARGET: &str = "127.0.0.1:9443";
const SEED: u64 = 11;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn route(mode: &str, keep_host: bool) -> ReverseRoute {
    let mode: Mode = mode.parse().expect("mode");
    ReverseRoute::of_mode(&mode, keep_host)
        .expect("route")
        .expect("reverse")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn status_line(bytes: &[u8]) -> String {
    text(bytes).lines().next().unwrap_or_default().to_owned()
}

// ---- the store ---------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

/// One stored flow: the columns and the raw heads by message kind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Flow {
    state: String,
    error: Option<String>,
    origin: String,
    provenance: String,
    scheme: Option<String>,
    host: Option<String>,
    port: Option<i64>,
    method: Option<String>,
    status: Option<i64>,
    heads: Vec<(String, String)>,
}

impl Flow {
    fn head(&self, kind: &str) -> &str {
        self.heads
            .iter()
            .find(|(k, _)| k == kind)
            .map_or_else(|| panic!("no {kind} in {self:?}"), |(_, h)| h.as_str())
    }
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("modes-reverse-test").expect("acquire");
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
    fn flows(&mut self) -> Vec<Flow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT id, state, error, origin, provenance, scheme, host, port, method, status \
                 FROM flows ORDER BY id",
            )
            .expect("prepare");
        let rows: Vec<(i64, Flow)> = stmt
            .query_map((), |r| {
                Ok((
                    r.get(0)?,
                    Flow {
                        state: r.get(1)?,
                        error: r.get(2)?,
                        origin: r.get(3)?,
                        provenance: r.get(4)?,
                        scheme: r.get(5)?,
                        host: r.get(6)?,
                        port: r.get(7)?,
                        method: r.get(8)?,
                        status: r.get(9)?,
                        heads: Vec::new(),
                    },
                ))
            })
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut heads = conn
            .prepare("SELECT kind, raw_head FROM messages WHERE flow_id = ?1 ORDER BY id")
            .expect("prepare");
        rows.into_iter()
            .map(|(id, mut flow)| {
                flow.heads = heads
                    .query_map([id], |r| {
                        let raw: Vec<u8> = r.get(1)?;
                        Ok((r.get::<_, String>(0)?, text(&raw)))
                    })
                    .expect("messages")
                    .collect::<Result<_, _>>()
                    .expect("message rows");
                flow
            })
            .collect()
    }
}

// ---- the world ---------------------------------------------------------------------

/// TLS: teapot's CA (the minter, which clients trust) and the target's CA
/// (what the connector trusts).
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    fn new() -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(SEED, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(SEED + 1, clock).expect("origin pki"),
        }
    }
}

/// A pass valid around the lab's base date for `127.0.0.1` port `ports`,
/// listing `names` (none: an unnamed destination).
fn pass_text(address: &str, ports: &str, names: &[&str]) -> String {
    let names = if names.is_empty() {
        String::new()
    } else {
        let list: Vec<String> = names.iter().map(|n| format!("{n:?}")).collect();
        format!("names = [{}]\n", list.join(", "))
    };
    format!(
        r#"format = 1
id = "reverse-lab"
name = "reverse lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "{address}"
protocol = "tcp"
ports = [{ports}]
{names}"#
    )
}

/// A gate with `pass` attached (relay blocked), or unbound.
fn gate(pass: Option<&str>, dir: &std::path::Path) -> Gate {
    let clock = LabClock::default().shared();
    let Some(text) = pass else {
        return Gate::unbound(GateSettings::default(), clock);
    };
    let path = dir.join("lab.pass.toml");
    std::fs::write(&path, text).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let loaded = hallpass::load(&path).expect("load pass");
    Gate::bound(
        loaded,
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock,
    )
}

/// One scenario's world.
struct World {
    route: ReverseRoute,
    pass: Option<String>,
    resolver: ScriptedResolver,
    pki: Option<Pki>,
}

/// What a run gave.
struct Ran<T> {
    out: T,
    /// The start-up check's answer.
    start: Result<Vec<SocketAddr>, StartRefused>,
    flows: Vec<Flow>,
    dials: Vec<SocketAddr>,
    client_handshakes: u64,
}

/// Runs the engine on `net` with `world`, the start-up check, then the
/// scenario `client` against the listener (served whatever the check said,
/// so the per-connection checks are seen too), then shuts down.
fn run<T, F, Fut>(net: &VirtualNet, world: World, client: F) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let mut store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = Arc::new(gate(world.pass.as_deref(), dir.path()));
    let lab_net = net.clone();
    let World {
        route,
        resolver,
        pki,
        ..
    } = world;
    let output = Lab::new("modes reverse")
        .workers(2)
        .run(SEED, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let listener = lab_net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let start = check_target(&cx, &route, &gate, &resolver).await;
            let tls = pki.as_ref().map(|pki| {
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
                )
                .expect("upstream tls")
            });
            let minter = Arc::new(pki.as_ref().map_or_else(MinterSlot::default, |pki| {
                MinterSlot::new(pki.teapot.minter())
            }));
            let ctx = ConnContext {
                capture: Some(capture),
                minter,
                reverse: Some(Arc::new(route)),
                ..ConnContext::new(
                    clock,
                    Arc::new(resolver),
                    Arc::new(lab_net.clone()),
                    ConnSettings::new(Duration::from_secs(5), Duration::from_secs(7)),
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
            let out = client(cx.clone(), lab_net.clone()).await;
            // Virtual time: the connections the client left end first.
            sleep(cx.now(), Duration::from_secs(10)).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            peers.stop(&cx).await;
            (out, start, counters.snapshot().tls.client_handshakes)
        })
        .output;
    drop(dir);
    let (out, start, client_handshakes) = output;
    Ran {
        out,
        start,
        flows: store.flows(),
        dials: net.dials().into_iter().map(|d| d.addr).collect(),
        client_handshakes,
    }
}

/// Sends `request` on a new connection and reads until the proxy closes.
async fn exchange(net: &VirtualNet, request: &[u8]) -> Vec<u8> {
    let mut c: NetStream = net.client(addr(PROXY)).expect("client");
    c.write_all(request).await.expect("write");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got).await;
    got
}

/// `request` with `Connection: close` added, so the proxy ends the exchange.
fn closing(request: &str) -> Vec<u8> {
    let (head, _) = request.split_once("\r\n\r\n").expect("head");
    format!("{head}\r\nConnection: close\r\n\r\n").into_bytes()
}

fn plain_target(net: &VirtualNet, response: &[u8]) {
    net.peer(addr(TARGET), Peer::http(HttpPeer::new().respond(response)));
}

fn requests_at(net: &VirtualNet, at: &str) -> Vec<RequestRecord> {
    net.handle(addr(at)).requests()
}

// ---- plain clients -------------------------------------------------------------------

#[test]
fn plain_clients_reach_the_target_with_its_host_and_the_flow_keeps_the_clients() {
    let net = VirtualNet::new();
    plain_target(&net, OK);
    let world = World {
        route: route("reverse:http://127.0.0.1:9000", false),
        pass: None,
        resolver: ScriptedResolver::new(),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        let mut out = Vec::new();
        for request in [
            // Whatever the client names, the target gets it.
            "GET /a?b=1 HTTP/1.1\r\nHost: evil.example.test\r\n\r\n",
            // The setup page is off: forwarded, not served.
            "GET /ca.pem HTTP/1.1\r\nHost: teapot.invalid\r\n\r\n",
            // An HTTP/1.0 client with no Host at all.
            "GET /old HTTP/1.0\r\n\r\n",
            // Two Host headers that disagree: both replaced, never forwarded.
            "GET /two HTTP/1.1\r\nHost: a.example.test\r\nHost: b.example.test\r\n\r\n",
        ] {
            out.push(exchange(&net, &closing(request)).await);
        }
        out
    });
    assert!(ran.start.is_ok(), "unbound: allowed at start");
    for reply in &ran.out {
        assert_eq!(status_line(reply), "HTTP/1.1 200 OK", "{}", text(reply));
        assert!(reply.ends_with(b"ok"), "the target's own answer");
    }
    let seen = requests_at(&net, TARGET);
    let targets: Vec<&str> = seen.iter().map(|r| r.target.as_str()).collect();
    assert_eq!(
        targets,
        ["/a?b=1", "/ca.pem", "/old", "/two"],
        "origin-form kept"
    );
    for record in &seen {
        assert_eq!(record.host.as_deref(), Some("127.0.0.1:9000"), "{record:?}");
        let head = text(&record.head);
        assert_eq!(
            head.to_ascii_lowercase().matches("host:").count(),
            1,
            "{head}"
        );
        assert!(
            !head.contains("example.test") && !head.contains("teapot.invalid"),
            "{head}"
        );
    }
    // Every dial (the pool may reuse one) is to the target.
    assert_ne!(ran.dials.len(), 0);
    assert!(
        ran.dials.iter().all(|d| *d == addr(TARGET)),
        "{:?}",
        ran.dials
    );
    // The flow: the real destination, relayed, and the client's Host kept
    // as received.
    assert_eq!(ran.flows.len(), 4, "{:?}", ran.flows);
    for flow in &ran.flows {
        assert_eq!(flow.state, "complete", "{flow:?}");
        assert_eq!(flow.origin, "proxy");
        assert_eq!(flow.provenance, "relayed");
        assert_eq!(flow.scheme.as_deref(), Some("http"));
        assert_eq!(flow.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(flow.port, Some(9000));
        assert_eq!(flow.status, Some(200));
        let sent = flow.head("request_sent").to_ascii_lowercase();
        assert!(sent.contains("\r\nhost: 127.0.0.1:9000\r\n"), "{sent}");
    }
    assert!(
        ran.flows[0]
            .head("request")
            .contains("Host: evil.example.test")
    );
    assert!(
        ran.flows[1]
            .head("request")
            .contains("Host: teapot.invalid")
    );
    assert!(
        !ran.flows[2]
            .head("request")
            .to_ascii_lowercase()
            .contains("host:")
    );
}

#[test]
fn a_redirect_and_its_cookie_pass_through_unrewritten() {
    const REDIRECT: &[u8] = b"HTTP/1.1 302 Found\r\nlocation: https://real.example.test/next\r\n\
set-cookie: s=1; Domain=real.example.test; Path=/\r\ncontent-length: 0\r\n\r\n";
    let net = VirtualNet::new();
    plain_target(&net, REDIRECT);
    let world = World {
        route: route("reverse:http://127.0.0.1:9000", false),
        pass: None,
        resolver: ScriptedResolver::new(),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        exchange(
            &net,
            &closing("GET /login HTTP/1.1\r\nHost: localhost:8080\r\n\r\n"),
        )
        .await
    });
    let reply = text(&ran.out);
    assert!(reply.starts_with("HTTP/1.1 302 Found\r\n"), "{reply}");
    assert!(
        reply.contains("\r\nlocation: https://real.example.test/next\r\n"),
        "{reply}"
    );
    assert!(
        reply.contains("\r\nset-cookie: s=1; Domain=real.example.test; Path=/\r\n"),
        "{reply}"
    );
    assert_eq!(ran.flows[0].status, Some(302));
}

#[test]
fn connect_and_proxy_form_requests_are_refused_and_nothing_is_dialled() {
    let net = VirtualNet::new();
    plain_target(&net, OK);
    let world = World {
        route: route("reverse:http://127.0.0.1:9000", false),
        pass: None,
        resolver: ScriptedResolver::new(),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        let mut out = Vec::new();
        for request in [
            "CONNECT evil.example.test:443 HTTP/1.1\r\nHost: evil.example.test:443\r\n\r\n",
            "GET http://evil.example.test/ HTTP/1.1\r\nHost: evil.example.test\r\n\r\n",
            "GET http://teapot.invalid/ HTTP/1.1\r\nHost: teapot.invalid\r\n\r\n",
        ] {
            out.push(exchange(&net, request.as_bytes()).await);
        }
        out
    });
    for (reply, why) in ran.out.iter().zip([
        "CONNECT is refused",
        "absolute-form request target is refused",
        "absolute-form request target is refused",
    ]) {
        let reply = text(reply);
        assert!(reply.starts_with("HTTP/1.1 400 "), "{reply}");
        assert!(reply.contains(why), "{reply}");
        assert!(reply.contains("not a forward proxy"), "{reply}");
        assert!(reply.contains("http://127.0.0.1:9000"), "{reply}");
    }
    net.assert_no_dials();
    net.assert_untouched(addr(TARGET));
    assert_eq!(ran.flows.len(), 3, "each refusal is recorded");
    for flow in &ran.flows {
        assert_eq!(flow.state, "error", "{flow:?}");
        assert_eq!(flow.status, None, "no response from a target");
        assert!(
            flow.error
                .as_deref()
                .is_some_and(|e| e.contains("forward proxy"))
        );
    }
}

// ---- TLS clients ---------------------------------------------------------------------

/// An HTTPS target `app.example.test` at [`TLS_TARGET`].
fn tls_world(net: &VirtualNet) -> World {
    let pki = Pki::new();
    net.peer(
        addr(TLS_TARGET),
        pki.origin
            .https_peer("app.example.test", Variant::Valid)
            .expect("https peer"),
    );
    World {
        route: route("reverse:https://app.example.test:9443", false),
        pass: None,
        resolver: ScriptedResolver::new().script(
            "app.example.test",
            [Step::answer(["127.0.0.1".parse().expect("ip")])],
        ),
        pki: Some(pki),
    }
}

/// The DNS names of the leaf the client was shown.
fn leaf_names<S>(tls: &asupersync::tls::TlsStream<S>) -> Vec<String> {
    let chain = tls.peer_certificate_chain_der().expect("chain");
    let (_, leaf) = x509_parser::parse_x509_certificate(&chain[0]).expect("leaf");
    leaf.subject_alternative_name()
        .expect("san ext")
        .expect("san")
        .value
        .general_names
        .iter()
        .map(|n| format!("{n}"))
        .collect()
}

#[test]
fn tls_clients_reach_an_https_target_with_a_leaf_for_the_name_they_asked_for() {
    let net = VirtualNet::new();
    let world = tls_world(&net);
    let client_config = world
        .pki
        .as_ref()
        .expect("pki")
        .teapot
        .client_config()
        .expect("client config");
    let ran = run(&net, world, move |_cx, net| async move {
        let mut out = Vec::new();
        // (server name verified, SNI sent, Host sent)
        for (name, sni, host) in [
            ("app.example.test", true, "app.example.test:9443"),
            ("app.example.test", false, "app.example.test:9443"),
            ("localhost", true, "localhost:8080"),
        ] {
            let mut config = client_config.clone();
            config.enable_sni = sni;
            let stream = net.client(addr(PROXY)).expect("client");
            let mut tls = TlsConnector::new(config)
                .connect(name, stream)
                .await
                .expect("handshake with teapot's leaf");
            let names = leaf_names(&tls);
            let request = format!("GET /tls HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            tls.write_all(request.as_bytes()).await.expect("write");
            let mut got = Vec::new();
            let _ = tls.read_to_end(&mut got).await;
            out.push((names, got));
        }
        out
    });
    assert!(ran.start.is_ok());
    let names: Vec<&Vec<String>> = ran.out.iter().map(|(n, _)| n).collect();
    assert_eq!(names[0], &["DNSName(app.example.test)"], "the SNI's name");
    assert_eq!(
        names[1],
        &["DNSName(app.example.test)"],
        "no SNI: the target's"
    );
    assert_eq!(
        names[2],
        &["DNSName(localhost)"],
        "the name the client dialled"
    );
    for (_, reply) in &ran.out {
        assert_eq!(status_line(reply), "HTTP/1.1 200 OK", "{}", text(reply));
    }
    assert_eq!(ran.client_handshakes, 3);
    let seen = requests_at(&net, TLS_TARGET);
    assert_eq!(seen.len(), 3);
    for record in &seen {
        assert_eq!(record.host.as_deref(), Some("app.example.test:9443"));
    }
    for flow in &ran.flows {
        assert_eq!(flow.state, "complete", "{flow:?}");
        assert_eq!(flow.scheme.as_deref(), Some("https"));
        assert_eq!(flow.host.as_deref(), Some("app.example.test"));
        assert_eq!(flow.port, Some(9443));
        assert_eq!(flow.provenance, "relayed");
    }
    assert!(
        ran.flows[2]
            .head("request")
            .contains("Host: localhost:8080")
    );
}

#[test]
fn a_plain_client_reaches_an_https_target() {
    let net = VirtualNet::new();
    let world = tls_world(&net);
    let ran = run(&net, world, |_cx, net| async move {
        exchange(
            &net,
            &closing("GET /plain HTTP/1.1\r\nHost: anything\r\n\r\n"),
        )
        .await
    });
    assert_eq!(
        status_line(&ran.out),
        "HTTP/1.1 200 OK",
        "{}",
        text(&ran.out)
    );
    assert_eq!(ran.client_handshakes, 0, "no client TLS");
    assert_eq!(ran.flows[0].scheme.as_deref(), Some("https"));
    assert_eq!(requests_at(&net, TLS_TARGET).len(), 1);
}

// ---- the pass and the loop guard ---------------------------------------------------------

#[test]
fn a_target_the_pass_does_not_permit_is_refused_at_start_and_per_connection_with_nothing_dialled() {
    let net = VirtualNet::new();
    plain_target(&net, OK);
    let world = World {
        route: route("reverse:http://127.0.0.1:9000", false),
        // The pass lists another port of the address.
        pass: Some(pass_text("127.0.0.1", "9001", &[])),
        resolver: ScriptedResolver::new(),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        exchange(&net, &closing("GET / HTTP/1.1\r\nHost: x\r\n\r\n")).await
    });
    let refused = ran.start.expect_err("refused at start");
    assert_eq!(refused.code(), "reverse-target-not-permitted");
    let message = refused.to_string();
    assert!(message.contains("http://127.0.0.1:9000"), "{message}");
    assert!(message.contains("127.0.0.1:9000"), "{message}");
    assert!(refused.fix().contains("teapot pass show"));
    // Served anyway, the connection is refused by the gate as usual.
    let reply = text(&ran.out);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    net.assert_no_dials();
    net.assert_untouched(addr(TARGET));
    assert_eq!(ran.flows[0].state, "error");
}

#[test]
fn a_target_the_pass_permits_is_allowed_at_start_and_reached() {
    let net = VirtualNet::new();
    plain_target(&net, OK);
    let world = World {
        route: route("reverse:http://127.0.0.1:9000", false),
        pass: Some(pass_text("127.0.0.1", "9000", &[])),
        resolver: ScriptedResolver::new(),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        exchange(&net, &closing("GET / HTTP/1.1\r\nHost: x\r\n\r\n")).await
    });
    assert_eq!(ran.start.expect("permitted"), [addr(TARGET)]);
    assert_eq!(status_line(&ran.out), "HTTP/1.1 200 OK");
    assert_eq!(ran.dials, [addr(TARGET)]);
}

#[test]
fn a_target_that_is_teapots_own_listener_is_refused_at_start_and_per_connection() {
    let net = VirtualNet::new();
    let own = route("reverse:http://127.0.0.1:8080", false);
    let refused = refuse_own_listener(&own, &[addr(PROXY)], addr(PROXY)).expect_err("loop");
    assert_eq!(refused.code(), "loop-detected");
    assert!(refused.to_string().contains("own listener"), "{refused}");
    let world = World {
        route: own,
        pass: None,
        resolver: ScriptedResolver::new(),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        exchange(&net, &closing("GET / HTTP/1.1\r\nHost: x\r\n\r\n")).await
    });
    let reply = text(&ran.out);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(reply.contains("loop-detected"), "{reply}");
    net.assert_no_dials();
}

// ---- --keep-host ---------------------------------------------------------------------------

#[test]
fn keep_host_sends_a_listed_host_and_refuses_an_unlisted_one_by_name() {
    let net = VirtualNet::new();
    plain_target(&net, OK);
    let world = World {
        route: route("reverse:http://app.example.test:9000", true),
        pass: Some(pass_text(
            "127.0.0.1",
            "9000",
            &["app.example.test", "vhost.example.test"],
        )),
        resolver: ScriptedResolver::new().script(
            "app.example.test",
            [Step::answer(["127.0.0.1".parse().expect("ip")])],
        ),
        pki: None,
    };
    let ran = run(&net, world, |_cx, net| async move {
        let mut out = Vec::new();
        for host in ["vhost.example.test", "evil.example.test"] {
            let request = format!("GET /v HTTP/1.1\r\nHost: {host}\r\n\r\n");
            out.push(exchange(&net, &closing(&request)).await);
        }
        out
    });
    assert_eq!(ran.start.expect("permitted"), [addr(TARGET)]);
    assert_eq!(
        status_line(&ran.out[0]),
        "HTTP/1.1 200 OK",
        "{}",
        text(&ran.out[0])
    );
    let refused = text(&ran.out[1]);
    assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");
    assert!(refused.contains("name-not-listed"), "{refused}");
    let seen = requests_at(&net, TARGET);
    assert_eq!(seen.len(), 1, "the unlisted one never reached the target");
    assert_eq!(seen[0].host.as_deref(), Some("vhost.example.test"));
    assert_eq!(
        ran.flows[0].host.as_deref(),
        Some("app.example.test"),
        "the real target"
    );
    assert_eq!(ran.flows[1].state, "error");
}
