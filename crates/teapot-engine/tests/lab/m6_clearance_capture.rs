//! Manual browser clearance capture at the real HTTPS relay seam.
//!
//! The testbed challenge sets its synthetic cookie only from JavaScript. The
//! proxy therefore has to observe the next browser request; there is no
//! `Set-Cookie` response shortcut. The case also pins the main-listener,
//! exact-host, scope, browser-identity and operator-notice boundaries.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt as _;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{Destination, Flow, FlowId, Headers, Scheme};
use teapot_core::mode::Mode;
use teapot_core::names::canonical::canonicalize_authority;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{EgressIdentity, TransportGeneration};
use teapot_engine::challenge::{ChallengeStage, Challenges};
use teapot_engine::clearance::capture::ManualCapture;
use teapot_engine::clearance::{Clearances, FixedEgress};
use teapot_engine::connect::CAPTURE_TUNNEL_REFUSED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::modes::reverse::ReverseRoute;
use teapot_engine::passthrough::{AUTO_SWITCH_AFTER, Hold, Passthrough, Reason};
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::stream::read_some;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::client_failures::HostFailures;
use teapot_engine::tls::intercept::{FailureKind, Interception};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::{Challenge, ChallengeConfig};
use teapot_store::config::ignore::IgnoreHosts;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::server::Recorder;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const OUTSIDE: &str = "outside.example.test";
const OUTSIDE_IP: &str = "192.0.2.20";
const UA: &str = "Mozilla/5.0 Fixture Browser/1";
const HINT: &str = "\"Fixture Browser\";v=\"1\"";
const MAX_STEPS: u64 = 5_000_000;

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("clearance-capture-test").expect("acquire");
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

    fn flows(mut self) -> Vec<Flow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let ids: Vec<i64> = {
            let conn = open_read(&self.dir).expect("reader");
            let mut statement = conn
                .prepare("SELECT id FROM flows ORDER BY id")
                .expect("prepare");
            statement
                .query_map((), |row| row.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("rows")
        };
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        ids.into_iter()
            .map(|id| {
                reader
                    .get(FlowId(u64::try_from(id).expect("id")))
                    .expect("get")
                    .expect("flow")
            })
            .collect()
    }
}

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope() -> Scope {
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse(APP).expect("scope entry")),
        Ok(true)
    );
    scope
}

fn identity() -> EgressIdentity {
    EgressIdentity::direct(
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
        UpstreamBackend::Native,
    )
}

fn pass_text(names_restricted: bool) -> String {
    let names = names_restricted
        .then_some(format!("names = [\"{APP}\"]\n"))
        .unwrap_or_default();
    format!(
        r#"format = 1
id = "clearance-capture-lab"
name = "clearance capture lab"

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
{names}
"#
    )
}

async fn exchange_on(
    client: &mut teapot_lab::vnet::NetStream,
    host: &str,
    cookie: Option<&str>,
    capability: Option<&str>,
    close: bool,
) -> Vec<u8> {
    let cookie = cookie.map_or_else(String::new, |value| format!("Cookie: {value}\r\n"));
    let connection = if close { "close" } else { "keep-alive" };
    let capability = capability.map_or_else(String::new, |value| {
        format!("X-Teapot-Capture: {value}\r\n")
    });
    let request = format!(
        "GET https://{host}/app/challenge/clearance HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nSec-CH-UA: {HINT}\r\n{cookie}{capability}Connection: {connection}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match read_some(&mut *client, &mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                response.extend_from_slice(&buffer[..n]);
                if response_total(&response).is_some_and(|total| response.len() >= total) {
                    response.truncate(response_total(&response).expect("known total"));
                    break;
                }
            }
        }
    }
    response
}

fn response_total(response: &[u8]) -> Option<usize> {
    let head = response.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = std::str::from_utf8(&response[..head]).ok()?;
    let body = text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    })?;
    head.checked_add(body)
}

async fn exchange(net: &VirtualNet, host: &str, cookie: Option<&str>) -> Vec<u8> {
    let mut client = net
        .client(PROXY.parse().expect("proxy addr"))
        .expect("client");
    exchange_on(&mut client, host, cookie, None, true).await
}

async fn echo_on(client: &mut teapot_lab::vnet::NetStream, capability: &str) -> Vec<u8> {
    let request = format!(
        "GET https://{APP}/echo/json HTTP/1.1\r\nHost: {APP}\r\nUser-Agent: {UA}\r\nX-Teapot-Capture: {capability}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write echo");
    let mut response = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match read_some(&mut *client, &mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                response.extend_from_slice(&buffer[..n]);
                if response_total(&response).is_some_and(|total| response.len() >= total) {
                    response.truncate(response_total(&response).expect("known total"));
                    break;
                }
            }
        }
    }
    response
}

async fn send_cut_head(net: &VirtualNet, head: &[u8]) {
    let mut client = net
        .client(PROXY.parse().expect("proxy addr"))
        .expect("malformed-head client");
    client.write_all(head).await.expect("write cut head");
    client.shutdown().await.expect("close request side");
}

async fn reverse_exchange_on(
    client: &mut teapot_lab::vnet::NetStream,
    cookie: Option<&str>,
    close: bool,
) -> Vec<u8> {
    let cookie = cookie.map_or_else(String::new, |value| format!("Cookie: {value}\r\n"));
    let connection = if close { "close" } else { "keep-alive" };
    let request = format!(
        "GET /app/challenge/clearance HTTP/1.1\r\nHost: public.example.test\r\nUser-Agent: {UA}\r\nSec-CH-UA: {HINT}\r\n{cookie}Connection: {connection}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match read_some(&mut *client, &mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                response.extend_from_slice(&buffer[..n]);
                if response_total(&response).is_some_and(|total| response.len() >= total) {
                    response.truncate(response_total(&response).expect("known total"));
                    break;
                }
            }
        }
    }
    response
}

/// A TLS `ClientHello` naming `APP` (its bytes only; nothing is answered).
fn client_hello() -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(APP.to_owned()).expect("name");
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).expect("client");
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).expect("hello");
    }
    out
}

async fn opaque_connect(net: &VirtualNet) -> Vec<u8> {
    let mut client = net
        .client(PROXY.parse().expect("proxy addr"))
        .expect("opaque client");
    let mut request = format!("CONNECT {APP}:443 HTTP/1.1\r\nHost: {APP}:443\r\n\r\n").into_bytes();
    // A whole ClientHello for APP: a switched host's tunnel is relayed only
    // after its hello is read (bn-zir9), so the capture refusal is reached.
    request.extend_from_slice(&client_hello());
    client
        .write_all(&request)
        .await
        .expect("write CONNECT and TLS prefix");

    let mut response = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        match read_some(&mut client, &mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                response.extend_from_slice(&buffer[..n]);
                if response.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    client.shutdown().await.expect("close opaque client");
    response
}

fn js_cookie(response: &[u8]) -> String {
    let text = std::str::from_utf8(response).expect("fixture response is text");
    assert!(!text.to_ascii_lowercase().contains("set-cookie:"), "{text}");
    let value = text
        .split("document.cookie='teapot_clearance=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("JavaScript clearance token");
    format!("teapot_clearance={value}")
}

#[derive(Debug, Clone, Copy)]
enum OpaqueRoute {
    Ignored,
    PinnedClient,
    NoCa,
}

fn passthrough_for(route: Option<OpaqueRoute>, now: OffsetDateTime) -> Passthrough {
    let app = canonicalize_authority(APP.as_bytes()).expect("app host");
    match route {
        Some(OpaqueRoute::Ignored) => {
            let passthrough =
                Passthrough::from_config(&IgnoreHosts(vec![APP.to_owned()])).expect("ignore host");
            assert_eq!(
                passthrough.choose(&app, Hold::default(), now),
                Some(Reason::Ignored)
            );
            passthrough
        }
        Some(OpaqueRoute::PinnedClient) => {
            // bn-zir9: automatic switches need `proxy.auto-passthrough`.
            let passthrough = Passthrough::default().with_auto_passthrough(true);
            let trusted = canonicalize_authority(OUTSIDE.as_bytes()).expect("trusted host");
            passthrough.note_success(&trusted);
            let notice = passthrough
                .after_failure(
                    &app,
                    FailureKind::CertificateRejected,
                    Some(HostFailures {
                        rejected_in_a_row: AUTO_SWITCH_AFTER,
                        failures: u64::from(AUTO_SWITCH_AFTER),
                        last: Some(FailureKind::CertificateRejected),
                        ..HostFailures::default()
                    }),
                    Hold::default(),
                    now,
                )
                .expect("pinned client switch");
            assert_eq!(notice.tag, teapot_engine::passthrough::SWITCHED_TAG);
            assert_eq!(
                passthrough.choose(&app, Hold::default(), now),
                Some(Reason::PinnedClient)
            );
            passthrough
        }
        None | Some(OpaqueRoute::NoCa) => Passthrough::default(),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "the fixture keeps one complete TLS challenge exchange visible"
)]
fn run_with<T, F, Fut>(
    store: &Store,
    clearances: Clearances,
    mode: &Mode,
    armed: bool,
    opaque: Option<OpaqueRoute>,
    client: F,
) -> (T, Recorder)
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet, Option<String>) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let clock = LabClock::default().shared();
    let pki = LabPki::new(2_004, clock.clone()).expect("origin pki");
    let root = pki.root().cert_der().to_vec();
    let acceptor = pki.acceptor(APP, Variant::Valid).expect("origin TLS");
    let net = VirtualNet::new();
    let capture = store.handle();
    let challenge_config = Challenge {
        clearance_cookies: Some(BTreeMap::from([(
            "cloudflare".to_owned(),
            vec!["teapot_clearance".to_owned()],
        )])),
        ..Challenge::default()
    };
    let manual =
        ManualCapture::for_mode(clearances, &challenge_config, mode).expect("capture config");
    let (manual, capability) = match (manual, armed) {
        (Some(capture), true) => {
            let (capture, capability) = capture.arm(clock.monotonic()).expect("capability");
            (Some(capture), Some(capability.header_value().to_owned()))
        }
        (capture, false) => (capture, None),
        (None, true) => panic!("capture cannot be armed in this mode"),
    };
    let reverse = ReverseRoute::of_mode(mode, false)
        .expect("reverse route")
        .map(Arc::new);
    let stages = Stages::new(vec![(
        StageSlot::Classify,
        Arc::new(ChallengeStage::new(Challenges::bundled(
            ChallengeConfig::default(),
        ))) as Arc<dyn Stage>,
    )]);
    let pass_dir = tempfile::tempdir().expect("pass dir");
    let pass_path = pass_dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text(opaque.is_none())).expect("write pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass mode");
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass_path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: true,
        },
        clock.clone(),
    ));
    // bn-zir9: an in-scope host is never switched to pass-through, so the
    // switched host of the pinned-client route is out of scope.
    if !matches!(opaque, Some(OpaqueRoute::PinnedClient)) {
        gate.scope().replace(scope());
    }
    let resolver = ScriptedResolver::new()
        .script(
            APP,
            [Step::answer([APP_IP.parse::<IpAddr>().expect("app ip")])],
        )
        .script(
            OUTSIDE,
            [Step::answer([OUTSIDE_IP
                .parse::<IpAddr>()
                .expect("outside ip")])],
        );
    let interception = Arc::new(
        Interception::default().with_passthrough(passthrough_for(opaque, clock.now_utc())),
    );
    let recorder = Recorder::new();
    let origin_recorder = recorder.clone();
    let lab_net = net;
    let out = Lab::new("m6-clearance-capture")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(2_004, move |cx| async move {
            let _pass_dir = pass_dir;
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let origin_listener = net.listen(sock(APP_IP, 443));
            let mut origin = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "testbed-tls");
                    teapot_testbed::server::serve(
                        scx,
                        origin_listener,
                        Some(acceptor),
                        origin_recorder,
                    )
                    .await;
                })
                .expect("spawn origin");
            let proxy_listener = net.listen(PROXY.parse().expect("proxy addr"));
            let mut ctx = ConnContext {
                capture: Some(capture),
                clearance_capture: manual,
                interception,
                ..ConnContext::new(
                    clock.clone(),
                    Arc::new(resolver),
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: Duration::from_secs(9),
                        ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(30))
                    },
                )
            }
            .with_relay(RelayParts {
                tls: Some(
                    UpstreamTls::new(clock, &TrustSettings::only(vec![root]))
                        .expect("upstream tls"),
                ),
                ..RelayParts::new(Arc::clone(&gate), vec![PROXY.parse().expect("proxy")])
            });
            ctx.reverse = reverse;
            ctx.streaming.stages = stages;
            assert!(
                ctx.sibling(None).clearance_capture.is_none(),
                "a sibling listener must not inherit manual capture"
            );
            let shutdown = Arc::new(ShutdownController::new());
            let mut stopped = shutdown.subscribe();
            let ctx = Arc::new(ctx);
            let serve_ctx = Arc::clone(&ctx);
            let mut proxy = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "proxy");
                    listener::serve(
                        &scx,
                        proxy_listener,
                        Arc::new(Dispatcher),
                        serve_ctx,
                        ServeConfig {
                            max_connections: 8,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { stopped.wait().await },
                    )
                    .await
                })
                .expect("spawn proxy");
            let out = client(cx.clone(), net.clone(), capability).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = proxy.join(&cx).await.expect("proxy task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            drop(ctx);
            peers.stop(&cx).await;
            origin.abort();
            let _ = origin.join(&cx).await;
            out
        })
        .output;
    (out, recorder)
}

fn run<T, F, Fut>(store: &Store, clearances: Clearances, mode: &Mode, armed: bool, client: F) -> T
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet, Option<String>) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    run_with(store, clearances, mode, armed, None, client).0
}

fn assert_armed_capture_refuses_opaque_route(route: OpaqueRoute) {
    let store = Store::start();
    let clock = LabClock::default().shared();
    let clearances = Clearances::memory(clock);
    let (response, recorder) = run_with(
        &store,
        clearances,
        &Mode::Regular,
        true,
        Some(route),
        |_cx, net, capability| async move {
            assert!(capability.is_some(), "browser listener is armed");
            opaque_connect(&net).await
        },
    );

    assert!(
        response.starts_with(b"HTTP/1.1 200 Connection Established"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(recorder.connection_count(), 0, "target connection opened");
    assert_eq!(recorder.bytes_in(), 0, "target received bytes");
    assert_eq!(recorder.request_count(), 0, "origin parsed a request");

    let flows = store.flows();
    assert_eq!(flows.len(), 1, "one CONNECT flow");
    let flow = &flows[0];
    assert_eq!(flow.state, teapot_core::flow::FlowState::Error, "{flow:?}");
    assert!(
        flow.error
            .as_deref()
            .is_some_and(|error| error.contains(&format!("refused ({CAPTURE_TUNNEL_REFUSED})"))),
        "{flow:?}"
    );
}

#[test]
fn armed_capture_refuses_configured_ignore_passthrough_before_peer() {
    assert_armed_capture_refuses_opaque_route(OpaqueRoute::Ignored);
}

#[test]
fn armed_capture_refuses_dynamic_pinned_client_passthrough_before_peer() {
    assert_armed_capture_refuses_opaque_route(OpaqueRoute::PinnedClient);
}

#[test]
fn armed_capture_refuses_no_ca_passthrough_before_peer() {
    assert_armed_capture_refuses_opaque_route(OpaqueRoute::NoCa);
}

#[test]
fn javascript_cookie_on_a_later_https_request_is_stored_noticed_and_exact_scope_only() {
    let store = Store::start();
    let clock = LabClock::default().shared();
    let clearances = Clearances::memory(clock);
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));
    let manager = clearances.clone();
    let (challenged, passed, echoed, capability_leaked, outside) = run(
        &store,
        clearances,
        &Mode::Regular,
        true,
        |_cx, net, capability| async move {
            let capability = capability.expect("armed browser capability");
            let mut browser = net
                .client(PROXY.parse().expect("proxy addr"))
                .expect("browser session");
            let challenged = exchange_on(&mut browser, APP, None, Some(&capability), false).await;
            let cookie = js_cookie(&challenged);
            let passed =
                exchange_on(&mut browser, APP, Some(&cookie), Some(&capability), false).await;
            let echoed = echo_on(&mut browser, &capability).await;
            let capability_leaked = echoed
                .windows(capability.len())
                .any(|window| window == capability.as_bytes());
            let outside = exchange(&net, OUTSIDE, Some(&cookie)).await;
            (challenged, passed, echoed, capability_leaked, outside)
        },
    );

    assert!(challenged.starts_with(b"HTTP/1.1 403"), "{challenged:?}");
    assert!(passed.starts_with(b"HTTP/1.1 200"), "{passed:?}");
    assert!(echoed.starts_with(b"HTTP/1.1 200"), "{echoed:?}");
    assert!(
        !echoed
            .windows(b"x-teapot-capture".len())
            .any(|window| window.eq_ignore_ascii_case(b"x-teapot-capture")),
        "the HTTPS origin observed the private capability header: {}",
        String::from_utf8_lossy(&echoed)
    );
    assert!(
        !capability_leaked,
        "the HTTPS origin echoed capability material"
    );
    assert!(outside.starts_with(b"HTTP/1.1 403"), "{outside:?}");
    assert_eq!(manager.hosts(), vec![APP.to_owned()]);
    let mut applied = Headers::new();
    manager
        .apply(
            &Destination {
                scheme: Scheme::Https,
                host: APP.to_owned(),
                port: 443,
            },
            &mut applied,
        )
        .expect("binding matches")
        .expect("stored clearance");
    assert_eq!(applied.get(b"user-agent"), Some(UA.as_bytes()));
    assert_eq!(applied.get(b"sec-ch-ua"), Some(HINT.as_bytes()));
    assert!(
        applied
            .get(b"cookie")
            .is_some_and(|line| line.starts_with(b"teapot_clearance="))
    );
    assert!(
        !manager.is_candidate(&Destination {
            scheme: Scheme::Https,
            host: OUTSIDE.to_owned(),
            port: 443,
        }),
        "off-scope host was stored"
    );

    let flows = store.flows();
    assert!(flows.iter().all(|flow| {
        !flow.request.headers.contains(b"x-teapot-capture")
            && !flow
                .request
                .raw_head
                .as_bytes()
                .windows(b"X-Teapot-Capture".len())
                .any(|window| window.eq_ignore_ascii_case(b"X-Teapot-Capture"))
    }));
    assert!(flows.iter().any(|flow| {
        flow.destination.as_ref().is_some_and(|d| d.host == APP)
            && flow
                .annotations
                .note
                .as_deref()
                .is_some_and(|note| note.contains("teapot clearances drop app.example.test"))
    }));

    assert!(manager.revoke(APP).expect("drop exact host"));
    assert_eq!(manager.hosts(), Vec::<String>::new());
    assert!(!manager.revoke(APP).expect("drop is idempotent"));
}

#[test]
fn an_unarmed_loopback_client_cannot_store_or_notice_a_clearance() {
    let store = Store::start();
    let clock = LabClock::default().shared();
    let clearances = Clearances::memory(clock);
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));
    let manager = clearances.clone();
    let (challenged, passed) = run(
        &store,
        clearances,
        &Mode::Regular,
        false,
        |_cx, net, capability| async move {
            assert!(capability.is_none());
            let mut client = net
                .client(PROXY.parse().expect("proxy addr"))
                .expect("unarmed loopback client");
            let challenged = exchange_on(&mut client, APP, None, None, false).await;
            let cookie = js_cookie(&challenged);
            let passed = exchange_on(&mut client, APP, Some(&cookie), None, true).await;
            (challenged, passed)
        },
    );
    assert!(challenged.starts_with(b"HTTP/1.1 403"), "{challenged:?}");
    assert!(passed.starts_with(b"HTTP/1.1 200"), "{passed:?}");
    assert!(manager.hosts().is_empty(), "unarmed clearance stored");
    assert!(
        store.flows().iter().all(|flow| flow
            .annotations
            .note
            .as_deref()
            .is_none_or(|note| !note.contains("Stored browser clearance"))),
        "unarmed request emitted a clearance notice"
    );
}

#[test]
fn private_capability_is_absent_from_oversized_and_truncated_stored_heads() {
    let store = Store::start();
    let clock = LabClock::default().shared();
    let clearances = Clearances::memory(clock);
    let capability = run(
        &store,
        clearances,
        &Mode::Regular,
        true,
        |_cx, net, capability| async move {
            let capability = capability.expect("armed browser capability");
            let oversized = format!(
                "GET https://{APP}/too-large HTTP/1.1\r\nHost: {APP}\r\nX-Teapot-Capture: {capability}\r\nX-Fill: {}",
                "a".repeat(70 * 1024)
            );
            send_cut_head(&net, oversized.as_bytes()).await;
            let truncated = format!(
                "GET https://{APP}/cut HTTP/1.1\r\nHost: {APP}\r\nX-Teapot-Capture: {capability}"
            );
            send_cut_head(&net, truncated.as_bytes()).await;
            capability
        },
    );

    let flows = store.flows();
    assert_eq!(flows.len(), 2, "one rejected flow per connection");
    assert!(
        flows
            .iter()
            .any(|flow| flow.state == teapot_core::flow::FlowState::Malformed)
    );
    assert!(
        flows
            .iter()
            .any(|flow| flow.state == teapot_core::flow::FlowState::Interrupted)
    );
    for flow in flows {
        let stored = serde_json::to_vec(&flow).expect("serialize stored flow");
        assert!(
            !stored
                .windows(b"x-teapot-capture".len())
                .any(|window| window.eq_ignore_ascii_case(b"x-teapot-capture")),
            "private header name persisted: {}",
            String::from_utf8_lossy(&stored)
        );
        assert!(
            !stored
                .windows(capability.len())
                .any(|window| window == capability.as_bytes()),
            "private capability persisted"
        );
    }
}

#[test]
fn another_client_cannot_consume_a_browser_session_marker() {
    let store = Store::start();
    let clock = LabClock::default().shared();
    let clearances = Clearances::memory(clock);
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));
    let manager = clearances.clone();
    let (challenged, crossed) = run(
        &store,
        clearances,
        &Mode::Regular,
        true,
        |_cx, net, capability| async move {
            let capability = capability.expect("armed browser capability");
            let mut first = net
                .client(PROXY.parse().expect("proxy addr"))
                .expect("first browser session");
            let challenged = exchange_on(&mut first, APP, None, Some(&capability), false).await;
            let cookie = js_cookie(&challenged);
            let crossed = exchange(&net, APP, Some(&cookie)).await;
            drop(first);
            (challenged, crossed)
        },
    );
    assert!(challenged.starts_with(b"HTTP/1.1 403"), "{challenged:?}");
    assert!(crossed.starts_with(b"HTTP/1.1 200"), "{crossed:?}");
    assert!(manager.hosts().is_empty(), "cross-client clearance stored");
    assert!(
        store.flows().iter().all(|flow| flow
            .annotations
            .note
            .as_deref()
            .is_none_or(|note| !note.contains("Stored browser clearance"))),
        "cross-client request emitted a clearance notice"
    );
}

#[test]
fn reverse_listener_never_captures_a_visitors_clearance() {
    let store = Store::start();
    let clock = LabClock::default().shared();
    let clearances = Clearances::memory(clock);
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));
    let manager = clearances.clone();
    let mode = format!("reverse:https://{APP}:443")
        .parse::<Mode>()
        .expect("reverse mode");
    let (challenged, passed) = run(&store, clearances, &mode, false, |_cx, net, _| async move {
        let mut visitor = net
            .client(PROXY.parse().expect("proxy addr"))
            .expect("reverse visitor");
        let challenged = reverse_exchange_on(&mut visitor, None, false).await;
        let cookie = js_cookie(&challenged);
        let passed = reverse_exchange_on(&mut visitor, Some(&cookie), true).await;
        (challenged, passed)
    });
    assert!(challenged.starts_with(b"HTTP/1.1 403"), "{challenged:?}");
    assert!(passed.starts_with(b"HTTP/1.1 200"), "{passed:?}");
    assert!(manager.hosts().is_empty(), "reverse visitor was captured");
    assert!(
        store.flows().iter().all(|flow| flow
            .annotations
            .note
            .as_deref()
            .is_none_or(|note| !note.contains("Stored browser clearance"))),
        "reverse visitor emitted a clearance notice"
    );
}
