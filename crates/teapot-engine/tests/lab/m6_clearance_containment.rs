//! Executable transport and challenge-containment cases for impersonate.
//!
//! The shared transport case uses the production connector and browser-profile backend, a
//! counting scripted resolver, a real counting peer and a required pass that
//! names exactly that peer. The CLI acceptance suite separately executes every
//! registry sender through its real handler against a pinned counting peer;
//! this module proves the common transport invariant without pretending that
//! an origin or job label is a command adapter.

#![cfg(feature = "impersonate")]
#![allow(
    clippy::redundant_pub_crate,
    reason = "the fixtures are shared with the sibling m7 containment tests"
)]

use std::fs;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};
use asupersync::net::tcp::TcpListenerApi as _;
use teapot_api::registry::{AuditError, AuditRecord};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Origin, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::Allocator;
use teapot_engine::challenge::{ChallengeSwitcher, SwitchAudit};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::{
    Message, ReplayClient, ReplayParts, ReplaySettings, Send as ReplaySend,
};
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::dial::TcpDialer;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::upstream::Upstream;
use teapot_store::config::{Config, SECTIONS};
use teapot_test_support::pair;

use super::m6_impersonate::{on_runtime, serve_responses_and_count};

pub(super) const HOST: &str = "m6-contained-path.example.test";
pub(super) const OTHER_NAME: &str = "other-contained-path.example.test";
const PATH_MARKER: &str = "m6-contained-path-marker";
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(3),
    head: Duration::from_secs(3),
    body_idle: Duration::from_secs(3),
};

pub(super) fn pass_text(address: SocketAddr, name: &str) -> String {
    format!(
        r#"format = 1
id = "m6-clearance-containment"
name = "m6 clearance containment"

[approval]
owner = "teapot tests"
reference = "bn-1rlz"
operator = "teapot tests"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "checked-peer"
address = "{}"
protocol = "tcp"
ports = [{}]
names = ["{name}"]
"#,
        address.ip(),
        address.port(),
    )
}

fn gate(address: SocketAddr, pass_name: &str, in_scope: bool) -> (tempfile::TempDir, Arc<Gate>) {
    gate_at(LabClock::default().shared(), address, pass_name, in_scope)
}

/// The pass file of [`gate_at`], in its directory.
pub(super) const PASS_FILE: &str = "engagement.pass.toml";

pub(super) fn gate_at(
    clock: teapot_engine::clock::SharedClock,
    address: SocketAddr,
    pass_name: &str,
    in_scope: bool,
) -> (tempfile::TempDir, Arc<Gate>) {
    let dir = tempfile::tempdir().expect("pass directory");
    let path = dir.path().join(PASS_FILE);
    std::fs::write(&path, pass_text(address, pass_name)).expect("pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock,
    ));
    if in_scope {
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse(HOST).expect("scope host")),
            Ok(true)
        );
        gate.scope().replace(scope);
    }
    (dir, gate)
}

/// Has `gate` judge its pass now, and asserts that the clock is past the end
/// of the window for it. Not that this recheck was the first to see it: a
/// request under way asks for the end at each poll and may latch it sooner
/// (bn-6visq). An edit of the pass file is seen by a recheck only.
pub(super) fn assert_expired(gate: &Gate) {
    let _ = gate.recheck();
    let stop = gate
        .latched_stop()
        .expect("the end of the window is latched");
    assert_eq!(stop.refusal.code(), "expired", "{stop:?}");
}

pub(super) fn backend_choice() -> Arc<BackendChoice> {
    let config = Config::parse_with(
        Path::new("config.toml"),
        &format!("[upstream.backend]\n\"{HOST}\" = \"impersonate\""),
        SECTIONS,
    )
    .expect("backend config");
    let upstream = config.section::<Upstream>().expect("upstream section");
    Arc::new(BackendChoice::new(upstream.rules().expect("backend rules")))
}

fn replay_client(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    resolver: &Arc<ScriptedResolver>,
) -> ReplayClient<ScriptedResolver, TcpDialer> {
    let backend = ImpersonateBackend::spawn("chrome-149", &[]).expect("browser-profile backend");
    replay_client_with(clock, gate, resolver, backend, TIME)
}

pub(super) fn replay_client_with(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    resolver: &Arc<ScriptedResolver>,
    backend: Arc<ImpersonateBackend>,
    time: RequestTime,
) -> ReplayClient<ScriptedResolver, TcpDialer> {
    let settings = ConnSettings::new(time.connect, time.connect);
    let mut parts = RelayParts::new(Arc::clone(gate), Vec::new());
    parts.backends = backend_choice();
    parts.impersonate = Some(backend);
    parts.tls = Some(
        UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("system trust roots"),
    );
    parts.insecure = InsecurePolicy::everywhere();
    let connector = parts.connector(&clock, resolver, &Arc::new(TcpDialer), &settings);
    let stop = StopController::new((**gate).clone(), clock.clone());
    ReplayClient::new(ReplayParts {
        connector: Arc::new(connector),
        window: Window::new((**gate).clone(), stop, clock.clone(), time),
        gate: (**gate).clone(),
        allocator: Allocator::off(),
        capture: None,
        bus: teapot_engine::capture::bus::EventBus::new(
            teapot_engine::capture::bus::BusConfig::default(),
            Counters::shared(),
        ),
        clock,
        settings: ReplaySettings::new(time),
    })
}

pub(super) fn request(address: SocketAddr, origin: Origin) -> ReplaySend {
    let authority = format!("{HOST}:{}", address.port());
    let mut headers = Headers::new();
    headers.push("host", authority.as_bytes());
    headers.push("x-containment-path", PATH_MARKER);
    let mut send = ReplaySend::replay(
        Message::Request {
            request: Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from("GET"),
                    target: WireBytes::from("/contained"),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: Vec::new(),
                timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
            }),
            body: None,
        },
        Destination {
            scheme: Scheme::Http,
            host: HOST.to_owned(),
            port: address.port(),
        },
        None,
    );
    send.origin = origin;
    send
}

fn assert_shared_impersonate_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("counting peer");
    let address = listener.local_addr().expect("peer address");
    let (requests_rx, peer) = serve_responses_and_count(
        listener,
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()],
    );
    let (_pass, gate) = gate(address, HOST, true);
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let queries = Arc::clone(&resolver);
    let clock = LabClock::default().shared();
    let replay = replay_client(clock.clone(), &gate, &resolver);
    let sender = SessionSend::new(replay, Sessions::new(clock.clone()));
    let outbound = request(address, Origin::Replay);
    let result = on_runtime(move |cx| async move {
        sender
            .send(&cx, SessionRequest::new(outbound, None))
            .await
            .expect("contained direct send")
    });
    let hop = result.replayed.hops.first().expect("one response hop");
    assert_eq!(hop.status, Some(200), "{hop:?}");
    let host = teapot_core::names::canonical::canonicalize_server_name(HOST.as_bytes())
        .expect("canonical host");
    assert_eq!(
        backend_choice().for_host(&host),
        UpstreamBackend::Impersonate,
        "the production selector routes this path to the browser-profile backend"
    );
    assert_eq!(
        queries.queries_for(HOST).len(),
        1,
        "teapot resolved once; the backend must consume only the checked address"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted peer request");
    peer.join().expect("counting peer");
    assert_eq!(requests.len(), 1, "exactly one peer connection: {result:?}");
    assert!(
        requests[0]
            .windows(PATH_MARKER.len())
            .any(|window| window == PATH_MARKER.as_bytes()),
        "the intended request did not reach the checked peer"
    );
}

#[test]
fn proxy_path_uses_one_resolution_and_only_the_gate_checked_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("counting peer");
    let address = listener.local_addr().expect("peer address");
    let (requests_rx, peer) = serve_responses_and_count(
        listener,
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()],
    );
    let (_pass, gate) = gate(address, HOST, true);
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]);
    let queries = resolver.clone();
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18171".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate =
        Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("browser-profile backend"));
    let settings = ConnSettings::new(Duration::from_secs(3), Duration::from_secs(3));
    let ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    let run_net = net;
    on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let mut client = run_net.client(inbound.addr()).expect("proxy client");
        let (server, _) = inbound.accept().await.expect("accept proxy client");
        let mut task = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: teapot_core::flow::ConnectionFacts::default(),
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        let head = format!(
            "GET http://{HOST}:{}/contained HTTP/1.1\r\nHost: {HOST}:{}\r\nX-Containment-Path: {PATH_MARKER}\r\nConnection: close\r\n\r\n",
            address.port(),
            address.port()
        );
        client
            .write_all(head.as_bytes())
            .await
            .expect("proxy request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("proxy response");
        task.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    });
    assert_eq!(queries.queries_for(HOST).len(), 1);
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted proxy peer request");
    peer.join().expect("proxy peer");
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .windows(PATH_MARKER.len())
            .any(|w| w == PATH_MARKER.as_bytes())
    );
}

#[test]
fn scripted_resolver_and_counting_peer_prove_the_shared_impersonate_transport_contract() {
    assert_shared_impersonate_transport();
}

pub(super) fn assert_untouched(listener: &TcpListener, label: &str) {
    listener.set_nonblocking(true).expect("nonblocking peer");
    thread::sleep(Duration::from_millis(25));
    let Err(error) = listener.accept() else {
        panic!("{label} received a connection")
    };
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{label}");
}

fn refused(address: SocketAddr, pass_name: &str, in_scope: bool, answer: IpAddr) -> usize {
    let (_pass, gate) = gate(address, pass_name, in_scope);
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([answer])]));
    let queries = Arc::clone(&resolver);
    let clock = LabClock::default().shared();
    let replay = replay_client(clock, &gate, &resolver);
    let send = request(address, Origin::Replay);
    let error = on_runtime(move |cx| async move {
        replay
            .send(&cx, &send)
            .await
            .expect_err("containment refusal")
    });
    assert!(
        matches!(
            error,
            teapot_engine::replay::SendError::Gate(_)
                | teapot_engine::replay::SendError::AddressRefused { .. }
        ),
        "{error:?}"
    );
    queries.queries_for(HOST).len()
}

#[test]
fn an_unlisted_resolved_address_reaches_no_peer() {
    // The unlisted peer first, then the listed one on its number (bn-2a1jg): a
    // port free at 127.0.0.1 is often held at 127.0.0.2.
    let (denied, allowed) = pair::tcp_beside(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    let allowed_addr = allowed.local_addr().expect("allowed address");
    let denied_addr = denied.local_addr().expect("unlisted address");
    assert_eq!(refused(allowed_addr, HOST, true, denied_addr.ip()), 1);
    assert_untouched(&allowed, "listed peer");
    assert_untouched(&denied, "unlisted peer");
}

#[test]
fn a_name_absent_from_the_pass_destination_reaches_no_peer() {
    let peer = TcpListener::bind("127.0.0.1:0").expect("peer");
    let address = peer.local_addr().expect("peer address");
    assert_eq!(refused(address, OTHER_NAME, true, address.ip()), 1);
    assert_untouched(&peer, "wrong-name peer");
}

#[test]
fn an_out_of_scope_host_causes_zero_dns_and_zero_peer_bytes() {
    let peer = TcpListener::bind("127.0.0.1:0").expect("peer");
    let address = peer.local_addr().expect("peer address");
    assert_eq!(refused(address, HOST, false, address.ip()), 0);
    assert_untouched(&peer, "out-of-scope peer");
}

#[derive(Default)]
struct CountingAudit(AtomicUsize);

impl SwitchAudit for CountingAudit {
    fn write_committed<'a>(
        &'a self,
        _record: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + 'a>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn an_out_of_scope_send_with_challenge_switch_never_touches_dns_or_a_peer() {
    let peer = TcpListener::bind("127.0.0.1:0").expect("peer");
    let address = peer.local_addr().expect("peer address");
    let (_pass, gate) = gate(address, HOST, false);
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let queries = Arc::clone(&resolver);
    let clock = LabClock::default().shared();
    let backends = Arc::new(BackendChoice::default());
    let audit = Arc::new(CountingAudit::default());
    let switcher = ChallengeSwitcher::new(
        ChallengeConfig::default(),
        Arc::clone(&backends),
        gate.scope().clone(),
        audit.clone(),
        Arc::new(|| None),
        clock.clone(),
    );
    let replay = replay_client(clock.clone(), &gate, &resolver);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_challenge_switch(switcher);
    let outbound = request(address, Origin::Replay);
    let error = on_runtime(move |cx| async move {
        sender
            .send(&cx, SessionRequest::new(outbound, None))
            .await
            .expect_err("scope refuses before challenge switching")
    });
    assert!(
        matches!(
            error,
            teapot_engine::sessions::SessionSendError::Send(
                teapot_engine::replay::SendError::Gate(_)
            )
        ),
        "{error:?}"
    );
    let host = teapot_core::names::canonical::canonicalize_server_name(HOST.as_bytes())
        .expect("canonical host");
    assert_eq!(backends.for_host(&host), UpstreamBackend::Native);
    assert_eq!(
        audit.0.load(Ordering::SeqCst),
        0,
        "no switch audit was written"
    );
    assert_eq!(queries.queries_for(HOST).len(), 0, "no DNS lookup");
    assert_untouched(&peer, "out-of-scope challenge peer");
}

fn run_exact_acceptance_case(name: &str) {
    let output = teapot_test_support::role_command(name)
        .args(["--nocapture"])
        .env("RUST_TEST_THREADS", "1")
        .output()
        .unwrap_or_else(|error| panic!("run {name}: {error}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
        "{name} did not execute exactly one acceptance case\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn run_job_listener_acceptance_case(name: &str) {
    let current = std::env::current_exe().expect("transport test binary");
    let profile = current
        .ancestors()
        .find(|path| {
            path.file_name()
                .is_some_and(|part| part == "debug" || part == "release")
        })
        .unwrap_or_else(|| {
            panic!(
                "test binary is outside a Cargo profile: {}",
                current.display()
            )
        });
    let package = profile.join("build/teapot-engine");
    let mut candidates = Vec::new();
    for hash in
        fs::read_dir(&package).unwrap_or_else(|error| panic!("read {}: {error}", package.display()))
    {
        let out = hash
            .expect("teapot-engine build directory")
            .path()
            .join("out");
        let Ok(files) = fs::read_dir(out) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            let Ok(metadata) = file.metadata() else {
                continue;
            };
            if path
                .file_name()
                .is_some_and(|file| file.to_string_lossy().starts_with("lab_scripts-"))
                && metadata.is_file()
                && metadata.permissions().mode() & 0o111 != 0
            {
                candidates.push((metadata.modified().ok(), path));
            }
        }
    }
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.0));
    let binary = candidates.first().map_or_else(
        || {
            panic!(
                "no compiled lab_scripts acceptance binary under {}",
                package.display()
            )
        },
        |(_, path)| path,
    );
    let output = teapot_test_support::command(binary, name)
        .args(["--exact", name, "--nocapture"])
        .env("RUST_TEST_THREADS", "1")
        .output()
        .unwrap_or_else(|error| panic!("run {name}: {error}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
        "{name} did not execute exactly one job-listener acceptance case\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn clearance_job_listener_and_retry_lifecycle_witnesses_execute() {
    for name in [
        "m6_clearance_jobs::fake_browser_second_challenge_drops_clearance_and_stops_host_without_looping",
        "m6_clearance_jobs::stopping_the_job_during_a_fake_solve_cleans_up_the_browser_worker",
    ] {
        run_exact_acceptance_case(name);
    }
    run_job_listener_acceptance_case(
        "job_listener::clearance_solve_subresource_off_scope_is_refused_and_tagged_without_a_dial",
    );
}
