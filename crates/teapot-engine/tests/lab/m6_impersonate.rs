//! bn-1mm9: the production alternate stays behind the checked connector and
//! returns through the ordinary response pipeline.

#![cfg(feature = "impersonate")]
#![allow(
    clippy::redundant_pub_crate,
    reason = "selected lab helpers are shared with the sibling clearance-job tests"
)]

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::runtime::RuntimeBuilder;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use teapot_api::registry::CommandError;
use teapot_core::flow::Origin;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    ConnectionFacts, Destination, FlowState, Headers, HttpVersion, Request, RequestLine, Scheme,
    Timing, WireBytes,
};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    EgressIdentity, LoggedOutRule, Secret, Session, SessionName, SessionRef, TransportGeneration,
};
use teapot_engine::allocator::Allocator;
use teapot_engine::capture::bus::{BusConfig, EventBus, EventKind, FlowTransition, Item};
use teapot_engine::challenge::{AUTO_IMPERSONATE_OFF, ChallengeSwitcher};
use teapot_engine::clearance::{CapturedClearance, Clearances, ConfiguredEgress, FixedEgress};
use teapot_engine::commands::projects::EngineAudit;
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts, MemoryRecords, RequestTarget};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::outcome::{OUTCOME_UNKNOWN_TAG, Outcome};
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::ListenerUse;
use teapot_engine::sessions::stage::SessionStage;
use teapot_engine::sessions::{SendOptions, SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason, WorkKind};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::dial::TcpDialer;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::{DEFAULT_BASE, LabClock, ManualClock};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::audit::{self, Event};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::config::upstream::Upstream;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::record::MessageKind;
use teapot_store::writer::WriterConfig;
use teapot_test_support::sock::bounded_within;
use time::OffsetDateTime;

/// The switch is off by default (bn-2s4b); these tests exercise it enabled.
fn auto_on() -> ChallengeConfig {
    ChallengeConfig {
        auto_impersonate: true,
        ..ChallengeConfig::default()
    }
}

pub(super) const HOST: &str = "profile.example.test";
const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
const REPLAY_TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(2),
    head: Duration::from_millis(100),
    body_idle: Duration::from_secs(2),
};
/// bn-6rnb: for an impersonate transaction the engine's head timer runs from
/// the turn, so it also covers the time the worker sits dormant at a test
/// barrier. A test that stops or revokes at that barrier must not race
/// it: `gate.recheck()` alone waits out hallpass's 250 ms settle period for a
/// pass file written just before, longer than [`REPLAY_TIME`]'s 100 ms.
pub(super) const DORMANT_TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(2),
    head: Duration::from_secs(30),
    body_idle: Duration::from_secs(2),
};

struct AuditStore {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl AuditStore {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("audit store");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("challenge-switch-test").expect("acquire store");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_secs(30),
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
        .expect("start audit writer");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("writer running").handle()
    }

    fn events(&self) -> Vec<Event> {
        let conn = open_read(&self.dir).expect("audit reader");
        audit::recent(&conn, 100).expect("audit rows")
    }
}

impl Drop for AuditStore {
    fn drop(&mut self) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("audit writer shutdown");
        }
    }
}

pub(super) fn backend_choice() -> Arc<BackendChoice> {
    let config = Config::parse_with(
        std::path::Path::new("config.toml"),
        &format!("[upstream.backend]\n\"{HOST}\" = \"impersonate\""),
        SECTIONS,
    )
    .expect("backend config");
    let upstream = config.section::<Upstream>().expect("upstream section");
    Arc::new(BackendChoice::new(upstream.rules().expect("backend rules")))
}

fn serve_peer(listener: TcpListener) -> (mpsc::Receiver<Vec<u8>>, thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, address) = listener.accept().expect("one checked connection");
        assert!(address.ip().is_loopback());
        let mut stream = bounded_within(stream, Duration::from_secs(3));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read request");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .expect("write response");
        tx.send(request).expect("return peer request");
    });
    (rx, peer)
}

fn serve_challenge_then_ok(
    listener: TcpListener,
) -> (mpsc::Receiver<Vec<Vec<u8>>>, thread::JoinHandle<()>) {
    let (requests_tx, requests_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let mut requests = Vec::new();
        for response in [
            b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice(),
        ] {
            let (stream, peer_address) = listener.accept().expect("checked connection");
            assert!(peer_address.ip().is_loopback());
            let mut stream = bounded_within(stream, Duration::from_secs(3));
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut piece).expect("read request");
                assert_ne!(read, 0, "request head ended early");
                request.extend_from_slice(&piece[..read]);
            }
            requests.push(request);
            stream.write_all(response).expect("write response");
        }
        requests_tx.send(requests).expect("return requests");
    });
    (requests_rx, peer)
}

/// Serves the planned responses, then keeps counting loopback connections
/// briefly. An unsafe retry would therefore be observed in bytes instead of
/// only inferred from the returned hop list.
pub(super) fn serve_responses_and_count(
    listener: TcpListener,
    responses: Vec<Vec<u8>>,
) -> (mpsc::Receiver<Vec<Vec<u8>>>, thread::JoinHandle<()>) {
    let (requests_tx, requests_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let mut requests = Vec::new();
        for response in responses {
            let (stream, peer_address) = listener.accept().expect("planned connection");
            assert!(peer_address.ip().is_loopback());
            let mut stream = bounded_within(stream, Duration::from_secs(3));
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut piece).expect("read request");
                assert_ne!(read, 0, "request head ended early");
                request.extend_from_slice(&piece[..read]);
            }
            requests.push(request);
            stream.write_all(&response).expect("write planned response");
        }

        listener.set_nonblocking(true).expect("counting listener");
        let until = Instant::now() + Duration::from_millis(250);
        while Instant::now() < until {
            match listener.accept() {
                Ok((mut stream, peer_address)) => {
                    assert!(peer_address.ip().is_loopback());
                    let mut request = Vec::new();
                    let mut piece = [0_u8; 1024];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        let read = stream.read(&mut piece).expect("read extra request");
                        if read == 0 {
                            break;
                        }
                        request.extend_from_slice(&piece[..read]);
                    }
                    requests.push(request);
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .expect("answer extra request");
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("count extra request: {error}"),
            }
        }
        requests_tx.send(requests).expect("return requests");
    });
    (requests_rx, peer)
}

pub(super) fn unbound(clock: teapot_engine::clock::SharedClock) -> Arc<Gate> {
    Arc::new(Gate::unbound(
        GateSettings {
            required: false,
            relay: RelayPolicy::Allow,
        },
        clock,
    ))
}

pub(super) fn exact_scope() -> Scope {
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse(HOST).expect("scope host")),
        Ok(true)
    );
    scope
}

fn pass_text(address: SocketAddr, revoked: bool) -> String {
    format!(
        r#"format = 1
id = "impersonate-dispatch-lab"
name = "impersonate dispatch lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = {revoked}

[[destination]]
label = "profile"
address = "{}"
protocol = "tcp"
ports = {}
names = ["{HOST}"]
"#,
        address.ip(),
        address.port(),
    )
}

fn replay_request_with_method(address: SocketAddr, scheme: Scheme, method: &str) -> Replay {
    replay_request_with_headers(address, scheme, method, &[])
}

fn replay_request_with_headers(
    address: SocketAddr,
    scheme: Scheme,
    method: &str,
    extra: &[(&str, &str)],
) -> Replay {
    let authority = format!("{HOST}:{}", address.port());
    let mut headers = Headers::default();
    headers.push("host", authority.as_bytes());
    headers.push("user-agent", FIREFOX_UA);
    for (name, value) in extra {
        headers.push(*name, value.as_bytes());
    }
    Replay::replay(
        Message::Request {
            request: Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from(method),
                    target: WireBytes::from("/controlled"),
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
            scheme,
            host: HOST.to_owned(),
            port: address.port(),
        },
        None,
    )
}

pub(super) fn replay_request(address: SocketAddr, scheme: Scheme) -> Replay {
    replay_request_with_method(address, scheme, "GET")
}

fn replay_client(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    backends: Arc<BackendChoice>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
) -> ReplayClient<ScriptedResolver, VirtualNet> {
    replay_client_with_stop(clock, gate, backends, backend, address).0
}

pub(super) fn tcp_replay_client(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    backends: Arc<BackendChoice>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
) -> ReplayClient<ScriptedResolver, TcpDialer> {
    tcp_replay_client_with_time(clock, gate, backends, backend, address, REPLAY_TIME)
}

pub(super) fn tcp_replay_client_with_time(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    backends: Arc<BackendChoice>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
    request_time: RequestTime,
) -> ReplayClient<ScriptedResolver, TcpDialer> {
    gate.scope().replace(exact_scope());
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let settings = ConnSettings::new(
        Duration::from_secs(2).max(request_time.connect),
        Duration::from_secs(2).max(request_time.connect),
    );
    let mut parts = RelayParts::new(Arc::clone(gate), Vec::new());
    parts.backends = backends;
    parts.impersonate = Some(backend);
    parts.tls = Some(
        UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("system trust roots"),
    );
    parts.insecure = InsecurePolicy::everywhere();
    let connector = parts.connector(&clock, &resolver, &Arc::new(TcpDialer), &settings);
    let stop = StopController::new((**gate).clone(), clock.clone());
    ReplayClient::new(ReplayParts {
        connector: Arc::new(connector),
        window: Window::new((**gate).clone(), stop, clock.clone(), request_time),
        gate: (**gate).clone(),
        allocator: Allocator::off(),
        capture: None,
        bus: EventBus::new(BusConfig::default(), Counters::shared()),
        clock,
        settings: ReplaySettings::new(request_time),
    })
}

fn replay_client_with_stop(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    backends: Arc<BackendChoice>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
) -> (ReplayClient<ScriptedResolver, VirtualNet>, StopController) {
    replay_client_with_stop_and_time(clock, gate, backends, backend, address, REPLAY_TIME)
}

pub(super) fn replay_client_with_stop_and_time(
    clock: teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    backends: Arc<BackendChoice>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
    request_time: RequestTime,
) -> (ReplayClient<ScriptedResolver, VirtualNet>, StopController) {
    gate.scope().replace(exact_scope());
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let net = Arc::new(VirtualNet::new());
    let settings = ConnSettings::new(Duration::from_secs(2), Duration::from_secs(2));
    let mut parts = RelayParts::new(Arc::clone(gate), Vec::new());
    parts.backends = backends;
    parts.impersonate = Some(backend);
    parts.tls = Some(
        UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("system trust roots"),
    );
    parts.insecure = InsecurePolicy::everywhere();
    let connector = parts.connector(&clock, &resolver, &net, &settings);
    let stop = StopController::new((**gate).clone(), clock.clone());
    let client = ReplayClient::new(ReplayParts {
        connector: Arc::new(connector),
        window: Window::new((**gate).clone(), stop.clone(), clock.clone(), request_time),
        gate: (**gate).clone(),
        allocator: Allocator::off(),
        capture: None,
        bus: EventBus::new(BusConfig::default(), Counters::shared()),
        clock,
        settings: ReplaySettings::new(request_time),
    });
    (client, stop)
}

pub(super) fn retry_jobs(clock: &teapot_engine::clock::SharedClock, gate: &Arc<Gate>) -> Jobs {
    retry_jobs_with_time(clock, gate, REPLAY_TIME)
}

pub(super) fn retry_jobs_with_host_limit(
    clock: &teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    challenge_host_limit: u32,
) -> Jobs {
    retry_jobs_with_time_and_host_limit(clock, gate, REPLAY_TIME, challenge_host_limit)
}

pub(super) fn retry_jobs_with_time(
    clock: &teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    request_time: RequestTime,
) -> Jobs {
    retry_jobs_with_time_and_host_limit(clock, gate, request_time, 3)
}

pub(super) fn retry_jobs_with_time_and_host_limit(
    clock: &teapot_engine::clock::SharedClock,
    gate: &Arc<Gate>,
    request_time: RequestTime,
    challenge_host_limit: u32,
) -> Jobs {
    let stop = StopController::new((**gate).clone(), clock.clone());
    Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((**gate).clone(), stop, clock.clone(), request_time),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (**gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-retry-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit,
        challenge_solve: true,
    })
}

fn run_challenged_job_request(
    address: SocketAddr,
    method: &str,
    follow: u8,
) -> (
    teapot_engine::sessions::SessionSent,
    Vec<teapot_engine::challenge::SwitchNotice>,
    UpstreamBackend,
    Vec<Event>,
    teapot_store::jobs::JobCounters,
) {
    run_challenged_job_request_with(address, method, follow, auto_on())
}

fn run_challenged_job_request_with(
    address: SocketAddr,
    method: &str,
    follow: u8,
    config: ChallengeConfig,
) -> (
    teapot_engine::sessions::SessionSent,
    Vec<teapot_engine::challenge::SwitchNotice>,
    UpstreamBackend,
    Vec<Event>,
    teapot_store::jobs::JobCounters,
) {
    run_challenged_job_request_as(address, method, follow, config, FIREFOX_UA)
}

fn run_challenged_job_request_as(
    address: SocketAddr,
    method: &str,
    follow: u8,
    config: ChallengeConfig,
    user_agent: &str,
) -> (
    teapot_engine::sessions::SessionSent,
    Vec<teapot_engine::challenge::SwitchNotice>,
    UpstreamBackend,
    Vec<Event>,
    teapot_store::jobs::JobCounters,
) {
    let fields = [("user-agent", user_agent.as_bytes())];
    run_challenged_job_requests(address, method, follow, config, &[&fields])
}

/// One job request after the other, each with its own browser fields in
/// place of the User-Agent; the answer is the last one's.
fn run_challenged_job_requests(
    address: SocketAddr,
    method: &str,
    follow: u8,
    config: ChallengeConfig,
    clients: &[&[(&str, &[u8])]],
) -> (
    teapot_engine::sessions::SessionSent,
    Vec<teapot_engine::challenge::SwitchNotice>,
    UpstreamBackend,
    Vec<Event>,
    teapot_store::jobs::JobCounters,
) {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = Arc::new(BackendChoice::default());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let audit = AuditStore::start();
    let switcher = ChallengeSwitcher::new(
        config,
        Arc::clone(&backends),
        gate.scope().clone(),
        Arc::new(EngineAudit::new(audit.handle())),
        Arc::new(|| None),
        clock.clone(),
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_challenge_switch(switcher);
    let (sent, notices, counters) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(8))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let id = job.id().0;
        let mut last = None;
        for fields in clients {
            let mut replay = replay_request_with_method(address, Scheme::Http, method);
            set_browser_fields(&mut replay, fields);
            replay.kind = WorkKind::Job;
            replay.job = Some(job.id());
            replay.follow = follow;
            let sent = sender
                .send(
                    &cx,
                    SessionRequest::new(replay, None)
                        .with_options(SendOptions::default().in_job(job.clone())),
                )
                .await
                .expect("challenged job request");
            if !sent.job_block_accounted() {
                job.record_block(HOST, sent.blocked());
            }
            last = Some(sent);
        }
        let sent = last.expect("a request");
        let counters = job.counters();
        drop(job);
        let _ = handle.finish(json!({}));
        let notices = jobs.challenge_notices(id);
        jobs.shutdown("challenge resend safety test complete");
        (sent, notices, counters)
    });
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    let backend = backends.for_host(&host);
    (sent, notices, backend, audit.events(), counters)
}

fn set_browser_fields(replay: &mut Replay, fields: &[(&str, &[u8])]) {
    let Message::Request { request, .. } = &mut replay.message else {
        panic!("a request to edit");
    };
    request.headers.remove_all(b"user-agent");
    for (name, value) in fields {
        request.headers.push(*name, *value);
    }
}

fn logged_out_sessions(clock: teapot_engine::clock::SharedClock) -> (Sessions, SessionRef) {
    let name = SessionName::new("alice").expect("session name");
    let mut session = Session::new(name.clone(), time::OffsetDateTime::UNIX_EPOCH);
    session.logged_out = Some(LoggedOutRule::new("status:401").expect("logged-out rule"));
    let sessions = Sessions::new(clock);
    sessions.load(vec![session]);
    (sessions, SessionRef::Named(name))
}

fn generation() -> TransportGeneration {
    TransportGeneration::parse("00000000000000000000000000000001").expect("generation")
}

fn clearance(expires_at: Option<time::OffsetDateTime>) -> CapturedClearance {
    CapturedClearance {
        cookies: BTreeMap::from([(
            "cf_clearance".to_owned(),
            Secret::new("dispatch-control-marker"),
        )]),
        user_agent: Secret::new(FIREFOX_UA),
        client_hints: BTreeMap::new(),
        earned_at: time::OffsetDateTime::UNIX_EPOCH,
        expires_at,
        alpn: teapot_engine::clearance::AlpnOffer::Http1,
    }
}

/// One real durable row whose writer has been shut down. Revocation must
/// report `Unavailable` and retain the in-memory record.
pub(super) fn clearance_with_stopped_writer(
    clock: teapot_engine::clock::SharedClock,
) -> (Clearances, teapot_core::session::ClearanceRecordId) {
    let mut store = AuditStore::start();
    let clearances = teapot_engine::clearance::start(&store.dir, store.handle(), clock);
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
        generation(),
        UpstreamBackend::Native,
    ))));
    let recorded = clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: 443,
            },
            clearance(None),
        )
        .expect("durable clearance");
    store
        .supervisor
        .take()
        .expect("writer running")
        .shutdown()
        .expect("stop clearance writer");
    (clearances, recorded.record_id())
}

fn assert_no_peer(listener: &TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking peer");
    thread::sleep(Duration::from_millis(25));
    assert_eq!(
        listener
            .accept()
            .expect_err("pre-dispatch refusal must not connect")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

pub(super) fn on_runtime<T>(scenario: impl AsyncFnOnce(asupersync::Cx) -> T) -> T {
    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .build()
        .expect("real runtime");
    runtime.block_on(async move {
        let cx = asupersync::Cx::current().expect("runtime context");
        scenario(cx).await
    })
}

#[test]
fn checked_loopback_request_uses_one_resolution_and_the_same_response_pipeline() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let peer_addr = listener.local_addr().expect("peer address");
    let (request_rx, peer) = serve_peer(listener);
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([peer_addr.ip()])]);
    let queries = resolver.clone();
    let backend = ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend");
    let net = VirtualNet::new();
    let listener = net.listen("127.0.0.1:18080".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![listener.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(backend);
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    let run_net = net;
    on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let mut client = run_net.client(listener.addr()).expect("virtual client");
        let (server, _) = listener.accept().await.expect("accept client");
        let mut relay_task = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        let request = format!(
            "GET http://{HOST}:{}/two-phase HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
            peer_addr.port(),
            peer_addr.port(),
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("write client request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read relayed response");
        relay_task.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
        assert!(response.ends_with(b"\r\n\r\nok"), "{response:?}");
    });
    let request = String::from_utf8(
        request_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("peer request"),
    )
    .expect("ASCII request");
    assert!(
        request.starts_with("GET /two-phase HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains(&format!("User-Agent: {FIREFOX_UA}\r\n")),
        "{request}"
    );
    assert_eq!(queries.queries_for(HOST).len(), 1);
    peer.join().expect("peer thread");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the real peer, backend switch, job accounting, audit, and retry assertions form one transport regression"
)]
fn first_native_challenge_switches_and_retries_one_job_request_on_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (requests_rx, peer) = serve_challenge_then_ok(listener);

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = Arc::new(BackendChoice::default());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let audit = AuditStore::start();
    let switcher = ChallengeSwitcher::new(
        auto_on(),
        Arc::clone(&backends),
        gate.scope().clone(),
        Arc::new(EngineAudit::new(audit.handle())),
        Arc::new(|| None),
        clock.clone(),
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_challenge_switch(switcher);
    let (sent, notices, result, counters) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(4))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let id = job.id().0;
        let mut replay = replay_request(address, Scheme::Http);
        replay.kind = WorkKind::Job;
        replay.job = Some(job.id());
        let admission = job
            .admit(
                &cx,
                "original backend challenge",
                &RequestTarget::new("http", HOST, address.port()),
            )
            .await
            .expect("original admitted");
        let sent = sender
            .send(
                &cx,
                SessionRequest::new(replay, None)
                    .with_options(SendOptions::default().in_job(job.clone())),
            )
            .await
            .expect("challenge retry result");
        admission.sent();
        if !sent.job_block_accounted() {
            job.record_block(HOST, sent.blocked());
        }
        let counters = job.counters();
        drop(job);
        let outcome = handle.finish(json!({}));
        let notices = jobs.challenge_notices(id);
        jobs.shutdown("challenge retry test complete");
        (sent, notices, outcome.result, counters)
    });
    let hop = sent.replayed.hops.first().expect("retry hop");
    assert_eq!(hop.status, Some(200), "retry answer: {hop:?}");
    assert_eq!(counters.sent, 2, "original and backend retry count once");
    assert_eq!(
        counters.blocked, 1,
        "the original native challenge is counted before the answered retry"
    );
    assert!(
        hop.tags.iter().any(|tag| tag == "retry:challenge-backend"),
        "retry flow tag: {hop:?}"
    );
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    assert_eq!(
        backends.for_host(&host),
        UpstreamBackend::Impersonate,
        "runtime choice"
    );
    let rows = audit.events();
    assert_eq!(rows.len(), 1, "one switch audit row");
    assert_eq!(rows[0].command, "challenge.auto-impersonate");
    // bn-2zg9: the undo is the live clear of exactly this host.
    let clear = format!("teapot upstream override clear {HOST}");
    assert!(
        rows[0].args.contains(&clear),
        "durable row carries undo: {:?}",
        rows[0]
    );
    assert_eq!(notices.len(), 1, "crawl command notice source");
    let advice = teapot_engine::challenge::switch_advice(&notices[0]);
    assert_eq!(advice.kind, "challenge-backend");
    assert_eq!(advice.command.as_deref(), Some(clear.as_str()));
    assert!(
        advice.message.contains(AUTO_IMPERSONATE_OFF),
        "{}",
        advice.message
    );
    assert!(
        result
            .get("challenge_notices")
            .is_some_and(|value| value.as_array().is_some_and(|rows| rows.len() == 1)),
        "stored job result carries the notice: {result}"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("two peer requests");
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.starts_with(b"GET ")));
    peer.join().expect("peer");
}

#[test]
fn default_config_challenge_keeps_the_host_native_and_advises_the_switch_command() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) = serve_responses_and_count(listener, vec![challenge]);

    let (sent, notices, backend, audits, _) =
        run_challenged_job_request_with(address, "GET", 0, ChallengeConfig::default());
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted requests");
    peer.join().expect("peer");

    assert_eq!(requests.len(), 1, "no switch, so no impersonate retry");
    assert_eq!(
        sent.replayed.hops.first().and_then(|hop| hop.status),
        Some(403)
    );
    assert_eq!(backend, UpstreamBackend::Native);
    assert!(
        audits.is_empty(),
        "no backend change is audited: {audits:?}"
    );
    assert_eq!(notices.len(), 1);
    assert_eq!(
        notices[0].outcome,
        teapot_engine::challenge::SwitchOutcome::Disabled
    );
    let advice = teapot_engine::challenge::switch_advice(&notices[0]);
    assert_eq!(advice.kind, "challenge-backend");
    let command = format!("teapot upstream backend set {HOST} impersonate");
    assert_eq!(advice.command.as_deref(), Some(command.as_str()));
    assert!(advice.message.contains(&command), "{}", advice.message);
    for limit in [
        "GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS",
        "request bodies up to the proxy buffer limit",
        "up to `[jobs] concurrency` requests at once to one host",
    ] {
        assert!(
            advice.message.contains(limit),
            "{limit}: {}",
            advice.message
        );
    }
}

/// A browser version newer than every profile there will be for a while.
const UNKNOWN_CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/999.0.0.0 Safari/537.36";

/// bn-z11rw: with auto-impersonate on, a challenge to a browser that has no
/// profile leaves its host on native: a switch would refuse every request.
#[test]
fn a_challenge_to_a_browser_without_a_profile_keeps_the_host_native() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) = serve_responses_and_count(listener, vec![challenge]);

    let (_, notices, backend, audits, _) =
        run_challenged_job_request_as(address, "GET", 0, auto_on(), UNKNOWN_CHROME);
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted requests");
    peer.join().expect("peer");

    assert_eq!(requests.len(), 1, "no switch, so no impersonate retry");
    assert_eq!(backend, UpstreamBackend::Native);
    assert!(audits.is_empty(), "{audits:?}");
    assert_eq!(notices.len(), 1);
    assert_eq!(
        notices[0].outcome,
        teapot_engine::challenge::SwitchOutcome::NoProfile
    );
    let message = notices[0].message();
    assert!(message.contains("Chrome 999"), "{message}");
}

/// The headers of a client whose User-Agent and hint contradict each other.
const CONFLICTING: &[(&str, &[u8])] = &[
    ("user-agent", b"Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36"),
    ("sec-ch-ua", br#""Chromium";v="160""#),
];

/// th-35wfhd: the backend refuses every request of such a client, so its
/// challenge leaves the host native; the next client the backend can send
/// for still switches it.
#[test]
fn a_challenge_to_contradicting_headers_keeps_the_host_native_and_open() {
    use teapot_engine::challenge::SwitchOutcome;
    let good: &[(&str, &[u8])] = &[("user-agent", FIREFOX_UA.as_bytes())];
    for (clients, expected, backend) in [
        (
            vec![CONFLICTING, CONFLICTING],
            SwitchOutcome::UnusableHeaders,
            UpstreamBackend::Native,
        ),
        (
            vec![CONFLICTING, good],
            SwitchOutcome::Switched,
            UpstreamBackend::Impersonate,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
        let address = listener.local_addr().expect("peer address");
        let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (requests_rx, peer) =
            serve_responses_and_count(listener, vec![challenge; clients.len()]);
        let (_, notices, ended_on, audits, _) =
            run_challenged_job_requests(address, "GET", 0, auto_on(), &clients);
        let requests = requests_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("counted requests");
        peer.join().expect("peer");

        let outcomes: Vec<_> = notices.iter().map(|notice| notice.outcome).collect();
        assert_eq!(outcomes, [expected], "the job shows where the host ended");
        assert_eq!(ended_on, backend);
        let switches = usize::from(backend == UpstreamBackend::Impersonate);
        assert_eq!(audits.len(), switches, "{audits:?}");
        assert_eq!(requests.len(), clients.len() + switches, "one retry each");
        let message = notices[0].message();
        assert_eq!(notices[0].undo.is_some(), switches == 1, "{message}");
        if switches == 1 {
            continue;
        }
        assert!(message.contains("do not fit together"), "{message}");
        assert!(
            !message.contains("149") && !message.contains("160"),
            "{message}"
        );
    }
}

/// A peer that answers `first` once and then 200, until the test ends.
fn answering_peer(first: Option<&'static [u8]>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    thread::spawn(move || {
        let mut first = first;
        for stream in listener.incoming() {
            let mut stream = bounded_within(stream.expect("connection"), Duration::from_secs(10));
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n > 0) {
                head.push(byte[0]);
            }
            let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(first.take().unwrap_or(ok));
        }
    });
    address
}

/// Whether a host already on the impersonate backend gets a request with
/// `fields`: the backend's own answer, asked by sending.
fn impersonate_sends(fields: &[(&str, &[u8])]) -> bool {
    let address = answering_peer(None);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let sender = SessionSend::new(replay, Sessions::new(clock));
    let mut request = replay_request(address, Scheme::Http);
    set_browser_fields(&mut request, fields);
    let sent =
        on_runtime(
            move |cx| async move { sender.send(&cx, SessionRequest::new(request, None)).await },
        );
    match sent {
        Ok(sent) => {
            let status = sent.replayed.hops.first().and_then(|hop| hop.status);
            assert_eq!(status, Some(200), "{fields:?}");
            true
        }
        Err(error) => {
            assert!(error.to_string().contains("nothing was sent"), "{error}");
            false
        }
    }
}

/// th-35wfhd: a challenge switches a host exactly when the backend then
/// sends that client's requests.
#[test]
fn a_challenge_switches_exactly_for_the_headers_the_backend_sends() {
    const CHROME: &[u8] = b"Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36";
    const SAFARI: &[u8] = b"Mozilla/5.0 (Macintosh) Version/26.0 Safari/605.1.15";
    const FIREFOX: &[u8] = FIREFOX_UA.as_bytes();
    const HINT: &[u8] = br#""Chromium";v="149", "Not A(Brand";v="99""#;
    const UA: &str = "user-agent";
    const CH: &str = "sec-ch-ua";
    type Fields<'a> = &'a [(&'a str, &'a [u8])];
    let cases: &[(Fields<'_>, bool)] = &[
        (&[(UA, CHROME)], true),
        (&[(UA, CHROME), (CH, HINT)], true),
        (&[(UA, FIREFOX)], true),
        (&[(UA, SAFARI)], true),
        (&[(UA, b"app/1")], true),
        (&[], true),
        (&[(UA, b"app/1"), (CH, HINT)], true),
        (&[(CH, HINT)], true),
        (CONFLICTING, false),
        (&[(UA, FIREFOX), (CH, HINT)], false),
        (&[(UA, SAFARI), (CH, HINT)], false),
        (
            &[(UA, b"Mozilla/5.0 Chrome/65536.0.0.0 Safari/537.36")],
            false,
        ),
        (&[(UA, b"Mozilla/5.0 Chrome/65536.0")], false),
        (
            &[(UA, b"Mozilla/5.0 (iPhone) CriOS/65536.0 Safari/604.1")],
            false,
        ),
        (
            &[(UA, b"Mozilla/5.0 Gecko/20100101 Firefox/65536.0")],
            false,
        ),
        (
            &[(UA, b"Mozilla/5.0 Version/65536.0 Safari/605.1.15")],
            false,
        ),
        (
            &[(UA, b"Mozilla/5.0 (iPhone) Version/65536.0 Safari/604.1")],
            false,
        ),
        (&[(UA, b"Mozilla/5.0 Safari/605.1.15")], false),
        (
            &[(UA, b"Mozilla/5.0 Chrome/999.0.0.0 Safari/537.36")],
            false,
        ),
        (&[(CH, br#""Chromium";v="999""#)], false),
        (&[(CH, br#""Chromium";v="65536""#)], false),
        (&[(CH, b"not a hint")], false),
        (&[(CH, br#""Not A(Brand";v="99""#)], false),
        (&[(UA, CHROME), (CH, b"not a hint")], false),
        (&[(UA, CHROME), (CH, HINT), (CH, HINT)], false),
        (&[(UA, CHROME), (UA, CHROME)], false),
        (&[(UA, b"Mozilla/5.0 \xff Chrome/149.0.0.0")], false),
        (&[(UA, CHROME), (CH, b"\"Chromium\xff\";v=\"149\"")], false),
        (&[(UA, CHROME), ("x-raw", b"\xff\xfe")], false),
    ];
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for (fields, expected) in cases {
        let shown: Vec<_> = fields
            .iter()
            .map(|(name, value)| format!("{name}: {}", value.escape_ascii()))
            .collect();
        let address = answering_peer(Some(challenge));
        let (_, _, backend, _, _) =
            run_challenged_job_requests(address, "GET", 0, auto_on(), &[fields]);
        let switched = backend == UpstreamBackend::Impersonate;
        assert_eq!(switched, impersonate_sends(fields), "{shown:?}");
        assert_eq!(switched, *expected, "{shown:?}");
    }
}

/// bn-z11rw: a request of a browser without a profile, and one that gets such
/// a browser's name from a stored clearance, are refused before a dial, with
/// the version named.
#[test]
fn a_browser_without_a_profile_is_refused_by_name_and_so_is_its_clearance() {
    for from_clearance in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
        let address = listener.local_addr().expect("peer address");
        let clock = LabClock::default().shared();
        let gate = unbound(clock.clone());
        let backends = backend_choice();
        let clearances = Clearances::memory(clock.clone());
        clearances.bind_configured_egress(ConfiguredEgress::new(
            generation(),
            None,
            Arc::clone(&backends),
        ));
        let mut request = replay_request(address, Scheme::Https);
        if from_clearance {
            clearances
                .record(
                    &Destination {
                        scheme: Scheme::Https,
                        host: HOST.to_owned(),
                        port: address.port(),
                    },
                    CapturedClearance {
                        user_agent: Secret::new(UNKNOWN_CHROME),
                        ..clearance(None)
                    },
                )
                .expect("record clearance");
        } else if let Message::Request { request, .. } = &mut request.message {
            request.headers.set(b"user-agent", UNKNOWN_CHROME);
        }
        let replay = replay_client(
            clock.clone(),
            &gate,
            backends,
            ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
            address,
        );
        let sender = SessionSend::new(replay, Sessions::new(clock)).with_clearances(clearances);
        let error = on_runtime(move |cx| async move {
            sender.send(&cx, SessionRequest::new(request, None)).await
        })
        .expect_err("refused");
        let told = error.to_string();
        for part in [
            "name Chrome 999, which has no impersonation profile",
            "the newest is Chrome ",
            "nothing was sent",
        ] {
            assert!(told.contains(part), "{from_clearance} {part}: {told}");
        }
        assert_no_peer(&listener);
    }
}

#[test]
fn direct_head_challenge_switches_and_retries_exactly_once() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) = serve_responses_and_count(listener, vec![challenge]);

    let (sent, notices, backend, audits, _) = run_challenged_job_request(address, "HEAD", 0);
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted HEAD requests");
    peer.join().expect("peer");

    assert_eq!(
        requests.len(),
        2,
        "HEAD gets exactly one retry: sent={sent:?}, notices={notices:?}, audits={audits:?}"
    );
    assert!(requests.iter().all(|request| request.starts_with(b"HEAD ")));
    assert_eq!(
        sent.replayed.hops.first().and_then(|hop| hop.status),
        Some(200)
    );
    assert_eq!(backend, UpstreamBackend::Impersonate);
    assert_eq!(notices.len(), 1);
    assert!(notices[0].switched());
    assert_eq!(audits.len(), 1);
}

#[test]
fn backend_switched_challenge_is_counted_before_any_clearance_followup() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) =
        serve_responses_and_count(listener, vec![challenge.clone(), challenge]);

    let (sent, notices, backend, audits, counters) = run_challenged_job_request(address, "GET", 0);
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted requests");
    peer.join().expect("peer");

    assert_eq!(
        requests.len(),
        2,
        "only the backend retry follows the original"
    );
    assert!(sent.blocked().is_some(), "backend retry remains challenged");
    assert!(
        sent.job_block_accounted(),
        "the backend-switched challenge was already counted before solve consideration"
    );
    assert_eq!(counters.blocked, 2, "both challenges count exactly once");
    assert_eq!(backend, UpstreamBackend::Impersonate);
    assert_eq!(notices.len(), 1);
    assert_eq!(audits.len(), 1);
}

#[test]
fn state_changing_challenges_switch_and_advise_without_resending_bytes() {
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
        let address = listener.local_addr().expect("peer address");
        let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (requests_rx, peer) = serve_responses_and_count(listener, vec![challenge]);

        let (sent, notices, backend, audits, _) = run_challenged_job_request(address, method, 0);
        let requests = requests_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_else(|_| panic!("counted {method} requests"));
        peer.join().expect("peer");

        assert_eq!(requests.len(), 1, "{method} must not be resent");
        assert!(requests[0].starts_with(format!("{method} ").as_bytes()));
        assert_eq!(
            sent.replayed.hops.first().and_then(|hop| hop.status),
            Some(403),
            "{method} keeps the challenged response"
        );
        assert_eq!(backend, UpstreamBackend::Impersonate, "{method} switch");
        assert_eq!(notices.len(), 1, "{method} notice");
        assert!(notices[0].switched(), "{method} switched notice");
        assert_eq!(audits.len(), 1, "{method} audit");
    }
}

#[test]
fn later_redirect_challenge_switches_and_advise_without_replaying_the_chain() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{HOST}:{}/challenged\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        address.port()
    )
    .into_bytes();
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) = serve_responses_and_count(listener, vec![redirect, challenge]);

    let (sent, notices, backend, audits, _) = run_challenged_job_request(address, "GET", 1);
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("counted redirect requests");
    peer.join().expect("peer");

    assert_eq!(requests.len(), 2, "redirect chain must not be replayed");
    assert!(requests[0].starts_with(b"GET /controlled "));
    assert!(requests[1].starts_with(b"GET /challenged "));
    assert_eq!(sent.replayed.hops.len(), 2);
    assert_eq!(
        sent.replayed.hops.last().and_then(|hop| hop.status),
        Some(403)
    );
    assert_eq!(backend, UpstreamBackend::Impersonate);
    assert_eq!(notices.len(), 1);
    assert!(notices[0].switched());
    assert_eq!(audits.len(), 1);
}

#[test]
fn a_non_job_origin_challenge_neither_audits_nor_switches() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let peer = thread::spawn(move || {
        let (stream, peer_address) = listener.accept().expect("one checked connection");
        assert!(peer_address.ip().is_loopback());
        let mut stream = bounded_within(stream, Duration::from_secs(3));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read request");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .expect("write challenge");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = Arc::new(BackendChoice::default());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let audit = AuditStore::start();
    let switcher = ChallengeSwitcher::new(
        auto_on(),
        Arc::clone(&backends),
        gate.scope().clone(),
        Arc::new(EngineAudit::new(audit.handle())),
        Arc::new(|| None),
        clock.clone(),
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_challenge_switch(switcher);
    let sent = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("internal", json!({})).max_requests(2))
            .await
            .expect("job starts");
        let request = SessionRequest::new(replay_request(address, Scheme::Http), None)
            .with_options(SendOptions::default().in_job(handle.job_ref()));
        let sent = sender
            .send(&cx, request)
            .await
            .expect("internal originated challenge");
        let _ = handle.finish(json!({}));
        jobs.shutdown("non-job challenge test complete");
        sent
    });
    let hop = sent.replayed.hops.first().expect("challenge hop");
    assert_eq!(hop.status, Some(403));
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    assert_eq!(backends.for_host(&host), UpstreamBackend::Native);
    assert!(audit.events().is_empty(), "non-job audit row");
    peer.join().expect("peer");
}

#[test]
fn upgrade_is_refused_before_the_impersonate_peer_is_touched() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let peer_addr = listener.local_addr().expect("peer address");
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([peer_addr.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18090".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"));
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    let run_net = net;
    on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let mut client = run_net.client(inbound.addr()).expect("virtual client");
        let (server, _) = inbound.accept().await.expect("accept client");
        let mut relay_task = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        let request = format!(
            "GET http://{HOST}:{}/upgrade-refused HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            peer_addr.port(),
            peer_addr.port(),
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("write Upgrade request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read refusal");
        relay_task.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        assert!(response.starts_with(b"HTTP/1.1 403"), "{response:?}");
    });
    assert_no_peer(&listener);
}

#[test]
fn duplicate_content_length_is_refused_without_peer_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    listener.set_nonblocking(true).expect("nonblocking peer");
    let peer_addr = listener.local_addr().expect("peer address");
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([peer_addr.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18081".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"));
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    let run_net = net;
    on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let mut client = run_net.client(inbound.addr()).expect("virtual client");
        let (server, _) = inbound.accept().await.expect("accept client");
        let mut relay_task = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        let request = format!(
            "GET http://{HOST}:{}/ HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            peer_addr.port(),
            peer_addr.port(),
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read refusal");
        relay_task.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        assert!(response.starts_with(b"HTTP/1.1 403"), "{response:?}");
    });
    thread::sleep(Duration::from_millis(25));
    assert_eq!(
        listener
            .accept()
            .expect_err("backend must not touch peer")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn pass_revocation_after_backend_open_refuses_before_peer_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let dir = tempfile::tempdir().expect("pass directory");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text(address, false)).expect("initial pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass permissions");
    let clock = LabClock::default().shared();
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass_path.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let backends = backend_choice();
    let (backend, pause) =
        ImpersonateBackend::spawn_paused_for_test("chrome-149").expect("paused backend");
    let replay = replay_client(clock, &gate, backends, backend, address);
    let changed_gate = Arc::clone(&gate);
    let coordinator = thread::spawn(move || {
        pause.wait_until_arrived();
        std::fs::write(&pass_path, pass_text(address, true)).expect("revoke pass");
        assert!(
            !matches!(
                changed_gate.recheck(),
                teapot_engine::gate::watch::Recheck::Unchanged
            ),
            "revocation must change the live gate"
        );
        pause.release();
    });
    let request = replay_request(address, Scheme::Http);
    let error = on_runtime(move |cx| async move {
        replay
            .send(&cx, &request)
            .await
            .expect_err("live pass revocation refuses dormant request")
    });
    coordinator.join().expect("revocation coordinator");
    assert!(matches!(error, teapot_engine::replay::SendError::Gate(_)));
    assert_no_peer(&listener);
}

#[test]
fn pass_revocation_after_worker_handoff_cancels_before_peer_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let dir = tempfile::tempdir().expect("pass directory");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text(address, false)).expect("initial pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass permissions");
    let clock = LabClock::default().shared();
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass_path.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let (backend, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("wire-paused backend");
    let backend_hold = Arc::clone(&backend);
    let replay = replay_client(clock, &gate, backend_choice(), backend, address);
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sender = thread::spawn(move || {
        let replayed = on_runtime(move |cx| async move {
            replay
                .send(&cx, &request)
                .await
                .expect("live pass revocation returns a stopped hop")
        });
        result_tx.send(replayed).expect("send result");
    });
    pause.wait_until_arrived();
    std::fs::write(&pass_path, pass_text(address, true)).expect("revoke pass");
    assert!(
        !matches!(
            gate.recheck(),
            teapot_engine::gate::watch::Recheck::Unchanged
        ),
        "revocation must change the live gate"
    );
    let replayed = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("gate cut wins while worker remains paused");
    let hop = replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert_eq!(hop.sent_bytes, 0);
    assert!(
        !hop.sent_bytes_known,
        "dispatch won before revocation: {hop:?}"
    );
    assert!(
        hop.tags
            .iter()
            .any(|tag| tag == "request-sent-wire-unknown"),
        "dispatch-winner revocation must not become a zero-byte refusal: {hop:?}"
    );
    assert_no_peer(&listener);
    pause.release();
    sender.join().expect("sender");
    drop(backend_hold);
}

#[test]
fn authoritative_pass_revocation_before_worker_start_is_dormant_and_zero_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let dir = tempfile::tempdir().expect("pass directory");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text(address, false)).expect("initial pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass permissions");
    let clock = LabClock::default().shared();
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass_path.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let (backend, pause) = ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
        .expect("start-decision-paused backend");
    let backend_hold = Arc::clone(&backend);
    let (replay, _stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        DORMANT_TIME,
    );
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sender = thread::spawn(move || {
        let result = on_runtime(move |cx| async move { replay.send(&cx, &request).await });
        result_tx.send(result).expect("send result");
    });

    pause.wait_until_arrived();
    std::fs::write(&pass_path, pass_text(address, true)).expect("revoke pass");
    assert!(
        !matches!(
            gate.recheck(),
            teapot_engine::gate::watch::Recheck::Unchanged
        ),
        "revocation publishes authoritative lease state"
    );
    pause.release();
    let replayed = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lease cancellation wakes the dormant worker")
        .expect("pre-start revocation has a known-zero stopped hop");
    let hop = replayed.hops.first().expect("one stopped hop");
    let Outcome::Stopped { interruption } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert_eq!(interruption.reason, StopReason::PassRevoked);
    assert_eq!(interruption.sent_before_stop, 0);
    assert!(interruption.sent_before_stop_known);
    assert_eq!(hop.sent_bytes, 0);
    assert!(hop.sent_bytes_known);
    assert!(
        !hop.tags
            .iter()
            .any(|tag| tag == "request-sent-wire-unknown"),
        "a revocation that wins the start decision is exactly unsent: {hop:?}"
    );
    assert_no_peer(&listener);
    sender.join().expect("sender");
    drop(backend_hold);
}

fn clearance_sender(
    address: SocketAddr,
) -> (
    SessionSend<ScriptedResolver, VirtualNet>,
    Clearances,
    Arc<BackendChoice>,
    teapot_engine::upstream::impersonate::DispatchPause,
) {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = backend_choice();
    let (backend, pause) =
        ImpersonateBackend::spawn_paused_for_test("chrome-149").expect("paused backend");
    let replay = replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        backend,
        address,
    );
    let clearances = Clearances::memory(clock.clone());
    clearances.bind_configured_egress(ConfiguredEgress::new(
        generation(),
        None,
        Arc::clone(&backends),
    ));
    clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: address.port(),
            },
            clearance(None),
        )
        .expect("record clearance");
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_clearances(clearances.clone());
    (sender, clearances, backends, pause)
}

fn wire_paused_clearance_sender(
    address: SocketAddr,
) -> (
    SessionSend<ScriptedResolver, VirtualNet>,
    Clearances,
    Arc<BackendChoice>,
    teapot_impersonate::WireDispatchPause,
    Arc<ImpersonateBackend>,
) {
    let (sender, clearances, backends, pause, backend, _) =
        wire_paused_clearance_sender_with_expiry(address, None);
    (sender, clearances, backends, pause, backend)
}

fn wire_paused_clearance_sender_with_expiry(
    address: SocketAddr,
    expires_at: Option<time::OffsetDateTime>,
) -> (
    SessionSend<ScriptedResolver, VirtualNet>,
    Clearances,
    Arc<BackendChoice>,
    teapot_impersonate::WireDispatchPause,
    Arc<ImpersonateBackend>,
    ManualClock,
) {
    let clock = ManualClock::new(DEFAULT_BASE);
    let shared_clock = clock.shared();
    let gate = unbound(shared_clock.clone());
    let backends = backend_choice();
    let (backend, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("wire-paused backend");
    let backend_hold = Arc::clone(&backend);
    let replay = replay_client(
        shared_clock.clone(),
        &gate,
        Arc::clone(&backends),
        backend,
        address,
    );
    let clearances = Clearances::memory(shared_clock.clone());
    clearances.bind_configured_egress(ConfiguredEgress::new(
        generation(),
        None,
        Arc::clone(&backends),
    ));
    clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: address.port(),
            },
            clearance(expires_at),
        )
        .expect("record clearance");
    let sender =
        SessionSend::new(replay, Sessions::new(shared_clock)).with_clearances(clearances.clone());
    (sender, clearances, backends, pause, backend_hold, clock)
}

#[test]
fn clearance_revocation_after_backend_open_refuses_before_peer_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (sender, clearances, _, pause) = clearance_sender(address);
    let mutate = clearances;
    let coordinator = thread::spawn(move || {
        pause.wait_until_arrived();
        assert!(mutate.revoke(HOST).expect("revoke clearance"));
        pause.release();
    });
    let error = on_runtime(move |cx| async move {
        sender
            .send(
                &cx,
                SessionRequest::new(replay_request(address, Scheme::Https), None),
            )
            .await
            .expect_err("revoked clearance refuses dormant request")
    });
    coordinator.join().expect("clearance coordinator");
    assert_eq!(
        CommandError::from(&error).reason(),
        "clearance-no-longer-active"
    );
    assert_no_peer(&listener);
}

#[test]
fn backend_mutation_after_backend_open_refuses_before_peer_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (sender, _, backends, pause) = clearance_sender(address);
    let coordinator = thread::spawn(move || {
        pause.wait_until_arrived();
        backends.set_override(
            canonicalize_server_name(HOST.as_bytes()).expect("canonical host"),
            Some(UpstreamBackend::Native),
        );
        pause.release();
    });
    let error = on_runtime(move |cx| async move {
        sender
            .send(
                &cx,
                SessionRequest::new(replay_request(address, Scheme::Https), None),
            )
            .await
            .expect_err("backend mutation refuses dormant request")
    });
    coordinator.join().expect("backend coordinator");
    assert_eq!(
        CommandError::from(&error).reason(),
        "clearance-egress-mismatch"
    );
    assert_no_peer(&listener);
}

/// bn-26unk: a request held in its connect while a change waits for it ends
/// by the connect's limit (known unsent) or by the change (unknown), which
/// fall at the same moment: both count the connect timeout.
fn assert_cut_in_its_connect(
    sent: Result<teapot_engine::sessions::SessionSent, teapot_engine::sessions::SessionSendError>,
) {
    match sent {
        Ok(sent) => {
            let hop = sent.replayed.hops.first().expect("one replay hop");
            assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
            assert_eq!(hop.sent_bytes, 0, "no byte was counted");
        }
        Err(error) => {
            let error = error.to_string();
            assert!(error.contains("upstream-connect-timeout-secs"), "{error}");
        }
    }
}

/// bn-26unk: the lease of a request with a clearance lasts until its
/// response head, which has the response timeout (30 s here). A change that
/// waits for the lease does not wait that long: after the connect timeout
/// (2 s) it ends the request, whose outcome says why.
#[test]
fn a_change_cuts_a_request_with_no_head_after_the_connect_timeout() {
    let origin = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = origin.local_addr().expect("peer address");
    let key = KeyPair::generate().expect("origin TLS key");
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .expect("origin certificate parameters")
        .self_signed(&key)
        .expect("origin certificate");
    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("origin TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("origin TLS server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (seen_tx, seen) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = origin.accept().expect("one checked connection");
        let stream = bounded_within(stream, Duration::from_secs(25));
        let connection = ServerConnection::new(Arc::new(server)).expect("server connection");
        let mut tls = StreamOwned::new(connection, stream);
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = tls.read(&mut piece).expect("read request head");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        seen_tx.send(()).expect("publish the request");
        // No answer: until the request is cut.
        let _ = tls.read(&mut piece);
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = backend_choice();
    let clearances = Clearances::memory(clock.clone());
    clearances.bind_configured_egress(ConfiguredEgress::new(
        generation(),
        None,
        Arc::clone(&backends),
    ));
    clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: address.port(),
            },
            clearance(None),
        )
        .expect("record clearance");
    let (replay, _stop) = replay_client_with_stop_and_time(
        clock.clone(),
        &gate,
        backends,
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
        DORMANT_TIME,
    );
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_clearances(clearances.clone());
    let request = SessionRequest::new(replay_request(address, Scheme::Https), None);
    let sending =
        thread::spawn(move || on_runtime(move |cx| async move { sender.send(&cx, request).await }));
    seen.recv_timeout(Duration::from_secs(20))
        .expect("the request reached the host");

    let (changed_tx, changed) = mpsc::sync_channel(1);
    let change = thread::spawn(move || {
        let revoked = clearances.revoke(HOST).expect("revoke clearance");
        changed_tx.send(revoked).expect("report the change");
    });
    assert!(
        changed.recv_timeout(Duration::from_millis(500)).is_err(),
        "the change gives the request its connect timeout"
    );
    assert!(
        changed
            .recv_timeout(Duration::from_secs(15))
            .expect("the change does not wait for the response timeout")
    );
    let sent = sending.join().expect("sender").expect("a recorded outcome");
    let hop = sent.replayed.hops.first().expect("one replay hop");
    let Outcome::Unknown { reason } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert!(reason.contains("a clearance or backend change"), "{reason}");
    change.join().expect("change");
    peer.join().expect("peer");
}

#[test]
fn clearance_mutation_after_worker_handoff_waits_behind_live_lease() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (sender, clearances, _, pause, backend_hold) = wire_paused_clearance_sender(address);
    let request = SessionRequest::new(replay_request(address, Scheme::Https), None);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let sent = on_runtime(move |cx| async move { sender.send(&cx, request).await });
        result_tx.send(sent).expect("send result");
    });
    pause.wait_until_arrived();
    let (mutation_tx, mutation_rx) = mpsc::sync_channel(1);
    let mutation = thread::spawn(move || {
        let revoked = clearances.revoke(HOST).expect("revoke clearance");
        mutation_tx.send(revoked).expect("mutation result");
    });
    assert!(
        mutation_rx.recv_timeout(Duration::from_millis(25)).is_err(),
        "clearance mutation must wait behind the live emission lease"
    );
    let sent = result_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the still-paused connect ends");
    assert_cut_in_its_connect(sent);
    assert!(
        mutation_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("mutation completes")
    );
    assert_no_peer(&listener);
    pause.release();
    sending.join().expect("sender");
    mutation.join().expect("mutation");
    drop(backend_hold);
}

#[test]
fn backend_mutation_after_worker_handoff_waits_behind_live_lease() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (sender, _, backends, pause, backend_hold) = wire_paused_clearance_sender(address);
    let request = SessionRequest::new(replay_request(address, Scheme::Https), None);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let sent = on_runtime(move |cx| async move { sender.send(&cx, request).await });
        result_tx.send(sent).expect("send result");
    });
    pause.wait_until_arrived();
    let (mutation_tx, mutation_rx) = mpsc::sync_channel(1);
    let mutation = thread::spawn(move || {
        backends.set_override(
            canonicalize_server_name(HOST.as_bytes()).expect("canonical host"),
            Some(UpstreamBackend::Native),
        );
        mutation_tx.send(()).expect("mutation result");
    });
    assert!(
        mutation_rx.recv_timeout(Duration::from_millis(25)).is_err(),
        "backend mutation must wait behind the live emission lease"
    );
    let sent = result_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the still-paused connect ends");
    assert_cut_in_its_connect(sent);
    mutation_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("mutation completes");
    assert_no_peer(&listener);
    pause.release();
    sending.join().expect("sender");
    mutation.join().expect("mutation");
    drop(backend_hold);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the TLS peer, bound listener, live mutation and stalled body form one lease-lifetime witness"
)]
fn response_head_releases_clearance_and_backend_mutation_lease_before_slow_body() {
    let origin = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = origin.local_addr().expect("peer address");
    let key = KeyPair::generate().expect("origin TLS key");
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .expect("origin TLS certificate parameters")
        .self_signed(&key)
        .expect("origin TLS certificate");
    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("origin TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("origin TLS server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server = Arc::new(server);
    let (head_tx, head_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    let peer = thread::spawn(move || {
        let (stream, remote) = origin.accept().expect("one checked connection");
        assert!(remote.ip().is_loopback());
        let stream = bounded_within(stream, Duration::from_secs(3));
        let connection = ServerConnection::new(server).expect("server connection");
        let mut tls = StreamOwned::new(connection, stream);
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = tls.read(&mut piece).expect("read request head");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
            .expect("write response head");
        tls.flush().expect("flush response head");
        head_tx.send(request).expect("publish response head");
        release_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("release slow response body");
        tls.write_all(b"ok").expect("write response body");
        tls.flush().expect("flush response body");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    gate.scope().replace(exact_scope());
    let backends = backend_choice();
    let clearances = Clearances::memory(clock.clone());
    clearances.bind_configured_egress(ConfiguredEgress::new(
        generation(),
        None,
        Arc::clone(&backends),
    ));
    clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: address.port(),
            },
            clearance(None),
        )
        .expect("record clearance");
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18091".parse().expect("virtual listener"));
    let sessions = Sessions::new(clock.clone());
    sessions.bind_listener(inbound.addr(), SessionRef::Anon, ListenerUse::Apply);
    let session_stage = SessionStage::new(sessions).with_clearances(clearances.clone());
    let settings = ConnSettings::new(Duration::from_secs(2), Duration::from_secs(2));
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = Arc::clone(&backends);
    relay.impersonate = Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"));
    relay.tls = Some(
        UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("system trust roots"),
    );
    relay.insecure = InsecurePolicy::everywhere();
    let mut ctx = ConnContext::new(clock, Arc::clone(&resolver), Arc::clone(&net), settings)
        .with_relay(relay);
    ctx.streaming.stages = Stages::new(vec![(
        StageSlot::Session,
        Arc::new(session_stage) as Arc<dyn Stage>,
    )]);

    let run_net = Arc::clone(&net);
    let request = format!(
        "GET https://{HOST}:{}/slow HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
        address.port(),
        address.port(),
    );
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let response = on_runtime(move |cx| async move {
            let peers = run_net.start(&cx).expect("virtual network");
            let mut client = run_net.client(inbound.addr()).expect("virtual client");
            let (server, _) = inbound.accept().await.expect("accept proxy client");
            let mut relay_task = cx
                .spawn(move |cx| async move {
                    Box::pin(serve_http1(
                        &cx,
                        &ctx,
                        server,
                        ConnInfo {
                            facts: ConnectionFacts {
                                listener_addr: Some(inbound.addr()),
                                ..ConnectionFacts::default()
                            },
                            role: ListenerRole::Main,
                            first: Vec::new(),
                            inside_tunnel: false,
                        },
                    ))
                    .await
                })
                .expect("relay task");
            client
                .write_all(request.as_bytes())
                .await
                .expect("write credential-bearing request");
            let mut response = Vec::new();
            client
                .read_to_end(&mut response)
                .await
                .expect("read complete response");
            relay_task.join(&cx).await.expect("relay ends");
            peers.stop(&cx).await;
            response
        });
        result_tx.send(response).expect("send result");
    });

    let request = head_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("peer published response head");
    assert!(
        request
            .windows(b"cf_clearance=dispatch-control-marker".len())
            .any(|window| window == b"cf_clearance=dispatch-control-marker"),
        "the request exercised the clearance emission lease"
    );

    let (mutation_tx, mutation_rx) = mpsc::sync_channel(1);
    let mutation = thread::spawn(move || {
        let revoked = clearances.revoke(HOST).expect("revoke clearance");
        backends.set_override(
            canonicalize_server_name(HOST.as_bytes()).expect("canonical host"),
            Some(UpstreamBackend::Native),
        );
        mutation_tx.send(revoked).expect("mutation result");
    });
    assert!(
        mutation_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("response-head evidence releases both mutation barriers"),
        "the exact clearance record was revoked"
    );
    assert!(
        result_rx.recv_timeout(Duration::from_millis(25)).is_err(),
        "the peer-controlled response body remains stalled"
    );

    release_tx.send(()).expect("release response body");
    let response = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("response completes after body release");
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    assert!(response.ends_with(b"\r\n\r\nok"), "{response:?}");
    sending.join().expect("sender");
    mutation.join().expect("mutation");
    peer.join().expect("peer");
}

#[test]
fn finite_clearance_expiry_after_worker_handoff_is_zero_byte_unsent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let expires_at = DEFAULT_BASE + Duration::from_millis(250);
    let (sender, _, _, pause, backend_hold, _) =
        wire_paused_clearance_sender_with_expiry(address, Some(expires_at));
    let request = SessionRequest::new(replay_request(address, Scheme::Https), None);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let sent = on_runtime(move |cx| async move {
            sender
                .send(&cx, request)
                .await
                .expect("expired pre-dispatch request has a recorded outcome")
        });
        result_tx.send(sent).expect("send result");
    });

    pause.wait_until_arrived();
    thread::sleep(Duration::from_millis(300));

    let sent = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the exact deadline wakes while checked resolution remains parked");
    let hop = sent.replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert_eq!(hop.sent_bytes, 0, "expired pre-dispatch request is unsent");
    assert_no_peer(&listener);
    pause.release();
    sending.join().expect("sender");
    drop(backend_hold);
}

#[test]
fn session_job_stop_at_started_barrier_is_unknown_and_never_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("wire-paused backend");
    let backend_hold = Arc::clone(&backend);
    let (replay, stop) =
        replay_client_with_stop(clock.clone(), &gate, backend_choice(), backend, address);
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock));
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let result = on_runtime(move |cx| async move {
            let handle = jobs
                .start(&cx, JobSpec::new("crawl", json!({})).max_requests(4))
                .await
                .expect("retry job starts");
            let job = handle.job_ref();
            let sent = sender
                .send(
                    &cx,
                    SessionRequest::new(request, None).with_options(
                        SendOptions::default()
                            .in_job(job.clone())
                            .retry_unknown_once(),
                    ),
                )
                .await
                .expect("stopped session send result");
            drop(job);
            let _ = handle.finish(json!({}));
            jobs.shutdown("started barrier test complete");
            sent
        });
        result_tx.send(result).expect("send result");
    });
    pause.wait_until_arrived();
    let stopped = stop.stop(StopReason::Operator, "stop at the physical dispatch seam");
    assert_eq!(stopped.cancelled.len(), 1);
    assert!(
        !stopped.cancelled[0].sent_before_stop_known,
        "the stop snapshot must not publish an exact zero after dispatch won: {stopped:?}"
    );
    let sent = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("ticket cut wins while worker remains paused");
    let hop = sent.replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert_eq!(hop.sent_bytes, 0, "the physical byte count is unknown");
    assert!(!hop.sent_bytes_known);
    assert!(
        hop.tags
            .iter()
            .any(|tag| tag == "request-sent-wire-unknown"),
        "dispatch-winner stop must not become a zero-byte refusal: {hop:?}"
    );
    assert!(sent.unknown_retry.is_none(), "{sent:?}");
    assert_eq!(sent.replayed.hops.len(), 1, "no retry hop: {sent:?}");
    assert_no_peer(&listener);
    pause.release();
    sending.join().expect("sender");
    drop(backend_hold);
}

/// bn-1968 (review cr-1lwqs9): a send's own deadline at the possible-emission
/// seam. The worker has taken the request (it may have emitted it) and is
/// held before the wire; the deadline cuts the wait. The outcome is unknown
/// with an unknown physical count, and the flow keeps the `deadline` tag.
#[test]
fn deadline_after_worker_handoff_is_unknown_and_keeps_the_deadline_tag() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("wire-paused backend");
    let backend_hold = Arc::clone(&backend);
    // The head wait well past the deadline, so only the deadline cuts.
    let replay = replay_client(clock, &gate, backend_choice(), backend, address)
        .with_response_timeout(Duration::from_secs(5));
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let replayed = on_runtime(move |cx: asupersync::Cx| async move {
            let deadline = cx.now() + Duration::from_millis(200);
            replay
                .send_by(&cx, deadline, "the absolute test deadline passed", &request)
                .await
                .expect("a possibly emitted request has a hop")
        });
        result_tx.send(replayed).expect("send result");
    });
    pause.wait_until_arrived();
    let replayed = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the deadline wins while the worker stays paused");
    let hop = replayed.hops.first().expect("one replay hop");
    let Outcome::Unknown { reason } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert!(
        reason.contains("the absolute test deadline passed"),
        "{reason}"
    );
    assert!(reason.contains("physical byte count unknown"), "{reason}");
    assert_eq!(hop.state, FlowState::Interrupted);
    assert!(!hop.sent_bytes_known, "{hop:?}");
    for tag in ["deadline", "outcome-unknown", "request-sent-wire-unknown"] {
        assert!(hop.tags.iter().any(|t| t == tag), "{tag}: {hop:?}");
    }
    assert_no_peer(&listener);
    pause.release();
    sending.join().expect("sender");
    drop(backend_hold);
}

/// bn-6rnb (review cr-27nmsl): a send's own deadline that passes while the
/// worker is still before the start decision. The deadline's cancellation
/// wins that decision, so nothing reached a peer: as `send_by` promises for
/// a deadline before the first byte, the send is a stop, not an unknown hop.
#[test]
fn deadline_before_worker_start_is_a_stop_before_the_send() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) = ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
        .expect("start-decision-paused backend");
    let backend_hold = Arc::clone(&backend);
    // The head wait well past the deadline, so only the deadline cuts.
    let (replay, _stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        DORMANT_TIME,
    );
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let result = on_runtime(move |cx: asupersync::Cx| async move {
            let deadline = cx.now() + Duration::from_millis(200);
            replay
                .send_by(&cx, deadline, "the absolute test deadline passed", &request)
                .await
        });
        result_tx.send(result).expect("send result");
    });
    pause.wait_until_arrived();
    // The worker stays at the barrier until the send has ended.
    let result = result_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the deadline ends the dormant transaction");
    pause.release();
    let Err(teapot_engine::replay::SendError::Stopped(interruption)) = &result else {
        panic!("{result:?}");
    };
    assert_eq!(interruption.reason, StopReason::Deadline);
    assert_eq!(interruption.message, "the absolute test deadline passed");
    assert_eq!(interruption.sent_before_stop, 0);
    assert!(interruption.sent_before_stop_known);
    assert_no_peer(&listener);
    sending.join().expect("sender");
    drop(backend_hold);
}

#[test]
fn authoritative_ticket_stop_before_worker_start_is_dormant_and_zero_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) = ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
        .expect("start-decision-paused backend");
    let backend_hold = Arc::clone(&backend);
    let (replay, stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        DORMANT_TIME,
    );
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let replayed = on_runtime(move |cx| async move {
            replay
                .send(&cx, &request)
                .await
                .expect("pre-start ticket stop has a recorded outcome")
        });
        result_tx.send(replayed).expect("send result");
    });

    pause.wait_until_arrived();
    let stopped = stop.stop(
        StopReason::Operator,
        "authoritative stop before the physical-send decision",
    );
    assert_eq!(stopped.cancelled.len(), 1, "the ticket is stopped now");
    pause.release();
    let replayed = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("ticket callback wakes the dormant worker");
    let hop = replayed.hops.first().expect("one replay hop");
    let Outcome::Stopped { interruption } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert_eq!(interruption.reason, StopReason::Operator);
    assert_eq!(interruption.sent_before_stop, 0);
    assert!(interruption.sent_before_stop_known);
    assert_eq!(hop.sent_bytes, 0);
    assert!(
        hop.sent_bytes_known,
        "the dormant request is exactly unsent"
    );
    assert!(
        !hop.tags
            .iter()
            .any(|tag| tag == "request-sent-wire-unknown"),
        "a stop that wins before dispatch is exactly unsent: {hop:?}"
    );
    assert_no_peer(&listener);
    sending.join().expect("sender");
    drop(backend_hold);
}

/// bn-6rnb: when the head timer runs out while the worker is still dormant,
/// the engine's cancellation wins the start decision. Nothing reached a
/// server, so the send fails like a connection that was never made; it is not
/// an unknown outcome blamed on the server.
#[test]
fn head_timeout_before_worker_start_is_unsent_not_unknown() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) = ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
        .expect("start-decision-paused backend");
    let backend_hold = Arc::clone(&backend);
    let replay = replay_client(clock, &gate, backend_choice(), backend, address);
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let result = on_runtime(move |cx| async move { replay.send(&cx, &request).await });
        result_tx.send(result).expect("send result");
    });

    pause.wait_until_arrived();
    // The worker stays at the barrier until the engine has given up.
    let result = result_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the 100 ms head limit ends the dormant transaction");
    pause.release();
    let Err(teapot_engine::replay::SendError::Connect(reason)) = &result else {
        panic!("{result:?}");
    };
    assert_eq!(
        reason,
        "the alternate transport did not start the request within 100 ms; nothing was sent"
    );
    assert_no_peer(&listener);
    sending.join().expect("sender");
    drop(backend_hold);
}

#[test]
fn session_job_logged_out_head_at_response_barrier_is_never_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (request_tx, request_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one checked connection");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read request head");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        request_tx.send(request).expect("publish peer request");
        stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .expect("publish logged-out response head");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) = ImpersonateBackend::spawn_response_head_paused_for_test("chrome-149")
        .expect("response-head-paused backend");
    let backend_hold = Arc::clone(&backend);
    let (replay, stop) =
        replay_client_with_stop(clock.clone(), &gate, backend_choice(), backend, address);
    let jobs = retry_jobs(&clock, &gate);
    let (sessions, alice) = logged_out_sessions(clock);
    let sender = SessionSend::new(replay, sessions);
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let sent = on_runtime(move |cx| async move {
            let handle = jobs
                .start(&cx, JobSpec::new("crawl", json!({})).max_requests(4))
                .await
                .expect("retry job starts");
            let job = handle.job_ref();
            let sent = sender
                .send(
                    &cx,
                    SessionRequest::new(request, Some(alice)).with_options(
                        SendOptions::default()
                            .in_job(job.clone())
                            .retry_unknown_once(),
                    ),
                )
                .await
                .expect("proved response head has an outcome");
            drop(job);
            let _ = handle.finish(json!({}));
            jobs.shutdown("response barrier test complete");
            sent
        });
        result_tx.send(sent).expect("send result");
    });

    pause.wait_until_arrived();
    stop.stop(
        StopReason::Operator,
        "stop after worker response-head publication",
    );
    pause.release();
    let sent = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("ticket stop must wake the response-head transaction");
    let hop = sent.replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert_eq!(
        hop.sent_bytes, 0,
        "physical byte count is unknown, not exact"
    );
    assert!(!hop.sent_bytes_known);
    assert!(
        hop.tags
            .iter()
            .any(|tag| tag == "request-sent-wire-unknown"),
        "response evidence must carry the physical-count-unknown contract: {hop:?}"
    );
    assert!(sent.unknown_retry.is_none(), "{sent:?}");
    assert!(sent.relogin.is_none(), "{sent:?}");
    assert_eq!(sent.replayed.hops.len(), 1, "no retry hop: {sent:?}");
    assert!(
        request_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("peer saw request")
            .starts_with(b"GET /controlled HTTP/1.1\r\n")
    );
    sending.join().expect("sender");
    peer.join().expect("peer");
    drop(backend_hold);
}

/// bn-38p6y: a challenge whose body the alternate transport cut is an
/// unknown outcome with an unknown physical count, so it is terminal
/// (nothing is sent again, no solve); the job still lists the host as
/// challenged and not cleared, with why.
#[test]
fn a_wire_unknown_challenge_is_reported_as_not_cleared() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 100\r\nConnection: close\r\n\r\ncut short".to_vec();
    let (requests_rx, peer) = serve_responses_and_count(listener, vec![challenge]);

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backend = ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend");
    let replay = replay_client(clock.clone(), &gate, backend_choice(), backend, address);
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock));
    let (sent, not_cleared) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(4))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut request = replay_request(address, Scheme::Http);
        request.kind = WorkKind::Job;
        request.job = Some(job.id());
        let sent = sender
            .send(
                &cx,
                SessionRequest::new(request, None).with_options(
                    SendOptions::default()
                        .in_job(job.clone())
                        .retry_unknown_once(),
                ),
            )
            .await
            .expect("challenge head is an outcome");
        let (not_cleared, _) = job.challenged_not_cleared();
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("wire-unknown challenge test complete");
        (sent, not_cleared)
    });
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");

    assert_eq!(requests.len(), 1, "nothing is sent again");
    let hop = sent.replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert!(!hop.sent_bytes_known, "{hop:?}");
    assert!(sent.blocked().is_some(), "the head was judged: {hop:?}");
    assert!(sent.unknown_retry.is_none(), "{sent:?}");
    assert_eq!(not_cleared.len(), 1, "{not_cleared:?}");
    assert_eq!(not_cleared[0].host, HOST);
    assert_eq!(
        not_cleared[0].reason,
        "the challenged request may already have acted (its transport did not say what was sent), so no solve ran and it was not sent again"
    );
}

#[test]
fn response_head_evidence_survives_a_pass_revoke_before_engine_read() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (request_tx, request_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one checked connection");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read request head");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        request_tx.send(request).expect("publish peer request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("publish response head");
    });

    let dir = tempfile::tempdir().expect("pass directory");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text(address, false)).expect("initial pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass permissions");
    let clock = LabClock::default().shared();
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass_path.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let (backend, pause) = ImpersonateBackend::spawn_response_head_paused_for_test("chrome-149")
        .expect("response-head-paused backend");
    let backend_hold = Arc::clone(&backend);
    let replay = replay_client(clock, &gate, backend_choice(), backend, address);
    let request = replay_request(address, Scheme::Http);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let replayed = on_runtime(move |cx| async move {
            replay
                .send(&cx, &request)
                .await
                .expect("proved response head has an unknown outcome")
        });
        result_tx.send(replayed).expect("send replay result");
    });

    pause.wait_until_arrived();
    std::fs::write(&pass_path, pass_text(address, true)).expect("revoke pass");
    assert!(
        !matches!(
            gate.recheck(),
            teapot_engine::gate::watch::Recheck::Unchanged
        ),
        "revocation must change the live gate"
    );
    pause.release();
    let replayed = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("pass revoke must wake the response-head transaction");
    let hop = replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert_eq!(hop.sent_bytes, 0);
    assert!(!hop.sent_bytes_known);
    assert!(
        hop.tags
            .iter()
            .any(|tag| tag == "request-sent-wire-unknown"),
        "response evidence must carry physical-count-unknown: {hop:?}"
    );
    assert!(
        request_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("peer saw request")
            .starts_with(b"GET /controlled HTTP/1.1\r\n")
    );
    sending.join().expect("sender");
    peer.join().expect("peer");
    drop(backend_hold);
}

#[test]
fn client_disconnect_after_worker_handoff_cancels_before_peer_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18083".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("wire-paused backend");
    let backend_hold = Arc::clone(&backend);
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(backend);
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    let disconnect = Arc::new(AtomicBool::new(false));
    let run_disconnect = Arc::clone(&disconnect);
    let run_net = net;
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        on_runtime(move |cx| async move {
            let peers = run_net.start(&cx).expect("virtual network");
            let mut client = run_net.client(inbound.addr()).expect("virtual client");
            let (server, _) = inbound.accept().await.expect("accept client");
            let mut relay_task = cx
                .spawn(move |cx| async move {
                    Box::pin(serve_http1(
                        &cx,
                        &ctx,
                        server,
                        ConnInfo {
                            facts: ConnectionFacts::default(),
                            role: ListenerRole::Main,
                            first: Vec::new(),
                            inside_tunnel: false,
                        },
                    ))
                    .await
                })
                .expect("relay task");
            let request = format!(
                "GET http://{HOST}:{}/disconnect HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\n\r\n",
                address.port(),
                address.port(),
            );
            client
                .write_all(request.as_bytes())
                .await
                .expect("write request");
            while !run_disconnect.load(Ordering::Acquire) {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
            drop(client);
            let _ = relay_task.join(&cx).await.expect("relay ends");
            peers.stop(&cx).await;
        });
        done_tx.send(()).expect("done");
    });
    pause.wait_until_arrived();
    disconnect.store(true, Ordering::Release);
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("client cut wins while worker remains paused");
    assert_no_peer(&listener);
    pause.release();
    sending.join().expect("sender");
    drop(backend_hold);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the job listener, stop controller, bus and real peer form one exact-accounting witness"
)]
fn job_stop_after_worker_handoff_has_no_exact_written_state_or_peer_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    gate.scope().replace(exact_scope());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let stop_request = stop.clone();
    let allocator = Allocator::off();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), REPLAY_TIME),
        allocator: allocator.clone(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-stop-accounting-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18085".parse().expect("virtual listener"));
    let (backend, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("wire-paused backend");
    let backend_hold = Arc::clone(&backend);
    let settings = ConnSettings::new(Duration::from_secs(2), Duration::from_secs(2));
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(backend);
    let counters = Counters::shared();
    let bus = EventBus::new(BusConfig::default(), counters.clone());
    let events = bus.subscribe_thread(None);
    let mut ctx = ConnContext::new(clock, Arc::clone(&resolver), Arc::clone(&net), settings)
        .with_relay(relay);
    ctx.allocator = allocator;
    ctx.stop = Some(stop);
    ctx.bus = bus;
    ctx.counters = counters;

    let run_net = Arc::clone(&net);
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    let sending = thread::spawn(move || {
        let result = on_runtime(move |cx| async move {
            let peers = run_net.start(&cx).expect("virtual network");
            let handle = jobs
                .start(&cx, JobSpec::new("crawl", json!({})).max_requests(1))
                .await
                .expect("job starts");
            let job = handle.job_ref();
            ctx.job = Some(Arc::new(JobTraffic::new(job, Origin::Crawl)));
            let mut client = run_net.client(inbound.addr()).expect("job client");
            let (server, _) = inbound.accept().await.expect("accept job client");
            let mut relay_task = cx
                .spawn(move |cx| async move {
                    Box::pin(serve_http1(
                        &cx,
                        &ctx,
                        server,
                        ConnInfo {
                            facts: ConnectionFacts::default(),
                            role: ListenerRole::Job(Origin::Crawl),
                            first: Vec::new(),
                            inside_tunnel: false,
                        },
                    ))
                    .await
                })
                .expect("relay task");
            let request = format!(
                "GET /stopped HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
                address.port()
            );
            client
                .write_all(request.as_bytes())
                .await
                .expect("write job request");
            let mut response = Vec::new();
            client
                .read_to_end(&mut response)
                .await
                .expect("read stop refusal");
            relay_task.join(&cx).await.expect("relay ends");
            let outcome = handle.finish(json!({}));
            jobs.shutdown("stop accounting test complete");
            peers.stop(&cx).await;
            (response, outcome.counters.sent, outcome.counters.units)
        });
        result_tx.send(result).expect("job result");
    });

    pause.wait_until_arrived();
    stop_request.stop(
        StopReason::Operator,
        "stop before impersonate transport readiness",
    );
    let (response, sent, units) = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("stop wakes job relay while worker remains parked");
    assert!(
        response.is_empty(),
        "a dispatch-winner stop must not send a false pre-wire refusal: {response:?}"
    );
    assert_eq!((sent, units), (1, 1), "connection admission remains spent");
    assert_no_peer(&listener);

    events.ack();
    let mut published = Vec::new();
    events.drain_into(&mut published, usize::MAX);
    let states: Vec<_> = published
        .into_iter()
        .filter_map(|item| match item {
            Item::Event(event) => match event.kind {
                EventKind::Flow(flow) => match flow.transition {
                    FlowTransition::Finished { state, .. } => Some(state),
                    _ => None,
                },
                _ => None,
            },
            Item::Gap(_) => None,
        })
        .collect();
    assert_eq!(
        states,
        [FlowState::Interrupted],
        "dispatch-winner evidence is unknown even when cancellation prevents peer action"
    );
    pause.release();
    sending.join().expect("job sender");
    drop(backend_hold);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the job listener, response-head seam, stop ticket and capture bus form one linearization witness"
)]
fn response_head_flush_proves_action_without_claiming_synthetic_wire_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (request_tx, request_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one checked connection");
        let mut stream = bounded_within(stream, Duration::from_secs(3));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read request head");
            assert_ne!(read, 0, "request head ended early");
            request.extend_from_slice(&piece[..read]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
            .expect("publish response head");
        request_tx.send(request).expect("publish peer request");
        release_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("release peer body");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    gate.scope().replace(exact_scope());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let stop_request = stop.clone();
    let allocator = Allocator::off();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), REPLAY_TIME),
        allocator: allocator.clone(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-response-stop-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18086".parse().expect("virtual listener"));
    let settings = ConnSettings::new(Duration::from_secs(2), Duration::from_secs(2));
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"));
    let counters = Counters::shared();
    let bus = EventBus::new(BusConfig::default(), counters.clone());
    let events = bus.subscribe_thread(None);
    let mut ctx = ConnContext::new(clock, Arc::clone(&resolver), Arc::clone(&net), settings)
        .with_relay(relay);
    ctx.allocator = allocator;
    ctx.stop = Some(stop);
    ctx.bus = bus;
    ctx.counters = counters;

    let expected_head = format!(
        "GET /response-stop HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
        address.port()
    );
    let run_net = Arc::clone(&net);
    let (response, record, sent, units) = on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(1))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        ctx.job = Some(Arc::new(JobTraffic::new(job, Origin::Crawl)));
        let mut client = run_net.client(inbound.addr()).expect("job client");
        let (server, _) = inbound.accept().await.expect("accept job client");
        let mut relay_task = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Job(Origin::Crawl),
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        client
            .write_all(expected_head.as_bytes())
            .await
            .expect("write job request");

        let mut response = Vec::new();
        let mut piece = [0_u8; 1024];
        while !response.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = client.read(&mut piece).await.expect("read response head");
            assert_ne!(read, 0, "response ended before its head");
            response.extend_from_slice(&piece[..read]);
        }
        let record = stop_request.stop(
            StopReason::Operator,
            "stop after the authenticated response-head flush",
        );
        release_tx.send(()).expect("release peer");
        client
            .read_to_end(&mut response)
            .await
            .expect("read stopped response tail");
        relay_task.join(&cx).await.expect("relay ends");
        let outcome = handle.finish(json!({}));
        jobs.shutdown("response-head stop test complete");
        peers.stop(&cx).await;
        (
            response,
            record,
            outcome.counters.sent,
            outcome.counters.units,
        )
    });

    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    assert_eq!((sent, units), (1, 1), "one job admission was spent");
    let peer_request = request_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("peer request");
    assert!(
        record
            .cancelled
            .iter()
            .all(|cancelled| cancelled.sent_before_stop == 0),
        "the synthetic serializer is not a physical wreq byte witness: {:?}",
        record.cancelled
    );
    assert!(
        peer_request.starts_with(b"GET /response-stop HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&peer_request)
    );

    events.ack();
    let mut published = Vec::new();
    events.drain_into(&mut published, usize::MAX);
    let transitions: Vec<_> = published
        .into_iter()
        .filter_map(|item| match item {
            Item::Event(event) => match event.kind {
                EventKind::Flow(flow) => Some(flow.transition),
                _ => None,
            },
            Item::Gap(_) => None,
        })
        .collect();
    assert!(
        transitions.contains(&FlowTransition::RequestHead(MessageKind::RequestSent)),
        "response-head evidence must still publish the logical sent request: {transitions:?}"
    );
    assert!(
        transitions.contains(&FlowTransition::Tagged(
            "request-sent-wire-unknown".to_owned()
        )),
        "the physical byte representation/count must be explicitly unknown: {transitions:?}"
    );
    assert!(
        transitions.iter().any(|transition| matches!(
            transition,
            FlowTransition::Finished {
                state: FlowState::Interrupted,
                ..
            }
        )),
        "the post-head stop must finish interrupted: {transitions:?}"
    );
    peer.join().expect("peer thread");
}

#[test]
fn delayed_response_head_is_unknown_without_invented_sent_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (request_tx, request_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one dispatched connection");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read dispatched request");
            assert_ne!(read, 0, "request ended before its head");
            request.extend_from_slice(&piece[..read]);
        }
        request_tx.send(request).expect("publish request");
        release_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("release delayed peer");
    });
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = replay_client(
        clock,
        &gate,
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let request = replay_request(address, Scheme::Http);
    let replayed = on_runtime(move |cx| async move {
        replay
            .send(&cx, &request)
            .await
            .expect("dispatched request has an unknown outcome")
    });
    let wire = request_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("peer saw dispatched request");
    assert!(wire.starts_with(b"GET /controlled HTTP/1.1\r\n"));
    let hop = replayed.hops.first().expect("one replay hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert_eq!(
        hop.sent_bytes, 0,
        "a possibly acted request has no invented exact byte count"
    );
    assert!(!hop.sent_bytes_known);
    assert!(hop.tags.iter().any(|tag| tag == OUTCOME_UNKNOWN_TAG));
    release_tx.send(()).expect("release peer");
    peer.join().expect("delayed peer");
}

/// bn-11fnb: a repeated header name (two `Cookie`, two `X-A`) is sent as
/// many lines as the client wrote, each name's values in the order given.
/// The wire is what the peer read, not what the backend thinks it built.
#[test]
fn repeated_header_names_reach_the_peer_in_order() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (request_rx, peer) = serve_peer(listener);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = replay_client(
        clock,
        &gate,
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let request = replay_request_with_headers(
        address,
        Scheme::Http,
        "GET",
        &[
            ("Cookie", "a=1"),
            ("X-A", "first"),
            ("Cookie", "b=2"),
            ("X-A", "second"),
            ("x-a", "third"),
        ],
    );
    let replayed = on_runtime(move |cx| async move {
        replay
            .send(&cx, &request)
            .await
            .expect("repeated headers are sent, not refused")
    });
    let wire = String::from_utf8(
        request_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("peer request"),
    )
    .expect("ASCII request");
    peer.join().expect("peer thread");
    let lines: Vec<&str> = wire.split("\r\n").collect();
    let values_of = |name: &str| -> Vec<&str> {
        lines
            .iter()
            .filter_map(|line| {
                let (head, value) = line.split_once(": ")?;
                head.eq_ignore_ascii_case(name).then_some(value)
            })
            .collect()
    };
    assert_eq!(values_of("cookie"), ["a=1", "b=2"], "{wire}");
    assert_eq!(values_of("x-a"), ["first", "second", "third"], "{wire}");
    assert_eq!(replayed.hops.len(), 1, "{replayed:?}");
}

#[test]
fn session_job_does_not_retry_started_wire_unknown_evidence() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (peer_count_tx, peer_count_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one dispatched connection");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read first request");
            assert_ne!(read, 0, "request ended before its head");
            request.extend_from_slice(&piece[..read]);
        }
        drop(stream);
        thread::sleep(Duration::from_millis(250));
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let requests = if listener.accept().is_ok() { 2 } else { 1 };
        peer_count_tx.send(requests).expect("peer count");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = replay_client(
        clock.clone(),
        &gate,
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock));
    let request = replay_request(address, Scheme::Http);
    let sent = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(4))
            .await
            .expect("retry job starts");
        let job = handle.job_ref();
        let sent = sender
            .send(
                &cx,
                SessionRequest::new(request, None).with_options(
                    SendOptions::default()
                        .in_job(job.clone())
                        .retry_unknown_once(),
                ),
            )
            .await
            .expect("started transaction records an unknown outcome");
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("started retry test complete");
        sent
    });
    let hop = sent.replayed.hops.first().expect("one hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert!(!hop.sent_bytes_known, "{hop:?}");
    assert!(sent.unknown_retry.is_none(), "{sent:?}");
    assert_eq!(sent.replayed.hops.len(), 1, "no second hop: {sent:?}");
    assert_eq!(
        peer_count_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("peer count"),
        1,
        "wire-unknown Started evidence must not be sent again"
    );
    peer.join().expect("peer");
}

#[test]
fn logged_out_response_head_with_unknown_body_is_not_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (peer_count_tx, peer_count_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one dispatched connection");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read first request");
            assert_ne!(read, 0, "request ended before its head");
            request.extend_from_slice(&piece[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\nx",
            )
            .expect("write logged-out response head and partial body");
        thread::sleep(Duration::from_millis(300));
        drop(stream);
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let requests = if listener.accept().is_ok() { 2 } else { 1 };
        peer_count_tx.send(requests).expect("peer count");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let short = RequestTime {
        connect: Duration::from_secs(2),
        head: Duration::from_secs(1),
        body_idle: Duration::from_millis(100),
    };
    let (replay, _) = replay_client_with_stop_and_time(
        clock.clone(),
        &gate,
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
        short,
    );
    let jobs = retry_jobs(&clock, &gate);
    let (sessions, alice) = logged_out_sessions(clock);
    let sender = SessionSend::new(replay, sessions);
    let request = replay_request(address, Scheme::Http);
    let sent = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(4))
            .await
            .expect("retry job starts");
        let job = handle.job_ref();
        let sent = sender
            .send(
                &cx,
                SessionRequest::new(request, Some(alice)).with_options(
                    SendOptions::default()
                        .in_job(job.clone())
                        .retry_unknown_once(),
                ),
            )
            .await
            .expect("response-head transaction records an unknown outcome");
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("response-head retry test complete");
        sent
    });
    let hop = sent.replayed.hops.first().expect("one hop");
    assert!(matches!(hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
    assert!(!hop.sent_bytes_known, "{hop:?}");
    assert!(
        sent.logged_out.is_some(),
        "the 401 head was judged: {sent:?}"
    );
    assert!(sent.unknown_retry.is_none(), "{sent:?}");
    assert!(sent.relogin.is_none(), "{sent:?}");
    assert_eq!(sent.replayed.hops.len(), 1, "no second hop: {sent:?}");
    assert_eq!(
        peer_count_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("peer count"),
        1,
        "wire-unknown ResponseHead evidence must not enter retry or relogin"
    );
    peer.join().expect("peer");
}

#[test]
fn complete_logged_out_impersonate_response_still_enters_relogin_policy() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let (peer_count_tx, peer_count_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one dispatched connection");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read request");
            assert_ne!(read, 0, "request ended before its head");
            request.extend_from_slice(&piece[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .expect("write complete logged-out response");
        drop(stream);
        thread::sleep(Duration::from_millis(250));
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let requests = if listener.accept().is_ok() { 2 } else { 1 };
        peer_count_tx.send(requests).expect("peer count");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = replay_client(
        clock.clone(),
        &gate,
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let (sessions, alice) = logged_out_sessions(clock);
    let sender = SessionSend::new(replay, sessions);
    let request = replay_request(address, Scheme::Http);
    let sent = on_runtime(move |cx| async move {
        sender
            .send(&cx, SessionRequest::new(request, Some(alice)))
            .await
            .expect("complete logged-out response")
    });
    let hop = sent.replayed.hops.first().expect("one hop");
    assert!(matches!(hop.outcome, Outcome::Complete), "{hop:?}");
    assert!(!hop.sent_bytes_known, "alternate physical count is unknown");
    assert!(sent.logged_out.is_some(), "{sent:?}");
    let relogin = sent
        .relogin
        .as_ref()
        .expect("complete response enters relogin policy");
    assert_eq!(relogin.not_retried.as_deref(), Some("no-login"));
    assert_eq!(sent.replayed.hops.len(), 1, "{sent:?}");
    assert_eq!(
        peer_count_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("peer count"),
        1,
        "no-login policy does not resend the complete logged-out response"
    );
    peer.join().expect("peer");
}

/// bn-8og9q: what happens to a second job request to a host whose one turn
/// (`per_host` 1) is held by the first.
#[derive(Clone, Copy, Debug)]
enum BehindHeld {
    /// No room to wait (`queue` 0): refused before the spend.
    QueueFull,
    /// It waits for a turn, and the job's stop ends it.
    JobStop,
}

/// How long a test waits for what its controls have already decided.
const HANG_GUARD: Duration = Duration::from_secs(30);

#[allow(
    clippy::too_many_lines,
    reason = "two concurrent job-listener exchanges and byte-counting peer form one accounting witness"
)]
fn job_request_behind_a_held_request(mode: BehindHeld) {
    let peer_listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = peer_listener.local_addr().expect("peer address");
    let (first_head_tx, first_head_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (no_second_peer_tx, no_second_peer_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (stream, _) = peer_listener.accept().expect("first checked connection");
        let mut stream = bounded_within(stream, HANG_GUARD);
        let mut request = Vec::new();
        let mut piece = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut piece).expect("read first job request");
            assert_ne!(read, 0, "first job request ended before its head");
            request.extend_from_slice(&piece[..read]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
            .expect("write held response head");
        first_head_tx.send(()).expect("first response head");
        release_rx
            .recv_timeout(HANG_GUARD)
            .expect("release held response body");
        peer_listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let no_second_peer = peer_listener
            .accept()
            .expect_err("the second request must not make a connection")
            .kind()
            == io::ErrorKind::WouldBlock;
        no_second_peer_tx
            .send(no_second_peer)
            .expect("second peer result");
        // The first request may have been stopped already.
        let _ = stream.write_all(b"ok");
    });

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    gate.scope().replace(exact_scope());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let allocator = Allocator::off();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: allocator.clone(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-capacity-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let resolver = Arc::new(ScriptedResolver::new().script(
        HOST,
        [Step::answer([address.ip()]), Step::answer([address.ip()])],
    ));
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18084".parse().expect("virtual listener"));
    let backend = ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        1024 * 1024,
        teapot_impersonate::Concurrency {
            per_host: 1,
            queue: match mode {
                BehindHeld::QueueFull => 0,
                BehindHeld::JobStop => 1,
            },
        },
        Duration::from_secs(30),
    )
    .expect("backend");
    let watch = Arc::clone(&backend);
    let settings = ConnSettings::new(HANG_GUARD, HANG_GUARD);
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(backend);
    let mut ctx = ConnContext::new(clock, Arc::clone(&resolver), Arc::clone(&net), settings)
        .with_relay(relay);
    ctx.allocator = allocator;
    ctx.stop = Some(stop);

    let run_net = Arc::clone(&net);
    let run_jobs = jobs;
    on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let handle = run_jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(2))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
        let ctx = Arc::new(ctx);

        let request = format!(
            "GET /held HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
            address.port()
        );
        let serve = |server| {
            let ctx = Arc::clone(&ctx);
            cx.spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Job(Origin::Crawl),
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task")
        };
        let mut first_client = run_net.client(inbound.addr()).expect("first job client");
        let (first_server, _) = inbound.accept().await.expect("accept first job client");
        let mut first_relay = serve(first_server);
        first_client
            .write_all(request.as_bytes())
            .await
            .expect("write first job request");
        let mut first_response = cx
            .spawn(move |_cx| async move {
                let mut response = Vec::new();
                let _ = first_client.read_to_end(&mut response).await;
                response
            })
            .expect("first response task");

        loop {
            match first_head_rx.try_recv() {
                Ok(()) => break,
                Err(mpsc::TryRecvError::Empty) => {
                    asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                }
                Err(mpsc::TryRecvError::Disconnected) => panic!("first peer stopped"),
            }
        }
        assert_eq!((job.counters().sent, job.counters().units), (1, 1));

        let mut second_client = run_net.client(inbound.addr()).expect("second job client");
        let (second_server, _) = inbound.accept().await.expect("accept second job client");
        let mut second_relay = serve(second_server);
        second_client
            .write_all(request.as_bytes())
            .await
            .expect("write second job request");
        if matches!(mode, BehindHeld::JobStop) {
            // The second request waits in the transport for the host's one
            // turn; the job's stop must end it there.
            assert!(
                watch.wait_until_waiting_for_turn(1, HANG_GUARD),
                "the second request waits for a turn"
            );
            assert!(
                run_jobs
                    .stop_job(job.id(), "stop while a request waits for a turn")
                    .is_some(),
                "the job was running"
            );
        }
        let mut second_response = Vec::new();
        second_client
            .read_to_end(&mut second_response)
            .await
            .expect("read the second answer");
        second_relay.join(&cx).await.expect("second relay ends");
        let second = String::from_utf8_lossy(&second_response).into_owned();
        match mode {
            BehindHeld::QueueFull => {
                assert!(second.starts_with("HTTP/1.1 403"), "{second}");
                assert!(second.contains("backend-refused"), "{second}");
                let counters = job.counters();
                assert_eq!(
                    (counters.sent, counters.units),
                    (1, 1),
                    "a full queue refuses before the second request's budget and pass unit"
                );
            }
            BehindHeld::JobStop => {
                assert!(!second.starts_with("HTTP/1.1 200"), "{second}");
                assert!(second.contains("stop"), "the stop ended it: {second}");
            }
        }
        assert!(
            watch.wait_until_waiting_for_turn(0, HANG_GUARD),
            "nothing waits for a turn"
        );

        release_tx.send(()).expect("release first response");
        assert!(
            no_second_peer_rx
                .recv_timeout(HANG_GUARD)
                .expect("second peer assertion"),
            "the second request reached no host"
        );
        let first_bytes = first_response.join(&cx).await.expect("first response ends");
        first_relay.join(&cx).await.expect("first relay ends");
        if matches!(mode, BehindHeld::QueueFull) {
            assert!(first_bytes.starts_with(b"HTTP/1.1 200"), "{first_bytes:?}");
            let outcome = handle.finish(json!({}));
            assert_eq!((outcome.counters.sent, outcome.counters.units), (1, 1));
        }
        run_jobs.shutdown("capacity test complete");
        peers.stop(&cx).await;
    });
    peer.join().expect("held job peer");
}

/// bn-8og9q: with no room to wait, a second request to a host whose turns
/// are all taken is refused with the reason, before its budget and pass
/// unit are spent and before any byte is sent.
#[test]
fn a_full_queue_refuses_a_job_request_without_spending_its_budget() {
    job_request_behind_a_held_request(BehindHeld::QueueFull);
}

/// bn-8og9q: a job's stop ends its request waiting for a turn there and
/// then, with nothing sent; the wait does not run out its head timer.
#[test]
fn a_job_stop_ends_its_request_waiting_for_a_turn_with_nothing_sent() {
    job_request_behind_a_held_request(BehindHeld::JobStop);
}

/// What cuts a relayed request while the relay is inside a poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollCut {
    /// An operator stop reaches a job's request.
    JobStop,
    /// The pass is revoked under an ordinary relayed request, which has no
    /// stop ticket: only its lease ends it.
    Revocation,
}

/// bn-1ek8s: one request through the relay, cut while the relay is
/// inside its poll of the stream: of the flush (nothing started) or, with
/// `in_body`, of a body read. The transport's own error is there before the
/// relay looks again. Returns the client's bytes and the flow's transitions.
#[allow(
    clippy::too_many_lines,
    reason = "the job listener, the paused stream, the stop and the bus form one witness"
)]
fn relayed_request_cut_inside_a_poll(cut: PollCut, in_body: bool) -> (String, Vec<FlowTransition>) {
    use teapot_engine::upstream::impersonate::{DispatchPause, StreamPauses};

    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let peer = in_body.then(|| {
        let listener = listener.try_clone().expect("peer handle");
        thread::spawn(move || {
            let (stream, _) = listener.accept().expect("one checked connection");
            let mut stream = bounded_within(stream, HANG_GUARD);
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut piece).expect("read request head");
                assert_ne!(read, 0, "request head ended early");
                request.extend_from_slice(&piece[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok")
                .expect("a head and a part of the body");
            // The stop closes the connection.
            let _ = stream.read(&mut piece);
        })
    });

    let clock = LabClock::default().shared();
    let dir = tempfile::tempdir().expect("pass directory");
    let pass_path = dir.path().join("engagement.pass.toml");
    let gate = match cut {
        PollCut::JobStop => unbound(clock.clone()),
        PollCut::Revocation => {
            std::fs::write(&pass_path, pass_text(address, false)).expect("pass");
            std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
                .expect("pass permissions");
            Arc::new(load::open(
                Some(&PassLocation {
                    path: pass_path.clone(),
                    source: PassSource::Flag,
                }),
                GateSettings {
                    required: true,
                    relay: RelayPolicy::Block,
                },
                clock.clone(),
            ))
        }
    };
    gate.scope().replace(exact_scope());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let allocator = Allocator::off();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: allocator.clone(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-poll-stop-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let pauses = StreamPauses {
        after_spawn: (!in_body).then(DispatchPause::default),
        empty_read: in_body.then(DispatchPause::default),
        worker_done: Some(DispatchPause::default()),
        ungated: true,
        ..StreamPauses::default()
    };
    let (backend, start) = if in_body {
        let backend = ImpersonateBackend::spawn("chrome-149", &[]).expect("backend");
        (backend, None)
    } else {
        let (backend, start) =
            ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
                .expect("start-decision-paused backend");
        (backend, Some(start))
    };
    let backend = backend.with_stream_pauses_for_test(pauses.clone());
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18087".parse().expect("virtual listener"));
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backend_choice();
    relay.impersonate = Some(backend);
    let counters = Counters::shared();
    let bus = EventBus::new(BusConfig::default(), counters.clone());
    let events = bus.subscribe_thread(None);
    let mut ctx = ConnContext::new(
        clock,
        Arc::clone(&resolver),
        Arc::clone(&net),
        ConnSettings::new(HANG_GUARD, HANG_GUARD),
    )
    .with_relay(relay);
    ctx.allocator = allocator;
    ctx.stop = Some(stop.clone());
    ctx.bus = bus;
    ctx.counters = counters;

    // On its own thread: the relay's is held inside the poll.
    let stopper = thread::spawn(move || {
        let transport_ended = pauses.worker_done.expect("seam");
        let in_poll = pauses.after_spawn.or(pauses.empty_read).expect("seam");
        in_poll.wait_until_arrived();
        if let Some(start) = &start {
            start.wait_until_arrived();
        }
        match cut {
            PollCut::JobStop => {
                stop.stop(StopReason::Operator, "stop inside the relay's poll");
            }
            PollCut::Revocation => {
                std::fs::write(&pass_path, pass_text(address, true)).expect("revoke pass");
                assert!(
                    !matches!(
                        gate.recheck(),
                        teapot_engine::gate::watch::Recheck::Unchanged
                    ),
                    "revocation must change the live gate"
                );
            }
        }
        if let Some(start) = &start {
            start.release();
        }
        transport_ended.wait_until_arrived();
        transport_ended.release();
        in_poll.release();
    });

    let run_net = Arc::clone(&net);
    let response = on_runtime(move |cx| async move {
        let peers = run_net.start(&cx).expect("virtual network");
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(1))
            .await
            .expect("job starts");
        let role = match cut {
            PollCut::JobStop => {
                ctx.job = Some(Arc::new(JobTraffic::new(handle.job_ref(), Origin::Crawl)));
                ListenerRole::Job(Origin::Crawl)
            }
            PollCut::Revocation => ListenerRole::Main,
        };
        let mut client = run_net.client(inbound.addr()).expect("job client");
        let (server, _) = inbound.accept().await.expect("accept job client");
        let mut relay_task = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role,
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        let request = format!(
            "GET /stopped HTTP/1.1\r\nHost: {HOST}:{}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
            address.port()
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("write job request");
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response).await;
        relay_task.join(&cx).await.expect("relay ends");
        drop(handle);
        jobs.shutdown("poll stop test complete");
        peers.stop(&cx).await;
        response
    });
    stopper.join().expect("stopper");
    if let Some(peer) = peer {
        peer.join().expect("peer");
    } else {
        assert_no_peer(&listener);
    }

    events.ack();
    let mut published = Vec::new();
    events.drain_into(&mut published, usize::MAX);
    let transitions = published
        .into_iter()
        .filter_map(|item| match item {
            Item::Event(event) => match event.kind {
                EventKind::Flow(flow) => Some(flow.transition),
                _ => None,
            },
            Item::Gap(_) => None,
        })
        .collect();
    (String::from_utf8_lossy(&response).into_owned(), transitions)
}

fn assert_tagged_stopped(transitions: &[FlowTransition]) {
    assert!(
        transitions.contains(&FlowTransition::Tagged("operator-stopped".to_owned())),
        "the flow names the stop: {transitions:?}"
    );
}

/// bn-1ek8s: the relay names a stop that landed inside its flush's poll, not
/// the transport's cancellation error it caused.
#[test]
fn a_stop_inside_the_relay_s_flush_poll_is_answered_as_the_stop() {
    let (response, transitions) = relayed_request_cut_inside_a_poll(PollCut::JobStop, false);
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(
        response.contains("stop inside the relay's poll"),
        "{response}"
    );
    assert_tagged_stopped(&transitions);
}

/// bn-1ek8s: the same for a stop inside a body read's poll.
#[test]
fn a_stop_inside_the_relay_s_body_read_poll_ends_the_flow_as_stopped() {
    let (response, transitions) = relayed_request_cut_inside_a_poll(PollCut::JobStop, true);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_tagged_stopped(&transitions);
}

/// bn-1ek8s: a pass revoked inside the relay's poll is named too, in the
/// flush and in a body read. The request has no stop ticket.
#[test]
fn a_revocation_inside_the_relay_s_poll_ends_the_flow_as_revoked() {
    for in_body in [false, true] {
        let (response, transitions) =
            relayed_request_cut_inside_a_poll(PollCut::Revocation, in_body);
        let status = if in_body {
            "HTTP/1.1 200"
        } else {
            "HTTP/1.1 403"
        };
        assert!(response.starts_with(status), "{in_body}: {response}");
        assert!(
            transitions.contains(&FlowTransition::Tagged("pass-stopped".to_owned())),
            "{in_body}: the flow names the revocation: {transitions:?}"
        );
    }
}

// ---- bn-3a3c (review cr-11s8az, th-1daphz): the sandbox gate takes part in
// the worker's cancel-or-start decision --------------------------------------

/// Where a browser dispatch is held when its sandbox gate closes.
#[derive(Clone, Copy, Debug)]
enum GateCut {
    /// After the gate was consulted, before the worker is spawned.
    BeforeSpawn,
    /// The worker is spawned but has not run.
    BeforeWorker,
    /// At the backend's own start-decision seam.
    StartDecision,
}

/// One gated replay through the impersonate backend, cut by a sandbox-gate
/// close at `cut`. Every cut holds the polling task inside its poll until
/// the worker has decided, so only the gate's own cancellation can stop
/// the start. `warm` first completes an ungated request (the worker's
/// transport client is then cached); `reopen` reopens the gate before the
/// worker may go on, and then a dispatch of the new generation must work.
#[allow(
    clippy::too_many_lines,
    reason = "the pass, paused backend, gated sender and peer witnesses are one fixture"
)]
fn check_gate_cut(cut: GateCut, warm: bool, reopen: bool) {
    use teapot_engine::browser::gate::{SandboxGate, gated};
    use teapot_engine::upstream::impersonate::{DispatchPause, StreamPauses};

    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let dir = tempfile::tempdir().expect("pass directory");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text(address, false)).expect("pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass permissions");
    let clock = LabClock::default().shared();
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass_path,
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let (backend, start_pause) = if matches!(cut, GateCut::StartDecision) {
        let (backend, pause) =
            ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
                .expect("start-decision-paused backend");
        (backend, Some(pause))
    } else {
        (
            ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
            None,
        )
    };
    let pauses = StreamPauses {
        before_spawn: matches!(cut, GateCut::BeforeSpawn).then(DispatchPause::default),
        after_spawn: Some(DispatchPause::default()),
        worker: matches!(cut, GateCut::BeforeWorker).then(DispatchPause::default),
        worker_done: Some(DispatchPause::default()),
        ..StreamPauses::default()
    };
    let backend = backend.with_stream_pauses_for_test(pauses.clone());
    let (replay, _stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        DORMANT_TIME,
    );
    let replay = Arc::new(replay);
    let request = replay_request(address, Scheme::Http);

    if warm {
        let (requests, peer) = serve_peer(listener.try_clone().expect("peer handle"));
        let (replay, request) = (Arc::clone(&replay), request.clone());
        let warmed = on_runtime(async move |cx| replay.send(&cx, &request).await);
        assert!(warmed.is_ok(), "{warmed:?}");
        requests
            .recv()
            .expect("the ungated request reached the peer");
        peer.join().expect("peer");
    }

    let browser = SandboxGate::new();
    browser.open();
    let ticket = browser.ticket();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let sender = {
        let (replay, request) = (Arc::clone(&replay), request.clone());
        thread::spawn(move || {
            let sent = on_runtime(async move |cx| {
                gated(ticket, replay.send(&cx, &request))
                    .await
                    .map(|sent| sent.is_ok())
            });
            done_tx.send(sent).expect("report");
        })
    };
    let arrived = |pause: &Option<DispatchPause>| {
        if let Some(pause) = pause {
            pause.wait_until_arrived();
        }
    };
    // Hold the cut, close the gate there, then let the dispatch go on.
    match cut {
        GateCut::BeforeSpawn => arrived(&pauses.before_spawn),
        GateCut::BeforeWorker => {
            arrived(&pauses.after_spawn);
            arrived(&pauses.worker);
        }
        GateCut::StartDecision => {
            arrived(&pauses.after_spawn);
            start_pause.as_ref().expect("seam").wait_until_arrived();
        }
    }
    browser.close();
    if reopen {
        browser.open();
    }
    for pause in [&pauses.before_spawn, &pauses.worker].into_iter().flatten() {
        pause.release();
    }
    if let Some(pause) = &start_pause {
        pause.release();
    }
    // The worker has decided while the polling task is still held.
    arrived(&pauses.after_spawn);
    arrived(&pauses.worker_done);
    assert_no_peer(&listener);
    for pause in [&pauses.after_spawn, &pauses.worker_done]
        .into_iter()
        .flatten()
    {
        pause.release();
    }
    let sent = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the gated dispatch ends");
    assert_ne!(
        sent,
        Some(true),
        "the closed generation's dispatch succeeded"
    );
    sender.join().expect("sender");
    assert_no_peer(&listener);

    if reopen {
        // The new generation dispatches normally.
        listener.set_nonblocking(false).expect("blocking peer");
        let (requests, peer) = serve_peer(listener);
        let ticket = browser.ticket();
        let sent = on_runtime(async move |cx| {
            gated(ticket, replay.send(&cx, &request))
                .await
                .map(|sent| sent.is_ok())
        });
        assert_eq!(sent, Some(true));
        requests
            .recv()
            .expect("the new generation reached the peer");
        peer.join().expect("peer");
    }
}

#[test]
fn a_gate_close_before_the_impersonate_worker_is_spawned_leaves_it_dormant() {
    check_gate_cut(GateCut::BeforeSpawn, false, false);
}

#[test]
fn a_gate_close_before_the_impersonate_worker_runs_leaves_it_dormant() {
    check_gate_cut(GateCut::BeforeWorker, false, false);
}

#[test]
fn a_gate_close_at_the_impersonate_start_decision_leaves_it_dormant() {
    check_gate_cut(GateCut::StartDecision, false, false);
}

#[test]
fn a_gate_close_leaves_a_cached_transport_dispatch_dormant() {
    check_gate_cut(GateCut::BeforeWorker, true, false);
}

#[test]
fn a_reopen_never_starts_an_old_generation_dispatch_and_new_ones_work() {
    check_gate_cut(GateCut::BeforeWorker, false, true);
}
