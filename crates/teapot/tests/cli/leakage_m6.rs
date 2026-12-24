//! Clearance credential leakage checks for M6 (bn-1rlz).
//!
//! A real engine is stopped while its production capture writer, clearance
//! manager and manual-browser capture seam acquire three distinctive values.
//! The same manager then applies that exact durable record through
//! [`SessionSend`] to a real TLS peer. The peer must observe every value, while
//! the clearance-provenance flow, every live CLI output/export, every audit
//! row, the trace log, config and every non-database file must not. The
//! database and its WAL/SHM are the intended private credential store and the
//! only files excluded from the content sweep; blobs are always inspected.

use std::collections::BTreeMap;
#[cfg(feature = "impersonate")]
use std::fmt::Write as _;
use std::fs;
#[cfg(feature = "impersonate")]
use std::io::{Read as _, Write as _};
#[cfg(feature = "impersonate")]
use std::net::TcpStream;
#[cfg(feature = "impersonate")]
use std::net::{IpAddr, Ipv4Addr};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::TlsAcceptor;
use teapot_core::challenge::Challenge;
use teapot_core::codec::event::Event;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step as ReadStep};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    ConnectionFacts, ConnectionId, Destination, FlowId, Headers, HttpVersion, Origin, Provenance,
    Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{EgressIdentity, TransportGeneration};
use teapot_engine::allocator::Allocator;
use teapot_engine::ca::authority::CERT_MODE;
use teapot_engine::ca::authority::{CaSubject, CertificateAuthority};
use teapot_engine::ca::mint::RingKeys;
use teapot_engine::ca::resolver::{Minter, MinterParts};
use teapot_engine::ca::serial::OsRandom;
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clearance::FixedEgress;
use teapot_engine::clearance::capture::{CaptureSession, ManualCapture};
use teapot_engine::clock::{SharedClock, SystemClock};
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::provenance::{FlowProvenance, ListenerRole};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send};
use teapot_engine::runtime::RuntimeSettings;
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::dial::TcpDialer;
use teapot_engine::upstream::resolve::{PinTable, PinnedFirst};
use teapot_engine::upstream::system_resolver::SystemResolver;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::Challenge as ChallengeConfig;
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};
use crate::leakage_m4::{forms, squash};
use crate::macros_run::World;
#[cfg(feature = "impersonate")]
use teapot_test_support::sock::bounded_within;

const HOST: &str = "clearance-leak.example.test";
const COOKIE: &str = "LK6-clearance-cookie-7e4a1f9c2b8d6035";
const AGENT: &str = "LK6-clearance-agent-8c3e5a1d7b9f2046";
const HINT: &str = "LK6-clearance-hint-6b2d8f4a0c1e7953";
const SURFACE_CANARY: &str = "m6-clearance-workflow-surface-canary";
const MARKERS: [(&str, &str); 3] = [
    ("clearance-cookie", COOKIE),
    ("clearance-user-agent", AGENT),
    ("clearance-client-hint", HINT),
];
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(3),
    head: Duration::from_secs(3),
    body_idle: Duration::from_secs(3),
};

/// Commands whose ordinary text and JSON output must never contain clearance
/// values. A new clearance-adjacent reporting surface belongs here.
const OUTPUTS: &[(&str, &[&str], &[i32])] = &[
    ("proxy status", &["proxy", "status"], &[0]),
    ("doctor", &["doctor"], &[0, 3]),
    ("config list", &["config", "list"], &[0]),
    ("projects verify", &["projects", "verify"], &[0, 3]),
    ("sessions list", &["sessions", "list"], &[0]),
    ("sessions show", &["sessions", "show", "alice"], &[0]),
    ("flows list", &["flows", "list"], &[0]),
    ("findings list", &["findings", "list"], &[0]),
    ("leads list", &["leads", "list"], &[0]),
    ("jobs list", &["jobs", "list"], &[0]),
    ("checks list", &["checks", "list"], &[0]),
];

fn leaks(text: &str) -> Vec<String> {
    let squashed = squash(text);
    let plain: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut found = Vec::new();
    for (role, marker) in MARKERS {
        for (form, needle) in forms(marker) {
            if text.contains(&needle) {
                found.push(format!("{role} ({form})"));
            }
        }
        let core = squash(marker);
        if squashed.contains(&core) || plain.contains(&core) {
            found.push(format!("{role} (letters and digits only)"));
        }
    }
    found.sort();
    found.dedup();
    found
}

fn assert_clean(label: &str, text: &str) {
    let found = leaks(text);
    assert!(found.is_empty(), "{label} leaked {found:?}:\n{text}");
}

fn identity() -> EgressIdentity {
    EgressIdentity::direct(
        TransportGeneration::parse("61616161616161616161616161616161").expect("generation"),
        UpstreamBackend::Native,
    )
}

fn stop(world: &World) {
    let out = world.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
}

fn request_head(capability: &str, port: u16) -> teapot_core::codec::head::Head {
    let raw = format!(
        "GET https://{HOST}:{port}/credential-use HTTP/1.1\r\nHost: {HOST}:{port}\r\nX-Teapot-Capture: {capability}\r\nUser-Agent: {AGENT}\r\nCookie: cf_clearance={COOKIE}\r\nSec-CH-UA: {HINT}\r\n\r\n"
    );
    let mut reader = MessageReader::requests(Limits::default());
    match reader.feed(raw.as_bytes()) {
        ReadStep::Event {
            event: Event::Head(head),
            ..
        } => *head,
        other => panic!("manual capture request head: {other:?}"),
    }
}

fn tls_peer(clock: SharedClock) -> (SocketAddr, mpsc::Receiver<Vec<u8>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("TLS peer listener");
    let address = listener.local_addr().expect("TLS peer address");
    let listener = asupersync::net::TcpListener::from_std(listener).expect("async TLS listener");
    let ca = CertificateAuthority::generate(
        &CaSubject::new("clearance leakage acceptance"),
        &RingKeys::ecdsa_p256(),
        &OsRandom,
        clock.now_utc(),
    )
    .expect("TLS peer CA");
    let minter = Arc::new(Minter::new(Arc::new(ca), MinterParts::production(clock)));
    let mut server = minter.base_server_config().expect("TLS peer config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::new(server);
    let (request_tx, request_rx) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("TLS peer runtime");
        runtime.block_on(async move {
            let (stream, remote) = listener.accept().await.expect("TLS peer accept");
            assert!(remote.ip().is_loopback());
            let mut stream = acceptor.accept(stream).await.expect("TLS peer handshake");
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut piece).await.expect("TLS peer read");
                assert_ne!(read, 0, "credential-bearing request head ended early");
                request.extend_from_slice(&piece[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .expect("TLS peer response");
            request_tx.send(request).expect("return TLS peer request");
        });
    });
    (address, request_rx, peer)
}

fn replay(
    clock: SharedClock,
    address: SocketAddr,
    capture: teapot_store::budget::CaptureHandle,
) -> ReplayClient<PinnedFirst<SystemResolver>, TcpDialer> {
    let gate = Arc::new(Gate::unbound(
        GateSettings {
            required: false,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse(HOST).expect("clearance host scope")),
        Ok(true)
    );
    gate.scope().replace(scope);
    let mut pins = PinTable::new();
    pins.pin(HOST, vec![address.ip()]);
    let resolver = Arc::new(PinnedFirst::new(pins, SystemResolver));
    let settings = ConnSettings::new(Duration::from_secs(3), Duration::from_secs(3));
    let parts = RelayParts::new(Arc::clone(&gate), Vec::new());
    let mut parts = parts;
    parts.tls = Some(
        UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("system trust roots"),
    );
    parts.insecure = InsecurePolicy::everywhere();
    let connector = parts.connector(&clock, &resolver, &Arc::new(TcpDialer), &settings);
    let stop = StopController::new((*gate).clone(), clock.clone());
    ReplayClient::new(ReplayParts {
        connector: Arc::new(connector),
        window: Window::new((*gate).clone(), stop, clock.clone(), TIME),
        gate: (*gate).clone(),
        allocator: Allocator::off(),
        capture: Some(capture),
        bus: EventBus::new(BusConfig::default(), Counters::shared()),
        clock,
        settings: ReplaySettings::new(TIME),
    })
}

fn clearance_send(address: SocketAddr) -> Send {
    let authority = format!("{HOST}:{}", address.port());
    let mut headers = Headers::new();
    headers.push("host", authority.as_bytes());
    headers.push("x-leakage-workflow", "clearance-applied");
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from("GET"),
                    target: WireBytes::from("/credential-use"),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: Vec::new(),
                timing: Timing::starting(OffsetDateTime::now_utc()),
            }),
            body: None,
        },
        Destination {
            scheme: Scheme::Https,
            host: HOST.to_owned(),
            port: address.port(),
        },
        None,
    );
    send.origin = Origin::Replay;
    send
}

/// Acquire through the production manual-capture seam and apply the exact
/// record through the production session/replay path. Returns the resulting
/// clearance-provenance flow id.
#[allow(
    clippy::too_many_lines,
    reason = "one acquisition, application and peer-observation workflow is clearest together"
)]
fn capture_and_use_clearance(world: &World) -> u64 {
    let dir = ProjectDir::new(world.project());
    let acquired = dir.acquire("leakage-m6-workflow").expect("project lock");
    let clock = SystemClock::shared();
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
            clock: Arc::new(OffsetDateTime::now_utc),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("capture supervisor");
    let capture = supervisor.handle();
    let clearances = teapot_engine::clearance::start(&dir, capture.clone(), clock.clone());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));

    let config = ChallengeConfig {
        clearance_cookies: Some(BTreeMap::from([(
            "cloudflare".to_owned(),
            vec!["cf_clearance".to_owned()],
        )])),
        ..ChallengeConfig::default()
    };
    let manual = ManualCapture::new(clearances.clone(), &config).expect("manual capture config");
    let (manual, capability) = manual.arm(Duration::ZERO).expect("capture capability");
    let facts = ConnectionFacts {
        id: Some(ConnectionId(6161)),
        client_addr: Some("127.0.0.1:56161".parse().expect("client address")),
        listener_addr: Some("127.0.0.1:46161".parse().expect("listener address")),
        ..ConnectionFacts::default()
    };
    let session = CaptureSession::for_operator(&facts).expect("operator browser session");
    let destination = Destination {
        scheme: Scheme::Https,
        host: HOST.to_owned(),
        port: 443,
    };
    let provenance = FlowProvenance::from_listener(ListenerRole::Main);
    let mut head = request_head(capability.header_value(), destination.port);
    manual.authorize_head(&facts, &mut head, Duration::ZERO);
    manual.note_challenge(
        &destination,
        &provenance,
        &Challenge {
            vendor: "cloudflare".to_owned(),
            signature_id: "m6-leakage-workflow".to_owned(),
        },
        &session,
        Duration::ZERO,
    );
    let earned_at = clock.now_utc();
    let request = head.into_request(Timing::starting(earned_at));
    let notice = manual
        .observe_request(
            &destination,
            &provenance,
            &request,
            &session,
            Duration::ZERO,
            earned_at,
            teapot_engine::clearance::AlpnOffer::Http1,
        )
        .expect("capture marker-bearing clearance")
        .expect("capture notice");
    assert_eq!(notice.host(), HOST);

    let conn = teapot_store::open::open_read(&dir).expect("read store");
    let stored = teapot_store::clearances::load(&conn, HOST)
        .expect("load clearance")
        .expect("clearance present");
    assert_eq!(
        stored.cookies["cf_clearance"].expose_secret(),
        COOKIE,
        "the leakage check must not be vacuous"
    );
    assert_eq!(stored.user_agent.expose_secret(), AGENT);
    assert_eq!(stored.client_hints["sec-ch-ua"].expose_secret(), HINT);

    let (address, request_rx, peer) = tls_peer(clock.clone());
    let replay = replay(clock.clone(), address, capture);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_clearances(clearances);
    let outbound = clearance_send(address);
    let runtime = teapot_engine::runtime::build(RuntimeSettings::new(1)).expect("send runtime");
    let result = runtime.runtime.block_on(async move {
        let cx = asupersync::Cx::current().expect("send context");
        sender
            .send(&cx, SessionRequest::new(outbound, None))
            .await
            .expect("clearance-bearing session send")
    });
    let hop = result.replayed.hops.first().expect("one clearance hop");
    assert_eq!(hop.status, Some(200), "{result:?}");
    let flow = hop.flow.expect("captured clearance flow").0;
    let request = request_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("TLS peer received credential-bearing request");
    peer.join().expect("TLS peer");
    let request = String::from_utf8(request).expect("peer request UTF-8");
    for (role, marker) in MARKERS {
        assert!(
            request.contains(marker),
            "{role} never reached the authorized TLS peer: {request}"
        );
    }

    supervisor.shutdown().expect("capture supervisor shutdown");
    let captured = FlowReader::open(&dir)
        .expect("clearance flow reader")
        .get(FlowId(flow))
        .expect("read clearance flow")
        .expect("durable clearance flow");
    assert_eq!(captured.provenance, Provenance::Clearance, "{captured:?}");
    let stored_flow = format!("{captured:?}");
    for (role, marker) in MARKERS {
        assert!(
            stored_flow.contains(marker),
            "{role} was not retained in the authorized private flow store"
        );
    }
    drop(acquired);
    flow
}

fn restart(world: &World) {
    restart_with(world, &[]);
}

fn restart_with(world: &World, more: &[&str]) {
    let pass = world.pass_path();
    let pass = pass.to_string_lossy();
    let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
    args.extend(["--pass", &pass]);
    args.extend(more);
    let (exit, value) = world.json(&args);
    assert_eq!(exit, 0, "{value:#}");
}

fn install_surface_witnesses(world: &World) {
    let script = format!(
        r#"local t = require("teapot")
t.check.passive{{
  id = "m6.clearance-workflow", title = "Clearance workflow witness", severity = "info",
  profile = "quick", methods = {{ "GET" }},
  run = function(flow)
    return {{ detail = {{ witness = "{SURFACE_CANARY}" }} }}
  end,
}}
"#
    );
    fs::write(
        world
            .root()
            .join("config/teapot/scripts/m6-clearance-workflow.lua"),
        script,
    )
    .expect("surface witness script");
}

fn plant_surface_lead(world: &World, flow: u64) {
    let dir = ProjectDir::new(world.project());
    let acquired = dir.acquire("m6-leakage-lead").expect("project lock");
    let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("write store");
    let raised = teapot_store::leads::raise(
        &mut conn,
        &teapot_store::leads::NewLead {
            rule: "m6.clearance-lead".to_owned(),
            shape_key: format!("GET https://{HOST}/credential-use"),
            host: HOST.to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: "/credential-use".to_owned(),
            point: None,
            title: "Clearance workflow lead".to_owned(),
            detail: serde_json::json!({"witness": SURFACE_CANARY}),
            weight: 3,
            follow_up: Some(format!("teapot flows show {flow}")),
            source: teapot_core::findings::LeadSource::Lua,
            flows: vec![FlowId(flow)],
            at: OffsetDateTime::now_utc(),
        },
    )
    .expect("raise workflow lead");
    assert!(raised.new && raised.flows_linked == 1, "{raised:?}");
}

fn assert_non_vacuous_surfaces(world: &World, flow: u64) {
    let (exit, scoped) = world.json(&["scope", "add", HOST]);
    assert_eq!(exit, 0, "{scoped:#}");
    let flow_id = flow;
    let flow = flow.to_string();
    let (exit, checks) = world.json(&["checks", "show", "m6.clearance-workflow"]);
    assert_eq!(exit, 0, "{checks:#}");
    assert_eq!(checks["check"]["id"], "m6.clearance-workflow", "{checks:#}");
    assert_clean("workflow check", &checks.to_string());

    let (exit, scan) = world.json(&["scan", "start", &flow, "--passive", "--wait"]);
    assert!(matches!(exit, 0 | 3), "{scan:#}");
    assert_clean("passive workflow scan", &scan.to_string());

    let check_ids = vec!["m6.clearance-workflow".to_owned()];
    let stored_findings = teapot_store::findings::list(
        &world.store(),
        &teapot_store::findings::FindingQuery {
            checks: &check_ids,
            ..teapot_store::findings::FindingQuery::default()
        },
    )
    .expect("workflow findings");
    let finding = stored_findings.first().expect("workflow finding row");
    assert!(
        finding.detail.to_string().contains(SURFACE_CANARY),
        "{finding:?}"
    );
    let evidence = teapot_store::findings::evidence(&world.store(), finding.id, 100)
        .expect("workflow finding evidence");
    assert!(
        evidence.iter().any(|row| row.flow == Some(FlowId(flow_id))),
        "finding does not reference marker-bearing flow {flow_id}: {evidence:?}"
    );
    let finding_id = finding.id.to_string();
    let (exit, findings) = world.json(&["findings", "show", &finding_id]);
    assert_eq!(exit, 0, "{findings:#}");
    assert!(
        findings.to_string().contains(SURFACE_CANARY),
        "{findings:#}"
    );
    assert_clean("workflow findings", &findings.to_string());

    let (exit, leads) = world.json(&["leads", "list", "--wait"]);
    assert_eq!(exit, 0, "{leads:#}");
    assert!(
        leads.to_string().contains("m6.clearance-lead"),
        "marker-bearing flow produced no lead: {leads:#}"
    );
    assert_clean("workflow leads", &leads.to_string());
    let stored_leads = teapot_store::leads::list(
        &world.store(),
        &teapot_store::leads::LeadQuery {
            rule: Some("m6.clearance-lead"),
            ..teapot_store::leads::LeadQuery::default()
        },
    )
    .expect("workflow leads");
    let lead = stored_leads.first().expect("workflow lead row");
    assert!(lead.detail.to_string().contains(SURFACE_CANARY), "{lead:?}");
    let lead_flows =
        teapot_store::leads::flows_of(&world.store(), lead.id).expect("workflow lead flows");
    assert!(
        lead_flows.contains(&FlowId(flow_id)),
        "lead does not reference marker-bearing flow {flow_id}: {lead_flows:?}"
    );
    let lead_id = lead.id.to_string();
    let (exit, lead_page) = world.json(&["leads", "show", &lead_id]);
    assert_eq!(exit, 0, "{lead_page:#}");
    assert!(
        lead_page.to_string().contains(SURFACE_CANARY),
        "{lead_page:#}"
    );
    assert_clean("workflow lead page", &lead_page.to_string());

    let (exit, jobs) = world.json(&["jobs", "list"]);
    assert_eq!(exit, 0, "{jobs:#}");
    assert!(
        jobs.to_string().contains("scan"),
        "no scan job row: {jobs:#}"
    );
    assert!(
        jobs.to_string().contains(&flow),
        "job does not reference flow {flow}: {jobs:#}"
    );
    assert_clean("workflow jobs", &jobs.to_string());
}

fn checked(world: &World, label: &str, args: &[&str], exits: &[i32]) -> Output {
    let out = world.run(args);
    assert!(
        exits.contains(&code(&out)),
        "{label} {args:?}: exit {}\nstdout: {}\nstderr: {}",
        code(&out),
        stdout(&out),
        stderr(&out)
    );
    assert_clean(&format!("{label} stdout"), &stdout(&out));
    assert_clean(&format!("{label} stderr"), &stderr(&out));
    out
}

fn assert_files_clean_and_private(world: &World) {
    let root = world.root();
    let store = world.project().join(".teapot");
    crate::engine_log::settled(|| world.json(&["proxy", "status"]).1);
    let mut logs = 0;
    let mut checked_modes = 0;
    for path in crate::kill::walk(root) {
        let relative = path.strip_prefix(root).expect("under root");
        let metadata = fs::symlink_metadata(&path).expect("metadata");
        let owned = ["p/.teapot", "data/teapot", "state/teapot"]
            .iter()
            .any(|prefix| relative.starts_with(prefix));
        if owned && !metadata.file_type().is_symlink() {
            let mode = metadata.permissions().mode() & 0o777;
            if relative == Path::new("data/teapot/ca/teapot-ca.pem") {
                assert_eq!(mode, CERT_MODE, "{}", relative.display());
            } else if metadata.is_dir() {
                assert_eq!(mode, 0o700, "directory {}", relative.display());
            } else if metadata.is_file() {
                assert_eq!(mode, 0o600, "file {}", relative.display());
            }
            checked_modes += 1;
        }
        if !metadata.is_file() {
            continue;
        }
        let name = path.file_name().map(|name| name.to_string_lossy());
        if name
            .as_deref()
            .is_some_and(|name| name.starts_with("project.db"))
            && path.parent() == Some(store.as_path())
        {
            continue;
        }
        let text = String::from_utf8_lossy(&fs::read(&path).expect("read file")).into_owned();
        if relative.starts_with("state/teapot/logs") {
            logs += text.lines().count();
        }
        assert_clean(&relative.display().to_string(), &text);
    }
    assert!(logs > 10, "trace log is unexpectedly empty ({logs} lines)");
    assert!(checked_modes > 5, "no meaningful private-mode sweep ran");
    let config = fs::read_to_string(store.join("config.toml")).expect("config");
    assert_clean("config.toml", &config);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the acceptance case enumerates every live output and file surface in one workflow"
)]
fn clearance_values_stay_in_the_private_store() {
    let world = World::with_log(&[], Some("trace"));
    stop(&world);
    let flow = capture_and_use_clearance(&world);
    plant_surface_lead(&world, flow);
    install_surface_witnesses(&world);
    restart(&world);
    assert_non_vacuous_surfaces(&world, flow);

    // Health proves the engine loaded the planted record while exposing only
    // a count, never its values.
    let status = checked(
        &world,
        "proxy status json count",
        &["proxy", "status", "--json"],
        &[0],
    );
    let status: serde_json::Value =
        serde_json::from_str(stdout(&status).trim()).expect("status JSON");
    assert_eq!(status["proxy"]["health"]["clearances"], 1, "{status:#}");

    let mut outputs = 1;
    for (label, args, exits) in OUTPUTS {
        checked(&world, label, args, exits);
        let mut json = args.to_vec();
        json.push("--json");
        checked(&world, &format!("{label} json"), &json, exits);
        outputs += 2;
    }

    let flow = flow.to_string();
    let raw_received = checked(
        &world,
        "clearance raw request received",
        &[
            "flows",
            "export",
            &flow,
            "--as",
            "raw",
            "--part",
            "request-received",
            "--no-redact",
            "--json",
        ],
        &[1],
    );
    let raw_received: serde_json::Value =
        serde_json::from_str(stderr(&raw_received).trim()).expect("raw received error JSON");
    assert_eq!(
        raw_received["error"]["reason"], "no-such-part",
        "{raw_received:#}"
    );
    assert_eq!(
        raw_received["error"]["message"],
        format!("flow {flow} has no captured head"),
        "{raw_received:#}"
    );
    outputs += 1;
    for (label, args) in [
        ("clearance flow show", vec!["flows", "show", &flow]),
        (
            "clearance flow show json",
            vec!["flows", "show", &flow, "--json"],
        ),
        (
            "clearance raw request sent",
            vec![
                "flows",
                "export",
                &flow,
                "--as",
                "raw",
                "--part",
                "request",
                "--no-redact",
            ],
        ),
        (
            "clearance curl export",
            vec!["flows", "export", &flow, "--as", "curl", "--no-redact"],
        ),
        (
            "clearance httpie export",
            vec!["flows", "export", &flow, "--as", "httpie", "--no-redact"],
        ),
        (
            "clearance HAR export",
            vec!["flows", "export", &flow, "--as", "har"],
        ),
        (
            "clearance HAR no-redact export",
            vec!["flows", "export", &flow, "--as", "har", "--no-redact"],
        ),
    ] {
        checked(&world, label, &args, &[0]);
        outputs += 1;
    }
    for (label, file, extra) in [
        ("clearance HAR file", "clearance.har", Vec::new()),
        (
            "clearance HAR no-redact file",
            "clearance-full.har",
            vec!["--no-redact"],
        ),
    ] {
        let mut args = vec!["flows", "export", &flow, "--output", file];
        args.extend(extra);
        checked(&world, label, &args, &[0]);
        let path = world.root().join(file);
        assert_eq!(
            fs::metadata(&path)
                .expect("HAR output")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "{label}"
        );
        assert_clean(label, &fs::read_to_string(path).expect("HAR text"));
        outputs += 1;
    }
    for format in ["json", "sarif", "markdown"] {
        checked(
            &world,
            &format!("findings {format} export"),
            &[
                "findings",
                "export",
                "--as",
                format,
                "--state",
                "all",
                "--bodies",
                "--no-redact",
            ],
            &[0],
        );
        outputs += 1;
    }

    // bn-nfl4: the listing and the one-host view print the recorded offer,
    // never a credential.
    for (label, args) in [
        ("clearances list", vec!["clearances", "list"]),
        ("clearances list json", vec!["clearances", "list", "--json"]),
        ("clearances show", vec!["clearances", "show", HOST]),
        (
            "clearances show json",
            vec!["clearances", "show", HOST, "--json"],
        ),
    ] {
        let out = checked(&world, label, &args, &[0]);
        assert!(
            stdout(&out).contains("http/1.1"),
            "{label}: {}",
            stdout(&out)
        );
        outputs += 1;
    }
    let dropped = checked(
        &world,
        "clearances drop",
        &["clearances", "drop", HOST, "--json"],
        &[0],
    );
    let dropped: serde_json::Value =
        serde_json::from_str(stdout(&dropped).trim()).expect("drop JSON");
    assert_eq!(dropped["clearance"]["dropped"], true, "{dropped:#}");
    outputs += 1;
    assert!(
        outputs >= 20,
        "too few output forms were searched: {outputs}"
    );

    let _ = world.audited("clearances.drop", 1);
    let audit = teapot_store::audit::recent(&world.store(), 10_000).expect("all audit rows");
    assert!(
        audit.iter().any(|row| row.command == "clearances.drop"),
        "clearances.drop was not audited"
    );
    assert!(
        audit.iter().any(|row| row.command == "findings.export"),
        "the audited findings export workflow produced no audit row"
    );
    for row in audit {
        assert_clean("audit row", &format!("{row:?}"));
    }
    assert_files_clean_and_private(&world);
}

#[cfg(feature = "impersonate")]
struct CommandContainment {
    world: World,
    denied: TcpListener,
    url: String,
    flow: String,
}

#[cfg(feature = "impersonate")]
impl CommandContainment {
    fn new() -> Self {
        // The ungated peer is bound with the testbed, on its number (bn-2a1jg).
        let (world, denied) = World::new_beside(&[], IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        stop(&world);
        let port = world.testbed().http_addr().port();
        denied
            .set_nonblocking(true)
            .expect("nonblocking denied peer");

        let config_path = world.project().join(".teapot/config.toml");
        let mut config = fs::read_to_string(&config_path).expect("project config");
        let _ = write!(
            config,
            "\n[hosts]\n\"{HOST}\" = \"127.0.0.1\"\n\n[upstream.backend]\n\"{HOST}\" = \"impersonate\"\n"
        );
        fs::write(&config_path, config).expect("impersonate containment config");
        fs::write(
            world
                .root()
                .join("config/teapot/scripts/m6-containment.lua"),
            r#"local t = require("teapot")
t.check.active{
  id = "m6.containment", title = "M6 containment", severity = "info", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("m6"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
"#,
        )
        .expect("containment check");
        world.macro_file(
            "m6-containment",
            &format!(
                r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{HOST}:{port}/hello"
headers = [["X-Containment-Path", "{PATH_MARKER}"]]
"#
            ),
        );
        restart(&world);
        let (exit, scoped) = world.json(&["scope", "add", HOST]);
        assert_eq!(exit, 0, "{scoped:#}");

        let url = format!("http://{HOST}:{port}/hello?page=base");
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"m6"}},"entries":[
{{"startedDateTime":"2026-11-26T12:00:00Z","request":{{"method":"GET","url":"{url}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"{HOST}:{port}"}},{{"name":"X-Containment-Path","value":"{PATH_MARKER}"}},{{"name":"X-Noise","value":"remove-me"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{"name":"Content-Type","value":"text/plain"}}],"bodySize":2,"content":{{"size":2,"mimeType":"text/plain","text":"ok"}}}}}}]}}}}"#
        );
        let file = world.root().join("m6-containment.har");
        fs::write(&file, har).expect("containment HAR");
        let (exit, imported) = world.json(&["flows", "import", &file.to_string_lossy()]);
        assert_eq!(exit, 0, "{imported:#}");
        let flow = imported["import"]["last_flow"]
            .as_u64()
            .expect("imported flow")
            .to_string();

        Self {
            world,
            denied,
            url,
            flow,
        }
    }

    fn listener(&self) -> SocketAddr {
        let (exit, status) = self.world.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        status["proxy"]["engine"]["listener"]
            .as_str()
            .expect("proxy listener")
            .parse()
            .expect("proxy listener address")
    }

    fn assert_denied_peer_untouched(&self) {
        let error = self
            .denied
            .accept()
            .expect_err("ungated peer received a connection");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    fn flow_ids(&self) -> std::collections::BTreeSet<u64> {
        let conn = self.world.store();
        let mut stmt = conn
            .prepare("SELECT id FROM flows ORDER BY id")
            .expect("prepare containment flow ids");
        let ids = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .expect("query containment flow ids")
            .collect::<Result<Vec<_>, _>>()
            .expect("read containment flow ids");
        ids.into_iter()
            .map(|id| u64::try_from(id).expect("nonnegative containment flow id"))
            .collect()
    }

    fn assert_new_flows(
        &self,
        command: &str,
        before: &std::collections::BTreeSet<u64>,
        expectation: BackendExpectation,
    ) {
        let after = self.flow_ids();
        let ids: Vec<_> = after.difference(before).copied().collect();
        assert!(!ids.is_empty(), "{command} recorded no resulting flows");
        let reader = FlowReader::open(&ProjectDir::new(self.world.project()))
            .expect("open containment flow reader");
        let mut backends = std::collections::BTreeSet::new();
        for id in ids {
            let flow = reader
                .get(FlowId(id))
                .unwrap_or_else(|error| panic!("read {command} flow {id}: {error}"))
                .unwrap_or_else(|| panic!("{command} flow {id} disappeared"));
            assert_eq!(
                flow.provenance,
                expectation.provenance(),
                "{command} flow {id} recorded the wrong policy provenance: {flow:#?}"
            );
            let backend = flow.connection.upstream_backend.unwrap_or_else(|| {
                panic!("{command} flow {id} did not record its selected backend: {flow:#?}")
            });
            backends.insert(backend);
            if matches!(
                expectation,
                BackendExpectation::AllImpersonate | BackendExpectation::Proxy
            ) {
                assert_eq!(
                    backend,
                    UpstreamBackend::Impersonate,
                    "{command} flow {id} bypassed ImpersonateBackend: {flow:#?}"
                );
            }
        }
        match expectation {
            BackendExpectation::AllImpersonate | BackendExpectation::Proxy => assert_eq!(
                backends,
                std::iter::once(UpstreamBackend::Impersonate).collect(),
                "{command} selected a backend outside the configured impersonate route"
            ),
            BackendExpectation::FingerprintTrial => assert_eq!(
                backends,
                [UpstreamBackend::Native, UpstreamBackend::Impersonate]
                    .into_iter()
                    .collect(),
                "{command} did not execute both sides of its fingerprint trial"
            ),
        }
    }

    fn command(&self, command: &str, args: &[&str], exits: &[i32]) -> serde_json::Value {
        let before = self.world.testbed().recorder().request_count();
        let flows_before = self.flow_ids();
        let (exit, value) = self.world.json(args);
        assert!(exits.contains(&exit), "{command}: exit {exit}: {value:#}");
        let after = self.world.testbed().recorder().request_count();
        assert!(
            after > before,
            "{command} reached no counting peer: {value:#}"
        );
        self.assert_denied_peer_untouched();
        let expectation = if command == "doctor" {
            BackendExpectation::FingerprintTrial
        } else {
            BackendExpectation::AllImpersonate
        };
        self.assert_new_flows(command, &flows_before, expectation);
        value
    }

    fn finding(&self) -> i64 {
        let checks = vec!["m6.containment".to_owned()];
        let rows = teapot_store::findings::list(
            &self.world.store(),
            &teapot_store::findings::FindingQuery {
                checks: &checks,
                ..teapot_store::findings::FindingQuery::default()
            },
        )
        .expect("containment findings");
        rows.last().expect("scan produced a finding").id
    }
}

#[cfg(feature = "impersonate")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackendExpectation {
    AllImpersonate,
    FingerprintTrial,
    Proxy,
}

#[cfg(feature = "impersonate")]
impl BackendExpectation {
    const fn provenance(self) -> Provenance {
        match self {
            Self::AllImpersonate | Self::FingerprintTrial => Provenance::Originated,
            Self::Proxy => Provenance::Relayed,
        }
    }
}

#[cfg(feature = "impersonate")]
const PATH_MARKER: &str = "m6-real-command-path";

#[cfg(feature = "impersonate")]
fn requests_send_case(lab: &mut CommandContainment) {
    let url = lab.url.clone();
    lab.command(
        "requests.send",
        &[
            "requests",
            "send",
            "GET",
            &url,
            "--header",
            &format!("X-Containment-Path: {PATH_MARKER}"),
        ],
        &[0],
    );
}

#[cfg(feature = "impersonate")]
fn flows_replay_case(lab: &mut CommandContainment) {
    let flow = lab.flow.clone();
    lab.command("flows.replay", &["flows", "replay", &flow], &[0]);
}

#[cfg(feature = "impersonate")]
fn scan_start_case(lab: &mut CommandContainment) {
    let flow = lab.flow.clone();
    lab.command(
        "scan.start",
        &[
            "scan",
            "start",
            &flow,
            "--checks",
            "m6.containment",
            "--wait",
            "--yes",
        ],
        &[0, 3],
    );
}

#[cfg(feature = "impersonate")]
fn fuzz_start_case(lab: &mut CommandContainment) {
    let flow = lab.flow.clone();
    lab.command(
        "fuzz.start",
        &[
            "fuzz",
            "start",
            &flow,
            "--at",
            "query:page",
            "--payloads",
            "range:1-1",
            "--baseline",
            "0",
            "--wait",
            "--yes",
        ],
        &[0, 3],
    );
}

#[cfg(feature = "impersonate")]
fn crawl_start_case(lab: &mut CommandContainment) {
    let url = lab.url.clone();
    lab.command(
        "crawl.start",
        &[
            "crawl",
            "start",
            &url,
            "--mode",
            "http",
            "--max-requests",
            "1",
            "--wait",
        ],
        &[0, 3],
    );
}

/// bn-32o40: a browser visit needs a Chromium, which this lab has none of
/// (CI neither): with `browser.path` naming no file, the visit is refused
/// before any job or browser and nothing reaches a peer. Its requests go
/// through the job listener as a browser crawl's do (`browser_visit.rs`
/// runs it with a real Chromium).
#[cfg(feature = "impersonate")]
fn browser_visit_case(lab: &mut CommandContainment) {
    let url = lab.url.clone();
    let missing = lab.world.project().join("no-chromium-here");
    let missing = missing.to_str().expect("utf-8 path");
    let (exit, value) = lab.world.json(&["config", "set", "browser.path", missing]);
    assert_eq!(exit, 0, "{value:#}");
    let before = lab.world.testbed().recorder().request_count();
    let flows_before = lab.flow_ids();
    let (exit, value) = lab.world.json(&[
        "browser",
        "visit",
        &url,
        "--session",
        "none",
        "--timeout",
        "5",
    ]);
    assert_ne!(exit, 0, "{value:#}");
    assert!(value["error"]["reason"].is_string(), "{value:#}");
    assert_eq!(
        lab.world.testbed().recorder().request_count(),
        before,
        "a refused visit emitted traffic"
    );
    assert_eq!(
        lab.flow_ids(),
        flows_before,
        "a refused visit recorded a flow"
    );
    lab.assert_denied_peer_untouched();
    let (exit, value) = lab.world.json(&["config", "unset", "browser.path"]);
    assert_eq!(exit, 0, "{value:#}");
}

#[cfg(feature = "impersonate")]
fn flows_race_case(lab: &mut CommandContainment) {
    let flow = lab.flow.clone();
    let before = lab.world.testbed().recorder().request_count();
    let (exit, value) = lab
        .world
        .json(&["flows", "race", &flow, "--times", "2", "--once", "--yes"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "race-aborted", "{value:#}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("requires the native upstream backend")),
        "{value:#}"
    );
    assert_eq!(
        lab.world.testbed().recorder().request_count(),
        before,
        "unsupported impersonate race emitted traffic"
    );
    lab.assert_denied_peer_untouched();
}

#[cfg(feature = "impersonate")]
fn flows_minimise_case(lab: &mut CommandContainment) {
    let flow = lab.flow.clone();
    lab.command(
        "flows.minimise",
        &[
            "flows",
            "minimise",
            &flow,
            "--keep",
            "status:200",
            "--max-requests",
            "2",
            "--yes",
        ],
        &[0, 3],
    );
}

/// bn-2bvs: a small run (four candidates, batches of two, one halving).
#[cfg(feature = "impersonate")]
fn params_discover_case(lab: &mut CommandContainment) {
    let flow = lab.flow.clone();
    lab.command(
        "params.discover",
        &[
            "params",
            "discover",
            &flow,
            "--class",
            "query",
            "--max-candidates",
            "4",
            "--batch-size",
            "2",
            "--max-depth",
            "1",
            "--methods",
            "all",
            "--yes",
        ],
        &[0, 3],
    );
}

/// bn-1hvi: a flow to the containment route carrying a bearer token (the
/// testbed's own; it signs nothing real). `/hello` reads no token, so the
/// controls cannot tell accepted from refused: nine control sends, every
/// one through the configured impersonate route, then exit 3.
#[cfg(feature = "impersonate")]
fn token_attack_case(lab: &mut CommandContainment) {
    let (flow, token) = token_flow(lab, "m6-containment");
    let value = lab.command(
        "token.attack",
        &["token", "attack", &flow, "--accept-status", "200"],
        &[3],
    );
    assert_eq!(value["attacked"]["sent"], 9, "{value:#}");
    assert!(!value.to_string().contains(&token), "{value:#}");
}

/// bn-2r2w: `token edit --apply` and `token sign --apply` send one replay
/// of the same flow with the made token in place, through the configured
/// impersonate route. The answer holds no token: neither the made one nor
/// the one taken from the flow, nor the signing key.
#[cfg(feature = "impersonate")]
fn token_edit_case(lab: &mut CommandContainment) {
    let (flow, token) = token_flow(lab, "m6-containment-edit");
    let value = lab.command(
        "token.edit",
        &[
            "token",
            "edit",
            "--apply",
            &flow,
            "--set",
            "/role=\"admin\"",
            "--yes",
        ],
        &[0],
    );
    assert_eq!(value["token"]["applied"]["outcome"], "sent", "{value:#}");
    assert_eq!(value["token"]["applied"]["sent"], 1, "{value:#}");
    assert!(!value.to_string().contains(&token), "{value:#}");
}

#[cfg(feature = "impersonate")]
fn token_sign_case(lab: &mut CommandContainment) {
    use teapot_testbed::endpoints::app::jwt::PUBLIC_TEST_STRONG_SECRET;
    let (flow, token) = token_flow(lab, "m6-containment-sign");
    let key = lab.world.root().join("m6-containment-key.txt");
    fs::write(&key, PUBLIC_TEST_STRONG_SECRET).expect("key file");
    let key_arg = format!("@{}", key.to_string_lossy());
    let value = lab.command(
        "token.sign",
        &[
            "token",
            "sign",
            "--apply",
            &flow,
            "--set",
            "/role=\"admin\"",
            "--key",
            &key_arg,
            "--yes",
        ],
        &[0],
    );
    assert_eq!(value["token"]["applied"]["outcome"], "sent", "{value:#}");
    assert_eq!(value["token"]["applied"]["sent"], 1, "{value:#}");
    let text = value.to_string();
    assert!(!text.contains(&token), "{value:#}");
    assert!(!text.contains(PUBLIC_TEST_STRONG_SECRET), "{value:#}");
}

/// Imports a flow to the containment route carrying a bearer token for
/// `subject`, and returns the flow id and the token. Each case needs its own
/// subject: a token an earlier case sent is held by the engine's masker, so
/// a second import of it is stored withheld.
#[cfg(feature = "impersonate")]
fn token_flow(lab: &CommandContainment, subject: &str) -> (String, String) {
    use teapot_testbed::endpoints::app::challenge::FIXED_NOW;
    use teapot_testbed::endpoints::app::jwt::{PUBLIC_TEST_STRONG_SECRET, issue};
    let token = issue(PUBLIC_TEST_STRONG_SECRET, subject, "user", FIXED_NOW);
    let port = lab.world.testbed().http_addr().port();
    let url = format!("http://{HOST}:{port}/hello?page=token");
    let har = serde_json::json!({"log": {"version": "1.2", "creator": {"name": "m6"}, "entries": [{
        "startedDateTime": "2026-11-26T12:00:00Z",
        "request": {"method": "GET", "url": url, "httpVersion": "HTTP/1.1", "bodySize": 0,
            "headers": [
                {"name": "Host", "value": format!("{HOST}:{port}")},
                {"name": "X-Containment-Path", "value": PATH_MARKER},
                {"name": "Authorization", "value": format!("Bearer {token}")}
            ]},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
            "bodySize": 2, "content": {"size": 2, "mimeType": "text/plain", "text": "ok"}}
    }]}});
    let file = lab.world.root().join("m6-containment-token.har");
    fs::write(&file, har.to_string()).expect("token HAR");
    let (exit, imported) = lab
        .world
        .json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{imported:#}");
    let flow = imported["import"]["last_flow"]
        .as_u64()
        .expect("imported flow")
        .to_string();
    (flow, token)
}

#[cfg(feature = "impersonate")]
fn findings_repro_case(lab: &mut CommandContainment) {
    let finding = lab.finding().to_string();
    lab.command(
        "findings.repro",
        &["findings", "repro", &finding, "--verify", "--yes"],
        &[0, 3],
    );
}

#[cfg(feature = "impersonate")]
fn macros_run_case(lab: &mut CommandContainment) {
    lab.command(
        "macros.run",
        &[
            "macros",
            "run",
            "m6-containment",
            "--session",
            "none",
            "--yes",
        ],
        &[0],
    );
}

#[cfg(feature = "impersonate")]
fn macros_verify_case(lab: &mut CommandContainment) {
    lab.command(
        "macros.verify",
        &[
            "macros",
            "verify",
            "m6-containment",
            "--session",
            "none",
            "--yes",
        ],
        &[0, 3],
    );
}

#[cfg(feature = "impersonate")]
fn doctor_case(lab: &mut CommandContainment) {
    let url = lab.url.clone();
    let value = lab.command(
        "doctor",
        &["doctor", "--target", &url, "--fingerprint-trial"],
        &[0, 3],
    );
    assert!(value.to_string().contains("impersonate"), "{value:#}");
}

#[cfg(feature = "impersonate")]
fn proxy_path_case(lab: &CommandContainment) {
    let listener = lab.listener();
    let before = lab.world.testbed().recorder().request_count();
    let flows_before = lab.flow_ids();
    let stream = TcpStream::connect(listener).expect("proxy connection");
    let mut stream = bounded_within(stream, Duration::from_secs(10));
    let authority = lab
        .url
        .strip_prefix("http://")
        .and_then(|url| url.split('/').next())
        .expect("target authority");
    write!(
        stream,
        "GET {} HTTP/1.1\r\nHost: {authority}\r\nX-Containment-Path: {PATH_MARKER}\r\nConnection: close\r\n\r\n",
        lab.url
    )
    .expect("proxy request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("proxy response");
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    assert!(
        lab.world.testbed().recorder().request_count() > before,
        "proxy path reached no counting peer"
    );
    lab.assert_denied_peer_untouched();
    lab.assert_new_flows("proxy", &flows_before, BackendExpectation::Proxy);
}

/// bn-2qgic: one proxied request for `url`, answered whole.
#[cfg(feature = "impersonate")]
fn proxied(listener: SocketAddr, method: &str, url: &str, headers: &str, body: &str) -> String {
    let stream = TcpStream::connect(listener).expect("proxy connection");
    let mut stream = bounded_within(stream, Duration::from_secs(30));
    let authority = url.split('/').nth(2).expect("authority");
    write!(
        stream,
        "{method} {url} HTTP/1.1\r\nHost: {authority}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("proxy request");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("proxy reply");
    String::from_utf8(reply).expect("UTF-8 reply")
}

/// bn-2qgic: POSTs with a body, over HTTP/1 and HTTP/2, one sent and the
/// others waiting for the host's one turn. The origin gets each with its own
/// secret alone: no other request's, no cookie an earlier answer set, and
/// nothing that names teapot. A POST for a port the pass does not list
/// reaches no peer.
#[cfg(feature = "impersonate")]
#[test]
fn queued_impersonate_posts_carry_only_their_own_secret_over_http1_and_http2() {
    const POSTS: usize = 4;
    let lab = CommandContainment::new();
    let world = &lab.world;
    let h2 = teapot_testbed::server::Testbed::start_with(teapot_testbed::server::Options {
        offer_h2: true,
        ..teapot_testbed::server::Options::default()
    })
    .expect("HTTP/2 testbed");
    let (http, https) = (world.testbed().http_addr(), h2.https_addr());
    stop(world);
    let pass = fs::read_to_string(world.pass_path()).expect("pass");
    let listed = pass.replace("ports = [", &format!("ports = [{}, ", https.port()));
    assert_ne!(pass, listed);
    fs::write(world.pass_path(), listed).expect("pass with the TLS port");
    let set = world.run(&["config", "set", "jobs.concurrency", "1"]);
    assert_eq!(code(&set), 0, "{}", stderr(&set));
    restart_with(world, &["--insecure"]);
    let listener = lab.listener();

    for (scheme, port, recorder) in [
        ("http", http.port(), world.testbed().recorder()),
        ("https", https.port(), h2.recorder()),
    ] {
        let posts_seen = || {
            let conns = recorder.connections();
            let targets = conns.iter().flat_map(|conn| &conn.targets);
            targets.filter(|t| t.starts_with("POST /echo")).count()
        };
        let origin = format!("{scheme}://{HOST}:{port}");
        let form = proxied(listener, "GET", &format!("{origin}/app/csrf/form"), "", "");
        assert!(form.contains("csrf_bind="), "sets a cookie: {form}");

        let (seen_before, flows_before) = (posts_seen(), lab.flow_ids());
        let first = recorder.hold_next_request("POST /echo");
        let secret = |n: usize| format!("m7-own-secret-{scheme}-{n}-end");
        let posting: Vec<_> = (0..POSTS)
            .map(|n| {
                let (url, secret) = (format!("{origin}/echo?n={n}"), secret(n));
                thread::spawn(move || {
                    let headers =
                        format!("Authorization: Bearer {secret}\r\nCookie: own={secret}\r\n");
                    proxied(listener, "POST", &url, &headers, &format!("body={secret}"))
                })
            })
            .collect();
        assert!(first.wait_entered(Duration::from_secs(30)), "one is sent");
        thread::sleep(Duration::from_millis(500));
        assert_eq!(posts_seen() - seen_before, 1, "{scheme}: the others wait");
        first.release();

        for (n, thread) in posting.into_iter().enumerate() {
            let reply = thread.join().expect("sender");
            let (head, echo) = reply.split_once("\r\n\r\n").expect("reply head");
            assert!(head.starts_with("HTTP/1.1 200"), "{reply}");
            assert_eq!(echo.matches(&secret(n)).count(), 2, "{scheme} {n}: {echo}");
            for other in (0..POSTS).filter(|other| *other != n) {
                assert!(!echo.contains(&secret(other)), "{scheme} {n}: {echo}");
            }
            assert!(!echo.contains("csrf_bind"), "{scheme} {n}: {echo}");
            assert!(!echo.to_lowercase().contains("teapot"), "{echo}");
            let body =
                teapot_testbed::server::RecordedBody::of(format!("body={}", secret(n)).as_bytes());
            let sha: String = body.sha256.iter().fold(String::new(), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            });
            assert!(echo.contains(&format!("body-sha256: {sha}")), "{echo}");
        }
        assert_eq!(
            posts_seen() - seen_before,
            POSTS,
            "{scheme}: each sent once"
        );
        lab.assert_new_flows("queued posts", &flows_before, BackendExpectation::Proxy);

        // The same name on a port the pass does not list.
        let unlisted = TcpListener::bind("127.0.0.1:0").expect("unlisted peer");
        let port = unlisted.local_addr().expect("address").port();
        let url = format!("{scheme}://{HOST}:{port}/echo");
        let refused = proxied(listener, "POST", &url, "", "never=sent");
        assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
        unlisted.set_nonblocking(true).expect("nonblocking");
        let error = unlisted.accept().expect_err("unlisted peer was reached");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }
    let conns = h2.recorder().connections();
    let tls: Vec<_> = conns.iter().filter(|c| c.tls && c.requests > 0).collect();
    assert!(!tls.is_empty(), "no request over TLS");
    assert!(tls.iter().all(|c| c.alpn.as_deref() == Some("h2")));
    lab.assert_denied_peer_untouched();
}

#[cfg(feature = "impersonate")]
struct CommandCase {
    command: &'static str,
    run: fn(&mut CommandContainment),
}

#[cfg(feature = "impersonate")]
const COMMAND_CASES: &[CommandCase] = &[
    CommandCase {
        command: "requests.send",
        run: requests_send_case,
    },
    CommandCase {
        command: "flows.replay",
        run: flows_replay_case,
    },
    CommandCase {
        command: "scan.start",
        run: scan_start_case,
    },
    CommandCase {
        command: "fuzz.start",
        run: fuzz_start_case,
    },
    CommandCase {
        command: "crawl.start",
        run: crawl_start_case,
    },
    CommandCase {
        command: "flows.race",
        run: flows_race_case,
    },
    CommandCase {
        command: "flows.minimise",
        run: flows_minimise_case,
    },
    // bn-2bvs.
    CommandCase {
        command: "params.discover",
        run: params_discover_case,
    },
    // bn-1hvi.
    CommandCase {
        command: "token.attack",
        run: token_attack_case,
    },
    // bn-2r2w.
    CommandCase {
        command: "token.edit",
        run: token_edit_case,
    },
    CommandCase {
        command: "token.sign",
        run: token_sign_case,
    },
    CommandCase {
        command: "findings.repro",
        run: findings_repro_case,
    },
    CommandCase {
        command: "macros.run",
        run: macros_run_case,
    },
    CommandCase {
        command: "macros.verify",
        run: macros_verify_case,
    },
    CommandCase {
        command: "doctor",
        run: doctor_case,
    },
    // bn-32o40.
    CommandCase {
        command: "browser.visit",
        run: browser_visit_case,
    },
];

#[cfg(feature = "impersonate")]
#[test]
fn every_registry_sender_executes_its_real_impersonate_command_path() {
    let sending: std::collections::BTreeSet<_> = teapot_api::commands::all()
        .expect("registry")
        .iter()
        .filter(|info| info.spec().sends)
        .map(teapot_api::registry::CommandInfo::name)
        .collect();
    let covered: std::collections::BTreeSet<_> =
        COMMAND_CASES.iter().map(|case| case.command).collect();
    assert_eq!(sending, covered, "add a real command-path containment case");

    let mut lab = CommandContainment::new();
    proxy_path_case(&lab);
    for case in COMMAND_CASES {
        (case.run)(&mut lab);
    }
}

#[cfg(feature = "impersonate")]
fn run_ignored_cli_acceptance_case(name: &str) {
    let output = teapot_test_support::role_command(name)
        .args(["--ignored", "--nocapture"])
        .env("RUST_TEST_THREADS", "1")
        .output()
        .unwrap_or_else(|error| panic!("run {name}: {error}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
        "{name} did not execute exactly one ignored real-browser acceptance case\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[cfg(feature = "impersonate")]
#[test]
#[ignore = "needs Playwright's Chromium; delegates to the canonical scan clearance recipe"]
fn real_chromium_scan_clearance_retry_cleanup_recipe_executes() {
    run_ignored_cli_acceptance_case(
        "crawl_browser::real_chromium_scan_captures_testbed_clearance_retries_once_and_cleans_up",
    );
}

#[cfg(feature = "impersonate")]
#[test]
#[ignore = "needs Playwright's Chromium; delegates to the canonical stop cleanup recipe"]
fn real_chromium_stop_cleanup_recipe_executes() {
    run_ignored_cli_acceptance_case(
        "crawl_browser::real_chromium_teapot_stop_during_clearance_solve_reaps_browser_and_closes_private_listener",
    );
}

#[cfg(feature = "impersonate")]
#[test]
#[ignore = "needs Playwright's Chromium; delegates to the canonical off-scope browser recipe"]
fn real_chromium_off_scope_browser_recipe_executes() {
    run_ignored_cli_acceptance_case(
        "crawl_browser::real_chromium_crawls_the_testbed_spa_as_alice_and_refuses_the_off_scope_fetch",
    );
}

#[test]
fn the_checker_finds_every_clearance_marker_form_and_not_placeholders() {
    for (role, marker) in MARKERS {
        for (form, sample) in forms(marker) {
            assert!(
                leaks(&sample).iter().any(|found| found.starts_with(role)),
                "{role} {form}: {sample:?}"
            );
        }
        let middle = marker.len() / 2;
        let split = format!("{}\\u001b[31m{}", &marker[..middle], &marker[middle..]);
        assert!(leaks(&split).iter().any(|found| found.starts_with(role)));
    }
    for clean in [
        "",
        "[REDACTED]",
        "[CLEARANCE REDACTED]",
        "clearances 1",
        "LK6-clearance-cookie-other",
    ] {
        assert!(leaks(clean).is_empty(), "false positive in {clean:?}");
    }
}
