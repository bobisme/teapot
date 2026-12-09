//! Lab tests of the intercept stage: pause, resume, edit, drop, disconnect.
//!
//! Through the production HTTP/1 loop on the virtual network, with a real
//! pass, its real ledger (`hallpass::spend_in` in a temporary state
//! directory) and the store, as `rules.rs` does. The intercept rules are
//! written as `config.toml` text and read through the config layer. A
//! scenario plays the client and the person at the queue: it sends a
//! request, waits until the queue lists it, decides, and reads the reply.
//! Assertions about bytes read the virtual peers; about spending, the ledger
//! itself; about recording, the flows as the store returns them.
//!
//! Owner: bn-1he.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use hallpass::StateDir;
use teapot_core::edit::{ApplyOptions, EditArgs, NoSources, parse_edits};
use teapot_core::flow::{Flow, FlowId, FlowState, Provenance};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::capture::bus::{BusConfig, EventBus, EventKind, InterceptChange, Item};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::intercept::queue::{
    Decision, Direction, HeldFlow, HoldId, InterceptQueue, Paused, QueueError, Release,
    RequestChange, ResponseChange, Snapshot,
};
use teapot_engine::intercept::{
    self, CLIENT_GONE_TAG, CheckError, DROPPED_TAG, EDITED_TAG, Intercept, InterceptSet,
    REQUEST_EDITED_TAG, SKIPPED_TAG, TIMED_OUT_TAG,
};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::installed::{self, Installed};
use teapot_engine::pipeline::provenance::{EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::rules::stage::RulesStage;
use teapot_engine::rules::{LoadContext, Rules};
use teapot_engine::stop::StopController;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";

const APP: &str = "app.example.test";
const STAGING: &str = "staging.example.test";
const EVENTS: &str = "events.example.test";
const THIRD: &str = "third.example.net";
const APP_IP: &str = "192.0.2.10";
const STAGING_IP: &str = "192.0.2.20";
const EVENTS_IP: &str = "192.0.2.30";
const THIRD_IP: &str = "198.51.100.9";

const MAX_STEPS: u64 = 1_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const STAGED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nstaged";
const TICKS: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: 12\r\n\r\ndata: tick\n\n";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

// ---- the world ------------------------------------------------------------------

/// A peer on every address a case could reach, so a wrong dial shows.
fn world() -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    net.peer(sock(APP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(STAGING_IP, 80),
        Peer::http(HttpPeer::new().respond(STAGED)),
    );
    net.peer(
        sock(EVENTS_IP, 80),
        Peer::http(HttpPeer::new().respond(TICKS)),
    );
    net.peer(sock(THIRD_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([ip(APP_IP)])])
        .script(STAGING, [Step::answer([ip(STAGING_IP)])])
        .script(EVENTS, [Step::answer([ip(EVENTS_IP)])])
        .script(THIRD, [Step::answer([ip(THIRD_IP)])]);
    (net, resolver)
}

/// A pass listing the app, staging and the event origin (no names, so scope
/// is the name rule there), with a `requests` ceiling of 5 (blocks of one
/// unit, so the ledger counts requests exactly).
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "intercept-lab"
name = "intercept lab"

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
ports = 80

[[destination]]
label = "staging"
address = "{STAGING_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "events"
address = "{EVENTS_IP}"
protocol = "tcp"
ports = 80

[ceilings]
requests = 5
"#
    )
}

// ---- the store ------------------------------------------------------------------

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
        let acquired = dir.acquire("intercept-test").expect("acquire");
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

    /// Stops the writer (every record committed) and reads every flow whole.
    fn flows(mut self) -> Vec<Flow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let ids: Vec<i64> = {
            let conn = open_read(&self.dir).expect("reader");
            let mut stmt = conn
                .prepare("SELECT id FROM flows ORDER BY id")
                .expect("prepare");
            stmt.query_map((), |r| r.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("rows")
        };
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        ids.into_iter()
            .map(|id| {
                let id = FlowId(u64::try_from(id).expect("id"));
                reader.get(id).expect("get").expect("flow")
            })
            .collect()
    }
}

fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

fn header<'a>(request: &'a teapot_core::flow::Request, name: &str) -> Option<&'a [u8]> {
    request.headers.get(name.as_bytes())
}

// ---- the engine -------------------------------------------------------------------

struct Setup {
    pass: bool,
    names: bool,
    relay: RelayPolicy,
    scope: Scope,
    /// `config.toml` text: `[intercept]` and, when a case needs them,
    /// `[[rules]]`.
    config: String,
    /// `[noise] extra` entries: when any, the intercept stage answers
    /// `noise:` with the engine's classifier over them (bn-2dne).
    noise: Vec<teapot_core::noise::ExtraSpec>,
    /// bn-23vf: the browser sandbox gate the listener holds.
    sandbox: Option<SandboxGate>,
}

impl Setup {
    fn unbound(scope: Scope, config: &str) -> Self {
        Self {
            pass: false,
            names: false,
            relay: RelayPolicy::Allow,
            scope,
            config: config.to_owned(),
            noise: Vec::new(),
            sandbox: None,
        }
    }

    fn bound(scope: Scope, relay: RelayPolicy, config: &str) -> Self {
        Self {
            pass: true,
            relay,
            ..Self::unbound(scope, config)
        }
    }
}

/// What a scenario holds: the network, the queue, the handle.
#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    intercept: Intercept,
    project: ProjectDir,
}

impl Ctl {
    fn client(&self) -> NetStream {
        self.net.client(addr(PROXY)).expect("client")
    }

    const fn queue(&self) -> &InterceptQueue {
        self.intercept.queue()
    }

    /// Waits (virtual time) until the queue lists `n` flows; the oldest.
    async fn paused(&self, cx: &Cx, n: usize) -> Paused {
        for _ in 0..2000 {
            let list = self.queue().list();
            if list.len() >= n {
                return list[0].clone();
            }
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        panic!("no flow was paused");
    }

    async fn held(&self, cx: &Cx) -> HeldFlow {
        let paused = self.paused(cx, 1).await;
        self.queue().get(paused.id).expect("held")
    }

    /// The stored state of the first flow, once the writer has committed
    /// it as `want`. The writer is a real thread, so this polls in real time;
    /// the 30 s bound is only a hang guard.
    fn stored_state_becomes(&self, want: &str) -> bool {
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            let state: Option<String> = open_read(&self.project).ok().and_then(|conn| {
                conn.query_row("SELECT state FROM flows ORDER BY id LIMIT 1", (), |r| {
                    r.get(0)
                })
                .ok()
            });
            if state.as_deref() == Some(want) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// Waits until the queue is empty.
    async fn drained(&self, cx: &Cx) {
        for _ in 0..2000 {
            if self.queue().is_empty() {
                return;
            }
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        panic!("the queue never emptied");
    }
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    /// The ledger's own tally for `requests`.
    ledger: u64,
    /// Units the allocator handed out.
    handed: u64,
    /// The bus's items, in order.
    events: Vec<Item>,
}

#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine in order; splitting it hides the wiring"
)]
fn run<T, F, Fut>(seed: u64, setup: &Setup, scenario: F) -> (Ran<T>, VirtualNet)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let (net, resolver) = world();
    let store = Store::start();
    let capture = Some(store.handle());
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let pass = dir.path().join("engagement.pass.toml");
    let location = setup.pass.then(|| {
        let mut pass_contents = pass_text();
        if setup.names {
            pass_contents = pass_contents.replace(
                &format!("address = \"{APP_IP}\""),
                &format!("address = \"{APP_IP}\"\nnames = [\"{APP}\"]"),
            );
        }
        std::fs::write(&pass, pass_contents).expect("write pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        PassLocation {
            path: pass.clone(),
            source: PassSource::Flag,
        }
    });
    let gate: Gate = load::open(
        location.as_ref(),
        GateSettings {
            relay: setup.relay,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(setup.scope.clone());
    let gate = Arc::new(gate);
    let stop = StopController::new((*gate).clone(), clock.clone());
    let ledger_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let allocator = Allocator::with(
        &gate,
        &stop,
        &clock,
        Arc::new(StateDirSpender(ledger_dir)),
        SpendOn::Caller,
    );
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let subscription = bus.subscribe_thread(None);

    // The settings, read as `config.toml` and compiled as the engine does.
    let config =
        Config::parse_with(Path::new("config.toml"), &setup.config, SECTIONS).expect("config");
    let section: teapot_store::config::intercept::Intercept = config.section().expect("intercept");
    let intercept = Intercept::load(
        &section,
        gate.scope().clone(),
        clock.clone(),
        Some(bus.clone()),
    );
    let rules_section: teapot_store::config::rules::Rules = config.section().expect("rules");
    let approvals = teapot_engine::approval::ApprovalStore::new(dir.path().join("state"));
    let rules = Rules::load(
        &rules_section,
        &LoadContext {
            project_id: "intercept-lab",
            project_root: dir.path(),
            approvals: &approvals,
        },
    );
    let stage = if setup.noise.is_empty() {
        intercept.stage()
    } else {
        let noise = teapot_core::noise::NoiseRules::new(&setup.noise, &[]).expect("noise rules");
        intercept
            .stage()
            .with_noise(Arc::new(teapot_engine::noise::EngineNoise::new(
                noise,
                gate.scope().clone(),
            )))
    };
    // No Lua, no challenge tags and no other optional stage here.
    let installed_stages = installed::stages(&Installed::new(
        RulesStage::new(rules, gate.scope().clone()),
        stage,
    ));
    let ctl = Ctl {
        net: net.clone(),
        intercept,
        project: store.dir.clone(),
    };

    let lab_net = net.clone();
    let lab_gate = Arc::clone(&gate);
    let lab_allocator = allocator.clone();
    let lab_bus = bus.clone();
    let sandbox_gate = setup.sandbox.clone();
    let lab =
        Lab::new("intercept")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let net = lab_net;
                let peers = net.start(&cx).expect("peers");
                let main = net.listen(addr(PROXY));
                let mut ctx = ConnContext {
                    capture,
                    bus: lab_bus,
                    sandbox_gate,
                    minter: Arc::new(MinterSlot::default()),
                    relay: RelayTimeouts {
                        upstream_response: Duration::from_secs(11),
                        upstream_idle: Duration::from_secs(13),
                        capture_give_up: Duration::from_secs(30),
                    },
                    allocator: lab_allocator,
                    stop: Some(stop),
                    ..ConnContext::new(
                        LabClock::default().shared(),
                        Arc::new(resolver),
                        Arc::new(net.clone()),
                        ConnSettings {
                            upstream_timeout: Duration::from_secs(9),
                            ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(120))
                        },
                    )
                }
                .with_relay(RelayParts::new(Arc::clone(&lab_gate), vec![addr(PROXY)]));
                ctx.streaming.stages = installed_stages;
                let ctx = Arc::new(ctx);
                let shutdown = Arc::new(ShutdownController::new());
                let mut rx = shutdown.subscribe();
                let serve_ctx = Arc::clone(&ctx);
                let mut serve = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "serve");
                        let config = ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        };
                        let stats = Arc::new(ListenerStats::default());
                        let stop = async move { rx.wait().await };
                        listener::serve(
                            &scx,
                            main,
                            Arc::new(Dispatcher),
                            serve_ctx,
                            config,
                            stats,
                            stop,
                        )
                        .await
                    })
                    .expect("spawn serve");
                let out = scenario(cx.clone(), ctl).await;
                sleep(cx.now(), Duration::from_millis(50)).await;
                shutdown.shutdown();
                let report = serve.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
                drop(ctx);
                peers.stop(&cx).await;
                out
            });
    let out = lab.output;
    let ledger = teapot_lab::ledger::spent(&pass, COUNTER).unwrap_or(0);
    let handed = allocator.status().map_or(0, |s| s.handed);
    // Flow events wait for their commit, and intercept events behind them:
    // the store's shutdown commits everything.
    // The bus stays open until then: closed, it would drop what it holds.
    let flows = store.flows();
    let mut events = Vec::new();
    subscription.drain_into(&mut events, usize::MAX);
    drop(bus);
    drop(dir);
    (
        Ran {
            out,
            flows,
            ledger,
            handed,
            events,
        },
        net,
    )
}

// ---- the client -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn code(&self) -> Option<String> {
        self.body
            .lines()
            .find_map(|l| l.strip_prefix("code: "))
            .map(str::to_owned)
    }
}

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Reply> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 2048];
    let end = loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = got[end..].to_vec();
    let length = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while body.len() < length {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    Some(Reply {
        status,
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn get(target: &str, host: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

/// A request with odd header casing, order and a body, so "unchanged" is a
/// real claim.
fn post(host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST /submit?x=1 HTTP/1.1\r\nHost: {host}\r\nx-Odd-Case: A  b\r\nAccept: */*\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn open_and_send(ctl: &Ctl, bytes: &[u8]) -> NetStream {
    let mut c = ctl.client();
    c.write_all(bytes).await.expect("write");
    c
}

async fn send(ctl: &Ctl, bytes: &[u8]) -> Option<Reply> {
    let mut c = open_and_send(ctl, bytes).await;
    read_reply(&mut c).await
}

/// The paused request with header `name` set to `value`.
fn with_header(held: &HeldFlow, name: &str, value: &str) -> RequestChange {
    let mut request = held.snapshot.request.clone();
    request
        .headers
        .set(name.as_bytes(), value.as_bytes().to_vec());
    RequestChange {
        request,
        body: held.snapshot.request_body.clone(),
        destination: None,
    }
}

fn dials(net: &VirtualNet) -> Vec<SocketAddr> {
    net.dials().iter().map(|d| d.addr).collect()
}

fn intercept_events(events: &[Item]) -> Vec<InterceptChange> {
    events
        .iter()
        .filter_map(|item| match item {
            Item::Event(e) => match &e.kind {
                EventKind::Intercept(i) => Some(i.change),
                _ => None,
            },
            Item::Gap(_) => None,
        })
        .collect()
}

const PAUSE_REQUESTS: &str = r#"
[[intercept.rules]]
name = "app"
filter = "host:app.example.test"
"#;

// ---- resume unchanged ----------------------------------------------------------------

#[test]
fn a_matching_request_is_paused_and_resumed_unchanged_reaches_the_peer_byte_identical() {
    // The same request through the proxy with no intercept rule: what the
    // next hop normally gets.
    let (plain, plain_net) = run(
        1,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, ""),
        |_cx, ctl| async move { send(&ctl, &post(APP, "a=1&b=2")).await },
    );
    assert_eq!(plain.out.expect("reply").status, 200);
    let expected = plain_net.handle(sock(APP_IP, 80)).requests();

    let (ran, net) = run(
        1,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &post(APP, "a=1&b=2")).await;
            let paused = ctl.paused(&cx, 1).await;
            // Paused means nothing went upstream yet.
            let dialled_while_paused = dials(&ctl.net);
            // The store says `intercepted` (so `flows delete` refuses it).
            assert!(ctl.stored_state_becomes("intercepted"));
            let held = ctl.queue().get(paused.id).expect("held");
            ctl.queue()
                .resume(paused.id, Decision::Forward)
                .expect("resume");
            let again = ctl.queue().resume(paused.id, Decision::Forward);
            let reply = read_reply(&mut c).await;
            (paused, held, dialled_while_paused, again, reply)
        },
    );
    let (paused, held, dialled_while_paused, again, reply) = ran.out;
    assert_eq!(reply.expect("reply").body, "ok");
    assert!(dialled_while_paused.is_empty(), "{dialled_while_paused:?}");
    assert_eq!(paused.direction, Direction::Request);
    assert_eq!(paused.rule, "app");
    assert_eq!(paused.method.as_deref(), Some("POST"));
    assert_eq!(held.snapshot.request_body.as_deref(), Some(&b"a=1&b=2"[..]));
    assert_eq!(
        paused.flow,
        Some(ran.flows[0].id),
        "the queue names the stored flow"
    );
    assert_eq!(
        again,
        Err(QueueError::NotHeld(paused.id)),
        "it left the queue"
    );

    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].head, expected[0].head, "head byte-identical");
    assert_eq!(seen[0].body, expected[0].body, "body byte-identical");
    assert_eq!(seen[0].body, b"a=1&b=2");

    let flow = &ran.flows[0];
    assert_eq!(flow.state, FlowState::Complete);
    assert_eq!(
        flow.provenance,
        Provenance::Relayed,
        "unchanged stays relayed"
    );
    assert!(has_tag(flow, "intercept:app"));
    assert!(!has_tag(flow, EDITED_TAG));
    assert!(!has_tag(flow, REQUEST_EDITED_TAG));
    assert_eq!((ran.ledger, ran.handed), (0, 0));
    assert_eq!(
        intercept_events(&ran.events),
        [
            InterceptChange::Held(Direction::Request),
            InterceptChange::Released(Release::Forwarded)
        ]
    );
}

#[test]
fn unchanged_request_edit_does_not_mark_tour_evidence() {
    let (ran, _) = run(
        91,
        &Setup::unbound(scope(&[APP]), PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &post(APP, "a=1&b=2")).await;
            let held = ctl.held(&cx).await;
            let change = RequestChange {
                request: held.snapshot.request.clone(),
                body: held.snapshot.request_body.clone(),
                destination: None,
            };
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            read_reply(&mut c).await
        },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    assert!(!has_tag(&ran.flows[0], REQUEST_EDITED_TAG));
}

// ---- edits and scope ---------------------------------------------------------------------

#[test]
fn resume_with_an_edit_to_an_out_of_scope_host_is_refused_with_a_403_and_reaches_no_peer() {
    let (ran, net) = run(
        2,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let held = ctl.held(&cx).await;
            let change = with_header(&held, "Host", THIRD);
            // The TUI's question before it sends: out of scope, still paused.
            let checked = ctl.intercept.check_edit(held.id, &change);
            let still = ctl.queue().len();
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            (checked, still, read_reply(&mut c).await)
        },
    );
    let (checked, still, reply) = ran.out;
    match checked {
        Err(CheckError::Refused(refusal)) => {
            assert_eq!(refusal.code.to_string(), "out-of-scope");
            assert!(!refusal.message.contains(THIRD), "{refusal:?}");
            assert_eq!(
                refusal.fix.as_deref(),
                Some("teapot intercept queue resume --help")
            );
        }
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(still, 1, "checking does not resume");
    let reply = reply.expect("a reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some("out-of-scope"), "{reply:?}");
    assert!(reply.body.contains(THIRD), "{reply:?}");
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(has_tag(flow, EDITED_TAG) && has_tag(flow, EDITED_CONTENT_TAG));
    assert!(!has_tag(flow, REQUEST_EDITED_TAG));
    assert_eq!(flow.request_sent, None, "nothing was sent");
    assert_eq!((ran.ledger, ran.handed), (0, 0));
}

#[test]
fn content_edit_spends_no_unit_and_a_destination_change_spends_one_end_to_end() {
    // `relay = "block"`: an edited request is not relayed traffic, so it is
    // the pass's destination list that lets it out, and the ledger is the
    // pass's own.
    let (ran, net) = run(
        3,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, PAUSE_REQUESTS),
        |cx, ctl| async move {
            // A content edit, built with the edit language (bn-29j).
            let mut c = open_and_send(&ctl, &post(APP, r#"{"qty":1}"#)).await;
            let held = ctl.held(&cx).await;
            let headers = ["X-Edited: 1".to_owned()];
            let edits = parse_edits(
                &EditArgs {
                    sets: &[],
                    headers: &headers,
                    body: None,
                },
                &mut NoSources,
            )
            .expect("edits");
            let change =
                RequestChange::from_edits(&held, &edits, &ApplyOptions::default()).expect("apply");
            let checked = ctl.intercept.check_edit(held.id, &change).is_ok();
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            let content = read_reply(&mut c).await;
            // A destination change explicitly moves to staging.
            let mut c = open_and_send(&ctl, &get("/moved", APP)).await;
            let held = ctl.held(&cx).await;
            let mut change = with_header(&held, "Host", STAGING);
            let mut to = held.snapshot.destination.clone();
            STAGING.clone_into(&mut to.host);
            change.destination = Some(to);
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            let moved = read_reply(&mut c).await;
            (checked, content, moved)
        },
    );
    let (checked, content, moved) = ran.out;
    assert!(checked, "in scope");
    assert_eq!(content.expect("content").body, "ok");
    assert_eq!(moved.expect("moved").body, "staged");
    // In the ledger itself: the content edit drew nothing, the move one.
    assert_eq!((ran.ledger, ran.handed), (1, 1));

    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1, "the moved request never reached the app");
    let head = String::from_utf8_lossy(&seen[0].head).into_owned();
    assert!(head.contains("X-Edited: 1\r\n"), "{head}");
    assert_eq!(seen[0].body, br#"{"qty":1}"#);
    let staged = net.handle(sock(STAGING_IP, 80)).requests();
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].host.as_deref(), Some(STAGING));

    let (content, moved) = (&ran.flows[0], &ran.flows[1]);
    assert_eq!(content.provenance, Provenance::Originated);
    assert!(has_tag(content, EDITED_TAG) && has_tag(content, EDITED_CONTENT_TAG));
    assert!(has_tag(content, REQUEST_EDITED_TAG));
    assert!(!has_tag(content, EDITED_DESTINATION_TAG));
    assert_eq!(header(&content.request, "x-edited"), None, "as received");
    let sent = content.request_sent.as_ref().expect("as sent");
    assert_eq!(header(sent, "x-edited"), Some(&b"1"[..]));
    assert!(has_tag(moved, EDITED_DESTINATION_TAG));
    assert_eq!(
        moved.destination.as_ref().map(|d| d.host.as_str()),
        Some(STAGING)
    );
    assert_eq!(header(&moved.request, "host"), Some(APP.as_bytes()));
}

#[test]
fn host_only_edit_keeps_the_connection_destination() {
    let (ran, net) = run(
        4,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let held = ctl.held(&cx).await;
            let change = with_header(&held, "Host", STAGING);
            assert!(ctl.intercept.check_edit(held.id, &change).is_ok());
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            read_reply(&mut c).await
        },
    );
    assert_eq!(ran.out.expect("reply").body, "ok");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host.as_deref(), Some(STAGING));
    assert_eq!(net.handle(sock(STAGING_IP, 80)).requests().len(), 0);
    assert_eq!((ran.ledger, ran.handed), (0, 0));
    assert!(has_tag(&ran.flows[0], EDITED_CONTENT_TAG));
}

#[test]
fn host_only_edit_is_checked_against_the_connection_pass_names() {
    let mut setup = Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, PAUSE_REQUESTS);
    setup.names = true;
    let (ran, net) = run(4, &setup, |cx, ctl| async move {
        let mut c = open_and_send(&ctl, &get("/", APP)).await;
        let held = ctl.held(&cx).await;
        let change = with_header(&held, "Host", STAGING);
        ctl.queue()
            .resume(held.id, Decision::Request(Box::new(change)))
            .expect("resume");
        read_reply(&mut c).await
    });
    let reply = ran.out.expect("refusal");
    assert_eq!(reply.status, 403);
    assert_eq!(reply.code().as_deref(), Some("name-not-listed"));
    net.assert_no_peer_reached();
}

#[test]
fn a_host_edit_cannot_relay_an_unlisted_address_off_pass() {
    let config = PAUSE_REQUESTS.replace(APP, THIRD);
    let (ran, net) = run(
        4,
        &Setup::bound(scope(&[THIRD, APP]), RelayPolicy::Allow, &config),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", THIRD)).await;
            let held = ctl.held(&cx).await;
            let change = with_header(&held, "Host", APP);
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            read_reply(&mut c).await
        },
    );
    let reply = ran.out.expect("refusal");
    assert_eq!(reply.status, 403);
    assert_eq!(reply.code().as_deref(), Some("address-not-listed"));
    net.assert_no_peer_reached();
}

#[test]
fn a_non_host_intercept_edit_does_not_relax_the_destination_rule() {
    let (ran, net) = run(
        4,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let held = ctl.held(&cx).await;
            let mut change = with_header(&held, "X-Test", "1");
            let mut to = held.snapshot.destination.clone();
            STAGING.clone_into(&mut to.host);
            change.destination = Some(to);
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            read_reply(&mut c).await
        },
    );
    let reply = ran.out.expect("refusal");
    assert_eq!(reply.status, 403);
    assert_eq!(reply.code().as_deref(), Some("destination-disagrees"));
    net.assert_no_peer_reached();
}

#[test]
fn an_explicit_destination_on_the_change_is_where_the_request_goes() {
    let (ran, net) = run(
        4,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let held = ctl.held(&cx).await;
            let mut change = with_header(&held, "Host", STAGING);
            let mut to = held.snapshot.destination.clone();
            STAGING.clone_into(&mut to.host);
            change.destination = Some(to);
            ctl.queue()
                .resume(held.id, Decision::Request(Box::new(change)))
                .expect("resume");
            read_reply(&mut c).await
        },
    );
    assert_eq!(ran.out.expect("reply").body, "staged");
    net.assert_untouched(sock(APP_IP, 80));
    assert_eq!((ran.ledger, ran.handed), (1, 1));
}

// ---- responses ----------------------------------------------------------------------------

#[test]
fn a_paused_response_edit_is_what_the_client_gets_and_both_forms_are_recorded() {
    let config = r#"
[[intercept.rules]]
name = "answers"
filter = "host:app.example.test"
direction = "response"
"#;
    let (ran, _net) = run(
        5,
        &Setup::unbound(scope(&[APP]), config),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let held = ctl.held(&cx).await;
            // The request went out; the response waits.
            let reached = ctl.net.handle(sock(APP_IP, 80)).requests().len();
            let wrong = ctl.queue().resume(
                held.id,
                Decision::Request(Box::new(with_header(&held, "X", "1"))),
            );
            let mut response = held.snapshot.response.clone().expect("response");
            response.headers.set(b"X-Edited", b"yes".to_vec());
            let change = ResponseChange {
                response,
                body: Some(b"edited!".to_vec()),
            };
            ctl.queue()
                .resume(held.id, Decision::Response(Box::new(change)))
                .expect("resume");
            (held, reached, wrong, read_reply(&mut c).await)
        },
    );
    let (held, reached, wrong, reply) = ran.out;
    assert_eq!(held.snapshot.direction, Direction::Response);
    assert_eq!(held.snapshot.response_body.as_deref(), Some(&b"ok"[..]));
    assert_eq!(reached, 1);
    assert_eq!(
        wrong,
        Err(QueueError::WrongDirection {
            id: held.id,
            held: Direction::Response,
            given: Direction::Request,
        })
    );
    let reply = reply.expect("reply");
    assert_eq!(reply.body, "edited!");
    assert!(reply.head.contains("X-Edited: yes\r\n"), "{reply:?}");
    assert!(reply.head.contains("content-length: 7\r\n"), "{reply:?}");
    let flow = &ran.flows[0];
    assert!(has_tag(flow, "intercept:answers") && has_tag(flow, EDITED_TAG));
    assert!(!has_tag(flow, REQUEST_EDITED_TAG));
    assert_eq!(
        flow.provenance,
        Provenance::Relayed,
        "a response edit sends nothing"
    );
    let received = flow.response.as_ref().expect("received");
    assert_eq!(received.headers.get(b"x-edited"), None);
    let sent = flow.response_sent.as_ref().expect("sent");
    assert_eq!(sent.headers.get(b"x-edited"), Some(&b"yes"[..]));
}

#[test]
fn an_event_stream_response_matching_a_rule_is_not_paused_and_the_flow_says_so() {
    let config = r#"
[[intercept.rules]]
name = "everything"
filter = "host:events.example.test"
direction = "both"
"#;
    let (ran, _net) = run(
        6,
        &Setup::unbound(scope(&[EVENTS]), config),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/stream", EVENTS)).await;
            // The request is paused (it is buffered); let it go.
            let paused = ctl.paused(&cx, 1).await;
            ctl.queue()
                .resume(paused.id, Decision::Forward)
                .expect("resume");
            let reply = read_reply(&mut c).await;
            (ctl.queue().len(), reply)
        },
    );
    let (left, reply) = ran.out;
    assert_eq!(left, 0, "the response was never paused");
    assert_eq!(reply.expect("reply").body, "data: tick\n\n");
    let flow = &ran.flows[0];
    assert!(has_tag(flow, SKIPPED_TAG), "{:?}", flow.annotations);
    assert_eq!(
        intercept_events(&ran.events),
        [
            InterceptChange::Held(Direction::Request),
            InterceptChange::Released(Release::Forwarded)
        ],
        "one pause: the request"
    );
}

// ---- drop, disconnect, timeout --------------------------------------------------------------

#[test]
fn a_dropped_request_gets_a_local_502_and_reaches_no_peer() {
    let (ran, net) = run(
        7,
        &Setup::unbound(scope(&[APP]), PAUSE_REQUESTS),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let paused = ctl.paused(&cx, 1).await;
            ctl.queue().drop_held(paused.id).expect("drop");
            read_reply(&mut c).await
        },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(reply.status, 502, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some(intercept::DROPPED_CODE));
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert_eq!(flow.state, FlowState::Error);
    assert!(has_tag(flow, DROPPED_TAG));
}

#[test]
fn a_dropped_response_closes_the_client_connection_with_nothing_written() {
    let config = r#"
[[intercept.rules]]
name = "answers"
filter = "host:app.example.test"
direction = "response"
"#;
    let (ran, _net) = run(
        8,
        &Setup::unbound(scope(&[APP]), config),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let paused = ctl.paused(&cx, 1).await;
            ctl.queue().drop_held(paused.id).expect("drop");
            let mut got = Vec::new();
            let n = c.read_to_end(&mut got).await;
            (n.ok(), got)
        },
    );
    let (n, got) = ran.out;
    assert_eq!((n, got.len()), (Some(0), 0), "closed, nothing written");
    let flow = &ran.flows[0];
    assert_eq!(flow.state, FlowState::Error);
    assert!(has_tag(flow, DROPPED_TAG));
}

#[test]
fn client_disconnect_while_paused_removes_the_flow_from_the_queue_and_marks_it() {
    let (ran, net) = run(
        9,
        &Setup::unbound(scope(&[APP]), PAUSE_REQUESTS),
        |cx, ctl| async move {
            let c = open_and_send(&ctl, &get("/", APP)).await;
            let paused = ctl.paused(&cx, 1).await;
            drop(c);
            ctl.drained(&cx).await;
            ctl.queue().resume(paused.id, Decision::Forward)
        },
    );
    assert!(
        matches!(ran.out, Err(QueueError::NotHeld(_))),
        "{:?}",
        ran.out
    );
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert_eq!(flow.state, FlowState::Interrupted);
    assert!(has_tag(flow, CLIENT_GONE_TAG), "{:?}", flow.annotations);
    assert!(
        flow.error
            .as_deref()
            .is_some_and(|e| e.contains("intercept queue")),
        "{:?}",
        flow.error
    );
    assert_eq!(
        intercept_events(&ran.events),
        [
            InterceptChange::Held(Direction::Request),
            InterceptChange::Released(Release::ClientGone)
        ]
    );
}

/// bn-23vf (review cr-1btk0z): the browser's sandbox gate closes while a
/// request is paused: the queue says the gate let it go (not that the
/// connection ended another way), and the flow is the gate's cut.
#[test]
fn a_gate_close_while_paused_releases_the_flow_as_the_gate_s_cut() {
    let gate = SandboxGate::new();
    gate.open();
    let setup = Setup {
        sandbox: Some(gate.clone()),
        ..Setup::unbound(scope(&[APP]), PAUSE_REQUESTS)
    };
    let (ran, net) = run(12, &setup, move |cx, ctl| async move {
        let _c = open_and_send(&ctl, &get("/", APP)).await;
        let paused = ctl.paused(&cx, 1).await;
        gate.close();
        ctl.drained(&cx).await;
        ctl.queue().resume(paused.id, Decision::Forward)
    });
    assert!(
        matches!(ran.out, Err(QueueError::NotHeld(_))),
        "{:?}",
        ran.out
    );
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert_eq!(flow.state, FlowState::Error, "{flow:?}");
    assert!(
        has_tag(flow, "browser-sandbox-unverified"),
        "{:?}",
        flow.annotations
    );
    assert_eq!(
        intercept_events(&ran.events),
        [
            InterceptChange::Held(Direction::Request),
            InterceptChange::Released(Release::SandboxGate)
        ]
    );
}

#[test]
fn a_paused_flow_is_let_go_as_on_timeout_says_when_its_wait_runs_out() {
    let config = r#"
[intercept]
timeout-secs = 30

[[intercept.rules]]
name = "app"
filter = "host:app.example.test"
"#;
    let (ran, _net) = run(
        10,
        &Setup::unbound(scope(&[APP]), config),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", APP)).await;
            let _ = ctl.paused(&cx, 1).await;
            // Nobody decides; virtual time runs on.
            read_reply(&mut c).await
        },
    );
    assert_eq!(ran.out.expect("reply").body, "ok", "forwarded unchanged");
    let flow = &ran.flows[0];
    assert!(has_tag(flow, TIMED_OUT_TAG));
    assert_eq!(flow.provenance, Provenance::Relayed);
}

#[test]
fn with_the_switch_off_nothing_is_paused() {
    let config = r#"
[intercept]
enabled = false

[[intercept.rules]]
name = "app"
filter = "host:app.example.test"
"#;
    let (ran, _net) = run(
        11,
        &Setup::unbound(scope(&[APP]), config),
        |_cx, ctl| async move { send(&ctl, &get("/", APP)).await },
    );
    assert_eq!(ran.out.expect("reply").body, "ok");
    assert!(!has_tag(&ran.flows[0], "intercept:app"));
    assert_eq!(intercept_events(&ran.events), []);
}

// ---- noise in an intercept filter (bn-2dne) -----------------------------------------------

/// `[noise] extra`: the app's `/beacon*` is telemetry.
fn beacon_is_noise() -> Vec<teapot_core::noise::ExtraSpec> {
    vec![teapot_core::noise::ExtraSpec {
        host: None,
        path: Some("/beacon*".to_owned()),
        class: teapot_core::noise::NoiseClass::Telemetry,
    }]
}

/// Which of `/page` and `/beacon` an intercept rule with `filter` pauses.
fn paused_by(filter: &str) -> Vec<&'static str> {
    let config = format!("[[intercept.rules]]\nname = \"n\"\nfilter = \"{filter}\"\n");
    let mut setup = Setup::unbound(scope(&[APP]), &config);
    setup.noise = beacon_is_noise();
    let (ran, _net) = run(21, &setup, |cx, ctl| async move {
        let mut paused = Vec::new();
        for (path, name) in [("/page", "/page"), ("/beacon?x=1", "/beacon")] {
            let mut c = open_and_send(&ctl, &get(path, APP)).await;
            // The queue lists a held flow within a little virtual time; a
            // flow that is not held is answered within it.
            let mut held = false;
            for _ in 0..200 {
                if let Some(p) = ctl.queue().list().first().cloned() {
                    ctl.queue().resume(p.id, Decision::Forward).expect("resume");
                    held = true;
                    break;
                }
                sleep(cx.now(), Duration::from_millis(5)).await;
            }
            if held {
                paused.push(name);
            }
            read_reply(&mut c).await;
        }
        paused
    });
    ran.out
}

#[test]
fn an_intercept_filter_with_noise_terms_matches_the_flows_noise_class() {
    assert_eq!(paused_by("noise:telemetry"), ["/beacon"]);
    assert_eq!(paused_by("is:noise"), ["/beacon"]);
    assert_eq!(paused_by("noise:any"), ["/beacon"]);
    assert_eq!(paused_by("noise:none"), ["/page"]);
    assert_eq!(paused_by("not is:noise"), ["/page"]);
    assert_eq!(paused_by("noise:static"), Vec::<&str>::new());
    assert_eq!(paused_by("host:app.example.test"), ["/page", "/beacon"]);
}

// ---- the queue alone ----------------------------------------------------------------------

fn snapshot() -> Snapshot {
    let mut request = teapot_core::flow::Request {
        line: None,
        headers: teapot_core::flow::Headers::default(),
        body: None,
        trailers: None,
        raw_head: teapot_core::flow::WireBytes::default(),
        anomalies: Vec::new(),
        timing: teapot_core::flow::Timing::starting(OffsetDateTime::UNIX_EPOCH),
    };
    request.headers.push("Host", APP);
    Snapshot {
        direction: Direction::Request,
        request,
        request_body: None,
        destination: teapot_core::flow::Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        facts: teapot_core::flow::ConnectionFacts::default(),
        response: None,
        response_body: None,
    }
}

#[test]
fn the_queue_lists_in_order_finds_by_flow_and_releases_all() {
    let queue = InterceptQueue::new(LabClock::default().shared(), None);
    let one = queue.hold(Some(FlowId(7)), "a", snapshot());
    let two = queue.hold(None, "b", snapshot());
    let ids: Vec<HoldId> = queue.list().iter().map(|p| p.id).collect();
    assert_eq!(ids, [one.id(), two.id()]);
    assert_eq!(queue.by_flow(FlowId(7)), Some(one.id()));
    assert_eq!(queue.by_flow(FlowId(8)), None);
    assert_eq!(queue.release_all(false), 2, "quit drops both");
    assert!(queue.is_empty());
    assert!(matches!(
        queue.resume(one.id(), Decision::Forward),
        Err(QueueError::NotHeld(_))
    ));
    // Both waiters find their decision even though nobody polled them.
    assert_eq!(one.give_up(Release::TimedOut), Some(Decision::Drop));
    assert_eq!(two.give_up(Release::TimedOut), Some(Decision::Drop));
}

#[test]
fn release_for_stop_stops_requests_forwards_responses_and_decides_later_holds() {
    let queue = InterceptQueue::new(LabClock::default().shared(), None);
    let request = queue.hold(None, "a", snapshot());
    let mut held_response = snapshot();
    held_response.direction = Direction::Response;
    let response = queue.hold(None, "b", held_response.clone());
    assert_eq!(queue.release_for_stop(), 2);
    assert!(queue.is_empty());
    assert_eq!(request.give_up(Release::TimedOut), Some(Decision::Stop));
    assert_eq!(response.give_up(Release::TimedOut), Some(Decision::Forward));
    // A flow that pauses after the release is decided at once.
    let late = queue.hold(None, "c", snapshot());
    assert!(queue.is_empty());
    assert_eq!(late.give_up(Release::TimedOut), Some(Decision::Stop));
    let late = queue.hold(None, "d", held_response);
    assert_eq!(late.give_up(Release::TimedOut), Some(Decision::Forward));
}

#[test]
fn forwarding_shutdown_releases_existing_and_late_holds() {
    let queue = InterceptQueue::new(LabClock::default().shared(), None);
    let held = queue.hold(None, "before", snapshot());
    assert_eq!(queue.release_for_stop_with_forwarding(true), 1);
    assert_eq!(held.give_up(Release::TimedOut), Some(Decision::Forward));
    let late = queue.hold(None, "after", snapshot());
    assert!(queue.is_empty());
    assert_eq!(late.give_up(Release::TimedOut), Some(Decision::Forward));
}

#[test]
fn a_waiter_dropped_without_a_decision_takes_its_flow_out() {
    let queue = InterceptQueue::new(LabClock::default().shared(), None);
    let waiter = queue.hold(None, "a", snapshot());
    assert_eq!(queue.len(), 1);
    drop(waiter);
    assert!(queue.is_empty());
    let waiter = queue.hold(None, "a", snapshot());
    assert_eq!(waiter.give_up(Release::ClientGone), None);
    assert!(queue.is_empty());
}

#[test]
fn a_replaced_set_applies_and_an_inert_set_pauses_nothing() {
    let intercept = Intercept::new(
        InterceptSet::default(),
        teapot_engine::gate::scope::ScopeSnapshot::new(scope(&[APP])),
        LabClock::default().shared(),
        None,
    );
    assert!(!intercept.current().is_active());
    let mut section = teapot_store::config::intercept::Intercept::default();
    section
        .rules
        .push(teapot_store::config::intercept::InterceptRule::new(
            "x",
            Some("method:POST"),
            teapot_store::config::intercept::Direction::Both,
        ));
    intercept.replace(&section).expect("replace");
    assert!(intercept.current().is_active());
    assert_eq!(intercept.current().section(), &section);
}
