//! The M2 pass-gate suite (plan 14): window, revocation, ceilings, stop, both
//! `pass.relay` settings, allocator interleavings; every case at the peer.
//!
//! One engine per case, built as `engine.rs` builds it: the gate loaded from
//! a real pass file, the pass watch, the stop watch and the window's
//! self-stop running as tasks, the allocator spending a real ledger, the
//! production listener and HTTP/1 loop with the rules and intercept stages,
//! teapot's minter and upstream TLS, and the replay client over the same
//! gate, stop path and allocator. All on the lab runtime with virtual time,
//! the lab clock and the virtual network. Every claim about what reached a
//! server is read at the peer (the dial log, byte counts and parsed
//! requests); "no peer" means no dial was even attempted
//! ([`VirtualNet::assert_untouched`], [`VirtualNet::assert_no_peer_reached`]).
//!
//! Cases other modules already prove are not repeated here; see bn-3e5's
//! report for the map. Owner: bn-3e5.

use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use hallpass::StateDir;
use teapot_core::flow::{
    Destination, Flow, FlowId, FlowState, Headers, HttpVersion, Provenance, Request, RequestLine,
    Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, Spender, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::watch::{self, RECHECK_PERIOD};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::intercept::queue::{Decision, HeldFlow, InterceptQueue, RequestChange};
use teapot_engine::intercept::{EDITED_TAG, Intercept};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::gate::OFF_PASS_TAG;
use teapot_engine::pipeline::installed::{self, Installed};
use teapot_engine::pipeline::provenance::EDITED_DESTINATION_TAG;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::replay::{
    Message, Outcome, ReplayClient, ReplayParts, ReplaySettings, Send as Replay, SendError,
};
use teapot_engine::rules::stage::RulesStage;
use teapot_engine::rules::{LoadContext, Rules};
use teapot_engine::stop::{OPERATOR_STOPPED_TAG, StopController, StopReason};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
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

/// Listed, with its one name: plain on 80, HTTPS on 443.
const APP: &str = "app.example.test";
/// Listed, with its one name: plain on 80, HTTPS on 443.
const STAGING: &str = "staging.example.test";
/// Listed: answers each request after [`THINK`].
const SLOW: &str = "slow.example.test";
/// Listed: answers each request after [`LONG_THINK`].
const LONG: &str = "long.example.test";
/// Answers from the slow peer; its third lookup takes 2 s (bn-11ry).
const GAP: &str = "gap.example.test";
/// Listed: accepts, reads, never answers.
const SILENT: &str = "silent.example.test";
/// Listed: accepts and never reads (its receive window fills).
const SINK: &str = "sink.example.test";
/// Not on the pass.
const THIRD: &str = "third.example.net";

const APP_IP: &str = "192.0.2.10";
const STAGING_IP: &str = "192.0.2.20";
const SLOW_IP: &str = "192.0.2.30";
const LONG_IP: &str = "192.0.2.31";
const SILENT_IP: &str = "192.0.2.41";
const SINK_IP: &str = "192.0.2.42";
const THIRD_IP: &str = "198.51.100.9";

/// The lab clock's base date is `2030-01-01T00:00:00Z`.
const UNTIL: &str = "2030-01-01T01:00:00Z";

const MAX_STEPS: u64 = 3_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const STAGED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nstaged";

/// The slow peer's think time before each answer.
const THINK: Duration = Duration::from_millis(1_300);
/// The long peer's think time before each answer.
const LONG_THINK: Duration = Duration::from_secs(4);

/// One originated request's time: 5 s connect, 10 s head, 10 s body idle.
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let entry = ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).expect("fits")
}

// ---- the world ------------------------------------------------------------------

/// teapot's CA (the minter, trusted by the test client) and the origins' CA
/// (trusted by the connector).
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    fn new(seed: u64) -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(seed, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(seed + 1, clock).expect("origin pki"),
        }
    }
}

/// A peer that accepts and never reads: what is written to it stays in its
/// receive window until that is full.
fn deaf() -> Peer {
    Peer::handler(|cx, conn| async move {
        let stream = conn.stream;
        sleep(cx.now(), Duration::from_secs(120)).await;
        drop(stream);
    })
}

/// A peer on every address a case could reach, so a wrong dial shows.
fn world(pki: &Pki) -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    for (ip, name, answer) in [
        (APP_IP, APP, OK),
        (STAGING_IP, STAGING, STAGED),
        (THIRD_IP, THIRD, OK),
    ] {
        net.peer(sock(ip, 80), Peer::http(HttpPeer::new().respond(answer)));
        let acceptor = pki.origin.acceptor(name, Variant::Valid).expect("acceptor");
        net.peer(
            sock(ip, 443),
            Peer::http(HttpPeer::new().respond(answer).tls(acceptor)),
        );
    }
    net.peer(
        sock(SLOW_IP, 80),
        Peer::http(HttpPeer::new().respond(OK).think(THINK)),
    );
    net.peer(
        sock(LONG_IP, 80),
        Peer::http(HttpPeer::new().respond(OK).think(LONG_THINK)),
    );
    net.peer(sock(SILENT_IP, 80), Peer::silent());
    net.peer(sock(SINK_IP, 80), deaf());
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(STAGING, [Step::answer(ip(STAGING_IP))])
        .script(SLOW, [Step::answer(ip(SLOW_IP))])
        .script(LONG, [Step::answer(ip(LONG_IP))])
        .script(
            GAP,
            [
                Step::answer(ip(SLOW_IP)),
                Step::answer(ip(SLOW_IP)),
                Step::answer(ip(SLOW_IP)).after(Duration::from_secs(2)),
            ],
        )
        .script(SILENT, [Step::answer(ip(SILENT_IP))])
        .script(SINK, [Step::answer(ip(SINK_IP))])
        .script(THIRD, [Step::answer(ip(THIRD_IP))]);
    (net, resolver)
}

/// The pass as the owner writes it.
#[derive(Debug, Clone, Copy)]
struct PassSpec {
    until: &'static str,
    revoked: bool,
    /// The `requests` ceiling.
    ceiling: Option<u64>,
}

impl PassSpec {
    const fn open() -> Self {
        Self {
            until: UNTIL,
            revoked: false,
            ceiling: Some(1_000),
        }
    }
}

/// App and staging with their names (80 and 443); the slow, long, silent and
/// sink origins on 80 with no names. The third party is not listed.
fn pass_text(spec: PassSpec) -> String {
    let PassSpec {
        until,
        revoked,
        ceiling,
    } = spec;
    let mut text = format!(
        r#"format = 1
id = "pass-gate-m2"
name = "pass gate m2 lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{until}"
revoked = {revoked}

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = [80, 443]
names = ["{APP}"]

[[destination]]
label = "staging"
address = "{STAGING_IP}"
protocol = "tcp"
ports = [80, 443]
names = ["{STAGING}"]
"#
    );
    for (label, ip) in [
        ("slow", SLOW_IP),
        ("long", LONG_IP),
        ("silent", SILENT_IP),
        ("sink", SINK_IP),
    ] {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"{label}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    if let Some(n) = ceiling {
        let _ = write!(text, "\n[ceilings]\n{COUNTER} = {n}\n");
    }
    text
}

fn write_pass(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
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
        let acquired = dir.acquire("pass-gate-m2").expect("acquire");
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

// ---- the engine -------------------------------------------------------------------

struct Setup {
    pass: PassSpec,
    relay: RelayPolicy,
    scope: Scope,
    /// `config.toml` text: `[intercept]` and `[[rules]]`.
    config: String,
    /// `requests` units spent before the engine starts.
    prespent: u64,
    /// Record flows (a real writer thread: off for the seed-loop checks).
    capture: bool,
}

impl Setup {
    fn new(relay: RelayPolicy, scope: Scope, config: &str) -> Self {
        Self {
            pass: PassSpec::open(),
            relay,
            scope,
            config: config.to_owned(),
            prespent: 0,
            capture: true,
        }
    }
}

type Client = ReplayClient<ScriptedResolver, VirtualNet>;

/// What a scenario can reach.
#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    stop: StopController,
    allocator: Allocator,
    replay: Client,
    intercept: Intercept,
    pass: PathBuf,
    /// Trusts teapot's minter, for HTTPS through an intercepted tunnel.
    tls: rustls::ClientConfig,
}

impl Ctl {
    fn client(&self) -> NetStream {
        self.net.client(addr(PROXY)).expect("client")
    }

    const fn queue(&self) -> &InterceptQueue {
        self.intercept.queue()
    }

    /// Waits (virtual time, bounded) until the queue holds `n` flows.
    async fn paused(&self, cx: &Cx, n: usize) -> Vec<HeldFlow> {
        for _ in 0..4_000 {
            let list = self.queue().list();
            if list.len() >= n {
                return list
                    .iter()
                    .map(|p| self.queue().get(p.id).expect("held"))
                    .collect();
            }
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        panic!("fewer than {n} flows were paused");
    }

    fn rewrite_pass(&self, spec: PassSpec) {
        write_pass(&self.pass, &pass_text(spec));
    }
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    /// The ledger's own tally for `requests`.
    ledger: u64,
    /// Units the allocator handed to requests that went out.
    handed: u64,
}

/// Runs `scenario` against a fresh engine (module docs).
#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine in start-up order, as engine.rs does"
)]
fn run<T, F, Fut>(seed: u64, setup: &Setup, scenario: F) -> (LabRun<Ran<T>>, VirtualNet)
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let pki = Pki::new(seed);
    let (net, resolver) = world(&pki);
    let resolver = Arc::new(resolver);
    let store = setup.capture.then(Store::start);
    let capture = store.as_ref().map(Store::handle);
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let pass = dir.path().join("engagement.pass.toml");
    write_pass(&pass, &pass_text(setup.pass));
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    if setup.prespent > 0 {
        let outcome = StateDirSpender(state.clone())
            .spend(
                &pass,
                &hallpass::SpendRequest {
                    counter: COUNTER,
                    amount: setup.prespent,
                    note: Some("an earlier run"),
                    expect_digest: None,
                    needed: hallpass::time::Duration::ZERO,
                },
                clock.now_utc(),
            )
            .expect("spend");
        assert!(outcome.refusal.is_none(), "{outcome:?}");
    }
    let gate: Gate = load::open(
        Some(&PassLocation {
            path: pass.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: setup.relay,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(setup.scope.clone());
    let stop = StopController::new(gate.clone(), clock.clone());
    let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
    let allocator = Allocator::with(
        &gate,
        &stop,
        &clock,
        Arc::new(StateDirSpender(state)),
        SpendOn::Caller,
    );
    let bus = EventBus::new(BusConfig::default(), Counters::shared());

    // The stages, read as `config.toml` and compiled as the engine does.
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
            project_id: "pass-gate-m2",
            project_root: dir.path(),
            approvals: &approvals,
        },
    );
    let stages = installed::stages(&Installed {
        rules: RulesStage::new(rules, gate.scope().clone()),
        intercept: intercept.stage(),
        // bn-39op: no Lua here.
        lua: teapot_engine::lua::stage::LuaStage::off(),
        // bn-175c: no challenge tags here.
        challenge: teapot_engine::challenge::ChallengeStage::off(),
    });
    let minter = Arc::new(MinterSlot::new(pki.teapot.minter()));
    let origin_root = pki.origin.root().cert_der().to_vec();
    let tls = pki.teapot.client_config().expect("client config");
    let upstream_tls = || {
        UpstreamTls::new(
            clock.clone(),
            &TrustSettings::only(vec![origin_root.clone()]),
        )
        .expect("upstream tls")
    };
    let relay_parts = RelayParts {
        tls: Some(upstream_tls()),
        ..RelayParts::new(Arc::new(gate.clone()), vec![addr(PROXY)])
    };
    let replay_connector = RelayParts {
        tls: Some(upstream_tls()),
        shared: Some(OwnListeners::new(vec![addr(PROXY)])),
        ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
    }
    .connector(
        &clock,
        &resolver,
        &Arc::new(net.clone()),
        &ConnSettings {
            upstream_timeout: TIME.connect,
            ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
        },
    );
    let replay = ReplayClient::new(ReplayParts {
        connector: Arc::new(replay_connector),
        gate: gate.clone(),
        window: window.clone(),
        allocator: allocator.clone(),
        capture: capture.clone(),
        bus: bus.clone(),
        clock: clock.clone(),
        settings: ReplaySettings::new(TIME),
    });
    let ctl = Ctl {
        net: net.clone(),
        stop: stop.clone(),
        allocator: allocator.clone(),
        replay,
        intercept,
        pass: pass.clone(),
        tls,
    };

    let status_allocator = allocator.clone();
    let lab_net = net.clone();
    let lab_clock = clock.clone();
    let lab = Lab::new("pass gate m2")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let main = net.listen(addr(PROXY));
            let mut ctx = ConnContext {
                capture,
                bus,
                minter,
                relay: RelayTimeouts {
                    upstream_response: Duration::from_secs(11),
                    upstream_idle: Duration::from_secs(13),
                    capture_give_up: Duration::from_secs(30),
                },
                allocator,
                stop: Some(stop.clone()),
                ..ConnContext::new(
                    lab_clock,
                    resolver,
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: Duration::from_secs(9),
                        ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(120))
                    },
                )
            }
            .with_relay(relay_parts);
            ctx.streaming.stages = stages;
            let ctx = Arc::new(ctx);
            let shutdown = Arc::new(ShutdownController::new());
            let mut tasks = Vec::new();
            // The engine's watches: the pass re-read, the stop watch, the
            // window's self-stop.
            {
                let gate = gate.clone();
                let mut rx = shutdown.subscribe();
                tasks.push(
                    cx.spawn(move |wcx| async move {
                        name_task(&wcx, "pass-watch");
                        let mut stopped = pin!(async move { rx.wait().await });
                        let mut watching = pin!(watch::run(&wcx, &gate, RECHECK_PERIOD, |_| {
                            ControlFlow::Continue(())
                        }));
                        poll_fn(|task| {
                            if stopped.as_mut().poll(task).is_ready() {
                                return Poll::Ready(());
                            }
                            watching.as_mut().poll(task)
                        })
                        .await;
                    })
                    .expect("pass watch"),
                );
            }
            {
                let stop = stop.clone();
                let rx = shutdown.subscribe();
                tasks.push(
                    cx.spawn(move |wcx| async move {
                        name_task(&wcx, "stop-watch");
                        teapot_engine::stop::watch(&wcx, &stop, rx).await;
                    })
                    .expect("stop watch"),
                );
            }
            {
                let rx = shutdown.subscribe();
                tasks.push(
                    cx.spawn(move |wcx| async move {
                        name_task(&wcx, "self-stop");
                        let _ = window.self_stop(&wcx, |_| None, rx).await;
                    })
                    .expect("self stop"),
                );
            }
            let serve_ctx = Arc::clone(&ctx);
            let mut rx = shutdown.subscribe();
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        main,
                        Arc::new(Dispatcher),
                        serve_ctx,
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let out = scenario(cx.clone(), ctl).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            for mut task in tasks {
                task.join(&cx).await.expect("watch task");
            }
            drop(ctx);
            peers.stop(&cx).await;
            out
        });
    let LabRun { output, report } = lab;
    let ledger = hallpass::load(&pass)
        .ok()
        .and_then(|loaded| hallpass::tally(&loaded).ok())
        .map_or(0, |t| t.spent(COUNTER));
    let handed = status_allocator.status().map_or(0, |s| s.handed);
    let flows = store.map_or_else(Vec::new, Store::flows);
    drop(dir);
    (
        LabRun {
            output: Ran {
                out: output,
                flows,
                ledger,
                handed,
            },
            report,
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
    /// The refusal code: the `code:` line of a local reply, else the
    /// `refused (CODE)` of a request-level refusal.
    fn code(&self) -> Option<String> {
        if let Some(code) = self.body.lines().find_map(|l| l.strip_prefix("code: ")) {
            return Some(code.to_owned());
        }
        let (_, rest) = self.body.split_once("refused (")?;
        rest.split_once(')').map(|(code, _)| code.to_owned())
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

async fn open_and_send(ctl: &Ctl, bytes: &[u8]) -> NetStream {
    let mut c = ctl.client();
    c.write_all(bytes).await.expect("write");
    c
}

async fn send(ctl: &Ctl, bytes: &[u8]) -> Option<Reply> {
    let mut c = open_and_send(ctl, bytes).await;
    read_reply(&mut c).await
}

/// `CONNECT authority`, TLS with server name `sni` through teapot's leaf;
/// the `CONNECT` status and the TLS stream.
async fn tunnel(
    ctl: &Ctl,
    authority: &str,
    sni: &str,
) -> (u16, Option<asupersync::tls::TlsStream<NetStream>>) {
    let mut c = ctl.client();
    let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    c.write_all(connect.as_bytes()).await.expect("write");
    let mut got = Vec::new();
    let mut byte = [0_u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        match c.read(&mut byte).await {
            Ok(1) => got.push(byte[0]),
            _ => return (0, None),
        }
    }
    let status = String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return (status, None);
    }
    let tls = TlsConnector::new(ctl.tls.clone())
        .connect(sni, c)
        .await
        .expect("handshake with teapot's leaf");
    (status, Some(tls))
}

/// The held request with header `name` set to `value`.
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

// ---- originated requests ---------------------------------------------------------------

fn http(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

/// A replay of `GET /` to `host` (port 80).
fn replay_get(host: &str) -> Replay {
    let mut headers = Headers::default();
    headers.push("Host", host);
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    };
    Replay::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        http(host),
        None,
    )
}

fn reason_of(error: &SendError) -> String {
    teapot_api::registry::CommandError::from(error)
        .reason()
        .to_owned()
}

// ---- a stop during a multi-request replay (`flows replay --times 5`) ------------------

/// What ends the batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// `teapot stop` at 3.0 s, while the third request waits on the slow peer.
    Operator,
    /// `teapot stop` after the second request answered and before the third
    /// was written (bn-11ry).
    Between,
    /// `revoked = true` written at 2.1 s; the pass watch finds it.
    Revoked,
    /// `valid_until` moved to 7 s at 4.5 s, while the second request waits
    /// on the long peer: the self-stop at 5 s (or the end at 7 s) cuts it.
    WindowEnd,
}

impl Cut {
    const fn target(self) -> (&'static str, &'static str) {
        match self {
            Self::Operator | Self::Revoked => (SLOW, SLOW_IP),
            Self::Between => (GAP, SLOW_IP),
            Self::WindowEnd => (LONG, LONG_IP),
        }
    }

    const fn reasons(self) -> &'static [StopReason] {
        match self {
            Self::Operator | Self::Between => &[StopReason::Operator],
            Self::Revoked => &[StopReason::PassRevoked],
            Self::WindowEnd => &[StopReason::WindowEnding, StopReason::PassExpired],
        }
    }
}

/// One hop as the batch reported it: the outcome, bytes written, the stop.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HopTrace {
    complete: bool,
    sent_bytes: u64,
    stopped: Option<StopReason>,
}

/// What a batch cut by a stop left, as the client and the peer saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BatchTrace {
    hops: Vec<HopTrace>,
    /// The refusal that ended the batch between two requests, if one did.
    ended_by: Option<String>,
    /// Virtual time each request head reached the peer.
    peer_at: Vec<u64>,
    /// Bytes the peer received on each connection.
    peer_bytes: Vec<u64>,
    /// Requests at the peer 10 s after the batch returned.
    peer_later: usize,
    /// A new replay sent right after: `None` when it was sent, else the
    /// refusal's reason.
    after: Option<String>,
    /// Requests at the peer after that replay.
    peer_after: usize,
}

const TIMES: u32 = 5;

fn batch_cut(seed: u64, cut: Cut, capture: bool) -> LabRun<Ran<BatchTrace>> {
    let setup = Setup {
        capture,
        ..Setup::new(RelayPolicy::Block, scope(&[SLOW, LONG, GAP]), "")
    };
    let (host, ip) = cut.target();
    let (run, _net) = run(seed, &setup, move |cx, ctl| async move {
        let batch = {
            let client = ctl.replay.clone();
            cx.spawn(
                move |scx| async move { client.send_times(&scx, &replay_get(host), TIMES).await },
            )
            .expect("spawn batch")
        };
        match cut {
            Cut::Operator => {
                sleep(cx.now(), Duration::from_millis(3_000)).await;
                ctl.stop.stop(StopReason::Operator, "teapot stop");
            }
            Cut::Between => {
                // Two requests answered by 2.6 s; the third waits on its
                // lookup until 4.6 s.
                sleep(cx.now(), Duration::from_millis(3_500)).await;
                ctl.stop.stop(StopReason::Operator, "teapot stop");
            }
            Cut::Revoked => {
                sleep(cx.now(), Duration::from_millis(2_100)).await;
                ctl.rewrite_pass(PassSpec {
                    revoked: true,
                    ..PassSpec::open()
                });
            }
            Cut::WindowEnd => {
                sleep(cx.now(), Duration::from_millis(4_500)).await;
                ctl.rewrite_pass(PassSpec {
                    until: "2030-01-01T00:00:07Z",
                    ..PassSpec::open()
                });
            }
        }
        let mut batch = batch;
        let batch = batch
            .join(&cx)
            .await
            .expect("join")
            .expect("the first request was written");
        sleep(cx.now(), Duration::from_secs(10)).await;
        let peer = ctl.net.handle(sock(ip, 80));
        let peer_later = peer.requests().len();
        let peer_at = peer.requests().iter().map(|r| r.at.as_nanos()).collect();
        let peer_bytes = peer.connections().iter().map(|c| c.far.bytes_in).collect();
        let after = ctl
            .replay
            .send(&cx, &replay_get(host))
            .await
            .err()
            .map(|e| reason_of(&e));
        let peer_after = peer.requests().len();
        BatchTrace {
            hops: batch
                .sent
                .iter()
                .flat_map(|r| r.hops.iter())
                .map(|h| HopTrace {
                    complete: h.outcome == Outcome::Complete,
                    sent_bytes: h.sent_bytes,
                    stopped: match &h.outcome {
                        Outcome::Stopped { interruption } => Some(interruption.reason),
                        _ => None,
                    },
                })
                .collect(),
            ended_by: batch.ended_by.as_ref().map(reason_of),
            peer_at,
            peer_bytes,
            peer_later,
            after,
            peer_after,
        }
    });
    run
}

/// The claims every cut must meet (module docs): nothing new after the
/// stop, and the bytes already sent told apart.
#[track_caller]
fn assert_batch_cut(cut: Cut, ran: &Ran<BatchTrace>) {
    let t = &ran.out;
    let reasons = cut.reasons();
    let n = t.hops.len();
    assert!(
        n >= 1 && n < TIMES as usize,
        "{cut:?}: the batch went on: {t:?}"
    );
    // Every hop before the last completed; the last was cut by the stop,
    // or the stop refused the next request before anything was written.
    assert!(t.hops[..n - 1].iter().all(|h| h.complete), "{cut:?}: {t:?}");
    let last = &t.hops[n - 1];
    if let Some(reason) = last.stopped {
        assert!(reasons.contains(&reason), "{cut:?}: {t:?}");
        assert!(last.sent_bytes > 0, "{cut:?}: {t:?}");
        assert!(
            t.ended_by.is_none(),
            "{cut:?}: the cut ends the batch: {t:?}"
        );
    } else {
        assert!(last.complete, "{cut:?}: {t:?}");
        let ended = t.ended_by.as_deref().expect("ended by the stop");
        assert!(
            reasons.iter().any(|r| r.as_str() == ended) || ended == "window-too-short",
            "{cut:?}: {t:?}"
        );
    }
    // At the peer: one request per hop, all of them written, and nothing
    // more, then or 10 s later.
    assert_eq!(t.peer_at.len(), n, "{cut:?}: {t:?}");
    assert_eq!(
        t.peer_later, n,
        "{cut:?}: no new send after the stop: {t:?}"
    );
    assert_eq!(
        t.peer_bytes,
        t.hops.iter().map(|h| h.sent_bytes).collect::<Vec<_>>(),
        "{cut:?}: the peer got exactly what each hop wrote: {t:?}"
    );
    assert_eq!(
        ran.handed,
        n as u64 + u64::from(t.after.is_none()),
        "{cut:?}: a unit per request"
    );
    // Right after: an operator stop admits new work at once; a pass stop
    // refuses it and nothing reaches the peer.
    match cut {
        Cut::Operator | Cut::Between => {
            assert_eq!(t.after, None, "{t:?}");
            assert_eq!(t.peer_after, n + 1);
        }
        Cut::Revoked | Cut::WindowEnd => {
            let after = t.after.as_deref().expect("refused");
            assert!(
                reasons.iter().any(|r| r.as_str() == after),
                "{cut:?}: {after}"
            );
            assert_eq!(t.peer_after, n, "{cut:?}");
        }
    }
}

#[test]
fn an_operator_stop_during_a_times_5_replay_ends_it_and_nothing_new_is_sent() {
    for seed in 0..3 {
        let run = batch_cut(seed, Cut::Operator, false);
        assert_batch_cut(Cut::Operator, &run.output);
        // Stopped at 3.0 s: two answered (1.3 s, 2.6 s), the third cut.
        let hops = &run.output.out.hops;
        assert_eq!(hops.len(), 3, "seed {seed}: {hops:?}");
        assert_eq!(hops[2].stopped, Some(StopReason::Operator));
    }
}

#[test]
fn a_stop_between_requests_2_and_3_of_a_times_5_replay_ends_it_with_nothing_more_sent() {
    for seed in 0..3 {
        let run = batch_cut(seed, Cut::Between, false);
        assert_batch_cut(Cut::Between, &run.output);
        let t = &run.output.out;
        assert_eq!(t.hops.len(), 2, "seed {seed}: {t:?}");
        assert!(t.hops.iter().all(|h| h.complete), "seed {seed}: {t:?}");
        assert_eq!(
            t.ended_by.as_deref(),
            Some("operator"),
            "seed {seed}: {t:?}"
        );
    }
}

#[test]
fn a_revocation_during_a_times_5_replay_ends_it_and_nothing_new_is_sent() {
    for seed in 0..3 {
        let run = batch_cut(seed, Cut::Revoked, false);
        assert_batch_cut(Cut::Revoked, &run.output);
    }
}

#[test]
fn the_window_ending_during_a_times_5_replay_ends_it_and_nothing_new_is_sent() {
    for seed in 0..3 {
        let run = batch_cut(seed, Cut::WindowEnd, false);
        assert_batch_cut(Cut::WindowEnd, &run.output);
        // The first answered at 4 s; the second was in flight.
        let hops = &run.output.out.hops;
        assert_eq!(hops.len(), 2, "seed {seed}: {hops:?}");
        assert!(hops[1].stopped.is_some(), "seed {seed}: {hops:?}");
    }
}

#[test]
fn the_flows_of_a_cut_batch_tell_bytes_sent_before_the_stop_from_new_sends() {
    for cut in [Cut::Operator, Cut::Revoked, Cut::WindowEnd] {
        let run = batch_cut(40, cut, true);
        let ran = &run.output;
        assert_batch_cut(cut, ran);
        let n = ran.out.hops.len();
        let flows = &ran.flows;
        // One flow per request the peer got, plus the replay after an
        // operator stop.
        let expected = n + usize::from(ran.out.after.is_none());
        assert_eq!(flows.len(), expected, "{cut:?}: {flows:?}");
        for (i, hop) in ran.out.hops.iter().enumerate() {
            let flow = &flows[i];
            assert_eq!(flow.provenance, Provenance::Originated);
            if let Some(reason) = hop.stopped {
                assert_eq!(flow.state, FlowState::Interrupted, "{cut:?}: {flow:?}");
                assert!(
                    has_tag(flow, reason.tag()),
                    "{cut:?}: {:?}",
                    flow.annotations
                );
                let error = flow.error.as_deref().unwrap_or_default();
                let said = format!(
                    "stopped ({reason}) after {} originated bytes were sent; not retried",
                    hop.sent_bytes
                );
                assert!(error.contains(&said), "{cut:?}: {error}");
            } else {
                assert_eq!(flow.state, FlowState::Complete, "{cut:?}: {flow:?}");
            }
        }
        if ran.out.after.is_none() {
            // The send after the stop is a new flow, complete, untagged.
            let fresh = &flows[n];
            assert_eq!(fresh.state, FlowState::Complete);
            assert!(!has_tag(fresh, OPERATOR_STOPPED_TAG), "{fresh:?}");
        }
    }
}

#[test]
fn stops_during_a_batch_are_deterministic_over_the_seed_loop() {
    for cut in [Cut::Operator, Cut::Revoked, Cut::WindowEnd] {
        let summary = SeedLoop::new(0..6).check(|seed| {
            let LabRun { output, report } = batch_cut(seed, cut, false);
            assert_batch_cut(cut, &output);
            LabRun {
                output: output.out,
                report,
            }
        });
        assert!(summary.distinct_schedules >= 2, "{cut:?}: {summary:?}");
    }
}

// ---- ceilings --------------------------------------------------------------------------

#[test]
fn with_19_units_left_a_times_20_replay_dials_nothing_and_19_are_sent() {
    for seed in 0..3 {
        let setup = Setup {
            prespent: 981,
            capture: false,
            ..Setup::new(RelayPolicy::Block, scope(&[APP]), "")
        };
        let (run, net) = run(seed, &setup, |cx, ctl| async move {
            let twenty = ctl.replay.send_times(&cx, &replay_get(APP), 20).await;
            let dials_after_refusal = ctl.net.dials().len();
            let bytes_after_refusal = ctl.net.handle(sock(APP_IP, 80)).bytes_received();
            let left = ctl.allocator.left();
            let nineteen = ctl.replay.send_times(&cx, &replay_get(APP), 19).await;
            (
                twenty.err().map(|e| reason_of(&e)),
                dials_after_refusal,
                bytes_after_refusal,
                left,
                nineteen.map(|b| (b.sent.len(), b.ended_by.is_none())),
            )
        });
        let ran = run.output;
        let (twenty, dials, bytes, left, nineteen) = ran.out;
        assert_eq!(twenty.as_deref(), Some("ceiling-reached"), "seed {seed}");
        assert_eq!((dials, bytes), (0, 0), "seed {seed}: no dial, no byte");
        assert_eq!(left, Some(19));
        assert_eq!(nineteen, Ok((19, true)), "seed {seed}");
        assert_eq!(net.handle(sock(APP_IP, 80)).requests().len(), 19);
        assert_eq!((ran.ledger, ran.handed), (1_000, 19));
    }
}

/// Every path that spends a unit, at an exhausted ceiling.
const SPENDING: &str = r#"
[[intercept.rules]]
name = "held"
filter = "path:/held"

[[rules]]
name = "move"
kind = "map-remote"
filter = "path:/moved"
to = "http://staging.example.test"

[[rules]]
name = "debug"
kind = "set-header"
filter = "path:/ruled"
header = "X-Debug"
value = "1"
"#;

#[test]
fn an_exhausted_ceiling_refuses_what_spends_a_unit_and_lets_content_edits_through() {
    let setup = Setup {
        pass: PassSpec {
            ceiling: Some(5),
            ..PassSpec::open()
        },
        prespent: 5,
        ..Setup::new(RelayPolicy::Block, scope(&[APP, STAGING]), SPENDING)
    };
    let (run, net) = run(50, &setup, |cx, ctl| async move {
        let replay = ctl
            .replay
            .send(&cx, &replay_get(APP))
            .await
            .err()
            .map(|e| reason_of(&e));
        let mapped = send(&ctl, &get("/moved", APP)).await;
        // An intercept edit of the destination: a new request.
        let mut c = open_and_send(&ctl, &get("/held", APP)).await;
        let held = ctl.paused(&cx, 1).await.remove(0);
        let change = with_header(&held, "Host", STAGING);
        ctl.queue()
            .resume(held.id, Decision::Request(Box::new(change)))
            .expect("resume");
        let moved = read_reply(&mut c).await;
        // Content edits spend nothing, so they still go.
        let ruled = send(&ctl, &get("/ruled", APP)).await;
        let mut c = open_and_send(&ctl, &get("/held", APP)).await;
        let held = ctl.paused(&cx, 1).await.remove(0);
        let change = with_header(&held, "X-Edited", "1");
        ctl.queue()
            .resume(held.id, Decision::Request(Box::new(change)))
            .expect("resume");
        let content = read_reply(&mut c).await;
        let plain = send(&ctl, &get("/plain", APP)).await;
        (replay, mapped, moved, ruled, content, plain)
    });
    let ran = run.output;
    let (replay, mapped, moved, ruled, content, plain) = ran.out;
    assert_eq!(replay.as_deref(), Some("ceiling-reached"));
    for (what, answer) in [("map-remote", &mapped), ("intercept move", &moved)] {
        let got = answer.as_ref().expect("a reply");
        assert_eq!(got.status, 403, "{what}: {got:?}");
        assert_eq!(
            got.code().as_deref(),
            Some("ceiling-reached"),
            "{what}: {got:?}"
        );
    }
    // Zero bytes and no connection attempt to where the moves were going.
    net.assert_untouched(sock(STAGING_IP, 80));
    net.assert_untouched(sock(STAGING_IP, 443));
    for reply in [&ruled, &content, &plain] {
        assert_eq!(reply.as_ref().map(|r| r.status), Some(200), "{reply:?}");
    }
    let targets: Vec<String> = net
        .handle(sock(APP_IP, 80))
        .requests()
        .iter()
        .map(|r| r.target.clone())
        .collect();
    assert_eq!(targets, ["/ruled", "/held", "/plain"]);
    assert_eq!((ran.ledger, ran.handed), (5, 0), "nothing more was spent");
}

// ---- the window ---------------------------------------------------------------------------

#[test]
fn a_batch_that_would_outlast_the_window_is_refused_before_the_first_dial() {
    // Ends 60 s after the start: the self-stop is at 58 s. One request may
    // take 25 s; three may take 75 s.
    let setup = Setup {
        pass: PassSpec {
            until: "2030-01-01T00:01:00Z",
            ..PassSpec::open()
        },
        capture: false,
        ..Setup::new(RelayPolicy::Block, scope(&[APP]), "")
    };
    let (run, net) = run(51, &setup, |cx, ctl| async move {
        let three = ctl
            .replay
            .send_times(&cx, &replay_get(APP), 3)
            .await
            .err()
            .map(|e| reason_of(&e));
        let dials_after = ctl.net.dials().len();
        let one = ctl.replay.send(&cx, &replay_get(APP)).await.is_ok();
        (three, dials_after, one)
    });
    let ran = run.output;
    let (three, dials_after, one) = ran.out;
    assert_eq!(three.as_deref(), Some("window-too-short"));
    assert_eq!(dials_after, 0, "no dial for the refused batch");
    assert!(one, "one request fits");
    assert_eq!(net.handle(sock(APP_IP, 80)).requests().len(), 1);
    assert_eq!(ran.handed, 1);
}

// ---- both `pass.relay` settings -----------------------------------------------------------

/// An intercept rule on `/held` and a `set-header` rule on `/ruled`.
const EDITS: &str = r#"
[[intercept.rules]]
name = "held"
filter = "path:/held"

[[rules]]
name = "debug"
kind = "set-header"
filter = "path:/ruled"
header = "X-Debug"
value = "1"
"#;

/// The four kinds of request to `host`: untouched relayed, rule-edited,
/// intercept-edited (content only), and a replay. The replies, then the
/// replay's refusal reason (`None`: sent).
async fn four_kinds(cx: &Cx, ctl: &Ctl, host: &str) -> (Vec<Option<Reply>>, Option<String>) {
    let plain = send(ctl, &get("/plain", host)).await;
    let ruled = send(ctl, &get("/ruled", host)).await;
    let mut c = open_and_send(ctl, &get("/held", host)).await;
    let held = ctl.paused(cx, 1).await.remove(0);
    ctl.queue()
        .resume(
            held.id,
            Decision::Request(Box::new(with_header(&held, "X-Edited", "1"))),
        )
        .expect("resume");
    let edited = read_reply(&mut c).await;
    let replay = ctl
        .replay
        .send(cx, &replay_get(host))
        .await
        .err()
        .map(|e| reason_of(&e));
    (vec![plain, ruled, edited], replay)
}

#[derive(Debug, PartialEq, Eq)]
struct RelayTrace {
    /// Statuses and refusal codes to the third party, then to the app.
    third: Vec<(u16, Option<String>)>,
    third_replay: Option<String>,
    app: Vec<(u16, Option<String>)>,
    app_replay: Option<String>,
    /// Request targets each peer received.
    third_seen: Vec<String>,
    app_seen: Vec<String>,
    /// Dials to the third party.
    third_dials: usize,
}

fn relay_matrix(seed: u64, relay: RelayPolicy, capture: bool) -> LabRun<Ran<RelayTrace>> {
    let setup = Setup {
        capture,
        ..Setup::new(relay, scope(&[APP, THIRD]), EDITS)
    };
    let (run, _net) = run(seed, &setup, |cx, ctl| async move {
        let (third, third_replay) = four_kinds(&cx, &ctl, THIRD).await;
        let (app, app_replay) = four_kinds(&cx, &ctl, APP).await;
        let codes = |replies: Vec<Option<Reply>>| {
            replies
                .into_iter()
                .map(|r| {
                    let r = r.expect("a reply");
                    (r.status, r.code())
                })
                .collect()
        };
        let targets_at = |ip: &str| {
            ctl.net
                .handle(sock(ip, 80))
                .requests()
                .iter()
                .map(|r| r.target.clone())
                .collect()
        };
        RelayTrace {
            third: codes(third),
            third_replay,
            app: codes(app),
            app_replay,
            third_seen: targets_at(THIRD_IP),
            app_seen: targets_at(APP_IP),
            third_dials: ctl.net.dials_to(sock(THIRD_IP, 80)).len(),
        }
    });
    run
}

#[track_caller]
fn assert_relay_matrix(relay: RelayPolicy, ran: &Ran<RelayTrace>) {
    let t = &ran.out;
    let refused = (403, Some("address-not-listed".to_owned()));
    // The third party: only an untouched relayed request under `allow`
    // reaches it; every edited or originated request is refused before a
    // dial, under both settings.
    let untouched = match relay {
        RelayPolicy::Allow => (200, None),
        RelayPolicy::Block => refused.clone(),
    };
    assert_eq!(
        t.third,
        [untouched, refused.clone(), refused],
        "{relay:?}: {t:?}"
    );
    assert_eq!(
        t.third_replay.as_deref(),
        Some("address-not-listed"),
        "{relay:?}"
    );
    match relay {
        RelayPolicy::Allow => {
            assert_eq!(t.third_seen, ["/plain"], "{relay:?}: {t:?}");
            assert_eq!(t.third_dials, 1, "{relay:?}: {t:?}");
        }
        RelayPolicy::Block => {
            assert!(t.third_seen.is_empty(), "{relay:?}: {t:?}");
            assert_eq!(t.third_dials, 0, "{relay:?}: no connection attempt");
        }
    }
    // The listed app: all four go, under both settings.
    assert_eq!(
        t.app,
        [(200, None), (200, None), (200, None)],
        "{relay:?}: {t:?}"
    );
    assert_eq!(t.app_replay, None, "{relay:?}");
    assert_eq!(t.app_seen, ["/plain", "/ruled", "/held", "/"], "{relay:?}");
    // Only the replay to the app spent a unit.
    assert_eq!(ran.handed, 1, "{relay:?}");
}

#[test]
fn both_relay_settings_hold_edited_and_originated_requests_to_the_pass() {
    for relay in [RelayPolicy::Allow, RelayPolicy::Block] {
        let run = relay_matrix(60, relay, true);
        let ran = &run.output;
        assert_relay_matrix(relay, ran);
        // Recorded as it happened: the untouched one relayed (off the pass
        // under `allow`), the edited ones originated.
        let third: Vec<&Flow> = ran
            .flows
            .iter()
            .filter(|f| f.destination.as_ref().is_some_and(|d| d.host == THIRD))
            .collect();
        assert!(third.len() >= 3, "{relay:?}: {third:?}");
        assert_eq!(third[0].provenance, Provenance::Relayed, "{relay:?}");
        assert_eq!(
            has_tag(third[0], OFF_PASS_TAG),
            relay == RelayPolicy::Allow,
            "{relay:?}: {:?}",
            third[0].annotations
        );
        for flow in &third[1..3] {
            assert_eq!(
                flow.provenance,
                Provenance::Originated,
                "{relay:?}: {flow:?}"
            );
            assert_eq!(flow.request_sent, None, "{relay:?}: nothing was sent");
        }
        assert!(has_tag(third[2], EDITED_TAG), "{relay:?}");
    }
}

#[test]
fn both_relay_settings_are_deterministic_over_the_seed_loop() {
    for relay in [RelayPolicy::Allow, RelayPolicy::Block] {
        let summary = SeedLoop::new(0..6).check(|seed| {
            let LabRun { output, report } = relay_matrix(seed, relay, false);
            assert_relay_matrix(relay, &output);
            LabRun {
                output: output.out,
                report,
            }
        });
        assert!(summary.distinct_schedules >= 2, "{relay:?}: {summary:?}");
    }
}

// ---- allocator interleavings ---------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Interleaved {
    /// Per command: requests written, and the refusal that ended it.
    commands: Vec<(usize, Option<String>)>,
    /// Requests each peer received.
    app: usize,
    staging: usize,
}

/// Three commands at once against a ceiling of 7 (9 wanted): two
/// `--times 3` batches (all or none) and three single sends.
fn interleaved(seed: u64) -> LabRun<Ran<Interleaved>> {
    let setup = Setup {
        pass: PassSpec {
            ceiling: Some(7),
            ..PassSpec::open()
        },
        capture: false,
        ..Setup::new(RelayPolicy::Block, scope(&[APP, STAGING]), "")
    };
    let (run, _net) = run(seed, &setup, |cx, ctl| async move {
        let mut handles = Vec::new();
        for (host, times) in [(APP, 3_u32), (STAGING, 3), (APP, 0)] {
            let client = ctl.replay.clone();
            handles.push(
                cx.spawn(move |scx| async move {
                    if times > 0 {
                        return match client.send_times(&scx, &replay_get(host), times).await {
                            Ok(batch) => (batch.sent.len(), batch.ended_by.map(|e| reason_of(&e))),
                            Err(e) => (0, Some(reason_of(&e))),
                        };
                    }
                    let mut sent = 0;
                    for _ in 0..3 {
                        match client.send(&scx, &replay_get(host)).await {
                            Ok(_) => sent += 1,
                            Err(e) => return (sent, Some(reason_of(&e))),
                        }
                    }
                    (sent, None)
                })
                .expect("spawn"),
            );
        }
        let mut commands = Vec::new();
        for mut h in handles {
            commands.push(h.join(&cx).await.expect("join"));
        }
        Interleaved {
            commands,
            app: ctl.net.handle(sock(APP_IP, 80)).requests().len(),
            staging: ctl.net.handle(sock(STAGING_IP, 80)).requests().len(),
        }
    });
    run
}

#[test]
fn concurrent_replays_never_send_a_request_without_a_unit_over_the_seed_loop() {
    let summary = SeedLoop::new(0..8).check(|seed| {
        let LabRun { output, report } = interleaved(seed);
        let t = &output.out;
        let sent: usize = t.commands.iter().map(|c| c.0).sum();
        assert_eq!(t.app + t.staging, sent, "seed {seed}: {t:?}");
        assert_eq!(
            output.handed, sent as u64,
            "seed {seed}: a unit per request"
        );
        assert!(sent <= 7, "seed {seed}: past the ceiling: {t:?}");
        assert!(
            output.ledger <= 7 && output.ledger >= output.handed,
            "seed {seed}"
        );
        for (n, refusal) in &t.commands {
            if let Some(reason) = refusal {
                assert_eq!(reason, "ceiling-reached", "seed {seed}: {t:?}");
            } else {
                assert_eq!(*n, 3, "seed {seed}: {t:?}");
            }
        }
        // A batch is all or none.
        assert!(matches!(t.commands[0].0, 0 | 3) && matches!(t.commands[1].0, 0 | 3));
        LabRun {
            output: output.out,
            report,
        }
    });
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
}

// ---- intercepted flows under a pass stop (from bn-1he) -------------------------------------

/// The target of a held request.
fn target_of(held: &HeldFlow) -> String {
    held.snapshot
        .request
        .line
        .as_ref()
        .map_or_else(String::new, |l| {
            String::from_utf8_lossy(&l.target.0).into_owned()
        })
}

#[test]
fn a_latched_pass_stop_keeps_paused_flows_paused_refuses_an_edited_resume_and_relays_an_unedited_one()
 {
    // Under `relay = "allow"`, relayed traffic to the third party goes off
    // the pass whatever the pass says; to the app (listed) the gate checks it
    // in full, and a revoked pass permits nothing there.
    let config = r#"
[[intercept.rules]]
name = "all"
filter = "path:/held"
"#;
    let (run, net) = run(
        70,
        &Setup::new(RelayPolicy::Allow, scope(&[APP, THIRD]), config),
        |cx, ctl| async move {
            let mut one = open_and_send(&ctl, &get("/held/one", THIRD)).await;
            let _ = ctl.paused(&cx, 1).await;
            let mut two = open_and_send(&ctl, &get("/held/two", THIRD)).await;
            let _ = ctl.paused(&cx, 2).await;
            let mut three = open_and_send(&ctl, &get("/held/three", APP)).await;
            let held = ctl.paused(&cx, 3).await;
            ctl.rewrite_pass(PassSpec {
                revoked: true,
                ..PassSpec::open()
            });
            // The watch finds it; nothing calls in.
            sleep(cx.now(), Duration::from_secs(3)).await;
            let latched = ctl.stop.latched().map(|l| l.reason);
            let still_paused = ctl.queue().len();
            let targets: Vec<String> = held.iter().map(target_of).collect();
            ctl.queue()
                .resume(
                    held[0].id,
                    Decision::Request(Box::new(with_header(&held[0], "X-Edited", "1"))),
                )
                .expect("resume edited");
            let edited = read_reply(&mut one).await;
            let third_after_edited = ctl.net.handle(sock(THIRD_IP, 80)).requests().len();
            ctl.queue()
                .resume(held[1].id, Decision::Forward)
                .expect("resume unedited");
            let unedited = read_reply(&mut two).await;
            ctl.queue()
                .resume(held[2].id, Decision::Forward)
                .expect("resume unedited to the app");
            let listed = read_reply(&mut three).await;
            let resume = ctl.stop.resume().err().map(|e| e.reason);
            (
                latched,
                still_paused,
                targets,
                (edited, third_after_edited),
                unedited,
                listed,
                resume,
            )
        },
    );
    let ran = run.output;
    let (latched, still_paused, targets, (edited, third_after_edited), unedited, listed, resume) =
        ran.out;
    assert_eq!(latched, Some(StopReason::PassRevoked));
    assert_eq!(still_paused, 3, "a stop releases no paused flow");
    assert_eq!(targets, ["/held/one", "/held/two", "/held/three"]);
    // The edited resume is originated traffic: refused, nothing sent.
    let edited = edited.expect("a reply");
    assert_eq!(edited.status, 403, "{edited:?}");
    assert!(
        matches!(edited.code().as_deref(), Some("revoked" | "pass-revoked")),
        "{edited:?}"
    );
    assert_eq!(third_after_edited, 0, "the edited resume reached no peer");
    // The unedited one is relayed traffic, which no stop touches.
    let unedited = unedited.expect("a reply");
    assert_eq!(
        unedited.status, 200,
        "relayed traffic goes on: {unedited:?}"
    );
    let seen = net.handle(sock(THIRD_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, "/held/two");
    let head = String::from_utf8_lossy(&seen[0].head).to_ascii_lowercase();
    assert!(!head.contains("x-edited"), "{head}");
    // To the listed app, the revoked pass itself refuses it (the gate, not
    // the stop path), before a dial.
    let listed = listed.expect("a reply");
    assert_eq!(listed.status, 403, "{listed:?}");
    assert_eq!(listed.code().as_deref(), Some("revoked"), "{listed:?}");
    net.assert_untouched(sock(APP_IP, 80));
    assert_eq!(
        resume,
        Some(StopReason::PassRevoked),
        "resume refused while revoked"
    );
    assert_eq!(ran.handed, 0);
    let off_pass = ran
        .flows
        .iter()
        .find(|f| {
            f.request
                .line
                .as_ref()
                .is_some_and(|l| l.target.0 == b"/held/two")
        })
        .expect("the relayed flow");
    assert_eq!(off_pass.provenance, Provenance::Relayed);
    assert!(
        has_tag(off_pass, OFF_PASS_TAG),
        "{:?}",
        off_pass.annotations
    );
}

// ---- an intercept edit that moves the host inside a tunnel (from bn-1he) ----------------------

#[test]
fn an_intercept_edit_moving_the_host_inside_a_tunnel_reaches_the_new_host_with_its_server_name() {
    let config = r#"
[[intercept.rules]]
name = "app"
filter = "host:app.example.test"
"#;
    for seed in [71, 72] {
        let (run, net) = run(
            seed,
            &Setup::new(RelayPolicy::Block, scope(&[APP, STAGING]), config),
            |cx, ctl| async move {
                let (established, tls) = tunnel(&ctl, "app.example.test:443", APP).await;
                let mut tls = tls.expect("tunnel");
                tls.write_all(&get("/x", APP))
                    .await
                    .expect("write inside tls");
                let held = ctl.paused(&cx, 1).await.remove(0);
                let dialled_while_paused = dials(&ctl.net);
                ctl.queue()
                    .resume(
                        held.id,
                        Decision::Request(Box::new(with_header(&held, "Host", STAGING))),
                    )
                    .expect("resume");
                (
                    established,
                    dialled_while_paused,
                    read_reply(&mut tls).await,
                )
            },
        );
        let ran = run.output;
        let (established, dialled_while_paused, reply) = ran.out;
        assert_eq!(established, 200, "seed {seed}");
        assert!(dialled_while_paused.is_empty(), "seed {seed}");
        assert_eq!(reply.expect("reply").body, "staged", "seed {seed}");
        // The old host is never contacted; the new one gets its own name as
        // the TLS server name and in `Host`.
        assert_eq!(dials(&net), [sock(STAGING_IP, 443)], "seed {seed}");
        net.assert_untouched(sock(APP_IP, 443));
        let conns = net.handle(sock(STAGING_IP, 443)).connections();
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].sni.as_deref(), Some(STAGING), "seed {seed}");
        assert_eq!(conns[0].requests[0].host.as_deref(), Some(STAGING));
        assert_eq!(ran.handed, 1, "a destination change spends one unit");
        let flow = &ran.flows[0];
        assert_eq!(flow.provenance, Provenance::Originated);
        assert!(
            has_tag(flow, EDITED_DESTINATION_TAG),
            "{:?}",
            flow.annotations
        );
        let to = flow.destination.as_ref().expect("destination");
        assert_eq!(
            (to.scheme.to_string(), to.host.as_str(), to.port),
            ("https".to_owned(), STAGING, 443)
        );
    }
}

// ---- a stop cuts edited relayed requests (bn-27oj's variants) -------------------------------

/// What a client saw of a request whose upstream never answers (or never
/// reads), and how long after the stop it saw it.
#[derive(Debug)]
struct Cut2 {
    reply: Option<Reply>,
    waited: Duration,
}

/// Sends a request held by the intercept rule on the silent host, resumes
/// it (`edit`: with a header added), and stops 2 s later.
fn stop_after_intercept_resume(seed: u64, edit: bool) -> (Ran<Cut2>, VirtualNet) {
    let config = r#"
[[intercept.rules]]
name = "silent"
filter = "host:silent.example.test"
"#;
    let (run, net) = run(
        seed,
        &Setup::new(RelayPolicy::Block, scope(&[SILENT]), config),
        move |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/", SILENT)).await;
            let held = ctl.paused(&cx, 1).await.remove(0);
            let decision = if edit {
                Decision::Request(Box::new(with_header(&held, "X-Edited", "1")))
            } else {
                Decision::Forward
            };
            ctl.queue().resume(held.id, decision).expect("resume");
            sleep(cx.now(), Duration::from_secs(2)).await;
            let stopped_at = cx.now();
            ctl.stop.stop(StopReason::Operator, "teapot stop");
            let reply = read_reply(&mut c).await;
            Cut2 {
                reply,
                waited: Duration::from_nanos(cx.now().duration_since(stopped_at)),
            }
        },
    );
    (run.output, net)
}

#[test]
fn a_stop_cuts_an_intercept_edited_request_waiting_on_a_silent_peer() {
    let (ran, net) = stop_after_intercept_resume(80, true);
    // The relay would time the wait out after 11 s: the stop ended it.
    assert!(
        ran.out.waited <= Duration::from_secs(1),
        "{:?}",
        ran.out.waited
    );
    let reply = ran.out.reply.expect("a reply");
    assert_eq!(reply.code().as_deref(), Some("operator"), "{reply:?}");
    assert_eq!(
        dials(&net),
        [sock(SILENT_IP, 80)],
        "sent once, never retried"
    );
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(has_tag(flow, EDITED_TAG), "{:?}", flow.annotations);
    assert!(
        has_tag(flow, OPERATOR_STOPPED_TAG),
        "{:?}",
        flow.annotations
    );
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("stopped (operator) after") && error.contains("originated bytes were sent"),
        "{error}"
    );
}

#[test]
fn a_stop_cut_intercept_edited_request_is_recorded_interrupted() {
    let (ran, _net) = stop_after_intercept_resume(83, true);
    assert_eq!(
        ran.flows[0].state,
        FlowState::Interrupted,
        "{:?}",
        ran.flows[0]
    );
}

#[test]
fn a_stop_does_not_cut_an_unedited_intercept_resume_waiting_on_the_peer() {
    let (ran, _net) = stop_after_intercept_resume(81, false);
    let reply = ran.out.reply.expect("a reply");
    assert_ne!(reply.code().as_deref(), Some("operator"), "{reply:?}");
    assert!(
        ran.out.waited > Duration::from_secs(1),
        "{:?}",
        ran.out.waited
    );
    assert!(
        ran.flows.iter().all(|f| !has_tag(f, OPERATOR_STOPPED_TAG)),
        "{:?}",
        ran.flows
    );
}

/// The body of the upload: well past the 64 KiB a virtual connection
/// buffers each way, so the write to a peer that never reads blocks.
const UPLOAD: usize = 256 * 1024;

#[test]
fn a_stop_cuts_a_rule_edited_upload_blocked_on_a_full_peer_window() {
    let rules = r#"
[[rules]]
name = "debug"
kind = "set-header"
filter = "host:sink.example.test"
header = "X-Debug"
value = "1"
"#;
    let (run, net) = run(
        82,
        &Setup::new(RelayPolicy::Block, scope(&[SINK]), rules),
        |cx, ctl| async move {
            let client = {
                let ctl = ctl.clone();
                cx.spawn(move |scx| async move {
                    let mut c = ctl.client();
                    let head = format!(
                        "POST /upload HTTP/1.1\r\nHost: {SINK}\r\nContent-Length: {UPLOAD}\r\n\r\n"
                    );
                    let _ = c.write_all(head.as_bytes()).await;
                    // Blocks once both windows are full; ends when the
                    // proxy drops the connection.
                    let _ = c.write_all(&vec![b'x'; UPLOAD]).await;
                    let reply = read_reply(&mut c).await;
                    (reply, scx.now())
                })
                .expect("spawn client")
            };
            sleep(cx.now(), Duration::from_secs(2)).await;
            let stopped_at = cx.now();
            let written_at_stop: u64 = ctl
                .net
                .connections()
                .iter()
                .filter(|c| c.addr == sock(SINK_IP, 80))
                .map(|c| c.near.bytes_out)
                .sum();
            ctl.stop.stop(StopReason::Operator, "teapot stop");
            let mut client = client;
            let (reply, done) = client.join(&cx).await.expect("client");
            sleep(cx.now(), Duration::from_secs(1)).await;
            let conns: Vec<_> = ctl
                .net
                .connections()
                .into_iter()
                .filter(|c| c.addr == sock(SINK_IP, 80))
                .collect();
            (
                reply,
                Duration::from_nanos(done.duration_since(stopped_at)),
                written_at_stop,
                conns,
                stopped_at,
            )
        },
    );
    let (reply, waited, written_at_stop, conns, stopped_at) = run.output.out;
    // The relay's idle timeout would end the blocked write after 13 s; the
    // stop ends it at once.
    assert!(waited <= Duration::from_secs(1), "{waited:?}");
    assert_eq!(dials(&net), [sock(SINK_IP, 80)], "sent once, never retried");
    assert_eq!(conns.len(), 1);
    let engine_end = &conns[0].near;
    assert!(written_at_stop > 0, "the upload had started");
    assert_eq!(
        engine_end.bytes_out, written_at_stop,
        "nothing more was written after the stop"
    );
    assert!(engine_end.bytes_out < UPLOAD as u64, "{engine_end:?}");
    let closed = engine_end
        .closed_at()
        .expect("the engine dropped the connection");
    assert!(
        closed.duration_since(stopped_at) <= ns(Duration::from_secs(1)),
        "{engine_end:?}"
    );
    if let Some(reply) = reply {
        assert_eq!(reply.code().as_deref(), Some("operator"), "{reply:?}");
    }
    let flow = &run.output.flows[0];
    assert!(
        has_tag(flow, OPERATOR_STOPPED_TAG),
        "{:?}",
        flow.annotations
    );
}
