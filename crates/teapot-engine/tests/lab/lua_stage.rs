//! Lab tests of bn-39op (M3, notes/m3-layout.md).
//!
//! The body-phase hooks at the peer: the 8.1 X-Debug example, an
//! out-of-scope edit refused, units spent, a slow hook delays only its flow
//! (50 concurrent), streamed flows skip, a flow no hook wants costs no
//! snapshot and no hand-off.
//!
//! Through the production HTTP/1 loop on the virtual network, with the
//! real Lua host: scripts are written to a user script directory and loaded
//! by the engine's loader (`Lua::load_scripts`, on the real runtime: both
//! Lua states are real threads), and the stage is `Lua::stage`, the one the
//! engine installs. A real pass, its ledger and the store as `intercept.rs`
//! has them.
//!
//! The hook thread is a real OS thread, which the lab runtime cannot
//! schedule: under virtual time, a wait on it would see the clock jump to
//! the deadline at once. Cases that need a hook to answer use [`Blocking`],
//! which waits for the reply with virtual time stopped (the thread answers
//! in microseconds; 30 s is only a hang guard). The deadline case uses the
//! engine's own `HookCaller`, holding the clock until the slow hook
//! enters. The lab then advances to the deadline while the hook is held.
//!
//! Owner: bn-39op. `lua_edit.rs` (bn-1plx) uses [`ScriptHost`] too.

use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::pin::pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::runtime::RuntimeBuilder;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use hallpass::StateDir;
use teapot_core::flow::{Flow, FlowId, FlowState, Provenance};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::intercept::{Intercept, InterceptSet};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::loader::{ScriptDirs, ScriptSet, ScriptStatus};
use teapot_engine::lua::stage::{HookFuture, HookService, LuaStage, SKIPPED_TAG, TIMEOUT_TAG};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::driver::BODY_STAGES_SKIPPED_TAG;
use teapot_engine::pipeline::headers_phase::BodyLimits;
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
use teapot_lua::access::ScriptStore;
use teapot_lua::handoff::{HookOutcome, HookReply};
use teapot_lua::hook::Work;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::lua::LuaConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

/// Only a hang guard (WORKER rule 11).
pub const HANG_GUARD: Duration = Duration::from_secs(30);

// ---- the Lua host -----------------------------------------------------------------

/// Runs `scenario` on the real asupersync runtime.
pub fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

/// A started Lua host with scripts loaded from a user script directory;
/// stopped when dropped.
pub struct ScriptHost {
    _tmp: tempfile::TempDir,
    /// The host.
    pub lua: Arc<Lua>,
    /// The set the load swapped in.
    pub set: Arc<ScriptSet>,
    /// bn-2476: the stages over this host skip the head check
    /// (`LuaStage::without_head_check`), for the equivalence tests.
    pub no_head_check: bool,
}

impl ScriptHost {
    /// `scripts` (name, text) loaded with a deadline that is only a hang
    /// guard; every one must load.
    pub fn load(scripts: &[(&str, &str)]) -> Self {
        Self::load_with(
            scripts,
            LuaConfig {
                hook_deadline: HANG_GUARD,
                ..LuaConfig::default()
            },
        )
    }

    /// As [`ScriptHost::load`], under `config`.
    pub fn load_with(scripts: &[(&str, &str)], config: LuaConfig) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("scripts");
        std::fs::create_dir_all(&user).expect("dir");
        for (name, text) in scripts {
            std::fs::write(user.join(format!("{name}.lua")), text).expect("write");
        }
        let lua = Arc::new(Lua::start(&config));
        let dirs = ScriptDirs {
            user: Some(user),
            project: None,
        };
        let set = on_runtime(async |cx| lua.load_scripts(cx, dirs, None).await.expect("load"));
        for (name, _) in scripts {
            let entry = set
                .entry(name)
                .unwrap_or_else(|| panic!("{name} not found"));
            assert_eq!(entry.status, ScriptStatus::Loaded, "{name}: {entry:?}");
        }
        Self {
            _tmp: tmp,
            lua,
            set,
            no_head_check: false,
        }
    }

    /// The engine's stage over this host, with hook calls answered by
    /// [`Blocking`] (for the lab runtime).
    pub fn blocking_stage(&self, scope: teapot_engine::gate::scope::ScopeSnapshot) -> LuaStage {
        self.checked(
            self.lua
                .stage(scope)
                .with_service(Arc::new(Blocking(Arc::clone(&self.lua)))),
        )
    }

    /// `stage`, without the head check when [`ScriptHost::no_head_check`].
    pub const fn checked(&self, stage: LuaStage) -> LuaStage {
        if self.no_head_check {
            stage.without_head_check()
        } else {
            stage
        }
    }
}

impl Drop for ScriptHost {
    fn drop(&mut self) {
        self.lua.stop();
    }
}

/// The engine's hook caller, waited on with the lab's virtual time stopped
/// (module docs): the lab task polls the real call until the hook thread
/// answers, without yielding to the lab scheduler.
pub struct Blocking(pub Arc<Lua>);

impl HookService for Blocking {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        let reply = wait_for_hook(&self.0, cx, request);
        Box::pin(std::future::ready(reply))
    }
}

/// An item ahead of the hook call parks the OS thread. Hold it through the
/// first poll so the caller always registers the same virtual deadline.
/// Then let the real thread reply while the lab is still frozen.
pub fn wait_for_hook(lua: &Lua, cx: &Cx, request: HookRequest) -> HookReply {
    let blocker = Blocker::hold(lua);
    wait_for_thread(lua.hook().call(cx, request), || drop(blocker), "hook reply")
}

/// Waits for a future whose pending work is on a real thread. The first
/// poll registers for its wake before releasing the external work.
pub fn wait_for_thread<T>(
    call: impl Future<Output = T>,
    release: impl FnOnce(),
    waiting_for: &str,
) -> T {
    struct WakeThread(mpsc::Sender<()>);

    impl Wake for WakeThread {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    let (wake, ready) = mpsc::channel();
    let mut call = pin!(call);
    let waker = Waker::from(Arc::new(WakeThread(wake)));
    let mut context = Context::from_waker(&waker);
    let deadline = Instant::now() + HANG_GUARD;
    let mut outcome = call.as_mut().poll(&mut context);
    release();
    loop {
        if let Poll::Ready(reply) = outcome {
            return reply;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        ready.recv_timeout(left).unwrap_or_else(|error| {
            panic!("waiting for {waiting_for}: {error}");
        });
        outcome = call.as_mut().poll(&mut context);
    }
}

/// Parks the hook thread in a native work item until released or dropped.
pub struct Blocker(Option<mpsc::Sender<()>>);

impl Blocker {
    pub fn hold(lua: &Lua) -> Self {
        let (release, wait) = mpsc::channel();
        let (entered, on_thread) = mpsc::channel();
        let work: Work = Box::new(move |_, _| {
            let _ = entered.send(());
            let _ = wait.recv();
        });
        assert!(lua.hook().try_run(work).is_ok(), "the blocker was queued");
        on_thread
            .recv_timeout(HANG_GUARD)
            .expect("the hook thread took the blocker");
        Self(Some(release))
    }

    pub fn release(&mut self) {
        self.0.take();
    }
}

type HookEntry = Arc<Mutex<mpsc::Receiver<()>>>;

/// Installs `teapot_lab_hold()` in the hook state. The hook signals when it
/// reaches the function and stays inside it until this handle is dropped.
pub struct HeldHook {
    entered: HookEntry,
    _release: mpsc::Sender<()>,
}

impl HeldHook {
    pub fn install(lua: &Lua) -> Self {
        let (release, wait) = mpsc::channel::<()>();
        let (entered, entry) = mpsc::channel();
        let (installed, ready) = mpsc::channel();
        let work: Work = Box::new(move |state, _| {
            let wait = Mutex::new(wait);
            let hold = state
                .create_function(move |_, ()| {
                    let _ = entered.send(());
                    let _ = wait.lock().expect("hook lock").recv();
                    Ok(())
                })
                .expect("create holding function");
            state
                .globals()
                .set("teapot_lab_hold", hold)
                .expect("install");
            let _ = installed.send(());
        });
        assert!(
            lua.hook().try_run(work).is_ok(),
            "queue function installation"
        );
        ready
            .recv_timeout(HANG_GUARD)
            .expect("install holding function");
        Self {
            entered: Arc::new(Mutex::new(entry)),
            _release: release,
        }
    }

    pub fn wait_entered(&self) {
        wait_for_hook_entry(&self.entered);
    }
}

fn wait_for_hook_entry(entry: &HookEntry) {
    entry
        .lock()
        .expect("entry lock")
        .recv_timeout(HANG_GUARD)
        .expect("the hook entered the native hold");
}

/// A caller for one deadline case. At its first poll, block until the Lua
/// hook enters the native hold. Later polls use the production deadline.
struct WaitForEntry {
    lua: Arc<Lua>,
    entered: HookEntry,
}

impl HookService for WaitForEntry {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        Box::pin(async move {
            let mut call = pin!(self.lua.hook().call(cx, request));
            let mut first = true;
            poll_fn(|context| {
                let outcome = call.as_mut().poll(context);
                if std::mem::take(&mut first) {
                    assert!(outcome.is_pending(), "the held hook must stay pending");
                    wait_for_hook_entry(&self.entered);
                }
                outcome
            })
            .await
        })
    }

    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        self.lua.hook().notify(request, done);
    }
}

// ---- the world ------------------------------------------------------------------

pub const PROXY: &str = "127.0.0.1:8080";
pub const APP: &str = "app.example.test";
pub const STAGING: &str = "staging.example.test";
pub const EVENTS: &str = "events.example.test";
pub const THIRD: &str = "third.example.net";
pub const APP_IP: &str = "192.0.2.10";
pub const STAGING_IP: &str = "192.0.2.20";
pub const EVENTS_IP: &str = "192.0.2.30";
pub const THIRD_IP: &str = "198.51.100.9";

const MAX_STEPS: u64 = 5_000_000;
pub const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
pub const STAGED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nstaged";
pub const TICKS: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: 12\r\n\r\ndata: tick\n\n";

pub fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

pub fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

pub fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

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

/// A pass listing the app and staging, with a `requests` ceiling of 5 in
/// blocks of one unit, so the ledger counts requests exactly.
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "lua-stage-lab"
name = "lua stage lab"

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

[ceilings]
requests = 5
"#
    )
}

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
        let acquired = dir.acquire("lua-stage-test").expect("acquire");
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

pub fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

pub fn header<'a>(request: &'a teapot_core::flow::Request, name: &str) -> Option<&'a [u8]> {
    request.headers.get(name.as_bytes())
}

// ---- the engine -------------------------------------------------------------------

#[derive(Clone, Copy)]
pub enum Waiting<'a> {
    /// Hook calls answered with virtual time stopped ([`Blocking`]).
    Blocking,
    /// The engine's caller, when the test already holds the hook thread.
    Real,
    /// The engine's caller, holding the clock until the hook enters.
    Held(&'a HeldHook),
}

pub struct Setup<'a> {
    pub pass: bool,
    pub relay: RelayPolicy,
    pub scope: Scope,
    pub host: &'a ScriptHost,
    pub waiting: Waiting<'a>,
}

pub struct Ran<T> {
    pub out: T,
    pub flows: Vec<Flow>,
    /// The ledger's own tally for `requests`.
    pub ledger: u64,
    /// Units the allocator handed out.
    pub handed: u64,
    /// Snapshots the stage built.
    pub snapshots: u64,
    /// Request bodies the stage was handed buffered (bn-2476).
    pub bodies: u64,
}

fn run<T, F, Fut>(seed: u64, setup: &Setup<'_>, scenario: F) -> (Ran<T>, VirtualNet)
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    run_limited(seed, setup, None, scenario)
}

/// As [`run`], with the listener's body limits set to `limits` (bn-s57n:
/// a small buffer limit, so a tiny body is larger than the limit).
#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine in order; splitting it hides the wiring"
)]
pub fn run_limited<T, F, Fut>(
    seed: u64,
    setup: &Setup<'_>,
    limits: Option<BodyLimits>,
    scenario: F,
) -> (Ran<T>, VirtualNet)
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let (net, resolver) = world();
    let store = Store::start();
    let capture = Some(store.handle());
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let pass = dir.path().join("engagement.pass.toml");
    let location = setup.pass.then(|| {
        std::fs::write(&pass, pass_text()).expect("write pass");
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
    let approvals = teapot_engine::approval::ApprovalStore::new(dir.path().join("state"));
    let rules = Rules::load(
        &teapot_store::config::rules::Rules::default(),
        &LoadContext {
            project_id: "lua-stage-lab",
            project_root: dir.path(),
            approvals: &approvals,
        },
    );
    let intercept = Intercept::new(
        InterceptSet::default(),
        gate.scope().clone(),
        clock.clone(),
        None,
    );
    let lua = match setup.waiting {
        Waiting::Blocking => setup.host.blocking_stage(gate.scope().clone()),
        Waiting::Real => setup
            .host
            .checked(setup.host.lua.stage(gate.scope().clone())),
        Waiting::Held(hold) => setup.host.checked(
            setup
                .host
                .lua
                .stage(gate.scope().clone())
                .with_service(Arc::new(WaitForEntry {
                    lua: Arc::clone(&setup.host.lua),
                    entered: Arc::clone(&hold.entered),
                })),
        ),
    }
    .with_intercept(intercept.clone());
    let stage_counter = lua.clone();
    let installed_stages = installed::stages(&Installed {
        lua,
        // No challenge tags here (`Installed::new` leaves them off).
        ..Installed::new(
            RulesStage::new(rules, gate.scope().clone()),
            intercept.stage(),
        )
    });

    let lab_net = net.clone();
    let lab_gate = Arc::clone(&gate);
    let lab_allocator = allocator.clone();
    let lab_bus = bus.clone();
    let lab =
        Lab::new("lua-stage")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let net = lab_net;
                let peers = net.start(&cx).expect("peers");
                let main = net.listen(addr(PROXY));
                let mut ctx = ConnContext {
                    capture,
                    bus: lab_bus,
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
                if let Some(limits) = limits {
                    ctx.streaming.limits = limits;
                }
                let ctx = Arc::new(ctx);
                let shutdown = Arc::new(ShutdownController::new());
                let mut rx = shutdown.subscribe();
                let serve_ctx = Arc::clone(&ctx);
                let mut serve = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "serve");
                        let config = ServeConfig {
                            max_connections: 128,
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
                let out = scenario(cx.clone(), net.clone()).await;
                sleep(cx.now(), Duration::from_millis(50)).await;
                shutdown.shutdown();
                let report = serve.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
                drop(ctx);
                peers.stop(&cx).await;
                out
            });
    let out = lab.output;
    let ledger = hallpass::load(&pass)
        .ok()
        .and_then(|loaded| hallpass::tally(&loaded).ok())
        .map_or(0, |t| t.spent(COUNTER));
    let handed = allocator.status().map_or(0, |s| s.handed);
    let flows = store.flows();
    drop(bus);
    drop(dir);
    (
        Ran {
            out,
            flows,
            ledger,
            handed,
            snapshots: stage_counter.snapshots(),
            bodies: stage_counter.buffered_bodies(),
        },
        net,
    )
}

// ---- the client -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl Reply {
    pub fn code(&self) -> Option<String> {
        self.body
            .lines()
            .find_map(|l| l.strip_prefix("code: "))
            .map(str::to_owned)
    }
}

pub async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Reply> {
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

pub fn get(target: &str, host: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

pub fn post(target: &str, host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub async fn send(net: &VirtualNet, bytes: &[u8]) -> Option<Reply> {
    let mut c: NetStream = net.client(addr(PROXY)).expect("client");
    c.write_all(bytes).await.expect("write");
    read_reply(&mut c).await
}

pub fn head_of(record: &teapot_lab::peer::RequestRecord) -> String {
    String::from_utf8_lossy(&record.head).into_owned()
}

// ---- acceptance -------------------------------------------------------------------

/// Plan 8.1's example script, its two hooks. (Its `t.command` part is
/// bn-6keo's: until it lands, `t.command` is not in the hook state.)
const EXAMPLE_8_1: &str = r#"-- .teapot/scripts/add-debug-header.lua
local t = require("teapot")

t.on("request", { filter = "in:scope method:post" }, function(flow)
  flow.request.headers:set("X-Debug", "1")
end)

t.on("response", { filter = "type:json" }, function(flow)
  local body = flow.response:json()
  if body and body.debug then flow:tag("debug-enabled") end
end)
"#;

#[test]
fn the_8_1_request_hook_adds_x_debug_to_an_in_scope_post_and_not_to_a_get() {
    let host = ScriptHost::load(&[("add-debug-header", EXAMPLE_8_1)]);
    let (ran, net) = run(
        1,
        &Setup {
            pass: false,
            relay: RelayPolicy::Allow,
            scope: scope(&[APP]),
            host: &host,
            waiting: Waiting::Blocking,
        },
        |_cx, net| async move {
            let posted = send(&net, &post("/v1/orders", APP, r#"{"qty":1}"#)).await;
            let got = send(&net, &get("/v1/orders", APP)).await;
            let outside = send(&net, &post("/x", THIRD, "{}")).await;
            (posted, got, outside)
        },
    );
    let (posted, got, outside) = ran.out;
    for reply in <[_; 3]>::from((posted, got, outside)) {
        assert_eq!(reply.expect("reply").body, "ok");
    }
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 2);
    let (post_head, get_head) = (head_of(&seen[0]), head_of(&seen[1]));
    assert!(post_head.starts_with("POST "), "{post_head}");
    assert!(post_head.contains("X-Debug: 1\r\n"), "{post_head}");
    assert_eq!(seen[0].body, br#"{"qty":1}"#, "the body goes on unchanged");
    assert!(get_head.starts_with("GET "), "{get_head}");
    assert!(!get_head.contains("X-Debug"), "{get_head}");
    // Out of scope: the filter's `in:scope` keeps the hook off it.
    let third = net.handle(sock(THIRD_IP, 80)).requests();
    assert_eq!(third.len(), 1);
    assert!(
        !head_of(&third[0]).contains("X-Debug"),
        "{}",
        head_of(&third[0])
    );

    let (posted, got) = (&ran.flows[0], &ran.flows[1]);
    assert_eq!(posted.provenance, Provenance::Originated, "an edit");
    assert!(has_tag(posted, EDITED_CONTENT_TAG));
    assert_eq!(header(&posted.request, "x-debug"), None, "as received");
    let sent = posted.request_sent.as_ref().expect("as sent");
    assert_eq!(
        header(sent, "x-debug"),
        Some(&b"1"[..]),
        "both forms recorded"
    );
    assert_eq!(got.provenance, Provenance::Relayed, "untouched");
    assert_eq!(ran.flows[2].provenance, Provenance::Relayed);
    assert_eq!(host.set.table.calls_run(), 1, "one hook call: the POST");
}

#[test]
fn an_edit_that_moves_the_request_out_of_scope_is_refused_with_the_scope_reason_and_nothing_is_sent()
 {
    const MOVE_OUT: &str = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.host = 'third.example.net'\n  flow.note = 'moved out'\nend)\n";
    let host = ScriptHost::load(&[("move-out", MOVE_OUT)]);
    let (ran, net) = run(
        2,
        &Setup {
            pass: true,
            relay: RelayPolicy::Allow,
            scope: scope(&[APP]),
            host: &host,
            waiting: Waiting::Blocking,
        },
        |_cx, net| async move { send(&net, &get("/", APP)).await },
    );
    let reply = ran.out.expect("a reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some("out-of-scope"), "{reply:?}");
    assert!(reply.body.contains(THIRD), "{reply:?}");
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(has_tag(flow, EDITED_DESTINATION_TAG));
    assert_eq!(flow.request_sent, None, "nothing was sent");
    assert_eq!(flow.annotations.note.as_deref(), Some("moved out"));
    assert_eq!((ran.ledger, ran.handed), (0, 0));
}

#[test]
fn a_content_edit_spends_no_unit_and_a_host_change_spends_one() {
    const EDITS: &str = r"local t = require('teapot')
t.on('request', { filter = 'path:/content' }, function(flow)
  flow.request.headers:set('X-Edited', '1')
end)
t.on('request', { filter = 'path:/moved' }, function(flow)
  flow.request.host = 'staging.example.test'
end)
";
    let host = ScriptHost::load(&[("edits", EDITS)]);
    // `relay = "block"`: an edited request is not relayed traffic, so the
    // pass's destination list lets it out and the ledger is the pass's own.
    let (ran, net) = run(
        3,
        &Setup {
            pass: true,
            relay: RelayPolicy::Block,
            scope: scope(&[APP, STAGING]),
            host: &host,
            waiting: Waiting::Blocking,
        },
        |_cx, net| async move {
            let content = send(&net, &post("/content", APP, r#"{"qty":1}"#)).await;
            let moved = send(&net, &get("/moved", APP)).await;
            (content, moved)
        },
    );
    let (content, moved) = ran.out;
    assert_eq!(content.expect("content").body, "ok");
    assert_eq!(moved.expect("moved").body, "staged");
    assert_eq!((ran.ledger, ran.handed), (1, 1), "the move drew one unit");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1, "the moved request never reached the app");
    assert!(head_of(&seen[0]).contains("X-Edited: 1\r\n"));
    let staged = net.handle(sock(STAGING_IP, 80)).requests();
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].host.as_deref(), Some(STAGING));
    let (content, moved) = (&ran.flows[0], &ran.flows[1]);
    assert!(has_tag(content, EDITED_CONTENT_TAG) && !has_tag(content, EDITED_DESTINATION_TAG));
    assert!(has_tag(moved, EDITED_DESTINATION_TAG));
    assert_eq!(
        moved.destination.as_ref().map(|d| d.host.as_str()),
        Some(STAGING)
    );
}

#[test]
fn a_hook_past_the_deadline_delays_only_its_own_flow_by_the_deadline() {
    // The hook stays held past the deadline. 49 other flows run at the
    // same time and their filters need no hand-off to the hook thread.
    const SLOW: &str = "local t = require('teapot')\nt.on('request', { filter = 'path:/slow' }, function()\n  teapot_lab_hold()\nend)";
    let deadline = Duration::from_millis(100);
    let host = ScriptHost::load_with(
        &[("slow", SLOW)],
        LuaConfig {
            hook_deadline: deadline,
            hook_instructions: u64::MAX,
            ..LuaConfig::default()
        },
    );
    let hold = HeldHook::install(&host.lua);
    let (ran, _net) = run(
        4,
        &Setup {
            pass: false,
            relay: RelayPolicy::Allow,
            scope: scope(&[APP]),
            host: &host,
            waiting: Waiting::Held(&hold),
        },
        |cx, net| async move {
            let mut tasks = Vec::new();
            for i in 0..50_u32 {
                let net = net.clone();
                let path = if i == 7 {
                    "/slow".to_owned()
                } else {
                    format!("/fast/{i}")
                };
                let task = cx
                    .spawn(move |scx| async move {
                        let began = scx.now();
                        let reply = send(&net, &get(&path, APP)).await;
                        let took = Duration::from_nanos(scx.now().duration_since(began));
                        (path, reply.map(|r| r.body), took)
                    })
                    .expect("spawn");
                tasks.push(task);
            }
            let mut out = Vec::new();
            for mut task in tasks {
                out.push(task.join(&cx).await.expect("client"));
            }
            out
        },
    );
    let mut slow = None;
    for (path, body, took) in &ran.out {
        assert_eq!(body.as_deref(), Some("ok"), "{path}: every flow goes on");
        if path == "/slow" {
            slow = Some(*took);
        } else {
            assert!(*took < deadline, "{path} waited {took:?}");
        }
    }
    let slow = slow.expect("the slow flow");
    assert!(
        slow >= deadline && slow < deadline * 2,
        "the slow flow waited {slow:?}, about the deadline"
    );
    let flow = ran
        .flows
        .iter()
        .find(|f| {
            f.request
                .line
                .as_ref()
                .is_some_and(|l| l.target.as_bytes() == b"/slow")
        })
        .expect("the slow flow");
    assert!(
        has_tag(flow, &format!("{TIMEOUT_TAG}:slow")),
        "{:?}",
        flow.annotations
    );
    assert_eq!(flow.provenance, Provenance::Relayed, "unedited");
    assert_eq!(flow.state, FlowState::Complete);
    assert_eq!(ran.flows.len(), 50);
    assert_eq!(
        ran.flows
            .iter()
            .filter(|f| f
                .annotations
                .tags
                .iter()
                .any(|t| t.starts_with(TIMEOUT_TAG)))
            .count(),
        1,
        "only the slow flow timed out"
    );
    assert!(host.lua.hook().late_replies() <= 1);
}

#[test]
fn a_streamed_response_skips_the_body_hooks_and_the_flow_says_so() {
    const TAGGER: &str =
        "local t = require('teapot')\nt.on('response', function(flow)\n  flow:tag('ran')\nend)\n";
    let host = ScriptHost::load(&[("tagger", TAGGER)]);
    let (ran, _net) = run(
        5,
        &Setup {
            pass: false,
            relay: RelayPolicy::Allow,
            scope: scope(&[EVENTS, APP]),
            host: &host,
            waiting: Waiting::Blocking,
        },
        |_cx, net| async move {
            let streamed = send(&net, &get("/stream", EVENTS)).await;
            let buffered = send(&net, &get("/", APP)).await;
            (streamed, buffered)
        },
    );
    let (streamed, buffered) = ran.out;
    assert_eq!(streamed.expect("reply").body, "data: tick\n\n");
    assert_eq!(buffered.expect("reply").body, "ok");
    let (streamed, buffered) = (&ran.flows[0], &ran.flows[1]);
    assert!(has_tag(streamed, SKIPPED_TAG), "{:?}", streamed.annotations);
    assert!(has_tag(streamed, BODY_STAGES_SKIPPED_TAG));
    assert!(!has_tag(streamed, "ran"), "the hook did not run");
    assert!(has_tag(buffered, "ran"), "it runs on a buffered response");
    assert_eq!(host.set.table.calls_run(), 1);
}

#[test]
fn a_flow_no_hook_wants_costs_no_snapshot_and_no_hand_off() {
    const NOT_THIS: &str = "local t = require('teapot')\nt.on('request', { filter = 'host:nope.test' }, function(flow) flow:tag('x') end)\nt.on('response', { filter = 'status:500' }, function(flow) flow:tag('y') end)\n";
    // Hooks of other events only: no snapshot at all.
    const ELSEWHERE: &str = "local t = require('teapot')\nt.on('start', function() end)\nt.on('flow_error', function() end)\n";
    let host = ScriptHost::load(&[("elsewhere", ELSEWHERE)]);
    let setup = Setup {
        pass: false,
        relay: RelayPolicy::Allow,
        scope: scope(&[APP]),
        host: &host,
        waiting: Waiting::Blocking,
    };
    let (ran, net) = run(6, &setup, |_cx, net| async move {
        send(&net, &post("/a", APP, "{}")).await
    });
    assert_eq!(ran.out.expect("reply").body, "ok");
    assert_eq!(ran.snapshots, 0, "no hook of the event: no snapshot");
    assert_eq!(host.set.table.handoffs(), 0);
    assert_eq!(host.set.table.calls_run(), 0);
    assert_eq!(net.handle(sock(APP_IP, 80)).requests().len(), 1);

    // Hooks of the event whose filter does not match: their filters read a
    // snapshot (the body moved in, not copied), and nothing is handed off.
    let host = ScriptHost::load(&[("not-this", NOT_THIS)]);
    let (ran, net) = run(
        7,
        &Setup {
            host: &host,
            ..setup
        },
        |_cx, net| async move { send(&net, &post("/a", APP, r#"{"a":1}"#)).await },
    );
    assert_eq!(ran.out.expect("reply").body, "ok");
    // bn-2476: `host:nope.test` is answered from the request head (no
    // snapshot, the body not buffered for it); `status:500` needs the
    // response, so the response phase builds one.
    assert_eq!(ran.snapshots, 1, "the response phase only");
    assert_eq!(ran.bodies, 0, "the request body was not buffered for Lua");
    assert_eq!(host.set.table.handoffs(), 0, "nothing handed off");
    assert_eq!(host.set.table.calls_run(), 0, "the hook thread ran nothing");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen[0].body, br#"{"a":1}"#, "the body put back whole");
    assert_eq!(ran.flows[0].provenance, Provenance::Relayed);
    assert!(
        !ran.flows[0]
            .annotations
            .tags
            .iter()
            .any(|t| t == "x" || t == "y" || t.starts_with("script-")),
        "{:?}",
        ran.flows[0].annotations
    );
}

// ---- bn-2476: hook filters answered from the request head ------------------------

/// What one run showed at the boundary: the client's reply, each origin's
/// requests (head and body bytes), and the flow's tags and provenance.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    reply: Option<Reply>,
    origins: Vec<Vec<(String, Vec<u8>)>>,
    tags: Vec<Vec<String>>,
    provenance: Vec<Provenance>,
}

fn seen(ran: Ran<Option<Reply>>, net: &VirtualNet) -> Seen {
    Seen {
        reply: ran.out,
        origins: [APP_IP, STAGING_IP]
            .iter()
            .map(|ip| {
                net.handle(sock(ip, 80))
                    .requests()
                    .iter()
                    .map(|r| (head_of(r), r.body.clone()))
                    .collect()
            })
            .collect(),
        tags: ran
            .flows
            .iter()
            .map(|f| f.annotations.tags.iter().cloned().collect())
            .collect(),
        provenance: ran.flows.iter().map(|f| f.provenance).collect(),
    }
}

/// `bytes` through an engine over `scripts`, with and without the head
/// check: what each showed, and the snapshots and buffered bodies of each.
fn with_and_without(
    seed: u64,
    scripts: &[(&str, &str)],
    bytes: &[u8],
) -> ((Seen, u64, u64), (Seen, u64, u64)) {
    let mut out = Vec::new();
    for no_head_check in [false, true] {
        let mut host = ScriptHost::load(scripts);
        host.no_head_check = no_head_check;
        let setup = Setup {
            pass: false,
            relay: RelayPolicy::Allow,
            scope: scope(&[APP]),
            host: &host,
            waiting: Waiting::Blocking,
        };
        let bytes = bytes.to_vec();
        let (ran, net) = run(seed, &setup, move |_cx, net| async move {
            send(&net, &bytes).await
        });
        let (snapshots, bodies) = (ran.snapshots, ran.bodies);
        out.push((seen(ran, &net), snapshots, bodies));
    }
    let without = out.pop().expect("two runs");
    let with = out.pop().expect("two runs");
    (with, without)
}

#[test]
fn five_unmatched_hooks_build_no_snapshot_and_buffer_no_body() {
    const UNMATCHED: &str = "local t = require('teapot')\nt.on('request', { filter = 'host:nope.test' }, function(flow) flow.request.headers:set('X-Bench', '1') end)\n";
    let scripts: Vec<(String, &str)> = (1..=5).map(|i| (format!("u{i}"), UNMATCHED)).collect();
    let scripts: Vec<(&str, &str)> = scripts.iter().map(|(n, s)| (n.as_str(), *s)).collect();
    let bytes = post("/a", APP, r#"{"a":1}"#);
    let ((with, snaps, bodies), (without, old_snaps, old_bodies)) =
        with_and_without(11, &scripts, &bytes);
    assert_eq!(snaps, 0, "five unmatched hooks: no snapshot");
    assert_eq!(bodies, 0, "five unmatched hooks: no body buffered");
    assert_eq!(
        (old_snaps, old_bodies),
        (1, 1),
        "without the check: one of each"
    );
    assert_eq!(with, without, "the same reply, wire bytes and tags");
    assert_eq!(with.origins[0].len(), 1);
    assert_eq!(with.origins[0][0].1, br#"{"a":1}"#.to_vec());
    assert!(
        !with.origins[0][0]
            .0
            .to_ascii_lowercase()
            .contains("x-bench")
    );

    // And with no scripts at all, the same bytes reach the origin.
    let ((none, _, _), _) = with_and_without(11, &[], &bytes);
    assert_eq!(none.origins, with.origins);
}

const LAB_FILTERS: &[Option<&str>] = &[
    None,
    Some("host:app.example.test"),
    Some("host:nope.test"),
    Some("host:*.example.test"),
    Some("method:post"),
    Some("path:/admin*"),
    Some("in:scope"),
    Some("host:nope.test or in:scope"),
    Some("host:nope.test body:secret"),
    Some("body:secret"),
    Some("not method:get"),
    Some("req.header:x-a"),
];

fn lab_hook(event: &str, filter: Option<&str>, n: usize, edits: bool) -> String {
    let options = filter.map_or_else(String::new, |f| format!("{{ filter = '{f}' }}, "));
    let edit = if edits {
        format!("flow.request.headers:set('X-Hook-{n}', '1')")
    } else {
        String::new()
    };
    format!("t.on('{event}', {options}function(flow) flow:tag('ran-{n}') {edit} end)\n")
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]

    /// bn-2476: for generated hooks, filters and requests, the head check
    /// changes no hook that runs (each tags the flow), no byte on the wire
    /// and no reply, and never builds more snapshots or buffers more bodies.
    #[test]
    fn the_head_check_changes_no_hook_run_and_no_wire_byte(
        hooks in proptest::collection::vec(
            (0..LAB_FILTERS.len(), proptest::bool::ANY, proptest::bool::ANY),
            1..5,
        ),
        post_body in proptest::option::of(proptest::sample::select(vec!["secret", "plain"])),
        target in proptest::sample::select(vec!["/a", "/admin/x"]),
        to_app: bool,
        x_a: bool,
        seed in 1_u64..1000,
    ) {
        let mut text = String::from("local t = require('teapot')\n");
        for (n, &(filter, headers_phase, edits)) in hooks.iter().enumerate() {
            let event = if headers_phase { "request_headers" } else { "request" };
            text.push_str(&lab_hook(event, LAB_FILTERS[filter], n, edits));
        }
        let host = if to_app { APP } else { STAGING };
        let mut bytes = post_body.map_or_else(|| get(target, host), |body| post(target, host, body));
        if x_a {
            let at = bytes.windows(2).position(|w| w == b"\r\n").expect("line") + 2;
            bytes.splice(at..at, b"X-A: 1\r\n".iter().copied());
        }
        let ((with, snaps, bodies), (without, old_snaps, old_bodies)) =
            with_and_without(seed, &[("gen", &text)], &bytes);
        proptest::prop_assert_eq!(&with, &without, "{}\n{}", text, String::from_utf8_lossy(&bytes));
        proptest::prop_assert!(snaps <= old_snaps);
        proptest::prop_assert!(bodies <= old_bodies);
    }
}

#[test]
fn a_pipeline_hook_using_t_store_writes_to_its_own_scripts_store() {
    // bn-1gbx: the dispatcher names the running hook's script before each
    // hook, so `t.store` in a request hook writes that script's store.
    const COUNTER_A: &str = "local t = require('teapot')\nt.on('request', function(flow)\n  t.store.set('seen', (t.store.get('seen') or 0) + 1)\nend)\n";
    const COUNTER_B: &str = "local t = require('teapot')\nt.on('request', function(flow)\n  t.store.set('path', flow.request.path)\nend)\n";
    let host = ScriptHost::load(&[("a-counter", COUNTER_A), ("b-path", COUNTER_B)]);
    let (ran, _net) = run(
        8,
        &Setup {
            pass: false,
            relay: RelayPolicy::Allow,
            scope: scope(&[APP]),
            host: &host,
            waiting: Waiting::Blocking,
        },
        |_cx, net| async move {
            let one = send(&net, &get("/one", APP)).await;
            let two = send(&net, &get("/two", APP)).await;
            (one, two)
        },
    );
    let (one, two) = ran.out;
    assert_eq!(one.expect("reply").body, "ok");
    assert_eq!(two.expect("reply").body, "ok");
    let store = host.lua.access().store();
    assert_eq!(store.get("a-counter", "seen"), Some(serde_json::json!(2)));
    assert_eq!(store.get("b-path", "path"), Some(serde_json::json!("/two")));
    assert_eq!(
        store.get("a-counter", "path"),
        None,
        "not the other's store"
    );
    assert_eq!(store.get("b-path", "seen"), None);
}

/// bn-2o5i, with real traffic: a trusted project hook edits flows; one
/// byte of it changes on disk; at the trust watcher's next look it is
/// disabled, and the flows that follow go through unedited, nobody having
/// edited anything.
#[test]
fn a_one_byte_change_to_a_trusted_project_hook_leaves_the_next_flows_unedited() {
    use teapot_engine::approval::ApprovalStore;
    use teapot_engine::lua::trust::ScriptTrust;
    use teapot_engine::policy_lock::PolicyLock;

    let tmp = tempfile::tempdir().expect("tempdir");
    let project = tmp.path().join("shop/.teapot/scripts");
    std::fs::create_dir_all(&project).expect("dir");
    let path = project.join("add-debug-header.lua");
    std::fs::write(&path, EXAMPLE_8_1).expect("write");
    let trust = ScriptTrust::new(
        ApprovalStore::new(tmp.path().join("state/teapot")),
        "p-shop",
        &project,
    );
    let file = teapot_lua::loader::discover(&teapot_lua::loader::Places {
        bundled: &[],
        user: None,
        project: Some(project.clone()),
    })
    .scripts
    .remove(0);
    trust.trust(&PolicyLock::unlocked(), &file).expect("trust");
    let lua = Arc::new(Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        ..LuaConfig::default()
    }));
    lua.set_script_trust(trust.check());
    let dirs = ScriptDirs {
        user: None,
        project: Some(project),
    };
    let set = on_runtime(async |cx| lua.load_scripts(cx, dirs, None).await.expect("load"));
    assert_eq!(
        set.entry("add-debug-header").map(|e| &e.status),
        Some(&ScriptStatus::Loaded)
    );
    let host = ScriptHost {
        _tmp: tmp,
        lua,
        set,
        no_head_check: false,
    };
    let setup = Setup {
        pass: false,
        relay: RelayPolicy::Allow,
        scope: scope(&[APP]),
        host: &host,
        waiting: Waiting::Blocking,
    };
    let posting = |_cx, net: VirtualNet| async move {
        send(&net, &post("/v1/orders", APP, r#"{"qty":1}"#)).await
    };

    // Trusted: the hook edits the flow.
    let (before, net) = run(1, &setup, posting);
    assert_eq!(before.out.expect("reply").body, "ok");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert!(
        head_of(&seen[0]).contains("X-Debug: 1\r\n"),
        "{}",
        head_of(&seen[0])
    );
    assert!(has_tag(&before.flows[0], EDITED_CONTENT_TAG));

    // One byte changes: the hook would now set `X-Debuh`.
    std::fs::write(&path, EXAMPLE_8_1.replacen("X-Debug", "X-Debuh", 1)).expect("write");
    let off = on_runtime(async |cx| host.lua.trust_tick(cx, None).await);
    assert_eq!(off, [("add-debug-header".to_owned(), true)]);

    // The next flow goes through as received: no hook ran on it.
    let (after, net) = run(2, &setup, posting);
    assert_eq!(after.out.expect("reply").body, "ok");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    let head = head_of(&seen[0]);
    assert!(!head.contains("X-Debu"), "{head}");
    assert_eq!(seen[0].body, br#"{"qty":1}"#);
    let flow = &after.flows[0];
    assert_eq!(flow.provenance, Provenance::Relayed, "unedited");
    assert!(!has_tag(flow, EDITED_CONTENT_TAG));
    assert_eq!(flow.state, FlowState::Complete, "{flow:?}");
}
