//! Lab tests of bn-33ca and bn-3adi (M3, notes/m3-layout.md).
//!
//! `t.http.send` to a lab peer, origin script; out of scope refused with
//! nothing dialled; teapot stop cuts a wait; 50 sends overlap.
//! `t.http.send_all` (bn-3adi): 50 sends from one job overlap; results in
//! request order with an out-of-scope entry; a stop mid-batch.
//!
//! The whole chain runs: a script's job on the real check thread
//! (`teapot_lua::check`, `require("teapot")` as the engine installs it)
//! yields `t.http.send`, an [`OpRunner`] hands the op to the lab runtime,
//! and `teapot_engine::lua::ops::http::send` sends it through the replay
//! client as the engine builds it (the gate from a real pass file, the stop
//! path, the window, the allocator spending a real ledger, the connector
//! with the loop guard, a real store), on the lab clock and the virtual
//! network. What reached a peer is read at the peer, units from the ledger,
//! flows from the store.
//!
//! The runner here stands in for the engine's (`lua::runner`), which needs
//! a whole `EngineCtx`; the engine's arm in `lua/ops/mod.rs` calls the same
//! `http::send` with `ctx.replay`.
//!
//! The check thread is a real OS thread. The scenario waits for the lab
//! side with virtual sleeps and for the check thread with blocking std
//! receives (30 s hang guards only, rule 11). Every hand-off to the check
//! thread (a job submitted, an operation completed) blocks the lab until
//! the check thread has taken its step ([`Turns`]), so a seed's schedule,
//! trace and virtual times do not depend on how fast that thread runs
//! (bn-3j6h).

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::mpsc::{UnboundedSender, unbounded};
use asupersync::cx::{ChildRegion, ChildRegionSpec};
use asupersync::time::sleep;
use asupersync::types::CancelReason;
use hallpass::StateDir;
use serde_json::{Value, json};
use teapot_core::flow::{Flow, FlowId, FlowState, Origin, Provenance};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::commands::projects::EngineAudit;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::lua::ops::http;
use teapot_engine::lua::refusals::{self, Refusals, RefusalsStatus, Sink};
use teapot_engine::obs::counters::Counters;
use teapot_engine::policy_lock::pass_in_force;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{ReplayClient, ReplayParts, ReplaySettings};
use teapot_engine::stop::{OPERATOR_STOPPED_TAG, StopController, StopReason};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::{HttpPeer, Peer, Step as PeerStep};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_lua::Limits;
use teapot_lua::check::{CheckHost, Stopped, install_module};
use teapot_lua::handoff::OpId;
use teapot_lua::ops::{
    Caller, CompletionFn, Job, JobError, JobId, JobKind, JobResult, OpError, OpRequest, OpRunner,
};
use teapot_store::audit;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);
const SECOND: u64 = 1_000_000_000;
const MAX_STEPS: u64 = 4_000_000;
const LISTENER: &str = "127.0.0.1:8080";

const APP: &str = "app.example.test";
const SLOW: &str = "slow.example.test";
const SILENT: &str = "silent.example.test";
const OTHER: &str = "other.example.test";
const APP_IP: &str = "192.0.2.10";
const SLOW_IP: &str = "192.0.2.20";
const SILENT_IP: &str = "192.0.2.41";
const OTHER_IP: &str = "192.0.2.60";
/// bn-2f2m: in scope but not in the pass.
const NOPASS: &str = "nopass.example.test";
const NOPASS_IP: &str = "192.0.2.70";

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok";
/// How long the slow peer waits before it answers.
const SLOW_WAIT: Duration = Duration::from_secs(2);

/// One request's time: 5 s connect, 10 s head, 10 s body idle.
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

/// The script every job runs as.
const SCRIPT: &str = "probe";

fn sock(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), 80)
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let entry = ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

// ---- the world ----------------------------------------------------------------------

/// Every peer a case could reach, so a wrong dial shows.
fn world() -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    net.peer(sock(APP_IP), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(SLOW_IP),
        Peer::script([
            PeerStep::read_until("\r\n\r\n"),
            PeerStep::Sleep(SLOW_WAIT),
            PeerStep::write(OK),
        ]),
    );
    net.peer(sock(SILENT_IP), Peer::silent());
    net.peer(sock(OTHER_IP), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(sock(NOPASS_IP), Peer::http(HttpPeer::new().respond(OK)));
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, (0..10).map(|_| Step::answer(ip(APP_IP))))
        .script(SLOW, (0..60).map(|_| Step::answer(ip(SLOW_IP))))
        .script(SILENT, (0..10).map(|_| Step::answer(ip(SILENT_IP))))
        .script(OTHER, [Step::answer(ip(OTHER_IP))])
        .script(NOPASS, (0..4).map(|_| Step::answer(ip(NOPASS_IP))));
    (net, resolver)
}

/// The pass lists every peer (OTHER too: only the scope keeps it out).
fn pass_text() -> String {
    let mut text = String::from(
        r#"format = 1
id = "lua-http-lab"
name = "lua http lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false
"#,
    );
    for (label, ip) in [
        ("app", APP_IP),
        ("slow", SLOW_IP),
        ("silent", SILENT_IP),
        ("other", OTHER_IP),
    ] {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"{label}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    // A ceiling, so the allocator spends units from the ledger.
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = 1000\n");
    text
}

fn ledger(pass: &Path) -> u64 {
    hallpass::load(pass)
        .ok()
        .and_then(|loaded| hallpass::tally(&loaded).ok())
        .map_or(0, |t| t.spent(COUNTER))
}

// ---- the store ----------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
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
        let acquired = dir.acquire("lua-http-test").expect("acquire");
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

    /// Stops the writer (every record committed) and reads every flow back,
    /// and the audit rows of refused script sends (bn-17me).
    fn flows(mut self) -> (Vec<Flow>, Vec<audit::Event>) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let refused: Vec<audit::Event> = audit::recent(&conn, 100_000)
            .expect("audit rows")
            .into_iter()
            .filter(|e| e.command == refusals::COMMAND)
            .collect();
        let ids: Vec<i64> = conn
            .prepare("SELECT id FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        let flows = ids
            .into_iter()
            .map(|id| {
                let id = FlowId::from_rowid(id).expect("id");
                reader.get(id).expect("get").expect("flow")
            })
            .collect();
        (flows, refused)
    }
}

// ---- the runner -----------------------------------------------------------------------

/// How an operation ended, at the lab side.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ended {
    /// `None` for success, else the error's reason.
    reason: Option<String>,
    /// Virtual time it ended, nanoseconds.
    at: u64,
}

/// What the lab runner's task is asked to do.
enum Queued {
    /// Run one operation of a job, in the job's region.
    Start(JobId, OpRequest, CompletionFn),
    /// Cancel the job's region, as the engine's runner does.
    Cancel(JobId),
}

/// Whose move a job is waiting on (bn-3j6h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// The real check thread is running the job's Lua: its next step (an
    /// operation started, or the job's result) is not in the lab yet.
    Check,
    /// The job has an operation in the lab and waits for its completion.
    Lab,
    /// The job's result was delivered.
    Done,
}

/// Every job's [`Turn`]. Each hand-off from the lab to the check thread (a
/// job submitted, an operation completed) blocks the lab until the check
/// thread has taken its step: the lab never starts an OS thread, so the
/// virtual clock and the schedule stand still meanwhile. Without it the lab
/// ran on while the check thread worked: the scenario's 10 ms virtual polls
/// in [`Ctl::wait_ended`] (and the trace events each one pushes) counted
/// how long the real thread took, so the trace of a fixed seed grew with
/// machine load and build speed until it overflowed (bn-3j6h).
#[derive(Default)]
struct Turns {
    jobs: Mutex<HashMap<JobId, Turn>>,
    changed: Condvar,
}

impl Turns {
    fn set(&self, job: JobId, turn: Turn) {
        self.jobs.lock().expect("lock").insert(job, turn);
        self.changed.notify_all();
    }

    /// An operation of `job` completed: the turn passes to the check thread,
    /// unless the job already ended (cancelled; the check state ignores a
    /// completion that comes later). Called before the completion is handed
    /// over, so the check thread's next step cannot be overwritten.
    fn to_check(&self, job: JobId) -> bool {
        let mut jobs = self.jobs.lock().expect("lock");
        match jobs.get_mut(&job) {
            Some(turn @ Turn::Lab) => {
                *turn = Turn::Check;
                true
            }
            _ => false,
        }
    }

    /// Blocks (holding the virtual clock) until the check thread has taken
    /// `job`'s step.
    fn wait_off_check(&self, job: JobId) {
        let (guard, timeout) = self
            .changed
            .wait_timeout_while(self.jobs.lock().expect("lock"), HANG, |jobs| {
                jobs.get(&job) == Some(&Turn::Check)
            })
            .expect("lock");
        drop(guard);
        assert!(
            !timeout.timed_out(),
            "the check thread never took job {job}'s step"
        );
    }
}

/// The check state's [`OpRunner`] for the lab: counts each start (so the
/// scenario can wait for the check thread) and queues it to the lab task
/// that runs it.
///
/// Each count is taken after the request is queued to the lab, never
/// before: the lab never starts an OS thread, so a scenario blocked on a
/// count holds the virtual clock, and once the count is seen the lab task
/// that acts on the request is already runnable. Counted first, the
/// scenario could go on into a virtual sleep while the check thread had not
/// queued yet, and the lab clock would jump ahead by real-thread timing.
struct LabRunner {
    tx: UnboundedSender<Queued>,
    started: Mutex<usize>,
    /// The jobs whose cancel reached the runner, in order.
    cancelled: Mutex<Vec<JobId>>,
    changed: Condvar,
    turns: Arc<Turns>,
}

impl LabRunner {
    fn wait_started(&self, n: usize) {
        let (guard, timeout) = self
            .changed
            .wait_timeout_while(self.started.lock().expect("lock"), HANG, |s| *s < n)
            .expect("lock");
        let started = *guard;
        drop(guard);
        assert!(!timeout.timed_out(), "only {started} ops started");
    }

    /// Blocks (holding the virtual clock) until the check thread has handed
    /// `job`'s cancel to the runner, so the lab cancels its region at the
    /// virtual instant the scenario asked, whatever the OS scheduling.
    fn wait_cancelled(&self, job: JobId) {
        let (guard, timeout) = self
            .changed
            .wait_timeout_while(self.cancelled.lock().expect("lock"), HANG, |c| {
                !c.contains(&job)
            })
            .expect("lock");
        drop(guard);
        assert!(
            !timeout.timed_out(),
            "the cancel of job {job} never reached the runner"
        );
    }
}

impl OpRunner for LabRunner {
    fn start(&self, job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        // Queued first, then counted (see the type's docs).
        assert!(
            self.tx.send(Queued::Start(job, request, done)).is_ok(),
            "the lab runner has ended"
        );
        *self.started.lock().expect("lock") += 1;
        self.changed.notify_all();
        self.turns.set(job, Turn::Lab);
    }

    fn cancel(&self, job: JobId) {
        let _ = self.tx.send(Queued::Cancel(job));
        self.cancelled.lock().expect("lock").push(job);
        self.changed.notify_all();
    }
}

type Client = ReplayClient<ScriptedResolver, VirtualNet>;

/// What a scenario can reach.
struct Ctl {
    host: CheckHost,
    runner: Arc<LabRunner>,
    ended: Arc<Mutex<Vec<Ended>>>,
    stop: StopController,
    /// Behind a mutex, so a scenario holding `&Ctl` across an await stays
    /// `Send`.
    results: Mutex<mpsc::Receiver<(JobId, JobResult)>>,
    results_tx: mpsc::Sender<(JobId, JobResult)>,
}

impl Ctl {
    /// Queues `chunk` as a job of [`SCRIPT`] and blocks (holding the virtual
    /// clock) until the check thread has started its first operation or
    /// ended it ([`Turns`]).
    fn submit(&self, id: u64, chunk: &str) {
        let results = self.results_tx.clone();
        let id = JobId(id);
        let turns = Arc::clone(&self.runner.turns);
        self.runner.turns.set(id, Turn::Check);
        self.host
            .submit(Job {
                id,
                kind: JobKind::Eval {
                    chunk: chunk.to_owned(),
                },
                caller: Caller {
                    script: Some(SCRIPT.to_owned()),
                    depth: 0,
                },
                done: Box::new(move |r| {
                    let _ = results.send((id, r));
                    turns.set(id, Turn::Done);
                }),
            })
            .expect("queued");
        self.runner.turns.wait_off_check(id);
    }

    /// Waits in virtual time until `n` operations ended at the lab side.
    async fn wait_ended(&self, cx: &Cx, n: usize) -> Vec<Ended> {
        for _ in 0..10_000 {
            let ended = self.ended.lock().expect("lock").clone();
            if ended.len() >= n {
                return ended;
            }
            sleep(cx.now(), Duration::from_millis(10)).await;
        }
        panic!("fewer than {n} operations ended");
    }

    /// The next `n` job results, from the check thread.
    fn results(&self, n: usize) -> Vec<(JobId, JobResult)> {
        let results = self.results.lock().expect("lock");
        let mut out: Vec<_> = (0..n)
            .map(|_| results.recv_timeout(HANG).expect("a job result"))
            .collect();
        drop(results);
        out.sort_by_key(|(id, _)| *id);
        out
    }
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    net: VirtualNet,
    /// Units used: the ledger's tally of `requests` after the run, less
    /// what the allocator drew in its block and did not use.
    units: u64,
    /// bn-17me: the audit rows of refused script sends, after the
    /// engine-stop flush, and the recorder's totals.
    refused: Vec<audit::Event>,
    refusals: RefusalsStatus,
}

/// Runs `scenario` with the check thread, the lab runner and the engine's
/// replay client built on a fresh world whose scope is `in_scope`.
#[allow(
    clippy::too_many_lines,
    reason = "the engine side is built here in start-up order, as engine.rs does"
)]
fn run<T, F, Fut>(seed: u64, in_scope: &[&str], scenario: F) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = (T, Ctl)> + Send + 'static,
{
    let (net, resolver) = world();
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    let pass: PathBuf = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass, pass_text()).expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate = load::open(
        Some(&PassLocation {
            path: pass.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(scope(in_scope));
    // bn-17me: refused sends are recorded as the engine records them.
    let refusals = Arc::new(Refusals::new());
    let pass_gate = gate.clone();
    refusals.bind(Sink {
        clock: clock.clone(),
        audit: Arc::new(EngineAudit::new(capture.clone())),
        pass: Arc::new(move || pass_in_force(&pass_gate)),
    });
    let lab_refusals = Arc::clone(&refusals);
    let lab_net = net.clone();
    let lab =
        Lab::new("lua_http")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let net = lab_net;
                let peers = net.start(&cx).expect("peers");
                let stop = StopController::new(gate.clone(), clock.clone());
                let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
                let allocator = Allocator::with(
                    &gate,
                    &stop,
                    &clock,
                    Arc::new(StateDirSpender(state)),
                    SpendOn::Caller,
                );
                let listeners = OwnListeners::new(vec![LISTENER.parse().expect("addr")]);
                let connector = RelayParts {
                    shared: Some(listeners),
                    ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
                }
                .connector(
                    &clock,
                    &Arc::new(resolver),
                    &Arc::new(net.clone()),
                    &ConnSettings {
                        upstream_timeout: TIME.connect,
                        ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                    },
                );
                let client: Client = ReplayClient::new(ReplayParts {
                    connector: Arc::new(connector),
                    gate: gate.clone(),
                    window,
                    allocator: allocator.clone(),
                    capture: Some(capture),
                    bus: EventBus::new(BusConfig::default(), Counters::shared()),
                    clock: clock.clone(),
                    settings: ReplaySettings::new(TIME),
                });
                let ended: Arc<Mutex<Vec<Ended>>> = Arc::default();
                let (tx, mut rx) = unbounded::<Queued>();
                let serve_ended = Arc::clone(&ended);
                let serve_clock = clock.clone();
                let serve_refusals = lab_refusals;
                let turns = Arc::new(Turns::default());
                let serve_turns = Arc::clone(&turns);
                let mut serve = cx
                    .spawn(move |scx| async move {
                        // One region per job, as `lua::runner` keeps them.
                        let mut regions: HashMap<JobId, ChildRegion> = HashMap::new();
                        while let Ok(queued) = rx.recv(&scx).await {
                            let (job, request, done) = match queued {
                                Queued::Start(job, request, done) => (job, request, done),
                                Queued::Cancel(job) => {
                                    if let Some(region) = regions.remove(&job) {
                                        let _ = region.cancel(CancelReason::user("job ended"));
                                        let _ = region.close_within(HANG).await;
                                    }
                                    continue;
                                }
                            };
                            if let Entry::Vacant(v) = regions.entry(job) {
                                let region = scx
                                    .open_child_region(ChildRegionSpec::inherit())
                                    .await
                                    .expect("a job region");
                                v.insert(region);
                            }
                            let region = regions.get(&job).expect("the job's region");
                            let client = client.clone();
                            let clock: SharedClock = serve_clock.clone();
                            let ended = Arc::clone(&serve_ended);
                            let refusals = Arc::clone(&serve_refusals);
                            let turns = Arc::clone(&serve_turns);
                            let _ = region.cx().spawn(move |ocx| async move {
                                // As the engine's arms: refusals recorded (bn-17me).
                                let result = match request {
                                    OpRequest::HttpSend(op) => {
                                        http::send_recorded(
                                            &ocx, &client, &clock, job, op, &refusals,
                                        )
                                        .await
                                    }
                                    OpRequest::HttpSendAll(batch) => {
                                        http::send_all_recorded(
                                            &ocx, &client, &clock, job, batch, &refusals,
                                        )
                                        .await
                                    }
                                    other => Err(OpError {
                                        code: 1,
                                        reason: "not-in-this-test".to_owned(),
                                        message: format!("{other:?}"),
                                        fix: None,
                                    }),
                                };
                                ended.lock().expect("lock").push(Ended {
                                    reason: result.as_ref().err().map(|e| e.reason.clone()),
                                    at: ocx.now().as_nanos(),
                                });
                                // bn-3j6h: the lab waits for the check
                                // thread's next step (`Turns`).
                                let handed = turns.to_check(job);
                                done(result);
                                if handed {
                                    turns.wait_off_check(job);
                                }
                            });
                        }
                        for (_, region) in regions.drain() {
                            let _ = region.cancel(CancelReason::user("runner ended"));
                            let _ = region.close_within(HANG).await;
                        }
                    })
                    .expect("spawn the runner");
                let runner = Arc::new(LabRunner {
                    tx,
                    started: Mutex::new(0),
                    cancelled: Mutex::new(Vec::new()),
                    changed: Condvar::new(),
                    turns,
                });
                let host = CheckHost::start(
                    Limits::default(),
                    Arc::clone(&runner) as Arc<dyn OpRunner>,
                    install_module(),
                )
                .expect("check thread");
                let (results_tx, results) = mpsc::channel();
                let ctl = Ctl {
                    host,
                    runner,
                    ended,
                    stop,
                    results: Mutex::new(results),
                    results_tx,
                };
                let (out, ctl) = scenario(cx.clone(), ctl).await;
                assert_eq!(ctl.host.stop(), Stopped::Joined);
                // The check thread held the runner (and so the sender); with it
                // gone the serve loop ends.
                drop(ctl);
                serve.join(&cx).await.expect("runner ended");
                peers.stop(&cx).await;
                // Units drawn from the ledger in blocks but not used.
                (out, allocator.unused_at_stop().unwrap_or(0))
            });
    let (out, unused) = lab.output;
    let units = ledger(&pass) - unused;
    // bn-17me: as `Lua::stop` does, before the store's writer stops.
    refusals.stop();
    let refusals = refusals.status();
    let (flows, refused) = store.flows();
    drop(dir);
    Ran {
        out,
        flows,
        net,
        units,
        refused,
        refusals,
    }
}

fn ok_value(result: &JobResult) -> &Value {
    match result {
        Ok(value) => value,
        Err(e) => panic!("the job failed: {e}"),
    }
}

// ---- the tests ------------------------------------------------------------------------

#[test]
fn a_script_send_reaches_the_peer_once_spends_one_unit_and_is_stored_as_script() {
    let ran = run(1, &[APP], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local r, id = t.http.send{
              method = "POST",
              url = "http://app.example.test/api?x=1",
              headers = { {"X-Probe", "1"}, {"X-Probe", "2"} },
              body = "a=1",
            }
            return { status = r.status, body = r.body, type = r.headers:get("content-type"), id = id }"#,
        );
        ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        (results, ctl)
    });
    let value = ok_value(&ran.out[0].1).clone();
    assert_eq!(value["status"], json!(200));
    assert_eq!(value["body"], json!("ok"));
    assert_eq!(value["type"], json!("text/plain"));

    // At the peer: exactly one request, as the script built it.
    let seen = ran.net.handle(sock(APP_IP)).requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let head = String::from_utf8_lossy(&seen[0].head);
    assert!(head.starts_with("POST /api?x=1 HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("Host: app.example.test\r\n"), "{head}");
    assert!(head.contains("X-Probe: 1\r\nX-Probe: 2\r\n"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("content-length: 3\r\n"),
        "{head}"
    );
    assert_eq!(seen[0].body, b"a=1");
    // One unit, from the ledger.
    assert_eq!(ran.units, 1);
    // In the store: origin script, originated, tagged with the script.
    assert_eq!(ran.flows.len(), 1);
    let flow = &ran.flows[0];
    assert_eq!(value["id"], json!(flow.id.0));
    assert_eq!(flow.origin, Origin::Script);
    assert_eq!(flow.provenance, Provenance::Originated);
    assert_eq!(flow.state, FlowState::Complete);
    assert!(
        flow.annotations.tags.contains(&format!("script:{SCRIPT}")),
        "{:?}",
        flow.annotations.tags
    );
}

#[test]
fn out_of_scope_is_refused_with_the_scope_add_fix_nothing_dialled_nothing_spent() {
    let ran = run(2, &[APP], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local ok, e = pcall(t.http.send, { url = "http://other.example.test/" })
            return { ok = ok, code = e.code, reason = e.reason, fix = e.fix, text = tostring(e) }"#,
        );
        ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        (results, ctl)
    });
    let value = ok_value(&ran.out[0].1).clone();
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["reason"], json!("out-of-scope"), "{value}");
    assert_eq!(value["code"], json!(4));
    let fix = value["fix"].as_str().expect("a fix");
    assert!(fix.starts_with("teapot scope add"), "{fix}");
    assert!(fix.contains(OTHER), "{fix}");
    assert_ne!(value["text"].as_str().expect("text"), "");
    ran.net.assert_no_dials();
    ran.net.assert_no_peer_reached();
    assert_eq!(ran.units, 0);
    assert!(ran.flows.is_empty(), "{:?}", ran.flows);
}

#[test]
fn teapot_stop_cuts_a_send_waiting_on_a_silent_peer_within_one_virtual_second() {
    let ran = run(3, &[SILENT], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local ok, e = pcall(t.http.send, { url = "http://silent.example.test/wait" })
            return { ok = ok, code = e.code, reason = e.reason, fix = e.fix }"#,
        );
        ctl.runner.wait_started(1);
        sleep(cx.now(), Duration::from_secs(2)).await;
        let stopped_at = cx.now().as_nanos();
        ctl.stop.stop(StopReason::Operator, "teapot stop");
        let ended = ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        ((results, ended, stopped_at), ctl)
    });
    let (results, ended, stopped_at) = ran.out;
    // The head wait is 10 s: without the stop it would end at 10 s.
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0].at >= stopped_at && ended[0].at - stopped_at <= SECOND,
        "stopped at {stopped_at}, ended {ended:?}"
    );
    let value = ok_value(&results[0].1).clone();
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["reason"], json!("operator"), "{value}");
    assert_eq!(value["code"], json!(4));
    // The request was written (one unit) and the flow records the cut.
    assert_eq!(ran.net.handle(sock(SILENT_IP)).accepted(), 1);
    assert_eq!(ran.units, 1);
    assert_eq!(ran.flows.len(), 1);
    let flow = &ran.flows[0];
    assert_eq!(
        value["fix"],
        json!(format!("teapot flows show {}", flow.id.0))
    );
    assert_eq!(flow.origin, Origin::Script);
    assert_eq!(flow.state, FlowState::Interrupted);
    assert!(flow.annotations.tags.contains(OPERATOR_STOPPED_TAG));
    assert!(flow.annotations.tags.contains(&format!("script:{SCRIPT}")));
}

#[test]
/// Fifty jobs, one send each: the check state parks one operation per job,
/// so one job's coroutines cannot have fifty sends in flight (bn-33ca
/// report); fifty jobs on the one check thread can, and do.
fn fifty_script_jobs_have_their_sends_in_flight_together() {
    const N: usize = 50;
    let ran = run(4, &[SLOW], |cx, ctl| async move {
        for i in 0..N {
            ctl.submit(
                i as u64,
                r#"local t = require("teapot")
                local r = t.http.send{ url = "http://slow.example.test/" }
                return r.status"#,
            );
        }
        ctl.runner.wait_started(N);
        let ended = ctl.wait_ended(&cx, N).await;
        let results = ctl.results(N);
        ((results, ended), ctl)
    });
    let (results, ended) = ran.out;
    assert!(
        results.iter().all(|(_, r)| r == &Ok(json!(200))),
        "{results:?}"
    );
    // Each peer answer takes 2 virtual seconds. In sequence the last would
    // end after 100 s; together they all end within one wait.
    let first = ended.iter().map(|e| e.at).min().expect("ended");
    let last = ended.iter().map(|e| e.at).max().expect("ended");
    assert!(ended.iter().all(|e| e.reason.is_none()), "{ended:?}");
    assert!(first >= 2 * SECOND, "{first}");
    assert!(last - first < SECOND, "first {first}, last {last}");
    assert!(last < 2 * 2 * SECOND, "{last}");
    assert_eq!(ran.net.handle(sock(SLOW_IP)).accepted(), N);
    assert_eq!(ran.units, N as u64);
    assert_eq!(ran.flows.len(), N);
    assert!(ran.flows.iter().all(|f| f.origin == Origin::Script));
}

// ---- t.http.send_all (bn-3adi) --------------------------------------------------------

/// Nanoseconds since the Unix epoch of a lab-clock timestamp.
const fn nanos(at: OffsetDateTime) -> i128 {
    at.unix_timestamp_nanos()
}

/// The request target of a stored flow.
fn target(flow: &Flow) -> String {
    flow.request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    })
}

#[test]
fn one_job_sends_fifty_at_once_with_send_all_one_unit_and_one_flow_each() {
    const N: usize = 50;
    let ran = run(5, &[SLOW], |cx, ctl| async move {
        ctl.submit(
            1,
            &format!(
                r#"local t = require("teapot")
                local requests = {{}}
                for i = 1, {N} do requests[i] = {{ url = "http://slow.example.test/" .. i }} end
                local results = t.http.send_all(requests, {{ concurrency = 50 }})
                local statuses, ids = {{}}, {{}}
                for i, r in ipairs(results) do
                  statuses[i] = r.error and r.error.reason or r.response.status
                  ids[i] = r.id
                end
                return {{ n = #results, statuses = statuses, ids = ids }}"#
            ),
        );
        // One operation for the whole batch.
        ctl.runner.wait_started(1);
        let ended = ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        ((results, ended), ctl)
    });
    let (results, ended) = ran.out;
    let value = ok_value(&results[0].1).clone();
    assert_eq!(value["n"], json!(N), "{value}");
    assert!(
        value["statuses"]
            .as_array()
            .expect("statuses")
            .iter()
            .all(|s| s == &json!(200)),
        "{value}"
    );
    // The one batch op: each answer takes 2 virtual seconds; in sequence
    // the batch would take 100 s.
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].reason, None);
    assert!(
        ended[0].at >= 2 * SECOND && ended[0].at < 3 * SECOND,
        "{ended:?}"
    );
    // Every send ended within one virtual second of the others (the
    // response's end, on the lab clock, as stored).
    let ends: Vec<i128> = ran
        .flows
        .iter()
        .map(|f| {
            nanos(
                f.response
                    .as_ref()
                    .and_then(|r| r.timing.body_done)
                    .expect("a complete response"),
            )
        })
        .collect();
    let first = ends.iter().min().expect("ends");
    let last = ends.iter().max().expect("ends");
    assert!(
        last - first < i128::from(SECOND),
        "first {first}, last {last}"
    );
    assert_eq!(ran.net.handle(sock(SLOW_IP)).accepted(), N);
    assert_eq!(ran.units, N as u64);
    assert_eq!(ran.flows.len(), N);
    assert!(ran.flows.iter().all(|f| f.origin == Origin::Script));
    assert!(
        ran.flows
            .iter()
            .all(|f| f.annotations.tags.contains(&format!("script:{SCRIPT}")))
    );
    // Result i is the flow of request i.
    let ids = value["ids"].as_array().expect("ids");
    for (i, id) in ids.iter().enumerate() {
        let flow = ran
            .flows
            .iter()
            .find(|f| json!(f.id.0) == *id)
            .unwrap_or_else(|| panic!("no flow {id}"));
        assert_eq!(target(flow), format!("/{}", i + 1));
    }
}

#[test]
fn send_all_results_are_in_request_order_and_out_of_scope_is_its_own_error_entry() {
    let ran = run(6, &[APP], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local results = t.http.send_all({
              { url = "http://app.example.test/1" },
              { url = "http://other.example.test/2" },
              { url = "http://app.example.test/3", method = "POST", body = "x" },
            })
            local out = {}
            for i, r in ipairs(results) do
              if r.error then
                out[i] = { error = true, code = r.error.code, reason = r.error.reason,
                           fix = r.error.fix, message = r.error.message }
              else
                out[i] = { status = r.response.status, id = r.id }
              end
            end
            return out"#,
        );
        ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        (results, ctl)
    });
    let value = ok_value(&ran.out[0].1).clone();
    let list = value.as_array().expect("a list");
    assert_eq!(list.len(), 3, "{value}");
    assert_eq!(list[0]["status"], json!(200), "{value}");
    assert_eq!(list[2]["status"], json!(200), "{value}");
    let refused = &list[1];
    assert_eq!(refused["error"], json!(true), "{value}");
    assert_eq!(refused["reason"], json!("out-of-scope"), "{value}");
    assert_eq!(refused["code"], json!(4));
    let fix = refused["fix"].as_str().expect("a fix");
    assert!(fix.starts_with("teapot scope add"), "{fix}");
    assert!(fix.contains(OTHER), "{fix}");
    assert_ne!(refused["message"], json!(""));
    // Nothing dialled for the refused entry; one unit each for the others.
    assert_eq!(ran.net.dials_to(sock(OTHER_IP)).len(), 0);
    assert_eq!(ran.net.handle(sock(OTHER_IP)).accepted(), 0);
    assert_eq!(ran.net.handle(sock(APP_IP)).accepted(), 2);
    assert_eq!(ran.units, 2);
    assert_eq!(ran.flows.len(), 2);
    for (entry, path) in [(&list[0], "/1"), (&list[2], "/3")] {
        let flow = ran
            .flows
            .iter()
            .find(|f| json!(f.id.0) == entry["id"])
            .unwrap_or_else(|| panic!("no flow for {entry}"));
        assert_eq!(target(flow), path);
        assert_eq!(flow.origin, Origin::Script);
    }
}

#[test]
fn teapot_stop_mid_batch_cuts_the_sends_in_flight_and_returns_what_finished() {
    let ran = run(7, &[APP, SILENT], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local requests = {
              { url = "http://app.example.test/1" },
              { url = "http://app.example.test/2" },
            }
            for i = 3, 8 do requests[i] = { url = "http://silent.example.test/" .. i } end
            local results = t.http.send_all(requests, { concurrency = 4 })
            local out = {}
            for i, r in ipairs(results) do
              if r.error then
                out[i] = { reason = r.error.reason, code = r.error.code }
              else
                out[i] = { status = r.response.status }
              end
            end
            return out"#,
        );
        ctl.runner.wait_started(1);
        sleep(cx.now(), Duration::from_secs(2)).await;
        let stopped_at = cx.now().as_nanos();
        ctl.stop.stop(StopReason::Operator, "teapot stop");
        let ended = ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        ((results, ended, stopped_at), ctl)
    });
    let (results, ended, stopped_at) = ran.out;
    // The head wait is 10 s: without the stop the batch would end at 10 s.
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0].at >= stopped_at && ended[0].at - stopped_at <= SECOND,
        "stopped at {stopped_at}, ended {ended:?}"
    );
    let value = ok_value(&results[0].1).clone();
    let list = value.as_array().expect("a list");
    assert_eq!(list.len(), 8, "{value}");
    // The two that finished before the stop are returned.
    assert_eq!(list[0]["status"], json!(200), "{value}");
    assert_eq!(list[1]["status"], json!(200), "{value}");
    // The rest, in flight or not yet started, are stop errors.
    for entry in &list[2..] {
        assert_eq!(entry["reason"], json!("operator"), "{value}");
        assert_eq!(entry["code"], json!(4), "{value}");
    }
    // Four were in flight at the stop (concurrency 4, the two fast ones
    // done); the last two were never sent.
    assert_eq!(ran.net.handle(sock(SILENT_IP)).accepted(), 4);
    assert_eq!(ran.units, 6);
    let interrupted: Vec<&Flow> = ran
        .flows
        .iter()
        .filter(|f| f.state == FlowState::Interrupted)
        .collect();
    assert_eq!(interrupted.len(), 4, "{:?}", ran.flows);
    assert!(
        interrupted
            .iter()
            .all(|f| f.annotations.tags.contains(OPERATOR_STOPPED_TAG))
    );
    assert_eq!(
        ran.flows
            .iter()
            .filter(|f| f.state == FlowState::Complete)
            .count(),
        2
    );
}

#[test]
fn cancelling_the_job_cuts_every_send_of_the_batch_in_flight() {
    let ran = run(8, &[SILENT], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local requests = {}
            for i = 1, 8 do requests[i] = { url = "http://silent.example.test/" .. i } end
            return #t.http.send_all(requests, { concurrency = 4 })"#,
        );
        ctl.runner.wait_started(1);
        sleep(cx.now(), Duration::from_secs(2)).await;
        let cancelled_at = cx.now().as_nanos();
        ctl.host.cancel(JobId(1));
        // The cancel crosses the real check thread; the virtual clock is
        // held until it reaches the runner, so what is measured below is
        // the engine side alone: region cancelled to sends cut.
        ctl.runner.wait_cancelled(JobId(1));
        assert_eq!(cx.now().as_nanos(), cancelled_at, "the clock moved");
        let ended = ctl.wait_ended(&cx, 1).await;
        let results = ctl.results(1);
        ((results, ended, cancelled_at), ctl)
    });
    let (results, ended, cancelled_at) = ran.out;
    assert_eq!(results[0].1, Err(JobError::Cancelled));
    // The job's region is cancelled: the four in flight end at once (their
    // head wait is 10 s), and the four not started are never sent.
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0].at >= cancelled_at && ended[0].at - cancelled_at <= SECOND,
        "cancelled at {cancelled_at}, ended {ended:?}"
    );
    assert_eq!(ran.net.handle(sock(SILENT_IP)).accepted(), 4);
    assert_eq!(ran.units, 4);
}

/// bn-2f2m (case 6): a destination in scope that the pass does not list is
/// refused with the gate's documented reason before anything is dialled or
/// spent; the error is a value the job can catch, and the job goes on (its
/// next send, to a listed peer, is sent and spends its unit).
#[test]
fn a_send_the_pass_refuses_is_a_caught_error_nothing_is_dialled_and_the_job_goes_on() {
    let ran = run(9, &[APP, NOPASS], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local ok, e = pcall(t.http.send, { url = "http://nopass.example.test/x" })
            local after = t.http.send({ url = "http://app.example.test/after" })
            return { ok = ok, code = e.code, reason = e.reason, fix = e.fix,
                     text = tostring(e), after = after.status }"#,
        );
        ctl.wait_ended(&cx, 2).await;
        let results = ctl.results(1);
        (results, ctl)
    });
    let value = ok_value(&ran.out[0].1).clone();
    assert_eq!(value["ok"], json!(false), "{value}");
    assert_eq!(value["code"], json!(4), "{value}");
    assert_eq!(value["reason"], json!("address-not-listed"), "{value}");
    assert_eq!(value["fix"], json!("teapot pass show"), "{value}");
    let text = value["text"].as_str().expect("text");
    assert!(
        text.contains(NOPASS) && text.contains(&format!("{NOPASS_IP}:80 address-not-listed")),
        "{text}"
    );
    assert_eq!(value["after"], json!(200), "the job went on: {value}");
    assert_eq!(ran.net.handle(sock(NOPASS_IP)).accepted(), 0, "not dialled");
    assert_eq!(ran.units, 1, "only the listed send spent a unit");
    // As for a send out of scope: no flow is stored for a refused send.
    assert_eq!(ran.flows.len(), 1, "{:?}", ran.flows);
}

/// bn-17me: a send the scope refuses and one the pass refuses each leave an
/// audit row (not a flow): command `lua.http.send`, client
/// `script:<name>`, exit 4, the refusal's reason, the pass in force, and
/// in the arguments the script, the job, the destination (scheme, host and
/// port only: no path, query or body) and the exact count. The first of
/// each (reason, destination) pair is written at once; the repeat is
/// counted and written as one row at the stop.
#[test]
fn a_send_the_scope_or_the_pass_refuses_leaves_an_audit_row_without_path_query_or_body() {
    let ran = run(10, &[APP, NOPASS], |cx, ctl| async move {
        ctl.submit(
            1,
            r#"local t = require("teapot")
            local a = pcall(t.http.send, { method = "POST", url = "http://other.example.test/secret-path?token=s3cret", body = "pw=hunter2" })
            local b = pcall(t.http.send, { url = "http://other.example.test/again" })
            local c = pcall(t.http.send, { url = "http://nopass.example.test/x?token=s3cret" })
            local d = pcall(t.http.send, { url = "http://nopass.example.test/y" })
            local after = t.http.send({ url = "http://app.example.test/after" })
            return { refused = not (a or b or c or d), after = after.status }"#,
        );
        ctl.wait_ended(&cx, 5).await;
        let results = ctl.results(1);
        (results, ctl)
    });
    let value = ok_value(&ran.out[0].1).clone();
    assert_eq!(value, json!({ "refused": true, "after": 200 }));
    assert_eq!(ran.flows.len(), 1, "no flow for a refused send");
    let rows = &ran.refused;
    assert_eq!(rows.len(), 4, "{rows:#?}");
    for row in rows {
        assert_eq!(row.client, "lua");
        assert_eq!(row.client_id.as_deref(), Some("script:probe"));
        assert_eq!(row.exit_code, 4);
        assert_eq!(row.destructive, 1);
        assert_eq!(
            row.pass.as_ref().map(|(id, _)| id.as_str()),
            Some("lua-http-lab")
        );
        for secret in ["secret-path", "s3cret", "hunter2", "/again", "/x", "/y"] {
            assert!(!row.args.contains(secret), "{secret} in {}", row.args);
        }
    }
    let args: Vec<Value> = rows
        .iter()
        .map(|r| serde_json::from_str(&r.args).expect("args"))
        .collect();
    let of = |reason: &str, host: &str| -> Vec<&Value> {
        rows.iter()
            .zip(&args)
            .filter(|(r, a)| {
                r.reason.as_deref() == Some(reason) && a["destination"]["host"] == json!(host)
            })
            .map(|(_, a)| a)
            .collect()
    };
    for (reason, host) in [("out-of-scope", OTHER), ("address-not-listed", NOPASS)] {
        let pair = of(reason, host);
        assert_eq!(pair.len(), 2, "{reason}: {args:#?}");
        // The first at once, then the counted repeat (at the stop).
        assert_eq!(pair[0]["repeats"], json!(false));
        assert_eq!(pair[1]["repeats"], json!(true));
        for a in &pair {
            assert_eq!(a["count"], json!(1));
            assert_eq!(a["script"], json!(SCRIPT));
            assert_eq!(a["job"], json!(1));
            assert_eq!(
                a["destination"],
                json!({ "scheme": "http", "host": host, "port": 80 })
            );
        }
    }
    assert_eq!(
        ran.refusals,
        RefusalsStatus {
            total: 4,
            rows: 4,
            pending: 0,
            failed_writes: 0
        }
    );
}
