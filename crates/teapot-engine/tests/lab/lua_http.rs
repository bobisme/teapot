//! Lab tests of bn-33ca (M3, notes/m3-layout.md).
//!
//! `t.http.send` to a lab peer, origin script; out of scope refused with
//! nothing dialled; teapot stop cuts a wait; 50 sends overlap.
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
//! receives (30 s hang guards only, rule 11).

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
use asupersync::time::sleep;
use hallpass::StateDir;
use serde_json::{Value, json};
use teapot_core::flow::{Flow, FlowId, FlowState, Origin, Provenance};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::lua::ops::http;
use teapot_engine::obs::counters::Counters;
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
    Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpError, OpRequest, OpRunner,
};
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
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(SLOW, (0..60).map(|_| Step::answer(ip(SLOW_IP))))
        .script(SILENT, [Step::answer(ip(SILENT_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))]);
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

    /// Stops the writer (every record committed) and reads every flow back.
    fn flows(mut self) -> Vec<Flow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let ids: Vec<i64> = conn
            .prepare("SELECT id FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        ids.into_iter()
            .map(|id| {
                let id = FlowId::from_rowid(id).expect("id");
                reader.get(id).expect("get").expect("flow")
            })
            .collect()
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

type Queued = (OpRequest, CompletionFn);

/// The check state's [`OpRunner`] for the lab: counts each start (so the
/// scenario can wait for the check thread) and queues it to the lab task
/// that runs it.
struct LabRunner {
    tx: UnboundedSender<Queued>,
    started: Mutex<usize>,
    changed: Condvar,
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
}

impl OpRunner for LabRunner {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        *self.started.lock().expect("lock") += 1;
        self.changed.notify_all();
        assert!(
            self.tx.send((request, done)).is_ok(),
            "the lab runner has ended"
        );
    }

    fn cancel(&self, _job: JobId) {}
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
    /// Queues `chunk` as a job of [`SCRIPT`].
    fn submit(&self, id: u64, chunk: &str) {
        let results = self.results_tx.clone();
        let id = JobId(id);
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
                }),
            })
            .expect("queued");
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
                let mut serve = cx
                    .spawn(move |scx| async move {
                        while let Ok((request, done)) = rx.recv(&scx).await {
                            let client = client.clone();
                            let clock: SharedClock = serve_clock.clone();
                            let ended = Arc::clone(&serve_ended);
                            let _ = scx.spawn(move |ocx| async move {
                                let result = match request {
                                    OpRequest::HttpSend(op) => {
                                        http::send(&ocx, &client, &clock, op).await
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
                                done(result);
                            });
                        }
                    })
                    .expect("spawn the runner");
                let runner = Arc::new(LabRunner {
                    tx,
                    started: Mutex::new(0),
                    changed: Condvar::new(),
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
    let flows = store.flows();
    drop(dir);
    Ran {
        out,
        flows,
        net,
        units,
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
