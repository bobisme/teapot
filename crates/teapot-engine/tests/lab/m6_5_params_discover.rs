//! Lab tests of bn-2bvs (notes/m6-5-layout.md): the `params discover` job
//! against the testbed's hidden inputs (bn-cr34) and its noise (bn-2bvs),
//! counted at the testbed's exact counters.
//!
//! The run goes as the engine runs it: `params_discover::run` in a job of
//! `Jobs`, every request through `SessionSend` over the replay client (a
//! real pass file, the stop path, the window, a metered allocator, the
//! connector, a real store). Two testbeds listen: the app, in scope, and a
//! second one, on the pass but out of scope, whose own recorder proves it
//! was never asked. The testbed's counters are one per process: these tests
//! take the same turn as `testbed_spa.rs`, which resets them.
//!
//! Review cr-3go94d adds runs as a named session ([`Setup`]): one whose
//! fresh CSRF token has a candidate's name, one whose spent token's source
//! page is on the second host (in scope for that run), one whose every
//! answer its logged-out rule calls logged out, with a login; a challenged
//! control and a challenged probe; and a flow of clearance provenance.

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::challenge::Matcher;
use teapot_core::flow::{
    Body, Destination, Flow, FlowId, Headers, HttpVersion, Origin, Provenance, Request,
    RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::macros::Macro;
use teapot_core::points::PointClass;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    CsrfToken, LoggedOutRule, MacroName, OriginPattern, Secret, SecretName, Session, SessionName,
    SessionRef,
};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobOutcome, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::macros::run::SecretSource;
use teapot_engine::obs::counters::Counters;
use teapot_engine::params_discover::plan::{self, Outcome, Reason};
use teapot_engine::params_discover::probe::{self, Slot};
use teapot_engine::params_discover::{ClassPlan, Env, RunOutcome, Stop, Target, run as discover};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::login::MacroLogin;
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::export::redact::Redactor;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::Recorder;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
/// The app: in scope, on the pass.
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// A second testbed: on the pass, NOT in scope.
const OTHER: &str = "other.example.test";
const OTHER_IP: &str = "192.0.2.20";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 5_000;
const MAX_STEPS: u64 = 20_000_000;
const T0: i64 = 1_790_000_000;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

/// Candidates of every test: decoys the app ignores, and the planted name
/// at [`PLANTED_AT`] (so it is in neither the first batch nor at an edge).
const DECOYS: usize = 60;
const PLANTED_AT: usize = 37;
const BATCH: usize = 16;

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

/// The app in scope; the other host too when `other` is.
fn scope(other: bool) -> Scope {
    let mut s = Scope::default();
    assert_eq!(s.add(ScopeEntry::parse(APP).expect("entry")), Ok(true));
    if other {
        assert_eq!(s.add(ScopeEntry::parse(OTHER).expect("entry")), Ok(true));
    }
    s
}

fn resolver() -> ScriptedResolver {
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))])
}

fn pass_text(ceiling: u64) -> String {
    let mut text = format!(
        r#"format = 1
id = "params-discover-lab"
name = "params discover lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    // Both are on the pass: only the scope keeps the second one out.
    for (i, ip) in [APP_IP, OTHER_IP].iter().enumerate() {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"d{i}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = {ceiling}\n");
    text
}

fn gate(dir: &Path, clock: &SharedClock, ceiling: u64, other: bool) -> Gate {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, pass_text(ceiling)).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate = load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(scope(other));
    gate
}

/// Scratch goes under the target directory, never `/tmp` (RAM).
fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir")
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(T0).expect("a time")
}

// ---- the store ---------------------------------------------------------------------

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = scratch();
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("params-discover-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 256 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(fixed_time),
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

    /// Stops the writer; every flow.
    fn finish(mut self) -> Vec<Flow> {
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
                let id = FlowId(u64::try_from(id).expect("id"));
                reader.get(id).expect("get").expect("flow")
            })
            .collect()
    }
}

// ---- the engine ---------------------------------------------------------------------

#[derive(Clone)]
struct Ctl {
    sender: SessionSend<ScriptedResolver, VirtualNet>,
    jobs: Jobs,
    stop: StopController,
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    /// Requests each testbed read (its recorder): the app, the other.
    app: u64,
    other: u64,
}

fn spawn_testbed(
    cx: &Cx,
    net: &VirtualNet,
    ip: &str,
    recorder: Recorder,
) -> asupersync::runtime::TaskHandle<()> {
    let listener = net.listen(sock(ip, 80));
    cx.spawn(move |scx| async move {
        name_task(&scx, "testbed");
        teapot_testbed::server::serve(scx, listener, None, recorder).await;
    })
    .expect("spawn testbed")
}

/// What a run has besides the app: the other host in scope, alice, and
/// her login.
#[derive(Default)]
struct Setup {
    other_in_scope: bool,
    alice: Option<Session>,
    login: Option<Macro>,
}

fn run<T, F, Fut>(seed: u64, ceiling: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    run_with(seed, ceiling, Setup::default(), scenario)
}

#[allow(
    clippy::too_many_lines,
    reason = "one harness: the net, the testbeds, the engine and its control handles"
)]
fn run_with<T, F, Fut>(seed: u64, ceiling: u64, setup: Setup, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let store = Store::start();
    let app = Recorder::new();
    let other = Recorder::new();
    let (app_count, other_count) = (app.clone(), other.clone());
    let net = VirtualNet::new();
    let capture = store.handle();
    let dir = scratch();
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock, ceiling, setup.other_in_scope);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    sessions.load(setup.alice);
    let login = setup.login;
    let lab = Lab::new("params-discover")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let mut origins = vec![
                spawn_testbed(&cx, &net, APP_IP, app),
                spawn_testbed(&cx, &net, OTHER_IP, other),
            ];
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(state_dir)),
                SpendOn::Caller,
            );
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits: JobLimits::default(),
                records: MemoryRecords::new(),
                challenge_host_limit: 3,
                challenge_solve: false,
            });
            let connector = RelayParts {
                shared: Some(OwnListeners::new(vec![PROXY.parse().expect("addr")])),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(
                &clock,
                &Arc::new(resolver()),
                &Arc::new(net.clone()),
                &ConnSettings {
                    upstream_timeout: TIME.connect,
                    ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                },
            );
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator,
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            });
            let sender = SessionSend::new(client, sessions.clone());
            if let Some(mac) = login {
                sender.attach_login(Arc::new(MacroLogin::new(
                    [mac],
                    NoSecrets,
                    jobs.clone(),
                    clock.clone(),
                )));
            }
            let ctl = Ctl { sender, jobs, stop };
            let out = scenario(cx.clone(), ctl).await;
            sessions.stop();
            for task in &mut origins {
                task.abort();
            }
            for mut task in origins {
                let _ = task.join(&cx).await;
            }
            peers.stop(&cx).await;
            out
        });
    let out = lab.output;
    let flows = store.finish();
    drop(dir);
    Ran {
        out,
        flows,
        app: app_count.request_count(),
        other: other_count.request_count(),
    }
}

// ---- the run --------------------------------------------------------------------

/// The reference request: `method target` to the app, with `headers` and a
/// whole `body`.
fn target(method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Target {
    let mut h = Headers::new();
    h.push("Host", APP);
    for (n, v) in headers {
        h.push(*n, *v);
    }
    if let Some(b) = body {
        h.push("Content-Length", b.len().to_string().as_str());
    }
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(path),
            version: HttpVersion::Http11,
        }),
        headers: h,
        body: body.map(|b| Body::complete_bytes(b.to_vec())),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(fixed_time()),
    };
    Target {
        // The parent link only: the store keeps no link to a flow it lacks.
        flow: FlowId(1),
        request,
        body: body.map(<[u8]>::to_vec),
        destination: Destination {
            scheme: Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        listed: format!("{method} {path}"),
    }
}

/// The candidates: [`DECOYS`] names the app ignores, `planted` at
/// [`PLANTED_AT`].
fn names(planted: &str) -> Vec<String> {
    let mut names: Vec<String> = (0..DECOYS).map(|i| format!("zq_decoy_{i:02}")).collect();
    names.insert(PLANTED_AT, planted.to_owned());
    names
}

/// One class planned as the command plans it.
fn class_plan(class: PointClass, target: &Target, names: Vec<String>) -> ClassPlan {
    let slot = probe::slot(class, &target.request, target.body.as_deref()).expect("a slot");
    let (room, per_batch) = probe::room(slot, &target.request, BATCH);
    let costs: Vec<usize> = names.iter().map(|n| probe::cost(slot, n)).collect();
    let batches = plan::batches(&costs, per_batch, room);
    ClassPlan {
        class,
        slot,
        names,
        batches,
    }
}

fn estimate_of(classes: &[ClassPlan]) -> u64 {
    plan::estimate(
        classes.iter().map(|c| c.batches.as_slice()),
        plan::DEFAULT_MAX_DEPTH,
    )
}

struct Discovered {
    run: RunOutcome,
    outcome: JobOutcome,
    estimate: u64,
}

/// Runs `classes` on `target` in a job whose budget is the estimate, as
/// `params discover` does.
async fn discover_in_job(
    cx: &Cx,
    ctl: &Ctl,
    target: &Target,
    classes: &[ClassPlan],
    seed: u64,
) -> Discovered {
    discover_as(cx, ctl, target, classes, seed, None).await
}

/// [`discover_in_job`] as `session`.
async fn discover_as(
    cx: &Cx,
    ctl: &Ctl,
    target: &Target,
    classes: &[ClassPlan],
    seed: u64,
    session: Option<SessionRef>,
) -> Discovered {
    let estimate = estimate_of(classes);
    let mut spec = JobSpec::new("params-discover", json!({ "seed": seed })).max_requests(estimate);
    if let Some(SessionRef::Named(name)) = &session {
        spec = spec.session(name.as_str());
    }
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    let env = Env {
        sender: &ctl.sender,
        matcher: Arc::new(Matcher::bundled().clone()),
        session,
    };
    let run = Box::pin(discover(
        cx,
        &env,
        &job.job_ref(),
        target,
        classes,
        plan::DEFAULT_MAX_DEPTH,
        &plan::marker(seed),
    ))
    .await;
    let outcome = job.finish(json!({ "sent": run.sent }));
    Discovered {
        run,
        outcome,
        estimate,
    }
}

fn probe_flows(flows: &[Flow]) -> Vec<&Flow> {
    flows
        .iter()
        .filter(|f| f.origin == Origin::ParamsDiscover)
        .collect()
}

/// Every flow went to the reference's own destination, and the
/// out-of-scope testbed read nothing.
fn contained<T>(ran: &Ran<T>, sent: u64) {
    let probes = probe_flows(&ran.flows);
    assert_eq!(probes.len() as u64, sent, "one flow per request");
    assert_eq!(ran.flows.len() as u64, sent, "no other flow");
    for f in &probes {
        let d = f.destination.as_ref().expect("destination");
        assert_eq!((d.host.as_str(), d.port), (APP, 80), "flow {:?}", f.id);
    }
    assert_eq!(ran.app, sent, "each request read once at the app");
    assert_eq!(ran.other, 0, "the out-of-scope testbed was never asked");
}

fn found_names(d: &Discovered, classes: &[ClassPlan]) -> Vec<String> {
    d.run
        .found
        .iter()
        .map(|f| classes[f.class].names[f.index].clone())
        .collect()
}

/// The run judged everything: one name found, the rest `same`.
fn assert_found(d: &Discovered, classes: &[ClassPlan], planted: &str) {
    assert!(d.run.stop.is_none(), "{:?}", d.run.stop);
    assert_eq!(d.outcome.state.as_str(), "completed", "{:?}", d.outcome);
    assert_eq!(found_names(d, classes), [planted]);
    assert_eq!(
        d.run.outcomes,
        [Outcome::Found {
            class: 0,
            index: PLANTED_AT
        }],
        "a find and nothing inconclusive"
    );
    let found = &d.run.found[0];
    assert_eq!(found.flows.len(), 2, "alone, then its confirmation");
    assert!(!found.changes.is_empty(), "evidence of what changed");
    assert!(d.run.sent <= d.estimate, "{} <= {}", d.run.sent, d.estimate);
    assert_eq!(d.outcome.counters.sent, d.run.sent);
}

fn one_class(
    class: PointClass,
    target: Target,
    planted: &str,
    seed: u64,
) -> (Ran<Discovered>, Vec<ClassPlan>) {
    one_class_in(seed, class, target, planted, seed)
}

/// [`one_class`] in the lab's schedule `lab_seed`.
fn one_class_in(
    lab_seed: u64,
    class: PointClass,
    target: Target,
    planted: &str,
    seed: u64,
) -> (Ran<Discovered>, Vec<ClassPlan>) {
    let classes = vec![class_plan(class, &target, names(planted))];
    let plans = classes.clone();
    let ran = run(lab_seed, CEILING, move |cx, ctl| async move {
        discover_in_job(&cx, &ctl, &target, &classes, seed).await
    });
    (ran, plans)
}

// ---- the tests -----------------------------------------------------------------------

#[test]
fn the_hidden_query_input_is_isolated_beside_the_visible_one() {
    let _turn = crate::testbed_spa::turn();
    let target = target("GET", "/app/hidden/report?period=weekly", &[], None);
    let (ran, classes) = one_class(PointClass::Query, target, "debug", 1);
    assert_found(&ran.out, &classes, "debug");
    contained(&ran, ran.out.run.sent);
    // The visible input kept its value in every probe.
    for f in probe_flows(&ran.flows) {
        let line = f.request.line.as_ref().expect("line");
        let target = String::from_utf8_lossy(line.target.as_bytes()).into_owned();
        assert!(
            target.starts_with("/app/hidden/report?period=weekly"),
            "{target}"
        );
    }
    assert_eq!(state::counter("hidden_report"), ran.out.run.sent);
    // Triggered: the send alone and its confirmation, and each batch and
    // half that held the name (top batch, then three halvings to one).
    assert!(state::counter("hidden_triggered") >= 2);
}

#[test]
fn the_hidden_body_input_is_isolated_in_a_form_and_in_json() {
    let _turn = crate::testbed_spa::turn();
    let form = target(
        "POST",
        "/app/hidden/search",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(b"q=sen"),
    );
    let (ran, classes) = one_class(PointClass::Body, form, "admin", 2);
    assert_eq!(classes[0].slot, Slot::Form);
    assert_found(&ran.out, &classes, "admin");
    contained(&ran, ran.out.run.sent);

    let json = target(
        "POST",
        "/app/hidden/search",
        &[("Content-Type", "application/json")],
        Some(br#"{"q":"sen"}"#),
    );
    let (ran, classes) = one_class(PointClass::Body, json, "admin", 3);
    assert_eq!(classes[0].slot, Slot::Json);
    assert_found(&ran.out, &classes, "admin");
    contained(&ran, ran.out.run.sent);
}

#[test]
fn the_hidden_header_and_cookie_are_isolated() {
    let _turn = crate::testbed_spa::turn();
    let header = target("GET", "/app/hidden/profile", &[], None);
    let (ran, classes) = one_class(PointClass::Header, header, "X-Debug", 4);
    assert_found(&ran.out, &classes, "X-Debug");
    contained(&ran, ran.out.run.sent);

    let cookie = target(
        "GET",
        "/app/hidden/prefs",
        &[("Cookie", "theme=dark")],
        None,
    );
    let (ran, classes) = one_class(PointClass::Cookie, cookie, "debug", 5);
    assert_found(&ran.out, &classes, "debug");
    contained(&ran, ran.out.run.sent);
    for f in probe_flows(&ran.flows) {
        let cookie = f.request.headers.get(b"cookie").expect("a cookie header");
        assert!(cookie.starts_with(b"theme=dark"), "the visible cookie kept");
    }
}

#[test]
fn a_clean_endpoint_has_none_and_the_differs_masked_noise_too() {
    let _turn = crate::testbed_spa::turn();
    for (path, seed) in [("/app/hidden/clean", 6), ("/app/hidden/noisy", 7)] {
        let t = target("GET", path, &[], None);
        let (ran, _) = one_class(PointClass::Query, t, "debug", seed);
        let d = &ran.out;
        assert!(d.run.stop.is_none(), "{path}: {:?}", d.run.stop);
        assert!(d.run.found.is_empty(), "{path}");
        assert!(
            d.run.outcomes.is_empty(),
            "{path}: none, nothing inconclusive"
        );
        // Three controls and the top batches, each `same`.
        let batches = (DECOYS + 1).div_ceil(BATCH) as u64;
        assert_eq!(d.run.sent, plan::CONTROLS + batches, "{path}");
        contained(&ran, d.run.sent);
    }
}

/// Noise the differ compares is inconclusive, never a find: within the
/// controls (`unstable-baseline`, and no batch sent), or after them
/// (`interaction` or `unconfirmed`).
#[test]
fn noise_is_inconclusive_never_a_find() {
    let _turn = crate::testbed_spa::turn();
    let flaky = target("GET", "/app/hidden/flaky", &[], None);
    let (ran, classes) = one_class(PointClass::Query, flaky, "debug", 8);
    let d = &ran.out;
    assert_eq!(d.run.found, []);
    assert_eq!(
        d.run.sent,
        plan::CONTROLS,
        "no batch after unstable controls"
    );
    let all = classes[0].names.len();
    let reasons: Vec<_> = d
        .run
        .outcomes
        .iter()
        .map(|o| match o {
            Outcome::Inconclusive { reason, len, .. } => (*reason, *len),
            Outcome::Found { .. } => panic!("a find in noise"),
        })
        .collect();
    assert_eq!(reasons.iter().map(|r| r.1).sum::<usize>(), all);
    assert!(
        reasons.iter().all(|r| r.0 == Reason::UnstableBaseline),
        "{reasons:?}"
    );
    contained(&ran, d.run.sent);

    // jitter passes the controls from a fresh counter, then changes on
    // every fourth answer.
    state::reset();
    let jitter = target("GET", "/app/hidden/jitter", &[], None);
    let (ran, _) = one_class(PointClass::Query, jitter, "debug", 9);
    let d = &ran.out;
    assert!(d.run.found.is_empty(), "{:?}", d.run.found);
    assert!(
        !d.run.outcomes.is_empty(),
        "noise after the controls is inconclusive"
    );
    for o in &d.run.outcomes {
        let Outcome::Inconclusive { reason, .. } = o else {
            panic!("a find in noise: {o:?}");
        };
        assert!(
            matches!(reason, Reason::Interaction | Reason::Unconfirmed),
            "{reason:?}"
        );
    }
    assert!(d.run.sent > plan::CONTROLS && d.run.sent <= d.estimate);
    contained(&ran, d.run.sent);
}

/// A redirect is never followed, even one that names an out-of-scope host,
/// and a change of its target is a change like any other.
#[test]
fn a_redirect_target_is_never_followed() {
    let _turn = crate::testbed_spa::turn();
    let next = format!("http://{OTHER}/app/hidden/report");
    let path = format!("/app/hidden/jump?next={next}");
    let jump = target("GET", &path, &[], None);
    let (ran, classes) = one_class(PointClass::Query, jump, "debug", 10);
    assert_found(&ran.out, &classes, "debug");
    contained(&ran, ran.out.run.sent);
    assert_eq!(state::counter("hidden_jump"), ran.out.run.sent);
    assert!(
        probe_flows(&ran.flows)
            .iter()
            .all(|f| f.response.as_ref().is_some_and(|r| r.status() == Some(302)))
    );
}

/// The estimate is the job's budget and the worst case: a run where every
/// batch changes (each half changes too) sends exactly the estimate.
#[test]
fn the_estimate_is_reached_only_when_every_probe_changes() {
    let _turn = crate::testbed_spa::turn();
    // Every candidate named `debug`: every probe of `report` changes, so
    // each batch halves to every single name, each confirmed.
    let t = target("GET", "/app/hidden/report?period=daily", &[], None);
    let names: Vec<String> = (0..10).map(|_| "debug".to_owned()).collect();
    let classes = vec![class_plan(PointClass::Query, &t, names)];
    let plans = classes.clone();
    let ran = run(11, CEILING, move |cx, ctl| async move {
        discover_in_job(&cx, &ctl, &t, &classes, 11).await
    });
    let d = &ran.out;
    assert!(d.run.stop.is_none(), "{:?}", d.run.stop);
    assert_eq!(d.run.sent, d.estimate, "the worst case, sent");
    assert_eq!(d.run.sent, estimate_of(&plans));
    assert_eq!(
        d.estimate,
        plan::CONTROLS + plan::worst(10, 0, plan::DEFAULT_MAX_DEPTH)
    );
    assert_eq!(d.outcome.counters.sent, d.estimate);
    assert_eq!(d.run.found.len(), 10);
    contained(&ran, d.run.sent);
}

/// A stop mid-way ends the job: fewer sends than the estimate, the job's
/// counters agree, and every name not judged is inconclusive.
#[test]
fn a_stop_ends_the_run_within_the_estimate() {
    let _turn = crate::testbed_spa::turn();
    let t = target("GET", "/app/hidden/report?period=daily", &[], None);
    let classes = vec![class_plan(PointClass::Query, &t, names("debug"))];
    let ran = run(12, CEILING, move |cx, ctl| async move {
        let controller = ctl.clone();
        let watch = cx
            .spawn(move |scx| async move {
                for _ in 0..10_000 {
                    let sent = controller
                        .jobs
                        .status()
                        .active
                        .first()
                        .map_or(0, |a| a.counters.sent);
                    if sent >= 5 {
                        controller.stop.stop(StopReason::Operator, "teapot stop");
                        return true;
                    }
                    asupersync::time::sleep(scx.now(), Duration::from_millis(1)).await;
                }
                false
            })
            .expect("spawn");
        let d = discover_in_job(&cx, &ctl, &t, &classes, 12).await;
        let mut watch = watch;
        let stopped = watch.join(&cx).await.unwrap_or(false);
        (d, stopped)
    });
    let (d, stopped) = &ran.out;
    assert!(stopped, "the stop was given");
    assert!(
        matches!(d.run.stop, Some(Stop::Ended(_))),
        "{:?}",
        d.run.stop
    );
    assert!(d.run.found.is_empty(), "stopped before the confirmation");
    assert!(d.run.sent < d.estimate, "{} < {}", d.run.sent, d.estimate);
    assert_eq!(d.outcome.counters.sent, d.run.sent);
    assert!(
        d.run.outcomes.iter().all(|o| matches!(
            o,
            Outcome::Inconclusive {
                reason: Reason::Ended(_),
                ..
            }
        )),
        "{:?}",
        d.run.outcomes
    );
    let n = ran.flows.len() as u64;
    assert!(n >= d.run.sent && n <= d.run.sent + 1, "{n}");
    assert_eq!(ran.other, 0);
}

/// The pass's ceiling ends the run (pass exhaustion) under the estimate.
#[test]
fn a_spent_pass_ends_the_run_within_the_estimate() {
    let _turn = crate::testbed_spa::turn();
    let t = target("GET", "/app/hidden/report?period=daily", &[], None);
    let classes = vec![class_plan(PointClass::Query, &t, names("debug"))];
    let ceiling = 6;
    let ran = run(13, ceiling, move |cx, ctl| async move {
        discover_in_job(&cx, &ctl, &t, &classes, 13).await
    });
    let d = &ran.out;
    assert!(d.run.stop.is_some(), "the ceiling ended it");
    assert_eq!(d.run.found, []);
    assert!(d.run.sent <= ceiling, "{}", d.run.sent);
    assert!(d.run.sent < d.estimate);
    assert_eq!(d.outcome.counters.sent, d.run.sent);
    assert!(
        !d.run.outcomes.is_empty(),
        "names not judged are inconclusive"
    );
    contained(&ran, d.run.sent);
}

/// The same seed and fixture give the same trace, evidence, requests and
/// count, in any schedule of the lab.
#[test]
fn the_same_seed_gives_the_same_run() {
    let once = |lab_seed: u64| {
        let _turn = crate::testbed_spa::turn();
        let t = target("GET", "/app/hidden/report?period=weekly", &[], None);
        let (ran, _) = one_class_in(lab_seed, PointClass::Query, t, "debug", 21);
        let probes: Vec<(String, Option<u16>)> = probe_flows(&ran.flows)
            .iter()
            .map(|f| {
                let line = f.request.line.as_ref().expect("line");
                (
                    String::from_utf8_lossy(line.target.as_bytes()).into_owned(),
                    f.response
                        .as_ref()
                        .and_then(teapot_core::flow::Response::status),
                )
            })
            .collect();
        (
            ran.out.run.trace.clone(),
            ran.out.run.found.clone(),
            ran.out.run.outcomes.clone(),
            ran.out.run.sent,
            probes,
        )
    };
    let first = once(1);
    let second = once(2);
    assert_eq!(first, second);
    assert!(
        first
            .4
            .iter()
            .all(|(t, _)| !t.contains("debug=") || t.contains(&plan::marker(21))),
        "the seed's marker is every value"
    );
}

// ---- review cr-3go94d: one request per step, the marker always ---------------------

/// alice's one secret store: she has none.
struct NoSecrets;

impl SecretSource for NoSecrets {
    fn secret(&self, _: &SessionName, _: &SecretName) -> Result<Option<Secret>, String> {
        Ok(None)
    }
}

fn alice_name() -> SessionName {
    SessionName::new("alice").expect("name")
}

fn as_alice() -> Option<SessionRef> {
    Some(SessionRef::Named(alice_name()))
}

/// alice on `hosts`, with no cookies.
fn alice_on(hosts: &[&str]) -> Session {
    let mut s = Session::new(alice_name(), fixed_time());
    s.set_origins(
        hosts
            .iter()
            .map(|h| OriginPattern::parse(&format!("http://{h}")).expect("origin"))
            .collect(),
    )
    .expect("origins");
    s
}

/// A CSRF token of alice's, its source page `url`.
fn token(value: &str, url: &str, spent: bool) -> CsrfToken {
    CsrfToken {
        value: Secret::new(value),
        source: "form:csrf_token".to_owned(),
        seen_at: fixed_time(),
        url: url.to_owned(),
        spent,
    }
}

/// Every probe flow of the run (all the run's flows are probes).
fn wire_text(f: &Flow) -> String {
    serde_json::to_string(&(&f.request, &f.request_sent)).expect("json")
}

/// A fresh session token whose name is a candidate's (`csrf`, in the
/// bundled list) is never put where the marker goes: each probe is sent
/// with its names `set_by_caller`, so the marker goes, and the secret is in
/// no request of the run.
#[test]
fn a_session_csrf_token_never_replaces_a_candidates_marker() {
    const SECRET: &str = "lab-csrf-secret-91f3";
    let _turn = crate::testbed_spa::turn();
    let mut alice = alice_on(&[APP]);
    alice
        .csrf
        .set(
            "csrf",
            token(SECRET, &format!("http://{APP}/app/profile"), false),
        )
        .expect("set");
    let t = target("GET", "/app/hidden/report?period=weekly", &[], None);
    let classes = vec![class_plan(PointClass::Query, &t, names("csrf"))];
    let setup = Setup {
        alice: Some(alice),
        ..Setup::default()
    };
    let ran = run_with(31, CEILING, setup, move |cx, ctl| async move {
        discover_as(&cx, &ctl, &t, &classes, 31, as_alice()).await
    });
    let d = &ran.out;
    assert!(d.run.stop.is_none(), "{:?}", d.run.stop);
    assert_eq!(d.run.found, [], "report does not take csrf");
    contained(&ran, d.run.sent);
    let marker = plan::marker(31);
    let mut carried = 0;
    for f in probe_flows(&ran.flows) {
        let text = wire_text(f);
        assert!(
            !text.contains(SECRET),
            "flow {:?} sent the session token",
            f.id
        );
        for sent in std::iter::once(&f.request).chain(f.request_sent.as_ref()) {
            let line = sent.line.as_ref().expect("line");
            let target = String::from_utf8_lossy(line.target.as_bytes()).into_owned();
            if target.contains("csrf=") {
                carried += 1;
                assert!(target.contains(&format!("csrf={marker}")), "{target}");
            }
        }
    }
    assert!(carried >= 2, "the batch with csrf, sent and written");
}

/// Reproducer A: alice's carried token is spent and its source page is on
/// the other host, in scope for this run. A run sends no source fetch
/// there (nor anywhere): only the planned requests, each to the app, and
/// the token goes as it is.
#[test]
fn a_spent_csrf_token_is_not_refreshed_from_another_host() {
    let _turn = crate::testbed_spa::turn();
    let mut alice = alice_on(&[APP, OTHER]);
    alice
        .csrf
        .set(
            "csrftoken",
            token("csrf-spent-1", &format!("http://{OTHER}/app/profile"), true),
        )
        .expect("set");
    let t = target(
        "GET",
        "/app/hidden/report?period=weekly&csrf_token=csrf-spent-1",
        &[],
        None,
    );
    let classes = vec![class_plan(PointClass::Query, &t, names("debug"))];
    let plans = classes.clone();
    let setup = Setup {
        other_in_scope: true,
        alice: Some(alice),
        ..Setup::default()
    };
    let ran = run_with(32, CEILING, setup, move |cx, ctl| async move {
        discover_as(&cx, &ctl, &t, &classes, 32, as_alice()).await
    });
    assert_found(&ran.out, &plans, "debug");
    contained(&ran, ran.out.run.sent);
}

/// One `GET /app/login` step: the login a logged-out answer would start.
fn lab_login() -> Macro {
    let text = format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{APP}/app/login"
"#
    );
    teapot_store::macros::parse(
        "login-lab",
        Path::new("lab.toml"),
        &text,
        &Redactor::standard(),
    )
    .expect("macro")
    .mac
}

/// alice's logged-out rule calls every answer logged out and names a
/// login: a run never logs her in or sends anything again. Its answers are
/// judged as they came.
#[test]
fn a_logged_out_answer_starts_no_login_and_no_retry() {
    let _turn = crate::testbed_spa::turn();
    let mut alice = alice_on(&[APP]);
    alice.logged_out = Some(LoggedOutRule::new("status:200").expect("rule"));
    alice.login = Some(MacroName::new("login-lab").expect("macro name"));
    let t = target("GET", "/app/hidden/report?period=weekly", &[], None);
    let classes = vec![class_plan(PointClass::Query, &t, names("debug"))];
    let plans = classes.clone();
    let setup = Setup {
        alice: Some(alice),
        login: Some(lab_login()),
        ..Setup::default()
    };
    let ran = run_with(33, CEILING, setup, move |cx, ctl| async move {
        discover_as(&cx, &ctl, &t, &classes, 33, as_alice()).await
    });
    assert_found(&ran.out, &plans, "debug");
    contained(&ran, ran.out.run.sent);
    assert!(
        ran.flows.iter().all(|f| {
            let line = f.request.line.as_ref().expect("line");
            !line.target.as_bytes().starts_with(b"/app/login")
        }),
        "no login step was sent"
    );
}

/// The inconclusive names, each `challenged`, and how many.
fn challenged(d: &Discovered) -> usize {
    d.run
        .outcomes
        .iter()
        .map(|o| match o {
            Outcome::Inconclusive {
                reason: Reason::Challenged,
                len,
                ..
            } => *len,
            other => panic!("not challenged: {other:?}"),
        })
        .sum()
}

/// A challenged control ends the run on its answer: nothing found, every
/// name `challenged`, nothing sent after it.
#[test]
fn a_challenged_control_ends_the_run_on_its_answer() {
    let _turn = crate::testbed_spa::turn();
    let t = target("GET", "/app/hidden/guarded?debug=1", &[], None);
    let (ran, classes) = one_class(PointClass::Query, t, "zq_planted", 34);
    let d = &ran.out;
    assert!(
        matches!(d.run.stop, Some(Stop::Blocked { flow: Some(_) })),
        "{:?}",
        d.run.stop
    );
    assert_eq!(d.run.sent, 1, "the first control only");
    assert_eq!(d.run.found, []);
    assert_eq!(challenged(d), classes[0].names.len());
    assert_eq!(state::counter("hidden_guarded_challenged"), 1);
    contained(&ran, 1);
}

/// A challenged probe ends the run on its answer: the batches before it
/// were judged, it and every name after it are `challenged`, nothing is
/// found.
#[test]
fn a_challenged_probe_ends_the_run_on_its_answer() {
    let _turn = crate::testbed_spa::turn();
    let t = target("GET", "/app/hidden/guarded", &[], None);
    let (ran, classes) = one_class(PointClass::Query, t, "debug", 35);
    let d = &ran.out;
    assert!(
        matches!(d.run.stop, Some(Stop::Blocked { flow: Some(_) })),
        "{:?}",
        d.run.stop
    );
    // The controls, the two batches before the planted name's, then it.
    let at = PLANTED_AT / BATCH;
    assert_eq!(d.run.sent, plan::CONTROLS + at as u64 + 1);
    assert_eq!(d.run.found, []);
    assert_eq!(challenged(d), classes[0].names.len() - at * BATCH);
    assert_eq!(state::counter("hidden_guarded_challenged"), 1);
    assert_eq!(
        d.run.trace.last().map(|s| s.verdict),
        Some("blocked"),
        "{:?}",
        d.run.trace
    );
    contained(&ran, d.run.sent);
}

/// Reproducer th-pz8yeu: a captured flow of clearance provenance, its
/// record gone (no clearance manager holds one), run with no session.
/// Neither a control nor a probe carries its captured cookie or browser
/// identity: the reference is `Target::of`, the request a replay starts
/// from.
#[test]
fn a_clearance_flows_captured_identity_is_never_sent_again() {
    const OLD_COOKIE: &str = "cf_clearance=lab-old-clearance-7c1";
    const OLD_AGENT: &str = "Lab-Old-Agent/7";
    const OLD_HINT: &str = "\"Lab-Old\";v=\"7\"";
    let _turn = crate::testbed_spa::turn();
    // The capture: one send of the reference, as recorded.
    let captured = run(36, CEILING, |cx, ctl| async move {
        let request = target(
            "GET",
            "/app/hidden/report?period=weekly",
            &[
                ("Cookie", OLD_COOKIE),
                ("User-Agent", OLD_AGENT),
                ("Sec-CH-UA", OLD_HINT),
                ("Sec-CH-UA-Platform", "\"Lab\""),
            ],
            None,
        )
        .request;
        let send = Replay::replay(
            Message::Request {
                request: Box::new(request),
                body: None,
            },
            Destination {
                scheme: Scheme::Http,
                host: APP.to_owned(),
                port: 80,
            },
            None,
        );
        ctl.sender
            .send(&cx, SessionRequest::new(send, None))
            .await
            .expect("captured");
    });
    let mut flow = captured.flows.into_iter().next().expect("the capture");
    assert!(
        wire_text(&flow).contains("lab-old-clearance"),
        "the fixture"
    );
    flow.provenance = Provenance::Clearance;
    let t = Target::of(
        &flow,
        None,
        flow.destination.clone().expect("destination"),
        "GET /app/hidden/report".to_owned(),
    )
    .expect("a whole request");
    let classes = vec![class_plan(PointClass::Query, &t, names("debug"))];
    let plans = classes.clone();
    let ran = run(37, CEILING, move |cx, ctl| async move {
        discover_in_job(&cx, &ctl, &t, &classes, 37).await
    });
    assert_found(&ran.out, &plans, "debug");
    contained(&ran, ran.out.run.sent);
    for f in &ran.flows {
        let text = wire_text(f).to_ascii_lowercase();
        for old in ["lab-old-clearance", "lab-old"] {
            assert!(!text.contains(old), "flow {:?} sent {old}: {text}", f.id);
        }
        for sent in std::iter::once(&f.request).chain(f.request_sent.as_ref()) {
            for name in [
                &b"cookie"[..],
                b"user-agent",
                b"sec-ch-ua",
                b"sec-ch-ua-platform",
            ] {
                assert!(!sent.headers.contains(name), "flow {:?}: {name:?}", f.id);
            }
        }
    }
}
