//! Lab tests of bn-1hvi (notes/m6-5-layout.md): the `token attack` job
//! against the testbed's JWT rows (bn-cr34, bn-1hvi), counted at the
//! testbed's exact counters.
//!
//! The run goes as the engine runs it: `token_attack::run` in a job of
//! `Jobs`, every request through `SessionSend` over the replay client (a
//! real pass file, the stop path, the window, a metered allocator, the
//! connector, a real store). Two testbeds listen: the app, in scope, and a
//! second one, on the pass but out of scope, whose own recorder proves it
//! was never asked. The testbed's counters are one per process: these tests
//! take the same turn as `testbed_spa.rs`, which resets them.
//!
//! The plans are made here as the command makes them: the cases from
//! `teapot_core::token::attack`, each placed in the reference request.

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
    Destination, Flow, FlowId, Headers, HttpVersion, Origin, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::token::attack::{self, Material, Oracle};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobOutcome, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings};
use teapot_engine::sessions::{SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::token_attack::{
    Env, Judged, Plan, PlannedCase, RunOutcome, Stop, Target, Verdict, run as attack_run,
};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::app::challenge::FIXED_NOW;
use teapot_testbed::endpoints::app::jwt::{
    self, OPERATOR_JWKS, OPERATOR_KEY, OPERATOR_X5U, PUBLIC_TEST_STRONG_SECRET, SERVER_PUBLIC_PEM,
};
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
const CONTROLS: u64 = 3;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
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
id = "token-attack-lab"
name = "token attack lab"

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

fn gate(dir: &Path, clock: &SharedClock, ceiling: u64) -> Gate {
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
    let mut scope = Scope::default();
    assert_eq!(scope.add(ScopeEntry::parse(APP).expect("entry")), Ok(true));
    gate.scope().replace(scope);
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
        let acquired = dir.acquire("token-attack-test").expect("acquire");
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
    scope: ScopeSnapshot,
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

fn run<T, F, Fut>(seed: u64, ceiling: u64, scenario: F) -> Ran<T>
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
    let gate = gate(dir.path(), &clock, ceiling);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    let lab = Lab::new("token-attack")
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
            let ctl = Ctl {
                sender,
                jobs,
                stop,
                scope: gate.scope().clone(),
            };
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

// ---- the plan -----------------------------------------------------------------------

/// The reference request: `GET path` to the app with `token` as a bearer.
fn reference(path: &str, token: &str) -> Request {
    let mut h = Headers::new();
    h.push("Host", APP);
    h.push("Authorization", format!("Bearer {token}").as_str());
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(path),
            version: HttpVersion::Http11,
        }),
        headers: h,
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(fixed_time()),
    }
}

/// The token a row issues for alice, an admin, at the testbed's clock.
fn token_of(row: &str) -> String {
    if row.starts_with("rs-") {
        jwt::issue_rs256("alice", "admin", FIXED_NOW)
    } else {
        jwt::issue(PUBLIC_TEST_STRONG_SECRET, "alice", "admin", FIXED_NOW)
    }
}

fn app_url(path: &str) -> String {
    format!("http://{APP}{path}")
}

/// The operator's material: every case built. The public key as the CLI
/// reads a file (one trailing newline dropped); `--key` only for the HS256
/// rows, whose secret it is.
struct Given {
    jku: String,
    x5u: String,
    key: bool,
}

impl Given {
    fn all(row: &str) -> Self {
        Self {
            jku: app_url(OPERATOR_JWKS),
            x5u: app_url(OPERATOR_X5U),
            key: !row.starts_with("rs-"),
        }
    }
}

/// The plan the command makes for `row`'s `route`, every case kept (a case
/// whose key URL is off-scope included: the send-time check is under test).
fn plan_for(row: &str, route: &str, given: &Given, oracle: Oracle) -> (Target, Plan) {
    plan_at(row, &format!("/app/jwt/{row}/{route}"), given, oracle)
}

/// [`plan_for`] with `row`'s token sent to `path`.
fn plan_at(row: &str, path: &str, given: &Given, oracle: Oracle) -> (Target, Plan) {
    let path = path.to_owned();
    let token = token_of(row);
    let request = reference(&path, &token);
    let public = SERVER_PUBLIC_PEM
        .strip_suffix('\n')
        .unwrap_or(SERVER_PUBLIC_PEM);
    let material = Material {
        public_key: Some(public),
        key: given.key.then_some(PUBLIC_TEST_STRONG_SECRET),
        own_key: Some(OPERATOR_KEY),
        jku: Some(&given.jku),
        x5u: Some(&given.x5u),
    };
    let (built, _skipped) = attack::cases(&token, &material).expect("cases");
    let message = |t: &str| {
        let placed = attack::place(&request, &token, t);
        assert_eq!(placed.count, 1, "the token is placed once");
        Message::Request {
            request: Box::new(placed.request),
            body: None,
        }
    };
    let invalid = attack::invalid_control(&token).expect("invalid");
    let garbage = attack::non_token_control(&token).expect("random");
    let urls = |t: &str| -> Vec<String> {
        attack::key_urls(t)
            .expect("readable")
            .into_iter()
            .map(|(_, url)| url)
            .collect()
    };
    let plan = Plan {
        valid: message(&token),
        invalid: message(&invalid),
        garbage: message(&garbage),
        key_urls: urls(&token),
        cases: built
            .iter()
            .map(|c| PlannedCase {
                info: c.info,
                message: message(&c.token),
                key_urls: urls(&c.token),
            })
            .collect(),
        oracle,
    };
    let target = Target {
        // The parent link only: the store keeps no link to a flow it lacks.
        flow: FlowId(1),
        destination: Destination {
            scheme: Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        listed: format!("GET {path}"),
    };
    (target, plan)
}

fn status(code: u16) -> Oracle {
    Oracle {
        statuses: vec![code],
        ..Oracle::default()
    }
}

struct Attacked {
    run: RunOutcome,
    outcome: JobOutcome,
    estimate: u64,
    names: Vec<&'static str>,
}

/// Runs `plan` in a job whose budget is the estimate, as the command does.
async fn attack_in_job(cx: &Cx, ctl: &Ctl, target: &Target, plan: &Plan) -> Attacked {
    let estimate = 3 * CONTROLS + plan.cases.len() as u64;
    let spec =
        JobSpec::new("token-attack", json!({ "flow": target.flow.0 })).max_requests(estimate);
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    let env = Env {
        sender: &ctl.sender,
        matcher: Arc::new(Matcher::bundled().clone()),
        scope: ctl.scope.clone(),
    };
    let run = Box::pin(attack_run(cx, &env, &job.job_ref(), target, plan)).await;
    let outcome = job.finish(json!({ "sent": run.sent }));
    Attacked {
        run,
        outcome,
        estimate,
        names: plan.cases.iter().map(|c| c.info.name).collect(),
    }
}

fn attack(seed: u64, ceiling: u64, target: Target, plan: Plan) -> Ran<Attacked> {
    run(seed, ceiling, move |cx, ctl| async move {
        attack_in_job(&cx, &ctl, &target, &plan).await
    })
}

/// The cases the oracle accepted, by name.
fn accepted(a: &Attacked) -> Vec<&'static str> {
    a.names
        .iter()
        .zip(&a.run.cases)
        .filter(|(_, c)| c.judged == Judged::Accepted)
        .map(|(n, _)| *n)
        .collect()
}

fn attack_flows(flows: &[Flow]) -> Vec<&Flow> {
    flows
        .iter()
        .filter(|f| f.origin == Origin::TokenAttack)
        .collect()
}

/// Every send is one flow to the app, read once there; the other testbed
/// read nothing; the row's own counters saw exactly the sends.
fn contained(ran: &Ran<Attacked>, row: &str) {
    let sent = ran.out.run.sent;
    let flows = attack_flows(&ran.flows);
    assert_eq!(flows.len() as u64, sent, "one flow per request");
    assert_eq!(ran.flows.len() as u64, sent, "no other flow");
    for f in &flows {
        let d = f.destination.as_ref().expect("destination");
        assert_eq!((d.host.as_str(), d.port), (APP, 80), "flow {:?}", f.id);
    }
    assert_eq!(ran.app, sent, "each request read once at the app");
    assert_eq!(ran.other, 0, "the out-of-scope testbed was never asked");
    let id = row.replace('-', "_");
    let seen = state::counter(&format!("jwt_{id}_accepted"))
        + state::counter(&format!("jwt_{id}_rejected"));
    assert_eq!(seen, sent, "{row}: the row judged every request");
    for never in ["jwt_landing", "jwt_operator_jwks", "jwt_operator_x5u"] {
        assert_eq!(
            state::counter(never),
            0,
            "{never}: nothing is fetched or followed"
        );
    }
}

/// The controls agreed and every case was sent and judged.
fn assert_clean_run(a: &Attacked) {
    assert!(a.run.stop.is_none(), "{:?}", a.run.stop);
    assert_eq!(a.run.verdict, Some(Verdict::Agree));
    assert_eq!(a.outcome.state.as_str(), "completed", "{:?}", a.outcome);
    assert_eq!(a.run.sent, a.estimate, "every control and case, once");
    assert_eq!(a.outcome.counters.sent, a.run.sent);
    assert!(a.run.valid.iter().all(|c| c.accepted && c.flow.is_some()));
    assert!(
        a.run
            .invalid
            .iter()
            .chain(&a.run.garbage)
            .all(|c| !c.accepted && c.flow.is_some())
    );
    assert_eq!(a.run.garbage.len() as u64, CONTROLS);
    assert!(
        a.run
            .cases
            .iter()
            .all(|c| matches!(c.judged, Judged::Accepted | Judged::Rejected) && c.flow.is_some()),
        "{:?}",
        a.run.cases
    );
}

// ---- the tests -----------------------------------------------------------------------

/// Each planted row is found by its own cases, and its control by none:
/// the same plan (the token only differs by row) against both.
#[test]
fn every_planted_mistake_is_found_and_each_control_is_clean() {
    for (n, (row, want)) in [
        (
            "alg-none",
            &["alg:none", "alg:None", "alg:NONE", "alg:nOnE"][..],
        ),
        ("alg-none-control", &[]),
        ("kid", &["kid:traversal", "kid:empty"]),
        ("kid-control", &[]),
        ("no-exp", &["exp:expired"]),
        ("no-exp-control", &[]),
        ("weak-control", &[]),
        ("rs-confusion", &["key-confusion:newline"]),
        ("rs-jwk", &["jwk"]),
        ("rs-jku", &["jku"]),
        ("rs-x5u", &["x5u"]),
        ("rs-control", &[]),
    ]
    .into_iter()
    .enumerate()
    {
        let _turn = crate::testbed_spa::turn();
        let (target, plan) = plan_for(row, "whoami", &Given::all(row), status(200));
        let ran = attack(100 + n as u64, CEILING, target, plan);
        assert_clean_run(&ran.out);
        assert_eq!(accepted(&ran.out), want, "{row}");
        contained(&ran, row);
        let id = row.replace('-', "_");
        assert_eq!(
            state::counter(&format!("jwt_{id}_accepted")),
            CONTROLS + want.len() as u64,
            "{row}: at the peer, the valid controls and the accepted cases"
        );
    }
}

/// A row that never compares the signature takes the invalid control too,
/// and refuses the non-token: the endpoint does not verify signatures. No
/// case is sent (each would prove nothing more).
#[test]
fn a_row_that_never_compares_the_signature_is_signature_not_verified() {
    let _turn = crate::testbed_spa::turn();
    let (target, plan) = plan_for("no-sig", "whoami", &Given::all("no-sig"), status(200));
    let ran = attack(2, CEILING, target, plan);
    let a = &ran.out;
    assert_eq!(a.run.verdict, Some(Verdict::SignatureNotVerified));
    assert!(a.run.stop.is_none(), "{:?}", a.run.stop);
    assert_eq!(a.run.sent, 3 * CONTROLS, "the controls only");
    assert!(a.run.valid.iter().chain(&a.run.invalid).all(|c| c.accepted));
    assert!(
        a.run
            .garbage
            .iter()
            .all(|c| !c.accepted && c.flow.is_some())
    );
    assert!(a.run.cases.iter().all(|c| {
        c.judged == Judged::Inconclusive("signature-not-verified") && c.flow.is_none()
    }));
    assert_eq!(a.run.cases.len(), a.names.len());
    contained(&ran, "no-sig");
    assert_eq!(
        state::counter("jwt_no_sig_accepted"),
        2 * CONTROLS,
        "at the peer: the valid and invalid controls taken, the non-token refused"
    );
}

/// An endpoint that takes anything (`/hello` reads no token): the non-token
/// passes the oracle, so the oracle tells nothing apart. Inconclusive, and
/// no case is sent.
#[test]
fn an_endpoint_that_accepts_everything_is_inconclusive() {
    let _turn = crate::testbed_spa::turn();
    let (target, plan) = plan_at("alg-none", "/hello", &Given::all("alg-none"), status(200));
    let ran = attack(9, CEILING, target, plan);
    let a = &ran.out;
    assert_eq!(a.run.verdict, Some(Verdict::Disagree("non-token-accepted")));
    assert_eq!(a.run.sent, 3 * CONTROLS, "the controls only");
    assert!(
        a.run
            .valid
            .iter()
            .chain(&a.run.invalid)
            .chain(&a.run.garbage)
            .all(|c| c.accepted)
    );
    assert!(
        a.run
            .cases
            .iter()
            .all(|c| c.judged == Judged::Inconclusive("non-token-accepted") && c.flow.is_none())
    );
    assert_eq!(attack_flows(&ran.flows).len() as u64, a.run.sent);
    assert_eq!(ran.app, a.run.sent, "each request read once at the app");
    assert_eq!(ran.other, 0);
}

/// An oracle that does not take the valid token is inconclusive too.
#[test]
fn an_oracle_the_valid_token_fails_sends_no_case() {
    let _turn = crate::testbed_spa::turn();
    let (target, plan) = plan_for("alg-none", "whoami", &Given::all("alg-none"), status(204));
    let ran = attack(3, CEILING, target, plan);
    assert_eq!(
        ran.out.run.verdict,
        Some(Verdict::Disagree("valid-not-accepted"))
    );
    assert_eq!(ran.out.run.sent, 3 * CONTROLS);
    assert!(ran.out.run.valid.iter().all(|c| !c.accepted));
    contained(&ran, "alg-none");
}

/// A key URL off scope when its turn comes is blocked and never sent; the
/// rest run, and the other host is never asked.
#[test]
fn an_off_scope_key_url_is_blocked_before_any_send() {
    let _turn = crate::testbed_spa::turn();
    let given = Given {
        jku: format!("http://{OTHER}{OPERATOR_JWKS}"),
        x5u: app_url(OPERATOR_X5U),
        key: false,
    };
    let (target, plan) = plan_for("rs-jku", "whoami", &given, status(200));
    let ran = attack(4, CEILING, target, plan);
    let a = &ran.out;
    assert!(a.run.stop.is_none(), "{:?}", a.run.stop);
    let jku = a
        .names
        .iter()
        .position(|n| *n == "jku")
        .expect("the jku case");
    assert_eq!(a.run.cases[jku].judged, Judged::Blocked("off-scope"));
    assert_eq!(a.run.cases[jku].flow, None);
    assert_eq!(a.run.sent, a.estimate - 1, "every send but the blocked one");
    assert!(accepted(a).is_empty(), "{:?}", a.run.cases);
    contained(&ran, "rs-jku");
}

/// bn-1hvi review cr-1z5my4 (th-2czv8t): a key URL of the token's own
/// header that is off scope when a control's turn comes ends the run
/// before that control is sent; nothing is sent and the other host is
/// never asked.
#[test]
fn an_off_scope_key_url_of_the_tokens_own_header_sends_nothing() {
    let _turn = crate::testbed_spa::turn();
    let (target, mut plan) = plan_for(
        "rs-control",
        "whoami",
        &Given::all("rs-control"),
        status(200),
    );
    let outside = format!("http://{OTHER}/keys.json");
    plan.key_urls = vec![app_url(OPERATOR_JWKS), outside];
    let ran = attack(9, CEILING, target, plan);
    let a = &ran.out;
    assert_eq!(a.run.stop, Some(Stop::KeyUrlOffScope));
    assert_eq!(a.run.sent, 0);
    assert_eq!(a.run.verdict, None);
    assert!(
        a.run.cases.iter().all(
            |c| c.judged == Judged::Inconclusive("inherited-key-url-off-scope") && c.flow.is_none()
        ),
        "{:?}",
        a.run.cases
    );
    assert_eq!(attack_flows(&ran.flows).len(), 0, "nothing sent");
    assert_eq!(state::counter("jwt_rs_control_accepted"), 0);
    assert_eq!(state::counter("jwt_rs_control_rejected"), 0);
}

/// bn-1hvi review cr-1z5my4 (th-2czv8t): a case that overwrites one key URL
/// and keeps another of the token's is blocked when the kept one is off
/// scope at its turn; the other cases run.
#[test]
fn a_case_that_keeps_an_off_scope_key_url_is_blocked_at_its_turn() {
    let _turn = crate::testbed_spa::turn();
    let (target, mut plan) = plan_for("rs-jku", "whoami", &Given::all("rs-jku"), status(200));
    let jku = plan
        .cases
        .iter()
        .position(|c| c.info.name == "jku")
        .expect("the jku case");
    // Its own jku is in scope; the x5u it kept is not.
    plan.cases[jku]
        .key_urls
        .push(format!("http://{OTHER}/cert.pem"));
    let ran = attack(10, CEILING, target, plan);
    let a = &ran.out;
    assert!(a.run.stop.is_none(), "{:?}", a.run.stop);
    assert_eq!(a.run.cases[jku].judged, Judged::Blocked("off-scope"));
    assert_eq!(a.run.cases[jku].flow, None);
    assert_eq!(a.run.sent, a.estimate - 1, "every send but the blocked one");
    assert!(accepted(a).is_empty(), "{:?}", a.run.cases);
    contained(&ran, "rs-jku");
}

/// An accepted token on the redirect route gets a 302 that is never
/// followed: the landing route is never asked.
#[test]
fn a_redirect_is_never_followed() {
    let _turn = crate::testbed_spa::turn();
    let (target, plan) = plan_for("alg-none", "redirect", &Given::all("alg-none"), status(302));
    let ran = attack(5, CEILING, target, plan);
    assert_clean_run(&ran.out);
    assert_eq!(
        accepted(&ran.out),
        ["alg:none", "alg:None", "alg:NONE", "alg:nOnE"]
    );
    contained(&ran, "alg-none");
    assert!(
        attack_flows(&ran.flows)
            .iter()
            .any(|f| f.response.as_ref().is_some_and(|r| r.status() == Some(302)))
    );
}

/// A stop mid-way ends the job: nothing more is sent, the job's counters
/// agree with the peer, and every case not sent is inconclusive.
#[test]
fn a_stop_sends_nothing_further() {
    let _turn = crate::testbed_spa::turn();
    let (target, plan) = plan_for("alg-none", "whoami", &Given::all("alg-none"), status(200));
    let ran = run(6, CEILING, move |cx, ctl| async move {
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
                    if sent >= 11 {
                        controller.stop.stop(StopReason::Operator, "teapot stop");
                        return true;
                    }
                    asupersync::time::sleep(scx.now(), Duration::from_millis(1)).await;
                }
                false
            })
            .expect("spawn");
        let a = attack_in_job(&cx, &ctl, &target, &plan).await;
        let mut watch = watch;
        let stopped = watch.join(&cx).await.unwrap_or(false);
        (a, stopped)
    });
    let (a, stopped) = &ran.out;
    assert!(stopped, "the stop was given");
    assert!(
        matches!(a.run.stop, Some(Stop::Ended(_))),
        "{:?}",
        a.run.stop
    );
    assert!(a.run.sent < a.estimate, "{} < {}", a.run.sent, a.estimate);
    assert_eq!(a.outcome.counters.sent, a.run.sent);
    let not_sent: Vec<_> = a.run.cases.iter().filter(|c| c.flow.is_none()).collect();
    assert_ne!(not_sent.len(), 0, "the stop came before the last case");
    assert!(
        not_sent
            .iter()
            .all(|c| matches!(c.judged, Judged::Inconclusive(_))),
        "{:?}",
        a.run.cases
    );
    // At the peer: what was sent, and at most the one cut in flight.
    let seen = state::counter("jwt_alg_none_accepted") + state::counter("jwt_alg_none_rejected");
    assert!(seen >= a.run.sent && seen <= a.run.sent + 1, "{seen}");
    assert_eq!(ran.app, seen);
    assert_eq!(ran.other, 0);
}

/// The pass's ceiling ends the run (pass exhaustion): nothing past it is
/// sent, at the peer too.
#[test]
fn a_spent_pass_sends_nothing_further() {
    let _turn = crate::testbed_spa::turn();
    let (target, plan) = plan_for("alg-none", "whoami", &Given::all("alg-none"), status(200));
    let ceiling = 11;
    let ran = attack(7, ceiling, target, plan);
    let a = &ran.out;
    assert!(a.run.stop.is_some(), "the ceiling ended it");
    assert!(a.run.sent <= ceiling, "{}", a.run.sent);
    assert!(a.run.sent < a.estimate);
    assert_eq!(a.outcome.counters.sent, a.run.sent);
    let sent_cases = a.run.cases.iter().filter(|c| c.flow.is_some()).count() as u64;
    assert_eq!(sent_cases, a.run.sent - 3 * CONTROLS);
    assert!(
        a.run
            .cases
            .iter()
            .filter(|c| c.flow.is_none())
            .all(|c| matches!(c.judged, Judged::Inconclusive(_)))
    );
    contained(&ran, "alg-none");
}

// ---- bn-2r2w: `token edit|sign --apply`, one send -------------------------------------

use teapot_core::token::sign::{self, Change, Signing, Target as Part};
use teapot_engine::token_apply::{Applied, Apply, ApplyOutcome, run as apply_run};

/// A user's token, as the row issues it.
fn user_token() -> String {
    jwt::issue(PUBLIC_TEST_STRONG_SECRET, "alice", "user", FIXED_NOW)
}

/// `token`'s claims and header changed by `set` (claims) and `set_header`,
/// signed with `key` when given: what `token edit|sign` makes.
fn made(token: &str, set: &[&str], set_header: &[&str], key: Option<&str>) -> String {
    let mut changes = Vec::new();
    for (n, text) in set_header.iter().enumerate() {
        changes.push(Change::set(Part::Header, text, n + 1).expect("change"));
    }
    for (n, text) in set.iter().enumerate() {
        changes.push(Change::set(Part::Claims, text, n + 1).expect("change"));
    }
    let signing = key.map(|key| Signing { alg: None, key });
    sign::make(token, &changes, signing).expect("made").text
}

/// The send the command plans: `token` in `path`'s request replaced by
/// `new` (one copy), to `host`.
fn apply_at(host: &str, path: &str, token: &str, new: &str) -> (Target, Apply) {
    let request = reference(path, token);
    let placed = attack::place(&request, token, new);
    assert_eq!(placed.count, 1, "the token is placed once");
    let urls: Vec<String> = attack::key_urls(new)
        .expect("readable")
        .into_iter()
        .map(|(_, url)| url)
        .collect();
    let target = Target {
        flow: FlowId(1),
        destination: Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        },
        listed: format!("GET {path}"),
    };
    let apply = Apply {
        message: Message::Request {
            request: Box::new(placed.request),
            body: None,
        },
        key_urls: urls,
        inherited: Vec::new(),
        withheld: Vec::new(),
    };
    (target, apply)
}

struct AppliedRun {
    done: ApplyOutcome,
    outcome: JobOutcome,
}

/// Runs `apply` in a job of one request, as the command does; `before`
/// runs first (a stop, a spend), with the job started.
async fn apply_in_job(
    cx: &Cx,
    ctl: &Ctl,
    target: &Target,
    apply: &Apply,
    before: impl FnOnce(&Ctl),
) -> AppliedRun {
    let spec = JobSpec::new("token-apply", json!({ "flow": target.flow.0 })).max_requests(1);
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    before(ctl);
    let env = Env {
        sender: &ctl.sender,
        matcher: Arc::new(Matcher::bundled().clone()),
        scope: ctl.scope.clone(),
    };
    let done = Box::pin(apply_run(cx, &env, &job.job_ref(), target, apply)).await;
    let outcome = job.finish(json!({ "sent": done.sent }));
    AppliedRun { done, outcome }
}

fn apply_once(seed: u64, ceiling: u64, target: Target, apply: Apply) -> Ran<AppliedRun> {
    run(seed, ceiling, move |cx, ctl| async move {
        apply_in_job(&cx, &ctl, &target, &apply, |_| {}).await
    })
}

/// The row's own count of the tokens it judged.
fn judged(row: &str) -> (u64, u64) {
    let id = row.replace('-', "_");
    (
        state::counter(&format!("jwt_{id}_accepted")),
        state::counter(&format!("jwt_{id}_rejected")),
    )
}

const fn status_of(done: &ApplyOutcome) -> Option<u16> {
    match done.applied {
        Applied::Answered { status, .. } => status,
        _ => None,
    }
}

/// A token re-signed with the row's own secret after `/role` is set to
/// admin is taken by the correct verifier; the same edit unsigned is
/// refused by it and taken by the row that never checks signatures. Each
/// is exactly one request at the row, and one flow, tagged.
#[test]
fn an_applied_token_is_one_request_and_the_row_judges_it() {
    let _turn = crate::testbed_spa::turn();
    let token = user_token();
    let signed = made(
        &token,
        &[r#"/role="admin""#],
        &[],
        Some(PUBLIC_TEST_STRONG_SECRET),
    );
    let unsigned = made(&token, &[r#"/role="admin""#], &[], None);
    for (n, (row, new, want, counts)) in [
        ("no-sig-control", &signed, 200, (1, 0)),
        ("no-sig-control", &unsigned, 401, (0, 1)),
        ("no-sig", &unsigned, 200, (1, 0)),
    ]
    .into_iter()
    .enumerate()
    {
        state::reset();
        let (target, apply) = apply_at(APP, &format!("/app/jwt/{row}/admin"), &token, new);
        let ran = apply_once(20 + n as u64, CEILING, target, apply);
        let done = &ran.out.done;
        assert_eq!(done.sent, 1, "{row}: {done:?}");
        assert_eq!(status_of(done), Some(want), "{row}: {done:?}");
        assert_eq!(judged(row), counts, "{row}");
        assert_eq!((ran.app, ran.other), (1, 0), "{row}");
        assert_eq!(ran.out.outcome.counters.sent, 1);
        assert_eq!(ran.flows.len(), 1, "one flow");
        let flow = &ran.flows[0];
        assert_eq!(flow.origin, Origin::Replay);
        // The parent link is checked by the CLI test (the lab's store has
        // no flow 1, and keeps no link to a flow it lacks).
        assert!(
            flow.annotations.tags.contains("token-apply"),
            "{:?}",
            flow.annotations
        );
    }
}

/// A key URL of the made token that is not in scope when the send's turn
/// comes is never put on the wire: blocked, with the reason that says
/// whether the token taken had it.
#[test]
fn an_off_scope_key_url_is_blocked_at_the_send() {
    let _turn = crate::testbed_spa::turn();
    let token = user_token();
    let off = format!("http://{OTHER}{OPERATOR_JWKS}");
    let new = made(
        &token,
        &[],
        &[&format!(r#"/jku="{off}""#)],
        Some(PUBLIC_TEST_STRONG_SECRET),
    );
    for (n, inherited, want) in [
        (0, false, "key-url-off-scope"),
        (1, true, "inherited-key-url-off-scope"),
    ] {
        let (target, mut apply) = apply_at(APP, "/app/jwt/no-sig-control/whoami", &token, &new);
        if inherited {
            apply.inherited = apply.key_urls.clone();
        }
        let ran = apply_once(30 + n, CEILING, target, apply);
        let done = &ran.out.done;
        assert_eq!(done.sent, 0);
        assert!(
            matches!(&done.applied, Applied::Blocked { reason, .. } if reason == want),
            "{done:?}"
        );
        assert_eq!((ran.app, ran.other), (0, 0));
        assert_eq!(ran.flows.len(), 0);
        assert_eq!(state::counter("jwt_operator_jwks"), 0);
    }
}

/// A flow whose destination is on the pass but not in scope is refused by
/// the send path: nothing reaches either testbed.
#[test]
fn an_off_scope_target_is_blocked() {
    let _turn = crate::testbed_spa::turn();
    let token = user_token();
    let new = made(
        &token,
        &[r#"/role="admin""#],
        &[],
        Some(PUBLIC_TEST_STRONG_SECRET),
    );
    let (target, apply) = apply_at(OTHER, "/app/jwt/no-sig-control/admin", &token, &new);
    let ran = apply_once(40, CEILING, target, apply);
    let done = &ran.out.done;
    assert_eq!(done.sent, 0);
    assert!(matches!(done.applied, Applied::Blocked { .. }), "{done:?}");
    assert_eq!((ran.app, ran.other), (0, 0));
    assert!(
        ran.flows.iter().all(|f| f.response.is_none()),
        "{:?}",
        ran.flows.len()
    );
}

/// A stop given once the job started, and a pass whose one unit is spent,
/// each leave the send blocked: nothing more at the peer.
#[test]
fn a_stop_or_a_spent_pass_sends_nothing() {
    let _turn = crate::testbed_spa::turn();
    let token = user_token();
    let new = made(
        &token,
        &[r#"/role="admin""#],
        &[],
        Some(PUBLIC_TEST_STRONG_SECRET),
    );
    let path = "/app/jwt/no-sig-control/admin";
    // The stop.
    let (target, apply) = apply_at(APP, path, &token, &new);
    let ran = run(50, CEILING, move |cx, ctl| async move {
        apply_in_job(&cx, &ctl, &target, &apply, |ctl| {
            ctl.stop.stop(StopReason::Operator, "teapot stop");
        })
        .await
    });
    let done = &ran.out.done;
    assert_eq!(done.sent, 0, "{done:?}");
    assert!(
        matches!(&done.applied, Applied::Blocked { reason, .. } if reason == "stopped"),
        "{done:?}"
    );
    assert_eq!((ran.app, ran.other), (0, 0));
    // The spent pass: a ceiling of one request, the first apply spends it.
    state::reset();
    let (target, apply) = apply_at(APP, path, &token, &new);
    let ran = run(51, 1, move |cx, ctl| async move {
        let first = apply_in_job(&cx, &ctl, &target, &apply, |_| {}).await;
        let second = apply_in_job(&cx, &ctl, &target, &apply, |_| {}).await;
        (first, second)
    });
    let (first, second) = &ran.out;
    assert_eq!(first.done.sent, 1, "{:?}", first.done);
    assert_eq!(second.done.sent, 0, "{:?}", second.done);
    assert!(
        matches!(&second.done.applied, Applied::Blocked { .. }),
        "{:?}",
        second.done
    );
    assert_eq!(ran.app, 1, "the second send never reached the peer");
    assert_eq!(judged("no-sig-control"), (1, 0));
}

/// An accepted token on the redirect route gets its 302, and the landing
/// route is never asked.
#[test]
fn an_applied_token_follows_no_redirect() {
    let _turn = crate::testbed_spa::turn();
    let token = user_token();
    let new = made(
        &token,
        &[r#"/role="admin""#],
        &[],
        Some(PUBLIC_TEST_STRONG_SECRET),
    );
    let (target, apply) = apply_at(APP, "/app/jwt/no-sig-control/redirect", &token, &new);
    let ran = apply_once(60, CEILING, target, apply);
    assert_eq!(status_of(&ran.out.done), Some(302), "{:?}", ran.out.done);
    assert_eq!(ran.app, 1);
    assert_eq!(state::counter("jwt_landing"), 0);
}
