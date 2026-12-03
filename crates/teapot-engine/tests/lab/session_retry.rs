//! Lab tests of bn-k64x (M4, notes/m4-layout.md): one login and one retry on
//! an expired session; a login that does not log in pauses the session;
//! 20 concurrent senders cause one login; act-then-drop through replay is
//! never retried; a job's GET with an unknown outcome is retried once;
//! `teapot stop` during the login.
//!
//! The origin is the testbed's own `/app/` application on the virtual
//! network (`/app/api/me` answers `401` JSON when logged out, so alice's
//! logged-out rule is `status:401`; `POST /app/login` takes the form's
//! single-use token and answers `302` with `sid`, or `401` for wrong
//! credentials). The sends go through `SessionSend` over the replay client
//! as the engine builds it (a real pass file with a ceiling, so units are
//! counted; the stop path; the window; a metered allocator; a real store,
//! from which the flows are read), with jobs over `MemoryRecords` and the
//! login hook `MacroLogin` holding alice's login macro (the macro runner,
//! no Lua). What the testbed did is read from its counters, at the peer.
//!
//! bn-32p3 (the crawl) is not on main: its crawl is a stub, so "a crawl GET
//! with an unknown outcome is retried once" is proven here by a lab job of
//! this file's own that admits and sends one GET the way a crawl does
//! (`JobRef::admit`, then `SendOptions::in_job(..).retry_unknown_once()`).
//!
//! The testbed's state is one per process: these tests take the same turn
//! as `testbed_spa.rs` (which resets it).

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use hallpass::StateDir;
use serde_json::json;
use teapot_api::registry::CommandError;
use teapot_core::flow::{
    Destination, Flow, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::macros::Macro;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    LoggedOutRule, MacroName, OriginPattern, Secret, SecretName, Session, SessionName, SessionRef,
};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::Challenges;
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobRef, JobSpec, Jobs, JobsParts, MemoryRecords, RequestTarget};
use teapot_engine::macros::run::SecretSource;
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{
    Message, ReplayClient, ReplayParts, ReplaySettings, RunAttribution, Send as Replay,
};
use teapot_engine::sessions::login::{self, MacroLogin};
use teapot_engine::sessions::sender::{RELOGIN_RETRY_TAG, RETRY_UNKNOWN_TAG};
use teapot_engine::sessions::{
    SendOptions, SessionRequest, SessionSend, SessionSendError, SessionSent, Sessions,
};
use teapot_engine::stop::{StopController, StopReason, WorkKind};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::export::redact::Redactor;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::app::state;
use time::OffsetDateTime;

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 500;
const MAX_STEPS: u64 = 40_000_000;
/// A fixed time for the session rows (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;
/// The testbed's password for alice.
const PASSWORD: &str = "alice-pass-1";
/// The rule of `/app/api/me` logged out.
const RULE: &str = "status:401";
/// The login macro.
const LOGIN: &str = "login-alice";
/// The login macro whose first step is a slow page (a stop lands in it).
const SLOW_LOGIN: &str = "login-slow";
/// Senders at once.
const CONCURRENT: usize = 20;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(T0).expect("a time")
}

fn alice_name() -> SessionName {
    SessionName::new("alice").expect("name")
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "session-retry-lab"
name = "session retry lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = 80
"#
    );
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = {CEILING}\n");
    text
}

fn gate(dir: &Path, clock: &SharedClock) -> Gate {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, pass_text()).expect("write pass");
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

// ---- the login macros -----------------------------------------------------------------

fn login_steps() -> String {
    format!(
        r#"
[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{APP}/app/login"

[[steps.extract]]
name = "login_csrf"
from = "css_selector"
expr = "input[name=csrf_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://{APP}/app/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = {{ text = "username=alice&password={{{{secret:alice.password}}}}&csrf_token={{{{login_csrf}}}}&next=/app/account" }}
"#
    )
}

fn parse_macro(name: &str, text: &str) -> Macro {
    teapot_store::macros::parse(name, Path::new("lab.toml"), text, &Redactor::standard())
        .expect("macro")
        .mac
}

fn macros() -> Vec<Macro> {
    let login = format!("format = 1\n{}", login_steps());
    // A slow page first: the stop lands while the login runs.
    let slow = format!(
        "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://{APP}/slow?chunk=1&delay_ms=2000\"\n{}",
        login_steps()
    );
    vec![parse_macro(LOGIN, &login), parse_macro(SLOW_LOGIN, &slow)]
}

/// alice's one secret, `password`.
struct Password(&'static str);

impl SecretSource for Password {
    fn secret(&self, session: &SessionName, name: &SecretName) -> Result<Option<Secret>, String> {
        Ok((session.as_str() == "alice" && name.as_str() == "password")
            .then(|| Secret::new(self.0)))
    }
}

// ---- the store ------------------------------------------------------------------------

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

/// A flow and the job it was sent in.
struct Stored {
    flow: Flow,
    job: Option<u64>,
}

impl Stored {
    fn path(&self) -> String {
        self.flow
            .request
            .line
            .as_ref()
            .map_or_default(|l| String::from_utf8_lossy(&l.target.0).into_owned())
    }

    fn tagged(&self, tag: &str) -> bool {
        self.flow.annotations.tags.contains(tag)
    }
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("session-retry-test").expect("acquire");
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

    fn handle(&self) -> teapot_store::budget::CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    fn finish(mut self) -> Vec<Stored> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let rows: Vec<(i64, Option<i64>)> = conn
            .prepare("SELECT id, job FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        rows.into_iter()
            .map(|(id, job)| Stored {
                flow: reader
                    .get(FlowId(u64::try_from(id).expect("id")))
                    .expect("get")
                    .expect("flow"),
                job: job.map(|j| u64::try_from(j).expect("job")),
            })
            .collect()
    }
}

// ---- the world ------------------------------------------------------------------------

type Sender = SessionSend<ScriptedResolver, VirtualNet>;

#[derive(Clone)]
struct Ctl {
    sender: Sender,
    jobs: Jobs,
    stop: StopController,
    records: Arc<MemoryRecords>,
}

struct Ran<T> {
    out: T,
    flows: Vec<Stored>,
    /// Units used (the ceiling less what the allocator can still send).
    units: u64,
}

/// alice: no cookie yet, the app as her origin, the logged-out rule; the
/// login macro `login` (none: no login).
fn alice(login: Option<&str>, rule: &str) -> Session {
    let mut s = Session::new(alice_name(), fixed_time());
    s.set_origins(vec![
        OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
    ])
    .expect("origins");
    s.logged_out = Some(LoggedOutRule::new(rule).expect("rule"));
    s.login = login.map(|m| MacroName::new(m).expect("macro name"));
    s
}

/// Runs `scenario` with alice (`login`, `rule`) whose password is
/// `password`, against the testbed at the app's address.
fn run<T, F, Fut>(
    seed: u64,
    login: Option<&'static str>,
    rule: &'static str,
    password: &'static str,
    scenario: F,
) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let _turn = crate::testbed_spa::turn();
    let net = VirtualNet::new();
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new().script(APP, [Step::answer(ip(APP_IP))]);
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    sessions.load([alice(login, rule)]);
    let lab = Lab::new("session-retry")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(sock(APP_IP, 80));
            let mut testbed = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "testbed");
                    teapot_testbed::server::serve(
                        scx,
                        listener,
                        None,
                        teapot_testbed::server::Recorder::new(),
                    )
                    .await;
                })
                .expect("spawn testbed");
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(state_dir)),
                SpendOn::Caller,
            );
            let records = MemoryRecords::new();
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits: JobLimits::default(),
                records: Arc::clone(&records) as _,
                challenge_host_limit: 3,
                challenge_solve: true,
            });
            let connector = RelayParts::new(Arc::new(gate.clone()), Vec::new()).connector(
                &clock,
                &Arc::new(resolver),
                &Arc::new(net.clone()),
                &ConnSettings {
                    upstream_timeout: TIME.connect,
                    ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                },
            );
            let units = allocator.clone();
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator,
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            })
            .with_challenges(Challenges::bundled(ChallengeConfig::default()));
            let sender = SessionSend::new(client, sessions);
            sender.attach_login(Arc::new(MacroLogin::new(
                macros(),
                Password(password),
                jobs.clone(),
                clock,
            )));
            let ctl = Ctl {
                sender: sender.clone(),
                jobs,
                stop,
                records,
            };
            // No `committed()`: the writer commits on a real thread; the
            // store's shutdown (`Store::finish`) drains it.
            let out = scenario(cx.clone(), ctl).await;
            drop(sender);
            testbed.abort();
            let _ = testbed.join(&cx).await;
            peers.stop(&cx).await;
            (out, CEILING - units.left().expect("metered"))
        });
    let (out, units) = lab.output;
    let flows = store.finish();
    drop(dir);
    Ran { out, flows, units }
}

// ---- requests -------------------------------------------------------------------------

fn request(method: &str, target: &str) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    headers.push("Accept", "*/*");
    if method == "POST" {
        headers.push("Content-Type", "application/json");
    }
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(fixed_time()),
    }
}

fn replay(method: &str, target: &str) -> Replay {
    let body = (method == "POST").then(|| b"{\"item\":\"teapot\",\"qty\":1}".to_vec());
    let mut send = Replay::replay(
        Message::Request {
            request: Box::new(request(method, target)),
            body,
        },
        Destination {
            scheme: Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        None,
    );
    send.keep_answer = true;
    send
}

/// A state-changing send whose missing form token makes CSRF fetch the
/// logged-out `/app/api/me` page before the original request is sent.
fn csrf_post(run: Option<RunAttribution>) -> Replay {
    let mut req = request("GET", "/app/api/basket");
    req.line.as_mut().expect("request line").method = WireBytes::from("POST");
    req.headers
        .push("Content-Type", "application/x-www-form-urlencoded");
    req.headers
        .push("Referer", format!("http://{APP}/app/api/me").as_bytes());
    let mut send = Replay::replay(
        Message::Request {
            request: Box::new(req),
            body: Some(b"csrf_token=stale&item=teapot".to_vec()),
        },
        Destination {
            scheme: Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        None,
    );
    send.keep_answer = true;
    send.run = run;
    send
}

fn alice_ref() -> Option<SessionRef> {
    Some(SessionRef::Named(alice_name()))
}

/// A send as alice outside a job (`flows replay`, `requests send`).
async fn as_alice(
    cx: &Cx,
    sender: &Sender,
    method: &str,
    target: &str,
) -> Result<SessionSent, SessionSendError> {
    Box::pin(sender.send(cx, SessionRequest::new(replay(method, target), alice_ref()))).await
}

/// One request of `job` as a crawl sends it: admitted, sent in the job with
/// `options`, settled.
async fn in_job(
    cx: &Cx,
    ctl: &Ctl,
    job: &JobRef,
    session: Option<SessionRef>,
    target: &str,
    options: SendOptions,
) -> Result<SessionSent, SessionSendError> {
    let admission = job
        .admit(cx, "lab crawl", &RequestTarget::new("http", APP, 80))
        .await
        .expect("admitted");
    let mut send = replay("GET", target);
    send.kind = WorkKind::Job;
    send.job = Some(job.id());
    "lab crawl".clone_into(&mut send.label);
    let out = Box::pin(ctl.sender.send(
        cx,
        SessionRequest::new(send, session).with_options(options.in_job(job.clone())),
    ))
    .await;
    admission.sent();
    out
}

fn status(sent: &SessionSent) -> Option<u16> {
    sent.replayed.hops.last().and_then(|h| h.status)
}

fn flow_of(sent: &SessionSent) -> Option<FlowId> {
    sent.replayed.hops.first().and_then(|h| h.flow)
}

fn paused(sender: &Sender) -> bool {
    sender
        .sessions()
        .with(&alice_name(), Session::is_paused)
        .expect("alice")
}

fn reason_of(error: &SessionSendError) -> String {
    CommandError::from(error).reason().to_owned()
}

fn on(flows: &[Stored], path: &str) -> usize {
    flows.iter().filter(|f| f.path() == path).count()
}

// ---- one login, one retry ---------------------------------------------------------------

#[test]
fn an_expired_session_gets_one_login_and_one_retry_then_200() {
    let ran = run(1, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        // No cookie yet: logged out, logged in, sent again.
        let first = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
            .await
            .expect("sent");
        let logins_first = state::counter("login_ok");
        // Expired server-side (as alice), then the same request.
        let expired = as_alice(&cx, &ctl.sender, "POST", "/app/_expire")
            .await
            .expect("expired");
        assert_eq!(status(&expired), Some(200));
        let units_before = ctl
            .sender
            .sessions()
            .with(&alice_name(), |s| s.login_generation);
        let second = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
            .await
            .expect("sent");
        (
            first,
            logins_first,
            second,
            state::counter("login_ok"),
            state::counter("session_expired"),
            units_before,
            ctl.sender
                .sessions()
                .with(&alice_name(), |s| s.login_generation),
            paused(&ctl.sender),
        )
    });
    let (first, logins_first, second, logins, expired, gen_before, gen_after, is_paused) = ran.out;
    assert_eq!(logins_first, 1, "one login for the first send");
    assert_eq!(expired, 1, "the session was expired at the peer");
    assert_eq!(logins, 2, "exactly one more login for the expired session");
    assert_eq!(gen_before, Some(1));
    assert_eq!(gen_after, Some(2), "the login generation moved once");
    assert!(!is_paused);
    for sent in [&first, &second] {
        assert_eq!(status(sent), Some(200), "the retry is answered 200");
        assert!(
            sent.logged_out.is_none(),
            "the last answer is not logged-out"
        );
        let used = sent.relogin.as_ref().expect("relogin");
        assert_eq!(used.action, login::RELOGGED_IN);
        assert!(used.ran && used.retried && !used.paused);
        assert_eq!(used.login.as_deref(), Some(LOGIN));
        assert_eq!(used.login_flows.len(), 2, "the macro's two steps");
        assert_eq!(used.retry_flow, flow_of(sent).map(|f| f.0));
        assert!(used.not_retried.is_none());
        assert!(used.line().contains("re-logged-in"), "{}", used.line());
    }
    // At the peer: two answered logged-out, two retries; each retry is a
    // new flow tagged and with the logged-out flow's parent (none).
    assert_eq!(on(&ran.flows, "/app/api/me"), 4);
    let retries: Vec<_> = ran
        .flows
        .iter()
        .filter(|f| f.tagged(RELOGIN_RETRY_TAG))
        .collect();
    assert_eq!(retries.len(), 2);
    assert!(retries.iter().all(|f| f.path() == "/app/api/me"));
    // The logins ran in `relogin` jobs of their own, the session on them.
    let login_flows: Vec<_> = ran
        .flows
        .iter()
        .filter(|f| f.path() == "/app/login")
        .collect();
    assert_eq!(login_flows.len(), 4, "two steps per login");
    assert!(login_flows.iter().all(|f| f.job.is_some()));
    // 2 + 2 + 2 sends of `me`... counted exactly: me, login x2, me; expire;
    // me, login x2, me.
    assert_eq!(ran.units, 9);
}

#[test]
fn a_login_that_does_not_log_in_pauses_after_one_retry() {
    let ran = run(
        2,
        Some(LOGIN),
        RULE,
        "not-the-password",
        |cx, ctl| async move {
            let first = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
                .await
                .expect("sent");
            let next = as_alice(&cx, &ctl.sender, "GET", "/app/api/me").await;
            (
                first,
                next.err().map(|e| reason_of(&e)),
                paused(&ctl.sender),
                state::counter("login_failed"),
                state::counter("login_ok"),
                ctl.sender
                    .sessions()
                    .with(&alice_name(), |s| format!("{:?}", s.state))
                    .expect("alice"),
            )
        },
    );
    let (first, next, is_paused, failed, ok, session_state) = ran.out;
    assert_eq!(failed, 1, "one login, with the wrong password");
    assert_eq!(ok, 0);
    let used = first.relogin.as_ref().expect("relogin");
    assert!(used.retried, "one retry after the login");
    assert!(used.paused, "paused after the retry was logged out too");
    assert_eq!(used.action, login::PAUSED);
    assert!(
        first.logged_out.is_some(),
        "the retry's answer is logged-out"
    );
    assert!(
        used.line().contains("the session is paused"),
        "{}",
        used.line()
    );
    assert!(is_paused);
    assert!(
        session_state.contains("logged out again"),
        "{session_state}"
    );
    assert_eq!(
        next.as_deref(),
        Some("session-paused"),
        "the next send is refused"
    );
    // me, login x2, me: and nothing for the refused send.
    assert_eq!(on(&ran.flows, "/app/api/me"), 2);
    assert_eq!(ran.units, 4);
}

#[test]
fn an_always_logged_out_peer_costs_one_request_the_login_and_one_retry() {
    // `200` is logged-out too: every answer of `me` matches the rule.
    let ran = run(
        3,
        Some(LOGIN),
        "status:401 or status:200",
        PASSWORD,
        |cx, ctl| async move {
            let first = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
                .await
                .expect("sent");
            let mut refused = Vec::new();
            for _ in 0..3 {
                refused.push(
                    as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
                        .await
                        .err()
                        .map(|e| reason_of(&e)),
                );
            }
            (first, refused, state::counter("login_ok"))
        },
    );
    let (first, refused, logins) = ran.out;
    let used = first.relogin.as_ref().expect("relogin");
    assert!(used.retried && used.paused);
    assert_eq!(logins, 1);
    assert!(
        refused
            .iter()
            .all(|r| r.as_deref() == Some("session-paused"))
    );
    // Exactly: 1 original + 2 login steps + 1 retry, then nothing.
    assert_eq!(ran.units, 1 + 2 + 1);
    assert_eq!(ran.flows.len(), 4);
}

#[test]
fn twenty_concurrent_logged_out_sends_cause_one_login() {
    let ran = run(4, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        let mut tasks = Vec::new();
        for i in 0..CONCURRENT {
            let sender = ctl.sender.clone();
            tasks.push(
                cx.spawn(move |tcx| async move {
                    name_task(&tcx, format!("sender-{i}"));
                    let mut send = replay("GET", "/app/api/me");
                    send.run = Some(RunAttribution {
                        project: "0123456789abcdef0123456789abcdef".to_owned(),
                        run: "concurrent-login".to_owned(),
                        reference: format!("outer-{i}"),
                    });
                    sender
                        .send(&tcx, SessionRequest::new(send, alice_ref()))
                        .await
                        .map(|s| (status(&s), s.relogin.map(|r| (r.action, r.retried))))
                        .map_err(|e| reason_of(&e))
                })
                .expect("spawn"),
            );
        }
        let mut out = Vec::new();
        for mut task in tasks {
            out.push(task.join(&cx).await.expect("joined"));
        }
        let jobs = ctl
            .records
            .all()
            .into_iter()
            .map(|row| (row.job.kind, row.job.run, row.job.reference))
            .collect::<Vec<_>>();
        (out, state::counter("login_ok"), paused(&ctl.sender), jobs)
    });
    let (out, logins, is_paused, jobs) = ran.out;
    // Asserted at the peer.
    assert_eq!(logins, 1, "one login for {CONCURRENT} senders");
    assert!(!is_paused);
    assert_eq!(out.len(), CONCURRENT);
    let mut ran_it = 0;
    for result in &out {
        let (status, relogin) = result.clone().expect("sent");
        assert_eq!(status, Some(200));
        if let Some((action, retried)) = relogin {
            assert!(retried);
            if action == login::RELOGGED_IN {
                ran_it += 1;
            } else {
                assert_eq!(action, login::LOGIN_SHARED);
            }
        }
    }
    assert_eq!(ran_it, 1, "one sender ran it, the others shared it");
    assert_eq!(on(&ran.flows, "/app/login"), 2);
    assert_eq!(jobs.len(), 1, "waiters do not create or share login costs");
    assert_eq!(jobs[0].0, login::JOB_KIND);
    assert_eq!(jobs[0].1.as_deref(), Some("concurrent-login"));
    assert!(
        jobs[0]
            .2
            .as_deref()
            .is_some_and(|reference| reference.starts_with("relogin:")),
        "the winner owns one deterministic referenced login job: {jobs:?}"
    );
}

#[test]
fn a_logged_out_csrf_source_attributes_login_only_when_the_outer_send_has_a_run() {
    let grouped = run(41, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        let request = csrf_post(Some(RunAttribution {
            project: "0123456789abcdef0123456789abcdef".to_owned(),
            run: "csrf-login-run".to_owned(),
            reference: "outer-csrf".to_owned(),
        }));
        let sent = ctl
            .sender
            .send(&cx, SessionRequest::new(request, alice_ref()))
            .await
            .expect("CSRF send");
        (sent, ctl.records.all(), state::counter("login_ok"))
    });
    let (sent, jobs, logins) = grouped.out;
    assert!(sent.csrf.fetched.is_some(), "a real CSRF source fetch ran");
    assert_eq!(logins, 1, "the logged-out source caused one login");
    // bn-30ze: the relogin runs outside the session's CSRF turn, and the
    // send looks again before one more fetch. bn-20g8: the login spent the
    // token its form left, whose source page is the sign-in form. bn-1898:
    // that source is not fetched again when the request names a signed-in
    // page (its Referer, `/app/api/me`): that page is fetched once more.
    assert_eq!(sent.csrf.relogin, Some(login::RELOGGED_IN), "{sent:?}");
    assert_eq!(
        on(&grouped.flows, "/app/api/me"),
        2,
        "the source, and the Referer after the login"
    );
    assert_eq!(
        on(&grouped.flows, "/app/login"),
        2,
        "login macro steps only"
    );
    assert_eq!(on(&grouped.flows, "/app/api/basket"), 1, "outer send");
    assert_eq!(
        grouped.units, 5,
        "source, login steps, the source after them and outer send"
    );
    assert_eq!(jobs.len(), 1, "only the login-turn winner owns a job");
    let winner = &jobs[0];
    assert_eq!(winner.job.kind, login::JOB_KIND);
    assert_eq!(winner.job.run.as_deref(), Some("csrf-login-run"));
    assert!(
        winner
            .job
            .reference
            .as_deref()
            .is_some_and(|reference| reference.starts_with("relogin:")),
        "winner has the deterministic internal reference: {winner:?}"
    );
    assert!(matches!(
        winner.job.accounting,
        Some(teapot_store::send_refs::Accounting::Dedicated { .. })
    ));
    assert_eq!(winner.counters.units, 2, "the login used its two turns");
    assert_eq!(winner.charges.len(), 2, "both login turns were charged");
    assert!(winner.charges.iter().all(|charge| charge.amount == 1));

    let shared = run(42, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        let sent = ctl
            .sender
            .send(&cx, SessionRequest::new(csrf_post(None), alice_ref()))
            .await
            .expect("CSRF send");
        (sent, ctl.records.all(), state::counter("login_ok"))
    });
    let (sent, jobs, logins) = shared.out;
    assert!(sent.csrf.fetched.is_some());
    assert_eq!(sent.csrf.relogin, Some(login::RELOGGED_IN), "{sent:?}");
    assert_eq!(logins, 1);
    assert_eq!(shared.units, 5);
    assert_eq!(jobs.len(), 1);
    let login = &jobs[0];
    assert_eq!(login.job.kind, teapot_engine::sessions::login::JOB_KIND);
    assert_eq!(login.job.run, None, "no-run behavior remains shared");
    assert_eq!(login.job.reference, None, "no-run job is not attributed");
    assert_eq!(login.job.accounting, None, "no-run uses the shared block");
    assert!(login.charges.is_empty(), "no dedicated member charges");
    assert_eq!(login.counters.units, 2);
}

// ---- the no-retry rules -----------------------------------------------------------------

#[test]
fn a_state_changing_request_is_logged_in_again_but_not_sent_again() {
    let ran = run(5, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        let posted = as_alice(&cx, &ctl.sender, "POST", "/app/api/basket")
            .await
            .expect("sent");
        // The session works now, with no other login.
        let after = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
            .await
            .expect("sent");
        (
            posted,
            status(&after),
            after.relogin.is_none(),
            state::counter("login_ok"),
            state::counter("baskets_created"),
        )
    });
    let (posted, after, no_relogin, logins, baskets) = ran.out;
    let used = posted.relogin.as_ref().expect("relogin");
    assert_eq!(used.action, login::RELOGGED_IN);
    assert!(!used.retried);
    assert_eq!(used.not_retried.as_deref(), Some("state-changing"));
    assert!(
        used.line().contains("not retried: state-changing"),
        "{}",
        used.line()
    );
    let advice = teapot_engine::sessions::sender::advice(used, "alice");
    let next: Vec<_> = advice.iter().filter_map(|a| a.command.clone()).collect();
    let flow = used.logged_out_flow.expect("flow");
    assert!(
        next.iter()
            .any(|c| c.as_str() == format!("teapot flows replay {flow} --session alice")),
        "{next:?}"
    );
    assert_eq!(logins, 1);
    assert_eq!(baskets, 0);
    assert_eq!(after, Some(200));
    assert!(no_relogin);
    assert_eq!(on(&ran.flows, "/app/api/basket"), 1, "never sent again");
    assert!(!ran.flows.iter().any(|f| f.tagged(RELOGIN_RETRY_TAG)));
}

#[test]
fn no_login_macro_pauses_in_a_job_and_only_reports_a_single_send() {
    let ran = run(6, None, RULE, PASSWORD, |cx, ctl| async move {
        // A single command's send: reported, the session stays active.
        let single = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
            .await
            .expect("sent");
        let active = !paused(&ctl.sender);
        // In a job: paused at the first logged-out answer.
        let handle = ctl
            .jobs
            .start(&cx, JobSpec::new("lab-crawl", json!({})).session("alice"))
            .await
            .expect("job");
        let job = handle.job_ref();
        let in_job = in_job(
            &cx,
            &ctl,
            &job,
            alice_ref(),
            "/app/api/me",
            SendOptions::default(),
        )
        .await
        .expect("sent");
        let refused = in_job_refused(&cx, &ctl, &job).await;
        let _ = handle.finish(json!({}));
        (single, active, in_job, paused(&ctl.sender), refused)
    });
    let (single, active, in_job, is_paused, refused) = ran.out;
    let used = single.relogin.as_ref().expect("relogin");
    assert_eq!(used.action, login::REPORTED);
    assert!(!used.ran && !used.retried && !used.paused);
    assert_eq!(used.not_retried.as_deref(), Some("no-login"));
    assert!(active, "a single send only reports");
    let used = in_job.relogin.as_ref().expect("relogin");
    assert_eq!(used.action, login::PAUSED);
    assert!(used.paused);
    assert!(is_paused, "paused in a job");
    assert_eq!(refused.as_deref(), Some("session-paused"));
    assert_eq!(state::counter("login_ok"), 0);
    assert_eq!(on(&ran.flows, "/app/api/me"), 2);
}

async fn in_job_refused(cx: &Cx, ctl: &Ctl, job: &JobRef) -> Option<String> {
    in_job(
        cx,
        ctl,
        job,
        alice_ref(),
        "/app/api/me",
        SendOptions::default(),
    )
    .await
    .err()
    .map(|e| reason_of(&e))
}

// ---- unknown outcomes ---------------------------------------------------------------------

#[test]
fn act_then_drop_through_a_replay_is_never_sent_again() {
    let ran = run(7, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        // As `flows replay` sends it: no job, no option.
        let get = as_alice(&cx, &ctl.sender, "GET", "/app/api/act-drop")
            .await
            .expect("sent");
        let post = as_alice(&cx, &ctl.sender, "POST", "/app/api/act-drop")
            .await
            .expect("sent");
        (
            get,
            post,
            state::counter("act_drop_get"),
            state::counter("act_drop"),
        )
    });
    let (get, post, gets, posts) = ran.out;
    // At the peer: each acted once.
    assert_eq!(gets, 1);
    assert_eq!(posts, 1);
    for sent in [&get, &post] {
        assert!(sent.unknown_retry.is_none());
        assert!(sent.relogin.is_none());
    }
    let drops: Vec<_> = ran
        .flows
        .iter()
        .filter(|f| f.path() == "/app/api/act-drop")
        .collect();
    assert_eq!(drops.len(), 2, "no second flow of either");
    assert!(
        drops
            .iter()
            .all(|f| f.tagged(teapot_engine::replay::OUTCOME_UNKNOWN_TAG))
    );
    assert_eq!(ran.units, 2);
}

#[test]
fn a_job_get_with_an_unknown_outcome_is_retried_once_and_linked() {
    let ran = run(8, Some(LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("lab-crawl", json!({}))
                    .reference("0123456789abcdef0123456789abcdef", "unknown-retry"),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let sent = in_job(
            &cx,
            &ctl,
            &job,
            None,
            "/app/api/act-drop",
            SendOptions::default().retry_unknown_once(),
        )
        .await
        .expect("sent");
        // Without the option: one flow.
        let plain = in_job(
            &cx,
            &ctl,
            &job,
            None,
            "/app/api/act-drop?mode=partial",
            SendOptions::default(),
        )
        .await
        .expect("sent");
        let id = handle.id().0;
        let _ = handle.finish(json!({}));
        let charges = ctl.records.get(id).expect("row").charges;
        (sent, plain, state::counter("act_drop_get"), id, charges)
    });
    let (sent, plain, gets, job, charges) = ran.out;
    // At the peer: the first and the one retry; the second unknown is final.
    assert_eq!(gets, 3, "two for the retried GET, one for the plain one");
    let retry = sent.unknown_retry.as_ref().expect("retried");
    assert_eq!(retry.outcome, "unknown", "the second is unknown too");
    let first = retry.first.expect("first");
    let second = retry.second.expect("second");
    assert!(plain.unknown_retry.is_none());
    let drops: Vec<_> = ran
        .flows
        .iter()
        .filter(|f| f.path().starts_with("/app/api/act-drop"))
        .collect();
    assert_eq!(drops.len(), 3);
    let linked = drops
        .iter()
        .find(|f| f.flow.id == second)
        .expect("the second flow");
    assert_eq!(linked.flow.parent, Some(first), "linked to the first");
    assert!(linked.tagged(RETRY_UNKNOWN_TAG));
    assert!(drops.iter().all(|f| f.job == Some(job)), "all in the job");
    assert_eq!(
        charges.iter().map(|charge| charge.n).collect::<Vec<_>>(),
        [0, 1, 2],
        "the original, retry and unrelated request have distinct debits"
    );
    assert!(
        charges
            .windows(2)
            .all(|pair| pair[0].reference != pair[1].reference),
        "no retry reused a Hallpass reference: {charges:?}"
    );
    assert_eq!(ran.units, 3);
}

// ---- a stop during the login ------------------------------------------------------------

#[test]
fn a_stop_during_the_login_cuts_it_and_nothing_is_sent_again() {
    let ran = run(9, Some(SLOW_LOGIN), RULE, PASSWORD, |cx, ctl| async move {
        let sender = ctl.sender.clone();
        let mut task = cx
            .spawn(move |tcx| async move {
                name_task(&tcx, "sender");
                as_alice(&tcx, &sender, "GET", "/app/api/me").await
            })
            .expect("spawn");
        // The login's slow page is being read.
        sleep(cx.now(), Duration::from_secs(5)).await;
        let _record = ctl.stop.stop(StopReason::Operator, "teapot stop");
        let sent = task.join(&cx).await.expect("joined");
        (sent, paused(&ctl.sender), state::counter("login_ok"))
    });
    let (sent, is_paused, logins) = ran.out;
    let sent = sent.expect("sent");
    let used = sent.relogin.as_ref().expect("relogin");
    assert_eq!(used.action, login::LOGIN_STOPPED);
    assert!(!used.retried, "the original is not sent again");
    assert_eq!(used.not_retried.as_deref(), Some("login-stopped"));
    assert!(
        !used.paused && !is_paused,
        "a stop does not pause the session"
    );
    assert_eq!(logins, 0, "the login was cut before it posted");
    assert_eq!(on(&ran.flows, "/app/api/me"), 1);
    assert!(!ran.flows.iter().any(|f| f.tagged(RELOGIN_RETRY_TAG)));
}

// ---- no value in the output ---------------------------------------------------------------

#[test]
fn no_password_or_cookie_value_reaches_text_json_errors_or_job_rows() {
    let ran = run(
        10,
        Some(LOGIN),
        "status:401 or status:200",
        PASSWORD,
        |cx, ctl| async move {
            let first = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
                .await
                .expect("sent");
            let refused = as_alice(&cx, &ctl.sender, "GET", "/app/api/me")
                .await
                .expect_err("refused");
            let cookies: Vec<String> = ctl
                .sender
                .sessions()
                .with(&alice_name(), |s| {
                    s.jar
                        .iter()
                        .map(|c| c.value.expose_secret().to_owned())
                        .collect()
                })
                .expect("alice");
            let session = ctl
                .sender
                .sessions()
                .with(&alice_name(), |s| format!("{s:?} {:?}", s.state))
                .expect("alice");
            let rows = format!("{:?}", ctl.records.all());
            (first, refused, cookies, session, rows)
        },
    );
    let (first, refused, cookies, session, rows) = ran.out;
    assert!(!cookies.is_empty(), "the login set a cookie (not vacuous)");
    let used = first.relogin.as_ref().expect("relogin");
    let error = CommandError::from(&refused);
    let texts = [
        used.line(),
        serde_json::to_string(used).expect("json"),
        format!("{used:?}"),
        serde_json::to_string(&first.unknown_retry).expect("json"),
        error.message().to_owned(),
        format!("{error:?}"),
        format!("{refused}"),
        format!("{refused:?}"),
        rows,
        session,
        format!(
            "{:?}",
            teapot_engine::sessions::sender::advice(used, "alice")
        ),
    ];
    for text in &texts {
        assert!(!text.contains(PASSWORD), "the password in {text}");
        for cookie in &cookies {
            assert!(!text.contains(cookie.as_str()), "a cookie value in {text}");
        }
    }
}
