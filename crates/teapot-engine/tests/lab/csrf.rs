// base blob: 9123ecfb212d77cb74d982f64aa22ae697bd591b
// side epoch blob: a571a8e5825a9bb8d9d4cf5e8e447cd7ce9e8932
// side bn-e3up blob: 9e7c5ecd8217a2268eca7048ecd8d80d86f46b2b

//! Lab tests of bn-1143 (M4, notes/m4-layout.md): a replayed form POST with
//! a session gets the fresh token (and fails 403 without the stage); the
//! substitution is in the flow's edit record; one source fetch when no
//! value was seen.
//!
//! The origin is the testbed's own `/app/` application (bn-3gfk: a
//! single-use token per session, rotated on every authenticated render,
//! delivered as a hidden field, `<meta name="csrf-token">` and the
//! `X-CSRF-Token` header; a stale token is `403`), served on the virtual
//! network at two addresses: the app's host, which is alice's origin, and
//! another in-scope host, which is not. The sends go through `SessionSend`
//! over the replay client as the engine builds it (a real pass file, the
//! stop path, the window, a metered allocator, the connector, a real store
//! with the session row written through `WriterPersist`). What the testbed
//! did is read from its counters; what was recorded, from the store.
//!
//! The testbed's state is one per process: these tests take the same turn
//! as `testbed_spa.rs` (which resets it) and read counter differences.
//!
//! bn-30ze adds the lock order between the limiter and the session's turns:
//! a cross-host source fetch never waits for a turn while holding the
//! session's CSRF turn, its wait is bounded, and a relogin's step to another
//! host takes its turn there (never a bypass) without a deadlock against
//! senders that wait for the login while holding that host's slots. The
//! login hook is `MacroLogin` with an SSO-shaped macro whose first step is
//! on the other host.
//!
//! bn-2ife: `--session` on the command line is not merged yet; these tests
//! name the session through `SessionRequest` as `flows replay --session`
//! will (`// bn-2ife: --session` marks each place).

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use asupersync::Cx;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::flow::{
    Destination, Flow, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::macros::Macro;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    CsrfState, LoggedOutRule, MacroName, OriginPattern, Secret, SecretName, Session, SessionName,
    SessionRef,
};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::lanes::{NESTED_WAIT, TURN_WAIT_EXPIRED};
use teapot_engine::jobs::{JobSpec, Jobs, JobsParts, MemoryRecords, RequestTarget};
use teapot_engine::macros::run::SecretSource;
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::csrf::{
    NOT_REFRESHED, SIGN_IN_SOURCE, SOURCE_LOGGED_OUT, SOURCE_TAG, UNKNOWN_SOURCE,
};
use teapot_engine::sessions::login::{self, MacroLogin};
use teapot_engine::sessions::{
    CsrfEdit, SendOptions, SessionRequest, SessionSend, SessionSent, Sessions, WriterPersist,
};
use teapot_engine::stop::{StopController, WorkKind};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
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
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// In scope, served by the same testbed, but not one of alice's origins.
const OTHER: &str = "other.example.test";
const OTHER_IP: &str = "192.0.2.20";
/// bn-30ze: in scope, served by the app's address, never one of alice's
/// origins: a sign-in page that leaves her no token.
const SSO: &str = "sso.example.test";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 500;
const MAX_STEPS: u64 = 20_000_000;
/// Parallel state-changing sends on one session.
const PARALLEL: usize = 4;
/// A fixed time for the session rows (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

/// The used-up token a recorded profile POST carries.
const STALE: &str = "csrf-0001";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope() -> Scope {
    let mut s = Scope::default();
    for text in [APP, OTHER, SSO] {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

fn resolver() -> ScriptedResolver {
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))])
        .script(SSO, [Step::answer(ip(APP_IP))])
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "csrf-lab"
name = "csrf lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    for (i, ip) in [APP_IP, OTHER_IP].iter().enumerate() {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"d{i}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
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
    gate.scope().replace(scope());
    gate
}

// ---- the store -------------------------------------------------------------------

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(T0).expect("a time")
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("csrf-test").expect("acquire");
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

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer; every flow, and the session rows.
    fn finish(mut self) -> (Vec<Flow>, Vec<Session>) {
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
        let flows = ids
            .into_iter()
            .map(|id| {
                let id = FlowId(u64::try_from(id).expect("id"));
                reader.get(id).expect("get").expect("flow")
            })
            .collect();
        let sessions = teapot_store::sessions::list(&conn)
            .expect("sessions")
            .iter()
            .filter_map(|s| teapot_store::sessions::load(&conn, &s.name).expect("session"))
            .collect();
        (flows, sessions)
    }
}

// ---- the world -------------------------------------------------------------------

fn alice_name() -> SessionName {
    SessionName::new("alice").expect("name")
}

/// alice: no cookies yet, the app as her only origin.
fn alice() -> Session {
    let mut s = Session::new(alice_name(), fixed_time());
    s.set_origins(vec![
        OriginPattern::parse("http://app.example.test").expect("origin"),
    ])
    .expect("origins");
    s
}

#[derive(Clone)]
struct Ctl {
    sender: SessionSend<ScriptedResolver, VirtualNet>,
    sessions: Sessions,
    /// The project store's writer, for a command's own write (bn-20g8).
    capture: CaptureHandle,
    jobs: Jobs,
    gate: Gate,
    net: VirtualNet,
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    sessions: Vec<Session>,
    /// Units used by the run.
    units: u64,
}

/// Serves the testbed at `ip`:80 on the virtual network.
fn spawn_testbed(cx: &Cx, net: &VirtualNet, ip: &str) -> asupersync::runtime::TaskHandle<()> {
    let listener = net.listen(sock(ip, 80));
    cx.spawn(move |scx| async move {
        name_task(&scx, "testbed");
        teapot_testbed::server::serve(scx, listener, None, teapot_testbed::server::Recorder::new())
            .await;
    })
    .expect("spawn testbed")
}

#[allow(
    clippy::too_many_lines,
    reason = "one harness: the net, the testbeds, the engine and its control handles"
)]
fn run<T, F, Fut>(seed: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let net = VirtualNet::new();
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let config: PathBuf = dir.path().join("config.toml");
    // alice's row, as `sessions create` writes it.
    capture
        .run_on_writer(|conn, _, _, _| {
            teapot_store::sessions::create(conn, &alice()).expect("create");
            teapot_store::writer::WriterJobOutcome::no_flow_change(())
        })
        .expect("writer");
    let sessions = Sessions::new(clock.clone());
    sessions.load([alice()]);
    sessions.persist_with(Arc::new(WriterPersist::new(capture.clone(), config)));
    let lab = Lab::new("csrf")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let mut origins = vec![
                spawn_testbed(&cx, &net, APP_IP),
                spawn_testbed(&cx, &net, OTHER_IP),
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
                challenge_solve: true,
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
            let units = allocator.clone();
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator,
                capture: Some(capture.clone()),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            });
            let sender = SessionSend::new(client, sessions.clone());
            attach_sso(&sender, &jobs, clock);
            let ctl = Ctl {
                sender,
                sessions: sessions.clone(),
                capture,
                jobs,
                gate: gate.clone(),
                net: net.clone(),
            };
            let out = scenario(cx.clone(), ctl).await;
            // The engine's teardown: what was learned is written.
            sessions.stop();
            for task in &mut origins {
                task.abort();
            }
            for mut task in origins {
                let _ = task.join(&cx).await;
            }
            peers.stop(&cx).await;
            (out, CEILING - units.left().expect("metered"))
        });
    let (out, units) = lab.output;
    let (flows, sessions) = store.finish();
    drop(dir);
    Ran {
        out,
        flows,
        sessions,
        units,
    }
}

// ---- the login (bn-30ze) -----------------------------------------------------------

/// alice's login macro: a sign-in page on the other host first (an SSO
/// hop), then the app's login form and its POST, then a signed-in page (its
/// token is the one the app takes after the sign-in).
const SSO_LOGIN: &str = "login-sso";

fn sso_login() -> Macro {
    let text = format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{OTHER}/app/login"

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

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{APP}/app/profile"
"#
    );
    teapot_store::macros::parse(
        SSO_LOGIN,
        Path::new("lab.toml"),
        &text,
        &Redactor::standard(),
    )
    .expect("macro")
    .mac
}

/// alice's other login macro: the app's login form, then its POST. The POST
/// also carries an `X-CSRF-Guard` header the recorded macro had, a literal
/// (not a macro variable, and a name the redaction rules do not mask: bn-13yf
/// round 12 masks `X-CSRF` itself, an `X-` form of `csrf`), so CSRF
/// tracking takes it for a token of the session's: the step takes the
/// session's CSRF turn.
const CSRF_LOGIN: &str = "login-csrf";

fn csrf_login() -> Macro {
    let text = format!(
        r#"format = 1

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
    ["X-CSRF-Guard", "stale"],
]
body = {{ text = "username=alice&password={{{{secret:alice.password}}}}&csrf_token={{{{login_csrf}}}}&next=/app/account" }}

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{APP}/app/profile"
"#
    );
    teapot_store::macros::parse(
        CSRF_LOGIN,
        Path::new("lab.toml"),
        &text,
        &Redactor::standard(),
    )
    .expect("macro")
    .mac
}

/// alice's form logins (bn-30ze): the app's sign-in form from `form`,
/// then the sign-in POST on the app with the form's token (a macro
/// variable), and no signed-in page after it. The app takes a form token
/// from either host. When neither host of the macro but the POST's is one of
/// alice's origins, the login leaves no token of hers behind: the source
/// page recorded before it is still the one to fetch.
const FORM_ON_OTHER: &str = "login-form-other";
/// bn-20g8: As [`FORM_ON_OTHER`], with the form on the app itself: the
/// login leaves alice the sign-in form's token, learned from `/app/login`.
const FORM_ON_APP: &str = "login-form-app";
/// As [`FORM_ON_OTHER`], with the form on [`SSO`].
const FORM_ON_SSO: &str = "login-form-sso";

fn form_login(name: &str, form: &str) -> Macro {
    let text = format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{form}/app/login"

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
    );
    teapot_store::macros::parse(name, Path::new("lab.toml"), &text, &Redactor::standard())
        .expect("macro")
        .mac
}

/// bn-30ze: alice's login macros, used only by the tests that give her the
/// logged-out rule and name one of them.
fn attach_sso(sender: &SessionSend<ScriptedResolver, VirtualNet>, jobs: &Jobs, clock: SharedClock) {
    sender.attach_login(Arc::new(MacroLogin::new(
        [
            sso_login(),
            csrf_login(),
            form_login(FORM_ON_OTHER, OTHER),
            form_login(FORM_ON_SSO, SSO),
            form_login(FORM_ON_APP, APP),
        ],
        Password,
        jobs.clone(),
        clock,
    )));
}

/// alice's one secret, `password`.
struct Password;

impl SecretSource for Password {
    fn secret(&self, session: &SessionName, name: &SecretName) -> Result<Option<Secret>, String> {
        Ok((session.as_str() == "alice" && name.as_str() == "password")
            .then(|| Secret::new("alice-pass-1")))
    }
}

/// alice on both hosts, logged out on a `401`, with the SSO login.
fn with_sso_login(ctl: &Ctl) {
    ctl.sessions
        .update(&alice_name(), |s| {
            s.set_origins(vec![
                OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
                OriginPattern::parse(&format!("http://{OTHER}")).expect("origin"),
            ])
            .expect("origins");
            s.logged_out = Some(LoggedOutRule::new("status:401").expect("rule"));
            s.login = Some(MacroName::new(SSO_LOGIN).expect("macro name"));
        })
        .expect("alice");
}

/// alice on both hosts, never logged in (no cookie, no token seen), logged
/// out on a `302` (the app sends a page that needs a sign-in to its login
/// form), with the login macro `login`.
fn logged_out_with(ctl: &Ctl, login: &str) {
    ctl.sessions
        .update(&alice_name(), |s| {
            s.set_origins(vec![
                OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
                OriginPattern::parse(&format!("http://{OTHER}")).expect("origin"),
            ])
            .expect("origins");
            s.logged_out = Some(LoggedOutRule::new("status:302").expect("rule"));
            s.login = Some(MacroName::new(login).expect("macro name"));
        })
        .expect("alice");
}

/// As [`logged_out_with`], with only `host` as alice's origin.
fn logged_out_only_on(ctl: &Ctl, login: &str, host: &str) {
    logged_out_with(ctl, login);
    ctl.sessions
        .update(&alice_name(), |s| {
            s.set_origins(vec![
                OriginPattern::parse(&format!("http://{host}")).expect("origin"),
            ])
            .expect("origins");
        })
        .expect("alice");
}

/// `GET /app/api/me` on `host` as alice in `job`, as a scan sends it: the
/// caller holds `admission` (its slot on `host`) for the whole send.
async fn me_in_job(
    cx: &Cx,
    sender: &SessionSend<ScriptedResolver, VirtualNet>,
    job: &teapot_engine::jobs::JobRef,
    host: &str,
    admission: teapot_engine::jobs::Admission,
) -> Result<SessionSent, String> {
    let mut get = send(host, "GET", "/app/api/me", &[], None);
    get.kind = WorkKind::Job;
    get.job = Some(job.id());
    "lab scan".clone_into(&mut get.label);
    get.keep_answer = true;
    let options = SendOptions::default().in_job(job.clone());
    let sent = sender
        .send(
            cx,
            SessionRequest::new(get, as_alice()).with_options(options),
        )
        .await
        .map_err(|e| format!("{e:?}"));
    admission.sent();
    sent
}

/// alice on both hosts, her token's source page on the other host and the
/// token used up: a POST that carries it must fetch from the other host.
fn source_on_other(ctl: &Ctl) {
    let source = format!("http://{OTHER}/app/profile");
    ctl.sessions
        .update(&alice_name(), |s| {
            s.set_origins(vec![
                OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
                OriginPattern::parse(&format!("http://{OTHER}")).expect("origin"),
            ])
            .expect("origins");
            let mut token = s.csrf.get("csrftoken").expect("token").clone();
            token.spent = true;
            token.url.clone_from(&source);
            s.csrf.set("csrftoken", token).expect("set");
        })
        .expect("alice");
}

/// A POST that carries alice's token to `host` in `job`, the caller holding
/// `admission` (its slot on `host`) for the whole send.
async fn post_in_job(
    cx: &Cx,
    sender: &SessionSend<ScriptedResolver, VirtualNet>,
    job: &teapot_engine::jobs::JobRef,
    host: &str,
    admission: teapot_engine::jobs::Admission,
) -> Result<SessionSent, String> {
    let mut post = recorded_post(host, true);
    post.job = Some(job.id());
    let options = SendOptions::default().in_job(job.clone());
    let sent = sender
        .send(
            cx,
            SessionRequest::new(post, as_alice()).with_options(options),
        )
        .await
        .map_err(|e| format!("{e:?}"));
    admission.sent();
    sent
}

// ---- requests ----------------------------------------------------------------------

fn http(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

fn request(method: &str, target: &str, host: &str, extra: &[(&str, &str)]) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    for (n, v) in extra {
        headers.push(*n, *v);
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

fn send(
    host: &str,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    body: Option<&str>,
) -> Replay {
    let mut extra = extra.to_vec();
    if body.is_some() {
        extra.push(("Content-Type", "application/x-www-form-urlencoded"));
    }
    Replay::replay(
        Message::Request {
            request: Box::new(request(method, target, host, &extra)),
            body: body.map(|b| b.as_bytes().to_vec()),
        },
        http(host),
        None,
    )
}

fn as_alice() -> Option<SessionRef> {
    // bn-2ife: --session
    Some(SessionRef::Named(alice_name()))
}

/// The profile POST as a browser recorded it: a token that is used up by
/// now, and the page it was posted from.
fn recorded_post(host: &str, referer: bool) -> Replay {
    let from = format!("http://{host}/app/profile");
    let extra: Vec<(&str, &str)> = if referer {
        vec![("Referer", from.as_str())]
    } else {
        Vec::new()
    };
    send(
        host,
        "POST",
        "/app/profile",
        &extra,
        Some(&format!("display_name=Alice+Two&csrf_token={STALE}")),
    )
}

fn status(sent: &SessionSent) -> Option<u16> {
    sent.replayed.hops.first().and_then(|h| h.status)
}

/// Logs alice in through the session: the login page (its token learned),
/// the login POST with a stale token (substituted), its redirect to the
/// profile page followed (the session's token learned from it).
async fn login(cx: &Cx, ctl: &Ctl) {
    let page = ctl
        .sender
        .send(
            cx,
            SessionRequest::new(send(APP, "GET", "/app/login", &[], None), as_alice()),
        )
        .await
        .expect("login page");
    assert_eq!(status(&page), Some(200));
    assert_eq!(page.csrf.learned, 1, "the login form's token");
    let mut post = send(
        APP,
        "POST",
        "/app/login",
        &[],
        Some("username=alice&password=alice-pass-1&csrf_token=stale&next=%2Fapp%2Fprofile"),
    );
    post.follow = 1;
    let sent = ctl
        .sender
        .send(cx, SessionRequest::new(post, as_alice()))
        .await
        .expect("login");
    assert_eq!(status(&sent), Some(302), "{sent:?}");
    assert_eq!(
        sent.replayed.hops.get(1).and_then(|h| h.status),
        Some(200),
        "the profile page, as alice"
    );
    assert_eq!(
        sent.csrf.refreshed,
        vec![CsrfEdit {
            name: "csrf_token".to_owned(),
            location: "form",
        }]
    );
}

fn counters() -> (u64, u64) {
    (
        state::counter("profile_update"),
        state::counter("csrf_refused"),
    )
}

fn tags(flow: &Flow) -> Vec<&str> {
    flow.annotations.tags.iter().map(String::as_str).collect()
}

fn target(flow: &Flow) -> String {
    flow.request
        .line
        .as_ref()
        .map_or_default(|l| String::from_utf8_lossy(&l.target.0).into_owned())
}

// ---- the tests ---------------------------------------------------------------------

#[test]
fn a_replayed_form_post_gets_the_fresh_token_and_fails_403_without_csrf_handling() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(1, |cx, ctl| async move {
        login(&cx, &ctl).await;
        // The control: the same session (its cookie goes), CSRF handling
        // off for the token (the caller says it set it): 403.
        let options = SendOptions::default().set_by_caller(["csrf_token"]);
        let control = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, true), as_alice()).with_options(options),
            )
            .await
            .expect("control");
        let recorded = control.replayed.hops[0].flow;
        // The replay of that recorded POST with the session's CSRF
        // handling: the token is refreshed and it succeeds.
        let mut replay = recorded_post(APP, true);
        replay.parent = recorded;
        let replayed = ctl
            .sender
            .send(&cx, SessionRequest::new(replay, as_alice()))
            .await
            .expect("replay");
        (control, replayed)
    });
    let (control, replayed) = &ran.out;
    let after = counters();
    assert_eq!(status(control), Some(403), "{control:?}");
    assert_eq!(control.csrf.refreshed, Vec::new());
    assert_eq!(status(replayed), Some(303), "{replayed:?}");
    assert_eq!(
        replayed.csrf.refreshed,
        vec![CsrfEdit {
            name: "csrf_token".to_owned(),
            location: "form",
        }]
    );
    assert_eq!(replayed.csrf.fetched, None, "the token was fresh");
    assert_eq!(replayed.csrf.note, None);
    assert_eq!(after.0 - before.0, 1, "one profile update");
    assert_eq!(after.1 - before.1, 1, "the control alone was refused");

    // The edit record: the replayed flow is tagged with the token's name
    // and location; the control is not; no flow tag holds a value.
    let flow = |id: Option<FlowId>| {
        ran.flows
            .iter()
            .find(|f| Some(f.id) == id)
            .expect("the flow")
    };
    let replay_flow = flow(replayed.replayed.hops[0].flow);
    assert!(
        tags(replay_flow).contains(&"csrf:form:csrf_token"),
        "{:?}",
        tags(replay_flow)
    );
    assert_eq!(replay_flow.parent, control.replayed.hops[0].flow);
    assert!(
        !tags(flow(control.replayed.hops[0].flow))
            .iter()
            .any(|t| t.starts_with("csrf:"))
    );
    for f in &ran.flows {
        assert!(
            !tags(f).iter().any(|t| t.contains("csrf-0")),
            "{:?}",
            tags(f)
        );
    }
    // The flows: login page, login POST and its redirect, control, replay.
    assert_eq!(ran.flows.len(), 5);
    assert_eq!(ran.units, 5);
}

#[test]
fn with_no_value_seen_the_source_page_is_fetched_once_first() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(2, |cx, ctl| async move {
        login(&cx, &ctl).await;
        // Forget every token: the session has never seen a value.
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        // The Referer is the source: one GET of it, then the POST.
        let mut referenced = recorded_post(APP, true);
        referenced.tags.push("send-ref:csrf-member".to_owned());
        let fetched = ctl
            .sender
            .send(&cx, SessionRequest::new(referenced, as_alice()))
            .await
            .expect("send");
        // Forget again, no Referer and no recorded page: nothing to fetch.
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        let unknown = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, false), as_alice()),
            )
            .await
            .expect("send");
        (fetched, unknown)
    });
    let (fetched, unknown) = &ran.out;
    let after = counters();
    assert_eq!(status(fetched), Some(303), "{fetched:?}");
    assert!(fetched.csrf.fetched.is_some());
    assert_eq!(fetched.csrf.note, None);
    assert_eq!(fetched.csrf.refreshed.len(), 1);
    assert_eq!(status(unknown), Some(403));
    assert_eq!(unknown.csrf.note, Some(UNKNOWN_SOURCE));
    assert_eq!(unknown.csrf.fetched, None);
    assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));

    // The fetch is one GET of the Referer, as alice, tagged, before the
    // POST; it spent one unit.
    let source = ran
        .flows
        .iter()
        .find(|f| Some(f.id) == fetched.csrf.fetched)
        .expect("the source flow");
    assert_eq!(target(source), "/app/profile");
    assert!(tags(source).contains(&SOURCE_TAG));
    assert!(
        tags(source).contains(&"send-ref:csrf-member"),
        "the charged source fetch must remain attributable to its referenced member: {:?}",
        tags(source)
    );
    assert_eq!(
        source
            .response
            .as_ref()
            .and_then(teapot_core::flow::Response::status),
        Some(200)
    );
    assert!(source.id < fetched.replayed.hops[0].flow.expect("flow"));
    // login page, login POST, its redirect, the fetch, the POST, the POST.
    assert_eq!(ran.flows.len(), 6);
    assert_eq!(ran.units, 6);
}

#[test]
fn parallel_posts_on_one_session_all_succeed() {
    for seed in [3, 4] {
        let _turn = crate::testbed_spa::turn();
        let before = counters();
        let ran = run(seed, |cx, ctl| async move {
            login(&cx, &ctl).await;
            let mut tasks = Vec::new();
            for _ in 0..PARALLEL {
                let sender = ctl.sender.clone();
                tasks.push(
                    cx.spawn(move |scx| async move {
                        // No Referer: a fetch uses the page the token was
                        // recorded from.
                        sender
                            .send(
                                &scx,
                                SessionRequest::new(recorded_post(APP, false), as_alice()),
                            )
                            .await
                    })
                    .expect("spawn"),
                );
            }
            let mut out = Vec::new();
            for mut task in tasks {
                out.push(task.join(&cx).await.expect("join").expect("sent"));
            }
            out
        });
        let after = counters();
        let statuses: Vec<Option<u16>> = ran.out.iter().map(status).collect();
        assert_eq!(statuses, vec![Some(303); PARALLEL], "seed {seed}");
        assert_eq!(after.0 - before.0, PARALLEL as u64, "seed {seed}");
        assert_eq!(after.1 - before.1, 0, "no stale token, seed {seed}");
        // The first used the token the login left; each later one fetched
        // the recorded source page once: N - 1 fetches.
        let fetches = ran.out.iter().filter(|s| s.csrf.fetched.is_some()).count();
        assert_eq!(fetches, PARALLEL - 1, "seed {seed}");
        assert!(ran.out.iter().all(|s| s.csrf.note.is_none()));
    }
}

#[test]
fn tokens_stay_inside_the_sessions_origins() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(5, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let token = |ctl: &Ctl| {
            ctl.sessions
                .with(&alice_name(), |s| {
                    s.csrf
                        .get("csrftoken")
                        .map(|t| (t.value.clone(), t.spent, t.url.clone()))
                })
                .flatten()
        };
        let held = token(&ctl);
        // A page on another host cannot plant a token.
        let other_page = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(send(OTHER, "GET", "/app/login", &[], None), as_alice()),
            )
            .await
            .expect("other page");
        let after_page = token(&ctl);
        // A request to another host gets no token; the name is reported.
        let other_post = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(OTHER, true), as_alice()),
            )
            .await
            .expect("other post");
        let after_post = token(&ctl);
        (held, other_page, after_page, other_post, after_post)
    });
    let (held, other_page, after_page, other_post, after_post) = &ran.out;
    assert!(
        held.as_ref().is_some_and(|t| !t.1),
        "a fresh token after the login"
    );
    assert_eq!(status(other_page), Some(200));
    assert_eq!(other_page.csrf.learned, 0);
    assert_eq!(after_page, held, "not learned from another host");
    assert_eq!(other_post.csrf.refreshed, Vec::new());
    assert_eq!(other_post.csrf.fetched, None);
    let withheld = other_post.withheld.as_ref().expect("withheld");
    assert_eq!(withheld.names, vec!["csrf_token".to_owned()]);
    assert_eq!(withheld.reason, "session-origin");
    assert_eq!(after_post, held, "not handed out");
    let post_flow = ran
        .flows
        .iter()
        .find(|f| Some(f.id) == other_post.replayed.hops[0].flow)
        .expect("flow");
    assert!(!tags(post_flow).iter().any(|t| t.starts_with("csrf:")));
}

#[test]
fn tokens_are_written_to_the_session_row() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(6, |cx, ctl| async move {
        login(&cx, &ctl).await;
    });
    let alice = ran
        .sessions
        .iter()
        .find(|s| s.name == alice_name())
        .expect("row");
    let token = alice
        .csrf
        .get("csrftoken")
        .expect("the token, in project.db");
    assert_eq!(token.url, "http://app.example.test/app/profile");
    assert!(!token.spent);
    assert_eq!(token.source, "header:X-CSRF-Token");
    assert!(!token.value.is_empty());
}

#[test]
fn in_a_job_the_source_fetch_is_admitted_and_counted() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(7, |cx, ctl| async move {
        login(&cx, &ctl).await;
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        let handle = ctl
            .jobs
            .start(&cx, JobSpec::new("csrf-test", json!({})))
            .await
            .expect("job");
        let job = handle.job_ref();
        let mut post = recorded_post(APP, true);
        post.job = Some(job.id());
        let options = SendOptions::default().in_job(job.clone());
        let sent = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(post, as_alice()).with_options(options),
            )
            .await
            .expect("sent");
        let counters = job.counters();
        let _ = handle.finish(json!({}));
        (sent, counters)
    });
    let (sent, counters) = &ran.out;
    assert_eq!(status(sent), Some(303));
    assert!(sent.csrf.fetched.is_some());
    // The fetch was admitted and settled in the job (the POST itself is
    // the caller's to admit).
    assert_eq!(counters.sent, 1, "{counters:?}");
    assert_eq!(counters.refused, 0);
    let source = ran
        .flows
        .iter()
        .find(|f| Some(f.id) == sent.csrf.fetched)
        .expect("source flow");
    assert!(tags(source).contains(&SOURCE_TAG));
}

/// bn-29t8: every sender in a job holds its admission (a turn and a slot of
/// the per-host limiter) while it sends, so the source fetch inside the
/// send must not wait for a second turn. The scan's shape: a timing hold
/// queued on the host waits for the POST's slot to drain and stops every
/// new turn meanwhile; a fetch that asked the limiter again waited for the
/// hold, the hold for the POST, until the job's time budget (`scan start
/// --methods all --session` stopped sending after a login POST).
#[test]
fn a_source_fetch_inside_an_admitted_send_takes_no_second_turn() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(9, |cx, ctl| async move {
        login(&cx, &ctl).await;
        ctl.sessions
            .update(&alice_name(), |s| s.csrf = CsrfState::new())
            .expect("alice");
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(120)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let target = RequestTarget::new("http", APP, 80);
        // The POST's own admission, as every sender in a job takes it.
        let admission = job.admit(&cx, "POST", &target).await.expect("admitted");
        // A timing check of another pipeline asks for the host: its hold
        // drains, holding every new turn, until the POST's slot is free.
        let (holder, at) = (job.clone(), target.clone());
        let mut hold = cx
            .spawn(move |tcx| async move {
                holder
                    .timing_lane(&tcx, "timing", &at, Duration::from_secs(1))
                    .await
                    .map(drop)
                    .is_ok()
            })
            .expect("spawn");
        asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
        let mut post = recorded_post(APP, true);
        post.job = Some(job.id());
        let options = SendOptions::default().in_job(job.clone());
        let sent = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(post, as_alice()).with_options(options),
            )
            .await
            .expect("sent");
        admission.sent();
        let granted = hold.join(&cx).await.expect("join");
        let ending = job.ending();
        let counters = job.counters();
        let _ = handle.finish(json!({}));
        (sent, granted, ending, counters)
    });
    let (sent, granted, ending, counters) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    assert_eq!(status(sent), Some(303), "{sent:?}");
    assert!(sent.csrf.fetched.is_some(), "{sent:?}");
    assert_eq!(sent.csrf.note, None);
    assert!(
        *granted,
        "the timing hold was granted once the POST settled"
    );
    // The fetch and the POST, both counted in the job.
    assert_eq!(counters.sent, 2, "{counters:?}");
}

/// bn-29t8 (review cr-1cix62): only a fetch to the caller's own host borrows
/// the slot the caller holds. A source page on another host of a
/// multi-origin session takes its ordinary turn there: it waits behind a
/// timing hold on that host and goes when the hold ends, and the hold, which
/// drains only its own host, is not held up by the POST's slot on the app.
#[test]
fn a_cross_host_source_fetch_waits_for_its_own_hosts_turn() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(10, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let source = format!("http://{OTHER}/app/profile");
        ctl.sessions
            .update(&alice_name(), |s| {
                s.set_origins(vec![
                    OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
                    OriginPattern::parse(&format!("http://{OTHER}")).expect("origin"),
                ])
                .expect("origins");
                let mut token = s.csrf.get("csrftoken").expect("token").clone();
                token.spent = true;
                token.url.clone_from(&source);
                s.csrf.set("csrftoken", token).expect("set");
            })
            .expect("alice");
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(120)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let id = job.id();
        // The POST's own admission on the app.
        let app = RequestTarget::new("http", APP, 80);
        let admission = job.admit(&cx, "POST", &app).await.expect("admitted");
        // A timing hold on the source host, granted at once (nothing is in
        // flight there), let go after 5 s.
        let other = RequestTarget::new("http", OTHER, 80);
        let lane = job
            .timing_lane(&cx, "timing", &other, Duration::from_secs(60))
            .await
            .expect("the hold on the source host");
        let released = Arc::new(AtomicBool::new(false));
        let (jobs, flag) = (ctl.jobs.clone(), Arc::clone(&released));
        let mut holder = cx
            .spawn(move |tcx| async move {
                asupersync::time::sleep(tcx.now(), Duration::from_secs(2)).await;
                let stall = jobs.stall_of(id, Duration::from_secs(1));
                asupersync::time::sleep(tcx.now(), Duration::from_secs(3)).await;
                flag.store(true, Ordering::SeqCst);
                drop(lane);
                stall
            })
            .expect("spawn");
        let mut post = recorded_post(APP, true);
        post.job = Some(id);
        let options = SendOptions::default().in_job(job.clone());
        let sent = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(post, as_alice()).with_options(options),
            )
            .await
            .expect("sent");
        let after_hold = released.load(Ordering::SeqCst);
        admission.sent();
        let stall = holder.join(&cx).await.expect("join");
        let ending = job.ending();
        let counters = job.counters();
        let _ = handle.finish(json!({}));
        (sent, after_hold, stall, ending, counters)
    });
    let (sent, after_hold, stall, ending, counters) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    assert!(
        *after_hold,
        "the source GET waited for the hold on its own host"
    );
    let stall = stall.as_ref().expect("the fetch waited at 2 s");
    assert_eq!(stall.waits.len(), 1, "{stall:?}");
    assert!(
        stall.waits[0].starts_with(&format!("1 request waits for a turn on http://{OTHER}:80")),
        "{stall:?}"
    );
    let fetched = sent.csrf.fetched.expect("the source page was fetched");
    let flow = ran
        .flows
        .iter()
        .find(|f| f.id == fetched)
        .expect("source flow");
    assert!(tags(flow).contains(&SOURCE_TAG));
    assert_eq!(
        flow.destination.as_ref().map(|d| d.host.as_str()),
        Some(OTHER)
    );
    // The fetch and the POST, both counted in the job.
    assert_eq!(counters.sent, 2, "{counters:?}");
}

#[test]
fn a_refused_source_fetch_still_sends_and_says_not_refreshed() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(8, |cx, ctl| async move {
        login(&cx, &ctl).await;
        // The recorded source page is out of scope now: the fetch is
        // refused (no unit), the POST goes as it was.
        ctl.sessions
            .update(&alice_name(), |s| {
                let mut token = s.csrf.get("csrftoken").expect("token").clone();
                token.spent = true;
                token.url = "http://out-of-scope.example.test/app/profile".to_owned();
                s.csrf.set("csrftoken", token).expect("set");
            })
            .expect("alice");
        ctl.sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, true), as_alice()),
            )
            .await
            .expect("sent")
    });
    let after = counters();
    assert_eq!(status(&ran.out), Some(403));
    assert_eq!(ran.out.csrf.note, Some(NOT_REFRESHED));
    assert_eq!(ran.out.csrf.fetched, None);
    assert_eq!((after.0 - before.0, after.1 - before.1), (0, 1));
    // login page, login POST, its redirect, the POST: the refused fetch
    // made no flow and spent no unit.
    assert_eq!(ran.flows.len(), 4);
    assert_eq!(ran.units, 4);
}

// ---- bn-30ze: the lock order between the limiter and the session's turns ------------

/// The virtual time from `start` to `now` (nanoseconds of `Cx::now`).
const fn since(start: u64, now: u64) -> Duration {
    Duration::from_nanos(now.saturating_sub(start))
}

/// bn-30ze (the cycle bn-29t8 left): sender Y (the app) holds the session's
/// CSRF turn and needs its source page from the other host; sender X holds
/// the other host's last slot and waits for that turn. Y waited for X's
/// slot holding the turn X waits for, until the job's time budget. Now Y
/// never waits for a turn while holding the session's: the other host has
/// no turn free, so Y lets the session's turn go, waits for the other
/// host's turn without it, and takes the session's turn again. X goes
/// first; Y follows as soon as X's slot frees. Nothing bypasses a limit:
/// Y's fetch waited for a slot of the other host.
#[test]
fn a_cross_host_source_fetch_never_waits_for_a_turn_holding_the_sessions_turn() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(11, |cx, ctl| async move {
        login(&cx, &ctl).await;
        source_on_other(&ctl);
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(300)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let start = cx.now().as_nanos();
        let (app, other) = (
            RequestTarget::new("http", APP, 80),
            RequestTarget::new("http", OTHER, 80),
        );
        // Every slot of the other host ([jobs] concurrency 4): three held to
        // the end, and X's.
        let mut fillers = Vec::new();
        for _ in 0..3 {
            fillers.push(job.admit(&cx, "filler", &other).await.expect("filler"));
        }
        let x_slot = job.admit(&cx, "X", &other).await.expect("X");
        let y_slot = job.admit(&cx, "Y", &app).await.expect("Y");
        let (sender, y_job) = (ctl.sender.clone(), job.clone());
        let mut y = cx
            .spawn(move |tcx| async move {
                let sent = post_in_job(&tcx, &sender, &y_job, APP, y_slot).await;
                (sent, tcx.now().as_nanos())
            })
            .expect("spawn");
        asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
        // X takes the session's turn once Y let it go.
        let x = post_in_job(&cx, &ctl.sender, &job, OTHER, x_slot).await;
        let x_done = cx.now().as_nanos();
        let (y, y_done) = y.join(&cx).await.expect("join");
        let ending = job.ending();
        let counters = job.counters();
        drop(fillers);
        let _ = handle.finish(json!({}));
        (
            x,
            y,
            since(start, x_done),
            since(start, y_done),
            ending,
            counters,
        )
    });
    let (x, y, x_done, y_done, ending, counters) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    let x = x.as_ref().expect("X was sent");
    let y = y.as_ref().expect("Y was sent");
    assert!(x.csrf.fetched.is_some(), "X fetched on its own host: {x:?}");
    // The other host has no sign-in of alice's (her cookie is the app's),
    // so its page gives no fresh value: what matters here is that Y's fetch
    // was made, on its own turn of the other host, after X.
    let fetched = y.csrf.fetched.expect("Y fetched its source page");
    assert!(
        y_done >= x_done,
        "Y's fetch waited for X's slot on the other host: {y_done:?} {x_done:?}"
    );
    assert!(
        *y_done < Duration::from_secs(10),
        "no bound ran out: {y_done:?}"
    );
    let flow = ran
        .flows
        .iter()
        .find(|f| f.id == fetched)
        .expect("source flow");
    assert_eq!(
        flow.destination.as_ref().map(|d| d.host.as_str()),
        Some(OTHER)
    );
    // Two fetches and two POSTs, all counted in the job.
    assert_eq!(counters.sent, 4, "{counters:?}");
}

/// bn-30ze: a source fetch to another host waits at most `NESTED_WAIT` for
/// its turn (the caller holds its own slot meanwhile): here every slot of
/// that host stays held, and the POST goes as it is after the bound
/// (`not-refreshed`), nothing else sent and nothing spent for the fetch.
/// It used to wait until the job's time budget. `scan status` says how long
/// the wait may still last.
#[test]
fn a_cross_host_source_fetch_gives_up_after_its_bound() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(12, |cx, ctl| async move {
        login(&cx, &ctl).await;
        source_on_other(&ctl);
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(600)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let id = job.id();
        let start = cx.now().as_nanos();
        let other = RequestTarget::new("http", OTHER, 80);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(job.admit(&cx, "held", &other).await.expect("held"));
        }
        let admission = job
            .admit(&cx, "POST", &RequestTarget::new("http", APP, 80))
            .await
            .expect("POST");
        let jobs = ctl.jobs.clone();
        let mut watch = cx
            .spawn(move |tcx| async move {
                asupersync::time::sleep(tcx.now(), Duration::from_secs(40)).await;
                jobs.stall_of(id, Duration::from_secs(30))
            })
            .expect("spawn");
        let sent = post_in_job(&cx, &ctl.sender, &job, APP, admission).await;
        let done = since(start, cx.now().as_nanos());
        let stall = watch.join(&cx).await.expect("join");
        let ending = job.ending();
        let counters = job.counters();
        drop(held);
        let _ = handle.finish(json!({}));
        (sent, done, stall, ending, counters)
    });
    let (sent, done, stall, ending, counters) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    let sent = sent.as_ref().expect("the POST was sent");
    assert_eq!(sent.csrf.fetched, None);
    assert_eq!(sent.csrf.note, Some(NOT_REFRESHED));
    assert_eq!(sent.csrf.reason, Some(TURN_WAIT_EXPIRED));
    assert!(
        *done >= NESTED_WAIT && *done < NESTED_WAIT + Duration::from_secs(2),
        "the fetch gave up at its bound: {done:?}"
    );
    let stall = stall.as_ref().expect("nothing sent at 40 s");
    assert_eq!(stall.waits.len(), 1, "{stall:?}");
    let line = &stall.waits[0];
    assert!(
        line.starts_with(&format!(
            "1 request waits for a turn on http://{OTHER}:80: its slots are all in use (4 in flight)"
        )) && line.contains("(made inside another request: it gives up in at most 5"),
        "{line}"
    );
    // Only the POST: the fetch was skipped, nothing spent for it.
    assert_eq!(counters.sent, 1, "{counters:?}");
    assert!(
        !ran.flows.iter().any(|f| tags(f).contains(&SOURCE_TAG)),
        "no source fetch was sent"
    );
}

/// bn-30ze: a relogin in a job used to run its steps with `JobRef::nested`,
/// so a step on another host (an SSO host) took no turn there: it went
/// through that host's timing hold. Now only a step to the send's own host
/// borrows the caller's slot; the SSO step takes its turn on the other host
/// and waits for the hold to end.
#[test]
fn a_relogin_step_on_another_host_takes_its_turn_there() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(13, |cx, ctl| async move {
        with_sso_login(&ctl);
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(300)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let id = job.id();
        let admission = job
            .admit(&cx, "GET", &RequestTarget::new("http", APP, 80))
            .await
            .expect("admitted");
        // A timing hold on the sign-in host, granted at once, let go at 5 s.
        let lane = job
            .timing_lane(
                &cx,
                "timing",
                &RequestTarget::new("http", OTHER, 80),
                Duration::from_secs(60),
            )
            .await
            .expect("the hold on the sign-in host");
        let released = Arc::new(AtomicBool::new(false));
        let (jobs, flag) = (ctl.jobs.clone(), Arc::clone(&released));
        let mut holder = cx
            .spawn(move |tcx| async move {
                asupersync::time::sleep(tcx.now(), Duration::from_secs(2)).await;
                let waits = jobs.lanes().waits_of(id);
                asupersync::time::sleep(tcx.now(), Duration::from_secs(3)).await;
                flag.store(true, Ordering::SeqCst);
                drop(lane);
                waits
            })
            .expect("spawn");
        let sent = me_in_job(&cx, &ctl.sender, &job, APP, admission).await;
        let after_hold = released.load(Ordering::SeqCst);
        let waits = holder.join(&cx).await.expect("join");
        let ending = job.ending();
        let _ = handle.finish(json!({}));
        (sent, after_hold, waits, ending)
    });
    let (sent, after_hold, waits, ending) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    let sent = sent.as_ref().expect("sent");
    let used = sent.relogin.as_ref().expect("relogin");
    assert_eq!(used.action, login::RELOGGED_IN, "{used:?}");
    assert!(used.retried, "{used:?}");
    assert_eq!(status(sent), Some(200), "{sent:?}");
    assert!(
        *after_hold,
        "the SSO step waited for the hold on its own host"
    );
    assert_eq!(waits.len(), 1, "{waits:?}");
    assert!(
        waits[0].starts_with(&format!(
            "1 request waits for a turn on http://{OTHER}:80: a timing hold has the host for"
        )) && waits[0].contains("(made inside another request: it gives up in at most"),
        "{waits:?}"
    );
    let sso = ran
        .flows
        .iter()
        .filter(|f| f.destination.as_ref().map(|d| d.host.as_str()) == Some(OTHER))
        .count();
    assert_eq!(sso, 1, "one SSO step");
}

/// bn-30ze: the deadlock a bounded relogin step alone would leave (and the
/// bypass of the old `JobRef::nested` hid). Sender Y on the app runs the
/// login; its SSO step needs a turn on the other host, whose last slot is
/// held by sender Z, logged out too and waiting for that login. Lock order:
/// the limiter's slots before the login turn, so Z stops waiting for the
/// login (it is not sent again: `login-stopped`, `login-needs-this-host`),
/// its slot frees, and the login goes on at once, instead of the SSO step
/// waiting out `NESTED_WAIT` and the login failing for both.
#[test]
fn a_sender_waiting_for_the_login_lets_go_of_the_slot_the_login_waits_for() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(14, |cx, ctl| async move {
        with_sso_login(&ctl);
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(300)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let start = cx.now().as_nanos();
        let (app, other) = (
            RequestTarget::new("http", APP, 80),
            RequestTarget::new("http", OTHER, 80),
        );
        let mut fillers = Vec::new();
        for _ in 0..3 {
            fillers.push(job.admit(&cx, "filler", &other).await.expect("filler"));
        }
        let z_slot = job.admit(&cx, "Z", &other).await.expect("Z");
        let y_slot = job.admit(&cx, "Y", &app).await.expect("Y");
        let (sender, y_job) = (ctl.sender.clone(), job.clone());
        let mut y = cx
            .spawn(move |tcx| async move {
                let sent = me_in_job(&tcx, &sender, &y_job, APP, y_slot).await;
                (sent, tcx.now().as_nanos())
            })
            .expect("spawn");
        asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
        let z = me_in_job(&cx, &ctl.sender, &job, OTHER, z_slot).await;
        let z_done = cx.now().as_nanos();
        let (y, y_done) = y.join(&cx).await.expect("join");
        let ending = job.ending();
        drop(fillers);
        let _ = handle.finish(json!({}));
        (z, y, since(start, z_done), since(start, y_done), ending)
    });
    let (z, y, z_done, y_done, ending) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    let z = z.as_ref().expect("Z sent");
    let z_used = z.relogin.as_ref().expect("Z relogin");
    assert_eq!(z_used.action, login::LOGIN_STOPPED, "{z_used:?}");
    assert_eq!(
        z_used.reason.as_deref(),
        Some(login::LOGIN_NEEDS_HOST),
        "{z_used:?}"
    );
    assert!(!z_used.retried && !z_used.paused, "{z_used:?}");
    let y = y.as_ref().expect("Y sent");
    let y_used = y.relogin.as_ref().expect("Y relogin");
    assert_eq!(y_used.action, login::RELOGGED_IN, "{y_used:?}");
    assert!(y_used.retried, "{y_used:?}");
    assert_eq!(status(y), Some(200), "{y:?}");
    assert!(
        *z_done < Duration::from_secs(5) && *y_done < Duration::from_secs(10),
        "no bound ran out: Z {z_done:?}, Y {y_done:?}"
    );
}

/// bn-30ze (bn-2hhl): the source page's answer is logged out. The fetch ran
/// the relogin while it held the session's CSRF turn: the login's SSO step
/// waited for a turn on the other host, whose slots were all held, one by
/// sender Z, which waited for that CSRF turn. Y waited until the relogin
/// job's time budget (an hour). Now the fetch is a probe (no follow-up
/// under the turn): Y lets the turn go and runs the relogin outside it. Z
/// takes the turn meanwhile, finds its own source page logged out too,
/// yields to the login that needs its host (`login-stopped`) and goes as
/// it is; its slot frees, the login goes on, and Y takes the turn again and
/// looks again: the login's signed-in page left a fresh token, so no second
/// fetch is needed, and Y posts it.
#[test]
fn a_logged_out_source_page_is_logged_in_again_outside_the_sessions_turn() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(15, |cx, ctl| async move {
        logged_out_with(&ctl, SSO_LOGIN);
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(300)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let start = cx.now().as_nanos();
        let (app, other) = (
            RequestTarget::new("http", APP, 80),
            RequestTarget::new("http", OTHER, 80),
        );
        // Every slot of the other host (the sign-in host): three held to the
        // end, and Z's.
        let mut fillers = Vec::new();
        for _ in 0..3 {
            fillers.push(job.admit(&cx, "filler", &other).await.expect("filler"));
        }
        let z_slot = job.admit(&cx, "Z", &other).await.expect("Z");
        let y_slot = job.admit(&cx, "Y", &app).await.expect("Y");
        let (sender, y_job) = (ctl.sender.clone(), job.clone());
        let mut y = cx
            .spawn(move |tcx| async move {
                let sent = post_in_job(&tcx, &sender, &y_job, APP, y_slot).await;
                (sent, tcx.now().as_nanos())
            })
            .expect("spawn");
        asupersync::time::sleep(cx.now(), Duration::from_secs(1)).await;
        let z = post_in_job(&cx, &ctl.sender, &job, OTHER, z_slot).await;
        let z_done = cx.now().as_nanos();
        let (y, y_done) = y.join(&cx).await.expect("join");
        let ending = job.ending();
        drop(fillers);
        let _ = handle.finish(json!({}));
        (z, y, since(start, z_done), since(start, y_done), ending)
    });
    let (z, y, z_done, y_done, ending) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    let z = z.as_ref().expect("Z was sent");
    // Z took the session's turn while Y's relogin waited for Z's host.
    assert!(z.csrf.fetched.is_some(), "{z:?}");
    assert_eq!(z.csrf.note, Some(NOT_REFRESHED), "{z:?}");
    assert_eq!(z.csrf.reason, Some(SOURCE_LOGGED_OUT), "{z:?}");
    assert_eq!(z.csrf.relogin, Some(login::LOGIN_STOPPED), "{z:?}");
    let y = y.as_ref().expect("Y was sent");
    assert_eq!(y.csrf.relogin, Some(login::RELOGGED_IN), "{y:?}");
    assert_eq!(y.csrf.note, None, "{y:?}");
    assert_eq!(status(y), Some(303), "the profile was updated: {y:?}");
    let fetched = y.csrf.fetched.expect("Y's fetch");
    let flow = ran
        .flows
        .iter()
        .find(|f| f.id == fetched)
        .expect("source flow");
    assert!(tags(flow).contains(&SOURCE_TAG), "{:?}", tags(flow));
    assert_eq!(
        flow.response
            .as_ref()
            .and_then(|r| r.line.as_ref())
            .map(|l| l.status),
        Some(200),
        "Y's last fetch: after the relogin, signed in (bn-20g8)"
    );
    assert!(
        source_flows(&ran.flows)
            .iter()
            .any(|f| answer_status(f) == Some(302)),
        "a source page's answer was logged out"
    );
    assert!(
        *z_done < Duration::from_secs(10) && *y_done < Duration::from_secs(10),
        "no bound ran out: Z {z_done:?}, Y {y_done:?}"
    );
    assert!(y_done >= z_done, "the login waited for Z's slot");
}

/// bn-30ze (bn-2hhl): a login step that carries a CSRF token (not set from
/// a macro variable) takes the session's CSRF turn. The source fetch ran
/// the relogin while it held that turn, so the step waited for a turn its
/// own send held, for ever. Now the relogin runs with the turn let go: the
/// step takes it (no value for its token is known and it has no source
/// page, so it goes as it is), the login ends, and the send takes the turn
/// again for its one more fetch.
#[test]
fn a_login_step_that_carries_a_csrf_token_takes_the_turn_the_source_fetch_let_go() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(16, |cx, ctl| async move {
        logged_out_with(&ctl, CSRF_LOGIN);
        let handle = ctl
            .jobs
            .start(
                &cx,
                JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(300)),
            )
            .await
            .expect("job");
        let job = handle.job_ref();
        let start = cx.now().as_nanos();
        let admission = job
            .admit(&cx, "POST", &RequestTarget::new("http", APP, 80))
            .await
            .expect("POST");
        let sent = post_in_job(&cx, &ctl.sender, &job, APP, admission).await;
        let done = since(start, cx.now().as_nanos());
        let ending = job.ending();
        let _ = handle.finish(json!({}));
        (sent, done, ending)
    });
    let (sent, done, ending) = &ran.out;
    assert_eq!(ending, &None, "the job did not run out its time");
    let sent = sent.as_ref().expect("the POST was sent");
    assert_eq!(sent.csrf.relogin, Some(login::RELOGGED_IN), "{sent:?}");
    assert_eq!(sent.csrf.note, None, "{sent:?}");
    assert_eq!(status(sent), Some(303), "the profile was updated: {sent:?}");
    assert!(*done < Duration::from_secs(10), "{done:?}");
    let step = ran
        .flows
        .iter()
        .find(|f| {
            target(f) == "/app/login"
                && f.request
                    .line
                    .as_ref()
                    .is_some_and(|l| l.method.0 == b"POST")
        })
        .expect("the login's POST");
    assert!(
        step.request.headers.get(b"x-csrf-guard").is_some(),
        "the login step carried its token"
    );
}

/// The source fetches of a run, in order.
fn source_flows(flows: &[Flow]) -> Vec<&Flow> {
    flows
        .iter()
        .filter(|f| tags(f).contains(&SOURCE_TAG))
        .collect()
}

fn answer_status(flow: &Flow) -> Option<u16> {
    flow.response
        .as_ref()
        .and_then(|r| r.line.as_ref())
        .map(|l| l.status)
}

/// One POST as alice to `host` in a job of its own; the sign-ins the app
/// counted during it.
async fn one_post(cx: &Cx, ctl: &Ctl, host: &str) -> (Result<SessionSent, String>, u64) {
    let logins = state::counter("login_ok");
    let handle = ctl
        .jobs
        .start(
            cx,
            JobSpec::new("csrf-test", json!({})).max_time(Duration::from_secs(300)),
        )
        .await
        .expect("job");
    let job = handle.job_ref();
    let admission = job
        .admit(cx, "POST", &RequestTarget::new("http", host, 80))
        .await
        .expect("POST");
    let sent = post_in_job(cx, &ctl.sender, &job, host, admission).await;
    assert_eq!(job.ending(), None, "the job did not run out its time");
    let _ = handle.finish(json!({}));
    (sent, state::counter("login_ok") - logins)
}

/// bn-30ze: the one more fetch after the relogin. alice's only origin is
/// the app, and her login takes its form from the other host, so it leaves
/// no token of hers: the send takes the session's turn again, finds the
/// token still missing and fetches the source page once more. Signed in
/// now, it gives the token the POST carries. Exactly one more source flow.
/// Without the extra fetch the POST goes with its stale token (`403`).
#[test]
fn after_the_relogin_one_more_source_fetch_gets_the_token() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(17, |cx, ctl| async move {
        logged_out_only_on(&ctl, FORM_ON_OTHER, APP);
        let start = cx.now().as_nanos();
        let (sent, logins) = one_post(&cx, &ctl, APP).await;
        (sent, logins, since(start, cx.now().as_nanos()))
    });
    let after = counters();
    let (sent, logins, done) = &ran.out;
    let sent = sent.as_ref().expect("the POST was sent");
    assert_eq!(sent.csrf.relogin, Some(login::RELOGGED_IN), "{sent:?}");
    assert_eq!(*logins, 1, "one sign-in");
    assert_eq!(sent.csrf.note, None, "{sent:?}");
    assert_eq!(
        sent.csrf.refreshed,
        vec![CsrfEdit {
            name: "csrf_token".to_owned(),
            location: "form",
        }],
        "the POST carried the new token"
    );
    assert_eq!(status(sent), Some(303), "{sent:?}");
    assert_eq!(after.0 - before.0, 1, "the profile was updated");
    let sources = source_flows(&ran.flows);
    let statuses: Vec<_> = sources.iter().map(|f| answer_status(f)).collect();
    assert_eq!(
        statuses,
        vec![Some(302), Some(200)],
        "the logged-out fetch and exactly one more, signed in"
    );
    assert_eq!(sent.csrf.fetched, Some(sources[1].id), "{sent:?}");
    assert!(*done < Duration::from_secs(10), "{done:?}");
}

/// bn-30ze: the one more fetch is logged out too. alice's login takes its
/// form from a host that is not one of her origins and signs her in on the
/// app (its cookie is the app's), so it leaves her no token, and her source
/// page on the other host answers logged out before and after a login that
/// ran to its end. The send fetches once more after the relogin and then
/// goes as it is: `not-refreshed`, `source-logged-out`. No third fetch, no
/// second login.
#[test]
fn a_source_page_still_logged_out_after_the_relogin_is_fetched_once_more_only() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(18, |cx, ctl| async move {
        logged_out_with(&ctl, FORM_ON_SSO);
        let start = cx.now().as_nanos();
        let (sent, logins) = one_post(&cx, &ctl, OTHER).await;
        (sent, logins, since(start, cx.now().as_nanos()))
    });
    let (sent, logins, done) = &ran.out;
    let sent = sent.as_ref().expect("the POST was sent");
    assert_eq!(sent.csrf.relogin, Some(login::RELOGGED_IN), "{sent:?}");
    assert_eq!(*logins, 1, "one sign-in, never a second");
    assert_eq!(sent.csrf.note, Some(NOT_REFRESHED), "{sent:?}");
    assert_eq!(sent.csrf.reason, Some(SOURCE_LOGGED_OUT), "{sent:?}");
    assert!(sent.csrf.refreshed.is_empty(), "{sent:?}");
    let sources = source_flows(&ran.flows);
    let statuses: Vec<_> = sources.iter().map(|f| answer_status(f)).collect();
    assert_eq!(
        statuses,
        vec![Some(302), Some(302)],
        "the logged-out fetch and exactly one more, logged out too"
    );
    assert!(
        sources
            .iter()
            .all(|f| f.destination.as_ref().map(|d| d.host.as_str()) == Some(OTHER)),
        "the source page is the other host's"
    );
    assert_eq!(sent.csrf.fetched, Some(sources[1].id), "{sent:?}");
    let login_posts = ran
        .flows
        .iter()
        .filter(|f| {
            target(f) == "/app/login"
                && f.request
                    .line
                    .as_ref()
                    .is_some_and(|l| l.method.0 == b"POST")
        })
        .count();
    assert_eq!(login_posts, 1, "one login ran");
    assert!(*done < Duration::from_secs(10), "{done:?}");
}

/// bn-e3up: the main request's checks run before the source fetch. alice
/// may send to a host that is not in scope, and her token's source page is
/// in scope; the send is refused for scope and nothing helper is sent
/// first: no source flow, no unit.
#[test]
fn a_refused_main_request_sends_no_source_fetch_first() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(9, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let outside = "out-of-scope.example.test";
        ctl.sessions
            .update(&alice_name(), |s| {
                s.set_origins(vec![
                    OriginPattern::parse("http://app.example.test").expect("origin"),
                    OriginPattern::parse(&format!("http://{outside}")).expect("origin"),
                ])
                .expect("origins");
                // Used up, with its source page (the app's) in scope.
                let mut token = s.csrf.get("csrftoken").expect("token").clone();
                token.spent = true;
                s.csrf.set("csrftoken", token).expect("set");
            })
            .expect("alice");
        let refused = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(outside, false), as_alice()),
            )
            .await
            .expect_err("out of scope");
        refused.to_string()
    });
    assert!(ran.out.contains("out of scope"), "{}", ran.out);
    assert!(
        ran.flows.iter().all(|f| !tags(f).contains(&SOURCE_TAG)),
        "no source page was fetched"
    );
    // login page, login POST, its redirect: nothing after them.
    assert_eq!(ran.flows.len(), 3);
    assert_eq!(ran.units, 3);
}

/// bn-e3up: the checks that pass before the source fetch are not the last
/// word: the scope changes while the fetch is in flight, and the main
/// request is refused after a helper request was written. The refusal says
/// how many requests were written (at least the fetch), never 0, so a
/// client never sends the whole call again on it.
#[test]
fn a_main_request_refused_after_the_source_fetch_reports_what_was_written() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(10, |cx, ctl| async move {
        login(&cx, &ctl).await;
        ctl.sessions
            .update(&alice_name(), |s| {
                s.set_origins(vec![
                    OriginPattern::parse("http://app.example.test").expect("origin"),
                    OriginPattern::parse(&format!("http://{OTHER}")).expect("origin"),
                ])
                .expect("origins");
                let mut token = s.csrf.get("csrftoken").expect("token").clone();
                token.spent = true;
                s.csrf.set("csrftoken", token).expect("set");
            })
            .expect("alice");
        // The app answers the source fetch only after 3 s of virtual time.
        ctl.net.fault_peer(
            sock(APP_IP, 80),
            FaultPlan::new().write(DirPlan::new().stall_at(0, Duration::from_secs(3))),
        );
        // At 1 s, the fetch in flight, the main host leaves the scope.
        let gate = ctl.gate.clone();
        let mut remover = cx
            .spawn(move |tcx| async move {
                asupersync::time::sleep(tcx.now(), Duration::from_secs(1)).await;
                let mut only_app = Scope::default();
                assert_eq!(
                    only_app.add(ScopeEntry::parse(APP).expect("entry")),
                    Ok(true)
                );
                gate.scope().replace(only_app);
            })
            .expect("spawn");
        let Err(refused) = ctl
            .sender
            .prepare(
                &cx,
                SessionRequest::new(recorded_post(OTHER, false), as_alice()),
            )
            .await
        else {
            panic!("the main host left the scope");
        };
        remover.join(&cx).await.expect("join");
        refused
    });
    let refused = &ran.out;
    assert!(
        refused.error.to_string().contains("out of scope"),
        "{refused:?}"
    );
    assert!(
        matches!(
            refused.stage(),
            teapot_engine::sessions::RefusalStage::PostHelper { sent } if sent >= 1
        ),
        "{refused:?}"
    );
    let command = refused.command();
    let advice = command
        .advice()
        .iter()
        .find(|a| a.kind == teapot_api::registry::REQUESTS_SENT)
        .expect("a requests-sent advice");
    assert_ne!(advice.message, "0", "the helper was written");
    assert!(
        ran.flows.iter().any(|f| tags(f).contains(&SOURCE_TAG)),
        "the source page was fetched"
    );
}

// ---- bn-20g8: tokens and the login generation ----------------------------------------

/// alice on both hosts, logged out on a `401` (`/app/api/me` answers it, and
/// answers `200` JSON, no token, once she is signed in), with the login
/// macro `login`.
fn logged_out_on_401(ctl: &Ctl, login: &str) {
    logged_out_only_on(ctl, login, APP);
    ctl.sessions
        .update(&alice_name(), |s| {
            s.logged_out = Some(LoggedOutRule::new("status:401").expect("rule"));
        })
        .expect("alice");
}

/// A token alice learned before any login: a value the app no longer takes,
/// read from the profile page (the page to fetch a new one from).
fn seed_old_token(ctl: &Ctl) {
    ctl.sessions
        .update(&alice_name(), |s| {
            s.csrf
                .set(
                    "csrftoken",
                    teapot_core::session::CsrfToken {
                        value: Secret::new("csrf-old"),
                        source: "form:csrf_token".to_owned(),
                        seen_at: fixed_time(),
                        url: format!("http://{APP}/app/profile"),
                        spent: false,
                    },
                )
                .expect("set");
        })
        .expect("alice");
}

async fn get_me(cx: &Cx, ctl: &Ctl) -> SessionSent {
    ctl.sender
        .send(
            cx,
            SessionRequest::new(send(APP, "GET", "/app/api/me", &[], None), as_alice()),
        )
        .await
        .expect("me")
}

async fn profile_post(cx: &Cx, ctl: &Ctl) -> SessionSent {
    ctl.sender
        .send(
            cx,
            SessionRequest::new(recorded_post(APP, true), as_alice()),
        )
        .await
        .expect("profile POST")
}

fn spent(ctl: &Ctl) -> bool {
    ctl.sessions
        .with(&alice_name(), |s| s.csrf.fresh("csrftoken").is_none())
        .expect("alice")
}

/// A login macro that leaves no token of alice's behind runs on the first
/// send. The token she had before it is not trusted after it: the next POST
/// fetches its source page once and carries what that gave. Before bn-20g8
/// the old value went out (`403`, no fetch).
#[test]
fn a_token_learned_before_a_login_is_spent_when_the_login_completes() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(31, |cx, ctl| async move {
        logged_out_on_401(&ctl, FORM_ON_OTHER);
        seed_old_token(&ctl);
        let me = get_me(&cx, &ctl).await;
        let spent_after_login = spent(&ctl);
        let post = profile_post(&cx, &ctl).await;
        (me, spent_after_login, post)
    });
    let after = counters();
    let (me, spent_after_login, post) = &ran.out;
    assert_eq!(
        me.relogin.as_ref().map(|r| r.action.as_str()),
        Some(login::RELOGGED_IN)
    );
    assert!(*spent_after_login, "the login spent the old token");
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(post.csrf.note, None, "{post:?}");
    assert_eq!(
        source_flows(&ran.flows).len(),
        1,
        "exactly one source fetch"
    );
    assert_eq!(post.csrf.fetched, Some(source_flows(&ran.flows)[0].id));
    assert_eq!(after.0 - before.0, 1, "the profile was updated");
    assert_eq!(after.1 - before.1, 0, "no token was refused");
}

/// A token alice learned from the sign-in form: the sign-in page is its
/// source (a fixture value, never a real one).
fn seed_sign_in_token(ctl: &Ctl) {
    ctl.sessions
        .update(&alice_name(), |s| {
            s.csrf
                .set(
                    "csrftoken",
                    teapot_core::session::CsrfToken {
                        value: Secret::new("csrf-sign-in-old"),
                        source: "form:csrf_token".to_owned(),
                        seen_at: fixed_time(),
                        url: format!("http://{APP}/app/login"),
                        spent: false,
                    },
                )
                .expect("set");
        })
        .expect("alice");
}

/// bn-1898: the token came from the sign-in form and the login spent it.
/// The testbed shows the sign-in form to a signed-in session too, and a
/// token from it is not the session's token. The POST's Referer is the
/// signed-in page that carried its form: the refetch goes there, not to
/// `/app/login`, and the POST succeeds. Before bn-1898 it went to the
/// sign-in page and was refused (403).
#[test]
fn a_token_from_the_sign_in_form_is_refreshed_from_the_page_that_carried_the_form() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(34, |cx, ctl| async move {
        logged_out_on_401(&ctl, FORM_ON_APP);
        seed_sign_in_token(&ctl);
        let me = get_me(&cx, &ctl).await;
        let post = profile_post(&cx, &ctl).await;
        (me, post)
    });
    let after = counters();
    let (me, post) = &ran.out;
    assert_eq!(
        me.relogin.as_ref().map(|r| r.action.as_str()),
        Some(login::RELOGGED_IN)
    );
    let sources = source_flows(&ran.flows);
    assert_eq!(sources.len(), 1, "one source fetch");
    assert_eq!(target(sources[0]), "/app/profile", "the signed-in page");
    assert_eq!(post.csrf.fetched, Some(sources[0].id));
    assert_eq!(post.csrf.reason, None, "{post:?}");
    assert_eq!(post.csrf.note, None, "{post:?}");
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(after.0 - before.0, 1, "the profile was updated");
    assert_eq!(after.1 - before.1, 0, "no token was refused");
}

/// bn-1898: with no signed-in page to refresh from (no Referer), the
/// sign-in page is fetched as before and the result says so: no silent
/// failure. The app shows the form when signed in, so the POST is refused.
#[test]
fn a_sign_in_source_with_no_referer_is_fetched_and_the_result_says_so() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(35, |cx, ctl| async move {
        logged_out_on_401(&ctl, FORM_ON_APP);
        seed_sign_in_token(&ctl);
        let me = get_me(&cx, &ctl).await;
        let post = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(recorded_post(APP, false), as_alice()),
            )
            .await
            .expect("profile POST");
        (me, post)
    });
    let after = counters();
    let (_, post) = &ran.out;
    let sources = source_flows(&ran.flows);
    assert_eq!(sources.len(), 1, "one source fetch");
    assert_eq!(target(sources[0]), "/app/login", "the old source");
    assert_eq!(post.csrf.reason, Some(SIGN_IN_SOURCE), "{post:?}");
    assert_eq!(status(post), Some(403), "{post:?}");
    assert_eq!(after.1 - before.1, 1, "the sign-in token was refused");
}

/// A relogin in the middle of a session: she signed in, her token is good,
/// the app ends her session, a relogin makes a new one. The token she holds
/// belongs to the old session; the POST after the relogin fetches again.
#[test]
fn a_relogin_mid_session_spends_the_token_and_the_next_post_refetches() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(32, |cx, ctl| async move {
        login(&cx, &ctl).await;
        logged_out_on_401(&ctl, FORM_ON_OTHER);
        let good = ctl
            .sessions
            .with(&alice_name(), |s| s.csrf.fresh("csrftoken").is_some())
            .expect("alice");
        let ended = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(
                    send(APP, "POST", "/app/_expire?all=1", &[], None),
                    as_alice(),
                ),
            )
            .await
            .expect("expire");
        let me = get_me(&cx, &ctl).await;
        let spent_after_relogin = spent(&ctl);
        let post = profile_post(&cx, &ctl).await;
        (good, status(&ended), me, spent_after_relogin, post)
    });
    let after = counters();
    let (good, ended, me, spent_after_relogin, post) = &ran.out;
    assert!(*good, "her token was fresh before");
    assert_eq!(*ended, Some(200));
    assert_eq!(
        me.relogin.as_ref().map(|r| r.action.as_str()),
        Some(login::RELOGGED_IN)
    );
    assert!(*spent_after_relogin);
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1, "one source fetch");
    assert_eq!(after.0 - before.0, 1);
    assert_eq!(after.1 - before.1, 0, "the stale token never went out");
}

/// A token learned after the login is fresh: nothing is fetched for it.
/// The send that triggers the login is a page that mints her token once she
/// is signed in, and it is sent again after the login.
#[test]
fn a_token_learned_after_the_login_is_not_fetched_again() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(33, |cx, ctl| async move {
        logged_out_only_on(&ctl, FORM_ON_OTHER, APP);
        let page = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice()),
            )
            .await
            .expect("profile page");
        let post = profile_post(&cx, &ctl).await;
        (page, post)
    });
    let after = counters();
    let (page, post) = &ran.out;
    assert_eq!(
        page.relogin.as_ref().map(|r| r.action.as_str()),
        Some(login::RELOGGED_IN),
        "{page:?}"
    );
    assert_eq!(status(page), Some(200), "the page, signed in");
    assert_eq!(status(post), Some(303), "{post:?}");
    assert!(source_flows(&ran.flows).is_empty(), "no source fetch");
    assert_eq!(after.0 - before.0, 1);
    assert_eq!(after.1 - before.1, 0);
}

/// A token with no login in sight is not fetched for needlessly.
#[test]
fn a_fresh_token_with_no_login_change_is_sent_without_a_fetch() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(34, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let me = get_me(&cx, &ctl).await;
        let post = profile_post(&cx, &ctl).await;
        (status(&me), status(&post))
    });
    assert_eq!(ran.out, (Some(200), Some(303)));
    assert!(source_flows(&ran.flows).is_empty(), "no source fetch");
}

/// A source answer the logged-out rule judges logged out gives no token.
/// `/app/messages` answers `200` with the sign-in page, which carries a
/// sign-in form token. The rule is its marker text. The token from that page
/// is never learned or sent: the session logs in, and the source is fetched
/// again, signed in.
#[test]
fn a_token_from_a_logged_out_source_answer_is_never_learned() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(35, |cx, ctl| async move {
        logged_out_only_on(&ctl, FORM_ON_OTHER, APP);
        ctl.sessions
            .update(&alice_name(), |s| {
                s.logged_out =
                    Some(LoggedOutRule::new("res.body:\"Please sign in\"").expect("rule"));
                s.csrf
                    .set(
                        "csrftoken",
                        teapot_core::session::CsrfToken {
                            value: Secret::new("csrf-old"),
                            source: "form:csrf_token".to_owned(),
                            seen_at: fixed_time(),
                            url: format!("http://{APP}/app/messages"),
                            spent: true,
                        },
                    )
                    .expect("set");
            })
            .expect("alice");
        let logins = state::counter("login_ok");
        let post = profile_post(&cx, &ctl).await;
        (post, state::counter("login_ok") - logins)
    });
    let after = counters();
    let (post, logins) = &ran.out;
    assert_eq!(post.csrf.relogin, Some(login::RELOGGED_IN), "{post:?}");
    assert_eq!(*logins, 1);
    let sources = source_flows(&ran.flows);
    let statuses: Vec<_> = sources.iter().map(|f| answer_status(f)).collect();
    assert_eq!(
        statuses,
        vec![Some(200), Some(200)],
        "the logged-out fetch, then one signed in"
    );
    assert_eq!(post.csrf.fetched, Some(sources[1].id));
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(after.0 - before.0, 1);
    assert_eq!(
        after.1 - before.1,
        0,
        "the sign-in form's token never went out"
    );
}

/// bn-20g8: a send prepared at login generation N whose answer is read after
/// a relogin to N+1 teaches nothing. The page it fetched is the sign-in form,
/// which carries a token of its own, and still it is not learned: the next
/// POST fetches its source. Without the generation check that token would be
/// learned fresh and no fetch would be made.
#[test]
fn an_answer_of_an_older_login_generation_teaches_no_token() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(36, |cx, ctl| async move {
        login(&cx, &ctl).await;
        logged_out_on_401(&ctl, FORM_ON_OTHER);
        // Prepared at generation 0.
        let old = ctl
            .sender
            .prepare(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/login", &[], None), as_alice()),
            )
            .await
            .expect("prepare");
        // The app ends her session; a relogin moves her to generation 1.
        ctl.sender
            .send(
                &cx,
                SessionRequest::new(
                    send(APP, "POST", "/app/_expire?all=1", &[], None),
                    as_alice(),
                ),
            )
            .await
            .expect("expire");
        let me = get_me(&cx, &ctl).await;
        let old = ctl.sender.send_prepared(&cx, old).await.expect("old send");
        let learned_by_old = old.csrf.learned;
        let post = profile_post(&cx, &ctl).await;
        (me, status(&old), learned_by_old, post)
    });
    let after = counters();
    let (me, old_status, learned, post) = &ran.out;
    assert_eq!(
        me.relogin.as_ref().map(|r| r.action.as_str()),
        Some(login::RELOGGED_IN)
    );
    assert_eq!(*old_status, Some(200), "the old send's page had a token");
    assert_eq!(*learned, 0, "an older generation teaches nothing");
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1, "the POST fetched");
    assert_eq!(after.1 - before.1, 0, "no stale token went out");
}

/// bn-20g8: a retry carries its first send's whole stamp (the sender sets
/// `learn_stamp` on every retry; `learn_as` sets it the same way). A send
/// that learns as generation 0 after a relogin to 1 learns nothing; the same
/// send as the current stamp does.
#[test]
fn a_retry_across_a_relogin_learns_nothing_and_a_current_send_does() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(37, |cx, ctl| async move {
        login(&cx, &ctl).await;
        logged_out_on_401(&ctl, FORM_ON_OTHER);
        // The first send's stamp, taken before the relogin.
        let first = ctl.sessions.stamp_now(&alice_name()).expect("stamp");
        ctl.sender
            .send(
                &cx,
                SessionRequest::new(
                    send(APP, "POST", "/app/_expire?all=1", &[], None),
                    as_alice(),
                ),
            )
            .await
            .expect("expire");
        let me = get_me(&cx, &ctl).await;
        let retry = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice())
                    .with_options(SendOptions::default().learn_as(first)),
            )
            .await
            .expect("retry");
        let current = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice()),
            )
            .await
            .expect("current");
        (me, retry.csrf.learned, current.csrf.learned)
    });
    let (me, retry, current) = &ran.out;
    assert!(me.relogin.is_some());
    assert_eq!(*retry, 0);
    assert!(*current > 0);
}

/// bn-20g8: the generation check and the storing of a token are one registry
/// operation. A hook pauses between the answer (read, carrying a token) and
/// its storage, and a login completes there: the old answer is not stored
/// fresh after the login spent every token, and the next POST refetches.
#[test]
fn a_login_completing_between_an_answer_and_its_storage_means_nothing_is_stored() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(38, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let old = ctl
            .sender
            .prepare(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice()),
            )
            .await
            .expect("prepare");
        let fired = Arc::new(AtomicBool::new(false));
        let (sessions, f) = (ctl.sessions.clone(), Arc::clone(&fired));
        ctl.sessions.set_before_learn_hook(Some(Arc::new(move || {
            // Once: the login completes while the answer waits.
            if !f.swap(true, Ordering::SeqCst) {
                assert!(sessions.login_completed(&alice_name(), 1));
            }
        })));
        let old = ctl.sender.send_prepared(&cx, old).await.expect("old send");
        ctl.sessions.set_before_learn_hook(None);
        let paused = fired.load(Ordering::SeqCst);
        let held = !spent(&ctl);
        let post = profile_post(&cx, &ctl).await;
        (paused, status(&old), old.csrf.learned, held, post)
    });
    let after = counters();
    let (paused, old_status, learned, held, post) = &ran.out;
    assert!(*paused, "the pause was reached");
    assert_eq!(*old_status, Some(200), "the answer carried a token");
    assert_eq!(*learned, 0);
    assert!(!*held, "no token was stored fresh after the login");
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1, "the POST fetched");
    assert_eq!(after.1 - before.1, 0, "no stale token went out");
}

/// bn-20g8: an answer for a session that was removed and made again under
/// its name is not learned (it fails closed).
#[test]
fn an_answer_of_a_recreated_session_is_not_learned() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(39, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let old = ctl
            .sender
            .prepare(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice()),
            )
            .await
            .expect("prepare");
        let sessions = ctl.sessions.clone();
        ctl.sessions.set_before_learn_hook(Some(Arc::new(move || {
            if sessions.remove(&alice_name()) {
                sessions.insert(alice());
            }
        })));
        let old = ctl.sender.send_prepared(&cx, old).await.expect("old send");
        ctl.sessions.set_before_learn_hook(None);
        let any = ctl
            .sessions
            .with(&alice_name(), |s| s.csrf.fresh("csrftoken").is_some())
            .expect("alice again");
        (status(&old), old.csrf.learned, any)
    });
    assert_eq!(ran.out, (Some(200), 0, false));
}

/// bn-20g8: a retry carries the first send's whole stamp, incarnation
/// included. The first send's stamp is taken, the session is removed and
/// made again, and the retry (sent as that stamp, as the sender sends every
/// retry) teaches the new session nothing. The stamp builder drives this,
/// not a real retry: an unknown-outcome retry that crosses a removal cannot
/// be made deterministic on the peer fault API.
#[test]
fn a_retry_across_a_removed_and_recreated_session_learns_nothing() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(40, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let first = ctl.sessions.stamp_now(&alice_name()).expect("stamp");
        assert!(ctl.sessions.remove(&alice_name()));
        ctl.sessions.insert(alice());
        let retry = ctl
            .sender
            .send(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/login", &[], None), as_alice())
                    .with_options(SendOptions::default().learn_as(first)),
            )
            .await
            .expect("retry");
        let held = ctl
            .sessions
            .with(&alice_name(), |s| s.csrf.fresh("csrftoken").is_some())
            .expect("alice again");
        (status(&retry), retry.csrf.learned, held)
    });
    assert_eq!(ran.out, (Some(200), 0, false));
}

// ---- bn-20g8: a replacement from outside is a new life ----------------------------

/// The store row as a command left it (`sessions capture NAME --replace`):
/// what the engine reads again at `invalidate`.
struct Row(std::sync::Mutex<Option<Session>>);

impl teapot_engine::sessions::Persist for Row {
    fn save(&self, _: &Session, _: bool) -> Result<bool, String> {
        Ok(true)
    }
    fn learned(
        &self,
        _: &SessionName,
        _: &[teapot_engine::sessions::JarChange],
        _: Option<OffsetDateTime>,
    ) -> Result<bool, String> {
        Ok(true)
    }
    fn remove(&self, _: &SessionName) -> Result<(), String> {
        Ok(())
    }
    fn load(&self, _: &SessionName) -> Result<Option<Session>, String> {
        Ok(self.0.lock().expect("row").clone())
    }
    fn default_session(&self) -> Result<Option<SessionRef>, String> {
        Ok(None)
    }
}

/// A command replaces alice's credentials in the store (a header, or a
/// cookie that is not the app's sign-in) and says so.
fn replace_from_outside(sessions: &Sessions, with_header: bool) {
    let mut row = sessions.with(&alice_name(), Clone::clone).expect("alice");
    if with_header {
        row.set_header(
            teapot_core::session::ExtraHeader::new("X-Api-Key", Secret::new("k2")).expect("header"),
        )
        .expect("set");
    } else {
        let at = teapot_core::cookie::CookieRequest::new("http", APP.as_bytes(), b"/")
            .expect("cookie request");
        row.jar
            .set_cookie(b"theme=dark; Path=/", &at, fixed_time())
            .expect("cookie");
    }
    sessions.persist_with(Arc::new(Row(std::sync::Mutex::new(Some(row)))));
    sessions.invalidate(Some(&alice_name()));
}

/// A fresh token, then `sessions capture --replace` (a new header): the
/// token is spent, and the next POST fetches its source page.
#[test]
fn a_replacement_from_outside_spends_the_token_and_the_next_post_refetches() {
    let _turn = crate::testbed_spa::turn();
    let before = counters();
    let ran = run(41, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let fresh = !spent(&ctl);
        replace_from_outside(&ctl.sessions, true);
        let after = spent(&ctl);
        let post = profile_post(&cx, &ctl).await;
        (fresh, after, post)
    });
    let after = counters();
    let (fresh, spent_after, post) = &ran.out;
    assert!(*fresh && *spent_after);
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1, "one source fetch");
    assert_eq!(after.1 - before.1, 0);
}

/// `sessions capture --replace` that captured the very same credential bytes:
/// the row is written as a new life (`save_new_life` moves its login
/// generation past the engine's), nothing else differs.
fn recapture_same_bytes(sessions: &Sessions) {
    let mut row = sessions.with(&alice_name(), Clone::clone).expect("alice");
    let stored = row.login_generation;
    teapot_store::sessions::begin_new_life(&mut row, stored);
    sessions.persist_with(Arc::new(Row(std::sync::Mutex::new(Some(row)))));
    sessions.invalidate(Some(&alice_name()));
}

/// The same recapture made while no engine held the session (offline, or a
/// cold start): the session leaves memory, the row is written as a new life,
/// and the engine loads it as written, with no entry to compare against.
fn recapture_cold(sessions: &Sessions, change_credentials: bool) {
    let mut row = sessions.with(&alice_name(), Clone::clone).expect("alice");
    sessions.persist_with(Arc::new(Row(std::sync::Mutex::new(None))));
    sessions.invalidate(Some(&alice_name()));
    assert!(
        sessions.with(&alice_name(), |_| ()).is_none(),
        "alice left memory"
    );
    if change_credentials {
        row.set_header(
            teapot_core::session::ExtraHeader::new("X-Api-Key", Secret::new("k3")).expect("header"),
        )
        .expect("set");
    }
    let stored = row.login_generation;
    teapot_store::sessions::begin_new_life(&mut row, stored);
    sessions.persist_with(Arc::new(Row(std::sync::Mutex::new(Some(row)))));
    sessions.invalidate(Some(&alice_name()));
}

/// A command's capture of alice (bn-20g8), written straight to the store as
/// `sessions capture` writes it, while the engine's write-behind of her row
/// still waits: the same bytes as stored, a new life. Its generation.
fn capture_behind_the_engine(ctl: &Ctl) -> u64 {
    ctl.capture
        .run_on_writer(|conn, _, _, _| {
            let row = teapot_store::sessions::load(conn, &alice_name())
                .expect("load")
                .expect("alice's row");
            teapot_store::writer::WriterJobOutcome::no_flow_change(
                teapot_store::sessions::save_new_life(conn, &row).expect("new life"),
            )
        })
        .expect("writer")
}

/// alice's row as a cold start would load it.
fn stored_alice(ctl: &Ctl) -> Session {
    ctl.capture
        .run_on_writer(|conn, _, _, _| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(
                teapot_store::sessions::load(conn, &alice_name())
                    .expect("load")
                    .expect("alice's row"),
            )
        })
        .expect("writer")
}

/// The reviewer's ordering (bn-20g8 round 5): the engine holds a fresh token
/// in a write it has not made yet; a capture commits a new life in the
/// store; then the delayed write runs; then the engine stops before any
/// repair. The delayed write is of the old life, so the store refuses it:
/// the row a restart loads keeps the new life and no fresh token, and the
/// stale copy leaves memory. Both write kinds: the write that follows the
/// login, and a learned-token write over a row already flushed.
#[test]
fn a_write_queued_before_a_capture_never_lands_on_the_new_life() {
    for (seed, flushed_first) in [(48, false), (49, true)] {
        let _turn = crate::testbed_spa::turn();
        let ran = run(seed, move |cx, ctl| async move {
            login(&cx, &ctl).await;
            if flushed_first {
                // The login's row is written; a later page teaches a new
                // token, which waits as a learned-token write.
                ctl.sessions.flush();
                let page = ctl
                    .sender
                    .send(
                        &cx,
                        SessionRequest::new(
                            send(APP, "GET", "/app/profile", &[], None),
                            as_alice(),
                        ),
                    )
                    .await
                    .expect("profile page");
                assert_eq!(status(&page), Some(200));
            }
            let fresh_in_memory = !spent(&ctl);
            let generation = capture_behind_the_engine(&ctl);
            // The delayed write-behind, after the capture committed.
            ctl.sessions.flush();
            let left_memory = ctl.sessions.with(&alice_name(), |_| ()).is_none();
            // A restart here, before any repair flush, loads this.
            let row = stored_alice(&ctl);
            (fresh_in_memory, generation, left_memory, row)
        });
        let (fresh_in_memory, generation, left_memory, row) = &ran.out;
        assert!(
            *fresh_in_memory,
            "flushed first {flushed_first}: the engine held a fresh token"
        );
        assert!(
            *left_memory,
            "flushed first {flushed_first}: the stale copy left memory"
        );
        assert_eq!(
            row.login_generation, *generation,
            "flushed first {flushed_first}"
        );
        assert!(
            row.csrf.fresh("csrftoken").is_none(),
            "flushed first {flushed_first}: the old life's token came back"
        );
        // And the teardown wrote nothing of the old life either.
        let end = ran
            .sessions
            .iter()
            .find(|s| s.name == alice_name())
            .expect("alice at the end");
        assert_eq!(
            end.login_generation, *generation,
            "flushed first {flushed_first}"
        );
        assert!(
            end.csrf.fresh("csrftoken").is_none(),
            "flushed first {flushed_first}"
        );
    }
}

/// A recapture the engine did not see happen (offline or before a start),
/// with the same or changed credentials: the row it loads holds no fresh
/// token of the old life, so the first POST fetches its source.
#[test]
fn a_cold_recapture_leaves_no_fresh_token_and_the_first_post_refetches() {
    for (seed, change) in [(46, false), (47, true)] {
        let _turn = crate::testbed_spa::turn();
        let ran = run(seed, move |cx, ctl| async move {
            login(&cx, &ctl).await;
            let fresh = !spent(&ctl);
            recapture_cold(&ctl.sessions, change);
            let after = spent(&ctl);
            let post = profile_post(&cx, &ctl).await;
            (fresh, after, post)
        });
        let (fresh, spent_after, post) = &ran.out;
        assert!(*fresh && *spent_after, "change {change}");
        assert_eq!(status(post), Some(303), "change {change}: {post:?}");
        assert_eq!(
            source_flows(&ran.flows).len(),
            1,
            "change {change}: one source fetch"
        );
    }
}

/// A recapture with identical credentials is a new life too: the fresh
/// token is spent and the next POST fetches its source page.
#[test]
fn a_recapture_with_the_same_credentials_spends_the_token_and_the_next_post_refetches() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(44, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let fresh = !spent(&ctl);
        recapture_same_bytes(&ctl.sessions);
        let after = spent(&ctl);
        let post = profile_post(&cx, &ctl).await;
        (fresh, after, post)
    });
    let (fresh, spent_after, post) = &ran.out;
    assert!(*fresh && *spent_after);
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1, "one source fetch");
}

/// An answer on its way across a same-bytes recapture learns nothing.
#[test]
fn an_answer_paused_across_a_same_bytes_recapture_learns_nothing() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(45, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let old = ctl
            .sender
            .prepare(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice()),
            )
            .await
            .expect("prepare");
        let sessions = ctl.sessions.clone();
        ctl.sessions.set_before_learn_hook(Some(Arc::new(move || {
            recapture_same_bytes(&sessions);
        })));
        let old = ctl.sender.send_prepared(&cx, old).await.expect("old send");
        ctl.sessions.set_before_learn_hook(None);
        let held = !spent(&ctl);
        (status(&old), old.csrf.learned, held)
    });
    let (old_status, learned, held) = &ran.out;
    assert_eq!(*old_status, Some(200));
    assert_eq!(*learned, 0);
    assert!(!*held);
}

/// A replacement of the cookies alone counts too.
#[test]
fn a_cookie_replacement_from_outside_spends_the_token_too() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(42, |cx, ctl| async move {
        login(&cx, &ctl).await;
        replace_from_outside(&ctl.sessions, false);
        profile_post(&cx, &ctl).await
    });
    let post = &ran.out;
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1, "one source fetch");
}

/// An answer on its way across the replacement learns nothing; the next POST
/// fetches.
#[test]
fn an_answer_paused_across_a_replacement_learns_nothing() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(43, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let old = ctl
            .sender
            .prepare(
                &cx,
                SessionRequest::new(send(APP, "GET", "/app/profile", &[], None), as_alice()),
            )
            .await
            .expect("prepare");
        let sessions = ctl.sessions.clone();
        ctl.sessions.set_before_learn_hook(Some(Arc::new(move || {
            replace_from_outside(&sessions, true);
        })));
        let old = ctl.sender.send_prepared(&cx, old).await.expect("old send");
        ctl.sessions.set_before_learn_hook(None);
        let held = !spent(&ctl);
        let post = profile_post(&cx, &ctl).await;
        (status(&old), old.csrf.learned, held, post)
    });
    let (old_status, learned, held, post) = &ran.out;
    assert_eq!(*old_status, Some(200));
    assert_eq!(*learned, 0);
    assert!(!*held);
    assert_eq!(status(post), Some(303), "{post:?}");
    assert_eq!(source_flows(&ran.flows).len(), 1);
}
