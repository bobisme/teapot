//! Lab tests of bn-32p3 (M4, notes/m4-layout.md): the HTTP crawl of the
//! testbed with and without a session; logout and delete links never
//! requested (peer counters); `--max-requests` and `teapot stop`; and the
//! hostile origin (a million links, a 50 MiB body, a sitemap index that
//! names itself, a redirect loop), each ending within its budgets and
//! saying what was cut.
//!
//! bn-1lsm: the retry rules in the crawl. An act-then-drop `GET` sent
//! exactly twice (peer counter), linked and tagged, then failed; alice
//! expired at the peer in the middle of a crawl (one more login, the crawl
//! goes on); a login that does not log in (the crawl ends, the session
//! paused, the units exact). alice's login macro is the testbed's form,
//! run by `MacroLogin` (the macro runner, no Lua).
//!
//! The crawl runs as the engine runs it: `crawl::http::run_in_job` in a job
//! of `Jobs`, every request through `SessionSend` over the replay client
//! (a real pass file, the stop path, the window, a metered allocator, the
//! connector, a real store). The testbed's state is one per process: these
//! tests take the same turn as `testbed_spa.rs` and read counter
//! differences.

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use hallpass::StateDir;
use serde_json::json;
use teapot_api::commands::crawl::{CrawlReport, CrawlSettings};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_core::crawl::Options;
use teapot_core::flow::{
    Destination, Flow, FlowId, Headers, HttpVersion, Origin, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::html::Url;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    LoggedOutRule, MacroName, OriginPattern, Secret, SecretName, Session, SessionName, SessionRef,
};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::crawl::http::{CrawlEnv, CrawlFailure, CrawlPlan, Live, blank, run_in_job};
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobOutcome, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::macros::run::SecretSource;
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::login::MacroLogin;
use teapot_engine::sessions::sender::{RELOGIN_RETRY_TAG, RETRY_UNKNOWN_TAG};
use teapot_engine::sessions::{SessionRequest, SessionSend, SessionSent, Sessions, WriterPersist};
use teapot_engine::stop::{StopController, StopReason};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{Peer, PeerConn};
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
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::Recorder;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// The hostile origin: in scope, on the pass.
const HOSTILE: &str = "hostile.example.test";
const HOSTILE_IP: &str = "192.0.2.30";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 5_000;
const MAX_STEPS: u64 = 50_000_000;
const TRACE: usize = 1 << 20;
/// A fixed time for the session rows (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;
/// The crawls' time budget, in virtual time.
const MAX_TIME: Duration = Duration::from_secs(3_600);

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope() -> Scope {
    let mut s = Scope::default();
    for text in [APP, HOSTILE] {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

fn resolver() -> ScriptedResolver {
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(HOSTILE, [Step::answer(ip(HOSTILE_IP))])
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "crawl-lab"
name = "crawl lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    for (i, ip) in [APP_IP, HOSTILE_IP].iter().enumerate() {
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

/// Big scratch goes under the target directory, never `/tmp` (RAM).
fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir")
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
        let tmp = scratch();
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("crawl-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 512 * 1024 * 1024,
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

// ---- the hostile origin ------------------------------------------------------------

/// Links on `/many`.
const MANY_LINKS: usize = 1_000_000;
/// Bytes of `/big`.
const BIG_BYTES: usize = 50 * 1024 * 1024;

static MANY: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut page = String::with_capacity(MANY_LINKS * 24);
    page.push_str("<html><body>");
    for i in 0..MANY_LINKS {
        let _ = write!(page, "<a href=\"/m{i}\">.</a>");
    }
    page.push_str("</body></html>");
    page.into_bytes()
});

static BIG: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut page = b"<html><body><a href=\"/after-big\">x</a><p>".to_vec();
    page.resize(BIG_BYTES, b'a');
    page
});

fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    let _ = write!(head, "Content-Length: {}\r\n\r\n", body.len());
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn html(body: &str) -> Vec<u8> {
    response("200 OK", &[("Content-Type", "text/html")], body.as_bytes())
}

fn xml(body: &str) -> Vec<u8> {
    response(
        "200 OK",
        &[("Content-Type", "application/xml")],
        body.as_bytes(),
    )
}

fn redirect(to: &str) -> Vec<u8> {
    response("302 Found", &[("Location", to)], b"")
}

/// What the hostile origin answers for `target`.
fn hostile(target: &str) -> Vec<u8> {
    let base = format!("http://{HOSTILE}");
    match target {
        "/many" => response("200 OK", &[("Content-Type", "text/html")], &MANY),
        "/big" => response("200 OK", &[("Content-Type", "text/html")], &BIG),
        "/robots.txt" => response(
            "200 OK",
            &[("Content-Type", "text/plain")],
            format!("User-agent: *\nSitemap: {base}/sitemap.xml\n").as_bytes(),
        ),
        // An index that names itself, and a chain of indexes, each naming
        // the next and itself.
        "/sitemap.xml" => xml(&format!(
            "<sitemapindex><sitemap><loc>{base}/sitemap.xml</loc></sitemap>\
             <sitemap><loc>{base}/sitemap-1.xml</loc></sitemap></sitemapindex>"
        )),
        "/loop/a" => redirect("/loop/b"),
        "/loop/b" => redirect("/loop/a"),
        _ => {
            if let Some(n) = target
                .strip_prefix("/sitemap-")
                .and_then(|t| t.strip_suffix(".xml"))
                .and_then(|n| n.parse::<u32>().ok())
            {
                return xml(&format!(
                    "<sitemapindex><sitemap><loc>{base}/sitemap-{n}.xml</loc></sitemap>\
                     <sitemap><loc>{base}/sitemap-{}.xml</loc></sitemap></sitemapindex>",
                    n + 1
                ));
            }
            if let Some(n) = target
                .strip_prefix("/r/")
                .and_then(|n| n.parse::<u64>().ok())
            {
                return redirect(&format!("/r/{}", n + 1));
            }
            html("<html><body>nothing here</body></html>")
        }
    }
}

/// Reads one request head (at most 64 KiB) and answers it, then closes.
async fn serve_hostile(_cx: Cx, conn: PeerConn) {
    let mut stream = conn.stream;
    let mut head = Vec::new();
    let mut chunk = [0_u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head);
    let target = text
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("/")
        .to_owned();
    let answer = hostile(&target);
    for part in answer.chunks(64 * 1024) {
        if stream.write_all(part).await.is_err() {
            return;
        }
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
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
    jobs: Jobs,
    scope: ScopeSnapshot,
    stop: StopController,
    records: Arc<MemoryRecords>,
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    /// Units used by the run.
    units: u64,
    /// Requests the testbed read (its recorder).
    peer: u64,
}

/// Serves the testbed at `ip`:80 on the virtual network.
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

// ---- alice's login macro (bn-1lsm) -----------------------------------------------

/// The testbed's password for alice.
const PASSWORD: &str = "alice-pass-1";
/// alice's login macro.
const LOGIN: &str = "login-alice";
/// alice's logged-out rule once she has a login: `/app/api/me` answers
/// `401`, a page of the account area redirects to the sign-in page.
const RULE: &str = "status:401 or (status:3xx and res.header:location=\"/app/login\")";

/// The testbed's login form: the page (its single-use token), then the
/// `POST`, as `sessions login` records it.
fn login_macro() -> teapot_core::macros::Macro {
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
]
body = {{ text = "username=alice&password={{{{secret:alice.password}}}}&csrf_token={{{{login_csrf}}}}&next=/app/account" }}
"#
    );
    teapot_store::macros::parse(
        LOGIN,
        Path::new("lab.toml"),
        &text,
        &teapot_store::export::redact::Redactor::standard(),
    )
    .expect("macro")
    .mac
}

/// alice's one secret, `password`.
struct Password(&'static str);

impl SecretSource for Password {
    fn secret(&self, session: &SessionName, name: &SecretName) -> Result<Option<Secret>, String> {
        Ok((session.as_str() == "alice" && name.as_str() == "password")
            .then(|| Secret::new(self.0)))
    }
}

/// Gives alice her login macro and [`RULE`].
fn with_login(ctl: &Ctl) {
    ctl.sender
        .sessions()
        .update(&alice_name(), |s| {
            s.logged_out = Some(LoggedOutRule::new(RULE).expect("rule"));
            s.login = Some(MacroName::new(LOGIN).expect("macro name"));
        })
        .expect("alice");
}

fn run<T, F, Fut>(seed: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    run_as(seed, PASSWORD, scenario)
}

/// [`run`], with `password` as alice's secret for her login macro (used
/// only when the scenario gives her one, [`with_login`]).
#[allow(
    clippy::too_many_lines,
    reason = "the engine's parts built in order, as in the other lab files"
)]
fn run_as<T, F, Fut>(seed: u64, password: &'static str, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let recorder = Recorder::new();
    let peer = recorder.clone();
    let net = VirtualNet::new();
    let _hostile = net.peer(sock(HOSTILE_IP, 80), Peer::handler(serve_hostile));
    let store = Store::start();
    let capture = store.handle();
    let dir = scratch();
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let config: PathBuf = dir.path().join("config.toml");
    capture
        .run_on_writer(|conn, _, _, _| {
            teapot_store::sessions::create(conn, &alice()).expect("create");
        })
        .expect("writer");
    let sessions = Sessions::new(clock.clone());
    sessions.load([alice()]);
    sessions.persist_with(Arc::new(WriterPersist::new(capture.clone(), config)));
    let lab = Lab::new("crawl-http")
        .workers(2)
        .max_steps(MAX_STEPS)
        // A body of 50 MiB is many reads, each one traced.
        .trace_capacity(TRACE)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let mut origins = vec![spawn_testbed(&cx, &net, APP_IP, recorder)];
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
                records: records.clone(),
                challenge_host_limit: 3,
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
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            });
            let sender = SessionSend::new(client, sessions.clone());
            sender.attach_login(Arc::new(MacroLogin::new(
                vec![login_macro()],
                Password(password),
                jobs.clone(),
                clock,
            )));
            let ctl = Ctl {
                sender,
                jobs,
                scope: gate.scope().clone(),
                stop,
                records,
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
            (out, CEILING - units.left().expect("metered"))
        });
    let (out, units) = lab.output;
    let flows = store.finish();
    drop(dir);
    Ran {
        out,
        flows,
        units,
        peer: peer.request_count(),
    }
}

// ---- requests ----------------------------------------------------------------------

fn send(method: &str, target: &str, body: Option<&str>) -> Replay {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    if body.is_some() {
        headers.push("Content-Type", "application/x-www-form-urlencoded");
    }
    let request = Request {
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
    };
    Replay::replay(
        Message::Request {
            request: Box::new(request),
            body: body.map(|b| b.as_bytes().to_vec()),
        },
        Destination {
            scheme: Scheme::Http,
            host: APP.to_owned(),
            port: 80,
        },
        None,
    )
}

fn as_alice() -> Option<SessionRef> {
    Some(SessionRef::Named(alice_name()))
}

fn status(sent: &SessionSent) -> Option<u16> {
    sent.replayed.hops.first().and_then(|h| h.status)
}

/// Logs alice in through the session (her token and cookie learned).
async fn login(cx: &Cx, ctl: &Ctl) {
    let page = ctl
        .sender
        .send(
            cx,
            SessionRequest::new(send("GET", "/app/login", None), as_alice()),
        )
        .await
        .expect("login page");
    assert_eq!(status(&page), Some(200));
    let post = send(
        "POST",
        "/app/login",
        Some("username=alice&password=alice-pass-1&csrf_token=stale&next=%2Fapp%2Faccount"),
    );
    let sent = ctl
        .sender
        .send(cx, SessionRequest::new(post, as_alice()))
        .await
        .expect("login");
    assert_eq!(status(&sent), Some(302), "{sent:?}");
}

// ---- the crawl ---------------------------------------------------------------------

struct Crawled {
    report: CrawlReport,
    failure: Option<CrawlFailure>,
    outcome: JobOutcome,
}

fn settings(max_requests: u64) -> CrawlSettings {
    CrawlSettings {
        mode: "http".to_owned(),
        max_requests,
        max_time_secs: MAX_TIME.as_secs(),
        depth: 5,
        max_pages: 10_000,
        rate: None,
        forms: "get".to_owned(),
        robots: "list".to_owned(),
    }
}

/// Crawls from `seed` as `session` in a job of at most `max_requests`, as
/// `crawl start` does.
async fn crawl(
    cx: &Cx,
    ctl: &Ctl,
    seed: &str,
    session: Option<SessionRef>,
    max_requests: u64,
) -> Crawled {
    let mut spec = JobSpec::new("crawl", json!({ "seeds": [seed] }))
        .max_requests(max_requests)
        .max_time(MAX_TIME);
    if let Some(s) = &session {
        spec = spec.session(s.as_str());
    }
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    let id = job.id().0;
    let used = SessionUsed {
        name: session.as_ref().map(|s| s.as_str().to_owned()),
        source: SessionSource::Flag,
    };
    let live = Live::register(
        id,
        blank(
            used,
            vec![seed.to_owned()],
            settings(max_requests),
            "teapot sitemap show".to_owned(),
        ),
    );
    let env = CrawlEnv {
        sender: &ctl.sender,
        scope: &ctl.scope,
    };
    let plan = CrawlPlan {
        seeds: vec![(Url::parse(seed).expect("seed"), None)],
        options: Options::default(),
        session,
    };
    let (report, failure) = Box::pin(run_in_job(cx, &env, &job.job_ref(), plan, &live)).await;
    let stored = serde_json::to_value(&report).expect("json");
    let outcome = match &failure {
        Some(f) => job.fail(&f.reason, &f.message, stored),
        None => job.finish(stored),
    };
    Live::unregister(id);
    Crawled {
        report,
        failure,
        outcome,
    }
}

fn path_of(flow: &Flow) -> String {
    flow.request
        .line
        .as_ref()
        .map_or_default(|l| String::from_utf8_lossy(&l.target.0).into_owned())
}

fn crawl_paths(flows: &[Flow]) -> Vec<String> {
    flows
        .iter()
        .filter(|f| f.origin == Origin::Crawl)
        .map(path_of)
        .collect()
}

fn skipped(report: &CrawlReport, reason: &str) -> u64 {
    report
        .skipped
        .iter()
        .find(|s| s.reason == reason)
        .map_or(0, |s| s.count)
}

// ---- the tests ---------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one authenticated crawl, and every property the bone asks of it"
)]
fn as_alice_the_crawl_reads_the_account_area_and_never_requests_logout_or_delete() {
    let _turn = crate::testbed_spa::turn();
    let before = (state::counter("logout"), state::counter("account_delete"));
    let ran = run(1, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let crawled = crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/account"),
            as_alice(),
            400,
        )
        .await;
        let row = ctl.records.get(crawled.outcome.id).expect("row");
        (crawled, row)
    });
    let after = (state::counter("logout"), state::counter("account_delete"));
    let (crawled, row) = &ran.out;
    let report = &crawled.report;
    assert!(crawled.failure.is_none(), "{:?}", crawled.failure);
    assert_eq!(crawled.outcome.state.as_str(), "completed", "{report:#?}");
    // The safety property, at the peer: nothing reached logout or delete.
    assert_eq!(after, before, "logout or delete was requested");
    let paths = crawl_paths(&ran.flows);
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("logout") || p.contains("delete")),
        "{paths:#?}"
    );
    // Both are listed as avoided, with the word that matched.
    let avoided: Vec<(&str, &str)> = report
        .avoided
        .iter()
        .map(|a| (a.url.as_str(), a.rule.as_str()))
        .collect();
    assert!(
        avoided
            .iter()
            .any(|(u, r)| u.ends_with("/app/logout") && *r == "logout"),
        "{avoided:?}"
    );
    assert!(
        avoided
            .iter()
            .any(|(u, r)| u.ends_with("/app/account/delete") && *r == "delete"),
        "{avoided:?}"
    );
    assert!(report.avoided_count >= 2);
    // The authenticated area was read as alice.
    for page in [
        "/app/account",
        "/app/account/settings",
        "/app/messages",
        "/app/profile",
        "/app/api/me",
        "/app/spa",
        "/app/spa/app.js",
        "/robots.txt",
        "/sitemap.xml",
    ] {
        assert!(
            paths.iter().any(|p| p == page),
            "{page} not crawled: {paths:#?}"
        );
    }
    // The POST profile form is not sent with --forms get.
    assert!(
        !ran.flows
            .iter()
            .filter(|f| f.origin == Origin::Crawl)
            .any(|f| f
                .request
                .line
                .as_ref()
                .is_some_and(|l| l.method.0 == b"POST")),
        "a POST was sent"
    );
    assert_eq!(report.state_changing, 0);
    assert!(skipped(report, "post-form") >= 1, "{:?}", report.skipped);
    // robots.txt is read, not obeyed: its Disallow path is listed.
    assert!(
        skipped(report, "robots-disallowed") >= 1,
        "{:?}",
        report.skipped
    );
    // Every crawl flow is the job's, with the linking page as parent.
    let crawled_flows: Vec<&Flow> = ran
        .flows
        .iter()
        .filter(|f| f.origin == Origin::Crawl)
        .collect();
    assert_eq!(crawled_flows.len() as u64, crawled.outcome.counters.sent);
    assert!(crawled_flows.iter().filter(|f| f.parent.is_some()).count() >= 5);
    assert_eq!(
        ran.units,
        2 + crawled.outcome.counters.sent,
        "login + crawl"
    );
    assert_eq!(
        report.pages + report.failed + report.blocked,
        crawled.outcome.counters.sent
    );
    // The job row carries the scope and the pass.
    assert_eq!(row.job.kind, "crawl");
    assert_eq!(row.job.session.as_deref(), Some("alice"));
    let scope = row.job.scope.to_string();
    assert!(scope.contains(APP) && scope.contains(HOSTILE), "{scope}");
    let pass = row.job.pass.as_ref().expect("the pass on the row");
    assert_eq!(pass.id, "crawl-lab");
    assert_ne!(pass.digest, "");
}

#[test]
fn with_no_session_the_crawl_stays_public_and_reports_the_login_redirect() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(2, |cx, ctl| async move {
        crawl(&cx, &ctl, &format!("http://{APP}/app/account"), None, 200).await
    });
    let report = &ran.out.report;
    assert!(ran.out.failure.is_none());
    assert!(
        report
            .login_redirects
            .iter()
            .any(|r| r.from.ends_with("/app/account") && r.location.starts_with("/app/login")),
        "{:?}",
        report.login_redirects
    );
    let paths = crawl_paths(&ran.flows);
    for public in ["/app/home", "/app/about"] {
        assert!(paths.iter().any(|p| p == public), "{public}: {paths:#?}");
    }
    // Nothing of the account area was answered: no page linked from it.
    for private in ["/app/account/settings", "/app/api/me", "/app/spa"] {
        assert!(!paths.iter().any(|p| p == private), "{private}: {paths:#?}");
    }
}

#[test]
fn max_requests_stops_the_crawl_at_that_many_sends() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(3, |cx, ctl| async move {
        login(&cx, &ctl).await;
        crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/account"),
            as_alice(),
            5,
        )
        .await
    });
    assert_eq!(ran.out.outcome.counters.sent, 5);
    assert_eq!(ran.out.outcome.state.as_str(), "budget");
    assert_eq!(crawl_paths(&ran.flows).len(), 5);
    assert_eq!(ran.units, 2 + 5);
    assert!(ran.out.report.frontier > 0, "work was left");
}

#[test]
fn teapot_stop_ends_a_running_crawl() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(4, |cx, ctl| async move {
        login(&cx, &ctl).await;
        let stopper = ctl.clone();
        let watch = cx
            .spawn(move |scx| async move {
                // Stop once the crawl has read a few pages.
                for _ in 0..10_000 {
                    let pages = stopper
                        .jobs
                        .status()
                        .active
                        .first()
                        .map_or(0, |a| a.counters.sent);
                    if pages >= 3 {
                        stopper.stop.stop(StopReason::Operator, "teapot stop");
                        return true;
                    }
                    asupersync::time::sleep(scx.now(), Duration::from_millis(1)).await;
                }
                false
            })
            .expect("spawn");
        let crawled = crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/account"),
            as_alice(),
            400,
        )
        .await;
        let mut watch = watch;
        let sent_stop = watch.join(&cx).await.unwrap_or(false);
        (crawled, sent_stop)
    });
    let (crawled, sent_stop) = &ran.out;
    assert!(sent_stop, "the stop was sent");
    assert_eq!(
        crawled.outcome.state.as_str(),
        "stopped",
        "{:?}",
        crawled.outcome
    );
    assert!(
        crawled.outcome.counters.sent < 20,
        "{:?}",
        crawled.outcome.counters
    );
}

#[test]
fn the_first_logged_out_answer_ends_the_crawl_with_the_evidence() {
    let _turn = crate::testbed_spa::turn();
    let ran = run(10, |cx, ctl| async move {
        // alice has a rule and no cookie: her first answer is the login
        // redirect, which the rule matches.
        ctl.sender
            .sessions()
            .update(&alice_name(), |s| {
                s.logged_out = Some(
                    LoggedOutRule::new("status:3xx and res.header:location=\"/app/login\"")
                        .expect("rule"),
                );
            })
            .expect("alice");
        crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/account"),
            as_alice(),
            100,
        )
        .await
    });
    let failure = ran.out.failure.as_ref().expect("the crawl failed");
    assert_eq!(failure.reason, "session-logged-out");
    assert!(
        failure.message.contains("/app/account"),
        "{}",
        failure.message
    );
    assert_eq!(ran.out.outcome.state.as_str(), "failed");
    assert_eq!(
        ran.out.outcome.reason.as_deref(),
        Some("session-logged-out")
    );
    let seen = ran.out.report.logged_out.as_ref().expect("the evidence");
    assert_eq!(seen.status, Some(302));
    assert!(seen.flow.is_some());
    assert!(seen.url.ends_with("/app/account"));
    // Nothing after the first logged-out answer.
    assert_eq!(ran.out.outcome.counters.sent, 1);
}

// ---- bn-1lsm: the retry rules in the crawl -----------------------------------------

fn tagged(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

fn answer_status(flow: &Flow) -> Option<u16> {
    flow.response
        .as_ref()
        .and_then(|r| r.line.as_ref())
        .map(|l| l.status)
}

#[test]
fn an_unknown_outcome_get_is_sent_twice_linked_and_tagged_then_the_page_is_failed() {
    let _turn = crate::testbed_spa::turn();
    let before = state::counter("act_drop_get");
    let ran = run(11, |cx, ctl| async move {
        crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/api/act-drop"),
            None,
            50,
        )
        .await
    });
    // At the peer: the first and its one retry; the second unknown is final.
    assert_eq!(
        state::counter("act_drop_get") - before,
        2,
        "sent exactly twice"
    );
    let drops: Vec<&Flow> = ran
        .flows
        .iter()
        .filter(|f| path_of(f) == "/app/api/act-drop")
        .collect();
    assert_eq!(drops.len(), 2, "two flows");
    let (first, second) = (drops[0], drops[1]);
    assert!(drops.iter().all(|f| f.origin == Origin::Crawl));
    assert_eq!(second.parent, Some(first.id), "the retry is linked");
    assert!(tagged(second, RETRY_UNKNOWN_TAG), "the retry is tagged");
    assert!(!tagged(first, RETRY_UNKNOWN_TAG));
    assert_eq!(answer_status(second), None, "no answer the second time");
    let crawled = &ran.out;
    assert!(crawled.failure.is_none(), "{:?}", crawled.failure);
    assert_eq!(crawled.outcome.state.as_str(), "completed");
    let report = &crawled.report;
    assert_eq!(report.failed, 1, "the page is failed: {report:#?}");
    let retries = report.retries.as_ref().expect("retries");
    assert_eq!(retries.unknown_retried, 1);
    assert_eq!((retries.relogins, retries.relogin_retried), (0, 0));
    // The retry spent a unit of the crawl's job: every request the peer
    // read is one of the job's units.
    assert_eq!(crawled.outcome.counters.units, ran.peer);
    assert_eq!(ran.units, ran.peer);
    assert_eq!(report.units, crawled.outcome.counters.units);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one crawl with the session expired in it, and what the bone asks of it"
)]
fn a_session_expired_mid_crawl_costs_one_login_and_the_crawl_still_reads_the_account_area() {
    let _turn = crate::testbed_spa::turn();
    let expired_before = state::counter("session_expired");
    let ran = run(12, |cx, ctl| async move {
        with_login(&ctl);
        login(&cx, &ctl).await;
        let logins = state::counter("login_ok");
        let side = ctl.clone();
        let watch = cx
            .spawn(move |scx| async move {
                // Expire alice at the peer once the crawl has sent a few.
                for _ in 0..100_000 {
                    let sent = side
                        .jobs
                        .status()
                        .active
                        .first()
                        .map_or(0, |a| a.counters.sent);
                    if sent >= 3 {
                        let answer = Box::pin(side.sender.send(
                            &scx,
                            SessionRequest::new(send("POST", "/app/_expire", None), as_alice()),
                        ))
                        .await
                        .expect("expire");
                        return status(&answer);
                    }
                    asupersync::time::sleep(scx.now(), Duration::from_millis(1)).await;
                }
                None
            })
            .expect("spawn");
        let crawled = crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/account"),
            as_alice(),
            400,
        )
        .await;
        let mut watch = watch;
        let expire_status = watch.join(&cx).await.unwrap_or(None);
        (crawled, expire_status, state::counter("login_ok") - logins)
    });
    let (crawled, expired, more_logins) = &ran.out;
    assert_eq!(*expired, Some(200), "alice was expired");
    assert_eq!(state::counter("session_expired") - expired_before, 1);
    assert_eq!(*more_logins, 1, "exactly one more login at the peer");
    assert!(crawled.failure.is_none(), "{:?}", crawled.failure);
    assert_eq!(
        crawled.outcome.state.as_str(),
        "completed",
        "{:#?}",
        crawled.report
    );
    let report = &crawled.report;
    let retries = report.retries.as_ref().expect("retries");
    assert_eq!(retries.relogins, 1, "{retries:?}");
    assert_eq!(retries.relogin_retried, 1, "{retries:?}");
    // The one retry after the login: tagged, a crawl flow, answered.
    let again: Vec<&Flow> = ran
        .flows
        .iter()
        .filter(|f| tagged(f, RELOGIN_RETRY_TAG))
        .collect();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].origin, Origin::Crawl);
    assert_eq!(answer_status(again[0]), Some(200));
    // The authenticated area was still read as alice.
    let answered: Vec<String> = ran
        .flows
        .iter()
        .filter(|f| f.origin == Origin::Crawl && answer_status(f) == Some(200))
        .map(path_of)
        .collect();
    for page in [
        "/app/account",
        "/app/account/settings",
        "/app/messages",
        "/app/profile",
        "/app/api/me",
    ] {
        assert!(
            answered.iter().any(|p| p == page),
            "{page} not read: {answered:#?}"
        );
    }
    // The login's steps and the retry are units of the crawl's job: the
    // peer read the manual login (2), the expire (1) and the job's units.
    assert_eq!(ran.units, ran.peer);
    assert_eq!(crawled.outcome.counters.units, ran.peer - 3);
    assert_eq!(report.units, crawled.outcome.counters.units);
}

#[test]
fn a_login_that_does_not_log_in_ends_the_crawl_paused_after_the_page_the_login_and_one_retry() {
    let _turn = crate::testbed_spa::turn();
    let failed_before = state::counter("login_failed");
    let ok_before = state::counter("login_ok");
    let ran = run_as(13, "not-the-password", |cx, ctl| async move {
        with_login(&ctl);
        let crawled = crawl(
            &cx,
            &ctl,
            &format!("http://{APP}/app/account"),
            as_alice(),
            100,
        )
        .await;
        let paused = ctl
            .sender
            .sessions()
            .with(&alice_name(), Session::is_paused)
            .expect("alice");
        (crawled, paused)
    });
    let (crawled, paused) = &ran.out;
    assert_eq!(state::counter("login_failed") - failed_before, 1);
    assert_eq!(state::counter("login_ok"), ok_before);
    assert!(paused, "the session is paused");
    let failure = crawled.failure.as_ref().expect("the crawl failed");
    assert_eq!(failure.reason, "session-logged-out");
    assert!(failure.message.contains("paused"), "{}", failure.message);
    assert_eq!(crawled.outcome.state.as_str(), "failed");
    assert_eq!(
        crawled.outcome.reason.as_deref(),
        Some("session-logged-out")
    );
    let report = &crawled.report;
    let seen = report.logged_out.as_ref().expect("the evidence");
    assert!(seen.flow.is_some());
    assert!(seen.url.ends_with("/app/account"), "{}", seen.url);
    let retries = report.retries.as_ref().expect("retries");
    assert_eq!((retries.relogins, retries.relogin_retried), (1, 1));
    // Exactly: the page, the login's two steps, one retry; then nothing.
    assert_eq!(crawled.outcome.counters.units, 1 + 2 + 1);
    assert_eq!(ran.units, 4);
    assert_eq!(ran.peer, 4);
}

#[test]
fn a_million_links_are_read_up_to_the_page_cap_and_the_cut_is_reported() {
    let ran = run(5, |cx, ctl| async move {
        crawl(&cx, &ctl, &format!("http://{HOSTILE}/many"), None, 300).await
    });
    let report = &ran.out.report;
    assert!(ran.out.failure.is_none());
    assert!(ran.out.outcome.counters.sent <= 300);
    assert!(report.cut.bodies_cut >= 1, "{:?}", report.cut);
    assert!(
        report.cut.links_truncated >= 1 || report.cut.pages_cut >= 1,
        "{:?}",
        report.cut
    );
    // Not one request per link: shapes and siblings keep the frontier small.
    assert!(report.queued < 1_000, "{report:#?}");
}

#[test]
fn a_50_mib_body_is_read_to_its_cap_and_the_crawl_goes_on() {
    let ran = run(6, |cx, ctl| async move {
        crawl(&cx, &ctl, &format!("http://{HOSTILE}/big"), None, 50).await
    });
    let report = &ran.out.report;
    assert!(ran.out.failure.is_none());
    assert_eq!(ran.out.outcome.state.as_str(), "completed");
    assert!(report.cut.bodies_cut >= 1, "{:?}", report.cut);
    // The link at the start of the body was read.
    assert!(
        crawl_paths(&ran.flows).iter().any(|p| p == "/after-big"),
        "{:?}",
        crawl_paths(&ran.flows)
    );
}

#[test]
fn a_sitemap_index_that_names_itself_ends_at_the_index_depth() {
    let ran = run(7, |cx, ctl| async move {
        crawl(&cx, &ctl, &format!("http://{HOSTILE}/"), None, 100).await
    });
    let report = &ran.out.report;
    assert!(ran.out.failure.is_none());
    assert_eq!(
        ran.out.outcome.state.as_str(),
        "completed",
        "{:?} {report:#?} {:?}",
        ran.out.outcome,
        crawl_paths(&ran.flows)
    );
    let maps = crawl_paths(&ran.flows)
        .into_iter()
        .filter(|p| p.starts_with("/sitemap"))
        .count();
    assert!((1..=4).contains(&maps), "{maps} sitemaps fetched");
    assert!(
        skipped(report, "sitemap-depth") >= 1,
        "{:?}",
        report.skipped
    );
    assert!(skipped(report, "duplicate") >= 1, "{:?}", report.skipped);
}

#[test]
fn a_redirect_loop_ends_and_an_endless_chain_stops_at_its_shape_cap() {
    let looped = run(8, |cx, ctl| async move {
        crawl(&cx, &ctl, &format!("http://{HOSTILE}/loop/a"), None, 100).await
    })
    .out;
    let chain = run(9, |cx, ctl| async move {
        crawl(&cx, &ctl, &format!("http://{HOSTILE}/r/0"), None, 100).await
    })
    .out;
    for c in [&looped, &chain] {
        assert!(c.failure.is_none());
        assert_eq!(
            c.outcome.state.as_str(),
            "completed",
            "{:?} {:#?}",
            c.outcome,
            c.report
        );
        assert!(c.outcome.counters.sent < 100);
    }
    assert_eq!(looped.report.redirects, 2, "{:?}", looped.report);
    assert!(skipped(&looped.report, "duplicate") >= 1);
    // `/r/0 -> /r/1 -> ...` is one shape: it ends at the shape's cap (or
    // the depth, whichever comes first), not at the budget.
    assert!(
        skipped(&chain.report, "shape-seen") + skipped(&chain.report, "depth") >= 1,
        "{:?}",
        chain.report.skipped
    );
    assert!(chain.report.redirects >= 2 && chain.report.redirects <= 10);
}
