//! Lab tests of bn-241n (M4, notes/m4-layout.md), at byte-counting peers:
//! in-scope requests sent with origin crawl and the job id; off-scope,
//! off-pass (also with `pass.relay = allow`) and redirect-off-scope
//! requests refused and listed; Google own-traffic CONNECTs never dialled
//! and outside budgets; `job-budget` 403; job stop closes the listener.
//!
//! Every case runs the production listener loop (`listener::serve` with the
//! `Dispatcher`) for a real job (`Jobs::start`), opened with
//! `JobListener::serve_on` on a `VirtualNet` listener, next to a main
//! listener with the same connection context. Peers sit on every address a
//! case could reach, so a wrong dial shows (`VirtualNet::dials_to`); flows
//! are read back from a real store. The test client stands in for the
//! browser: it sends what a page would make the browser send, one request
//! per connection (a refusal closes the connection). Virtual time only.
//!
//! The job id on the flows (`flows.job`) waits for bn-wef0's
//! `CaptureEvent::Job` (seams in `jobs::listener` and `relay::http1`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::flow::connection::{Destination, Scheme};
use teapot_core::flow::{FlowId, Origin};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::browser::gate::CloseCause;
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::clearance::Clearances;
use teapot_engine::clearance::jobs::{CLEARANCE_SOLVE_TAG, JobCapture};
use teapot_engine::clock::SharedClock;
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::h2::driver::Limits;
use teapot_engine::jobs::listener::{JOB_ENDED, JobListener, MAX_CONNECTIONS, REFUSED_HEADER};
use teapot_engine::jobs::{
    JobHandle, JobRecords, JobSpec, JobState, Jobs, JobsParts, MemoryRecords,
};
use teapot_engine::jobs::{JobListenerStatus, JobOutcome};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::pipeline::stage::{
    RequestEdit, ResponseEdit, Stage, StageOutcome, StageSlot, Stages,
};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{ConnSel, End as NetEnd, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::sitemap::Builder;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const JOB: &str = "127.0.0.1:8090";

const APP: &str = "app.example.test";
const REDIR: &str = "redir.example.test";
const OFFPASS: &str = "offpass.example.test";
const THIRD: &str = "third.example.net";
const ACCOUNTS: &str = "accounts.google.com";
const ANDROID: &str = "android.clients.google.com";
/// Chromium's autofill server (bn-1cnz).
const AUTOFILL: &str = "content-autofill.googleapis.com";
const APP_IP: &str = "192.0.2.10";
/// bn-3rvui: a port of the app's address on the pass where nothing listens:
/// every connect to it is refused.
const DEAD_PORT: u16 = 8081;
const REDIR_IP: &str = "192.0.2.30";
const OFFPASS_IP: &str = "203.0.113.7";
const THIRD_IP: &str = "198.51.100.9";
const GOOGLE_IP: &str = "198.51.100.20";
/// A host whose answer is large, for a client that stops reading.
const BIG: &str = "big.example.test";
const BIG_IP: &str = "192.0.2.40";
const BIG_BODY: usize = 256 * 1024;
/// bn-32o40: a host whose every answer sets a session cookie and another.
const COOKIE: &str = "cookie.example.test";
const COOKIE_IP: &str = "192.0.2.50";
const SET_COOKIES: &[u8] = b"HTTP/1.1 200 OK\r\nset-cookie: sid=rotated-secret; Path=/; SameSite=Lax\r\nSet-Cookie: theme=dark; Path=/\r\nset-cookie2: old=1\r\ncontent-length: 2\r\n\r\nok";
/// bn-32o40 (review th-1nowxa round 2): a WebSocket origin whose handshake
/// answer sets a session cookie.
const WS: &str = "ws.example.test";
const WS_IP: &str = "192.0.2.60";
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_101: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSet-Cookie: sid=ws-secret; Path=/; SameSite=Lax\r\n\r\n";
/// A host whose lookup takes far longer than any case waits (bn-23vf).
const SLOW: &str = "slow.example.test";

/// Every case is small; this is a hang guard, not a measure.
const MAX_STEPS: u64 = 3_000_000;
/// Units the pass's `requests` ceiling starts with.
const CEILING: u64 = 100;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const REDIRECT: &[u8] =
    b"HTTP/1.1 302 Found\r\nlocation: http://third.example.net/next\r\ncontent-length: 0\r\n\r\n";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let entry = ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

/// The app, the redirector, the off-pass host and the Google hosts are in
/// scope; the third party is not.
fn default_scope() -> Scope {
    scope(&[
        APP, REDIR, OFFPASS, ACCOUNTS, ANDROID, AUTOFILL, BIG, COOKIE, WS,
    ])
}

// ---- the world ------------------------------------------------------------------

/// A peer on every address a case could reach, so a wrong dial shows.
fn world() -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    net.peer(sock(APP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(REDIR_IP, 80),
        Peer::http(HttpPeer::new().respond(REDIRECT)),
    );
    net.peer(
        sock(OFFPASS_IP, 80),
        Peer::http(HttpPeer::new().respond(OK)),
    );
    net.peer(sock(THIRD_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(sock(THIRD_IP, 443), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(GOOGLE_IP, 443),
        Peer::http(HttpPeer::new().respond(OK)),
    );
    net.peer(sock(GOOGLE_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    let mut big = format!("HTTP/1.1 200 OK\r\ncontent-length: {BIG_BODY}\r\n\r\n").into_bytes();
    big.resize(big.len() + BIG_BODY, b'x');
    net.peer(sock(BIG_IP, 80), Peer::http(HttpPeer::new().respond(big)));
    net.peer(
        sock(COOKIE_IP, 80),
        Peer::http(HttpPeer::new().respond(SET_COOKIES)),
    );
    net.peer(sock(WS_IP, 80), Peer::http(HttpPeer::new().respond(WS_101)));
    let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([ip(APP_IP)])])
        .script(REDIR, [Step::answer([ip(REDIR_IP)])])
        .script(OFFPASS, [Step::answer([ip(OFFPASS_IP)])])
        .script(THIRD, [Step::answer([ip(THIRD_IP)])])
        .script(ACCOUNTS, [Step::answer([ip(GOOGLE_IP)])])
        .script(ANDROID, [Step::answer([ip(GOOGLE_IP)])])
        .script(AUTOFILL, [Step::answer([ip(GOOGLE_IP)])])
        .script(BIG, [Step::answer([ip(BIG_IP)])])
        .script(COOKIE, [Step::answer([ip(COOKIE_IP)])])
        .script(WS, [Step::answer([ip(WS_IP)])])
        .script(
            SLOW,
            [Step::answer([ip(APP_IP)]).after(Duration::from_secs(3600))],
        );
    (net, resolver)
}

/// A pass listing the app, the redirector and (so the own-traffic rule is
/// what refuses them) the Google hosts' address; not the off-pass host or
/// the third party. A `requests` ceiling of [`CEILING`].
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "job-listener-lab"
name = "job listener lab"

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
ports = [80, 443, {DEAD_PORT}]
names = ["{APP}"]

[[destination]]
label = "redirector"
address = "{REDIR_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "google"
address = "{GOOGLE_IP}"
protocol = "tcp"
ports = [80, 443]

[[destination]]
label = "big"
address = "{BIG_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "cookie"
address = "{COOKIE_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "websocket"
address = "{WS_IP}"
protocol = "tcp"
ports = 80

[ceilings]
requests = {CEILING}
"#
    )
}

// ---- the store --------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
    changes: Arc<FlowChanges>,
}

#[derive(Default)]
struct FlowChanges(std::sync::Mutex<Vec<teapot_core::flow::FlowId>>);

impl teapot_store::queue::CommitWatch for FlowChanges {
    fn commits_changed(&self) {}
    fn flows_changed(&self, ids: &[teapot_core::flow::FlowId]) {
        self.0.lock().expect("changes").extend_from_slice(ids);
    }
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("job-listener-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                // /tmp is small: the lowest free-space floor, a small ceiling.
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
        let changes = Arc::new(FlowChanges::default());
        let watch: Arc<dyn teapot_store::queue::CommitWatch> = changes.clone();
        supervisor.handle().watch_commits(&watch);
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
            changes,
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// What the site-map follower folds from every stored flow (the batch
    /// behind `sitemap show` and `params list`): its nodes and parameters.
    fn sitemap(&self) -> (usize, usize) {
        let batch = Builder::open_read(&self.dir)
            .expect("builder")
            .next_batch(None)
            .expect("batch");
        (batch.nodes(), batch.params())
    }

    /// Stops the writer (every record committed) and reads every flow.
    fn flows(&mut self) -> Vec<FlowRow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT id, state, origin, provenance, parent, host, status, error, job \
                 FROM flows ORDER BY id",
            )
            .expect("prepare");
        let rows: Vec<(i64, FlowRow)> = stmt
            .query_map((), |r| {
                Ok((
                    r.get(0)?,
                    FlowRow {
                        id: u64::try_from(r.get::<_, i64>(0)?).expect("flow id"),
                        state: r.get(1)?,
                        origin: r.get(2)?,
                        provenance: r.get(3)?,
                        parent: r.get(4)?,
                        host: r.get(5)?,
                        status: r.get(6)?,
                        error: r.get(7)?,
                        job: r.get(8)?,
                        tags: Vec::new(),
                    },
                ))
            })
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut tags = conn
            .prepare("SELECT tag FROM flow_tags WHERE flow_id = ?1 ORDER BY tag")
            .expect("prepare");
        rows.into_iter()
            .map(|(id, mut row)| {
                row.tags = tags
                    .query_map([id], |r| r.get(0))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows");
                row
            })
            .collect()
    }
}

/// One flow as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRow {
    id: u64,
    state: String,
    origin: String,
    provenance: String,
    parent: Option<i64>,
    host: Option<String>,
    /// `flows.job`: the job it was sent for.
    job: Option<i64>,
    status: Option<i64>,
    error: Option<String>,
    tags: Vec<String>,
}

impl FlowRow {
    fn refused_with(&self, code: &str) -> bool {
        self.state == "error"
            && self
                .error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("refused ({code})")))
    }

    fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }
}

// ---- the engine ---------------------------------------------------------------------

type Ctx = ConnContext<ScriptedResolver, VirtualNet>;

/// What a scenario works with.
struct Ctl {
    net: VirtualNet,
    jobs: Jobs,
    stop: StopController,
    allocator: Allocator,
    ctx: Arc<Ctx>,
    listeners: OwnListeners,
    /// Trusts teapot's lab CA, as the job's browser does.
    client_tls: rustls::ClientConfig,
    pass: std::path::PathBuf,
}

/// teapot's CA and the origin's, made at the lab clock's base date (no task
/// yet), so the bytes repeat per seed (as relay.rs does).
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

impl Ctl {
    /// Starts a crawl job with a request budget of `max_requests` (and
    /// `max_time` when given) and opens its listener at [`JOB`].
    async fn start(
        &self,
        cx: &Cx,
        max_requests: u64,
        max_time: Option<Duration>,
    ) -> (JobHandle, JobListener) {
        let mut spec = JobSpec::new("crawl", json!({})).max_requests(max_requests);
        if let Some(t) = max_time {
            spec = spec.max_time(t);
        }
        let job = self.jobs.start(cx, spec).await.expect("job starts");
        let listener = JobListener::serve_on(
            &job,
            Origin::Crawl,
            &self.ctx,
            self.net.listen(addr(JOB)),
            ServeConfig {
                max_connections: 64,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            },
            None,
            None,
        )
        .expect("job listener");
        (job, listener)
    }

    /// bn-32o40: a browser visit's job as `session`, its listener bound to
    /// `sessions` (applied, as `JobListener::open` binds a visit's).
    async fn start_visit(
        &self,
        cx: &Cx,
        sessions: &teapot_engine::sessions::Sessions,
        session: Option<&str>,
    ) -> (JobHandle, JobListener) {
        let mut spec =
            JobSpec::new(teapot_api::commands::browser_visit::JOB_KIND, json!({})).max_requests(50);
        if let Some(name) = session {
            spec = spec.session(name);
        }
        let job = self.jobs.start(cx, spec).await.expect("job starts");
        let listener = JobListener::serve_on(
            &job,
            Origin::Crawl,
            &self.ctx,
            self.net.listen(addr(JOB)),
            ServeConfig {
                max_connections: 64,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            },
            Some(sessions),
            None,
        )
        .expect("job listener");
        (job, listener)
    }

    /// [`Ctl::start`] for a browser's listener: gated by `gate` (bn-3a3c).
    async fn start_gated(&self, cx: &Cx, gate: SandboxGate) -> (JobHandle, JobListener) {
        let spec = JobSpec::new("crawl", json!({})).max_requests(50);
        let job = self.jobs.start(cx, spec).await.expect("job starts");
        let listener = JobListener::serve_on(
            &job,
            Origin::Crawl,
            &self.ctx,
            self.net.listen(addr(JOB)),
            ServeConfig {
                max_connections: 64,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            },
            None,
            Some(gate),
        )
        .expect("job listener");
        (job, listener)
    }

    async fn start_clearance_solve(&self, cx: &Cx) -> (JobHandle, JobListener) {
        let job = self
            .jobs
            .start(
                cx,
                JobSpec::new("scan", json!({})).max_requests(100).solve(),
            )
            .await
            .expect("job starts");
        let capture = Arc::new(JobCapture::new(
            Clearances::memory(self.ctx.clock.clone()),
            Arc::new(BTreeMap::from([(
                "cloudflare".to_owned(),
                BTreeSet::from(["cf_clearance".to_owned()]),
            )])),
            Destination {
                scheme: Scheme::Https,
                host: APP.to_owned(),
                port: 443,
            },
            Some(FlowId(1)),
            "cloudflare".to_owned(),
            self.ctx.clock.monotonic(),
            teapot_engine::clearance::capture::CaptureCapability::issue()
                .expect("solve capability"),
        ));
        let listener = JobListener::serve_clearance_solve_on(
            &job,
            &self.ctx,
            self.net.listen(addr(JOB)),
            ServeConfig {
                max_connections: 64,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            },
            capture,
            None,
        )
        .expect("clearance solve listener");
        (job, listener)
    }

    fn job_client(&self) -> NetStream {
        self.net.client(addr(JOB)).expect("job client")
    }

    fn main_client(&self) -> NetStream {
        self.net.client(addr(PROXY)).expect("main client")
    }
}

struct Ran<T> {
    out: T,
    flows: Vec<FlowRow>,
    /// [`Store::sitemap`].
    sitemap: (usize, usize),
    net: VirtualNet,
    changes: Vec<teapot_core::flow::FlowId>,
}

/// Runs `scenario` with a pass (relay `allow`), `scope`, `[jobs]` `limits`
/// and a metered allocator; the main listener serves at [`PROXY`].
fn run<T, F, Fut>(seed: u64, scope: Scope, limits: JobLimits, scenario: F) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    run_with(seed, scope, limits, Stages::default(), scenario)
}

/// [`run`], with `stages` on every listener (the job's included).
fn run_with<T, F, Fut>(
    seed: u64,
    scope: Scope,
    limits: JobLimits,
    stages: Stages,
    scenario: F,
) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    run_full(seed, scope, limits, stages, None, scenario)
}

/// The ALPN protocols each TLS hello to the app offered, in order.
type Offers = Arc<std::sync::Mutex<Vec<Vec<Vec<u8>>>>>;

/// The app's certificate resolver, noting what each hello offered first.
#[derive(Debug)]
struct NoteOffers {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    offers: Offers,
}

impl rustls::server::ResolvesServerCert for NoteOffers {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let offered = hello
            .alpn()
            .map_or_default(|protocols| protocols.map(<[u8]>::to_vec).collect());
        self.offers.lock().expect("offers").push(offered);
        self.inner.resolve(hello)
    }
}

/// [`run_with`]; with `offers`, the app notes each hello's ALPN offer there.
#[allow(
    clippy::too_many_lines,
    reason = "the engine is built in start-up order, as scope_gate.rs does"
)]
fn run_full<T, F, Fut>(
    seed: u64,
    scope: Scope,
    limits: JobLimits,
    stages: Stages,
    offers: Option<Offers>,
    scenario: F,
) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let (net, resolver) = world();
    let pki = Pki::new(seed);
    let mut app_tls = pki
        .origin
        .server_config(APP, Variant::Valid)
        .expect("app tls");
    if let Some(offers) = offers {
        app_tls.cert_resolver = Arc::new(NoteOffers {
            inner: Arc::clone(&app_tls.cert_resolver),
            offers,
        });
    }
    net.peer(
        sock(APP_IP, 443),
        Peer::http(
            HttpPeer::new()
                .respond(OK)
                .tls(asupersync::tls::TlsAcceptor::new(app_tls)),
        ),
    );
    let store = Store::start();
    let capture = Some(store.handle());
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let lab_net = net.clone();
    let out = Lab::new("job listener")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let clock: SharedClock = LabClock::default().shared();
            let upstream_tls = UpstreamTls::new(
                clock.clone(),
                &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
            )
            .expect("upstream tls");
            let client_tls = pki.teapot.client_config().expect("client config");
            let pass = path.join("engagement.pass.toml");
            std::fs::write(&pass, pass_text()).expect("write pass");
            std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            let gate = load::open(
                Some(&PassLocation {
                    path: pass.clone(),
                    source: PassSource::Flag,
                }),
                GateSettings {
                    relay: RelayPolicy::Allow,
                    required: false,
                },
                clock.clone(),
            );
            gate.scope().replace(scope);
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(
                gate.clone(),
                stop.clone(),
                clock.clone(),
                RequestTime::default(),
            );
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(StateDir::new(
                    path.join("state").join("hallpass"),
                ))),
                SpendOn::Caller,
            );
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window,
                allocator: allocator.clone(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits,
                records: MemoryRecords::new() as Arc<dyn JobRecords>,
                challenge_host_limit: 3,
                challenge_solve: true,
            });
            let listeners = OwnListeners::new(vec![addr(PROXY)]);
            let mut ctx = ConnContext {
                capture,
                interception: Arc::new(Interception::default().with_http2(Some(Limits::default()))),
                minter: Arc::new(MinterSlot::new(pki.teapot.minter())),
                relay: RelayTimeouts {
                    upstream_response: Duration::from_secs(11),
                    upstream_idle: Duration::from_secs(13),
                    capture_give_up: Duration::from_secs(30),
                },
                allocator: allocator.clone(),
                stop: Some(stop.clone()),
                ..ConnContext::new(
                    clock,
                    Arc::new(resolver),
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: Duration::from_secs(9),
                        ..ConnSettings::new(HEADER_TIMEOUT, Duration::from_secs(120))
                    },
                )
            }
            .with_relay(RelayParts {
                shared: Some(listeners.clone()),
                tls: Some(upstream_tls),
                ..RelayParts::new(Arc::new(gate.clone()), vec![addr(PROXY)])
            });
            ctx.streaming.stages = stages;
            let ctx = Arc::new(ctx);
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let main = net.listen(addr(PROXY));
            let serve_ctx = Arc::clone(&ctx);
            let mut main_task = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve-main");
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
            let ctl = Ctl {
                net: net.clone(),
                jobs: jobs.clone(),
                stop,
                allocator,
                ctx,
                listeners,
                client_tls,
                pass,
            };
            let out = scenario(cx.clone(), ctl).await;
            // Every job ends before the run does.
            jobs.shutdown("the lab run is over");
            shutdown.shutdown();
            let report = main_task
                .join(&cx)
                .await
                .expect("serve task")
                .expect("serve");
            assert!(report.quiescent, "{report:?}");
            peers.stop(&cx).await;
            out
        })
        .output;
    let mut store = store;
    let flows = store.flows();
    let changes = store.changes.0.lock().expect("changes").clone();
    Ran {
        out,
        flows,
        sitemap: store.sitemap(),
        net,
        changes,
    }
}

// ---- the client -------------------------------------------------------------------

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    text.lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// Reads one response (head and a `Content-Length` body), or what came
/// before the end of the stream.
async fn read_response(stream: &mut NetStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(end) = find(&got, b"\r\n\r\n") {
            let want = end + 4 + content_length(&got[..end]);
            if got.len() >= want {
                got.truncate(want);
                break;
            }
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// One request on a new connection, the response.
async fn exchange(mut stream: NetStream, request: String) -> String {
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    read_response(&mut stream).await
}

/// [`exchange`] for a connection the listener may close before it reads:
/// the write may fail, and the answer is then empty.
async fn exchange_or_closed(mut stream: NetStream, request: String) -> String {
    if stream.write_all(request.as_bytes()).await.is_err() {
        return String::new();
    }
    read_response(&mut stream).await
}

fn get(url: &str) -> String {
    let host = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("host");
    format!("GET {url} HTTP/1.1\r\nhost: {host}\r\n\r\n")
}

fn connect(target: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n")
}

/// The refusal code a job listener's `403` carries in its header.
fn refused_code(response: &str) -> Option<String> {
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    response
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{REFUSED_HEADER}: ")))
        .map(str::to_owned)
}

// ---- bn-3a3c: the browser's sandbox gate -------------------------------------------

#[test]
fn a_closed_sandbox_gate_lets_no_connection_reach_a_target_until_it_opens() {
    let ran = run(
        41,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let gate = SandboxGate::new();
            let (job, listener) = ctl.start_gated(&cx, gate.clone()).await;
            // The browser's sandbox is not verified yet: a page request and a
            // tunnel are closed unread.
            let before =
                exchange_or_closed(ctl.job_client(), get("http://app.example.test/a")).await;
            let tunnel =
                exchange_or_closed(ctl.job_client(), connect("app.example.test:443")).await;
            // Verified: the same request goes through.
            gate.open();
            let after = exchange(ctl.job_client(), get("http://app.example.test/a")).await;
            // A renderer was seen without its filter: closed again.
            gate.close();
            let closed_again =
                exchange_or_closed(ctl.job_client(), get("http://app.example.test/b")).await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (before, tunnel, after, closed_again, outcome)
        },
    );
    let (before, tunnel, after, closed_again, outcome) = &ran.out;
    assert_eq!(before, "", "answered before the gate opened");
    assert_eq!(tunnel, "", "a tunnel before the gate opened");
    assert!(after.starts_with("HTTP/1.1 200"), "{after}");
    assert_eq!(closed_again, "", "answered after the gate closed");
    // At the wire: exactly the one request made while the gate was open.
    let requests = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(ran.net.dials_to(sock(APP_IP, 443)).len(), 0);
    assert_eq!(outcome.counters.sent, 1);
    assert_eq!(ran.flows.len(), 1, "{:#?}", ran.flows);
}

/// bn-23vf (review cr-1btk0z): a job listener's `CONNECT` the browser's
/// sandbox gate cuts while its name is looked up; the store's queue has
/// room for only `room` records from before the `CONNECT` until `release`
/// after the close.
fn a_cut_job_connect_with_room(seed: u64, room: usize, release: Duration) -> Ran<Vec<u8>> {
    run(
        seed,
        scope(&[APP, SLOW]),
        JobLimits::default(),
        move |cx, ctl| async move {
            use teapot_engine::pipeline::capture::stall;
            let gate = SandboxGate::new();
            gate.open();
            let (job, listener) = ctl.start_gated(&cx, gate.clone()).await;
            stall::hold_with_room(room);
            let mut c = ctl.job_client();
            c.write_all(connect(&format!("{SLOW}:443")).as_bytes())
                .await
                .expect("connect");
            sleep(cx.now(), Duration::from_secs(1)).await;
            gate.close_for(&CloseCause::Ended);
            sleep(cx.now(), release).await;
            stall::release();
            let mut got = Vec::new();
            let _ = c.read_to_end(&mut got).await;
            let _ = job.finish(json!({}));
            listener.closed(&cx).await;
            got
        },
    )
}

/// bn-23vf (review cr-1btk0z): the store has no room from before the cut
/// `CONNECT`'s flow starts until 10 s after the close: within the cut's
/// budget, so the flow is recorded whole (the job's, tagged, ended).
#[test]
fn a_cut_job_connect_whose_store_frees_within_the_budget_is_recorded_whole() {
    let ran = a_cut_job_connect_with_room(42, 0, Duration::from_secs(10));
    assert_eq!(ran.out, b"", "bytes reached the browser");
    assert!(ran.net.dials().is_empty(), "{:?}", ran.net.dials());
    assert_eq!(ran.flows.len(), 1, "{:#?}", ran.flows);
    let flow = &ran.flows[0];
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(flow.job.is_some(), "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(
        flow.error
            .as_deref()
            .is_some_and(|e| e.contains("the browser is ending")),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): the store has room for one record only
/// from before the cut `CONNECT`'s flow starts until past the cut's
/// budget. Nothing is recorded: never a flow started alone and left
/// `live`.
#[test]
fn a_cut_job_connect_with_room_for_only_its_start_records_nothing() {
    let ran = a_cut_job_connect_with_room(43, 1, Duration::from_secs(60));
    assert_eq!(ran.out, b"", "bytes reached the browser");
    assert!(ran.net.dials().is_empty(), "{:?}", ran.net.dials());
    assert!(ran.flows.is_empty(), "{:#?}", ran.flows);
}

/// bn-23vf (review cr-1btk0z): a job listener's `CONNECT` off scope is
/// refused and answered while the store has no room; the gate closes as the
/// browser ends while the refusal's group waits, and the queue frees 5 s
/// later. The group is recorded as the gate's cut, not the stale refusal.
#[test]
fn a_job_refusal_waiting_on_capture_as_the_gate_closes_is_recorded_as_the_cut() {
    let ran = run(
        44,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            use teapot_engine::pipeline::capture::stall;
            let gate = SandboxGate::new();
            gate.open();
            let (job, listener) = ctl.start_gated(&cx, gate.clone()).await;
            stall::hold();
            let mut c = ctl.job_client();
            c.write_all(connect("third.example.net:443").as_bytes())
                .await
                .expect("connect");
            let reply = read_response(&mut c).await;
            sleep(cx.now(), Duration::from_secs(1)).await;
            gate.close_for(&CloseCause::Ended);
            sleep(cx.now(), Duration::from_secs(5)).await;
            stall::release();
            let mut rest = Vec::new();
            let _ = c.read_to_end(&mut rest).await;
            let _ = job.finish(json!({}));
            listener.closed(&cx).await;
            reply
        },
    );
    assert_eq!(refused_code(&ran.out).as_deref(), Some("out-of-scope"));
    assert!(ran.net.dials().is_empty(), "{:?}", ran.net.dials());
    assert_eq!(ran.flows.len(), 1, "{:#?}", ran.flows);
    let flow = &ran.flows[0];
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(flow.job.is_some(), "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(error.contains("the browser is ending"), "{error}");
    assert!(
        error.contains("as the CONNECT was ending (refused (out-of-scope)"),
        "{error}"
    );
}

// ---- in scope, off scope, a redirect off scope, off the pass ----------------------

#[test]
fn clearance_solve_subresource_off_scope_is_refused_and_tagged_without_a_dial() {
    // Also run as a child by a witness test (bn-2sce).
    teapot_test_support::exit_with_parent();
    let ran = run(
        33,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let parent =
                exchange(ctl.main_client(), get("http://app.example.test/challenged")).await;
            assert!(parent.starts_with("HTTP/1.1 200"), "{parent}");
            let (job, listener) = ctl.start_clearance_solve(&cx).await;
            let reply = exchange(
                ctl.job_client(),
                get("http://third.example.net/challenge-widget.js"),
            )
            .await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (reply, outcome)
        },
    );
    let (reply, outcome) = &ran.out;
    assert_eq!(refused_code(reply).as_deref(), Some("out-of-scope"));
    ran.net.assert_untouched(sock(THIRD_IP, 80));
    assert_eq!(outcome.counters.refused, 1);
    let solve_flows: Vec<_> = ran
        .flows
        .iter()
        .filter(|flow| flow.origin == "clearance-solve")
        .collect();
    assert_eq!(solve_flows.len(), 1, "{:#?}", ran.flows);
    let flow = solve_flows[0];
    assert_eq!(flow.origin, "clearance-solve");
    assert_eq!(flow.provenance, "originated");
    assert_eq!(flow.parent, Some(1));
    assert!(flow.has_tag(CLEARANCE_SOLVE_TAG), "{flow:?}");
    assert!(flow.has_tag("clearance-solve:cloudflare"), "{flow:?}");
    assert!(flow.refused_with("out-of-scope"), "{flow:?}");
}

#[test]
fn clearance_solve_off_scope_connects_are_linked_and_spend_the_64_request_budget() {
    let ran = run(
        34,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let parent =
                exchange(ctl.main_client(), get("http://app.example.test/challenged")).await;
            assert!(parent.starts_with("HTTP/1.1 200"), "{parent}");
            let (job, listener) = ctl.start_clearance_solve(&cx).await;
            let mut codes = Vec::new();
            for _ in 0..65 {
                let reply = exchange(ctl.job_client(), connect("third.example.net:443")).await;
                assert!(!reply.contains("200 Connection Established"), "{reply}");
                codes.push(refused_code(&reply).expect("refusal code"));
            }
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (codes, outcome)
        },
    );
    let (codes, outcome) = &ran.out;
    assert!(codes[..64].iter().all(|code| code == "out-of-scope"));
    assert_eq!(codes[64], "clearance-solve-request-budget");
    assert_eq!(
        ran.net.dials_to(sock(THIRD_IP, 443)).len(),
        0,
        "off-scope CONNECT dialled"
    );
    assert_eq!(outcome.counters.sent, 0);
    let solve_flows: Vec<_> = ran
        .flows
        .iter()
        .filter(|flow| flow.origin == "clearance-solve")
        .collect();
    assert_eq!(solve_flows.len(), 65, "{:#?}", ran.flows);
    for flow in &solve_flows {
        assert_eq!(flow.origin, "clearance-solve", "{flow:?}");
        assert_eq!(flow.provenance, "originated", "{flow:?}");
        assert_eq!(flow.parent, Some(1), "{flow:?}");
        assert!(flow.has_tag(CLEARANCE_SOLVE_TAG), "{flow:?}");
        assert!(flow.has_tag("clearance-solve:cloudflare"), "{flow:?}");
    }
    assert!(
        solve_flows[..64]
            .iter()
            .all(|flow| flow.refused_with("out-of-scope"))
    );
    assert!(
        solve_flows[64].refused_with("clearance-solve-request-budget"),
        "{:?}",
        solve_flows[64]
    );
}

/// bn-3rvui (review cr-1m8c0f): a failed dial on a job's listener counts
/// toward the target's stop like every job send. With
/// `max-connect-failures = 3`, a browser's four requests to an allowed
/// target where nothing listens ([`DEAD_PORT`]) dial three times; the fourth is skipped
/// with `host-unreachable` and never dialled. The listener used to drop the
/// admission of a failed dial uncounted, so all four were dialled.
#[test]
fn failed_dials_on_a_job_listener_stop_the_target_after_the_limit() {
    let limits = JobLimits {
        max_connect_failures: 3,
        ..JobLimits::default()
    };
    let ran = run(7, default_scope(), limits, |cx, ctl| async move {
        let (job, listener) = ctl.start(&cx, 50, None).await;
        let mut replies = Vec::new();
        for n in 1..=4 {
            let url = format!("http://{APP}:{DEAD_PORT}/{n}");
            replies.push(exchange_or_closed(ctl.job_client(), get(&url)).await);
        }
        let down = job.job_ref().unreachable_target(APP, DEAD_PORT);
        let outcome = job.finish(json!({}));
        listener.closed(&cx).await;
        (replies, down, outcome)
    });
    let (replies, down, _outcome) = &ran.out;
    for reply in &replies[..3] {
        assert!(!reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(!reply.contains(REFUSED_HEADER), "a failed dial: {reply}");
    }
    assert_eq!(
        refused_code(&replies[3]).as_deref(),
        Some("host-unreachable"),
        "{}",
        replies[3]
    );
    assert_eq!(down.as_ref().map(|d| d.consecutive), Some(3), "{down:?}");
    assert_eq!(ran.net.handle(sock(APP_IP, DEAD_PORT)).attempts(), 3);
}

#[test]
fn in_scope_is_sent_as_crawl_and_off_scope_off_pass_and_a_redirect_off_scope_are_refused_and_listed()
 {
    let ran = run(
        1,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let app = exchange(ctl.job_client(), get("http://app.example.test/a")).await;
            // A page script's third-party fetch.
            let third = exchange(ctl.job_client(), get("http://third.example.net/beacon")).await;
            // A redirect off scope: the browser follows it with a new request.
            let redirect = exchange(ctl.job_client(), get("http://redir.example.test/go")).await;
            let followed = exchange(ctl.job_client(), get("http://third.example.net/next")).await;
            // In scope, not on the pass: `pass.relay = allow` lets nothing
            // through, since a job's listener is originated.
            let off_pass = exchange(ctl.job_client(), get("http://offpass.example.test/x")).await;
            let left = ctl.allocator.left();
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (app, third, redirect, followed, off_pass, left, outcome)
        },
    );
    let (app, third, redirect, followed, off_pass, left, outcome) = &ran.out;
    assert!(app.starts_with("HTTP/1.1 200"), "{app}");
    assert!(redirect.starts_with("HTTP/1.1 302"), "{redirect}");
    assert_eq!(
        refused_code(third).as_deref(),
        Some("out-of-scope"),
        "{third}"
    );
    assert_eq!(
        refused_code(followed).as_deref(),
        Some("out-of-scope"),
        "{followed}"
    );
    let off_pass_code = refused_code(off_pass).expect("a code");
    assert_ne!(off_pass_code, "out-of-scope", "{off_pass}");
    // The reply carries no text of the request.
    for reply in [third, followed, off_pass] {
        assert!(
            !reply.contains(THIRD) && !reply.contains(OFFPASS),
            "{reply}"
        );
        assert!(!reply.contains("beacon"), "{reply}");
    }

    // At the peers: one request each to the app and the redirector, nothing
    // to the third party or the off-pass host.
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
    assert_eq!(ran.net.handle(sock(REDIR_IP, 80)).requests().len(), 1);
    ran.net.assert_untouched(sock(THIRD_IP, 80));
    ran.net.assert_untouched(sock(OFFPASS_IP, 80));

    // The job: two sent with their units, three refused and listed, free.
    assert_eq!(outcome.state, JobState::Completed);
    assert_eq!(outcome.counters.sent, 2);
    assert_eq!(outcome.counters.units, 2);
    assert_eq!(outcome.counters.refused, 3);
    assert_eq!(*left, Some(CEILING - 2), "refusals spend no unit");
    let listed = outcome.result["refused"].as_array().expect("refused list");
    let entries: Vec<(String, String)> = listed
        .iter()
        .map(|e| {
            (
                e["reason"].as_str().expect("reason").to_owned(),
                e["what"].as_str().expect("what").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        [
            (
                "out-of-scope".to_owned(),
                "http://third.example.net:80/beacon".to_owned()
            ),
            (
                "out-of-scope".to_owned(),
                "http://third.example.net:80/next".to_owned()
            ),
            (off_pass_code, "http://offpass.example.test:80/x".to_owned()),
        ]
    );

    // The store: every flow originated with origin crawl and the job's id.
    assert_eq!(ran.flows.len(), 5, "{:#?}", ran.flows);
    let id = i64::try_from(outcome.id).expect("id");
    assert!(id > 0);
    for flow in &ran.flows {
        assert_eq!(flow.origin, "crawl", "{flow:?}");
        assert_eq!(flow.provenance, "originated", "{flow:?}");
        assert_eq!(flow.job, Some(id), "{flow:?}");
    }
    assert_eq!(ran.flows.iter().filter(|f| f.status.is_some()).count(), 2);
    assert_eq!(
        ran.flows
            .iter()
            .filter(|f| f.refused_with("out-of-scope"))
            .count(),
        2
    );
}

#[test]
fn a_connect_off_scope_is_refused_before_the_200_and_nothing_is_dialled() {
    let ran = run(
        2,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let reply = exchange(ctl.job_client(), connect("third.example.net:443")).await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (reply, outcome)
        },
    );
    let (reply, outcome) = &ran.out;
    assert_eq!(refused_code(reply).as_deref(), Some("out-of-scope"));
    assert!(!reply.contains("200 Connection Established"), "{reply}");
    assert!(ran.net.dials().is_empty(), "{:?}", ran.net.dials());
    assert_eq!(outcome.counters.refused, 1);
    assert_eq!(outcome.counters.sent, 0);
    assert_eq!(ran.flows.len(), 1);
    assert_eq!(ran.flows[0].origin, "crawl");
    assert!(
        ran.changes
            .contains(&teapot_core::flow::FlowId(ran.flows[0].id)),
        "the job listener's direct writer records must be published after commit"
    );
    assert!(
        ran.flows[0].refused_with("out-of-scope"),
        "{:?}",
        ran.flows[0]
    );
}

/// bn-32o40: a browser visit's job listener lets through only its origin
/// (scheme, host and port): another in-scope host, a redirect's next hop
/// and a `CONNECT` to the same host over https are refused before any dial,
/// listed as `visit-off-origin` and recorded with the tag.
#[test]
fn a_visits_origin_limit_refuses_every_other_origin_before_any_dial() {
    let ran = run(
        3,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            job.job_ref().set_origin_limit(Destination {
                scheme: Scheme::Http,
                host: "app.example.test".to_owned(),
                port: 80,
            });
            let app = exchange(ctl.job_client(), get("http://app.example.test/a")).await;
            // In scope and on the pass, but another origin.
            let other = exchange(ctl.job_client(), get("http://redir.example.test/go")).await;
            // The same host over https.
            let tunnel = exchange(ctl.job_client(), connect("app.example.test:443")).await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (app, other, tunnel, outcome)
        },
    );
    let (app, other, tunnel, outcome) = &ran.out;
    assert!(app.starts_with("HTTP/1.1 200"), "{app}");
    let code = teapot_api::commands::browser_visit::OFF_ORIGIN;
    assert_eq!(refused_code(other).as_deref(), Some(code), "{other}");
    assert_eq!(refused_code(tunnel).as_deref(), Some(code), "{tunnel}");
    assert!(!tunnel.contains("200 Connection Established"), "{tunnel}");
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
    ran.net.assert_untouched(sock(REDIR_IP, 80));
    ran.net.assert_untouched(sock(APP_IP, 443));
    assert_eq!(outcome.counters.sent, 1);
    assert_eq!(outcome.counters.refused, 2);
    let listed = outcome.result["refused"].as_array().expect("refused list");
    assert!(listed.iter().all(|e| e["reason"] == code), "{listed:?}");
    let refused: Vec<&FlowRow> = ran.flows.iter().filter(|f| f.refused_with(code)).collect();
    assert_eq!(refused.len(), 2, "{:#?}", ran.flows);
    for flow in refused {
        assert!(flow.tags.iter().any(|t| t == code), "{flow:?}");
    }
}

/// One visit job as `session` (alice, with no cookie yet, is loaded),
/// limited to `host`:80, with `extra` stages beside the session stage,
/// whose listener is sent `requests` in turn: the answers the browser got
/// and the heads withheld.
fn visit_run(
    seed: u64,
    session: Option<&'static str>,
    extra: Vec<(StageSlot, Arc<dyn Stage>)>,
    host: &'static str,
    requests: Vec<String>,
) -> Ran<(Vec<String>, u64)> {
    let sessions = teapot_engine::sessions::Sessions::new(LabClock::default().shared());
    let alice = teapot_core::session::Session::new(
        teapot_core::session::SessionName::new("alice").expect("name"),
        OffsetDateTime::UNIX_EPOCH,
    );
    sessions.load(vec![alice]);
    let mut all: Vec<(StageSlot, Arc<dyn Stage>)> = vec![(
        StageSlot::Session,
        Arc::new(teapot_engine::sessions::stage::SessionStage::new(
            sessions.clone(),
        )),
    )];
    all.extend(extra);
    run_with(
        seed,
        default_scope(),
        JobLimits::default(),
        Stages::new(all),
        move |cx, ctl| async move {
            let (job, listener) = ctl.start_visit(&cx, &sessions, session).await;
            job.job_ref().set_origin_limit(Destination {
                scheme: Scheme::Http,
                host: host.to_owned(),
                port: 80,
            });
            let mut answers = Vec::new();
            for request in requests {
                answers.push(exchange(ctl.job_client(), request).await);
            }
            let withheld = listener.cookies_withheld();
            let _ = job.finish(json!({}));
            listener.closed(&cx).await;
            (answers, withheld)
        },
    )
}

/// [`visit_run`] of plain `GET`s of `paths` at the cookie host.
fn visit_cookies(
    seed: u64,
    session: Option<&'static str>,
    paths: &'static [&'static str],
) -> Ran<(Vec<String>, u64)> {
    let requests = paths
        .iter()
        .map(|path| get(&format!("http://{COOKIE}{path}")))
        .collect();
    visit_run(seed, session, Vec::new(), COOKIE, requests)
}

fn tagged_withheld(flows: &[FlowRow]) -> usize {
    let tag = teapot_engine::jobs::listener::COOKIES_WITHHELD;
    flows
        .iter()
        .filter(|f| f.tags.iter().any(|t| t == tag))
        .count()
}

/// bn-32o40 (review th-1nowxa round 2): a WebSocket handshake's `101`
/// is written to the client by the protocol switch, outside the response
/// stages; its `Set-Cookie` is removed there too.
#[test]
fn a_visits_websocket_handshake_reaches_the_browser_with_no_cookie() {
    let request = format!(
        "GET http://{WS}/ws HTTP/1.1\r\nhost: {WS}\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
         sec-websocket-key: {WS_KEY}\r\nsec-websocket-version: 13\r\n\r\n"
    );
    let ran = visit_run(7, Some("alice"), Vec::new(), WS, vec![request]);
    let (answers, withheld) = &ran.out;
    assert!(answers[0].starts_with("HTTP/1.1 101"), "{}", answers[0]);
    assert!(
        answers[0].contains("Sec-WebSocket-Accept"),
        "{}",
        answers[0]
    );
    assert!(
        !answers[0].to_ascii_lowercase().contains("set-cookie"),
        "{}",
        answers[0]
    );
    assert!(!answers[0].contains("ws-secret"), "{}", answers[0]);
    assert_eq!(*withheld, 1);
    assert_eq!(tagged_withheld(&ran.flows), 1, "{:#?}", ran.flows);
}

/// Adds a `Set-Cookie` in the response body phase, after every headers
/// stage: what a Lua `response` hook or an intercept edit of a held
/// response can do.
struct LateCookie;

impl Stage for LateCookie {
    fn name(&self) -> &'static str {
        "late-cookie"
    }

    fn wants_response_body(&self) -> bool {
        true
    }

    fn response_body(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        edit.headers_mut()
            .push(b"Set-Cookie".to_vec(), b"late=late-secret; Path=/".to_vec());
        StageOutcome::Continue
    }
}

/// The project's rules, loaded from `text` as the engine loads them.
fn rules_stage(text: &str) -> (tempfile::TempDir, Arc<dyn Stage>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = teapot_store::config::Config::parse_with(
        std::path::Path::new("config.toml"),
        text,
        teapot_store::config::SECTIONS,
    )
    .expect("config.toml");
    let section: teapot_store::config::rules::Rules = config.section().expect("rules");
    let approvals = teapot_engine::approval::ApprovalStore::new(dir.path().join("state"));
    let rules = teapot_engine::rules::Rules::load(
        &section,
        &teapot_engine::rules::LoadContext {
            project_id: "job-listener-lab",
            project_root: dir.path(),
            approvals: &approvals,
        },
    );
    let scope = teapot_engine::gate::scope::ScopeSnapshot::new(default_scope());
    let stage = teapot_engine::rules::stage::RulesStage::new(rules, scope);
    (dir, Arc::new(stage))
}

/// bn-32o40 (review th-1nowxa round 2): a response rule that adds a
/// `Set-Cookie`, and a body-phase edit that adds one after every headers
/// stage, never reach a visit's browser: the cookie headers are removed
/// when the head is written.
#[test]
fn a_rule_or_a_late_edit_that_adds_a_cookie_still_gives_the_browser_none() {
    let (_dir, rules) = rules_stage(
        r#"
[[rules]]
name = "plant"
kind = "set-header"
direction = "response"
header = "Set-Cookie"
value = "sid=rule-secret; Path=/"
"#,
    );
    let ran = visit_run(
        8,
        Some("alice"),
        vec![
            (StageSlot::Rules, rules),
            (StageSlot::Lua, Arc::new(LateCookie) as Arc<dyn Stage>),
        ],
        APP,
        vec![get("http://app.example.test/a")],
    );
    let (answers, withheld) = &ran.out;
    assert!(answers[0].starts_with("HTTP/1.1 200"), "{}", answers[0]);
    let lower = answers[0].to_ascii_lowercase();
    assert!(!lower.contains("set-cookie"), "{}", answers[0]);
    assert!(!answers[0].contains("rule-secret"), "{}", answers[0]);
    assert!(!answers[0].contains("late-secret"), "{}", answers[0]);
    assert_eq!(*withheld, 1);
    let flow = &ran.flows[0];
    assert!(flow.tags.iter().any(|t| t == "rule:plant"), "{flow:?}");
    assert_eq!(tagged_withheld(&ran.flows), 1, "{:#?}", ran.flows);
}

fn no_cookie_reached_the_browser(answers: &[String]) {
    for answer in answers {
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(
            !answer.to_ascii_lowercase().contains("set-cookie"),
            "{answer}"
        );
        assert!(!answer.contains("rotated-secret"), "{answer}");
    }
}

/// bn-32o40 (review th-1nowxa): no response cookie reaches a visit's
/// browser. alice (no cookie yet) is applied by the listener; the origin's
/// answer sets `sid` (as a rotated session cookie would), another cookie
/// and a `Set-Cookie2`. The response written to the browser has none of
/// them, the flow is tagged, and the next request of the visit carries
/// both cookies the session learned.
#[test]
fn a_visits_browser_gets_no_response_cookie_and_the_session_applies_the_rotated_one() {
    let ran = visit_cookies(5, Some("alice"), &["/a", "/b"]);
    let (answers, withheld) = &ran.out;
    no_cookie_reached_the_browser(answers);
    assert_eq!(*withheld, 2);
    let requests = ran.net.handle(sock(COOKIE_IP, 80)).requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    let head = |i: usize| String::from_utf8_lossy(&requests[i].head).into_owned();
    assert!(
        !head(0).to_ascii_lowercase().contains("cookie:"),
        "{}",
        head(0)
    );
    assert!(head(1).contains("sid=rotated-secret"), "{}", head(1));
    assert!(head(1).contains("theme=dark"), "{}", head(1));
    let tag = teapot_engine::jobs::listener::COOKIES_WITHHELD;
    let tagged = ran
        .flows
        .iter()
        .filter(|f| f.tags.iter().any(|t| t == tag))
        .count();
    assert_eq!(tagged, 2, "{:#?}", ran.flows);
}

/// bn-32o40: a visit with no session (`--session none`) strips them too;
/// nothing learns them, so the next request carries no cookie.
#[test]
fn a_visit_with_no_session_also_gives_its_browser_no_response_cookie() {
    let ran = visit_cookies(6, None, &["/a", "/b"]);
    let (answers, withheld) = &ran.out;
    no_cookie_reached_the_browser(answers);
    assert_eq!(*withheld, 2);
    for r in ran.net.handle(sock(COOKIE_IP, 80)).requests() {
        let head = String::from_utf8_lossy(&r.head).to_ascii_lowercase();
        assert!(!head.contains("cookie:"), "{head}");
    }
}

#[path = "m6_containment.rs"]
mod m6_containment;

/// CONNECT `app.example.test:443`, TLS to teapot's leaf, then `request`
/// inside the tunnel: what came before the TLS and the reply inside it.
async fn through_tunnel(ctl: &Ctl, request: &str) -> (Vec<u8>, String) {
    through_tunnel_on(ctl, ctl.job_client(), request).await
}

/// [`through_tunnel`] on the listener `c` is connected to.
async fn through_tunnel_on(ctl: &Ctl, mut c: NetStream, request: &str) -> (Vec<u8>, String) {
    c.write_all(connect("app.example.test:443").as_bytes())
        .await
        .expect("write connect");
    let mut established = Vec::new();
    let mut byte = [0_u8; 1];
    while find(&established, b"\r\n\r\n").is_none() {
        match c.read(&mut byte).await {
            Ok(0) | Err(_) => return (established, String::new()),
            Ok(_) => established.push(byte[0]),
        }
    }
    let mut tls = TlsConnector::new(ctl.client_tls.clone())
        .connect(APP, c)
        .await
        .expect("handshake with teapot's leaf");
    tls.write_all(request.as_bytes()).await.expect("write");
    let mut reply = Vec::new();
    let _ = tls.read_to_end(&mut reply).await;
    (established, String::from_utf8_lossy(&reply).into_owned())
}

#[test]
fn each_request_inside_a_tunnel_is_judged_again() {
    let ran = run(
        6,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let inside = through_tunnel(
                &ctl,
                "GET /in HTTP/1.1\r\nhost: app.example.test\r\nconnection: close\r\n\r\n",
            )
            .await;
            // A second tunnel to the app, whose request names an off-scope host.
            let off = through_tunnel(
                &ctl,
                "GET /off HTTP/1.1\r\nhost: third.example.net\r\nconnection: close\r\n\r\n",
            )
            .await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (inside, off, outcome)
        },
    );
    let ((est_in, inside), (est_off, off), outcome) = &ran.out;
    assert_eq!(est_in.as_slice(), ESTABLISHED);
    assert_eq!(est_off.as_slice(), ESTABLISHED);
    assert!(inside.starts_with("HTTP/1.1 200"), "{inside}");
    assert!(off.starts_with("HTTP/1.1 403"), "{off}");
    assert!(!off.contains(THIRD), "{off}");
    assert_eq!(ran.net.handle(sock(APP_IP, 443)).requests().len(), 1);
    assert!(
        ran.net.dials_to(sock(THIRD_IP, 443)).is_empty(),
        "{:?}",
        ran.net.dials()
    );
    ran.net.assert_untouched(sock(THIRD_IP, 80));
    assert_eq!(outcome.counters.sent, 1);
    assert_eq!(outcome.counters.refused, 1);
    let sent: Vec<_> = ran.flows.iter().filter(|f| f.status == Some(200)).collect();
    assert_eq!(sent.len(), 1, "{:#?}", ran.flows);
    assert_eq!(sent[0].origin, "crawl");
    assert_eq!(sent[0].provenance, "originated");
}

/// bn-2w8r: a site binds a clearance to the TLS hello that earned it, ALPN
/// offer included. The job's retry after a solve, like every job send,
/// offers HTTP/1.1 only, so the solve browser's requests are offered
/// upstream the same way, while the proxy (HTTP/2 on) still offers both.
#[test]
fn a_clearance_solve_offers_upstream_only_the_alpn_the_jobs_own_sends_offer() {
    const GET_APP: &str =
        "GET /challenged HTTP/1.1\r\nhost: app.example.test\r\nconnection: close\r\n\r\n";
    let offers = Offers::default();
    let ran = run_full(
        35,
        default_scope(),
        JobLimits::default(),
        Stages::default(),
        Some(Arc::clone(&offers)),
        |cx, ctl| async move {
            let (job, listener) = ctl.start_clearance_solve(&cx).await;
            let (_, solve) = through_tunnel(&ctl, GET_APP).await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            let (_, proxied) = through_tunnel_on(&ctl, ctl.main_client(), GET_APP).await;
            (solve, proxied, outcome)
        },
    );
    let (solve, proxied, outcome) = &ran.out;
    assert!(solve.starts_with("HTTP/1.1 200"), "{solve}");
    assert!(proxied.starts_with("HTTP/1.1 200"), "{proxied}");
    assert_eq!(outcome.counters.sent, 1);
    // What a job's send offers: the native config without HTTP/2.
    let pki = Pki::new(35);
    let job_send = UpstreamTls::new(
        LabClock::default().shared(),
        &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
    )
    .expect("upstream tls")
    .for_connection(false)
    .0
    .alpn_protocols;
    assert_eq!(job_send, vec![b"http/1.1".to_vec()]);
    let offers = offers.lock().expect("offers").clone();
    assert_eq!(
        offers,
        vec![job_send, vec![b"h2".to_vec(), b"http/1.1".to_vec()]],
        "the solve's hello, then the proxy's"
    );
    let solve_flows: Vec<_> = ran
        .flows
        .iter()
        .filter(|flow| flow.origin == "clearance-solve")
        .collect();
    assert_eq!(solve_flows.len(), 1, "{:#?}", ran.flows);
    assert_eq!(solve_flows[0].status, Some(200), "{:?}", solve_flows[0]);
}

/// A job listener that applies `clearances` (bound as `anon`).
fn applying(clearances: &Clearances) -> Stages {
    let sessions = teapot_engine::sessions::Sessions::new(LabClock::default().shared());
    sessions.bind_listener(
        addr(JOB),
        teapot_core::session::SessionRef::Anon,
        teapot_engine::sessions::ListenerUse::Apply,
    );
    Stages::new(vec![(
        StageSlot::Session,
        Arc::new(
            teapot_engine::sessions::stage::SessionStage::new(sessions)
                .with_clearances(clearances.clone()),
        ) as Arc<dyn Stage>,
    )])
}

/// A clearance for the app earned with the `h2,http/1.1` offer.
fn h2_earned() -> Clearances {
    let clearances = Clearances::memory(LabClock::default().shared());
    clearances.bind_egress_provider(Arc::new(teapot_engine::clearance::FixedEgress::new(
        teapot_core::session::EgressIdentity::direct(
            teapot_core::session::TransportGeneration::parse("00000000000000000000000000000001")
                .expect("generation"),
            teapot_core::flow::connection::UpstreamBackend::Native,
        ),
    )));
    clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: APP.to_owned(),
                port: 443,
            },
            teapot_engine::clearance::CapturedClearance {
                cookies: BTreeMap::from([(
                    "cf_clearance".to_owned(),
                    teapot_core::session::Secret::new("h2-earned"),
                )]),
                user_agent: teapot_core::session::Secret::new("Earning-Browser/1"),
                client_hints: BTreeMap::new(),
                earned_at: OffsetDateTime::UNIX_EPOCH,
                expires_at: None,
                alpn: teapot_engine::clearance::AlpnOffer::H2Http1,
            },
        )
        .expect("record clearance");
    clearances
}

/// bn-inr9: a request on a job's listener whose clearance's `h2` offer
/// cannot be made (an upgrade) is the job's refusal: listed in its result,
/// counted toward `[jobs] max-refused`, which ends the job; nothing is
/// dialled, and a request after the end is refused as the job's end.
#[test]
fn clearance_offer_refusals_on_a_job_listener_are_listed_and_reach_max_refused() {
    const UPGRADE: &str = "GET https://app.example.test/socket HTTP/1.1\r\nhost: app.example.test\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let offers = Offers::default();
    let ran = run_full(
        36,
        default_scope(),
        JobLimits {
            max_refused: 3,
            ..JobLimits::default()
        },
        applying(&h2_earned()),
        Some(Arc::clone(&offers)),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 100, None).await;
            let mut refused = Vec::new();
            for _ in 0..3 {
                refused.push(exchange(ctl.job_client(), UPGRADE.to_owned()).await);
            }
            let state = job.job_ref().ending();
            // The third refusal ended the job; its listener is open until
            // the job finishes, and a request now is the job's end.
            let after = exchange(ctl.job_client(), UPGRADE.to_owned()).await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (refused, state, after, outcome)
        },
    );
    let (refused, state, after, outcome) = &ran.out;
    for response in refused {
        assert_eq!(
            refused_code(response).as_deref(),
            Some("clearance-alpn-unavailable"),
            "{response}"
        );
        assert!(!response.contains("h2-earned"), "{response}");
    }
    assert_eq!(*state, Some(JobState::RefusedLimit));
    assert_eq!(
        refused_code(after).as_deref(),
        Some(JOB_ENDED),
        "a request after the end is the job's end: {after}"
    );
    assert_eq!(outcome.state, JobState::RefusedLimit);
    assert_eq!(outcome.counters.refused, 3);
    assert_eq!(outcome.counters.sent, 0);
    let listed = outcome.result["refused"].as_array().expect("listed");
    assert_eq!(listed.len(), 3, "{listed:?}");
    assert!(
        listed
            .iter()
            .all(|row| row["reason"] == "clearance-alpn-unavailable"),
        "{listed:?}"
    );
    assert!(
        offers.lock().expect("offers").is_empty(),
        "nothing was dialled"
    );
    ran.net.assert_untouched(sock(APP_IP, 443));
}

// ---- the destination rule (the pass permits the app by name) ----------------------

/// A rules stage that sends every request to `0` with `Host` unchanged, as
/// a `map-remote` that forgot the header would.
struct MoveTo(Destination);

impl Stage for MoveTo {
    fn name(&self) -> &'static str {
        "job-listener-test"
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        edit.set_destination(self.0.clone());
        StageOutcome::Continue
    }
}

fn moved_to(scheme: Scheme, host: &str, port: u16) -> Stages {
    let destination = Destination {
        scheme,
        host: host.to_owned(),
        port,
    };
    Stages::new(vec![(
        StageSlot::Rules,
        Arc::new(MoveTo(destination)) as Arc<dyn Stage>,
    )])
}

/// Asserts a destination-rule case: one refusal with `code`, listed, no
/// unit, nothing dialled at any peer.
fn assert_refused_at_no_peer(ran: &Ran<(String, JobOutcome, Option<u64>)>, code: &str) {
    let (reply, outcome, left) = &ran.out;
    assert_eq!(refused_code(reply).as_deref(), Some(code), "{reply}");
    assert!(ran.net.dials().is_empty(), "{:?}", ran.net.dials());
    assert_eq!(outcome.counters.sent, 0);
    assert_eq!(outcome.counters.units, 0);
    assert_eq!(outcome.counters.refused, 1);
    assert_eq!(*left, Some(CEILING), "no unit");
    let listed = outcome.result["refused"].as_array().expect("refused list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["reason"], code);
}

#[test]
fn an_absolute_form_request_naming_another_host_than_its_host_header_is_refused() {
    let ran = run(
        7,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let reply = exchange(
                ctl.job_client(),
                "GET http://redir.example.test/ HTTP/1.1\r\nhost: app.example.test\r\n\r\n"
                    .to_owned(),
            )
            .await;
            let left = ctl.allocator.left();
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (reply, outcome, left)
        },
    );
    // The request line's host and `Host` disagree: the names check refuses
    // it before the destination rule is reached.
    assert_refused_at_no_peer(&ran, "host-disagrees");
}

#[test]
fn a_request_a_rule_moved_off_its_host_header_is_refused_in_a_tunnel_and_out() {
    for (seed, tunnel) in [(8, true), (9, false)] {
        let ran = run_with(
            seed,
            default_scope(),
            JobLimits::default(),
            moved_to(Scheme::Http, REDIR, 80),
            move |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, 50, None).await;
                let reply = if tunnel {
                    let (established, reply) = through_tunnel(
                        &ctl,
                        "GET / HTTP/1.1\r\nhost: app.example.test\r\nconnection: close\r\n\r\n",
                    )
                    .await;
                    assert_eq!(established.as_slice(), ESTABLISHED);
                    reply
                } else {
                    exchange(ctl.job_client(), get("http://app.example.test/")).await
                };
                let left = ctl.allocator.left();
                let outcome = job.finish(json!({}));
                listener.closed(&cx).await;
                (reply, outcome, left)
            },
        );
        assert_refused_at_no_peer(&ran, "destination-disagrees");
    }
}

#[test]
fn a_destination_host_that_cannot_be_read_is_refused() {
    let ran = run_with(
        10,
        default_scope(),
        JobLimits::default(),
        moved_to(Scheme::Http, "bad host!", 80),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let reply = exchange(ctl.job_client(), get("http://app.example.test/")).await;
            let left = ctl.allocator.left();
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (reply, outcome, left)
        },
    );
    // Originated traffic: scope reads the destination before the
    // destination rule does (`gate::pipeline`'s unit test, the same order).
    assert_refused_at_no_peer(&ran, "out-of-scope");
}

// ---- the browser's own traffic ----------------------------------------------------

#[test]
fn google_own_traffic_connects_are_never_dialled_and_outside_every_budget() {
    let ran = run(
        3,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 3, None).await;
            let mut replies = Vec::new();
            for _ in 0..5 {
                for host in [ACCOUNTS, ANDROID] {
                    let reply = exchange(ctl.job_client(), connect(&format!("{host}:443"))).await;
                    replies.push(reply);
                }
            }
            let during = job.counters();
            let left = ctl.allocator.left();
            // The job's whole request budget is still there.
            let app = exchange(ctl.job_client(), get("http://app.example.test/")).await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (replies, during, left, app, outcome)
        },
    );
    let (replies, during, left, app, outcome) = &ran.out;
    for reply in replies {
        assert_eq!(refused_code(reply).as_deref(), Some("browser-own-traffic"));
        assert!(!reply.contains("200 Connection Established"), "{reply}");
    }
    // Never dialled, though the pass lists the address and scope the names.
    // Nothing dialled before the one plain request to the app.
    assert!(
        ran.net.dials_to(sock(GOOGLE_IP, 443)).is_empty(),
        "{:?}",
        ran.net.dials()
    );
    ran.net.assert_untouched(sock(GOOGLE_IP, 443));
    assert_eq!(during.own_traffic_refused, 10);
    assert_eq!(during.sent, 0);
    assert_eq!(during.units, 0);
    assert_eq!(during.refused, 0, "not the job's refusals");
    assert_eq!(*left, Some(CEILING));
    assert!(app.starts_with("HTTP/1.1 200"), "{app}");
    assert_eq!(outcome.state, JobState::Completed);
    assert_eq!(outcome.counters.own_traffic_refused, 10);
    assert_eq!(outcome.counters.sent, 1);
    assert!(
        outcome.result.get("refused").is_none(),
        "{}",
        outcome.result
    );
    // Recorded tagged `browser-own`, which the site map's follower never
    // folds (teapot_store::sitemap): the one node is the app's `/`, so
    // nothing of the ten is in `sitemap show` or `params list`.
    assert_eq!(ran.sitemap, (1, 0), "{:#?}", ran.flows);
    let own: Vec<_> = ran
        .flows
        .iter()
        .filter(|f| f.has_tag("browser-own"))
        .collect();
    assert_eq!(own.len(), 10, "{:#?}", ran.flows);
    for flow in &own {
        assert_eq!(flow.origin, "crawl");
        // The CONNECT flows carry the job id too.
        assert_eq!(flow.job, i64::try_from(outcome.id).ok(), "{flow:?}");
        assert!(flow.refused_with("browser-own-traffic"), "{flow:?}");
        assert!(flow.status.is_none());
    }
}

#[test]
fn a_plain_request_to_an_own_traffic_host_is_refused_even_on_the_pass() {
    let ran = run(
        4,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 3, None).await;
            let reply = exchange(
                ctl.job_client(),
                get("http://accounts.google.com/ServiceLogin"),
            )
            .await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (reply, outcome)
        },
    );
    let (reply, outcome) = &ran.out;
    assert_eq!(refused_code(reply).as_deref(), Some("browser-own-traffic"));
    ran.net.assert_untouched(sock(GOOGLE_IP, 80));
    assert_eq!(outcome.counters.own_traffic_refused, 1);
    assert_eq!(outcome.counters.refused, 0);
    assert_eq!(ran.flows.len(), 1);
    assert!(ran.flows[0].has_tag("browser-own"), "{:?}", ran.flows[0]);
}

/// bn-1cnz: Chromium's autofill server, seen 26 times in a real crawl of
/// the testbed SPA as `out-of-scope`, is the browser's own traffic: refused
/// at the CONNECT and as a plain request though scope and the pass list it,
/// counted apart, never dialled, not in the job's refused list.
#[test]
fn chromiums_autofill_server_is_own_traffic_even_on_the_pass() {
    let ran = run(
        5,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 3, None).await;
            let tunnel = exchange(ctl.job_client(), connect(&format!("{AUTOFILL}:443"))).await;
            let plain = exchange(
                ctl.job_client(),
                get(&format!("http://{AUTOFILL}/v1/pages:get")),
            )
            .await;
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (tunnel, plain, outcome)
        },
    );
    let (tunnel, plain, outcome) = &ran.out;
    for reply in [tunnel, plain] {
        assert_eq!(refused_code(reply).as_deref(), Some("browser-own-traffic"));
        assert!(!reply.contains("200 Connection Established"), "{reply}");
    }
    ran.net.assert_untouched(sock(GOOGLE_IP, 443));
    ran.net.assert_untouched(sock(GOOGLE_IP, 80));
    assert_eq!(outcome.counters.own_traffic_refused, 2);
    assert_eq!(outcome.counters.refused, 0, "not the job's refusals");
    assert_eq!(outcome.counters.sent, 0);
    assert!(
        ran.flows.iter().all(|f| f.has_tag("browser-own")),
        "{:#?}",
        ran.flows
    );
}

// ---- budgets ------------------------------------------------------------------------

#[test]
fn the_request_after_the_budget_gets_a_403_job_budget() {
    let ran = run(
        5,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 2, None).await;
            let mut replies = Vec::new();
            for _ in 0..4 {
                replies.push(exchange(ctl.job_client(), get("http://app.example.test/")).await);
            }
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (replies, outcome)
        },
    );
    let (replies, outcome) = &ran.out;
    assert!(replies[0].starts_with("HTTP/1.1 200"), "{}", replies[0]);
    assert!(replies[1].starts_with("HTTP/1.1 200"), "{}", replies[1]);
    assert_eq!(refused_code(&replies[2]).as_deref(), Some("job-budget"));
    assert_eq!(refused_code(&replies[3]).as_deref(), Some("job-budget"));
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 2);
    assert_eq!(outcome.state, JobState::Budget);
    assert_eq!(outcome.counters.sent, 2);
    assert_eq!(outcome.counters.refused, 0);
}

// ---- the listener's life --------------------------------------------------------------

/// How a case ends the job.
#[derive(Debug, Clone, Copy)]
enum End {
    Finish,
    Fail,
    Drop,
    JobsStop,
    TeapotStop,
    EngineStop,
    TimeBudget,
}

/// Opens the listener, connects a client stuck inside a request head and an
/// idle one, ends the job `end`'s way, and returns: the virtual time the
/// close took after the end, whether the address still accepts, whether it
/// is still one of teapot's own listeners, and what each client read.
fn ended_by(seed: u64, end: End) -> (Duration, bool, bool, usize, usize, Option<JobState>) {
    let ran = run(
        seed,
        default_scope(),
        JobLimits::default(),
        move |cx, ctl| async move {
            let max_time = matches!(end, End::TimeBudget).then_some(Duration::from_secs(5));
            let (job, listener) = ctl.start(&cx, 50, max_time).await;
            let id = job.id();
            let mut stuck = ctl.job_client();
            stuck
                .write_all(b"GET http://app.example.test/ HTTP/1.1\r\nhost: app")
                .await
                .expect("write");
            let mut idle = ctl.job_client();
            // Let both connections be accepted and the head be read.
            sleep(cx.now(), Duration::from_millis(10)).await;
            assert!(ctl.listeners.contains(addr(JOB)), "joined while open");
            let mut outcome = None;
            match end {
                End::Finish => outcome = Some(job.finish(json!({}))),
                End::Fail => outcome = Some(job.fail("lab", "the lab failed it", json!({}))),
                End::Drop => drop(job),
                End::JobsStop => {
                    ctl.jobs
                        .stop_job(id, "the lab stopped it")
                        .expect("running");
                    outcome = Some(job.finish(json!({})));
                }
                End::TeapotStop => {
                    let _ = ctl
                        .stop
                        .stop(teapot_engine::stop::StopReason::Operator, "teapot stop");
                    outcome = Some(job.finish(json!({})));
                }
                End::EngineStop => {
                    assert_eq!(ctl.jobs.shutdown("the engine is stopping"), 1);
                    drop(job);
                }
                End::TimeBudget => {
                    sleep(cx.now(), Duration::from_secs(6)).await;
                    outcome = Some(job.finish(json!({})));
                }
            }
            let t0 = cx.now();
            listener.closed(&cx).await;
            let took = Duration::from_nanos(cx.now().duration_since(t0));
            let accepts = ctl.net.client(addr(JOB)).is_ok();
            let own = ctl.listeners.contains(addr(JOB));
            let mut buf = [0_u8; 256];
            let stuck_read = stuck.read(&mut buf).await.unwrap_or(0);
            let idle_read = idle.read(&mut buf).await.unwrap_or(0);
            let state = outcome.map(|o| o.state);
            (took, accepts, own, stuck_read, idle_read, state)
        },
    );
    ran.net.assert_untouched(sock(APP_IP, 80));
    ran.out
}

#[test]
fn every_way_a_job_ends_closes_its_listener_and_its_connections() {
    let cases = [
        (End::Finish, Some(JobState::Completed)),
        (End::Fail, Some(JobState::Failed)),
        (End::Drop, None),
        (End::JobsStop, Some(JobState::Stopped)),
        (End::TeapotStop, Some(JobState::Stopped)),
        (End::EngineStop, None),
        (End::TimeBudget, Some(JobState::Budget)),
    ];
    for (i, (end, want)) in cases.into_iter().enumerate() {
        let (took, accepts, own, stuck, idle, state) = ended_by(10 + i as u64, end);
        // Closed by the job's end, not by a timeout (the header timeout is
        // 30 s): the stuck client cannot hold the job open.
        assert!(took < Duration::from_secs(2), "{end:?}: {took:?}");
        assert!(!accepts, "{end:?}: the address still accepts");
        assert!(!own, "{end:?}: still in the own-listener set");
        assert_eq!(stuck, 0, "{end:?}: the stuck connection got bytes");
        assert_eq!(idle, 0, "{end:?}: the idle connection got bytes");
        assert_eq!(state, want, "{end:?}");
    }
}

#[test]
fn a_client_that_stops_reading_mid_response_cannot_hold_the_job_open() {
    let ran = run(
        21,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            // The client reads nothing: the job listener's writes to it stop
            // after the first 100 bytes, for longer than the run.
            ctl.net.fault(
                addr(JOB),
                NetEnd::Far,
                ConnSel::All,
                FaultPlan::new().write(DirPlan::new().stall_at(100, Duration::from_hours(24))),
            );
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let mut c = ctl.job_client();
            c.write_all(get("http://big.example.test/").as_bytes())
                .await
                .expect("write");
            sleep(cx.now(), Duration::from_millis(50)).await;
            let upstream: Vec<_> = ctl
                .net
                .connections()
                .into_iter()
                .filter(|conn| conn.addr == sock(BIG_IP, 80))
                .collect();
            let mid_response =
                upstream.len() == 1 && !upstream[0].near.dropped && upstream[0].far.bytes_out > 100;
            let delivered = ctl
                .net
                .connections()
                .into_iter()
                .filter(|conn| conn.addr == addr(JOB))
                .map(|conn| conn.far.bytes_out)
                .sum::<u64>();
            let outcome = job.finish(json!({}));
            let t0 = cx.now();
            listener.closed(&cx).await;
            let took = Duration::from_nanos(cx.now().duration_since(t0));
            let upstream_dropped = ctl
                .net
                .connections()
                .into_iter()
                .filter(|conn| conn.addr == sock(BIG_IP, 80))
                .all(|conn| conn.near.dropped);
            let client_open = ctl
                .net
                .connections()
                .into_iter()
                .filter(|conn| conn.addr == addr(JOB))
                .any(|conn| !conn.far.dropped);
            drop(c);
            (
                mid_response,
                delivered,
                took,
                upstream_dropped,
                client_open,
                outcome,
            )
        },
    );
    let (mid_response, delivered, took, upstream_dropped, client_open, outcome) = &ran.out;
    assert!(
        *mid_response,
        "the response was in flight when the job ended"
    );
    assert!(*delivered <= 100, "the client got {delivered} bytes");
    assert!(*took < Duration::from_secs(2), "{took:?}");
    assert!(*upstream_dropped, "the peer's connection is closed too");
    assert!(!*client_open, "the client's connection is closed");
    assert_eq!(outcome.state, JobState::Completed);
}

#[test]
fn connections_over_the_cap_are_refused_not_queued() {
    let ran = run(
        20,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let held: Vec<NetStream> = (0..MAX_CONNECTIONS).map(|_| ctl.job_client()).collect();
            sleep(cx.now(), Duration::from_millis(10)).await;
            let mut over = ctl.job_client();
            let busy = read_response(&mut over).await;
            let stats = listener.connections();
            let jobs = ctl.jobs.status();
            drop(held);
            let outcome = job.finish(json!({}));
            listener.closed(&cx).await;
            (busy, stats, jobs, outcome)
        },
    );
    let (busy, stats, jobs, outcome) = &ran.out;
    // `proxy status` (`health.jobs`) lists the listener under its job.
    assert_eq!(jobs.active.len(), 1);
    assert_eq!(
        jobs.active[0].listeners,
        [JobListenerStatus {
            address: JOB.to_owned(),
            connections_open: MAX_CONNECTIONS as u64,
        }]
    );
    assert!(busy.starts_with("HTTP/1.1 503"), "{busy}");
    assert_eq!(stats.over_cap, 1);
    assert_eq!(stats.active, MAX_CONNECTIONS);
    assert_eq!(outcome.counters.sent, 0);
}

// ---- loops ----------------------------------------------------------------------------

#[test]
fn the_loop_guard_knows_the_job_listener_while_it_is_open() {
    let mut s = default_scope();
    assert_eq!(
        s.add(ScopeEntry::parse("127.0.0.1").expect("entry")),
        Ok(true)
    );
    let ran = run(30, s, JobLimits::default(), |cx, ctl| async move {
        let (job, listener) = ctl.start(&cx, 50, None).await;
        // From the main listener to the job's: the connector's guard, the
        // one the replay client shares (bn-3uzz), refuses it.
        let from_main = exchange(ctl.main_client(), get("http://127.0.0.1:8090/")).await;
        // From the job's listener to the main one, and to itself.
        let to_main = exchange(ctl.job_client(), get("http://127.0.0.1:8080/")).await;
        let to_itself = exchange(ctl.job_client(), get("http://127.0.0.1:8090/")).await;
        let during = ctl.listeners.snapshot();
        let outcome = job.finish(json!({}));
        listener.closed(&cx).await;
        let after = ctl.listeners.snapshot();
        (from_main, to_main, to_itself, during, after, outcome)
    });
    let (from_main, to_main, to_itself, during, after, outcome) = &ran.out;
    assert!(from_main.starts_with("HTTP/1.1 403"), "{from_main}");
    assert!(from_main.contains("loop-detected"), "{from_main}");
    assert_eq!(refused_code(to_main).as_deref(), Some("loop-detected"));
    assert_eq!(refused_code(to_itself).as_deref(), Some("loop-detected"));
    assert_eq!(during, &[addr(PROXY), addr(JOB)]);
    assert_eq!(after, &[addr(PROXY)]);
    assert_eq!(outcome.counters.refused, 2);
    assert_eq!(outcome.counters.sent, 0);
    assert!(ran.net.dials().is_empty(), "{:?}", ran.net.dials());
}
