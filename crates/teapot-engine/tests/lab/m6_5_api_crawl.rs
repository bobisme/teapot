//! Lab tests of bn-35go (notes/m6-5-layout.md): `crawl start --from-api`
//! against the testbed's API description fixtures (bn-cr34), counted at the
//! testbed's exact counters.
//!
//! The crawl runs as the engine runs it: the operations are imported into a
//! real store (`api_docs::store`), read back and planned
//! (`crawl::from_api::read`), and crawled by `crawl::http::run_in_job` in a
//! job of `Jobs`, every request through `SessionSend` over the replay client
//! (a real pass file, the stop path, the window, a metered allocator, the
//! connector). Two testbeds listen: the app, in scope, and a second one,
//! on the pass but out of scope, whose own recorder proves it was never
//! asked. The testbed's counters are one per process: these tests take the
//! same turn as `testbed_spa.rs`, which resets them.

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
use teapot_api::commands::crawl::{ApiCrawl, ApiMethods, CrawlReport, CrawlSettings};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_core::api_doc;
use teapot_core::crawl::{Frontier, Options};
use teapot_core::flow::{Flow, FlowId, Origin};
use teapot_core::html::Url;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::crawl::from_api::{self, ApiPlan, Selection};
use teapot_engine::crawl::http::{
    CrawlEnv, CrawlFailure, CrawlPlan, Live, blank, host_in_scope, run_in_job,
};
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobOutcome, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{ReplayClient, ReplayParts, ReplaySettings};
use teapot_engine::sessions::{SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::api_docs::{self, Import, SourceKind};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::{WriterConfig, WriterJobOutcome};
use teapot_testbed::endpoints::app::api_docs::{OPENAPI, POSTMAN};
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
const MAX_TIME: Duration = Duration::from_secs(3_600);

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

/// The fixture's counters of its REST operations.
const HEALTH: &str = "docs_api_health";
const LIST: &str = "docs_api_teas_list";
const GET: &str = "docs_api_teas_get";
const REVIEWS: &str = "docs_api_reviews";
const CREATE: &str = "docs_api_teas_create";
const DELETE: &str = "docs_api_teas_delete";
const STATS: &str = "docs_api_internal_stats";
const RESTOCK: &str = "docs_api_restock";
const ALL_COUNTERS: [&str; 8] = [HEALTH, LIST, GET, REVIEWS, CREATE, DELETE, STATS, RESTOCK];

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope() -> Scope {
    let mut s = Scope::default();
    assert_eq!(s.add(ScopeEntry::parse(APP).expect("entry")), Ok(true));
    s
}

fn resolver() -> ScriptedResolver {
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))])
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "api-crawl-lab"
name = "api crawl lab"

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
        let acquired = dir.acquire("api-crawl-test").expect("acquire");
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

    /// Imports `text` as `api import FILE --server SERVER` stores it.
    fn import(&self, source: &str, text: &str, server: &str) {
        let doc = api_doc::parse(
            text.as_bytes(),
            &api_doc::Options {
                server: Some(api_doc::parse_server(server).expect("server")),
                limits: api_doc::Limits::DEFAULT,
            },
        )
        .expect("the fixture parses");
        let digest = api_doc::digest(text.as_bytes());
        let size = text.len() as u64;
        let (source, server) = (source.to_owned(), server.to_owned());
        self.handle()
            .run_on_writer(move |conn, _, _, _| {
                let stored = api_docs::store(
                    conn,
                    &doc,
                    &Import {
                        kind: SourceKind::File,
                        source: &source,
                        digest: &digest,
                        size,
                        server: Some(&server),
                        at_ns: 0,
                    },
                )
                .expect("store");
                WriterJobOutcome::no_flow_change(stored)
            })
            .expect("writer");
    }

    /// The plan `crawl start --from-api all` makes under `scope`.
    fn plan(&self, methods: ApiMethods, in_scope: &dyn Fn(&Url) -> bool) -> ApiPlan {
        let conn = open_read(&self.dir).expect("reader");
        from_api::read(&conn, Selection::All, methods, in_scope).expect("plan")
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

/// The scope test the engine gives the plan and the frontier.
fn in_app_scope(url: &Url) -> bool {
    url.host_str() == Some(APP)
}

// ---- the engine ---------------------------------------------------------------------

#[derive(Clone)]
struct Ctl {
    sender: SessionSend<ScriptedResolver, VirtualNet>,
    jobs: Jobs,
    scope: ScopeSnapshot,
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

fn run<T, F, Fut>(seed: u64, store: Store, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let app = Recorder::new();
    let other = Recorder::new();
    let (app_count, other_count) = (app.clone(), other.clone());
    let net = VirtualNet::new();
    let capture = store.handle();
    let dir = scratch();
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    let lab =
        Lab::new("api-crawl")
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
                    scope: gate.scope().clone(),
                    stop,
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
        include_destructive: false,
    }
}

/// Crawls `plan` in a job of at most `max_requests`, as `crawl start
/// --from-api` does: no seeds, no session.
async fn crawl(cx: &Cx, ctl: &Ctl, plan: ApiPlan, max_requests: u64) -> Crawled {
    crawl_with(cx, ctl, plan, max_requests, Options::default()).await
}

/// [`crawl`] under `options` (`--include-destructive` is `Avoid::none()`).
async fn crawl_with(
    cx: &Cx,
    ctl: &Ctl,
    plan: ApiPlan,
    max_requests: u64,
    options: Options,
) -> Crawled {
    let include_destructive = options.avoid.is_empty();
    let spec = JobSpec::new("crawl", json!({ "from_api": "all" }))
        .max_requests(max_requests)
        .max_time(MAX_TIME);
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    let id = job.id().0;
    let live = Live::register(
        id,
        blank(
            SessionUsed {
                name: None,
                source: SessionSource::None,
            },
            Vec::new(),
            CrawlSettings {
                include_destructive,
                ..settings(max_requests)
            },
            teapot_api::registry::CommandLine::fixed("teapot sitemap show"),
        ),
    );
    let env = CrawlEnv {
        sender: &ctl.sender,
        scope: &ctl.scope,
    };
    let crawl_plan = CrawlPlan {
        seeds: Vec::new(),
        options,
        session: None,
        api: Some(plan),
    };
    let (report, failure) = Box::pin(run_in_job(cx, &env, &job.job_ref(), crawl_plan, &live)).await;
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

/// What the dry run says: the same pushes into a fresh frontier.
fn estimate(plan: &ApiPlan, scope: &ScopeSnapshot) -> ApiCrawl {
    let scope = scope.clone();
    let mut frontier = Frontier::new(Options::default(), move |u: &Url| host_in_scope(&scope, u))
        .expect("frontier");
    let verdicts = from_api::queue(&mut frontier, plan);
    from_api::report(plan, &verdicts)
}

fn counters() -> Vec<(&'static str, u64)> {
    ALL_COUNTERS
        .iter()
        .map(|c| (*c, state::counter(c)))
        .collect()
}

fn method_of(flow: &Flow) -> String {
    flow.request
        .line
        .as_ref()
        .map_or_default(|l| String::from_utf8_lossy(&l.method.0).into_owned())
}

fn crawl_flows(flows: &[Flow]) -> Vec<&Flow> {
    flows.iter().filter(|f| f.origin == Origin::Crawl).collect()
}

fn api_store() -> Store {
    let store = Store::start();
    store.import("/fixtures/openapi3.json", OPENAPI, &format!("http://{APP}"));
    store.import("/fixtures/postman.json", POSTMAN, &format!("http://{APP}"));
    store
}

// ---- the tests -----------------------------------------------------------------------

#[test]
fn each_documented_safe_operation_is_requested_once_and_no_state_changing_one() {
    let _turn = crate::testbed_spa::turn();
    let store = api_store();
    let plan = store.plan(ApiMethods::Safe, &in_app_scope);
    let ran = run(1, store, |cx, ctl| async move {
        crawl(&cx, &ctl, plan, 100).await
    });
    let crawled = &ran.out;
    assert!(crawled.failure.is_none(), "{:?}", crawled.failure);
    assert_eq!(
        crawled.outcome.state.as_str(),
        "completed",
        "{:#?}",
        crawled.report
    );
    // At the testbed: every documented GET once, the documented-only one
    // included; neither POST nor DELETE, nor the operations the
    // descriptions leave out.
    assert_eq!(
        counters(),
        [
            (HEALTH, 1),
            (LIST, 1),
            (GET, 1),
            (REVIEWS, 1),
            (CREATE, 0),
            (DELETE, 0),
            (STATS, 0),
            (RESTOCK, 0)
        ]
    );
    assert_eq!(ran.app, 4);
    assert_eq!(ran.other, 0);
    let api = crawled.report.api.as_ref().expect("api report");
    assert_eq!((api.read, api.planned, api.state_changing), (6, 4, 0));
    assert_eq!(api.methods, "safe");
    assert_eq!(api.allowed, ["GET", "HEAD", "OPTIONS"]);
    let skipped: Vec<(&str, u64)> = api
        .skipped
        .iter()
        .map(|s| (s.reason.as_str(), s.count))
        .collect();
    assert_eq!(skipped, [("method-not-allowed", 2)]);
    // Provenance: crawl flows, each tagged as built from a description.
    let flows = crawl_flows(&ran.flows);
    assert_eq!(flows.len(), 4);
    for flow in &flows {
        assert!(
            flow.annotations.tags.iter().any(|t| t == from_api::TAG),
            "{:?}",
            flow.annotations.tags
        );
        assert!(
            flow.annotations
                .tags
                .iter()
                .any(|t| t.starts_with(from_api::DOC_TAG)),
            "{:?}",
            flow.annotations.tags
        );
        assert_eq!(method_of(flow), "GET");
    }
    // The values came from the examples.
    let targets: Vec<String> = api
        .operations
        .iter()
        .filter_map(|o| o.target.as_ref().map(|t| t.as_str().to_owned()))
        .collect();
    assert!(
        targets.contains(&format!(
            "http://{APP}/app/docs-api/v1/teas?kind=green&limit=10"
        )),
        "{targets:?}"
    );
    assert!(
        targets.contains(&format!("http://{APP}/app/docs-api/v1/teas/1/reviews")),
        "{targets:?}"
    );
}

#[test]
fn with_the_opt_in_the_estimate_matches_the_sends() {
    let _turn = crate::testbed_spa::turn();
    let store = api_store();
    let plan = store.plan(ApiMethods::All, &in_app_scope);
    let ran = run(2, store, move |cx, ctl| async move {
        let before = estimate(&plan, &ctl.scope);
        let crawled = crawl(&cx, &ctl, plan, 100).await;
        (before, crawled)
    });
    let (before, crawled) = &ran.out;
    assert!(crawled.failure.is_none(), "{:?}", crawled.failure);
    let est: Vec<(&str, &str, u64)> = before
        .estimate
        .iter()
        .map(|e| (e.method.as_str(), e.origin.as_str(), e.count))
        .collect();
    let origin = format!("http://{APP}");
    assert_eq!(
        est,
        [
            ("GET", origin.as_str(), 4),
            ("POST", origin.as_str(), 1),
            ("DELETE", origin.as_str(), 1)
        ]
    );
    assert_eq!(before.state_changing, 2);
    // What the testbed counted is the estimate, method by method.
    assert_eq!(
        counters(),
        [
            (HEALTH, 1),
            (LIST, 1),
            (GET, 1),
            (REVIEWS, 1),
            (CREATE, 1),
            (DELETE, 1),
            (STATS, 0),
            (RESTOCK, 0)
        ]
    );
    let flows = crawl_flows(&ran.flows);
    for (method, _, count) in &est {
        assert_eq!(
            flows.iter().filter(|f| method_of(f) == *method).count() as u64,
            *count,
            "{method}"
        );
    }
    assert_eq!(ran.app, 6);
    // The run's own report says the same as the dry run.
    let api = crawled.report.api.as_ref().expect("api");
    assert_eq!(api.estimate, before.estimate);
    assert_eq!(crawled.report.state_changing, 2);
    // The POST carried the JSON body built from the examples.
    let post = flows
        .iter()
        .find(|f| method_of(f) == "POST")
        .expect("the POST");
    assert_eq!(
        post.request.headers.get(b"content-type"),
        Some(&b"application/json"[..])
    );
}

#[test]
fn an_out_of_scope_server_sends_nothing() {
    let _turn = crate::testbed_spa::turn();
    let store = Store::start();
    store.import(
        "/fixtures/openapi3.json",
        OPENAPI,
        &format!("http://{OTHER}"),
    );
    store.import("/fixtures/postman.json", POSTMAN, &format!("http://{APP}"));
    let planned = store.plan(ApiMethods::All, &in_app_scope);
    // Even a plan made without the scope test is stopped at the frontier.
    let unchecked = store.plan(ApiMethods::All, &|_| true);
    let ran = run(3, store, move |cx, ctl| async move {
        let first = crawl(&cx, &ctl, planned, 100).await;
        let second = crawl(&cx, &ctl, unchecked, 100).await;
        (first, second)
    });
    let (first, second) = &ran.out;
    // The second listener was never asked, though it is on the pass.
    assert_eq!(ran.other, 0);
    let api = first.report.api.as_ref().expect("api");
    let out = api
        .skipped
        .iter()
        .find(|s| s.reason == "out-of-scope")
        .map_or(0, |s| s.count);
    assert_eq!(out, 6, "{api:#?}");
    assert_eq!(api.planned, 6);
    let api = second.report.api.as_ref().expect("api");
    let out = api
        .skipped
        .iter()
        .find(|s| s.reason == "out-of-scope")
        .map_or(0, |s| s.count);
    assert_eq!(out, 6, "the frontier's scope test: {api:#?}");
    // The in-scope document was crawled, once by each crawl.
    assert_eq!(ran.app, 6 + 6);
    for flow in crawl_flows(&ran.flows) {
        assert_eq!(
            flow.destination.as_ref().map(|d| d.host.as_str()),
            Some(APP)
        );
    }
}

/// An `OpenAPI` document of `n` GET operations on the app.
fn many_paths(n: usize) -> String {
    let paths: serde_json::Map<String, serde_json::Value> = (0..n)
        .map(|i| {
            (
                format!("/app/docs-api/v1/many/p{i}"),
                json!({ "get": { "responses": { "200": { "description": "ok" } } } }),
            )
        })
        .collect();
    json!({
        "openapi": "3.0.3",
        "info": { "title": "many", "version": "1" },
        "paths": paths,
    })
    .to_string()
}

#[test]
fn a_stop_ends_an_api_crawl_mid_way() {
    let _turn = crate::testbed_spa::turn();
    let store = Store::start();
    store.import(
        "/fixtures/many.json",
        &many_paths(60),
        &format!("http://{APP}"),
    );
    let plan = store.plan(ApiMethods::Safe, &in_app_scope);
    let ran = run(4, store, |cx, ctl| async move {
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
                    if sent >= 3 {
                        controller.stop.stop(StopReason::Operator, "teapot stop");
                        return true;
                    }
                    asupersync::time::sleep(scx.now(), Duration::from_millis(1)).await;
                }
                false
            })
            .expect("spawn");
        let crawled = crawl(&cx, &ctl, plan, 1_000).await;
        let mut watch = watch;
        let stopped = watch.join(&cx).await.unwrap_or(false);
        (crawled, stopped)
    });
    let (crawled, stopped) = &ran.out;
    assert!(stopped, "the stop was sent");
    assert_eq!(
        crawled.outcome.state.as_str(),
        "stopped",
        "{:?}",
        crawled.outcome
    );
    let sent = crawled.outcome.counters.sent;
    assert!((3..60).contains(&sent), "{sent}");
    assert_eq!(ran.app, sent);
    assert_eq!(crawl_flows(&ran.flows).len() as u64, sent);
    assert!(crawled.report.frontier > 0, "work was left");
}

#[test]
fn the_same_frontier_in_any_import_order() {
    let frontier_of = |first: (&str, &str), second: (&str, &str)| {
        let store = Store::start();
        for (source, text) in [first, second] {
            store.import(source, text, &format!("http://{APP}"));
        }
        let plan = store.plan(ApiMethods::All, &in_app_scope);
        drop(store.finish());
        let mut frontier = Frontier::new(Options::default(), in_app_scope).expect("frontier");
        let verdicts = from_api::queue(&mut frontier, &plan);
        let mut items = Vec::new();
        while let Some(item) = frontier.next() {
            items.push((
                item.method,
                item.url.to_string(),
                item.api_body.map(|b| (b.bytes, b.content_type)),
            ));
        }
        (verdicts, items)
    };
    let openapi = ("/fixtures/openapi3.json", OPENAPI);
    let postman = ("/fixtures/postman.json", POSTMAN);
    let one = frontier_of(openapi, postman);
    let other = frontier_of(postman, openapi);
    assert_eq!(one, other);
    assert_eq!(one.1.len(), 6);
}

// ---- review cr-nxbzl8: what a description cannot vouch for is never sent -------------

/// An `OpenAPI` document with every operation the planner must refuse: a path
/// that escapes its base, values made from the type alone, and declared
/// bodies it cannot build.
const UNVOUCHED_OPENAPI: &str = r#"{
  "openapi": "3.0.3",
  "info": {"title": "unvouched", "version": "1"},
  "paths": {
    "/base/.{id}/charge": {"get": {"parameters": [
      {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}, "example": "."}]}},
    "/other/{a}{b}/charge": {"get": {"parameters": [
      {"name": "a", "in": "path", "required": true, "schema": {"type": "string"}, "example": "."},
      {"name": "b", "in": "path", "required": true, "schema": {"type": "string"}, "example": "."}]}},
    "/base/%2e%2e/charge": {"get": {}},
    "/users/{id}": {"get": {"parameters": [
      {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}]}},
    "/users": {
      "get": {"parameters": [
        {"name": "limit", "in": "query", "required": true, "schema": {"type": "integer"}}]},
      "post": {"requestBody": {"required": true, "content": {"application/json": {"schema": {
        "type": "object", "required": ["enabled"], "properties": {"enabled": {"type": "boolean"}}}}}}}},
    "/mode": {"put": {"requestBody": {"required": true, "content": {"application/x-www-form-urlencoded": {"schema": {
      "type": "object", "required": ["mode"], "properties": {"mode": {"type": "string"}}}}}}}},
    "/charge": {"post": {"requestBody": {"required": true, "content": {"application/xml": {
      "schema": {"type": "string"}}}}}},
    "/nums": {"put": {"requestBody": {"required": true, "content": {"application/json": {
      "schema": {"type": "array", "items": {"type": "integer"}}}}}}},
    "/obj": {"patch": {"requestBody": {"required": true, "content": {"application/json": {
      "schema": {"type": "object"}}}}}},
    "/empty-content": {"post": {"requestBody": {"required": true, "content": {}}}}
  }
}"#;

/// The same in a Postman collection: raw bodies it cannot build.
const UNVOUCHED_POSTMAN: &str = r#"{
  "info": {"name": "unvouched", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
  "item": [
    {"request": {"method": "POST", "url": "http://app.example.test/raw-xml",
                 "body": {"mode": "raw", "raw": "<charge amount=\"5\"/>", "options": {"raw": {"language": "xml"}}}}},
    {"request": {"method": "DELETE", "url": "http://app.example.test/raw-array",
                 "body": {"mode": "raw", "raw": "[1, 2]", "options": {"raw": {"language": "json"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/space-xml",
                 "body": {"mode": "raw", "raw": " ", "options": {"raw": {"language": "xml"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/space-json",
                 "body": {"mode": "raw", "raw": " ", "options": {"raw": {"language": "json"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/space-none",
                 "body": {"mode": "raw", "raw": " "}}},
    {"request": {"method": "POST", "url": "http://app.example.test/empty-xml",
                 "body": {"mode": "raw", "raw": "", "options": {"raw": {"language": "xml"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/empty-json",
                 "body": {"mode": "raw", "raw": "", "options": {"raw": {"language": "json"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/empty-none",
                 "body": {"mode": "raw", "raw": ""}}},
    {"request": {"method": "POST", "url": "http://app.example.test/missing-xml",
                 "body": {"mode": "raw", "options": {"raw": {"language": "xml"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/missing-json",
                 "body": {"mode": "raw", "options": {"raw": {"language": "json"}}}}},
    {"request": {"method": "POST", "url": "http://app.example.test/missing-none",
                 "body": {"mode": "raw"}}},
    {"request": {"method": "POST", "url": "http://app.example.test/no-pairs",
                 "body": {"mode": "urlencoded", "urlencoded": []}}},
    {"request": {"method": "POST", "url": "http://app.example.test/no-parts",
                 "body": {"mode": "formdata", "formdata": []}}},
    {"request": {"method": "POST", "url": "http://app.example.test/modeless-raw",
                 "body": {"raw": " "}}},
    {"request": {"method": "POST", "url": "http://app.example.test/empty-object", "body": {}}},
    {"request": {"method": "POST", "url": "http://app.example.test/modeless-pairs",
                 "body": {"urlencoded": [{"key": "a", "value": "1"}]}}},
    {"request": {"method": "POST", "url": "http://app.example.test/modeless-parts",
                 "body": {"formdata": [{"key": "a", "value": "1"}]}}},
    {"request": {"method": "POST", "url": "http://app.example.test/bogus-mode",
                 "body": {"mode": "bogus"}}},
    {"request": {"method": "POST", "url": "http://app.example.test/disabled",
                 "body": {"disabled": true, "mode": "raw", "raw": "x"}}},
    {"request": {"method": "POST", "url": "http://app.example.test/null-body", "body": null}}
  ]
}"#;

/// What the plan makes of each [`UNVOUCHED_OPENAPI`] and
/// [`UNVOUCHED_POSTMAN`] operation but the null body: (operation, reason,
/// detail), sorted.
fn unvouched_outcomes() -> Vec<(String, String, String)> {
    let row = |op: &str, reason: &str, detail: &str| {
        (op.to_owned(), reason.to_owned(), detail.to_owned())
    };
    let mut expected = vec![
        // Round 3 (the lead's rule): a present `body` member declares one.
        row(
            "POST /bogus-mode",
            "unsupported-body",
            "body application/octet-stream",
        ),
        row("POST /disabled", "unsupported-body", "body text/plain"),
        row(
            "POST /empty-object",
            "unsupported-body",
            "body application/octet-stream",
        ),
        row(
            "POST /modeless-pairs",
            "unsupported-body",
            "body application/octet-stream",
        ),
        row(
            "POST /modeless-parts",
            "unsupported-body",
            "body application/octet-stream",
        ),
        row(
            "POST /modeless-raw",
            "unsupported-body",
            "body application/octet-stream",
        ),
    ];
    expected.extend([
        row(
            "DELETE /raw-array",
            "unsupported-body",
            "body has no fields",
        ),
        row(
            "GET /base/%2e%2e/charge",
            "malformed-example",
            "path template",
        ),
        row("GET /base/.{id}/charge", "malformed-example", "path id"),
        row("GET /other/{a}{b}/charge", "malformed-example", "path a b"),
        row("GET /users", "missing-value", "query limit"),
        row("GET /users/{id}", "missing-value", "path id"),
        row("PATCH /obj", "unsupported-body", "body has no fields"),
        row("POST /charge", "unsupported-body", "body application/xml"),
        row(
            "POST /empty-content",
            "unsupported-body",
            "body application/octet-stream",
        ),
        row("POST /empty-json", "unsupported-body", "body has no fields"),
        row("POST /empty-none", "unsupported-body", "body text/plain"),
        row(
            "POST /empty-xml",
            "unsupported-body",
            "body application/xml",
        ),
        row(
            "POST /missing-json",
            "unsupported-body",
            "body has no fields",
        ),
        row("POST /missing-none", "unsupported-body", "body text/plain"),
        row(
            "POST /missing-xml",
            "unsupported-body",
            "body application/xml",
        ),
        row("POST /no-pairs", "unsupported-body", "body has no fields"),
        row(
            "POST /no-parts",
            "unsupported-body",
            "body multipart/form-data",
        ),
        row("POST /raw-xml", "unsupported-body", "body application/xml"),
        row("POST /space-json", "unsupported-body", "body has no fields"),
        row("POST /space-none", "unsupported-body", "body text/plain"),
        row(
            "POST /space-xml",
            "unsupported-body",
            "body application/xml",
        ),
        row("POST /users", "missing-value", "body enabled"),
        row("PUT /mode", "missing-value", "body mode"),
        row("PUT /nums", "unsupported-body", "body has no fields"),
    ]);
    expected.sort();
    expected
}

#[test]
fn an_operation_the_description_cannot_vouch_for_sends_nothing() {
    let _turn = crate::testbed_spa::turn();
    let store = Store::start();
    store.import(
        "/fixtures/unvouched.json",
        UNVOUCHED_OPENAPI,
        &format!("http://{APP}"),
    );
    store.import(
        "/fixtures/unvouched.postman.json",
        UNVOUCHED_POSTMAN,
        &format!("http://{APP}"),
    );
    let plan = store.plan(ApiMethods::All, &in_app_scope);
    // Only a null `body` is no body: that request alone resolves, bodyless.
    let resolved: Vec<(String, bool)> = plan
        .ops
        .iter()
        .filter_map(|p| p.outcome.as_ref().ok())
        .map(|r| (r.entry.url.path().to_owned(), r.entry.body.is_some()))
        .collect();
    assert_eq!(resolved, [("/null-body".to_owned(), false)]);
    let mut outcomes: Vec<(String, String, String)> = plan
        .ops
        .iter()
        .filter(|p| p.operation != "/null-body")
        .map(|p| {
            let skip = p.outcome.as_ref().expect_err("nothing else resolves");
            (
                format!("{} {}", p.method, p.operation),
                skip.reason.to_owned(),
                skip.detail.clone().unwrap_or_default(),
            )
        })
        .collect();
    outcomes.sort();
    let expected = unvouched_outcomes();
    assert_eq!(outcomes, expected);
    let ran = run(7, store, |cx, ctl| async move {
        crawl(&cx, &ctl, plan, 100).await
    });
    assert_eq!(ran.out.report.api.as_ref().map(|a| a.planned), Some(1));
    // Nothing else reached either testbed: the one flow is the bodyless
    // POST of the null body.
    assert_eq!((ran.app, ran.other), (1, 0));
    let flows = crawl_flows(&ran.flows);
    assert_eq!(flows.len(), 1);
    assert_eq!(method_of(flows[0]), "POST");
    assert_eq!(
        flows[0].request.line.as_ref().map(|l| l.target.0.clone()),
        Some(b"/null-body".to_vec())
    );
}

/// Bodies the avoid rules refuse, as an HTML form's fields would be.
const DESTRUCTIVE_OPENAPI: &str = r#"{
  "openapi": "3.0.3",
  "info": {"title": "destructive", "version": "1"},
  "paths": {
    "/form-action": {"post": {"requestBody": {"required": true, "content": {
      "application/x-www-form-urlencoded": {
        "schema": {"type": "object", "required": ["action"], "properties": {"action": {"type": "string"}}},
        "example": {"action": "disable"}}}}}},
    "/json-action": {"post": {"requestBody": {"required": true, "content": {
      "application/json": {
        "schema": {"type": "object", "required": ["action"], "properties": {"action": {"type": "string"}}},
        "example": {"action": "disable"}}}}}},
    "/json-nested": {"put": {"requestBody": {"required": true, "content": {
      "application/json": {
        "schema": {"type": "object", "required": ["x"], "properties": {"x": {"type": "object"}}},
        "example": {"x": {"action": "delete"}}}}}}},
    "/json-setting": {"patch": {"requestBody": {"required": true, "content": {
      "application/json": {
        "schema": {"type": "object", "required": ["security"], "properties": {"security": {"type": "string"}}},
        "example": {"security": "low"}}}}}}
  }
}"#;

#[test]
fn an_api_body_the_avoid_rules_refuse_is_sent_only_with_include_destructive() {
    let _turn = crate::testbed_spa::turn();
    let crawled = |seed: u64, options: Options| {
        let store = Store::start();
        store.import(
            "/fixtures/destructive.json",
            DESTRUCTIVE_OPENAPI,
            &format!("http://{APP}"),
        );
        let plan = store.plan(ApiMethods::All, &in_app_scope);
        assert_eq!(plan.entries().count(), 4, "every body is built: {plan:#?}");
        run(seed, store, move |cx, ctl| async move {
            crawl_with(&cx, &ctl, plan, 100, options).await
        })
    };
    // Default avoid list: each is refused at the frontier, nothing is sent.
    let ran = crawled(8, Options::default());
    let api = ran.out.report.api.as_ref().expect("api report");
    let mut outcomes: Vec<(&str, &str)> = api
        .operations
        .iter()
        .map(|o| (o.operation.as_str(), o.outcome.as_str()))
        .collect();
    outcomes.sort_unstable();
    assert_eq!(
        outcomes,
        [
            ("/form-action", "destructive"),
            ("/json-action", "destructive"),
            ("/json-nested", "destructive"),
            ("/json-setting", "destructive"),
        ]
    );
    assert_eq!((api.planned, api.state_changing), (0, 0));
    assert_eq!(ran.app, 0);
    assert_eq!(crawl_flows(&ran.flows).len(), 0);
    // `--include-destructive`: each is sent once, with its body.
    let ran = crawled(
        9,
        Options {
            avoid: teapot_core::crawl::Avoid::none(),
            ..Options::default()
        },
    );
    assert_eq!(ran.app, 4);
    let mut sent: Vec<String> = crawl_flows(&ran.flows)
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                method_of(f),
                f.request
                    .line
                    .as_ref()
                    .map_or_default(|l| String::from_utf8_lossy(&l.target.0).into_owned())
            )
        })
        .collect();
    sent.sort();
    assert_eq!(
        sent,
        [
            "PATCH /json-setting",
            "POST /form-action",
            "POST /json-action",
            "PUT /json-nested",
        ]
    );
}
