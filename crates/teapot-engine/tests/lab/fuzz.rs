//! Lab tests of the fuzz job (`teapot_engine::fuzz`). Owner: bn-1hcj (M5,
//! notes/m5-layout.md); bn-2b2e (`--preset content`) adds its tests here
//! after it.
//!
//! The job runs as the engine runs it: `fuzz::run` in a job of `Jobs`, every
//! request through `SessionSend` over the replay client (a real pass file,
//! the stop path, the window, a metered allocator, the connector, a real
//! store for flows and result rows) on the lab's virtual network and clock.
//! The CLI tests (`crates/teapot/tests/cli/fuzz.rs`) hold the acceptance
//! criteria through the binary; these hold what needs a hostile origin and
//! exact counts: the budget at the peer's own counter, a refused send that
//! costs no unit and ends the run with its row, and an origin that answers
//! with 50 MiB, with a lie about its length and with bytes that are no HTTP.
//!
//! The testbed's state is one per process: these tests take the same turn as
//! `testbed_spa.rs`.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use hallpass::StateDir;
use serde_json::json;
use teapot_core::challenge::Matcher;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::fuzz::rules::{MatchRule, Mode, Shape};
use teapot_core::points::spec::Spec;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::fuzz::build::{PointSet, Positions, point_options};
use teapot_engine::fuzz::{Env, Plan, RunOutcome, Stop, StoreSink, Target, run};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{ReplayClient, ReplayParts, ReplaySettings};
use teapot_engine::sessions::{SessionSend, Sessions};
use teapot_engine::stop::StopController;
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
use teapot_store::fuzz::{Query, ResultRow, rows};
use teapot_store::jobs::NewJob;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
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
/// A fixed time for the rows (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;
/// Bytes of the hostile origin's big answer.
const BIG_BYTES: usize = 50 * 1024 * 1024;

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
    use std::fmt::Write as _;
    let mut text = format!(
        r#"format = 1
id = "fuzz-lab"
name = "fuzz lab"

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
        let acquired = dir.acquire("fuzz-test").expect("acquire");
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

    /// Stops the writer and reads the rows of `job`.
    fn finish(mut self, job: u64) -> Vec<ResultRow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        rows(
            &conn,
            &Query {
                job,
                ..Query::default()
            },
        )
        .expect("rows")
    }
}

// ---- the hostile origin ------------------------------------------------------------

/// What the hostile origin answers for `target`: the payload is the value of
/// `x`.
fn hostile(target: &str) -> Vec<u8> {
    let value = target.split("x=").nth(1).unwrap_or("");
    match value {
        // Fifty MiB.
        "big" => {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: {BIG_BYTES}\r\n\r\n"
            )
            .into_bytes();
            out.resize(out.len() + BIG_BYTES, b'a');
            out
        }
        // A length that is a lie: the body stops short.
        "lie" => b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1000\r\n\r\nshort".to_vec(),
        // Bytes that are no HTTP at all.
        "junk" => vec![0xff, 0x00, 0x1b, b'[', b'2', b'J', 0x07, 0xfe],
        // An escape sequence in a header and the body.
        "esc" => b"HTTP/1.1 200 OK\r\nConnection: close\r\nX-Evil: \x1b[2Jred\r\nContent-Length: 6\r\n\r\n\x1b]0;x\x07"
            .to_vec(),
        other => {
            let body = format!("{{\"value\":\"{other}\"}}");
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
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
    for part in hostile(&target).chunks(64 * 1024) {
        if stream.write_all(part).await.is_err() {
            return;
        }
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

// ---- the world ---------------------------------------------------------------------

#[derive(Clone)]
struct Ctl {
    sender: SessionSend<ScriptedResolver, VirtualNet>,
    jobs: Jobs,
    scope: ScopeSnapshot,
    capture: CaptureHandle,
    clock: SharedClock,
}

struct Ran<T> {
    out: T,
    rows: Vec<ResultRow>,
    /// Units used by the run.
    units: u64,
    /// Requests the testbed read (its recorder).
    testbed: u64,
    job: u64,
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

/// Runs `scenario` in a lab world; it returns the job's id with its value.
#[allow(
    clippy::too_many_lines,
    reason = "the engine's parts built in order, as in the other lab files"
)]
fn run_world<T, F, Fut>(seed: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = (u64, T)> + std::marker::Send + 'static,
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
    let sessions = Sessions::new(clock.clone());
    let lab = Lab::new("fuzz")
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
            let ctl = Ctl {
                sender,
                jobs,
                scope: gate.scope().clone(),
                capture,
                clock,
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
    let ((job, out), units) = lab.output;
    let rows = store.finish(job);
    drop(dir);
    Ran {
        out,
        rows,
        units,
        testbed: peer.request_count(),
        job,
    }
}

// ---- requests ------------------------------------------------------------------------

fn request(host: &str, target: &str) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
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

/// A sniper run of `payloads` at `query:x` (`query:code` on the testbed)
/// of `GET target` at `host`.
fn plan(host: &str, target: &str, at: &str, payloads: &[&str], baseline: u64) -> Plan {
    let request = request(host, target);
    let specs = [at.to_owned()];
    let mut set = PointSet::of(&request, None, point_options(&specs));
    let parsed = Spec::parse_all(&specs).expect("specs");
    set.choose(&parsed).expect("a selection");
    let positions = Positions::Points(set);
    let lists = vec![
        payloads
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect::<Vec<_>>(),
    ];
    let shape = Shape::new(Mode::Sniper, positions.len(), vec![payloads.len()]).expect("shape");
    Plan {
        target: Target {
            flow: None,
            request,
            body: None,
            destination: Destination {
                scheme: Scheme::Http,
                host: host.to_owned(),
                port: 80,
            },
            listed: format!("GET {target}"),
        },
        positions,
        shape,
        lists,
        baseline,
        matching: None,
        extract: Vec::new(),
    }
}

/// Starts the job (its row written to the store, where the result rows
/// belong) and runs `plan` in it as `fuzz start` does.
async fn fuzz(cx: &Cx, ctl: &Ctl, plan: &Plan, max_requests: u64) -> (u64, RunOutcome, String) {
    let spec = JobSpec::new("fuzz", json!({"lab": true})).max_requests(max_requests);
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    let id = job.id().0;
    ctl.capture
        .run_on_writer(move |conn, _, _, _| {
            teapot_store::jobs::insert(
                conn,
                &NewJob {
                    id,
                    kind: "fuzz".to_owned(),
                    instance: "lab".to_owned(),
                    started_at: fixed_time(),
                    session: None,
                    scope: json!([]),
                    settings: json!({}),
                    pass: None,
                    max_requests: None,
                    max_time: None,
                },
            )
            .expect("the job row");
        })
        .expect("writer");
    let sink = StoreSink::new(ctl.capture.clone());
    let env = Env {
        sender: &ctl.sender,
        matcher: Arc::new(Matcher::default()),
        session: None,
        sink: Some(&sink),
        clock: &ctl.clock,
        // The writer commits on a real thread: waiting for it would deadlock
        // the virtual-time lab (the rows' `flow` may be empty here).
        settle: false,
    };
    let done = Box::pin(run(cx, &env, &job.job_ref(), plan)).await;
    let outcome = job.finish(json!({}));
    (id, done, outcome.state.as_str().to_owned())
}

// ---- the tests -----------------------------------------------------------------------

/// The budget is exact at the peer's own counter: the baseline's 3 and the
/// payloads' 7 are the 10 requests the testbed read, the job ends `budget`,
/// the rows are the 7 payloads and the units are the 10.
#[test]
fn the_budget_is_the_requests_the_peer_read_and_the_units_spent() {
    let _turn = crate::testbed_spa::turn();
    let codes: Vec<String> = (400..450).map(|n| n.to_string()).collect();
    let ran = run_world(1, move |cx, ctl| async move {
        let payloads: Vec<&str> = codes.iter().map(String::as_str).collect();
        let plan = plan(APP, "/status?code=200", "query:code", &payloads, 3);
        let (id, done, state) = fuzz(&cx, &ctl, &plan, 10).await;
        (id, (done, state))
    });
    let (done, state) = &ran.out;
    assert_eq!(state, "budget", "{done:?}");
    assert_eq!(done.sent, 10);
    assert_eq!((done.rows, done.stored, done.unstored), (7, 7, 0));
    assert!(matches!(done.stop, Some(Stop::Ended(_))), "{:?}", done.stop);
    assert_eq!(ran.testbed, 10, "the peer read exactly the budget");
    assert_eq!(ran.units, 10);
    assert_eq!(ran.rows.len(), 7);
    assert_eq!(ran.rows[0].payloads, ["400"]);
    assert_eq!(ran.rows[0].status, Some(400));
    assert!(
        ran.rows
            .iter()
            .all(|r| r.outcome == "sent" && r.similarity.is_some())
    );
    assert_eq!(ran.rows[6].seq, 6);
    assert!(ran.job > 0);
}

/// A refused send costs no unit: the target is out of scope, the first send
/// is refused, the run ends with that row and nothing reached the peer.
#[test]
fn a_refused_send_costs_no_unit_and_ends_the_run_with_its_row() {
    let _turn = crate::testbed_spa::turn();
    let ran = run_world(2, |cx, ctl| async move {
        ctl.scope.replace(Scope::default());
        let plan = plan(APP, "/status?code=200", "query:code", &["400", "401"], 0);
        let (id, done, state) = fuzz(&cx, &ctl, &plan, 100).await;
        (id, (done, state))
    });
    let (done, _) = &ran.out;
    assert_eq!(done.sent, 0);
    assert_eq!(ran.units, 0, "a refusal spends no unit");
    assert_eq!(ran.testbed, 0, "nothing reached the peer");
    match &done.stop {
        Some(Stop::Refused(e)) => assert_eq!(e.reason(), "out-of-scope"),
        other => panic!("{other:?}"),
    }
    assert_eq!(ran.rows.len(), 1);
    assert_eq!(ran.rows[0].outcome, "refused");
    assert_eq!(ran.rows[0].reason.as_deref(), Some("out-of-scope"));
    assert_eq!(ran.rows[0].status, None);
}

/// A hostile origin: 50 MiB, a lie about the length, bytes that are no
/// HTTP, escape sequences in a header and the body. Every payload is a row,
/// the run ends by itself, nothing panics, and the rows say what happened.
#[test]
fn a_hostile_origin_makes_rows_and_never_an_unbounded_run() {
    let _turn = crate::testbed_spa::turn();
    let ran = run_world(3, |cx, ctl| async move {
        let mut plan = plan(
            HOSTILE,
            "/v?x=ok",
            "query:x",
            &["big", "lie", "junk", "esc", "after"],
            1,
        );
        plan.matching = Some(MatchRule::parse("status:200").expect("a rule"));
        let (id, done, state) = fuzz(&cx, &ctl, &plan, 100).await;
        (id, (done, state))
    });
    let (done, state) = &ran.out;
    assert_eq!(state, "completed", "{done:?}");
    assert!(done.refusal.is_none() && done.stop.is_none(), "{done:?}");
    assert_eq!(ran.rows.len(), 5);
    let by_payload = |p: &str| {
        ran.rows
            .iter()
            .find(|r| r.payloads == [p])
            .unwrap_or_else(|| panic!("no row for {p}"))
    };
    let big = by_payload("big");
    assert_eq!(big.status, Some(200));
    assert_eq!(
        big.length,
        Some(BIG_BYTES as u64),
        "the length is the bytes read"
    );
    assert!(big.matched);
    // The lie and the junk are answers that did not come whole: a row, no
    // second try (the peer's connection count is the units).
    assert!(
        ["lie", "junk"]
            .iter()
            .all(|p| matches!(by_payload(p).outcome.as_str(), "unknown" | "sent")),
        "{:?}",
        ran.rows
    );
    assert_eq!(by_payload("esc").status, Some(200));
    assert_eq!(
        by_payload("after").outcome,
        "sent",
        "the run went on after them"
    );
    assert_eq!(by_payload("after").status, Some(200));
    assert_eq!(
        done.sent, 6,
        "the baseline and five payloads, each sent once"
    );
    assert_eq!(ran.units, 6);
}
