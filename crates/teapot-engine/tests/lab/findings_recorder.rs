//! Lab tests of the findings recorder (`teapot_engine::findings`). Owner:
//! bn-89xq (M5, notes/m5-layout.md).
//!
//! Every test runs the recorder on the lab runtime and the lab clock, over
//! the real store writer in a temporary project, and reads the rows back
//! through the writer. Nothing here touches the network.

use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde_json::json;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, FindingState, PointRef, Severity,
    TestKind,
};
use teapot_core::flow::FlowId;
use teapot_engine::capture::bus::{BusConfig, EngineEvent, Event, EventBus, EventKind, Item};
use teapot_engine::findings::{
    ATTEMPTS, CheckInfo, CheckReport, Outcome, RecordError, Recorder, group_key,
};
use teapot_engine::obs::counters::Counters;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::findings::{
    self as store, EndpointTest, FindingQuery, MAX_EVIDENCE_PER_REPORT, MAX_TITLE,
};
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
const PAIR: &str = "hunter2hunter2";
const OPAQUE: &str = "opaque-marker-xyz";
const SHAPE_A: &str = "s1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHAPE_B: &str = "s1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHAPE_C: &str = "s1-cccccccccccccccccccccccccccccccc";

fn at() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)
}

struct World {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: CaptureSupervisor,
    recorder: Arc<Recorder>,
    bus: EventBus,
}

impl World {
    fn handle(&self) -> CaptureHandle {
        self.supervisor.handle()
    }

    /// Runs `f` on the writer's connection and returns its result.
    fn read<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut teapot_store::annotate::Connection) -> R + Send + 'static,
    ) -> R {
        read(&self.handle(), f)
    }
}

fn read<R: Send + 'static>(
    capture: &CaptureHandle,
    f: impl FnOnce(&mut teapot_store::annotate::Connection) -> R + Send + 'static,
) -> R {
    capture
        .run_on_writer(move |conn, _, _, _| {
            teapot_store::writer::WriterJobOutcome::invalidated(f(conn))
        })
        .expect("writer")
}

/// A project with a running writer, jobs 1 and 2, and flows 1 to 6.
fn world() -> World {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("findings-recorder-test").expect("acquire");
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
            clock: Arc::new(at),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("supervisor");
    let handle = supervisor.handle();
    read(&handle, |conn| {
        conn.execute_batch(
            "INSERT INTO jobs (id, kind, state, instance, started_at) VALUES \
               (1, 'scan', 'running', 'i-1', 1), (2, 'scan', 'running', 'i-1', 2);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6)
             INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
                                host_rev, port, method, path, status, noise)
               SELECT i, 'complete', 'scan', 'originated', i, 'https', 'shop.example',
                      'elpmaxe.pohs', 443, 'GET', '/p/' || i, 200, 'none' FROM n;",
        )
        .expect("fixture");
    });
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let recorder = Arc::new(
        Recorder::new(handle, LabClock::default().shared(), bus.clone()).with_simulated_scheduler(),
    );
    World {
        _tmp: tmp,
        dir,
        _acquired: acquired,
        supervisor,
        recorder,
        bus,
    }
}

fn check(id: &str) -> CheckInfo {
    CheckInfo {
        id: id.to_owned(),
        title: format!("{id} found"),
        description: "What is wrong.".to_owned(),
        remediation: "Fix it.".to_owned(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        source: FindingSource::Active,
    }
}

fn endpoint(shape: &str, template: &str) -> Endpoint {
    Endpoint {
        shape_key: shape.to_owned(),
        scheme: "https".to_owned(),
        host: "shop.example".to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: template.to_owned(),
    }
}

fn point(name: &str) -> PointRef {
    PointRef {
        id: format!("query:{name}"),
        point: json!({ "location": "query", "name": name, "class": "text" }),
    }
}

fn evidence(flow: u64, role: EvidenceRole) -> Evidence {
    Evidence {
        flow: Some(FlowId(flow)),
        role,
        note: json!({ "shows": "the payload came back" }),
    }
}

fn report(shape: &str, template: &str, point_name: Option<&str>) -> CheckReport {
    let mut r = CheckReport::new(endpoint(shape, template));
    r.point = point_name.map(point);
    r.job = Some(1);
    r
}

/// Records `reports` of `info` in one lab run.
fn record_all(
    world: &World,
    info: &CheckInfo,
    reports: Vec<CheckReport>,
) -> Vec<Result<Outcome, RecordError>> {
    let recorder = Arc::clone(&world.recorder);
    let info = info.clone();
    Lab::new("findings recorder")
        .run(1, move |cx| async move {
            let mut out = Vec::new();
            for r in reports {
                out.push(recorder.record(&cx, &info, r).await);
            }
            out
        })
        .output
}

// ---- Grouping across endpoints --------------------------------------------------------

#[test]
fn the_same_check_on_two_endpoints_is_two_findings_in_one_group() {
    let w = world();
    let info = check("inj.sql");
    let mut a = report(SHAPE_A, "/a", Some("id"));
    a.evidence = vec![evidence(1, EvidenceRole::Evidence)];
    let mut b = report(SHAPE_B, "/b", Some("id"));
    b.evidence = vec![evidence(2, EvidenceRole::Evidence)];
    let outcomes = record_all(&w, &info, vec![a, b]);
    let first = outcomes[0].as_ref().expect("first");
    let second = outcomes[1].as_ref().expect("second");
    assert!(first.recorded.new && second.recorded.new);
    assert_ne!(first.recorded.fingerprint, second.recorded.fingerprint);
    assert_eq!(first.group_key.as_deref(), Some("inj.sql#id"));
    assert_eq!(first.group_key, second.group_key);

    let listed = w.read(|conn| {
        let q = FindingQuery {
            group: Some("inj.sql#id"),
            ..FindingQuery::default()
        };
        (
            store::count(conn, &q).expect("count"),
            store::list(conn, &q).expect("list"),
            store::count(conn, &FindingQuery::default()).expect("all"),
        )
    });
    assert_eq!(listed.0, 2, "one group, two findings");
    assert_eq!(listed.2, 2);
    let templates: Vec<&str> = listed
        .1
        .iter()
        .map(|r| r.endpoint.template.as_str())
        .collect();
    assert_eq!(templates, ["/a", "/b"]);
    // Another point of the same check is another group.
    let other = record_all(&w, &info, vec![report(SHAPE_A, "/a", Some("q"))]);
    assert_eq!(
        other[0].as_ref().expect("other").group_key.as_deref(),
        Some("inj.sql#q")
    );
    assert_eq!(group_key("inj.sql", Some(&point("id"))), "inj.sql#id");
    assert_eq!(group_key("inj.sql", None), "inj.sql");
    w.supervisor.shutdown().expect("writer");
}

#[test]
fn a_host_wide_finding_on_three_endpoints_is_one_group_with_three_findings() {
    let w = world();
    let info = CheckInfo {
        severity: Severity::Low,
        ..check("headers.csp-missing")
    };
    let reports = [(SHAPE_A, "/a"), (SHAPE_B, "/b"), (SHAPE_C, "/c")]
        .map(|(shape, template)| report(shape, template, None))
        .into();
    let outcomes = record_all(&w, &info, reports);
    assert!(
        outcomes
            .iter()
            .all(|o| o.as_ref().expect("ok").recorded.new)
    );
    // An unrelated finding in its own group.
    record_all(
        &w,
        &check("inj.sql"),
        vec![report(SHAPE_A, "/a", Some("id"))],
    )
    .pop()
    .expect("one")
    .expect("ok");

    let (group, in_group, by_check, everything) = w.read(|conn| {
        let group = FindingQuery {
            group: Some("headers.csp-missing"),
            ..FindingQuery::default()
        };
        let by_check = FindingQuery {
            checks: &["headers.csp-missing".to_owned()],
            ..FindingQuery::default()
        };
        (
            store::count(conn, &group).expect("group"),
            store::list(conn, &group).expect("list"),
            store::count(conn, &by_check).expect("by check"),
            store::count(conn, &FindingQuery::default()).expect("all"),
        )
    });
    assert_eq!(group, 3, "the count a list of the group shows");
    assert_eq!(in_group.len(), 3);
    assert_eq!(by_check, 3);
    assert_eq!(everything, 4);
    assert!(
        in_group
            .iter()
            .all(|r| r.group_key.as_deref() == Some("headers.csp-missing"))
    );
    assert!(
        in_group
            .iter()
            .all(|r| r.point.is_none() && r.severity == Severity::Low)
    );
    let open = w.recorder.counts();
    assert_eq!((open.low, open.high, open.total()), (3, 1, 4));
    w.supervisor.shutdown().expect("writer");
}

// ---- Credentials never reach the database ---------------------------------------------

/// A log sink for the one test that reads the recorder's log lines.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

fn log_sink() -> &'static Sink {
    static SINK: OnceLock<Sink> = OnceLock::new();
    SINK.get_or_init(|| {
        let sink = Sink::default();
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(sink.clone())
                .finish(),
        );
        sink
    })
}

fn all_bytes(dir: &ProjectDir) -> Vec<u8> {
    let mut bytes = std::fs::read(dir.db_path()).expect("db");
    for suffix in ["-wal", "-shm"] {
        let mut name = dir.db_path().into_os_string();
        name.push(suffix);
        if let Ok(more) = std::fs::read(name) {
            bytes.extend(more);
        }
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[test]
fn a_marker_credential_in_every_field_is_stored_masked_and_logged_nowhere() {
    let sink = log_sink();
    let w = world();
    let mut info = check("inj.sql");
    info.description = format!("The key {AWS} was echoed.");
    info.remediation = format!("Rotate password={PAIR} now.");
    let mut r = report(SHAPE_A, &format!("/a/password={PAIR}"), Some("id"));
    r.title = Some(format!("Echo of {AWS}"));
    r.description = Some(format!("Seen: password={PAIR} and {AWS}"));
    r.point = Some(PointRef {
        id: "query:id".to_owned(),
        point: json!({ "location": "query", "name": format!("id-password={PAIR}"),
                       "address": { "path": [format!("x:{AWS}")] } }),
    });
    r.detail = json!({
        "payload": format!("<script>{AWS}</script>"),
        "authorization": OPAQUE,
        "nested": { "list": [format!("password={PAIR}"), { "api_key": OPAQUE }] },
    });
    let mut ev = evidence(1, EvidenceRole::Evidence);
    ev.note = json!({ "excerpt": format!("token {AWS}"), "cookie": OPAQUE, "ok": "kept" });
    r.evidence = vec![ev];
    r.session = Some("alice".to_owned());
    let done = record_all(&w, &info, vec![r])
        .pop()
        .expect("one")
        .expect("recorded");
    assert!(!done.text_cut);
    assert!(
        !done.group_key.as_deref().unwrap_or("").contains(PAIR),
        "the group key is made from the redacted name"
    );

    let (row, notes) = w.read(|conn| {
        let row = store::get(conn, 1).expect("get").expect("row");
        let notes = store::evidence(conn, 1, 10).expect("evidence");
        (row, notes)
    });
    let rendered = format!("{row:?}{notes:?}");
    for marker in [AWS, PAIR, OPAQUE] {
        assert!(!rendered.contains(marker), "{marker} in a row: {rendered}");
    }
    assert!(row.title.contains("[REDACTED]"), "{}", row.title);
    assert_eq!(row.detail["authorization"], "[REDACTED]");
    assert_eq!(notes[0].note["ok"], "kept");
    assert_eq!(row.session.as_deref(), Some("alice"));

    // A refusal's message names no value either.
    let mut bad = report(SHAPE_B, "/b", None);
    bad.session = Some(format!("{AWS}{}", "x".repeat(300)));
    let err = record_all(&w, &info, vec![bad])
        .pop()
        .expect("one")
        .expect_err("refused");
    assert_eq!(err.reason(), "invalid");
    assert!(!err.to_string().contains(AWS), "{err}");

    // The bytes of the database file (and its journal), and the log lines.
    w.supervisor.shutdown().expect("writer");
    let bytes = all_bytes(&w.dir);
    for marker in [AWS, PAIR, OPAQUE] {
        assert!(
            !contains(&bytes, marker),
            "{marker} reached the database file"
        );
    }
    let log = String::from_utf8_lossy(&sink.0.lock().unwrap_or_else(PoisonError::into_inner))
        .into_owned();
    assert!(
        log.contains("finding recorded"),
        "the log was captured: {log:?}"
    );
    for marker in [AWS, PAIR, OPAQUE] {
        assert!(!log.contains(marker), "{marker} in a log line");
    }
}

// ---- Merging ---------------------------------------------------------------------------

#[test]
fn a_repeat_merges_and_confidence_is_raised_never_lowered_and_severity_never_changes() {
    let w = world();
    let info = check("inj.sql");
    let mut first = report(SHAPE_A, "/a", Some("id"));
    first.confidence = Some(Confidence::Tentative);
    first.evidence = vec![evidence(1, EvidenceRole::Evidence)];
    first.title = Some("First title".to_owned());
    let mut sure = report(SHAPE_A, "/a", Some("id"));
    sure.confidence = Some(Confidence::Certain);
    sure.severity = Some(Severity::Critical);
    sure.title = Some("Second title".to_owned());
    sure.job = Some(2);
    sure.evidence = vec![evidence(2, EvidenceRole::Evidence)];
    let mut doubtful = report(SHAPE_A, "/a", Some("id"));
    doubtful.confidence = Some(Confidence::Tentative);
    doubtful.evidence = vec![evidence(3, EvidenceRole::Baseline)];

    let out = record_all(&w, &info, vec![first, sure, doubtful]);
    let (a, b, c) = (
        out[0].as_ref().expect("a"),
        out[1].as_ref().expect("b"),
        out[2].as_ref().expect("c"),
    );
    assert!(a.recorded.new && !a.confidence_raised);
    assert!(
        !b.recorded.new && b.confidence_raised,
        "a surer report raises it"
    );
    assert!(
        !c.recorded.new && !c.confidence_raised,
        "a doubtful one does not lower it"
    );
    assert_eq!(
        (a.recorded.id, b.recorded.id, c.recorded.id),
        (a.recorded.id, a.recorded.id, a.recorded.id)
    );
    assert_eq!(c.recorded.seen_count, 3);
    let id = a.recorded.id;

    let (row, ev) = w.read(move |conn| {
        (
            store::get(conn, id).expect("get").expect("row"),
            store::evidence(conn, id, 10).expect("evidence"),
        )
    });
    assert_eq!(row.confidence, Confidence::Certain);
    assert_eq!(
        row.severity,
        Severity::High,
        "severity is the first report's"
    );
    assert_eq!(row.title, "First title", "text is the first report's");
    assert_eq!(row.seen_count, 3);
    // Job 1, then job 2, then job 1 again.
    assert_eq!((row.first_job, row.last_job), (Some(1), Some(1)));
    assert_eq!(ev.len(), 3, "evidence of every report is kept");
    w.supervisor.shutdown().expect("writer");
}

#[test]
fn a_dismissed_finding_stays_dismissed_and_leaves_the_open_count() {
    let w = world();
    let info = check("inj.sql");
    let first = record_all(&w, &info, vec![report(SHAPE_A, "/a", Some("id"))])
        .pop()
        .expect("one")
        .expect("ok");
    assert_eq!(w.recorder.counts().high, 1);
    let id = first.recorded.id;
    w.read(move |conn| store::dismiss(conn, id, "not a bug", at()).expect("dismiss"));
    let counts = w.recorder.refresh_counts().expect("refresh");
    assert_eq!(counts.total(), 0);
    let again = record_all(&w, &info, vec![report(SHAPE_A, "/a", Some("id"))])
        .pop()
        .expect("one")
        .expect("ok");
    assert_eq!(again.recorded.state, FindingState::Dismissed);
    assert_eq!(w.recorder.counts().total(), 0, "still not counted");
    w.supervisor.shutdown().expect("writer");
}

// ---- Bounds ----------------------------------------------------------------------------

#[test]
fn an_oversized_value_is_cut_with_a_mark_or_withheld_not_refused() {
    let w = world();
    let info = check("inj.sql");
    let mut r = report(SHAPE_A, "/a", Some("id"));
    r.title = Some("t".repeat(MAX_TITLE * 3));
    r.description = Some("word ".repeat(100_000));
    r.detail = json!({ "blob": "x".repeat(500_000), "many": (0..5_000).collect::<Vec<u32>>() });
    r.evidence = (0..100)
        .map(|i| evidence(1 + (i % 6), EvidenceRole::Reference))
        .collect();
    let done = record_all(&w, &info, vec![r])
        .pop()
        .expect("one")
        .expect("recorded");
    assert!(done.text_cut);
    assert_eq!(done.evidence_cut, 100 - MAX_EVIDENCE_PER_REPORT);
    let row = w.read(|conn| store::get(conn, 1).expect("get").expect("row"));
    assert!(
        row.title.len() <= MAX_TITLE && row.title.ends_with("[cut]"),
        "{}",
        row.title.len()
    );
    // bn-s7kt3: a text over four times its bound is not scrubbed in parts:
    // it is withheld whole, never cut first.
    assert_eq!(
        row.description,
        teapot_engine::findings::clean::WITHHELD,
        "{}",
        row.description.len()
    );
    assert_eq!(
        row.detail["blob"],
        teapot_engine::findings::clean::WITHHELD,
        "{}",
        row.detail
    );
    assert!(row.detail.to_string().len() <= store::MAX_JSON);
    // A title of several lines is one line.
    let mut r = report(SHAPE_B, "/b", None);
    r.title = Some("line one\nline two".to_owned());
    record_all(&w, &info, vec![r])
        .pop()
        .expect("one")
        .expect("ok");
    let title = w.read(|conn| store::get(conn, 2).expect("get").expect("row").title);
    assert_eq!(title, "line one line two");
    w.supervisor.shutdown().expect("writer");
}

#[test]
fn a_malformed_report_is_an_error_with_a_reason_and_writes_nothing() {
    let w = world();
    for bad in ["", "Has Space", &"a".repeat(65)] {
        let err = record_all(&w, &check(bad), vec![report(SHAPE_A, "/a", None)])
            .pop()
            .expect("one")
            .expect_err("refused");
        assert_eq!(err.reason(), "invalid");
    }
    let err = record_all(&w, &check("inj.sql"), vec![report("", "/a", None)])
        .pop()
        .expect("one")
        .expect_err("refused");
    assert_eq!(err.reason(), "invalid");
    assert_eq!(
        w.read(|c| store::count(c, &FindingQuery::default()).expect("count")),
        0
    );
    w.supervisor.shutdown().expect("writer");
}

// ---- The job's row ---------------------------------------------------------------------

#[test]
fn a_job_row_that_comes_late_is_waited_for_and_one_that_never_comes_is_an_error() {
    let w = world();
    let info = check("inj.sql");
    // Job 3 gets its row 600 ms (lab time) in: the fourth try writes.
    let recorder = Arc::clone(&w.recorder);
    let handle = w.handle();
    let late = Lab::new("findings job row late")
        .run(1, move |cx| async move {
            let task = cx
                .spawn(move |scx| async move {
                    asupersync::time::sleep(scx.now(), Duration::from_millis(600)).await;
                    read(&handle, |conn| {
                        conn.execute(
                            "INSERT INTO jobs (id, kind, state, instance, started_at) \
                             VALUES (3, 'scan', 'running', 'i-1', 3)",
                            [],
                        )
                        .expect("job");
                    });
                })
                .expect("spawn");
            let mut r = report(SHAPE_A, "/a", Some("id"));
            r.job = Some(3);
            let out = recorder.record(&cx, &info, r).await;
            drop(task);
            out
        })
        .output
        .expect("recorded after the row appeared");
    assert_eq!(late.attempts, 4);
    assert!(late.recorded.new);

    // Job 99 never gets one.
    let recorder = Arc::clone(&w.recorder);
    let never = Lab::new("findings job row never")
        .run(2, move |cx| async move {
            let mut r = report(SHAPE_B, "/b", Some("id"));
            r.job = Some(99);
            recorder.record(&cx, &check("inj.sql"), r).await
        })
        .output
        .expect_err("not recorded");
    assert_eq!(never.reason(), "job-not-recorded");
    assert!(
        matches!(never, RecordError::JobNotRecorded { job: 99, attempts } if attempts == ATTEMPTS),
        "{never}"
    );
    assert_eq!(
        w.read(|c| store::count(c, &FindingQuery::default()).expect("count")),
        1,
        "nothing written for the refused one"
    );
    w.supervisor.shutdown().expect("writer");
}

// ---- Endpoint tests --------------------------------------------------------------------

#[test]
fn a_report_records_its_endpoint_test_and_tests_can_be_recorded_alone() {
    let w = world();
    let info = check("inj.sql");
    let mut r = report(SHAPE_A, "/a", Some("id"));
    r.tested = Some(TestKind::Scanned);
    r.evidence = vec![
        evidence(2, EvidenceRole::Baseline),
        evidence(3, EvidenceRole::Evidence),
    ];
    let done = record_all(&w, &info, vec![r])
        .pop()
        .expect("one")
        .expect("ok");
    assert_eq!(done.recorded.tests_added, 1);
    let tests = w.read(|conn| store::tests_of(conn, SHAPE_A, 10).expect("tests"));
    assert_eq!(tests.len(), 1);
    assert_eq!(tests[0].test.kind, TestKind::Scanned);
    assert_eq!(tests[0].test.point_id.as_deref(), Some("query:id"));
    assert_eq!(
        tests[0].test.flow,
        Some(FlowId(3)),
        "the evidence flow, not the baseline"
    );
    assert_eq!(tests[0].test.job, Some(1));

    // A scan that found nothing still tested the endpoint; its detail is redacted.
    let recorder = Arc::clone(&w.recorder);
    let n = Lab::new("findings tests alone")
        .run(3, move |cx| async move {
            recorder
                .record_tests(
                    &cx,
                    vec![EndpointTest {
                        shape_key: SHAPE_B.to_owned(),
                        point_id: None,
                        kind: TestKind::Raced,
                        job: Some(2),
                        flow: None,
                        detail: json!({ "note": format!("password={PAIR}") }),
                        at: at(),
                    }],
                )
                .await
        })
        .output
        .expect("tests");
    assert_eq!(n, 1);
    let tests = w.read(|conn| store::tests_of(conn, SHAPE_B, 10).expect("tests"));
    assert_eq!(tests[0].test.kind, TestKind::Raced);
    assert!(!tests[0].test.detail.to_string().contains(PAIR));
    w.supervisor.shutdown().expect("writer");
}

// ---- The engine event (bridge) ----------------------------------------------------------

#[test]
fn a_recorded_finding_reaches_a_subscribed_client_with_the_header_counts() {
    let w = world();
    let events = w.bus.subscribe_thread(None);
    let info = check("inj.sql");
    let out = record_all(
        &w,
        &info,
        vec![
            report(SHAPE_A, "/a", Some("id")),
            report(SHAPE_A, "/a", Some("id")),
        ],
    );
    let id = out[0].as_ref().expect("first").recorded.id;
    let mut items = Vec::new();
    events.drain_into(&mut items, usize::MAX);
    let seen: Vec<(i64, bool, Severity, u64)> = items
        .iter()
        .filter_map(|item| match item {
            Item::Event(Event {
                kind:
                    EventKind::Engine(EngineEvent::FindingRecorded {
                        id,
                        new,
                        severity,
                        counts,
                    }),
                ..
            }) => Some((*id, *new, *severity, counts.high)),
            _ => None,
        })
        .collect();
    assert_eq!(
        seen,
        [
            (id, true, Severity::High, 1),
            (id, false, Severity::High, 1)
        ],
        "one event per record, new and then merged"
    );
    w.supervisor.shutdown().expect("writer");
}

#[test]
fn a_failed_record_publishes_no_event() {
    let w = world();
    let events = w.bus.subscribe_thread(None);
    let mut r = report(SHAPE_A, "/a", None);
    r.job = Some(77);
    let out = record_all(&w, &check("inj.sql"), vec![r]);
    assert!(out[0].is_err());
    let mut items = Vec::new();
    events.drain_into(&mut items, usize::MAX);
    assert!(
        items.iter().all(|i| !matches!(
            i,
            Item::Event(Event {
                kind: EventKind::Engine(EngineEvent::FindingRecorded { .. }),
                ..
            })
        )),
        "{items:?}"
    );
    w.supervisor.shutdown().expect("writer");
}
