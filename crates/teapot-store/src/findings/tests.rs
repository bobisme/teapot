//! Findings at the database boundary: rows written through the functions
//! the writer runs, read back from the tables; `has:finding` through the
//! real writer and a `FlowReader`; a kill between a finding and its
//! evidence in a child process (this test binary run again with `--exact
//! <name> --ignored`).

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::json;
use teapot_core::filter::Filter;
use teapot_core::findings::{Evidence, fingerprint};
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowState, HttpVersion, Origin,
    Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use time::macros::datetime;

use super::*;
use crate::blob::BlobConfig;
use crate::project::{Acquired, ProjectDir};
use crate::query::{FlowReader, ListOptions, MAX_LIMIT, Order, ScanLimits};
use crate::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use crate::writer::{Writer, WriterConfig, WriterJob};

const T0: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);
const SHAPE: &str = "s1-0123456789abcdef0123456789abcdef";
const OTHER_SHAPE: &str = "s1-ffffffffffffffffffffffffffffffff";

fn at(minute: i64) -> OffsetDateTime {
    T0 + time::Duration::minutes(minute)
}

/// A migrated in-memory store with jobs 1 to 3 and flows 1 to 6.
fn conn() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    crate::schema::migrate(&mut conn).expect("migrate");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    conn.execute_batch(
        "INSERT INTO jobs (id, kind, state, instance, started_at) VALUES \
           (1, 'scan', 'completed', 'i-1', 1), (2, 'scan', 'completed', 'i-1', 2), \
           (3, 'fuzz', 'completed', 'i-1', 3);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6)
         INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev,
                            port, method, path, status, noise)
           SELECT i, 'complete', 'scan', 'originated', i, 'https', 'shop.example',
                  'elpmaxe.pohs', 443, 'GET', '/p/' || i, 200, 'none' FROM n;",
    )
    .expect("fixture");
    conn
}

fn finding(
    check: &str,
    shape: &str,
    point: Option<&str>,
    evidence: &[(u64, EvidenceRole)],
) -> Finding {
    Finding {
        check_id: check.to_owned(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        source: FindingSource::Active,
        endpoint: Endpoint {
            shape_key: shape.to_owned(),
            scheme: "https".to_owned(),
            host: "shop.example".to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: "/p/{id}".to_owned(),
        },
        point: point.map(|p| PointRef {
            id: p.to_owned(),
            point: json!({ "location": "query", "name": "q" }),
        }),
        title: "Reflected input".to_owned(),
        description: "The q parameter is reflected unescaped.".to_owned(),
        remediation: "Escape it.".to_owned(),
        detail: json!({ "marker": "tp1" }),
        group_key: None,
        session: None,
        evidence: evidence
            .iter()
            .map(|(flow, role)| Evidence {
                flow: Some(FlowId(*flow)),
                role: *role,
                note: json!({}),
            })
            .collect(),
    }
}

fn report(f: &Finding, job: Option<u64>, minute: i64) -> Report<'_> {
    Report {
        finding: f,
        job,
        at: at(minute),
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

const EV: EvidenceRole = EvidenceRole::Evidence;
const BASE: EvidenceRole = EvidenceRole::Baseline;

// ---------------------------------------------------------------------------
// Merging by fingerprint.

#[test]
fn the_same_finding_in_two_jobs_is_one_row_with_two_evidence_entries() {
    let mut conn = conn();
    let first = finding(
        "xss.reflected",
        SHAPE,
        Some("query:q"),
        &[(1, EV), (2, BASE)],
    );
    let a = record(&mut conn, &report(&first, Some(1), 0), &[]).expect("first");
    assert!(a.new);
    assert_eq!((a.evidence_added, a.seen_count), (2, 1));
    // The second run: other flows, another job, later; the title changed.
    let mut again = finding("xss.reflected", SHAPE, Some("query:q"), &[(3, EV)]);
    again.title = "Reflected input (again)".to_owned();
    let b = record(&mut conn, &report(&again, Some(2), 5), &[]).expect("second");
    assert!(!b.new);
    assert_eq!(b.id, a.id);
    assert_eq!(b.fingerprint, a.fingerprint);
    assert_eq!((b.evidence_added, b.seen_count), (1, 2));

    assert_eq!(count(&conn, "SELECT count(*) FROM findings"), 1);
    let ev = evidence(&conn, a.id, 100).expect("evidence");
    let evidence_entries: Vec<_> = ev.iter().filter(|e| e.role == EV).collect();
    assert_eq!(evidence_entries.len(), 2, "{ev:?}");
    assert_eq!(evidence_entries[0].job, Some(1));
    assert_eq!(evidence_entries[1].job, Some(2));
    let row = get(&conn, a.id).expect("get").expect("row");
    assert_eq!(row.seen_count, 2);
    assert_eq!((row.first_job, row.last_job), (Some(1), Some(2)));
    assert_eq!((row.first_seen_at, row.last_seen_at), (at(0), at(5)));
    assert_eq!(
        row.title, "Reflected input",
        "the first report's text stays"
    );
    assert_eq!(
        row.fingerprint,
        fingerprint("xss.reflected", SHAPE, Some("query:q"))
    );
    assert_eq!(row.fingerprint_version, 1);
    assert_eq!(row.state, FindingState::Open);
    assert_eq!(
        get_by_fingerprint(&conn, &row.fingerprint).expect("by fp"),
        Some(row)
    );

    // Another point is another finding.
    let other = finding("xss.reflected", SHAPE, Some("query:r"), &[(4, EV)]);
    assert!(
        record(&mut conn, &report(&other, Some(2), 6), &[])
            .expect("other")
            .new
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM findings"), 2);
}

#[test]
fn a_dismissed_finding_found_again_stays_dismissed() {
    let mut conn = conn();
    let f = finding("xss.reflected", SHAPE, Some("query:q"), &[(1, EV)]);
    let a = record(&mut conn, &report(&f, Some(1), 0), &[]).expect("first");
    let row = dismiss(&conn, a.id, "test data", at(1))
        .expect("dismiss")
        .expect("row");
    assert_eq!(row.state, FindingState::Dismissed);
    let refound = finding("xss.reflected", SHAPE, Some("query:q"), &[(2, EV)]);
    let merged = record(&mut conn, &report(&refound, Some(2), 2), &[]).expect("again");
    assert_eq!(merged.state, FindingState::Dismissed);
    assert_eq!(merged.evidence_added, 1, "the evidence is still kept");
    let row = get(&conn, a.id).expect("get").expect("row");
    assert_eq!(row.state, FindingState::Dismissed);
    assert_eq!(row.dismissed_reason.as_deref(), Some("test data"));
    assert_eq!(row.dismissed_at, Some(at(1)));
    assert_eq!(row.last_seen_at, at(2));

    // Reopened, then marked fixed: found again, it is open.
    let row = reopen(&conn, a.id).expect("reopen").expect("row");
    assert_eq!(
        (row.state, row.dismissed_reason),
        (FindingState::Open, None)
    );
    conn.execute("UPDATE findings SET state = 'fixed'", [])
        .expect("fixed");
    let regressed = finding("xss.reflected", SHAPE, Some("query:q"), &[(3, EV)]);
    let reopened = record(&mut conn, &report(&regressed, None, 3), &[]).expect("regressed");
    assert_eq!(reopened.state, FindingState::Open);
    assert!(dismiss(&conn, 999, "", at(4)).expect("none").is_none());
}

#[test]
fn the_same_flows_judged_again_are_one_sighting() {
    // bn-3k31k: a flow in progress is judged again when it ends.
    let mut conn = conn();
    let mut say = |evidence: &[(u64, EvidenceRole)], minute| {
        let f = finding("xss.reflected", SHAPE, Some("query:q"), evidence);
        record(&mut conn, &report(&f, None, minute), &[]).expect("record")
    };
    assert!(say(&[(1, EV)], 0).new);
    let again = say(&[(1, EV)], 1);
    assert_eq!((again.new, again.seen_count), (false, 1));
    assert_eq!(again.evidence_added, 0);
    // One flow it does not name, or one it names in another role, is news.
    assert_eq!(say(&[(1, EV), (2, EV)], 2).seen_count, 2);
    assert_eq!(say(&[(1, BASE)], 3).seen_count, 3);
    // So is a report that names no flow: nothing says it is the same one.
    assert_eq!(say(&[], 4).seen_count, 4);
    assert_eq!(say(&[], 5).seen_count, 5);

    // A fixed finding is not opened by a flow it was found on before.
    conn.execute("UPDATE findings SET state = 'fixed'", [])
        .expect("fixed");
    let f = finding("xss.reflected", SHAPE, Some("query:q"), &[(1, EV)]);
    let old = record(&mut conn, &report(&f, None, 6), &[]).expect("old flow");
    assert_eq!((old.state, old.seen_count), (FindingState::Fixed, 5));
    let f = finding("xss.reflected", SHAPE, Some("query:q"), &[(3, EV)]);
    let new = record(&mut conn, &report(&f, None, 7), &[]).expect("new flow");
    assert_eq!((new.state, new.seen_count), (FindingState::Open, 6));
}

#[test]
fn evidence_of_a_missing_flow_is_null_and_a_repeat_is_kept_once() {
    let mut conn = conn();
    let mut f = finding(
        "xss.reflected",
        SHAPE,
        None,
        &[(1, EV), (1, EV), (1, BASE), (99, EV)],
    );
    f.evidence.push(Evidence {
        flow: None,
        role: EvidenceRole::Reference,
        note: json!({"why": "not saved"}),
    });
    let a = record(&mut conn, &report(&f, None, 0), &[]).expect("record");
    assert_eq!((a.evidence_added, a.evidence_dropped), (4, 1));
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM finding_evidence WHERE flow IS NULL"
        ),
        2,
        "flow 99 is not stored, and one entry had no flow"
    );
    // Reported again with the same flows: nothing new but the count.
    let b = record(&mut conn, &report(&f, None, 1), &[]).expect("again");
    assert_eq!((b.evidence_added, b.evidence_dropped), (2, 3));
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM finding_evidence WHERE flow = 1"
        ),
        2
    );
}

#[test]
fn evidence_is_bounded_per_finding() {
    let mut conn = conn();
    let mut total_added = 0;
    let mut total_dropped = 0;
    for round in 0..5 {
        let mut f = finding("xss.reflected", SHAPE, None, &[]);
        f.evidence = (0..MAX_EVIDENCE_PER_REPORT)
            .map(|_| Evidence {
                flow: None,
                role: EV,
                note: json!({}),
            })
            .collect();
        let r = record(&mut conn, &report(&f, None, round), &[]).expect("record");
        total_added += r.evidence_added;
        total_dropped += r.evidence_dropped;
    }
    let cap = usize::try_from(MAX_EVIDENCE_PER_FINDING).expect("cap");
    assert_eq!(total_added, cap);
    assert_eq!(total_dropped, 5 * MAX_EVIDENCE_PER_REPORT - cap);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM finding_evidence"),
        i64::try_from(cap).expect("cap")
    );
    let mut f = finding("xss.reflected", SHAPE, None, &[]);
    f.evidence = vec![
        Evidence {
            flow: None,
            role: EV,
            note: json!({}),
        };
        MAX_EVIDENCE_PER_REPORT + 1
    ];
    assert!(matches!(
        record(&mut conn, &report(&f, None, 9), &[]),
        Err(FindingError::Invalid(_))
    ));
}

#[test]
fn a_job_with_no_row_is_refused_and_nothing_is_written() {
    let mut conn = conn();
    let f = finding("xss.reflected", SHAPE, None, &[(1, EV)]);
    assert!(matches!(
        record(&mut conn, &report(&f, Some(42), 0), &[]),
        Err(FindingError::JobNotRecorded(42))
    ));
    let test = EndpointTest {
        shape_key: SHAPE.to_owned(),
        point_id: None,
        kind: TestKind::Scanned,
        job: Some(43),
        flow: None,
        detail: json!({}),
        at: at(0),
    };
    assert!(matches!(
        record(&mut conn, &report(&f, Some(1), 0), &[test]),
        Err(FindingError::JobNotRecorded(43))
    ));
    for table in ["findings", "finding_evidence", "endpoint_tests"] {
        assert_eq!(
            count(&conn, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
}

#[test]
fn oversized_and_non_object_values_are_refused_without_echoing_them() {
    type Change<'a> = Box<dyn Fn(&mut Finding) + 'a>;
    let mut conn = conn();
    let secret = "Bearer sk-live-0000";
    let cases: Vec<Change> = vec![
        Box::new(|f| f.check_id = String::new()),
        Box::new(|f| f.check_id = "x".repeat(MAX_NAME + 1)),
        Box::new(|f| f.title = format!("{secret}{}", "x".repeat(MAX_TITLE))),
        Box::new(|f| f.description = "x".repeat(MAX_TEXT + 1)),
        Box::new(|f| f.detail = json!([secret])),
        Box::new(|f| f.detail = json!({ "k": "x".repeat(MAX_JSON) })),
        Box::new(|f| f.evidence[0].note = json!(secret)),
        Box::new(|f| {
            f.point = Some(PointRef {
                id: String::new(),
                point: json!({}),
            });
        }),
    ];
    for (i, change) in cases.iter().enumerate() {
        let mut f = finding("xss.reflected", SHAPE, None, &[(1, EV)]);
        change(&mut f);
        let err = record(&mut conn, &report(&f, None, 0), &[]).expect_err("refused");
        assert!(matches!(err, FindingError::Invalid(_)), "case {i}: {err:?}");
        assert!(!err.to_string().contains(secret), "case {i}: {err}");
    }
    assert_eq!(count(&conn, "SELECT count(*) FROM findings"), 0);
}

// ---------------------------------------------------------------------------
// Reads.

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one table of query cases, read top to bottom"
)]
fn list_filters_by_severity_check_state_host_job_and_group_and_pages_by_id() {
    let mut conn = conn();
    let mut ids = Vec::new();
    for (i, (check, sev, job, group)) in [
        ("xss.reflected", Severity::High, Some(1), None),
        ("xss.reflected", Severity::Low, Some(2), Some("g1")),
        ("sqli.error", Severity::Critical, None, Some("g1")),
        ("info.header", Severity::Info, Some(3), None),
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = finding(check, SHAPE, Some(&format!("p{i}")), &[(1, EV)]);
        f.severity = sev;
        f.group_key = group.map(str::to_owned);
        ids.push(
            record(&mut conn, &report(&f, job, 0), &[])
                .expect("record")
                .id,
        );
    }
    // Finding 0 also found by job 3 (in its evidence only: last_job moves).
    let again = finding("xss.reflected", SHAPE, Some("p0"), &[(2, EV)]);
    record(&mut conn, &report(&again, Some(3), 1), &[]).expect("again");
    dismiss(&conn, ids[3], "", at(2)).expect("dismiss");

    let pick = |q: FindingQuery<'_>| -> Vec<i64> {
        let rows = list(&conn, &q).expect("list");
        assert_eq!(super::count(&conn, &q).expect("count"), rows.len() as u64);
        rows.iter().map(|r| r.id).collect()
    };
    assert_eq!(pick(FindingQuery::default()), ids);
    assert_eq!(
        pick(FindingQuery {
            min_severity: Some(Severity::High),
            ..FindingQuery::default()
        }),
        vec![ids[0], ids[2]]
    );
    assert_eq!(
        pick(FindingQuery {
            severities: &[Severity::Low, Severity::Critical],
            min_severity: Some(Severity::Medium),
            ..FindingQuery::default()
        }),
        vec![ids[2]]
    );
    assert_eq!(
        pick(FindingQuery {
            checks: &["xss.reflected".to_owned()],
            ..FindingQuery::default()
        }),
        vec![ids[0], ids[1]]
    );
    assert_eq!(
        pick(FindingQuery {
            states: &[FindingState::Dismissed],
            ..FindingQuery::default()
        }),
        vec![ids[3]]
    );
    assert_eq!(
        pick(FindingQuery {
            host: Some("SHOP.example"),
            ..FindingQuery::default()
        }),
        ids
    );
    assert_eq!(
        pick(FindingQuery {
            host: Some("other.example"),
            ..FindingQuery::default()
        }),
        Vec::<i64>::new()
    );
    assert_eq!(
        pick(FindingQuery {
            job: Some(3),
            ..FindingQuery::default()
        }),
        vec![ids[0], ids[3]]
    );
    assert_eq!(
        pick(FindingQuery {
            group: Some("g1"),
            ..FindingQuery::default()
        }),
        vec![ids[1], ids[2]]
    );
    // Pages of two.
    let first = list(
        &conn,
        &FindingQuery {
            limit: 2,
            ..FindingQuery::default()
        },
    )
    .expect("page");
    let second = list(
        &conn,
        &FindingQuery {
            limit: 2,
            after: first.last().map(|r| r.id),
            ..FindingQuery::default()
        },
    )
    .expect("page");
    let walked: Vec<i64> = first.iter().chain(&second).map(|r| r.id).collect();
    assert_eq!(walked, ids);
}

#[test]
fn deleting_a_flow_keeps_the_finding_and_nulls_its_evidence() {
    let mut conn = conn();
    let f = finding("xss.reflected", SHAPE, None, &[(1, EV), (2, BASE)]);
    let a = record(&mut conn, &report(&f, Some(1), 0), &[]).expect("record");
    conn.execute("DELETE FROM flows WHERE id = 1", [])
        .expect("delete");
    conn.execute("DELETE FROM jobs WHERE id = 1", [])
        .expect("delete job");
    let row = get(&conn, a.id).expect("get").expect("kept");
    assert_eq!((row.first_job, row.last_job), (None, None));
    let ev = evidence(&conn, a.id, 10).expect("evidence");
    assert_eq!(ev.len(), 2);
    assert_eq!(ev.iter().filter(|e| e.flow.is_none()).count(), 1);
    assert!(!has_finding(&conn, FlowId(1)).expect("has"));
    assert!(!has_finding(&conn, FlowId(2)).expect("a baseline is not a finding's flow"));
    assert_eq!(
        count(&conn, "SELECT count(*) FROM pragma_foreign_key_check"),
        0
    );
}

#[test]
fn endpoint_tests_are_written_with_the_finding_or_alone() {
    let mut conn = conn();
    let test = |kind, minute, shape: &str| EndpointTest {
        shape_key: shape.to_owned(),
        point_id: Some("query:q".to_owned()),
        kind,
        job: Some(1),
        flow: Some(FlowId(2)),
        detail: json!({ "requests": 3 }),
        at: at(minute),
    };
    let f = finding("xss.reflected", SHAPE, None, &[(1, EV)]);
    let r = record(
        &mut conn,
        &report(&f, Some(1), 0),
        &[test(TestKind::Scanned, 0, SHAPE)],
    )
    .expect("record");
    assert_eq!(r.tests_added, 1);
    assert_eq!(
        record_tests(
            &mut conn,
            &[
                test(TestKind::Fuzzed, 4, SHAPE),
                test(TestKind::Raced, 9, OTHER_SHAPE)
            ]
        )
        .expect("tests"),
        2
    );
    let rows = tests_of(&conn, SHAPE, 10).expect("tests");
    let kinds: Vec<TestKind> = rows.iter().map(|r| r.test.kind).collect();
    assert_eq!(kinds, [TestKind::Fuzzed, TestKind::Scanned], "newest first");
    assert_eq!(rows[0].test, test(TestKind::Fuzzed, 4, SHAPE));
    assert_eq!(last_tested(&conn, SHAPE, &[]).expect("last"), Some(at(4)));
    assert_eq!(
        last_tested(&conn, SHAPE, &[TestKind::Scanned]).expect("last"),
        Some(at(0))
    );
    assert_eq!(
        last_tested(&conn, SHAPE, &[TestKind::Raced]).expect("last"),
        None
    );
    assert_eq!(last_tested(&conn, "s1-none", &[]).expect("last"), None);
    // bn-3ba1: a work item a scan decided not to run tested nothing.
    let mut skipped = test(TestKind::Scanned, 12, SHAPE);
    skipped.detail = json!({ "check": "xss.reflected", "skipped": "check-method" });
    assert_eq!(record_tests(&mut conn, &[skipped]).expect("tests"), 1);
    assert_eq!(last_tested(&conn, SHAPE, &[]).expect("last"), Some(at(4)));
    assert_eq!(
        last_tested(&conn, SHAPE, &[TestKind::Scanned]).expect("last"),
        Some(at(0))
    );
    // The index still narrows by shape and kind.
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT max(at) FROM endpoint_tests WHERE shape_key = ?1 \
             AND kind IN ('scanned', 'fuzzed') AND json_extract(detail, '$.skipped') IS NULL",
        )
        .expect("explain")
        .query_map([SHAPE], |r| r.get(3))
        .expect("plan")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert!(
        plan.iter().any(|l| l.contains("endpoint_tests_shape")),
        "{plan:?}"
    );
}

#[test]
fn repro_verify_and_note_are_stored() {
    let mut conn = conn();
    let f = finding("xss.reflected", SHAPE, None, &[(1, EV)]);
    let id = record(&mut conn, &report(&f, None, 0), &[])
        .expect("record")
        .id;
    let note = json!({ "needed": ["cookie sid"] });
    assert!(
        set_repro(
            &conn,
            id,
            &Repro {
                flow: Some(FlowId(5)),
                state: "minimised",
                note: Some(&note),
            }
        )
        .expect("repro")
    );
    assert!(set_verify(&conn, id, "reproduced", at(3)).expect("verify"));
    assert!(set_note(&conn, id, Some("seen in prod")).expect("note"));
    let row = get(&conn, id).expect("get").expect("row");
    assert_eq!(row.repro_flow, Some(FlowId(5)));
    assert_eq!(row.repro_state, "minimised");
    assert_eq!(row.repro_note, Some(note));
    assert_eq!(row.verify_state.as_deref(), Some("reproduced"));
    assert_eq!(row.verified_at, Some(at(3)));
    assert_eq!(row.note.as_deref(), Some("seen in prod"));
    assert!(!set_verify(&conn, 999, "reproduced", at(3)).expect("none"));
}

#[test]
fn confidence_is_only_ever_raised() {
    let mut conn = conn();
    let f = finding("xss.reflected", SHAPE, None, &[(1, EV)]);
    let id = record(&mut conn, &report(&f, None, 0), &[])
        .expect("record")
        .id;
    let stored = |db: &Connection| get(db, id).expect("get").expect("row").confidence;
    assert_eq!(stored(&conn), Confidence::Firm);
    assert!(!raise_confidence(&conn, id, Confidence::Tentative).expect("lower"));
    assert!(!raise_confidence(&conn, id, Confidence::Firm).expect("same"));
    assert_eq!(stored(&conn), Confidence::Firm);
    assert!(raise_confidence(&conn, id, Confidence::Certain).expect("raise"));
    assert_eq!(stored(&conn), Confidence::Certain);
    assert!(!raise_confidence(&conn, id, Confidence::Firm).expect("lower again"));
    assert!(!raise_confidence(&conn, 999, Confidence::Certain).expect("none"));
    let row = get(&conn, id).expect("get").expect("row");
    assert_eq!(
        (row.severity, row.title.as_str()),
        (Severity::High, "Reflected input")
    );
}

// ---------------------------------------------------------------------------
// `has:finding` through the writer and a reader.

fn project() -> (tempfile::TempDir, ProjectDir, Acquired) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    (tmp, dir, acquired)
}

fn start_writer(dir: &ProjectDir, acquired: &Acquired) -> Writer {
    let config = WriterConfig {
        batch_window: Duration::from_millis(5),
        checkpoint_interval: Duration::from_millis(20),
        ..WriterConfig::default()
    };
    Writer::start(dir, &acquired.lock, config, BlobConfig::default()).expect("writer")
}

/// A hang guard (30 s or more), not a performance bound.
fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn get_flow(target: &str, body: &[u8]) -> Flow {
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "shop.example".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: "GET".into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers: std::iter::once(("Host", b"shop.example".as_slice())).collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing::starting(T0),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: "OK".into(),
            }),
            headers: std::iter::once(("Content-Type", b"text/html".as_slice())).collect(),
            body: Some(Body::complete_bytes(body.to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing {
                start: T0,
                headers_done: Some(T0),
                body_done: Some(T0),
            },
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn store(tx: &crate::queue::Sender, flow: &Flow) -> FlowId {
    let send = |r: Record| tx.send_blocking(r).expect("send");
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        &flow.request,
    ))));
    if let Some(res) = &flow.response {
        send(Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))));
        if let Some(body) = &res.body {
            let end =
                BodyEnd::from_body(id, MessageKind::Response, body, Some(T0), None).expect("body");
            send(Record::Body(Box::new(end)));
        }
    }
    send(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Complete,
        ended_at: T0,
        error: None,
        tunnel: None,
    }));
    id
}

/// Runs `job` on the writer's connection and returns its answer.
fn on_writer<R: Send + 'static>(
    writer: &Writer,
    job: impl FnOnce(&mut Connection) -> crate::writer::WriterJobOutcome<R> + Send + 'static,
) -> R {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let job = WriterJob::new(move |conn: &mut Connection, _| {
        let outcome = job(conn);
        let _ = tx.send(outcome.value);
        crate::writer::WriterJobOutcome {
            value: (),
            changes: outcome.changes,
            invalidate: outcome.invalidate,
        }
    });
    writer.request_job(job).map_err(|(e, _)| e).expect("job");
    rx.recv_timeout(Duration::from_secs(60)).expect("job ran")
}

fn parse(src: &str) -> Filter {
    teapot_core::filter::parse(src).unwrap_or_else(|e| panic!("{src}: {e:?}"))
}

fn ids(reader: &FlowReader, src: &str) -> Vec<FlowId> {
    let filter = parse(src);
    let page = reader
        .list(
            &filter,
            &ListOptions {
                order: Order::OldestFirst,
                limit: MAX_LIMIT,
                ..ListOptions::default()
            },
        )
        .expect("list");
    assert!(page.scan.stopped.is_none(), "{src}: {:?}", page.scan);
    let got: Vec<FlowId> = page.flows.iter().map(|s| s.id).collect();
    let n = reader.count(&filter, ScanLimits::default()).expect("count");
    assert!(n.complete, "{src}");
    assert_eq!(n.matched, got.len() as u64, "count of {src}");
    got
}

/// `flows list has:finding` gives exactly the flows that are evidence of a
/// finding (not baselines, controls or references), alone, negated, next
/// to an exact term and next to a term the evaluator decides in memory
/// (which asks the store context).
#[test]
fn flows_list_has_finding_returns_exactly_the_evidence_flows() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let flows: Vec<FlowId> = (0..10)
        .map(|i| {
            let body = if i % 2 == 0 {
                "<p>tp1 hello</p>"
            } else {
                "<p>plain</p>"
            };
            store(&tx, &get_flow(&format!("/p/{i}?q=tp1"), body.as_bytes()))
        })
        .collect();
    wait_for("writer commit", || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
    let [f0, f1, f2, f3, f4, f5, ..] = flows[..] else {
        panic!("ten flows");
    };
    let reports = [
        finding(
            "xss.reflected",
            SHAPE,
            Some("query:q"),
            &[(f0.0, EV), (f1.0, BASE)],
        ),
        finding("xss.reflected", SHAPE, Some("query:q"), &[(f2.0, EV)]),
        finding(
            "sqli.error",
            SHAPE,
            None,
            &[(f3.0, EvidenceRole::Control), (f4.0, EV)],
        ),
        finding(
            "info.x",
            OTHER_SHAPE,
            None,
            &[(f5.0, EvidenceRole::Reference)],
        ),
    ];
    let recorded = on_writer(&writer, move |conn| {
        let changes = reports
            .iter()
            .flat_map(|f| f.evidence.iter().filter_map(|e| e.flow))
            .collect();
        let value = reports
            .iter()
            .map(|f| record(conn, &report(f, None, 0), &[]).expect("record").id)
            .collect::<Vec<_>>();
        crate::writer::WriterJobOutcome::changed(value, changes)
    });
    assert_eq!(recorded.len(), 4);
    let evidence = vec![f0, f2, f4];
    let others: Vec<FlowId> = flows
        .iter()
        .copied()
        .filter(|f| !evidence.contains(f))
        .collect();

    let reader = FlowReader::open(&dir).expect("reader");
    assert_eq!(ids(&reader, "has:finding"), evidence);
    for id in &flows {
        assert_eq!(
            reader
                .matches_id(*id, &parse("has:finding"))
                .expect("individual lookup"),
            evidence.contains(id)
        );
    }
    assert_eq!(ids(&reader, "not has:finding"), others);
    assert_eq!(ids(&reader, "has:finding status:200"), evidence);
    assert_eq!(
        ids(&reader, "has:finding or path:/p/5"),
        vec![f0, f2, f4, f5]
    );
    // A regex term: the evaluator decides each row and asks the context.
    assert!(!crate::filter_sql::compile(&parse("has:finding path~/p/")).is_exact());
    assert_eq!(ids(&reader, "has:finding path~/p/"), evidence);
    // Even flows say hello; f0, f2 and f4 of them are evidence.
    assert_eq!(
        ids(&reader, "not has:finding body~/hello/"),
        vec![flows[6], flows[8]]
    );
    // The store context alone (with the SQL saying "maybe" for every row).
    let ctx_flows: Vec<FlowId> = flows
        .iter()
        .copied()
        .filter(|f| has_finding(reader.connection(), *f).expect("has"))
        .collect();
    assert_eq!(ctx_flows, evidence);
    drop(reader);
    writer.shutdown().expect("shutdown");
}

/// The statements `flows list has:finding` and its count run read the
/// evidence flows from `finding_evidence_flow` and `flows` by id, never a
/// scan of `flows`, also beside a term with its own index (`method:`,
/// `status:`) and under `not`. The statements are built as
/// `crate::query`'s list and count build them (`WITH`, `maybe`, order by
/// id, limit).
#[test]
fn has_finding_reads_flows_through_the_evidence_index() {
    let (_tmp, dir, acquired) = project();
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    for i in 1..=40 {
        conn.execute(
            "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
             host_rev, port, method, path, status, noise) VALUES (?1, 'complete', 'proxy', \
             'relayed', ?1, 'https', 'shop.example', 'elpmaxe.pohs', 443, 'GET', '/', 200, 'none')",
            [i],
        )
        .expect("flow");
    }
    let f = finding("xss.reflected", SHAPE, None, &[(3, EV), (7, BASE)]);
    record(&mut conn, &report(&f, None, 0), &[]).expect("record");
    let plan = |sql: &str, params: &[Value]| -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("explain");
        stmt.query_map(params_from_iter(params), |r| {
            let top = r.get::<_, i64>(1)? == 0;
            let detail: String = r.get(3)?;
            Ok(if top { format!("^{detail}") } else { detail })
        })
        .expect("plan")
        .collect::<Result<_, _>>()
        .expect("rows")
    };
    for src in [
        "has:finding",
        "(method:GET) has:finding",
        "(status:200) has:finding",
        "not has:finding",
    ] {
        let compiled = crate::filter_sql::compile(&parse(src));
        assert!(compiled.is_exact(), "{src}");
        let with = compiled.with_clause();
        let maybe = compiled.maybe();
        for sql in [
            format!(
                "{with}SELECT flows.id FROM flows WHERE ({maybe}) ORDER BY flows.id DESC LIMIT 50"
            ),
            format!("{with}SELECT count(*), 0 FROM flows WHERE {maybe}"),
        ] {
            let lines = plan(&sql, compiled.params());
            let text = lines.join("\n");
            assert!(
                lines
                    .iter()
                    .any(|l| l
                        .contains("finding_evidence USING COVERING INDEX finding_evidence_flow")),
                "{src}: the set is not read from the index\n{text}"
            );
            assert!(
                !lines
                    .iter()
                    .any(|l| l.contains("SCAN finding_evidence") && !l.contains("INDEX")),
                "{src}: a table scan of the evidence\n{text}"
            );
            if !src.starts_with("not") {
                assert!(
                    lines
                        .iter()
                        .any(|l| l.starts_with("^SEARCH flows") && l.contains("rowid=?")),
                    "{src}: flows not read by id\n{text}"
                );
                assert!(
                    !lines.iter().any(|l| l.starts_with("^SCAN flows")),
                    "{src}\n{text}"
                );
            }
        }
    }
    // The per-row question of the evaluator's context is one index seek.
    let lines = plan(
        "SELECT EXISTS (SELECT 1 FROM finding_evidence INDEXED BY finding_evidence_flow \
         WHERE flow = ?1 AND role = 'evidence')",
        &[Value::Integer(3)],
    );
    assert!(
        lines.iter().any(|l| l.contains(
            "SEARCH finding_evidence USING COVERING INDEX finding_evidence_flow (flow=? AND role=?)"
        )),
        "{lines:?}"
    );
}

// ---------------------------------------------------------------------------
// Acceptance: kill the writer between a finding and its evidence.

const CHILD_DIR: &str = "TEAPOT_FINDINGS_CHILD_DIR";

/// The child: records one finding whole, then a second one whose process
/// stops after the finding's row and before its evidence (inside the
/// transaction): it writes `held` and waits to be killed.
#[test]
#[ignore = "run by the crash test as a child process"]
fn child_record() {
    let Ok(root) = std::env::var(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let root = Path::new(&root);
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("child").expect("acquire");
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let whole = finding("xss.reflected", SHAPE, Some("query:q"), &[(1, EV)]);
    record(&mut conn, &report(&whole, None, 0), &[]).expect("whole");
    let cut = finding("sqli.error", SHAPE, Some("query:id"), &[(2, EV), (3, BASE)]);
    let held = root.join("held");
    let test = EndpointTest {
        shape_key: SHAPE.to_owned(),
        point_id: None,
        kind: TestKind::Scanned,
        job: None,
        flow: None,
        detail: json!({}),
        at: at(1),
    };
    let _ = record_with(&mut conn, &report(&cut, None, 1), &[test], || {
        std::fs::write(&held, b"held").expect("marker");
        // Killed here by the parent; the sleep only waits for that.
        std::thread::sleep(Duration::from_secs(120));
    });
    std::fs::write(root.join("done"), b"done").expect("done");
}

/// The acceptance test: a kill between a finding and its evidence leaves
/// the store as it was before that finding (the transaction is not
/// committed), `projects verify` passes, and no evidence row points at a
/// missing finding.
#[test]
fn a_kill_between_a_finding_and_its_evidence_leaves_neither_and_verifies() {
    let (tmp, dir, acquired) = project();
    {
        let writer = start_writer(&dir, &acquired);
        let tx = writer.sender();
        for i in 0..3 {
            store(&tx, &get_flow(&format!("/p/{i}"), b"x"));
        }
        writer.shutdown().expect("writer");
    }
    drop(acquired);
    let mut child = teapot_test_support::role_command("findings::tests::child_record")
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_DIR, tmp.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn child");
    wait_for(
        "the child to stop between the finding and its evidence",
        || tmp.path().join("held").exists(),
    );
    child.kill().expect("kill");
    child.wait().expect("reap");
    assert!(!tmp.path().join("done").exists());

    let acquired = dir.acquire("check").expect("acquire after the kill");
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    assert_eq!(
        count(&conn, "SELECT count(*) FROM findings"),
        1,
        "the whole one only"
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM finding_evidence"), 1);
    assert_eq!(count(&conn, "SELECT count(*) FROM endpoint_tests"), 0);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM finding_evidence WHERE finding NOT IN (SELECT id FROM findings)"
        ),
        0
    );
    let kept = list(&conn, &FindingQuery::default()).expect("list");
    assert_eq!(kept[0].check_id, "xss.reflected");
    drop(conn);
    drop(acquired);
    let report = crate::verify::verify(&dir, &crate::verify::VerifyOptions::default(), &mut |_| {})
        .expect("verify");
    assert!(report.is_clean(), "{report:?}");
}
