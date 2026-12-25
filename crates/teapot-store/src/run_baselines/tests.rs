//! Tests of `store::run_baselines`: what belongs to a job, the round trip
//! through the tables, replacement, and rollback.

use rusqlite::Connection;
use teapot_core::findings::fingerprint;
use teapot_core::redact::Redactor;
use teapot_core::run_baseline::{Head, Run, Sealed, Source, assemble};

use super::*;

const A: &str = "s1-0123456789abcdef0123456789abcdef";
const B: &str = "s1-fedcba9876543210fedcba9876543210";

fn conn() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    crate::schema::migrate(&mut conn).expect("migrate");
    conn
}

fn job(conn: &Connection, id: i64) {
    conn.execute(
        "INSERT INTO jobs (id, kind, state, instance, started_at, ended_at, scope, settings) \
         VALUES (?1, 'scan', 'completed', 'e1', 1, 2, '[]', '{}')",
        [id],
    )
    .expect("job");
}

fn node(conn: &Connection, shape: &str, template: &str) {
    conn.execute(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
         VALUES (?1, 'http', '127.0.0.1', 8080, 'GET', ?2)",
        [shape, template],
    )
    .expect("node");
}

fn tested(conn: &Connection, job: i64, shape: &str, point: Option<&str>, detail: &str) {
    conn.execute(
        "INSERT INTO endpoint_tests (shape_key, point_id, kind, job, detail, at) \
         VALUES (?1, ?2, 'scanned', ?3, ?4, 1)",
        params![shape, point, job, detail],
    )
    .expect("test");
}

/// A finding of `check` at `shape`/`point`, found first by `first` and last
/// by `last`, with evidence written by each of `evidence`.
fn found(
    conn: &Connection,
    shape: &str,
    point: Option<&str>,
    first: i64,
    last: i64,
    evidence: &[i64],
) -> String {
    let f = fingerprint("lab.gated", shape, point).as_str().to_owned();
    let point_json = point.map(|p| format!(r#"{{"id":"{p}"}}"#));
    conn.execute(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, point_id, point, \
         first_job, last_job, first_seen_at, last_seen_at) \
         VALUES (?1, 1, 'lab.gated', 'high', 'firm', 'Found', 'active', ?2, 'http', \
         '127.0.0.1', 8080, 'GET', '/a', ?3, ?4, ?5, ?6, 1, 1)",
        params![f, shape, point, point_json, first, last],
    )
    .expect("finding");
    let id = conn.last_insert_rowid();
    for job in evidence {
        conn.execute(
            "INSERT INTO finding_evidence (finding, job, role, at) VALUES (?1, ?2, 'evidence', 1)",
            [id, *job],
        )
        .expect("evidence");
    }
    f
}

const CLEAN: &str = r#"{"check": "lab.gated", "sent": 2, "refused": 0, "error": null}"#;

/// Two scans over overlapping endpoints: job 1 tests A; job 2 tests A and
/// B. Finding `only1` is job 1's, `both` both jobs', `only2` job 2's.
fn two_runs(conn: &Connection) -> (String, String, String) {
    job(conn, 1);
    job(conn, 2);
    node(conn, A, "/a");
    node(conn, B, "/b");
    tested(conn, 1, A, Some("p1:query:q"), CLEAN);
    tested(conn, 2, A, Some("p1:query:q"), CLEAN);
    tested(conn, 2, A, Some("p1:query:r"), CLEAN);
    tested(conn, 2, B, None, CLEAN);
    let only1 = found(conn, A, Some("p1:query:z"), 1, 1, &[1]);
    let both = found(conn, A, Some("p1:query:q"), 1, 2, &[1, 2]);
    let only2 = found(conn, B, None, 2, 2, &[2]);
    (only1, both, only2)
}

#[test]
fn evidence_is_the_jobs_own_and_never_another_runs() {
    let conn = conn();
    let (only1, both, only2) = two_runs(&conn);
    let (row, one) = evidence(&conn, 1, &Limits::DEFAULT)
        .expect("reads")
        .expect("job 1");
    assert_eq!(row.id, 1);
    assert_eq!(one.tests.len(), 1, "{:?}", one.tests);
    assert_eq!(one.endpoints.len(), 1);
    assert_eq!(one.endpoints[0].shape_key, A);
    assert_eq!(one.endpoints[0].origin, "http://127.0.0.1:8080");
    let mut fps: Vec<_> = one.findings.iter().map(|f| f.fingerprint.clone()).collect();
    fps.sort();
    let mut want = vec![only1, both.clone()];
    want.sort();
    assert_eq!(fps, want, "job 2's finding stays out of job 1's baseline");
    let (_, two) = evidence(&conn, 2, &Limits::DEFAULT)
        .expect("reads")
        .expect("job 2");
    assert_eq!(two.tests.len(), 3);
    assert_eq!(two.endpoints.len(), 2);
    let mut fps: Vec<_> = two.findings.iter().map(|f| f.fingerprint.clone()).collect();
    fps.sort();
    let mut want = vec![both, only2];
    want.sort();
    assert_eq!(fps, want, "job 1's finding stays out of job 2's baseline");
    assert!(
        evidence(&conn, 9, &Limits::DEFAULT)
            .expect("reads")
            .is_none()
    );
}

#[test]
fn a_decided_skip_is_an_outcome_and_never_evidence() {
    // bn-3ba1 (review th-38zkag): the scan recorded why a check did not
    // apply. `outcomes` reads it as a decision; the baseline's evidence
    // holds no test for it, and an endpoint with only such rows is not one
    // the job tested.
    let conn = conn();
    job(&conn, 1);
    node(&conn, A, "/a");
    node(&conn, B, "/b");
    tested(&conn, 1, A, Some("p1:query:q"), CLEAN);
    tested(
        &conn,
        1,
        A,
        Some("p1:query:q"),
        r#"{"check": "lab.err", "error": "boom"}"#,
    );
    tested(
        &conn,
        1,
        A,
        Some("p1:query:r"),
        r#"{"check": "lab.gated", "skipped": "silent"}"#,
    );
    tested(
        &conn,
        1,
        B,
        None,
        r#"{"check": "lab.gated", "skipped": "check-method"}"#,
    );
    let (_, ev) = evidence(&conn, 1, &Limits::DEFAULT)
        .expect("reads")
        .expect("job 1");
    assert_eq!(ev.tests.len(), 2, "{:?}", ev.tests);
    assert!(
        ev.tests
            .iter()
            .all(|t| t.point_id.as_deref() == Some("p1:query:q"))
    );
    assert_eq!(ev.endpoints.len(), 1);
    assert_eq!(ev.endpoints[0].shape_key, A);
    let got = outcomes(&conn, 1, &Limits::DEFAULT).expect("outcomes");
    let want = [
        (A, Some("p1:query:q"), "lab.gated", Outcome::Clean),
        (A, Some("p1:query:q"), "lab.err", Outcome::Unfinished),
        (
            A,
            Some("p1:query:r"),
            "lab.gated",
            Outcome::Decided("silent".to_owned()),
        ),
        (
            B,
            None,
            "lab.gated",
            Outcome::Decided("check-method".to_owned()),
        ),
    ]
    .map(|(shape, point, check, outcome)| WorkOutcome {
        shape_key: shape.to_owned(),
        point_id: point.map(str::to_owned),
        check: check.to_owned(),
        outcome,
    });
    assert_eq!(got, want);
    // The same bound as the evidence, and the same refusal of a row that
    // names no check.
    let small = Limits {
        max_evaluations: 3,
        ..Limits::DEFAULT
    };
    assert!(outcomes(&conn, 1, &small).is_err());
    tested(&conn, 1, B, None, r#"{"skipped": "silent"}"#);
    assert!(outcomes(&conn, 1, &Limits::DEFAULT).is_err());
    assert_eq!(
        outcomes(&conn, 9, &Limits::DEFAULT).expect("none"),
        Vec::new()
    );
}

/// bn-3bhm: a second-order run that left a read-back page unread looked
/// for its marker on fewer pages than it knew: never a clean negative, in
/// the baseline's tests and in the CI gate's outcomes alike.
#[test]
fn a_stored_run_with_unread_pages_is_not_clean() {
    let conn = conn();
    job(&conn, 1);
    node(&conn, A, "/a");
    for detail in [
        r#"{"check": "xss.stored", "sent": 1, "refused": 0, "readback": 8, "unread": 3, "error": null}"#,
        r#"{"check": "ssti.stored", "sent": 4, "refused": 0, "readback": 2, "unread": 0, "error": null}"#,
    ] {
        tested(&conn, 1, A, None, detail);
    }
    let (_, e) = evidence(&conn, 1, &Limits::DEFAULT)
        .expect("reads")
        .expect("job");
    let clean: Vec<_> = e
        .tests
        .iter()
        .map(|t| (t.check.as_str(), t.clean))
        .collect();
    assert_eq!(clean, [("xss.stored", false), ("ssti.stored", true)]);
    let outcomes: Vec<_> = outcomes(&conn, 1, &Limits::DEFAULT)
        .expect("reads")
        .into_iter()
        .map(|o| (o.check, o.outcome))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("xss.stored".to_owned(), Outcome::Unfinished),
            ("ssti.stored".to_owned(), Outcome::Clean),
        ]
    );
}

#[test]
fn a_run_that_errored_was_cut_or_refused_is_not_clean() {
    let conn = conn();
    job(&conn, 1);
    node(&conn, A, "/a");
    for detail in [
        r#"{"check": "a", "error": "error"}"#,
        r#"{"check": "b", "cut": true, "error": null}"#,
        r#"{"check": "c", "refused": 1, "error": null}"#,
        r#"{"check": "d", "refused": 0, "partial": true, "error": null}"#,
        CLEAN,
    ] {
        tested(&conn, 1, A, None, detail);
    }
    let (_, e) = evidence(&conn, 1, &Limits::DEFAULT)
        .expect("reads")
        .expect("job");
    let clean: Vec<_> = e
        .tests
        .iter()
        .map(|t| (t.check.as_str(), t.clean))
        .collect();
    assert_eq!(
        clean,
        [
            ("a", false),
            ("b", false),
            ("c", false),
            ("d", false),
            ("lab.gated", true)
        ]
    );
}

#[test]
fn a_job_over_a_limit_or_with_a_test_of_no_check_is_refused() {
    let conn = conn();
    let _ = two_runs(&conn);
    let mut tight = Limits::DEFAULT;
    tight.max_evaluations = 2;
    let err = evidence(&conn, 2, &tight).expect_err("over");
    assert!(
        matches!(
            err,
            BaselinesError::File(FileError::TooMany {
                what: "evaluations",
                limit: 2
            })
        ),
        "{err:?}"
    );
    tested(&conn, 1, A, None, r#"{"sent": 1}"#);
    let err = evidence(&conn, 1, &Limits::DEFAULT).expect_err("no check");
    assert!(matches!(err, BaselinesError::Row(_)), "{err:?}");
}

fn baseline(conn: &Connection, name: &str, job_id: u64) -> Sealed {
    let (_, e) = evidence(conn, job_id, &Limits::DEFAULT)
        .expect("reads")
        .expect("job");
    // The check set holds every check the job's rows name, as a scan's job
    // records it (bn-3rkk: the seal refuses evidence outside the set).
    let mut checks: Vec<String> = e.tests.iter().map(|t| t.check.clone()).collect();
    checks.sort();
    checks.dedup();
    let head = Head {
        name: name.to_owned(),
        saved: "2026-12-14T00:00:00Z".to_owned(),
        teapot: "0.1.0".to_owned(),
        source: Source {
            job: job_id,
            ..Source::default()
        },
        run: Run {
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            complete: true,
            profile: "standard".to_owned(),
            methods: "get".to_owned(),
            checks,
            ..Run::default()
        },
    };
    assemble(head, e, &Redactor::standard(), &Limits::DEFAULT).expect("builds")
}

#[test]
fn a_written_baseline_loads_back_whole_and_lists() {
    let mut conn = conn();
    let _ = two_runs(&conn);
    let b = baseline(&conn, "main", 2);
    let tx = conn.transaction().expect("tx");
    assert_eq!(
        write(&tx, &b, Origin::Saved, Some(2), false, 5).expect("writes"),
        Written::New
    );
    tx.commit().expect("commit");
    let loaded = load(&conn, "main").expect("loads").expect("there");
    assert_eq!(&loaded, b.baseline());
    let rows = list(&conn).expect("lists");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].job, Some(2));
    assert_eq!(rows[0].endpoints, 2);
    assert_eq!(rows[0].points, 2);
    assert_eq!(rows[0].evaluations, 3);
    assert_eq!(rows[0].findings, 2);
    assert_eq!(rows[0].run["state"], "completed");
    assert!(load(&conn, "other").expect("loads").is_none());
    // The job's deletion leaves the baseline, with no job.
    conn.execute("DELETE FROM jobs WHERE id = 2", [])
        .expect("delete");
    assert_eq!(get(&conn, "main").expect("gets").expect("there").job, None);
    assert_eq!(
        load(&conn, "main").expect("loads").as_ref(),
        Some(b.baseline())
    );
}

#[test]
fn a_name_is_replaced_only_when_asked_and_a_failed_replace_keeps_the_old_one() {
    let mut conn = conn();
    let _ = two_runs(&conn);
    let first = baseline(&conn, "main", 1);
    store(&mut conn, &first, Origin::Imported, false, 1).expect("stores");
    let second = baseline(&conn, "main", 2);
    let err = store(&mut conn, &second, Origin::Imported, false, 2).expect_err("exists");
    assert!(matches!(err, BaselinesError::Exists(_)), "{err:?}");
    assert_eq!(
        load(&conn, "main").expect("loads").as_ref(),
        Some(first.baseline())
    );
    // A replace that fails part way (the last item refused, after the old
    // baseline was deleted in the same transaction) leaves the old one
    // whole.
    conn.execute_batch(
        "CREATE TEMP TRIGGER refuse_findings BEFORE INSERT ON run_baseline_items \
         WHEN NEW.kind = 'finding' BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )
    .expect("trigger");
    let err = store(&mut conn, &second, Origin::Imported, true, 3).expect_err("refused");
    assert!(matches!(err, BaselinesError::Sqlite(_)), "{err:?}");
    assert_eq!(
        load(&conn, "main").expect("loads").as_ref(),
        Some(first.baseline())
    );
    conn.execute_batch("DROP TRIGGER refuse_findings;")
        .expect("drop");
    assert_eq!(
        store(&mut conn, &second, Origin::Imported, true, 4).expect("replaces"),
        Written::Replaced
    );
    assert_eq!(
        load(&conn, "main").expect("loads").as_ref(),
        Some(second.baseline())
    );
    let items: i64 = conn
        .query_row("SELECT count(*) FROM run_baseline_items", [], |r| r.get(0))
        .expect("count");
    // The second baseline's items only: 2 endpoints, 2 points, 2 findings.
    assert_eq!(items, 6);
}
