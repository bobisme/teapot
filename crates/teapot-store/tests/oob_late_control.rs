//! bn-25qzi: a late control's doubt is derived from the store, whatever the
//! order of the writes and whichever connection (process) makes them.
//!
//! Two settles share one project file, each on its own connection, as two
//! engines would. Settle A judges a point's callback a finding: it reads
//! the point's control as not called, then writes the finding and its
//! verdict in one transaction. Settle B collects the control's callback
//! and writes its `control` verdict. Before bn-25qzi, B searched the
//! control's findings once, right after its verdict, and A's verdict, which
//! links the finding to its point, came after that search: the finding was
//! never doubted. Now each verdict write checks the other side.

use std::path::Path;

use rusqlite::Connection;
use teapot_store::oob::{self, InteractionRow, LabelRow, VerdictRow};
use teapot_store::schema;

const CONTROL: &str = "cccdefghijklmnopqrstuvwxyz";
const POINT: &str = "pppdefghijklmnopqrstuvwxyz";
const POINT_HIT: &str = "01JFZ0000000000000000000P1";
const CONTROL_HIT: &str = "01JFZ0000000000000000000C1";
const LATER_CONTROL_HIT: &str = "01JFZ0000000000000000000C2";

fn open(path: &Path) -> Connection {
    let conn = Connection::open(path).expect("open");
    conn.pragma_update(None, "journal_mode", "wal")
        .expect("wal");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .expect("busy timeout");
    conn
}

fn label(name: &str, blind: &serde_json::Value) -> LabelRow {
    LabelRow {
        label: name.to_owned(),
        server: "https://127.0.0.1:8443".to_owned(),
        pin: format!("sha256:{}", "a".repeat(64)),
        purpose: Some("ssrf".to_owned()),
        job: None,
        check: Some("ssrf.oob".to_owned()),
        flow: None,
        point: Some("p1:query:url".to_owned()),
        callback_http: format!("http://127.0.0.1:80/{name}/"),
        minted_at: "2026-12-15T10:00:00.000001Z".to_owned(),
        created_at: 1,
        egress: None,
        asked_ns: None,
        server_ns: None,
        arrived_ns: None,
        replied_ns: None,
        answered_ns: None,
        blind: Some(blind.to_string()),
        callback_host: None,
        callback_https: None,
        callback_dns: None,
    }
}

fn hit(id: &str, label: &str, at: &str, ns: i64, source: &str) -> InteractionRow {
    InteractionRow {
        id: id.to_owned(),
        label: label.to_owned(),
        received_at: at.to_owned(),
        received_ns: ns,
        protocol: "http".to_owned(),
        source: source.to_owned(),
        local: "127.0.0.1:80".to_owned(),
        method: "GET".to_owned(),
        target: format!("/{label}/"),
        host: None,
        head: b"GET / HTTP/1.1".to_vec(),
        head_truncated: false,
        body: Vec::new(),
        body_truncated: false,
        raw: b"GET / HTTP/1.1".to_vec(),
        raw_len: 14,
        raw_sha256: format!("{:064x}", 14),
        polled_at: 2,
        sni: None,
        dns: None,
        note: None,
        no_request: false,
        request_unmatched: false,
        source_verified: Some(true),
        cut: Vec::new(),
    }
}

/// A project with a point, its control and the point's callback, as both
/// settles see it before either judges anything.
fn project(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("project.db");
    let mut conn = open(&path);
    schema::migrate(&mut conn).expect("migrate");
    oob::insert_label(
        &conn,
        &label(CONTROL, &serde_json::json!({"is_control": true})),
    )
    .expect("control");
    oob::insert_label(
        &conn,
        &label(POINT, &serde_json::json!({"control": CONTROL})),
    )
    .expect("point");
    oob::insert_interaction(
        &conn,
        &hit(
            POINT_HIT,
            POINT,
            "2026-12-15T10:00:01.000001Z",
            10,
            "10.0.0.7:4000",
        ),
    )
    .expect("the point's callback");
    path
}

/// Settle B: the control's callback is collected and judged `control`.
fn settle_b(conn: &Connection, id: &str, at: &str, ns: i64) {
    oob::insert_interaction(conn, &hit(id, CONTROL, at, ns, "10.0.0.9:5000"))
        .expect("the control's callback");
    let row = VerdictRow {
        interaction: id.to_owned(),
        label: CONTROL.to_owned(),
        verdict: "control".to_owned(),
        finding: None,
        late: true,
        at: ns,
    };
    assert!(oob::insert_verdict(conn, &row).expect("control verdict"));
}

/// Settle A's write: the finding and the verdict that links it to its
/// point, in one transaction.
fn settle_a_write(conn: &Connection) -> i64 {
    conn.execute_batch("BEGIN IMMEDIATE").expect("begin");
    conn.execute(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, first_seen_at, \
         last_seen_at) VALUES ('f1-0123456789abcdef0123456789abcdef', 1, 'ssrf.oob', 'high', \
         'firm', 't', 'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1)",
        [],
    )
    .expect("the finding");
    let id = conn.last_insert_rowid();
    let row = VerdictRow {
        interaction: POINT_HIT.to_owned(),
        label: POINT.to_owned(),
        verdict: "finding".to_owned(),
        finding: Some(id),
        late: false,
        at: 20,
    };
    assert!(oob::insert_verdict(conn, &row).expect("finding verdict"));
    conn.execute_batch("COMMIT").expect("commit");
    id
}

fn doubt_of(conn: &Connection, id: i64) -> Option<serde_json::Value> {
    let text: Option<String> = conn
        .query_row("SELECT doubt FROM findings WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("doubt");
    text.map(|t| serde_json::from_str(&t).expect("json"))
}

fn assert_doubted_by_first_control_call(conn: &Connection, id: i64) {
    let doubt = doubt_of(conn, id).expect("the finding is doubtful");
    assert_eq!(doubt["reason"], "control-late", "{doubt:#}");
    assert_eq!(doubt["label"], CONTROL, "{doubt:#}");
    assert_eq!(doubt["interaction"], CONTROL_HIT, "{doubt:#}");
    assert_eq!(doubt["at"], "2026-12-15T10:01:00.000001Z", "{doubt:#}");
    assert_eq!(doubt["source"], "10.0.0.9:5000", "{doubt:#}");
    assert_eq!(doubt["source_verified"], true, "{doubt:#}");
}

/// The order that lost the doubt: settle A reads the control as not
/// called, settle B (another connection) judges the control's callback,
/// then A writes the finding. The finding's own write finds the control's
/// verdict and carries the doubt.
#[test]
fn a_finding_written_after_another_settle_judged_its_control_is_doubtful() {
    let dir = tempfile::tempdir().expect("dir");
    let path = project(dir.path());
    let a = open(&path);
    let b = open(&path);
    // A judges the point: its control has no callback yet.
    assert!(!oob::called(&a, CONTROL).expect("called"));
    // B collects and judges the control's callback, and a later one.
    settle_b(&b, CONTROL_HIT, "2026-12-15T10:01:00.000001Z", 60);
    settle_b(&b, LATER_CONTROL_HIT, "2026-12-15T10:02:00.000001Z", 120);
    // A writes what it decided.
    let id = settle_a_write(&a);
    assert_doubted_by_first_control_call(&b, id);
}

/// The other order: the finding is written first, the control's verdict
/// after, in another connection. The control's verdict marks it in the
/// same write and claims the control.
#[test]
fn a_control_judged_after_the_finding_marks_it_in_the_same_write() {
    let dir = tempfile::tempdir().expect("dir");
    let path = project(dir.path());
    let a = open(&path);
    let b = open(&path);
    let id = settle_a_write(&a);
    assert_eq!(doubt_of(&b, id), None, "no control called yet");
    settle_b(&b, CONTROL_HIT, "2026-12-15T10:01:00.000001Z", 60);
    assert_doubted_by_first_control_call(&a, id);
    let claim: Option<i64> = a
        .query_row(
            "SELECT late_checked_ns FROM oob_labels WHERE label = ?1",
            [CONTROL],
            |r| r.get(0),
        )
        .expect("claim");
    assert_eq!(claim, Some(60), "the control's verdict claims it");
    // A later callback keeps the first doubt.
    settle_b(&b, LATER_CONTROL_HIT, "2026-12-15T10:02:00.000001Z", 120);
    assert_doubted_by_first_control_call(&a, id);
}

/// A label of 26 letters for point or control `n`.
fn name(kind: char, n: usize) -> String {
    let letter = |k: usize| char::from(b'a' + u8::try_from(k % 26).expect("a letter"));
    format!("{kind}{}{}{}", "a".repeat(23), letter(n / 26), letter(n))
}

/// Two settles race on many points: whatever the interleaving, every
/// finding whose control was judged called is doubtful.
#[test]
fn racing_settles_leave_no_finding_of_a_called_control_undoubted() {
    const POINTS: usize = 40;
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("project.db");
    {
        let mut conn = open(&path);
        schema::migrate(&mut conn).expect("migrate");
        for n in 0..POINTS {
            let control = name('c', n);
            let point = name('p', n);
            oob::insert_label(
                &conn,
                &label(&control, &serde_json::json!({"is_control": true})),
            )
            .expect("control");
            oob::insert_label(
                &conn,
                &label(&point, &serde_json::json!({"control": control})),
            )
            .expect("point");
            oob::insert_interaction(
                &conn,
                &hit(&format!("P{n:0>25}"), &point, "t", 10, "10.0.0.7:4000"),
            )
            .expect("point callback");
        }
    }
    let findings_side = {
        let path = path.clone();
        std::thread::spawn(move || {
            let conn = open(&path);
            for n in 0..POINTS {
                conn.execute_batch("BEGIN IMMEDIATE").expect("begin");
                conn.execute(
                    "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, \
                     confidence, title, source, shape_key, scheme, host, port, method, \
                     template, first_seen_at, last_seen_at) VALUES (?1, 1, 'ssrf.oob', 'high', \
                     'firm', 't', 'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1)",
                    [format!("f1-{n:0>32x}")],
                )
                .expect("finding");
                let row = VerdictRow {
                    interaction: format!("P{n:0>25}"),
                    label: name('p', n),
                    verdict: "finding".to_owned(),
                    finding: Some(conn.last_insert_rowid()),
                    late: false,
                    at: 20,
                };
                assert!(oob::insert_verdict(&conn, &row).expect("verdict"));
                conn.execute_batch("COMMIT").expect("commit");
            }
        })
    };
    let controls_side = {
        let path = path.clone();
        std::thread::spawn(move || {
            let conn = open(&path);
            for n in 0..POINTS {
                let id = format!("C{n:0>25}");
                let control = name('c', n);
                conn.execute_batch("BEGIN IMMEDIATE").expect("begin");
                oob::insert_interaction(&conn, &hit(&id, &control, "t", 30, "10.0.0.9:5000"))
                    .expect("control callback");
                let row = VerdictRow {
                    interaction: id,
                    label: control,
                    verdict: "control".to_owned(),
                    finding: None,
                    late: true,
                    at: 30,
                };
                assert!(oob::insert_verdict(&conn, &row).expect("verdict"));
                conn.execute_batch("COMMIT").expect("commit");
            }
        })
    };
    findings_side.join().expect("findings side");
    controls_side.join().expect("controls side");
    let conn = open(&path);
    let undoubted: i64 = conn
        .query_row(
            "SELECT count(*) FROM findings WHERE doubt IS NULL",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(undoubted, 0, "every finding's control was called");
}
