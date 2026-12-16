//! Schema v22 (bn-3gsw1, plan 9.12): the blind scans' identity brackets
//! and the doubt reasons they give. A populated v21 project migrates: a
//! finding's doubt (and its evidence, which refers to the finding) is kept,
//! a send recorded before has no bracket, a second run changes nothing and
//! the result is the exact schema of a fresh database. The column takes the
//! three new reasons and still refuses another; a send keeps one bracket;
//! a bracket gives drift, a failed probe, an unread answer or no doubt; and
//! a label's finding takes the first doubt of its sends' brackets.

use rusqlite::Connection;
use teapot_store::findings::{
    self, DOUBT_CONTROL_LATE, DOUBT_IDENTITY_UNREAD, DOUBT_PROBE_FAILED, DOUBT_SESSION_DRIFT, Doubt,
};
use teapot_store::oob::{
    self, Bracket, IdentityProbe, PROBE_FAILED, PROBE_READ, PROBE_UNREAD, SendRow, VerdictRow,
};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const LABEL: &str = "bbcdefghijklmnopqrstuvwxyz";

fn label(conn: &Connection) {
    let pin = format!("sha256:{}", "0".repeat(64));
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
         blind) VALUES ('{LABEL}', 'https://h:1', '{pin}', 'http://h/{LABEL}/', 't', 1, '{{}}');"
    ))
    .expect("a label");
}

#[test]
fn version_twenty_two_is_the_identity_bracket() {
    const { assert!(LATEST >= 22) };
    assert_eq!(MIGRATIONS[21].version, 22);
    assert_eq!(
        MIGRATIONS[21].sql,
        &[include_str!("../sql/v22_oob_identity.sql")]
    );
}

fn finding(conn: &Connection, n: u32) -> i64 {
    conn.execute_batch(&format!(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, first_seen_at, \
         last_seen_at) VALUES ('f1-0123456789abcdef0123456789abcd{n:02}', 1, 'ssrf.oob', 'high', \
         'firm', 't', 'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1);"
    ))
    .expect("a finding");
    conn.last_insert_rowid()
}

fn control_late() -> Doubt {
    Doubt {
        reason: DOUBT_CONTROL_LATE.to_owned(),
        at: "2026-12-15T10:00:01Z".to_owned(),
        interaction: "01JFZ0000000000000000000C1".to_owned(),
        label: "bbcdefghijklmnopqrstuvwxyz".to_owned(),
        source: "127.0.0.2:4000".to_owned(),
        source_verified: Some(true),
        identity: None,
    }
}

#[test]
fn a_populated_v21_database_upgrades_once_and_keeps_every_doubt() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..21]).expect("v21");
    let doubted = finding(&conn, 1);
    let plain = finding(&conn, 2);
    label(&conn);
    // A v21 send, as v21 wrote it (no begin time before v23); bn-2xo4j:
    // the v23 upgrade gives it its finish as its begin.
    let send = SendRow {
        flow: 3,
        began_ns: Some(10),
        written_ns: Some(10),
    };
    conn.execute(
        "INSERT INTO oob_sends (label, flow, sent_ns, written_ns) VALUES (?1, 3, 10, 10)",
        [LABEL],
    )
    .expect("a v21 send");
    assert!(findings::mark_doubt(&conn, doubted, &control_late()).expect("mark"));
    conn.execute_batch(&format!(
        "INSERT INTO finding_evidence (finding, role, note, at) VALUES ({doubted}, 'evidence', '{{}}', 1);"
    ))
    .expect("evidence");
    assert_eq!(
        schema::migrate(&mut conn).expect("v22"),
        Migrated {
            from: 21,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    assert_eq!(
        schema::migrate(&mut conn).expect("again"),
        Migrated {
            from: LATEST,
            to: LATEST
        }
    );
    let row = findings::get(&conn, doubted).expect("read").expect("row");
    assert_eq!(row.doubt, Some(control_late()));
    assert_eq!(
        findings::get(&conn, plain)
            .expect("read")
            .expect("row")
            .doubt,
        None
    );
    let evidence: i64 = conn
        .query_row(
            "SELECT count(*) FROM finding_evidence WHERE finding = ?1",
            [doubted],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(
        evidence, 1,
        "the column's rebuild touched no row that refers to it"
    );
    // A send recorded before has no bracket, so it gives no doubt.
    assert_eq!(oob::sends(&conn, LABEL).expect("sends"), [send]);
    assert_eq!(oob::label_doubt(&conn, LABEL).expect("doubt"), None);
}

fn probe(outcome: &str, digest: Option<&str>, at: &str) -> IdentityProbe {
    IdentityProbe {
        outcome: outcome.to_owned(),
        digest: digest.map(str::to_owned),
        why: (outcome != PROBE_READ).then(|| format!("{outcome} at {at}")),
        status: Some(200),
        flow: Some(7),
        at: at.to_owned(),
    }
}

fn bracket(before: IdentityProbe, after: IdentityProbe) -> Bracket {
    Bracket {
        session: "alice".to_owned(),
        before,
        after,
    }
}

fn read(digest: &str, at: &str) -> IdentityProbe {
    probe(PROBE_READ, Some(digest), at)
}
#[test]
fn the_column_takes_the_identity_reasons_and_refuses_another() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    for (n, reason) in [
        DOUBT_SESSION_DRIFT,
        DOUBT_PROBE_FAILED,
        DOUBT_IDENTITY_UNREAD,
    ]
    .into_iter()
    .enumerate()
    {
        let id = finding(&conn, u32::try_from(n).expect("n"));
        let mut doubt = bracket(read("aaaa", "t1"), read("bbbb", "t2"))
            .doubt(3)
            .expect("a drift");
        doubt.reason = reason.to_owned();
        assert!(
            findings::mark_doubt(&conn, id, &doubt).expect("mark"),
            "{reason}"
        );
        assert_eq!(
            findings::get(&conn, id).expect("read").expect("row").doubt,
            Some(doubt)
        );
    }
    let id = finding(&conn, 9);
    let mut other = control_late();
    other.reason = "maybe".to_owned();
    assert!(findings::mark_doubt(&conn, id, &other).is_err());
    for bad in ["'{\"reason\":\"maybe\"}'", "'not json'", "'{}'"] {
        assert!(
            conn.execute_batch(&format!(
                "UPDATE findings SET doubt = {bad} WHERE id = {id}"
            ))
            .is_err(),
            "{bad}"
        );
    }
}

#[test]
fn a_send_keeps_one_bracket_and_a_label_takes_the_first_doubt_of_its_sends() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    label(&conn);
    let same = bracket(read("aaaa", "t1"), read("aaaa", "t2"));
    let drift = bracket(read("aaaa", "t3"), read("bbbb", "t4"));
    let failed = bracket(read("bbbb", "t5"), probe(PROBE_FAILED, None, "t6"));
    assert!(!oob::bracket_send(&conn, LABEL, 1, &same).expect("no send yet"));
    for (flow, written) in [(1, 10), (2, 20), (3, 30)] {
        let send = SendRow {
            flow,
            began_ns: Some(written),
            written_ns: Some(written),
        };
        oob::insert_send(&conn, LABEL, send, written).expect("send");
    }
    assert!(oob::bracket_send(&conn, LABEL, 1, &same).expect("bracket"));
    assert!(!oob::bracket_send(&conn, LABEL, 1, &drift).expect("once"));
    assert_eq!(oob::label_doubt(&conn, LABEL).expect("doubt"), None);
    // The sends in the order they were written: the third's failure is
    // later than the second's drift.
    assert!(oob::bracket_send(&conn, LABEL, 3, &failed).expect("bracket"));
    assert!(oob::bracket_send(&conn, LABEL, 2, &drift).expect("bracket"));
    let doubt = oob::label_doubt(&conn, LABEL)
        .expect("doubt")
        .expect("a doubt");
    assert_eq!(doubt.reason, DOUBT_SESSION_DRIFT);
    assert_eq!(doubt.identity.expect("identity").send, Some(2));
    // Neither a digest nor a name is in the doubt.
    let text = serde_json::to_string(&drift.doubt(2)).expect("json");
    assert!(!text.contains("aaaa") && !text.contains("bbbb"), "{text}");
    // The column refuses what is not a JSON object of its size.
    assert!(
        conn.execute_batch(&format!(
            "UPDATE oob_sends SET identity = 'not json' WHERE label = '{LABEL}'"
        ))
        .is_err()
    );
}

#[test]
fn a_bracket_gives_drift_a_failed_probe_an_unread_answer_or_no_doubt() {
    assert_eq!(
        bracket(read("aaaa", "t1"), read("aaaa", "t2")).doubt(5),
        None
    );

    let drift = bracket(read("aaaa", "t1"), read("bbbb", "t2"))
        .doubt(5)
        .expect("drift");
    assert_eq!(drift.reason, DOUBT_SESSION_DRIFT);
    assert_eq!(drift.at, "t2");
    let identity = drift.identity.expect("identity");
    assert_eq!(
        (identity.probe, identity.why, identity.send, identity.flow),
        (None, None, Some(5), Some(7))
    );

    let failed_before = bracket(probe(PROBE_FAILED, None, "t1"), read("bbbb", "t2"))
        .doubt(5)
        .expect("failed");
    assert_eq!(failed_before.reason, DOUBT_PROBE_FAILED);
    let identity = failed_before.identity.expect("identity");
    assert_eq!(identity.probe.as_deref(), Some("before"));
    assert_eq!(identity.why.as_deref(), Some("failed at t1"));

    let unread_after = bracket(read("aaaa", "t1"), probe(PROBE_UNREAD, None, "t2"))
        .doubt(5)
        .expect("unread");
    assert_eq!(unread_after.reason, DOUBT_IDENTITY_UNREAD);
    assert_eq!(
        unread_after.identity.expect("identity").probe.as_deref(),
        Some("after")
    );

    // A read outcome without a digest is not a reading.
    let no_digest = bracket(probe(PROBE_READ, None, "t1"), read("aaaa", "t2"))
        .doubt(5)
        .expect("no digest");
    assert_eq!(no_digest.reason, DOUBT_PROBE_FAILED);
}

/// The one judge path writes a finding's identity doubt with its verdict
/// (bn-25qzi's `judge`, in the caller's transaction): the verdict that
/// names the finding marks it, once; a second judge of the interaction
/// writes nothing.
#[test]
fn judge_writes_a_findings_identity_doubt_with_its_verdict() {
    const ID: &str = "01JFZ0000000000000000000C1";
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    label(&conn);
    conn.execute_batch(&format!(
        "INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, head, head_truncated, body, body_truncated, raw, raw_sha256, \
         polled_at) VALUES ('{ID}', '{LABEL}', 't', 5, 'http', '127.0.0.2:1', '127.0.0.1:2', \
         'GET', '/', x'', 0, x'', 0, x'', '{}', 1);",
        "0".repeat(64)
    ))
    .expect("an interaction");
    let send = SendRow {
        flow: 4,
        began_ns: Some(1),
        written_ns: Some(1),
    };
    oob::insert_send(&conn, LABEL, send, 1).expect("send");
    let drift = bracket(read("aaaa", "t1"), read("bbbb", "t2"));
    assert!(oob::bracket_send(&conn, LABEL, 4, &drift).expect("bracket"));
    let id = finding(&conn, 7);
    let row = VerdictRow {
        interaction: ID.to_owned(),
        label: LABEL.to_owned(),
        verdict: "finding".to_owned(),
        finding: Some(id),
        late: false,
        at: 9,
    };
    let judged = oob::judge(&conn, &row).expect("judge").expect("written");
    assert_eq!(judged.identity, Some(id));
    assert_eq!(judged.doubted, Vec::<i64>::new());
    let doubt = findings::get(&conn, id)
        .expect("read")
        .expect("row")
        .doubt
        .expect("a doubt");
    assert_eq!(doubt, drift.doubt(4).expect("drift"));
    assert_eq!(oob::judge(&conn, &row).expect("again"), None);
}
