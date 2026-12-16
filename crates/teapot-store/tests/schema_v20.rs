//! Schema v20 (bn-bpe4, plan 9.12): a blind send's write time and the
//! verdict word `write-unknown`. A populated v19 project migrates: a send
//! keeps its admission time as its write time (the bound it had), every
//! verdict is copied, a second run changes nothing and the result is the
//! exact schema of a fresh database. A send recorded with no write time is
//! read as unknown; the new word is taken and another is refused.

use rusqlite::Connection;
use serde_json::json;
use teapot_store::oob::{self, SendRow, VerdictRow};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const LABEL: &str = "bbcdefghijklmnopqrstuvwxyz";
const ID: &str = "01JFZ0000000000000000000C1";

#[test]
fn version_twenty_is_the_write_time() {
    const { assert!(LATEST >= 20) };
    assert_eq!(MIGRATIONS[19].version, 20);
    assert_eq!(
        MIGRATIONS[19].sql,
        &[include_str!("../sql/v20_oob_write_time.sql")]
    );
}

fn label(conn: &Connection) {
    let pin = format!("sha256:{}", "0".repeat(64));
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
         blind) VALUES ('{LABEL}', 'https://h:1', '{pin}', 'http://h/{LABEL}/', 't', 1, '{{}}');
         INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, head, head_truncated, body, body_truncated, raw, raw_sha256, \
         polled_at) VALUES ('{ID}', '{LABEL}', 't', 5, 'http', '127.0.0.2:1', '127.0.0.1:2', \
         'GET', '/', x'', 0, x'', 0, x'', '{}', 1);",
        "0".repeat(64)
    ))
    .expect("a v19 label and interaction");
}

#[test]
fn a_populated_v19_database_upgrades_once() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..19]).expect("v19");
    label(&conn);
    conn.execute_batch(&format!(
        "INSERT INTO oob_sends (label, flow, sent_ns) VALUES ('{LABEL}', 7, 40);
         INSERT INTO oob_verdicts (interaction, label, verdict, late, at) \
         VALUES ('{ID}', '{LABEL}', 'before-send', 0, 9);"
    ))
    .expect("a v19 send and verdict");
    assert_eq!(
        schema::migrate(&mut conn).expect("v20"),
        Migrated {
            from: 19,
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
    assert_eq!(
        oob::sends(&conn, LABEL).expect("sends"),
        // bn-2xo4j (v23): a send recorded before begins at its finish.
        [SendRow {
            flow: 7,
            began_ns: Some(40),
            written_ns: Some(40)
        }]
    );
    let verdicts = oob::verdicts(&conn, LABEL).expect("verdicts");
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].verdict, "before-send");
}

#[test]
fn a_send_with_no_write_time_is_unknown_and_its_verdict_word_is_taken() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    label(&conn);
    let unknown = SendRow {
        flow: 3,
        began_ns: None,
        written_ns: None,
    };
    let known = SendRow {
        flow: 4,
        began_ns: Some(10),
        written_ns: Some(10),
    };
    oob::insert_send(&conn, LABEL, unknown, 99).expect("unknown");
    oob::insert_send(&conn, LABEL, known, 99).expect("known");
    // The known first, then the unknown.
    assert_eq!(oob::sends(&conn, LABEL).expect("sends"), [known, unknown]);
    // The admission column keeps the write time, or the record's time.
    let sent: Vec<i64> = conn
        .prepare("SELECT sent_ns FROM oob_sends ORDER BY flow")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(sent, [99, 10]);
    let row = |verdict: &str| VerdictRow {
        interaction: ID.to_owned(),
        label: LABEL.to_owned(),
        verdict: verdict.to_owned(),
        finding: None,
        late: false,
        at: 1,
    };
    assert!(oob::insert_verdict(&conn, &row("maybe")).is_err());
    assert!(oob::insert_verdict(&conn, &row("write-unknown")).expect("taken"));
}

fn finding(conn: &Connection, detail: &serde_json::Value) -> i64 {
    conn.execute(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, first_seen_at, \
         last_seen_at, detail) VALUES ('f1-0123456789abcdef0123456789abcdef', 1, 'ssrf.oob', \
         'high', 'firm', 't', 'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1, ?1)",
        [detail.to_string()],
    )
    .expect("a finding");
    conn.last_insert_rowid()
}

fn detail_of(conn: &Connection, id: i64) -> serde_json::Value {
    let text: String = conn
        .query_row("SELECT detail FROM findings WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("detail");
    serde_json::from_str(&text).expect("json")
}

/// bn-bpe4 (item 5): each interaction merged into a finding is counted,
/// the first `keep` are kept, the one it was made from is not added twice,
/// and a detail from before (one `interaction`) becomes a list.
#[test]
fn a_finding_counts_every_interaction_and_keeps_the_first_few() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    let entry = |n: u32| json!({"id": format!("i{n}"), "protocol": "dns"});
    let id = finding(
        &conn,
        &json!({"label": LABEL, "interactions": [entry(0)], "interaction_count": 1}),
    );
    // The one it was made from: nothing changes.
    assert!(!oob::keep_interaction(&conn, id, &entry(0), 3).expect("same"));
    for n in 1..=4 {
        assert!(oob::keep_interaction(&conn, id, &entry(n), 3).expect("kept"));
    }
    // A kept one again: nothing. (Past the kept ones, an interaction is
    // counted once because its verdict, whose write calls this, is.)
    assert!(!oob::keep_interaction(&conn, id, &entry(1), 3).expect("again"));
    let detail = detail_of(&conn, id);
    assert_eq!(detail["interaction_count"], 5, "{detail:#}");
    assert_eq!(
        detail["interactions"],
        json!([entry(0), entry(1), entry(2)])
    );
    assert_eq!(detail["label"], LABEL);
    // A detail from before store v20 keeps its one interaction first.
    let old = finding_two(&conn, &json!({"interaction": entry(9)}));
    assert!(oob::keep_interaction(&conn, old, &entry(8), 3).expect("old"));
    let detail = detail_of(&conn, old);
    assert_eq!(detail["interactions"], json!([entry(9), entry(8)]));
    assert_eq!(detail["interaction_count"], 2);
    assert!(detail.get("interaction").is_none());
    // No finding, or a detail the recorder cut whole: nothing.
    assert!(!oob::keep_interaction(&conn, old + 99, &entry(1), 3).expect("gone"));
    let cut = finding_three(&conn, &json!({"cut": true, "bytes": 70000}));
    assert!(!oob::keep_interaction(&conn, cut, &entry(1), 3).expect("cut"));
}

fn finding_two(conn: &Connection, detail: &serde_json::Value) -> i64 {
    insert_with(conn, "f1-1123456789abcdef0123456789abcdef", detail)
}

fn finding_three(conn: &Connection, detail: &serde_json::Value) -> i64 {
    insert_with(conn, "f1-2123456789abcdef0123456789abcdef", detail)
}

fn insert_with(conn: &Connection, fingerprint: &str, detail: &serde_json::Value) -> i64 {
    conn.execute(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, first_seen_at, \
         last_seen_at, detail) VALUES (?1, 1, 'ssrf.oob', 'high', 'firm', 't', 'active', 's', \
         'http', 'h', 80, 'GET', '/', 1, 1, ?2)",
        [fingerprint, &detail.to_string()],
    )
    .expect("a finding");
    conn.last_insert_rowid()
}
