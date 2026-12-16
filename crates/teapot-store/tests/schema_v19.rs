//! Schema v19 (bn-9ys7f, plan 9.12): the out-of-band server's two times of a
//! mint and a finding's doubt. A populated v18 project migrates: a label
//! with a server time takes it as both its arrival and its answer time (the
//! bounds it had), one without stays without. A second run changes nothing,
//! the result is the exact schema of a fresh database, a doubt keeps its
//! first value, and the column refuses another reason or what is not JSON.

use rusqlite::Connection;
use teapot_store::findings::{self, DOUBT_CONTROL_LATE, Doubt};
use teapot_store::oob;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const LABEL: &str = "bbcdefghijklmnopqrstuvwxyz";
const BARE: &str = "cbcdefghijklmnopqrstuvwxyz";

#[test]
fn version_nineteen_is_the_mint_times_and_the_doubt() {
    const { assert!(LATEST >= 19) };
    assert_eq!(MIGRATIONS[18].version, 19);
    assert_eq!(
        MIGRATIONS[18].sql,
        &[include_str!("../sql/v19_oob_doubt.sql")]
    );
}

fn v18_label(conn: &Connection, label: &str, server_ns: Option<i64>) {
    let pin = format!("sha256:{}", "0".repeat(64));
    let server = server_ns.map_or_else(|| "NULL".to_owned(), |n| n.to_string());
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
         asked_ns, server_ns, answered_ns) VALUES ('{label}', 'https://h:1', '{pin}', \
         'http://h/{label}/', 't', 1, 10, {server}, 20);"
    ))
    .expect("a v18 label");
}

#[test]
fn a_populated_v18_database_upgrades_once() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..18]).expect("v18");
    v18_label(&conn, LABEL, Some(15));
    v18_label(&conn, BARE, None);
    assert_eq!(
        schema::migrate(&mut conn).expect("v19"),
        Migrated {
            from: 18,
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
    let label = oob::label(&conn, LABEL).expect("read").expect("label");
    assert_eq!(
        (label.server_ns, label.arrived_ns, label.replied_ns),
        (Some(15), Some(15), Some(15))
    );
    let bare = oob::label(&conn, BARE).expect("read").expect("label");
    assert_eq!((bare.arrived_ns, bare.replied_ns), (None, None));
}

fn finding(conn: &Connection) -> i64 {
    conn.execute_batch(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, first_seen_at, \
         last_seen_at) VALUES ('f1-0123456789abcdef0123456789abcdef', 1, 'ssrf.oob', 'high', 'firm', 't', 'active', 's', \
         'http', 'h', 80, 'GET', '/', 1, 1);",
    )
    .expect("a finding");
    conn.last_insert_rowid()
}

fn doubt(at: &str) -> Doubt {
    Doubt {
        reason: DOUBT_CONTROL_LATE.to_owned(),
        at: at.to_owned(),
        interaction: "01JFZ0000000000000000000C1".to_owned(),
        label: LABEL.to_owned(),
        source: "127.0.0.2:4000".to_owned(),
        source_verified: Some(true),
        identity: None,
    }
}

#[test]
fn a_doubt_keeps_its_first_value_and_refuses_another_reason() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    let id = finding(&conn);
    assert_eq!(
        findings::get(&conn, id).expect("read").expect("row").doubt,
        None
    );
    let first = doubt("2026-12-15T10:00:01.000001Z");
    assert!(findings::mark_doubt(&conn, id, &first).expect("mark"));
    assert!(!findings::mark_doubt(&conn, id, &doubt("2026-12-15T10:00:09Z")).expect("again"));
    let row = findings::get(&conn, id).expect("read").expect("row");
    assert_eq!(row.doubt, Some(first));
    // The state and severity are not touched.
    assert_eq!(row.state.as_str(), "open");
    assert_eq!(row.severity.as_str(), "high");
    // No such finding: nothing marked.
    assert!(!findings::mark_doubt(&conn, id + 1, &doubt("t")).expect("none"));
    // Another reason is refused, by the writer and by the column.
    let mut other = doubt("t");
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
