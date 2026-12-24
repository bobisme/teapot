//! Schema v26 (bn-3s5la): `ws_messages.compression` and `wire_len`. A message
//! stored before it stays with NULL in both, which reads as "not known", not
//! as "not compressed", and the upgrade is the exact schema of a fresh
//! database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

#[test]
fn version_twenty_six_is_the_websocket_compression_columns() {
    const { assert!(LATEST >= 26) };
    assert_eq!(MIGRATIONS[25].version, 26);
    assert_eq!(
        MIGRATIONS[25].sql,
        &[include_str!("../sql/v26_ws_compression.sql")]
    );
}

#[test]
fn a_message_from_before_reads_as_not_known() {
    let mut conn = Connection::open_in_memory().expect("open");
    schema::apply(&mut conn, &MIGRATIONS[..25]).expect("v25");
    conn.pragma_update(None, "foreign_keys", false)
        .expect("no parents needed");
    conn.execute_batch(
        "INSERT INTO ws_messages (flow_id, seq, direction, opcode, at, payload_hash, \
         payload_captured, payload_observed, payload_completeness, payload_delivery) \
         VALUES (1, 0, 'client_to_server', 'text', 1, zeroblob(32), 2, 2, 'complete', 'buffered');",
    )
    .expect("a v25 message");
    assert_eq!(
        schema::migrate(&mut conn).expect("v26"),
        Migrated {
            from: 25,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    let known: (Option<String>, Option<i64>) = conn
        .query_row("SELECT compression, wire_len FROM ws_messages", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .expect("row");
    assert_eq!(known, (None, None));
    for wrong in ["compression = 'gzip'", "wire_len = -1"] {
        assert!(
            conn.execute(&format!("UPDATE ws_messages SET {wrong}"), [])
                .is_err(),
            "{wrong}"
        );
    }
}
