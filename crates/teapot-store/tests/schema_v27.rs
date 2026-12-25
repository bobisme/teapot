//! Schema v27 (bn-3k31k): `passive_waiting`, the flows the passive runner has
//! passed but not judged to the end. A project from before it starts with
//! none, a row goes with its flow, and the upgrade is the exact schema of a
//! fresh database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

#[test]
fn version_twenty_seven_is_the_passive_waiting_table() {
    const { assert!(LATEST >= 27) };
    assert_eq!(MIGRATIONS[26].version, 27);
    assert_eq!(
        MIGRATIONS[26].sql,
        &[include_str!("../sql/v27_passive_waiting.sql")]
    );
}

#[test]
fn a_project_from_before_has_none_waiting_and_a_row_goes_with_its_flow() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..26]).expect("v26");
    conn.execute_batch(
        "INSERT INTO flows (id, state, origin, provenance, started_at) VALUES \
         (1, 'live', 'proxy', 'captured', 1), (2, 'live', 'proxy', 'captured', 2); UPDATE passive_state SET watermark = 2;",
    )
    .expect("a v26 project");
    assert_eq!(
        schema::migrate(&mut conn).expect("v27"),
        Migrated {
            from: 26,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    let count = |conn: &Connection| -> i64 {
        conn.query_row("SELECT count(*) FROM passive_waiting", [], |r| r.get(0))
            .expect("count")
    };
    assert_eq!(count(&conn), 0);
    conn.execute("INSERT INTO passive_waiting (flow_id) VALUES (1), (2)", [])
        .expect("waiting");
    conn.execute("DELETE FROM flows WHERE id = 1", [])
        .expect("delete");
    assert_eq!(count(&conn), 1);
    assert!(
        conn.execute("INSERT INTO passive_waiting (flow_id) VALUES (9)", [])
            .is_err(),
        "only a flow the store holds can wait"
    );
}
