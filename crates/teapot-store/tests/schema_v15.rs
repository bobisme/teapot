//! Schema v15 (bn-a4rr, plan 9.12): `oob_labels` and `oob_interactions`. A
//! populated v14 project migrates and keeps its rows, a second run changes
//! nothing, the result is the exact schema of a fresh database, and the
//! tables refuse rows of the wrong shape.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

#[test]
fn version_fifteen_is_the_oob_tables() {
    const { assert!(LATEST >= 15) };
    assert_eq!(MIGRATIONS[14].version, 15);
    assert_eq!(MIGRATIONS[14].sql, &[include_str!("../sql/v15_oob.sql")]);
}

#[test]
fn a_populated_v14_database_upgrades_once_and_matches_a_fresh_one() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..14]).expect("v14");
    conn.execute_batch(
        "INSERT INTO jobs (id, kind, state, instance, started_at, scope, settings)
             VALUES (7, 'scan', 'completed', 'e1', 1, '[]', '{}');",
    )
    .expect("populated v14");
    assert_eq!(
        schema::migrate(&mut conn).expect("v15"),
        Migrated {
            from: 14,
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
    let jobs: i64 = conn
        .query_row("SELECT count(*) FROM jobs", [], |r| r.get(0))
        .expect("count");
    assert_eq!(jobs, 1);

    let label = "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at)";
    let pin = format!("sha256:{}", "0".repeat(64));
    let ok = format!(
        "{label} VALUES ('abcdefghijklmnopqrstuvwxyz', 'https://h:1', '{pin}', 'http://h/x/', 't', 1)"
    );
    conn.execute_batch(&ok).expect("a label");
    for bad in [
        // Not base32 (a 1), not lowercase, too short; plain http; a short pin.
        format!(
            "{label} VALUES ('abcdefghijklmnopqrstuvwxy1', 'https://h:1', '{pin}', 'u', 't', 1)"
        ),
        format!(
            "{label} VALUES ('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'https://h:1', '{pin}', 'u', 't', 1)"
        ),
        format!("{label} VALUES ('abc', 'https://h:1', '{pin}', 'u', 't', 1)"),
        format!(
            "{label} VALUES ('bbcdefghijklmnopqrstuvwxyz', 'http://h:1', '{pin}', 'u', 't', 1)"
        ),
        format!(
            "{label} VALUES ('cbcdefghijklmnopqrstuvwxyz', 'https://h:1', 'sha256:00', 'u', 't', 1)"
        ),
    ] {
        assert!(conn.execute_batch(&bad).is_err(), "{bad}");
    }
    let interaction = "INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, \
         source, local, method, target, head, head_truncated, body, body_truncated, raw, \
         raw_sha256, polled_at)";
    let digest = "a".repeat(64);
    let row = |id: &str, label: &str| {
        format!(
            "{interaction} VALUES ('{id}', '{label}', 't', 1, 'http', 's', 'l', 'GET', '/', x'00', 0, x'', 0, x'00', '{digest}', 1)"
        )
    };
    conn.execute_batch(&row(
        "01JFZ0000000000000000000A1",
        "abcdefghijklmnopqrstuvwxyz",
    ))
    .expect("an interaction");
    // An unknown label (foreign key), and an id that is no ULID.
    assert!(
        conn.execute_batch(&row(
            "01JFZ0000000000000000000A2",
            "zzzzzzzzzzzzzzzzzzzzzzzzzz"
        ))
        .is_err()
    );
    assert!(
        conn.execute_batch(&row(
            "01jfz0000000000000000000a3",
            "abcdefghijklmnopqrstuvwxyz"
        ))
        .is_err()
    );
}
