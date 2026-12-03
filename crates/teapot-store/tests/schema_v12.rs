//! Schema v12 (bn-28z2, review cr-2htawl): `authz_results.identity_partial`
//! upgrades a deployed v11 project, keeps its rows (false), and leaves the
//! exact same schema as a fresh database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

fn v11() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    assert_eq!(
        schema::apply(&mut conn, &MIGRATIONS[..11]).expect("v11"),
        Migrated { from: 0, to: 11 }
    );
    conn.execute_batch(
        "INSERT INTO authz_results (shape_key, session, class, reason, at)
             VALUES ('s1-a', 'bob', 'denied', 'forbidden', 1);",
    )
    .expect("populated v11 fixture");
    conn
}

#[test]
fn version_twelve_adds_the_identity_partial_flag() {
    const { assert!(LATEST >= 12) };
    assert_eq!(MIGRATIONS[11].version, 12);
    assert_eq!(
        MIGRATIONS[11].sql,
        &[include_str!("../sql/v12_authz_identity_partial.sql")]
    );
}

#[test]
fn a_populated_v11_database_upgrades_and_its_rows_are_not_partial() {
    let mut conn = v11();
    assert_eq!(
        schema::migrate(&mut conn).expect("v12"),
        Migrated {
            from: 11,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    let kept: (String, i64) = conn
        .query_row(
            "SELECT reason, identity_partial FROM authz_results WHERE session = 'bob'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("row survives");
    assert_eq!(kept, ("forbidden".to_owned(), 0));
    assert!(
        conn.execute("UPDATE authz_results SET identity_partial = 2", [])
            .is_err(),
        "the flag is 0 or 1"
    );
}
