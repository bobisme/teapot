//! Schema v11 (bn-u4h5): run membership upgrades deployed v10 projects
//! atomically and leaves the exact same schema as a fresh database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated, SchemaError};

fn v10() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    assert_eq!(
        schema::apply(&mut conn, &MIGRATIONS[..10]).expect("v10"),
        Migrated { from: 0, to: 10 }
    );
    conn.execute_batch(
        "INSERT INTO project (singleton, id, created_at)
             VALUES (1, '0123456789abcdef0123456789abcdef', 0);
         INSERT INTO send_refs
             (ref, state, engine, recorded_at, dispatching_at, ended_at,
              units_admitted, units_used, accounting)
             VALUES
             ('deployed-send', 'completed', 'engine-a', 10, 11, 12, 1, 1,
              'no-pass');
         INSERT INTO jobs
             (id, kind, state, instance, started_at, ended_at, scope, settings,
              reference, accounting, sent, units)
             VALUES
             (7, 'scan', 'completed', 'engine-a', 11, 12, '[]', '{}',
              'deployed-job', 'no-pass', 2, 2);",
    )
    .expect("populated v10 fixture");
    conn
}

fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2
         )",
        [table, column],
        |row| row.get(0),
    )
    .expect("column query")
}

fn has_index(conn: &Connection, index: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM sqlite_schema WHERE type = 'index' AND name = ?1
         )",
        [index],
        |row| row.get(0),
    )
    .expect("index query")
}

#[test]
fn version_eleven_is_the_append_only_run_group_migration() {
    const { assert!(LATEST >= 11) };
    assert_eq!(MIGRATIONS[10].version, 11);
    assert_eq!(
        MIGRATIONS[10].sql,
        &[include_str!("../sql/v11_run_groups.sql")]
    );
}

#[test]
fn a_populated_v10_database_upgrades_and_keeps_its_rows() {
    let mut conn = v10();
    assert!(matches!(
        schema::check(&conn),
        Err(SchemaError::NeedsMigration {
            found: 10,
            latest: LATEST
        })
    ));

    assert_eq!(
        schema::migrate(&mut conn).expect("v11"),
        Migrated {
            from: 10,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    let send: (String, String, Option<String>) = conn
        .query_row(
            "SELECT ref, state, run FROM send_refs WHERE ref = 'deployed-send'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("send survives");
    assert_eq!(
        send,
        ("deployed-send".to_owned(), "completed".to_owned(), None)
    );
    let job: (String, i64, Option<String>) = conn
        .query_row(
            "SELECT reference, units, run FROM jobs WHERE id = 7",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("job survives");
    assert_eq!(job, ("deployed-job".to_owned(), 2, None));

    conn.execute(
        "UPDATE send_refs SET run = 'release-11' WHERE ref = 'deployed-send'",
        [],
    )
    .expect("group send");
    conn.execute("UPDATE jobs SET run = 'release-11' WHERE id = 7", [])
        .expect("group referenced job");
    assert!(
        conn.execute("UPDATE send_refs SET run = 'bad/run'", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE jobs SET reference = NULL", [])
            .is_err()
    );

    assert_eq!(
        schema::migrate(&mut conn).expect("idempotent"),
        Migrated {
            from: LATEST,
            to: LATEST
        }
    );
}

#[test]
fn a_failed_v11_rolls_back_whole_and_can_be_retried() {
    let mut conn = v10();
    conn.execute_batch("CREATE INDEX send_refs_run ON send_refs (ref);")
        .expect("plant colliding index");

    assert!(schema::migrate(&mut conn).is_err());
    assert_eq!(schema::version(&conn).expect("version"), 10);
    assert!(!has_column(&conn, "send_refs", "run"));
    assert!(!has_column(&conn, "jobs", "run"));
    assert_eq!(
        conn.query_row("SELECT count(*) FROM send_refs", [], |row| row
            .get::<_, i64>(0))
            .expect("send count"),
        1
    );

    conn.execute_batch("DROP INDEX send_refs_run;")
        .expect("clear fault");
    assert_eq!(
        schema::migrate(&mut conn).expect("retry"),
        Migrated {
            from: 10,
            to: LATEST
        }
    );
    schema::check(&conn).expect("retried schema");
}

#[test]
fn a_fresh_database_has_latest_run_objects_and_check_detects_damage() {
    let mut conn = Connection::open_in_memory().expect("open");
    assert_eq!(
        schema::migrate(&mut conn).expect("fresh latest"),
        Migrated {
            from: 0,
            to: LATEST
        }
    );
    assert!(has_column(&conn, "send_refs", "run"));
    assert!(has_column(&conn, "jobs", "run"));
    assert!(has_index(&conn, "send_refs_run"));
    assert!(has_index(&conn, "jobs_run"));
    schema::check(&conn).expect("fresh exact schema");

    conn.execute_batch("DROP INDEX jobs_run;")
        .expect("damage schema");
    assert!(matches!(
        schema::check(&conn),
        Err(SchemaError::Unexpected { detail }) if detail.contains("jobs_run")
    ));
}
