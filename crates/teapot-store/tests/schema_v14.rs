//! Schema v14 (bn-i3c1, notes/m6-5-layout.md): `run_baselines` and
//! `run_baseline_items`. A populated v13 project migrates and keeps its
//! rows, a second run changes nothing, and the result is the exact schema of
//! a fresh database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

fn v13() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    assert_eq!(
        schema::apply(&mut conn, &MIGRATIONS[..13]).expect("v13"),
        Migrated { from: 0, to: 13 }
    );
    conn.execute_batch(
        "INSERT INTO jobs (id, kind, state, instance, started_at, scope, settings)
             VALUES (7, 'scan', 'completed', 'e1', 1, '[]', '{}');
         INSERT INTO endpoint_tests (shape_key, point_id, kind, job, detail, at)
             VALUES ('s1-a', 'p1:query:q', 'scanned', 7, '{\"check\":\"x.y\"}', 1);
         INSERT INTO api_documents (id, source_kind, source, format, digest, fingerprint, size,
             imported_at, operations)
         VALUES (1, 'file', '/p/api.yaml', 'openapi-3', 'sha256:a', 'sha256:b', 3, 1, 0);",
    )
    .expect("populated v13 fixture");
    conn
}

#[test]
fn version_fourteen_is_the_run_baseline_tables() {
    const { assert!(LATEST >= 14) };
    assert_eq!(MIGRATIONS[13].version, 14);
    assert_eq!(
        MIGRATIONS[13].sql,
        &[include_str!("../sql/v14_run_baselines.sql")]
    );
}

#[test]
fn a_populated_v13_database_upgrades_once_and_matches_a_fresh_one() {
    let mut conn = v13();
    assert_eq!(
        schema::migrate(&mut conn).expect("v14"),
        Migrated {
            from: 13,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    assert_eq!(
        schema::migrate(&mut conn).expect("again"),
        Migrated {
            from: LATEST,
            to: LATEST
        },
        "a second run is a no-op"
    );
    let kept: (String, String) = conn
        .query_row(
            "SELECT t.point_id, d.source FROM endpoint_tests AS t, api_documents AS d
             WHERE t.job = 7",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("rows survive");
    assert_eq!(kept, ("p1:query:q".to_owned(), "/p/api.yaml".to_owned()));
    let empty: i64 = conn
        .query_row(
            "SELECT (SELECT count(*) FROM run_baselines) + (SELECT count(*) FROM run_baseline_items)",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(empty, 0);
}

const BASELINE: &str = "INSERT INTO run_baselines (id, name, format_version, origin, job, digest,
     teapot, saved, source, run, identities, endpoints, points, evaluations, unfinished,
     findings, created_at)";

#[test]
fn the_tables_refuse_rows_that_break_their_rules() {
    let mut conn = v13();
    schema::migrate(&mut conn).expect("v14");
    conn.execute_batch(&format!(
        "{BASELINE} VALUES (1, 'main', 1, 'saved', 7, 'sha256:a', '0.1.0', 't', '{{}}', '{{}}',
             '{{}}', 1, 0, 0, 0, 0, 1);
         INSERT INTO run_baseline_items (baseline, kind, shape_key, data)
             VALUES (1, 'endpoint', 's1-a', '{{}}');"
    ))
    .expect("valid rows");
    for bad in [
        // The same name twice.
        format!(
            "{BASELINE} VALUES (2, 'main', 1, 'saved', NULL, 'sha256:a', '0.1.0', 't', '{{}}',
                 '{{}}', '{{}}', 0, 0, 0, 0, 0, 1)"
        ),
        // A name with a space, or starting with a dot.
        format!(
            "{BASELINE} VALUES (2, 'a b', 1, 'saved', NULL, 'sha256:a', '0.1.0', 't', '{{}}',
                 '{{}}', '{{}}', 0, 0, 0, 0, 0, 1)"
        ),
        format!(
            "{BASELINE} VALUES (2, '.x', 1, 'saved', NULL, 'sha256:a', '0.1.0', 't', '{{}}',
                 '{{}}', '{{}}', 0, 0, 0, 0, 0, 1)"
        ),
        // An imported baseline that names a job.
        format!(
            "{BASELINE} VALUES (2, 'other', 1, 'imported', 7, 'sha256:a', '0.1.0', 't', '{{}}',
                 '{{}}', '{{}}', 0, 0, 0, 0, 0, 1)"
        ),
        // A run that is not an object.
        format!(
            "{BASELINE} VALUES (2, 'other', 1, 'saved', NULL, 'sha256:a', '0.1.0', 't', '{{}}',
                 '[]', '{{}}', 0, 0, 0, 0, 0, 1)"
        ),
        // The same endpoint twice.
        "INSERT INTO run_baseline_items (baseline, kind, shape_key, data)
             VALUES (1, 'endpoint', 's1-a', '{}')"
            .to_owned(),
        // A point with no ID, and an endpoint with one.
        "INSERT INTO run_baseline_items (baseline, kind, shape_key, data)
             VALUES (1, 'point', 's1-a', '{}')"
            .to_owned(),
        "INSERT INTO run_baseline_items (baseline, kind, shape_key, point_id, data)
             VALUES (1, 'endpoint', 's1-b', 'p1:query:q', '{}')"
            .to_owned(),
        // A finding with no fingerprint.
        "INSERT INTO run_baseline_items (baseline, kind, shape_key, data)
             VALUES (1, 'finding', 's1-a', '{}')"
            .to_owned(),
        // An item of no baseline.
        "INSERT INTO run_baseline_items (baseline, kind, shape_key, data)
             VALUES (9, 'endpoint', 's1-c', '{}')"
            .to_owned(),
    ] {
        assert!(conn.execute(&bad, []).is_err(), "accepted: {bad}");
    }
    // Deleting the job keeps the baseline and forgets the job.
    conn.execute("DELETE FROM endpoint_tests", [])
        .expect("tests");
    conn.execute("DELETE FROM jobs WHERE id = 7", [])
        .expect("job");
    let job: Option<i64> = conn
        .query_row(
            "SELECT job FROM run_baselines WHERE name = 'main'",
            [],
            |r| r.get(0),
        )
        .expect("kept");
    assert_eq!(job, None);
}
