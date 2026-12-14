//! Schema v13 (bn-3hnr, notes/m6-5-layout.md): `api_documents`,
//! `api_operations` and `api_parameters`. A populated v12 project migrates
//! and keeps its rows, a second run changes nothing, and the result is the
//! exact schema of a fresh database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

fn v12() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    assert_eq!(
        schema::apply(&mut conn, &MIGRATIONS[..12]).expect("v12"),
        Migrated { from: 0, to: 12 }
    );
    conn.execute_batch(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template)
             VALUES ('s1-a', 'https', 'app.example.test', 443, 'GET', '/a');
         INSERT INTO authz_results (shape_key, session, class, reason, at)
             VALUES ('s1-a', 'bob', 'denied', 'forbidden', 1);",
    )
    .expect("populated v12 fixture");
    conn
}

#[test]
fn version_thirteen_is_the_api_description_tables() {
    const { assert!(LATEST >= 13) };
    assert_eq!(MIGRATIONS[12].version, 13);
    assert_eq!(
        MIGRATIONS[12].sql,
        &[include_str!("../sql/v13_api_docs.sql")]
    );
}

#[test]
fn a_populated_v12_database_upgrades_once_and_matches_a_fresh_one() {
    let mut conn = v12();
    assert_eq!(
        schema::migrate(&mut conn).expect("v13"),
        Migrated {
            from: 12,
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
            "SELECT n.template, a.reason FROM sitemap_nodes AS n
             JOIN authz_results AS a ON a.shape_key = n.shape_key",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("rows survive");
    assert_eq!(kept, ("/a".to_owned(), "forbidden".to_owned()));
    let empty: i64 = conn
        .query_row(
            "SELECT (SELECT count(*) FROM api_documents) + (SELECT count(*) FROM api_operations)
                  + (SELECT count(*) FROM api_parameters)",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(empty, 0);
}

#[test]
fn the_tables_refuse_rows_that_break_their_rules() {
    let mut conn = v12();
    schema::migrate(&mut conn).expect("v13");
    conn.execute_batch(
        "INSERT INTO api_documents (id, source_kind, source, format, digest, fingerprint, size,
             imported_at, operations)
         VALUES (1, 'file', '/p/api.yaml', 'openapi-3', 'sha256:a', 'sha256:b', 3, 1, 1);
         INSERT INTO api_operations (id, document, op_key, method, scheme, host, port, template,
             pattern)
         VALUES (1, 1, 'GET /a', 'GET', 'https', 'app.example.test', 443, '/a', '/a');",
    )
    .expect("valid rows");
    for bad in [
        // The same source twice.
        "INSERT INTO api_documents (source_kind, source, format, digest, fingerprint, size,
             imported_at, operations)
         VALUES ('file', '/p/api.yaml', 'openapi-3', 'sha256:a', 'sha256:b', 3, 1, 1)",
        // A kind of source that does not exist.
        "INSERT INTO api_documents (source_kind, source, format, digest, fingerprint, size,
             imported_at, operations)
         VALUES ('ftp', '/q', 'openapi-3', 'sha256:a', 'sha256:b', 3, 1, 1)",
        // A host with no port.
        "INSERT INTO api_operations (document, op_key, method, scheme, host, template, pattern)
         VALUES (1, 'k', 'GET', 'https', 'h', '/b', '/b')",
        // The same key twice in one document.
        "INSERT INTO api_operations (document, op_key, method, template, pattern)
         VALUES (1, 'GET /a', 'GET', '/a', '/a')",
        // An operation of no document.
        "INSERT INTO api_operations (document, op_key, method, template, pattern)
         VALUES (9, 'k', 'GET', '/a', '/a')",
        // A masked parameter that keeps its example.
        "INSERT INTO api_parameters (operation, location, name, type, required, example,
             example_source, masked)
         VALUES (1, 'header', 'Authorization', 'string', 0, 'x', 'example', 1)",
        // An example with no source.
        "INSERT INTO api_parameters (operation, location, name, type, required, example)
         VALUES (1, 'query', 'q', 'string', 0, 'x')",
        // A location that does not exist.
        "INSERT INTO api_parameters (operation, location, name, type, required)
         VALUES (1, 'fragment', 'q', 'string', 0)",
    ] {
        assert!(conn.execute(bad, []).is_err(), "accepted: {bad}");
    }
}
