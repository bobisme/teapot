//! Schema v25 (bn-2nui7): `sitemap_nodes.graphql_fields`, the root fields a
//! GraphQL node's requests selected. A v24 node stays with NULL (its fields
//! are unknown) and the upgrade is the exact schema of a fresh database.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

#[test]
fn version_twenty_five_is_the_graphql_fields_column() {
    const { assert!(LATEST >= 25) };
    assert_eq!(MIGRATIONS[24].version, 25);
    assert_eq!(
        MIGRATIONS[24].sql,
        &[include_str!("../sql/v25_graphql_fields.sql")]
    );
}

#[test]
fn a_populated_v24_database_upgrades_once_and_keeps_its_nodes_with_no_fields() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..24]).expect("v24");
    conn.execute_batch(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, operation) \
         VALUES ('s1-a', 'https', 'h', 443, 'POST', '/graphql', 'user');",
    )
    .expect("a v24 node");
    assert_eq!(
        schema::migrate(&mut conn).expect("v25"),
        Migrated {
            from: 24,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    let fields: Option<String> = conn
        .query_row("SELECT graphql_fields FROM sitemap_nodes", [], |r| r.get(0))
        .expect("row");
    assert_eq!(fields, None);
    assert!(
        conn.execute("UPDATE sitemap_nodes SET graphql_fields = 'not json'", [])
            .is_err(),
        "the list is JSON"
    );
    assert_eq!(
        schema::migrate(&mut conn).expect("again"),
        Migrated {
            from: LATEST,
            to: LATEST
        }
    );
}
