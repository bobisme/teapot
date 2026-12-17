//! Tests of `store::api_docs`: identity across imports, replacement in
//! place, rollback on failure, masking, and the unseen match.

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "path templates are spelled with braces"
)]

use rusqlite::Connection;
use teapot_core::api_doc::{self, Options};

use super::*;

fn conn() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    crate::schema::migrate(&mut conn).expect("migrate");
    conn
}

fn doc(text: &str) -> ApiDoc {
    api_doc::parse(text.as_bytes(), &Options::default()).expect("parses")
}

const V1: &str = r#"{"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
  "servers": [{"url": "https://api.example.test"}],
  "paths": {
    "/users/{id}": {"get": {"parameters": [
        {"name": "id", "in": "path", "schema": {"type": "integer", "example": 5}},
        {"name": "Authorization", "in": "header", "example": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"}]},
      "delete": {}},
    "/health": {"get": {}}
  }}"#;

fn import(source: &str) -> Import<'_> {
    Import {
        kind: SourceKind::File,
        source,
        digest: "sha256:00",
        size: 10,
        server: None,
        at_ns: 1,
    }
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .expect("count")
}

fn ids(conn: &Connection) -> Vec<(i64, String)> {
    let mut stmt = conn
        .prepare("SELECT id, op_key FROM api_operations ORDER BY id")
        .expect("prepare");
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
}

#[test]
fn a_repeated_import_keeps_its_ids_and_writes_no_rows() {
    let mut conn = conn();
    let v1 = doc(V1);
    let first = store(&mut conn, &v1, &import("/x/api.json")).expect("store");
    assert_eq!(first.outcome, Outcome::Imported);
    assert_eq!(
        (first.operations, first.parameters, first.masked),
        (3, 2, 1)
    );
    let before = ids(&conn);
    let again = store(
        &mut conn,
        &v1,
        &Import {
            at_ns: 2,
            ..import("/x/api.json")
        },
    )
    .expect("store");
    assert_eq!(again.outcome, Outcome::Unchanged);
    assert_eq!(again.document, first.document);
    assert_eq!(
        (again.operations, again.parameters, again.masked),
        (3, 2, 1)
    );
    assert_eq!(ids(&conn), before);
    assert_eq!(count(&conn, "api_documents"), 1);
    assert_eq!(count(&conn, "api_parameters"), 2);
    let at: i64 = conn
        .query_row("SELECT imported_at FROM api_documents", [], |r| r.get(0))
        .expect("at");
    assert_eq!(at, 2);
    // Another path is another document.
    let other = store(&mut conn, &v1, &import("/y/api.json")).expect("store");
    assert_ne!(other.document, first.document);
    assert_eq!(count(&conn, "api_operations"), 6);
}

#[test]
fn changed_content_updates_in_place() {
    let mut conn = conn();
    let first = store(&mut conn, &doc(V1), &import("/x/api.json")).expect("store");
    let kept = ids(&conn)
        .into_iter()
        .find(|(_, key)| key.starts_with("GET ") && key.contains("/users/{id}"))
        .expect("get user");
    let v2 = V1.replace(r#""delete": {}"#, r#""put": {}"#);
    let second = store(&mut conn, &doc(&v2), &import("/x/api.json")).expect("store");
    assert_eq!(second.outcome, Outcome::Updated);
    assert_eq!(second.document, first.document);
    let now = ids(&conn);
    assert!(
        now.contains(&kept),
        "the same operation keeps its ID: {now:?}"
    );
    assert_eq!(now.len(), 3);
    assert!(
        now.iter().all(|(_, key)| !key.starts_with("DELETE ")),
        "{now:?}"
    );
    assert_eq!(count(&conn, "api_parameters"), 2);
}

#[test]
fn a_failure_part_way_leaves_the_old_document() {
    let mut conn = conn();
    store(&mut conn, &doc(V1), &import("/x/api.json")).expect("store");
    let before = (
        ids(&conn),
        count(&conn, "api_parameters"),
        conn.query_row("SELECT fingerprint FROM api_documents", [], |r| {
            r.get::<_, String>(0)
        })
        .expect("fp"),
    );
    // The third operation written fails.
    conn.execute_batch(
        "CREATE TEMP TRIGGER fail_third BEFORE INSERT ON api_operations
         WHEN (SELECT count(*) FROM api_operations) >= 3
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .expect("trigger");
    let v2 = V1.replace(r#""/health""#, r#""/status""#);
    let err = store(&mut conn, &doc(&v2), &import("/x/api.json")).expect_err("fails");
    assert!(err.to_string().contains("injected"), "{err}");
    let after = (
        ids(&conn),
        count(&conn, "api_parameters"),
        conn.query_row("SELECT fingerprint FROM api_documents", [], |r| {
            r.get::<_, String>(0)
        })
        .expect("fp"),
    );
    assert_eq!(after, before);
    // A new source that fails leaves no document at all.
    let err = store(&mut conn, &doc(&v2), &import("/z/api.json"));
    assert!(err.is_err());
    assert_eq!(count(&conn, "api_documents"), 1);
}

#[test]
fn a_credential_example_is_masked_and_others_are_kept() {
    let mut conn = conn();
    store(&mut conn, &doc(V1), &import("/x/api.json")).expect("store");
    let rows: Vec<(String, Option<String>, Option<String>, i64)> = conn
        .prepare("SELECT name, example, example_source, masked FROM api_parameters ORDER BY name")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        rows,
        [
            ("Authorization".to_owned(), None, None, 1),
            (
                "id".to_owned(),
                Some("5".to_owned()),
                Some("example".to_owned()),
                0
            ),
        ]
    );
}

#[test]
fn a_source_out_of_bounds_is_refused() {
    let mut conn = conn();
    let long = "/".repeat(MAX_SOURCE + 1);
    assert!(matches!(
        store(&mut conn, &doc(V1), &import(&long)),
        Err(ApiDocsError::Source)
    ));
    assert_eq!(count(&conn, "api_documents"), 0);
}

fn node(conn: &Connection, method: &str, template: &str, operation: Option<&str>) {
    conn.execute(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, operation) \
         VALUES (?1, 'https', 'api.example.test', 443, ?2, ?3, ?4)",
        params![
            format!("s1-{method}{template}"),
            method,
            template,
            operation
        ],
    )
    .expect("node");
}

fn unseen(conn: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    visit_hosts(conn, None, &mut |host| {
        visit_ops(conn, &host, &mut |op| {
            if !is_seen(conn, &host, &op).expect("seen") {
                out.push(format!("{} {}", op.method, op.template));
            }
            true
        })
        .expect("ops");
        true
    })
    .expect("hosts");
    out
}

#[test]
fn an_operation_is_seen_when_a_node_has_its_segments() {
    let mut conn = conn();
    store(&mut conn, &doc(V1), &import("/x/api.json")).expect("store");
    assert_eq!(
        unseen(&conn),
        ["GET /health", "DELETE /users/{id}", "GET /users/{id}"]
    );
    node(&conn, "GET", "/users/{id}", None);
    // A deeper or shallower path is another endpoint.
    node(&conn, "DELETE", "/users/{id}/x", None);
    node(&conn, "DELETE", "/users", None);
    assert_eq!(unseen(&conn), ["GET /health", "DELETE /users/{id}"]);
    node(&conn, "get", "/health", None);
    assert_eq!(unseen(&conn), ["DELETE /users/{id}"]);
}

#[test]
fn a_literal_segment_must_match_exactly() {
    let mut conn = conn();
    let text = r#"{"openapi": "3.0.0", "info": {},
      "servers": [{"url": "https://api.example.test"}],
      "paths": {"/a*b/{x}": {"get": {}}, "/a[b]/c": {"get": {}}}}"#;
    store(&mut conn, &doc(text), &import("/x/api.json")).expect("store");
    node(&conn, "GET", "/aXb/1", None);
    node(&conn, "GET", "/ab/c", None);
    assert_eq!(unseen(&conn).len(), 2, "GLOB characters are literal");
    assert_eq!(glob_of("/a*b/{*}"), "/a[*]b/*");
    assert_eq!(glob_of("/a[b]/c?"), "/a[[]b]/c[?]");
}

fn graphql_node(conn: &Connection, operation: Option<&str>, fields: Option<&str>) {
    conn.execute(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, operation, \
         graphql_fields) VALUES (?1, 'https', 'api.example.test', 443, 'POST', '/graphql', ?2, ?3)",
        params![format!("s1-gql-{operation:?}"), operation, fields],
    )
    .expect("node");
}

/// The unseen operations with their GraphQL field.
fn unseen_fields(conn: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    visit_hosts(conn, None, &mut |host| {
        visit_ops(conn, &host, &mut |op| {
            if !is_seen(conn, &host, &op).expect("seen") {
                out.push(op.graphql.unwrap_or_default());
            }
            true
        })
        .expect("ops");
        true
    })
    .expect("hosts");
    out.sort();
    out
}

/// bn-2nui7: a field is seen when a request selected it, not when a request
/// carries an operation of its name.
#[test]
fn a_graphql_field_is_seen_by_the_fields_a_request_selected() {
    let mut conn = conn();
    let text = r#"{"__schema": {"queryType": {"name": "Q"}, "mutationType": {"name": "M"}, "types": [
        {"name": "Q", "fields": [{"name": "user", "args": []}, {"name": "users", "args": []},
                                 {"name": "health", "args": []}]},
        {"name": "M", "fields": [{"name": "user", "args": []}]}]}}"#;
    let parsed = api_doc::parse(
        text.as_bytes(),
        &Options {
            server: Some(
                api_doc::parse_server("https://api.example.test/graphql").expect("server"),
            ),
            ..Options::default()
        },
    )
    .expect("parses");
    store(&mut conn, &parsed, &import("/x/schema.json")).expect("store");
    assert_eq!(unseen_fields(&conn).len(), 4);
    // `query user { health }`: the operation is named `user`, the field
    // selected is `health`.
    graphql_node(&conn, Some("user"), Some(r#"["query health"]"#));
    assert_eq!(
        unseen_fields(&conn),
        ["mutation user", "query user", "query users"],
        "only `health` was selected"
    );
    // An anonymous `{ user }` has no operation name and still sees `user`;
    // the mutation of the same name stays unseen.
    graphql_node(&conn, None, Some(r#"["query user"]"#));
    assert_eq!(unseen_fields(&conn), ["mutation user", "query users"]);
    // A node that read no fields (stored before version 25, or a persisted
    // query) sees nothing, whatever its operation name.
    conn.execute("DELETE FROM sitemap_nodes", [])
        .expect("clear");
    graphql_node(&conn, Some("users"), None);
    assert_eq!(unseen_fields(&conn).len(), 4);
}

#[test]
fn deleting_a_document_deletes_its_rows() {
    let mut conn = conn();
    let stored = store(&mut conn, &doc(V1), &import("/x/api.json")).expect("store");
    conn.execute("DELETE FROM api_documents WHERE id = ?1", [stored.document])
        .expect("delete");
    assert_eq!(count(&conn, "api_operations"), 0);
    assert_eq!(count(&conn, "api_parameters"), 0);
}
