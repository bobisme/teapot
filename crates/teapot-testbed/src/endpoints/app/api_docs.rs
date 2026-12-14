//! API description fixtures for release 1.1: three descriptions of one small
//! served API, with operations that are described but never served and
//! operations that are served but never described (bn-cr34).
//!
//! Owner: bn-cr34 (notes/m6-5-layout.md). Readers: `api import` (bn-3hnr),
//! `api diff` (bn-3907), `crawl start --from-api` (bn-35go).
//!
//! # The three descriptions
//!
//! The files are under `fixtures/api/` and are embedded: [`OPENAPI`],
//! [`POSTMAN`] and [`GRAPHQL`]. The routes below serve the same bytes. None
//! names a host: the testbed's port is not known until it starts, so give
//! `api import` `--server http://127.0.0.1:PORT` (GraphQL: the whole
//! endpoint, `--server http://127.0.0.1:PORT/app/docs-api/graphql`). The
//! `OpenAPI` paths and the Postman requests are complete paths, so the server
//! carries no base path. No description follows a reference to another file
//! or a URL.
//!
//! # The served API
//!
//! Every route counts one request in its own counter, whatever the answer
//! (a counter proves how many requests reached the operation, so a test can
//! tell "never sent" from "sent and refused"). `matched` operations are in
//! the description and served, `observed only` ones are served and left out
//! of the description, `documented only` ones are in the description and
//! never served: they answer `404` and count. Nothing here changes state;
//! the `POST` and `DELETE` routes only count.
//!
//! | Operation | Kind |
//! |---|---|
//! | `GET /app/docs-api/v1/health` | matched |
//! | `GET /app/docs-api/v1/teas` | matched (`limit`, `kind`) |
//! | `POST /app/docs-api/v1/teas` | matched, unsafe |
//! | `GET /app/docs-api/v1/teas/{id}` | matched |
//! | `GET /app/docs-api/v1/internal/stats` | observed only |
//! | `POST /app/docs-api/v1/teas/{id}/restock` | observed only, unsafe |
//! | `GET /app/docs-api/v1/teas/{id}/reviews` | documented only |
//! | `DELETE /app/docs-api/v1/teas/{id}` | documented only, unsafe |
//! | `POST /app/docs-api/graphql` | the GraphQL endpoint |
//! | `GET /app/docs-api/spec/openapi.json` | the `OpenAPI` 3 description |
//! | `GET /app/docs-api/spec/postman.json` | the Postman collection |
//! | `GET /app/docs-api/spec/graphql.json` | the introspection result |
//!
//! # GraphQL
//!
//! The endpoint reads `{"query": "...", "variables": {...}}` and looks only
//! at the first field of the operation (`{ teas { id } }`, `query Q { tea
//! (id: 1) { id } }`, `mutation { addTea(name: "x") { id } }`); an alias is
//! skipped. Arguments are not parsed, except that `variables.id` picks the
//! tea of `tea`. `teas`, `tea` and `addTea` are matched; `adminStats` is
//! served and missing from the introspection result (observed only);
//! `reviews` and `removeTea` are documented only and a request for them gets
//! the validation error a server gives for a field it does not have (`400`).
//!
//! # Counters
//!
//! [`COUNTERS`], all in `GET /app/_counters`, all back to 0 by
//! `POST /app/_reset`. [`MATCHED`], [`DOCUMENTED_ONLY`] and [`OBSERVED_ONLY`]
//! (and the `GQL_` lists) say which operation is which, and a unit test
//! checks them against the descriptions and the routes.

use std::io;

use serde_json::{Value, json};

use super::auth::Out;
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The `OpenAPI` 3 description (`fixtures/api/openapi3.json`).
pub const OPENAPI: &str = include_str!("../../../fixtures/api/openapi3.json");
/// The Postman collection (`fixtures/api/postman.json`).
pub const POSTMAN: &str = include_str!("../../../fixtures/api/postman.json");
/// The GraphQL introspection result (`fixtures/api/graphql-introspection.json`).
pub const GRAPHQL: &str = include_str!("../../../fixtures/api/graphql-introspection.json");

/// The path every REST operation is under.
pub const BASE: &str = "/app/docs-api/v1";
/// The GraphQL endpoint.
pub const GRAPHQL_PATH: &str = "/app/docs-api/graphql";

/// REST operations in the description and served, as `METHOD template`.
pub const MATCHED: &[&str] = &[
    "GET /app/docs-api/v1/health",
    "GET /app/docs-api/v1/teas",
    "POST /app/docs-api/v1/teas",
    "GET /app/docs-api/v1/teas/{id}",
];
/// REST operations in the description and never served (`404`).
pub const DOCUMENTED_ONLY: &[&str] = &[
    "GET /app/docs-api/v1/teas/{id}/reviews",
    "DELETE /app/docs-api/v1/teas/{id}",
];
/// REST operations served and not in the description.
pub const OBSERVED_ONLY: &[&str] = &[
    "GET /app/docs-api/v1/internal/stats",
    "POST /app/docs-api/v1/teas/{id}/restock",
];
/// GraphQL operations (`query NAME`) in the introspection result and served.
pub const GQL_MATCHED: &[&str] = &["query teas", "query tea", "mutation addTea"];
/// GraphQL operations in the introspection result and never resolved.
pub const GQL_DOCUMENTED_ONLY: &[&str] = &["query reviews", "mutation removeTea"];
/// GraphQL operations resolved and not in the introspection result.
pub const GQL_OBSERVED_ONLY: &[&str] = &["query adminStats"];

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/docs-api/v1/health",
        "health",
        "matched: described and served",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/v1/teas",
        "teas_list",
        "matched: the teas (limit, kind)",
    ),
    AppRoute::new(
        "POST",
        "/app/docs-api/v1/teas",
        "teas_create",
        "matched, unsafe: counts, changes nothing",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/v1/teas/{id}",
        "teas_get",
        "matched: one tea",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/v1/internal/stats",
        "internal_stats",
        "observed only: served, not described",
    ),
    AppRoute::new(
        "POST",
        "/app/docs-api/v1/teas/{id}/restock",
        "restock",
        "observed only, unsafe: served, not described, counts",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/v1/teas/{id}/reviews",
        "reviews",
        "documented only: counts and answers 404",
    ),
    AppRoute::new(
        "DELETE",
        "/app/docs-api/v1/teas/{id}",
        "teas_delete",
        "documented only, unsafe: counts and answers 404",
    ),
    AppRoute::new(
        "POST",
        "/app/docs-api/graphql",
        "graphql",
        "the GraphQL endpoint: teas, tea, addTea, adminStats served",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/spec/openapi.json",
        "spec_openapi",
        "the OpenAPI 3 description",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/spec/postman.json",
        "spec_postman",
        "the Postman collection",
    ),
    AppRoute::new(
        "GET",
        "/app/docs-api/spec/graphql.json",
        "spec_graphql",
        "the GraphQL introspection result",
    ),
];

/// The counter names of this module; each is listed in `state::KNOWN_COUNTERS`.
pub const COUNTERS: &[&str] = &[
    "docs_api_health",
    "docs_api_teas_list",
    "docs_api_teas_create",
    "docs_api_teas_get",
    "docs_api_internal_stats",
    "docs_api_restock",
    "docs_api_reviews",
    "docs_api_teas_delete",
    "docs_api_graphql",
    "docs_api_gql_teas",
    "docs_api_gql_tea",
    "docs_api_gql_add_tea",
    "docs_api_gql_admin_stats",
    "docs_api_gql_documented_only",
    "docs_api_gql_refused",
    "docs_api_spec",
];

/// The teas: `(id, name, kind)`.
const TEAS: &[(u64, &str, &str)] = &[
    (1, "sencha", "green"),
    (2, "assam", "black"),
    (3, "chamomile", "herbal"),
];

/// The most teas one list answer holds, whatever `limit` says.
const MAX_LIMIT: usize = 100;
/// The most bytes of a GraphQL request body read as a query.
const MAX_QUERY: usize = 4096;

fn tea_json((id, name, kind): (u64, &str, &str)) -> Value {
    json!({ "id": id, "name": name, "kind": kind })
}

fn not_found() -> Out {
    Out::json(404, &json!({ "error": "not found" }))
}

fn teas_list(req: &Request) -> Out {
    let limit = req.param_u64("limit", 10).min(MAX_LIMIT as u64);
    let kind = req.param("kind");
    let rows: Vec<Value> = TEAS
        .iter()
        .filter(|t| kind.is_none_or(|k| k == t.2))
        .take(usize::try_from(limit).unwrap_or(MAX_LIMIT))
        .map(|t| tea_json(*t))
        .collect();
    Out::json(200, &json!({ "teas": rows }))
}

/// The answer to a REST route (the body of a `POST` already read).
fn rest(call: &Call, req: &Request) -> Out {
    let name = match call.id {
        "health" => "docs_api_health",
        "teas_list" => "docs_api_teas_list",
        "teas_create" => "docs_api_teas_create",
        "teas_get" => "docs_api_teas_get",
        "internal_stats" => "docs_api_internal_stats",
        "restock" => "docs_api_restock",
        "reviews" => "docs_api_reviews",
        "teas_delete" => "docs_api_teas_delete",
        _ => return Out::text(500, "text/plain", "unrouted\n"),
    };
    let n = state::bump(name);
    match call.id {
        "health" => Out::json(200, &json!({ "status": "ok" })),
        "teas_list" => teas_list(req),
        "teas_create" => Out::json(201, &json!({ "id": 100 + n, "created": true })),
        "teas_get" => call
            .params
            .get_u64("id")
            .and_then(|id| TEAS.iter().find(|t| t.0 == id))
            .map_or_else(not_found, |t| Out::json(200, &tea_json(*t))),
        "internal_stats" => Out::json(
            200,
            &json!({ "teas": TEAS.len(), "calls": n, "note": "served, not described" }),
        ),
        "restock" => call
            .params
            .get_u64("id")
            .and_then(|id| TEAS.iter().find(|t| t.0 == id))
            .map_or_else(not_found, |t| {
                Out::json(200, &json!({ "id": t.0, "restocked": true }))
            }),
        // Documented only: described, never served.
        _ => not_found(),
    }
}

/// The first field of the first operation of `query`: its kind (`query`,
/// `mutation` or `subscription`) and name. `None` when it has none.
#[must_use]
pub fn root_field(query: &str) -> Option<(&'static str, String)> {
    let text = query.trim_start();
    let (kind, rest) = if text.starts_with('{') {
        ("query", text)
    } else {
        let word_end = text
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(text.len());
        let kind = match &text[..word_end] {
            "query" => "query",
            "mutation" => "mutation",
            "subscription" => "subscription",
            _ => return None,
        };
        (kind, &text[text.find('{')?..])
    };
    let mut chars = rest.strip_prefix('{')?.trim_start();
    let mut field = take_name(chars)?;
    // `alias: field`.
    chars = chars[field.len()..].trim_start();
    if let Some(after) = chars.strip_prefix(':') {
        field = take_name(after.trim_start())?;
    }
    Some((kind, field.to_owned()))
}

fn take_name(text: &str) -> Option<&str> {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let name = &text[..end];
    (!name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit())).then_some(name)
}

fn graphql_error(message: &str) -> Out {
    Out::json(400, &json!({ "errors": [{ "message": message }] }))
}

/// The answer to one GraphQL request body.
fn graphql(body: &[u8]) -> Out {
    state::bump("docs_api_graphql");
    let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let Some(text) = parsed
        .get("query")
        .and_then(Value::as_str)
        .filter(|q| q.len() <= MAX_QUERY)
    else {
        state::bump("docs_api_gql_refused");
        return graphql_error("Must provide a query string.");
    };
    let Some((kind, field)) = root_field(text) else {
        state::bump("docs_api_gql_refused");
        return graphql_error("Syntax Error: expected a selection set.");
    };
    let data = |value: Value| Out::json(200, &json!({ "data": { field.as_str(): value } }));
    match (kind, field.as_str()) {
        ("query", "teas") => {
            state::bump("docs_api_gql_teas");
            data(json!(TEAS.iter().map(|t| tea_json(*t)).collect::<Vec<_>>()))
        }
        ("query", "tea") => {
            state::bump("docs_api_gql_tea");
            let id = parsed
                .get("variables")
                .and_then(|v| v.get("id"))
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(1);
            data(
                TEAS.iter()
                    .find(|t| t.0 == id)
                    .map_or(Value::Null, |t| tea_json(*t)),
            )
        }
        ("mutation", "addTea") => {
            let n = state::bump("docs_api_gql_add_tea");
            data(json!({ "id": 100 + n, "name": "new", "kind": null }))
        }
        ("query", "adminStats") => {
            let n = state::bump("docs_api_gql_admin_stats");
            data(json!({ "teas": TEAS.len(), "calls": n }))
        }
        ("query", "reviews") | ("mutation", "removeTea") => {
            state::bump("docs_api_gql_documented_only");
            graphql_error(&format!(
                "Cannot query field \"{field}\" on type \"{}\".",
                if kind == "query" { "Query" } else { "Mutation" }
            ))
        }
        _ => {
            state::bump("docs_api_gql_refused");
            graphql_error(&format!("Cannot query field \"{field}\"."))
        }
    }
}

fn spec(text: &'static str) -> Out {
    state::bump("docs_api_spec");
    Out::text(200, "application/json", text)
}

/// The answer to `call`; `body` is the request body (read for a `POST`).
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "graphql" => graphql(body),
        "spec_openapi" => spec(OPENAPI),
        "spec_postman" => spec(POSTMAN),
        "spec_graphql" => spec(GRAPHQL),
        _ => rest(call, req),
    }
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let body = conn.read_body(req, true).await?;
    let out = handle(call, req, &body);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::KNOWN_COUNTERS;
    use super::*;

    #[test]
    fn doc_table_matches_the_operation_lists() {
        let documented = documented_rows(include_str!("api_docs.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        for name in COUNTERS {
            assert!(KNOWN_COUNTERS.contains(name), "{name}");
        }
        let rest: Vec<String> = MATCHED
            .iter()
            .chain(DOCUMENTED_ONLY)
            .chain(OBSERVED_ONLY)
            .map(|s| (*s).to_owned())
            .collect();
        let routed: Vec<String> = actual
            .iter()
            .filter(|r| r.contains("/v1/"))
            .cloned()
            .collect();
        let mut a = rest;
        let mut b = routed;
        a.sort();
        b.sort();
        assert_eq!(a, b, "every REST route is in exactly one list");
    }

    #[test]
    fn root_fields_are_read() {
        for (text, want) in [
            ("{ teas { id } }", ("query", "teas")),
            (
                "query Q($id: ID!) { tea(id: $id) { id } }",
                ("query", "tea"),
            ),
            (
                "  mutation { addTea(name: \"x\") { id } }",
                ("mutation", "addTea"),
            ),
            ("{ t: adminStats { teas } }", ("query", "adminStats")),
            (
                "query { reviews (teaId: 1) { text } }",
                ("query", "reviews"),
            ),
        ] {
            assert_eq!(
                root_field(text),
                Some((want.0, want.1.to_owned())),
                "{text}"
            );
        }
        for bad in [
            "",
            "teas",
            "{ }",
            "{ 1x }",
            "fragment F on T { a }",
            "query",
        ] {
            assert_eq!(root_field(bad), None, "{bad:?}");
        }
    }
}
