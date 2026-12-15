//! Hidden inputs for `params discover`: one debug input the page never
//! mentions, in each place a request carries one, beside controls that have
//! none (bn-cr34).
//!
//! Owner: bn-cr34 (notes/m6-5-layout.md). Reader: `params discover` (bn-2bvs).
//!
//! # What a hidden input is here
//!
//! Each planted route answers differently when the request carries one
//! name, [`HIDDEN_QUERY`], [`HIDDEN_BODY`], [`HIDDEN_HEADER`] or
//! [`HIDDEN_COOKIE`], with **any non-empty value**: the code asks "is it
//! there", like `isset($_GET['debug'])`, so a discovery run that sends a
//! random harmless marker as the value finds it. The answer then holds a
//! `debug` object the plain answer does not, and the counter `hidden_triggered`
//! goes up. Nothing else about the route changes, and no value is reflected
//! back (a reflected marker would change every answer and prove nothing).
//! Each route also has a visible input (`period`, `q`, the cookie `theme`) that
//! a reference request carries, so a run has an existing value to leave
//! alone.
//!
//! The controls take every input and ignore it: `clean` always answers the
//! same bytes, and `noisy` answers different bytes every time (a request id
//! and a time that come from its counter, so they repeat after a reset). A
//! run over `clean` must find nothing; a run over `noisy` must never say
//! "found" (the response differ masks a request id and a time, so it says
//! `none`; bn-2bvs's `hidden_noise.rs` has noise the differ compares).
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/hidden/report` | PLANTED hidden query input `debug`; visible query `period` |
//! | `POST /app/hidden/search` | PLANTED hidden body input `admin` (form or JSON); visible body field `q` |
//! | `GET /app/hidden/profile` | PLANTED hidden header `X-Debug` |
//! | `GET /app/hidden/prefs` | PLANTED hidden cookie `debug`; visible cookie `theme` |
//! | `GET /app/hidden/clean` | Control: ignores every input, one fixed answer |
//! | `POST /app/hidden/clean` | Control: as the GET, the body read and ignored |
//! | `GET /app/hidden/noisy` | Control: ignores every input, a different answer every time |
//!
//! # Counters
//!
//! [`COUNTERS`]: one per route name (`hidden_report`, `hidden_search`,
//! `hidden_profile`, `hidden_prefs`, `hidden_clean` for both methods,
//! `hidden_noisy`) counting requests that reached it, and `hidden_triggered`
//! counting answers that held the debug object. All go back to 0 on
//! `POST /app/_reset`.

use std::io;

use serde_json::{Value, json};

use super::auth::{Form, Out};
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The hidden query parameter of `report`.
pub const HIDDEN_QUERY: &str = "debug";
/// The hidden body field of `search`.
pub const HIDDEN_BODY: &str = "admin";
/// The hidden request header of `profile`.
pub const HIDDEN_HEADER: &str = "X-Debug";
/// The hidden cookie of `prefs`.
pub const HIDDEN_COOKIE: &str = "debug";

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/hidden/report",
        "report",
        "PLANTED hidden query input debug",
    ),
    AppRoute::new(
        "POST",
        "/app/hidden/search",
        "search",
        "PLANTED hidden body input admin",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/profile",
        "profile",
        "PLANTED hidden header X-Debug",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/prefs",
        "prefs",
        "PLANTED hidden cookie debug",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/clean",
        "clean",
        "control: ignores every input",
    ),
    AppRoute::new(
        "POST",
        "/app/hidden/clean",
        "clean_post",
        "control: ignores every input, a state-changing method",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/noisy",
        "noisy",
        "control: ignores every input, answers differently every time",
    ),
];

/// The counter names of this module; each is listed in `state::KNOWN_COUNTERS`.
pub const COUNTERS: &[&str] = &[
    "hidden_report",
    "hidden_search",
    "hidden_profile",
    "hidden_prefs",
    "hidden_clean",
    "hidden_noisy",
    "hidden_triggered",
];

/// Whether an input is there: present with a value that is not empty.
fn there(value: Option<&str>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

/// The debug object a triggered answer holds.
fn debug_object(place: &str) -> Value {
    json!({
        "place": place,
        "build": "testbed-debug-1",
        "sql": "select * from sales where period = ?",
        "cache": "miss",
    })
}

/// `body` with the debug object added when `triggered`.
fn answer(mut body: Value, triggered: bool, place: &str) -> Out {
    if triggered {
        state::bump("hidden_triggered");
        body["debug"] = debug_object(place);
    }
    Out::json(200, &body)
}

/// The value of body field `name`: a form field, or a top-level member of a
/// JSON object (a string, number or boolean as text, an array or object as
/// the text `x`; `null` is not there).
fn body_field(req: &Request, body: &[u8], name: &str) -> Option<String> {
    // JSON by the media type itself (`*/json` or `*+json`, any case; not a
    // parameter such as `; note=json`), or by a body that starts with `{`
    // after white space.
    let is_json = req.header("content-type").is_some_and(|v| {
        let text = String::from_utf8_lossy(v);
        let essence = text
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        essence.ends_with("/json") || essence.ends_with("+json")
    }) || body.trim_ascii_start().first() == Some(&b'{');
    if is_json {
        let value: Value = serde_json::from_slice(body).ok()?;
        return match value.get(name)? {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => Some("x".to_owned()),
        };
    }
    Form::parse(body).get(name).map(str::to_owned)
}

/// The answer to `call`; `body` is the request body (read for a `POST`).
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "report" => {
            state::bump("hidden_report");
            let period = match req.param("period") {
                Some("weekly") => "weekly",
                _ => "daily",
            };
            answer(
                json!({ "report": period, "rows": 3, "total_cents": 4200 }),
                there(req.param(HIDDEN_QUERY)),
                "query",
            )
        }
        "search" => {
            state::bump("hidden_search");
            let q = body_field(req, body, "q").unwrap_or_default();
            let results: Vec<&str> = ["sencha", "assam", "chamomile"]
                .into_iter()
                .filter(|n| n.contains(q.as_str()))
                .collect();
            let admin = there(body_field(req, body, HIDDEN_BODY).as_deref());
            answer(
                json!({ "count": results.len(), "results": results }),
                admin,
                "body",
            )
        }
        "profile" => {
            state::bump("hidden_profile");
            let header = req
                .header(HIDDEN_HEADER)
                .is_some_and(|v| !String::from_utf8_lossy(v).trim().is_empty());
            answer(json!({ "user": "alice", "role": "user" }), header, "header")
        }
        "prefs" => {
            state::bump("hidden_prefs");
            let theme = match call.cookies.get("theme") {
                Some("dark") => "dark",
                _ => "light",
            };
            answer(
                json!({ "theme": theme }),
                there(call.cookies.get(HIDDEN_COOKIE)),
                "cookie",
            )
        }
        "clean" | "clean_post" => {
            state::bump("hidden_clean");
            Out::json(200, &json!({ "page": "clean", "items": 3 }))
        }
        "noisy" => {
            let n = state::bump("hidden_noisy");
            Out::json(
                200,
                &json!({ "page": "noisy", "request_id": format!("req-{n:04}"), "served_at": 1_800_000_000 + n * 7 }),
            )
        }
        _ => Out::text(500, "text/plain", "unrouted\n"),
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
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("hidden_params.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        for name in COUNTERS {
            assert!(KNOWN_COUNTERS.contains(name), "{name}");
        }
    }

    #[test]
    fn presence_with_a_value_is_what_counts() {
        assert!(there(Some("marker-1")));
        assert!(!there(Some("")));
        assert!(!there(None));
    }
}
