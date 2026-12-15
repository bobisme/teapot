//! Forms for the CSRF refresh of sends without a named session (bn-3nsj):
//! a single-use token bound to a cookie, a constant that looks like a
//! token, and a token that never changes.
//!
//! Owner: bn-3nsj (notes/m6-5-layout.md). Reader: the history refresh of
//! `flows replay`, `requests send` and macro replays
//! (`teapot_engine::sessions::history_refresh`).
//!
//! # The rotating form
//!
//! Every render of `GET /app/csrf/form` issues the next token,
//! `rtok-NNNN` (from the counter `csrf_form_issued`), and pairs it with the
//! cookie `csrf_bind=bind-NNNN` (`Path=/app/csrf`): a double-submit check, so
//! a request that takes the page's new token but not its new cookie is
//! refused. Only the newest token works, once: an accepted post issues the
//! next number, so the token it used is stale. With `?limit=N` the page
//! answers otherwise once N tokens have been issued, so a test can make a
//! later fetch of it fail; `&then=` says how ([`PAST_LIMIT`]): `429` (the
//! default), or a `200` that gives no usable token: the form without the
//! field (`missing`), with it empty (`empty`), with it twice (`twice`), as
//! `text/plain` (`text`), under a `Content-Encoding: gzip` its bytes are not
//! (`undecodable`), or a body cut short by a closed connection (`cut`). The
//! page also sets two
//! cookies a cookie jar refuses for the post: one for another domain
//! (`Domain=other.example`) and one for another path (`Path=/app/other`).
//!
//! With `?cookies=` the page sets more cookies beside `csrf_bind`
//! ([`EXTRA_COOKIES`]), before it in the head: `many`, 180 small ones
//! (`c0=v` to `c179=v`, `Path=/`); `aux`, `auxiliary=x`; `sid`,
//! `sid=page-NNNN`; `sid-gone`, a deletion of `sid` (`Path=/`); `narrow`,
//! `sid=narrow-NNNN` on `Path=/app`; `narrow-gone`, a deletion of `sid` on
//! `Path=/app`; `both`, `sid=wide-NNNN` on `/` and `sid=narrow-NNNN` on
//! `/app`; `admin`, `sid=admin-NNNN` on `Path=/admin`, a path the post is
//! not on; `admin-gone`, a deletion of `sid` on `Path=/admin`.
//!
//! The posts remember the `Cookie` header they carried, pair by pair:
//! `GET /app/csrf/seen` lists, for each post in order, the pairs whose
//! value is shorter than 64 bytes (as written), with the count and bytes of
//! all of them, so a test reads what reached the peer.
//!
//! Beside the token the form carries `form_build`, a hidden field whose
//! value ([`FORM_BUILD`]) has the shape of a token (letters, digits and a
//! dash) and never changes. A refresh must leave it as it is; the post
//! refuses any other value.
//!
//! # The loose form
//!
//! `GET /app/csrf/loose` is the rotating form without the cookie, under a
//! name that is no token name: the same single-use tokens (the same counter)
//! in the field `serial`, and its post checks it and `form_build` only. A
//! macro holds no cookie value and no value under a credential name, so a
//! macro replay test posts here; the refresh finds `serial` by its value
//! changing.
//!
//! # The steady form
//!
//! `GET /app/csrf/steady` holds a `csrf_token` ([`STEADY_TOKEN`]) that is
//! the same on every render and is accepted any number of times: a refresh
//! finds nothing to replace, so a `--times N` replay fetches it once.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/csrf/form` | a form with the next single-use `csrf_token`, the constant `form_build`, and `Set-Cookie: csrf_bind` (plus two cookies a jar refuses for the post); past `?limit=N` tokens, `429` or what `&then=` names |
//! | `POST /app/csrf/submit` | `200` when `csrf_token` is the newest token, the cookie `csrf_bind` is its pair and `form_build` is the constant; `403` otherwise |
//! | `GET /app/csrf/loose` | the rotating form without the cookie, its token in `serial` |
//! | `POST /app/csrf/loose` | `200` when `serial` is the newest token and `form_build` is the constant; `403` otherwise |
//! | `GET /app/csrf/seen` | the `Cookie` pairs each post carried, in order |
//! | `GET /app/csrf/steady` | a form whose `csrf_token` never changes |
//! | `POST /app/csrf/steady` | `200` when `csrf_token` is the steady token; `403` otherwise |
//!
//! # Counters
//!
//! [`COUNTERS`]: `csrf_form_issued` (tokens issued, by renders and accepted
//! posts), `csrf_form_accepted`, `csrf_form_refused`, `csrf_steady_accepted`
//! and `csrf_steady_refused`. All go back to 0 on `POST /app/_reset`.

use std::fmt::Write as _;
use std::io;

use serde_json::json;

use super::auth::{Form, Out};
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The constant, token-shaped hidden field of the rotating form.
pub const FORM_BUILD: &str = "build-2026-0001";
/// The token of the steady form.
pub const STEADY_TOKEN: &str = "steady-csrf-0001";

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/csrf/form",
        "form",
        "a form with a single-use token bound to a cookie, beside a token-shaped constant",
    ),
    AppRoute::new(
        "POST",
        "/app/csrf/submit",
        "form_post",
        "accepts the newest token once, with its cookie and the constant",
    ),
    AppRoute::new(
        "GET",
        "/app/csrf/loose",
        "loose",
        "the rotating form without its cookie",
    ),
    AppRoute::new(
        "POST",
        "/app/csrf/loose",
        "loose_post",
        "accepts the newest token once, with the constant",
    ),
    AppRoute::new(
        "GET",
        "/app/csrf/seen",
        "seen",
        "the Cookie pairs each post carried",
    ),
    AppRoute::new(
        "GET",
        "/app/csrf/steady",
        "steady",
        "a form whose token never changes",
    ),
    AppRoute::new(
        "POST",
        "/app/csrf/steady",
        "steady_post",
        "accepts the steady token any number of times",
    ),
];

/// The counter names of this module.
pub const COUNTERS: &[&str] = &[
    "csrf_form_issued",
    "csrf_form_accepted",
    "csrf_form_refused",
    "csrf_steady_accepted",
    "csrf_steady_refused",
];

/// What `?cookies=` may name: more cookies the form sets.
pub const EXTRA_COOKIES: &[&str] = &[
    "many",
    "aux",
    "sid",
    "sid-gone",
    "narrow",
    "narrow-gone",
    "both",
    "admin",
    "admin-gone",
];

/// The longest value `GET /app/csrf/seen` lists.
const SEEN_VALUE: usize = 64;

/// The posts' `Cookie` pairs, oldest first (`POST /app/_reset` clears them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsrfState {
    posts: Vec<Vec<String>>,
}

/// Remembers the `Cookie` pairs of a post (at most 64 posts).
fn remember(req: &Request) {
    let pairs: Vec<String> = req.header("cookie").map_or_else(Vec::new, |h| {
        String::from_utf8_lossy(h)
            .split(';')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect()
    });
    state::with(|s| {
        if s.csrf.posts.len() < 64 {
            s.csrf.posts.push(pairs);
        }
    });
}

/// `GET /app/csrf/seen`.
fn seen() -> Out {
    let posts: Vec<serde_json::Value> = state::with(|s| {
        s.csrf
            .posts
            .iter()
            .map(|pairs| {
                let small: Vec<&String> = pairs
                    .iter()
                    .filter(|p| p.split_once('=').map_or(p.len(), |(_, v)| v.len()) < SEEN_VALUE)
                    .collect();
                json!({
                    "pairs": pairs.len(),
                    "bytes": pairs.iter().map(String::len).sum::<usize>(),
                    "small": small,
                })
            })
            .collect()
    });
    Out::json(200, &json!({ "posts": posts }))
}

/// The `Set-Cookie` values `?cookies=` adds for the render of token `n`.
fn extra_cookies(req: &Request, n: u64) -> Vec<String> {
    match req.param("cookies") {
        Some("many") => (0..180).map(|i| format!("c{i}=v; Path=/")).collect(),
        Some("aux") => vec!["auxiliary=x; Path=/".to_owned()],
        Some("sid") => vec![format!("sid=page-{n:04}; Path=/")],
        Some("sid-gone") => vec!["sid=; Max-Age=0; Path=/".to_owned()],
        Some("narrow") => vec![format!("sid=narrow-{n:04}; Path=/app")],
        Some("narrow-gone") => vec!["sid=; Max-Age=0; Path=/app".to_owned()],
        Some("admin") => vec![format!("sid=admin-{n:04}; Path=/admin")],
        Some("admin-gone") => vec!["sid=; Max-Age=0; Path=/admin".to_owned()],
        Some("both") => vec![
            format!("sid=wide-{n:04}; Path=/"),
            format!("sid=narrow-{n:04}; Path=/app"),
        ],
        _ => Vec::new(),
    }
}

/// What `?then=` may name: how the form answers past its `?limit=`.
pub const PAST_LIMIT: &[&str] = &[
    "429",
    "missing",
    "empty",
    "twice",
    "text",
    "undecodable",
    "cut",
];

/// How the form answers `req` past its `?limit=` (`?then=`, `429` when it
/// names none); `None` while under it or with no limit.
fn past_limit(req: &Request) -> Option<&str> {
    let limit = req.param("limit")?.parse::<u64>().ok()?;
    (state::counter("csrf_form_issued") >= limit).then(|| {
        req.param("then")
            .filter(|m| PAST_LIMIT.contains(m))
            .unwrap_or("429")
    })
}

/// The form past its limit as `mode` says ([`PAST_LIMIT`]; `cut` is
/// [`serve`]'s): no usable token in it.
fn past_limit_answer(mode: &str) -> Out {
    let n = state::counter("csrf_form_issued");
    let fields: &[(&str, &str)] = &[("form_build", FORM_BUILD)];
    let form = |fields: &[(&str, &str)]| page("/app/csrf/submit", "Rotating form", fields);
    match mode {
        "missing" => Out::html(200, &form(fields)),
        "empty" => Out::html(
            200,
            &form(&[("csrf_token", ""), ("form_build", FORM_BUILD)]),
        ),
        "twice" => Out::html(
            200,
            &form(&[
                ("csrf_token", &token(n + 100)),
                ("csrf_token", &token(n + 200)),
                ("form_build", FORM_BUILD),
            ]),
        ),
        "text" => Out::text(
            200,
            "text/plain",
            &form(&[("csrf_token", &token(n + 100)), ("form_build", FORM_BUILD)]),
        ),
        "undecodable" => {
            let mut out = Out::html(200, "these bytes are not gzip\n");
            out.headers.push(("Content-Encoding", "gzip".to_owned()));
            out
        }
        _ => Out::json(429, &json!({ "error": "form_limit" })),
    }
}

/// The token numbered `n`.
fn token(n: u64) -> String {
    format!("rtok-{n:04}")
}

/// The cookie value paired with token `n`.
fn bind(n: u64) -> String {
    format!("bind-{n:04}")
}

fn page(action: &str, title: &str, fields: &[(&str, &str)]) -> String {
    let mut inputs = String::new();
    for (name, value) in fields {
        let _ = writeln!(
            inputs,
            "<input type=\"hidden\" name=\"{name}\" value=\"{value}\">"
        );
    }
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>{title} - testbed app</title>\n</head>\n<body>\n<h1>{title}</h1>\n<form method=\"post\" action=\"{action}\">\n{inputs}<label>Note <input name=\"note\" value=\"\"></label>\n<button type=\"submit\">Send</button>\n</form>\n</body></html>\n"
    )
}

/// The answer to `call`; `body` is the request body (read for a `POST`).
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "form" => {
            if let Some(mode) = past_limit(req) {
                return past_limit_answer(mode);
            }
            let n = state::bump("csrf_form_issued");
            let mut out = Out::html(
                200,
                &page(
                    "/app/csrf/submit",
                    "Rotating form",
                    &[("csrf_token", &token(n)), ("form_build", FORM_BUILD)],
                ),
            );
            for line in extra_cookies(req, n) {
                out.headers.push(("Set-Cookie", line));
            }
            out.headers.push((
                "Set-Cookie",
                format!("csrf_bind={}; Path=/app/csrf; HttpOnly", bind(n)),
            ));
            out.headers.push((
                "Set-Cookie",
                "stray=elsewhere-0001; Domain=other.example; Path=/".to_owned(),
            ));
            out.headers.push((
                "Set-Cookie",
                "other_path=path-0001; Path=/app/other".to_owned(),
            ));
            out
        }
        "loose" => {
            let n = state::bump("csrf_form_issued");
            Out::html(
                200,
                &page(
                    "/app/csrf/loose",
                    "Loose form",
                    &[("serial", &token(n)), ("form_build", FORM_BUILD)],
                ),
            )
        }
        "seen" => seen(),
        "form_post" | "loose_post" => {
            remember(req);
            let fields = Form::parse(body);
            let newest = state::counter("csrf_form_issued");
            let field = if call.id == "loose_post" {
                "serial"
            } else {
                "csrf_token"
            };
            let token_ok = newest > 0 && fields.get(field) == Some(token(newest).as_str());
            let bind_ok = call.id == "loose_post"
                || call.cookies.get("csrf_bind") == Some(bind(newest).as_str());
            let build_ok = fields.get("form_build") == Some(FORM_BUILD);
            if token_ok && bind_ok && build_ok {
                state::bump("csrf_form_accepted");
                // The token is used up: the next one is the newest.
                state::bump("csrf_form_issued");
                Out::json(200, &json!({ "ok": true }))
            } else {
                state::bump("csrf_form_refused");
                let error = if !token_ok {
                    "stale_csrf_token"
                } else if !bind_ok {
                    "csrf_cookie_mismatch"
                } else {
                    "unknown_form_build"
                };
                Out::json(403, &json!({ "error": error }))
            }
        }
        "steady" => Out::html(
            200,
            &page(
                "/app/csrf/steady",
                "Steady form",
                &[("csrf_token", STEADY_TOKEN)],
            ),
        ),
        "steady_post" => {
            if Form::parse(body).get("csrf_token") == Some(STEADY_TOKEN) {
                state::bump("csrf_steady_accepted");
                Out::json(200, &json!({ "ok": true }))
            } else {
                state::bump("csrf_steady_refused");
                Out::json(403, &json!({ "error": "bad_csrf_token" }))
            }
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
    if call.id == "form" && past_limit(req) == Some("cut") {
        // A head that promises more body than comes, then the close.
        let page = page("/app/csrf/submit", "Rotating form", &[]);
        let head = format!(
            "{}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            crate::server::status_line(200),
            page.len() + 4096
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(page.as_bytes());
        conn.send(&out).await?;
        return Ok(Next::Close);
    }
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
        let documented = documented_rows(include_str!("csrf_refresh.rs"));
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
    fn the_constant_has_the_shape_of_a_token() {
        // What the history refresh takes for a candidate: 8 or more bytes of
        // letters, digits and `-_.~+=`, with a digit.
        for value in [FORM_BUILD, STEADY_TOKEN] {
            assert!(value.len() >= 8, "{value}");
            assert!(value.bytes().any(|b| b.is_ascii_digit()), "{value}");
            assert!(
                value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.~+=".contains(&b)),
                "{value}"
            );
        }
    }
}
