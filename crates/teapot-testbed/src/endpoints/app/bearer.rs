//! The bearer area: pages and an API that accept only a bearer token
//! (bn-3pp4).
//!
//! Owner: bn-3pp4 (M5, notes/m5-layout.md, a loose bone).
//!
//! A single-page application that keeps a token and sends it as
//! `Authorization: Bearer ...` ignores cookies: so does this area. Every
//! route answers `401` with `WWW-Authenticate: Bearer` (counting
//! `bearer_refused`) unless the request carries exactly
//! `Authorization: Bearer <token>`, where the token is [`token`]: the one
//! [`set_token`] set, else [`DEFAULT_TOKEN`] (a public fixture, like the
//! users' passwords). A cookie, a login or another scheme gets nothing.
//! An accepted request counts `bearer_ok`.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/bearer` | the area's page: links to the two pages below, and a script that asks the API twice (once with a header the page sets itself) and loads each [`others`] base (a third party) |
//! | `GET /app/bearer/notes` | a page that links back |
//! | `GET /app/bearer/profile` | a page that links back |
//! | `GET /app/api/bearer/me` | `{"user": "alice", "page_header": bool}`: `page_header` is true when the request carried [`PAGE_HEADER`] (the page's own marker) |
//!
//! # The page's own header
//!
//! The script's second call sets `Authorization: Bearer page-own-token`
//! itself and adds the header [`PAGE_HEADER`]. A browser crawl whose
//! session has an `Authorization` header replaces the page's value with
//! the session's and reports it, so that call is answered `200` too; a
//! client that leaves the page's value gets `401`.
//!
//! # Third parties
//!
//! [`set_others`] (lab and CLI tests) names up to [`MAX_OTHERS`] bases
//! `http://NAME[:PORT]`; the page loads `<base>/pixel.png` as an image and
//! `fetch`es `<base>/beacon` (`no-cors`) from each. A test puts a counting
//! listener there and asserts that no credential reaches it.

use std::fmt::Write as _;
use std::io;
use std::sync::{Mutex, PoisonError};

use serde_json::json;

use super::auth::Out;
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The token the area accepts when [`set_token`] has not been called.
pub const DEFAULT_TOKEN: &str = "testbed-bearer-alice-1";

/// The header the page's own API call adds beside its own `Authorization`.
pub const PAGE_HEADER: &str = "X-Page-Own";

/// The most third-party bases the page loads.
pub const MAX_OTHERS: usize = 4;

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/bearer",
        "page",
        "the bearer area: accepts only Authorization: Bearer",
    ),
    AppRoute::new("GET", "/app/bearer/notes", "notes", "a bearer page"),
    AppRoute::new("GET", "/app/bearer/profile", "profile", "a bearer page"),
    AppRoute::new(
        "GET",
        "/app/api/bearer/me",
        "me",
        "who the bearer token is, as JSON",
    ),
];

/// The counter names of this area.
pub const COUNTERS: &[&str] = &["bearer_ok", "bearer_refused"];

static TOKEN: Mutex<Option<String>> = Mutex::new(None);
static OTHERS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Why a setting was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BearerError {
    /// A token with characters a header value cannot hold plainly.
    #[error("a bearer token is 1 to 256 visible ASCII characters")]
    Token,
    /// A base that is not `http://NAME[:PORT]`, or too many.
    #[error("a third party is http://NAME or http://NAME:PORT, at most {MAX_OTHERS}; got {0:?}")]
    Other(String),
}

/// Sets the token the area accepts; `None` goes back to [`DEFAULT_TOKEN`].
///
/// # Errors
/// [`BearerError::Token`] for an empty, long or non-visible token.
pub fn set_token(token: Option<&str>) -> Result<(), BearerError> {
    if let Some(t) = token
        && (t.is_empty() || t.len() > 256 || !t.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(BearerError::Token);
    }
    *TOKEN.lock().unwrap_or_else(PoisonError::into_inner) = token.map(str::to_owned);
    Ok(())
}

/// The token in force.
#[must_use]
pub fn token() -> String {
    TOKEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| DEFAULT_TOKEN.to_owned())
}

fn valid_base(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let (host, port) = rest
        .split_once(':')
        .map_or((rest, None), |(h, p)| (h, Some(p)));
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|p| p.len() <= 5 && p.parse::<u16>().is_ok())
}

/// Sets the third-party bases the page loads (none: `&[]`).
///
/// # Errors
/// [`BearerError::Other`] for a base that is not `http://NAME[:PORT]` or
/// more than [`MAX_OTHERS`].
pub fn set_others(bases: &[&str]) -> Result<(), BearerError> {
    if bases.len() > MAX_OTHERS {
        return Err(BearerError::Other(format!("{} bases", bases.len())));
    }
    if let Some(bad) = bases.iter().find(|b| !valid_base(b)) {
        return Err(BearerError::Other((*bad).to_owned()));
    }
    *OTHERS.lock().unwrap_or_else(PoisonError::into_inner) =
        bases.iter().map(|b| (*b).to_owned()).collect();
    Ok(())
}

/// The third-party bases in force.
#[must_use]
pub fn others() -> Vec<String> {
    OTHERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// True when `req` carries exactly `Authorization: Bearer <token>`.
fn bearer_ok(req: &Request) -> bool {
    let want = format!("Bearer {}", token());
    let mut values = req
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"));
    matches!((values.next(), values.next()), (Some((_, v)), None) if v.as_slice() == want.as_bytes())
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>{title} - testbed app</title>\n</head>\n<body>\n<h1>{title}</h1>\n{body}\n</body></html>\n"
    )
}

fn area_page() -> String {
    let others = others();
    let mut body = String::from(
        "<ul>\n<li><a href=\"/app/bearer/notes\">Notes</a></li>\n<li><a href=\"/app/bearer/profile\">Profile</a></li>\n</ul>\n<p id=\"me\">...</p>\n",
    );
    for base in &others {
        let _ = writeln!(body, "<img src=\"{base}/pixel.png\" alt=\"\">");
    }
    body.push_str("<script>\n");
    body.push_str(
        "fetch('/app/api/bearer/me').then(r => r.json()).then(j => { document.getElementById('me').textContent = j.user; });\n",
    );
    let _ = writeln!(
        body,
        "fetch('/app/api/bearer/me?own=1', {{ headers: {{ 'Authorization': 'Bearer page-own-token', '{PAGE_HEADER}': '1' }} }});"
    );
    for base in &others {
        let _ = writeln!(body, "fetch('{base}/beacon', {{ mode: 'no-cors' }});");
    }
    body.push_str("</script>");
    page("Bearer area", &body)
}

/// The answer to `req` for matched route `call`.
#[must_use]
pub fn handle(call: &Call, req: &Request) -> Out {
    if !bearer_ok(req) {
        state::bump("bearer_refused");
        return Out::text(401, "text/plain; charset=utf-8", "bearer token required\n")
            .with_header("WWW-Authenticate", "Bearer realm=\"testbed\"".to_owned());
    }
    state::bump("bearer_ok");
    let back = "<p><a href=\"/app/bearer\">Back</a></p>";
    match call.id {
        "page" => Out::html(200, &area_page()),
        "notes" => Out::html(200, &page("Notes", back)),
        "profile" => Out::html(200, &page("Profile", back)),
        "me" => Out::json(
            200,
            &json!({ "user": "alice", "page_header": req.header(PAGE_HEADER).is_some() }),
        ),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let out = handle(call, req);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::{KNOWN_COUNTERS, test_support::serial};
    use super::*;

    fn request(head: &str) -> Request {
        let raw = format!("GET /app/bearer HTTP/1.1\r\nHost: h\r\n{head}\r\n");
        Request::parse(raw.as_bytes())
            .expect("parse")
            .expect("whole")
            .0
    }

    fn call(id: &'static str) -> Call {
        Call {
            id,
            params: super::super::router::Params::default(),
            cookies: super::super::router::Cookies::default(),
        }
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("bearer.rs"));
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
    fn only_the_bearer_token_is_accepted() {
        let _g = serial();
        state::reset();
        set_token(Some("MARKER-tb-1")).expect("token");
        let ok = handle(
            &call("page"),
            &request("Authorization: Bearer MARKER-tb-1\r\n"),
        );
        assert_eq!(ok.status, 200);
        for refused in [
            "",
            "Cookie: sid=sess-0001\r\n",
            "Authorization: Basic YWxpY2U6eA==\r\n",
            "Authorization: Bearer page-own-token\r\n",
            "Authorization: Bearer MARKER-tb-1\r\nAuthorization: Bearer MARKER-tb-1\r\n",
        ] {
            let out = handle(&call("me"), &request(refused));
            assert_eq!(out.status, 401, "{refused:?}");
            assert!(
                out.headers
                    .iter()
                    .any(|(n, v)| *n == "WWW-Authenticate" && v.starts_with("Bearer"))
            );
        }
        assert_eq!(state::counter("bearer_ok"), 1);
        assert_eq!(state::counter("bearer_refused"), 5);
        set_token(None).expect("default");
        assert_eq!(token(), DEFAULT_TOKEN);
        assert_eq!(set_token(Some("a b")), Err(BearerError::Token));
    }

    #[test]
    fn the_page_loads_each_third_party_and_sets_its_own_header() {
        let _g = serial();
        set_others(&["http://127.0.0.1:9", "http://localhost:10"]).expect("others");
        let html = area_page();
        set_others(&[]).expect("clear");
        for want in [
            "<img src=\"http://127.0.0.1:9/pixel.png\"",
            "fetch('http://localhost:10/beacon'",
            "'Authorization': 'Bearer page-own-token'",
            "href=\"/app/bearer/notes\"",
        ] {
            assert!(html.contains(want), "{want}: {html}");
        }
        assert!(!area_page().contains("pixel.png"));
        for bad in ["https://x", "http://x/y", "http://a\"b", "javascript:x"] {
            assert!(set_others(&[bad]).is_err(), "{bad}");
        }
        assert!(set_others(&["http://a"; MAX_OTHERS + 1]).is_err());
    }
}
