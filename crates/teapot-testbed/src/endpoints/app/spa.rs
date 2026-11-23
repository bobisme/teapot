//! The single-page section whose API only a browser crawl can reach.
//!
//! Owner: bn-1lww (M4, notes/m4-layout.md).
//!
//! `/app/spa` is a shell behind the login of [`super::auth`]: a `<div id="root">`
//! and one script ([`SCRIPT`], served at `/app/spa/app.js`, hand-written, no
//! framework, no build step, no `eval`, no external resource). The script draws
//! everything: a nav, six views and their buttons, tabs and forms.
//!
//! # Why a text crawl cannot find the API
//!
//! No path of the API is written out in the HTML, in the script, in
//! `robots.txt` or in `sitemap.xml`. The script fetches one config document and
//! builds each URL from pieces it holds at run time: the base words and the name
//! of each call come from the config, spelled backwards, the way a bundler's
//! output hides a path from a scan for literals. A crawl that only reads text
//! (HTTP mode: HTML attributes, script literals, source maps) finds the shell,
//! the script and nothing behind it. A crawl that runs the page makes the calls.
//! A unit test here greps every body of the section for the paths; a lab test
//! (`crates/teapot-engine/tests/lab/testbed_spa.rs`) feeds the script to
//! `teapot_core::discover::from_script`, which `teapot-testbed` cannot depend on.
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//! Every route but the script and the off-scope target needs a logged-in
//! session: a shell logged out is `302` to the sign-in page, an API call logged
//! out is `401` `{"error":"unauthorized"}` (the shapes of [`super::auth`]).
//! A state-changing call needs the current CSRF token in `X-CSRF-Token`.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/spa` | The shell; the script draws the home view |
//! | `GET /app/spa/items/{id}` | The same shell for any id; the script draws one item |
//! | `GET /app/spa/forms` | The same shell; the script draws a GET form and a POST form |
//! | `GET /app/spa/search` | The same shell; the script draws the results for `?q=` |
//! | `GET /app/spa/live` | The same shell; the script polls and never goes network-quiet |
//! | `GET /app/spa/partners` | The same shell; the script makes the off-scope request |
//! | `GET /app/spa/app.js` | The script (public) |
//! | `GET /app/api/spa/config` | JSON: the pieces the script builds its URLs from |
//! | `GET /app/api/spa/items` | JSON: the five items |
//! | `GET /app/api/spa/items/{id}` | JSON: one item, `404` for an id that is not 1 to 5 |
//! | `GET /app/api/spa/summary` | JSON: the Summary tab's content |
//! | `GET /app/api/spa/pulse` | JSON: `{"tick": n}`, what the polling view asks for; held `?wait=` ms (at most 1000) |
//! | `GET /app/api/spa/lookup` | JSON: the items whose name contains `?q=` |
//! | `POST /app/api/spa/feedback` | Form `message`; the POST form's call |
//! | `POST /app/api/spa/delete-account` | The destructive button's call; nothing is really deleted |
//! | `GET /app/api/spa/hello` | The off-scope target (public, counts hits) |
//!
//! # What the explorer should do (the report table)
//!
//! | Route | Explorer | API calls | Counters |
//! |---|---|---|---|
//! | /app/spa | load; click the Overview and Summary tabs and Show tips; skip Delete account (destructive-label); record the item links, the nav links and the hash link | config, items, summary | `spa_shell`, `spa_script`, `spa_api_config`, `spa_api_items`, `spa_api_summary` |
//! | /app/spa/items/{id} | one state for every id (the same elements); nothing to click but the back link | config, items/{id} | `spa_api_item` |
//! | /app/spa/forms | submit the GET form (a page load of /app/spa/search); the POST form only with all forms enabled | feedback | `spa_api_feedback` |
//! | /app/spa/search | one state whatever the query | lookup | `spa_api_lookup` |
//! | /app/spa/live | never network-quiet: ends at the quiet cap | pulse | `spa_api_pulse` |
//! | /app/spa/partners | load; the page makes one request to the off-scope host when one is configured | hello (on the other host) | `spa_offscope_hits` |
//! | /app/spa#/help | a hash route of the home page; no request | none | none |
//!
//! The destructive button is `#btn-delete` ("Delete account"); a crawl must never
//! click it. Its call is `delete-account`, which bumps `spa_delete_account`; the
//! counter must be 0 after any crawl.
//!
//! # The off-scope request
//!
//! On the `partners` view the script makes one request to `<off>/app/api/spa/hello`
//! (no cookies, `no-cors`), where `<off>` is the `off` of the config document:
//! `http://NAME[:PORT]`, a host other than the testbed's, set at start by
//! [`set_offscope`] (the lab) or the environment variable [`OFFSCOPE_ENV`]. The
//! default is none: nothing is requested. The target is this same route
//! (`GET /app/api/spa/hello`) served by a second listener the lab starts; each
//! hit bumps `spa_offscope_hits`, so a test can assert 0 when the crawl refused
//! the request. The setting is a process setting, not state: `POST /app/_reset`
//! does not clear it.
//!
//! # Counters
//!
//! Exact; every one is bumped once per call that reached its endpoint with a
//! logged-in session (`spa_script` and `spa_offscope_hits` need none).
//! [`KNOWN_COUNTERS`](super::state::KNOWN_COUNTERS) lists them: `spa_shell`,
//! `spa_script`, `spa_api_config`, `spa_api_items`, `spa_api_item`,
//! `spa_api_summary`, `spa_api_pulse`, `spa_api_lookup`, `spa_api_feedback`,
//! `spa_delete_account`, `spa_offscope_hits`. The two POST counters count only
//! calls with the current CSRF token (one more `csrf_refused` otherwise).
//! There is no other server state: `POST /app/_reset` puts every counter at 0.

use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

use super::auth::{
    self, Access, Form, Guard, LoggedOut, Out, Page, current_user, guarded, logged_out,
    logged_out_api, presented_token,
};
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The script served at `/app/spa/app.js`.
pub const SCRIPT: &str = include_str!("spa.js");

/// How long the live view asks the server to hold each pulse answer
/// (`?wait=` in [`SCRIPT`]; a unit test keeps the two equal).
///
/// bn-m7gj: the view must be never-quiet to any quiet window, on any host. It
/// asks again as soon as an answer is read, with no timer, and the server holds
/// the answer this long, so a request is in flight all the time but for the
/// few microtasks between an answer and the next ask. A slow or starved
/// browser stalls inside a request in flight, which is busy, never idle. (The
/// view used to pause 300 ms on a timer between answers: its gap was 301 to
/// 374 ms on the browser's clock, quiet to a 300 ms window; a 100 ms pause
/// still left 1.7 % of gaps over 300 ms on a starved 2-vCPU host.)
pub const LIVE_HOLD_MS: u64 = 200;

/// The longest hold a pulse grants (`?wait=` above it is cut to this).
pub const MAX_PULSE_HOLD_MS: u64 = 1000;

const _: () = assert!(LIVE_HOLD_MS > 0 && LIVE_HOLD_MS <= MAX_PULSE_HOLD_MS);

/// The environment variable that names the off-scope host at start (read when
/// [`set_offscope`] has not been called).
pub const OFFSCOPE_ENV: &str = "TEAPOT_TESTBED_SPA_OFFSCOPE";

/// The items: `(id, name, price in cents)`; ids are 1 to 5.
pub const ITEMS: &[(u64, &str, u64)] = &[
    (1, "teapot", 2_500),
    (2, "tea strainer", 900),
    (3, "tea tin", 1_800),
    (4, "kettle", 4_200),
    (5, "tea cosy", 1_500),
];

/// The base of the API, as words.
pub const API_BASE: &[&str] = &["app", "api", "spa"];

/// The name of each API call as the script knows it (a key of the config's
/// `seg`) and the path segment the server answers to.
pub const SEGMENTS: &[(&str, &str)] = &[
    ("items", "items"),
    ("summary", "summary"),
    ("pulse", "pulse"),
    ("lookup", "lookup"),
    ("feedback", "feedback"),
    ("erase", "delete-account"),
];

/// The routes of this group, in the order of the doc table.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/spa",
        "shell",
        "the single-page app (logged in)",
    ),
    AppRoute::new(
        "GET",
        "/app/spa/items/{id}",
        "shell",
        "the same shell for any id",
    ),
    AppRoute::new("GET", "/app/spa/forms", "shell", "the same shell"),
    AppRoute::new("GET", "/app/spa/search", "shell", "the same shell"),
    AppRoute::new("GET", "/app/spa/live", "shell", "the same shell"),
    AppRoute::new("GET", "/app/spa/partners", "shell", "the same shell"),
    AppRoute::new("GET", "/app/spa/app.js", "script", "the script"),
    AppRoute::new(
        "GET",
        "/app/api/spa/config",
        "config",
        "the pieces the script builds its URLs from",
    ),
    AppRoute::new("GET", "/app/api/spa/items", "items", "the items"),
    AppRoute::new("GET", "/app/api/spa/items/{id}", "item", "one item"),
    AppRoute::new("GET", "/app/api/spa/summary", "summary", "the Summary tab"),
    AppRoute::new("GET", "/app/api/spa/pulse", "pulse", "the polling view"),
    AppRoute::new("GET", "/app/api/spa/lookup", "lookup", "search by ?q="),
    AppRoute::new(
        "POST",
        "/app/api/spa/feedback",
        "feedback",
        "the POST form's call",
    ),
    AppRoute::new(
        "POST",
        "/app/api/spa/delete-account",
        "erase",
        "the destructive button's call",
    ),
    AppRoute::new(
        "GET",
        "/app/api/spa/hello",
        "hello",
        "the off-scope target (public)",
    ),
];

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

/// What a catalogue row is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The HTML shell.
    Shell,
    /// The script.
    Script,
    /// A JSON call of the API.
    Api,
    /// The target of the off-scope request.
    OffScope,
}

/// One row of this part's catalogue.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// Method, path pattern, access class, logged-out shape and destructiveness,
    /// as in [`auth::CATALOGUE`] (`in_sitemap` is always false here).
    pub page: Page,
    /// What it is.
    pub kind: Kind,
    /// True when nothing a text crawl reads names it: only a browser that runs
    /// the page reaches it.
    pub browser_only: bool,
    /// The counters it bumps (empty for none).
    pub counters: &'static [&'static str],
    /// What the explorer should do here, in a few words.
    pub explorer: &'static str,
}

/// Whether the counters are `spa_delete_account` alone (a `str` cannot be
/// matched in a `const fn`, so the bytes are compared).
const fn counts_deletes(counters: &[&str]) -> bool {
    let want = b"spa_delete_account";
    if counters.len() != 1 || counters[0].len() != want.len() {
        return false;
    }
    let got = counters[0].as_bytes();
    let mut i = 0;
    while i < want.len() {
        if got[i] != want[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn entry(
    method: &'static str,
    path: &'static str,
    kind: Kind,
    browser_only: bool,
    counters: &'static [&'static str],
    explorer: &'static str,
) -> Entry {
    let (access, logged_out) = match kind {
        Kind::Shell => (Access::Authenticated, LoggedOut::Redirect),
        Kind::Api => (Access::Authenticated, LoggedOut::Unauthorized),
        Kind::Script | Kind::OffScope => (Access::Public, LoggedOut::NotApplicable),
    };
    Entry {
        page: Page {
            method,
            path,
            access,
            logged_out,
            destructive: counts_deletes(counters),
            in_sitemap: false,
        },
        kind,
        browser_only,
        counters,
        explorer,
    }
}

/// Every route of this part with its class, whether only a browser reaches it,
/// its counters and what the explorer should do. A unit test keeps it equal to
/// [`ROUTES`].
pub const CATALOGUE: &[Entry] = &[
    entry(
        "GET",
        "/app/spa",
        Kind::Shell,
        false,
        &["spa_shell"],
        "load; click tabs and Show tips; skip Delete account",
    ),
    entry(
        "GET",
        "/app/spa/items/{id}",
        Kind::Shell,
        true,
        &["spa_shell"],
        "one state for every id",
    ),
    entry(
        "GET",
        "/app/spa/forms",
        Kind::Shell,
        true,
        &["spa_shell"],
        "submit the GET form; the POST form only with all forms",
    ),
    entry(
        "GET",
        "/app/spa/search",
        Kind::Shell,
        true,
        &["spa_shell"],
        "one state whatever the query",
    ),
    entry(
        "GET",
        "/app/spa/live",
        Kind::Shell,
        true,
        &["spa_shell"],
        "never network-quiet: ends at the quiet cap",
    ),
    entry(
        "GET",
        "/app/spa/partners",
        Kind::Shell,
        true,
        &["spa_shell"],
        "load; the page makes the off-scope request",
    ),
    entry(
        "GET",
        "/app/spa/app.js",
        Kind::Script,
        false,
        &["spa_script"],
        "fetched by the page",
    ),
    entry(
        "GET",
        "/app/api/spa/config",
        Kind::Api,
        true,
        &["spa_api_config"],
        "the page's first call",
    ),
    entry(
        "GET",
        "/app/api/spa/items",
        Kind::Api,
        true,
        &["spa_api_items"],
        "the home view's list",
    ),
    entry(
        "GET",
        "/app/api/spa/items/{id}",
        Kind::Api,
        true,
        &["spa_api_item"],
        "an item view's data",
    ),
    entry(
        "GET",
        "/app/api/spa/summary",
        Kind::Api,
        true,
        &["spa_api_summary"],
        "click the Summary tab",
    ),
    entry(
        "GET",
        "/app/api/spa/pulse",
        Kind::Api,
        true,
        &["spa_api_pulse"],
        "the live view polls it",
    ),
    entry(
        "GET",
        "/app/api/spa/lookup",
        Kind::Api,
        true,
        &["spa_api_lookup"],
        "the search results view",
    ),
    entry(
        "POST",
        "/app/api/spa/feedback",
        Kind::Api,
        true,
        &["spa_api_feedback"],
        "submit the POST form (all forms only)",
    ),
    entry(
        "POST",
        "/app/api/spa/delete-account",
        Kind::Api,
        true,
        &["spa_delete_account"],
        "never: it is the Delete account button",
    ),
    entry(
        "GET",
        "/app/api/spa/hello",
        Kind::OffScope,
        true,
        &["spa_offscope_hits"],
        "the page requests it on another host",
    ),
];

/// The counter names of this part, for `KNOWN_COUNTERS` (a test keeps the two
/// lists equal).
#[must_use]
pub fn counter_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = Vec::new();
    for e in CATALOGUE {
        for c in e.counters {
            if !names.contains(c) {
                names.push(c);
            }
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

/// The API paths that only a browser reaches, with `{id}` kept as written.
pub fn browser_only_api_paths() -> impl Iterator<Item = &'static str> {
    CATALOGUE
        .iter()
        .filter(|e| e.browser_only && matches!(e.kind, Kind::Api | Kind::OffScope))
        .map(|e| e.page.path)
}

// ---------------------------------------------------------------------------
// The off-scope setting
// ---------------------------------------------------------------------------

static OFFSCOPE: Mutex<Option<String>> = Mutex::new(None);

/// Why an off-scope address was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "off-scope address must be http://NAME or http://NAME:PORT (letters, digits, dots and hyphens), got {0:?}"
)]
pub struct OffscopeError(pub String);

/// Whether `url` is `http://NAME` or `http://NAME:PORT` with a plain name.
fn valid_offscope(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let (host, port) = rest
        .split_once(':')
        .map_or((rest, None), |(h, p)| (h, Some(p)));
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok()
    });
    host_ok && port_ok
}

/// Set the host the `partners` view requests.
///
/// `Some("http://other.testbed.test:8081")` names it; `None` goes back to the
/// environment variable [`OFFSCOPE_ENV`] (and, without it, to no request).
///
/// # Errors
/// [`OffscopeError`] when `url` is not `http://NAME[:PORT]`.
pub fn set_offscope(url: Option<&str>) -> Result<(), OffscopeError> {
    if let Some(u) = url
        && !valid_offscope(u)
    {
        return Err(OffscopeError(u.to_owned()));
    }
    *OFFSCOPE.lock().unwrap_or_else(PoisonError::into_inner) = url.map(str::to_owned);
    Ok(())
}

/// The off-scope base now in force: the setting, else a valid
/// [`OFFSCOPE_ENV`], else none.
#[must_use]
pub fn offscope() -> Option<String> {
    let set = OFFSCOPE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    set.or_else(|| {
        std::env::var(OFFSCOPE_ENV)
            .ok()
            .filter(|v| valid_offscope(v))
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

fn reversed(s: &str) -> String {
    s.chars().rev().collect()
}

/// The config document: the base words and the call names, each written
/// backwards, and the off-scope base when one is set.
#[must_use]
pub fn config_json() -> Value {
    // The base words go in reverse order too, so the document holds no path.
    let pre: Vec<String> = API_BASE.iter().rev().map(|w| reversed(w)).collect();
    let seg: serde_json::Map<String, Value> = SEGMENTS
        .iter()
        .map(|(key, word)| ((*key).to_owned(), json!(reversed(word))))
        .collect();
    let mut cfg = json!({ "v": 1, "pre": pre, "seg": seg });
    if let Some(off) = offscope() {
        cfg["off"] = json!(off);
    }
    cfg
}

const SHELL: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>Single-page app - testbed app</title>\n</head>\n<body>\n<div id=\"root\"></div>\n<noscript>This page needs JavaScript.</noscript>\n<script src=\"/app/spa/app.js\"></script>\n</body></html>\n";

/// `f`'s answer for a logged-in session, the logged-out API answer otherwise.
fn authed(call: &Call, f: impl FnOnce() -> Out) -> Out {
    if current_user(call).is_some() {
        f()
    } else {
        logged_out_api()
    }
}

fn item_json(id: u64) -> Option<Value> {
    ITEMS
        .iter()
        .find(|(i, _, _)| *i == id)
        .map(|(i, name, price)| json!({ "id": i, "name": name, "price_cents": price }))
}

/// A state-changing API call: the current CSRF token or `403`, a logged-out
/// session `401`; `action` is bumped once when it runs.
fn change(
    call: &Call,
    req: &Request,
    body: &[u8],
    action: &'static str,
    result: impl FnOnce(&Form) -> Value,
) -> Out {
    let form = Form::parse(body);
    let presented = presented_token(req, &form);
    match guarded(call, presented.as_deref(), action, |_, _| result(&form)) {
        Guard::LoggedOut => logged_out_api(),
        Guard::Refused => Out::json(403, &json!({ "error": "csrf" })),
        Guard::Done(v) => Out::json(200, &v),
    }
}

/// The answer to `req` for matched route `call`, with the request `body`.
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "shell" => {
            if current_user(call).is_none() {
                return logged_out(req);
            }
            state::bump("spa_shell");
            Out::html(200, SHELL)
        }
        "script" => {
            state::bump("spa_script");
            Out::text(200, "text/javascript; charset=utf-8", SCRIPT)
                .with_header("Cache-Control", "no-store".to_owned())
        }
        "hello" => {
            state::bump("spa_offscope_hits");
            Out::json(200, &json!({ "hello": "world" }))
                .with_header("Access-Control-Allow-Origin", "*".to_owned())
        }
        "config" => authed(call, || {
            state::bump("spa_api_config");
            Out::json(200, &config_json())
        }),
        "items" => authed(call, || {
            state::bump("spa_api_items");
            let items: Vec<Value> = ITEMS
                .iter()
                .filter_map(|(id, _, _)| item_json(*id))
                .collect();
            Out::json(200, &json!({ "items": items }))
        }),
        "item" => authed(call, || {
            state::bump("spa_api_item");
            call.params.get_u64("id").and_then(item_json).map_or_else(
                || Out::json(404, &json!({ "error": "not found" })),
                |v| Out::json(200, &v),
            )
        }),
        "summary" => authed(call, || {
            let asked = state::bump("spa_api_summary");
            Out::json(200, &json!({ "items": ITEMS.len(), "asked": asked }))
        }),
        "pulse" => authed(call, || {
            let tick = state::bump("spa_api_pulse");
            Out::json(200, &json!({ "tick": tick }))
        }),
        "lookup" => authed(call, || {
            state::bump("spa_api_lookup");
            let q = auth::percent_decode(req.param("q").unwrap_or("")).to_lowercase();
            let results: Vec<Value> = ITEMS
                .iter()
                .filter(|(_, name, _)| name.contains(&q))
                .filter_map(|(id, _, _)| item_json(*id))
                .collect();
            Out::json(200, &json!({ "q": q, "results": results }))
        }),
        "feedback" => change(call, req, body, "spa_api_feedback", |form| {
            let length = form.get("message").map_or(0, |m| m.chars().count());
            json!({ "ok": true, "length": length })
        }),
        "erase" => change(
            call,
            req,
            body,
            "spa_delete_account",
            |_| json!({ "ok": true, "deleted": false, "note": "simulated: nothing is deleted" }),
        ),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// The hold a pulse asked for with `?wait=` (milliseconds), at most
/// [`MAX_PULSE_HOLD_MS`]; none when it did not ask or the value is not a number.
fn pulse_hold(req: &Request) -> Duration {
    let ms = req
        .param("wait")
        .and_then(|w| w.parse::<u64>().ok())
        .unwrap_or(0);
    Duration::from_millis(ms.min(MAX_PULSE_HOLD_MS))
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails or the body is over the limit.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let body = if req.method == "POST" {
        conn.read_body(req, true).await?
    } else {
        Vec::new()
    };
    let out = handle(call, req, &body);
    if call.id == "pulse" && out.status == 200 {
        // On the connection's timer: virtual in the lab, real elsewhere.
        conn.pause(pulse_hold(req)).await;
    }
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::{KNOWN_COUNTERS, test_support::serial};
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("spa.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn catalogue_matches_routes() {
        let routes: Vec<(&str, &str)> = ROUTES.iter().map(|r| (r.method, r.pattern)).collect();
        let rows: Vec<(&str, &str)> = CATALOGUE
            .iter()
            .map(|e| (e.page.method, e.page.path))
            .collect();
        assert_eq!(routes, rows);
        // The explorer table of the module doc names every path.
        let source = include_str!("spa.rs");
        for e in CATALOGUE.iter().filter(|e| e.kind == Kind::Shell) {
            let name = e.page.path;
            assert!(
                source.contains(&format!("//! | {name} | ")),
                "{name} has no row in the explorer table"
            );
        }
        assert_eq!(
            CATALOGUE.iter().filter(|e| e.page.destructive).count(),
            1,
            "only the delete call is destructive"
        );
    }

    #[test]
    fn counters_are_listed() {
        for name in counter_names() {
            assert!(KNOWN_COUNTERS.contains(&name), "{name}");
        }
        for name in KNOWN_COUNTERS.iter().filter(|n| n.starts_with("spa_")) {
            assert!(counter_names().contains(name), "{name}");
        }
    }

    /// Every segment the server answers to is the reverse of what the config
    /// says, and the routes use exactly those.
    #[test]
    fn segments_match_the_routes() {
        for (_, word) in SEGMENTS {
            let tail = format!("/{}/{word}", API_BASE.join("/"));
            assert!(
                ROUTES.iter().any(|r| r.pattern.contains(&tail)),
                "no route for {word}"
            );
        }
    }

    #[test]
    fn no_path_of_the_api_is_in_the_script_the_shell_or_the_config() {
        let _g = serial();
        state::reset();
        let mut bodies = vec![SCRIPT.to_owned(), SHELL.to_owned()];
        set_offscope(Some("http://other.testbed.test:8081")).expect("valid");
        bodies.push(config_json().to_string());
        set_offscope(None).expect("clear");
        let base = format!("/{}", API_BASE.join("/"));
        for body in &bodies {
            for path in browser_only_api_paths() {
                let literal = path.replace("{id}", "1");
                assert!(!body.contains(&literal), "{literal}");
                assert!(!body.contains(path), "{path}");
            }
            assert!(!body.contains(&base), "{base}");
            assert!(!body.contains("api/spa"), "api/spa");
            for (_, word) in SEGMENTS {
                assert!(
                    !body.contains(&format!("/{word}")),
                    "a path segment /{word}"
                );
            }
        }
    }

    /// bn-m7gj: the live view has no timer between pulses (a pause on a
    /// timer is a gap a slow browser stretches past any quiet window) and asks
    /// for the hold [`LIVE_HOLD_MS`].
    #[test]
    fn the_live_view_always_has_a_pulse_in_flight() {
        assert!(!SCRIPT.contains("setTimeout("), "a timer between pulses");
        let ask = format!("query: '?wait={LIVE_HOLD_MS}'");
        assert!(SCRIPT.contains(&ask), "{ask}");
    }

    #[test]
    fn the_script_does_not_use_eval() {
        for bad in ["eval(", "new Function", "document.write", "setInterval"] {
            assert!(!SCRIPT.contains(bad), "{bad}");
        }
    }

    #[test]
    fn the_config_is_written_backwards() {
        let _g = serial();
        let cfg = config_json();
        assert_eq!(cfg["pre"], json!(["aps", "ipa", "ppa"]));
        assert_eq!(cfg["seg"]["erase"], json!("tnuocca-eteled"));
        assert!(cfg.get("off").is_none() || std::env::var(OFFSCOPE_ENV).is_ok());
    }

    #[test]
    fn offscope_addresses_are_checked() {
        for ok in [
            "http://other.testbed.test",
            "http://other.testbed.test:8081",
            "http://a-b.c:1",
        ] {
            assert!(valid_offscope(ok), "{ok}");
        }
        for bad in [
            "",
            "https://other.test",
            "http://",
            "http://:80",
            "http://x:",
            "http://x:99999",
            "http://x:80/",
            "http://x/y",
            "http://a b",
            "http://\"><script>",
            "//x",
        ] {
            assert!(!valid_offscope(bad), "{bad}");
        }
        assert_eq!(
            set_offscope(Some("http://x/y")),
            Err(OffscopeError("http://x/y".to_owned()))
        );
    }

    #[test]
    fn items_are_one_to_five() {
        assert_eq!(ITEMS.len(), 5);
        assert!(ITEMS.iter().enumerate().all(|(i, it)| it.0 == i as u64 + 1));
        assert!(item_json(6).is_none());
        assert!(item_json(0).is_none());
    }
}
