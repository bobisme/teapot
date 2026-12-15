//! The `/app/` route group: path parameters, cookies and the dispatch that the
//! other part-2 bones add one block to.
//!
//! Owner: bn-11nm (M4, notes/m4-layout.md).
//!
//! `crate::routes` stays an exact table. A request whose path is `/app` or
//! starts with `/app/` goes to [`dispatch`] instead, which matches patterns
//! such as `/app/api/orders/{id}`: a `{name}` segment matches exactly one
//! non-empty segment, taken as it is on the wire (not percent-decoded); every
//! other segment matches exactly; a trailing slash is a different path. A
//! path that matches a pattern under another method gets `405` with `Allow`;
//! one that matches nothing gets `404`. `HEAD` is served as `GET`.
//!
//! # Control prefix
//!
//! Paths under [`CONTROL_PREFIX`] (`/app/_`) exist for tests only: they read or
//! reset the state and are not part of the application. They are marked
//! test-only by [`AppRoute::test_only`], they are not counted in
//! `app_requests`, and nothing links to them, so a crawl never expects them.
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/_counters` | Test-only: `{"counters": {name: n, ...}}`, every counter |
//! | `POST /app/_reset` | Test-only: users, orders, sessions and counters back to their start; `{"reset": true}` |
//! | `GET /app/_state` | Test-only: users (no passwords), orders and the session count |
//! | `GET /app/_params/{a}/{b}` | Test-only: the path parameters and the cookies the request carried, as JSON |
//! | `GET /app/_tenant` | Test-only (bn-ouj1, `flows minimise`): 401 without a live `sid`, 400 without `X-Tenant`, else `{tenant, user, request_id}` (`request_id` differs every time); bumps `tenant_requests` |
//! | `POST /app/_tenant` | Test-only: as the GET, the body read and ignored |
//!
//! # Adding a block (bn-3gfk, bn-1lww, bn-3qy7)
//!
//! Your module declares its rows and one handler, and the router gets one
//! block and one line:
//!
//! ```ignore
//! // in your module (auth.rs, ...)
//! pub const ROUTES: &[AppRoute] = &[
//!     AppRoute::new("POST", "/app/login", "login", "log in; sets the session cookie"),
//!     AppRoute::new("GET", "/app/api/orders/{id}", "order", "one order"),
//! ];
//!
//! pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
//!     match call.id {
//!         "login" => { /* call.params.get("id"), call.cookies.get("session") */ }
//!         _ => conn.respond(req, 500, &[], b"unrouted\n").await,
//!     }
//! }
//!
//! // in router.rs::dispatch, under your own slot
//! if let Some(call) = miss.find(req, auth::ROUTES) {
//!     return auth::serve(conn, req, &call).await;
//! }
//!
//! // in router.rs::groups, under your own slot
//! auth::ROUTES,
//! ```
//!
//! State goes through [`super::state`]: `state::with(|s| ...)` for a change that
//! must be one step, `state::bump("name")` for a counter (and add the name to
//! `KNOWN_COUNTERS`). Never hold the state across an `await`. A test of yours
//! that touches the state takes `state::test_support::serial()`. Your doc
//! table gets the same unit test as this one:
//! `router::documented_rows(include_str!("auth.rs"))` against your `ROUTES`.

use std::io;

use serde_json::{Value, json};

use super::{auth, spa, state};
use crate::server::{Conn, Next, Request, Stream};

const JSON: (&str, &str) = ("Content-Type", "application/json");
const TEXT: (&str, &str) = ("Content-Type", "text/plain");

/// Paths under this prefix are test-only control endpoints.
pub const CONTROL_PREFIX: &str = "/app/_";

/// The most cookies read from one request; the rest are ignored.
pub const MAX_COOKIES: usize = 64;

/// One route: a method, a pattern and what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppRoute {
    /// `GET`, `POST`, ... (`HEAD` is matched as `GET`).
    pub method: &'static str,
    /// Path pattern; `{name}` is one path parameter.
    pub pattern: &'static str,
    /// Handler name, what the module's `serve` matches on.
    pub id: &'static str,
    /// What it does.
    pub doc: &'static str,
}

impl AppRoute {
    /// A route row.
    #[must_use]
    pub const fn new(
        method: &'static str,
        pattern: &'static str,
        id: &'static str,
        doc: &'static str,
    ) -> Self {
        Self {
            method,
            pattern,
            id,
            doc,
        }
    }

    /// Whether this is a test-only control route (under [`CONTROL_PREFIX`]).
    #[must_use]
    pub const fn test_only(&self) -> bool {
        is_control_path(self.pattern)
    }
}

/// Whether `path` is under [`CONTROL_PREFIX`].
#[must_use]
pub const fn is_control_path(path: &str) -> bool {
    let (p, c) = (path.as_bytes(), CONTROL_PREFIX.as_bytes());
    if p.len() < c.len() {
        return false;
    }
    let mut i = 0;
    while i < c.len() {
        if p[i] != c[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The values of the `{name}` segments of a matched pattern.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Params(Vec<(&'static str, String)>);

impl Params {
    /// The value of parameter `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The value of parameter `name` as a number, `None` when absent or not one.
    #[must_use]
    pub fn get_u64(&self, name: &str) -> Option<u64> {
        self.get(name).and_then(|v| v.parse().ok())
    }

    /// Every parameter in pattern order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.0.iter().map(|(n, v)| (*n, v.as_str()))
    }
}

/// Match `path` against `pattern`; the parameters when it matches.
#[must_use]
pub fn match_pattern(pattern: &'static str, path: &str) -> Option<Params> {
    let mut params = Vec::new();
    let mut want = pattern.split('/');
    let mut have = path.split('/');
    loop {
        match (want.next(), have.next()) {
            (None, None) => return Some(Params(params)),
            (Some(w), Some(h)) => {
                if let Some(name) = w.strip_prefix('{').and_then(|w| w.strip_suffix('}')) {
                    if h.is_empty() {
                        return None;
                    }
                    params.push((name, h.to_owned()));
                } else if w != h {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// The cookies a request carried, in the order sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cookies(Vec<(String, String)>);

impl Cookies {
    /// Parse every `Cookie` header of `req`: `name=value` pairs split at `;`,
    /// surrounding spaces and one pair of double quotes around a value dropped,
    /// pairs without `=` or with an empty name ignored, at most [`MAX_COOKIES`].
    #[must_use]
    pub fn parse(req: &Request) -> Self {
        let mut out = Vec::new();
        for (name, value) in &req.headers {
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for pair in String::from_utf8_lossy(value).split(';') {
                let Some((n, v)) = pair.split_once('=') else {
                    continue;
                };
                let (n, v) = (n.trim(), v.trim());
                let v = v
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(v);
                if n.is_empty() || out.len() >= MAX_COOKIES {
                    continue;
                }
                out.push((n.to_owned(), v.to_owned()));
            }
        }
        Self(out)
    }

    /// The first cookie called `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Every cookie, in the order sent.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }
}

/// A `Set-Cookie` value `name=value; Path=/; HttpOnly; SameSite=Lax`. `name`
/// and `value` must be cookie-safe (no `;`, spaces or control characters); the
/// testbed only makes tokens, so they are.
#[must_use]
pub fn set_cookie(name: &str, value: &str) -> String {
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax")
}

/// A `Set-Cookie` value that removes the cookie `name`.
#[must_use]
pub fn clear_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
}

/// A matched route: which handler, the path parameters and the cookies.
#[derive(Clone, Debug)]
pub struct Call {
    /// The route's handler name.
    pub id: &'static str,
    /// The path parameters.
    pub params: Params,
    /// The cookies of the request.
    pub cookies: Cookies,
}

/// Collects, across the groups tried so far, the methods a path would have
/// answered to, so the end of [`dispatch`] can say `405` rather than `404`.
#[derive(Debug, Default)]
pub struct Miss {
    allow: Vec<&'static str>,
}

impl Miss {
    /// The route of `table` that `req` matches (method and path), if any.
    pub fn find(&mut self, req: &Request, table: &[AppRoute]) -> Option<Call> {
        let method = if req.is_head() {
            "GET"
        } else {
            req.method.as_str()
        };
        for route in table {
            let Some(params) = match_pattern(route.pattern, &req.path) else {
                continue;
            };
            if route.method == method {
                return Some(Call {
                    id: route.id,
                    params,
                    cookies: Cookies::parse(req),
                });
            }
            if !self.allow.contains(&route.method) {
                self.allow.push(route.method);
            }
        }
        None
    }
}

/// The base group: the test-only control endpoints.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new("GET", "/app/_counters", "counters", "every counter as JSON"),
    AppRoute::new(
        "POST",
        "/app/_reset",
        "reset",
        "put the state back to its start",
    ),
    AppRoute::new(
        "GET",
        "/app/_state",
        "state",
        "users, orders and the session count",
    ),
    AppRoute::new(
        "GET",
        "/app/_params/{a}/{b}",
        "params",
        "the path parameters and cookies of the request",
    ),
    AppRoute::new(
        "GET",
        "/app/_tenant",
        "tenant",
        "the tenant and user a request names, for the minimiser",
    ),
    AppRoute::new(
        "POST",
        "/app/_tenant",
        "tenant-post",
        "as the GET, a state-changing method",
    ),
];

/// `/app/_tenant`: what the minimiser's tests need, a session cookie and a
/// tenant header both required, and a value that differs every time.
fn tenant(req: &Request, call: &Call) -> (u16, Value) {
    let n = state::bump("tenant_requests");
    let Some(user) = auth::current_user(call) else {
        return (401, json!({ "error": "unauthorized" }));
    };
    let tenant = req.header("x-tenant").map_or_else(String::new, |v| {
        String::from_utf8_lossy(v).trim().to_owned()
    });
    if tenant.is_empty() {
        return (400, json!({ "error": "tenant-required" }));
    }
    (
        200,
        json!({ "tenant": tenant, "user": user.name, "request_id": format!("req-{n}") }),
    )
}

/// Every group's table, in dispatch order. One slot per bone.
#[must_use]
pub fn groups() -> Vec<&'static [AppRoute]> {
    vec![
        // bn-11nm: the control endpoints.
        ROUTES,
        // bn-3gfk: login, logout and the authenticated area.
        auth::ROUTES,
        // bn-1lww: the single-page section.
        spa::ROUTES,
        // bn-3qy7: the IDOR, checkout, act-then-drop and the challenge page.
        super::planted::ROUTES,
        // M5 (notes/m5-layout.md): one line per bone, under its own slot.
        // bn-1pxa: planted passive issues and clean pages.
        super::passive::ROUTES,
        // bn-1pp7: planted active issues and their controls.
        super::active::ROUTES,
        // bn-22hg: the coupon race, jitter and sleeper.
        super::race::ROUTES,
        // bn-3pp4: the bearer area.
        super::bearer::ROUTES,
        // bn-g3fx: cookie-scope fixtures for the CSRF check's memory.
        super::cookie_scope::ROUTES,
        // bn-2ixs: crawl traps.
        super::crawl_traps::ROUTES,
        // M6 (notes/m6-layout.md): app route groups.
        // bn-1h64: Loopback challenge fixtures.
        super::challenge::ROUTES,
        // bn-3pxi: Demo landing and tour targets.
        super::demo::ROUTES,
        // bn-35jk: Fixtures for the third-party validation gaps G5 to G8.
        super::gaps::ROUTES,
        // bn-28z2: pages that name a user.
        super::identity::ROUTES,
        // M6.5 (notes/m6-5-layout.md): fixtures for release 1.1.
        // bn-cr34: API descriptions, hidden inputs and JWT verifiers.
        super::api_docs::ROUTES,
        super::hidden_params::ROUTES,
        super::jwt::ROUTES,
        // bn-2bvs: noise and a redirect for params discover.
        super::hidden_noise::ROUTES,
        // bn-3nsj: forms for the CSRF refresh.
        super::csrf_refresh::ROUTES,
        // bn-3bhm: second-order fixtures (gap G11).
        super::stored::ROUTES,
        // bn-283t: blind fixtures.
        super::blind::ROUTES,
    ]
}

/// The `/app/` routes as text for `--help`: one line per route, test-only ones
/// marked.
#[must_use]
pub fn table_text() -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for r in groups().into_iter().flatten() {
        let _ = write!(out, "  {:4} {}  {}", r.method, r.pattern, r.doc);
        if r.test_only() {
            out.push_str(" [test-only]");
        }
        out.push('\n');
    }
    out
}

/// The route-table rows documented in `source` (a module's own text), each as
/// `METHOD /pattern`, for the unit test that checks a doc table against a
/// `ROUTES` constant.
#[cfg(test)]
pub(crate) fn documented_rows(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|l| l.strip_prefix("//! | `"))
        .filter_map(|l| l.split_once('`').map(|(p, _)| p.to_owned()))
        .filter(|p| p != "Route")
        .collect()
}

/// Serve a request under `/app`.
///
/// # Errors
/// Fails when the transport fails; the caller then drops the connection.
pub async fn dispatch<S>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next>
where
    S: Stream,
{
    let mut miss = Miss::default();
    // bn-11nm: the control endpoints. Not counted: reading a counter must not
    // change it.
    if let Some(call) = miss.find(req, ROUTES) {
        return serve(conn, req, &call).await;
    }

    // Every other `/app/` request is one application request, whatever the
    // group answers (an unknown path included).
    if !is_control_path(&req.path) {
        state::bump("app_requests");
    }

    // bn-3gfk: login, logout and the authenticated area.
    if let Some(call) = miss.find(req, auth::ROUTES) {
        return auth::serve(conn, req, &call).await;
    }

    // bn-1lww: the single-page section.
    if let Some(call) = miss.find(req, spa::ROUTES) {
        return spa::serve(conn, req, &call).await;
    }

    // bn-3qy7: the IDOR, checkout, act-then-drop and the challenge page.
    if let Some(call) = miss.find(req, super::planted::ROUTES) {
        return super::planted::serve(conn, req, &call).await;
    }

    // M5 (notes/m5-layout.md): one block per bone, under its own slot, in the
    // order of `groups`.
    // bn-1pxa: planted passive issues and clean pages.
    if let Some(call) = miss.find(req, super::passive::ROUTES) {
        return super::passive::serve(conn, req, &call).await;
    }

    // bn-1pp7: planted active issues and their controls. bn-nrr8: the
    // section's challenge switch answers first, for every path under it.
    if let Some(out) = super::active::waf_gate(req) {
        let headers: Vec<(&str, &str)> =
            out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        return conn.respond(req, out.status, &headers, &out.body).await;
    }
    if let Some(call) = miss.find(req, super::active::ROUTES) {
        return super::active::serve(conn, req, &call).await;
    }

    // bn-22hg: the coupon race, jitter and sleeper.
    if let Some(call) = miss.find(req, super::race::ROUTES) {
        return super::race::serve(conn, req, &call).await;
    }

    // bn-3pp4: the bearer area.
    if let Some(call) = miss.find(req, super::bearer::ROUTES) {
        return super::bearer::serve(conn, req, &call).await;
    }

    // bn-2ixs: crawl traps.
    if let Some(call) = miss.find(req, super::crawl_traps::ROUTES) {
        return super::crawl_traps::serve(conn, req, &call).await;
    }

    // bn-g3fx: cookie-scope fixtures for the CSRF check's memory.
    if let Some(call) = miss.find(req, super::cookie_scope::ROUTES) {
        return super::cookie_scope::serve(conn, req, &call).await;
    }

    // M6 (notes/m6-layout.md): app route dispatch in group order.
    // bn-1h64: Loopback challenge fixtures.
    if let Some(call) = miss.find(req, super::challenge::ROUTES) {
        return super::challenge::serve(conn, req, &call).await;
    }
    // bn-3pxi: Demo landing and tour targets.
    if let Some(call) = miss.find(req, super::demo::ROUTES) {
        return super::demo::serve(conn, req, &call).await;
    }
    // bn-35jk: Fixtures for the third-party validation gaps G5 to G8.
    if let Some(call) = miss.find(req, super::gaps::ROUTES) {
        return super::gaps::serve(conn, req, &call).await;
    }
    // bn-28z2: pages that name a user.
    if let Some(call) = miss.find(req, super::identity::ROUTES) {
        return super::identity::serve(conn, req, &call).await;
    }

    // M6.5 (notes/m6-5-layout.md): fixtures for release 1.1, in group order.
    // bn-cr34: API descriptions, hidden inputs and JWT verifiers.
    if let Some(call) = miss.find(req, super::api_docs::ROUTES) {
        return super::api_docs::serve(conn, req, &call).await;
    }
    if let Some(call) = miss.find(req, super::hidden_params::ROUTES) {
        return super::hidden_params::serve(conn, req, &call).await;
    }
    if let Some(call) = miss.find(req, super::jwt::ROUTES) {
        return super::jwt::serve(conn, req, &call).await;
    }
    // bn-2bvs: noise and a redirect for params discover.
    if let Some(call) = miss.find(req, super::hidden_noise::ROUTES) {
        return super::hidden_noise::serve(conn, req, &call).await;
    }
    // bn-3nsj: forms for the CSRF refresh.
    if let Some(call) = miss.find(req, super::csrf_refresh::ROUTES) {
        return super::csrf_refresh::serve(conn, req, &call).await;
    }
    // bn-3bhm: second-order fixtures (gap G11).
    if let Some(call) = miss.find(req, super::stored::ROUTES) {
        return super::stored::serve(conn, req, &call).await;
    }
    // bn-283t: blind fixtures.
    if let Some(call) = miss.find(req, super::blind::ROUTES) {
        return super::blind::serve(conn, req, &call).await;
    }

    if miss.allow.is_empty() {
        return conn.respond(req, 404, &[TEXT], b"not found\n").await;
    }
    let allow = miss.allow.join(", ");
    conn.respond(
        req,
        405,
        &[TEXT, ("Allow", allow.as_str())],
        b"method not allowed\n",
    )
    .await
}

/// The base group's handlers.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let body: Value = match call.id {
        "counters" => json!({ "counters": state::with(|s| s.counters_json()) }),
        "reset" => {
            conn.read_body(req, true).await?;
            state::reset();
            json!({ "reset": true })
        }
        "state" => state::with(|s| s.summary_json()),
        "params" => json!({
            "params": call.params.iter().map(|(n, v)| (n.to_owned(), json!(v))).collect::<serde_json::Map<_, _>>(),
            "cookies": call.cookies.iter().map(|(n, v)| json!([n, v])).collect::<Vec<_>>(),
        }),
        "tenant" | "tenant-post" => {
            if call.id == "tenant-post" {
                conn.read_body(req, true).await?;
            }
            let (status, body) = tenant(req, call);
            return conn
                .respond(req, status, &[JSON], body.to_string().as_bytes())
                .await;
        }
        _ => return conn.respond(req, 500, &[TEXT], b"unrouted\n").await,
    };
    conn.respond(req, 200, &[JSON], body.to_string().as_bytes())
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("router.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn control_routes_are_the_test_only_ones() {
        for r in ROUTES {
            assert!(r.test_only(), "{}", r.pattern);
        }
        assert!(!AppRoute::new("GET", "/app/login", "x", "").test_only());
        assert!(!is_control_path("/app/"));
        assert!(is_control_path("/app/_reset"));
    }

    #[test]
    fn every_group_pattern_is_under_app_and_unique() {
        let all: Vec<&AppRoute> = groups().into_iter().flatten().collect();
        for (i, r) in all.iter().enumerate() {
            assert!(r.pattern.starts_with("/app/"), "{}", r.pattern);
            assert!(
                all[i + 1..]
                    .iter()
                    .all(|o| (o.method, o.pattern) != (r.method, r.pattern)),
                "{} {}",
                r.method,
                r.pattern
            );
        }
    }

    #[test]
    fn patterns_capture_one_segment() {
        let p = match_pattern("/app/api/orders/{id}", "/app/api/orders/1001").expect("match");
        assert_eq!(p.get("id"), Some("1001"));
        assert_eq!(p.get_u64("id"), Some(1001));
        let p = match_pattern("/a/{x}/b/{y}", "/a/1/b/two").expect("match");
        assert_eq!(p.iter().collect::<Vec<_>>(), [("x", "1"), ("y", "two")]);
        assert_eq!(p.get_u64("y"), None);
        for no in [
            "/app/api/orders",
            "/app/api/orders/",
            "/app/api/orders/1/2",
            "/app/api/order/1",
            "/app/api/orders/1/",
        ] {
            assert!(match_pattern("/app/api/orders/{id}", no).is_none(), "{no}");
        }
        // Exact patterns have no parameters; a `%` is taken as it is.
        assert_eq!(match_pattern("/app/x", "/app/x"), Some(Params::default()));
        let p = match_pattern("/app/{id}", "/app/a%2Fb").expect("match");
        assert_eq!(p.get("id"), Some("a%2Fb"));
    }

    fn request(head: &str) -> Request {
        let raw = format!("GET /app/x HTTP/1.1\r\nHost: h\r\n{head}\r\n");
        Request::parse(raw.as_bytes())
            .expect("parse")
            .expect("whole")
            .0
    }

    #[test]
    fn cookies_are_parsed() {
        let req = request(
            "Cookie: session=sess-0001; theme=\"dark\"; junk; =x;  a = b \r\nCookie: second=2; session=again\r\n",
        );
        let c = Cookies::parse(&req);
        assert_eq!(c.get("session"), Some("sess-0001"), "first wins");
        assert_eq!(c.get("theme"), Some("dark"));
        assert_eq!(c.get("a"), Some("b"));
        assert_eq!(c.get("second"), Some("2"));
        assert_eq!(c.get("junk"), None);
        assert_eq!(c.iter().count(), 5);
        assert_eq!(Cookies::parse(&request("")).iter().count(), 0);
    }

    #[test]
    fn cookies_are_bounded() {
        let many = (0..MAX_COOKIES * 2)
            .map(|i| format!("c{i}=v"))
            .collect::<Vec<_>>()
            .join("; ");
        let c = Cookies::parse(&request(&format!("Cookie: {many}\r\n")));
        assert_eq!(c.iter().count(), MAX_COOKIES);
    }

    #[test]
    fn set_cookie_values() {
        assert_eq!(
            set_cookie("session", "sess-0001"),
            "session=sess-0001; Path=/; HttpOnly; SameSite=Lax"
        );
        assert!(clear_cookie("session").contains("Max-Age=0"));
    }

    #[test]
    fn miss_remembers_methods_across_groups() {
        let req = request("");
        let mut miss = Miss::default();
        let table = [
            AppRoute::new("POST", "/app/x", "a", ""),
            AppRoute::new("PUT", "/app/x", "b", ""),
        ];
        assert!(miss.find(&req, &table).is_none());
        assert_eq!(miss.allow, ["POST", "PUT"]);
        let table = [AppRoute::new("GET", "/app/x", "c", "")];
        assert_eq!(miss.find(&req, &table).map(|c| c.id), Some("c"));
    }
}
