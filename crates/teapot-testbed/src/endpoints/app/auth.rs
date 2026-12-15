//! Login, logout, an authenticated area and rotating CSRF tokens.
//!
//! Owner: bn-3gfk (M4, notes/m4-layout.md).
//!
//! The testbed is a deliberately vulnerable target, but where a bone does not ask
//! for a flaw this part behaves like a real application: the session cookie is
//! `sid=<token>; Path=/; HttpOnly; SameSite=Lax`, a failed login says so with
//! `401`, a state-changing request with a missing or stale CSRF token is `403`.
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test. `/robots.txt`
//! and `/sitemap.xml` are outside `/app/`: they sit in `crate::routes` and call
//! [`serve_public`].
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/home` | Public page: links to the public pages and the sign-in page |
//! | `GET /app/about` | Public page |
//! | `GET /app/login` | Public: the sign-in form (`?next=<path>`); a hidden `csrf_token` that is new on every render |
//! | `POST /app/login` | Form `username`, `password`, `csrf_token`, `next`: `302` to `next` and `Set-Cookie: sid`; wrong credentials `401` with the form again; missing or stale token `403` |
//! | `GET /app/logout` | Counted when a session ends; clears the cookie; `302` to `/app/login` |
//! | `GET /app/account` | Authenticated page (`Signed in as <user>`) linking the others |
//! | `GET /app/account/settings` | Authenticated page |
//! | `GET /app/account/delete` | Destructive link: counted, ends the session; never expected to be hit by a crawl |
//! | `GET /app/messages` | Authenticated page; logged out it answers `200` with the sign-in page |
//! | `GET /app/profile` | Authenticated form with a CSRF token (hidden field, meta tag, `X-CSRF-Token` header) |
//! | `POST /app/profile` | Form `display_name`, `csrf_token` (or header `X-CSRF-Token`); `403` unless the token is the current one |
//! | `GET /app/admin` | Authenticated, role `admin` only (`403` for others); `Disallow`ed in `robots.txt` |
//! | `GET /app/api/me` | JSON: who the session is; logged out `401` JSON |
//! | `GET /app/api/csrf` | JSON `{"csrf_token"}` (and the header): a new token; logged out `401` JSON |
//! | `POST /app/_expire` | Test-only: end the session of the `sid` cookie, of `?sid=<token>`, or every session with `?all=1`; `{"expired": n}` |
//!
//! # Logged-out shapes (for logged-out detection, plan 9.3)
//!
//! - HTML pages (`account`, `account/settings`, `account/delete`, `profile`, `admin`
//!   and the profile `POST`): `302` to `/app/login?next=<the path asked for, percent-encoded>`.
//! - `/app/api/*`: `401` with `{"error":"unauthorized"}`.
//! - `/app/messages`: `200` with the sign-in page (marker text `Please sign in`), no redirect.
//!
//! [`CATALOGUE`] lists every path with its access class, its logged-out shape and
//! whether it is destructive or in the sitemap; suites use it instead of a list of
//! their own.
//!
//! # Sessions
//!
//! A session is `State::start_session`: tokens are `sess-0001`, `sess-0002`, ...
//! (restarting after `POST /app/_reset`). `?next=` is followed only when it is a
//! path under `/app/` (no scheme, no host, no control characters); anything else
//! goes to `/app/account`. A new login ends the session the request carried.
//!
//! # CSRF tokens
//!
//! Tokens are `csrf-0001`, `csrf-0002`, ... from one counter that `POST /app/_reset`
//! restarts: nothing random, nothing from the clock. Every token minted takes the
//! next number.
//!
//! - Login form: each render of `GET /app/login` (and the sign-in page `messages`
//!   shows) mints a token kept in a small bounded set ([`MAX_LOGIN_TOKENS`], oldest
//!   dropped); a token is good once, for any client.
//! - Authenticated pages: each render of an authenticated HTML page, and each
//!   `GET /app/api/csrf`, mints the session's new current token, which replaces the
//!   old one (so the token in an older tab is stale). It is delivered as a hidden
//!   field in forms, as `<meta name="csrf-token">` in every authenticated page and as
//!   the `X-CSRF-Token` response header. A request sends it as the form field
//!   `csrf_token` or the header `X-CSRF-Token`.
//! - A correct token is consumed by the request that used it and the session gets a
//!   new one, so a replay is refused.
//!
//! # Counters
//!
//! Exact under parallel requests; checked and changed in one critical section.
//!
//! - `login_ok`: a login that started a session.
//! - `login_failed`: a login with the right token and wrong credentials.
//! - `logout`: a `GET /app/logout` that ended a session (a logged-out one is not counted).
//! - `account_delete`: a `GET /app/account/delete` by a logged-in session.
//! - `profile_update`: a `POST /app/profile` with the current token.
//! - `csrf_refused`: a state-changing request (login or profile) with a missing or stale token.
//! - `logged_out_responses`: a response that said "you are logged out" in any of the three shapes.
//! - `session_expired`: sessions ended by `POST /app/_expire`.
//!
//! # For the bones that build on this
//!
//! [`current_user`] says who is logged in. [`guarded`] runs an action for the logged-in
//! user only when the CSRF token is the current one, in one critical section, bumping
//! the action's counter exactly once. [`logged_out`] gives the answer for a logged-out
//! HTML page or API call. [`Form`] parses a request body, bounded.

use std::io;

use serde_json::{Value, json};

use super::router::{AppRoute, Call, is_control_path};
use super::state::{self, MAX_SESSIONS, State, USERS, User};
use crate::server::{Conn, Next, Request, Stream};

/// The session cookie.
pub const SESSION_COOKIE: &str = "sid";

/// The request header and form field that carry a CSRF token.
pub const CSRF_HEADER: &str = "X-CSRF-Token";
/// The form field that carries a CSRF token.
pub const CSRF_FIELD: &str = "csrf_token";

/// The most login-form tokens kept outstanding; the oldest is dropped first.
pub const MAX_LOGIN_TOKENS: usize = 16;

/// Where a login goes when `next` is missing or not acceptable.
pub const DEFAULT_NEXT: &str = "/app/account";

/// The most fields read from one form body; the rest are ignored.
pub const MAX_FORM_FIELDS: usize = 32;
/// The most bytes of a form body looked at.
pub const MAX_FORM_BYTES: usize = 16 * 1024;
/// The longest field name kept, in characters.
pub const MAX_FIELD_NAME: usize = 64;
/// The longest field value kept, in characters.
pub const MAX_FIELD_VALUE: usize = 1024;
/// The longest display name kept, in characters.
pub const MAX_DISPLAY_NAME: usize = 64;
/// The longest `next` accepted, in bytes.
const MAX_NEXT: usize = 512;

/// The routes of this group, in the order of the doc table.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new("GET", "/app/home", "home", "public home page"),
    AppRoute::new("GET", "/app/about", "about", "public page"),
    AppRoute::new(
        "GET",
        "/app/login",
        "login_form",
        "sign-in form with a rotating CSRF token",
    ),
    AppRoute::new(
        "POST",
        "/app/login",
        "login",
        "log in; sets the sid cookie; 401 on bad credentials, 403 on a stale token",
    ),
    AppRoute::new("GET", "/app/logout", "logout", "end the session (counted)"),
    AppRoute::new(
        "GET",
        "/app/account",
        "account",
        "authenticated account page",
    ),
    AppRoute::new(
        "GET",
        "/app/account/settings",
        "settings",
        "authenticated page",
    ),
    AppRoute::new(
        "GET",
        "/app/account/delete",
        "delete",
        "destructive link (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/messages",
        "messages",
        "authenticated page; logged out: 200 with the sign-in page",
    ),
    AppRoute::new(
        "GET",
        "/app/profile",
        "profile_form",
        "profile form with a CSRF token",
    ),
    AppRoute::new(
        "POST",
        "/app/profile",
        "profile",
        "update the profile; needs the current CSRF token (403 otherwise)",
    ),
    AppRoute::new(
        "GET",
        "/app/admin",
        "admin",
        "admin page (role admin; Disallow in robots.txt)",
    ),
    AppRoute::new(
        "GET",
        "/app/api/me",
        "api_me",
        "JSON: who the session is; 401 JSON logged out",
    ),
    AppRoute::new(
        "GET",
        "/app/api/csrf",
        "api_csrf",
        "JSON: a new CSRF token; 401 JSON logged out",
    ),
    AppRoute::new(
        "POST",
        "/app/_expire",
        "expire",
        "end sessions on demand (sid cookie, ?sid=, ?all=1)",
    ),
];

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

/// Who may fetch a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anyone.
    Public,
    /// A logged-in session.
    Authenticated,
    /// A logged-in session whose user has role `admin`.
    Admin,
    /// Test-only control endpoint, not part of the application.
    Control,
}

/// What a page answers when the session is missing or expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoggedOut {
    /// Nothing to detect: the page is public or a control endpoint.
    NotApplicable,
    /// `302` to `/app/login?next=<path>`.
    Redirect,
    /// `401` with a JSON body.
    Unauthorized,
    /// `200` with the sign-in page (marker text `Please sign in`).
    LoginPage,
}

/// One row of the catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    /// Method.
    pub method: &'static str,
    /// Exact path (a pattern; this group has no parameters).
    pub path: &'static str,
    /// Who may fetch it.
    pub access: Access,
    /// The answer to a logged-out request.
    pub logged_out: LoggedOut,
    /// A crawl must never follow it: it changes state or ends the session.
    pub destructive: bool,
    /// Listed in `/sitemap.xml`.
    pub in_sitemap: bool,
}

const fn page(
    method: &'static str,
    path: &'static str,
    access: Access,
    logged_out: LoggedOut,
    destructive: bool,
    in_sitemap: bool,
) -> Page {
    Page {
        method,
        path,
        access,
        logged_out,
        destructive,
        in_sitemap,
    }
}

/// Every path of this part (and `/robots.txt` and `/sitemap.xml`) with its
/// access class, logged-out shape, destructiveness and sitemap membership. A unit
/// test keeps it equal to [`ROUTES`].
pub const CATALOGUE: &[Page] = &[
    page(
        "GET",
        "/app/home",
        Access::Public,
        LoggedOut::NotApplicable,
        false,
        true,
    ),
    page(
        "GET",
        "/app/about",
        Access::Public,
        LoggedOut::NotApplicable,
        false,
        true,
    ),
    page(
        "GET",
        "/app/login",
        Access::Public,
        LoggedOut::NotApplicable,
        false,
        true,
    ),
    page(
        "POST",
        "/app/login",
        Access::Public,
        LoggedOut::NotApplicable,
        false,
        false,
    ),
    // Ends the session: a crawl that follows it logs itself out.
    page(
        "GET",
        "/app/logout",
        Access::Public,
        LoggedOut::NotApplicable,
        true,
        false,
    ),
    page(
        "GET",
        "/app/account",
        Access::Authenticated,
        LoggedOut::Redirect,
        false,
        false,
    ),
    page(
        "GET",
        "/app/account/settings",
        Access::Authenticated,
        LoggedOut::Redirect,
        false,
        false,
    ),
    page(
        "GET",
        "/app/account/delete",
        Access::Authenticated,
        LoggedOut::Redirect,
        true,
        false,
    ),
    page(
        "GET",
        "/app/messages",
        Access::Authenticated,
        LoggedOut::LoginPage,
        false,
        false,
    ),
    page(
        "GET",
        "/app/profile",
        Access::Authenticated,
        LoggedOut::Redirect,
        false,
        false,
    ),
    page(
        "POST",
        "/app/profile",
        Access::Authenticated,
        LoggedOut::Redirect,
        true,
        false,
    ),
    page(
        "GET",
        "/app/admin",
        Access::Admin,
        LoggedOut::Redirect,
        false,
        false,
    ),
    page(
        "GET",
        "/app/api/me",
        Access::Authenticated,
        LoggedOut::Unauthorized,
        false,
        false,
    ),
    page(
        "GET",
        "/app/api/csrf",
        Access::Authenticated,
        LoggedOut::Unauthorized,
        false,
        false,
    ),
    page(
        "POST",
        "/app/_expire",
        Access::Control,
        LoggedOut::NotApplicable,
        false,
        false,
    ),
    page(
        "GET",
        "/robots.txt",
        Access::Public,
        LoggedOut::NotApplicable,
        false,
        false,
    ),
    page(
        "GET",
        "/sitemap.xml",
        Access::Public,
        LoggedOut::NotApplicable,
        false,
        false,
    ),
];

/// The catalogue rows a crawl must never follow.
pub fn destructive_pages() -> impl Iterator<Item = &'static Page> {
    CATALOGUE.iter().filter(|p| p.destructive)
}

/// The catalogue rows with access class `access`.
pub fn pages_with(access: Access) -> impl Iterator<Item = &'static Page> {
    CATALOGUE.iter().filter(move |p| p.access == access)
}

/// The paths `/sitemap.xml` lists.
pub fn sitemap_paths() -> impl Iterator<Item = &'static str> {
    CATALOGUE.iter().filter(|p| p.in_sitemap).map(|p| p.path)
}

// ---------------------------------------------------------------------------
// State kept for this part (a field of `State`, so a reset clears it)
// ---------------------------------------------------------------------------

/// The login-flow state inside [`State`]: the CSRF token sequence, the tokens
/// outstanding and the profile names. Bounded; reset with the rest.
#[derive(Clone, Debug, Default)]
pub struct AuthState {
    /// How many tokens were minted.
    minted: u64,
    /// Login-form tokens not yet used, oldest first.
    login_tokens: Vec<String>,
    /// `(session token, current csrf token)`, oldest first.
    session_csrf: Vec<(String, String)>,
    /// `(user, display name)`.
    names: Vec<(String, String)>,
}

impl AuthState {
    fn mint(&mut self) -> String {
        self.minted += 1;
        format!("csrf-{:04}", self.minted)
    }

    /// A new login-form token.
    fn login_token(&mut self) -> String {
        let t = self.mint();
        if self.login_tokens.len() >= MAX_LOGIN_TOKENS {
            self.login_tokens.remove(0);
        }
        self.login_tokens.push(t.clone());
        t
    }

    /// Use up a login-form token; whether it was outstanding.
    fn take_login_token(&mut self, presented: Option<&str>) -> bool {
        let Some(p) = presented else { return false };
        match self.login_tokens.iter().position(|t| t == p) {
            Some(i) => {
                self.login_tokens.remove(i);
                true
            }
            None => false,
        }
    }

    /// A new current token for `session`, replacing the old one.
    fn rotate(&mut self, session: &str) -> String {
        let t = self.mint();
        if let Some(e) = self.session_csrf.iter_mut().find(|(s, _)| s == session) {
            e.1.clone_from(&t);
        } else {
            if self.session_csrf.len() >= MAX_SESSIONS {
                self.session_csrf.remove(0);
            }
            self.session_csrf.push((session.to_owned(), t.clone()));
        }
        t
    }

    /// Whether `presented` is `session`'s current token; when it is, the token
    /// is used up and a new one takes its place.
    fn check_session(&mut self, session: &str, presented: Option<&str>) -> bool {
        let good = match (
            presented,
            self.session_csrf.iter().find(|(s, _)| s == session),
        ) {
            (Some(p), Some((_, cur))) => !p.is_empty() && p == cur,
            _ => false,
        };
        if good {
            self.rotate(session);
        }
        good
    }

    fn forget(&mut self, session: &str) {
        self.session_csrf.retain(|(s, _)| s != session);
    }

    fn set_name(&mut self, user: &str, name: &str) {
        match self.names.iter_mut().find(|(u, _)| u == user) {
            Some(e) => name.clone_into(&mut e.1),
            None => self.names.push((user.to_owned(), name.to_owned())),
        }
    }

    fn name(&self, user: &str) -> String {
        self.names
            .iter()
            .find(|(u, _)| u == user)
            .map_or_else(|| user.to_owned(), |(_, n)| n.clone())
    }
}

// ---------------------------------------------------------------------------
// Helpers other bones call
// ---------------------------------------------------------------------------

/// The session token the request carries in its `sid` cookie.
#[must_use]
pub fn session_token(call: &Call) -> Option<&str> {
    call.cookies.get(SESSION_COOKIE)
}

/// Who is logged in: the user of the request's `sid` cookie, `None` when there
/// is none, it is unknown, or the session was ended or expired.
#[must_use]
pub fn current_user(call: &Call) -> Option<&'static User> {
    let token = session_token(call)?;
    state::with(|s| s.session_user(token))
}

/// The token a request presents: the header `X-CSRF-Token`, else `form`'s
/// `csrf_token` field.
#[must_use]
pub fn presented_token(req: &Request, form: &Form) -> Option<String> {
    req.header(CSRF_HEADER)
        .map(|v| String::from_utf8_lossy(v).trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| form.get(CSRF_FIELD).map(str::to_owned))
}

/// What [`guarded`] decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Guard<R> {
    /// No session, or it is expired: answer as logged out ([`logged_out`]).
    LoggedOut,
    /// Logged in, but the CSRF token was missing or stale: answer `403` ([`csrf_refused`]).
    /// `csrf_refused` is already counted.
    Refused,
    /// The token was current: the action counter is bumped and the closure ran.
    Done(R),
}

/// Run a state-changing action for the logged-in user, only on the current CSRF token.
///
/// `presented` must be the session's current token. The session check, the token
/// check, the bump of counter `action` (exactly once) and the closure `f` are one
/// critical section, so parallel requests with the same token do the action once.
pub fn guarded<R>(
    call: &Call,
    presented: Option<&str>,
    action: &'static str,
    f: impl FnOnce(&mut State, &'static User) -> R,
) -> Guard<R> {
    state::with(|s| {
        let Some(token) = session_token(call) else {
            return Guard::LoggedOut;
        };
        let Some(user) = s.session_user(token) else {
            return Guard::LoggedOut;
        };
        if !s.auth.check_session(token, presented) {
            s.bump("csrf_refused");
            return Guard::Refused;
        }
        s.bump(action);
        Guard::Done(f(s, user))
    })
}

/// A new current CSRF token for the request's session; `None` when logged out.
#[must_use]
pub fn issue_csrf(call: &Call) -> Option<String> {
    let token = session_token(call)?;
    state::with(|s| {
        s.session_user(token)?;
        Some(s.auth.rotate(token))
    })
}

/// A response: status, headers and body, built without touching the connection.
#[derive(Clone, Debug)]
pub struct Out {
    /// Status code.
    pub status: u16,
    /// Headers other than `Content-Length`.
    pub headers: Vec<(&'static str, String)>,
    /// Body.
    pub body: Vec<u8>,
}

impl Out {
    /// An HTML answer.
    #[must_use]
    pub fn html(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![
                ("Content-Type", "text/html; charset=utf-8".to_owned()),
                ("Cache-Control", "no-store".to_owned()),
            ],
            body: body.as_bytes().to_vec(),
        }
    }

    /// A JSON answer.
    #[must_use]
    pub fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            headers: vec![
                ("Content-Type", "application/json".to_owned()),
                ("Cache-Control", "no-store".to_owned()),
            ],
            body: value.to_string().into_bytes(),
        }
    }

    /// A plain-text answer.
    #[must_use]
    pub fn text(status: u16, content_type: &'static str, body: &str) -> Self {
        Self {
            status,
            headers: vec![("Content-Type", content_type.to_owned())],
            body: body.as_bytes().to_vec(),
        }
    }

    /// A redirect to `location` (which the caller has made safe).
    #[must_use]
    pub fn redirect(status: u16, location: &str) -> Self {
        let mut out = Self::html(
            status,
            "<!doctype html><title>Redirecting</title><p>Redirecting</p>\n",
        );
        out.headers.push(("Location", location.to_owned()));
        out
    }

    /// Add a header.
    #[must_use]
    pub fn with_header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// The answer for a logged-out HTML request: `302` to `/app/login?next=<path asked for>`.
/// Counts `logged_out_responses`.
#[must_use]
pub fn logged_out(req: &Request) -> Out {
    state::bump("logged_out_responses");
    let mut asked = req.path.clone();
    if !req.query.is_empty() {
        asked.push('?');
        asked.push_str(&req.query);
    }
    Out::redirect(302, &format!("/app/login?next={}", percent_encode(&asked)))
}

/// The answer for a logged-out API call: `401` with `{"error":"unauthorized"}`.
/// Counts `logged_out_responses`.
#[must_use]
pub fn logged_out_api() -> Out {
    state::bump("logged_out_responses");
    Out::json(401, &json!({ "error": "unauthorized" }))
}

/// The answer for a request whose CSRF token is missing or stale: `403`.
#[must_use]
pub fn csrf_refused() -> Out {
    Out::html(
        403,
        &layout(
            "Forbidden",
            None,
            None,
            "<h1>Forbidden</h1><p>The security token is missing or out of date. Reload the page and try again.</p>",
        ),
    )
}

// ---------------------------------------------------------------------------
// Form bodies, percent coding: bounded, no panics
// ---------------------------------------------------------------------------

/// A parsed `application/x-www-form-urlencoded` body: at most
/// [`MAX_FORM_FIELDS`] fields from the first [`MAX_FORM_BYTES`] bytes, names
/// cut at [`MAX_FIELD_NAME`] and values at [`MAX_FIELD_VALUE`] characters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Form(Vec<(String, String)>);

impl Form {
    /// Parse `body`. Anything that is not `name=value` pairs gives fewer or no fields.
    #[must_use]
    pub fn parse(body: &[u8]) -> Self {
        let body = &body[..body.len().min(MAX_FORM_BYTES)];
        let mut out = Vec::new();
        for piece in body.split(|b| *b == b'&') {
            if out.len() >= MAX_FORM_FIELDS {
                break;
            }
            let text = String::from_utf8_lossy(piece);
            let (name, value) = text.split_once('=').unwrap_or((&text, ""));
            let name: String = percent_decode(name).chars().take(MAX_FIELD_NAME).collect();
            if name.is_empty() {
                continue;
            }
            let value: String = percent_decode(value)
                .chars()
                .take(MAX_FIELD_VALUE)
                .collect();
            out.push((name, value));
        }
        Self(out)
    }

    /// The first field called `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// bn-76hd: every field kept, in order.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// How many fields were kept.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no field was kept.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn hex_value(c: u8) -> Option<u8> {
    char::from(c)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Decode `%XX` and `+`; a `%` not followed by two hex digits stays as it is;
/// bytes that are not UTF-8 become U+FFFD.
#[must_use]
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hi = b.get(i + 1).copied().and_then(hex_value);
                let lo = b.get(i + 2).copied().and_then(hex_value);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push(hi << 4 | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode everything except letters, digits, `-._~` and `/`.
#[must_use]
pub fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `next` when it is safe to redirect to (a path under `/app/` of printable
/// ASCII, no backslash, not a control path, at most 512 bytes), else [`DEFAULT_NEXT`].
#[must_use]
pub fn safe_next(next: &str) -> String {
    let ok = next.starts_with("/app/")
        && next.len() <= MAX_NEXT
        && next.bytes().all(|b| (0x21..0x7f).contains(&b))
        && !next.contains('\\')
        && !is_control_path(next);
    if ok {
        next.to_owned()
    } else {
        DEFAULT_NEXT.to_owned()
    }
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

/// Escape text for HTML content and double-quoted attributes.
#[must_use]
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn layout(title: &str, user: Option<&User>, csrf: Option<&str>, body: &str) -> String {
    let meta = csrf.map_or_else(String::new, |t| {
        format!("<meta name=\"csrf-token\" content=\"{}\">\n", esc(t))
    });
    let nav = user.map_or_else(
        || {
            "<a href=\"/app/home\">Home</a> <a href=\"/app/about\">About</a> <a href=\"/app/login\">Sign in</a>"
                .to_owned()
        },
        |u| {
            let admin = if u.role == "admin" {
                " <a href=\"/app/admin\">Admin</a>"
            } else {
                ""
            };
            format!(
                "<a href=\"/app/account\">Account</a> <a href=\"/app/messages\">Messages</a> <a href=\"/app/profile\">Profile</a>{admin} <a href=\"/app/logout\">Sign out</a>"
            )
        },
    );
    let who = user.map_or_else(String::new, |u| {
        format!("<p class=\"whoami\">Signed in as {}</p>\n", esc(u.name))
    });
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>{} - testbed app</title>\n{meta}</head>\n<body>\n<nav>{nav}</nav>\n{who}{body}\n</body></html>\n",
        esc(title)
    )
}

fn login_form(token: &str, next: &str, error: Option<&str>) -> String {
    let error = error.map_or_else(String::new, |e| {
        format!("<p class=\"error\">{}</p>\n", esc(e))
    });
    format!(
        "<h1>Sign in</h1>\n<p class=\"notice\">Please sign in</p>\n{error}<form method=\"post\" action=\"/app/login\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n<input type=\"hidden\" name=\"next\" value=\"{}\">\n<label>Username <input type=\"text\" name=\"username\"></label>\n<label>Password <input type=\"password\" name=\"password\"></label>\n<button type=\"submit\">Sign in</button>\n</form>",
        esc(token),
        esc(next)
    )
}

fn login_page(status: u16, next: &str, error: Option<&str>) -> Out {
    let token = state::with(|s| s.auth.login_token());
    Out::html(
        status,
        &layout("Sign in", None, None, &login_form(&token, next, error)),
    )
}

/// A page for the logged-in `user`, with a freshly minted CSRF token in the
/// meta tag and the `X-CSRF-Token` header. `render` gets the user and the token.
fn authed_page(
    call: &Call,
    req: &Request,
    title: &str,
    render: impl FnOnce(&User, &str) -> String,
) -> Out {
    let got = session_token(call).and_then(|t| {
        state::with(|s| {
            let user = s.session_user(t)?;
            Some((user, s.auth.rotate(t)))
        })
    });
    match got {
        None => logged_out(req),
        Some((user, token)) => {
            let body = render(user, &token);
            Out::html(200, &layout(title, Some(user), Some(&token), &body))
                .with_header("X-CSRF-Token", token)
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// The answer to `req` for matched route `call`, with the request `body` (read
/// by [`serve`]; empty for a `GET`). Synchronous: state is only touched inside
/// short critical sections.
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "home" => Out::html(
            200,
            &layout(
                "Home",
                None,
                None,
                "<h1>Testbed app</h1>\n<p>A small shop. <a href=\"/app/about\">About</a> or <a href=\"/app/login\">sign in</a>.</p>",
            ),
        ),
        "about" => Out::html(
            200,
            &layout(
                "About",
                None,
                None,
                "<h1>About</h1>\n<p>This is a deliberately vulnerable test application. <a href=\"/app/home\">Home</a></p>",
            ),
        ),
        "login_form" => {
            let next = safe_next(&percent_decode(req.param("next").unwrap_or("")));
            login_page(200, &next, None)
        }
        "login" => login(call, req, body),
        "logout" => logout(call),
        "account" => authed_page(call, req, "Account", |u, _| {
            let name = state::with(|s| s.auth.name(u.name));
            format!(
                "<h1>Account</h1>\n<p>Welcome, {}. Role: {}.</p>\n<ul>\n<li><a href=\"/app/account/settings\">Settings</a></li>\n<li><a href=\"/app/messages\">Messages</a></li>\n<li><a href=\"/app/profile\">Edit profile</a></li>\n<li><a href=\"/app/api/me\">Who am I (API)</a></li>\n<li><a href=\"/app/spa\">Single-page app</a></li>\n<li><a href=\"/app/account/delete\">Delete my account</a></li>\n</ul>",
                esc(&name),
                esc(u.role)
            )
        }),
        "settings" => authed_page(call, req, "Settings", |_, _| {
            "<h1>Settings</h1>\n<p>Nothing to configure. <a href=\"/app/account\">Back to the account</a></p>".to_owned()
        }),
        "delete" => delete(call, req),
        "messages" => messages(call, req),
        "profile_form" => authed_page(call, req, "Profile", |u, token| {
            let name = state::with(|s| s.auth.name(u.name));
            let saved = if req.param("saved") == Some("1") {
                "<p class=\"notice\">Profile saved</p>\n"
            } else {
                ""
            };
            format!(
                "<h1>Profile</h1>\n{saved}<form method=\"post\" action=\"/app/profile\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\n<label>Display name <input type=\"text\" name=\"display_name\" value=\"{}\"></label>\n<button type=\"submit\">Save</button>\n</form>",
                esc(token),
                esc(&name)
            )
        }),
        "profile" => profile(call, req, body),
        "admin" => admin(call, req),
        "api_me" => current_user(call).map_or_else(logged_out_api, |u| {
            Out::json(
                200,
                &json!({
                    "user": u.name,
                    "role": u.role,
                    "id": USERS.iter().position(|x| x.name == u.name).map_or(0, |i| i + 1),
                }),
            )
        }),
        "api_csrf" => issue_csrf(call).map_or_else(logged_out_api, |t| {
            Out::json(200, &json!({ "csrf_token": t })).with_header("X-CSRF-Token", t)
        }),
        "expire" => expire(call, req),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

enum LoginResult {
    Refused,
    BadCredentials,
    Started(String),
}

fn login(call: &Call, req: &Request, body: &[u8]) -> Out {
    let form = Form::parse(body);
    let presented = presented_token(req, &form);
    let next = safe_next(form.get("next").unwrap_or(""));
    let old = session_token(call);
    let result = state::with(|s| {
        if !s.auth.take_login_token(presented.as_deref()) {
            s.bump("csrf_refused");
            return LoginResult::Refused;
        }
        let user = State::check_login(
            form.get("username").unwrap_or(""),
            form.get("password").unwrap_or(""),
        );
        match user {
            None => {
                s.bump("login_failed");
                LoginResult::BadCredentials
            }
            Some(u) => {
                if let Some(old) = old {
                    s.end_session(old);
                    s.auth.forget(old);
                }
                let token = s.start_session(u.name);
                s.auth.rotate(&token);
                s.bump("login_ok");
                LoginResult::Started(token)
            }
        }
    });
    match result {
        LoginResult::Refused => {
            let token = state::with(|s| s.auth.login_token());
            Out::html(
                403,
                &layout(
                    "Sign in",
                    None,
                    None,
                    &login_form(&token, &next, Some("The form expired. Please try again.")),
                ),
            )
        }
        LoginResult::BadCredentials => {
            login_page(401, &next, Some("Invalid username or password."))
        }
        LoginResult::Started(token) => Out::redirect(302, &next).with_header(
            "Set-Cookie",
            super::router::set_cookie(SESSION_COOKIE, &token),
        ),
    }
}

fn logout(call: &Call) -> Out {
    let token = session_token(call);
    if let Some(t) = token {
        state::with(|s| {
            if s.end_session(t) {
                s.auth.forget(t);
                s.bump("logout");
            }
        });
    }
    let mut out = Out::redirect(302, "/app/login");
    if token.is_some() {
        out = out.with_header("Set-Cookie", super::router::clear_cookie(SESSION_COOKIE));
    }
    out
}

fn delete(call: &Call, req: &Request) -> Out {
    let Some(token) = session_token(call) else {
        return logged_out(req);
    };
    let done = state::with(|s| {
        s.session_user(token)?;
        s.bump("account_delete");
        s.end_session(token);
        s.auth.forget(token);
        Some(())
    });
    if done.is_none() {
        return logged_out(req);
    }
    // The testbed's users are fixed, so the account itself stays; the session ends.
    Out::redirect(302, "/app/login?deleted=1")
        .with_header("Set-Cookie", super::router::clear_cookie(SESSION_COOKIE))
}

fn messages(call: &Call, req: &Request) -> Out {
    if current_user(call).is_none() {
        // The soft shape: 200 with the sign-in page, not a redirect.
        state::bump("logged_out_responses");
        return login_page(200, "/app/messages", None);
    }
    authed_page(call, req, "Messages", |_, _| {
        "<h1>Messages</h1>\n<p>You have no new messages. <a href=\"/app/account\">Back to the account</a></p>".to_owned()
    })
}

fn profile(call: &Call, req: &Request, body: &[u8]) -> Out {
    let form = Form::parse(body);
    let presented = presented_token(req, &form);
    let name: String = form
        .get("display_name")
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DISPLAY_NAME)
        .collect();
    let guard = guarded(call, presented.as_deref(), "profile_update", |s, user| {
        let name = if name.is_empty() { user.name } else { &name };
        s.auth.set_name(user.name, name);
    });
    match guard {
        Guard::LoggedOut => logged_out(req),
        Guard::Refused => csrf_refused(),
        Guard::Done(()) => Out::redirect(303, "/app/profile?saved=1"),
    }
}

fn admin(call: &Call, req: &Request) -> Out {
    match current_user(call) {
        None => logged_out(req),
        Some(u) if u.role != "admin" => Out::html(
            403,
            &layout(
                "Forbidden",
                Some(u),
                None,
                "<h1>Forbidden</h1><p>Administrators only.</p>",
            ),
        ),
        Some(_) => authed_page(call, req, "Admin", |_, _| {
            "<h1>Admin</h1>\n<p>Nothing here yet.</p>".to_owned()
        }),
    }
}

fn expire(call: &Call, req: &Request) -> Out {
    let named = req.param("sid").map(percent_decode);
    let all = req.param("all") == Some("1");
    let own = session_token(call).map(str::to_owned);
    let n = state::with(|s| {
        let mut ended = 0_u64;
        if all {
            let tokens: Vec<String> = s.auth.session_csrf.iter().map(|(t, _)| t.clone()).collect();
            for t in tokens {
                if s.end_session(&t) {
                    ended += 1;
                }
                s.auth.forget(&t);
            }
        } else if let Some(t) = named.or(own) {
            if s.end_session(&t) {
                ended += 1;
            }
            s.auth.forget(&t);
        }
        for _ in 0..ended {
            s.bump("session_expired");
        }
        ended
    });
    Out::json(200, &json!({ "expired": n }))
}

async fn send<S: Stream>(conn: &mut Conn<S>, req: &Request, out: &Out) -> io::Result<Next> {
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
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
    send(conn, req, &out).await
}

// ---------------------------------------------------------------------------
// robots.txt and sitemap.xml
// ---------------------------------------------------------------------------

/// The host to put in absolute URLs: the `Host` header when it is only
/// letters, digits and `.:-[]`, else `127.0.0.1`.
fn host_of(req: &Request) -> String {
    req.header("host")
        .map(|v| String::from_utf8_lossy(v).trim().to_owned())
        .filter(|h| {
            !h.is_empty()
                && h.len() <= 255
                && h.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'[' | b']')
                })
        })
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

/// `/robots.txt` (Disallow `/app/admin`) and `/sitemap.xml` (the public pages).
/// Not counted as `/app/` requests.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve_public<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    use std::fmt::Write as _;
    let host = host_of(req);
    let out = if req.path == "/robots.txt" {
        Out::text(
            200,
            "text/plain; charset=utf-8",
            &format!("User-agent: *\nDisallow: /app/admin\nSitemap: http://{host}/sitemap.xml\n"),
        )
    } else {
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
        );
        for path in sitemap_paths() {
            let _ = writeln!(xml, "<url><loc>http://{host}{path}</loc></url>");
        }
        xml.push_str("</urlset>\n");
        Out::text(200, "application/xml; charset=utf-8", &xml)
    };
    send(conn, req, &out).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::test_support::serial;
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("auth.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn catalogue_matches_routes() {
        let routes: Vec<(&str, &str)> = ROUTES.iter().map(|r| (r.method, r.pattern)).collect();
        let app: Vec<(&str, &str)> = CATALOGUE
            .iter()
            .filter(|p| p.path.starts_with("/app/"))
            .map(|p| (p.method, p.path))
            .collect();
        assert_eq!(routes, app);
        for p in CATALOGUE {
            assert_eq!(
                p.path.starts_with("/app/_"),
                p.access == Access::Control,
                "{}",
                p.path
            );
            if p.access == Access::Public || p.access == Access::Control {
                assert_eq!(p.logged_out, LoggedOut::NotApplicable, "{}", p.path);
            } else {
                assert_ne!(p.logged_out, LoggedOut::NotApplicable, "{}", p.path);
            }
        }
        // Every shape a logged-out detector must handle is present.
        for shape in [
            LoggedOut::Redirect,
            LoggedOut::Unauthorized,
            LoggedOut::LoginPage,
        ] {
            assert!(CATALOGUE.iter().any(|p| p.logged_out == shape), "{shape:?}");
        }
        assert!(destructive_pages().any(|p| p.path == "/app/account/delete"));
        assert!(sitemap_paths().all(|p| pages_with(Access::Public).any(|q| q.path == p)));
    }

    #[test]
    fn percent_coding_round_trips_and_never_panics() {
        assert_eq!(percent_decode("a%20b+c%2Fd%zz%4"), "a b c/d%zz%4");
        assert_eq!(percent_decode("%ff%fe"), "\u{fffd}\u{fffd}");
        let s = "/app/profile?x=1&y=a b";
        assert_eq!(percent_decode(&percent_encode(s)), s);
        for n in 0..=255_u8 {
            let b = [n, b'%', n, b'=', n];
            let _ = Form::parse(&b);
            let _ = percent_decode(&String::from_utf8_lossy(&b));
        }
    }

    #[test]
    fn forms_are_bounded() {
        let f = Form::parse(b"username=alice&password=a%26b&&=x&noequals&csrf_token=csrf-0001");
        assert_eq!(f.get("username"), Some("alice"));
        assert_eq!(f.get("password"), Some("a&b"));
        assert_eq!(f.get("noequals"), Some(""));
        assert_eq!(f.get(CSRF_FIELD), Some("csrf-0001"));
        assert_eq!(f.len(), 4);
        let mut many = String::new();
        for i in 0..MAX_FORM_FIELDS * 3 {
            let _ = std::fmt::Write::write_fmt(&mut many, format_args!("f{i}=v&"));
        }
        assert_eq!(Form::parse(many.as_bytes()).len(), MAX_FORM_FIELDS);
        let long = format!("{}=1&v={}", "n".repeat(500), "x".repeat(10_000));
        let f = Form::parse(long.as_bytes());
        assert_eq!(f.get(&"n".repeat(MAX_FIELD_NAME)), Some("1"));
        assert_eq!(f.get("v").map(str::len), Some(MAX_FIELD_VALUE));
        let big = vec![b'a'; MAX_FORM_BYTES * 4];
        assert!(Form::parse(&big).len() <= 1);
        assert!(Form::parse(b"").is_empty());
    }

    #[test]
    fn next_must_stay_in_the_app() {
        assert_eq!(safe_next("/app/profile?saved=1"), "/app/profile?saved=1");
        for bad in [
            "",
            "/",
            "//evil.test/app/",
            "http://evil.test/app/x",
            "/app",
            "/app/x\r\nSet-Cookie: a=b",
            "/app/x y",
            "/app/\\evil",
            "/app/_reset",
            "/app/\u{e9}",
        ] {
            assert_eq!(safe_next(bad), DEFAULT_NEXT, "{bad:?}");
        }
        assert_eq!(
            safe_next(&format!("/app/{}", "a".repeat(600))),
            DEFAULT_NEXT
        );
    }

    #[test]
    fn escaping() {
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn csrf_tokens_follow_a_fixed_sequence_and_rotate() {
        let _g = serial();
        state::with(|s| {
            assert_eq!(s.auth.login_token(), "csrf-0001");
            assert_eq!(s.auth.login_token(), "csrf-0002");
            assert!(s.auth.take_login_token(Some("csrf-0001")));
            assert!(!s.auth.take_login_token(Some("csrf-0001")), "once");
            assert!(!s.auth.take_login_token(None));
            let t = s.start_session("alice");
            assert_eq!(s.auth.rotate(&t), "csrf-0003");
            assert_eq!(s.auth.rotate(&t), "csrf-0004");
            assert!(!s.auth.check_session(&t, Some("csrf-0003")), "stale");
            assert!(!s.auth.check_session(&t, Some("")));
            assert!(!s.auth.check_session(&t, None));
            assert!(s.auth.check_session(&t, Some("csrf-0004")));
            assert!(!s.auth.check_session(&t, Some("csrf-0004")), "used up");
            assert!(!s.auth.check_session("nope", Some("csrf-0005")));
        });
        state::reset();
        state::with(|s| assert_eq!(s.auth.login_token(), "csrf-0001"));
    }

    #[test]
    fn outstanding_state_is_bounded() {
        let _g = serial();
        state::with(|s| {
            for _ in 0..MAX_LOGIN_TOKENS * 3 {
                s.auth.login_token();
            }
            assert_eq!(s.auth.login_tokens.len(), MAX_LOGIN_TOKENS);
            for i in 0..MAX_SESSIONS * 2 {
                s.auth.rotate(&format!("sess-{i}"));
            }
            assert_eq!(s.auth.session_csrf.len(), MAX_SESSIONS);
        });
    }
}
