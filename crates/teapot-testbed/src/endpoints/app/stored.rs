//! Second-order fixtures (bn-3bhm, gap G11): one request saves a value,
//! another page shows it.
//!
//! The planted pages show the saved value live: raw HTML on the XSS board,
//! a template evaluated by the simulated engine
//! ([`crate::endpoints::app::active::sim::render`]) on the profile view. The
//! control board shows the same kind of value escaped and never evaluated:
//! a scan must stay silent there. The submitting answer itself shows nothing
//! of the value, so only a read-back of the other page can find these.
//!
//! The saved values live in the testbed state ([`StoredState`]), bounded
//! ([`MAX_KEPT`] values, [`MAX_VALUE`] characters each), and
//! `POST /app/_reset` clears them. These routes are outside the
//! `/app/vuln/` catalogue (`active.rs`), so the M5 suites that scan it are
//! not changed; `teapot-engine`'s `lab/active_stored.rs` scans them with
//! `--stored`.
//!
//! Review cr-1338pw added the fixtures that must NOT count as stored or as
//! read: a submission that only redirects to a page reflecting it (in the
//! query or the path), pages that answer `304` or `206` whatever is asked,
//! and a 300 KiB board with the value after 270 KiB. Round 2 added the
//! redirects that nest the value seven percent-encodings deep, to pages that
//! decode until it stops changing, and two boards scoped by a request
//! header (`X-Tenant`, `X-Api-Key`). Round 3 added a site that honours
//! `X-Original-URL`, `X-Rewrite-URL` and `X-HTTP-Method-Override` on every
//! request, so a read-back that kept them would read another page or post
//! to the board. Every `GET` of these routes logs what
//! identity, scope and conditions it carried ([`seen`]), so a lab test can
//! check at the peer which credentials a read-back sent.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `POST /app/stored/xss/post` | Saves the form field `comment` on the XSS board; `303` to the board |
//! | `GET /app/stored/xss/board` | PLANTED stored XSS: the saved comments as raw HTML |
//! | `POST /app/stored/ssti/profile` | Saves the form field `name` (the last one wins); `200` "saved", no redirect |
//! | `GET /app/stored/ssti/view` | PLANTED stored SSTI: the saved name rendered as a template |
//! | `POST /app/stored/safe/post` | Saves the form field `comment` on the control board; `303` to the board |
//! | `GET /app/stored/safe/board` | Control: the saved comments escaped, never evaluated |
//! | `POST /app/stored/reflect/post` | Saves nothing; `303` to the view with `comment` in the query, every byte percent-encoded |
//! | `GET /app/stored/reflect/view` | Reflects the query field `q` as raw HTML and as a rendered template (reflected only) |
//! | `POST /app/stored/reflect/postpath` | Saves nothing; `303` to the path view with `comment` in the last segment |
//! | `GET /app/stored/reflect/p/{v}` | Reflects the segment `v` as raw HTML and as a rendered template (reflected only) |
//! | `POST /app/stored/cond/post` | Saves nothing; `303` to the not-modified page |
//! | `GET /app/stored/cond/not-modified` | Always `304`, with no body |
//! | `GET /app/stored/cond/partial` | Always `206`, a part of an HTML page |
//! | `POST /app/stored/big/post` | Saves `comment` on the large board; `303` to it |
//! | `GET /app/stored/big/board` | PLANTED, 300 KiB: 270 KiB of text, then each comment raw and rendered as a template |
//! | `POST /app/stored/reflect/deep` | Saves nothing; `303` to the deep view with `comment` in the query, encoded seven times |
//! | `GET /app/stored/reflect/deepview` | Decodes the query field `q` until it stops changing; reflects it raw and rendered (reflected only) |
//! | `POST /app/stored/reflect/deeppath` | Saves nothing; `303` to the deep path view with `comment` in the last segment, encoded seven times |
//! | `GET /app/stored/reflect/dp/{v}` | Decodes the segment `v` until it stops changing; reflects it raw and rendered (reflected only) |
//! | `POST /app/stored/tenant/post` | Saves `comment` on the board of the tenant, the `X-Tenant` value or else the `X-Forwarded-Prefix` value (neither: the public board); `303` to the board |
//! | `GET /app/stored/tenant/board` | PLANTED: the tenant's comments as raw HTML; with neither header, the public board, `200` |
//! | `POST /app/stored/key/post` | `401` with no `X-Api-Key`; else saves `comment` on that key's board; `303` to the board |
//! | `GET /app/stored/key/board` | PLANTED: `401` with no `X-Api-Key`; else that key's comments as raw HTML |
//! | `POST /app/stored/override/comment` | Every `override` route first takes its path from `X-Original-URL` or `X-Rewrite-URL` and its method from `X-HTTP-Method-Override`. Effective `POST` comment: saves `comment`, `303` to the board |
//! | `GET /app/stored/override/comment` | Effective `GET` comment: the comment form, `200`, nothing saved shown |
//! | `GET /app/stored/override/board` | Effective `GET` board: PLANTED, the comments as raw HTML. Effective `POST` board: clears the board (a write), `200` |

use std::collections::VecDeque;
use std::io;

use super::active::sim;
use super::auth::{Form, Out};
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "POST",
        "/app/stored/xss/post",
        "xss_post",
        "saves a comment on the XSS board",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/xss/board",
        "xss_board",
        "PLANTED stored XSS: comments shown as raw HTML",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/ssti/profile",
        "ssti_profile",
        "saves a profile name",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/ssti/view",
        "ssti_view",
        "PLANTED stored SSTI: the name rendered as a template",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/safe/post",
        "safe_post",
        "saves a comment on the control board",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/safe/board",
        "safe_board",
        "control: comments escaped, never evaluated",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/reflect/post",
        "reflect_post",
        "redirects with the comment in the query",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/reflect/view",
        "reflect_view",
        "control: reflects q, raw and rendered",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/reflect/postpath",
        "reflect_postpath",
        "redirects with the comment in the path",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/reflect/p/{v}",
        "reflect_path",
        "control: reflects the segment, raw and rendered",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/cond/post",
        "cond_post",
        "redirects to the not-modified page",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/cond/not-modified",
        "cond_not_modified",
        "always 304",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/cond/partial",
        "cond_partial",
        "always 206",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/big/post",
        "big_post",
        "saves a comment on the large board",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/big/board",
        "big_board",
        "PLANTED stored XSS and SSTI after 270 KiB",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/reflect/deep",
        "reflect_deep_post",
        "redirects with the comment encoded seven times in the query",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/reflect/deepview",
        "reflect_deep_view",
        "control: decodes q until stable, reflects it",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/reflect/deeppath",
        "reflect_deep_postpath",
        "redirects with the comment encoded seven times in the path",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/reflect/dp/{v}",
        "reflect_deep_path",
        "control: decodes the segment until stable, reflects it",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/tenant/post",
        "tenant_post",
        "saves a comment on the X-Tenant board",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/tenant/board",
        "tenant_board",
        "PLANTED stored XSS per X-Tenant; public board without it",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/key/post",
        "key_post",
        "saves a comment on the X-Api-Key board",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/key/board",
        "key_board",
        "PLANTED stored XSS per X-Api-Key; 401 without it",
    ),
    AppRoute::new(
        "POST",
        "/app/stored/override/comment",
        "override",
        "honours URL and method overrides; saves a comment",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/override/comment",
        "override",
        "honours URL and method overrides; the comment form",
    ),
    AppRoute::new(
        "GET",
        "/app/stored/override/board",
        "override",
        "PLANTED stored XSS; honours URL and method overrides",
    ),
];

/// The most values a board keeps (the oldest go first).
pub const MAX_KEPT: usize = 32;

/// The most characters of one saved value.
pub const MAX_VALUE: usize = 1024;

/// The most `GET`s [`seen`] keeps (the oldest go first).
pub const MAX_SEEN: usize = 64;

/// The text the large board writes before its comments.
pub const BIG_PAD: usize = 270 * 1024;

/// How many times the deep redirects percent-encode the value.
pub const DEEP: usize = 7;

/// The most scoped boards kept (the oldest go first).
pub const MAX_SCOPES: usize = 8;

/// The most rounds the deep views decode.
const MAX_ROUNDS: usize = 16;

/// The override fields [`Seen`] logs: the three the override site
/// honours, and the prefix the tenant board takes its tenant from.
const OVERRIDES: [&str; 4] = [
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-forwarded-prefix",
];

/// `METHOD target` of every request to these routes since the last reset,
/// in the order they arrived: a lab test reads what a scan sent after its
/// last submission.
#[must_use]
pub fn arrivals() -> Vec<String> {
    state::with(|s| s.stored.arrivals.iter().cloned().collect())
}

/// The comments the override board holds now.
#[must_use]
pub fn override_board() -> Vec<String> {
    state::with(|s| s.stored.overridden.iter().cloned().collect())
}

/// How many effective `POST`s reached the override board since the last
/// reset: a read-back that kept a method override wrote to it.
#[must_use]
pub fn board_posts() -> u32 {
    state::with(|s| s.stored.board_posts)
}

/// The saved values (`POST /app/_reset` clears them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredState {
    xss: VecDeque<String>,
    safe: VecDeque<String>,
    big: VecDeque<String>,
    name: Option<String>,
    seen: VecDeque<Seen>,
    /// The boards scoped by a header: (`tenant:<value>` or `key:<value>`,
    /// its comments).
    scoped: VecDeque<(String, VecDeque<String>)>,
    /// The board of the override site.
    overridden: VecDeque<String>,
    /// How many times an effective `POST` reached the override board.
    board_posts: u32,
    /// `METHOD target` of every request to these routes, in arrival order
    /// (the oldest go first past [`MAX_SEEN`]).
    arrivals: VecDeque<String>,
}

/// One `GET` of these routes, as the testbed received it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The request target, as sent.
    pub target: String,
    /// Its `Authorization` field, if any.
    pub authorization: Option<String>,
    /// Its `Cookie` field, if any.
    pub cookie: Option<String>,
    /// Its `X-Tenant` field, if any.
    pub tenant: Option<String>,
    /// Its `X-Api-Key` field, if any.
    pub api_key: Option<String>,
    /// The names of the URL, method and prefix override fields it carried
    /// (`x-original-url`, `x-rewrite-url`, `x-http-method-override`,
    /// `x-forwarded-prefix`).
    pub overrides: Vec<String>,
    /// The names of the conditional and range fields it carried
    /// (`if-none-match`, `if-modified-since`, `range`, `if-range`).
    pub conditions: Vec<String>,
}

/// Every `GET` of these routes since the last reset, oldest first.
#[must_use]
pub fn seen() -> Vec<Seen> {
    state::with(|s| s.stored.seen.iter().cloned().collect())
}

fn log_get(req: &Request) {
    let text = |name: &str| {
        req.header(name)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    };
    let conditions = ["if-none-match", "if-modified-since", "range", "if-range"]
        .into_iter()
        .filter(|n| req.header(n).is_some())
        .map(str::to_owned)
        .collect();
    let seen = Seen {
        target: req.target.clone(),
        authorization: text("authorization"),
        cookie: text("cookie"),
        tenant: text("x-tenant"),
        api_key: text("x-api-key"),
        overrides: OVERRIDES
            .into_iter()
            .filter(|n| req.header(n).is_some())
            .map(str::to_owned)
            .collect(),
        conditions,
    };
    state::with(|s| {
        if s.stored.seen.len() >= MAX_SEEN {
            s.stored.seen.pop_front();
        }
        s.stored.seen.push_back(seen);
    });
}

/// Every byte of `value` percent-encoded (letters too), or only those that
/// are not letters and digits.
fn encode(value: &str, all: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in value.bytes() {
        if !all && b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `value` percent-decoded once, `+` as a space.
fn decode(value: &str) -> String {
    Form::parse(format!("v={value}").as_bytes())
        .get("v")
        .unwrap_or("")
        .chars()
        .take(MAX_VALUE)
        .collect()
}

/// `value` percent-encoded every byte, then each `%` written as `%25` until
/// it is [`DEEP`] encodings deep.
fn deep(value: &str) -> String {
    let mut out = encode(value, true);
    for _ in 1..DEEP {
        out = out.replace('%', "%25");
    }
    out
}

/// `value` decoded until it stops changing (at most [`MAX_ROUNDS`] rounds),
/// then cut to [`MAX_VALUE`] characters.
fn decode_all(value: &str) -> String {
    let mut text = value.to_owned();
    for _ in 0..MAX_ROUNDS {
        let next = Form::parse(format!("v={text}").as_bytes())
            .get("v")
            .unwrap_or("")
            .to_owned();
        if next == text {
            break;
        }
        text = next;
    }
    text.chars().take(MAX_VALUE).collect()
}

/// The raw (not decoded) value of the query field `name`.
fn raw_field<'a>(query: &'a str, name: &str) -> &'a str {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or("")
}

/// The comments of the board `scope`.
fn scoped(scope: &str) -> Vec<String> {
    state::with(|s| {
        s.stored
            .scoped
            .iter()
            .find(|(k, _)| k == scope)
            .map_or_default(|(_, b)| b.iter().cloned().collect())
    })
}

/// Save `value` on the board `scope`.
fn keep_scoped(scope: String, value: String) {
    state::with(|s| {
        let boards = &mut s.stored.scoped;
        if let Some((_, board)) = boards.iter_mut().find(|(k, _)| *k == scope) {
            keep(board, value);
            return;
        }
        if boards.len() >= MAX_SCOPES {
            boards.pop_front();
        }
        boards.push_back((scope, VecDeque::from([value])));
    });
}

/// The tenant board a request names: its `X-Tenant`, else its
/// `X-Forwarded-Prefix` (a tenant chosen by a path prefix behind a proxy),
/// else the public board.
fn tenant_of(req: &Request) -> String {
    let tenant = header(req, "x-tenant");
    if tenant.is_empty() {
        format!("prefix:{}", header(req, "x-forwarded-prefix"))
    } else {
        format!("tenant:{tenant}")
    }
}

/// The value of the request header `name`, empty when absent.
fn header(req: &Request, name: &str) -> String {
    req.header(name)
        .map_or_default(|v| String::from_utf8_lossy(v).into_owned())
}

/// A reflected value shown raw and rendered as a template.
fn reflected(value: &str) -> Out {
    let shown = sim::render(value).map_or_else(|_| sim::html_escape(value), |r| r.text);
    page("Search", &format!("<p>{value}</p><p>{shown}</p>"))
}

fn field(body: &[u8], name: &str) -> String {
    Form::parse(body)
        .get(name)
        .unwrap_or("")
        .chars()
        .take(MAX_VALUE)
        .collect()
}

fn keep(board: &mut VecDeque<String>, value: String) {
    if board.len() >= MAX_KEPT {
        board.pop_front();
    }
    board.push_back(value);
}

fn page(title: &str, inner: &str) -> Out {
    Out::html(
        200,
        &format!(
            "<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{inner}</body></html>"
        ),
    )
}

fn list(items: impl Iterator<Item = String>) -> String {
    let mut out = String::from("<ul>");
    for item in items {
        out.push_str("<li>");
        out.push_str(&item);
        out.push_str("</li>");
    }
    out.push_str("</ul>");
    out
}

fn handle(id: &str, req: &Request, call: Option<&Call>, body: &[u8]) -> Out {
    match id {
        "xss_post" => {
            let comment = field(body, "comment");
            state::with(|s| keep(&mut s.stored.xss, comment));
            Out::redirect(303, "/app/stored/xss/board")
        }
        // PLANTED: written as it was saved.
        "xss_board" => {
            let items = state::with(|s| s.stored.xss.clone());
            page("Comments", &list(items.into_iter()))
        }
        "ssti_profile" => {
            let name = field(body, "name");
            state::with(|s| s.stored.name = Some(name));
            page("Profile", "<p>saved</p>")
        }
        // PLANTED: the name is the template.
        "ssti_view" => {
            let name = state::with(|s| s.stored.name.clone()).unwrap_or_default();
            let shown = sim::render(&name).map_or_else(|_| sim::html_escape(&name), |r| r.text);
            page("Profile", &format!("<p>Hello, {shown}</p>"))
        }
        "safe_post" => {
            let comment = field(body, "comment");
            state::with(|s| keep(&mut s.stored.safe, comment));
            Out::redirect(303, "/app/stored/safe/board")
        }
        // Control: escaped, never evaluated.
        "safe_board" => {
            let items = state::with(|s| s.stored.safe.clone());
            page("Comments", &list(items.iter().map(|c| sim::html_escape(c))))
        }
        "reflect_post" => {
            let comment = field(body, "comment");
            Out::redirect(
                303,
                &format!("/app/stored/reflect/view?q={}", encode(&comment, true)),
            )
        }
        "reflect_view" => {
            let q = Form::parse(req.query.as_bytes())
                .get("q")
                .unwrap_or("")
                .chars()
                .take(MAX_VALUE)
                .collect::<String>();
            reflected(&q)
        }
        "reflect_postpath" => {
            let comment = field(body, "comment");
            Out::redirect(
                303,
                &format!("/app/stored/reflect/p/{}", encode(&comment, false)),
            )
        }
        "reflect_path" => {
            let v = call.and_then(|c| c.params.get("v")).unwrap_or("");
            reflected(&decode(v))
        }
        "cond_post" => Out::redirect(303, "/app/stored/cond/not-modified"),
        "cond_not_modified" => Out {
            status: 304,
            headers: vec![("ETag", "\"v2\"".to_owned())],
            body: Vec::new(),
        },
        "cond_partial" => {
            let part = "<!doctype html><html><body><p>part";
            Out::html(206, part)
                .with_header("Content-Range", format!("bytes 0-{}/4096", part.len() - 1))
        }
        "big_post" => {
            let comment = field(body, "comment");
            state::with(|s| keep(&mut s.stored.big, comment));
            Out::redirect(303, "/app/stored/big/board")
        }
        // PLANTED: past 270 KiB, each comment raw and rendered.
        "big_board" => {
            let items = state::with(|s| s.stored.big.clone());
            let shown = items.iter().map(|c| {
                let rendered = sim::render(c).map_or_else(|_| sim::html_escape(c), |r| r.text);
                format!("{c} {rendered}")
            });
            let pad = format!("<p>{}</p>", "a".repeat(BIG_PAD));
            let tail = format!("<p>{}</p>", "b".repeat(30 * 1024));
            page("Comments", &format!("{pad}{}{tail}", list(shown)))
        }
        "reflect_deep_post"
        | "reflect_deep_view"
        | "reflect_deep_postpath"
        | "reflect_deep_path"
        | "tenant_post"
        | "tenant_board"
        | "key_post"
        | "key_board"
        | "override" => handle_deep_and_scoped(id, req, call, body),
        _ => Out::text(404, "text/plain; charset=utf-8", "not found\n"),
    }
}

/// The round-two routes: the deep redirects and the scoped boards.
fn handle_deep_and_scoped(id: &str, req: &Request, call: Option<&Call>, body: &[u8]) -> Out {
    match id {
        "reflect_deep_post" => {
            let comment = field(body, "comment");
            Out::redirect(
                303,
                &format!("/app/stored/reflect/deepview?q={}", deep(&comment)),
            )
        }
        "reflect_deep_view" => reflected(&decode_all(raw_field(&req.query, "q"))),
        "reflect_deep_postpath" => {
            let comment = field(body, "comment");
            Out::redirect(303, &format!("/app/stored/reflect/dp/{}", deep(&comment)))
        }
        "reflect_deep_path" => {
            let v = call.and_then(|c| c.params.get("v")).unwrap_or("");
            reflected(&decode_all(v))
        }
        "tenant_post" => {
            let comment = field(body, "comment");
            keep_scoped(tenant_of(req), comment);
            Out::redirect(303, "/app/stored/tenant/board")
        }
        // PLANTED: written as it was saved, in the tenant's board.
        "tenant_board" => {
            let items = scoped(&tenant_of(req));
            page("Comments", &list(items.into_iter()))
        }
        "override" => {
            // The effective route: the override headers win, as on a site
            // behind a rewriting proxy.
            let path = ["x-original-url", "x-rewrite-url"]
                .into_iter()
                .map(|n| header(req, n))
                .find(|v| !v.is_empty())
                .unwrap_or_else(|| req.path.clone());
            let method = Some(header(req, "x-http-method-override"))
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| req.method.clone())
                .to_ascii_uppercase();
            match (method.as_str(), path.as_str()) {
                ("POST", "/app/stored/override/comment") => {
                    let comment = field(body, "comment");
                    state::with(|s| keep(&mut s.stored.overridden, comment));
                    Out::redirect(303, "/app/stored/override/board")
                }
                ("GET", "/app/stored/override/comment") => {
                    page("Comment", "<form method=post><input name=comment></form>")
                }
                // PLANTED: written as it was saved.
                ("GET", "/app/stored/override/board") => {
                    let items = state::with(|s| s.stored.overridden.clone());
                    page("Comments", &list(items.into_iter()))
                }
                ("POST", "/app/stored/override/board") => {
                    state::with(|s| {
                        s.stored.board_posts += 1;
                        s.stored.overridden.clear();
                    });
                    page("Comments", "<p>cleared</p>")
                }
                _ => Out::text(404, "text/plain; charset=utf-8", "not found\n"),
            }
        }
        "key_post" | "key_board" => {
            let key = header(req, "x-api-key");
            if key.is_empty() {
                return Out::text(401, "text/plain; charset=utf-8", "api key required\n");
            }
            if id == "key_post" {
                keep_scoped(format!("key:{key}"), field(body, "comment"));
                return Out::redirect(303, "/app/stored/key/board");
            }
            // PLANTED: written as it was saved, in the key's board.
            page("Comments", &list(scoped(&format!("key:{key}")).into_iter()))
        }
        _ => Out::text(404, "text/plain; charset=utf-8", "not found\n"),
    }
}

/// Serve a route of this group.
///
/// # Errors
/// Fails when the transport fails or the body is over the limit.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let body = if req.method == "POST" {
        conn.read_body(req, true).await?
    } else {
        Vec::new()
    };
    state::with(|s| {
        if s.stored.arrivals.len() >= MAX_SEEN {
            s.stored.arrivals.pop_front();
        }
        s.stored
            .arrivals
            .push_back(format!("{} {}", req.method, req.target));
    });
    if req.method == "GET" {
        log_get(req);
    }
    let out = handle(call.id, req, Some(call), &body);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::{documented_rows, groups};
    use super::*;

    fn get() -> Request {
        Request::parse(b"GET /app/stored/x HTTP/1.1\r\nHost: h\r\n\r\n")
            .expect("parse")
            .expect("whole")
            .0
    }

    fn body(out: &Out) -> String {
        String::from_utf8_lossy(&out.body).into_owned()
    }

    fn location(out: &Out) -> Option<String> {
        out.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
    }

    fn form(name: &str, value: &str) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut out = format!("{name}=");
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        out.into_bytes()
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("stored.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        let all: Vec<_> = groups().into_iter().flatten().collect();
        for r in ROUTES {
            assert!(all.contains(&r), "{}", r.pattern);
            assert!(!r.test_only());
        }
    }

    // One test touches the global state, so tests never race on it.
    #[test]
    fn each_board_shows_what_was_saved_in_its_own_form_and_reset_clears_it() {
        state::reset();
        let element = "'\"><tp-x></tp-x>";
        // XSS: the submission answers a redirect and nothing of the value.
        let out = handle("xss_post", &get(), None, &form("comment", element));
        assert_eq!(out.status, 303);
        assert_eq!(location(&out).as_deref(), Some("/app/stored/xss/board"));
        assert!(!body(&out).contains("tp-x"));
        assert!(body(&handle("xss_board", &get(), None, b"")).contains("<tp-x></tp-x>"));
        // SSTI: the last name wins and is evaluated.
        let out = handle("ssti_profile", &get(), None, &form("name", "old"));
        assert_eq!(out.status, 200);
        let out = handle(
            "ssti_profile",
            &get(),
            None,
            &form("name", "mk{{7*191}} mk<%= 7*191 %>"),
        );
        assert!(!body(&out).contains("1337"));
        let view = body(&handle("ssti_view", &get(), None, b""));
        assert!(view.contains("mk1337 mk1337"), "{view}");
        assert!(!view.contains("old"), "{view}");
        // A name the calculator does not know is shown escaped.
        handle("ssti_profile", &get(), None, &form("name", "<b>{{x}}</b>"));
        let view = body(&handle("ssti_view", &get(), None, b""));
        assert!(view.contains("&lt;b&gt;{{x}}&lt;/b&gt;"), "{view}");
        // The control: escaped, never evaluated.
        let out = handle("safe_post", &get(), None, &form("comment", element));
        assert_eq!(location(&out).as_deref(), Some("/app/stored/safe/board"));
        handle("safe_post", &get(), None, &form("comment", "mk{{7*191}}"));
        let safe = body(&handle("safe_board", &get(), None, b""));
        assert!(!safe.contains("<tp-x>"), "{safe}");
        assert!(safe.contains("&lt;tp-x&gt;"), "{safe}");
        assert!(safe.contains("mk{{7*191}}"), "{safe}");
        assert!(!safe.contains("1337"), "{safe}");
        // Bounded.
        for n in 0..(MAX_KEPT + 5) {
            handle("xss_post", &get(), None, &form("comment", &format!("c{n}")));
        }
        let kept = state::with(|s| s.stored.xss.len());
        assert_eq!(kept, MAX_KEPT);
        handle(
            "xss_post",
            &get(),
            None,
            &form("comment", &"a".repeat(MAX_VALUE * 2)),
        );
        assert_eq!(
            state::with(|s| s.stored.xss.back().map(String::len)),
            Some(MAX_VALUE)
        );
        state::reset();
        assert!(!body(&handle("xss_board", &get(), None, b"")).contains("tp-x"));
        assert_eq!(state::with(|s| s.stored.clone()), StoredState::default());
    }

    #[test]
    fn the_review_fixtures_reflect_answer_conditionally_and_pad() {
        state::reset();
        let element = "'\"><tp-x></tp-x>";
        // Reflection only: every byte encoded in the query, the letters
        // kept in the path; nothing saved.
        let out = handle("reflect_post", &get(), None, &form("comment", element));
        let loc = location(&out).expect("a location");
        assert!(
            loc.starts_with("/app/stored/reflect/view?q=%27%22%3E%3C%74%70"),
            "{loc}"
        );
        let out = handle("reflect_postpath", &get(), None, &form("comment", element));
        let loc = location(&out).expect("a location");
        assert!(loc.contains("/p/%27%22%3E%3Ctp%2Dx%3E"), "{loc}");
        let req = Request::parse(
            b"GET /app/stored/reflect/view?q=%3Ctp-x%3E%7B%7B7*191%7D%7D HTTP/1.1\r\nHost: h\r\n\r\n",
        )
        .expect("parse")
        .expect("whole")
        .0;
        let view = body(&handle("reflect_view", &req, None, b""));
        assert!(view.contains("<tp-x>"), "{view}");
        assert!(view.contains("1337"), "{view}");
        // Always 304 and 206.
        assert_eq!(handle("cond_not_modified", &get(), None, b"").status, 304);
        assert_eq!(handle("cond_not_modified", &get(), None, b"").body.len(), 0);
        assert_eq!(handle("cond_partial", &get(), None, b"").status, 206);
        // The large board: the comment after 270 KiB, raw and rendered.
        handle(
            "big_post",
            &get(),
            None,
            &form("comment", "<tp-y></tp-y>mk{{7*191}}"),
        );
        let big = body(&handle("big_board", &get(), None, b""));
        let at = big.find("<tp-y>").expect("the comment");
        assert!(
            at > BIG_PAD && big.len() > 300 * 1024 - 1024,
            "{at} {}",
            big.len()
        );
        assert!(big.contains("mk1337"));
        state::reset();
        assert_eq!(seen(), []);
    }

    fn with_header(name: &str, value: &str) -> Request {
        Request::parse(
            format!("GET /app/stored/x HTTP/1.1\r\nHost: h\r\n{name}: {value}\r\n\r\n").as_bytes(),
        )
        .expect("parse")
        .expect("whole")
        .0
    }

    #[test]
    fn the_round_two_fixtures_nest_the_value_and_scope_the_boards() {
        state::reset();
        let payload = "<tp-z></tp-z>{{7*191}}";
        // Seven encodings deep in the query, and the view decodes them all.
        let out = handle("reflect_deep_post", &get(), None, &form("comment", payload));
        let loc = location(&out).expect("a redirect");
        let q = loc
            .strip_prefix("/app/stored/reflect/deepview?q=")
            .expect("the deep view");
        assert!(q.starts_with("%2525252525253C"), "{q}");
        assert!(!q.contains("tp"), "{q}");
        let req = Request::parse(format!("GET {loc} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes())
            .expect("parse")
            .expect("whole")
            .0;
        let view = body(&handle("reflect_deep_view", &req, None, b""));
        assert!(view.contains("<tp-z>") && view.contains("1337"), "{view}");
        // The path: the same value, decoded as deep.
        let out = handle(
            "reflect_deep_postpath",
            &get(),
            None,
            &form("comment", payload),
        );
        let loc = location(&out).expect("a redirect");
        let v = loc
            .strip_prefix("/app/stored/reflect/dp/")
            .expect("the path");
        assert_eq!(decode_all(v), payload);
        // Tenants: Alice's board is hers; the public board is empty.
        let alice = with_header("X-Tenant", "alice");
        handle(
            "tenant_post",
            &alice,
            None,
            &form("comment", "<tp-a></tp-a>"),
        );
        assert!(body(&handle("tenant_board", &alice, None, b"")).contains("<tp-a>"));
        let public = body(&handle("tenant_board", &get(), None, b""));
        assert_eq!(handle("tenant_board", &get(), None, b"").status, 200);
        assert!(!public.contains("<tp-a>"), "{public}");
        assert!(
            !body(&handle(
                "tenant_board",
                &with_header("X-Tenant", "bob"),
                None,
                b""
            ))
            .contains("<tp-a>")
        );
        // Keys: none is a 401; a key sees only its own board.
        assert_eq!(
            handle("key_post", &get(), None, &form("comment", "x")).status,
            401
        );
        assert_eq!(handle("key_board", &get(), None, b"").status, 401);
        let key = with_header("X-Api-Key", "k1");
        let out = handle("key_post", &key, None, &form("comment", "<tp-k></tp-k>"));
        assert_eq!(location(&out).as_deref(), Some("/app/stored/key/board"));
        assert!(body(&handle("key_board", &key, None, b"")).contains("<tp-k>"));
        assert!(
            !body(&handle(
                "key_board",
                &with_header("X-Api-Key", "k2"),
                None,
                b""
            ))
            .contains("<tp-k>")
        );
        state::reset();
    }

    #[test]
    fn the_override_site_takes_its_route_and_method_from_the_headers() {
        state::reset();
        let post = Request::parse(
            b"POST /app/stored/override/comment HTTP/1.1\r\nHost: h\r\nX-Original-URL: /app/stored/override/comment\r\n\r\n",
        )
        .expect("parse")
        .expect("whole")
        .0;
        let out = handle("override", &post, None, &form("comment", "<tp-o></tp-o>"));
        assert_eq!(
            location(&out).as_deref(),
            Some("/app/stored/override/board")
        );
        let board = |extra: &str| {
            let req = Request::parse(
                format!("GET /app/stored/override/board HTTP/1.1\r\nHost: h\r\n{extra}\r\n")
                    .as_bytes(),
            )
            .expect("parse")
            .expect("whole")
            .0;
            handle("override", &req, None, b"")
        };
        assert!(body(&board("")).contains("<tp-o>"));
        // A GET of the board routed to the comment form shows nothing saved.
        let routed = body(&board("X-Original-URL: /app/stored/override/comment\r\n"));
        assert!(
            routed.contains("<form") && !routed.contains("<tp-o>"),
            "{routed}"
        );
        let rewritten = body(&board("X-Rewrite-URL: /app/stored/override/comment\r\n"));
        assert!(!rewritten.contains("<tp-o>"), "{rewritten}");
        // A GET of the board handled as a POST clears it.
        assert_eq!(board_posts(), 0);
        let posted = body(&board("X-HTTP-Method-Override: POST\r\n"));
        assert!(posted.contains("cleared"), "{posted}");
        assert_eq!(board_posts(), 1);
        assert!(!body(&board("")).contains("<tp-o>"));
        state::reset();
    }
}
