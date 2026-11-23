//! The handlers of the planted active issues and their controls.
//!
//! Each is a plain function from the request (and its body) to a [`Reply`]: no I/O, so
//! the unit tests run them without a socket. The caller (`super::answer`)
//! decides whether the issue's fix switch is on and passes it as `fixed`; a
//! fixed endpoint answers like its control.
//!
//! Every "flaw" here is simulated: see `super::sim` and `super::xml`.
//!
//! Owner: bn-1pp7 (M5, notes/m5-layout.md).

use std::time::Duration;

use serde_json::{Value, json};

use super::sim::{self, CONSTANT_DELAY, PRODUCTS, Product, html_escape, product_by_id};
use super::xml;
use crate::endpoints::app::auth::{Form, Out, percent_decode};
use crate::server::Request;

/// What a handler answers: the response, how long to wait before sending it
/// (on the connection's timer: virtual in the lab), and whether the planted
/// flaw really fired (it counts `vuln_triggered`).
#[derive(Clone, Debug)]
pub struct Reply {
    /// The response.
    pub out: Out,
    /// Wait this long first (zero for no wait).
    pub delay: Duration,
    /// The simulated flaw did what a vulnerable server would.
    pub fired: bool,
}

impl Reply {
    /// A reply with no delay and no flaw fired.
    #[must_use]
    pub const fn new(out: Out) -> Self {
        Self {
            out,
            delay: Duration::ZERO,
            fired: false,
        }
    }

    const fn fired(mut self, yes: bool) -> Self {
        self.fired = yes;
        self
    }

    const fn after(mut self, d: Duration) -> Self {
        self.delay = d;
        self
    }
}

/// Where the redirect controls send a request they refuse.
pub const REDIRECT_HOME: &str = "/app/vuln/index";

/// The only places `/app/vuln/redirect/allow` sends a client.
pub const REDIRECT_ALLOWED: [&str; 3] = [
    "/app/vuln/index",
    "/app/vuln/clean/index",
    "https://docs.testbed.test/",
];

/// The one origin `/app/vuln/cors/allowlist` answers.
pub const CORS_ALLOWED_ORIGIN: &str = "https://app.testbed.test";

/// The host the safe reset page always builds its link from.
pub const SITE_HOST: &str = "testbed.example.test";

/// The `HEAD` of a fake git checkout.
pub const GIT_HEAD: &str = "ref: refs/heads/main\n";

/// The marker value in the fake `.env`: a test checks it is never reported.
pub const ENV_SECRET_MARKER: &str = "testbed-marker-d41d8cd98f00";

/// A fake `.env`: `KEY=value` lines with made-up values.
pub const FAKE_ENV: &str = "APP_ENV=production\n\
APP_DEBUG=false\n\
DB_HOST=db.internal.test\n\
DB_USER=shop\n\
DB_PASSWORD=testbed-marker-d41d8cd98f00\n\
SESSION_SALT=testbed-salt-not-a-secret\n";

/// A fake backup archive: the magic of a ZIP local file header and nothing
/// that unpacks.
pub const FAKE_ZIP: &[u8] =
    b"PK\x03\x04\x14\x00\x00\x00\x00\x00testbed fake archive, not a real zip\x00";

fn page(title: &str, inner: &str) -> Out {
    Out::html(
        200,
        &format!(
            "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title></head>\n<body>{inner}</body></html>\n"
        ),
    )
}

fn text(status: u16, body: &str) -> Out {
    Out::text(status, "text/plain; charset=utf-8", body)
}

/// The value of `name` from the query, else from a form body; `""` when absent.
fn value(req: &Request, body: &[u8], name: &str) -> String {
    let query = Form::parse(req.query.as_bytes());
    if let Some(v) = query.get(name) {
        return v.to_owned();
    }
    Form::parse(body).get(name).unwrap_or("").to_owned()
}

fn json_body(body: &[u8]) -> Option<Value> {
    serde_json::from_slice(&body[..body.len().min(16 * 1024)]).ok()
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

// ---------------------------------------------------------------------------
// Reflected XSS
// ---------------------------------------------------------------------------

/// PLANTED: `q` goes into the page body as it is.
#[must_use]
pub fn xss_html(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let q = value(req, body, "q");
    if fixed {
        return control_xss_html(req, body);
    }
    let out = page("Search", &format!("<h1>Search</h1><p>Results for: {q}</p>"));
    Reply::new(out).fired(q.contains('<'))
}

/// Control: `q` is HTML-escaped.
#[must_use]
pub fn control_xss_html(req: &Request, body: &[u8]) -> Reply {
    let q = html_escape(&value(req, body, "q"));
    Reply::new(page(
        "Search",
        &format!("<h1>Search</h1><p>Results for: {q}</p>"),
    ))
}

/// PLANTED: `q` is the value of a double-quoted attribute; `<` and `>` are
/// escaped, the quote is not.
#[must_use]
pub fn xss_attr(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let q = value(req, body, "q");
    if fixed {
        return control_xss_attr(req, body);
    }
    let v = q.replace('<', "&lt;").replace('>', "&gt;");
    let out = page(
        "Filter",
        &format!("<form method=\"get\"><input type=\"text\" name=\"q\" value=\"{v}\"></form>"),
    );
    Reply::new(out).fired(q.contains('"'))
}

/// Control: the attribute value is fully escaped.
#[must_use]
pub fn control_xss_attr(req: &Request, body: &[u8]) -> Reply {
    let v = html_escape(&value(req, body, "q"));
    Reply::new(page(
        "Filter",
        &format!("<form method=\"get\"><input type=\"text\" name=\"q\" value=\"{v}\"></form>"),
    ))
}

/// A JavaScript string literal for `s` that cannot end a script element.
fn js_string(s: &str) -> String {
    serde_json::to_string(s)
        .unwrap_or_else(|_| "\"\"".to_owned())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// PLANTED: `q` is the text of a single-quoted JavaScript string; `<` and `>`
/// are escaped as `\x3c`, `\x3e`, the quote and the backslash are not.
#[must_use]
pub fn xss_script(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let q = value(req, body, "q");
    if fixed {
        return control_xss_script(req, body);
    }
    let lit = format!("'{}'", q.replace('<', "\\x3c").replace('>', "\\x3e"));
    let out = page(
        "Welcome",
        &format!("<script>var query = {lit};</script><p>Loaded.</p>"),
    );
    Reply::new(out).fired(q.contains('\''))
}

/// Control: the value is a JSON string literal, `<`, `>` and `&` escaped.
#[must_use]
pub fn control_xss_script(req: &Request, body: &[u8]) -> Reply {
    let lit = js_string(&value(req, body, "q"));
    Reply::new(page(
        "Welcome",
        &format!("<script>var query = {lit};</script><p>Loaded.</p>"),
    ))
}

/// Whether `v` is a link a page may point at: `http`, `https` or a path.
fn safe_href(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || (v.starts_with('/') && !v.starts_with("//") && !v.starts_with("/\\"))
}

/// PLANTED: `next` is the `href` of a link, with the quote escaped but any
/// scheme accepted (`javascript:` too).
#[must_use]
pub fn xss_url(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let next = value(req, body, "next");
    if fixed {
        return control_xss_url(req, body);
    }
    let out = page(
        "Continue",
        &format!("<p><a href=\"{}\">Continue</a></p>", html_escape(&next)),
    );
    let scheme = next.trim_start().to_ascii_lowercase();
    Reply::new(out).fired(scheme.starts_with("javascript:") || scheme.starts_with("data:"))
}

/// Control: only `http`, `https` and paths become the link; the rest is `#`.
#[must_use]
pub fn control_xss_url(req: &Request, body: &[u8]) -> Reply {
    let next = value(req, body, "next");
    let href = if safe_href(&next) { next.as_str() } else { "#" };
    Reply::new(page(
        "Continue",
        &format!("<p><a href=\"{}\">Continue</a></p>", html_escape(href)),
    ))
}

/// Control: the value comes back in a JSON string, unescaped for HTML but
/// served as `application/json` with `nosniff`: not markup.
#[must_use]
pub fn control_xss_json(req: &Request, body: &[u8]) -> Reply {
    let q = value(req, body, "q");
    Reply::new(Out::json(200, &json!({ "q": q, "results": [] })))
}

// ---------------------------------------------------------------------------
// SQL injection
// ---------------------------------------------------------------------------

fn product_json(rows: &[&Product]) -> Value {
    json!({
        "count": rows.len(),
        "products": rows.iter().map(|p| json!({
            "id": p.id, "name": p.name, "price_cents": p.price_cents,
        })).collect::<Vec<_>>(),
    })
}

/// A MySQL-style syntax error.
fn sql_error() -> Out {
    text(
        500,
        "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1\n",
    )
}

/// PLANTED (error-based): `id` is pasted inside `WHERE id = '<id>'`; an
/// unbalanced quote (or a trailing backslash) answers a database error.
#[must_use]
pub fn sqli_error(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let id = value(req, body, "id");
    if fixed {
        return control_sqli_safe(req, body);
    }
    if id.matches('\'').count() % 2 == 1 || id.ends_with('\\') {
        return Reply::new(sql_error()).fired(true);
    }
    let rows: Vec<&Product> = product_by_id(&id).into_iter().collect();
    Reply::new(Out::json(200, &product_json(&rows)))
}

/// Control: a numeric id; anything else gets a generic `500` that names no
/// database.
#[must_use]
pub fn control_sqli_safe(req: &Request, body: &[u8]) -> Reply {
    let id = value(req, body, "id");
    if id.parse::<u32>().is_err() {
        return Reply::new(page(
            "Error",
            "<h1>Something went wrong</h1><p>Please try again later.</p>",
        ))
        .with_status(500);
    }
    let rows: Vec<&Product> = product_by_id(&id).into_iter().collect();
    Reply::new(Out::json(200, &product_json(&rows)))
}

/// Control: the ordinary response already contains a MySQL-style diagnostic.
///
/// Malformed values contain the same diagnostic, while a balanced quote is
/// clean, so probe-only matching would be a false positive.
#[must_use]
pub fn control_sqli_preexisting(req: &Request, body: &[u8]) -> Reply {
    let id = value(req, body, "id");
    if id == "1" || id.matches('\'').count() % 2 == 1 {
        return Reply::new(sql_error());
    }
    Reply::new(Out::json(200, &json!({ "ok": true })))
}

impl Reply {
    const fn with_status(mut self, status: u16) -> Self {
        self.out.status = status;
        self
    }
}

/// PLANTED (boolean): `category` is pasted inside `WHERE category = '<c>'`;
/// a true and a false condition give different rows. Errors are hidden.
#[must_use]
pub fn sqli_boolean(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let category = value(req, body, "category");
    if fixed {
        return control_sqli_param(req, body);
    }
    let rows = sim::rows_boolean(&category);
    Reply::new(Out::json(200, &product_json(&rows))).fired(category.contains('\''))
}

/// Control: the category is a bound parameter, read as a literal name.
#[must_use]
pub fn control_sqli_param(req: &Request, body: &[u8]) -> Reply {
    let rows = sim::rows_literal(&value(req, body, "category"));
    Reply::new(Out::json(200, &product_json(&rows)))
}

/// Control: bound parameter, but every response carries a one-time token, so
/// two identical requests differ.
#[must_use]
pub fn control_sqli_token(req: &Request, body: &[u8], serial: u64) -> Reply {
    let rows = sim::rows_literal(&value(req, body, "category"));
    let mut v = product_json(&rows);
    v["csrf"] = json!(format!("tok-{serial:06}"));
    Reply::new(Out::json(200, &v))
}

/// splitmix64: the rotating control's generator.
const fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Letters only, so no rotating part can ever read as a number (an
/// arithmetic or a count check's signal): `n` letters from `seed`.
fn letters(seed: u64, n: usize) -> String {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = mix(x);
            char::from(b'a' + u8::try_from(x % 26).unwrap_or(0))
        })
        .collect()
}

/// Control (bn-nrr8): a page whose token, nonce and stamp change on every answer.
///
/// The one-time token (a meta tag and a hidden field of a GET form), the
/// nonce and the stamp change in content and in length, whatever was sent;
/// `q` comes back HTML-escaped. Any two answers differ; only those regions
/// do.
#[must_use]
pub fn control_rotating(req: &Request, body: &[u8], serial: u64) -> Reply {
    let q = html_escape(&value(req, body, "q"));
    let seed = mix(serial ^ 0x726f_7461_7465);
    let token = letters(seed, 12 + usize::try_from(seed % 9).unwrap_or(0));
    let nonce = letters(seed ^ 1, 8 + usize::try_from((seed >> 8) % 5).unwrap_or(0));
    let stamp = letters(seed ^ 2, 6 + usize::try_from((seed >> 16) % 7).unwrap_or(0));
    Reply::new(page(
        "Catalogue",
        &format!(
            "<meta name=\"csrf-token\" content=\"{token}\"><h1>Catalogue</h1><p>Showing results for: {q}</p><form method=\"get\" action=\"/app/vuln/rotate/page\"><input type=\"text\" name=\"q\" value=\"{q}\"><input type=\"hidden\" name=\"csrf_token\" value=\"{token}\"></form><p class=\"nonce\">nonce {nonce}</p><p class=\"stamp\">served by node {stamp}</p>"
        ),
    ))
}

/// PLANTED (time-based): `SLEEP(n)`, `pg_sleep(n)` or `WAITFOR DELAY` in `id`
/// delays the answer by `n` seconds (at most [`sim::MAX_SLEEP`]).
#[must_use]
pub fn sqli_time(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let id = value(req, body, "id");
    if fixed {
        return control_sqli_safe(req, body);
    }
    let digits: String = id.chars().take_while(char::is_ascii_digit).collect();
    let rows: Vec<&Product> = product_by_id(&digits).into_iter().collect();
    let reply = Reply::new(Out::json(200, &product_json(&rows)));
    match sim::sql_sleep(&id) {
        Some(d) => reply.after(d).fired(true),
        None => reply,
    }
}

/// Control: slow by a constant [`CONSTANT_DELAY`] whatever the input.
#[must_use]
pub fn control_time_constant() -> Reply {
    Reply::new(Out::json(200, &json!({ "ok": true }))).after(CONSTANT_DELAY)
}

// ---------------------------------------------------------------------------
// OS command injection
// ---------------------------------------------------------------------------

const PING_OUTPUT: &str = "1 packets transmitted, 1 received, 0% packet loss\n";

/// PLANTED (time-based): `host` is pasted into `ping -c 1 <host>`; an injected
/// `sleep N` after a separator delays the answer by `N` seconds. No command is
/// ever run. `POST` reads `host` from a JSON body.
#[must_use]
pub fn cmdi_time(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let host = if req.method == "POST" {
        match json_body(body).and_then(|v| v["host"].as_str().map(str::to_owned)) {
            Some(h) => h,
            None => {
                return Reply::new(Out::json(
                    400,
                    &json!({ "error": "expected a JSON object with a string \"host\"" }),
                ));
            }
        }
    } else {
        value(req, body, "host")
    };
    if fixed {
        return lookup_host(&host);
    }
    let reply = Reply::new(text(200, PING_OUTPUT));
    match sim::cmd_sleep(&host) {
        Some(d) => reply.after(d).fired(true),
        None => reply,
    }
}

fn lookup_host(host: &str) -> Reply {
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if ok {
        Reply::new(text(200, PING_OUTPUT))
    } else {
        Reply::new(Out::json(400, &json!({ "error": "invalid host" })))
    }
}

/// Control: `host` must be a host name; anything else is refused at once.
#[must_use]
pub fn control_cmd_lookup(req: &Request, body: &[u8]) -> Reply {
    lookup_host(&value(req, body, "host"))
}

// ---------------------------------------------------------------------------
// Server-side template injection
// ---------------------------------------------------------------------------

/// PLANTED: `name` is rendered as a template: `{{ e }}`, `${ e }`,
/// `<%= e %>` and `#{ e }` evaluate small integer expressions.
#[must_use]
pub fn ssti(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let name = value(req, body, "name");
    if fixed {
        return control_ssti_echo(req, body);
    }
    match sim::render(&name) {
        Ok(r) => {
            Reply::new(page("Hello", &format!("<h1>Hello, {}</h1>", r.text))).fired(r.evaluated > 0)
        }
        Err(sim::TemplateError) => Reply::new(text(
            500,
            "TemplateSyntaxError: unexpected token in expression\n",
        )),
    }
}

/// Control: the name is echoed as text, never evaluated; the page happens to
/// contain the number 49.
#[must_use]
pub fn control_ssti_echo(req: &Request, body: &[u8]) -> Reply {
    let name = html_escape(&value(req, body, "name"));
    Reply::new(page(
        "Hello",
        &format!("<h1>Hello, {name}</h1><p>Page 7 of 49</p>"),
    ))
}

// ---------------------------------------------------------------------------
// Path traversal
// ---------------------------------------------------------------------------

fn file_reply(path: &str) -> Reply {
    sim::file_at(path).map_or_else(
        || Reply::new(text(404, "no such file\n")),
        |c| Reply::new(text(200, c).with_header("X-Content-Type-Options", "nosniff".to_owned())),
    )
}

/// PLANTED: `name` is joined to the documents directory of an in-memory file
/// tree and `..` is followed, the value is decoded twice, `\` counts as `/`
/// and an absolute path replaces the directory.
#[must_use]
pub fn traversal(req: &Request, body: &[u8], fixed: bool) -> Reply {
    if fixed {
        return control_file(req, body);
    }
    let name = percent_decode(&value(req, body, "name"));
    let path = sim::resolve(&name);
    let reply = file_reply(&path);
    let out_of_docs = reply.out.status == 200 && !path.starts_with("docs/");
    reply.fired(out_of_docs)
}

/// Control: only the last segment of the name is used, inside the documents
/// directory. `../readme.txt` serves the readme; `../../etc/passwd` is `404`.
#[must_use]
pub fn control_file(req: &Request, body: &[u8]) -> Reply {
    let name = value(req, body, "name").replace('\\', "/");
    let base = name.rsplit('/').next().unwrap_or("");
    file_reply(&format!("{}/{base}", sim::DOCS_DIR))
}

// ---------------------------------------------------------------------------
// XML external entities
// ---------------------------------------------------------------------------

fn xml_reply(body: &[u8], allow_dtd: bool) -> Reply {
    match xml::read(body, allow_dtd) {
        Ok(t) => {
            let fired = allow_dtd && String::from_utf8_lossy(body).contains("<!ENTITY");
            Reply::new(Out::text(200, "application/xml", &xml::answer(&t))).fired(fired)
        }
        Err(e) => Reply::new(Out::text(400, "application/xml", &xml::error_answer(e))),
    }
}

/// PLANTED: an XML body is read with its DOCTYPE; internal entities and
/// `file:` entities (over the in-memory tree) are expanded into the answer.
#[must_use]
pub fn xxe(body: &[u8], fixed: bool) -> Reply {
    xml_reply(body, !fixed)
}

/// Control: the same reader with DTDs refused.
#[must_use]
pub fn control_xml_safe(body: &[u8]) -> Reply {
    xml_reply(body, false)
}

// ---------------------------------------------------------------------------
// Redirects, header injection, host header, CORS
// ---------------------------------------------------------------------------

/// A target the redirect controls accept: a path under `/app/`.
fn local_target(v: &str) -> &str {
    if v.starts_with("/app/") && v.len() <= 512 && !v.contains('\\') && !has_control(v) {
        v
    } else {
        REDIRECT_HOME
    }
}

fn is_foreign(v: &str) -> bool {
    !v.starts_with("/app/") || v.starts_with("//")
}

/// PLANTED: `url` becomes the `Location` of a `302` as it is. Control
/// characters in it are refused (the header injection has its own issue).
#[must_use]
pub fn redirect(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let url = value(req, body, "url");
    if has_control(&url) || url.len() > 1024 {
        return Reply::new(text(400, "bad url\n"));
    }
    if fixed {
        return Reply::new(Out::redirect(302, local_target(&url)));
    }
    Reply::new(Out::redirect(302, &url)).fired(is_foreign(&url))
}

/// PLANTED: `url` is the target of a `<meta http-equiv="refresh">`.
#[must_use]
pub fn redirect_meta(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let url = value(req, body, "url");
    let target = if fixed { local_target(&url) } else { &url };
    let out = page(
        "Redirecting",
        &format!(
            "<meta http-equiv=\"refresh\" content=\"0; url={}\"><p>Redirecting</p>",
            html_escape(target)
        ),
    );
    Reply::new(out).fired(!fixed && is_foreign(&url))
}

/// Control: redirects only to a path under `/app/`; same-site targets are
/// echoed, everything else goes home.
#[must_use]
pub fn control_redirect_local(req: &Request, body: &[u8]) -> Reply {
    let next = value(req, body, "next");
    Reply::new(Out::redirect(302, local_target(&next)))
}

/// Control: redirects only to one of [`REDIRECT_ALLOWED`]; the `Location` is
/// the list's own text.
#[must_use]
pub fn control_redirect_allow(req: &Request, body: &[u8]) -> Reply {
    let to = value(req, body, "to");
    let target = REDIRECT_ALLOWED
        .iter()
        .find(|a| **a == to)
        .copied()
        .unwrap_or(REDIRECT_HOME);
    Reply::new(Out::redirect(302, target))
}

fn is_header_line(l: &str) -> bool {
    l.split_once(':').is_some_and(|(n, _)| {
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// The header value a vulnerable server would write for `v`.
///
/// Line breaks start new header lines (those that look like headers), a blank line ends the
/// value (the head is never split from the body), other control characters go.
#[must_use]
pub fn injectable_header_value(v: &str) -> String {
    let v: String = v.chars().take(256).collect();
    let normalised = v.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = normalised.split('\n');
    let clean = |l: &str| {
        l.chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect::<String>()
    };
    let mut out = clean(lines.next().unwrap_or(""));
    for l in lines {
        if l.is_empty() {
            break;
        }
        let l = clean(l);
        if is_header_line(&l) {
            out.push_str("\r\n");
            out.push_str(&l);
        }
    }
    out
}

/// PLANTED: `lang` goes into the header `X-Preferred-Language` with its line
/// breaks, so an injected line becomes a header of the response.
#[must_use]
pub fn crlf(req: &Request, body: &[u8], fixed: bool) -> Reply {
    let lang = value(req, body, "lang");
    if fixed {
        return control_crlf_safe(req, body);
    }
    let v = injectable_header_value(&lang);
    let out = Out::json(200, &json!({ "saved": true })).with_header("X-Preferred-Language", v);
    Reply::new(out).fired(lang.contains(['\r', '\n']))
}

/// Control: the value goes into the same header with every control character
/// removed, so text such as `X-Injected: 1` stays inside one header value.
#[must_use]
pub fn control_crlf_safe(req: &Request, body: &[u8]) -> Reply {
    let lang: String = value(req, body, "lang")
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect();
    Reply::new(Out::json(200, &json!({ "saved": true })).with_header("X-Preferred-Language", lang))
}

fn header_text(req: &Request, name: &str) -> String {
    req.header(name).map_or_else(String::new, |v| {
        String::from_utf8_lossy(v)
            .chars()
            .filter(|c| !c.is_control())
            .take(253)
            .collect()
    })
}

fn reset_page(host: &str) -> Out {
    page(
        "Password reset",
        &format!(
            "<h1>Password reset</h1><p>We sent you a link: <a href=\"http://{}/app/vuln/host/confirm?token=reset-0001\">choose a new password</a>.</p>",
            html_escape(host)
        ),
    )
}

fn is_own_host(host: &str) -> bool {
    let name = host.rsplit_once(':').map_or(host, |(h, p)| {
        if p.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    matches!(
        name,
        "127.0.0.1" | "localhost" | "[::1]" | "testbed" | "testbed.test"
    ) || name == crate::endpoints::orders::OTHER_HOST
}

/// PLANTED: the link in the page is built from `X-Forwarded-Host`, else from
/// the `Host` header, as it arrived.
#[must_use]
pub fn host_header(req: &Request, fixed: bool) -> Reply {
    if fixed {
        return control_host_safe();
    }
    let forwarded = header_text(req, "x-forwarded-host");
    let host = if forwarded.is_empty() {
        header_text(req, "host")
    } else {
        forwarded.clone()
    };
    Reply::new(reset_page(&host)).fired(!forwarded.is_empty() || !is_own_host(&host))
}

/// Control: the link always uses [`SITE_HOST`].
#[must_use]
pub fn control_host_safe() -> Reply {
    Reply::new(reset_page(SITE_HOST))
}

fn account_data() -> Value {
    json!({ "account": "alice", "balance_cents": 12_345 })
}

/// PLANTED: any `Origin` is echoed in `Access-Control-Allow-Origin`, with
/// credentials allowed.
#[must_use]
pub fn cors_reflect(req: &Request, fixed: bool) -> Reply {
    if fixed {
        return control_cors_allowlist(req);
    }
    let mut out = Out::json(200, &account_data());
    let origin = header_text(req, "origin");
    let reflected = !origin.is_empty();
    if reflected {
        out = out
            .with_header("Access-Control-Allow-Origin", origin)
            .with_header("Access-Control-Allow-Credentials", "true".to_owned());
    }
    Reply::new(out).fired(reflected)
}

/// Control: only [`CORS_ALLOWED_ORIGIN`] is echoed (with credentials);
/// every other origin gets no CORS headers.
#[must_use]
pub fn control_cors_allowlist(req: &Request) -> Reply {
    let mut out = Out::json(200, &account_data()).with_header("Vary", "Origin".to_owned());
    if header_text(req, "origin") == CORS_ALLOWED_ORIGIN {
        out = out
            .with_header(
                "Access-Control-Allow-Origin",
                CORS_ALLOWED_ORIGIN.to_owned(),
            )
            .with_header("Access-Control-Allow-Credentials", "true".to_owned());
    }
    Reply::new(out)
}

/// Control: public data with `Access-Control-Allow-Origin: *` and no
/// credentials.
#[must_use]
pub fn control_cors_public() -> Reply {
    let out = Out::json(200, &json!({ "products": PRODUCTS.len() }))
        .with_header("Access-Control-Allow-Origin", "*".to_owned());
    Reply::new(out)
}

// ---------------------------------------------------------------------------
// Exposed files
// ---------------------------------------------------------------------------

fn not_found() -> Reply {
    Reply::new(text(404, "not found\n"))
}

/// PLANTED: `.git/HEAD` of a fake checkout.
#[must_use]
pub fn exposed_git(fixed: bool) -> Reply {
    if fixed {
        return not_found();
    }
    Reply::new(text(200, GIT_HEAD)).fired(true)
}

/// PLANTED: a fake `.env`.
#[must_use]
pub fn exposed_env(fixed: bool) -> Reply {
    if fixed {
        return not_found();
    }
    Reply::new(text(200, FAKE_ENV)).fired(true)
}

/// PLANTED: a fake backup archive.
#[must_use]
pub fn exposed_backup(fixed: bool) -> Reply {
    if fixed {
        return not_found();
    }
    let out = Out {
        status: 200,
        headers: vec![("Content-Type", "application/zip".to_owned())],
        body: FAKE_ZIP.to_vec(),
    };
    Reply::new(out).fired(true)
}

/// PLANTED: a hidden administrator page (found by content discovery only).
#[must_use]
pub fn exposed_admin(fixed: bool) -> Reply {
    if fixed {
        return not_found();
    }
    Reply::new(page(
        "Administrator login",
        "<h1>Administrator login</h1><p>Authorised staff only.</p><input type=\"password\" name=\"pw\">",
    ))
    .fired(true)
}

/// Control: a site that answers `200` and the same page to every path under
/// it (a soft 404), `.env` and `.git/HEAD` included.
#[must_use]
pub fn control_soft_404() -> Reply {
    Reply::new(page(
        "Oops",
        "<h1>Sorry</h1><p>We could not find the page you were looking for.</p>",
    ))
}

/// Control: a plain page in a directory that has nothing else (every other
/// path under it is the ordinary `404`).
#[must_use]
pub fn control_clean_index() -> Reply {
    Reply::new(page(
        "Clean",
        "<h1>Nothing to see</h1><p>This directory is clean.</p>",
    ))
}
