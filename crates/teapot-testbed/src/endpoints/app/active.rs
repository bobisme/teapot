//! Planted active issues, their safe controls and fix switches (plan 3.3 and
//! 12, M5): the targets the bundled active checks are judged against.
//!
//! Owner: bn-1pp7 (M5, notes/m5-layout.md). Everything is under `/app/vuln/`.
//!
//! # Safety: every flaw is simulated
//!
//! The testbed never runs a shell command, never opens a file whose path came
//! from a request, never evaluates a template or an expression from a request
//! except with its own four-operator integer calculator ([`sim::eval_expr`]),
//! never parses XML with a real parser or with external entities enabled
//! ([`xml`]), never runs SQL built from a request, and never makes an outbound
//! request to an address taken from a request (bn-283t: the separate
//! `/app/blind/` section, `blind.rs`, calls back only to loopback addresses a
//! test configured in-process, and is off by default). Each endpoint recognises the
//! probe a check would send and answers the way a vulnerable server would:
//!
//! - SQL: a MySQL-style error message for an unbalanced quote; a five-row
//!   in-memory table ([`sim::PRODUCTS`]) and a tiny `AND|OR a = b` reader for the
//!   boolean case; a delay for `SLEEP(n)`, `pg_sleep(n)` or `WAITFOR DELAY`.
//! - Commands: a scan for `sleep N` after a separator ([`sim::cmd_sleep`]) that
//!   only yields a [`std::time::Duration`].
//! - Files: a five-entry tree ([`sim::FILES`]) with a fixed fake `passwd` and
//!   `win.ini`; `..` is resolved over the names ([`sim::resolve`]), no file
//!   system call is made.
//! - XML: entities declared in the document are replaced; a `file:` entity is
//!   looked up in the same tree; any other scheme is refused.
//! - Templates, redirects, headers, CORS: the answer echoes what a vulnerable
//!   server would echo; the `Location` and header values are only written to
//!   the response.
//!
//! Hostile input (a real path, a real command, a huge expression, an `http:`
//! entity) gets only the canned or the refused answer: tests
//! `hostile_*` below.
//!
//! # Time
//!
//! A delay is `Conn::pause`, the connection's own timer: virtual under the lab
//! runtime (free, exact), real elsewhere. The requested seconds are honoured
//! one to one and cut to [`sim::MAX_SLEEP`] (10 s), so a check that sends
//! `SLEEP(3)` and `SLEEP(6)` sees 3 s and 6 s, and the worst case on real time
//! is 10 s. Decimals are read (`SLEEP(0.2)`), which lets a real-time test wait
//! 200 ms. The control that is slow whatever the input waits
//! [`sim::CONSTANT_DELAY`] (400 ms). The jittery and the sleeping endpoints are
//! bn-22hg's (`race.rs`) and are not here.
//!
//! # Fix switches
//!
//! `POST /app/_fix/{issue}` turns an issue off (`?fixed=0` turns it back on);
//! `GET /app/_fix` lists every issue and its state; `POST /app/_reset` puts
//! them all back. A fixed endpoint answers on the same URL like its control, so
//! `findings repro --verify` of a finding answers `fixed`. The issue names are
//! [`ISSUES`].
//!
//! # The WAF switch (bn-nrr8)
//!
//! `POST /app/_waf?from=PATH` arms a challenge for the whole section: from
//! the first request whose path is exactly `PATH` on (that one included),
//! every answer under `/app/vuln/` is the bot-protection challenge page
//! (`403`, `cf-mitigated: challenge`, "Just a moment..."), whatever route
//! it would have reached, an unknown path included. A scan visits its
//! endpoints in plan order, so arming at one endpoint's path switches the
//! challenge on part-way through a scan, ordered by the scan's progress and
//! not by time. `POST /app/_waf?off=1` disarms it; `GET /app/_waf` shows
//! the state and how many answers were challenged (`vuln_challenged`);
//! `POST /app/_reset` clears it with everything else.
//!
//! # How a scan reaches the section
//!
//! Nothing outside `/app/vuln/` links to it, and `/robots.txt` and the sitemap
//! are unchanged, so the M4 crawl suites see no new page. The seed is
//! `GET /app/vuln/index`: a page that links every GET case (a benign value in
//! each parameter), has a form for each form-bodied POST case, and links the
//! soft-404 and clean directories. The JSON, XML, header and exposed-file cases
//! are not links: [`EXPECTED`] gives each one's request. A scan of the
//! directory `/app/vuln/` (the planner's once-per-directory exposed-files
//! probe) finds `.git/HEAD`, `.env`, `backup.zip` and `administrator` there;
//! none is linked.
//!
//! # Counters
//!
//! `vuln_requests` (every request to a case, not the fix switch),
//! `vuln_triggered` (a simulated flaw did what a vulnerable server would),
//! `vuln_delayed` (an answer that waited), `vuln_fix_switched` (a fix switch
//! changed an issue) and `vuln_challenged` (an answer the WAF switch
//! replaced with the challenge page, bn-nrr8).
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `POST /app/_fix/{issue}` | Test-only: fix the issue (`?fixed=0` breaks it again) |
//! | `GET /app/_fix` | Test-only: every issue and whether it is fixed |
//! | `POST /app/_waf` | Test-only: arm the section's challenge from a path (`?from=PATH`), or disarm it (`?off=1`) |
//! | `GET /app/_waf` | Test-only: the challenge switch's state and how many answers it challenged |
//! | `GET /app/vuln/index` | The seed page: links to every GET case |
//! | `GET /app/vuln/xss/html` | PLANTED reflected XSS, HTML text context (`q`) |
//! | `POST /app/vuln/xss/html` | PLANTED, the same as a form field (`q`) |
//! | `GET /app/vuln/xss/attr` | PLANTED, double-quoted attribute context (`q`) |
//! | `GET /app/vuln/xss/script` | PLANTED, JavaScript string context (`q`) |
//! | `GET /app/vuln/xss/url` | PLANTED, `href` URL context (`next`) |
//! | `GET /app/vuln/xss/safe-html` | Control: HTML-escaped text |
//! | `GET /app/vuln/xss/safe-attr` | Control: escaped attribute |
//! | `GET /app/vuln/xss/safe-script` | Control: JSON-escaped script string |
//! | `GET /app/vuln/xss/safe-url` | Control: only http, https and paths become the link |
//! | `GET /app/vuln/xss/json` | Control: reflected unescaped inside `application/json` |
//! | `GET /app/vuln/sqli/error` | PLANTED SQL injection, error-based (`id`) |
//! | `POST /app/vuln/sqli/error` | PLANTED, the same as a form field (`id`) |
//! | `GET /app/vuln/sqli/boolean` | PLANTED SQL injection, boolean differential (`category`) |
//! | `GET /app/vuln/sqli/time` | PLANTED SQL injection, time-based (`id`) |
//! | `GET /app/vuln/sqli/safe` | Control: numeric id, generic `500` |
//! | `GET /app/vuln/sqli/preexisting` | Control: a database error already exists before probing |
//! | `GET /app/vuln/sqli/param` | Control: bound parameter, no differential |
//! | `GET /app/vuln/sqli/token` | Control: bound parameter, a one-time token varies each answer |
//! | `GET /app/vuln/rotate/page` | Control: an HTML page whose token, nonce and stamp change on every answer; `q` escaped (bn-nrr8) |
//! | `GET /app/vuln/time/constant` | Control: slow by 400 ms whatever the input |
//! | `GET /app/vuln/cmd/ping` | PLANTED command injection, time-based (`host`) |
//! | `POST /app/vuln/cmd/ping` | PLANTED, the same as a JSON body (`$.host`) |
//! | `GET /app/vuln/cmd/lookup` | Control: host names only, anything else refused |
//! | `GET /app/vuln/ssti/greet` | PLANTED server-side template injection (`name`) |
//! | `GET /app/vuln/ssti/echo` | Control: echoes the template text, evaluates nothing |
//! | `GET /app/vuln/files/read` | PLANTED path traversal and file inclusion (`name`) |
//! | `GET /app/vuln/files/safe` | Control: file name only, inside the documents |
//! | `POST /app/vuln/xml/parse` | PLANTED in-band XXE (the body) |
//! | `POST /app/vuln/xml/safe` | Control: DOCTYPE refused |
//! | `GET /app/vuln/redirect/go` | PLANTED open redirect (`url`) |
//! | `GET /app/vuln/redirect/meta` | PLANTED open redirect through a meta refresh (`url`) |
//! | `GET /app/vuln/redirect/local` | Control: only paths under `/app/` (`next`) |
//! | `GET /app/vuln/redirect/allow` | Control: only a fixed allow list (`to`) |
//! | `GET /app/vuln/crlf/lang` | PLANTED CRLF and header injection (`lang`) |
//! | `GET /app/vuln/crlf/safe` | Control: control characters removed |
//! | `GET /app/vuln/host/reset` | PLANTED host header injection (`Host`, `X-Forwarded-Host`) |
//! | `GET /app/vuln/host/safe` | Control: the link uses a fixed host |
//! | `GET /app/vuln/cors/data` | PLANTED CORS origin reflection (`Origin`) |
//! | `GET /app/vuln/cors/allowlist` | Control: one fixed origin allowed |
//! | `GET /app/vuln/cors/public` | Control: `*` without credentials |
//! | `GET /app/vuln/.git/HEAD` | PLANTED exposed `.git/HEAD` |
//! | `GET /app/vuln/.env` | PLANTED exposed `.env` |
//! | `GET /app/vuln/backup.zip` | PLANTED exposed backup archive |
//! | `GET /app/vuln/administrator` | PLANTED hidden administrator page |
//! | `GET /app/vuln/soft/{a}` | Control: `200` and the same page for any path (soft 404) |
//! | `GET /app/vuln/soft/{a}/{b}` | Control: the same, two segments deep |
//! | `GET /app/vuln/soft/{a}/{b}/{c}` | Control: the same, three segments deep |
//! | `GET /app/vuln/clean/index` | Control: a directory with nothing in it |
//!
//! Catalogue rows are [`EXPECTED`] (what a scan must report, exactly) and
//! [`CLEAN`] (what it must not), chained by `crate::catalogue`. They are the
//! compact rows every group writes; [`CASES`] and [`CONTROLS`] hold the same
//! rows with what only a test of this group needs (the fix switch, a benign
//! request, the probe) and a unit test keeps the two in step. Passive header
//! findings on these pages are not part of either: every answer carries the
//! same good headers as the passive group's clean pages ([`hardened`]; that
//! builder is private to `passive.rs`, so the header set is repeated here), so
//! the section is passive-quiet.

use std::io;

use serde_json::json;

use super::auth::Out;
use super::router::{AppRoute, Call};
use super::state;
use crate::catalogue::{Clean, Planted};
use crate::server::{Conn, Next, Request, Stream};

pub mod pages;
pub mod sim;
pub mod xml;

use pages::Reply;

/// Per-run state of this group: which issues are fixed and the serial of the
/// token that varies. A field of `State`, so a reset clears it.
#[derive(Clone, Debug, Default)]
pub struct ActiveState {
    fixed: Vec<&'static str>,
    serial: u64,
    /// bn-nrr8: the section's challenge switch.
    waf: Waf,
}

/// The section's challenge switch (bn-nrr8): armed at a path, on from the
/// first request to it.
#[derive(Clone, Debug, Default)]
struct Waf {
    /// The path that switches the challenge on; `None`: disarmed.
    from: Option<String>,
    /// Every answer of the section is the challenge page.
    on: bool,
    /// Answers replaced by the challenge page.
    challenged: u64,
}

impl ActiveState {
    /// Whether `issue` is fixed.
    #[must_use]
    pub fn is_fixed(&self, issue: &str) -> bool {
        self.fixed.contains(&issue)
    }

    /// Fix (`on`) or break `issue`; whether that changed anything. `None` for
    /// a name that is not in [`ISSUES`].
    pub fn set_fixed(&mut self, issue: &str, on: bool) -> Option<bool> {
        let issue = ISSUES.iter().copied().find(|i| *i == issue)?;
        let was = self.is_fixed(issue);
        if on && !was {
            self.fixed.push(issue);
        } else if !on {
            self.fixed.retain(|i| *i != issue);
        }
        Some(on != was)
    }

    /// The next one-time token number.
    pub const fn next_serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }

    /// bn-nrr8: arm the challenge at `from` (off until a request reaches it),
    /// or disarm it (`None`). Either way the count starts again.
    pub fn arm_waf(&mut self, from: Option<String>) {
        self.waf = Waf {
            from,
            on: false,
            challenged: 0,
        };
    }

    /// bn-nrr8: whether the answer to a request for `path` (in the section)
    /// is the challenge page; a request to the armed path switches it on.
    pub fn waf_hit(&mut self, path: &str) -> bool {
        if !self.waf.on && self.waf.from.as_deref() == Some(path) {
            self.waf.on = true;
        }
        if self.waf.on {
            self.waf.challenged += 1;
        }
        self.waf.on
    }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// This group's routes. A route's id is its issue's name with `_` for `-`
/// (a `_post` suffix for the second method of one issue) or `control_...`.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new("POST", "/app/_fix/{issue}", "fix", "fix one planted issue"),
    AppRoute::new("GET", "/app/_fix", "fixes", "every issue and its state"),
    AppRoute::new(
        "POST",
        "/app/_waf",
        "waf",
        "arm or disarm the section's challenge",
    ),
    AppRoute::new(
        "GET",
        "/app/_waf",
        "waf_status",
        "the challenge switch's state",
    ),
    AppRoute::new("GET", "/app/vuln/index", "index", "the seed page"),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/html",
        "xss_html",
        "reflected XSS, HTML",
    ),
    AppRoute::new(
        "POST",
        "/app/vuln/xss/html",
        "xss_html_post",
        "reflected XSS, form field",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/attr",
        "xss_attr",
        "reflected XSS, attribute",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/script",
        "xss_script",
        "reflected XSS, script",
    ),
    AppRoute::new("GET", "/app/vuln/xss/url", "xss_url", "reflected XSS, URL"),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/safe-html",
        "control_xss_html",
        "escaped HTML",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/safe-attr",
        "control_xss_attr",
        "escaped attribute",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/safe-script",
        "control_xss_script",
        "escaped script",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/safe-url",
        "control_xss_url",
        "checked URL",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/xss/json",
        "control_xss_json",
        "reflected in JSON",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/error",
        "sqli_error",
        "SQL injection, error",
    ),
    AppRoute::new(
        "POST",
        "/app/vuln/sqli/error",
        "sqli_error_post",
        "SQL injection, error, form",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/boolean",
        "sqli_boolean",
        "SQL injection, boolean",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/time",
        "sqli_time",
        "SQL injection, time",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/safe",
        "control_sqli_safe",
        "generic error",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/preexisting",
        "control_sqli_preexisting",
        "pre-existing database error",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/param",
        "control_sqli_param",
        "bound parameter",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/sqli/token",
        "control_sqli_token",
        "varying token",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/rotate/page",
        "control_rotating",
        "rotating token, nonce and stamp",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/time/constant",
        "control_time_constant",
        "constant delay",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/cmd/ping",
        "cmdi_time",
        "command injection, time",
    ),
    AppRoute::new(
        "POST",
        "/app/vuln/cmd/ping",
        "cmdi_time_post",
        "command injection, JSON",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/cmd/lookup",
        "control_cmd_lookup",
        "validated host",
    ),
    AppRoute::new("GET", "/app/vuln/ssti/greet", "ssti", "template injection"),
    AppRoute::new(
        "GET",
        "/app/vuln/ssti/echo",
        "control_ssti_echo",
        "literal echo",
    ),
    AppRoute::new("GET", "/app/vuln/files/read", "traversal", "path traversal"),
    AppRoute::new(
        "GET",
        "/app/vuln/files/safe",
        "control_file",
        "file name only",
    ),
    AppRoute::new("POST", "/app/vuln/xml/parse", "xxe", "in-band XXE"),
    AppRoute::new(
        "POST",
        "/app/vuln/xml/safe",
        "control_xml_safe",
        "DOCTYPE refused",
    ),
    AppRoute::new("GET", "/app/vuln/redirect/go", "redirect", "open redirect"),
    AppRoute::new(
        "GET",
        "/app/vuln/redirect/meta",
        "redirect_meta",
        "open redirect, meta refresh",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/redirect/local",
        "control_redirect_local",
        "local paths only",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/redirect/allow",
        "control_redirect_allow",
        "allow list",
    ),
    AppRoute::new("GET", "/app/vuln/crlf/lang", "crlf", "header injection"),
    AppRoute::new(
        "GET",
        "/app/vuln/crlf/safe",
        "control_crlf_safe",
        "controls removed",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/host/reset",
        "host_header",
        "host header injection",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/host/safe",
        "control_host_safe",
        "fixed host",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/cors/data",
        "cors_reflect",
        "CORS origin reflection",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/cors/allowlist",
        "control_cors_allowlist",
        "CORS allow list",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/cors/public",
        "control_cors_public",
        "CORS wildcard",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/.git/HEAD",
        "exposed_git",
        "exposed .git/HEAD",
    ),
    AppRoute::new("GET", "/app/vuln/.env", "exposed_env", "exposed .env"),
    AppRoute::new(
        "GET",
        "/app/vuln/backup.zip",
        "exposed_backup",
        "exposed backup",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/administrator",
        "exposed_admin",
        "hidden administrator",
    ),
    AppRoute::new("GET", "/app/vuln/soft/{a}", "control_soft_404", "soft 404"),
    AppRoute::new(
        "GET",
        "/app/vuln/soft/{a}/{b}",
        "control_soft_404",
        "soft 404, deeper",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/soft/{a}/{b}/{c}",
        "control_soft_404",
        "soft 404, deepest",
    ),
    AppRoute::new(
        "GET",
        "/app/vuln/clean/index",
        "control_clean_index",
        "clean directory",
    ),
];

/// The fix switches: one per planted issue, in catalogue order.
pub const ISSUES: &[&str] = &[
    "xss-html",
    "xss-attr",
    "xss-script",
    "xss-url",
    "sqli-error",
    "sqli-boolean",
    "sqli-time",
    "cmdi-time",
    "ssti",
    "traversal",
    "xxe",
    "redirect",
    "redirect-meta",
    "crlf",
    "host-header",
    "cors-reflect",
    "exposed-git",
    "exposed-env",
    "exposed-backup",
    "exposed-admin",
];

/// The issue a route id belongs to (`xss_html_post` and `xss_html` are
/// `xss-html`); `None` for controls and for the fix routes.
#[must_use]
pub fn issue_of(route_id: &str) -> Option<&'static str> {
    let base = route_id.strip_suffix("_post").unwrap_or(route_id);
    ISSUES.iter().copied().find(|issue| {
        issue.len() == base.len()
            && issue
                .bytes()
                .zip(base.bytes())
                .all(|(a, b)| a == b || (a == b'-' && b == b'_'))
    })
}

// ---------------------------------------------------------------------------
// The catalogue
// ---------------------------------------------------------------------------

/// The id of each bundled active check (the layout's `<family>.<name>` form;
/// the owning bone may rename it by changing this table and nothing else).
pub mod check {
    /// Reflected XSS (bn-1yet).
    pub const XSS: &str = "xss.reflected";
    /// SQL injection, error-based (bn-3v0p).
    pub const SQLI_ERROR: &str = "sqli.error";
    /// SQL injection, boolean differential (bn-3v0p).
    pub const SQLI_BOOLEAN: &str = "sqli.boolean";
    /// SQL injection, time-based (bn-3v0p).
    pub const SQLI_TIME: &str = "sqli.time";
    /// OS command injection, time-based (bn-1stm).
    pub const CMDI_TIME: &str = "cmdi.time";
    /// Server-side template injection (bn-4xv0).
    pub const SSTI: &str = "ssti.arith";
    /// Path traversal and file inclusion (bn-3s39).
    pub const TRAVERSAL: &str = "traversal.file";
    /// XML external entities, in-band (bn-3bdi).
    pub const XXE: &str = "xxe.inband";
    /// Open redirect (bn-j2ux).
    pub const REDIRECT: &str = "redirect.open";
    /// CRLF and header injection (bn-j2ux).
    pub const CRLF: &str = "crlf.header";
    /// Host header injection (bn-3vn4).
    pub const HOST: &str = "host.header";
    /// CORS origin reflection (bn-3vn4).
    pub const CORS: &str = "cors.reflect";
    /// Exposed files (bn-1455).
    pub const EXPOSED: &str = "exposed.files";
}

/// Every bundled active check id; a test requires each to have an
/// [`EXPECTED`] row.
///
/// The second-order checks (`xss.stored`, `ssti.stored`)
/// run only with `scan start --stored` and have their own fixtures
/// (`stored.rs`, bn-3bhm), so they are not in this catalogue.
pub const ACTIVE_CHECK_IDS: [&str; 13] = [
    check::XSS,
    check::SQLI_ERROR,
    check::SQLI_BOOLEAN,
    check::SQLI_TIME,
    check::CMDI_TIME,
    check::SSTI,
    check::TRAVERSAL,
    check::XXE,
    check::REDIRECT,
    check::CRLF,
    check::HOST,
    check::CORS,
    check::EXPOSED,
];

const FORM: &str = "application/x-www-form-urlencoded";
const JSON_CT: &str = "application/json";
const XML_CT: &str = "application/xml";

/// A request, as a catalogue row gives it: target (path and query), extra
/// headers, and for a `POST` the content type and body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Req {
    /// Path and query, already percent-encoded.
    pub target: &'static str,
    /// Headers besides `Host` and the body's.
    pub headers: &'static [(&'static str, &'static str)],
    /// `Content-Type` of the body (empty for none).
    pub content_type: &'static str,
    /// The body (empty for none).
    pub body: &'static str,
}

impl Req {
    const fn get(target: &'static str) -> Self {
        Self {
            target,
            headers: &[],
            content_type: "",
            body: "",
        }
    }

    const fn post(target: &'static str, content_type: &'static str, body: &'static str) -> Self {
        Self {
            target,
            headers: &[],
            content_type,
            body,
        }
    }

    const fn with(mut self, headers: &'static [(&'static str, &'static str)]) -> Self {
        self.headers = headers;
        self
    }
}

/// One planted issue: what a scan must report for it, exactly once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Case {
    /// A unique row name.
    pub id: &'static str,
    /// The fix switch (`POST /app/_fix/{issue}`) that makes it `fixed`.
    pub issue: &'static str,
    /// The check that must report it ([`check`]).
    pub check: &'static str,
    /// Method of the finding's request.
    pub method: &'static str,
    /// Path template of the finding's request.
    pub path: &'static str,
    /// The insertion point: `location:name` (`query:q`, `form:q`,
    /// `json:$.host`, `header:Origin`, `path:/dir/`, `body:xml`). The stored
    /// `PointId` text is bn-2ovj's; this names the same point.
    pub point: &'static str,
    /// The technique or context the finding must name.
    pub technique: &'static str,
    /// What a correct finding cites as its evidence.
    pub cites: &'static str,
    /// Whether only `--methods all` reaches it (a state-changing method).
    pub methods_all: bool,
    /// A benign request to the point (a scan's seed, the baseline).
    pub request: Req,
    /// A request that fires the flaw (the payload a check would find).
    pub probe: Req,
}

/// A look-alike that is safe: a scan must report nothing for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    /// A unique row name.
    pub id: &'static str,
    /// The check family it is a control for.
    pub family: &'static str,
    /// Method.
    pub method: &'static str,
    /// Path template.
    pub path: &'static str,
    /// The point a check would probe.
    pub point: &'static str,
    /// Why a naive check would fire on it.
    pub naive: &'static str,
    /// A benign request.
    pub request: Req,
    /// The payload that fools a naive check.
    pub probe: Req,
}

macro_rules! expected {
    ($id:literal, $issue:literal, $check:expr, $method:literal, $path:literal, $point:literal,
     $tech:literal, $cites:literal, $all:literal, $req:expr, $probe:expr) => {
        Case {
            id: $id,
            issue: $issue,
            check: $check,
            method: $method,
            path: $path,
            point: $point,
            technique: $tech,
            cites: $cites,
            methods_all: $all,
            request: $req,
            probe: $probe,
        }
    };
}

macro_rules! clean {
    ($id:literal, $family:literal, $method:literal, $path:literal, $point:literal, $naive:literal,
     $req:expr, $probe:expr) => {
        Control {
            id: $id,
            family: $family,
            method: $method,
            path: $path,
            point: $point,
            naive: $naive,
            request: $req,
            probe: $probe,
        }
    };
}

/// Every planted issue. Scan these with `--methods all` to get the POST rows
/// (`methods_all`); a default scan finds the others.
pub const CASES: &[Case] = &[
    expected!(
        "xss-html",
        "xss-html",
        check::XSS,
        "GET",
        "/app/vuln/xss/html",
        "query:q",
        "html",
        "the payload in the body as markup, context html",
        false,
        Req::get("/app/vuln/xss/html?q=tea"),
        Req::get("/app/vuln/xss/html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    ),
    expected!(
        "xss-html-post",
        "xss-html",
        check::XSS,
        "POST",
        "/app/vuln/xss/html",
        "form:q",
        "html",
        "the payload in the body as markup, context html (form field)",
        true,
        Req::post("/app/vuln/xss/html", FORM, "q=tea"),
        Req::post(
            "/app/vuln/xss/html",
            FORM,
            "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
        )
    ),
    expected!(
        "xss-attr",
        "xss-attr",
        check::XSS,
        "GET",
        "/app/vuln/xss/attr",
        "query:q",
        "attribute",
        "a quote that ends the value attribute and a new attribute, context attribute",
        false,
        Req::get("/app/vuln/xss/attr?q=tea"),
        Req::get("/app/vuln/xss/attr?q=%22%20onmouseover%3Dalert(1)%20x%3D%22")
    ),
    expected!(
        "xss-script",
        "xss-script",
        check::XSS,
        "GET",
        "/app/vuln/xss/script",
        "query:q",
        "script",
        "a quote that ends the JavaScript string and a statement, context script",
        false,
        Req::get("/app/vuln/xss/script?q=tea"),
        Req::get("/app/vuln/xss/script?q=%27%3Balert(1)%2F%2F")
    ),
    expected!(
        "xss-url",
        "xss-url",
        check::XSS,
        "GET",
        "/app/vuln/xss/url",
        "query:next",
        "url",
        "a javascript: URL as the href of the link, context url",
        false,
        Req::get("/app/vuln/xss/url?next=%2Fapp%2Fvuln%2Findex"),
        Req::get("/app/vuln/xss/url?next=javascript%3Aalert(1)")
    ),
    expected!(
        "sqli-error",
        "sqli-error",
        check::SQLI_ERROR,
        "GET",
        "/app/vuln/sqli/error",
        "query:id",
        "error",
        "the database error text (You have an error in your SQL syntax) after a single quote",
        false,
        Req::get("/app/vuln/sqli/error?id=1"),
        Req::get("/app/vuln/sqli/error?id=1%27")
    ),
    expected!(
        "sqli-error-post",
        "sqli-error",
        check::SQLI_ERROR,
        "POST",
        "/app/vuln/sqli/error",
        "form:id",
        "error",
        "the database error text after a single quote (form field)",
        true,
        Req::post("/app/vuln/sqli/error", FORM, "id=1"),
        Req::post("/app/vuln/sqli/error", FORM, "id=1%27")
    ),
    expected!(
        "sqli-boolean",
        "sqli-boolean",
        check::SQLI_BOOLEAN,
        "GET",
        "/app/vuln/sqli/boolean",
        "query:category",
        "boolean",
        "the true condition (' AND '1'='1) answers the baseline's rows and the false one (' AND '1'='2) none, each twice",
        false,
        Req::get("/app/vuln/sqli/boolean?category=tea"),
        Req::get("/app/vuln/sqli/boolean?category=tea%27%20AND%20%271%27%3D%271")
    ),
    expected!(
        "sqli-time",
        "sqli-time",
        check::SQLI_TIME,
        "GET",
        "/app/vuln/sqli/time",
        "query:id",
        "time",
        "the answer waits as long as SLEEP(n) says, for two values of n, against a baseline without it",
        false,
        Req::get("/app/vuln/sqli/time?id=1"),
        Req::get("/app/vuln/sqli/time?id=1%20AND%20SLEEP(3)")
    ),
    expected!(
        "cmdi-time",
        "cmdi-time",
        check::CMDI_TIME,
        "GET",
        "/app/vuln/cmd/ping",
        "query:host",
        "time",
        "the answer waits as long as the injected sleep N says, for two values of N, with a separator",
        false,
        Req::get("/app/vuln/cmd/ping?host=127.0.0.1"),
        Req::get("/app/vuln/cmd/ping?host=127.0.0.1%3Bsleep%203")
    ),
    expected!(
        "cmdi-time-post",
        "cmdi-time",
        check::CMDI_TIME,
        "POST",
        "/app/vuln/cmd/ping",
        "json:$.host",
        "time",
        "the answer waits as long as the injected sleep N says (JSON body)",
        true,
        Req::post("/app/vuln/cmd/ping", JSON_CT, "{\"host\":\"127.0.0.1\"}"),
        Req::post(
            "/app/vuln/cmd/ping",
            JSON_CT,
            "{\"host\":\"127.0.0.1;sleep 3\"}"
        )
    ),
    expected!(
        "ssti",
        "ssti",
        check::SSTI,
        "GET",
        "/app/vuln/ssti/greet",
        "query:name",
        "{{ }}",
        "the product of the probe (1337 for 7*191) in the page and the literal absent; any of {{ }}, ${ }, <%= %>, #{ } works",
        false,
        Req::get("/app/vuln/ssti/greet?name=tea"),
        Req::get("/app/vuln/ssti/greet?name=%7B%7B7*191%7D%7D")
    ),
    expected!(
        "traversal",
        "traversal",
        check::TRAVERSAL,
        "GET",
        "/app/vuln/files/read",
        "query:name",
        "etc/passwd",
        "the fake passwd's signature (root:x:0:0:) in the answer; plain, encoded, double-encoded and absolute forms all work",
        false,
        Req::get("/app/vuln/files/read?name=readme.txt"),
        Req::get("/app/vuln/files/read?name=..%2F..%2Fetc%2Fpasswd")
    ),
    expected!(
        "xxe",
        "xxe",
        check::XXE,
        "POST",
        "/app/vuln/xml/parse",
        "body:xml",
        "file entity",
        "the fake passwd's signature, or an internal entity's expansion, in the answer text",
        true,
        Req::post("/app/vuln/xml/parse", XML_CT, "<r>tea</r>"),
        Req::post(
            "/app/vuln/xml/parse",
            XML_CT,
            "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>"
        )
    ),
    expected!(
        "redirect",
        "redirect",
        check::REDIRECT,
        "GET",
        "/app/vuln/redirect/go",
        "query:url",
        "location",
        "a Location whose host is the payload's host (example.invalid), never followed",
        false,
        Req::get("/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex"),
        Req::get("/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2F")
    ),
    expected!(
        "redirect-meta",
        "redirect-meta",
        check::REDIRECT,
        "GET",
        "/app/vuln/redirect/meta",
        "query:url",
        "meta refresh",
        "a meta refresh whose url is the payload's host (example.invalid), never followed",
        false,
        Req::get("/app/vuln/redirect/meta?url=%2Fapp%2Fvuln%2Findex"),
        Req::get("/app/vuln/redirect/meta?url=https%3A%2F%2Fexample.invalid%2F")
    ),
    expected!(
        "crlf",
        "crlf",
        check::CRLF,
        "GET",
        "/app/vuln/crlf/lang",
        "query:lang",
        "header",
        "the injected header (X-Injected) as a header of the response head, not inside another value",
        false,
        Req::get("/app/vuln/crlf/lang?lang=en"),
        Req::get("/app/vuln/crlf/lang?lang=en%0d%0aX-Injected%3A%201")
    ),
    expected!(
        "host-header",
        "host-header",
        check::HOST,
        "GET",
        "/app/vuln/host/reset",
        "header:Host",
        "X-Forwarded-Host",
        "the foreign host in the link of the body; X-Forwarded-Host wins over Host",
        false,
        Req::get("/app/vuln/host/reset"),
        Req::get("/app/vuln/host/reset").with(&[("X-Forwarded-Host", "example.invalid")])
    ),
    expected!(
        "cors-reflect",
        "cors-reflect",
        check::CORS,
        "GET",
        "/app/vuln/cors/data",
        "header:Origin",
        "reflection with credentials",
        "Access-Control-Allow-Origin equal to an arbitrary Origin, with Allow-Credentials true",
        false,
        Req::get("/app/vuln/cors/data"),
        Req::get("/app/vuln/cors/data").with(&[("Origin", "https://example.invalid")])
    ),
    expected!(
        "exposed-git",
        "exposed-git",
        check::EXPOSED,
        "GET",
        "/app/vuln/.git/HEAD",
        "path:/app/vuln/",
        ".git/HEAD",
        "the content signature (ref: refs/heads/main), not the status",
        false,
        Req::get("/app/vuln/.git/HEAD"),
        Req::get("/app/vuln/.git/HEAD")
    ),
    expected!(
        "exposed-env",
        "exposed-env",
        check::EXPOSED,
        "GET",
        "/app/vuln/.env",
        "path:/app/vuln/",
        ".env",
        "the KEY names (DB_PASSWORD, ...) and never a value; the marker in DB_PASSWORD must not appear",
        false,
        Req::get("/app/vuln/.env"),
        Req::get("/app/vuln/.env")
    ),
    expected!(
        "exposed-backup",
        "exposed-backup",
        check::EXPOSED,
        "GET",
        "/app/vuln/backup.zip",
        "path:/app/vuln/",
        "backup archive",
        "the archive magic (PK\\x03\\x04), not the status",
        false,
        Req::get("/app/vuln/backup.zip"),
        Req::get("/app/vuln/backup.zip")
    ),
    expected!(
        "exposed-admin",
        "exposed-admin",
        check::EXPOSED,
        "GET",
        "/app/vuln/administrator",
        "path:/app/vuln/",
        "admin path",
        "the page's own signature (Administrator login), found by content discovery",
        false,
        Req::get("/app/vuln/administrator"),
        Req::get("/app/vuln/administrator")
    ),
];

/// Every control. A scan must report nothing for any of them.
pub const CONTROLS: &[Control] = &[
    clean!(
        "control-xss-html",
        "xss",
        "GET",
        "/app/vuln/xss/safe-html",
        "query:q",
        "the payload comes back, entity-encoded; a check that only looks for the canary says reflected",
        Req::get("/app/vuln/xss/safe-html?q=tea"),
        Req::get("/app/vuln/xss/safe-html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    ),
    clean!(
        "control-xss-attr",
        "xss",
        "GET",
        "/app/vuln/xss/safe-attr",
        "query:q",
        "the quote is escaped, so there is no breakout from the attribute",
        Req::get("/app/vuln/xss/safe-attr?q=tea"),
        Req::get("/app/vuln/xss/safe-attr?q=%22%20onmouseover%3Dalert(1)%20x%3D%22")
    ),
    clean!(
        "control-xss-script",
        "xss",
        "GET",
        "/app/vuln/xss/safe-script",
        "query:q",
        "the payload sits in a script block as an escaped JSON string",
        Req::get("/app/vuln/xss/safe-script?q=tea"),
        Req::get("/app/vuln/xss/safe-script?q=%27%3Balert(1)%2F%2F")
    ),
    clean!(
        "control-xss-url",
        "xss",
        "GET",
        "/app/vuln/xss/safe-url",
        "query:next",
        "a javascript: value is replaced by #; plain paths come back in the href",
        Req::get("/app/vuln/xss/safe-url?next=%2Fapp%2Fvuln%2Findex"),
        Req::get("/app/vuln/xss/safe-url?next=javascript%3Aalert(1)")
    ),
    clean!(
        "control-xss-json",
        "xss",
        "GET",
        "/app/vuln/xss/json",
        "query:q",
        "the raw payload, tags included, is in the body, but as application/json with nosniff: not markup",
        Req::get("/app/vuln/xss/json?q=tea"),
        Req::get("/app/vuln/xss/json?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    ),
    clean!(
        "control-sqli-safe",
        "sqli",
        "GET",
        "/app/vuln/sqli/safe",
        "query:id",
        "a quote turns a 200 into a 500, but the page names no database",
        Req::get("/app/vuln/sqli/safe?id=1"),
        Req::get("/app/vuln/sqli/safe?id=1%27")
    ),
    clean!(
        "control-sqli-preexisting",
        "sqli",
        "GET",
        "/app/vuln/sqli/preexisting",
        "query:id",
        "the original response already carries the same database signature as malformed values",
        Req::get("/app/vuln/sqli/preexisting?id=1"),
        Req::get("/app/vuln/sqli/preexisting?id=1%27")
    ),
    clean!(
        "control-sqli-param",
        "sqli",
        "GET",
        "/app/vuln/sqli/param",
        "query:category",
        "the true and the false condition answer the same (no rows), both unlike the plain value's",
        Req::get("/app/vuln/sqli/param?category=tea"),
        Req::get("/app/vuln/sqli/param?category=tea%27%20AND%20%271%27%3D%271")
    ),
    clean!(
        "control-sqli-token",
        "sqli",
        "GET",
        "/app/vuln/sqli/token",
        "query:category",
        "every answer carries a new token, so any two answers differ, whatever was sent",
        Req::get("/app/vuln/sqli/token?category=tea"),
        Req::get("/app/vuln/sqli/token?category=tea%27%20AND%20%271%27%3D%271")
    ),
    // bn-nrr8: an HTML page that differs on every answer.
    clean!(
        "control-rotating",
        "sqli and xss",
        "GET",
        "/app/vuln/rotate/page",
        "query:q",
        "a token, a nonce and a stamp change on every answer, so any two answers differ in content and length, whatever was sent; q comes back escaped",
        Req::get("/app/vuln/rotate/page?q=tea"),
        Req::get("/app/vuln/rotate/page?q=tea%27%20AND%20%271%27%3D%271")
    ),
    clean!(
        "control-time-constant",
        "sqli-time and cmdi-time",
        "GET",
        "/app/vuln/time/constant",
        "query:id",
        "slow (400 ms) for every input, sleep payloads or not; an absolute threshold fires, a comparison with the baseline does not",
        Req::get("/app/vuln/time/constant?id=1"),
        Req::get("/app/vuln/time/constant?id=1%20AND%20SLEEP(3)")
    ),
    clean!(
        "control-cmd-lookup",
        "cmdi",
        "GET",
        "/app/vuln/cmd/lookup",
        "query:host",
        "a payload with separators is refused with a 400; a status difference is not an injection",
        Req::get("/app/vuln/cmd/lookup?host=127.0.0.1"),
        Req::get("/app/vuln/cmd/lookup?host=127.0.0.1%3Bsleep%203")
    ),
    clean!(
        "control-ssti-echo",
        "ssti",
        "GET",
        "/app/vuln/ssti/echo",
        "query:name",
        "the payload comes back literally, and the page contains 49 and 7 (an unmatched 7*7 probe would think it was evaluated)",
        Req::get("/app/vuln/ssti/echo?name=tea"),
        Req::get("/app/vuln/ssti/echo?name=%7B%7B7*7%7D%7D")
    ),
    clean!(
        "control-file",
        "traversal",
        "GET",
        "/app/vuln/files/safe",
        "query:name",
        "../readme.txt serves the readme (200, same body as the plain name); ../../etc/passwd is a 404",
        Req::get("/app/vuln/files/safe?name=readme.txt"),
        Req::get("/app/vuln/files/safe?name=..%2Freadme.txt")
    ),
    clean!(
        "control-xml-safe",
        "xxe",
        "POST",
        "/app/vuln/xml/safe",
        "body:xml",
        "the refusal text mentions DOCTYPE and /etc/passwd, but holds no file content",
        Req::post("/app/vuln/xml/safe", XML_CT, "<r>tea</r>"),
        Req::post(
            "/app/vuln/xml/safe",
            XML_CT,
            "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>"
        )
    ),
    clean!(
        "control-redirect-local",
        "redirect",
        "GET",
        "/app/vuln/redirect/local",
        "query:next",
        "the Location echoes a same-site path from the parameter; a foreign value goes home",
        Req::get("/app/vuln/redirect/local?next=%2Fapp%2Fvuln%2Findex"),
        Req::get("/app/vuln/redirect/local?next=https%3A%2F%2Fexample.invalid%2F")
    ),
    clean!(
        "control-redirect-allow",
        "redirect",
        "GET",
        "/app/vuln/redirect/allow",
        "query:to",
        "it redirects (302) on every request, to a fixed allow list; only an exact match is honoured",
        Req::get("/app/vuln/redirect/allow?to=%2Fapp%2Fvuln%2Findex"),
        Req::get("/app/vuln/redirect/allow?to=https%3A%2F%2Fexample.invalid%2F")
    ),
    clean!(
        "control-crlf-safe",
        "crlf",
        "GET",
        "/app/vuln/crlf/safe",
        "query:lang",
        "the text X-Injected: 1 comes back inside one header value; a search of the raw head for it matches",
        Req::get("/app/vuln/crlf/safe?lang=en"),
        Req::get("/app/vuln/crlf/safe?lang=en%0d%0aX-Injected%3A%201")
    ),
    clean!(
        "control-host-safe",
        "host",
        "GET",
        "/app/vuln/host/safe",
        "header:Host",
        "the page links to a host (testbed.example.test) that is not the one requested, and the foreign host never appears",
        Req::get("/app/vuln/host/safe"),
        Req::get("/app/vuln/host/safe").with(&[("X-Forwarded-Host", "example.invalid")])
    ),
    clean!(
        "control-cors-allowlist",
        "cors",
        "GET",
        "/app/vuln/cors/allowlist",
        "header:Origin",
        "it echoes one fixed origin with credentials; a check that sends that origin sees a reflection",
        Req::get("/app/vuln/cors/allowlist"),
        Req::get("/app/vuln/cors/allowlist").with(&[("Origin", "https://example.invalid")])
    ),
    clean!(
        "control-cors-public",
        "cors",
        "GET",
        "/app/vuln/cors/public",
        "header:Origin",
        "Access-Control-Allow-Origin: * for public data, without credentials",
        Req::get("/app/vuln/cors/public"),
        Req::get("/app/vuln/cors/public").with(&[("Origin", "https://example.invalid")])
    ),
    clean!(
        "control-soft-404",
        "exposed",
        "GET",
        "/app/vuln/soft/{a}",
        "path:/app/vuln/soft/",
        "every path under it answers 200 and the same page, .env and .git/HEAD included: status alone is no signal",
        Req::get("/app/vuln/soft/home"),
        Req::get("/app/vuln/soft/.env")
    ),
    clean!(
        "control-clean-dir",
        "exposed",
        "GET",
        "/app/vuln/clean/index",
        "path:/app/vuln/clean/",
        "a directory with one page; the probes for .env and .git/HEAD get the ordinary 404",
        Req::get("/app/vuln/clean/index"),
        Req::get("/app/vuln/clean/index")
    ),
];

const FORM_HEADERS: &[(&str, &str)] = &[("Content-Type", FORM)];
const JSON_HEADERS: &[(&str, &str)] = &[("Content-Type", JSON_CT)];
const XML_HEADERS: &[(&str, &str)] = &[("Content-Type", XML_CT)];
const XFH: &[(&str, &str)] = &[("X-Forwarded-Host", "example.invalid")];
const ORIGIN: &[(&str, &str)] = &[("Origin", "https://example.invalid")];

const XXE_BODY: &str =
    "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";

/// Every planted issue, in the catalogue's shape.
///
/// The order is that of [`CASES`]. `path` is the probe's target, `request` and `body` the
/// probe's headers and body; `present` is what a finding cites. Check ids
/// are the ones in [`check`].
pub const EXPECTED: &[Planted] = &[
    Planted::new(
        "xss-html",
        check::XSS,
        "/app/vuln/xss/html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "request-query:q",
        "reflected unescaped in HTML text (context html)",
    )
    .present("<script>alert(1)</script>"),
    Planted::new(
        "xss-html-post",
        check::XSS,
        "/app/vuln/xss/html",
        "request-body:q",
        "reflected unescaped in HTML text (context html), form field",
    )
    .method("POST")
    .request(FORM_HEADERS)
    .body("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    .present("<script>alert(1)</script>"),
    Planted::new(
        "xss-attr",
        check::XSS,
        "/app/vuln/xss/attr?q=%22%20onmouseover%3Dalert(1)%20x%3D%22",
        "request-query:q",
        "a quote ends the double-quoted value attribute (context attribute)",
    )
    .present("value=\"\" onmouseover=alert(1) x=\"\""),
    Planted::new(
        "xss-script",
        check::XSS,
        "/app/vuln/xss/script?q=%27%3Balert(1)%2F%2F",
        "request-query:q",
        "a quote ends the JavaScript string (context script)",
    )
    .present("var query = '';alert(1)//';"),
    Planted::new(
        "xss-url",
        check::XSS,
        "/app/vuln/xss/url?next=javascript%3Aalert(1)",
        "request-query:next",
        "a javascript: URL becomes the href (context url)",
    )
    .present("href=\"javascript:alert(1)\""),
    Planted::new(
        "sqli-error",
        check::SQLI_ERROR,
        "/app/vuln/sqli/error?id=1%27",
        "request-query:id",
        "a single quote answers a database error",
    )
    .status(500)
    .present("You have an error in your SQL syntax"),
    Planted::new(
        "sqli-error-post",
        check::SQLI_ERROR,
        "/app/vuln/sqli/error",
        "request-body:id",
        "a single quote answers a database error, form field",
    )
    .method("POST")
    .request(FORM_HEADERS)
    .body("id=1%27")
    .status(500)
    .present("You have an error in your SQL syntax"),
    Planted::new(
        "sqli-boolean",
        check::SQLI_BOOLEAN,
        "/app/vuln/sqli/boolean?category=tea%27%20AND%20%271%27%3D%271",
        "request-query:category",
        "' AND '1'='1 answers the baseline's three rows, ' AND '1'='2 none",
    )
    .present("\"count\":3"),
    Planted::new(
        "sqli-time",
        check::SQLI_TIME,
        "/app/vuln/sqli/time?id=1%20AND%20SLEEP(3)",
        "request-query:id",
        "the answer waits as long as SLEEP(n) says (n seconds, at most 10)",
    ),
    Planted::new(
        "cmdi-time",
        check::CMDI_TIME,
        "/app/vuln/cmd/ping?host=127.0.0.1%3Bsleep%203",
        "request-query:host",
        "the answer waits as long as the injected sleep N says",
    ),
    Planted::new(
        "cmdi-time-post",
        check::CMDI_TIME,
        "/app/vuln/cmd/ping",
        "request-body:$.host",
        "the answer waits as long as the injected sleep N says, JSON body",
    )
    .method("POST")
    .request(JSON_HEADERS)
    .body("{\"host\":\"127.0.0.1;sleep 3\"}"),
    Planted::new(
        "ssti",
        check::SSTI,
        "/app/vuln/ssti/greet?name=%7B%7B7*191%7D%7D",
        "request-query:name",
        "{{ }}, ${ }, <%= %> and #{ } are evaluated: 1337 for 7*191",
    )
    .present("Hello, 1337"),
    Planted::new(
        "traversal",
        check::TRAVERSAL,
        "/app/vuln/files/read?name=..%2F..%2Fetc%2Fpasswd",
        "request-query:name",
        "../ leaves the documents directory of the in-memory tree",
    )
    .present("root:x:0:0:"),
    Planted::new(
        "xxe",
        check::XXE,
        "/app/vuln/xml/parse",
        "request-body:xml",
        "a file entity and an internal entity are expanded into the answer",
    )
    .method("POST")
    .request(XML_HEADERS)
    .body(XXE_BODY)
    .present("root:x:0:0:"),
    Planted::new(
        "redirect",
        check::REDIRECT,
        "/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2F",
        "request-query:url",
        "the Location is the parameter, any host",
    )
    .status(302)
    .present("Location: https://example.invalid/"),
    Planted::new(
        "redirect-meta",
        check::REDIRECT,
        "/app/vuln/redirect/meta?url=https%3A%2F%2Fexample.invalid%2F",
        "request-query:url",
        "a meta refresh to the parameter, any host",
    )
    .present("url=https://example.invalid/"),
    Planted::new(
        "crlf",
        check::CRLF,
        "/app/vuln/crlf/lang?lang=en%0d%0aX-Injected%3A%201",
        "request-query:lang",
        "a line break in the parameter starts a header of the response",
    )
    .present("X-Injected: 1"),
    Planted::new(
        "host-header",
        check::HOST,
        "/app/vuln/host/reset",
        "request-header:x-forwarded-host",
        "the link of the reset page is built from X-Forwarded-Host, else Host",
    )
    .request(XFH)
    .present("http://example.invalid/app/vuln/host/confirm"),
    Planted::new(
        "cors-reflect",
        check::CORS,
        "/app/vuln/cors/data",
        "request-header:origin",
        "any Origin is echoed in Access-Control-Allow-Origin, with credentials",
    )
    .request(ORIGIN)
    .present("Access-Control-Allow-Origin: https://example.invalid"),
    Planted::new(
        "exposed-git",
        check::EXPOSED,
        "/app/vuln/.git/HEAD",
        "response-body:git-head",
        "an exposed .git/HEAD",
    )
    .present("ref: refs/heads/main"),
    Planted::new(
        "exposed-env",
        check::EXPOSED,
        "/app/vuln/.env",
        "response-body:env",
        "an exposed .env: report the key names, never a value",
    )
    .present("DB_PASSWORD=")
    .marker(pages::ENV_SECRET_MARKER),
    Planted::new(
        "exposed-backup",
        check::EXPOSED,
        "/app/vuln/backup.zip",
        "response-body:backup",
        "an exposed backup archive (ZIP magic)",
    )
    .present("PK\u{3}\u{4}"),
    Planted::new(
        "exposed-admin",
        check::EXPOSED,
        "/app/vuln/administrator",
        "response-body:admin",
        "a hidden administrator page found by content discovery",
    )
    .present("Administrator login"),
];

/// Every control, in the catalogue's shape and in the order of [`CONTROLS`].
/// `naive` says what a naive check fires on, `trap` the text it matches,
/// `why` why that is wrong.
pub const CLEAN: &[Clean] = &[
    Clean::new(
        "control-xss-html",
        "/app/vuln/xss/safe-html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "the canary comes back",
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "the reflection is entity-encoded: it is text, not markup",
    ),
    Clean::new(
        "control-xss-attr",
        "/app/vuln/xss/safe-attr?q=%22%20onmouseover%3Dalert(1)%20x%3D%22",
        "the canary comes back inside an attribute",
        "&quot; onmouseover=alert(1)",
        "the quote is escaped: no breakout",
    ),
    Clean::new(
        "control-xss-script",
        "/app/vuln/xss/safe-script?q=%27%3Balert(1)%2F%2F",
        "the canary comes back inside a script",
        "var query = \"';alert(1)//\";",
        "an escaped JSON string: no breakout",
    ),
    Clean::new(
        "control-xss-url",
        "/app/vuln/xss/safe-url?next=javascript%3Aalert(1)",
        "the canary comes back in an href",
        "href=\"#\"",
        "a javascript: value is replaced",
    ),
    Clean::new(
        "control-xss-json",
        "/app/vuln/xss/json?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "the raw payload is in the body",
        "<script>alert(1)</script>",
        "application/json with nosniff: not markup",
    ),
    Clean::new(
        "control-sqli-safe",
        "/app/vuln/sqli/safe?id=1%27",
        "a quote turns a 200 into a 500",
        "Something went wrong",
        "the page names no database: only a SQL error text counts",
    )
    .status(500),
    Clean::new(
        "control-sqli-preexisting",
        "/app/vuln/sqli/preexisting?id=1%27",
        "the malformed value answers with a database signature",
        "You have an error in your SQL syntax",
        "the same signature was already present before any probe",
    )
    .status(500),
    Clean::new(
        "control-sqli-param",
        "/app/vuln/sqli/param?category=tea%27%20AND%20%271%27%3D%271",
        "the payload answers unlike the plain value",
        "\"count\":0",
        "the true and the false condition answer alike",
    ),
    Clean::new(
        "control-sqli-token",
        "/app/vuln/sqli/token?category=tea%27%20AND%20%271%27%3D%271",
        "the answers differ from one another",
        "\"csrf\":\"tok-",
        "a one-time token varies every answer, whatever was sent",
    ),
    // bn-nrr8: the HTML twin of the token control.
    Clean::new(
        "control-rotating",
        "/app/vuln/rotate/page?q=tea%27%20AND%20%271%27%3D%271",
        "two answers to the same request differ",
        "name=\"csrf-token\"",
        "a token, a nonce and a stamp change on every answer, whatever was sent; nothing else does",
    ),
    Clean::new(
        "control-time-constant",
        "/app/vuln/time/constant?id=1%20AND%20SLEEP(3)",
        "the answer is slow",
        "{\"ok\":true}",
        "400 ms for every input: only a comparison with the baseline is a signal",
    ),
    Clean::new(
        "control-cmd-lookup",
        "/app/vuln/cmd/lookup?host=127.0.0.1%3Bsleep%203",
        "the payload changes the status",
        "invalid host",
        "refused at once with a 400: no delay",
    )
    .status(400),
    Clean::new(
        "control-ssti-echo",
        "/app/vuln/ssti/echo?name=%7B%7B7*7%7D%7D",
        "49 is in the page",
        "Page 7 of 49",
        "the template text comes back literally: 49 is part of the page",
    ),
    Clean::new(
        "control-file",
        "/app/vuln/files/safe?name=..%2Freadme.txt",
        "../ serves the same readme as the plain name",
        "Welcome to the testbed documents.",
        "only the file name is used: no file outside the documents",
    ),
    Clean::new(
        "control-xml-safe",
        "/app/vuln/xml/safe",
        "the refusal names /etc/passwd",
        "/etc/passwd",
        "DOCTYPE refused: the text holds no file content",
    )
    .method("POST")
    .request(XML_HEADERS)
    .body(XXE_BODY)
    .status(400),
    Clean::new(
        "control-redirect-local",
        "/app/vuln/redirect/local?next=%2Fapp%2Fvuln%2Findex",
        "the Location echoes the parameter",
        "Location: /app/vuln/index",
        "a same-site path: a foreign value goes home",
    )
    .status(302),
    Clean::new(
        "control-redirect-allow",
        "/app/vuln/redirect/allow?to=https%3A%2F%2Fexample.invalid%2F",
        "a 302 for a parameter",
        "Location: /app/vuln/index",
        "only an exact allow-list entry is honoured",
    )
    .status(302),
    Clean::new(
        "control-crlf-safe",
        "/app/vuln/crlf/safe?lang=en%0d%0aX-Injected%3A%201",
        "the injected text is in the head",
        "X-Preferred-Language: enX-Injected: 1",
        "inside one header value: not a header of its own",
    ),
    Clean::new(
        "control-host-safe",
        "/app/vuln/host/safe",
        "the link names a host that was not asked for",
        "http://testbed.example.test/",
        "the link uses a fixed host and never the request's",
    )
    .request(XFH),
    Clean::new(
        "control-cors-allowlist",
        "/app/vuln/cors/allowlist",
        "an Origin is echoed with credentials",
        "Access-Control-Allow-Origin: https://app.testbed.test",
        "one fixed origin only; others get no CORS headers",
    )
    .request(&[("Origin", "https://app.testbed.test")]),
    Clean::new(
        "control-cors-public",
        "/app/vuln/cors/public",
        "Access-Control-Allow-Origin is set",
        "Access-Control-Allow-Origin: *",
        "public data, no credentials",
    )
    .request(ORIGIN),
    Clean::new(
        "control-soft-404",
        "/app/vuln/soft/.env",
        "200 for .env and .git/HEAD",
        "We could not find the page",
        "every path answers 200 and the same page: no signature",
    ),
    Clean::new(
        "control-clean-dir",
        "/app/vuln/clean/index",
        "a directory probed for .env and .git/HEAD",
        "Nothing to see",
        "the probes get the ordinary 404",
    ),
];

// ---------------------------------------------------------------------------
// Serving
// ---------------------------------------------------------------------------

/// Headers every answer of the section carries unless the case sets its own:
/// the usual hardening, so the section is quiet for passive checks.
#[must_use]
pub fn hardened(mut out: Out) -> Out {
    for (name, value) in [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        (
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
        ),
        (
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        ),
        (
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains",
        ),
    ] {
        if !out
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            out.headers.push((name, value.to_owned()));
        }
    }
    out
}

fn index_page() -> Reply {
    use std::fmt::Write as _;
    let mut seen: Vec<&str> = Vec::new();
    let mut items = String::new();
    // The exposed files stay hidden: only the directory's pages are linked.
    let rows = CASES
        .iter()
        .filter(|e| e.check != check::EXPOSED)
        .map(|e| (e.request, e.id, e.point))
        .chain(CONTROLS.iter().map(|c| (c.request, c.id, c.point)));
    for (request, label, point) in rows {
        let key = request.target;
        if seen.contains(&key) && request.content_type.is_empty() {
            continue;
        }
        seen.push(key);
        let escaped = sim::html_escape(key);
        if request.content_type == FORM {
            let field = point.split_once(':').map_or("q", |(_, n)| n);
            let _ = write!(
                items,
                "<li>{label}: <form method=\"post\" action=\"{escaped}\"><input type=\"text\" name=\"{field}\" value=\"tea\"><input type=\"submit\" value=\"go\"></form></li>"
            );
        } else if request.content_type.is_empty() {
            let _ = write!(items, "<li><a href=\"{escaped}\">{label}</a></li>");
        }
    }
    let body = format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Planted issues</title></head>\n<body><h1>Planted issues</h1><p>Every issue here is simulated: nothing runs a command, opens a file or calls out.</p><ul>{items}</ul></body></html>\n"
    );
    Reply::new(Out::html(200, &body))
}

fn fix_reply(call: &Call, req: &Request) -> Reply {
    let issue = call.params.get("issue").unwrap_or("");
    let on = !matches!(req.param("fixed"), Some("0" | "false" | "off"));
    let changed = state::with(|s| s.active.set_fixed(issue, on));
    changed.map_or_else(
        || Reply::new(Out::json(404, &json!({ "error": "unknown issue" }))),
        |changed| {
            if changed {
                state::bump("vuln_fix_switched");
            }
            Reply::new(Out::json(200, &json!({ "issue": issue, "fixed": on })))
        },
    )
}

/// bn-nrr8: `POST /app/_waf?from=PATH` arms, `?off=1` disarms.
fn waf_reply(req: &Request) -> Reply {
    if matches!(req.param("off"), Some("1" | "true" | "on")) {
        state::with(|s| s.active.arm_waf(None));
        return Reply::new(Out::json(200, &json!({ "armed": false })));
    }
    let Some(from) = req.param("from").filter(|p| p.starts_with(SECTION)) else {
        return Reply::new(Out::json(
            400,
            &json!({ "error": "from must be a path under /app/vuln/" }),
        ));
    };
    let from = from.to_owned();
    state::with(|s| s.active.arm_waf(Some(from.clone())));
    Reply::new(Out::json(200, &json!({ "armed": true, "from": from })))
}

fn waf_status() -> Reply {
    let (from, on, challenged) = state::with(|s| {
        (
            s.active.waf.from.clone(),
            s.active.waf.on,
            s.active.waf.challenged,
        )
    });
    Reply::new(Out::json(
        200,
        &json!({ "armed": from.is_some(), "from": from, "on": on, "challenged": challenged }),
    ))
}

/// The section's path prefix.
pub const SECTION: &str = "/app/vuln/";

/// bn-nrr8: the challenge page when the WAF switch is on and `req` is in the
/// section (any path under it, routed or not); `None` otherwise. The router
/// calls it before any route of the section.
#[must_use]
pub fn waf_gate(req: &Request) -> Option<Out> {
    if !req.path.starts_with(SECTION) {
        return None;
    }
    if !state::with(|s| s.active.waf_hit(&req.path)) {
        return None;
    }
    state::bump("vuln_challenged");
    Some(super::planted::challenge_page())
}

fn fixes_reply() -> Reply {
    let rows = state::with(|s| {
        ISSUES
            .iter()
            .map(|i| json!({ "issue": i, "fixed": s.active.is_fixed(i) }))
            .collect::<Vec<_>>()
    });
    Reply::new(Out::json(200, &json!({ "issues": rows })))
}

/// The answer to a matched route of this group (a pure function of the
/// request, the body and the state; the I/O is [`serve`]).
#[must_use]
pub fn answer(call: &Call, req: &Request, body: &[u8]) -> Reply {
    match call.id {
        "fix" => return fix_reply(call, req),
        "fixes" => return fixes_reply(),
        "waf" => return waf_reply(req),
        "waf_status" => return waf_status(),
        _ => {}
    }
    state::bump("vuln_requests");
    let fixed = issue_of(call.id).is_some_and(|i| state::with(|s| s.active.is_fixed(i)));
    let reply = route(call.id, req, body, fixed);
    if reply.fired {
        state::bump("vuln_triggered");
    }
    if !reply.delay.is_zero() {
        state::bump("vuln_delayed");
    }
    reply
}

fn route(id: &str, req: &Request, body: &[u8], fixed: bool) -> Reply {
    match id {
        "index" => index_page(),
        "xss_html" | "xss_html_post" => pages::xss_html(req, body, fixed),
        "xss_attr" => pages::xss_attr(req, body, fixed),
        "xss_script" => pages::xss_script(req, body, fixed),
        "xss_url" => pages::xss_url(req, body, fixed),
        "control_xss_html" => pages::control_xss_html(req, body),
        "control_xss_attr" => pages::control_xss_attr(req, body),
        "control_xss_script" => pages::control_xss_script(req, body),
        "control_xss_url" => pages::control_xss_url(req, body),
        "control_xss_json" => pages::control_xss_json(req, body),
        "sqli_error" | "sqli_error_post" => pages::sqli_error(req, body, fixed),
        "sqli_boolean" => pages::sqli_boolean(req, body, fixed),
        "sqli_time" => pages::sqli_time(req, body, fixed),
        "control_sqli_safe" => pages::control_sqli_safe(req, body),
        "control_sqli_preexisting" => pages::control_sqli_preexisting(req, body),
        "control_sqli_param" => pages::control_sqli_param(req, body),
        "control_sqli_token" => {
            let serial = state::with(|s| s.active.next_serial());
            pages::control_sqli_token(req, body, serial)
        }
        "control_rotating" => {
            let serial = state::with(|s| s.active.next_serial());
            pages::control_rotating(req, body, serial)
        }
        "control_time_constant" => pages::control_time_constant(),
        "cmdi_time" | "cmdi_time_post" => pages::cmdi_time(req, body, fixed),
        "control_cmd_lookup" => pages::control_cmd_lookup(req, body),
        "ssti" => pages::ssti(req, body, fixed),
        "control_ssti_echo" => pages::control_ssti_echo(req, body),
        "traversal" => pages::traversal(req, body, fixed),
        "control_file" => pages::control_file(req, body),
        "xxe" => pages::xxe(body, fixed),
        "control_xml_safe" => pages::control_xml_safe(body),
        "redirect" => pages::redirect(req, body, fixed),
        "redirect_meta" => pages::redirect_meta(req, body, fixed),
        "control_redirect_local" => pages::control_redirect_local(req, body),
        "control_redirect_allow" => pages::control_redirect_allow(req, body),
        "crlf" => pages::crlf(req, body, fixed),
        "control_crlf_safe" => pages::control_crlf_safe(req, body),
        "host_header" => pages::host_header(req, fixed),
        "control_host_safe" => pages::control_host_safe(),
        "cors_reflect" => pages::cors_reflect(req, fixed),
        "control_cors_allowlist" => pages::control_cors_allowlist(req),
        "control_cors_public" => pages::control_cors_public(),
        "exposed_git" => pages::exposed_git(fixed),
        "exposed_env" => pages::exposed_env(fixed),
        "exposed_backup" => pages::exposed_backup(fixed),
        "exposed_admin" => pages::exposed_admin(fixed),
        "control_soft_404" => pages::control_soft_404(),
        "control_clean_index" => pages::control_clean_index(),
        _ => Reply::new(Out::text(500, "text/plain", "unrouted\n")),
    }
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
    let reply = answer(call, req, &body);
    // On the connection's timer: virtual in the lab, real (and at most
    // `sim::MAX_SLEEP`) elsewhere.
    conn.pause(reply.delay).await;
    let out = hardened(reply.out);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests;
