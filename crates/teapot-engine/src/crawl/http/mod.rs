//! HTTP-mode crawl.
//!
//! Plan 9.1: each request through `SessionSend` with origin `crawl`, the
//! job's id and the linking page as parent; responses parsed
//! (`teapot_core::{html, discover}`) into the frontier; challenge and
//! `egress-blocked` count as blocked; a logged-out answer of the crawl's
//! session is logged in again once by the sender, and ends the job with
//! `session-logged-out` and the evidence only when that does not work.
//!
//! # One step
//!
//! [`run_in_job`] takes the next item of the frontier (`teapot_core::crawl::
//! Frontier`: scope first, the avoid list, forms, depth, deduplication and
//! every bound live there) and:
//!
//! 1. admits it in the job (`JobRef::admit`: budgets, stop, window, the
//!    host's turn; a host the job stopped is skipped, an ended job ends the
//!    loop);
//! 2. sends it through the session sender (`SessionSend`) with origin
//!    `crawl`, the job's id (so every flow has `flows.job`) and the flow of
//!    the page that linked it as parent. The gate judges every request
//!    there: the frontier's own scope test is only a coarse host filter
//!    over the same scope (`Scope::covers_host`), to save work on off-site
//!    links. A refusal costs nothing and is counted by reason;
//! 3. reports the answer to the job's blocked-host count
//!    (`JobRef::record_block`, which alone counts: three in a row stop work
//!    on the host);
//! 4. reads the body by the item's hint and the content type, each kind
//!    under its own cap ([`MAX_HTML_BYTES`] ...), and pushes what it found
//!    into the frontier. A redirect is not followed by the sender: its
//!    `Location` goes to `Frontier::redirected`, so the target is admitted,
//!    judged and budgeted like any request, and a loop ends in the
//!    frontier's deduplication. A redirect off the scope is a refusal row
//!    (`job.refuse("out-of-scope", ..)`).
//!
//! The crawl is sequential: one request at a time, in the frontier's
//! breadth-first order. The per-host rate is the limiter's.
//!
//! # What is bounded
//!
//! Every byte read comes from the target. The sender captures at most 20
//! MiB of a body (the rest is read, counted and recorded as truncated); of
//! that, the crawl decodes and reads at most the cap of the kind, and
//! counts the body as cut ([`CrawlCut::bodies_cut`]). The HTML reader's
//! caps (nodes, depth, 10,000 links and 256 forms a page) and discovery's
//! (5,000 URLs a document, 50,000 a sitemap, three levels of sitemap index)
//! hold below that, and the frontier's (`[crawl]` max-queue, max-seen,
//! max-kept-bytes, max-pages, per-shape, siblings, max-depth) above it.
//! The page-to-flow map for parents holds at most [`MAX_PARENTS`] pages.
//!
//! # The mode guess (bn-2jcp)
//!
//! [`run_in_job_auto`] is the same loop for a crawl with no `--mode`: its
//! first request is the seed (and, if it redirects, the redirect chain),
//! sent like any other, and the page that answers is inspected once
//! (`teapot_core::crawl::shell`, bounded by the HTML cap above). The
//! decision is in `crate::crawl::guess`; on a shell and a usable Chromium
//! the loop stops after that page and the caller runs the browser crawl in
//! the same job. Nothing else changes: the same sender, admission and
//! budgets.
//!
//! # Retries and re-login (bn-1lsm)
//!
//! The retry rules of the session sender (`crate::sessions::sender`) run
//! inside the send, and every request they make is admitted in the crawl's
//! job (`JobRef::nested_for_host`): it spends a unit there and counts
//! against the crawl's budgets.
//!
//! - A `GET` is sent with `SendOptions::retry_unknown_once`: an unknown
//!   outcome is sent once more, as a new flow whose parent is the first and
//!   tagged `retry:outcome-unknown`. The page is judged from the final
//!   answer; a second unknown outcome is final and the page is failed. A
//!   `POST` form is never sent twice.
//! - A logged-out answer makes the sender run the session's login once (or
//!   share one another send ran) and send a `GET` once more with the new
//!   cookies (`retry:relogin`). When that answer is good the crawl goes on
//!   from it. A request logged in again but not sent again (a `POST` form,
//!   one already retried once) is a failed page, and the crawl goes on.
//! - The crawl ends with `session-logged-out` and the evidence (the flow,
//!   the rule, the login's line) only when the final answer is still
//!   logged-out and the session is paused, or its login failed, was stopped
//!   or could not run.
//!
//! [`CrawlReport::retries`] counts the retries and the logins.
//!
//! Owner: bn-32p3 (M4, notes/m4-layout.md); the retries: bn-1lsm.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asupersync::Cx;
use teapot_api::commands::crawl::{
    Avoided, BackendRefused, BackendRefusedRequest, CrawlCut, CrawlReport, CrawlRetries,
    CrawlSettings, LISTED, LoggedOutSeen, LoginRedirect, ModeGuess, ReasonCount,
};
use teapot_api::commands::sessions::{SessionUsed, WithheldHeaders};
use teapot_api::registry::CommandError;
use teapot_core::crawl::shell;
use teapot_core::crawl::{
    Expect, Frontier, Item, Method, Options, Reason, Source, Summary, Verdict,
};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::discover::{self, Discovery};
use teapot_core::flow::{Completeness, FlowId, Headers, Origin};
use teapot_core::html::Url;
use teapot_core::html::{self, Enctype, Limits as HtmlLimits};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_core::redact::RecordedUrl;
use teapot_core::session::SessionRef;
use teapot_core::sniff::may_render_html;

use crate::challenge::HostVerdict;
use crate::commands::requests::{base_request, parse_url};
use crate::crawl::guess::{self, SeedRead};
use crate::gate::scope::ScopeSnapshot;
use crate::jobs::{AdmitError, JobRef, RequestTarget};
use crate::replay::{Message, Outcome, Send};
use crate::sessions::login::{LOGIN_SHARED, RELOGGED_IN};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// Most bytes of an HTML page read (the HTML reader's own default).
pub const MAX_HTML_BYTES: usize = html::DEFAULT_MAX_BYTES;
/// Most bytes of a script read.
pub const MAX_SCRIPT_BYTES: usize = discover::MAX_TEXT_BYTES;
/// Most bytes of a JSON body read.
pub const MAX_JSON_BYTES: usize = discover::MAX_TEXT_BYTES;
/// A source map larger than this is not read at all (a cut one would not
/// parse).
pub const MAX_SOURCE_MAP_BYTES: usize = discover::MAX_MAP_BYTES;
/// Most bytes of `robots.txt` read.
pub const MAX_ROBOTS_BYTES: usize = discover::MAX_ROBOTS_BYTES;
/// Most bytes of a sitemap read.
pub const MAX_SITEMAP_BYTES: usize = discover::MAX_SITEMAP_BYTES;
/// Links read from one page (the HTML reader's `max_links`).
pub const MAX_LINKS_PER_PAGE: usize = html::DEFAULT_MAX_LINKS;
/// Pages whose flow is remembered as the parent of what they link to.
pub const MAX_PARENTS: usize = 100_000;
/// Bytes of a URL kept in a list of the result.
const SHOWN_URL: usize = 512;
/// The multipart boundary of a `POST` form sent with `multipart/form-data`.
const BOUNDARY: &str = "teapot-crawl-form-boundary";

/// Path words of a sign-in page, for the login redirects the result lists.
const LOGIN_WORDS: &[&str] = &[
    "login",
    "log-in",
    "logon",
    "signin",
    "sign-in",
    "sso",
    "auth",
    "authenticate",
];

/// Where a crawl runs: the session sender and the scope in force.
pub struct CrawlEnv<'a, R, D: Dial> {
    /// The one sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The scope in force, for the frontier's coarse host filter.
    pub scope: &'a ScopeSnapshot,
}

/// What to crawl.
#[derive(Debug, Clone)]
pub struct CrawlPlan {
    /// The URLs to start from, with the captured flow each came from
    /// (`--from`).
    pub seeds: Vec<(Url, Option<u64>)>,
    /// The frontier's options (`[crawl]` and the command's flags).
    pub options: Options,
    /// The session the crawl sends as.
    pub session: Option<SessionRef>,
    /// bn-35go: `--from-api`: the operations queued before the seeds (a
    /// crawl from an API description has no seeds).
    pub api: Option<crate::crawl::from_api::ApiPlan>,
}

/// How a crawl ended, besides the job's own end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrawlFailure {
    /// The stable reason (`session-logged-out`, `session-paused`, ...).
    pub reason: String,
    /// In words.
    pub message: String,
}

/// The live report of a running crawl: what `crawl status` reads while the
/// job runs (no flow scan). Shared between the crawl and the status.
#[derive(Debug, Clone)]
pub struct Live(Arc<Mutex<CrawlReport>>);

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The running crawls, by job id. Job ids are unique in the process
/// (`lua::next_job_id`), so one table serves every engine of a test
/// process.
static LIVE: Mutex<BTreeMap<u64, Live>> = Mutex::new(BTreeMap::new());

impl Live {
    /// A live report starting as `report`, listed under `job`.
    #[must_use]
    pub fn register(job: u64, report: CrawlReport) -> Self {
        let live = Self(Arc::new(Mutex::new(report)));
        locked(&LIVE).insert(job, live.clone());
        live
    }

    /// The running crawl of `job`, if it is listed.
    #[must_use]
    pub fn of(job: u64) -> Option<CrawlReport> {
        locked(&LIVE)
            .get(&job)
            .map(|live| Self::snapshot(live).for_record())
    }

    /// The report now.
    #[must_use]
    pub fn snapshot(&self) -> CrawlReport {
        locked(&self.0).clone()
    }

    /// Replaces the report (the crawl, after each step; bn-11yf's browser
    /// crawl too).
    pub(crate) fn set(&self, report: &CrawlReport) {
        locked(&self.0).clone_from(report);
    }

    /// Takes the crawl off the table (its end row is written).
    pub fn unregister(job: u64) {
        locked(&LIVE).remove(&job);
    }
}

/// The report of a crawl that has not started (`planned`).
#[must_use]
pub fn blank(
    session: SessionUsed,
    seeds: Vec<String>,
    settings: CrawlSettings,
    sitemap: teapot_api::registry::CommandLine,
) -> CrawlReport {
    CrawlReport {
        job: None,
        state: "planned".to_owned(),
        reason: None,
        session,
        seeds,
        settings,
        pages: 0,
        failed: 0,
        blocked: 0,
        frontier: 0,
        queued: 0,
        shapes: 0,
        state_changing: 0,
        refused_by_reason: Vec::new(),
        refused_total: 0,
        backend_refused: Vec::new(),
        avoided: Vec::new(),
        avoided_count: 0,
        skipped: Vec::new(),
        cut: CrawlCut::default(),
        redirects: 0,
        login_redirects: Vec::new(),
        blocked_hosts: Vec::new(),
        units: 0,
        units_left: None,
        logged_out: None,
        logged_out_detection: None,
        withheld: None,
        // bn-3pp4: set by `crawl start` (commands/crawl.rs).
        auth: None,
        started: None,
        ended: None,
        sitemap: Some(sitemap),
        // bn-1lsm: the retry rules.
        retries: None,
        browser: None,
        mode_guess: None,
        evidence_version: teapot_core::redact::EVIDENCE_VERSION,
        legacy_evidence_withheld: 0,
        // bn-35go: set by a crawl from `--from-api`.
        api: None,
    }
}

/// The frontier's scope test: the host is covered by the scope in force
/// (the gate's own scope, asked about the host alone). The gate still
/// judges the whole request when it is sent.
#[must_use]
pub fn host_in_scope(scope: &ScopeSnapshot, url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    canonicalize_authority(host.as_bytes()).is_ok_and(|h: WireHost| scope.current().covers_host(&h))
}

/// What the crawl counts as it goes, beside the frontier.
#[derive(Debug, Default)]
struct Tally {
    pages: u64,
    failed: u64,
    blocked: u64,
    state_changing: u64,
    shapes: HashSet<String>,
    refused: BTreeMap<String, u64>,
    redirects: u64,
    login_redirects: Vec<LoginRedirect>,
    login_redirects_count: u64,
    blocked_hosts: Vec<String>,
    bodies_cut: u64,
    source_maps_skipped: u64,
    withheld: Vec<String>,
    logged_out: Option<LoggedOutSeen>,
    /// A fetched page's [`Item::seq`] to its flow, for the parent link
    /// (bn-1nc4: by identity, never by its recorded URL, which two pages
    /// can share).
    parents: HashMap<u64, FlowId>,
    /// What the retry rules did (bn-1lsm).
    retries: CrawlRetries,
    /// The mode guess (bn-2jcp): this step is the seed's (or one hop of its
    /// redirect chain), so what it read is kept for the guess.
    watch: bool,
    /// What the watched step read of the page.
    seed_read: Option<SeedRead>,
    /// The watched step was a redirect whose target was queued.
    seed_redirect: bool,
}

/// A URL as the report keeps it (bn-1nc4): recorded whole, then cut to
/// [`SHOWN_URL`] bytes.
fn clip(url: &str) -> RecordedUrl {
    RecordedUrl::record_cut(url, SHOWN_URL)
}

/// True when `location` (a `Location` value) names a sign-in page.
#[must_use]
pub fn is_login_location(location: &str) -> bool {
    let path = location
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit("://")
        .next()
        .unwrap_or_default();
    path.split('/').any(|segment| {
        let word = segment
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        LOGIN_WORDS.contains(&word.as_str())
    })
}

/// How a response body is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Html,
    Script,
    Json,
    SourceMap,
    Robots,
    Sitemap { index_depth: u8 },
    Nothing,
}

impl Kind {
    const fn cap(self) -> usize {
        match self {
            Self::Html => MAX_HTML_BYTES,
            Self::Script => MAX_SCRIPT_BYTES,
            Self::Json => MAX_JSON_BYTES,
            Self::SourceMap => MAX_SOURCE_MAP_BYTES,
            Self::Robots => MAX_ROBOTS_BYTES,
            Self::Sitemap { .. } => MAX_SITEMAP_BYTES,
            Self::Nothing => 0,
        }
    }
}

/// The kind of a body from the item's hint and the content type (and a
/// look at the first byte when there is none).
///
/// A page is one a browser may render ([`may_render_html`]), whatever type
/// stands first (bn-fgdv8). But a body that is JSON or a script first is read as
/// that unless it begins like markup: read as a page, what it names would be
/// lost. `first` is where the body begins ([`first_shown`]).
fn kind_of(expect: Expect, headers: &Headers, first: Option<u8>) -> Kind {
    let ct = headers.get(b"content-type").map_or_else(String::new, |c| {
        String::from_utf8_lossy(c).to_ascii_lowercase()
    });
    let ct = ct.split([';', ',']).next().unwrap_or_default().trim();
    let json = ct == "application/json" || ct.ends_with("+json");
    let script = ct.contains("javascript") || ct == "text/ecmascript";
    let markup = first == Some(b'<');
    let html = may_render_html(headers) && (markup || !(json || script));
    match expect {
        Expect::Robots => Kind::Robots,
        Expect::Sitemap { index_depth } => Kind::Sitemap { index_depth },
        Expect::SourceMap => Kind::SourceMap,
        Expect::Script if !html => Kind::Script,
        _ if html => Kind::Html,
        _ if json => Kind::Json,
        _ if script => Kind::Script,
        // No type, or none a browser can use: it looks at the body too.
        _ if !ct.contains('/') || ct == "*/*" => match first {
            Some(b'<') => Kind::Html,
            Some(b'{' | b'[') => Kind::Json,
            _ => Kind::Nothing,
        },
        _ => Kind::Nothing,
    }
}

/// The first byte of `body` that is not blank, behind a UTF-8 byte order mark.
fn first_shown(body: &[u8]) -> Option<u8> {
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
    body.trim_ascii_start().first().copied()
}

/// The body of a `POST` form item, and its content type.
fn form_body(item: &Item) -> Option<(Vec<u8>, String)> {
    let form = item.form.as_ref()?;
    Some(match form.enctype {
        Enctype::UrlEncoded => (
            html::urlencode(&form.fields).into_bytes(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
        Enctype::TextPlain => {
            let mut out = String::new();
            for f in &form.fields {
                out.push_str(&f.name);
                out.push('=');
                out.push_str(&f.value);
                out.push_str("\r\n");
            }
            (out.into_bytes(), "text/plain".to_owned())
        }
        Enctype::Multipart => {
            let mut out = String::new();
            for f in &form.fields {
                let name: String = f
                    .name
                    .chars()
                    .map(|c| {
                        if matches!(c, '"' | '\r' | '\n') {
                            '_'
                        } else {
                            c
                        }
                    })
                    .collect();
                out.push_str("--");
                out.push_str(BOUNDARY);
                out.push_str("\r\nContent-Disposition: form-data; name=\"");
                out.push_str(&name);
                out.push_str("\"\r\n\r\n");
                out.push_str(&f.value);
                out.push_str("\r\n");
            }
            out.push_str("--");
            out.push_str(BOUNDARY);
            out.push_str("--\r\n");
            (
                out.into_bytes(),
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
        }
    })
}

/// The stop when a page's links were not all judged.
pub(crate) fn link_evidence_failure(item: &Item) -> CrawlFailure {
    CrawlFailure {
        reason: "link-evidence-incomplete".to_owned(),
        message: format!(
            "the links of {} could not all be judged (a cap cut the reading); the crawl stopped, the queue was withdrawn and later requests are refused",
            clip(&item.shown_url())
        ),
    }
}

/// The report's frontier fields from its summary.
/// The frontier's numbers in the report (bn-11yf's browser crawl too).
pub(crate) fn summary_fields(report: &mut CrawlReport, summary: &Summary) {
    report.frontier = summary.pending;
    report.queued = summary.queued;
    report.avoided.clear();
    report.avoided_count = 0;
    report.skipped.clear();
    for skips in &summary.skips {
        if skips.reason == Reason::Destructive {
            report.avoided_count = skips.count;
            report.avoided = skips
                .examples
                .iter()
                .take(LISTED)
                .map(|e| Avoided {
                    method: e.method.as_str().to_owned(),
                    url: e.url.clone().cut(SHOWN_URL),
                    rule: e.word.clone().unwrap_or_default(),
                    found_on: e.why.parent.clone().map(|p| p.cut(SHOWN_URL)),
                })
                .collect();
        } else {
            report.skipped.push(ReasonCount {
                reason: skips.reason.as_str().to_owned(),
                count: skips.count,
            });
        }
    }
    report.cut.pages_cut = summary.pages_cut;
    report.cut.links_truncated = summary.links_truncated;
    report.cut.link_refusals = summary.link_refusals;
    report.cut.link_evidence_incomplete = summary.link_evidence_incomplete;
    report.cut.forms_truncated = summary.forms_truncated;
    report.cut.discovery_truncated = summary.discovery_truncated;
    report.cut.routes_dropped = summary.routes_dropped;
}

/// bn-zpj2: the refusal codes the job's backend record counts (the
/// upstream backend refused the request before sending it).
const BACKEND_CODES: [&str; 2] = ["backend-refused", "native-required"];

fn tally_fields(report: &mut CrawlReport, tally: &Tally, job: &JobRef) {
    let counters = job.counters();
    report.pages = tally.pages;
    report.failed = tally.failed;
    report.blocked = counters.blocked.max(tally.blocked);
    report.shapes = tally.shapes.len() as u64;
    report.state_changing = tally.state_changing;
    report.refused_total = counters.refused;
    // bn-zpj2: what the selected backend refused is the job's own record
    // (every send of the job: a page, a form, the one retry after a switch),
    // so the count and the list below cannot differ.
    let backend = job.backend_refusals();
    let mut refused = tally.refused.clone();
    for code in BACKEND_CODES {
        refused.remove(code);
        let total = backend.total(code);
        if total > 0 {
            refused.insert(code.to_owned(), total);
        }
    }
    report.refused_by_reason = refused
        .iter()
        .take(LISTED)
        .map(|(reason, count)| ReasonCount {
            reason: reason.clone(),
            count: *count,
        })
        .collect();
    report.backend_refused = backend
        .groups()
        .iter()
        .map(|group| BackendRefused {
            host: group.host.clone(),
            reason: group.code.clone(),
            count: group.count,
            requests: group
                .examples
                .iter()
                .map(|e| BackendRefusedRequest {
                    method: e.method.clone(),
                    url: e.url.clone(),
                })
                .collect(),
            message: group.message.clone(),
            fix: group.fix.clone(),
        })
        .collect();
    report.redirects = tally.redirects;
    report.login_redirects.clone_from(&tally.login_redirects);
    report.blocked_hosts.clone_from(&tally.blocked_hosts);
    report.units = counters.units;
    report.cut.bodies_cut = tally.bodies_cut;
    report.cut.source_maps_skipped = tally.source_maps_skipped;
    report.logged_out.clone_from(&tally.logged_out);
    report.withheld = (!tally.withheld.is_empty()).then(|| WithheldHeaders {
        names: tally.withheld.clone(),
        reason: teapot_core::session::ORIGIN_REFUSAL.to_owned(),
    });
    report.retries = (!tally.retries.is_empty()).then(|| tally.retries.clone());
}

/// Seeds the frontier: each seed, and `robots.txt` and `sitemap.xml` of
/// each seed's origin. Returns how many seeds were queued.
fn seed<S: teapot_core::crawl::InScope>(
    frontier: &mut Frontier<S>,
    seeds: &[(Url, Option<u64>)],
) -> usize {
    let mut queued = 0;
    let mut origins: Vec<String> = Vec::new();
    for (url, flow) in seeds {
        let verdict = match flow {
            Some(id) => frontier.seed_history(url, *id),
            None => frontier.seed(url),
        };
        queued += usize::from(verdict.queued());
        let origin = url.origin().ascii_serialization();
        if verdict.queued() && !origins.contains(&origin) {
            origins.push(origin);
            let _ = frontier.seed_site_files(url);
        }
    }
    queued
}

/// Runs the crawl inside `job` (module docs) and keeps `live` up to date.
///
/// Nothing is started or ended here: the caller finishes the job with the
/// report, or fails it with the [`CrawlFailure`], after waiting for the
/// flows to be committed (`SessionSend::committed`) if it wants them
/// readable at once.
pub async fn run_in_job<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CrawlEnv<'_, R, D>,
    job: &JobRef,
    plan: CrawlPlan,
    live: &Live,
) -> (CrawlReport, Option<CrawlFailure>) {
    let (report, failure, _) = run_loop(cx, env, job, plan, live, None).await;
    (report, failure)
}

/// The mode guess of a crawl with no `--mode` (bn-2jcp, `crate::crawl::guess`).
#[derive(Debug, Clone)]
pub struct Auto {
    /// A usable Chromium exists: a shell ends this HTTP run after its
    /// first page, for the caller to go on in browser mode.
    pub may_switch: bool,
    /// The guess before the seed is read (the commands that force a mode,
    /// whether a Chromium is usable).
    pub pending: ModeGuess,
}

/// [`run_in_job`] for a crawl with no `--mode`.
///
/// The first request of the
/// frontier is the seed (and its redirect chain), whose page is inspected
/// once ([`SeedRead`]); the decision is written into the report
/// (`mode_guess`, `settings.mode`) and `live` at once. The third value is
/// true when the page is a shell and `auto.may_switch`: the run stopped
/// after that page, the job is still open, and the caller runs the browser
/// crawl in it (the report's `pages` and the job's units already hold the
/// seed's fetch).
pub async fn run_in_job_auto<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CrawlEnv<'_, R, D>,
    job: &JobRef,
    plan: CrawlPlan,
    live: &Live,
    auto: &Auto,
) -> (CrawlReport, Option<CrawlFailure>, bool) {
    run_loop(cx, env, job, plan, live, Some(auto)).await
}

/// The watch over the seed's page while the guess is open.
struct Guessing<'a> {
    auto: &'a Auto,
    /// The last item of the redirect chain ([`Item::seq`]), once there is
    /// one.
    chain: Option<u64>,
    hops: u32,
    first: bool,
}

/// Writes the decision of `read` into `report` and `live`; true when the
/// crawl must switch to the browser.
fn decide_guess(report: &mut CrawlReport, live: &Live, auto: &Auto, read: &SeedRead) -> bool {
    let guess = guess::decide(&auto.pending, read, auto.may_switch);
    let switch = guess.mode.as_deref() == Some("browser");
    guess
        .mode
        .as_deref()
        .unwrap_or("http")
        .clone_into(&mut report.settings.mode);
    report.mode_guess = Some(guess);
    live.set(report);
    switch
}

#[allow(
    clippy::too_many_lines,
    reason = "the one crawl loop, with the guess's watch in it"
)]
async fn run_loop<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CrawlEnv<'_, R, D>,
    job: &JobRef,
    plan: CrawlPlan,
    live: &Live,
    auto: Option<&Auto>,
) -> (CrawlReport, Option<CrawlFailure>, bool) {
    let mut report = live.snapshot();
    let mut guessing = auto.map(|auto| Guessing {
        auto,
        chain: None,
        hops: 0,
        first: true,
    });
    let scope = env.scope.clone();
    let in_scope = move |url: &Url| host_in_scope(&scope, url);
    let mut frontier = match Frontier::new(plan.options, in_scope) {
        Ok(f) => f,
        Err(e) => {
            return (
                report,
                Some(CrawlFailure {
                    reason: "bad-option".to_owned(),
                    message: e.to_string(),
                }),
                false,
            );
        }
    };
    seed(&mut frontier, &plan.seeds);
    if let Some(api) = &plan.api {
        // bn-35go: the operations, each through the frontier's rules.
        let verdicts = crate::crawl::from_api::queue(&mut frontier, api);
        report.api = Some(crate::crawl::from_api::report(api, &verdicts));
        live.set(&report);
    }
    let mut tally = Tally::default();
    let mut failure = None;
    let mut switch = false;
    while job.ending().is_none() {
        let Some(item) = frontier.next() else {
            break;
        };
        // The mode guess watches the first item (the seed) and, if it
        // redirects, the redirect chain.
        let mut watched = false;
        if let Some(g) = guessing.as_mut() {
            watched = g.first
                || (item.why.source == Source::Redirect
                    && g.chain.is_some()
                    && item.why.parent_seq == g.chain);
            g.first = false;
            if watched {
                g.chain = Some(item.seq);
            }
        }
        tally.watch = watched;
        tally.seed_read = None;
        tally.seed_redirect = false;
        match step(
            cx,
            env,
            job,
            plan.session.as_ref(),
            &mut frontier,
            &item,
            &mut tally,
        )
        .await
        {
            Step::Next => {}
            Step::End => break,
            Step::Fail(f) => {
                failure = Some(f);
                break;
            }
        }
        summary_fields(&mut report, &frontier.summary());
        tally_fields(&mut report, &tally, job);
        let mut decided = None;
        if watched && let Some(g) = guessing.as_mut() {
            if tally.seed_redirect && g.hops < guess::MAX_SEED_HOPS {
                // The page that answers is the one read: wait for the
                // redirect's target.
                g.hops += 1;
            } else {
                let read = if tally.seed_redirect {
                    SeedRead::Failed
                } else {
                    tally.seed_read.take().unwrap_or(SeedRead::Failed)
                };
                decided = Some((g.auto, read));
            }
        }
        if let Some((auto, read)) = decided {
            guessing = None;
            if decide_guess(&mut report, live, auto, &read) {
                switch = true;
                break;
            }
        }
        if frontier.link_evidence_incomplete() {
            // A cap cut what was judged: the page's links are not all
            // known, so nothing more is sent.
            failure = Some(link_evidence_failure(&item));
            live.set(&report);
            break;
        }
        live.set(&report);
    }
    if let Some(g) = guessing {
        // The crawl ended before the seed's page was read.
        decide_guess(&mut report, live, g.auto, &SeedRead::Failed);
    }
    summary_fields(&mut report, &frontier.summary());
    tally_fields(&mut report, &tally, job);
    live.set(&report);
    (report, failure, switch)
}

enum Step {
    Next,
    End,
    Fail(CrawlFailure),
}

/// One item: admit, send, report, read (module docs).
#[allow(
    clippy::too_many_lines,
    reason = "the four parts of one step in their order (module docs)"
)]
async fn step<R: Resolve + 'static, D: Dial, S: teapot_core::crawl::InScope>(
    cx: &Cx,
    env: &CrawlEnv<'_, R, D>,
    job: &JobRef,
    session: Option<&SessionRef>,
    frontier: &mut Frontier<S>,
    item: &Item,
    tally: &mut Tally,
) -> Step {
    let shown = item.shown_url();
    let Ok(target_url) = parse_url(item.url.as_str()) else {
        tally.failed += 1;
        return Step::Next;
    };
    let destination = target_url.destination.clone();
    let target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    // bn-37b2: the label can reach the audit row of a stop (the work it
    // cancelled): a URL as the audit log records one.
    let label = format!("crawl {}", clip(&shown));
    // 1. One admission.
    let admission = match job.admit(cx, label.clone(), &target).await {
        Ok(admission) => admission,
        Err(AdmitError::Skipped(_)) => return Step::Next,
        Err(AdmitError::Ended(_)) => return Step::End,
    };
    // 2. One send.
    let mut request = base_request(
        item.method.as_str(),
        &target_url,
        env.sender.sessions().now(),
    );
    request.headers.push("Accept", "*/*");
    let body = if let Some(api) = &item.api_body {
        // bn-35go: an API operation's body, built from its examples.
        request
            .headers
            .push("Content-Type", api.content_type.clone());
        Some(api.bytes.clone())
    } else if item.method == Method::Post {
        form_body(item).map(|(bytes, content_type)| {
            request.headers.push("Content-Type", content_type);
            bytes
        })
    } else {
        None
    };
    let parent = item
        .why
        .parent_seq
        .and_then(|seq| tally.parents.get(&seq))
        .copied();
    let mut request = Send::replay(
        Message::Request {
            request: Box::new(request),
            body,
        },
        destination,
        parent,
    );
    request.origin = Origin::Crawl;
    request.kind = WorkKind::Job;
    request.label = label;
    request.follow = 0;
    request.keep_answer = true;
    request.job = Some(job.id());
    if let Source::Api { document, .. } = &item.why.source {
        // bn-35go: the flows of an API crawl can be told apart.
        request.tags = vec![
            crate::crawl::from_api::TAG.to_owned(),
            format!("{}{document}", crate::crawl::from_api::DOC_TAG),
        ];
    }
    let mut options = SendOptions::default().in_job(job.clone());
    if item.method == Method::Get {
        // An unknown outcome is sent once more, admitted in this job; a
        // `POST` form never is (the retry rules).
        options = options.retry_unknown_once();
    }
    let answer = Box::pin(env.sender.send(
        cx,
        SessionRequest::new(request, session.cloned()).with_options(options),
    ))
    .await;
    let sent = match answer {
        Ok(done) => done,
        Err(error) => {
            let e = CommandError::from(&error);
            if let Some(blocked) = error.blocked() {
                // The whole URL: the job records it, then cuts (bn-1nc4).
                admission.refused(e.reason(), &shown);
                *tally.refused.entry(e.reason().to_owned()).or_insert(0) += 1;
                note_block(job, tally, &target.host, Some(&blocked), false);
                return Step::Next;
            }
            return match &error {
                SessionSendError::Send(_)
                    if e.class() == teapot_api::registry::ErrorClass::Refused =>
                {
                    admission.refused(e.reason(), &shown);
                    *tally.refused.entry(e.reason().to_owned()).or_insert(0) += 1;
                    Step::Next
                }
                SessionSendError::Send(_) => {
                    // No connection: a sent request that failed
                    // (`JobRef::error`), a failed page. It never says the
                    // target answered, and a connect that failed counts
                    // toward its stop (bn-3rvui).
                    admission.sent_unanswered(e.reason());
                    job.error();
                    tally.failed += 1;
                    Step::Next
                }
                SessionSendError::Paused { .. }
                | SessionSendError::Unknown(_)
                | SessionSendError::Raw => {
                    drop(admission);
                    Step::Fail(CrawlFailure {
                        reason: e.reason().to_owned(),
                        message: e.message().to_owned(),
                    })
                }
            };
        }
    };
    admission.sent();
    // 3. The answer's verdict, for the job's blocked-host count.
    let blocked = sent.blocked().cloned();
    note_block(
        job,
        tally,
        &target.host,
        blocked.as_ref(),
        sent.job_block_accounted(),
    );
    if let Some(w) = &sent.withheld {
        for name in &w.names {
            if !tally.withheld.contains(name) && tally.withheld.len() < LISTED {
                tally.withheld.push(name.clone());
            }
        }
    }
    let Some(hop) = sent.replayed.hops.into_iter().next() else {
        tally.failed += 1;
        return Step::Next;
    };
    if let Some(flow) = hop.flow
        && tally.parents.len() < MAX_PARENTS
    {
        tally.parents.insert(item.seq, flow);
    }
    // What the retry rules did; `hop` and `sent.logged_out` are the final
    // answer's (the retried send's, when there was one).
    if sent
        .unknown_retry
        .as_ref()
        .is_some_and(|r| r.second.is_some())
    {
        tally.retries.unknown_retried += 1;
    }
    if let Some(used) = &sent.relogin {
        tally.retries.relogins += u64::from(used.ran);
        tally.retries.relogin_retried += u64::from(used.retried);
    }
    if let Some(out) = sent.logged_out {
        tally.logged_out = Some(LoggedOutSeen {
            url: clip(&shown),
            flow: out.flow.map(|f| f.0),
            status: out.status,
            rule: out.rule.clone(),
        });
        let relogged = sent.relogin.as_ref().is_some_and(|used| {
            !used.paused && matches!(used.action.as_str(), RELOGGED_IN | LOGIN_SHARED)
        });
        if relogged {
            // The session is logged in again and this request was not sent
            // again (a `POST` form, or one already retried once): a failed
            // page, and the crawl goes on with the new cookies.
            tally.failed += 1;
            return Step::Next;
        }
        // Paused, a login that failed or was stopped, or none to run: the
        // crawl stops with the evidence.
        let flow = out
            .flow
            .map_or_else(|| "no flow".to_owned(), |f| format!("flow {}", f.0));
        let relogin = sent
            .relogin
            .as_ref()
            .map_or_else(String::new, |used| format!("; {}", used.line()));
        return Step::Fail(CrawlFailure {
            reason: "session-logged-out".to_owned(),
            message: format!(
                "session {} answered logged out at {} ({flow}, rule {}){relogin}; the crawl stopped",
                sent.session.as_deref().unwrap_or("-"),
                clip(&shown),
                out.rule
            ),
        });
    }
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            // Unknown after its one retry (or not retried: a `POST`, or the
            // retry was refused): final, a failed page.
            job.error();
            tally.failed += 1;
            return Step::Next;
        }
        Outcome::Stopped { .. } => return Step::End,
    }
    if blocked.is_some() {
        tally.blocked += 1;
        return Step::Next;
    }
    tally.pages += 1;
    if tally.shapes.len() < MAX_PARENTS {
        tally.shapes.insert(item.shape.as_str().to_owned());
    }
    if item.state_changing() {
        tally.state_changing += 1;
    }
    // 4. Read it.
    if let (Some(status), Some(location)) = (hop.status, hop.location.as_deref())
        && (300..400).contains(&status)
    {
        tally.redirects += 1;
        if is_login_location(location) {
            tally.login_redirects_count += 1;
            if tally.login_redirects.len() < LISTED {
                tally.login_redirects.push(LoginRedirect {
                    from: clip(&shown),
                    status,
                    location: clip(location),
                    flow: hop.flow.map(|f| f.0),
                });
            }
        }
        let verdict = frontier.redirected(item, location);
        // The mode guess waits for the page the redirect leads to.
        tally.seed_redirect = tally.watch && verdict.queued();
        if verdict == Verdict::Skipped(Reason::OutOfScope) {
            // A redirect off the scope is a refusal: listed, nothing spent.
            if job.refuse("out-of-scope", location).is_err() {
                return Step::End;
            }
            *tally.refused.entry("out-of-scope".to_owned()).or_insert(0) += 1;
        }
        return Step::Next;
    }
    let Some(answer) = hop.answer.as_deref() else {
        return Step::Next;
    };
    let Some(response) = answer.response.as_ref() else {
        return Step::Next;
    };
    let wire = answer.response_body.as_deref().unwrap_or_default();
    let sent = kind_of(item.expect, &response.headers, first_shown(wire));
    if sent == Kind::Nothing || wire.is_empty() {
        if tally.watch {
            tally.seed_read = Some(SeedRead::NotHtml);
        }
        return Step::Next;
    }
    // An HTML body is decoded up to the parser's hard bound, not only the
    // head the parser reads: the rest is judged for links and forms
    // (`html::judge_tail`), a cap limits what is kept, never what is judged.
    let reach = if sent == Kind::Html || may_render_html(&response.headers) {
        html::HARD_MAX_BYTES.max(sent.cap())
    } else {
        sent.cap()
    };
    let decoded = decode_body(
        &response.headers,
        wire,
        &DecodeLimits {
            max_output: reach,
            ..DecodeLimits::default()
        },
    );
    let (bytes, complete) = match &decoded {
        Ok(d) if !d.codings.is_empty() => (d.data.as_slice(), d.is_complete()),
        _ => (wire, true),
    };
    // A compressed body shows only now how it begins (th-1a60vg).
    let kind = kind_of(item.expect, &response.headers, first_shown(bytes));
    if tally.watch && kind != Kind::Html {
        tally.seed_read = Some(SeedRead::NotHtml);
    }
    let cap = kind.cap();
    let stream_whole = complete && answer.response_complete == Completeness::Complete;
    let whole = stream_whole && bytes.len() <= cap;
    if !whole {
        tally.bodies_cut += 1;
    }
    if kind == Kind::SourceMap && (!whole || !same_origin_or_in_scope(env.scope, item)) {
        tally.source_maps_skipped += 1;
        return Step::Next;
    }
    // What lies past the cap (HTML only), and whether the stream ended there.
    let rest = (kind == Kind::Html).then_some(Rest {
        body: bytes,
        whole: stream_whole,
    });
    let bytes = &bytes[..bytes.len().min(cap)];
    if tally.watch && kind == Kind::Html {
        // The mode guess: this page, once (bn-2jcp). Bounded by the HTML
        // cap above and the reader's own caps.
        tally.seed_read = Some(SeedRead::Inspected(shell::inspect(bytes)));
    }
    read_body(frontier, item, kind, bytes, rest.as_ref());
    Step::Next
}

/// A source map is read only from its page's origin or a host in scope.
fn same_origin_or_in_scope(scope: &ScopeSnapshot, item: &Item) -> bool {
    // bn-1nc4: the parent's raw origin, never its recorded URL.
    let parent_origin = item.why.parent_origin.as_ref();
    parent_origin.is_some_and(|o| *o == item.url.origin()) || host_in_scope(scope, &item.url)
}

/// Reports one answer's verdict to the job (which alone counts blocked
/// answers per host) and lists a host the job stopped.
fn note_block(
    job: &JobRef,
    tally: &mut Tally,
    host: &str,
    blocked: Option<&crate::challenge::Blocked>,
    already_accounted: bool,
) {
    let stopped = if already_accounted {
        blocked.and_then(|_| job.stopped_host(host))
    } else {
        stopped_for_report(job.record_block(host, blocked), || job.stopped_host(host))
    };
    remember_stopped_host(tally, stopped);
}

fn stopped_for_report(
    verdict: HostVerdict,
    stored: impl FnOnce() -> Option<crate::challenge::HostStop>,
) -> Option<crate::challenge::HostStop> {
    match verdict {
        HostVerdict::Stopped(stop) => Some(stop),
        // A clearance retry is force-stopped inside the sender, then returned
        // for ordinary crawl classification. Its caller-side record is
        // intentionally AlreadyStopped; recover the exact original evidence
        // rather than accounting it twice or omitting the report.
        HostVerdict::AlreadyStopped => stored(),
        HostVerdict::Answered | HostVerdict::Blocked { .. } | HostVerdict::Untracked => None,
    }
}

fn remember_stopped_host(tally: &mut Tally, stopped: Option<crate::challenge::HostStop>) {
    if let Some(stop) = stopped
        && tally.blocked_hosts.len() < LISTED
        && !tally.blocked_hosts.contains(&stop.host)
    {
        tally.blocked_hosts.push(stop.host);
    }
}

/// The part of an HTML body past the reader's cap.
struct Rest<'a> {
    /// The decoded bytes, whole: the head the parser reads and the tail.
    body: &'a [u8],
    /// The body ended here (not cut by the sender's capture or the decoder's
    /// bound): otherwise the page's link evidence is incomplete.
    whole: bool,
}

/// Parses a body of `kind` (already cut to its cap) and pushes what it
/// names into the frontier. `rest`: an HTML body's part past the cap, which
/// is judged for refusals only.
fn read_body<S: teapot_core::crawl::InScope>(
    frontier: &mut Frontier<S>,
    item: &Item,
    kind: Kind,
    bytes: &[u8],
    rest: Option<&Rest<'_>>,
) {
    let text = || String::from_utf8_lossy(bytes);
    let found: Option<Discovery> = match kind {
        Kind::Html => {
            let limits = HtmlLimits {
                max_bytes: MAX_HTML_BYTES,
                max_links: MAX_LINKS_PER_PAGE,
                ..HtmlLimits::DEFAULT
            };
            let extract = {
                let judge = html::Judge {
                    avoid: &frontier.options().avoid,
                    form: &|form| frontier.form_refusal(form),
                };
                let mut extract = html::extract_judged(bytes, &item.url, &limits, Some(&judge));
                if let Some(rest) = rest {
                    // The tail starts where the parser stopped (a cap of its
                    // own can stop it long before `cap`), and a tag it
                    // turned into text hid its links and forms.
                    let start = html::tail_start(&extract, bytes.len());
                    let mut cut = !rest.whole || extract.stats.neutralized_tags > 0;
                    if start < rest.body.len() {
                        // A label or a form owner whose other end may lie in
                        // the tail (or the head) is not proven complete.
                        cut |= extract.refs_dangle;
                        let tail =
                            html::judge_tail(rest.body, start, &extract.base, &limits, &judge);
                        for refusal in tail.refusals {
                            extract.links.add_refusal(refusal);
                        }
                        cut |= tail.cut;
                    }
                    extract.links.refusals_cut |= cut;
                }
                extract
            };
            frontier.push_extract(item, &extract);
            None
        }
        Kind::Script => Some(discover::from_script(&item.url, &text())),
        Kind::Json => discover::from_json_str(&item.url, &text()).ok(),
        Kind::SourceMap => discover::from_source_map(&item.url, &text()).ok(),
        Kind::Robots => Some(discover::robots(&item.url, &text())),
        Kind::Sitemap { .. } => Some(discover::sitemap_xml(&item.url, &text())),
        Kind::Nothing => None,
    };
    if let Some(found) = found {
        frontier.push_discovery(item, &found);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::{Blocked, HostBlocks};

    #[test]
    fn a_login_location_is_one_whose_path_names_a_sign_in_page() {
        assert!(is_login_location("/app/login?next=%2Fapp%2Faccount"));
        assert!(is_login_location("https://sso.example/auth/start"));
        assert!(is_login_location("/users/sign-in"));
        assert!(is_login_location("/Login.aspx"));
        assert!(!is_login_location("/app/account"));
        assert!(!is_login_location("/blog/logins-are-hard"));
        assert!(!is_login_location("/search?q=login"));
    }

    #[test]
    fn the_kind_follows_the_hint_then_the_content_type() {
        let kind = |expect, types: &[&str], first: Option<u8>| {
            let mut headers = Headers::new();
            for value in types {
                headers.push("Content-Type", *value);
            }
            kind_of(expect, &headers, first)
        };
        let html = &["text/html; charset=utf-8"][..];
        let list = &["text/plain, text/html"][..];
        let sitemap = Expect::Sitemap { index_depth: 1 };
        for (expect, types, first, is) in [
            (Expect::Page, html, None, Kind::Html),
            (
                Expect::Page,
                &["application/problem+json"],
                None,
                Kind::Json,
            ),
            (Expect::Page, &["text/javascript"], None, Kind::Script),
            (Expect::Script, &[], Some(b'v'), Kind::Script),
            (Expect::Script, html, None, Kind::Html),
            (Expect::Robots, html, None, Kind::Robots),
            (sitemap, &[], None, Kind::Sitemap { index_depth: 1 }),
            (Expect::Page, &[], Some(b'<'), Kind::Html),
            (Expect::Page, &[], Some(b'['), Kind::Json),
            (Expect::Page, &["image/png"], None, Kind::Nothing),
            (Expect::Page, &[], Some(0x89), Kind::Nothing),
            // bn-fgdv8: several types, in one field or in fields of their own.
            (Expect::Page, list, Some(0x1f), Kind::Html),
            (Expect::Script, list, None, Kind::Html),
            (Expect::Page, &["image/png", "text/html"], None, Kind::Html),
            (
                Expect::Page,
                &["text/plain; a=\"b, text/html\""],
                Some(b'<'),
                Kind::Nothing,
            ),
            // JSON or a script first: that, unless it begins like markup.
            (
                Expect::Page,
                &["application/json, text/html"],
                Some(b'{'),
                Kind::Json,
            ),
            (
                Expect::Page,
                &["application/json, text/html"],
                Some(b'<'),
                Kind::Html,
            ),
            (Expect::Page, &["application/json, a/b"], None, Kind::Json),
            (
                Expect::Script,
                &["text/javascript, text/html"],
                Some(b'v'),
                Kind::Script,
            ),
            (
                Expect::Script,
                &["text/javascript, text/html"],
                Some(b'<'),
                Kind::Html,
            ),
            // No type a browser can use.
            (Expect::Page, &["foo"], Some(b'<'), Kind::Html),
            (Expect::Page, &["*/*"], Some(b'{'), Kind::Json),
            (Expect::Page, &["foo"], Some(b'a'), Kind::Nothing),
        ] {
            assert_eq!(
                kind(expect, types, first),
                is,
                "{expect:?} {types:?} {first:?}"
            );
        }
    }

    #[test]
    fn every_kind_has_a_named_cap() {
        assert_eq!(Kind::Html.cap(), 4 * 1024 * 1024);
        assert_eq!(Kind::Script.cap(), 8 * 1024 * 1024);
        assert_eq!(Kind::Json.cap(), 8 * 1024 * 1024);
        assert_eq!(Kind::SourceMap.cap(), 16 * 1024 * 1024);
        assert_eq!(Kind::Robots.cap(), 1024 * 1024);
        assert_eq!(Kind::Sitemap { index_depth: 0 }.cap(), 16 * 1024 * 1024);
    }

    #[test]
    fn a_clipped_url_stays_on_a_character_boundary() {
        let long = format!("http://h.test/{}", "é".repeat(SHOWN_URL));
        let c = clip(&long);
        assert!(c.len() <= SHOWN_URL);
        assert!(
            c.trim_start_matches("http://h.test/")
                .chars()
                .all(|ch| ch == 'é')
        );
    }

    #[test]
    fn a_precounted_initial_challenge_at_the_threshold_is_still_reported() {
        let mut blocks = HostBlocks::new(1);
        let blocked = Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "fixture".to_owned(),
        };
        let HostVerdict::Stopped(stop) = blocks.record("app.example", Some(&blocked)) else {
            panic!("initial challenge reaches the one-response threshold")
        };
        let mut tally = Tally::default();

        // The sender already performed `record`; the crawl reporting path
        // consumes its stop evidence without calling `record` a second time.
        remember_stopped_host(&mut tally, Some(stop));

        assert_eq!(tally.blocked_hosts, ["app.example"]);
        assert!(blocks.is_stopped("app.example"));
    }

    #[test]
    fn a_sender_stopped_challenged_retry_recovers_its_exact_report() {
        let mut blocks = HostBlocks::new(3);
        let blocked = Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "retry fixture".to_owned(),
        };
        let HostVerdict::Stopped(expected) =
            blocks.stop_after_clearance_retry("app.example", &blocked)
        else {
            panic!("challenged clearance retry force-stops the host")
        };
        let verdict = blocks.record("app.example", Some(&blocked));
        assert_eq!(verdict, HostVerdict::AlreadyStopped);
        let recovered = stopped_for_report(verdict, || {
            blocks
                .stopped()
                .iter()
                .find(|stop| stop.host == "app.example")
                .cloned()
        });
        let mut tally = Tally::default();

        remember_stopped_host(&mut tally, recovered.clone());

        assert_eq!(recovered, Some(expected));
        assert_eq!(tally.blocked_hosts, ["app.example"]);
        assert_eq!(blocks.stopped().len(), 1, "reporting never re-stops");
    }
}
