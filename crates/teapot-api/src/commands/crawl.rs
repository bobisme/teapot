//! `crawl start <url>|--from '<filter>'`, `crawl status [<job>]`, `crawl
//! stop [<job>]`: types (plan 7.1, 7.2, 9.1).
//!
//! `start` takes `--mode http|browser` (default: the guess, bn-3572),
//! `--headed` (browser mode), `--session`, `--forms get|all` (POST forms
//! only with `all`; lead decision), `--robots list|follow`,
//! `--max-requests`, `--max-time`, `--depth`, `--max-pages`, `--rate`,
//! `--wait`, `--dry-run`. The result: pages, shapes, refused by reason,
//! avoided, blocked hosts, units, and the `sitemap show` command; browser
//! mode adds states, actions, the own-traffic count, never-quiet pages and
//! the sandbox report.
//!
//! One result type, [`CrawlReport`], answers all three commands: `start`
//! (at once with the job id, or at the end with `--wait`), `status` (live
//! while the job runs, from the job's row after) and `stop` (after the
//! stop). The same object is the job's stored result (`jobs.result`).
//!
//! # Exit codes of `start`
//!
//! | Reason | Exit | When |
//! |---|---|---|
//! | `no-seed`, `seed-and-from`, `bad-seed`, `bad-option`, `headed-without-browser` | 1 | the command line names no crawl that can run |
//! | `browser-not-found` | 2 | `--mode browser` and no Chromium, Chrome, Brave or Edge (HTTP mode works) |
//! | `browser-not-approved`, `browser-args-refused`, `no-display` | 1 | `--mode browser`: `browser.path`/`browser.args` not approved, a refused switch, `--headed` with no display |
//! | `out-of-scope` | 4 | no seed is in scope; nothing was sent |
//! | the job's own (`window-closed`, `pass-stopped`, ...) | 4 | the job could not start |
//!
//! With `--wait`, a crawl that ends because its session logged out
//! (`session-logged-out`) answers exit 2 with the evidence; a crawl that
//! ends on its own budget answers 0 with the state in the result. One that
//! the pass, a stop, too many refusals or a failure cut short answers its
//! result and exit 3 ([`INCOMPLETE`], bn-1ee6v), as `scan start` does; so does
//! one that read no page because the selected backend refused its requests. A
//! browser crawl whose browser runs without its sandbox ends `failed` with
//! `browser-sandbox-off` (or `browser-sandbox-unavailable`) and the sandbox
//! report; it is never run another way.
//!
//! # The mode guess (bn-2jcp)
//!
//! With no `--mode` the crawl job starts in HTTP mode and sends the seed as
//! its first request (one unit, never sent twice). The decoded answer goes
//! to `teapot_core::crawl::shell::inspect` once. A shell and a usable
//! Chromium: the same job (same id, the budgets spent so far carried over,
//! the seed's fetch counted as a page) goes on in browser mode, which
//! starts from the seed. A shell and no Chromium: HTTP goes on and the
//! result says browser mode was indicated and why it was not used. Anything
//! else: HTTP. A redirect of the seed is followed by the crawl's own rule
//! and the page that answers is the one read; a seed that fails or is not
//! HTML means HTTP. [`CrawlReport::mode_guess`] holds the decision; it is
//! absent when `--mode` was given. The page is attacker-controlled: it can
//! only choose the mode, and both modes hold the same budgets, scope, pass,
//! `--forms` and avoid rules; a browser start caused by a guess passes the
//! same sandbox check as `--mode browser`.
//!
//! # Browser mode (bn-11yf)
//!
//! The result's [`CrawlReport::browser`] holds what only a browser crawl
//! has: the browser and its flags, states and actions, actions avoided with
//! the word that matched, the refusals listed, the browser's own traffic
//! refused, never-quiet pages, caps hit, dialogs dismissed, windows closed,
//! relaunches and the sandbox report. `--max-actions` bounds the actions
//! across all pages.
//!
//! # Confirmation
//!
//! Level 1, or level 2 with `--forms all` (off a terminal it needs
//! `--yes`): a `POST` form is an action on the target. `--dry-run` is
//! level 1 and sends nothing. `--api-methods all` is level 2 too, and its
//! confirmation names the requests per method and origin (bn-35go).
//!
//! # From an API description (bn-35go)
//!
//! `--from-api all|DOC` seeds the crawl with imported operations
//! (`teapot-engine::crawl::from_api`) instead of URLs; the result's
//! [`CrawlReport::api`] says what became of each. `--from-api` takes a
//! value (`all` or a document ID) because the command line has no flags
//! with an optional value.
//!
//! Owner: bn-32p3, who writes every argument above, including `--mode` and
//! `--headed`; bn-11yf (browser mode) and bn-3572 (the guess) change only
//! the handler (`teapot-engine::commands::crawl`). M4, notes/m4-layout.md.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::redact::{
    EVIDENCE_VERSION, RecordedText, RecordedUrl, reading_evidence, trusted_version,
};

/// How a `route` selector starts: `route <address>`, the address recorded
/// whole and then cut (bn-1nc4).
pub const ROUTE_SELECTOR: &str = "route ";

use crate::commands::sessions::{SessionUsed, WithheldHeaders};
use crate::registry::{
    ArgHint, Command, CommandLine, CommandSpec, Destructive, Example, Redaction,
};

/// The kind of a crawl's job (`jobs.kind`).
pub const JOB_KIND: &str = "crawl";

/// Most entries each list of a [`CrawlReport`] holds (avoided links, login
/// redirects, blocked hosts, refusal reasons); the counts beside them are
/// exact.
pub const LISTED: usize = 50;

/// Browser mode: the actions across all pages without `--max-actions`.
pub const DEFAULT_MAX_ACTIONS: u64 = 1_000;

/// Browser mode: the most `--max-actions` takes.
pub const MAX_MAX_ACTIONS: u64 = 100_000;

/// How a crawl fetches pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CrawlMode {
    /// Plain HTTP requests through the session sender; pages, scripts, JSON,
    /// source maps, `robots.txt` and `sitemap.xml` are read as text.
    Http,
    /// A headless browser on a job listener: pages are loaded and explored
    /// (clicks, fills, GET forms) and every request goes through the job.
    Browser,
}

impl CrawlMode {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Browser => "browser",
        }
    }
}

/// Which forms the crawl submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FormsChoice {
    /// `GET` forms only, with typed dummy values (the default).
    Get,
    /// `GET` and `POST` forms: a `POST` changes state (level 2).
    All,
}

impl FormsChoice {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::All => "all",
        }
    }
}

/// What the crawl does with the `Disallow:` paths of `robots.txt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RobotsChoice {
    /// Listed as found (`robots-disallowed`), not fetched (the default).
    List,
    /// Fetched like any other path.
    Follow,
}

impl RobotsChoice {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Follow => "follow",
        }
    }
}

/// Which methods of imported API operations a crawl from `--from-api`
/// sends (bn-35go).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ApiMethods {
    /// `GET`, `HEAD` and `OPTIONS` only (the default).
    #[default]
    Safe,
    /// `POST`, `PUT`, `PATCH` and `DELETE` too: they change state (level
    /// 2, the count per method and host shown before anything is sent).
    All,
}

impl ApiMethods {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::All => "all",
        }
    }
}

/// `--from-api all`: every imported document.
pub const FROM_API_ALL: &str = "all";

/// Arguments of `teapot crawl start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches, each a flag of the CLI"
)]
pub struct CrawlStartArgs {
    /// A caller reference for this job. Each originated request is charged
    /// as its own Hallpass debit and can be verified with `jobs lookup`.
    #[serde(default, rename = "ref")]
    pub job_reference: Option<String>,
    /// Group this referenced job in the current `runs show` snapshot.
    /// Requires `--ref`.
    #[serde(default)]
    pub run: Option<String>,
    /// The URL to start from (`http` or `https`, in scope).
    #[serde(default)]
    pub url: Option<String>,
    /// Start from the URLs of the captured flows this filter matches (the
    /// filter language of `flows list`), instead of one URL. teapot's own
    /// scan, fuzz, race and minimise flows are never seeds.
    #[serde(default)]
    pub from: Option<String>,
    /// Start from the operations of imported API descriptions (`api
    /// import`) instead of a URL: `all`, or one document's ID. Each
    /// operation in scope becomes one request, its path and query filled
    /// from the description's examples; links in the answers are crawled
    /// as usual. HTTP mode only.
    #[serde(default)]
    pub from_api: Option<String>,
    /// With --from-api: `safe` (default) sends only GET, HEAD and OPTIONS
    /// operations; `all` sends POST, PUT, PATCH and DELETE ones too, which
    /// change state (needs `--yes` off a terminal; the count per method and
    /// host is shown first).
    #[serde(default)]
    pub api_methods: Option<ApiMethods>,
    /// `http` or `browser`. Without it the crawl guesses from the seed page
    /// (a JavaScript shell and a Chromium found: browser; else http) and
    /// says what it guessed.
    #[serde(default)]
    pub mode: Option<CrawlMode>,
    /// Show browser windows, including a contained challenge solve during an
    /// HTTP crawl.
    #[serde(default)]
    pub headed: bool,
    /// Do not open a contained browser to acquire a challenge clearance.
    #[serde(default)]
    pub no_solve: bool,
    /// `NAME`: crawl as that session. `anon`: no credentials. `none`: no
    /// session. Default: the project's default session (`sessions use`),
    /// else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Most requests the crawl sends (default `[jobs] max-requests`).
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Most seconds the crawl runs (default `[jobs] max-time-secs`).
    #[serde(default)]
    pub max_time: Option<u64>,
    /// Browser mode: most actions (clicks, fills, submits) across all pages
    /// (default 1000).
    #[serde(default)]
    pub max_actions: Option<u64>,
    /// Links followed from a seed (default `[crawl] max-depth`).
    #[serde(default)]
    pub depth: Option<u64>,
    /// Most requests the crawl queues in all (default `[crawl] max-pages`).
    #[serde(default)]
    pub max_pages: Option<u64>,
    /// Requests a second to one host, at most `[jobs] rate`. The crawl is
    /// sequential (one request at a time), so this is a ceiling, not a
    /// concurrency.
    #[serde(default)]
    pub rate: Option<u32>,
    /// `get` (default `[crawl] forms`): GET forms with dummy values; `all`:
    /// POST forms too, which change state.
    #[serde(default)]
    pub forms: Option<FormsChoice>,
    /// `list` (default `[crawl] robots`): `robots.txt` Disallow paths are
    /// listed, not fetched; `follow`: fetched. Never obeyed as a rule.
    #[serde(default)]
    pub robots: Option<RobotsChoice>,
    /// Follow the links and forms the avoid rule skips (logout, delete,
    /// a setting's `?phpids=on`, a `GET` form with a password field, ...).
    /// They change state on the target and can end the session; needs
    /// `--yes` off a terminal.
    #[serde(default)]
    pub include_destructive: bool,
    /// Wait for the crawl to end and print its result (Ctrl-C stops the
    /// crawl). Exit 3 when the pass, a stop or a failure cut it short.
    #[serde(default)]
    pub wait: bool,
    /// Show the seeds, the settings, the units and the state-changing sends
    /// the crawl may make; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// Arguments of `teapot crawl status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CrawlStatusArgs {
    /// The crawl's job id; default: the latest crawl.
    #[serde(default)]
    pub job: Option<u64>,
}

/// Arguments of `teapot crawl stop`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CrawlStopArgs {
    /// The crawl's job id; default: the latest running crawl.
    #[serde(default)]
    pub job: Option<u64>,
}

/// A count under a stable reason word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReasonCount {
    /// The reason (`out-of-scope`, `depth`, `shape-seen`, ...).
    pub reason: String,
    /// How many, exactly.
    pub count: u64,
}

/// One request the selected upstream backend refused before sending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendRefusedRequest {
    /// Its method.
    pub method: String,
    /// Its URL, recorded whole and then cut. Text from the target: escaped
    /// before it reaches a terminal.
    pub url: RecordedText,
}

/// The requests of one host that the selected upstream backend refused before
/// sending. Nothing was sent and nothing fell back to native.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendRefused {
    /// The host the requests went to.
    pub host: String,
    /// `backend-refused` (the backend cannot carry the request, or this
    /// teapot was built without it) or `native-required` (this kind of send
    /// stays native).
    pub reason: String,
    /// How many requests of this host, exactly.
    pub count: u64,
    /// The first few.
    pub requests: Vec<BackendRefusedRequest>,
    /// The first refusal's own message: the backend, the host, why, and the
    /// way back to native; the send path's text. Read once the host is back on
    /// native, or the runtime override it names has ended, it says so.
    pub message: String,
    /// The command that returns the host to native as it is set now (`teapot
    /// upstream override clear HOST` for a runtime override, `teapot upstream
    /// backend unset KEY` for a config entry); null when the host is on native.
    pub fix: Option<CommandLine>,
}

/// A link or form the avoid rule matched: never requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Avoided {
    /// `GET` or `POST`.
    pub method: String,
    /// The URL as found (a form's action; hidden values masked), recorded
    /// whole and then cut (bn-1nc4). Text from the target: escaped before
    /// it reaches a terminal.
    pub url: RecordedUrl,
    /// The avoid word that matched (`logout`, `delete`, ...).
    pub rule: String,
    /// The page it was found on, if any, recorded whole and then cut.
    pub found_on: Option<RecordedUrl>,
}

/// A redirect to a sign-in page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoginRedirect {
    /// The URL asked for, recorded whole and then cut (bn-1nc4).
    pub from: RecordedUrl,
    /// The status (`302`, ...).
    pub status: u16,
    /// The `Location` as sent, recorded whole and then cut (target text:
    /// escaped at a terminal).
    pub location: RecordedUrl,
    /// The flow of the redirect.
    pub flow: Option<u64>,
}

/// What was cut because the target sent more than the crawl reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrawlCut {
    /// Bodies read only up to the cap of their kind (HTML 4 MiB, scripts
    /// and JSON 8 MiB, source maps and sitemaps 16 MiB, `robots.txt` 1
    /// MiB).
    pub bodies_cut: u64,
    /// Pages the HTML reader stopped at a cap (depth, nodes, parse errors).
    pub pages_cut: u64,
    /// Pages with more links than are read (10,000 a page).
    pub links_truncated: u64,
    /// Destinations refused among the links past a page's cap: every link
    /// is judged, only the refused ones are kept.
    #[serde(default)]
    pub link_refusals: u64,
    /// A page's links were not all judged: the crawl stopped with reason
    /// `link-evidence-incomplete`, the queue was withdrawn and a browser
    /// crawl's boundary refuses every later safe request.
    #[serde(default)]
    pub link_evidence_incomplete: bool,
    /// Browser mode (bn-3v94): pages during which the browser sandbox gate
    /// closed, so the page's requests may have been refused. They are not
    /// counted as explored, each is in `failed`, and the first are listed in
    /// `browser.sandbox_cut`. Absent when none was.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sandbox_pages: u64,
    /// Pages with more forms than are read.
    pub forms_truncated: u64,
    /// Scripts, JSON, source maps, `robots.txt` or sitemaps with more URLs
    /// than are read.
    pub discovery_truncated: u64,
    /// Route patterns found past the 1,000 kept.
    pub routes_dropped: u64,
    /// Source maps not read: not same-origin and not in scope, or over the
    /// cap.
    pub source_maps_skipped: u64,
}

/// The first answer that said the session was logged out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoggedOutSeen {
    /// The URL asked for, recorded whole and then cut (bn-1nc4).
    pub url: RecordedUrl,
    /// The flow that showed it.
    pub flow: Option<u64>,
    /// Its status.
    pub status: Option<u16>,
    /// The session's logged-out rule that matched.
    pub rule: String,
}

/// The budgets and options a crawl runs with, after defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrawlSettings {
    /// `http` or `browser`.
    pub mode: String,
    /// The request budget.
    pub max_requests: u64,
    /// The time budget, in seconds.
    pub max_time_secs: u64,
    /// Links followed from a seed.
    pub depth: u64,
    /// Requests queued in all.
    pub max_pages: u64,
    /// Requests a second per host asked for; null: `[jobs] rate`.
    pub rate: Option<u32>,
    /// `get` or `all`.
    pub forms: String,
    /// `list` or `follow`.
    pub robots: String,
    /// `--include-destructive`: the avoid rules are off, so logout, delete,
    /// setting and password-form links and forms are requested.
    #[serde(default)]
    pub include_destructive: bool,
}

/// The gate a waited crawl fails (exit 3) when something other than its own
/// budget cut it short, or the selected backend refused all it asked for.
pub const INCOMPLETE: &str = "incomplete";

/// A crawl: what `crawl start`, `crawl status` and `crawl stop` answer, and
/// the job's stored result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrawlReport {
    /// The crawl's job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `running`, `ending` (sent its last request, its end is being
    /// written), `planned` (`--dry-run`), or the job's end state:
    /// `completed`, `stopped`, `budget`, `refused-limit`, `pass-stop`,
    /// `failed`, `interrupted`.
    pub state: String,
    /// Why it ended, when it did not complete (`budget-requests`,
    /// `operator`, `session-logged-out`, ...).
    pub reason: Option<String>,
    /// The session the crawl sends as, and where the choice came from.
    pub session: SessionUsed,
    /// The URLs it started from (target text: escaped at a terminal).
    pub seeds: Vec<String>,
    /// Budgets and options.
    pub settings: CrawlSettings,
    /// Responses read (pages, scripts, JSON, files).
    pub pages: u64,
    /// Requests written with no complete answer (unknown outcome), or that
    /// failed.
    pub failed: u64,
    /// Answers that were challenges or egress blocks.
    pub blocked: u64,
    /// Requests waiting in the frontier.
    pub frontier: u64,
    /// Requests the frontier queued in all.
    pub queued: u64,
    /// Endpoint shapes requested.
    pub shapes: u64,
    /// `POST` forms sent (only with `--forms all`). With `--dry-run` it is
    /// an upper bound: the whole request budget (forms are found as pages
    /// are read).
    pub state_changing: u64,
    /// Requests refused by the scope or the pass (no unit spent), by
    /// reason.
    pub refused_by_reason: Vec<ReasonCount>,
    /// Refused requests in all.
    pub refused_total: u64,
    /// bn-zpj2: the requests refused by the selected upstream backend
    /// (`backend-refused` in `refused_by_reason`), by host: which, why, and
    /// the command that returns the host to native.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_refused: Vec<BackendRefused>,
    /// Links and forms the avoid rule matched, never requested (the first
    /// [`LISTED`]).
    pub avoided: Vec<Avoided>,
    /// Links and forms avoided in all.
    pub avoided_count: u64,
    /// Candidates the frontier did not queue, by reason (destructive ones
    /// are `avoided`).
    pub skipped: Vec<ReasonCount>,
    /// What was cut.
    pub cut: CrawlCut,
    /// Redirects answered.
    pub redirects: u64,
    /// Redirects to a sign-in page (the first [`LISTED`]).
    pub login_redirects: Vec<LoginRedirect>,
    /// Hosts the job stopped work on after blocked answers in a row.
    pub blocked_hosts: Vec<String>,
    /// Units: the requests the crawl sent that count against a pass
    /// `requests` ceiling, whether or not the pass has one (with
    /// `--dry-run`: the most the crawl may send, the smaller of its request
    /// budget and the pass's units left). Without a ceiling only
    /// `units_left` differs: it is null.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when requests are
    /// not metered.
    pub units_left: Option<u64>,
    /// The answer that showed the session logged out, if one did.
    pub logged_out: Option<LoggedOutSeen>,
    /// Whether the crawl could tell a logged-out answer: `rule` (the
    /// session's logged-out rule judged every answer), `not-configured`
    /// (the session has no logged-out rule, so a logged-out answer is read
    /// as a page and `logged_out` stays null), or `no-session` (no session
    /// or `anon`: there is no login to lose). Absent on a crawl recorded
    /// before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_out_detection: Option<String>,
    /// Header names the session's origin rule kept off requests.
    pub withheld: Option<WithheldHeaders>,
    // bn-3pp4: how the session authenticates.
    /// How the crawl's session authenticates in its mode (names, never
    /// values); absent on a crawl recorded before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<CrawlAuth>,
    /// When it started (RFC 3339); null with `--dry-run`.
    pub started: Option<String>,
    /// When it ended; null while it runs.
    pub ended: Option<String>,
    /// The command that shows what the crawl found; null when the line
    /// was changed by recording (it is never a command then).
    pub sitemap: Option<crate::registry::CommandLine>,
    // bn-1lsm: the retry rules.
    /// What the retry rules sent and ran for the crawl; absent when nothing
    /// was retried and no login ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<CrawlRetries>,
    /// Browser mode only (module docs, "Browser mode"); null for an HTTP
    /// crawl.
    #[serde(default)]
    pub browser: Option<BrowserCrawl>,
    // bn-2jcp: the mode guess.
    /// What the mode guess decided and why; absent when `--mode` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_guess: Option<ModeGuess>,
    // bn-1nc4: the provenance of its evidence.
    /// `3`: every URL (bn-1nc4) and every page text (bn-2sga: labels,
    /// selectors, refusal subjects) this report keeps as evidence was
    /// recorded whole, then cut. A report read back with an older version
    /// (an older teapot cut first, or kept page text unrecorded) has that
    /// evidence withheld ([`CrawlReport::read`]).
    #[serde(default)]
    pub evidence_version: u32,
    /// Evidence values withheld when the report was read back, because an
    /// older teapot wrote them (they may have been cut before they were
    /// recorded). Absent when none was.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub legacy_evidence_withheld: u64,
    /// bn-35go: a crawl from `--from-api`: the documents, the method
    /// policy, the operations and what became of each, and the requests
    /// planned per method and host. Absent for any other crawl.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<ApiCrawl>,
}

/// Most operations [`ApiCrawl::operations`] lists; the counts beside them
/// are exact.
pub const API_LISTED: usize = 200;

/// The API side of a crawl from `--from-api` (bn-35go).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiCrawl {
    /// The documents read (`api import` IDs), ascending.
    pub documents: Vec<u64>,
    /// `safe` or `all` (`--api-methods`).
    pub methods: String,
    /// The methods sent: `GET`, `HEAD`, `OPTIONS`, and with `all` `POST`,
    /// `PUT`, `PATCH`, `DELETE`.
    pub allowed: Vec<String>,
    /// Operations read: each method on a path of an origin once, however
    /// many documents name it.
    pub read: u64,
    /// Operations queued as requests.
    pub planned: u64,
    /// Of those, the state-changing ones (not GET, HEAD or OPTIONS).
    pub state_changing: u64,
    /// The requests queued, per method and origin, ordered by origin and
    /// method. The crawl sends no other request of these methods; the links
    /// of the answers are crawled as usual (GET).
    pub estimate: Vec<ApiEstimate>,
    /// Operations not requested, by reason (`out-of-scope`, `unplaced`,
    /// `missing-value`, `malformed-example`, `method-not-allowed`,
    /// `method-not-crawled`, `graphql`, `unsupported-body`, `too-large`, or
    /// one of the frontier's: `duplicate`, `destructive`, `page-limit`,
    /// ...).
    pub skipped: Vec<ReasonCount>,
    /// Header and cookie parameters the descriptions name, never sent: the
    /// crawl's session alone supplies credentials.
    pub headers_left_out: u64,
    /// The first [`API_LISTED`] operations in the crawl's order.
    pub operations: Vec<ApiOperation>,
    /// More operations were read than are listed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub operations_cut: bool,
}

/// Requests of one method to one origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiEstimate {
    /// The method.
    pub method: String,
    /// The origin (`http://127.0.0.1:8080`).
    pub origin: String,
    /// Requests.
    pub count: u64,
}

/// One imported operation and what the crawl does with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiOperation {
    /// The method.
    pub method: String,
    /// The origin, when the document places it on one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The path as the description spells it (`/teas/{id}`), or the GraphQL
    /// field. Target text.
    pub operation: RecordedText,
    /// The URL requested, its values filled from the description's examples,
    /// recorded as the audit log records a URL (sensitive query values
    /// masked). Absent when it is not requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<RecordedUrl>,
    /// Bytes of the body sent, when it has one (the body is never shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<u64>,
    /// `queued`, or the reason it is not requested ([`ApiCrawl::skipped`]).
    pub outcome: String,
    /// What is missing or malformed, for `missing-value` and
    /// `malformed-example` (`path id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What `crawl start` with no `--mode` decided from the seed page (module
/// docs, "The mode guess"). Counts and selectors of a fixed table only:
/// never page text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of the guess, each a field of the stored result"
)]
pub struct ModeGuess {
    /// False until the seed's answer was read (`--dry-run`, and a crawl
    /// that has not fetched it yet): the other fields are then empty.
    pub decided: bool,
    /// The mode the crawl runs in (`http` or `browser`); null until decided.
    pub mode: Option<String>,
    /// The mode the page indicated; differs from `mode` only when a shell
    /// was found and no usable Chromium exists.
    pub indicated: Option<String>,
    /// Why: a shell reason code (`mount-element`, `noscript-hint`,
    /// `little-text`), or `not-a-shell`, `seed-not-html` (not an HTML page),
    /// `seed-failed` (no answer to read).
    pub reason: Option<String>,
    /// What the page held (a shell reading was made).
    pub facts: Option<ShellFacts>,
    /// A Chromium was found (the one `teapot browser` and `--mode browser`
    /// use) and usable.
    pub browser_available: bool,
    /// Why browser mode was indicated but not used: the browser's own
    /// message and fix. Null otherwise.
    pub browser_unavailable: Option<String>,
    /// The commands that run this crawl in either mode: `http`, then
    /// `browser`. A line that recording changed (a target with user
    /// information or a secret value) is never a command: its slot is null
    /// and `overrides_redacted` says so.
    pub overrides: Vec<Option<crate::registry::CommandLine>>,
    /// An override was left out because it holds a credential.
    #[serde(default)]
    pub overrides_redacted: bool,
    /// An override holds text of no class the caller typed (bn-13yf),
    /// so it is printed to the caller and stored as null.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overrides_held: bool,
}

impl CrawlReport {
    /// A report read back from a stored row or a reply (bn-1nc4): its
    /// evidence is trusted only when the document says it was written as
    /// the current version's evidence (`evidence_version`). Otherwise every
    /// evidence URL ([`RecordedUrl`]) and page text ([`RecordedText`]: an
    /// action's label and selector, a refusal's subject; bn-2sga) is
    /// withheld whole (a placeholder) and counted in
    /// `legacy_evidence_withheld`: text an older teapot cut before it
    /// recorded it cannot be repaired by recording it now. Every reader
    /// of a report uses this; a plain deserialisation withholds every
    /// evidence value (fail closed).
    ///
    /// # Errors
    ///
    /// The value is not a report.
    pub fn read(value: serde_json::Value) -> Result<Self, serde_json::Error> {
        let version = value
            .get("evidence_version")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let trusted = trusted_version(version);
        let (report, withheld) =
            reading_evidence(trusted, || serde_json::from_value::<Self>(value));
        let mut report = report?;
        report.legacy_evidence_withheld = report.legacy_evidence_withheld.saturating_add(withheld);
        report.evidence_version = EVIDENCE_VERSION;
        Ok(report)
    }

    /// bn-td0z: the report as the audit log records a URL: every URL in it
    /// (the seeds, the links and actions the crawl avoided, the redirects to
    /// a sign-in page, the logged-out answer, the browser's pages and
    /// refusals) loses its user information, and a sensitive or
    /// secret-format query value is masked. A crawl sends the URL it was
    /// given; what it prints, lists and stores for display is this form.
    #[must_use]
    pub fn for_record(mut self) -> Self {
        // bn-1nc4: the avoided links, the redirects, the logged-out answer,
        // the browser's pages and never-quiet pages are [`RecordedUrl`]s:
        // recorded whole where they were made, before any cut; read back,
        // they are kept only with their provenance ([`CrawlReport::read`]).
        // What this code writes is current evidence.
        self.evidence_version = EVIDENCE_VERSION;
        let record = |url: &mut String| *url = crate::registry::url_for_record(url);
        self.seeds.iter_mut().for_each(record);
        // bn-2sga: an action's label and selector and a refusal's subject
        // are [`RecordedText`]s, recorded whole where they were made.
        if let Some(browser) = &mut self.browser
            && let Some(headers) = &mut browser.session_headers
            && let Some(at) = &mut headers.rejected_at
        {
            record(at);
        }
        self
    }
}

impl ModeGuess {
    /// A guess read from a job row (bn-3o32): an override the current rules
    /// class as changed (or could not class: a row an older teapot wrote with
    /// a plain string) becomes null and is flagged.
    ///
    /// bn-1fva: an override that holds text of no class is checked against
    /// the project's names `known` (read now) and dropped, flagged held,
    /// unless they record it to exactly its stored text.
    pub fn settle(&mut self, known: &crate::registry::Known) {
        for slot in &mut self.overrides {
            if let Some(line) = slot.take() {
                let (kept, redacted) = line.runnable_known(known);
                self.overrides_redacted |= redacted;
                self.overrides_held |= kept.is_none() && !redacted;
                *slot = kept;
            }
        }
    }
}

/// What the shell reading found (`teapot_core::crawl::shell::Facts`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShellFacts {
    /// Visible characters of the page, whitespace collapsed.
    pub visible_chars: u64,
    /// The mount element matched: one of a fixed list of selectors.
    pub mount: Option<String>,
    /// Module, deferred or end-of-body scripts.
    pub scripts: u64,
    /// A `<noscript>` mentions JavaScript.
    pub noscript_hint: bool,
    /// The page was read only in part (a cap cut it).
    pub cut: bool,
}

/// An action the explorer did not try because the avoid rule matched it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AvoidedAction {
    /// The page, recorded whole and then cut (bn-1nc4; target text:
    /// escaped at a terminal). Empty for a `boundary` record.
    pub page: RecordedUrl,
    /// The element's selector (target text), recorded whole, then cut
    /// (bn-2sga; a `route <address>` selector's address recorded as a URL).
    pub selector: RecordedText,
    /// Its label (target text), recorded whole, then cut (bn-2sga). For a
    /// `boundary` record, the URL the listener refused, recorded whole and
    /// then cut.
    pub label: RecordedText,
    /// The avoid word that matched.
    pub rule: String,
    /// `boundary` when the job's listener refused the request (a script's
    /// own `fetch`, a submit the page made); absent for an action the
    /// explorer did not try.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// bn-3v94: a browser crawl page during which the sandbox gate closed.
/// It is not loaded again: its navigation's requests may have reached the
/// target before the cut, and a reload would send them again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SandboxCutPage {
    /// The page, recorded whole, then cut as every recorded URL is.
    pub page: RecordedUrl,
    /// The gate's generation the page began in (each reopening is a new
    /// one).
    pub generation: u64,
    /// The job sent a request while the page ran, so the page's requests
    /// may have reached the target (and acted on it) before the cut.
    pub may_have_sent: bool,
}

/// A request the job refused, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RefusedSeen {
    /// The refusal's code (`out-of-scope`, `job-budget`, ...).
    pub reason: String,
    /// What was refused (a URL or `host:port`; target text), recorded
    /// whole (credentials masked), then cut.
    pub what: RecordedText,
}

/// What only a browser crawl has (module docs, "Browser mode").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserCrawl {
    /// The browser executable.
    pub executable: String,
    /// How it was found: `config`, `path` or `playwright`.
    pub found_by: String,
    /// Headless (false only with `--headed`).
    pub headless: bool,
    /// The flags it is started with (profile and listener as with the last
    /// launch; with `--dry-run`, placeholders). Never a credential.
    pub args: Vec<String>,
    /// The running browser's process id; null when none runs.
    pub pid: Option<u32>,
    /// `--max-actions`.
    pub max_actions: u64,
    /// Pages (URLs) explored: the page loaded, and the sandbox gate stayed
    /// open while it ran. A page whose navigation failed, or that the gate
    /// cut (`sandbox_cut`), is counted in the report's `failed` instead.
    pub pages_explored: u64,
    /// States (routes and DOM states) recorded.
    pub states: u64,
    /// Actions taken (clicks, fills, submits).
    pub actions: u64,
    /// Actions not tried because the avoid rule matched (the first
    /// [`LISTED`]).
    pub avoided_actions: Vec<AvoidedAction>,
    /// Actions avoided in all.
    pub avoided_actions_count: u64,
    /// Actions not tried for another reason, by reason (`hidden`,
    /// `off-scope-link`, ...).
    pub skipped_actions: Vec<ReasonCount>,
    /// Requests the browser made that the job sent (each spent a unit).
    pub requests: u64,
    /// Requests the job refused (the first [`LISTED`]); counts by reason are
    /// the report's `refused_by_reason`.
    pub refused: Vec<RefusedSeen>,
    /// Chromium's own background requests refused (never a unit).
    pub own_traffic: u64,
    /// Pages that never went quiet within `[crawl] quiet-max` (the first
    /// [`LISTED`]).
    pub never_quiet: Vec<RecordedUrl>,
    /// Never-quiet pages in all.
    pub never_quiet_count: u64,
    // bn-3v94: pages the sandbox gate cut.
    /// Pages during which the browser sandbox gate closed (a renderer it
    /// had not verified yet, or its watcher fell behind), so some of the
    /// page's requests were refused, maybe after others reached the target.
    /// Such a page is not loaded again and not counted as explored: it is in
    /// the report's `failed`, and `cut.sandbox_pages` is the total. The
    /// first [`LISTED`] are listed here. Absent when none was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_cut: Vec<SandboxCutPage>,
    /// Cut pages past the [`LISTED`] in `sandbox_cut` (the list is
    /// truncated). Absent when none was.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sandbox_cut_omitted: u64,
    /// Explorer caps hit, by cap (`states`, `actions`, `time`,
    /// `crawl-actions`, ...), counted in pages.
    pub caps: Vec<ReasonCount>,
    /// Routes found past what one page keeps.
    pub routes_dropped: u64,
    /// JavaScript dialogs dismissed.
    pub dialogs: u64,
    /// New windows the pages opened, closed at once.
    pub windows_closed: u64,
    /// Times the browser was started again after it was lost (at most 3).
    pub relaunches: u64,
    /// The last sandbox reading (renderers and their seccomp modes).
    pub sandbox: Option<crate::commands::browser::SandboxReport>,
    /// Every browser process group was ended and every profile removed.
    pub cleaned_up: Option<bool>,
    // bn-3pp4: the session's headers, added by the job's listener.
    /// What the job's listener did with the session's extra headers; absent
    /// for a session without headers (or none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_headers: Option<SessionHeadersUsed>,
}

/// What a browser crawl's job listener did with the session's extra
/// headers (bn-3pp4). Names and counts, never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionHeadersUsed {
    /// The header names added.
    pub names: Vec<String>,
    /// Requests that got them (each to one of the session's origins).
    pub applied: u64,
    /// Of those, requests where the page had set one of the names itself:
    /// its value was replaced by the session's (flow tag
    /// `session-header-replaced`).
    pub replaced: u64,
    /// Requests to another origin, sent without them (flow tag
    /// `session-origin`).
    pub withheld: u64,
    /// Requests to the session's origins refused after a `401`
    /// (`session-header-rejected`).
    pub refused: u64,
    /// The URL that answered `401` to the headers, if one did (the crawl
    /// then ended `session-header-rejected`).
    pub rejected_at: Option<String>,
}

/// How the crawl's session authenticates in the crawl's mode (bn-3pp4).
/// Names and counts, never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrawlAuth {
    /// `none` (no session), `anon`, `cookies`, `header`,
    /// `cookies-and-header`, or `nothing` (a session with no cookie and no
    /// header for the seeds).
    pub using: String,
    /// The session's cookies for the seeds' origins (browser mode: set in
    /// the browser before the first page).
    pub cookies: u64,
    /// The session's extra header names.
    pub headers: Vec<String>,
    /// The origins the headers may go to.
    pub origins: Vec<String>,
    /// Seeds whose origin is one of those.
    pub header_seeds: u64,
    /// Where the credential is put on requests, in a sentence.
    pub how: String,
}

/// bn-1lsm: what the retry rules (bn-k64x) did for a crawl. Every request
/// counted here was admitted in the crawl's job and spent its unit there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrawlRetries {
    /// `GET`s whose outcome was unknown, sent once more as a new flow linked
    /// to the first (`retry:outcome-unknown`); a second unknown outcome is
    /// final and the page is counted as failed.
    pub unknown_retried: u64,
    /// Logins of the session the crawl's sends ran (after a logged-out
    /// answer), each counted with its steps in `units`.
    pub relogins: u64,
    /// Requests sent again after a login (`retry:relogin`).
    pub relogin_retried: u64,
}

impl CrawlRetries {
    /// True when nothing was retried and no login ran.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.unknown_retried == 0 && self.relogins == 0 && self.relogin_retried == 0
    }
}

/// `teapot crawl start`.
#[derive(Debug)]
pub struct CrawlStart;

impl Command for CrawlStart {
    type Args = CrawlStartArgs;
    type Output = CrawlReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "crawl.start",
        "Crawl a site in scope as a session, within a budget",
        "crawl",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "Starts a crawl job from a URL (or from the URLs of the captured flows a filter \
         matches, --from) and returns its job id at once; the crawl runs in the engine. \
         --wait follows it to the end and prints its result; Ctrl-C stops the crawl while waiting. \
         `teapot crawl stop` stops a detached crawl. With no --mode the crawl fetches the \
         seed first (the request an HTTP crawl sends first, once) and guesses: a page that \
         is a JavaScript shell (little text, a mount element such as #root, a script \
         bundle) and a Chromium found: the same job goes on in browser mode; else HTTP. \
         The seed is requested once to decide, and once more by the browser when the guess \
         is browser (two requests for the seed). \
         The result (mode_guess) and a note say which mode, the reason and what the page \
         held, and the commands that force either mode. A page can only choose the mode; \
         budgets, scope, the pass and --forms hold in both. --mode http \
         sends plain requests and reads pages, scripts, JSON, source maps, robots.txt and \
         sitemap.xml as text. --mode browser drives a headless Chromium (its sandbox always \
         on: a browser whose renderers lack it is ended and the crawl fails with the sandbox \
         report) through a proxy listener of the job, so every request the page makes is \
         judged, spent and refused like the crawl's own; Chromium's background traffic is \
         refused and counted, never spent. Each page is loaded and explored: at most 16 \
         states, 100 actions and 120 s a page, --max-actions across all pages; dialogs are \
         dismissed, downloads and permission prompts denied, new windows closed, service \
         workers bypassed, and a page that never goes quiet is left at [crawl] quiet-max. \
         Browser mode is slow by design: one page costs about 25 loads. It has no re-login: \
         the first logged-out page ends it. The session's cookies for the seeds' origins go \
         into the browser before the first page; its extra headers (a bearer token) never \
         do: the job's proxy listener adds them to each request for one of the session's \
         origins (scheme, host and port), and to no other, and replaces (and counts) one \
         the page set itself. A 401 to them ends the crawl (session-header-rejected) and \
         nothing more goes to those origins; a session with no cookie and no header for \
         the seeds is refused in browser mode (session-no-credential). The result's auth \
         says how the session authenticates. --headed shows the window. Every request \
         goes through the session sender: --session NAME crawls as that session, `--session \
         anon` with no credentials, `--session none` with no session; without it the project \
         default (`teapot sessions use`) applies. Each request is judged by the scope and the \
         pass when it is sent, and spends a unit; a refused one costs nothing and is listed \
         by reason. Links and forms whose URL, text or name says logout, delete and the like \
         ([crawl] avoid adds words), links whose query sets a flag or a setting \
         (?action=disable, ?phpids=on, ?security=high, ?debug=off) and GET forms with a \
         password field are never requested: they are listed as avoided with the \
         rule that matched; --include-destructive requests them anyway (it changes state on \
         the target and so needs --yes off a terminal). Relative links follow the page's \
         first <base href> (http or https only). GET forms are submitted with typed dummy values; POST forms only \
         with --forms all, which changes state on the target and so needs --yes off a \
         terminal. robots.txt is read for discovery and never obeyed as a rule: its Disallow \
         paths are listed, not fetched, unless --robots follow. A host that answers with \
         challenges or blocked connections three times in a row is not asked again. A GET \
         whose outcome is unknown is sent once more, as a new flow linked to the first; a \
         second unknown outcome is final. When the session's logged-out rule matches an \
         answer, the session's login runs once and the GET is sent once more; the crawl \
         stops (session-logged-out, with the flows as evidence) only when the login fails or \
         is stopped or the session ends up paused (`sessions list` then shows it \
         logged out, with the time and the flow). A session with no logged-out rule cannot \
         be told logged out: the result says so (logged_out_detection not-configured) and \
         warns when answers redirected to a sign-in page, but nothing is marked. The retries and the login's steps spend \
         units of the crawl's budget, and the result counts them (retries). Budgets: --max-requests, --max-time (seconds), --depth, \
         --max-pages, --rate (requests a second per host; the crawl sends one request at a \
         time, so it is a ceiling, not a concurrency), --max-actions (browser). Bodies, \
         links per page, the frontier and nested sitemaps are bounded, and the result says \
         what was cut. Units are the requests sent that count against a pass `requests` \
         ceiling, whether or not the pass has one; without one units_left is null. \
         --dry-run shows the seeds, the settings, how the session will authenticate \
         and the units (and the browser's flags), and sends and launches nothing. \
         --from-api all (or a document ID from `api import`) starts from imported API \
         operations instead of a URL, in HTTP mode: each method on a path of an origin \
         is one request, however many documents name it. Path and query values come \
         from the description's examples (a stored example, never one masked as a \
         credential); a required value with none, or an example that is not of its \
         type, leaves the operation out (missing-value, malformed-example). Values are \
         percent-encoded, so an example never changes the origin or the path's segments; \
         header and cookie parameters are never sent: the session alone supplies \
         credentials. Only GET, HEAD and OPTIONS operations are sent unless \
         --api-methods all, which sends POST, PUT, PATCH and DELETE ones too, with a JSON \
         or form body from the examples; it changes state on the target, so it needs \
         --yes off a terminal, and the confirmation and --dry-run give the count per \
         method and origin. An operation whose origin is out of scope sends nothing; \
         GraphQL fields are not requested. The result's api lists the operations, the \
         URL each requests and what became of each; its flows carry the tag from-api. \
         Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .columns(&[
        "job",
        "state",
        "reason",
        "session",
        "seeds",
        "pages",
        "failed",
        "blocked",
        "frontier",
        "shapes",
        "state_changing",
        "refused_by_reason",
        "avoided",
        "avoided_count",
        "login_redirects",
        "blocked_hosts",
        "units",
        "units_left",
        "logged_out",
        "logged_out_detection",
        // bn-1lsm: shown only when the retry rules did something.
        "retries",
        "started",
        "ended",
        "browser",
        // bn-2jcp: shown only when there was no --mode.
        "mode_guess",
        // bn-35go: shown only for --from-api.
        "api",
        "sitemap",
    ])
    .ascii_text()
    .args(&[
        ArgHint::flag("ref").value_name("REF"),
        ArgHint::flag("run").value_name("RUN"),
        ArgHint::positional("url")
                .redact(Redaction::Url).value_name("URL"),
        ArgHint::flag("from").value_name("FILTER").redact(Redaction::Filter),
        // bn-35go: --from-api, --api-methods.
        ArgHint::flag("from_api").value_name("DOC|all").words(&[FROM_API_ALL]),
        ArgHint::flag("api_methods").value_name("safe|all"),
        ArgHint::flag("mode").value_name("http|browser"),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
        ArgHint::flag("max_requests").value_name("N"),
        ArgHint::flag("max_time").value_name("SECS"),
        ArgHint::flag("max_actions").value_name("N"),
        ArgHint::flag("depth").value_name("N"),
        ArgHint::flag("max_pages").value_name("N"),
        ArgHint::flag("rate").value_name("PER_SEC"),
        ArgHint::flag("forms").value_name("get|all"),
        ArgHint::flag("robots").value_name("list|follow"),
    ])
    .examples(&[
        Example::new(
            "What a crawl would do and cost",
            "teapot crawl start https://app.example.test/ --mode http --dry-run",
        ),
        Example::new(
            "Crawl as alice and wait for the result",
            "teapot crawl start https://app.example.test/ --mode http --session alice --max-requests 200 --wait",
        ),
        Example::new(
            "Start from the captured pages of a host",
            "teapot crawl start --from 'host:app.example.test' --mode http",
        ),
        Example::new(
            "Crawl a single-page app in a headless browser as alice",
            "teapot crawl start https://app.example.test/ --mode browser --session alice --max-actions 200 --wait",
        ),
        Example::new(
            "Request the safe operations of every imported API description",
            "teapot crawl start --from-api all --session alice --dry-run",
        ),
    ])
    .workflow(&[
        Example::new("Put the site in scope", "teapot scope add app.example.test"),
        Example::new(
            "Start the crawl",
            "teapot crawl start https://app.example.test/ --mode http --session alice --json",
        )
        .output(
            r#"{"crawl":{"job":7,"state":"running","session":{"name":"alice","source":"flag"},"pages":0,...,"sitemap":"teapot sitemap show app.example.test"},"advice":[...]}"#,
        ),
        Example::new("Watch it", "teapot crawl status --json"),
        Example::new("See what it found", "teapot sitemap show app.example.test"),
    ]);

    fn destructive(args: &CrawlStartArgs) -> Destructive {
        if !args.dry_run
            && (args.forms == Some(FormsChoice::All)
                || args.include_destructive
                || args.api_methods == Some(ApiMethods::All))
        {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

/// `teapot crawl status`.
#[derive(Debug)]
pub struct CrawlStatus;

impl Command for CrawlStatus {
    type Args = CrawlStatusArgs;
    type Output = CrawlReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "crawl.status",
        "Show a crawl's progress or result",
        "crawl",
    )
    .omit_empty()
    .about(
        "Shows one crawl: its state, pages fetched, frontier size, shapes found, \
                 refused requests by reason, avoided links, blocked hosts, units, the GETs \
                 sent again and the logins run (retries, shown when there were any), start \
                 and end, and the `sitemap show` command for what it found. With no job id, the \
                 latest crawl. A browser crawl also shows its browser (process id, states, actions, \
                 refusals, own traffic, never-quiet pages, caps, sandbox). While the crawl \
                 runs the numbers are live; after, they are the \
                 job's stored result. It reads the job's row and the crawl's counters only, \
                 never the flows, so it is cheap to call often. Units are the requests \
                 sent that count against a pass `requests` ceiling, whether or not the \
                 pass has one; without one units_left is null. Works with or without a \
                 running engine (without one, a crawl left running is shown as \
                 interrupted).",
    )
    .columns(&[
        "job",
        "state",
        "reason",
        "session",
        "pages",
        "failed",
        "blocked",
        "frontier",
        "shapes",
        "refused_by_reason",
        "avoided_count",
        "login_redirects",
        "blocked_hosts",
        "units",
        "logged_out",
        "logged_out_detection",
        // bn-1lsm: shown only when the retry rules did something.
        "retries",
        "started",
        "ended",
        "browser",
        "mode_guess",
        "sitemap",
    ])
    .ascii_text()
    .args(&[ArgHint::positional("job").value_name("JOB")])
    .examples(&[
        Example::new("The latest crawl", "teapot crawl status"),
        Example::new("One crawl, as JSON", "teapot crawl status 7 --json"),
    ])
    .workflow(&[
        Example::new(
            "Start a crawl",
            "teapot crawl start https://app.example.test/ --mode http",
        ),
        Example::new("Watch it", "teapot crawl status --json").output(
            r#"{"crawl":{"job":7,"state":"running","pages":41,"frontier":12,"shapes":19,...}}"#,
        ),
        Example::new("Stop it", "teapot crawl stop"),
    ]);
}

/// `teapot crawl stop`.
#[derive(Debug)]
pub struct CrawlStop;

impl Command for CrawlStop {
    type Args = CrawlStopArgs;
    type Output = CrawlReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "crawl.stop",
        "Stop a running crawl and show how it ended",
        "crawl",
    )
    .needs_engine("stops a crawl that runs as a job in a running engine")
    .about(
        "Stops a running crawl (the latest one when no job id is given): its request in \
         flight is cut, nothing more is sent, a browser crawl's browser is ended and its \
         profile removed, and the job ends `stopped`. Waits up to 10 \
         seconds for the end, then prints the crawl as `crawl status` does. Only that \
         crawl stops; `teapot stop` stops everything. It only narrows, so it asks for no \
         confirmation. A crawl that already ended is a no-op that says how it ended. Needs \
         a running engine.",
    )
    .mutating()
    .columns(&[
        "job",
        "state",
        "reason",
        "pages",
        "frontier",
        "shapes",
        "refused_by_reason",
        "avoided_count",
        "units",
        "logged_out",
        "logged_out_detection",
        "ended",
        "sitemap",
    ])
    .ascii_text()
    .args(&[ArgHint::positional("job").value_name("JOB")])
    .examples(&[
        Example::new("Stop the running crawl", "teapot crawl stop"),
        Example::new("Stop crawl 7, as JSON", "teapot crawl stop 7 --json"),
    ])
    .workflow(&[
        Example::new("Find it", "teapot crawl status"),
        Example::new("Stop it", "teapot crawl stop --json")
            .output(r#"{"crawl":{"job":7,"state":"stopped","reason":"operator","pages":88,...}}"#),
        Example::new("See what it found", "teapot sitemap show"),
    ]);
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use serde_json::Value;

    /// Every path of a string in the report's schema (`a.b[].c`).
    fn string_paths(schema: &Value) -> Vec<String> {
        fn walk(
            root: &Value,
            node: &Value,
            at: &str,
            seen: &mut Vec<String>,
            out: &mut Vec<String>,
        ) {
            if let Some(target) = node.get("$ref").and_then(Value::as_str) {
                if seen.iter().any(|s| s == target) {
                    return;
                }
                let mut found = root;
                for part in target.trim_start_matches("#/").split('/') {
                    found = &found[part];
                }
                seen.push(target.to_owned());
                walk(root, found, at, seen, out);
                seen.pop();
                return;
            }
            for key in ["anyOf", "oneOf", "allOf"] {
                for item in node
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    walk(root, item, at, seen, out);
                }
            }
            let ty = node.get("type");
            let is = |name: &str| match ty {
                Some(Value::String(t)) => t == name,
                Some(Value::Array(ts)) => ts.iter().any(|t| t == name),
                _ => false,
            };
            if is("string") {
                out.push(at.to_owned());
            }
            if let Some(props) = node.get("properties").and_then(Value::as_object) {
                for (name, sub) in props {
                    let next = if at.is_empty() {
                        name.clone()
                    } else {
                        format!("{at}.{name}")
                    };
                    walk(root, sub, &next, seen, out);
                }
            }
            if let Some(items) = node.get("items") {
                walk(root, items, &format!("{at}[]"), seen, out);
            }
        }
        let mut out = Vec::new();
        walk(schema, schema, "", &mut Vec::new(), &mut out);
        out.sort();
        out.dedup();
        out
    }

    /// Strings of the report that hold a URL, and are recorded: by
    /// [`CrawlReport::for_record`], or (bn-1nc4) as a `RecordedUrl`, or
    /// (bn-2sga, page text that can quote one) as a `RecordedText`,
    /// recorded whole where it was made; read back, kept only with its
    /// provenance.
    const RECORDED: &[&str] = &[
        // bn-35go: a RecordedText and a RecordedUrl, recorded where made.
        "api.operations[].operation",
        "api.operations[].target",
        "avoided[].found_on",
        "avoided[].url",
        // bn-zpj2: a RecordedText, recorded where the job made it.
        "backend_refused[].requests[].url",
        "browser.avoided_actions[].label",
        "browser.avoided_actions[].page",
        "browser.avoided_actions[].selector",
        "browser.never_quiet[]",
        "browser.sandbox_cut[].page",
        "browser.refused[].what",
        "browser.session_headers.rejected_at",
        "logged_out.url",
        "login_redirects[].from",
        "login_redirects[].location",
        "seeds[]",
    ];
    /// Strings that hold no URL taken from the target or the operator, with
    /// the reason.
    const NOT_A_URL: &[(&str, &str)] = &[
        // bn-35go: the API side of `--from-api`.
        ("api.allowed[]", "HTTP methods"),
        ("api.estimate[].method", "HTTP method"),
        (
            "api.estimate[].origin",
            "an origin (scheme, canonical host, port) as `api import` stored it: no user information, path or query",
        ),
        ("api.methods", "a word"),
        ("api.operations[].detail", "a parameter location and name"),
        ("api.operations[].method", "HTTP method"),
        (
            "api.operations[].origin",
            "an origin (scheme, canonical host, port) as `api import` stored it: no user information, path or query",
        ),
        ("api.operations[].outcome", "a reason word"),
        ("api.skipped[].reason", "a reason word"),
        ("auth.headers[]", "header names, never values"),
        ("auth.how", "a sentence of names"),
        (
            "auth.origins[]",
            "the session's origin patterns, set by the operator (a host pattern, no credential)",
        ),
        ("auth.using", "a session name or mode word"),
        ("avoided[].method", "HTTP method"),
        ("avoided[].rule", "the avoid word"),
        (
            "backend_refused[].fix",
            "a CommandLine, recorded by its own type",
        ),
        ("backend_refused[].host", "a host"),
        (
            "backend_refused[].message",
            "the send path's refusal text: the backend, the host, a fixed reason and the command back to native",
        ),
        ("backend_refused[].reason", "a reason word"),
        ("backend_refused[].requests[].method", "HTTP method"),
        ("blocked_hosts[]", "hosts"),
        (
            "browser.args[]",
            "the browser flags from the operator's approved `browser.args`, shown by `config get`",
        ),
        ("browser.avoided_actions[].rule", "the avoid word"),
        ("browser.avoided_actions[].source", "a word (`boundary`)"),
        ("browser.caps[].reason", "a reason word"),
        ("browser.executable", "a file path"),
        ("browser.found_by", "a word"),
        ("browser.refused[].reason", "a reason word"),
        ("browser.sandbox.detail", "a sentence about the sandbox"),
        (
            "browser.session_headers.names[]",
            "header names, never values",
        ),
        ("browser.skipped_actions[].reason", "a reason word"),
        ("ended", "a time"),
        ("logged_out.rule", "a rule name"),
        ("logged_out_detection", "a word"),
        (
            "mode_guess.browser_unavailable",
            "a sentence about the browser",
        ),
        ("mode_guess.facts.mount", "an element id"),
        ("mode_guess.indicated", "a mode word"),
        ("mode_guess.mode", "a mode word"),
        (
            "mode_guess.overrides[]",
            "a CommandLine, recorded by its own type",
        ),
        ("mode_guess.reason", "a sentence about the guess"),
        ("reason", "a reason word"),
        ("refused_by_reason[].reason", "a reason word"),
        ("session.name", "a session name"),
        ("session.source", "a word"),
        ("settings.forms", "a word"),
        ("settings.mode", "a word"),
        ("settings.robots", "a word"),
        ("sitemap", "a CommandLine, recorded by its own type"),
        ("skipped[].reason", "a reason word"),
        ("started", "a time"),
        ("state", "a state word"),
        ("withheld.names[]", "header names"),
        ("withheld.reason", "a fixed sentence"),
    ];

    /// bn-td0z: every string a crawl report can hold is either recorded by
    /// `for_record` or named here as no URL; a new string field fails this
    /// until it is decided.
    #[test]
    fn every_string_of_a_crawl_report_is_recorded_or_named_as_no_url() {
        let schema = serde_json::to_value(schemars::schema_for!(CrawlReport)).expect("schema");
        let paths = string_paths(&schema);
        assert!(paths.len() > 20, "{paths:#?}");
        let undecided: Vec<_> = paths
            .iter()
            .filter(|p| !RECORDED.contains(&p.as_str()) && !NOT_A_URL.iter().any(|(n, _)| n == p))
            .collect();
        assert!(undecided.is_empty(), "{undecided:#?}");
        for listed in RECORDED
            .iter()
            .copied()
            .chain(NOT_A_URL.iter().map(|(n, _)| *n))
        {
            assert!(
                paths.iter().any(|p| p == listed),
                "{listed} is not a string of the report"
            );
        }
    }

    /// An empty browser crawl report.
    fn browser_report() -> CrawlReport {
        CrawlReport {
            job: Some(1),
            state: "completed".to_owned(),
            reason: None,
            session: SessionUsed {
                name: None,
                source: crate::commands::sessions::SessionSource::Flag,
            },
            seeds: vec![],
            settings: CrawlSettings {
                mode: "browser".to_owned(),
                max_requests: 1,
                max_time_secs: 1,
                depth: 1,
                max_pages: 1,
                rate: None,
                forms: "get".to_owned(),
                robots: "list".to_owned(),
                include_destructive: false,
            },
            pages: 0,
            failed: 0,
            blocked: 0,
            frontier: 0,
            queued: 0,
            shapes: 0,
            state_changing: 0,
            avoided: vec![],
            avoided_count: 0,
            skipped: vec![],
            redirects: 0,
            login_redirects: vec![],
            blocked_hosts: vec![],
            cut: CrawlCut::default(),
            refused_total: 0,
            backend_refused: Vec::new(),
            refused_by_reason: vec![],
            units: 0,
            units_left: None,
            withheld: None,
            auth: None,
            started: None,
            ended: None,
            sitemap: None,
            retries: None,
            browser: Some(BrowserCrawl::default()),
            mode_guess: None,
            evidence_version: 0,
            legacy_evidence_withheld: 0,
            api: None,
            logged_out: None,
            logged_out_detection: None,
        }
    }

    /// bn-1nc4: `CrawlReport::read`, the one way every reader (the engine's
    /// status, the TUI) reads a report back. A report without current
    /// provenance has every evidence value withheld whole, counted, never
    /// recorded again: a credential an older teapot's cut left without its
    /// `@` survives any recording. bn-2sga: page text too (a version 2
    /// report kept labels and selectors unrecorded). A current report is
    /// read as written, and a report read with no provenance at all
    /// withholds (fail closed).
    #[test]
    fn a_report_read_back_keeps_evidence_only_with_its_provenance() {
        use teapot_core::redact::WITHHELD_EVIDENCE;
        let secret = "SECRET1nc4";
        let head = "http://bob:";
        let before_at = format!(
            "{head}{secret}{}",
            "p".repeat(512 - head.len() - secret.len())
        );
        let report = |version: Option<u32>| {
            let mut v = serde_json::to_value(browser_report()).expect("json");
            v["avoided"] = serde_json::json!([{"method": "GET", "url": before_at, "rule": "delete", "found_on": ""}]);
            v["browser"]["avoided_actions"] = serde_json::json!([
                {"page": "", "selector": "", "label": before_at, "rule": "delete", "source": "boundary"},
                {"page": "", "selector": format!("route {before_at}"), "label": "Delete", "rule": "delete"},
                {"page": "", "selector": "#token\\=SECRET2sga", "label": "token=SECRET2sga", "rule": "delete"},
            ]);
            v["browser"]["refused"] = serde_json::json!([
                {"reason": "out-of-scope", "what": "http://h.test/?token=SECRET2sga"},
            ]);
            v["browser"]["never_quiet"] = serde_json::json!([before_at]);
            match version {
                Some(n) => v["evidence_version"] = serde_json::json!(n),
                None => {
                    v.as_object_mut()
                        .expect("object")
                        .remove("evidence_version");
                }
            }
            v
        };
        for version in [None, Some(0), Some(1), Some(2)] {
            let read = CrawlReport::read(report(version)).expect("a report");
            let shown = serde_json::to_string(&read).expect("json");
            assert!(
                !shown.contains(secret) && !shown.contains("bob:") && !shown.contains("SECRET2sga"),
                "{shown}"
            );
            // Two URLs, the never-quiet page, a boundary label, a route
            // selector, a button label, a selector and its label, and a
            // refusal's subject.
            assert_eq!(read.legacy_evidence_withheld, 8, "{shown}");
            assert_eq!(read.avoided[0].url.as_str(), WITHHELD_EVIDENCE);
            // An empty value is not evidence.
            assert!(
                read.avoided[0]
                    .found_on
                    .as_ref()
                    .is_some_and(RecordedUrl::is_empty)
            );
            let browser = read.browser.as_ref().expect("browser");
            assert_eq!(browser.avoided_actions[0].label, WITHHELD_EVIDENCE);
            assert_eq!(browser.avoided_actions[1].selector, WITHHELD_EVIDENCE);
            // bn-2sga: a button label an older teapot kept is withheld too.
            assert_eq!(browser.avoided_actions[1].label, WITHHELD_EVIDENCE);
            assert_eq!(browser.avoided_actions[2].selector, WITHHELD_EVIDENCE);
            assert_eq!(browser.refused[0].what, WITHHELD_EVIDENCE);
            // Read back once more, it stays as it is, nothing more counted.
            let again =
                CrawlReport::read(serde_json::to_value(&read).expect("json")).expect("again");
            assert_eq!(again.legacy_evidence_withheld, 8);
        }
        // The current version: read as written (the TUI reads a reply this
        // way).
        let current =
            crate::registry::reading_wire(|| CrawlReport::read(report(Some(EVIDENCE_VERSION))))
                .expect("current");
        assert_eq!(current.legacy_evidence_withheld, 0);
        assert_eq!(current.avoided[0].url.as_str(), before_at);
        let browser = current.browser.as_ref().expect("browser");
        assert_eq!(browser.avoided_actions[1].label, "Delete");
        // No provenance stated at all: withheld.
        let plain: CrawlReport =
            serde_json::from_value(report(Some(EVIDENCE_VERSION))).expect("plain");
        assert_eq!(plain.avoided[0].url.as_str(), WITHHELD_EVIDENCE);
    }
}
