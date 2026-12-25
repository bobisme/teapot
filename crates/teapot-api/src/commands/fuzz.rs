//! `fuzz start|status|results|stop`: types.
//!
//! `fuzz start <flow> --at <spec>... | --raw-file <file>`, `fuzz status
//! [<job>]`, `fuzz results <job> [--sort <col>] [--matched]`, `fuzz stop
//! [<job>]`: types (plan 9.8). Job kind `fuzz` (`JOB_KIND = "fuzz"`).
//!
//! `start` takes `--payloads <source>` (one per position), `--mode
//! sniper|pitchfork|cluster`, `--match <filter>`, `--extract <rule>`,
//! `--session`, `--preset content` (bn-2b2e), `--macro NAME --step N`
//! (bn-2ouu), `--max-requests`, `--max-time`, `--rate`, `--wait`,
//! `--dry-run`, `--methods all --yes` for a non-GET/HEAD base request, and
//! `--raw-payloads` (bn-1iab: raw payload mode, with `--at` only).
//!
//! # What a run is
//!
//! A job of kind [`JOB_KIND`] sends variations of ONE recorded request: the
//! flow's request with a payload written at each chosen position
//! (`teapot_core::points`: `--at query:id`, `json:user.role`, `header:X-Api`;
//! the writer escapes only what the location cannot carry), or a raw template
//! file whose `§...§` markers are the positions and which is written exactly
//! (`--raw-file`, no escaping, no `Content-Length` correction; `--raw` is the
//! global flag that turns text escaping off). The payloads come
//! from `--payloads` (`teapot_core::fuzz::payloads`: a file, `range:A-B`,
//! `list:NAME`, `cmd:NAME`), one list for `--mode sniper`, one per position
//! (or one for all) for `pitchfork` and `cluster`.
//!
//! Before the first payload the original request is sent [`BASELINE_SAMPLES`]
//! times (`--baseline N`, 0 to skip) so what varies on its own (a timestamp, a
//! request id) is known. Every answer then gets a status, a body length, the
//! time to the last byte, and a similarity to the baseline that ignores what
//! varies (1.0: nothing changed; the lower, the more the body differs), and a
//! `--match` filter marks the rows that matter. `--extract` keeps a value from
//! each answer (a regex group or a JSON path), redacted.
//!
//! # Units and bounds
//!
//! Every request, baseline samples included, is one unit, admitted by the job
//! like any job send (scope, the pass, the window, the per-host rate): a
//! refused send costs none and ends the run. `--max-requests N` is the job's
//! budget (default `[jobs] max-requests`); the run ends `budget` when it is
//! spent. `--dry-run` prints the request count beside the units left under the
//! pass ceiling and sends nothing. An answer that did not come whole is a row
//! with outcome `unknown` and is never sent again. Payloads that cannot be
//! written at their position (a NUL in a header, a payload over 4 MiB) are
//! rows with outcome `skipped`, no unit.
//!
//! # Results
//!
//! One row per request in `fuzz_results`, readable while the job runs:
//! `fuzz results JOB --sort similarity` puts the answers that differ most
//! first; `--sort status|length|time|similarity|seq`, `--desc`, `--matched`.
//! A row names the payload, never the request or the response: `flows show
//! FLOW` has those, redacted as every flow is.
//!
//! # Exit codes of `start`
//!
//! | Reason | Exit | When |
//! |---|---|---|
//! | `no-position`, `bad-at`, `bad-raw`, `bad-payloads`, `bad-match`, `bad-extract`, `bad-mode`, `bad-target`, `bad-option` | 1 | the command line names no run that can start |
//! | `state-changing` | 1 | the base request is not GET or HEAD and `--methods all` was not given |
//! | `confirmation-required` | 1 | `--methods all` without `--yes` off a terminal |
//! | `budget-too-small` | 1 | `--max-requests` does not cover the baseline and one payload |
//! | `original-blocked` | 3 | with `--wait`: an answer to the original was a challenge, so nothing can be judged |
//! | `out-of-scope` and the job's own (`window-closed`, `pass-stopped`, ...) | 4 | the run was refused; nothing was sent for it |
//!
//! Owner: bn-1hcj, who writes every argument above; bn-2b2e and bn-2ouu
//! change only the handler, in that order. M5, notes/m5-layout.md.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::fuzz::rules::Mode;

pub use super::authz_compare::Methods;
use super::crawl::BackendRefused;
use super::sessions::SessionUsed;
use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, PathForm, Redaction, ValueHint,
};

/// The dotted name of `fuzz start`.
pub const START: &str = "fuzz.start";

/// The kind of a fuzz job (`jobs.kind`).
pub const JOB_KIND: &str = "fuzz";

/// The tag on every flow a fuzz job sends (the origin is `fuzz`).
pub const TAG: &str = "fuzz";

/// Answers to the original request the baseline is built from, by default.
pub const BASELINE_SAMPLES: u64 = 3;

/// The most `--baseline` takes (`teapot_core::baseline::MAX_SAMPLES`).
pub const MAX_BASELINE: u64 = 8;

/// Rows `fuzz results` shows by default.
pub const DEFAULT_LIMIT: u64 = 50;

/// Reason words of this command (kebab-case, stable).
pub mod reasons {
    /// Neither `--at` nor `--raw-file`, or a template with no marker.
    pub const NO_POSITION: &str = "no-position";
    /// An `--at` spec that is not one, or that chooses no point.
    pub const BAD_AT: &str = "bad-at";
    /// A `--raw-file` that cannot be read or has an unclosed `§`.
    pub const BAD_RAW: &str = "bad-raw";
    /// A `--payloads` source that cannot be opened.
    pub const BAD_PAYLOADS: &str = "bad-payloads";
    /// `--match` is not a filter over the response.
    pub const BAD_MATCH: &str = "bad-match";
    /// `--extract` is not a rule.
    pub const BAD_EXTRACT: &str = "bad-extract";
    /// The payload lists do not fit the mode and the positions.
    pub const BAD_MODE: &str = "bad-mode";
    /// The target is not a flow, or not a URL where one is needed.
    pub const BAD_TARGET: &str = "bad-target";
    /// An option out of range.
    pub const BAD_OPTION: &str = "bad-option";
    /// The base request is not GET or HEAD and `--methods all` was not given.
    pub const STATE_CHANGING: &str = "state-changing";
    /// `--max-requests` leaves no payload after the baseline.
    pub const BUDGET_TOO_SMALL: &str = "budget-too-small";
    /// The payload lists hold more bytes than a run keeps.
    pub const PAYLOADS_TOO_LARGE: &str = "payloads-too-large";
    /// An answer to the original was a challenge.
    pub const ORIGINAL_BLOCKED: &str = "original-blocked";
    /// A challenge answered mid-run: the host is not asked again.
    pub const HOST_BLOCKED: &str = "host-blocked";
    /// The job found the target down (connect failures in a row, `[jobs]
    /// max-connect-failures`) and sent it nothing more (bn-3m6r).
    pub const HOST_UNREACHABLE: &str = "host-unreachable";
    /// A send was refused (scope, the pass, the window).
    pub const SEND_REFUSED: &str = "send-refused";
    /// The original request got no whole answer.
    pub const OUTCOME_UNKNOWN: &str = "outcome-unknown";
    /// `--macro` names a macro that cannot be loaded, or `--macro`/`--step`
    /// were given in a way that names no run.
    pub const BAD_MACRO: &str = "bad-macro";
    /// `--step` is outside the macro's steps, or `--macro-each` is not
    /// `once` or `request`.
    pub const BAD_STEP: &str = "bad-step";
    /// A step before the fuzzed one changes state and `--methods all` was not
    /// given.
    pub const MACRO_STATE_CHANGING: &str = "macro-state-changing";
    /// A step before the fuzzed one did not complete (names the step).
    pub const EARLIER_STEP_FAILED: &str = "earlier-step-failed";
    /// `fuzz stop` with nothing to stop, or a job that is not a fuzz job.
    pub const NO_FUZZ: &str = "no-fuzz";
    /// Another job id.
    pub const NO_SUCH_JOB: &str = "no-such-job";
    /// The job is not a fuzz job.
    pub const NOT_A_FUZZ: &str = "not-a-fuzz";
}

/// Arguments of `teapot fuzz start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches, each a flag of the CLI"
)]
pub struct FuzzStartArgs {
    /// A caller reference for this job. Each originated request is charged
    /// as its own Hallpass debit and can be verified with `jobs lookup`.
    #[serde(default, rename = "ref")]
    pub job_reference: Option<String>,
    /// Group this referenced job in the current `runs show` snapshot.
    /// Requires `--ref`.
    #[serde(default)]
    pub run: Option<String>,
    /// The flow whose request is varied: an ID, `@last`, `@-n` or `@sel`. With
    /// `--raw-file`, a flow (its destination) or an `http(s)` URL (the
    /// destination; the request is the template). Left out with `--macro`,
    /// whose step N is the request varied.
    #[serde(default)]
    pub target: Option<String>,
    /// Where a payload goes: `query:id`, `json:user.role`, `header:X-Api`,
    /// `cookie:sid`, `path:2`, `class:query,body`, `p1:query:id`, `all`. Repeat
    /// for several positions (see `teapot fuzz start --help`).
    #[serde(default)]
    pub at: Vec<String>,
    /// A raw request template file: each `§...§` pair is a position (the text
    /// between is its default). Written exactly: no escaping and no
    /// `Content-Length` correction.
    #[serde(default)]
    pub raw_file: Option<String>,
    /// A ready-made run. `content`: content discovery. The target is a flow or an
    /// `http(s)` URL; the position is a path segment after its directory, the
    /// payloads are `list:common-paths` unless `--payloads` names another, and the
    /// rows marked found are the answers that do not look like a missing path.
    #[serde(default)]
    pub preset: Option<String>,
    /// Where the payloads come from: a file (one per line), `range:A-B[:STEP]`,
    /// `list:NAME` (a bundled list) or `cmd:NAME` (a Lua command that only
    /// returns values and must not send: a send is refused with
    /// `not-in-payload`). One for sniper; for pitchfork and cluster one per
    /// position, or one for all.
    #[serde(default)]
    pub payloads: Vec<String>,
    /// `sniper` (default): one position at a time. `pitchfork`: one list per
    /// position, walked together. `cluster`: every combination.
    #[serde(default)]
    pub mode: Mode,
    /// A filter over the response marking the rows that matter: `status:200`,
    /// `res.body:"admin"`, `res.header:location=/home`, `type:json`, joined
    /// with `and`, `or`, `not`.
    #[serde(default, rename = "match")]
    pub matching: Option<String>,
    /// A value to keep from each answer, `NAME=regex:PATTERN` (the first
    /// group) or `NAME=json:PATH`. Repeat for more (at most 8). Redacted.
    #[serde(default)]
    pub extract: Vec<String>,
    /// `get` (default): the base request must be GET or HEAD. `all`: any
    /// method; every payload repeats the action (level 2).
    #[serde(default)]
    pub methods: Methods,
    /// Answers to the original sent first, so what varies on its own is
    /// known: 3 by default, 0 to 8. 0 gives no similarity.
    #[serde(default)]
    pub baseline: Option<u64>,
    /// `NAME`: send as that session. `anon`: no credentials. `none`: the flow
    /// as recorded. Default: the project default session, else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Fuzz step N of this macro: the steps before it run first in the job
    /// (binding the values step N needs), step N's request is the one varied,
    /// and those values are substituted into each sent request. The target is
    /// not given with `--macro`. A macro run waits even without `--wait`.
    /// If the caller disconnects, the run stops.
    #[serde(default, rename = "macro")]
    pub macro_name: Option<String>,
    /// With `--macro`: the step whose request is fuzzed (from 1).
    #[serde(default)]
    pub step: Option<u32>,
    /// With `--macro`: `once` (default) runs the steps before step N once and
    /// again whenever step N's answer class differs from the recorded one (an
    /// expired value); `request` runs them again for every tested request.
    #[serde(default)]
    pub macro_each: Option<String>,
    /// The job's request budget, baseline included (default `[jobs]
    /// max-requests`).
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Most seconds the run takes (default `[jobs] max-time-secs`).
    #[serde(default)]
    pub max_time: Option<u64>,
    /// Requests a second to the host, at most `[jobs] rate`.
    #[serde(default)]
    pub rate: Option<u32>,
    /// Raw payload mode (with `--at` only): write each payload's bytes as
    /// they are where they make the request ambiguous to teapot's own
    /// readers: a `;` in a query or form value (not `%3B`), a quote,
    /// backslash, `'`, `;` or other byte in a file name (not refused or
    /// escaped), and a query, form or multipart result that reads cut or
    /// doubtful. Every flow it sends is tagged `raw-payload` and redacted
    /// exports mask its doubtful query and body whole. Scope, the pass and
    /// every send check are unchanged.
    #[serde(default)]
    pub raw_payloads: bool,
    /// Show the contained browser when a challenge needs operator action.
    #[serde(default)]
    pub headed: bool,
    /// Do not open a contained browser to acquire a challenge clearance.
    #[serde(default)]
    pub no_solve: bool,
    /// Wait for the run to end and print its result (Ctrl-C stops the
    /// run).
    #[serde(default)]
    pub wait: bool,
    /// Show the positions, the request count and the units left under the
    /// pass; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// Arguments of `teapot fuzz status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FuzzStatusArgs {
    /// The fuzz job's id; default: the latest fuzz job.
    #[serde(default)]
    pub job: Option<u64>,
}

/// Arguments of `teapot fuzz stop`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FuzzStopArgs {
    /// The fuzz job's id; default: the latest running fuzz job.
    #[serde(default)]
    pub job: Option<u64>,
}

/// The column `fuzz results` is ordered by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FuzzSort {
    /// The order the requests were made in.
    #[default]
    Seq,
    /// The response status.
    Status,
    /// The response body length.
    Length,
    /// The time to the last byte.
    Time,
    /// The similarity to the baseline (lowest first: the most different).
    Similarity,
}

impl FuzzSort {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seq => "seq",
            Self::Status => "status",
            Self::Length => "length",
            Self::Time => "time",
            Self::Similarity => "similarity",
        }
    }
}

/// Arguments of `teapot fuzz results`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FuzzResultsArgs {
    /// The fuzz job's id; default: the latest fuzz job.
    #[serde(default)]
    pub job: Option<u64>,
    /// The column to order by: `seq` (default), `status`, `length`, `time`,
    /// `similarity`.
    #[serde(default)]
    pub sort: FuzzSort,
    /// Largest first.
    #[serde(default)]
    pub desc: bool,
    /// Only the rows `--match` held on.
    #[serde(default)]
    pub matched: bool,
    /// Most rows (default 50, at most 1,000).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Rows to skip, to page through a long result.
    #[serde(default)]
    pub offset: Option<u64>,
}

/// A position of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FuzzPosition {
    /// Its place, from 0: the index a `payloads` entry of a row has.
    pub index: u64,
    /// The point id (`p1:query:id`), or `§N` for the Nth marker of a
    /// template. Never a value.
    pub at: String,
    /// The location of a point (`query`, `json`, ...); null for a marker.
    pub location: Option<String>,
}

/// A status and how often it came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StatusCount {
    /// The status.
    pub status: u16,
    /// How many answers.
    pub count: u64,
}

/// A fuzz run: what `fuzz start`, `fuzz status` and `fuzz stop` answer, and
/// the job's stored result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FuzzReport {
    /// The job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `planned` (`--dry-run`), `running`, `ending`, or the job's end state:
    /// `completed`, `stopped`, `budget`, `refused-limit`, `pass-stop`,
    /// `failed`, `interrupted`.
    pub state: String,
    /// Why it ended, when it did not complete (`budget-requests`,
    /// `operator`, `original-blocked`, ...).
    pub reason: Option<String>,
    /// The session the run sends as, and where the choice came from.
    pub session: SessionUsed,
    /// The flow whose request is varied; null for a `--raw-file` template given a
    /// URL.
    pub flow: Option<u64>,
    /// The base request's method.
    pub method: String,
    /// Its path and query as captured (at most 200 characters; target text:
    /// escaped at a terminal).
    pub path: String,
    /// `sniper`, `pitchfork` or `cluster`.
    pub mode: String,
    /// `points` (`--at`), `raw` (a template), `content` (`--preset content`)
    /// or `macro` (`--macro NAME --step N`).
    pub source: String,
    /// The macro whose step is fuzzed; null without `--macro`.
    #[serde(default)]
    pub macro_name: Option<String>,
    /// The step fuzzed (from 1); null without `--macro`.
    #[serde(default)]
    pub step: Option<u32>,
    /// `once` or `request`; null without `--macro`.
    #[serde(default)]
    pub macro_each: Option<String>,
    /// Steps run before the fuzzed one (`step - 1`); 0 without `--macro`.
    #[serde(default)]
    pub earlier_steps: u64,
    /// Raw payload mode (`--raw-payloads`): payloads are written as they
    /// are, and each payload flow is tagged `raw-payload`. Left out when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw_payloads: bool,
    /// The positions.
    pub positions: Vec<FuzzPosition>,
    /// The payload sources as given (`range:1-100`, a file path, ...).
    pub payloads: Vec<String>,
    /// The requests the payload lists make, exactly (`u64::MAX` when more).
    pub planned: u64,
    /// Answers to the original sent first.
    pub baseline_samples: u64,
    /// The job's request budget.
    pub max_requests: u64,
    /// The most requests the run sends that count against a pass `requests`
    /// ceiling: the baseline plus the payloads, or the budget when less. With
    /// a run under way, the requests sent.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when requests are
    /// not metered.
    pub units_left: Option<u64>,
    /// Whether `units` fits the ceiling left; null when not metered.
    pub within_ceiling: Option<bool>,
    /// Requests that would repeat a state-changing action (`--methods all`
    /// on a base request that is not GET or HEAD): the payload requests.
    pub state_changing: u64,
    /// Requests written, baseline included.
    pub sent: u64,
    /// Rows stored.
    pub rows: u64,
    /// Rows the match rule held on.
    pub matched: u64,
    /// Rows whose answer differed from the baseline.
    pub different: u64,
    /// Requests refused before a byte was written (no unit).
    pub refused: u64,
    /// The requests the selected upstream backend refused before sending, by
    /// host: which, why, and the command that returns the host to native.
    /// Nothing of them reached the target. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_refused: Vec<BackendRefused>,
    /// Requests written with no whole answer (never sent again).
    pub unknown: u64,
    /// Payloads that could not be written at their position.
    pub skipped: u64,
    /// The commonest statuses (at most 10).
    pub statuses: Vec<StatusCount>,
    /// The `--match` filter; null without one.
    #[serde(rename = "match")]
    pub matching: Option<String>,
    /// The names of the extract rules.
    pub extract: Vec<String>,
    /// When it started (RFC 3339); null with `--dry-run`.
    pub started: Option<String>,
    /// When it ended; null while it runs.
    pub ended: Option<String>,
    /// The command that shows the rows; empty with `--dry-run`.
    pub results: crate::registry::CommandLine,
    /// What was cut or skipped on the way (payload sources, positions).
    pub notes: Vec<String>,
}

/// One row of `fuzz results`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FuzzRow {
    /// The request's place in the run, from 0.
    pub seq: u64,
    /// The payload at each position (text from the person's own list; escaped
    /// at a terminal).
    pub payloads: Vec<String>,
    /// The response status; null when nothing came.
    pub status: Option<u16>,
    /// The response body length in bytes.
    pub length: Option<u64>,
    /// Time to the last byte, in milliseconds.
    pub time_ms: Option<f64>,
    /// Stable body similarity, 0 to 1 (null without a usable baseline). The `diff` field covers status and headers as well.
    pub similarity: Option<f64>,
    /// `same`, `different` or `blocked` against the baseline.
    pub diff: Option<String>,
    /// The match rule held.
    pub matched: bool,
    /// What the extract rules took (redacted; target text, escaped at a
    /// terminal).
    pub extracted: std::collections::BTreeMap<String, String>,
    /// `sent`, `refused`, `unknown` or `skipped`.
    pub outcome: String,
    /// Why, for anything but `sent`.
    pub reason: Option<String>,
    /// The flow sent (`flows show`); null when nothing was sent.
    pub flow: Option<u64>,
}

/// A page of a fuzz job's rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FuzzResults {
    /// The job.
    pub job: u64,
    /// The job's state now.
    pub state: String,
    /// The column ordered by.
    pub sort: String,
    /// Largest first.
    pub desc: bool,
    /// Only matched rows.
    pub matched_only: bool,
    /// Rows in all (with `--matched`, the matched ones).
    pub total: u64,
    /// Rows skipped.
    pub offset: u64,
    /// The rows of this page.
    pub rows: Vec<FuzzRow>,
    /// More rows follow this page.
    pub more: bool,
    /// The positions of the run, so a `payloads` entry names its place.
    pub positions: Vec<FuzzPosition>,
}

/// `teapot fuzz start`.
#[derive(Debug)]
pub struct FuzzStart;

impl Command for FuzzStart {
    type Args = FuzzStartArgs;
    type Output = FuzzReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "fuzz.start",
        "Send variations of one recorded request and tabulate the answers",
        "fuzz",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "Starts a job (`jobs list`; kind `fuzz`) that sends the request of a captured flow again and again with a payload \
         written at each position you choose. An ordinary run starts in the engine and returns its job id at once. \
         --wait follows it to the end; Ctrl-C stops the run while waiting; `teapot fuzz stop` stops a detached run. Positions: --at (repeat it for more: `query:id`, \
         `json:user.role`, `header:X-Api`, `cookie:sid`, `path:2`, `class:query,body`, `all`) writes the \
         payload through the point writer, which escapes only what the location cannot carry (a space in a query, a quote in JSON) \
         and never touches `%` or `+` (--raw-payloads writes the bytes it would refuse or turn into %3B because they make the request \
         ambiguous: a `;` in a query or form, a quote, backslash or `;` in a file name; each such flow is tagged raw-payload and \
         masked whole in redacted exports); or --raw-file FILE, a request template whose `§...§` pairs are the positions, written exactly as \
         the file has it (no escaping, no Content-Length correction: it is for requests the writer would not make; a position's \
         default is the text between the marks). Payloads: --payloads takes a file (one per line, at most 4096 bytes a line), \
         range:A-B[:STEP], list:NAME (bundled) or cmd:NAME (a Lua command that only returns values and must not send: a send is refused with not-in-payload); at most 100,000 a source. --mode sniper (default) \
         takes one list and tries every payload at each position in turn; pitchfork takes one list per position (or one for all) \
         and walks them together; cluster tries every combination. Before the first payload the original request is sent \
         3 times (--baseline N; 0 skips it) so what varies on its own is known; each answer then has a status, a body length, \
         the time to the last byte and a similarity to the baseline (1.0 = nothing changed outside what varies), and \
         --match FILTER (`status:200 res.body:\"admin\"`: response terms only) marks the rows that matter. --extract \
         NAME=regex:PATTERN or NAME=json:PATH keeps a value from each answer, redacted (at most 8). Every request, \
         baseline included, is one unit admitted by the job like any job send (scope, the pass, the window, the per-host \
         rate; --rate lowers it): a refused send costs none and ends the run; --max-requests is the job's budget and the run ends \
         `budget` when it is spent; --dry-run prints the request count beside the units left and sends nothing. An answer \
         that did not come whole is a row (outcome `unknown`) and is never sent again; a challenge three times in a row stops \
         the host. A request that is not GET or HEAD repeats its action once per payload, so it needs --methods all, which is \
         level 2 (off a terminal it needs --yes). Results go to `teapot fuzz results JOB` while the run goes on. \
         --preset content looks for paths a site does not link: the target is a flow or an http(s) URL, its directory (a \
         URL path is read as a directory; a flow's path up to its last slash) gets one name from --payloads (default \
         list:common-paths, minus the names the site map already shows exist) as its last segment, with GET only. \
         Content discovery sends without login credentials and does not inherit the default session. \
         It accepts --session anon or none. The \
         baseline is 2 requests to made-up names (--baseline N, 2 to 8), so the run learns what a missing path looks like \
         there. A row is marked found (--matched) only when its answer is not a challenge, differs from those answers \
         and has status 2xx, 3xx, 401, 403 or 405: a site that answers every path with 200 or a redirect to its login \
         page gives no found row. One directory a run, no recursion: it makes baseline + names requests. \
         --macro NAME --step N fuzzes step N of a recorded macro instead of a captured flow: the steps before it \
         run first in the job (one admission and one unit each, the same session and budget), binding the values \
         step N needs, and those values are substituted into every tested request after its payload is placed, so \
         each one carries fresh single-use tokens. --macro-each once (default) runs the earlier steps once and again \
         whenever step N's answer class differs from the one the first request saw (an expired value); request runs \
         them again for every tested request. An earlier step that changes state needs --methods all, the same as a \
         state-changing base request. A macro run always waits for its result. Ctrl-C stops a macro run even without --wait. Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .columns(&[
        "job",
        "state",
        "reason",
        "session",
        "flow",
        "method",
        "path",
        "mode",
        "source",
        "macro_name",
        "step",
        "macro_each",
        "earlier_steps",
        "positions",
        "planned",
        "baseline_samples",
        "max_requests",
        "units",
        "units_left",
        "state_changing",
        "sent",
        "rows",
        "matched",
        "different",
        "refused",
        "unknown",
        "skipped",
        "statuses",
        "match",
        "extract",
        "started",
        "ended",
        "results",
    ])
    .ascii_text()
    .args(&[
        ArgHint::flag("ref").value_name("REF"),
        ArgHint::flag("run").value_name("RUN"),
        ArgHint::positional("target").flow()
                .redact(Redaction::Url).value_name("FLOW"),
        ArgHint::flag("at").value_name("SPEC"),
        ArgHint::flag("raw_file")
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
        ArgHint::flag("preset").value_name("content"),
        ArgHint::flag("payloads")
                .redact(Redaction::Kept).value_name("SOURCE")
                .path(PathForm::PayloadSource),
        ArgHint::flag("mode").value_name("sniper|pitchfork|cluster"),
        ArgHint::flag("match").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("extract").value_name("NAME=regex:PATTERN|NAME=json:PATH"),
        ArgHint::flag("baseline").value_name("N"),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
        ArgHint::flag("macro").value_name("NAME"),
        ArgHint::flag("step").value_name("N"),
        ArgHint::flag("macro_each").value_name("once|request"),
        ArgHint::flag("max_requests").value_name("N"),
        ArgHint::flag("max_time").value_name("SECS"),
        ArgHint::flag("rate").value_name("PER_SEC"),
    ])
    .examples(&[
        Example::new(
            "How many requests 1,000 ids would send, and what the pass has left",
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --dry-run",
        ),
        Example::new(
            "Try ids 1 to 1000 and mark the answers that are 200",
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --match status:200 --wait",
        ),
        Example::new(
            "A user name and a password together, from two lists",
            "teapot fuzz start 77 --at json:user --at json:pass --payloads users.txt --payloads passwords.txt --mode pitchfork",
        ),
        Example::new(
            "A request template with its own marks, keeping what the answer says",
            "teapot fuzz start 412 --raw-file login.req --payloads list:passwords --extract token=json:token",
        ),
        Example::new(
            "Content discovery: count the names to try under a directory",
            "teapot fuzz start http://app.example.test/app/ --preset content --dry-run",
        ),
        Example::new(
            "Content discovery: run it and read the paths found",
            "teapot fuzz start http://app.example.test/app/ --preset content --wait",
        ),
    ])
    .workflow(&[
        Example::new(
            "Count the requests",
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --dry-run --json",
        ),
        Example::new(
            "Start the run",
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --match status:200 --json",
        )
        .output(
            r#"{"fuzz":{"job":9,"state":"running","flow":412,"mode":"sniper","positions":[{"index":0,"at":"p1:query:id","location":"query"}],"planned":1000,"baseline_samples":3,"sent":0,"rows":0,...,"results":"teapot fuzz results 9"},"advice":[...]}"#,
        ),
        Example::new("Watch it", "teapot fuzz status --json"),
        Example::new(
            "The answers that differ most from the baseline first",
            "teapot fuzz results 9 --sort similarity --json",
        ),
        Example::new("Only the marked rows", "teapot fuzz results 9 --matched"),
    ]);

    fn destructive(args: &FuzzStartArgs) -> Destructive {
        if args.dry_run || args.methods == Methods::Get {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}

/// `teapot fuzz status`.
#[derive(Debug)]
pub struct FuzzStatus;

impl Command for FuzzStatus {
    type Args = FuzzStatusArgs;
    type Output = FuzzReport;
    const SPEC: CommandSpec =
        CommandSpec::new("fuzz.status", "Show a fuzz run's progress or result", "fuzz")
            .omit_empty()
    .about(
                "Shows one fuzz run: its state, the positions and payload sources, the requests planned, sent and refused, the \
                 rows stored, how many matched and how many differed from the baseline, the commonest statuses, the units and \
                 the pass's units left, start and end, and the command that shows the rows. With no job id, the latest fuzz \
                 job. It reads the job's row and the result rows' counts only, never the flows, so it is cheap to call often. \
                 Works with or without a running engine (without one, a run left running is shown as interrupted).",
            )
            .columns(&[
                "job",
                "state",
                "reason",
                "flow",
                "mode",
                "planned",
                "max_requests",
                "units",
                "sent",
                "rows",
                "matched",
                "different",
                "refused",
                "unknown",
                "skipped",
                "statuses",
                "started",
                "ended",
                "results",
            ])
            .ascii_text()
            .args(&[ArgHint::positional("job").value_name("JOB")])
            .examples(&[
                Example::new("The latest fuzz run", "teapot fuzz status"),
                Example::new("One run, as JSON", "teapot fuzz status 9 --json"),
            ])
            .workflow(&[
                Example::new(
                    "Start a run",
                    "teapot fuzz start 412 --at query:id --payloads range:1-1000",
                ),
                Example::new("Watch it", "teapot fuzz status --json").output(
                    r#"{"fuzz":{"job":9,"state":"running","planned":1000,"sent":212,"rows":209,"matched":1,...}}"#,
                ),
                Example::new("Read the rows", "teapot fuzz results --matched"),
            ]);
}

/// `teapot fuzz results`.
#[derive(Debug)]
pub struct FuzzResultsCommand;

impl Command for FuzzResultsCommand {
    type Args = FuzzResultsArgs;
    type Output = FuzzResults;
    const SPEC: CommandSpec = CommandSpec::new(
        "fuzz.results",
        "Show the rows of a fuzz run, sorted by any column",
        "results",
    )
    .about(
        "Shows the rows of a fuzz run (the latest when no job id is given), one per request: the payload at each position, \
         the status, the body length, the time to the last byte in milliseconds, the similarity of stable body content to the baseline (0 to 1, \
         1.0 = nothing changed outside what varies), whether --match held, the values --extract kept and how the request \
         ended. --sort orders them by seq (the order sent, default), status, length, time or similarity; similarity \
         ascending puts the answers that differ most first; --desc reverses; --matched shows only the rows the match rule \
         held on; --limit and --offset page through a long run (50 a page, at most 1,000). It reads the stored rows, so \
         it works while the run goes on, and with no engine. A row names the payload and never the request or the response: \
         `teapot flows show FLOW` has those, redacted as every flow is. Payload and extracted text came from a list and a \
         target and is escaped at a terminal.",
    )
    .rows_field("rows")
    .columns(&[
        "seq",
        "payloads",
        "status",
        "length",
        "time_ms",
        "similarity",
        "diff",
        "matched",
        "extracted",
        "outcome",
        "flow",
    ])
    .ascii_text()
    .args(&[
        ArgHint::positional("job").value_name("JOB"),
        ArgHint::flag("sort").value_name("seq|status|length|time|similarity"),
        ArgHint::flag("limit").value_name("N"),
        ArgHint::flag("offset").value_name("N"),
    ])
    .examples(&[
        Example::new("The latest run, in the order sent", "teapot fuzz results"),
        Example::new(
            "The answers that differ most from the baseline first",
            "teapot fuzz results 9 --sort similarity",
        ),
        Example::new(
            "The biggest answers, matched ones only",
            "teapot fuzz results 9 --sort length --desc --matched",
        ),
    ])
    .workflow(&[
        Example::new("Find the run", "teapot fuzz status"),
        Example::new("Read the rows", "teapot fuzz results 9 --sort status --json").output(
            r#"{"results":{"job":9,"state":"completed","sort":"status","total":1000,"rows":[{"seq":41,"payloads":["42"],"status":200,"length":812,"time_ms":3.1,"similarity":0.12,"diff":"different","matched":true,"extracted":{},"outcome":"sent","reason":null,"flow":553}],"more":true,...}}"#,
        ),
        Example::new("The request behind a row", "teapot flows show 553"),
    ]);
}

/// `teapot fuzz stop`.
#[derive(Debug)]
pub struct FuzzStop;

impl Command for FuzzStop {
    type Args = FuzzStopArgs;
    type Output = FuzzReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "fuzz.stop",
        "Stop a running fuzz run and show how it ended",
        "fuzz",
    )
    .needs_engine("stops a fuzz run that is a job in a running engine")
    .about(
        "Stops a running fuzz run (the latest one when no job id is given): its request in flight is cut, nothing more is \
         sent, and the job ends `stopped`. Waits up to 10 seconds for the end, then prints the run as `fuzz status` does. \
         The rows stored so far stay. Only that run stops; `teapot stop` stops everything. It only narrows, so it asks for \
         no confirmation. A run that already ended (with no job id: the latest one, none running) is a no-op, exit 0, advice `already-ended`, that says how it ended; `no-fuzz` (exit 1) is for a project that never ran one. Needs a running engine.",
    )
    .mutating()
    .columns(&[
        "job", "state", "reason", "planned", "units", "sent", "rows", "matched", "ended", "results",
    ])
    .ascii_text()
    .args(&[ArgHint::positional("job").value_name("JOB")])
    .examples(&[
        Example::new("Stop the running fuzz run", "teapot fuzz stop"),
        Example::new("Stop run 9, as JSON", "teapot fuzz stop 9 --json"),
    ])
    .workflow(&[
        Example::new("Find it", "teapot fuzz status"),
        Example::new("Stop it", "teapot fuzz stop --json")
            .output(r#"{"fuzz":{"job":9,"state":"stopped","reason":"operator","sent":212,...}}"#),
        Example::new("Read what it found", "teapot fuzz results --matched"),
    ]);
}
