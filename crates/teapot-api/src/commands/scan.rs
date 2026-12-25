//! `scan start [<filter>|<url>|<flow>]`, `scan status [<job>]`, `scan stop
//! [<job>]`: types (plan 7.1, 7.2, 9.2, 9.5). Job kind [`JOB_KIND`].
//!
//! A scan is a job that plans from history (`teapot_core::scan`), runs the
//! probe stage (harmless requests per insertion point), then each active
//! check once per endpoint and point, records findings, and ends with a
//! result. One result type, [`ScanReport`], answers all three commands and
//! is the job's stored result (`jobs.result`), so a finished scan reads the
//! same with or without an engine.
//!
//! # What is scanned
//!
//! The positional argument selects in-scope flows of history: a flow id
//! (`412`, `@last`, `@-n` or `@sel`: that flow's endpoint), a URL (the flows under that
//! prefix: same scheme, host and port, a path that starts with it), or a
//! filter of `flows list`. Nothing: every in-scope flow. A URL with no flow
//! under it is refused (`no-history`) with `crawl start` as the fix: a scan
//! never crawls on its own. Flows teapot sent itself (origins `scan`,
//! `fuzz`, `race`, `minimise`) are never seeds. One representative flow per
//! endpoint shape is tested.
//!
//! `--active` (the default) runs the active checks; `--passive` runs the
//! passive checks over the same flows (sends nothing); both run both.
//! `--checks` limits the checks by id or family (`xss.reflected`, `xss`).
//!
//! `--stored` (bn-3bhm) adds the second-order checks (`stored = true` in
//! `t.check.active`: `xss.stored`, `ssti.stored`). They are never in the
//! default set: each run saves a marker on the target and leaves it there,
//! then reads back the pages that may show it (`ctx:readback`). The read-back
//! pages are the redirect target of each submission and the in-scope GET
//! pages history knows for the origin, at most
//! `teapot_core::scan::READBACK_PER_RUN` a run and
//! `teapot_core::scan::READBACK_PER_SCAN` a scan (docs/limits.md); a run that
//! left a known page unread is unevaluated, never a clean negative
//! ([`ScanReadback`]). The submissions follow the method rule below: a
//! `POST` form needs `--methods all --yes`. Naming a second-order check in
//! `--checks` without `--stored` is refused (`stored-not-asked`).
//!
//! # Budgets and refusals
//!
//! Every request is admitted in the job (`--max-requests`, `--max-time`,
//! `--rate`, the stop, the pass window, the per-host limiter) and sent by
//! the session sender (scope, pass, ceiling); a refused one costs nothing
//! and is counted by reason. A scan that sends is level 2 (`--yes` off a
//! terminal); a dry run and `--passive` alone are level 1. Only `GET` and
//! `HEAD` endpoints are tested unless `--methods all`: every result says
//! how many points were skipped for their method and the exact command that
//! includes them. A scan that cannot finish inside the pass's units left
//! even when nothing reacts is refused whole (`ceiling-reached`, exit 4)
//! before a job starts. `--dry-run` prints the plan and the estimate beside
//! the units left and sends nothing.
//!
//! # Exits of `start`
//!
//! | Exit | When |
//! |---|---|
//! | 0 | started (the job id), a dry run, or with `--wait` a complete scan under `--fail-on` |
//! | 0 | `--wait --baseline NAME --fail-on new`: the run completed, is comparable with the baseline, re-evaluated every finding of the baseline, left no more planned work items unevaluated than `--allow-unevaluated`, and found nothing new |
//! | 1 | usage: a bad filter, profile, class, check id, `--fail-on` without `--wait`, no `--yes` off a terminal (every scan that sends), nothing to scan |
//! | 1 | usage: `--fail-on new` without `--baseline`, `--baseline` or `--allow-unevaluated` without `--fail-on new`, a baseline that does not exist or cannot be read (`unknown-baseline`, `invalid-baseline-name`, or the reader's reason); checked before the scan starts, so nothing is sent |
//! | 1 | `no-history`: a URL with no flow under it; the fix is `crawl start` |
//! | 3 | `--wait`: reason `findings` (an open finding of this scan at or above `--fail-on`) or `incomplete` (stopped, a pass stop, the budget before the plan finished, any work lost to a challenge, a refusing backend or no answer) |
//! | 3 | `--wait --baseline NAME --fail-on new`: one `gate-failed` entry per cause, in this order: `new-findings`, `incomplete`, `incomparable` (see "CI baselines") |
//! | 4 | out of scope, `ceiling-reached`, the window, a pass stop |
//!
//! # CI baselines
//!
//! `--wait --baseline NAME --fail-on new` (bn-3ba1, plan 9.15) compares the
//! finished run with the saved baseline NAME through `baselines diff`'s one
//! comparison (`teapot_core::run_baseline::diff`, A the baseline, B this
//! run, read back from its committed rows as `baselines save` reads a job),
//! and puts the result in [`ScanReport::baseline`]. Its `reason` lists every
//! cause that fails the run, in a fixed order, and hides none:
//!
//! - `new-findings`: the diff calls a finding of this run new.
//! - `incomplete`, with its own causes in [`ScanBaseline::incomplete`]:
//!   `run-incomplete` (stopped, a pass stop, the budget, an interrupted
//!   write, blocked endpoints, ...); `baseline-not-retested` (a finding of
//!   the baseline that this run did not evaluate comparably, for any
//!   reason: not planned, skipped, errored, challenged; review th-3295kn);
//!   `unevaluated-work` (more work items unevaluated than
//!   `--allow-unevaluated N`, default 0, notes/m6-5-layout.md owner
//!   question 4); `unread` (the run could not be read back).
//! - `incomparable`: the runs differ (`diff.differences`): scope, profile,
//!   check set, classes, methods, passive, active, session, teapot.
//!
//! A work item is one check at one endpoint and insertion point, or at the
//! endpoint as a whole (review th-38zkag). The planned items come from the
//! scan's own plan, never from its rows. Each must end in a recorded
//! outcome on a host the run did not see challenged: the check finished
//! cleanly (with or without a finding), or the scan recorded that it did not
//! apply (`check-method`; `silent`: the probe stage ran to its end and the
//! point did not react). Any other item is unevaluated: no row, a run that
//! did not finish cleanly (an error, a stop, a refused or cut request), a
//! challenged host. So is each item the baseline holds that this run did
//! not plan.
//!
//! A run that is partial and also found something new reports both, and
//! exits 3. `--allow-unevaluated` relaxes the work-item count only: it
//! never passes a finding of the baseline left unevaluated, a run that did
//! not complete, an incomparable run or a new finding.
//!
//! Handlers: `teapot-engine::commands::scan`; the job is
//! `teapot-engine::scan::run`.
//!
//! `--macro NAME --step N` (bn-3w0b) scans one endpoint, step N of a
//! recorded macro, with the steps before it run inside the job.
//!
//! Owner: bn-8gw9 (M5, notes/m5-layout.md); bn-3w0b fills `--macro`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::scan::{Bound, Stages};

use super::crawl::{BackendRefused, ReasonCount};
use super::findings::SeverityCounts;
use super::sessions::SessionUsed;
use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Kept, Redaction};

/// bn-1fva: the point classes `--points` takes
/// ([`teapot_core::points::PointClass`]), which the record keeps.
pub const POINT_CLASSES: &[&str] = &["query", "body", "path", "cookie", "header", "ambient"];

/// The kind of a scan's job (`jobs.kind`); `teapot_engine::scan::run`
/// uses the same word.
pub const JOB_KIND: &str = "scan";

/// Most entries each list of a [`ScanReport`] holds (endpoints, findings,
/// reasons); the counts beside them are exact.
pub const LISTED: usize = 50;

/// Reason words of this command (kebab-case, stable).
pub mod reasons {
    /// A URL seed with no flow of history under it.
    pub const NO_HISTORY: &str = "no-history";
    /// Nothing selected is in scope and answered, or no check runs.
    pub const NOTHING_TO_SCAN: &str = "nothing-to-scan";
    /// The scan cannot finish inside the pass's units left.
    pub const CEILING_REACHED: &str = "ceiling-reached";
    /// `--wait`: an open finding at or above `--fail-on` (exit 3).
    pub const FINDINGS: &str = "findings";
    /// `--wait`: the scan did not run its plan far enough to judge (exit 3).
    pub const INCOMPLETE: &str = "incomplete";
    /// bn-3ba1: `--fail-on new`: a finding the baseline does not hold
    /// (exit 3).
    pub const NEW_FINDINGS: &str = "new-findings";
    /// bn-3ba1: `--fail-on new`: the run differs from the baseline in a way
    /// that makes them not comparable (exit 3).
    pub const INCOMPARABLE: &str = "incomparable";
    /// bn-3ba1: `--fail-on new` with no `--baseline` (exit 1).
    pub const NEW_WITHOUT_BASELINE: &str = "fail-on-new-without-baseline";
    /// bn-3ba1: `--baseline` or `--allow-unevaluated` without `--fail-on
    /// new` (exit 1).
    pub const BASELINE_WITHOUT_NEW: &str = "baseline-without-fail-on-new";
    // bn-3w0b: `--macro NAME --step N`, the same words as `fuzz start`.
    pub use crate::commands::fuzz::reasons::{
        BAD_MACRO, BAD_STEP, EARLIER_STEP_FAILED, MACRO_STATE_CHANGING,
    };
}

/// Arguments of `teapot scan start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches, each a flag of the CLI"
)]
pub struct ScanStartArgs {
    /// A caller reference for this job. Each originated request is charged
    /// as its own Hallpass debit and can be verified with `jobs lookup`.
    #[serde(default, rename = "ref")]
    pub job_reference: Option<String>,
    /// Group this referenced job in the current `runs show` snapshot.
    /// Requires `--ref`.
    #[serde(default)]
    pub run: Option<String>,
    /// What to scan: a flow (`412`, `@last`, `@-n` or `@sel`), a URL (the flows under that
    /// prefix), or a filter of `flows list`. Default: every in-scope flow.
    #[serde(default)]
    pub target: Option<String>,
    /// Run the active checks (the default when --passive is not given).
    #[serde(default)]
    pub active: bool,
    /// Run the passive checks over the selected flows (sends nothing).
    /// Alone, only them.
    #[serde(default)]
    pub passive: bool,
    /// Only these checks: ids or families, comma-separated
    /// (`xss.reflected,sqli`).
    #[serde(default)]
    pub checks: Option<String>,
    /// Also run the second-order checks (xss.stored, ssti.stored): each
    /// saves a marker on the target, leaves it there, and reads back the
    /// pages that may show it. Never run without this flag.
    #[serde(default)]
    pub stored: bool,
    /// `quick`, `standard` or `thorough` (default `[scan] profile`, else
    /// standard).
    #[serde(default)]
    pub profile: Option<String>,
    /// Point classes to test, comma-separated (`query,body,path,cookie,
    /// header,ambient`). Default: the profile's.
    #[serde(default)]
    pub points: Option<String>,
    /// `get` (default: GET and HEAD endpoints only) or `all` (every method:
    /// state-changing requests are repeated; needs --yes).
    #[serde(default)]
    pub methods: Option<String>,
    /// `NAME`: scan as that session. `anon`: with no credentials. `none`:
    /// the requests as recorded. Default: the project default, else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Sessions compared by the authorization check (`authz.idor`),
    /// comma-separated.
    #[serde(default)]
    pub sessions: Option<String>,
    /// Scan step N of this macro instead of flows of history: the steps
    /// before it run first in the job (binding the values step N needs), and
    /// every request the scan sends carries the current values. No target is
    /// given with --macro.
    #[serde(default, rename = "macro")]
    pub macro_name: Option<String>,
    /// With --macro: the step whose request is scanned (from 1).
    #[serde(default)]
    pub step: Option<u32>,
    /// With --macro: `once` (default) runs the steps before step N once, and
    /// again when an answer's class changes and an unmodified control shows
    /// the values expired; `request` runs them before every request.
    #[serde(default)]
    pub macro_each: Option<String>,
    /// Requests a second to one host, at most `[jobs] rate`.
    #[serde(default)]
    pub rate: Option<u32>,
    /// Most requests the scan sends (default `[jobs] max-requests`).
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Most seconds the scan runs (default `[jobs] max-time-secs`).
    #[serde(default)]
    pub max_time: Option<u64>,
    /// Show the contained browser when a challenge needs operator action.
    #[serde(default)]
    pub headed: bool,
    /// Do not open a contained browser to acquire a challenge clearance.
    #[serde(default)]
    pub no_solve: bool,
    /// Wait for the scan to end and print its result (Ctrl-C stops the
    /// scan). Exit 3 when it is incomplete or, with
    /// --fail-on, found something at or above it.
    #[serde(default)]
    pub wait: bool,
    /// With --wait: exit 3 (reason `findings`) when an open finding of this
    /// scan is this severity or worse (`info`, `low`, `medium`, `high`,
    /// `critical`). `new` (with --baseline): exit 3 unless the run
    /// completed, is comparable with the baseline, re-evaluated each of
    /// its findings, left no work item unevaluated (past
    /// --allow-unevaluated) and found nothing new.
    #[serde(default)]
    pub fail_on: Option<String>,
    /// With --wait --fail-on new: the saved baseline to compare the
    /// finished run with (`teapot baselines list`). Checked before the scan
    /// starts.
    #[serde(default)]
    pub baseline: Option<String>,
    /// With --baseline: how many work items (a check at an endpoint and
    /// insertion point) may be left unevaluated in a run that still counts
    /// as complete (default 0); the items the baseline holds that the run
    /// did not plan count too. It never passes a finding of the baseline
    /// left unevaluated, a new finding, a run that did not complete, or an
    /// incomparable run.
    #[serde(default)]
    pub allow_unevaluated: Option<u64>,
    /// Print the plan and the estimate beside the units left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// The most seconds the scan waits at its end for its blind points to be
    /// decided (at most 300; 0 collects at once). A point is decided once
    /// its --oob-window and the server's storage delay have passed; the
    /// wait ends as soon as every point is. Default: the window, the delay
    /// and 5 s, at most 300. A point still undecided at the end makes the
    /// scan incomplete (`oob-pending`); a later `teapot oob poll` decides
    /// it.
    #[serde(default)]
    pub oob_wait: Option<u64>,
    /// Seconds after the first send that carried a blind check's
    /// label in which a callback counts (default 60, 1 to 86400). A callback
    /// after it is `after-window`: no finding. A point becomes a finding
    /// only after its window has closed with its control label uncalled, so
    /// a longer window delays every finding.
    #[serde(default)]
    pub oob_window: Option<u64>,
}

/// bn-76hd: the margin of the default `--oob-wait`, in seconds.
///
/// With no `--oob-wait`, the scan's end waits at most its window, the
/// server's storage delay and this many seconds (for the clock bounds'
/// spread and the collection), within [`OOB_WAIT_MAX`]: a default blind
/// scan ends with every point decided (docs/oob.md, "The wait").
pub const OOB_WAIT_MARGIN: u64 = 5;

/// bn-283t: the most seconds `--oob-wait` takes.
pub const OOB_WAIT_MAX: u64 = 300;

/// The window of a blind check's callbacks when `--oob-window` is
/// not given: 60 seconds from the first send that carried the label
/// (docs/oob.md, "The window").
pub const OOB_WINDOW_DEFAULT: u64 = 60;

/// The most seconds `--oob-window` takes (one day).
pub const OOB_WINDOW_MAX: u64 = 86_400;

/// The blind checks of a scan (`oob = true` in `t.check.active`:
/// `ssrf.oob`, `xxe.oob`, `cmdi.oob`, `ssti.oob`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanOob {
    /// `ready` (the project names an `[oob]` server), `not-configured`
    /// (it does not, and `--checks` selected a blind check: the blind
    /// checks were not planned, which alone does not make the scan
    /// incomplete), `unavailable` (a label could not be minted: the runs
    /// after it sent nothing).
    pub state: String,
    /// The blind checks selected, planned or not.
    pub checks: Vec<String>,
    /// Why the checks did not run or the callbacks were not collected: a
    /// reason word of the engine binding (`oob-unreachable`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Labels minted (one per point, check and scan), controls not
    /// counted.
    pub labels: u64,
    /// Payload sends that carried a label.
    pub sends: u64,
    /// Path-fetch controls sent: one per label, before its first
    /// payload, carrying a second label where the target does not act on
    /// it (every payload carries that label too).
    #[serde(default)]
    pub controls: u64,
    /// Points whose control could not be written or sent: nothing
    /// that carries their label was sent, so they were not tested.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub uncontrolled: u64,
    /// The window of a callback, in seconds from the first send
    /// that carried its label (`--oob-window`).
    #[serde(default)]
    pub window_secs: u64,
    /// The seconds waited before collecting.
    pub wait_secs: u64,
    /// Points (labels, controls not counted) not decided by the scan's
    /// end: their window and the server's storage delay had not passed when
    /// it collected, whether or not a callback came. Any makes the scan
    /// incomplete (`oob-pending`); a later `teapot oob poll` decides them,
    /// and this count stays as the scan left it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub undecided: u64,
    /// The latest time (RFC 3339, the engine's clock) after which a poll
    /// decides every `undecided` point; absent when none is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decide_after: Option<String>,
    /// Whether the scan collected its callbacks at its end (false: none
    /// minted, or the poll failed, `reason`).
    pub polled: bool,
    /// What the scan's own poll judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<crate::commands::oob::OobBlind>,
    /// The identity probe of the session the scan sent as
    /// (session drift); absent when it sent as no named session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ScanOobIdentity>,
}

/// What a blind scan's identity probe found: the session's
/// probe page, sent as the session right before and right after each send
/// that carries a label, read by its principal rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanOobIdentity {
    /// The session the scan sent as.
    pub session: String,
    /// `unchecked` (the session declares no probe page or no principal
    /// rule: drift was not checked), `pending` (while the scan runs),
    /// `unsent` (no send carried a label, so none was bracketed), `same`
    /// (every send's probes before and after read one principal), or the
    /// first doubt a send's bracket gave: `session-drift`,
    /// `identity-probe-failed` or `identity-unread`.
    pub state: String,
    /// Which send and probe, and what went wrong, for a doubt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// Sends that carried a label and were bracketed.
    #[serde(default)]
    pub brackets: u64,
    /// Of those, the ones whose bracket gave a doubt.
    #[serde(default)]
    pub doubted: u64,
    /// Probes sent: one before and one after each bracketed send, less one
    /// for each send that shared the probe after the send before it.
    #[serde(default)]
    pub probes: u64,
}

/// Arguments of `teapot scan status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScanStatusArgs {
    /// The scan's job id; default: the latest scan.
    #[serde(default)]
    pub job: Option<u64>,
}

/// Arguments of `teapot scan stop`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScanStopArgs {
    /// The scan's job id; default: the latest running scan.
    #[serde(default)]
    pub job: Option<u64>,
}

/// What the scan was asked to select.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanSelection {
    /// The positional argument as given (target text: escaped at a
    /// terminal); empty for every in-scope flow.
    pub asked: String,
    /// `flow`, `url`, `filter` or `all`.
    pub kind: String,
    /// Flows of history it selected (teapot's own flows left out).
    pub flows: u64,
    /// More flows matched than are read; the newest were used.
    pub cut: bool,
}

/// The budgets and options a scan runs with, after defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanSettings {
    /// `quick`, `standard` or `thorough`.
    pub profile: String,
    /// The active checks run.
    pub active: bool,
    /// The passive checks run over the selection.
    pub passive: bool,
    /// The active checks planned, by id.
    pub checks: Vec<String>,
    /// The point classes tested.
    pub classes: Vec<String>,
    /// `get` or `all`.
    pub methods: String,
    /// The request budget.
    pub max_requests: u64,
    /// The time budget, in seconds.
    pub max_time_secs: u64,
    /// Requests a second per host asked for; null: `[jobs] rate`.
    pub rate: Option<u32>,
    /// `--fail-on`, when given.
    pub fail_on: Option<String>,
    /// `--sessions`, for the authorization check.
    pub sessions: Vec<String>,
    /// bn-3bhm: `--stored`: the second-order checks run (they leave data
    /// on the target).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stored: bool,
}

/// bn-3bhm: what the second-order checks read back (`--stored`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanReadback {
    /// The most pages one run reads back.
    pub per_run: u32,
    /// The most pages the scan reads back.
    pub per_scan: u32,
    /// Read-back pages sent.
    pub pages: u64,
    /// Pages known and not read, over every run (a cap, a refusal, a
    /// challenge; 1 for a run that read no page whole): each run that left
    /// one is unevaluated.
    pub unread: u64,
    /// Runs left unevaluated: a page unread, or none read whole.
    pub runs_unevaluated: u64,
}

/// The plan and its estimate (`teapot_core::scan`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanPlanned {
    /// Endpoints (shapes) planned.
    pub endpoints: u64,
    /// Selected flows they stand for.
    pub flows: u64,
    /// Insertion points planned.
    pub points: u64,
    /// Work items: (point, check) pairs and endpoint checks.
    pub work: u64,
    /// Requests by stage.
    pub stages: Stages,
    /// Every stage added up: `exact_if_silent` is what the scan sends when
    /// no probe reacts and nothing is found, `at_most` the upper bound.
    pub requests: Bound,
    /// The most the scan may spend: the upper bound under its request
    /// budget and the pass's units left.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left when it was planned;
    /// null when not metered.
    pub units_left: Option<u64>,
    /// The share of `requests` sent to endpoints that are not GET or HEAD
    /// (non-zero only with `--methods all`).
    pub state_changing: Bound,
    /// What `--methods all` would add (zero with it).
    pub methods_all_adds: Bound,
    /// What was not planned, by reason (`method`, `class`,
    /// `ambient-covered`, `no-check`, ...). The first [`LISTED`] reasons.
    pub skipped: Vec<ReasonCount>,
    /// Reasons past the [`LISTED`] in `skipped` (the list is truncated).
    /// Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_omitted: u64,
    /// Extraction notes (`body-too-large`, ...) by note, counted in
    /// endpoints. The first [`LISTED`] notes.
    pub notes: Vec<ReasonCount>,
    /// Notes past the [`LISTED`] in `notes` (the list is truncated).
    /// Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub notes_omitted: u64,
    /// How long the plan takes at the rate in force; absent from
    /// a report stored before it was counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall: Option<ScanWall>,
}

/// The plan's wall time at the rate in force.
///
/// The requests to the busiest host (hosts are paced side by side) divided
/// by the requests a second one host is sent. Timing delays and slow
/// answers come on top.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanWall {
    /// Requests a second per host: `--rate`, else `[jobs] rate`.
    pub rate: u32,
    /// Seconds when nothing reacts (`requests.exact_if_silent`, under the
    /// request budget).
    pub secs_if_silent: u64,
    /// Seconds at most (the upper bound, under the request budget).
    pub secs_at_most: u64,
}

/// One planned endpoint and how far the scan got with it (the first
/// [`LISTED`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanEndpoint {
    /// `GET`, `HEAD`, ...
    pub method: String,
    /// `scheme://host:port`.
    pub origin: String,
    /// The path template (target text: escaped at a terminal).
    pub template: String,
    /// The representative flow.
    pub flow: u64,
    /// Points planned.
    pub points: u64,
    /// Work items planned here.
    pub work: u64,
    /// Work items run.
    pub ran: u64,
    /// `planned`, `running`, `done`, `blocked` (its baseline or every probe
    /// was challenged), `refused` (the selected upstream backend refused all
    /// of it, so nothing was sent), `unanswered` (its own request got no
    /// answer to judge by), `unreachable`, `partial` (ended early, or some of
    /// its requests were challenged, refused or not answered) or `not-run`.
    pub state: String,
}

/// Most distinct check and reason pairs recorded in a scan report.
pub const CHECK_ERRORS_LISTED: usize = 20;

/// Active check runs that ended on the same uncaught error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanCheckError {
    /// Registered check id.
    pub check: String,
    /// Script error kind or refusal code (for example, `error` or `not-in-check`).
    pub reason: String,
    /// Failed runs of this check with this reason.
    pub runs: u64,
}

/// What the scan did with its work items.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanProgress {
    /// Endpoints all of whose work was taken (run or skipped).
    pub endpoints_done: u64,
    /// Endpoints of which nothing could be judged, because a challenge met the
    /// baseline, every probed point or every check.
    pub endpoints_blocked: u64,
    /// Endpoints where a challenge met some points or some requests of a
    /// check: tested only in part. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_partly_blocked: u64,
    /// Endpoints whose own request got no whole answer, or was refused by
    /// something else than the backend: not tested. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_unanswered: u64,
    /// Endpoints of a target that stopped answering connects (bn-3m6r):
    /// not (fully) tested.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_unreachable: u64,
    /// Endpoints of which nothing was sent, because the selected upstream
    /// backend refused it all: not tested. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_refused: u64,
    /// Endpoints where the selected upstream backend refused some of the
    /// requests (a probe of a point, or one of a check) and sent others:
    /// tested only in part. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_partly_refused: u64,
    /// Work items whose check ran.
    pub work_ran: u64,
    /// Work items not run, by reason: `silent` (the probe saw no reaction
    /// and the check needs one), `blocked`, `unreachable` (the target stopped
    /// answering connects), `refused` (the selected upstream backend refused
    /// the probes of the endpoint or of the point), `unanswered` (the
    /// endpoint's own request, or a probe of the point, got no answer to judge
    /// by), `out-of-scope` (a probe of the point leaves the scope: a part of the
    /// path that the scope names), `check-method` (the check
    /// does not take the endpoint's method), `ended` (the job ended first),
    /// `point-changed` (a macro step's latest build has no point that is
    /// the planned field, bn-1899), `endpoint-changed` (a macro step's
    /// build goes to another endpoint than the planned one, so not even the
    /// baseline was sent, bn-wgw2).
    pub work_skipped: Vec<ReasonCount>,
    /// Active check runs that ended with an uncaught error or refusal (the scan goes on).
    pub check_errors: u64,
}

/// The probe stage's counts (`teapot_engine::scan::probe::StageCounts`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanProbe {
    /// Points given to the stage.
    pub points: u64,
    /// Points that reflected, errored or changed the answer, and were not
    /// blocked.
    pub reacted: u64,
    /// Points judged silent.
    pub silent: u64,
    /// Points blocked (a challenge at the point or at its baseline).
    pub blocked: u64,
    /// Points whose probes stopped early without a reaction.
    pub incomplete: u64,
    /// Silent points where a check that needs a reaction sent nothing:
    /// "points skipped as silent" (plan 12). `--profile thorough` tests
    /// them.
    pub skipped_silent: u64,
    /// Requests the stage wrote, baselines included.
    pub requests: u64,
    /// The same scan in the thorough profile, which sends the
    /// checks that need a reaction to silent points too; absent when no
    /// planned check waits for one. Built from the arguments as they are
    /// recorded (a URL target without user information, secret values
    /// masked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<crate::registry::CommandLine>,
    /// The recorded form of the arguments changed `command`: it is
    /// not the call as typed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command_redacted: bool,
    /// `command` holds text of no class the caller typed (bn-13yf),
    /// so it is printed to the caller and stored as null.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command_held: bool,
}

impl ScanReport {
    /// A report read from a job row (bn-3o32): a command slot the current
    /// rules class as changed (or could not class: a row an older teapot
    /// wrote with a plain string) is dropped and flagged, so nothing offers
    /// it as a command.
    ///
    /// bn-1fva: a slot that holds text of no class is checked against the
    /// project's names `known` (read now): it stays only when they record it
    /// to exactly its stored text; otherwise it is dropped and flagged held,
    /// so the advice says the line is not stored.
    pub fn settle(&mut self, known: &crate::registry::Known) {
        settle_slot(
            &mut self.probe.command,
            &mut self.probe.command_redacted,
            &mut self.probe.command_held,
            known,
        );
        settle_slot(
            &mut self.methods.command,
            &mut self.methods.command_redacted,
            &mut self.methods.command_held,
            known,
        );
    }
}

fn settle_slot(
    slot: &mut Option<crate::registry::CommandLine>,
    redacted_flag: &mut bool,
    held_flag: &mut bool,
    known: &crate::registry::Known,
) {
    if let Some(line) = slot.take() {
        let (kept, redacted) = line.runnable_known(known);
        *redacted_flag |= redacted;
        *held_flag |= kept.is_none() && !redacted;
        *slot = kept;
    }
}

/// The findings this scan reported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanFindings {
    /// Reports recorded (a finding found twice counts twice).
    pub reported: u64,
    /// Findings first found by this scan.
    pub new: u64,
    /// Open findings this scan found, by severity.
    pub by_severity: SeverityCounts,
    /// Their ids (the first [`LISTED`]).
    pub ids: Vec<i64>,
    /// Of them, the ids (the first [`LISTED`]) of those marked
    /// doubtful (`doubt` in `findings show`: a blind check's control label
    /// called after the finding was decided). They still count, by
    /// severity and in every gate. Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doubtful: Vec<i64>,
}

/// The reproductions made at scan end (plan 9.7, bn-zjj3), inside the
/// scan's own budget.
///
/// `findings = minimised + full`. Findings are taken severity first
/// (critical to info), then oldest first; `order` lists them as taken.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanRepros {
    /// Findings this scan found for the first time and gave a
    /// reproduction (or the reason it kept the full request).
    pub findings: u64,
    /// Findings stored with a minimised request that still satisfies the
    /// finding's condition (`detail.verify`).
    pub minimised: u64,
    /// Findings that keep the full request.
    pub full: u64,
    /// Why the full request was kept, by reason: `method` (not GET or
    /// HEAD without `--methods all`), `no-condition`, `no-request`,
    /// `condition-not-in-evidence` (no evidence flow's recorded answer meets
    /// the condition), `blocked`, `condition-not-met`, `nothing-to-remove`,
    /// `unsent`, `budget`, `stopped`, `stage-budget`, `repro-max-zero`,
    /// `not-run`.
    pub full_by_reason: Vec<ReasonCount>,
    /// Minimised results that stopped before the search ended (a budget, a
    /// stop or a ceiling): the request is smaller, not minimal.
    pub partial: u64,
    /// Requests the stage sent (counted in the scan's `sent`).
    pub sent: u64,
    /// `[scan] repro-max`: the most requests one finding's reproduction
    /// takes (the samples of its original included).
    pub limit: u64,
    /// The most requests the stage may send: `limit` for each work item
    /// that ran.
    pub budget: u64,
    /// Why the stage stopped before every finding was taken (`budget`,
    /// `stopped`, `pass-stop`, `stage-budget`, ...); null when it did not.
    pub ended: Option<String>,
    /// Finding ids in the order reproductions were taken (the first
    /// [`LISTED`]).
    pub order: Vec<i64>,
}

/// Points skipped for their method (lead decision: always said, with the
/// command that includes them).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MethodSkips {
    /// Points of endpoints that are not GET or HEAD, not tested.
    pub points: u64,
    /// Endpoints that are not GET or HEAD, left out whole (with or without
    /// points).
    #[serde(default)]
    pub endpoints: u64,
    /// The same scan with `--methods all --yes`; null when none were
    /// skipped. Built from the arguments as they are recorded (a
    /// URL target without user information, secret values masked).
    pub command: Option<crate::registry::CommandLine>,
    /// The recorded form of the arguments changed `command` (user
    /// information removed or a value masked): it is not the call as typed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command_redacted: bool,
    /// `command` holds text of no class the caller typed (bn-13yf),
    /// so it is printed to the caller and stored as null.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command_held: bool,
}

/// `--macro NAME --step N` (bn-3w0b): what the steps before step N did.
/// Names and counts only, never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanMacro {
    /// The macro.
    pub name: String,
    /// The step scanned (from 1).
    pub step: u32,
    /// `once` or `request` (`--macro-each`).
    pub each: String,
    /// Steps before step N (`step - 1`).
    pub earlier_steps: u64,
    /// Times the earlier steps ran.
    pub runs: u64,
    /// Requests they sent (in the scan's `sent`).
    pub earlier_sent: u64,
    /// Controls sent: step N unmodified after an answer whose class differed
    /// from the first baseline's (each in `sent`).
    pub controls: u64,
    /// Controls that answered as recorded: the difference was the payload's.
    pub matched: u64,
    /// Controls that differed too: the values had expired, the earlier steps
    /// ran again and the request was sent once more.
    pub expired: u64,
    /// Differing answers not confirmed by a control (one control per check
    /// and point matched already).
    pub unconfirmed: u64,
}

/// What `--passive` did over the selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanPassive {
    /// Flows processed without a passive check expiring in the queue.
    pub checked: u64,
    /// Flows with at least one check skipped before running due to queue
    /// expiry, including flows where every check was skipped.
    #[serde(default)]
    pub partial_flows: u64,
    /// Individual passive check calls skipped before running due to queue expiry.
    #[serde(default)]
    pub queue_skips: u64,
    /// Passive check calls that could not fully judge their flow (a size,
    /// count or parser bound). Coverage, not findings: `checks list` shows
    /// which checks and why (`health.coverage`).
    #[serde(default)]
    pub incomplete_calls: u64,
    /// Flows that had not ended. No finding comes from what they had still to
    /// bring: a check that asked for it (a body still arriving) made none and
    /// is in `incomplete_calls`. With an engine capturing, the passive checks
    /// judge each when it ends.
    #[serde(default)]
    pub open_flows: u64,
    /// Flows matched and skipped (out of scope, origin, nothing to check).
    pub skipped: u64,
    /// Its flow limit stopped it with flows left.
    pub limited: bool,
    /// What the replay could read. Null for jobs saved before this was tracked.
    #[serde(default)]
    pub history: Option<ScanPassiveHistory>,
}

/// Coverage of the passive replay's history query.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanPassiveHistory {
    /// Rows the query could not evaluate and omitted.
    pub unreadable: u64,
    /// Pages that hit a query limit. The replay follows their cursors when possible.
    pub stopped_pages: u64,
    /// The replay reached the end of the selection.
    pub exhausted: bool,
}

impl ScanPassiveHistory {
    /// Whether the replay could evaluate the entire selection.
    #[must_use]
    pub const fn complete(self) -> bool {
        self.exhausted && self.unreadable == 0
    }
}

/// A running scan that has sent nothing for 30 seconds or more: how long,
/// and what its requests wait on (bn-29t8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanWaiting {
    /// Seconds since the scan's last request was sent (or since it
    /// started).
    pub idle_secs: u64,
    /// Its requests admitted and not yet answered: in flight, or waiting
    /// for a turn of the per-host limiter.
    pub admitted: u64,
    /// What they wait on, one line per host, in words (a timing hold, the
    /// slots, the rate); or, when none waits for a turn, what is left.
    #[schemars(length(max = 16))]
    pub on: Vec<String>,
}

/// A target by host (canonical, an IPv6 address without brackets) and port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanTarget {
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
}

/// The most checks [`ScanNotTested::describe`] names.
const CHECKS_NAMED: usize = 10;

/// What the scan did not test, for one reason: a challenge, a refusal of the
/// selected upstream backend, or no answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanNotTested {
    /// `blocked-endpoints` (a challenge), `backend-refused` or
    /// `unanswered-endpoints`.
    #[serde(default)]
    pub code: String,
    /// Why, as a sentence: `cloudflare challenged 3 of 1100 requests`, `2 of
    /// 1100 requests got no whole answer`, `requests were refused
    /// (session-paused)`, `the impersonate backend cannot send <characters> in a
    /// URL`.
    pub reason: String,
    /// Check runs (a check at a point) that did not run for it, or not in
    /// full; `plan.work` has them all.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub runs: u64,
    /// Endpoints of which nothing could be judged for this reason.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_untested: u64,
    /// Other endpoints that were tested only in part.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints: u64,
    /// The points of those that were not fully tested.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub points: u64,
    /// The checks that did not run there, or not in full (the first 50).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// Such checks beyond the ones listed. Omitted when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub checks_omitted: u64,
}

impl ScanNotTested {
    /// One line: why, and what was not tested of `planned` check runs.
    #[must_use]
    pub fn describe(&self, planned: u64) -> String {
        let named: Vec<&str> = self
            .checks
            .iter()
            .take(CHECKS_NAMED)
            .map(String::as_str)
            .collect();
        let more = match (self.checks.len() - named.len()) as u64 + self.checks_omitted {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let mut lost = Vec::new();
        let (whole, endpoints, points) = (self.endpoints_untested, self.endpoints, self.points);
        if whole > 0 {
            lost.push(format!("{whole} endpoint(s) were not tested"));
        }
        if points > 0 {
            lost.push(format!(
                "{points} point(s) of {endpoints} endpoint(s) were not fully tested"
            ));
        } else if endpoints > 0 {
            lost.push(format!("{endpoints} endpoint(s) were not fully tested"));
        }
        let runs = match self.runs {
            0 if named.is_empty() => String::new(),
            // A row stored before runs were counted.
            0 => format!(
                " (these checks did not run, or not in full: {}{more})",
                named.join(", ")
            ),
            runs => format!(
                " ({runs} of {planned} check runs lost or cut short: {}{more})",
                named.join(", ")
            ),
        };
        format!("{}, so {}{runs}", self.reason, lost.join(", and "))
    }
}

/// bn-3m6r: a target that stopped answering connects, and what the scan
/// could not test because of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanUnreachable {
    /// The target's host, canonical and lower case; an IPv6 address has no
    /// brackets.
    pub host: String,
    /// The target's port.
    pub port: u16,
    /// Connect failures in a row that stopped work on it (`[jobs]
    /// max-connect-failures`); 0 when no request to it ever connected.
    pub failures: u64,
    /// The last failure, in words.
    pub last_error: String,
    /// Planned endpoints of this target the scan did not (fully) test.
    pub untested_endpoints: u64,
    /// Planned work items (a check at an endpoint or point) not run.
    pub untested_checks: u64,
}

impl ScanUnreachable {
    /// `host:port`, with brackets round an IPv6 address.
    #[must_use]
    pub fn target(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// One line: the target and what was left untested.
    #[must_use]
    pub fn describe(&self) -> String {
        if self.failures == 0 {
            // bn-3rvui: skipped with no count (the job's tracker was full).
            return format!(
                "{} was not tested ({}); {} endpoint(s) and {} check(s) not tested",
                self.target(),
                self.last_error,
                self.untested_endpoints,
                self.untested_checks
            );
        }
        format!(
            "{} stopped answering connects after {} failures in a row ({}); {} endpoint(s) and {} check(s) not tested",
            self.target(),
            self.failures,
            self.last_error,
            self.untested_endpoints,
            self.untested_checks
        )
    }
}

/// A `--sessions` session whose token the shared token reader refused.
///
/// bn-1u5ys: a key twice, or nesting too deep, so `authz.idor` took no
/// identity value from it and every cell with the session is
/// `identity_partial`. Names and the reader's word only, never a byte of
/// the token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanIdentityRefused {
    /// The session.
    pub session: String,
    /// The reader's word (`codec_text::jwt::Refusal::reason`), as
    /// `jwt-refused-duplicate-key`: the same word `authz compare` and the
    /// finding's `detail.identity_refused` say.
    pub reason: String,
}

/// bn-dmw5: a host that answered the scan with a challenge and was not
/// cleared, and why. What the scan says about it is unevaluated, not clean.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanNotCleared {
    /// The host, canonical and lower case.
    pub host: String,
    /// Why, in words: the solve timed out, the browser failed, the retry
    /// after the solve was challenged again, no Chromium, or solving off.
    pub reason: String,
}

impl ScanNotCleared {
    /// One line: the host and why it was not cleared.
    #[must_use]
    pub fn describe(&self) -> String {
        format!("{}: challenged, not cleared: {}", self.host, self.reason)
    }
}

/// bn-3ba1: a finished run judged against a saved baseline (`--wait
/// --baseline NAME --fail-on new`; the module docs, "CI baselines").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScanBaseline {
    /// The baseline's name.
    pub name: String,
    /// True when the run passes: `reason` is empty (exit 0).
    pub passed: bool,
    /// Every cause that fails the run, in this order: `new-findings`,
    /// `incomplete`, `incomparable`. Empty when it passes.
    pub reason: Vec<String>,
    /// Why the run is `incomplete`, in this order: `run-incomplete` (it
    /// did not complete), `baseline-not-retested` (a finding of the
    /// baseline it did not evaluate comparably; never allowed),
    /// `unevaluated-work` (more work items unevaluated than allowed),
    /// `unread` (it could not be read back). Empty when it is not.
    pub incomplete: Vec<String>,
    /// Findings of this run the diff calls new.
    pub new_findings: u64,
    /// Findings of the baseline this run did not evaluate comparably (the
    /// diff's unevaluated findings): any one makes the run `incomplete`,
    /// whatever `--allow-unevaluated` says.
    pub not_retested: u64,
    /// What the run left unevaluated, by work item, against the allowance.
    pub coverage: ScanBaselineCoverage,
    /// Why the run could not be read back to compare (it had not ended,
    /// or its rows are past the baseline limits); `incomplete` then holds
    /// `unread`. Null when it was.
    pub unread: Option<String>,
    /// The comparison, A the baseline and B this run, as `teapot baselines
    /// diff` makes it; each list holds the first [`LISTED`] items. Null when
    /// the run could not be read back.
    pub diff: Option<teapot_core::run_baseline::diff::Diff>,
}

/// bn-3ba1: how much work a baseline-aware run left unevaluated. A work
/// item is one check at one endpoint and insertion point (or the endpoint
/// as a whole), as the scan's plan holds it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScanBaselineCoverage {
    /// Work items the run planned.
    pub planned_work: u64,
    /// Planned items with a recorded outcome on a host the run did not see
    /// challenged: the check finished cleanly (with or without a finding),
    /// or the scan recorded why it did not apply.
    pub evaluated_work: u64,
    /// Of those, the items the scan decided did not apply (`check-method`:
    /// the check does not test the endpoint's method; `silent`: the probe
    /// stage ran to its end and the point did not react).
    pub decided_work: u64,
    /// Planned items with no recorded outcome (the scan ended before
    /// them, or skipped them for a reason it did not decide).
    pub no_outcome_work: u64,
    /// Planned items whose check did not finish cleanly (an error, a stop,
    /// a refused or cut request).
    pub unfinished_work: u64,
    /// Planned items on a host the run saw challenged and did not clear.
    pub challenged_work: u64,
    /// Items the baseline holds (a check it ran at an endpoint or point)
    /// that this run did not plan.
    pub baseline_unplanned_work: u64,
    /// `planned_work - evaluated_work + baseline_unplanned_work`, plus
    /// any difference between the plan and the work the job recorded
    /// (none, unless they disagree: then it fails closed).
    pub unevaluated: u64,
    /// `--allow-unevaluated` (default 0): unevaluated work items allowed.
    /// It never allows a finding of the baseline left unevaluated.
    pub allowed: u64,
}

/// bn-29t8: a running scan that has sent nothing for this many seconds
/// says what it waits on (`waiting` in `scan status`).
pub const STALL_AFTER_SECS: u64 = 30;

/// A scan: what `scan start`, `scan status` and `scan stop` answer, and the
/// job's stored result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanReport {
    /// The scan's job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `running`, `ending` (its end is being written), `planned`
    /// (`--dry-run`), or the job's end state: `completed`, `stopped`,
    /// `budget`, `refused-limit`, `pass-stop`, `failed`, `interrupted`.
    pub state: String,
    /// Why it ended, when it did not complete (`budget-requests`,
    /// `operator`, `ceiling-reached`, ...).
    pub reason: Option<String>,
    /// Where it is: `planned`, `passive`, `probing`, `checking`,
    /// `collecting` (the blind checks' callbacks), `reproducing`
    /// (minimised reproductions, bn-zjj3), `done`.
    pub stage: String,
    /// True when the plan ran to its end: every endpoint taken and no stop,
    /// budget or pass ended it, nothing lost to a challenge, a refusing
    /// backend or no answer (`not_tested`), no passive check expired in the queue, and every blind point was
    /// decided.
    pub complete: bool,
    /// Why it is not complete: `stopped`, `pass-stop`, `budget`,
    /// `refused-limit`, `failed`, `interrupted`, `blocked-endpoints` (a
    /// challenge met some of it; see `not_tested`), `unanswered-endpoints`
    /// (a request got no whole answer, or something else than the backend refused
    /// it: an endpoint's own, a probe's, or a check's that it did not ask again),
    /// `target-unreachable` (a target stopped answering connects; see
    /// `unreachable`), `backend-refused` (the selected upstream backend
    /// refused an endpoint, whole or in part; see `refused_hosts`,
    /// `progress` and `backend_refused`), `running`,
    /// `passive-history`, `passive-unavailable`, `passive-queue-overload`,
    /// `oob-unpolled` (the blind checks'
    /// callbacks were not collected), `oob-pending` (a blind point was not
    /// decided yet: its window had not closed; `oob.decide_after`, then
    /// `teapot oob poll`); null when complete.
    pub incomplete: Option<String>,
    /// The session it sends as, and where the choice came from.
    pub session: SessionUsed,
    /// What was selected.
    pub selection: ScanSelection,
    /// Budgets and options.
    pub settings: ScanSettings,
    /// The plan and its estimate.
    pub plan: ScanPlanned,
    /// The planned endpoints: the first [`LISTED`] of the `plan.endpoints`
    /// there are. The scan runs them all; only the list is cut.
    pub endpoints: Vec<ScanEndpoint>,
    /// Planned endpoints past the [`LISTED`] in `endpoints` (the list is
    /// truncated), so `plan.endpoints` is `endpoints.len()` plus this. They
    /// are scanned like the rest; to see one, scan a narrower target with
    /// `scan start <target> --dry-run`. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub endpoints_omitted: u64,
    /// Progress through the work.
    pub progress: ScanProgress,
    /// Uncaught active check errors, grouped by check id and reason. First 20
    /// distinct pairs in scan order. Omitted when no details were recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = CHECK_ERRORS_LISTED))]
    pub check_error_details: Vec<ScanCheckError>,
    /// Failed runs outside the listed check and reason pairs. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub check_errors_omitted: u64,
    /// The probe stage.
    pub probe: ScanProbe,
    /// Requests the scan sent (its request budget counts these).
    pub sent: u64,
    /// Requests written with no whole answer, or that failed.
    pub errors: u64,
    /// Answers that were challenges or egress blocks.
    pub blocked: u64,
    /// Requests refused (scope, pass, write skips): no unit, by reason.
    pub refused_by_reason: Vec<ReasonCount>,
    /// Refused requests in all.
    pub refused_total: u64,
    /// The requests the selected upstream backend refused before sending, by
    /// host: which, why, and the command that returns the host to native.
    /// Nothing of them reached the target. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_refused: Vec<BackendRefused>,
    /// The hosts of the endpoints whose state is `refused`, sorted, also of
    /// those past the listed `endpoints` (the first 50). Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_hosts: Vec<String>,
    /// What the scan did not test, one row for each reason: who challenged it
    /// or what the backend refused, and the checks that did not run in full.
    /// Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_tested: Vec<ScanNotTested>,
    /// Hosts beyond the ones listed in `refused_hosts`. Omitted when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub refused_hosts_omitted: u64,
    /// Hosts the job stopped work on after blocked answers in a row.
    pub blocked_hosts: Vec<String>,
    /// bn-dmw5: hosts that answered with a challenge and were not cleared,
    /// with the reason: a contained solve failed (it timed out, the
    /// browser failed, or the retry after it was challenged again), or no
    /// solve ran (no Chromium, `--no-solve`, a challenge on a redirect hop,
    /// a timing probe, a request that may already have acted, a host
    /// stopped for blocked answers in a row; bn-38p6y). One solve at most runs per
    /// host in a scan; after it fails the host's later work is skipped.
    /// The first [`LISTED`]; omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenged_not_cleared: Vec<ScanNotCleared>,
    /// Hosts not cleared past the [`LISTED`] rows. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub challenged_not_cleared_omitted: u64,
    /// bn-1u5ys: the `--sessions` whose tokens the shared token reader
    /// refused ([`ScanIdentityRefused`]): `authz.idor` read no identity from
    /// such a token, and its cells and findings with the session are
    /// `identity_partial`. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_refused: Vec<ScanIdentityRefused>,
    /// Targets that stopped answering connects: the scan stopped work on
    /// each and says how much it left untested (bn-3m6r). The scan ends
    /// incomplete (`target-unreachable`). Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable: Vec<ScanUnreachable>,
    /// Unreachable targets beyond the first [`LISTED`] rows of `unreachable`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unreachable_omitted: u64,
    /// Every target that reached `[jobs] max-connect-failures` (a stop
    /// holds for the job), rows or not; the export's host filter searches
    /// it (bn-3m6r). Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_targets: Vec<ScanTarget>,
    /// More targets reached the limit than the job could track: the list
    /// above is partial, so no host is known to be unaffected.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreachable_overflow: bool,
    /// While it runs and has sent nothing for 30 seconds or more: what it
    /// waits on. Absent otherwise, and never in a stored result (bn-29t8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<ScanWaiting>,
    /// Units: the sends that count against a pass `requests` ceiling
    /// (with `--dry-run`: the most the scan may spend).
    pub units: u64,
    /// Units of the pass's ceiling left; null when not metered.
    pub units_left: Option<u64>,
    /// Points skipped for their method, and the command that includes them.
    pub methods: MethodSkips,
    /// The findings it reported.
    pub findings: ScanFindings,
    /// The reproductions made at scan end (bn-zjj3).
    #[serde(default)]
    pub reproductions: ScanRepros,
    /// What `--passive` did; null without it.
    pub passive: Option<ScanPassive>,
    /// bn-3bhm: what the second-order checks read back; absent without
    /// `--stored`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback: Option<ScanReadback>,
    /// The blind checks: planned or why not, labels, sends and the end's
    /// verdicts; absent when none was selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oob: Option<ScanOob>,
    /// `--macro NAME --step N` (bn-3w0b): the steps before step N; absent
    /// without `--macro`.
    #[serde(default, rename = "macro", skip_serializing_if = "Option::is_none")]
    pub macro_run: Option<ScanMacro>,
    /// bn-3ba1: `--wait --baseline NAME --fail-on new`: the run judged
    /// against the baseline. Only in that reply: never stored with the job,
    /// so `scan status` does not show it.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Box<ScanBaseline>>,
    /// When it started (RFC 3339); null with `--dry-run`.
    pub started: Option<String>,
    /// When it ended; null while it runs.
    pub ended: Option<String>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if calls the predicate with a reference"
)]
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// `teapot scan start`.
#[derive(Debug)]
pub struct ScanStart;

impl Command for ScanStart {
    type Args = ScanStartArgs;
    type Output = ScanReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "scan.start",
        "Scan the endpoints of history with the active checks, within a budget",
        "scan",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "A scan tests only endpoints already in history. Browse through the proxy or use `teapot \
         crawl start` to record pages. To record a POST form, submit it through the proxy, send the \
         form with `teapot requests send`, or import a HAR with `teapot flows import`. Confirm the POST \
         is in history with `teapot flows list method:POST`.\n\n\
         Starts a scan job in the engine and returns its job id. --wait follows it to completion \
         and prints its result. Ctrl-C stops the scan when waiting. Use `teapot scan stop` to stop a detached scan. \
         Select a flow id (that flow's endpoint), a URL (the in-scope flows under that prefix), or \
         a `flows list` filter. With no selection, the scan uses every in-scope flow. Bulk selections \
         skip flows from scans, fuzzing, races and minimisation. One representative flow per \
         endpoint shape is tested. The plan: the insertion points of each representative (`[scan] headers` \
         adds header points) of the classes the profile or --points selects, times the active checks \
         of the profile (--checks limits them by id or family). --stored adds the second-order \
         checks (xss.stored, ssti.stored), which are never run without it: each saves a unique \
         inert marker on the target and leaves it there, then reads back the pages that may show \
         it: the submission's redirect target and the in-scope GET pages history knows for the \
         origin, at most 8 a run and 256 a scan. A run that left a known page unread is unevaluated, \
         never a clean negative (the result's readback counts them); a POST form needs --methods \
         all. The blind checks (ssrf.oob, xxe.oob, cmdi.oob, ssti.oob) run only when the \
         project names an `[oob]` server (see `teapot oob status`); without one they are not \
         planned and the result's `oob` says why. Each mints one label per point, sends \
         harmless payloads whose only effect on a vulnerable target is a DNS lookup or an \
         HTTP fetch of that label, and records each send. At the end the scan waits \
         until every point's window and the server's storage delay have passed, at most \
         --oob-wait seconds (default: the window, the delay and 5 s, at most 300; 0 collects \
         at once), collects the callbacks and records a finding for each one that came after \
         the first send of its label from another address than teapot's own; a point not \
         decided by then makes the scan incomplete (oob-pending), and a later `teapot oob \
         poll` decides it, its finding marked late. --profile quick tests query, body and \
         path points; standard every class, ambient points once per host and session; thorough \
         everything everywhere. First a probe stage: the endpoint's request three times as a \
         baseline, then three harmless requests per point (a marker, a marker with quotes and angle \
         brackets, a value of another type) that tell whether the point reflects, errors or changes \
         the answer. In quick and standard a check that needs a reaction sends its payloads only \
         where the probe saw one, and everywhere at an endpoint whose recorded answer was an error \
         (4xx or 5xx), where silence proves nothing; the result counts the silent points skipped \
         (probe.skipped_silent) and gives the --profile thorough command that sends to them \
         (probe.command). The timing \
         checks send one request with a short delay first, alone on the host's exclusive timing \
         lane, let the lane go at once where it was fast and measure where it was slow. \
         Then each check runs once per endpoint and point, its findings recorded. Only GET and HEAD \
         endpoints are tested unless --methods all, which repeats state-changing requests; the \
         result always says how many points were skipped for their method and the command that \
         includes them. A scan that sends needs --yes off a terminal (a dry run and --passive alone \
         send nothing and do not). --passive runs passive checks again over the selected history. \
         Alone, it sends nothing. Enabled passive checks also run on capture. See those findings \
         with `teapot findings list`. Every request is admitted in the job (budget, \
         stop, window, the per-host rate and concurrency of [jobs]) and sent by the session sender, \
         so the scope and the pass decide and a unit is spent; a refused request costs nothing and \
         is counted by reason; an answer that is a challenge is blocked, never content, and a host \
         that blocks three times in a row is not asked again. --session NAME scans as that session \
         (`anon`: no credentials, `none`: as recorded); without it the project default applies. \
         Budgets: --max-requests, --max-time (seconds), --rate (requests a second per host). \
         --dry-run prints the plan and the estimate (exact when nothing reacts, and an upper bound) \
         beside the pass's units left, and how long the plan takes at the rate in force \
         (plan.wall; also in the status of a running scan), and sends nothing. A scan that cannot finish inside the units \
         left even when nothing reacts is refused whole (ceiling-reached). With --wait the exit is 3 \
         when the scan is incomplete (stopped, a pass stop, the budget before the plan finished, \
         a challenge, a refusing backend or no answer kept any of it from being tested, or passive replay could not check all selected \
         history) or, with --fail-on SEVERITY, when an open finding of \
         this scan is that severity or worse. In CI, --wait --baseline NAME --fail-on new \
         compares the finished run with the saved baseline NAME as `teapot baselines diff` \
         does (the baseline is checked before the scan starts, so a run that cannot be judged \
         sends nothing) and exits 0 only when the run completed, is comparable with it, re-evaluated every \
         finding it holds, left no work item unevaluated and found nothing new; otherwise 3, \
         with a gate-failed entry for each cause in this order: new-findings, incomplete, \
         incomparable (a partial run that also found something new says both). A work item is \
         one check at one endpoint and insertion point of the scan's plan; it is unevaluated \
         unless the check finished cleanly there, or the scan recorded why it did not apply, on \
         a host that was not challenged; the items the baseline holds that the run did not plan \
         count too. --allow-unevaluated N lets up to N such items count as covered, and never \
         passes a finding of the baseline left unevaluated, a new finding, a run that did not \
         complete or an incomparable one. The result's `baseline` holds the verdict and the diff. \
         --sessions names the sessions the authorization check \
         compares. --macro NAME --step N scans step N of a recorded macro instead of flows of \
         history (no target, --passive or --sessions with it): the steps before it run first in the \
         job (an admission and a unit each, the same session and budget) and bind the values step N \
         needs, and every request the scan sends (probe, check, reproduction) carries the current \
         values. --macro-each once (default) runs them again only when an answer's class differs \
         from the first baseline's and an unmodified control differs too (an expired value: then the \
         request is sent once more); request runs them before every request (single-use tokens). The \
         dry run counts them (stage macro_steps); an earlier step that changes state needs --methods \
         all; one that does not complete stops the scan (earlier-step-failed), never retried. A \
         stopped scan is run again: findings are matched by fingerprint, so nothing is reported \
         twice. Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .columns(&[
        "job",
        "state",
        "reason",
        "stage",
        "complete",
        "incomplete",
        "session",
        "selection",
        "settings",
        "plan",
        "endpoints",
        "endpoints_omitted",
        "progress",
        "check_error_details",
        "check_errors_omitted",
        "probe",
        "sent",
        "errors",
        "blocked",
        "refused_by_reason",
        "not_tested",
        "refused_hosts",
        "refused_hosts_omitted",
        "blocked_hosts",
        "challenged_not_cleared",
        "challenged_not_cleared_omitted",
        "unreachable",
        "unreachable_omitted",
        "unreachable_targets",
        "unreachable_overflow",
        "units",
        "units_left",
        "methods",
        "findings",
        "passive",
        "readback",
        "baseline",
        "started",
        "ended",
    ])
    .ascii_text()
    .args(&[
        ArgHint::flag("ref").value_name("REF"),
        ArgHint::flag("run").value_name("RUN"),
        ArgHint::positional("target").flow()
                .redact(Redaction::Filter).value_name("FILTER|URL|FLOW"),
        // bn-1fva: the record keeps ids of the check registry, the point
        // classes, `--macro-each` and `--fail-on` words; any other text of
        // these is its size.
        ArgHint::flag("checks").value_name("IDS").kept(Kept::CheckIds),
        // bn-3bhm: the second-order checks, opt-in.
        ArgHint::flag("stored"),
        // bn-283t: the end's wait for out-of-band callbacks.
        ArgHint::flag("oob_wait").value_name("SECS"),
        // bn-76hd: the window a callback counts in.
        ArgHint::flag("oob_window").value_name("SECS"),
        ArgHint::flag("profile").value_name("quick|standard|thorough")
            .words(&["quick", "standard", "thorough"]),
        ArgHint::flag("points").value_name("CLASSES").kept(Kept::WordList(POINT_CLASSES)),
        ArgHint::flag("methods").value_name("get|all").words(&["get", "all"]),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
        ArgHint::flag("sessions").value_name("NAMES"),
        ArgHint::flag("macro").value_name("NAME"),
        ArgHint::flag("step").value_name("N"),
        ArgHint::flag("macro_each").value_name("once|request").words(&["once", "request"]),
        ArgHint::flag("rate").value_name("PER_SEC"),
        ArgHint::flag("max_requests").value_name("N"),
        ArgHint::flag("max_time").value_name("SECS"),
        ArgHint::flag("fail_on").value_name("SEVERITY|new")
            .words(&["info", "low", "medium", "high", "critical", "new"]),
        // bn-3ba1: CI baselines.
        ArgHint::flag("baseline").value_name("NAME"),
        ArgHint::flag("allow_unevaluated").value_name("N"),
    ])
    .examples(&[
        Example::new(
            "What a scan of a site's history would test and cost",
            "teapot scan start https://app.example.test/ --dry-run",
        ),
        Example::new(
            "Scan it within 500 requests and wait; exit 3 on a high finding or an incomplete scan",
            "teapot scan start https://app.example.test/ --max-requests 500 --wait --fail-on high --yes",
        ),
        Example::new(
            "In CI: exit 3 on a new finding, an incomplete run or one not comparable with the baseline `main`",
            "teapot scan start --wait --baseline main --fail-on new --yes",
        ),
        Example::new(
            "One check at one captured flow's endpoint",
            "teapot scan start 412 --checks xss.reflected --yes",
        ),
        Example::new(
            "Every class at every endpoint of a filter, as alice",
            "teapot scan start 'host:app.example.test' --profile thorough --session alice --yes",
        ),
        Example::new(
            "Add the second-order checks: save a marker in each form and read it back from other pages",
            "teapot scan start 'host:app.example.test' --stored --methods all --yes",
        ),
        Example::new(
            "Run the passive checks over history (sends nothing)",
            "teapot scan start 'host:app.example.test' --passive --wait",
        ),
    ])
    .workflow(&[
        Example::new(
            "Browse the site through the proxy first",
            "teapot flows list 'host:app.example.test'",
        ),
        Example::new(
            "The plan and its cost",
            "teapot scan start https://app.example.test/ --dry-run --json",
        )
        .output(
            r#"{"scan":{"job":null,"state":"planned","stage":"planned","plan":{"endpoints":12,"points":61,"work":61,"requests":{"exact_if_silent":219,"at_most":2771},"units":500,"units_left":1000,...},"methods":{"points":7,"command":"teapot scan start https://app.example.test/ --methods all --yes"},...},"advice":[...]}"#,
        ),
        Example::new(
            "Run it and wait",
            "teapot scan start https://app.example.test/ --max-requests 500 --wait --fail-on high --yes --json",
        ),
        Example::new("Read what it found", "teapot findings list --job 9"),
    ]);

    /// Level 2 (`--yes` off a terminal) for every scan that sends: active
    /// payloads go to the target. A dry run sends nothing, and `--passive`
    /// alone reads history only: level 1.
    fn destructive(args: &ScanStartArgs) -> Destructive {
        let sends = args.active || !args.passive;
        if args.dry_run || !sends {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}

/// `teapot scan status`.
#[derive(Debug)]
pub struct ScanStatus;

impl Command for ScanStatus {
    type Args = ScanStatusArgs;
    type Output = ScanReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "scan.status",
        "Show a scan's progress or result",
        "scan",
    )
    .omit_empty()
    .about(
        "Shows one scan (the latest when no job id is given): its state and stage, the plan and its \
         estimate, the endpoints and how far each got, the probe stage's counts (silent points \
         skipped), requests sent and refused by reason, blocked hosts, units, the points skipped for \
         their method and the command that includes them, and the findings it reported by severity. \
         The request total is live. Work and probe counts are recorded as endpoints finish. A \
         running scan that has sent nothing for 30 seconds says what its requests wait on \
         (waiting). \
         At a terminal this shows a summary; use --json or --format text for the full record. It reads \
         the job's row and the scan's counters only, never the flows, so it is cheap to call often. \
         Works with or without a running engine (without one, a scan left running is shown as \
         interrupted).",
    )
    .columns(&[
        "job",
        "state",
        "reason",
        "stage",
        "complete",
        "incomplete",
        "session",
        "plan",
        "endpoints",
        "endpoints_omitted",
        "progress",
        "check_error_details",
        "check_errors_omitted",
        "probe",
        "sent",
        "blocked",
        "refused_by_reason",
        "not_tested",
        "refused_hosts",
        "refused_hosts_omitted",
        "blocked_hosts",
        "challenged_not_cleared",
        "challenged_not_cleared_omitted",
        "unreachable",
        "unreachable_omitted",
        "unreachable_targets",
        "unreachable_overflow",
        "waiting",
        "units",
        "methods",
        "findings",
        "passive",
        "started",
        "ended",
    ])
    .ascii_text()
    .args(&[ArgHint::positional("job").value_name("JOB")])
    .examples(&[
        Example::new("The latest scan", "teapot scan status"),
        Example::new("One scan, as JSON", "teapot scan status 9 --json"),
    ])
    .workflow(&[
        Example::new(
            "Start a scan",
            "teapot scan start https://app.example.test/ --yes",
        ),
        Example::new("Watch it", "teapot scan status --json").output(
            r#"{"scan":{"job":9,"state":"running","stage":"checking","progress":{"endpoints_done":4,"work_ran":17,...},"sent":143,...}}"#,
        ),
        Example::new("Stop it", "teapot scan stop"),
    ]);
}

/// `teapot scan stop`.
#[derive(Debug)]
pub struct ScanStop;

impl Command for ScanStop {
    type Args = ScanStopArgs;
    type Output = ScanReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "scan.stop",
        "Stop a running scan and show what ran and what did not",
        "scan",
    )
    .needs_engine("stops a scan that runs as a job in a running engine")
    .about(
        "Stops a running scan (the latest one when no job id is given): its requests in flight are \
         cut, every check run in progress is dropped, nothing more is sent, and the job ends \
         `stopped`. Waits up to 10 seconds for the end, then prints the scan as `scan status` does: \
         what ran (endpoints done, work items run, requests sent) and what did not. Only that scan \
         stops; `teapot stop` stops everything. It only narrows, so it asks for no confirmation. A \
         scan that already ended (with no job id: the latest one, none running) is a no-op, exit 0, advice `already-ended`, that says how it ended; `no-scan` (exit 1) is for a project that never ran one. Run it again later: findings are \
         matched by fingerprint, so nothing is reported twice. Needs a running engine.",
    )
    .mutating()
    .columns(&[
        "job",
        "state",
        "reason",
        "stage",
        "complete",
        "incomplete",
        "progress",
        "check_error_details",
        "check_errors_omitted",
        "sent",
        "units",
        "findings",
        "ended",
    ])
    .ascii_text()
    .args(&[ArgHint::positional("job").value_name("JOB")])
    .examples(&[
        Example::new("Stop the running scan", "teapot scan stop"),
        Example::new("Stop scan 9, as JSON", "teapot scan stop 9 --json"),
    ])
    .workflow(&[
        Example::new("Find it", "teapot scan status"),
        Example::new("Stop it", "teapot scan stop --json").output(
            r#"{"scan":{"job":9,"state":"stopped","reason":"operator","complete":false,"incomplete":"stopped",...}}"#,
        ),
        Example::new("Read what it found so far", "teapot findings list --job 9"),
    ]);
}
