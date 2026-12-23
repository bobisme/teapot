//! `jobs list` and `jobs stop <id>|--all`: types (plan 7.1, 7.2, 9.5).
//!
//! `list` (id, kind, state, started, elapsed, sent against the request
//! budget, refused, blocked, units, waiting, end reason; `--state`, `--kind`,
//! `--limit`, `--before`) works with no engine, from the store, and live
//! from the engine: both print the same columns. `stop` is mutating (audit
//! row; not locked: it halts originated traffic and only narrows); a
//! finished job is a no-op with advice; an unknown id exits 1 with the
//! nearest ids. Handlers: `teapot-engine::commands::jobs`.
//!
//! # What a job is here
//!
//! Every crawl, `authz compare`, `macros run` and `macros verify` is a job
//! with a row in the store (`teapot_store::jobs`); script jobs (`scripts run`)
//! share the id space, so `jobs stop` reaches them, but they leave no row
//! and are not listed. A job's `state` is `running` or one end state
//! (`completed`, `stopped`, `budget`, `refused-limit`, `pass-stop`, `failed`,
//! `interrupted`). A row an engine that died left `running` is shown as
//! `interrupted` with reason `engine-crashed`, never as running, with or
//! without an engine; the next engine start writes the same thing into the
//! store. `ending` is the short time between a job's last request and the
//! write of its end row.
//!
//! Owner: bn-19mi (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::commands::findings::RaceEvidenceGroup;
use crate::commands::flows_race::RaceFinding;
use crate::commands::requests::LookupAccounting;
use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction};

/// Rows `jobs list` shows when `--limit` is not given.
pub const DEFAULT_LIST_LIMIT: u32 = 50;
/// Most rows `--limit` accepts.
pub const MAX_LIST_LIMIT: u32 = 1000;
/// How long `jobs stop` waits for a job to end, in seconds.
pub const STOP_WAIT_SECS: u64 = 10;

/// `state` of a job that has not ended.
pub const RUNNING: &str = "running";
/// `state` of a job that has stopped sending and whose end row is being
/// written, or that a stop has cut and that has not ended yet.
pub const ENDING: &str = "ending";
/// `state` of a job an engine that died left running.
pub const INTERRUPTED: &str = "interrupted";

/// The states `jobs list --state` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StateFilter {
    /// Not ended: only with an engine, and only jobs it runs.
    Running,
    /// Did all its work.
    Completed,
    /// `teapot stop`, `jobs stop` or the engine stopping ended it.
    Stopped,
    /// Its request budget or its time budget ran out.
    Budget,
    /// It reached `[jobs] max-refused` refusals.
    RefusedLimit,
    /// A pass stop ended it.
    PassStop,
    /// It failed.
    Failed,
    /// The engine died while it ran.
    Interrupted,
}

impl StateFilter {
    /// The spelling in rows and on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Budget => "budget",
            Self::RefusedLimit => "refused-limit",
            Self::PassStop => "pass-stop",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }
}

const fn default_limit() -> u32 {
    DEFAULT_LIST_LIMIT
}

/// Arguments of `teapot jobs list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobsListArgs {
    /// Only jobs in this state.
    #[serde(default)]
    pub state: Option<StateFilter>,
    /// Only jobs of this kind (`crawl`, `authz-compare`, `macro-run`,
    /// `macro-verify`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Most rows, 1 to 1000.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Only jobs with an id below this: the next page, from the `more`
    /// advice of the call before (same filters).
    #[serde(default)]
    pub before: Option<u64>,
}

impl Default for JobsListArgs {
    fn default() -> Self {
        Self {
            state: None,
            kind: None,
            limit: DEFAULT_LIST_LIMIT,
            before: None,
        }
    }
}

/// One job, as `jobs list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobListed {
    /// The job's id. The same id `teapot stop --json` and `proxy status`
    /// show.
    pub id: u64,
    /// What it is: `crawl`, `authz-compare`, `macro-run`, `macro-verify`.
    /// Text from the store: escaped before it reaches a terminal.
    pub kind: String,
    /// `running`, `ending`, or the end state: `completed`, `stopped`,
    /// `budget`, `refused-limit`, `pass-stop`, `failed`, `interrupted`.
    pub state: String,
    /// When it started, RFC 3339.
    pub started: String,
    /// When it ended, RFC 3339; null while it runs, and for a job an engine
    /// that died left behind.
    pub ended: Option<String>,
    /// Seconds from start to end, or to now for a running job; null for a
    /// job an engine that died left behind (its end time is not known).
    pub elapsed_secs: Option<u64>,
    /// Requests sent.
    pub sent: u64,
    /// The request budget; null when the job has none.
    pub max_requests: Option<u64>,
    /// The time budget in seconds; null when the job has none.
    pub max_time_secs: Option<u64>,
    /// Requests refused (scope, pass): they cost no unit and no budget.
    pub refused: u64,
    /// Responses classed as blocked (a challenge).
    pub blocked: u64,
    /// Requests that failed.
    pub errors: u64,
    /// Units: the job's sends that count against a pass `requests` ceiling,
    /// whether or not the pass has one.
    pub units: u64,
    /// Requests admitted and not settled yet. Always 0 with no engine.
    pub waiting: u64,
    /// The session the job sends as, if any.
    pub session: Option<String>,
    /// Why it ended, as a stable word (`budget-requests`, `operator`, `caller-gone`,
    /// `pass-revoked`, `engine-crashed`, ...); null for a job that
    /// completed or is running.
    pub reason: Option<String>,
    /// True when `sent`, `refused`, `waiting` and the rest are the engine's
    /// live numbers; false when they are what the store holds (written every
    /// 100 requests while the job runs, and at its end).
    pub live: bool,
}

/// `teapot jobs list`.
#[derive(Debug)]
pub struct JobsList;

impl Command for JobsList {
    type Args = JobsListArgs;
    type Output = Vec<JobListed>;
    const SPEC: CommandSpec = CommandSpec::new(
        "jobs.list",
        "List jobs: what is running, what ended and how",
        "jobs",
    )
    .about(
        "Lists the project's jobs (crawls, authorization compares, macro runs and verifies), \
         newest first: id, kind, state, when it started, seconds elapsed, requests sent \
         against its request budget, refused, blocked, units (its sends that count against a \
         pass ceiling, ceiling or not), requests waiting, and \
         why it ended. With no engine it reads the store: finished jobs with their end state \
         and reason, and a job an engine that died left running is shown as `interrupted` \
         (reason `engine-crashed`), never as running. With an engine the same rows come with \
         live numbers for the running jobs (`live` is true for them). Bounded: `--limit` \
         (default 50, at most 1000) and a `more` line that names the command for the next \
         page. `--state` and `--kind` filter. Read-only; no credential is ever shown.",
    )
    .args(&[ArgHint::flag("limit").short('n')])
    .columns(&[
        "id",
        "kind",
        "state",
        "started",
        "elapsed_secs",
        "sent",
        "max_requests",
        "refused",
        "blocked",
        "units",
        "waiting",
        "reason",
    ])
    .ascii_text()
    .examples(&[
        Example::new("What jobs are there", "teapot jobs list"),
        Example::new("Only the running ones", "teapot jobs list --state running"),
        Example::new("Crawls that hit a budget", "teapot jobs list --kind crawl --state budget"),
        Example::new("As JSON for an agent", "teapot jobs list --json"),
    ])
    .workflow(&[
        Example::new("List the jobs", "teapot jobs list --json").output(
            r#"{"jobs":[{"id":3,"kind":"crawl","state":"running","started":"2026-11-21T10:00:00Z","ended":null,"elapsed_secs":42,"sent":120,"max_requests":500,"max_time_secs":600,"refused":4,"blocked":0,"errors":1,"units":120,"waiting":2,"session":null,"reason":null,"live":true}],"advice":[...]}"#,
        ),
        Example::new("Stop a running one", "teapot jobs stop 3"),
    ]);
}

/// Arguments of `teapot jobs lookup REF`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobsLookupArgs {
    /// The caller reference given to the job's `--ref`.
    #[serde(rename = "ref")]
    pub reference: String,
}

/// A referenced job and its verified Hallpass accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobLookup {
    /// The caller's reference.
    #[serde(rename = "ref")]
    pub reference: String,
    /// The stored job id.
    pub job: u64,
    /// `scan`, `fuzz`, `crawl`, `authz-compare` or `race`.
    pub kind: String,
    /// The job's state.
    pub state: String,
    /// Stable end reason, when any.
    pub reason: Option<String>,
    /// Requests the job sent.
    pub sent: u64,
    /// What Hallpass charged, verified from its receipts now.
    pub accounting: LookupAccounting,
}

/// `teapot jobs lookup REF`.
#[derive(Debug)]
pub struct JobsLookup;

impl Command for JobsLookup {
    type Args = JobsLookupArgs;
    type Output = JobLookup;
    const SPEC: CommandSpec = CommandSpec::new(
        "jobs.lookup",
        "Look up a referenced job and verify what Hallpass charged it",
        "lookup",
    )
    .about(
        "Reads the job row and Hallpass receipts without sending anything. `accounting` \
         lists one derived reference per originated request and reports `charged` only \
         from matching ledger receipts, `used` from the ended job's final counters, and \
         `unused`. It is established only when the job ended and every recorded debit \
         occurs exactly once with the same sequence, digest and amount, with no \
         unrecorded debit found. A running, interrupted or damaged record says \
         `established: false` and names why; never infer cost from pass totals.",
    )
    .args(&[ArgHint::positional("ref")
        .redact(Redaction::Kept)
        .value_name("REF")])
    .facts_as_lines()
    .examples(&[Example::new(
        "The verified accounting fields and stable failure reasons",
        "teapot jobs lookup --help",
    )])
    .workflow(&[Example::new(
        "Verify a referenced job after it ends",
        "teapot jobs lookup nightly-scan --json",
    )]);
}

/// Arguments of `teapot jobs show ID`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobsShowArgs {
    /// The job to read, from `jobs list`.
    pub id: u64,
}

/// What a race job's stored result holds. A field an older record did not
/// keep is null, never zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredRace {
    /// Requests the race sent, when recorded.
    pub requested: Option<u64>,
    /// Requests released, when recorded.
    pub released: Option<u64>,
    /// Outcomes that counted as successes, when recorded.
    pub successes: Option<u64>,
    /// Time between the first and last release in nanoseconds; null when not
    /// measured or not recorded.
    pub release_spread_ns: Option<u64>,
    /// Outcomes grouped by state, status, length and success; null when the
    /// record kept none.
    pub groups: Option<Vec<RaceEvidenceGroup>>,
    /// The finding the race recorded, if any.
    pub finding: Option<RaceFinding>,
}

/// Names a `params-discover` job's stored result lists at most; the whole
/// count is `found_total`.
pub const MAX_STORED_FOUND: usize = 32;

/// One name a `params-discover` job found, as its stored result keeps it
/// (a name and where, never a value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredFound {
    /// `query`, `body`, `header` or `cookie`.
    pub class: String,
    /// The name. Text from the target: escaped before it reaches a terminal.
    pub name: String,
    /// The lead that records it (`teapot leads show ID`); null when no lead
    /// was raised (a limit, or a name that cannot be shown).
    pub lead: Option<u64>,
    /// Why no lead was raised (`shape-incomplete`, `text-changed`,
    /// `lead-cap`, `write-failed`); null when there is one.
    #[serde(default)]
    pub not_raised: Option<String>,
}

/// Names a `params-discover` job could not judge or claim, by reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredInconclusive {
    /// `query`, `body`, `header` or `cookie`.
    pub class: String,
    /// Why (`interaction`, `max-depth`, `unconfirmed`, `unstable-baseline`,
    /// `challenged`, or the reason the run ended).
    pub reason: String,
    /// How many names. None of them is a discovered parameter.
    pub count: u64,
}

/// What a `params-discover` job's stored result holds. A field an
/// older record did not keep is null, never zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredDiscovery {
    /// The reference flow.
    pub flow: Option<u64>,
    /// `completed`, or why the run ended early.
    pub end: Option<String>,
    /// Requests the run sent.
    pub sent: Option<u64>,
    /// Names found, whole count (`found` lists at most 32).
    pub found_total: Option<u64>,
    /// The names found, in the order found, at most 32.
    pub found: Vec<StoredFound>,
    /// Names not judged or not claimed, by class and reason. Never
    /// discovered parameters.
    pub inconclusive: Vec<StoredInconclusive>,
    /// Leads raised or updated by the run, whole count.
    pub leads_total: Option<u64>,
}

/// One job, with what its stored result holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobShown {
    /// The job's id.
    pub id: u64,
    /// Its kind. Text from the store: escaped before it reaches a terminal.
    pub kind: String,
    /// Its state, as `jobs list` shows it.
    pub state: String,
    /// The stored result of a `race` job; null for another kind and for a
    /// race job that has not ended or kept no result.
    pub race: Option<StoredRace>,
    /// The stored result of a `params-discover` job: the names found with
    /// their lead ids, and the names that were not judged, by reason; null
    /// for another kind and for a job that has not ended or kept no result.
    pub discovery: Option<StoredDiscovery>,
}

/// `teapot jobs show`.
#[derive(Debug)]
pub struct JobsShow;

impl Command for JobsShow {
    type Args = JobsShowArgs;
    type Output = JobShown;
    const SPEC: CommandSpec = CommandSpec::new(
        "jobs.show",
        "Read what a finished job stored (a race's outcome groups and timing)",
        "job",
    )
    .about(
        "Reads one job from the store without sending anything. For a `race` job that has \
         ended, `race` holds the recorded release counts, the release span and the outcome \
         groups (state, status, body length, success, count), also when the race recorded no \
         finding. A record that did not keep a field shows null for it, not zero. For a \
         `params-discover` job that has ended, `discovery` holds the names it found with the \
         lead that records each (`teapot leads show ID`), and the names it could not judge or \
         claim, by reason: only a name that was isolated and confirmed is a discovered \
         parameter. Other kinds have `race` and `discovery` null: use their own status \
         command. An id that no job has exits 1 and names the nearest ids. Works with or \
         without a running engine.",
    )
    .offline()
    .facts_as_lines()
    .ascii_text()
    .args(&[ArgHint::positional("id").value_name("ID")])
    .examples(&[
        Example::new("Read a race job", "teapot jobs show 9 --json"),
        Example::new(
            "Read what a parameter discovery found and the leads that record it",
            "teapot jobs show 12 --json",
        ),
    ])
    .workflow(&[
        Example::new("Find the race job", "teapot jobs list --kind race"),
        Example::new("Read its stored outcome groups", "teapot jobs show 9"),
    ]);
}

/// Arguments of `teapot jobs stop`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct JobsStopArgs {
    /// The job to stop, from `jobs list`.
    #[serde(default)]
    pub id: Option<u64>,
    /// Stop every running job.
    #[serde(default)]
    pub all: bool,
}

/// One job a `jobs stop` looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobStopped {
    /// The job.
    pub id: u64,
    /// Its kind (`script` for a script job, which has no row). Text from
    /// the store: escaped before it reaches a terminal.
    pub kind: String,
    /// What the job is now: its end state (`stopped`, or another when
    /// something else ended it first), `ending` when the stop was sent and
    /// the job had not ended when the wait did, or the end state it already
    /// had.
    pub state: String,
    /// Why it ended, as a stable word (`operator`); null while it ends.
    pub reason: Option<String>,
    /// True when this command stopped it, or cut what was left of a job whose
    /// request budget, refusal cap or window had already ended it; false when
    /// an earlier end or stop had cut it.
    pub stopped_now: bool,
    /// True when the job row or the script's lifetime confirms it has ended.
    pub ended: bool,
    /// Requests it had sent.
    pub sent: u64,
}

/// What `jobs stop` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobsStopped {
    /// Whether an engine runs for the project. With none, no job is running.
    pub engine_running: bool,
    /// The most seconds the command waits for a job to end.
    pub wait_secs: u64,
    /// The jobs: the one asked for, or every running one with `--all`.
    pub jobs: Vec<JobStopped>,
}

/// `teapot jobs stop`.
#[derive(Debug)]
pub struct JobsStop;

impl Command for JobsStop {
    type Args = JobsStopArgs;
    type Output = JobsStopped;
    const SPEC: CommandSpec = CommandSpec::new(
        "jobs.stop",
        "Stop one job, or every job, and wait for it to end",
        "stopped",
    )
    .about(
        "Stops a running job: its requests in flight are cut before their next byte, no \
         further request is admitted, and the job ends `stopped` with reason `operator`. The \
         command returns when the job has ended, or after at most 10 seconds: then the job's \
         `state` is `ending` and `ended` is false (it is cut and ends at its next step; look \
         at `teapot jobs list`). Only that job stops: relayed traffic, other jobs and \
         `teapot stop` are not touched; use --all for every running job. A job that its request \
         budget, refusal cap or window ended keeps that end; a stop while its last requests are \
         open cuts them and says so (advice `end-kept`). It only narrows, so \
         it asks for no confirmation and is allowed while the policy is locked. Idempotent: a \
         job that already ended is a no-op that exits 0 and says how it ended, and with no \
         engine running no job is running, which it says too. An id that no job has exits 1 \
         and names the nearest ids. Recorded in the audit log. Works with or without a \
         running engine.",
    )
    .mutating()
    .offline()
    .rows_field("jobs")
    .columns(&["id", "kind", "state", "reason", "stopped_now", "ended", "sent"])
    .ascii_text()
    .bool_words(&[
        ("stopped_now", "stopped-now", "-"),
        ("ended", "ended", "still-ending"),
    ])
    .args(&[ArgHint::positional("id").value_name("ID")])
    .examples(&[
        Example::new("Stop a job", "teapot jobs stop 3"),
        Example::new("Stop every running job", "teapot jobs stop --all"),
        Example::new("As JSON for an agent", "teapot jobs stop 3 --json"),
    ])
    .workflow(&[
        Example::new("Find the job", "teapot jobs list --state running"),
        Example::new("Stop it", "teapot jobs stop 3 --json").output(
            r#"{"stopped":{"engine_running":true,"wait_secs":10,"jobs":[{"id":3,"kind":"crawl","state":"stopped","reason":"operator","stopped_now":true,"ended":true,"sent":120}]},"advice":[...]}"#,
        ),
        Example::new("Look again", "teapot jobs list"),
    ]);
}
