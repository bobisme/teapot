//! Jobs (plan 5.4, 6.6, 7.2, 9.5): the one API every job uses: the crawl,
//! `authz compare`, `macros run` and `macros verify` in M4; scan and fuzz in
//! M5.
//!
//! `Jobs::start(cx, spec) -> JobHandle` checks the window and the stop
//! latch, takes a `JobId` from `crate::lua::next_job_id` (the one counter;
//! Lua jobs share it, so job-scoped stops never collide: lead, bn-2ci),
//! opens a child region, records the job row (`teapot_store::jobs`) and
//! gives the job `admit()` for each request (a host the job stopped, request
//! budget, time budget, stop, window, then its turn in the per-host limiter
//! every job shares: `lanes`) plus counters. Refusals cost no unit and no request budget
//! and end the job at `[jobs] max-refused`. `JobHandle::finish(result)`
//! writes the end state. `start` returns once the start row is readable
//! (at most [`START_ROW_WAIT`], else `NotRecorded` and nothing ran); a
//! command that awaited its job calls [`Jobs::end_written`] before it
//! answers, so the end row is readable too (bn-2tqj). Job I/O runs in the job's region; `stop_job`
//! cancels it; completions of a cancelled job are dropped by id. A `JobPlan`
//! gives the `--dry-run` estimate beside the pass ceiling left.
//!
//! # A job, start to end
//!
//! ```no_run
//! use teapot_engine::jobs::{AdmitError, JobSpec, Jobs, RequestTarget};
//! # async fn send_one(_: &asupersync::Cx, _: &teapot_engine::stop::Ticket, _: &str) -> Result<Option<teapot_engine::challenge::Blocked>, String> { Ok(None) }
//! # fn scope_refusal(_: &str) -> Option<&'static str> { None }
//! # async fn example(jobs: &Jobs, cx: &asupersync::Cx) -> Result<(), Box<dyn std::error::Error>> {
//! let urls = ["https://app.example/", "https://cdn.other.example/x.js"];
//! // `--dry-run`: the estimate beside the pass ceiling left.
//! let plan = jobs.plan(urls.len() as u64, Some(100));
//! # let _ = plan;
//! // Start: refused (exit 4) outside the window or under a pass stop.
//! let job = jobs
//!     .start(cx, JobSpec::new("crawl", serde_json::json!({"max_requests": 100})).max_requests(100))
//!     .await?;
//! for url in urls {
//!     // One admission per request: budgets, stop, window, then the host's
//!     // turn (rate, concurrency). `Skipped`: the job stopped work on that
//!     // host (`host-blocked`), go on with the next; `Ended`: the job is over
//!     // (budget, refused-limit, stopped, pass-stop).
//!     let target = RequestTarget::new("https", "app.example", 443);
//!     let admission = match job.admit(cx, format!("crawl {url}"), &target).await {
//!         Ok(admission) => admission,
//!         Err(AdmitError::Skipped(_)) => continue,
//!         Err(AdmitError::Ended(_)) => break,
//!     };
//!     // Refused by the scope or the pass: no unit, no request budget.
//!     if let Some(reason) = scope_refusal(url) {
//!         admission.refused(reason, url);
//!         continue;
//!     }
//!     // Draw the unit in the job, so an exhausted ceiling stops this job.
//!     let mut units = jobs.allocator().reserve(cx, job.draw()).await?;
//!     units.use_one()?;
//!     // Send under the admission's ticket (`check` before each write,
//!     // every wait inside `cut`), so `teapot stop` and `jobs stop` cut it.
//!     match send_one(cx, admission.ticket(), url).await {
//!         // Report every result's blocked verdict (`Hop::blocked`, or
//!         // `SendError::blocked()` when nothing was written): three in a
//!         // row from one host stop work on it.
//!         Ok(blocked) => {
//!             admission.sent();
//!             job.record_block(&target.host, blocked.as_ref());
//!         }
//!         Err(_) => {
//!             admission.sent();
//!             job.error();
//!         }
//!     }
//! }
//! // The end: `completed`, unless a budget, a stop or the refusal cap
//! // ended it first. The row gets the state, the counters and the result
//! // (with the refused requests listed).
//! let outcome = job.finish(serde_json::json!({"pages": 1}));
//! println!("{} {}", outcome.id, outcome.state);
//! # Ok(()) }
//! ```
//!
//! A sender that goes through the replay client (`SessionSend`) admits per
//! request here too, and puts the job on its `Send` (`job: Some(job.id())`):
//! the replay client then admits its own ticket in the job and draws its
//! unit with `Draw::in_job`, so `admission.ticket()` is only held. Call
//! `sent()` once the request was written, `refused()` when a check refused
//! it; dropping an admission frees its slot and counts nothing.
//!
//! # The per-host limiter and blocked hosts
//!
//! `admit()` checks the job's own limits and the gate first (a refused
//! request takes no turn), then waits for the host's turn in [`lanes`]: the
//! one limiter every job shares (`[jobs] rate`, `concurrency`,
//! `max-concurrency`; a job may ask for less with [`JobSpec::rate`] and
//! [`JobSpec::concurrency`]). The wait is inside the request's ticket, so a
//! stop or the time budget ends it at once with [`AdmitError::Ended`], and
//! waiting time counts toward `max-time-secs`. The [`Admission`] holds the
//! host's concurrency slot until it is settled or dropped; a turn not used
//! (refused, dropped) is given back. `proxy status` shows how many requests
//! of each job wait, and on which hosts.
//!
//! A request that finds the request budget full of requests admitted and
//! not yet settled waits for one of them to settle (bn-9zzik) instead of
//! ending the job: one may still be given back, and one waiting for its
//! turn must not be cut by the end. So a job with budget N and more work
//! sends exactly N. Only a caller holding no admission of the job waits; a
//! nested request or a timing-lane probe ends the job at a full budget.
//!
//! Each job counts blocked responses per host (`challenge::HostBlocks`,
//! `[challenge] host-limit`, default 3 in a row). A sender reports every
//! result with [`JobRef::record_block`]; once a host is stopped, `admit()`
//! to it returns [`AdmitError::Skipped`] (reason `host-blocked`): no unit,
//! no request budget, not a refusal toward `max-refused`, and the job goes
//! on with other hosts. The job's result lists the stopped hosts
//! (`hosts_stopped`, at most [`HOSTS_STOPPED_LISTED`]) and the requests
//! skipped (`skipped_host_blocked`). A request that was waiting for its
//! turn when the host stopped is skipped too (bn-cke4). A challenged answer
//! that the job's running clearance solve will settle (the same request
//! parameters, so a waiter of that solve) is not reported here: the session
//! sender attaches it to that solve
//! (`clearance::jobs::CoalescingSolver::attach`). The one retry of a solve
//! that recorded a clearance is admitted past a count stop
//! ([`JobRef::admit_cleared_retry`]), never past any other. So are
//! (bn-14ag) the solve browser's own requests to the host of the job's
//! running solve: the engine marks the reference the solve's listener
//! admits them with ([`JobRef::in_clearance_solve`]), and that mark, never
//! a host, header or URL, is what lets them past. The solve's own budget
//! bounds them (`docs/limits.md`).
//!
//! # Work a job runs elsewhere carries its id
//!
//! [`JobHandle`] is the job's one owner (it ends it). Work the job runs on
//! another task or thread takes a [`JobRef`] ([`JobHandle::job_ref`]:
//! `Clone + Send + Sync`) to admit requests against the same budgets. Any
//! work a job starts elsewhere (a Lua coroutine, a macro run inside a
//! crawl, a replay-client send) **must** carry the job's [`JobId`] (`Copy`,
//! one `u64`): `Work::in_job(id)` on its tickets (or [`JobRef::work`]),
//! `Send::job = Some(id)` on the replay client, `Draw::in_job(id)` (or
//! [`JobRef::draw`]) on the allocator. That is how
//! `StopController::stop_job`, `jobs stop` and the time budget reach it; work
//! without the id is not stopped with the job.
//!
//! # Stops and ends
//!
//! The job holds a ticket of kind `job` for its life (as Lua jobs do,
//! bn-pba0). Whatever stop reaches it sets the end state and cancels the
//! region: `teapot stop` and `jobs stop` ([`Jobs::stop_job`]) give
//! `stopped`; a pass stop, the window's self-stop and an exhausted ceiling
//! give `pass-stop`; the time budget gives `budget` (a timer in the region
//! issues the job-scoped `job-budget` stop at the deadline, which cuts the
//! requests in flight). The request budget and the refusal cap end the job
//! at its next `admit()` and cut nothing in flight, as does a window too
//! short for one more request. The first end wins. After such a soft end a
//! stop still cuts the admitted requests that are left (bn-2yj11); the job
//! keeps its first end.
//! Engine teardown ([`Jobs::shutdown`]) ends every job `stopped` and writes
//! its row; a handle dropped without `finish` writes its row too (`failed`
//! unless a stop or budget ended it), so a job cancelled with its region
//! still gets its end.
//!
//! # Where the region lives
//!
//! The region is a child of the `cx` given to [`Jobs::start`]. A job that
//! outlives its command (`crawl start` returns at once) starts from a task
//! spawned on the engine runtime (`EngineCtx::tasks`), not from the
//! control connection's task. Tasks spawned with [`JobHandle::spawn`] run
//! in the region.
//!
//! Owner: bn-1woy (this file, `record.rs`, `region.rs`, `budget.rs`);
//! `lanes.rs` and the blocked-host wiring bn-32mb.
//! `listener.rs` (the per-job proxy listener) is bn-241n's. M4,
//! notes/m4-layout.md.

pub mod backend_refusals;
pub mod boundary;
pub mod budget;
pub mod lanes;
pub mod listener;
pub mod record;
pub mod region;
pub mod streaks;
pub mod unreachable;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use crate::text::stamp;
use asupersync::Cx;
use asupersync::runtime::TaskHandle;
use asupersync::sync::{Notified, Notify};
use serde::Serialize;
use serde_json::{Value, json};
use teapot_api::registry::{Advice, AdviceLevel, ArgClass, CommandLine, ErrorClass, Failure};
use teapot_core::redact::EVIDENCE_VERSION;
use teapot_store::config::jobs::JobLimits;
use teapot_store::jobs::{JobCharge, JobEnd, NewJob, PassRef};
use teapot_store::send_refs::Accounting;
use time::OffsetDateTime;

pub use boundary::{FormApproval, StateBoundary, WireBody, WireRequest};
pub use budget::{Account, Budget, Exhausted, JobPlan, RefusedRequest};
pub use lanes::{
    Exclusive, GroupError, HostHold, HostKey, JobLane, JobWaiting, LaneError, LaneLapsed,
    LaneLimits, LaneSlot, Lanes, LanesStatus, ProbeError, TimingLane, WaitTag,
};
pub use record::{JobRecords, MemoryRecords, RecordOp, RowAck, WriterRecords};
pub use region::{JobRegion, RegionError};
pub use teapot_store::jobs::{JobCounters, JobState};

use crate::allocator::{Allocator, ChargeLog, Dedicated, DedicatedCharge, Draw, UnitSource};
use crate::challenge::{Blocked, HostBlocks, HostStop, HostVerdict};
use crate::clock::SharedClock;
use crate::gate::Gate;
use crate::gate::scope::ScopeSnapshot;
use crate::gate::window::{Refused, Window};
use crate::stop::{
    Interruption, JobId, StopController, StopReason, StopRecord, Ticket, Work, WorkKind,
};

/// Counted events between two writes of a running job's counters.
pub const COUNTERS_EVERY: u64 = 100;
/// The job's `units` for one sent request.
///
/// bn-2umc, one rule in every job report: `units` is the number of sends the job made that count against
/// a pass `requests` ceiling, whether or not the pass has one; only
/// `units_left` depends on the ceiling (null without one).
pub const UNITS_PER_SEND: u64 = 1;
/// How long engine teardown waits for the job rows to be written.
pub const FLUSH_AT_STOP: Duration = Duration::from_secs(5);
/// How long [`Jobs::start`] waits for the job's start row to be written
/// before the start fails `NotRecorded` (bn-2tqj).
pub const START_ROW_WAIT: Duration = Duration::from_secs(5);
/// How long [`Jobs::end_written`] waits for a job's end row before the
/// command answers anyway, with [`JOB_ROW_LATE`].
pub const END_ROW_WAIT: Duration = Duration::from_secs(5);
/// The warning of a command whose job's end row was not written in time.
pub const JOB_ROW_LATE: &str = "job-row-late";
/// The warning of a command whose job's end row could not be written.
pub const JOB_ROW_UNWRITTEN: &str = "job-row-unwritten";
/// The end acknowledgements kept for [`Jobs::end_written`] once settled
/// with an error (the written ones are dropped as soon as they are).
const END_ROWS_KEPT: usize = 256;
/// Most stopped hosts listed in a job's result (`hosts_stopped`).
pub const HOSTS_STOPPED_LISTED: usize = 100;
/// Most automatic backend notices retained for one job and its command
/// result. The switcher itself is bounded too; this keeps a broad crawl's
/// report bounded independently.
pub const CHALLENGE_NOTICES_LISTED: usize = 100;
/// The reason code of a send that could not connect (`replay::Outcome`).
pub const CONNECT_FAILED: &str = "connect-failed";
/// The reason of a request skipped because its job stopped work on the host.
pub const HOST_BLOCKED: &str = "host-blocked";

/// What [`Jobs`] is built from (engine start-up, or a lab test).
#[derive(Debug, Clone)]
pub struct JobsParts {
    /// The stop path.
    pub stop: StopController,
    /// The window checks (over the same stop path).
    pub window: Window,
    /// The request allocator.
    pub allocator: Allocator,
    /// The engine clock.
    pub clock: SharedClock,
    /// The gate, for the pass in force.
    pub gate: Gate,
    /// The scope in force, snapshotted on each job's row.
    pub scope: ScopeSnapshot,
    /// The engine instance (`jobs.instance`).
    pub instance: String,
    /// `[jobs]`.
    pub limits: JobLimits,
    /// Where rows go.
    pub records: Arc<dyn JobRecords>,
    /// `[challenge] host-limit`: blocked responses in a row from one host
    /// that stop a job's work on it.
    pub challenge_host_limit: u32,
    /// Whether `[challenge] solve` permits contained job solves.
    pub challenge_solve: bool,
}

/// The job kind of a clearance solve.
pub const CLEARANCE_SOLVE_KIND: &str = teapot_core::flow::Origin::ClearanceSolve.as_str();

/// What a command asks for when it starts a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    /// `crawl`, `authz-compare`, `macro-run`, `macro-verify`, ...
    pub kind: String,
    /// The command's settings after defaults (a JSON object, no secret
    /// values): stored on the row.
    pub settings: Value,
    /// The session it sends as, if any.
    pub session: Option<String>,
    /// `--max-requests`; `None`: `[jobs] max-requests`.
    pub max_requests: Option<u64>,
    /// `--max-time`; `None`: `[jobs] max-time-secs`.
    pub max_time: Option<Duration>,
    /// `--rate`: requests a second per host, at most `[jobs] rate`.
    pub rate: Option<u32>,
    /// `--concurrency`: requests at once per host, at most
    /// `[jobs] concurrency`.
    pub concurrency: Option<u32>,
    /// An optional caller reference and the project id that namespaces its
    /// Hallpass references.
    pub reference: Option<JobReference>,
    /// Optional caller grouping key, valid only with [`Self::reference`].
    pub run: Option<String>,
    /// Whether this job explicitly permits a contained challenge solve.
    pub challenge_solve: bool,
    /// Whether a challenge solve should show its Chromium window.
    pub challenge_headed: bool,
}

/// A caller-attributed job reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobReference {
    /// The project's stable random id.
    pub project: String,
    /// The caller's opaque reference.
    pub reference: String,
}

impl JobSpec {
    /// A job of `kind` with `settings` and the default budgets.
    #[must_use]
    pub fn new(kind: impl Into<String>, settings: Value) -> Self {
        Self {
            kind: kind.into(),
            settings,
            session: None,
            max_requests: None,
            max_time: None,
            rate: None,
            concurrency: None,
            reference: None,
            run: None,
            challenge_solve: false,
            challenge_headed: false,
        }
    }

    /// A lower rate per host than `[jobs] rate` (`--rate`).
    #[must_use]
    pub const fn rate(mut self, per_second: u32) -> Self {
        self.rate = Some(per_second);
        self
    }

    /// A lower concurrency per host than `[jobs] concurrency`
    /// (`--concurrency`).
    #[must_use]
    pub const fn concurrency(mut self, at_once: u32) -> Self {
        self.concurrency = Some(at_once);
        self
    }

    /// The request budget (`--max-requests`).
    #[must_use]
    pub const fn max_requests(mut self, n: u64) -> Self {
        self.max_requests = Some(n);
        self
    }

    /// The time budget (`--max-time`).
    #[must_use]
    pub const fn max_time(mut self, d: Duration) -> Self {
        self.max_time = Some(d);
        self
    }

    /// The session it sends as.
    #[must_use]
    pub fn session(mut self, name: impl Into<String>) -> Self {
        self.session = Some(name.into());
        self
    }

    /// Attribute every originated request of this job to `reference`.
    #[must_use]
    pub fn reference(mut self, project: impl Into<String>, reference: impl Into<String>) -> Self {
        self.reference = Some(JobReference {
            project: project.into(),
            reference: reference.into(),
        });
        self
    }

    /// Group this referenced job in the current snapshot named `run`.
    #[must_use]
    pub fn run(mut self, run: impl Into<String>) -> Self {
        self.run = Some(run.into());
        self
    }

    /// Explicitly permit contained browser clearance solving for this job.
    #[must_use]
    pub const fn solve(mut self) -> Self {
        self.challenge_solve = true;
        self
    }

    /// Disable contained browser clearance solving for this job.
    #[must_use]
    pub const fn no_solve(mut self) -> Self {
        self.challenge_solve = false;
        self
    }

    /// Show the browser window if this job needs a clearance solve.
    #[must_use]
    pub const fn headed_solve(mut self, headed: bool) -> Self {
        self.challenge_headed = headed;
        self
    }
}

/// A job could not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    /// The window does not cover a request, or a pass stop is latched
    /// (exit 4).
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The row cannot be written: capture is not running, or the writer
    /// refused the row (`capture-not-running`).
    #[error("{0}")]
    NotRecorded(String),
    /// Capture runs but the row was not written within [`START_ROW_WAIT`]
    /// (`job-not-recorded`, bn-slr6): nothing was sent; `teapot doctor`
    /// says what is slow.
    #[error("{0}")]
    RowLate(String),
    /// The runtime refused the job's region.
    #[error("the job's region could not be opened: {0}")]
    Region(String),
    /// The job asked for a higher rate or concurrency than `[jobs]` allows
    /// (exit 1).
    #[error(transparent)]
    Lane(#[from] LaneError),
    /// A previous job in this project already owns the caller reference.
    #[error("job reference `{0}` is already in use; nothing was sent")]
    ReferenceInUse(String),
    /// The caller reference is outside the shared reference grammar.
    #[error("{0}")]
    InvalidReference(String),
    /// The caller run is outside the shared reference grammar.
    #[error("{0}")]
    InvalidRun(String),
    /// A run cannot be made durable without a referenced row.
    #[error("--run groups durable referenced operations and therefore requires --ref")]
    RunRequiresReference,
}

impl Failure for StartError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Refused(e) => e.class(),
            Self::NotRecorded(_) | Self::RowLate(_) | Self::Region(_) => ErrorClass::System,
            Self::Lane(_)
            | Self::InvalidReference(_)
            | Self::InvalidRun(_)
            | Self::RunRequiresReference => ErrorClass::Usage,
            Self::ReferenceInUse(_) => ErrorClass::Refused,
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::Refused(e) => e.reason(),
            Self::NotRecorded(_) => "capture-not-running",
            Self::RowLate(_) => "job-not-recorded",
            Self::Region(_) => "job-region",
            Self::Lane(e) => e.reason(),
            Self::ReferenceInUse(_) => "ref-in-use",
            Self::InvalidReference(_) => "invalid-ref",
            Self::InvalidRun(_) => "invalid-run",
            Self::RunRequiresReference => "run-requires-ref",
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::Refused(e) => e.fix(),
            Self::NotRecorded(_) => Some(CommandLine::fixed("teapot proxy capture resume")),
            Self::RowLate(_) => Some(CommandLine::fixed("teapot doctor")),
            Self::Region(_) => None,
            Self::Lane(e) => Some(e.fix()),
            Self::ReferenceInUse(reference) => Some(CommandLine::with_classed(
                "teapot jobs lookup {}",
                &[(ArgClass::Filter, reference)],
            )),
            Self::InvalidReference(_) | Self::InvalidRun(_) => Some(CommandLine::fixed(
                "use 1 to 128 bytes of A-Z a-z 0-9 . _ : -",
            )),
            Self::RunRequiresReference => {
                Some(CommandLine::fixed("add --ref REF, or remove --run"))
            }
        }
    }
}

/// `admit()` did not admit the request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdmitError {
    /// The job is over: stop sending and call [`JobHandle::finish`].
    #[error(transparent)]
    Ended(#[from] JobEnded),
    /// This request is skipped (`host-blocked`); the job goes on.
    #[error(transparent)]
    Skipped(#[from] Skipped),
}

impl AdmitError {
    /// The end, when the job is over.
    #[must_use]
    pub const fn ended(&self) -> Option<&JobEnded> {
        match self {
            Self::Ended(e) => Some(e),
            Self::Skipped(_) => None,
        }
    }
}

/// A request skipped because the job stopped work on its host: it costs no
/// unit and no request budget and is not a refusal toward `max-refused`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Skipped {
    /// The canonical host.
    pub host: String,
    /// [`HOST_BLOCKED`].
    pub reason: &'static str,
    /// In words.
    pub message: String,
}

/// `admit()` refused: the job is over. Stop sending and call
/// [`JobHandle::finish`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("job {id} has ended ({state}, {reason}); {message}")]
pub struct JobEnded {
    /// The job.
    pub id: u64,
    /// Its end state.
    pub state: JobState,
    /// The stable reason (`budget-requests`, `operator`, `pass-revoked`, ...).
    pub reason: String,
    /// In words.
    pub message: String,
}

/// How a job ended, as [`JobHandle::finish`] returns it and the row has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobOutcome {
    /// The job.
    pub id: u64,
    /// Its kind.
    pub kind: String,
    /// The end state.
    pub state: JobState,
    /// The stable reason, if it did not complete.
    pub reason: Option<String>,
    /// The final counters.
    pub counters: JobCounters,
    /// The result as stored.
    pub result: Value,
}

/// Whether a job's end row is readable ([`Jobs::end_written`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndRow {
    /// It is in the store.
    Written,
    /// It was not written within [`END_ROW_WAIT`] (still queued).
    Late,
    /// It could not be written (why).
    Unwritten(String),
}

impl EndRow {
    /// The warning a command answers with, when the row is not readable:
    /// [`JOB_ROW_LATE`] or [`JOB_ROW_UNWRITTEN`].
    #[must_use]
    pub fn advice(&self, id: u64) -> Option<Advice> {
        let (code, words) = match self {
            Self::Written => return None,
            Self::Late => (
                JOB_ROW_LATE,
                format!(
                    "job {id}'s end row was not written within {} s: `teapot jobs list` may show it running for a moment",
                    END_ROW_WAIT.as_secs()
                ),
            ),
            Self::Unwritten(why) => (
                JOB_ROW_UNWRITTEN,
                format!(
                    "job {id}'s end row could not be written ({why}); `teapot jobs list` will not show how it ended"
                ),
            ),
        };
        Some(Advice::new(AdviceLevel::Warn, code, words))
    }
}

/// One running job in `proxy status --json` (`health.jobs.active`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveJob {
    /// The job's id (the same id `teapot stop --json` shows).
    pub id: u64,
    /// Its kind.
    pub kind: String,
    /// When it started.
    pub started_at: String,
    /// Its counters.
    pub counters: JobCounters,
    /// Requests admitted and not settled yet.
    pub in_flight: u64,
    /// Its budgets.
    pub budget: Budget,
    /// The end state once something ended it and it has not finished yet.
    pub ending: Option<JobState>,
    /// What it asked of each host (rate, concurrency).
    pub lane: JobLane,
    /// Its requests waiting for a host's turn, and on which hosts: why a
    /// crawl is slow.
    pub waiting: JobWaiting,
    /// Hosts it stopped work on (blocked responses in a row).
    pub hosts_stopped: u64,
    /// Its proxy listeners while they are open (bn-241n); the browser's own
    /// requests they refused are `counters.own_traffic_refused`.
    pub listeners: Vec<JobListenerStatus>,
}

/// One open job listener in `proxy status` (bn-241n).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobListenerStatus {
    /// Its address (the browser's `--proxy-server`).
    pub address: String,
    /// Connections being served now.
    pub connections_open: u64,
}

/// The jobs for `proxy status --json` (`health.jobs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobsStatus {
    /// Jobs running now, by id.
    pub active: Vec<ActiveJob>,
    /// The per-host limiter every job shares.
    pub lanes: LanesStatus,
    /// Jobs this engine started.
    pub started: u64,
    /// Jobs this engine ended.
    pub ended: u64,
    /// Job row writes that failed.
    pub record_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct End {
    state: JobState,
    reason: String,
    message: String,
}

/// Bounded automatic backend decisions plus the decisions omitted from the
/// bounded detail. The count makes overflow visible in results and envelopes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ChallengeNotices {
    pub(crate) notices: Vec<crate::challenge::SwitchNotice>,
    pub(crate) dropped: u64,
    /// At least one omitted decision installed the audited override. The
    /// bounded host details may not say so, therefore this bit preserves the
    /// global undo obligation in the stored result and every later envelope.
    pub(crate) dropped_switched: bool,
}

/// One job's live state, shared by its handle, its admissions, its stop
/// callback and the status.
#[derive(Debug)]
struct Shared {
    id: JobId,
    kind: String,
    started_at: OffsetDateTime,
    account: Mutex<Account>,
    end: Mutex<Option<End>>,
    /// Wakes solve waiters immediately when this job ends.
    end_notify: Notify,
    /// bn-9zzik: wakes requests that found the request budget full of
    /// reservations, when one settles (sent or given back) or the job ends.
    settle_notify: Notify,
    /// The end row was written (or queued): it is written once.
    recorded: AtomicBool,
    /// Counted events since the counters were last written.
    unwritten: AtomicU64,
    region: JobRegion,
    /// The stop path its requests' tickets are on.
    stop: crate::stop::StopController,
    /// What it may use of each host.
    lane: JobLane,
    /// Blocked responses per host, and the hosts stopped.
    blocks: Mutex<HostBlocks>,
    /// Connect failures per target, and the targets found down (bn-3m6r).
    downs: Mutex<unreachable::HostDowns>,
    /// Requests skipped because their host was stopped.
    skipped: AtomicU64,
    /// A crawl's state rules at the listener (`StateBoundary`).
    boundary: OnceLock<Arc<StateBoundary>>,
    /// bn-32o40: a browser visit's one origin at the listener.
    origin_limit: OnceLock<teapot_core::flow::Destination>,
    /// The session it sends as (`JobSpec::session`), for its listeners.
    session: Option<String>,
    /// The caller reference, when any.
    reference: Option<String>,
    /// Shared by every originated request of a referenced job.
    units: Mutex<UnitSource>,
    /// Its open proxy listeners (bn-241n, `listener`).
    listeners: Mutex<Vec<(std::net::SocketAddr, Arc<crate::listener::ListenerStats>)>>,
    /// Automatic backend decisions made by sends in this job. Commands read
    /// these back for their CLI/TUI envelope instead of relying on a hop a
    /// crawl, fuzz or scan consumer has already reduced.
    challenge_notices: Mutex<ChallengeNotices>,
    /// bn-zpj2: requests of this job the selected backend refused before
    /// sending, by host.
    backend_refusals: Mutex<backend_refusals::BackendRefusalLog>,
    /// Config plus the job's `--no-solve` control.
    challenge_solve: bool,
    /// Whether the solve browser is visible.
    challenge_headed: bool,
    /// Exact-host solve failures retained in the job result.
    challenge_solve_errors: Mutex<Vec<(String, String)>>,
    /// One contained solve generation per canonical host for this job.
    clearance_solves: Mutex<BTreeMap<String, ClearanceSolveUse>>,
    /// bn-14ag: the number of the job's next solve generation
    /// ([`SolveGeneration`]). A host whose generation found no browser can
    /// open a new one; the new one never has the old one's number.
    next_solve_generation: AtomicU64,
    /// bn-dmw5: challenged hosts not cleared, and why; its failed solves
    /// close the host to later solves in this job.
    not_cleared: crate::clearance::jobs::NotCleared,
}

#[derive(Debug, Clone, Copy)]
enum ClearanceSolveUse {
    /// Open: the participants that hold a permit, and the generation's
    /// number.
    Active {
        participants: u32,
        generation: u64,
    },
    Done,
}

/// bn-14ag: the identity the engine gives the traffic of one solve
/// browser: the owner job, the canonical host the solve is for, and the
/// number of that job's solve generation for it. The owner of a solve gets
/// it from its permit ([`ClearanceSolvePermit::generation`]); the solve's
/// listener admits the browser's requests with a [`JobRef`] that carries it
/// ([`JobRef::in_clearance_solve`]). It is never read from a request: no
/// host, header or URL makes a request the solve's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SolveGeneration {
    job: JobId,
    host: String,
    number: u64,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// bn-dmw5: the challenged hosts the job did not clear, and why.
fn add_not_cleared(shared: &Shared, result: &mut serde_json::Map<String, Value>) {
    let solve_errors = locked(&shared.challenge_solve_errors).clone();
    if !solve_errors.is_empty() && !result.contains_key("clearance_solve_errors") {
        result.insert("clearance_solve_errors".to_owned(), json!(solve_errors));
    }
    let (not_cleared, omitted) = shared.not_cleared.list();
    if not_cleared.is_empty() || result.contains_key("challenged_not_cleared") {
        return;
    }
    let rows: Vec<Value> = not_cleared
        .iter()
        .map(|row| json!({"host": row.host, "reason": row.reason}))
        .collect();
    result.insert("challenged_not_cleared".to_owned(), json!(rows));
    if omitted > 0 {
        result.insert("challenged_not_cleared_omitted".to_owned(), json!(omitted));
    }
}

/// bn-228o: what the job's backends refused, for every kind of job. The
/// examples' URLs are evidence, so the row says of which version.
fn add_backend_refusals(shared: &Shared, result: &mut serde_json::Map<String, Value>) {
    let refused = locked(&shared.backend_refusals).listed();
    if !refused.is_empty() && !result.contains_key("backend_refused") {
        result.insert("backend_refused".to_owned(), json!(refused));
        result.insert("evidence_version".to_owned(), json!(EVIDENCE_VERSION));
    }
}

fn add_challenge_notices(
    shared: &Shared,
    result: &mut serde_json::Map<String, Value>,
) -> ChallengeNotices {
    let summary = locked(&shared.challenge_notices).clone();
    if !summary.notices.is_empty() && !result.contains_key("challenge_notices") {
        result.insert("challenge_notices".to_owned(), json!(&summary.notices));
    }
    if summary.dropped > 0 && !result.contains_key("challenge_notices_dropped") {
        result.insert(
            "challenge_notices_dropped".to_owned(),
            json!(summary.dropped),
        );
    }
    if summary.dropped_switched {
        result
            .entry("challenge_notices_dropped_switched".to_owned())
            .or_insert(serde_json::Value::Bool(true));
        result
            .entry("challenge_notices_dropped_undo".to_owned())
            .or_insert_with(|| json!(crate::challenge::AUTO_IMPERSONATE_OFF));
    }
    summary
}

impl Shared {
    fn account(&self) -> MutexGuard<'_, Account> {
        locked(&self.account)
    }

    fn units(&self) -> UnitSource {
        locked(&self.units).clone()
    }

    /// A job listener opened (bn-241n): listed in the status until
    /// [`Self::listener_closed`].
    fn listener_opened(
        &self,
        addr: std::net::SocketAddr,
        stats: Arc<crate::listener::ListenerStats>,
    ) {
        locked(&self.listeners).push((addr, stats));
    }

    fn listener_closed(&self, addr: std::net::SocketAddr) {
        locked(&self.listeners).retain(|(a, _)| *a != addr);
    }

    /// Sets the end unless one is set; true when this call set it.
    fn end_with(&self, state: JobState, reason: &str, message: &str) -> bool {
        let mut end = locked(&self.end);
        if end.is_some() {
            return false;
        }
        *end = Some(End {
            state,
            reason: reason.to_owned(),
            // bn-13yf: the end message is stored in the job row and shown by
            // `jobs show`; it is recorded like an error message.
            message: teapot_api::registry::message_for_record(message),
        });
        drop(end);
        self.end_notify.notify_waiters();
        self.settle_notify.notify_waiters();
        true
    }

    /// bn-9zzik: an admitted request was not sent; its reservation is free
    /// again, and a request waiting for one is woken.
    fn released(&self) {
        self.account().released();
        self.settle_notify.notify_waiters();
    }

    fn end(&self) -> Option<End> {
        locked(&self.end).clone()
    }

    fn ended_error(&self) -> Option<JobEnded> {
        self.end().map(|e| JobEnded {
            id: self.id.0,
            state: e.state,
            reason: e.reason,
            message: e.message,
        })
    }

    /// The job ends by itself, no stop ended it: [`Self::end_with`], with
    /// its requests withdrawn in the same step (bn-20hlw,
    /// [`crate::stop::StopController::withdraw_job`]).
    ///
    /// The rule: once a job has an end that cuts its work, none of its
    /// requests starts. Such an end is set here or by a stop, which cancels
    /// the requests itself. The soft ends (the request budget, the refusal
    /// cap, a window too short for one more request) are the exception on
    /// purpose: they admit nothing more, but what was admitted is still
    /// sent, also when it waits for its turn, so a budget of N sends exactly
    /// N. They use [`Self::end_with`]. A job that has a soft end comes here
    /// too when it is over, or a stop reaches it before that (bn-2yj11);
    /// the first end stays, and the rule holds from then on.
    fn end_itself(&self, state: JobState, reason: &str, message: &str) {
        self.stop.withdraw_job(self.id, || {
            self.end_with(state, reason, message);
        });
    }

    /// A stop reached the job's life ticket (module docs, "Stops and ends").
    /// Never blocks: it runs inside the stop.
    fn stop_reached(&self, interruption: &Interruption) {
        let (state, reason) = end_of_stop(interruption.reason);
        self.end_with(state, reason, &interruption.message);
        self.region.cancel("the job was stopped");
    }
}

/// Writes a referenced job's debit before the allocator hands its unit to
/// the requester. A write failure ends and cancels the job: later work
/// cannot make unrecorded debits and continue.
struct JobChargeWriter {
    records: Arc<dyn JobRecords>,
    id: u64,
    shared: Weak<Shared>,
}

impl JobChargeWriter {
    fn write<'a>(
        &'a self,
        cx: &'a Cx,
        op: RecordOp,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        let ack = self.records.write_acked(op);
        let shared = self.shared.clone();
        Box::pin(async move {
            let result = match asupersync::time::timeout(cx.now(), START_ROW_WAIT, ack.wait()).await
            {
                Ok(result) => result,
                Err(_) if matches!(ack.result(), Some(Ok(()))) => Ok(()),
                Err(_) => Err(format!(
                    "the job debit was not recorded within {} s",
                    START_ROW_WAIT.as_secs()
                )),
            };
            if let Err(error) = &result
                && let Some(shared) = shared.upgrade()
            {
                shared.end_itself(
                    JobState::Failed,
                    "charge-unrecorded",
                    "a Hallpass debit could not be recorded in the job row; no request was sent",
                );
                shared.region.cancel("a job debit was not recorded");
                tracing::warn!(job = shared.id.0, %error, "a referenced job debit was not recorded");
            }
            result
        })
    }
}

impl ChargeLog for JobChargeWriter {
    fn attempting<'a>(
        &'a self,
        cx: &'a Cx,
        n: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.write(
            cx,
            RecordOp::ChargeAttempt {
                id: self.id,
                next: n.saturating_add(1),
            },
        )
    }

    fn charged<'a>(
        &'a self,
        cx: &'a Cx,
        charge: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.write(
            cx,
            RecordOp::Charge {
                id: self.id,
                charge: JobCharge {
                    n: charge.n,
                    reference: charge.reference,
                    seq: charge.seq,
                    digest: charge.digest,
                    amount: charge.amount,
                    target: charge.target,
                },
            },
        )
    }
}

/// The end state and reason a stop gives a job.
const fn end_of_stop(reason: StopReason) -> (JobState, &'static str) {
    match reason {
        StopReason::Operator | StopReason::CallerGone | StopReason::EngineStopping => {
            (JobState::Stopped, reason.as_str())
        }
        StopReason::JobBudget => (JobState::Budget, "budget-time"),
        other => (JobState::PassStop, other.as_str()),
    }
}

struct Inner {
    parts: JobsParts,
    lanes: Lanes,
    active: Mutex<BTreeMap<u64, Arc<Shared>>>,
    /// The end rows not known written yet, by job ([`Jobs::end_written`]).
    end_rows: Mutex<BTreeMap<u64, (RowAck, JobCounters)>>,
    /// Notices retained after a job leaves `active`, for its waited result or
    /// a later status command in this engine life.
    challenge_notices: Mutex<BTreeMap<u64, ChallengeNotices>>,
    started: AtomicU64,
    ended: AtomicU64,
}

/// The engine's jobs (module docs). Clone it freely; clones share state.
#[derive(Clone)]
pub struct Jobs {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Jobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jobs")
            .field("active", &locked(&self.inner.active).len())
            .finish_non_exhaustive()
    }
}

/// Owns a waited job across the handoff from its engine task to the caller.
/// Dropping the caller stops the job, including if it leaves before receiving
/// the start acknowledgement. Detached jobs never get this guard.
pub(crate) struct WaitOwner {
    jobs: Jobs,
    id: JobId,
    armed: bool,
}

impl WaitOwner {
    pub(crate) fn new(jobs: &Jobs, id: JobId) -> Self {
        Self {
            jobs: jobs.clone(),
            id,
            armed: true,
        }
    }

    pub(crate) const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WaitOwner {
    fn drop(&mut self) {
        if self.armed {
            self.jobs.stop_for_caller(self.id);
        }
    }
}

impl Jobs {
    /// The jobs over `parts`.
    #[must_use]
    pub fn new(parts: JobsParts) -> Self {
        let lanes = Lanes::new(LaneLimits::of(&parts.limits), parts.clock.clone());
        Self {
            inner: Arc::new(Inner {
                parts,
                lanes,
                active: Mutex::new(BTreeMap::new()),
                end_rows: Mutex::new(BTreeMap::new()),
                challenge_notices: Mutex::new(BTreeMap::new()),
                started: AtomicU64::new(0),
                ended: AtomicU64::new(0),
            }),
        }
    }

    /// `[jobs]` as the engine read it.
    #[must_use]
    pub fn limits(&self) -> JobLimits {
        self.inner.parts.limits
    }

    /// The per-host limiter every job shares.
    #[must_use]
    pub fn lanes(&self) -> &Lanes {
        &self.inner.lanes
    }

    /// The request allocator jobs draw from (`reserve(cx, job.draw())`).
    #[must_use]
    pub fn allocator(&self) -> &Allocator {
        &self.inner.parts.allocator
    }

    /// The budget a job asking for `max_requests` and `max_time` gets.
    #[must_use]
    pub fn budget(&self, max_requests: Option<u64>, max_time: Option<Duration>) -> Budget {
        Budget::of(&self.inner.parts.limits, max_requests, max_time)
    }

    /// The `--dry-run` estimate: `estimated` requests under a request
    /// budget of `max_requests` (`None`: the default), beside what is left
    /// of the pass ceiling.
    #[must_use]
    pub fn plan(&self, estimated: u64, max_requests: Option<u64>) -> JobPlan {
        JobPlan::new(
            estimated,
            &self.budget(max_requests, None),
            &self.inner.parts.allocator,
        )
    }

    /// Whether a job could start now: what [`Jobs::start`] refuses any job for (the
    /// record, the window, the stop latch). Nothing is started.
    ///
    /// # Errors
    ///
    /// [`StartError`], as `start` gives it.
    pub fn may_start(&self) -> Result<(), StartError> {
        let parts = &self.inner.parts;
        parts.records.ready().map_err(StartError::NotRecorded)?;
        let work = Work::new(WorkKind::Job, "whether a job may start");
        let needed = parts.window.per_request().needed();
        parts.window.admit(work, needed)?;
        Ok(())
    }

    /// Starts a job (module docs): the window and the stop latch are
    /// checked for one request, the id is taken, the region opened, the
    /// row written (`running`, with the scope, settings, pass, budgets).
    ///
    /// # Errors
    ///
    /// [`StartError`]: nothing was recorded and nothing runs.
    #[allow(clippy::too_many_lines)] // Admission, durable row, and handle setup are one transaction.
    pub async fn start(&self, cx: &Cx, spec: JobSpec) -> Result<JobHandle, StartError> {
        let parts = &self.inner.parts;
        if let Some(reference) = &spec.reference {
            teapot_api::commands::requests::check_ref(&reference.reference)
                .map_err(|e| StartError::InvalidReference(e.message().to_owned()))?;
        }
        if let Some(run) = &spec.run {
            teapot_api::commands::requests::check_run(run)
                .map_err(|e| StartError::InvalidRun(e.message().to_owned()))?;
            if spec.reference.is_none() {
                return Err(StartError::RunRequiresReference);
            }
        }
        let lane = self.inner.lanes.lane(spec.rate, spec.concurrency)?;
        parts.records.ready().map_err(StartError::NotRecorded)?;
        let id = JobId(crate::lua::next_job_id().0);
        let life = parts.window.admit(
            Work::new(WorkKind::Job, format!("job {} ({})", id.0, spec.kind)).in_job(id),
            parts.window.per_request().needed(),
        )?;
        let region = JobRegion::open(cx)
            .await
            .map_err(|e| StartError::Region(e.to_string()))?;
        let budget = Budget::of(&parts.limits, spec.max_requests, spec.max_time);
        let started_at = parts.clock.now_utc();
        let accounting = spec
            .reference
            .as_ref()
            .map(|_| match parts.gate.start_pass() {
                None => Accounting::NoPass,
                Some(_) if !parts.allocator.is_metered() => Accounting::NotMetered,
                Some(start) => Accounting::Dedicated {
                    pass_id: start.pass.id.clone(),
                    pass_path: std::path::absolute(&start.path)
                        .unwrap_or_else(|_| start.path.clone())
                        .to_string_lossy()
                        .into_owned(),
                },
            });
        let shared = Arc::new(Shared {
            id,
            kind: spec.kind.clone(),
            started_at,
            account: Mutex::new(Account::new(budget, parts.clock.monotonic())),
            end: Mutex::new(None),
            end_notify: Notify::new(),
            settle_notify: Notify::new(),
            recorded: AtomicBool::new(false),
            unwritten: AtomicU64::new(0),
            region,
            stop: parts.stop.clone(),
            lane,
            blocks: Mutex::new(HostBlocks::new(parts.challenge_host_limit)),
            downs: Mutex::new(unreachable::HostDowns::new(
                u32::try_from(parts.limits.max_connect_failures).unwrap_or(u32::MAX),
            )),
            skipped: AtomicU64::new(0),
            boundary: OnceLock::new(),
            origin_limit: OnceLock::new(),
            session: spec.session.clone(),
            reference: spec.reference.as_ref().map(|r| r.reference.clone()),
            units: Mutex::new(UnitSource::Shared),
            listeners: Mutex::new(Vec::new()),
            challenge_notices: Mutex::new(ChallengeNotices::default()),
            backend_refusals: Mutex::new(backend_refusals::BackendRefusalLog::default()),
            challenge_solve: parts.challenge_solve && spec.challenge_solve,
            challenge_headed: spec.challenge_headed,
            challenge_solve_errors: Mutex::new(Vec::new()),
            clearance_solves: Mutex::new(BTreeMap::new()),
            next_solve_generation: AtomicU64::new(1),
            not_cleared: crate::clearance::jobs::NotCleared::default(),
        });
        let scope = serde_json::to_value(&*parts.scope.current())
            .ok()
            .filter(Value::is_array)
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let settings = if spec.settings.is_object() {
            spec.settings
        } else {
            json!({ "value": spec.settings })
        };
        let pass_path = accounting.as_ref().and_then(|a| match a {
            Accounting::Dedicated { pass_path, .. } => Some(pass_path.clone()),
            Accounting::NoPass | Accounting::NotMetered => None,
        });
        let reference = spec.reference.as_ref().map(|r| r.reference.clone());
        let ack = parts.records.write_acked(RecordOp::Start(Box::new(NewJob {
            id: id.0,
            kind: spec.kind,
            instance: parts.instance.clone(),
            started_at,
            session: spec.session,
            scope,
            settings,
            pass: crate::policy_lock::pass_in_force(&parts.gate).map(|p| PassRef {
                id: p.id,
                digest: p.digest,
            }),
            max_requests: Some(budget.max_requests),
            max_time: Some(budget.max_time),
            reference,
            run: spec.run,
            accounting: accounting.clone(),
            pass_path,
        })));
        // bn-2tqj: the id is not handed out before its row is readable.
        if let Err(error) = self.start_row(cx, &shared, &ack).await {
            shared.region.cancel("the job's row was not written");
            drop(life);
            return Err(error);
        }
        if let (Some(reference), Some(Accounting::Dedicated { .. })) =
            (spec.reference.as_ref(), accounting.as_ref())
        {
            *locked(&shared.units) = UnitSource::Dedicated(Dedicated::for_job(
                &reference.project,
                &reference.reference,
                id,
                Box::new(JobChargeWriter {
                    records: Arc::clone(&parts.records),
                    id: id.0,
                    shared: Arc::downgrade(&shared),
                }),
            ));
        }
        // Establish the end before publishing ticket interruptions.
        let weak = Arc::downgrade(&shared);
        life.bind_job_end(Box::new(move |reason, message| {
            let (state, end_reason) = end_of_stop(reason);
            weak.upgrade()
                .is_some_and(|shared| shared.end_with(state, end_reason, message))
        }));
        // Any stop that reaches the job's life ticket cancels the region.
        let weak = Arc::downgrade(&shared);
        life.on_interrupt(Box::new(move |interruption| {
            if let Some(shared) = weak.upgrade() {
                shared.stop_reached(interruption);
            }
        }));
        locked(&self.inner.active).insert(id.0, Arc::clone(&shared));
        self.inner.started.fetch_add(1, Ordering::Relaxed);
        self.arm_time_budget(&shared, budget.max_time);
        tracing::info!(job = id.0, kind = %shared.kind, "job started");
        Ok(JobHandle {
            job: JobRef {
                jobs: self.clone(),
                shared,
                nested_host: None,
                tag: None,
                scope: None,
                solve: None,
            },
            life: Some(life),
        })
    }

    /// Waits, at most [`START_ROW_WAIT`], for the start row behind `ack`.
    /// When it did not come in time it may still come: its end (`failed`,
    /// `not-recorded`) is queued behind it, so it never stays `running`.
    async fn start_row(&self, cx: &Cx, shared: &Shared, ack: &RowAck) -> Result<(), StartError> {
        match asupersync::time::timeout(cx.now(), START_ROW_WAIT, ack.wait()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(why)) if why.contains("job reference `") && why.contains("already in use") => {
                Err(StartError::ReferenceInUse(
                    shared.reference.clone().unwrap_or_default(),
                ))
            }
            Ok(Err(why)) => Err(StartError::NotRecorded(format!(
                "job {}'s row was not written ({why}), so it did not start; nothing was sent",
                shared.id.0
            ))),
            Err(_) if matches!(ack.result(), Some(Ok(()))) => Ok(()),
            Err(_) => {
                let message = format!(
                    "job {}'s row was not written within {} s, so it did not start; nothing was sent",
                    shared.id.0,
                    START_ROW_WAIT.as_secs()
                );
                shared.recorded.store(true, Ordering::Release);
                self.inner.parts.records.write(RecordOp::Finish {
                    id: shared.id.0,
                    end: Box::new(JobEnd {
                        state: JobState::Failed,
                        ended_at: self.inner.parts.clock.now_utc(),
                        reason: Some("not-recorded".to_owned()),
                        result: json!({ "ended_because": message }),
                        counters: JobCounters::default(),
                    }),
                });
                tracing::warn!(
                    job = shared.id.0,
                    "a job did not start: its row was not written in time"
                );
                // Capture runs; it is slow (bn-slr6): not `capture-not-running`.
                Err(StartError::RowLate(message))
            }
        }
    }

    /// Waits, at most [`END_ROW_WAIT`], until the end row of job `id` is
    /// written: a command that waited for its job calls it after
    /// [`JobHandle::finish`] (or `fail`), before it answers, and adds
    /// [`EndRow::advice`] to its answer (bn-2tqj). A job not ended here
    /// (or whose row is long written) is [`EndRow::Written`].
    pub async fn end_written(&self, cx: &Cx, id: u64) -> EndRow {
        let Some((ack, _)) = locked(&self.inner.end_rows).get(&id).cloned() else {
            return EndRow::Written;
        };
        match asupersync::time::timeout(cx.now(), END_ROW_WAIT, ack.wait()).await {
            Ok(Ok(())) => EndRow::Written,
            Ok(Err(why)) => EndRow::Unwritten(why),
            Err(_) => EndRow::Late,
        }
    }

    /// Keeps `ack` for [`Self::end_written`] and the counters its row holds
    /// ([`Self::counters_of`]), dropping the oldest written ones past
    /// [`END_ROWS_KEPT`].
    fn keep_end_row(&self, id: u64, ack: RowAck, counters: JobCounters) {
        let mut rows = locked(&self.inner.end_rows);
        while rows.len() >= END_ROWS_KEPT {
            let Some(oldest) = rows
                .iter()
                .find(|(_, (a, _))| a.result().is_some())
                .map(|(k, _)| *k)
                .or_else(|| rows.keys().next().copied())
            else {
                break;
            };
            rows.remove(&oldest);
        }
        rows.insert(id, (ack, counters));
    }

    /// The counters to show for job `id` while its row may be behind
    /// (bn-2i7m): a running job's live account, not the last periodic
    /// write ([`COUNTERS_EVERY`]); a job that ended here, the counters of
    /// its end row (which may not be written yet, or not read yet by the
    /// caller). `None` for a job this engine did not run lately: its
    /// stored row is the source.
    #[must_use]
    pub fn counters_of(&self, id: u64) -> Option<JobCounters> {
        let shared = locked(&self.inner.active).get(&id).cloned();
        if let Some(shared) = shared {
            return Some(shared.account().counters());
        }
        locked(&self.inner.end_rows)
            .get(&id)
            .map(|(_, counters)| *counters)
    }

    /// The time budget's timer, in the job's region: at the deadline it
    /// ends the job `budget` and cuts its requests in flight.
    fn arm_time_budget(&self, shared: &Arc<Shared>, max_time: Duration) {
        let stop = self.inner.parts.stop.clone();
        let weak = Arc::downgrade(shared);
        let armed = shared.region.spawn(move |tcx: Cx| async move {
            asupersync::time::sleep(tcx.now(), max_time).await;
            if tcx.is_cancel_requested() {
                return;
            }
            let Some(shared) = weak.upgrade() else {
                return;
            };
            let message = format!(
                "job {} ran its time budget of {} s",
                shared.id.0,
                max_time.as_secs()
            );
            stop.stop_running_job(shared.id, StopReason::JobBudget, &message);
        });
        if let Err(e) = armed {
            // `admit()` still refuses from the deadline on.
            tracing::warn!(job = shared.id.0, error = %e, "the job's time budget timer did not start");
        }
    }

    /// `jobs stop` (bn-19mi): stops one job, cutting its requests in flight;
    /// its end state is `stopped`, or the soft end it already had. `None`
    /// when no such job is running here, or it was already cut.
    #[allow(
        clippy::must_use_candidate,
        reason = "most callers only want the stop; the record is also in the stop history"
    )]
    pub fn stop_job(&self, id: JobId, message: &str) -> Option<StopRecord> {
        self.inner
            .parts
            .stop
            .stop_running_job(id, StopReason::Operator, message)
    }

    /// The waiting caller disconnected: preserve that public reason while
    /// using the same job-scoped interruption that cuts in-flight sends.
    fn stop_for_caller(&self, id: JobId) {
        self.inner.parts.stop.stop_running_job(
            id,
            StopReason::CallerGone,
            "the waiting caller went away",
        );
    }

    /// Engine teardown: every running job ends `stopped` (reason
    /// `engine-stopping`), its requests are cut and its row written; then
    /// waits at most [`FLUSH_AT_STOP`] for the rows. Returns how many jobs
    /// it ended.
    ///
    /// bn-1n7ys: this is the first step of the teardown that cuts anything,
    /// so it also decides, before it wakes anything, that no other request
    /// that has not started is sent any more, whatever carries it: a client's
    /// connection, a script, a command. Whatever asks after it is refused
    /// (`engine-stopping`). Originated requests in flight outside the jobs
    /// are cut in the same step (bn-1bpsq). Call it after the bounded drain
    /// (`engine::answer_paused`), in which admitted exchanges still finish.
    #[allow(
        clippy::must_use_candidate,
        reason = "the count is for the log; the stop is the effect"
    )]
    pub fn shutdown(&self, message: &str) -> usize {
        self.shutdown_then(message, || {})
    }

    /// [`Self::shutdown`], with `then` run once nothing new starts any more
    /// and the requests are cut, before any wait for a row or a log line
    /// (bn-1bpsq).
    pub(crate) fn shutdown_then(&self, message: &str, then: impl FnOnce()) -> usize {
        let running: Vec<Arc<Shared>> = locked(&self.inner.active).values().cloned().collect();
        // bn-20hlw: one stop for all of them, before any row is written.
        let ids: Vec<JobId> = running.iter().map(|shared| shared.id).collect();
        self.inner
            .parts
            .stop
            .stop_for_shutdown(&ids, StopReason::EngineStopping, message, then);
        for shared in &running {
            self.end_job(shared, json!({}));
        }
        if !running.is_empty() && !self.inner.parts.records.flush(FLUSH_AT_STOP) {
            tracing::warn!("job rows were still being written when the engine stopped");
        }
        running.len()
    }

    /// bn-29t8: running job `id` when it has sent no request for at least
    /// `after` (since its last one, or since it started), with what its
    /// requests wait on; `None` when it sent one more recently, is ending,
    /// or is not running here.
    #[must_use]
    pub fn stall_of(&self, id: JobId, after: Duration) -> Option<JobStall> {
        let shared = locked(&self.inner.active).get(&id.0).cloned()?;
        if shared.end().is_some() {
            return None;
        }
        let now = self.inner.parts.clock.monotonic();
        let (last, admitted) = {
            let account = shared.account();
            (account.last_sent(), account.in_flight())
        };
        let idle = now.saturating_sub(last);
        if idle < after {
            return None;
        }
        Some(JobStall {
            idle,
            admitted,
            waits: self.inner.lanes.waits_of(id),
        })
    }

    /// The jobs for `proxy status`.
    #[must_use]
    pub fn status(&self) -> JobsStatus {
        let active = locked(&self.inner.active)
            .values()
            .map(|shared| {
                let account = shared.account();
                ActiveJob {
                    id: shared.id.0,
                    kind: shared.kind.clone(),
                    started_at: stamp(shared.started_at),
                    counters: account.counters(),
                    in_flight: account.in_flight(),
                    budget: *account.budget(),
                    ending: shared.end().map(|e| e.state),
                    lane: shared.lane,
                    waiting: self.inner.lanes.waiting_of(shared.id),
                    hosts_stopped: locked(&shared.blocks).stopped().len() as u64,
                    listeners: locked(&shared.listeners)
                        .iter()
                        .map(|(addr, stats)| JobListenerStatus {
                            address: addr.to_string(),
                            connections_open: u64::try_from(stats.snapshot().active)
                                .unwrap_or(u64::MAX),
                        })
                        .collect(),
                }
            })
            .collect();
        JobsStatus {
            active,
            lanes: self.inner.lanes.status(),
            started: self.inner.started.load(Ordering::Relaxed),
            ended: self.inner.ended.load(Ordering::Relaxed),
            record_failures: self.inner.parts.records.failures(),
        }
    }

    /// Jobs running now.
    #[must_use]
    pub fn active_count(&self) -> u64 {
        u64::try_from(locked(&self.inner.active).len()).unwrap_or(u64::MAX)
    }

    /// bn-228o: what the backends of job `id` refused so far; `None` once it
    /// has ended (its row has it then).
    #[must_use]
    pub fn backend_refusals(&self, id: u64) -> Option<backend_refusals::BackendRefusalLog> {
        let active = locked(&self.inner.active).get(&id).cloned()?;
        Some(locked(&active.backend_refusals).clone())
    }

    /// Automatic backend notices emitted by job `id`, active or ended in
    /// this engine life. Each host contributes at most one.
    #[must_use]
    pub fn challenge_notices(&self, id: u64) -> Vec<crate::challenge::SwitchNotice> {
        self.challenge_notice_summary(id).notices
    }

    /// The bounded notices and the number omitted from that bound.
    #[must_use]
    pub(crate) fn challenge_notice_summary(&self, id: u64) -> ChallengeNotices {
        let active = locked(&self.inner.active).get(&id).cloned();
        if let Some(shared) = active {
            return locked(&shared.challenge_notices).clone();
        }
        locked(&self.inner.challenge_notices)
            .get(&id)
            .cloned()
            .unwrap_or_default()
    }

    /// Bounded, credential-free contained-solve failures for a live job.
    #[must_use]
    pub(crate) fn challenge_solve_errors(&self, id: u64) -> Vec<(String, String)> {
        locked(&self.inner.active)
            .get(&id)
            .map_or_else(Vec::new, |shared| {
                locked(&shared.challenge_solve_errors).clone()
            })
    }

    /// One counted event: the counters are written every
    /// [`COUNTERS_EVERY`] events.
    fn counted(&self, shared: &Shared) {
        let n = shared.unwritten.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= COUNTERS_EVERY && !shared.recorded.load(Ordering::Acquire) {
            shared.unwritten.store(0, Ordering::Relaxed);
            let counters = shared.account().counters();
            self.inner.parts.records.write(RecordOp::Counters {
                id: shared.id.0,
                counters,
            });
        }
    }

    /// Writes the end row once: the end set so far, else `completed`.
    fn end_job(&self, shared: &Shared, result: Value) -> JobOutcome {
        shared.end_itself(JobState::Completed, "completed", "");
        let end = shared.end().unwrap_or_else(|| End {
            state: JobState::Completed,
            reason: "completed".to_owned(),
            message: String::new(),
        });
        let (counters, refused) = {
            let account = shared.account();
            (account.counters(), account.refused_listed().to_vec())
        };
        let mut result = match result {
            Value::Object(map) => map,
            other => {
                let mut map = serde_json::Map::new();
                map.insert("value".to_owned(), other);
                map
            }
        };
        if !refused.is_empty() && !result.contains_key("refused") {
            result.insert("refused".to_owned(), json!(refused));
        }
        if !end.message.is_empty() && !result.contains_key("ended_because") {
            // bn-td0z: a failure's text may name a URL; it is stored as the
            // record holds one.
            result.insert(
                "ended_because".to_owned(),
                json!(teapot_api::registry::text_for_record(&end.message)),
            );
        }
        let (stopped, untracked) = {
            let blocks = locked(&shared.blocks);
            let lines: Vec<String> = blocks
                .stopped()
                .iter()
                .take(HOSTS_STOPPED_LISTED)
                .map(crate::challenge::HostStop::describe)
                .collect();
            ((lines, blocks.stopped().len()), blocks.untracked())
        };
        if !stopped.0.is_empty() && !result.contains_key("hosts_stopped") {
            result.insert("hosts_stopped".to_owned(), json!(stopped.0));
            if stopped.1 > stopped.0.len() {
                result.insert("hosts_stopped_count".to_owned(), json!(stopped.1));
            }
        }
        if untracked > 0 {
            result.insert("blocked_untracked".to_owned(), json!(untracked));
        }
        // bn-3rvui: the count of connect failures was full, so a target was
        // skipped untracked: the list of unreachable targets is partial.
        if locked(&shared.downs).overflowed() && !result.contains_key("connect_untracked") {
            result.insert("connect_untracked".to_owned(), json!(true));
        }
        let skipped = shared.skipped.load(Ordering::Relaxed);
        if skipped > 0 && !result.contains_key("skipped_host_blocked") {
            result.insert("skipped_host_blocked".to_owned(), json!(skipped));
        }
        add_not_cleared(shared, &mut result);
        add_backend_refusals(shared, &mut result);
        let challenge_notices = add_challenge_notices(shared, &mut result);
        let result = Value::Object(result);
        let reason = (end.state != JobState::Completed).then(|| end.reason.clone());
        let outcome = JobOutcome {
            id: shared.id.0,
            kind: shared.kind.clone(),
            state: end.state,
            reason: reason.clone(),
            counters,
            result: result.clone(),
        };
        if shared.recorded.swap(true, Ordering::AcqRel) {
            return outcome;
        }
        let ack = self.inner.parts.records.write_acked(RecordOp::Finish {
            id: shared.id.0,
            end: Box::new(JobEnd {
                state: end.state,
                ended_at: self.inner.parts.clock.now_utc(),
                reason,
                result,
                counters,
            }),
        });
        self.keep_end_row(shared.id.0, ack, counters);
        let mut retained = locked(&self.inner.challenge_notices);
        while retained.len() >= END_ROWS_KEPT {
            if let Some(oldest) = retained.keys().next().copied() {
                retained.remove(&oldest);
            } else {
                break;
            }
        }
        if !challenge_notices.notices.is_empty() || challenge_notices.dropped > 0 {
            retained.insert(shared.id.0, challenge_notices);
        }
        drop(retained);
        locked(&self.inner.active).remove(&shared.id.0);
        self.inner.ended.fetch_add(1, Ordering::Relaxed);
        shared.region.cancel("the job ended");
        tracing::info!(job = shared.id.0, state = %end.state, sent = counters.sent, "job ended");
        outcome
    }
}

/// A running job (module docs): its one owner, which ends it.
///
/// Everything else (`admit`, the counters, `spawn`) is on its [`JobRef`], which it
/// derefs to and which [`JobHandle::job_ref`] hands to other tasks and
/// threads. Dropped without [`JobHandle::finish`], it still writes its end.
#[derive(Debug)]
pub struct JobHandle {
    job: JobRef,
    /// The job's life ticket (kind `job`): a stop that reaches it ends the
    /// job.
    life: Option<Ticket>,
}

impl std::ops::Deref for JobHandle {
    type Target = JobRef;

    fn deref(&self) -> &JobRef {
        &self.job
    }
}

impl JobHandle {
    /// A clonable, `Send + Sync` reference to the job, for work it runs on
    /// other tasks or threads (a Lua check's `ctx:send` drawing on a scan
    /// job's budget, M5). It cannot end the job; it stops admitting once
    /// the job ended.
    #[must_use]
    pub fn job_ref(&self) -> JobRef {
        self.job.clone()
    }

    fn check_life(&self) {
        if let Some(interruption) = self.life.as_ref().and_then(Ticket::interruption) {
            self.job.shared.stop_reached(&interruption);
        }
    }

    /// Ends the job and writes its row: `completed`, unless a stop, a
    /// budget or the refusal cap ended it first. `result` (a JSON object)
    /// gets the refused requests (`refused`) and the end's words
    /// (`ended_because`) unless it has them.
    #[must_use = "the outcome is what the command reports"]
    pub fn finish(mut self, result: Value) -> JobOutcome {
        self.check_life();
        let outcome = self.job.jobs.end_job(&self.job.shared, result);
        self.life = None;
        outcome
    }

    /// Ends the job `failed` (unless a stop or a budget ended it first).
    #[must_use = "the outcome is what the command reports"]
    pub fn fail(mut self, reason: &str, message: &str, result: Value) -> JobOutcome {
        self.check_life();
        self.job
            .shared
            .end_itself(JobState::Failed, reason, message);
        let outcome = self.job.jobs.end_job(&self.job.shared, result);
        self.life = None;
        outcome
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.job.shared.recorded.load(Ordering::Acquire) {
            self.check_life();
            self.job.shared.end_itself(
                JobState::Failed,
                "abandoned",
                "the job ended without a result",
            );
            let _ = self.job.jobs.end_job(&self.job.shared, json!({}));
        }
    }
}

/// Where one request of a job goes: what `admit()` is given, for the
/// per-host limits shared by every job ([`lanes`]) and the job's blocked
/// hosts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct RequestTarget {
    /// `http` or `https`.
    pub scheme: String,
    /// The host name or address, as the request names it.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl RequestTarget {
    /// A target.
    #[must_use]
    pub fn new(scheme: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: scheme.into(),
            host: host.into(),
            port,
        }
    }
}

/// A running job, as the work it runs sees it (module docs).
///
/// It is `Clone`, `Send` and `Sync`, cheap to pass to another task or
/// thread. It admits requests and counts; only the [`JobHandle`] ends the
/// job.
#[derive(Debug, Clone)]
pub struct JobRef {
    jobs: Jobs,
    shared: Arc<Shared>,
    /// bn-k64x: inside a held admission to this host
    /// ([`JobRef::nested_for_host`]): a request to it borrows the caller's
    /// slot (no turn of the per-host limiter); one to any other host takes
    /// its turn there and waits at most [`lanes::NESTED_WAIT`] (bn-30ze).
    /// A solve borrows the already-held lane only for its challenged host;
    /// subresources to every other host use the ordinary shared lanes.
    nested_host: Option<HostKey>,
    /// bn-30ze: the mark its waits for a turn carry ([`JobRef::tagged`]).
    tag: Option<WaitTag>,
    scope: Option<Arc<RequestScope>>,
    /// bn-14ag: set only on the reference a solve browser's requests are
    /// admitted with ([`JobRef::in_clearance_solve`]).
    solve: Option<SolveGeneration>,
}

/// One participant in the job's single solve generation for a canonical
/// host. Completion permanently closes that host for this job.
#[derive(Debug)]
pub(crate) struct ClearanceSolvePermit {
    shared: Arc<Shared>,
    host: String,
    /// The number of the generation it is part of.
    generation: u64,
    settled: bool,
}

impl ClearanceSolvePermit {
    /// bn-14ag: the identity of the generation this permit is part of, for
    /// the solve browser's traffic. Only the owner of a solve runs a
    /// browser, so only it gives this to one.
    pub(crate) fn generation(&self) -> SolveGeneration {
        SolveGeneration {
            job: self.shared.id,
            host: self.host.clone(),
            number: self.generation,
        }
    }

    pub(crate) fn complete(mut self) {
        locked(&self.shared.clearance_solves).insert(self.host.clone(), ClearanceSolveUse::Done);
        self.settled = true;
    }

    /// Release a generation that explicitly discovered no browser before an
    /// attempt began. Cancellation is deliberately not this path: once the
    /// solve future owns a permit, dropping it consumes the host lifetime.
    pub(crate) fn unavailable(mut self) {
        let mut solves = locked(&self.shared.clearance_solves);
        let Some(ClearanceSolveUse::Active { participants, .. }) = solves.get_mut(&self.host)
        else {
            self.settled = true;
            return;
        };
        *participants = participants.saturating_sub(1);
        if *participants == 0 {
            solves.remove(&self.host);
        }
        drop(solves);
        self.settled = true;
    }
}

impl Drop for ClearanceSolvePermit {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        // Dropping a polled solve future is a cancellation, not evidence that
        // Chromium was unavailable before launch. Fail closed: the browser
        // may have acted, so this job has consumed its host-wide generation.
        locked(&self.shared.clearance_solves).insert(self.host.clone(), ClearanceSolveUse::Done);
    }
}

/// A local ceiling shared by a job's nested admissions.
#[derive(Debug)]
pub struct RequestScope {
    limit: u64,
    state: Mutex<ScopeState>,
}

#[derive(Debug, Default)]
struct ScopeState {
    sent: u64,
    in_flight: u64,
    denied: bool,
}

impl RequestScope {
    /// Requests actually sent in the scope.
    #[must_use]
    pub fn sent(&self) -> u64 {
        locked(&self.state).sent
    }
    /// Whether an admission was refused by this scope.
    #[must_use]
    pub fn denied(&self) -> bool {
        locked(&self.state).denied
    }
    fn reserve(self: &Arc<Self>) -> Option<ScopePermit> {
        let mut s = locked(&self.state);
        if s.sent.saturating_add(s.in_flight) >= self.limit {
            s.denied = true;
            return None;
        }
        s.in_flight += 1;
        drop(s);
        Some(ScopePermit {
            scope: Arc::clone(self),
            settled: false,
        })
    }
}

#[derive(Debug)]
struct ScopePermit {
    scope: Arc<RequestScope>,
    settled: bool,
}
impl ScopePermit {
    fn sent(&mut self) {
        if !self.settled {
            let mut s = locked(&self.scope.state);
            s.in_flight -= 1;
            s.sent += 1;
            drop(s);
            self.settled = true;
        }
    }
}
impl Drop for ScopePermit {
    fn drop(&mut self) {
        if !self.settled {
            locked(&self.scope.state).in_flight -= 1;
        }
    }
}

#[cfg(test)]
mod request_scope_tests {
    use super::*;

    #[test]
    fn reservations_bound_nested_work_and_return_unused_slots() {
        let scope = Arc::new(RequestScope {
            limit: 2,
            state: Mutex::new(ScopeState::default()),
        });
        let mut outer = scope.reserve().expect("outer");
        let inner = scope.reserve().expect("inner");
        assert!(scope.reserve().is_none());
        assert!(scope.denied());
        drop(inner);
        let mut retry = scope.reserve().expect("returned slot");
        retry.sent();
        outer.sent();
        assert_eq!(scope.sent(), 2);
        assert!(scope.reserve().is_none());
    }
}

impl JobRef {
    pub(crate) fn ending_notified(&self) -> Notified<'_> {
        self.shared.end_notify.notified()
    }

    /// Starts this job's only solve generation for canonical `host`.
    pub(crate) fn start_clearance_solve(&self, host: &str) -> Option<ClearanceSolvePermit> {
        let host = lanes::canonical_host(host);
        let mut solves = locked(&self.shared.clearance_solves);
        if solves.contains_key(&host) {
            return None;
        }
        let generation = self.next_solve_generation();
        solves.insert(
            host.clone(),
            ClearanceSolveUse::Active {
                participants: 1,
                generation,
            },
        );
        drop(solves);
        Some(ClearanceSolvePermit {
            shared: Arc::clone(&self.shared),
            host,
            generation,
            settled: false,
        })
    }

    fn next_solve_generation(&self) -> u64 {
        self.shared
            .next_solve_generation
            .fetch_add(1, Ordering::Relaxed)
    }

    /// Joins an already active generation, or joins a concurrent generation
    /// another job owns. A completed generation can never reopen.
    pub(crate) fn join_clearance_solve(&self, host: &str) -> Option<ClearanceSolvePermit> {
        let host = lanes::canonical_host(host);
        let mut solves = locked(&self.shared.clearance_solves);
        let generation = match solves.get_mut(&host) {
            Some(ClearanceSolveUse::Done) => return None,
            Some(ClearanceSolveUse::Active {
                participants,
                generation,
            }) => {
                *participants = participants.saturating_add(1);
                *generation
            }
            None => {
                let generation = self.next_solve_generation();
                solves.insert(
                    host.clone(),
                    ClearanceSolveUse::Active {
                        participants: 1,
                        generation,
                    },
                );
                generation
            }
        };
        drop(solves);
        Some(ClearanceSolvePermit {
            shared: Arc::clone(&self.shared),
            host,
            generation,
            settled: false,
        })
    }

    /// bn-k64x: the same job, for requests made INSIDE one of its admitted
    /// requests to `host` while that request's admission is still held: a
    /// session's re-login and its one retry, a job's one retry of an
    /// unknown-outcome `GET` (`crate::sessions::sender`), the CSRF source
    /// fetch, a solve. Its [`JobRef::admit`] checks the same things (the job
    /// not ended, the host not stopped, the budgets, the stop, the window)
    /// and counts the same way. A request to `host` itself takes no turn of
    /// the per-host limiter: the caller already holds the host's slot, and
    /// waiting for a second one while every slot is held by senders that
    /// wait on this one would never end. A request to any other host takes
    /// its ordinary turn there (its rate, its slots, its timing holds: never
    /// a bypass), and (bn-30ze) waits for it at most [`lanes::NESTED_WAIT`]:
    /// the caller holds a slot meanwhile, and slots of different hosts are
    /// taken in no fixed order, so an unbounded wait here could close a
    /// cycle (`lanes` module docs, "Waits made while holding a slot"). Past
    /// the bound it is skipped ([`lanes::TURN_WAIT_EXPIRED`]): nothing sent,
    /// nothing spent.
    #[must_use]
    pub fn nested_for_host(&self, host: &HostKey) -> Self {
        Self {
            jobs: self.jobs.clone(),
            shared: Arc::clone(&self.shared),
            nested_host: Some(host.clone()),
            tag: self.tag,
            scope: self.scope.clone(),
            solve: self.solve.clone(),
        }
    }

    /// bn-14ag: the same job, for the requests of the solve browser that
    /// runs `generation`. A host that only the blocked-answer count
    /// (`host-limit`) stopped does not skip them while `generation` is this
    /// job's open generation for the host the solve is for, and the request
    /// goes to that host: the count may have been reached by answers that
    /// came while the solve ran, and the solve is what decides the host, as
    /// its cleared retry does ([`JobRef::admit_cleared_retry`]). Every other
    /// admit rule applies to them: the job's end and stop, the budgets, the
    /// scope and the pass, the per-host limiter, a host stopped any other
    /// way. The solve's own budget (`clearance::jobs::MAX_REQUESTS` and
    /// `MAX_TIME`, `JobCapture::admit`) bounds them, so a job sends a
    /// count-stopped host at most one solve's budget more, and the retry.
    /// A generation of another job, or one that has closed (its solve
    /// ended), is no exemption.
    #[must_use]
    pub(crate) fn in_clearance_solve(&self, generation: SolveGeneration) -> Self {
        Self {
            solve: Some(generation),
            ..self.clone()
        }
    }

    /// bn-14ag: whether a count stop of `host` lets this request through
    /// because it is the solve browser's for this job's open generation
    /// for `host` ([`JobRef::in_clearance_solve`]).
    fn in_open_solve_for(&self, host: &str) -> bool {
        let Some(solve) = &self.solve else {
            return false;
        };
        if solve.job != self.shared.id || solve.host != lanes::canonical_host(host) {
            return false;
        }
        matches!(
            locked(&self.shared.clearance_solves).get(&solve.host),
            Some(ClearanceSolveUse::Active { generation, .. }) if *generation == solve.number
        )
    }

    /// bn-30ze: the same job, its waits for a turn marked `tag`, so another
    /// task can see what this work waits for ([`Lanes::waits_tagged`]).
    #[must_use]
    pub fn tagged(&self, tag: WaitTag) -> Self {
        Self {
            tag: Some(tag),
            ..self.clone()
        }
    }

    /// A local request ceiling that also applies to nested session work.
    #[must_use]
    pub fn scoped(&self, limit: u64) -> (Self, Arc<RequestScope>) {
        let scope = Arc::new(RequestScope {
            limit,
            state: Mutex::new(ScopeState::default()),
        });
        let mut job = self.clone();
        job.scope = Some(Arc::clone(&scope));
        (job, scope)
    }

    /// Whether the local scope refused an admission.
    #[must_use]
    pub fn scope_denied(&self) -> bool {
        self.scope.as_ref().is_some_and(|scope| scope.denied())
    }

    /// The job's id: on its row, its flows (`flows.job`) and its work.
    #[must_use]
    pub fn id(&self) -> JobId {
        self.shared.id
    }

    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.shared.kind
    }

    /// What it may use of one host: `[jobs] concurrency` (or less, with
    /// `--concurrency`). bn-1b46: a scan runs this many endpoint pipelines
    /// at once.
    #[must_use]
    pub fn lane(&self) -> JobLane {
        self.shared.lane
    }

    /// The session it sends as, if it names one.
    #[must_use]
    pub fn session(&self) -> Option<&str> {
        self.shared.session.as_deref()
    }

    /// Whether config and the job's `--no-solve` control permit a solve.
    #[must_use]
    pub fn challenge_solve_enabled(&self) -> bool {
        self.shared.challenge_solve
    }

    /// Whether this job asked for a visible solve browser.
    #[must_use]
    pub fn challenge_solve_headed(&self) -> bool {
        self.shared.challenge_headed
    }

    /// Retain a bounded, credential-free solve error in the job result.
    pub fn record_challenge_solve_error(&self, host: &str, message: &str) {
        let mut errors = locked(&self.shared.challenge_solve_errors);
        if errors.len() < CHALLENGE_NOTICES_LISTED {
            errors.push((
                lanes::canonical_host(host),
                crate::clearance::jobs::reason_text(message),
            ));
        }
    }

    /// bn-dmw5: a contained solve for `host` ran and failed (see
    /// [`crate::clearance::jobs::SolveError::is_failed_solve`]), or its one
    /// retry was still challenged. Every later solve for the host in this
    /// job is skipped at once with this reason.
    pub fn record_clearance_solve_failure(&self, host: &str, reason: &str) {
        self.shared
            .not_cleared
            .failed_solve(&lanes::canonical_host(host), reason);
    }

    /// bn-dmw5: `host` answered with a challenge that no solve ran for
    /// (no Chromium, solving off); the first reason is kept.
    pub fn record_challenge_not_cleared(&self, host: &str, reason: &str) {
        self.shared
            .not_cleared
            .not_attempted(&lanes::canonical_host(host), reason);
    }

    /// bn-dmw5: why an earlier solve for `host` failed in this job.
    #[must_use]
    pub fn clearance_solve_failure(&self, host: &str) -> Option<String> {
        self.shared
            .not_cleared
            .solve_failure(&lanes::canonical_host(host))
    }

    /// bn-dmw5: the hosts this job saw challenged and did not clear, and
    /// how many more were not kept.
    #[must_use]
    pub fn challenged_not_cleared(&self) -> (Vec<crate::clearance::jobs::NotClearedHost>, u64) {
        self.shared.not_cleared.list()
    }

    /// Retains one automatic backend decision for the job's result and the
    /// command envelope. The switcher already deduplicates by host; this
    /// bound is a second defensive limit.
    pub fn record_challenge_notice(&self, notice: crate::challenge::SwitchNotice) {
        let mut notices = locked(&self.shared.challenge_notices);
        if let Some(seen) = notices
            .notices
            .iter_mut()
            .find(|seen| seen.host == notice.host)
        {
            // th-35wfhd: a later client settled the host, so "it stayed on
            // native" no longer holds, and a switch must show its undo.
            if seen.leaves_open() && !notice.leaves_open() {
                *seen = notice;
            }
            return;
        }
        if notices.notices.len() < CHALLENGE_NOTICES_LISTED {
            notices.notices.push(notice);
        } else {
            notices.dropped = notices.dropped.saturating_add(1);
            notices.dropped_switched |= notice.switched();
        }
    }

    /// bn-34b72: `host` answered the scan's ordinary requests and challenged
    /// only its test requests: the notice offers what helps then. A host that
    /// was switched keeps its notice (it has the undo).
    pub fn only_tests_challenged(&self, host: &str) {
        let host = lanes::canonical_host(host);
        let mut notices = locked(&self.shared.challenge_notices);
        for notice in &mut notices.notices {
            if lanes::canonical_host(&notice.host) == host && !notice.switched() {
                notice.outcome = crate::challenge::SwitchOutcome::OnlyTests;
            }
        }
    }

    /// bn-zpj2: keeps one request the selected backend refused before
    /// sending: counted under its host, with the refusal's own message and
    /// the command that returns the host to native.
    pub fn record_backend_refusal(
        &self,
        host: &str,
        code: &str,
        example: backend_refusals::RefusedExample,
        message: &str,
        fix: Option<&CommandLine>,
    ) {
        locked(&self.shared.backend_refusals).record(host, code, example, message, fix);
    }

    /// bn-zpj2: this job's backend refusals so far.
    #[must_use]
    pub fn backend_refusals(&self) -> backend_refusals::BackendRefusalLog {
        locked(&self.shared.backend_refusals).clone()
    }

    /// Its budgets.
    #[must_use]
    pub fn budget(&self) -> Budget {
        *self.shared.account().budget()
    }

    /// Its counters now.
    #[must_use]
    pub fn counters(&self) -> JobCounters {
        self.shared.account().counters()
    }

    /// bn-3gsw1: requests admitted so far, and those admitted and not yet
    /// settled, read together (`crate::oob_identity`).
    #[must_use]
    pub fn admissions(&self) -> (u64, u64) {
        let account = self.shared.account();
        (account.admitted(), account.in_flight())
    }

    /// Its refusals so far: counted by reason, and the first ones listed
    /// (bn-11yf: the browser crawl's result).
    #[must_use]
    pub fn refusals(&self) -> (Vec<(String, u64)>, Vec<RefusedRequest>) {
        let account = self.shared.account();
        (
            account
                .refused_by_reason()
                .iter()
                .map(|(r, n)| (r.clone(), *n))
                .collect(),
            account.refused_listed().to_vec(),
        )
    }

    /// The end state, once something ended it (it still has to
    /// [`finish`](Self::finish)).
    #[must_use]
    pub fn ending(&self) -> Option<JobState> {
        self.shared.end().map(|e| e.state)
    }

    /// Work in this job, for a sender that admits its own ticket.
    #[must_use]
    pub fn work(&self, label: impl Into<String>) -> Work {
        Work::new(WorkKind::Job, label).in_job(self.shared.id)
    }

    /// One unit for this job: `allocator.reserve(cx, job.draw())`. An
    /// exhausted ceiling stops this job (`pass-stop`, `ceiling-reached`).
    #[must_use]
    pub fn draw(&self) -> Draw {
        Draw::one().in_job(self.shared.id)
    }

    /// The unit source every originated request of this job shares.
    #[must_use]
    pub fn units(&self) -> UnitSource {
        self.shared.units()
    }

    /// Reserves or debits the one unit for an actual request of this job.
    /// Referenced jobs make one dedicated Hallpass debit; other jobs use
    /// the existing shared block allocator.
    ///
    /// # Errors
    ///
    /// Returns an allocation error when the shared budget or dedicated pass
    /// refuses the request, or when its durable charge record cannot be written.
    pub async fn unit(
        &self,
        cx: &Cx,
        destination: &teapot_core::flow::Destination,
    ) -> Result<crate::allocator::Units, crate::allocator::AllocError> {
        match self.units() {
            UnitSource::Shared => self.jobs.allocator().reserve(cx, self.draw()).await,
            UnitSource::Dedicated(units) => {
                self.jobs
                    .allocator()
                    .dedicated(cx, &units, destination)
                    .await
            }
            UnitSource::Reserved(units) => units.take(1),
        }
    }

    /// Admits one request to `target` (module docs): the job is not ended,
    /// it has not stopped work on the host, its budgets have room, no stop
    /// reached it, the window covers one more request, and then the host's
    /// turn in the limiter every job shares (rate, concurrency): the gate
    /// first, so a refused request takes no turn. The wait is cut by any
    /// stop of the job and counts toward its time budget. The admission's
    /// ticket is in the job, so a stop cuts it; it holds the host's slot
    /// until it is settled or dropped.
    ///
    /// # Errors
    ///
    /// [`AdmitError::Ended`]: stop sending and call [`JobHandle::finish`].
    /// [`AdmitError::Skipped`]: this host is stopped (`host-blocked`); go on
    /// with the next request.
    pub async fn admit(
        &self,
        cx: &Cx,
        label: impl Into<String>,
        target: &RequestTarget,
    ) -> Result<Admission, AdmitError> {
        match self
            .admit_as(cx, label.into(), target, None, None, false)
            .await
        {
            Ok(admission) => Ok(admission),
            Err(ProbeError::Admit(e)) => Err(e),
            // Only a probe's turn lapses with its lane (bn-2umc).
            Err(ProbeError::Lapsed(_)) => Err(self.ended().into()),
        }
    }

    /// bn-cke4: [`JobRef::admit`] for the one retry of a clearance solve
    /// that recorded a clearance. A host that the blocked-answer count
    /// (`host-limit`) stopped does not skip it: the count may have been
    /// reached by answers that came while the solve ran, and the solve's
    /// own retry is what decides the host. Every other rule applies as for
    /// `admit`: the job's end and stop, the budgets, the scope, the window
    /// and the pass, an unreachable target, and a host stopped any other
    /// way (the terminal stop after a challenged clearance retry).
    ///
    /// # Errors
    ///
    /// As [`JobRef::admit`].
    pub async fn admit_cleared_retry(
        &self,
        cx: &Cx,
        label: impl Into<String>,
        target: &RequestTarget,
    ) -> Result<Admission, AdmitError> {
        match self
            .admit_as(cx, label.into(), target, None, None, true)
            .await
        {
            Ok(admission) => Ok(admission),
            Err(ProbeError::Admit(e)) => Err(e),
            Err(ProbeError::Lapsed(_)) => Err(self.ended().into()),
        }
    }

    /// bn-30ze: [`JobRef::admit`] that waits at most `within` for the
    /// host's turn (`Duration::ZERO`: only a turn free now). Past it the
    /// request is skipped ([`lanes::TURN_WAIT_EXPIRED`]): nothing sent,
    /// nothing spent. A request that borrows the caller's slot
    /// ([`JobRef::nested_for_host`]) never waits; a nested request to
    /// another host waits at most the shorter of `within` and
    /// [`lanes::NESTED_WAIT`].
    ///
    /// # Errors
    ///
    /// As [`JobRef::admit`].
    pub async fn admit_within(
        &self,
        cx: &Cx,
        label: impl Into<String>,
        target: &RequestTarget,
        within: Duration,
    ) -> Result<Admission, AdmitError> {
        match self
            .admit_as(cx, label.into(), target, None, Some(within), false)
            .await
        {
            Ok(admission) => Ok(admission),
            Err(ProbeError::Admit(e)) => Err(e),
            Err(ProbeError::Lapsed(_)) => Err(self.ended().into()),
        }
    }

    /// [`JobRef::admit`], or with `probe` a timing probe's turn on that
    /// held lane (bn-2umc, [`lanes::TimingLane::admit`]); waiting at most
    /// `within` for the turn (bn-30ze). `cleared_retry`: the host check of
    /// [`JobRef::admit_cleared_retry`]; a solve browser's reference has its
    /// own ([`JobRef::in_clearance_solve`]).
    async fn admit_as(
        &self,
        cx: &Cx,
        label: String,
        target: &RequestTarget,
        probe: Option<u64>,
        within: Option<Duration>,
        cleared_retry: bool,
    ) -> Result<Admission, ProbeError> {
        let key = HostKey::new(&target.scheme, &target.host, target.port);
        self.host_check_as(&key, self.count_stop_passes(&key, cleared_retry))?;
        let scope = match &self.scope {
            Some(scope) => Some(scope.reserve().ok_or_else(|| {
                AdmitError::Skipped(Skipped {
                    host: key.host.clone(),
                    reason: "stage-budget",
                    message: "the finding's request budget is spent".to_owned(),
                })
            })?),
            None => None,
        };
        // bn-9zzik: a budget full of reservations waits for one to settle.
        // Only a caller that holds no admission of the job waits: inside a
        // held admission (`nested_host`) or on a held timing lane (`probe`,
        // which holds the host the reservations may wait for) the caller
        // may hold what it would wait for, and the full budget ends the job.
        let may_wait = self.nested_host.is_none() && probe.is_none();
        let mut admission = loop {
            let settled = self.shared.settle_notify.notified();
            let mut settled = std::pin::pin!(settled);
            // Armed before the account is read: a settle between the read
            // and the wait still wakes it.
            settled.as_mut().enable();
            match self.admit_now(label.clone(), may_wait) {
                Ok(Some(admission)) => break admission,
                Ok(None) => settled.await,
                Err(ended) => return Err(AdmitError::from(ended).into()),
            }
        };
        admission.target = Some(unreachable::target_key(&target.host, target.port));
        admission.since = locked(&self.shared.downs).mark();
        admission.scope = scope;
        // bn-k64x: inside a held admission to this host, no second turn.
        if self.nested_host.as_ref() == Some(&key) {
            return Ok(admission);
        }
        // bn-30ze: inside a held admission to another host, a bounded wait
        // (`nested_for_host`): the caller holds its slot meanwhile.
        let within = match (&self.nested_host, within) {
            (Some(_), Some(w)) => Some(w.min(lanes::NESTED_WAIT)),
            (Some(_), None) => Some(lanes::NESTED_WAIT),
            (None, within) => within,
        };
        let ask = lanes::Ask {
            probe,
            within,
            tag: self.tag,
            ..lanes::Ask::one()
        };
        let turn = self.jobs.inner.lanes.acquire_as(
            cx,
            key.clone(),
            self.shared.id,
            self.shared.lane,
            ask,
        );
        match admission.ticket.cut(cx, turn).await {
            Ok(lanes::Turn::Slot(slot)) => {
                admission.slot = Some(slot);
                // bn-3rvui: the connect comes after the wait, so it is
                // newer than every failure counted during it.
                admission.since = locked(&self.shared.downs).mark();
                // bn-cke4: the host may have stopped while this request
                // waited for its turn. It is skipped then, as if it had
                // asked after the stop, so a stop ends the host's traffic
                // at once and not after every queued request.
                if let Err(skipped) =
                    self.host_check_as(&key, self.count_stop_passes(&key, cleared_retry))
                {
                    drop(admission);
                    return Err(skipped.into());
                }
                Ok(admission)
            }
            Ok(lanes::Turn::Lapsed(lapsed)) => {
                drop(admission);
                Err(lapsed.into())
            }
            Ok(lanes::Turn::Expired) => {
                drop(admission);
                let waited = within.unwrap_or_default();
                let when = if waited.is_zero() {
                    "was free".to_owned()
                } else {
                    format!("came within {} s", waited.as_secs())
                };
                let why = if self.nested_host.is_some() {
                    "it was made inside another request, which holds a slot meanwhile, so it does not wait longer"
                } else {
                    "it does not wait longer"
                };
                Err(AdmitError::Skipped(Skipped {
                    message: format!("no turn on {key} {when}; {why}, and nothing was sent"),
                    host: key.host,
                    reason: lanes::TURN_WAIT_EXPIRED,
                })
                .into())
            }
            Ok(lanes::Turn::Cancelled) => {
                drop(admission);
                Err(AdmitError::from(self.ended()).into())
            }
            Err(interruption) => {
                let (state, reason) = end_of_stop(interruption.reason);
                self.shared.end_with(state, reason, &interruption.message);
                drop(admission);
                Err(AdmitError::from(self.ended()).into())
            }
        }
    }

    /// The job is not over and has not stopped work on `key`'s host.
    fn host_check(&self, key: &HostKey) -> Result<(), AdmitError> {
        self.host_check_as(key, false)
    }

    /// Whether a host stopped by the blocked-answer count lets this request
    /// to `key` through: the cleared retry ([`JobRef::admit_cleared_retry`])
    /// and (bn-14ag) the solve browser's requests to the host of the job's
    /// open generation ([`JobRef::in_clearance_solve`]). Asked anew at
    /// each check, so a generation that closed meanwhile passes nothing.
    fn count_stop_passes(&self, key: &HostKey, cleared_retry: bool) -> bool {
        cleared_retry || self.in_open_solve_for(&key.host)
    }

    /// [`Self::host_check`]; with `count_stop_passes`, a host stopped by the
    /// blocked-answer count passes ([`Self::count_stop_passes`]).
    fn host_check_as(&self, key: &HostKey, count_stop_passes: bool) -> Result<(), AdmitError> {
        if let Some(ended) = self.shared.ended_error() {
            return Err(ended.into());
        }
        let stopped = locked(&self.shared.blocks)
            .stop_of(&key.host)
            .is_some_and(|stop| !(count_stop_passes && stop.by_count()));
        if stopped {
            self.shared.skipped.fetch_add(1, Ordering::Relaxed);
            return Err(Skipped {
                message: format!(
                    "job {} stopped work on {} after blocked responses in a row; the request is skipped",
                    self.shared.id.0, key.host
                ),
                host: key.host.clone(),
                reason: HOST_BLOCKED,
            }
            .into());
        }
        // bn-3rvui: a host the blocked-host count cannot record (it is
        // full) is not sent to: it could never be stopped.
        let blocks_full = {
            let mut blocks = locked(&self.shared.blocks);
            let full = blocks.untrackable(&key.host);
            if full {
                blocks.note_untracked();
            }
            full
        };
        if blocks_full {
            self.shared.skipped.fetch_add(1, Ordering::Relaxed);
            return Err(Skipped {
                message: format!(
                    "job {} skipped a request to {}: {}",
                    self.shared.id.0,
                    key.host,
                    crate::challenge::BLOCKS_FULL
                ),
                host: key.host.clone(),
                reason: HOST_BLOCKED,
            }
            .into());
        }
        let target = unreachable::target_key(&key.host, key.port);
        let (down, downs_full) = {
            let mut downs = locked(&self.shared.downs);
            let down = downs.get(&target).cloned();
            // bn-3rvui: the same for the count of connect failures.
            let full = down.is_none() && downs.untrackable(&target);
            if full {
                downs.note_untracked();
            }
            drop(downs);
            (down, full)
        };
        if downs_full {
            self.shared.skipped.fetch_add(1, Ordering::Relaxed);
            return Err(Skipped {
                message: format!(
                    "job {} skipped a request to {target}: {}",
                    self.shared.id.0,
                    unreachable::TRACKER_FULL
                ),
                host: key.host.clone(),
                reason: unreachable::HOST_UNREACHABLE,
            }
            .into());
        }
        if let Some(down) = down {
            self.shared.skipped.fetch_add(1, Ordering::Relaxed);
            return Err(Skipped {
                message: format!(
                    "job {} stopped work on {} after {} connect failures in a row; the request is skipped",
                    self.shared.id.0, down.host, down.consecutive
                ),
                host: key.host.clone(),
                reason: unreachable::HOST_UNREACHABLE,
            }
            .into());
        }
        Ok(())
    }

    /// The stop of `host:port`, when the job found it down.
    #[must_use]
    pub fn unreachable_target(&self, host: &str, port: u16) -> Option<unreachable::HostDown> {
        locked(&self.shared.downs)
            .get(&unreachable::target_key(host, port))
            .cloned()
    }

    /// The connect failures in a row at `target` (`host:port`) and the
    /// last, down or not yet.
    #[must_use]
    pub fn connect_state(&self, target: &str) -> Option<(u32, String)> {
        locked(&self.shared.downs).state(target)
    }

    /// Whether the job found `host:port` down (a stop holds for the job).
    #[must_use]
    pub fn ever_unreachable_target(&self, host: &str, port: u16) -> bool {
        self.unreachable_target(host, port).is_some()
    }

    /// Every target the job found down (a stop holds for the job), and
    /// whether the set is partial because the tracker overflowed.
    #[must_use]
    pub fn unreachable_ever(&self) -> (Vec<unreachable::HostDown>, bool) {
        locked(&self.shared.downs).ever()
    }

    /// Every target the job found down, in the order it did.
    #[must_use]
    pub fn unreachable(&self) -> Vec<unreachable::HostDown> {
        locked(&self.shared.downs).down().to_vec()
    }

    /// Reports the result of one request to `host` (the request's target
    /// host): `blocked` is its verdict, `Hop::blocked` of a response or
    /// `SendError::blocked()` when nothing was written (`egress-blocked`);
    /// `None` for an answer. A blocked one is counted (`blocked`); after
    /// `[challenge] host-limit` in a row the job stops work on the host
    /// ([`HostVerdict::Stopped`]): later `admit()` calls to it are skipped
    /// and the job's result lists it.
    pub fn record_block(&self, host: &str, blocked: Option<&Blocked>) -> HostVerdict {
        if blocked.is_some() {
            self.blocked();
        }
        let host = lanes::canonical_host(host);
        let verdict = locked(&self.shared.blocks).record(&host, blocked);
        if let HostVerdict::Stopped(stop) = &verdict {
            tracing::info!(job = self.shared.id.0, host = %stop.host, "{}", stop.describe());
        }
        verdict
    }

    /// Stop a host immediately after the one clearance retry was challenged
    /// again, independent of the ordinary configurable host-limit.
    pub fn stop_after_clearance_retry(&self, host: &str, blocked: &Blocked) -> HostVerdict {
        let host = lanes::canonical_host(host);
        let verdict = locked(&self.shared.blocks).stop_after_clearance_retry(&host, blocked);
        if let HostVerdict::Stopped(stop) = &verdict {
            tracing::info!(job = self.shared.id.0, host = %stop.host, "clearance retry remained challenged; stopped host");
        }
        verdict
    }

    /// True when the job stopped work on `host`.
    #[must_use]
    pub fn host_stopped(&self, host: &str) -> bool {
        locked(&self.shared.blocks).is_stopped(&lanes::canonical_host(host))
    }

    /// The durable-in-this-job stop evidence for `host`, when its blocked
    /// threshold or terminal clearance retry already stopped it.
    #[must_use]
    pub fn stopped_host(&self, host: &str) -> Option<HostStop> {
        let host = lanes::canonical_host(host);
        locked(&self.shared.blocks)
            .stopped()
            .iter()
            .find(|stop| stop.host == host)
            .cloned()
    }

    /// Admits one request now: the job's end, its budgets, then the window.
    ///
    /// bn-9zzik: `Ok(None)` when `may_wait` and the request budget is full
    /// of reservations, not of sent requests: one of them may still be
    /// given back, so the budget is not spent yet and the job does not end.
    /// The caller waits for one to settle ([`Shared::settle_notify`]) and
    /// asks again. Without `may_wait` (the caller holds admissions of its
    /// own, which may be the ones it would wait for), a full budget ends
    /// the job as a spent one does.
    fn admit_now(
        &self,
        label: impl Into<String>,
        may_wait: bool,
    ) -> Result<Option<Admission>, JobEnded> {
        let parts = &self.jobs.inner.parts;
        if let Some(ended) = self.shared.ended_error() {
            return Err(ended);
        }
        let exhausted = {
            let mut account = self.shared.account();
            match account.admit(parts.clock.monotonic()) {
                Err(Exhausted::Requests) if may_wait && !account.requests_spent() => {
                    return Ok(None);
                }
                other => other,
            }
        };
        if let Err(exhausted) = exhausted {
            let budget = self.budget();
            let message = match exhausted {
                Exhausted::Requests => format!(
                    "job {} sent its request budget of {}",
                    self.shared.id.0, budget.max_requests
                ),
                _ => format!(
                    "job {} ran its time budget of {} s",
                    self.shared.id.0,
                    budget.max_time.as_secs()
                ),
            };
            if exhausted == Exhausted::Time {
                parts
                    .stop
                    .stop_running_job(self.shared.id, StopReason::JobBudget, &message);
            } else {
                self.shared
                    .end_with(JobState::Budget, exhausted.reason(), &message);
            }
            return Err(self.ended());
        }
        let window = &parts.window;
        match window.admit(self.work(label), window.per_request().needed()) {
            Ok(ticket) => Ok(Some(Admission {
                jobs: self.jobs.clone(),
                shared: Arc::clone(&self.shared),
                ticket,
                slot: None,
                settled: false,
                counted: false,
                scope: None,
                target: None,
                since: unreachable::Mark::default(),
            })),
            Err(refused) => {
                self.shared.released();
                Err(self.window_refused(&refused))
            }
        }
    }

    /// bn-2umc: a ticket in the job on the stop path, for work that is not
    /// a request (the timing lane): a stop has not reached the job and the
    /// window covers one more request; else the job ends.
    fn window_ticket(&self, label: impl Into<String>) -> Result<Ticket, JobEnded> {
        let window = &self.jobs.inner.parts.window;
        window
            .admit(self.work(label), window.per_request().needed())
            .map_err(|refused| self.window_refused(&refused))
    }

    /// The window or the stop path refused: the job ends so.
    fn window_refused(&self, refused: &Refused) -> JobEnded {
        let state = match refused {
            Refused::Stopped(stop) => end_of_stop(stop.reason).0,
            Refused::Window(_) => JobState::PassStop,
        };
        self.shared
            .end_with(state, refused.reason(), &refused.to_string());
        self.ended()
    }

    fn ended(&self) -> JobEnded {
        self.shared.ended_error().unwrap_or_else(|| JobEnded {
            id: self.shared.id.0,
            state: JobState::Failed,
            reason: "ended".to_owned(),
            message: String::new(),
        })
    }

    /// Spawns `f` in the job's region: cancelled when the job stops or ends.
    ///
    /// # Errors
    ///
    /// [`RegionError`].
    pub fn spawn<F, Fut>(&self, f: F) -> Result<TaskHandle<Fut::Output>, RegionError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.shared.region.spawn(f)
    }

    /// A sent request failed (no connection, an unknown outcome).
    pub fn error(&self) {
        self.shared.account().error();
        self.jobs.counted(&self.shared);
    }

    /// Lists a request refused before admission (the job listener's gate
    /// refusals: scope, pass, own traffic), without an [`Admission`]: it is
    /// counted and listed in the result, counts toward `[jobs]
    /// max-refused` (the refusal that reaches it ends the job,
    /// `refused-limit`), and costs no unit, no request budget, no rate turn
    /// and no concurrency slot. It never waits. A caller that learns of the
    /// refusal after it was admitted uses [`Admission::refused`] instead.
    ///
    /// # Errors
    ///
    /// [`JobEnded`] when the job had already ended: nothing is counted.
    pub fn refuse(&self, code: &'static str, what: &str) -> Result<(), JobEnded> {
        if let Some(ended) = self.shared.ended_error() {
            return Err(ended);
        }
        refusal_counted(&self.jobs, &self.shared, code, what);
        Ok(())
    }

    /// A response was classed as blocked (a challenge, bn-175c).
    pub fn blocked(&self) {
        self.shared.account().blocked();
        self.jobs.counted(&self.shared);
    }

    /// The browser's own request was refused on the job's listener before
    /// `admit()` (bn-241n): nothing is spent.
    pub fn own_traffic_refused(&self) {
        self.shared.account().own_traffic_refused();
        self.jobs.counted(&self.shared);
    }
}

impl JobRef {
    /// Turns the boundary on for this job's listeners (once).
    pub fn set_state_boundary(&self, boundary: Arc<StateBoundary>) {
        let _ = self.shared.boundary.set(boundary);
    }

    /// The boundary, when a crawl set one.
    #[must_use]
    pub fn state_boundary(&self) -> Option<&Arc<StateBoundary>> {
        self.shared.boundary.get()
    }

    /// bn-32o40: limits this job's listeners to one origin (scheme, host
    /// and port), once: every request and `CONNECT` to another is refused
    /// (`visit-off-origin`, `listener::JobTraffic`). A browser visit sets it
    /// before its listener opens.
    pub fn set_origin_limit(&self, origin: teapot_core::flow::Destination) {
        let _ = self.shared.origin_limit.set(origin);
    }

    /// The origin limit, when a visit set one.
    #[must_use]
    pub fn origin_limit(&self) -> Option<&teapot_core::flow::Destination> {
        self.shared.origin_limit.get()
    }
}

/// bn-29t8: a running job that has sent nothing for a while
/// ([`Jobs::stall_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStall {
    /// How long since its last request was sent (or since it started).
    pub idle: Duration,
    /// Its requests admitted and not yet settled: in flight, or waiting
    /// for a turn of the per-host limiter.
    pub admitted: u64,
    /// Why its waiting requests wait, one line per host
    /// ([`Lanes::waits_of`]); empty when none waits for a turn.
    pub waits: Vec<String>,
}

/// One admitted request of a job (module docs). Settle it with
/// [`sent`](Self::sent) or [`refused`](Self::refused); dropping it frees
/// its slots and counts nothing.
#[derive(Debug)]
pub struct Admission {
    jobs: Jobs,
    shared: Arc<Shared>,
    ticket: Ticket,
    /// The host's turn and concurrency slot (`lanes`).
    slot: Option<lanes::LaneSlot>,
    settled: bool,
    /// Counted sent already ([`connected`](Self::connected)).
    counted: bool,
    scope: Option<ScopePermit>,
    /// bn-3m6r: the target (`host:port`) the request goes to, for the
    /// job's count of connect failures: every job-owned send settles here.
    target: Option<String>,
    /// bn-3rvui: the job's failures counted when the request was let go to
    /// its target: its connect is newer than those and no other
    /// (`unreachable` module docs).
    since: unreachable::Mark,
}

impl Admission {
    /// The request starts on its upstream connection (bn-2avz: the job
    /// listener): it counts as sent now, against the request budget and
    /// with its pass unit, so a job that ends while it is in flight (its
    /// region cancels the exchange before it settles) still has it in
    /// `sent` and `units`. Once only; [`sent`](Self::sent) after it, or a
    /// drop, then only frees the host's slot.
    pub fn connected(&mut self) {
        self.reached();
        if self.counted {
            return;
        }
        self.counted = true;
        if let Some(scope) = &mut self.scope {
            scope.sent();
        }
        self.count_sent();
    }

    /// bn-3m6r: a connect to the target worked: the count starts again,
    /// unless a failure there was counted after this request was let go
    /// (bn-3rvui: its connect is older than that failure). A stop holds.
    fn reached(&self) {
        if let Some(target) = &self.target {
            locked(&self.shared.downs).answered(target, self.since);
        }
    }

    /// bn-3m6r: the send to the target did not connect when `reason` is
    /// [`CONNECT_FAILED`]: one more failure in a row there. The one place a
    /// connect failure is counted, whatever else the caller does with the
    /// admission ([`Self::refused`], [`Self::failed`],
    /// [`Self::sent_unanswered`]).
    fn count_connect_failure(&self, reason: &str) {
        if reason != CONNECT_FAILED {
            return;
        }
        if let Some(target) = &self.target {
            let verdict = locked(&self.shared.downs).failed(target, reason);
            if let unreachable::DownVerdict::Down(down) = &verdict {
                tracing::info!(job = self.shared.id.0, host = %down.host, "{}", down.describe());
            }
        }
    }

    /// Counts the request sent: the request budget, its units, and the time
    /// (bn-29t8: how long the job has sent nothing).
    fn count_sent(&self) {
        let now = self.jobs.inner.parts.clock.monotonic();
        let mut account = self.shared.account();
        account.sent(UNITS_PER_SEND);
        account.note_sent(now);
        drop(account);
        // bn-9zzik: a reservation settled; a request waiting on a budget
        // full of reservations reads the account again.
        self.shared.settle_notify.notify_waiters();
        self.jobs.counted(&self.shared);
    }

    /// The request's ticket on the stop path, in the job: `check()` before
    /// each write, every wait inside `cut()`.
    #[must_use]
    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// The request was written (call it once its answer is read or it
    /// failed): it counts against the request budget and in `units`
    /// ([`UNITS_PER_SEND`], ceiling or not), and the host's slot frees.
    pub fn sent(mut self) {
        self.settled = true;
        self.reached();
        if let Some(slot) = self.slot.take() {
            slot.sent();
        }
        if !self.counted {
            if let Some(scope) = &mut self.scope {
                scope.sent();
            }
            self.count_sent();
        }
    }

    /// The request was refused (scope, pass, a redirect off scope) and not
    /// sent: no unit, no request budget; counted and listed in the result
    /// (`what`: the URL). The refusal that reaches `[jobs] max-refused`
    /// ends the job (`refused-limit`): the next `admit()` says so.
    pub fn refused(mut self, reason: &str, what: &str) {
        self.settled = true;
        self.count_connect_failure(reason);
        // Not sent: the host's turn is given back.
        drop(self.slot.take());
        self.shared.released();
        refusal_counted(&self.jobs, &self.shared, reason, what);
    }

    /// bn-3rvui: the send failed with no answer and the caller does not
    /// list it as a refusal (`reason`: its code). Settled as a drop is (the
    /// slot frees; nothing more is counted sent), and a [`CONNECT_FAILED`]
    /// counts toward the target's stop as a refusal with that reason does.
    /// The caller counts the job's error.
    pub fn failed(mut self, reason: &str) {
        self.count_connect_failure(reason);
        self.settled = true;
        self.unsettled_drop();
    }

    /// bn-3rvui: the caller counts the send as sent, like
    /// [`sent`](Self::sent), but no answer came (`reason`: why), so it
    /// never starts the target's count again; a [`CONNECT_FAILED`] counts
    /// toward the target's stop.
    pub fn sent_unanswered(mut self, reason: &str) {
        self.settled = true;
        self.count_connect_failure(reason);
        if let Some(slot) = self.slot.take() {
            slot.sent();
        }
        if !self.counted {
            if let Some(scope) = &mut self.scope {
                scope.sent();
            }
            self.count_sent();
        }
    }

    /// What dropping an unsettled admission does: a request counted sent
    /// ([`connected`](Self::connected)) used its turn; any other gives it
    /// back.
    fn unsettled_drop(&mut self) {
        if self.counted {
            // Sent (`connected`) and cut before it settled: its turn was
            // used; the host's slot frees.
            if let Some(slot) = self.slot.take() {
                slot.sent();
            }
        } else {
            self.shared.released();
        }
    }
}

/// One refusal, counted and listed; the one at `[jobs] max-refused` ends
/// the job (`refused-limit`). Shared by [`Admission::refused`] (after its
/// slot is freed) and [`JobRef::refuse`] (no admission).
fn refusal_counted(jobs: &Jobs, shared: &Shared, reason: &str, what: &str) {
    // bn-td0z: a refusal's subject that names a URL is listed as the record
    // holds one (no user information, no secret value).
    let what = teapot_api::registry::text_for_record(what);
    let what = what.as_str();
    let at_limit = shared.account().refused_unadmitted(reason, what);
    jobs.counted(shared);
    if at_limit {
        let max = shared.account().budget().max_refused;
        shared.end_with(
            JobState::RefusedLimit,
            Exhausted::Refused.reason(),
            &format!(
                "job {} reached {max} refused requests ([jobs] max-refused)",
                shared.id.0
            ),
        );
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.unsettled_drop();
    }
}

#[cfg(test)]
mod wait_owner_tests;

#[cfg(test)]
mod reservation_stop_tests;

#[cfg(test)]
mod solve_generation_tests;

#[cfg(test)]
mod solve_controls_tests {
    use super::JobSpec;

    #[test]
    fn job_kinds_cannot_solve_without_explicit_command_authority() {
        for kind in [
            "replay",
            "authz-compare",
            "race",
            "minimise",
            "macro-run",
            "macro-verify",
        ] {
            assert!(!JobSpec::new(kind, serde_json::json!({})).challenge_solve);
        }
        assert!(
            JobSpec::new("replay-macro", serde_json::json!({}))
                .solve()
                .headed_solve(true)
                .challenge_solve
        );
        assert!(
            JobSpec::new("scan", serde_json::json!({}))
                .solve()
                .challenge_solve
        );
        assert!(
            !JobSpec::new("scan", serde_json::json!({}))
                .solve()
                .no_solve()
                .challenge_solve
        );
    }
}
