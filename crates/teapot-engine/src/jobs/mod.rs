//! Jobs (plan 5.4, 6.6, 7.2, 9.5): the one API every job uses: the crawl,
//! `authz compare`, `macros run` and `macros verify` in M4; scan and fuzz in
//! M5.
//!
//! `Jobs::start(cx, spec) -> JobHandle` checks the window and the stop
//! latch, takes a `JobId` from `crate::lua::next_job_id` (the one counter;
//! Lua jobs share it, so job-scoped stops never collide: lead, bn-2ci),
//! opens a child region, records the job row (`teapot_store::jobs`) and
//! gives the job `admit()` for each request (request budget, time budget,
//! stop, window) plus counters. Refusals cost no unit and no request budget
//! and end the job at `[jobs] max-refused`. `JobHandle::finish(result)`
//! writes the end state. Job I/O runs in the job's region; `stop_job`
//! cancels it; completions of a cancelled job are dropped by id. A `JobPlan`
//! gives the `--dry-run` estimate beside the pass ceiling left.
//!
//! # A job, start to end
//!
//! ```no_run
//! use teapot_engine::jobs::{JobSpec, Jobs, RequestTarget};
//! # async fn send_one(_: &asupersync::Cx, _: &teapot_engine::stop::Ticket, _: &str) -> Result<(), String> { Ok(()) }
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
//!     // One admission per request: budgets, stop, window. An error means
//!     // the job is over (budget, refused-limit, stopped, pass-stop).
//!     let target = RequestTarget::new("https", "app.example", 443);
//!     let Ok(admission) = job.admit(cx, format!("crawl {url}"), &target).await else { break };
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
//!         Ok(()) => admission.sent(),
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
//! at its next `admit()` and cut nothing in flight. The first end wins.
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
//! Owner: bn-1woy (this file, `record.rs`, `region.rs`, `budget.rs`).
//! `listener.rs` (the per-job proxy listener) is bn-241n's. M4,
//! notes/m4-layout.md.

pub mod budget;
pub mod listener;
pub mod record;
pub mod region;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::TaskHandle;
use hallpass::stamp;
use serde::Serialize;
use serde_json::{Value, json};
use teapot_api::registry::{ErrorClass, Failure};
use teapot_store::config::jobs::JobLimits;
use teapot_store::jobs::{JobEnd, NewJob, PassRef};
use time::OffsetDateTime;

pub use budget::{Account, Budget, Exhausted, JobPlan, RefusedRequest};
pub use record::{JobRecords, MemoryRecords, RecordOp, WriterRecords};
pub use region::{JobRegion, RegionError};
pub use teapot_store::jobs::{JobCounters, JobState};

use crate::allocator::{Allocator, Draw};
use crate::clock::SharedClock;
use crate::gate::Gate;
use crate::gate::scope::ScopeSnapshot;
use crate::gate::window::{Refused, Window};
use crate::stop::{
    Interruption, JobId, StopController, StopReason, StopRecord, Ticket, Work, WorkKind,
};

/// Counted events between two writes of a running job's counters.
pub const COUNTERS_EVERY: u64 = 100;
/// How long engine teardown waits for the job rows to be written.
pub const FLUSH_AT_STOP: Duration = Duration::from_secs(5);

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
}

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
        }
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
}

/// A job could not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    /// The window does not cover a request, or a pass stop is latched
    /// (exit 4).
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The row cannot be written (capture is not running).
    #[error("{0}")]
    NotRecorded(String),
    /// The runtime refused the job's region.
    #[error("the job's region could not be opened: {0}")]
    Region(String),
}

impl Failure for StartError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Refused(e) => e.class(),
            Self::NotRecorded(_) | Self::Region(_) => ErrorClass::System,
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::Refused(e) => e.reason(),
            Self::NotRecorded(_) => "capture-not-running",
            Self::Region(_) => "job-region",
        }
    }

    fn fix(&self) -> Option<String> {
        match self {
            Self::Refused(e) => e.fix(),
            Self::NotRecorded(_) => Some("teapot proxy capture resume".to_owned()),
            Self::Region(_) => None,
        }
    }
}

/// `admit()` refused: the job is over. Stop sending and call
/// [`JobHandle::finish`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("job {id} has ended ({state}, {reason}): {message}")]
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
}

/// The jobs for `proxy status --json` (`health.jobs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobsStatus {
    /// Jobs running now, by id.
    pub active: Vec<ActiveJob>,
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

/// One job's live state, shared by its handle, its admissions, its stop
/// callback and the status.
#[derive(Debug)]
struct Shared {
    id: JobId,
    kind: String,
    started_at: OffsetDateTime,
    account: Mutex<Account>,
    end: Mutex<Option<End>>,
    /// The end row was written (or queued): it is written once.
    recorded: AtomicBool,
    /// Counted events since the counters were last written.
    unwritten: AtomicU64,
    region: JobRegion,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn account(&self) -> MutexGuard<'_, Account> {
        locked(&self.account)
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
            message: message.to_owned(),
        });
        true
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

    /// A stop reached the job's life ticket (module docs, "Stops and ends").
    /// Never blocks: it runs inside the stop.
    fn stop_reached(&self, interruption: &Interruption) {
        let (state, reason) = end_of_stop(interruption.reason);
        self.end_with(state, reason, &interruption.message);
        self.region.cancel("the job was stopped");
    }
}

/// The end state and reason a stop gives a job.
const fn end_of_stop(reason: StopReason) -> (JobState, &'static str) {
    match reason {
        StopReason::Operator => (JobState::Stopped, "operator"),
        StopReason::JobBudget => (JobState::Budget, "budget-time"),
        other => (JobState::PassStop, other.as_str()),
    }
}

struct Inner {
    parts: JobsParts,
    active: Mutex<BTreeMap<u64, Arc<Shared>>>,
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

impl Jobs {
    /// The jobs over `parts`.
    #[must_use]
    pub fn new(parts: JobsParts) -> Self {
        Self {
            inner: Arc::new(Inner {
                parts,
                active: Mutex::new(BTreeMap::new()),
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

    /// Starts a job (module docs): the window and the stop latch are
    /// checked for one request, the id is taken, the region opened, the
    /// row written (`running`, with the scope, settings, pass, budgets).
    ///
    /// # Errors
    ///
    /// [`StartError`]: nothing was recorded and nothing runs.
    pub async fn start(&self, cx: &Cx, spec: JobSpec) -> Result<JobHandle, StartError> {
        let parts = &self.inner.parts;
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
        let shared = Arc::new(Shared {
            id,
            kind: spec.kind.clone(),
            started_at,
            account: Mutex::new(Account::new(budget, parts.clock.monotonic())),
            end: Mutex::new(None),
            recorded: AtomicBool::new(false),
            unwritten: AtomicU64::new(0),
            region,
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
        parts.records.write(RecordOp::Start(Box::new(NewJob {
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
        })));
        locked(&self.inner.active).insert(id.0, Arc::clone(&shared));
        self.inner.started.fetch_add(1, Ordering::Relaxed);
        // Any stop that reaches the job's life ticket ends it.
        let weak = Arc::downgrade(&shared);
        life.on_interrupt(Box::new(move |interruption| {
            if let Some(shared) = weak.upgrade() {
                shared.stop_reached(interruption);
            }
        }));
        self.arm_time_budget(&shared, budget.max_time);
        tracing::info!(job = id.0, kind = %shared.kind, "job started");
        Ok(JobHandle {
            job: JobRef {
                jobs: self.clone(),
                shared,
            },
            life: Some(life),
        })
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
            shared.end_with(JobState::Budget, Exhausted::Time.reason(), &message);
            stop.stop_job(shared.id, StopReason::JobBudget, message);
        });
        if let Err(e) = armed {
            // `admit()` still refuses from the deadline on.
            tracing::warn!(job = shared.id.0, error = %e, "the job's time budget timer did not start");
        }
    }

    /// `jobs stop` (bn-19mi): stops one job, cutting its requests in flight;
    /// its end state is `stopped`. `None` when no such job is running here.
    #[allow(
        clippy::must_use_candidate,
        reason = "most callers only want the stop; the record is also in the stop history"
    )]
    pub fn stop_job(&self, id: JobId, message: &str) -> Option<StopRecord> {
        let shared = locked(&self.inner.active).get(&id.0).cloned()?;
        shared.end_with(JobState::Stopped, "operator", message);
        Some(
            self.inner
                .parts
                .stop
                .stop_job(id, StopReason::Operator, message),
        )
    }

    /// Engine teardown: every running job ends `stopped` (reason
    /// `engine-stopping`), its requests are cut and its row written; then
    /// waits at most [`FLUSH_AT_STOP`] for the rows. Returns how many jobs
    /// it ended.
    pub fn shutdown(&self, message: &str) -> usize {
        let running: Vec<Arc<Shared>> = locked(&self.inner.active).values().cloned().collect();
        for shared in &running {
            shared.end_with(JobState::Stopped, "engine-stopping", message);
            self.inner
                .parts
                .stop
                .stop_job(shared.id, StopReason::Operator, message);
            self.end_job(shared, json!({}));
        }
        if !running.is_empty() && !self.inner.parts.records.flush(FLUSH_AT_STOP) {
            tracing::warn!("job rows were still being written when the engine stopped");
        }
        running.len()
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
                }
            })
            .collect();
        JobsStatus {
            active,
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
        shared.end_with(JobState::Completed, "completed", "");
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
            result.insert("ended_because".to_owned(), json!(end.message));
        }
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
        self.inner.parts.records.write(RecordOp::Finish {
            id: shared.id.0,
            end: Box::new(JobEnd {
                state: end.state,
                ended_at: self.inner.parts.clock.now_utc(),
                reason,
                result,
                counters,
            }),
        });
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
        self.job.shared.end_with(JobState::Failed, reason, message);
        let outcome = self.job.jobs.end_job(&self.job.shared, result);
        self.life = None;
        outcome
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.job.shared.recorded.load(Ordering::Acquire) {
            self.check_life();
            self.job.shared.end_with(
                JobState::Failed,
                "abandoned",
                "the job ended without a result",
            );
            let _ = self.job.jobs.end_job(&self.job.shared, json!({}));
        }
    }
}

/// Where one request of a job goes: what `admit()` is given, so the
/// per-host limits shared by every job (bn-2umc) can sit behind it.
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
}

impl JobRef {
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

    /// Admits one request to `target` (module docs): the job is not ended,
    /// its budgets have room, no stop reached it, the window covers one
    /// more request, and (bn-2umc) the per-host limits shared by all jobs
    /// let it go. The admission's ticket is in the job, so a stop cuts it.
    ///
    /// # Errors
    ///
    /// [`JobEnded`]: stop sending and call [`JobHandle::finish`].
    pub async fn admit(
        &self,
        cx: &Cx,
        label: impl Into<String>,
        target: &RequestTarget,
    ) -> Result<Admission, JobEnded> {
        if let Some(ended) = self.shared.ended_error() {
            return Err(ended);
        }
        // bn-2umc: the per-host rate and concurrency limiter (all jobs).
        host_limit(cx, target).await;
        self.admit_now(label)
    }

    fn admit_now(&self, label: impl Into<String>) -> Result<Admission, JobEnded> {
        let parts = &self.jobs.inner.parts;
        if let Some(ended) = self.shared.ended_error() {
            return Err(ended);
        }
        let exhausted = self.shared.account().admit(parts.clock.monotonic());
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
            self.shared
                .end_with(JobState::Budget, exhausted.reason(), &message);
            if exhausted == Exhausted::Time {
                parts
                    .stop
                    .stop_job(self.shared.id, StopReason::JobBudget, message);
            }
            return Err(self.ended());
        }
        match parts
            .window
            .admit(self.work(label), parts.window.per_request().needed())
        {
            Ok(ticket) => Ok(Admission {
                jobs: self.jobs.clone(),
                shared: Arc::clone(&self.shared),
                ticket,
                settled: false,
            }),
            Err(refused) => {
                self.shared.account().released();
                let state = match &refused {
                    Refused::Stopped(stop) => end_of_stop(stop.reason).0,
                    Refused::Window(_) => JobState::PassStop,
                };
                self.shared
                    .end_with(state, refused.reason(), &refused.to_string());
                Err(self.ended())
            }
        }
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

/// bn-2umc: the per-host rate and concurrency limiter shared by every job
/// (defaults 10 requests a second and 4 at once per host, keys under
/// `[jobs]`, virtual time through `SharedClock`) goes here. Today it lets
/// every request go at once; `admit()` already awaits it, so its callers
/// do not change when it lands.
fn host_limit(_cx: &Cx, _target: &RequestTarget) -> std::future::Ready<()> {
    std::future::ready(())
}

/// One admitted request of a job (module docs). Settle it with
/// [`sent`](Self::sent) or [`refused`](Self::refused); dropping it frees
/// its slot and counts nothing.
#[derive(Debug)]
pub struct Admission {
    jobs: Jobs,
    shared: Arc<Shared>,
    ticket: Ticket,
    settled: bool,
}

impl Admission {
    /// The request's ticket on the stop path, in the job: `check()` before
    /// each write, every wait inside `cut()`.
    #[must_use]
    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// The request was written: it counts against the request budget, with
    /// its pass unit when requests are metered.
    pub fn sent(mut self) {
        self.settled = true;
        let units = u64::from(self.jobs.inner.parts.allocator.is_metered());
        self.shared.account().sent(units);
        self.jobs.counted(&self.shared);
    }

    /// The request was refused (scope, pass, a redirect off scope) and not
    /// sent: no unit, no request budget; counted and listed in the result
    /// (`what`: the URL). The refusal that reaches `[jobs] max-refused`
    /// ends the job (`refused-limit`): the next `admit()` says so.
    pub fn refused(mut self, reason: &str, what: &str) {
        self.settled = true;
        let at_limit = self.shared.account().refused(reason, what);
        self.jobs.counted(&self.shared);
        if at_limit {
            let max = self.shared.account().budget().max_refused;
            self.shared.end_with(
                JobState::RefusedLimit,
                Exhausted::Refused.reason(),
                &format!(
                    "job {} reached {max} refused requests ([jobs] max-refused)",
                    self.shared.id.0
                ),
            );
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if !self.settled {
            self.shared.account().released();
        }
    }
}
