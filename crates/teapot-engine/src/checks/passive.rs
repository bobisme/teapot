//! The passive check runner (plan 3.2, 3.3, 6.5, 8).
//!
//! A follower behind the writer, like the site-map follower
//! (`crate::discovery`). It takes committed flows in id order from
//! `passive_state.watermark` (`sql/v8_m5.sql`, survives restart), skips
//! out-of-scope flows and, unless `[checks] passive-origins`, flows of
//! origin scan, fuzz, race and minimise, and runs every enabled passive
//! check on each of the others in the check state, on a read-only snapshot
//! with at most `[checks] passive-body` bytes of decoded body per message.
//! `proxy status` shows the backlog (`Pending::passive_backlog`).
//! [`replay`] runs the checks over history for `scan start --passive
//! <filter>` (bn-8gw9 wires it). Never sends.
//!
//! # Flows in progress (bn-3k31k)
//!
//! A flow is looked at as soon as its response head is in, often before its
//! body is. A call that asks for what may still change (a body, a tag, how
//! the flow ends) has judged nothing: its result is dropped, whatever it is,
//! and it is made again when the flow has ended. [`waiting`] holds the flows
//! this is due for, and says which may wait. `calls`, `ok` and `coverage`
//! count a call once it judged all it asked for; a failure always counts.
//! The flows that wait show as `pending.passive_waiting` and in
//! [`waiting_advice`].
//!
//! So every finding and lead rests on a flow that ended, or on what of a flow
//! in progress cannot change any more. A call that has to be settled earlier
//! (too many flows wait; a [`replay`] does not wait) and asked for more is
//! incomplete: `body-open` coverage, never a finding.
//!
//! # Lead rules (bn-1fcx)
//!
//! Beside the checks, every flow is given to each lead rule (`t.lead`) that
//! runs ([`lead_rules`]: a later place's rule of an id replaces an earlier
//! one's). A rule is called as a passive call under its own id (same check
//! state, read-only flow, budgets, counters and health, so 20 failures in a
//! row quarantine it alone); its leads come back as JSON, go through
//! `ctx.leads.raise` (redacted, merged by rule, shape and point, ranked) and
//! are never findings. A [`replay`] runs checks only: a lead is raised once
//! per flow as it is captured.
//!
//! # Never sends, never changes anything
//!
//! A call is a [`JobKind::Passive`] job: the check state's scheduler
//! refuses every operation of it except the reads (`t.flows.list`,
//! `t.flows.get`, `t.sessions.list`, `t.sessions.get` without values, and
//! `t.cmd` of a built-in read-only command that sends nothing, the list
//! [`read_only_commands`] computes), before any runner sees it:
//! `t.http.send`, `t.http.send_all`, any other `t.cmd` and anything an
//! later milestone adds raise `not-in-passive` (`{code, reason, message,
//! fix}`, `teapot_lua::error`). The flow object is read-only. A check
//! reports by returning: [`parse_reports`].
//!
//! # Off the hot path
//!
//! The runner is one task on the engine runtime. Its reads (rows, flows,
//! bodies) run on its own reader thread over its own read connection, so
//! no capture write ever waits for it; its writes (findings through the
//! recorder, the watermark) are writer jobs, deferred while capture records
//! wait for the writer. It holds one flow at a time (a bounded queue of
//! one: rows are read [`BATCH`] at a time, ids only), so when it falls
//! behind the backlog grows in `pending.passive_backlog`, a warning says so
//! once past [`BEHIND`] flows, and it catches up from the store.
//!
//! # Budgets
//!
//! Each call (one check on one flow) gets `[checks] passive-instructions`
//! Lua instructions across all its resumes and `[checks] passive-time-ms`
//! of runtime time starting when the check thread takes the job. Past either
//! limit it fails, the failure counts for its check id ([`CheckCounters`]),
//! and the next check and the next flow go on. The time bound covers native
//! calls the instruction count sees as one (`t.html.parse` of the same body
//! in a loop): the job is ended at its first instruction after the deadline.
//! A job that waits five seconds to start is skipped as queue overload and
//! does not affect the check's failure streak.
//!
//! # Restart
//!
//! The watermark is written after a batch's findings: a kill between a
//! finding and the watermark checks those flows again at the next start,
//! and the fingerprint merge (`teapot_store::findings::record`) makes the
//! second report the same finding with the same evidence row. No flow is
//! skipped: the watermark passes a flow only once it was decided, or together
//! with its row in `passive_waiting`, from which the next start judges it.
//!
//! # Credentials
//!
//! Reports go through the recorder, which redacts. This module's logs,
//! counters and errors hold check ids, flow ids and reason words, never a
//! header, body or Lua message.
//!
//! Owner: bn-hga0 (M5, notes/m5-layout.md).

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::{mpsc, oneshot};
use asupersync::time::{sleep, timeout, timeout_at};
use asupersync::types::Time;
use serde::Serialize;
use serde_json::Value;
use teapot_api::commands::scan::{ScanPassive, ScanPassiveHistory};
use teapot_api::registry::{Advice, AdviceLevel, Effect};
use teapot_core::filter::Filter;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, PointRef, Severity,
};
use teapot_core::flow::body::Completeness;
use teapot_core::flow::{BodyPresence, Flow, FlowId, FlowState, Origin};
use teapot_core::scope::Scope;
use teapot_core::shape::{Input, Shape};
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::lead::{LeadOut, LeadReg, MAX_LEADS_PER_CALL};
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::handoff::{Asked, BodyState, FlowSnapshot};
use teapot_lua::ops::{Caller, Job, JobError, JobId, JobKind, JobResult, JobStartFn, PassiveCall};
use teapot_store::budget::CaptureState;
use teapot_store::config::checks::PassiveLimits;
use teapot_store::index::{IndexSink as _, WriterLoad};
use teapot_store::project::ProjectDir;
use teapot_store::query::{BodyRead, FlowReader, ListOptions, MAX_BODY_READ, Order, SortKey};
use teapot_store::record::MessageKind;

use teapot_lua::script::Source;

use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport, RecordError};
use crate::leads::progress::RulesProgress;
use crate::leads::{LeadOrigin, LeadSource, LeadsError, RaiseInput};
use crate::lua::loader::ScriptStatus;

pub mod waiting;

use teapot_store::passive::{self as store, Changes, FlowRow};
use waiting::{Kind, Left, MAX_WAITING, PATIENCE, Progress, Waiting};

/// Rows read per look at the store (ids and states only; flows are loaded
/// one at a time).
pub const BATCH: usize = 64;

/// Backlog past which the runner says it is behind (a warning, once).
pub const BEHIND: u64 = 1_000;

/// Reports one call may return; the rest are dropped and counted.
pub const MAX_REPORTS_PER_CALL: usize = 16;

/// Flows one [`replay`] checks at most.
pub const MAX_REPLAY_FLOWS: u64 = 100_000;

/// The wait between looks when nothing is new, on the runtime clock.
const IDLE: Duration = Duration::from_millis(50);

/// The wait before trying again when the check state or the writer is not
/// taking work (a stop latched, capture paused).
const RETRY: Duration = Duration::from_millis(250);

/// How long a submitted call may wait for the check thread to start it.
const QUEUE_WAIT: Duration = Duration::from_secs(5);

/// How long a call ended by its time budget may take to hand back its
/// result (a native call it is in finishes first).
const CANCEL_GRACE: Duration = Duration::from_secs(5);

/// A hang guard for one read on the reader thread.
const READ_GUARD: Duration = Duration::from_secs(30);

/// The longest the runner defers a writer job while capture records wait
/// for the writer; then it goes ahead (the writer runs jobs between
/// batches, so it never holds a capture commit).
const WRITER_DEFER: Duration = Duration::from_secs(2);

/// The coverage word of a call that asked for what its flow did not have yet
/// (a body), on a flow judged before it ended (bn-3k31k).
pub const BODY_OPEN: &str = "body-open";

/// Counters of one check id: the seam bn-gmw9's health reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckCounters {
    /// Calls that started.
    pub calls: u64,
    /// Calls that returned (with or without reports).
    pub ok: u64,
    /// Calls that failed, every kind below included.
    pub failures: u64,
    /// Of those, past `[checks] passive-instructions`.
    pub instruction_limits: u64,
    /// Of those, past `[checks] passive-time-ms`.
    pub timeouts: u64,
    /// Of those, an uncaught `not-in-passive` (a send or a change tried).
    pub not_in_passive: u64,
    /// Of those, a return value that is not reports.
    pub bad_results: u64,
    /// Failures in a row, up to the last call.
    pub consecutive_failures: u64,
    /// Reports recorded.
    pub reports: u64,
    /// Reports the recorder refused (bad field) or that were over
    /// [`MAX_REPORTS_PER_CALL`].
    pub reports_dropped: u64,
    /// Calls skipped because health said no ([`PassiveHealth::allow`]).
    pub skipped: u64,
    /// Calls skipped because the check thread did not start them in time.
    pub queue_skips: u64,
    /// Calls that could not fully judge their flow, by fixed reason word
    /// (`read-cut`, `body-cut-by-engine`, ...), at most 16 words. Coverage,
    /// never findings.
    pub coverage: BTreeMap<String, u64>,
    /// The reason word of the last failure (`instruction-limit`,
    /// `timeout`, `not-in-passive`, `error`, ...): never a message.
    pub last_failure: Option<String>,
}

/// What one call ended with, as health sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallOutcome {
    /// It returned this many reports.
    Ok {
        /// Reports it returned.
        reports: usize,
    },
    /// It failed; the reason word.
    Failed {
        /// `instruction-limit`, `timeout`, `not-in-passive`, `bad-result`,
        /// `error`, or another reason or error kind word.
        reason: String,
    },
    /// The check thread did not start the call within the queue wait limit.
    QueueSkipped,
}

/// The health seam (bn-gmw9): asked before each call, told after it.
/// The runner keeps its own [`CheckCounters`] whatever this does.
pub trait PassiveHealth: Send + Sync {
    /// False to skip the call (a disabled check). Calls already decided
    /// for a flow ask again, so a disable reaches the next call.
    fn allow(&self, check: &str) -> bool;
    /// One call's outcome.
    fn observe(&self, check: &str, outcome: &CallOutcome);
    /// A call that returned could not fully judge its flow (a size, count or
    /// parser bound): the fixed reason words it gave. Coverage, never a
    /// finding.
    fn coverage(&self, _check: &str, _reasons: &[String]) {}
}

/// Health that allows every call (until bn-gmw9 attaches its own).
#[derive(Debug, Default)]
struct AllowAll;

impl PassiveHealth for AllowAll {
    fn allow(&self, _check: &str) -> bool {
        true
    }
    fn observe(&self, _check: &str, _outcome: &CallOutcome) {}
}

/// The runner's numbers, for `proxy status` and tests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PassiveStatus {
    /// `starting`, `running`, `waiting` (capture paused, a stop latched,
    /// the check state not taking jobs), `failed` (no reader) or `stopped`.
    pub state: String,
    /// The stored watermark: every flow at or below it was decided, or is
    /// stored as waiting (`waiting`).
    pub watermark: u64,
    /// The flows decided in this run up to (written at the next batch end).
    /// A flow in progress counts when it ends, or once it took longer than
    /// [`waiting::PATIENCE`]; one with no response counts at once.
    pub decided: u64,
    /// The newest flow id seen.
    pub newest: u64,
    /// Flows the runner has not come to yet.
    pub backlog: u64,
    /// Flows in scope that have not ended: each is judged when it does
    /// (bn-3k31k), so what the checks say of them is not final.
    pub waiting: u64,
    /// Flows given up before they ended because too many waited: what a check
    /// asked for that was still to come is not judged.
    pub judged_open: u64,
    /// True while the backlog is past [`BEHIND`].
    pub behind: bool,
    /// Flows processed without a passive check expiring in the queue. A flow
    /// in progress counts when it ends.
    pub flows_checked: u64,
    /// Flows skipped: out of scope when they ended.
    pub skipped_out_of_scope: u64,
    /// Flows skipped: origin scan, fuzz, race or minimise.
    pub skipped_origin: u64,
    /// Flows skipped: nothing to check (malformed, passthrough, no
    /// request line, teapot's own browser traffic).
    pub skipped_other: u64,
    /// Per check id.
    pub checks: BTreeMap<String, CheckCounters>,
}

/// The lead rules' capacity snapshots: the cross-flow rules', the OAuth
/// rules'.
type Capacities = (
    crate::leads::cross::CapacityStatus,
    crate::leads::oauth::Capacity,
);

/// How long and how many flows wait: the constants, unless a test sets
/// others.
#[derive(Debug, Clone, Copy)]
struct Patience {
    /// [`PATIENCE`].
    time: Duration,
    most: usize,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            time: PATIENCE,
            most: MAX_WAITING,
        }
    }
}

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    patience: Mutex<Patience>,
    status: Mutex<PassiveStatus>,
    health: Mutex<Option<Arc<dyn PassiveHealth>>>,
    /// bn-3li3: the lead rules' positions, for `leads list --wait`.
    rules: RulesProgress,
    /// The last cross-flow capacity snapshot, available after the follower starts.
    cross_capacity: Mutex<Option<crate::leads::cross::CapacityStatus>>,
    /// The last OAuth rules' capacity snapshot (bn-33mr9), likewise.
    oauth_capacity: Mutex<Option<crate::leads::oauth::Capacity>>,
}

impl Shared {
    fn status(&self) -> std::sync::MutexGuard<'_, PassiveStatus> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn patience(&self) -> Patience {
        *self.patience.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cross_capacity(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<crate::leads::cross::CapacityStatus>> {
        self.cross_capacity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn oauth_capacity(&self) -> std::sync::MutexGuard<'_, Option<crate::leads::oauth::Capacity>> {
        self.oauth_capacity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn set_capacity(&self, (cross, oauth): Capacities) {
        *self.cross_capacity() = Some(cross);
        *self.oauth_capacity() = Some(oauth);
    }

    fn health(&self) -> Arc<dyn PassiveHealth> {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| Arc::new(AllowAll))
    }

    fn set_state(&self, state: &str) {
        let mut s = self.status();
        if s.state != state && s.state != "stopped" {
            state.clone_into(&mut s.state);
        }
    }

    fn counted(&self, check: &str, f: impl FnOnce(&mut CheckCounters)) {
        let mut s = self.status();
        f(s.checks.entry(check.to_owned()).or_default());
    }
}

/// The engine's passive runner (`EngineCtx::passive`).
pub struct Passive {
    limits: PassiveLimits,
    shared: Arc<Shared>,
    started: AtomicBool,
}

impl std::fmt::Debug for Passive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passive")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Passive {
    /// A runner with `[checks]` limits, not started.
    #[must_use]
    pub fn new(limits: PassiveLimits) -> Self {
        let shared = Shared::default();
        "starting".clone_into(&mut shared.status().state);
        Self {
            limits,
            shared: Arc::new(shared),
            started: AtomicBool::new(false),
        }
    }

    /// The limits in force.
    #[must_use]
    pub const fn limits(&self) -> PassiveLimits {
        self.limits
    }

    /// Starts the follower on the engine runtime. Call once, after the
    /// first script load (so the first flows meet the loaded checks); a
    /// second call does nothing. A failure is logged; capture never
    /// depends on the runner.
    pub fn start(&self, engine: &Arc<EngineCtx>) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(engine);
        let shared = Arc::clone(&self.shared);
        let limits = self.limits;
        let project = engine.project.clone();
        if let Err(e) = engine.tasks.0.try_spawn_with_cx(move |cx| async move {
            follow(&cx, weak, shared, limits, project).await;
        }) {
            tracing::warn!(error = ?e, "the passive check runner did not start: no passive checks run");
            self.shared.set_state("failed");
            self.shared.rules.end();
        }
    }

    /// bn-3li3: the lead rules' positions (the per-flow rules' and the
    /// cross-flow rules'), which `leads list --wait` waits on.
    #[must_use]
    pub fn rules(&self) -> RulesProgress {
        self.shared.rules.clone()
    }

    /// Value-free cross-flow capacity counters, when the worker exists.
    #[must_use]
    pub fn cross_capacity(&self) -> Option<crate::leads::cross::CapacityStatus> {
        *self.shared.cross_capacity()
    }

    /// What the OAuth rules' bounded memory dropped, when the worker exists.
    #[must_use]
    pub fn oauth_capacity(&self) -> Option<crate::leads::oauth::Capacity> {
        *self.shared.oauth_capacity()
    }

    /// The runner's numbers.
    #[must_use]
    pub fn status(&self) -> PassiveStatus {
        self.shared.status().clone()
    }

    /// Flows not yet handed to the checks (`pending.passive_backlog`);
    /// `None` when the runner is not running.
    #[must_use]
    pub fn backlog(&self) -> Option<u64> {
        let s = self.shared.status();
        matches!(s.state.as_str(), "running" | "waiting").then_some(s.backlog)
    }

    /// Flows that have not ended, to be judged when they do
    /// (`pending.passive_waiting`, bn-3k31k); `None` when the runner is not
    /// running.
    #[must_use]
    pub fn waiting(&self) -> Option<u64> {
        let s = self.shared.status();
        matches!(s.state.as_str(), "running" | "waiting").then_some(s.waiting)
    }

    /// For tests: instead of [`waiting::PATIENCE`] and
    /// [`waiting::MAX_WAITING`].
    #[doc(hidden)]
    pub fn set_patience(&self, time: Duration, most: usize) {
        *self
            .shared
            .patience
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Patience { time, most };
    }

    /// The counters of each check id (bn-gmw9).
    #[must_use]
    pub fn counters(&self) -> BTreeMap<String, CheckCounters> {
        self.shared.status().checks.clone()
    }

    /// Zeroes the counters of `check` (bn-gmw9: a reload re-enables it).
    pub fn reset_counters(&self, check: &str) {
        self.shared.status().checks.remove(check);
    }

    /// Attaches bn-gmw9's health: asked before each call, told after.
    pub fn attach_health(&self, health: Arc<dyn PassiveHealth>) {
        *self
            .shared
            .health
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(health);
    }

    /// Stops the follower: it ends at its next step; the watermark it
    /// wrote stays, and the next start resumes there. Idempotent.
    pub fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.set_state("stopped");
        self.shared.rules.end();
    }
}

// ---- The reader thread ---------------------------------------------------------------

type ReadFn = Box<dyn FnOnce(&mut FlowReader) + Send>;
type ReadSlot = Arc<Mutex<Option<ReadFn>>>;

/// Cancels a read the thread has yet to take.
struct PendingRead(ReadSlot);

impl Drop for PendingRead {
    fn drop(&mut self) {
        let pending = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        drop(pending);
    }
}

/// The runner's reads, on a thread of their own with a read connection.
struct Reader {
    tx: std::sync::mpsc::SyncSender<ReadSlot>,
}

impl Reader {
    fn open(project: &ProjectDir) -> Result<Self, String> {
        let reader = FlowReader::open(project).map_err(|e| e.to_string())?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<ReadSlot>(1);
        std::thread::Builder::new()
            .name("teapot-passive-read".to_owned())
            .spawn(move || {
                let mut reader = reader;
                while let Ok(slot) = rx.recv() {
                    let f = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
                    if let Some(f) = f {
                        f(&mut reader);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { tx })
    }

    /// Runs `f` on the reader thread; `None` when the thread is gone or
    /// the guard ran out.
    async fn with<T: Send + 'static>(
        &self,
        cx: &Cx,
        f: impl FnOnce(&mut FlowReader) -> T + Send + 'static,
    ) -> Option<T> {
        let (tx, mut rx) = oneshot::channel::<T>();
        let job: ReadFn = Box::new(move |reader| {
            let _ = tx.send_blocking(f(reader));
        });
        let pending = PendingRead(Arc::new(Mutex::new(Some(job))));
        self.tx.try_send(Arc::clone(&pending.0)).ok()?;
        match timeout(cx.now(), READ_GUARD, rx.recv(cx)).await {
            Ok(Ok(value)) => Some(value),
            _ => None,
        }
    }
}

// ---- Rows ----------------------------------------------------------------------------

/// One row above the watermark: enough to decide whether to load it.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one flow, as its row says them"
)]
struct Row {
    id: u64,
    origin: String,
    progress: Progress,
    /// It is never checked, whatever comes of it.
    excluded: bool,
    /// Its request says where it goes: before that nobody can tell its scope.
    has_line: bool,
    /// The answer is an error status (400 and up): what a scan payload
    /// makes an application print its traceback in.
    error: bool,
}

impl From<FlowRow> for Row {
    fn from(r: FlowRow) -> Self {
        Self {
            id: r.id,
            progress: progress(&r.state, r.has_status),
            excluded: r.browser_own || matches!(r.state.as_str(), "malformed" | "passthrough"),
            has_line: r.has_line,
            error: r.error_status,
            origin: r.origin,
        }
    }
}

/// How far a flow has come: ended; held at intercept with no response; live
/// with none; or with its response head in. Its request may still be arriving
/// then: a call that wants its body asks.
fn progress(state: &str, has_status: bool) -> Progress {
    match state.parse::<FlowState>() {
        Ok(FlowState::Intercepted | FlowState::Live) if has_status => Progress::Open,
        Ok(FlowState::Intercepted) => Progress::Held,
        Ok(FlowState::Live) => Progress::Headless,
        // A final state, or one a newer teapot wrote: treat it as ended.
        _ => Progress::Ended,
    }
}

/// The checks that still run on error answers to scan traffic (bn-g3fx, G14).
///
/// An error page
/// that only a payload causes (a traceback, a debugger) is the application's
/// own disclosure, whoever sent the request; the finding is one per endpoint
/// and point, as for any flow (the store merges repeats and caps evidence).
/// The endpoint is the scan's base request's (its nearest ancestor that is
/// not active traffic, see [`Checked::base`]), not the payload-mangled path: a scan that mutates path
/// segments would otherwise make each answer an endpoint of its own (bn-35as).
/// Every other check stays off scan flows: headers, cookies and banners
/// would be judged again for each of thousands of payloads. `[checks]
/// passive-origins = true` runs every check on them, as before.
pub const SCAN_ERROR_CHECKS: &[&str] = &["disclosure.stack-trace"];

/// What the origin rule lets run on a row: every enabled check, only the
/// scan-error allowlist, or nothing. The one predicate the live follower
/// and `--passive` replay share, so they cannot drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OriginRule {
    All,
    Only(&'static [&'static str]),
    Skip,
}

/// The origin rule for a row of `origin` whose answer is (or is not) an
/// error status.
fn origin_rule(all_origins: bool, origin: &str, error: bool) -> OriginRule {
    if all_origins || !skipped_origin(origin) {
        OriginRule::All
    } else if error && origin == "scan" {
        // Only scan answers: a fuzz or race run sends far more, and its
        // answers are not the application's own error pages by design.
        OriginRule::Only(SCAN_ERROR_CHECKS)
    } else {
        OriginRule::Skip
    }
}

/// Origins skipped unless `[checks] passive-origins`: teapot's own active
/// traffic, where a passive finding would be about teapot's payload.
#[must_use]
pub fn skipped_origin(origin: &str) -> bool {
    origin.parse::<Origin>().is_ok_and(Origin::is_active)
}

// ---- Snapshots -----------------------------------------------------------------------

/// A flow as the checks see it, or why it is not checked.
enum Loaded {
    Check(Checked),
    OutOfScope,
    Gone,
}

/// A flow to check, and the flow its findings are keyed by.
struct Checked {
    snapshot: Arc<FlowSnapshot>,
    /// For teapot's own active traffic (scan, fuzz, race, minimise): the
    /// canonical base, the nearest ancestor on the parent chain that is not
    /// itself active traffic (the unmutated request the payload was written
    /// into). A finding on such a flow is recorded against the base's
    /// endpoint, with the flow itself as evidence (bn-35as): a payload in a
    /// path segment changes the shape, and each mangled path would otherwise
    /// be an endpoint of its own. See [`base_of`] for when there is none.
    base: Option<Arc<Flow>>,
}

/// Parent links [`base_of`] follows at most. A scan send is one link from
/// its base; each job retry (challenge backend switch, clearance, unknown
/// outcome) adds one more, parented to the attempt it repeats.
const MAX_BASE_HOPS: usize = 8;

/// The canonical base of an active-origin `flow` ([`Checked::base`]).
///
/// It walks the parent chain past every active-origin ancestor: a job retry
/// is parented to the first attempt, which already carries the payload, so
/// the direct parent is not enough. `None` (the flow keeps its own
/// endpoint, as before bn-35as) for a flow that is not active traffic, and
/// when no base is proven: a link is missing or deleted, a hop goes to
/// another destination, the chain loops or is longer than
/// [`MAX_BASE_HOPS`], it ends at an active flow (a `--macro` scan's base is
/// its own baseline sample, itself a scan flow), the base is out of the
/// current scope, or a link cannot be read. Each link is read with
/// [`FlowReader::lineage`], one row and never the link's response, bodies or
/// WebSocket messages. A fallback is logged at debug level with its reason.
/// The reader's scope must be set.
fn base_of(reader: &FlowReader, flow: &Flow) -> Option<Arc<Flow>> {
    if !flow.origin.is_active() {
        return None;
    }
    let destination = flow.destination.as_ref()?;
    let fallback = |reason: &str| {
        tracing::debug!(flow = %flow.id, reason, "passive: no base flow, keyed by the flow itself");
        None
    };
    let mut seen = vec![flow.id];
    let mut next = flow.parent;
    for _ in 0..MAX_BASE_HOPS {
        let Some(id) = next else {
            return fallback(if seen.len() == 1 {
                "no-parent"
            } else {
                "active-root"
            });
        };
        if seen.contains(&id) {
            return fallback("cycle");
        }
        seen.push(id);
        let hop = match reader.lineage(id) {
            Ok(Some(hop)) => hop,
            Ok(None) => return fallback("missing"),
            Err(_) => return fallback("unreadable"),
        };
        if hop.destination.as_ref() != Some(destination) {
            return fallback("other-destination");
        }
        if !hop.origin.is_active() {
            if reader.flow_in_scope(&hop) != Some(true) {
                return fallback("out-of-scope");
            }
            return Some(Arc::new(hop));
        }
        next = hop.parent;
    }
    fallback("too-deep")
}

/// Loads flow `id` with bodies cut to `body` bytes: a cut body is marked
/// not complete (`body_complete` false). WebSocket messages are left out.
fn load(
    reader: &mut FlowReader,
    id: u64,
    scope: Arc<Scope>,
    body: usize,
) -> Result<Loaded, String> {
    reader.set_scope(scope);
    let Some(fid) = i64::try_from(id).ok().and_then(FlowId::from_rowid) else {
        return Ok(Loaded::Gone);
    };
    let Some(mut flow) = reader.get(fid).map_err(|e| e.to_string())? else {
        return Ok(Loaded::Gone);
    };
    if reader.flow_in_scope(&flow) != Some(true) {
        return Ok(Loaded::OutOfScope);
    }
    flow.websocket = None;
    let base = base_of(reader, &flow);
    let request_body = body_of(reader, &mut flow, MessageKind::Request, body)?;
    let response_body = body_of(reader, &mut flow, MessageKind::Response, body)?;
    Ok(Loaded::Check(Checked {
        // bn-gg6g: the request as a replay starts from it.
        snapshot: Arc::new(crate::replay::script_snapshot(
            flow,
            request_body,
            response_body,
            true,
        )),
        base,
    }))
}

/// One message's decoded body, at most `max` bytes (and the store's read
/// cap). A cut body's completeness becomes `truncated`. What there is of a
/// body still arriving is not read: no check is given a part of it.
fn body_of(
    reader: &FlowReader,
    flow: &mut Flow,
    kind: MessageKind,
    max: usize,
) -> Result<BodyState, String> {
    if crate::lua::ops::flows::presence(flow, kind) == BodyPresence::Open {
        return Ok(BodyState::Pending);
    }
    if let Some(state) = crate::lua::ops::flows::no_bytes(flow, kind) {
        return Ok(state);
    }
    let read = BodyRead {
        decode: true,
        max_bytes: max.min(MAX_BODY_READ),
    };
    let Some(got) = reader
        .read_body(flow.id, kind, read)
        .map_err(|e| e.to_string())?
    else {
        return Ok(BodyState::NotRead);
    };
    if got.cut {
        let body = match kind {
            MessageKind::Request => flow.request.body.as_mut(),
            _ => flow.response.as_mut().and_then(|r| r.body.as_mut()),
        };
        if let Some(b) = body {
            b.completeness = Completeness::Truncated;
        }
    }
    Ok(BodyState::Buffered {
        decoded: got.bytes,
        raw: None,
    })
}

// ---- The follower --------------------------------------------------------------------

/// Why a flow's checks stopped before the end: try the flow again later.
#[derive(Debug)]
struct Retry;

async fn follow(
    cx: &Cx,
    engine: Weak<EngineCtx>,
    shared: Arc<Shared>,
    limits: PassiveLimits,
    project: ProjectDir,
) {
    // bn-3li3: however the follower ends, a wait on its positions ends too.
    struct Ended(RulesProgress);
    impl Drop for Ended {
        fn drop(&mut self) {
            self.0.end();
        }
    }
    let _ended = Ended(shared.rules.clone());
    let reader = match Reader::open(&project) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "the passive check runner has no reader: no passive checks run");
            shared.set_state("failed");
            return;
        }
    };
    let stopping =
        |shared: &Shared| shared.stop.load(Ordering::Acquire) || cx.is_cancel_requested();
    let mut place: Option<Place> = None;
    // bn-mnn6: the cross-flow lead rules, run once per pass (incremental).
    let cross = Arc::new(crate::leads::cross::Cross::new(project.clone()));
    // bn-33mr9: the OAuth flow rules, in the same pass.
    let oauth = Arc::new(crate::leads::oauth::OAuth::new(project.clone()));
    shared.set_capacity((cross.capacity_status(), oauth.capacity()));
    loop {
        if stopping(&shared) {
            return;
        }
        let Some(ctx) = engine.upgrade() else { return };
        if ctx.shutdown.is_requested() {
            return;
        }
        if ctx.capture.state() != CaptureState::Capturing {
            shared.set_state("waiting");
            shared.rules.set_paused(true);
            drop(ctx);
            sleep(cx.now(), RETRY).await;
            continue;
        }
        // The first look starts at the stored watermark, with the flows
        // stored as waiting.
        let Some(at) = &mut place else {
            match reader.with(cx, |r| store::place(r.connection())).await {
                Some(Ok((watermark, waiting))) => {
                    place = Some(Place::new(watermark, waiting, cx.now()));
                }
                failed => {
                    if let Some(Err(e)) = failed {
                        tracing::warn!(error = %e, "passive checks: the store could not be read");
                    }
                    drop(ctx);
                    sleep(cx.now(), RETRY).await;
                }
            }
            continue;
        };
        let (from, turn) = (at.done, at.waiting.next_turn());
        let page = match reader
            .with(cx, move |r| store::page(r.connection(), from, BATCH, &turn))
            .await
        {
            Some(Ok(page)) => page,
            failed => {
                if let Some(Err(e)) = failed {
                    tracing::warn!(error = %e, "passive checks: the store could not be read");
                }
                drop(ctx);
                sleep(cx.now(), RETRY).await;
                continue;
            }
        };
        at.stored = at.stored.max(page.watermark);
        at.newest = page.newest;
        // bn-mnn6: after the site map follower, a bounded pass of the
        // cross-flow lead rules (`crate::leads::cross`): two indexed reads
        // when nothing is new. Before the looks (bn-3k31k): a flow the page
        // shows as ended has been read by these rules too once it no longer
        // waits.
        if let Some((settled, capacity)) = cross_pass(cx, &ctx, &cross, &oauth, &reader).await {
            shared.set_capacity(capacity);
            shared.rules.cross_reached(settled);
        }
        let runner = Runner {
            cx,
            ctx: &ctx,
            shared: &shared,
            reader: &reader,
            limits: &limits,
        };
        let stop = || stopping(&shared);
        // One that cannot be looked at now does not hold up the others.
        let judged = runner.waiting(at, page.named, stop).await;
        let passed = runner.rows(at, page.rows, stop).await;
        let moved = judged.and_then(|n| passed.map(|m| n + m));
        at.publish(cx, &shared);
        at.save(cx, &ctx, &shared).await;
        drop(ctx);
        match moved {
            Ok(0) => sleep(cx.now(), IDLE).await,
            Ok(_) => {}
            Err(Retry) => {
                shared.set_state("waiting");
                sleep(cx.now(), RETRY).await;
            }
        }
    }
}

/// How far the runner has come.
struct Place {
    /// The stored watermark.
    stored: u64,
    /// The runner is past every flow up to here: decided, or in `waiting`.
    done: u64,
    /// The newest flow id seen.
    newest: u64,
    /// The flows that have not ended (bn-3k31k).
    waiting: Waiting,
    /// Flows above `done` with nothing to look at yet, and when that was
    /// first seen.
    headless: BTreeMap<u64, Time>,
    /// "Passive checks are behind" was logged.
    warned: bool,
}

impl Place {
    /// At the stored watermark, with the flows stored as waiting.
    fn new(watermark: u64, waiting: Vec<u64>, now: Time) -> Self {
        Self {
            stored: watermark,
            done: watermark,
            newest: watermark,
            waiting: Waiting::stored(waiting, now),
            headless: BTreeMap::new(),
            warned: false,
        }
    }

    /// Stores what moved: the watermark and the waiting flows, together. What
    /// could not be stored is tried again at the next pass.
    async fn save(&mut self, cx: &Cx, ctx: &EngineCtx, shared: &Shared) {
        let changes = self.waiting.changes();
        if (self.done > self.stored || !changes.is_empty())
            && commit_watermark(cx, ctx, self.done, changes.clone()).await
        {
            self.stored = self.stored.max(self.done);
            self.waiting.saved(&changes);
            self.publish(cx, shared);
        }
    }

    fn publish(&mut self, cx: &Cx, shared: &Shared) {
        let patience = shared.patience().time;
        let decided = self.waiting.reached(self.done, cx.now(), patience);
        publish_status(shared, self, decided);
        // bn-3li3: after the status lock is let go.
        shared.rules.passive_reached(decided);
    }
}

/// What came of a flow the runner reached.
enum Outcome {
    /// It was judged, or no check is for it.
    Decided,
    /// It is in scope and has no response to look at yet.
    Unseen,
    /// These checks and rules have to run on it again when it has ended.
    Again(Vec<String>),
    /// It has not ended, and is out of scope for now.
    OutOfScope,
}

/// What a look at a flow needs.
struct Runner<'a> {
    cx: &'a Cx,
    ctx: &'a Arc<EngineCtx>,
    shared: &'a Shared,
    reader: &'a Reader,
    limits: &'a PassiveLimits,
}

impl Runner<'_> {
    /// Decides `rows`, in id order, as far as they can be. Returns how many
    /// it passed.
    async fn rows(
        &self,
        at: &mut Place,
        rows: Vec<FlowRow>,
        stopping: impl Fn() -> bool,
    ) -> Result<usize, Retry> {
        let rows: Vec<Row> = rows.into_iter().map(Row::from).collect();
        let now = self.cx.now();
        let patience = self.shared.patience();
        // Every headless flow of the page, not only the first: they wait for
        // their heads side by side.
        for row in rows.iter().filter(|r| r.progress == Progress::Headless) {
            at.headless.entry(row.id).or_insert(now);
        }
        let mut passed = 0;
        for row in &rows {
            if stopping() {
                break;
            }
            let kind = match row.progress {
                Progress::Open => Some(Kind::First),
                Progress::Ended => Some(Kind::Verdict),
                // No response to look at.
                Progress::Headless | Progress::Held => {
                    let since = at.headless.get(&row.id).copied().unwrap_or(now);
                    if row.progress == Progress::Headless
                        && !self.never_checked(row)
                        && now < since + patience.time
                    {
                        break;
                    }
                    None
                }
            };
            let outcome = match kind {
                Some(kind) => self.decide(row, kind, None).await?,
                None => self.unseen(row).await?,
            };
            self.keep(at, row, outcome).await?;
            at.pass(self.cx, row.id, self.shared);
            passed += 1;
        }
        Ok(passed)
    }

    /// What becomes of a flow with no response: it waits for one, unless no
    /// check would run on it whatever comes.
    async fn unseen(&self, row: &Row) -> Result<Outcome, Retry> {
        if row.excluded {
            self.shared.status().skipped_other += 1;
            return Ok(Outcome::Decided);
        }
        if self.never_checked(row) {
            self.shared.status().skipped_origin += 1;
            return Ok(Outcome::Decided);
        }
        if !row.has_line {
            return Ok(Outcome::OutOfScope);
        }
        let scope = self.ctx.scope.current();
        let id = i64::try_from(row.id).ok().and_then(FlowId::from_rowid);
        let asked = self
            .reader
            .with(self.cx, move |r| {
                r.set_scope(scope);
                id.map_or(Ok(None), |id| r.id_in_scope(id))
            })
            .await;
        match asked {
            Some(Ok(Some(true))) => Ok(Outcome::Unseen),
            // Also with no scope at all: nothing is in it.
            Some(Ok(_)) => Ok(Outcome::OutOfScope),
            Some(Err(e)) => {
                tracing::warn!(flow = row.id, error = %e, "passive checks: a flow could not be read");
                Err(Retry)
            }
            None => Err(Retry),
        }
    }

    /// Has the flow of `row` wait for what is still to come of it, or no
    /// longer.
    async fn keep(&self, at: &mut Place, row: &Row, outcome: Outcome) -> Result<(), Retry> {
        let id = row.id;
        let in_scope = match outcome {
            Outcome::Decided => {
                at.waiting.remove(id);
                return Ok(());
            }
            Outcome::OutOfScope => false,
            Outcome::Unseen | Outcome::Again(_) => true,
        };
        let most = self.shared.patience().most;
        if !at.waiting.contains(id) && !self.make_room(at, most, in_scope).await? {
            self.gave_up(id, most);
            return Ok(());
        }
        match outcome {
            Outcome::Decided => {}
            Outcome::Unseen => at.waiting.unseen(id),
            Outcome::Again(left) => at.waiting.looked(id, self.cx.now(), left),
            Outcome::OutOfScope => {
                let head_in = row.progress == Progress::Open;
                at.waiting.out_of_scope(id, head_in);
            }
        }
        Ok(())
    }

    /// Gives the waiting flows of `page` the look they are due, if any.
    /// Returns how many had one.
    async fn waiting(
        &self,
        at: &mut Place,
        page: Vec<(u64, Option<FlowRow>)>,
        stopping: impl Fn() -> bool,
    ) -> Result<usize, Retry> {
        let mut looked = 0;
        for (id, row) in page {
            if stopping() {
                break;
            }
            // Also when the look fails: the next pass starts after it.
            at.waiting.turned(id);
            let Some(row) = row.map(Row::from) else {
                // Deleted, and its stored row with it.
                at.waiting.remove(id);
                looked += 1;
                continue;
            };
            let Some((kind, left)) = at.waiting.due(id, row.progress) else {
                continue;
            };
            let outcome = self.decide(&row, kind, left).await?;
            self.keep(at, &row, outcome).await?;
            looked += 1;
            at.publish(self.cx, self.shared);
        }
        Ok(looked)
    }

    /// Room for one more waiting flow, `in_scope` or not: past
    /// `most`, one is given up ([`Waiting::to_give_up`]) and has its verdict
    /// now. False when there is none to give up for it.
    async fn make_room(&self, at: &mut Place, most: usize, in_scope: bool) -> Result<bool, Retry> {
        while at.waiting.len() >= most.max(1) {
            let Some((id, left)) = at.waiting.to_give_up(in_scope) else {
                return Ok(false);
            };
            let page = self
                .reader
                .with(self.cx, move |r| {
                    store::page(r.connection(), u64::MAX, 0, &[id])
                })
                .await;
            let Some(Ok(page)) = page else {
                return Err(Retry);
            };
            if let Some((_, Some(row))) = page.named.into_iter().next() {
                let row = Row::from(row);
                self.decide(&row, Kind::Verdict, left).await?;
                if row.progress != Progress::Ended {
                    self.gave_up(id, most);
                }
            }
            at.waiting.remove(id);
        }
        Ok(true)
    }

    /// Flow `id` does not wait for its end: `most` others do.
    fn gave_up(&self, id: u64, most: usize) {
        let judged_open = {
            let mut s = self.shared.status();
            s.judged_open += 1;
            s.judged_open
        };
        // Not once per flow: a full set makes room for each new one.
        if judged_open.is_power_of_two() {
            tracing::warn!(
                flow = id,
                judged_open,
                most,
                "passive checks: too many flows have not ended; what one had still to bring is not \
                 judged"
            );
        }
    }

    /// True for a row no check would run on whatever its response is: its
    /// head is not worth the wait.
    fn never_checked(&self, row: &Row) -> bool {
        row.excluded || origin_rule(self.limits.all_origins, &row.origin, true) == OriginRule::Skip
    }

    /// One look at a row's flow, or a skip. `Err(Retry)` leaves it for later.
    ///
    /// Only a verdict passes a flow over for its scope: before its end the
    /// scope may still change, and where the flow goes with it.
    async fn decide(&self, row: &Row, kind: Kind, left: Left) -> Result<Outcome, Retry> {
        let Self {
            cx,
            ctx,
            shared,
            reader,
            limits,
        } = *self;
        if row.excluded || !row.has_line {
            shared.status().skipped_other += 1;
            return Ok(Outcome::Decided);
        }
        let only = match origin_rule(limits.all_origins, &row.origin, row.error) {
            OriginRule::All => None,
            OriginRule::Only(checks) => Some(checks),
            OriginRule::Skip => {
                shared.status().skipped_origin += 1;
                return Ok(Outcome::Decided);
            }
        };
        let scope = ctx.scope.current();
        let (id, body) = (row.id, limits.body);
        let loaded = match reader.with(cx, move |r| load(r, id, scope, body)).await {
            Some(Ok(l)) => l,
            Some(Err(e)) => {
                tracing::warn!(flow = id, error = %e, "passive checks: a flow could not be read");
                return Err(Retry);
            }
            None => return Err(Retry),
        };
        match loaded {
            Loaded::Gone => shared.status().skipped_other += 1,
            Loaded::OutOfScope if kind == Kind::First => return Ok(Outcome::OutOfScope),
            Loaded::OutOfScope => shared.status().skipped_out_of_scope += 1,
            Loaded::Check(checked) => {
                // Once per flow, however many looks it has.
                shared.status().skipped_origin += u64::from(only.is_some() && left.is_none());
                let look = Look {
                    kind,
                    left: left.as_deref(),
                    job: None,
                    only,
                };
                let ran = run_flow(cx, ctx, shared, limits, &checked, look).await?;
                if !ran.left.is_empty() {
                    return Ok(Outcome::Again(ran.left));
                }
                if only.is_none() {
                    shared.status().flows_checked += u64::from(ran.coverage.queue_skips == 0);
                }
            }
        }
        Ok(Outcome::Decided)
    }
}

impl Place {
    /// The runner is past flow `id`.
    fn pass(&mut self, cx: &Cx, id: u64, shared: &Shared) {
        self.done = id;
        self.newest = self.newest.max(id);
        self.headless.retain(|&h, _| h > id);
        self.publish(cx, shared);
    }
}

/// One pass of the cross-flow lead rules. A refusal (the writer busy or
/// gone, a read that failed) is tried again at the next pass.
async fn cross_pass(
    cx: &Cx,
    ctx: &EngineCtx,
    cross: &Arc<crate::leads::cross::Cross>,
    oauth: &Arc<crate::leads::oauth::OAuth>,
    reader: &Reader,
) -> Option<(u64, Capacities)> {
    let cross = Arc::clone(cross);
    let oauth = Arc::clone(oauth);
    let leads = Arc::clone(&ctx.leads);
    let scope = ctx.scope.current();
    reader
        .with(cx, move |_| {
            if let Err(e) = cross.run(&leads, Arc::clone(&scope)) {
                tracing::debug!(error = %e, "the cross-flow lead rules will try again");
            }
            if let Err(e) = oauth.run(&leads, scope) {
                tracing::debug!(error = %e, "the OAuth lead rules will try again");
            }
            // Settled is where both rule sets have been.
            (
                cross.settled().min(oauth.settled()),
                (cross.capacity_status(), oauth.capacity()),
            )
        })
        .await
}

fn publish_status(shared: &Shared, at: &mut Place, decided: u64) {
    let word = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let mut s = shared.status();
    s.watermark = at.stored;
    s.decided = decided;
    s.newest = at.newest;
    s.backlog = at.newest.saturating_sub(at.done);
    s.waiting = word(at.waiting.in_scope());
    s.behind = s.backlog > BEHIND;
    if s.state != "stopped" {
        "running".clone_into(&mut s.state);
    }
    if s.behind && !at.warned {
        at.warned = true;
        tracing::warn!(
            backlog = s.backlog,
            "passive checks are behind capture; they catch up from the store"
        );
    } else if !s.behind && at.warned {
        at.warned = false;
        tracing::info!("passive checks caught up");
    }
}

/// The note on flows not judged to the end yet (bn-3k31k).
///
/// It goes beside findings and leads: more may come from those flows. `None`
/// when none waits. `running`: an engine judges them when they end; without
/// one, the next to start does.
#[must_use]
pub fn waiting_advice(waiting: u64, running: bool) -> Option<Advice> {
    let (flows, are, them, they_end) = match waiting {
        0 => return None,
        1 => ("1 flow".to_owned(), "is", "it", "it ends"),
        n => (format!("{n} flows"), "are", "them", "they end"),
    };
    let message = if running {
        format!(
            "{flows} {are} still in progress. The passive checks and lead rules look at {them} \
             again when {they_end}, so more findings and leads may come."
        )
    } else {
        format!(
            "{flows} had not ended when the engine stopped. The passive checks and lead rules \
             look at {them} again when an engine starts, so more findings and leads may come."
        )
    };
    let advice = Advice::new(AdviceLevel::Info, "passive-waiting", message);
    Some(if running {
        advice
    } else {
        advice.with_command("teapot proxy start")
    })
}

/// What `proxy status` says when flows were given up before they ended for
/// want of room ([`MAX_WAITING`]); `None` when none was.
#[must_use]
pub fn judged_open_advice(judged_open: u64) -> Option<Advice> {
    (judged_open > 0).then(|| {
        Advice::new(
            AdviceLevel::Warn,
            "passive-judged-open",
            format!(
                "The passive checks did not wait for the end of {judged_open} flow(s): more than \
                 {MAX_WAITING} flows were in progress at a time. No finding or lead was made from \
                 what was still to come. `teapot scan start --passive` checks them once they have \
                 ended"
            ),
        )
    })
}

/// Commits the watermark, and the waiting flows with it, once the script
/// store has settled.
async fn commit_watermark(cx: &Cx, ctx: &EngineCtx, to: u64, waiting: Changes) -> bool {
    stored_values_durable(cx, ctx).await && write_watermark(cx, ctx, to, waiting).await
}

/// Waits (a bounded time) until every value the checks stored with
/// `t.store` has reached the table, so the watermark is never committed
/// ahead of the cross-flow state of the flows below it (a crash then finds
/// the values at least as new as the watermark, or the watermark behind
/// them: those flows are decided again). False when the store did not settle
/// in time: the watermark waits for the next pass.
async fn stored_values_durable(cx: &Cx, ctx: &EngineCtx) -> bool {
    for _ in 0..DURABLE_POLLS {
        if ctx.lua.access().store().is_durable() {
            return true;
        }
        sleep(cx.now(), DURABLE_POLL).await;
    }
    ctx.lua.access().store().is_durable()
}

/// How often and how many times the watermark waits for the script store.
const DURABLE_POLL: Duration = Duration::from_millis(20);
const DURABLE_POLLS: u32 = 100;

/// Writes the watermark and what changed of `passive_waiting`, in one
/// transaction (a writer job; deferred while capture records wait). False
/// when the writer did not take it.
async fn write_watermark(cx: &Cx, ctx: &EngineCtx, to: u64, waiting: Changes) -> bool {
    defer_to_capture(cx, ctx).await;
    let written = crate::capture::writer_wait(
        cx,
        ctx.capture.run_on_writer_async(move |conn, _, _, _| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(
                store::save(conn, to, &waiting).map_err(|e| e.to_string()),
            )
        }),
    )
    .await;
    match written {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "passive checks: the watermark was not written");
            false
        }
        Err(e) => {
            tracing::debug!(error = %e, "passive checks: the writer did not take the watermark");
            false
        }
    }
}

/// Waits (at most [`WRITER_DEFER`]) while capture records wait for the
/// writer, so a runner job never goes ahead of them.
async fn defer_to_capture(cx: &Cx, ctx: &EngineCtx) {
    let mut waited = Duration::ZERO;
    while waited < WRITER_DEFER {
        let saturated = ctx
            .capture
            .audit_sender()
            .is_some_and(|s| s.writer_load() == WriterLoad::Saturated);
        if !saturated {
            return;
        }
        sleep(cx.now(), IDLE).await;
        waited += IDLE;
    }
}

// ---- One flow ------------------------------------------------------------------------

/// The built-in commands a passive check may call through `t.cmd`: those
/// that read only and send nothing. Script commands never (their job would
/// not be passive).
#[must_use]
pub fn read_only_commands(ctx: &EngineCtx) -> Arc<[String]> {
    ctx.lua.registry().map_or_else(
        || Arc::from(Vec::new()),
        |registry| {
            registry
                .commands()
                .filter(|c| !c.is_dynamic())
                .filter(|c| c.spec().effect == Effect::ReadOnly && !c.spec().sends)
                .map(|c| c.name().to_owned())
                .collect::<Vec<_>>()
                .into()
        },
    )
}

/// The checks a flow gets: running passive checks whose methods include
/// the flow's (or name none), with their script.
fn checks_for(ctx: &EngineCtx, method: &str) -> Vec<(String, CheckReg)> {
    let registry = ctx.checks.registry(&ctx.lua.scripts());
    registry
        .passive()
        .filter(|e| e.check.methods.is_empty() || e.check.methods.iter().any(|m| m == method))
        .filter_map(|e| Some((e.origin.script()?.to_owned(), e.check.clone())))
        .collect()
}

fn method_of(flow: &Flow) -> String {
    flow.request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(&l.method.0).to_ascii_uppercase()
    })
}

/// One look at a flow.
#[derive(Clone, Copy)]
struct Look<'a> {
    kind: Kind,
    /// The checks and rules an earlier look left; every one when `None`.
    left: Option<&'a [String]>,
    /// The scan job a replay runs in. A replay runs checks only (bn-1fcx: a
    /// lead is raised once per flow as it is captured).
    job: Option<u64>,
    /// Only these checks (the origin rule), and no lead rule.
    only: Option<&'static [&'static str]>,
}

impl Look<'_> {
    fn runs(&self, id: &str) -> bool {
        self.left
            .is_none_or(|left| left.iter().any(|l| l.as_str() == id))
    }
}

/// What a look came to.
#[derive(Default)]
struct Ran {
    /// The passive checks' coverage.
    coverage: FlowCheckCoverage,
    /// The checks and rules to run again when the flow has ended.
    left: Vec<String>,
}

/// Runs the checks and lead rules of `look` on one flow and records what they
/// report.
async fn run_flow(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    limits: &PassiveLimits,
    checked: &Checked,
    look: Look<'_>,
) -> Result<Ran, Retry> {
    let snapshot = &checked.snapshot;
    // It may have ended since its row was read.
    let look = if snapshot.flow.state.is_final() {
        Look {
            kind: Kind::Verdict,
            ..look
        }
    } else {
        look
    };
    let base = checked.base.as_deref();
    let mut ran = run_checks(cx, ctx, shared, limits, snapshot, base, look).await?;
    if look.job.is_none() && look.only.is_none() {
        let left = run_leads(cx, ctx, shared, limits, snapshot, look).await?;
        ran.left.extend(left);
    }
    Ok(ran)
}

// ---- Lead rules (bn-1fcx) ------------------------------------------------------------

/// The lead rules that run: those of every script that runs, a later
/// place's rule replacing an earlier place's of the same id (as for
/// checks), with the script that holds each. Sorted by id.
fn lead_rules(ctx: &EngineCtx) -> Vec<(String, LeadReg)> {
    let set = ctx.lua.scripts();
    let mut by_id: BTreeMap<String, (Source, String, LeadReg)> = BTreeMap::new();
    for entry in &set.scripts {
        let runs = matches!(
            entry.status,
            ScriptStatus::Loaded
                | ScriptStatus::Failed {
                    previous_running: true,
                    ..
                }
        );
        if !runs {
            continue;
        }
        for reg in &entry.registrations.leads {
            let wins = by_id
                .get(&reg.id)
                .is_none_or(|(source, _, _)| entry.id.source > *source);
            if wins {
                by_id.insert(
                    reg.id.clone(),
                    (entry.id.source, entry.id.name.clone(), reg.clone()),
                );
            }
        }
    }
    by_id
        .into_values()
        .map(|(_, script, reg)| (script, reg))
        .collect()
}

/// The leads a lead rule's call returned (`LeadOut::to_json` of each); `None`
/// for anything else.
fn parse_leads(value: &Value) -> Option<Vec<LeadOut>> {
    match value {
        Value::Null => Some(Vec::new()),
        Value::Object(m) if m.is_empty() => Some(Vec::new()),
        Value::Array(items) if items.len() <= MAX_LEADS_PER_CALL => {
            items.iter().map(LeadOut::from_json).collect()
        }
        _ => None,
    }
}

/// Counts a failed call of `id` (check or lead rule) and tells health.
fn note_failure(shared: &Shared, health: &dyn PassiveHealth, id: &str, reason: String) {
    shared.counted(id, |c| {
        c.calls += 1;
        c.failures += 1;
        c.consecutive_failures += 1;
        match reason.as_str() {
            "instruction-limit" => c.instruction_limits += 1,
            "timeout" => c.timeouts += 1,
            "not-in-passive" => c.not_in_passive += 1,
            "bad-result" => c.bad_results += 1,
            _ => {}
        }
        c.last_failure = Some(reason.clone());
    });
    health.observe(id, &CallOutcome::Failed { reason });
}

fn note_queue_skip(shared: &Shared, health: &dyn PassiveHealth, id: &str) {
    shared.counted(id, |c| c.queue_skips += 1);
    health.observe(id, &CallOutcome::QueueSkipped);
}

/// Counts a call of `id` that wanted more than its flow had, and will not be
/// made again ([`BODY_OPEN`]). It says nothing of the health of `id`.
fn note_incomplete(shared: &Shared, health: &dyn PassiveHealth, id: &str) {
    shared.counted(id, |c| {
        c.calls += 1;
        c.ok += 1;
    });
    note_coverage(shared, health, id, &[BODY_OPEN.to_owned()]);
}

/// Counts why a call of `id` could not fully judge its flow.
fn note_coverage(shared: &Shared, health: &dyn PassiveHealth, id: &str, reasons: &[String]) {
    health.coverage(id, reasons);
    shared.counted(id, |c| {
        for r in reasons {
            let key = if c.coverage.contains_key(r) || c.coverage.len() < 16 {
                r.as_str()
            } else {
                "other"
            };
            let n = c.coverage.entry(key.to_owned()).or_insert(0);
            *n = n.saturating_add(1);
        }
    });
}

/// Runs every lead rule on one flow and raises what they return through the
/// leads engine, which redacts, merges, ranks and applies dismissals.
///
/// A rule is called like a passive check (the same check state, read-only
/// flow, budgets, counters under its id, and health: 20 failures in a row
/// quarantine it). It returns leads, never findings. Returns the rules to run
/// again when the flow has ended. `Err(Retry)` leaves the flow for later (the
/// check state or the store writer is not taking work).
async fn run_leads(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    limits: &PassiveLimits,
    snapshot: &Arc<FlowSnapshot>,
    look: Look<'_>,
) -> Result<Vec<String>, Retry> {
    let mut left = Vec::new();
    let mut rules = lead_rules(ctx);
    rules.retain(|(_, reg)| look.runs(&reg.id));
    if rules.is_empty() {
        return Ok(left);
    }
    let Some(endpoint) = endpoint_of(&snapshot.flow, Reach::Endpoint) else {
        return Ok(left);
    };
    let commands = read_only_commands(ctx);
    let health = shared.health();
    for (script, reg) in rules {
        if !health.allow(&reg.id) {
            shared.counted(&reg.id, |c| c.skipped += 1);
            continue;
        }
        let answer = call(cx, ctx, limits, &script, &reg.id, snapshot, &commands).await;
        if answer.again(look.kind) {
            left.push(reg.id.clone());
        }
        let result = match answer.settle(look.kind)? {
            Settled::Returned(value) => Ok(value),
            Settled::Failed(reason) => Err(reason),
            Settled::QueueSkipped => {
                note_queue_skip(shared, health.as_ref(), &reg.id);
                continue;
            }
            Settled::Incomplete => {
                note_incomplete(shared, health.as_ref(), &reg.id);
                continue;
            }
            Settled::Again => continue,
        };
        let leads = match result {
            Ok(value) => parse_leads(&value).ok_or_else(|| "bad-result".to_owned()),
            Err(reason) => Err(reason),
        };
        let leads = match leads {
            Ok(leads) => leads,
            Err(reason) => {
                tracing::debug!(rule = %reg.id, flow = %snapshot.flow.id, reason = %reason, "a lead rule failed");
                note_failure(shared, health.as_ref(), &reg.id, reason);
                continue;
            }
        };
        let mut raised = 0u64;
        if !leads.is_empty() {
            defer_to_capture(cx, ctx).await;
            let input = RaiseInput {
                origin: LeadOrigin {
                    endpoint: &endpoint,
                    rule: &reg.id,
                    weight: reg.weight,
                    source: LeadSource::Lua,
                },
                leads: &leads,
                flows: &[snapshot.flow.id],
            };
            match ctx.leads.raise_async(cx, &input).await {
                Ok(done) => raised = u64::try_from(done.raised.len()).unwrap_or(u64::MAX),
                Err(e @ (LeadsError::WriterGone | LeadsError::WriterBusy)) => {
                    tracing::debug!(rule = %reg.id, reason = e.reason(), "a lead waits for the writer");
                    return Err(Retry);
                }
                Err(e) => {
                    // Not a thing waiting would fix: the lead is dropped.
                    tracing::warn!(rule = %reg.id, reason = e.reason(), "a lead was not stored");
                }
            }
        }
        shared.counted(&reg.id, |c| {
            c.calls += 1;
            c.ok += 1;
            c.consecutive_failures = 0;
            c.reports += raised;
        });
        health.observe(
            &reg.id,
            &CallOutcome::Ok {
                reports: leads.len(),
            },
        );
    }
    Ok(left)
}

/// Runs every check on one flow and records what they report, keyed by
/// `base` when there is one ([`Checked::base`]).
async fn run_checks(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    limits: &PassiveLimits,
    snapshot: &Arc<FlowSnapshot>,
    base: Option<&Flow>,
    look: Look<'_>,
) -> Result<Ran, Retry> {
    let method = method_of(&snapshot.flow);
    let mut checks = checks_for(ctx, &method);
    checks.retain(|(_, c)| {
        look.runs(&c.id) && look.only.is_none_or(|only| only.contains(&c.id.as_str()))
    });
    if checks.is_empty() {
        return Ok(Ran::default());
    }
    let commands = read_only_commands(ctx);
    let flow = &snapshot.flow;
    run_registered_checks(
        shared,
        flow.id,
        &checks,
        look.kind,
        |script, check| call(cx, ctx, limits, script, check, snapshot, &commands),
        |check, reports| record_check_reports(cx, ctx, flow, base, look.job, check, reports),
    )
    .await
}

/// Applies the outcomes of running the registrations for a flow. The
/// caller supplies the Lua runner and the finding recorder.
async fn run_registered_checks<'checks, Call, Record>(
    shared: &Shared,
    flow: FlowId,
    checks: &'checks [(String, CheckReg)],
    kind: Kind,
    mut call: impl FnMut(&'checks str, &'checks str) -> Call,
    mut record: impl FnMut(&'checks CheckReg, Vec<PassiveReport>) -> Record,
) -> Result<Ran, Retry>
where
    Call: Future<Output = Answer> + Send,
    Record: Future<Output = Result<(u64, u64), Retry>> + Send,
{
    let mut ran = Ran::default();
    let health = shared.health();
    for (script, check) in checks {
        if !health.allow(&check.id) {
            shared.counted(&check.id, |c| c.skipped += 1);
            continue;
        }
        let answer = call(script, &check.id).await;
        if answer.again(kind) {
            ran.left.push(check.id.clone());
        }
        match answer.settle(kind)? {
            Settled::Again => {}
            Settled::Incomplete => {
                ran.coverage.incomplete_calls += 1;
                note_incomplete(shared, health.as_ref(), &check.id);
            }
            Settled::QueueSkipped => {
                ran.coverage.queue_skips += 1;
                note_queue_skip(shared, health.as_ref(), &check.id);
            }
            Settled::Failed(reason) => {
                tracing::debug!(check = %check.id, %flow, reason = %reason, "a passive check failed");
                note_failure(shared, health.as_ref(), &check.id, reason);
            }
            Settled::Returned(value) => {
                // Coverage records are not reports: they are counted, never stored.
                let (value, reasons) = split_coverage(&value);
                if !reasons.is_empty() {
                    ran.coverage.incomplete_calls += 1;
                    note_coverage(shared, health.as_ref(), &check.id, &reasons);
                }
                let Ok(mut reports) = parse_reports(&value) else {
                    note_failure(shared, health.as_ref(), &check.id, "bad-result".to_owned());
                    continue;
                };
                let over = reports.len().saturating_sub(MAX_REPORTS_PER_CALL);
                reports.truncate(MAX_REPORTS_PER_CALL);
                let kept = reports.len();
                let (recorded, dropped) = record(check, reports).await?;
                shared.counted(&check.id, |c| {
                    c.calls += 1;
                    c.ok += 1;
                    c.consecutive_failures = 0;
                    c.reports += recorded;
                    c.reports_dropped += dropped + u64::try_from(over).unwrap_or(u64::MAX);
                });
                health.observe(&check.id, &CallOutcome::Ok { reports: kept });
            }
        }
    }
    Ok(ran)
}

async fn record_check_reports(
    cx: &Cx,
    ctx: &EngineCtx,
    flow: &Flow,
    base: Option<&Flow>,
    job: Option<u64>,
    check: &CheckReg,
    reports: Vec<PassiveReport>,
) -> Result<(u64, u64), Retry> {
    let info = info_of(check);
    let mut recorded = 0;
    let mut dropped = 0;
    for report in reports {
        let Some(built) = build_report(&report, flow, base, job) else {
            dropped += 1;
            continue;
        };
        defer_to_capture(cx, ctx).await;
        match ctx.findings.record(cx, &info, built).await {
            Ok(_) => recorded += 1,
            Err(RecordError::Invalid { .. }) => dropped += 1,
            Err(e) => {
                tracing::debug!(check = %check.id, reason = e.reason(), "a passive report waits for the writer");
                return Err(Retry);
            }
        }
    }
    Ok((recorded, dropped))
}

/// Queue coverage of the passive checks on one flow.
#[derive(Clone, Copy, Default)]
struct FlowCheckCoverage {
    queue_skips: u64,
    /// Calls that returned a coverage record: they could not fully judge
    /// the flow.
    incomplete_calls: u64,
}

/// The reason word of a call's failure; `None` when the call did not run
/// to a verdict (the check state stopping, a stop of the engine's stop
/// path): the flow is tried again.
fn failure_reason(error: &JobError) -> Option<String> {
    match error {
        JobError::Refused(op) => Some(op.reason.clone()),
        JobError::Script(e) if e.stop.is_some() || e.kind == ErrorKind::Stopped => None,
        JobError::Script(e) => Some(e.kind.as_str().to_owned()),
        JobError::Cancelled | JobError::Unavailable(_) => None,
        _ => Some("error".to_owned()),
    }
}

/// One call's outcome, and whether it asked for something that may still
/// change until its flow has ended (bn-3k31k).
struct Answer {
    called: Called,
    asked: bool,
}

/// What a look makes of an [`Answer`].
enum Settled {
    /// It returned this value.
    Returned(Value),
    /// It failed; the reason word.
    Failed(String),
    /// It did not start in time.
    QueueSkipped,
    /// It is made again when the flow has ended, and this one says nothing.
    Again,
    /// It wanted more than the flow had and is not made again.
    Incomplete,
}

impl Answer {
    /// Whether the call is made again when the flow has ended.
    const fn again(&self, kind: Kind) -> bool {
        matches!(kind, Kind::First) && (self.asked || matches!(self.called, Called::QueueSkipped))
    }

    /// `Err(Retry)`: the check state is not taking work, or was stopped.
    fn settle(self, kind: Kind) -> Result<Settled, Retry> {
        let unjudged = match kind {
            Kind::First => Settled::Again,
            Kind::Verdict => Settled::Incomplete,
        };
        let settled = match self.called {
            Called::Unavailable => return Err(Retry),
            Called::QueueSkipped if kind == Kind::First => unjudged,
            Called::QueueSkipped => Settled::QueueSkipped,
            Called::TimedOut => Settled::Failed("timeout".to_owned()),
            Called::Done(Ok(_)) if self.asked => unjudged,
            Called::Done(Ok(value)) => Settled::Returned(value),
            Called::Done(Err(error)) => match failure_reason(&error).ok_or(Retry)? {
                // The ask ends the call, so an error says nothing of the
                // check, but for a budget it burned all the same.
                reason if self.asked && reason != "instruction-limit" => unjudged,
                reason => Settled::Failed(reason),
            },
        };
        Ok(settled)
    }
}

enum Called {
    Done(JobResult),
    TimedOut,
    QueueSkipped,
    Unavailable,
}

enum CallEvent {
    Started(Time),
    QueueSkipped,
    Finished(Time, JobResult),
}

/// One check on one flow, in the check state, with both budgets.
///
/// On a flow in progress with no response nothing can be judged, so nothing
/// runs: where the request goes may still change, and a finding is filed by
/// it.
async fn call(
    cx: &Cx,
    ctx: &EngineCtx,
    limits: &PassiveLimits,
    script: &str,
    check: &str,
    snapshot: &Arc<FlowSnapshot>,
    commands: &Arc<[String]>,
) -> Answer {
    let open = !snapshot.flow.state.is_final();
    if open && snapshot.flow.response.is_none() {
        return Answer {
            called: Called::Done(Ok(Value::Null)),
            asked: true,
        };
    }
    let asked = Asked::default();
    let passive = PassiveCall {
        script: script.to_owned(),
        check: check.to_owned(),
        flow: Arc::clone(snapshot),
        instructions: limits.instructions,
        read_only_commands: Arc::clone(commands),
        open: open.then(|| asked.clone()),
    };
    let called = call_job(
        cx,
        limits.time,
        passive,
        |job, start| ctx.lua.submit_with_start(job, Some(start)),
        |id, error| ctx.lua.cancel_job_with(id, error),
    )
    .await;
    Answer {
        called,
        asked: asked.get(),
    }
}

async fn call_job(
    cx: &Cx,
    time: Duration,
    passive: PassiveCall,
    submit: impl FnOnce(Job, JobStartFn) -> Result<(), JobError>,
    cancel: impl FnOnce(JobId, JobError),
) -> Called {
    let id = crate::lua::next_call_id();
    let script = passive.script.clone();
    let check = passive.check.clone();
    let queue_deadline = cx.now() + QUEUE_WAIT;
    let (tx, mut rx) = mpsc::channel::<CallEvent>(2);
    // Serialize queue expiry with publishing a start or finish. Finishing
    // before admission (for example on watchdog abandonment) also closes it.
    let admission = Arc::new(Mutex::new(false));
    let start_admission = Arc::clone(&admission);
    let start_clock = cx.clone();
    let start_tx = tx.clone();
    let start: JobStartFn = Box::new(move || {
        let closed = start_admission
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Err(JobError::Cancelled);
        }
        let now = start_clock.now();
        if now >= queue_deadline {
            let _ = start_tx.try_send(CallEvent::QueueSkipped);
            return Err(JobError::Cancelled);
        }
        let published = start_tx
            .try_send(CallEvent::Started(now))
            .map_err(|_| JobError::Cancelled);
        drop(closed);
        published
    });
    let done_admission = Arc::clone(&admission);
    let done_clock = cx.clone();
    let job = Job {
        id,
        kind: JobKind::Passive(Box::new(passive)),
        caller: Caller {
            script: Some(script.clone()),
            depth: 0,
        },
        done: Box::new(move |result| {
            let mut closed = done_admission
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *closed = true;
            let _ = tx.try_send(CallEvent::Finished(done_clock.now(), result));
            drop(closed);
        }),
    };
    if submit(job, start).is_err() {
        return Called::Unavailable;
    }
    let first = match timeout_at(queue_deadline, rx.recv(cx)).await {
        Ok(Ok(event)) => event,
        Ok(Err(_)) => return Called::Unavailable,
        Err(_) => {
            let mut closed = admission.lock().unwrap_or_else(PoisonError::into_inner);
            let Ok(event) = rx.try_recv() else {
                *closed = true;
                drop(closed);
                cancel(id, JobError::Cancelled);
                return Called::QueueSkipped;
            };
            event
        }
    };
    let started = match first {
        CallEvent::Started(at) => at,
        CallEvent::QueueSkipped => return Called::QueueSkipped,
        CallEvent::Finished(_, result) => return Called::Done(result),
    };
    let deadline = started + time;
    let finished = match timeout_at(deadline, rx.recv(cx)).await {
        Ok(Ok(event)) => Some(event),
        Ok(Err(_)) => return Called::Unavailable,
        Err(_) => {
            let _guard = admission.lock().unwrap_or_else(PoisonError::into_inner);
            rx.try_recv().ok()
        }
    };
    if let Some(CallEvent::Finished(at, result)) = finished {
        return if at <= deadline {
            Called::Done(result)
        } else {
            Called::TimedOut
        };
    }
    let ms = time.as_millis();
    cancel(
        id,
        JobError::Script(ScriptError::new(
            script,
            ErrorKind::Timeout,
            format!(
                "passive check {check} ran more than {ms} ms on one flow (limit [checks] passive-time-ms)"
            ),
        )),
    );
    // Native work may take a little longer to yield to the cancellation.
    let _ = timeout(cx.now(), CANCEL_GRACE, rx.recv(cx)).await;
    Called::TimedOut
}

// ---- Reports -------------------------------------------------------------------------

/// One report as a passive check returns it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveReport {
    /// `endpoint` (default: the flow's endpoint shape), `path` (the method
    /// and path alone, no query, headers or body: one finding per path, so
    /// `/files/` and its own `?C=N;O=D` sort links are one; bn-1hr5) or
    /// `host` (the host's root shape, `GET /`: one finding per host).
    #[serde(default)]
    pub scope: Option<String>,
    /// The point: its id (`p1:query:id`), or a table with `id` and more
    /// (`name`, `location`) kept as the point's JSON.
    #[serde(default)]
    pub point: Option<Value>,
    /// Instead of the check's declared severity.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// Instead of the check's default confidence.
    #[serde(default)]
    pub confidence: Option<Confidence>,
    /// Instead of the check's title.
    #[serde(default)]
    pub title: Option<String>,
    /// Instead of the check's description.
    #[serde(default)]
    pub description: Option<String>,
    /// What the check found beyond the fixed fields (redacted).
    #[serde(default)]
    pub detail: Option<Value>,
    /// What this flow shows, the evidence note (redacted).
    #[serde(default)]
    pub note: Option<Value>,
}

/// The most reason words one coverage record keeps.
const MAX_COVERAGE_REASONS: usize = 8;

/// Takes the coverage records out of a passive check's result.
///
/// A record is an object `{coverage = {reason, ...}}`, alone or among a
/// list. Returns the rest and the reason words (fixed words only: lower-case
/// letters, digits and `-`, at most 32 bytes; anything else counts as
/// `other`), bounded.
#[must_use]
pub fn split_coverage(value: &Value) -> (Value, Vec<String>) {
    fn reasons_of(v: &Value, out: &mut Vec<String>) -> bool {
        let Some(list) = v
            .as_object()
            .and_then(|m| m.get("coverage"))
            .and_then(Value::as_array)
        else {
            return false;
        };
        for r in list {
            let word = r
                .as_str()
                .filter(|w| {
                    !w.is_empty()
                        && w.len() <= 32
                        && w.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
                .unwrap_or("other");
            if out.len() < MAX_COVERAGE_REASONS && !out.iter().any(|o| o == word) {
                out.push(word.to_owned());
            }
        }
        if list.is_empty() && out.is_empty() {
            out.push("other".to_owned());
        }
        true
    }
    let mut reasons = Vec::new();
    match value {
        Value::Array(items) => {
            let rest: Vec<Value> = items
                .iter()
                .filter(|v| !reasons_of(v, &mut reasons))
                .cloned()
                .collect();
            (Value::Array(rest), reasons)
        }
        Value::Object(_) if reasons_of(value, &mut reasons) => (Value::Null, reasons),
        _ => (value.clone(), reasons),
    }
}

/// A passive call's return value as reports: `nil` (none), one report
/// table, or a list of them (an empty Lua table is none).
///
/// # Errors
///
/// Anything else, or a report with an unknown key or a bad value: the call
/// counts as `bad-result`.
pub fn parse_reports(value: &Value) -> Result<Vec<PassiveReport>, String> {
    let one = |v: &Value| -> Result<PassiveReport, String> {
        let r: PassiveReport = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        match r.scope.as_deref() {
            None | Some("endpoint" | "path" | "host") => {}
            Some(_) => return Err("scope must be endpoint, path or host".to_owned()),
        }
        match &r.point {
            None | Some(Value::String(_)) => {}
            Some(Value::Object(m)) if m.get("id").is_some_and(Value::is_string) => {}
            Some(_) => return Err("point must be an id or a table with an id".to_owned()),
        }
        Ok(r)
    };
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items.iter().map(one).collect(),
        Value::Object(m) if m.is_empty() => Ok(Vec::new()),
        Value::Object(_) => one(value).map(|r| vec![r]),
        _ => Err("a passive check returns nil, a report or a list of reports".to_owned()),
    }
}

fn info_of(check: &CheckReg) -> CheckInfo {
    CheckInfo {
        id: check.id.clone(),
        title: check.title.clone(),
        description: check.description.clone().unwrap_or_default(),
        remediation: check.remediation.clone().unwrap_or_default(),
        severity: check.severity,
        confidence: check.confidence,
        source: FindingSource::Passive,
    }
}

/// Which endpoint a passive report is about (its `scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// The flow's endpoint shape.
    Endpoint,
    /// The flow's method and path, no query, headers or body.
    Path,
    /// The host's root shape, `GET /`.
    Host,
}

/// The endpoint of `flow` as `reach` says.
fn endpoint_of(flow: &Flow, reach: Reach) -> Option<Endpoint> {
    let dest = flow.destination.as_ref()?;
    let shape = match reach {
        Reach::Host => Shape::of(&Input::new(
            b"GET",
            dest.scheme.as_str(),
            &dest.host,
            dest.port,
            b"/",
        )),
        Reach::Path => {
            // The request line's path with nothing else: a plain GET of the
            // path has the same shape, so its findings keep their identity.
            let request = Input::from_request(dest, &flow.request, &[])?;
            Shape::of(&Input::new(
                request.method,
                dest.scheme.as_str(),
                &dest.host,
                dest.port,
                request.path,
            ))
        }
        // The shape from the request line and headers; body-derived names
        // are the site map's business.
        Reach::Endpoint => Shape::of(&Input::from_request(dest, &flow.request, &[])?),
    };
    Some(Endpoint {
        shape_key: shape.key().as_str().to_owned(),
        scheme: shape.scheme().to_owned(),
        host: shape.host().to_owned(),
        port: shape.port(),
        method: shape.method().to_owned(),
        template: shape.template().to_owned(),
    })
}

/// The finding `report` makes of `flow`, recorded against `base`'s endpoint
/// when there is a base ([`Checked::base`]) and against `flow`'s otherwise.
/// The evidence is `flow` either way; with a base, its note names the base
/// flow (`base_flow`), so the finding shows the answer came to a mutated
/// request.
fn build_report(
    report: &PassiveReport,
    flow: &Flow,
    base: Option<&Flow>,
    job: Option<u64>,
) -> Option<CheckReport> {
    let reach = match report.scope.as_deref() {
        Some("host") => Reach::Host,
        Some("path") => Reach::Path,
        _ => Reach::Endpoint,
    };
    let keyed = base.and_then(|b| endpoint_of(b, reach).map(|e| (b.id, e)));
    let (base_flow, endpoint) = match keyed {
        Some((id, endpoint)) => (Some(id), endpoint),
        None => (None, endpoint_of(flow, reach)?),
    };
    let point = report.point.as_ref().map(|p| match p {
        Value::String(id) => PointRef {
            id: id.clone(),
            point: serde_json::json!({ "id": id }),
        },
        other => PointRef {
            id: other
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            point: other.clone(),
        },
    });
    let mut out = CheckReport::new(endpoint);
    out.point = point;
    out.severity = report.severity;
    out.confidence = report.confidence;
    out.title.clone_from(&report.title);
    out.description.clone_from(&report.description);
    out.detail = report.detail.clone().unwrap_or(Value::Null);
    out.evidence = vec![Evidence {
        flow: Some(flow.id),
        role: EvidenceRole::Evidence,
        note: {
            let mut note = match &report.note {
                None => serde_json::json!({}),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(v) => serde_json::json!({ "note": v }),
            };
            if let (Some(id), Value::Object(map)) = (base_flow, &mut note) {
                map.insert("base_flow".to_owned(), Value::from(id.0));
            }
            note
        },
    }];
    out.job = job;
    Some(out)
}

// ---- History (bn-8gw9) ---------------------------------------------------------------

/// What [`replay`] runs over.
#[derive(Debug, Clone)]
pub struct ReplayRequest {
    /// The flows (a `flows list` filter). In-scope only, whatever it says,
    /// and the origin rule of `[checks] passive-origins`.
    pub filter: Filter,
    /// At most this many flows attempted (at most [`MAX_REPLAY_FLOWS`]).
    pub limit: u64,
    /// The scan job the findings belong to (`CheckReport::job`).
    pub job: Option<u64>,
}

/// What [`replay`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReplayReport {
    /// Flows processed without a passive check expiring in the queue.
    pub checked: u64,
    /// Flows with at least one check skipped before running due to queue expiry.
    pub partial_flows: u64,
    /// Individual passive check calls skipped before running due to queue expiry.
    pub queue_skips: u64,
    /// Individual passive check calls that could not fully judge their flow
    /// (a size, count or parser bound): coverage, never findings. Which
    /// checks and why: `checks list` health `coverage`.
    pub incomplete_calls: u64,
    /// Flows that had not ended (bn-3k31k): no finding comes from what they
    /// had still to bring (a check that asked for it is in
    /// `incomplete_calls`), and the live runner judges them when they end.
    pub open_flows: u64,
    /// Flows the filter matched that were skipped (out of scope, origin,
    /// nothing to check).
    pub skipped: u64,
    /// True when `limit` stopped it with flows left.
    pub limited: bool,
    /// True when it was cancelled (the task's cx, or `cancel`).
    pub cancelled: bool,
    /// Coverage of the history query.
    pub history: ScanPassiveHistory,
}

impl ReplayReport {
    const fn record_flow(&mut self, coverage: FlowCheckCoverage) {
        self.incomplete_calls += coverage.incomplete_calls;
        if coverage.queue_skips == 0 {
            self.checked += 1;
        } else {
            self.partial_flows += 1;
            self.queue_skips += coverage.queue_skips;
        }
    }

    const fn attempted(&self) -> u64 {
        self.checked + self.partial_flows
    }
}

impl From<ReplayReport> for ScanPassive {
    fn from(report: ReplayReport) -> Self {
        Self {
            checked: report.checked,
            partial_flows: report.partial_flows,
            queue_skips: report.queue_skips,
            incomplete_calls: report.incomplete_calls,
            open_flows: report.open_flows,
            skipped: report.skipped,
            limited: report.limited,
            history: Some(report.history),
        }
    }
}

/// Why [`replay`] could not run.
#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    /// The store could not be read (the message names no value).
    #[error("the store could not be read: {0}")]
    Store(String),
    /// The check state or the writer stopped taking work.
    #[error(
        "passive checks are not running: the check state or the store writer is not taking work"
    )]
    Unavailable,
}

/// Runs the passive checks over stored flows matching `request.filter`.
///
/// Oldest first: bounded by `request.limit` (and [`MAX_REPLAY_FLOWS`]),
/// cancelled by `cx` or by `cancel` going true (checked between flows),
/// with the same budgets, snapshot and recorder as the follower. Sends
/// nothing; leaves the watermark alone. The per-check counters of
/// `ctx.passive` count its calls. `progress` gets the report so far after
/// each attempted flow and at each page boundary.
///
/// # Errors
///
/// [`ReplayError`].
pub async fn replay(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    request: ReplayRequest,
    cancel: &AtomicBool,
    mut progress: impl FnMut(&ReplayReport),
) -> Result<ReplayReport, ReplayError> {
    let limits = ctx.passive.limits;
    let shared = Arc::clone(&ctx.passive.shared);
    let reader = Reader::open(&ctx.project).map_err(ReplayError::Store)?;
    let limit = request.limit.min(MAX_REPLAY_FLOWS);
    let mut report = ReplayReport::default();
    let mut after = None;
    let filter = Arc::new(request.filter);
    loop {
        if cancel.load(Ordering::Acquire) || cx.is_cancel_requested() {
            report.cancelled = true;
            return Ok(report);
        }
        let f = Arc::clone(&filter);
        let opts = ListOptions {
            sort: SortKey::Id,
            order: Order::OldestFirst,
            after,
            limit: BATCH,
            ..ListOptions::default()
        };
        let scope = ctx.scope.current();
        let page = reader
            .with(cx, move |r| {
                r.set_scope(scope);
                r.list(&f, &opts).map_err(|e| e.to_string())
            })
            .await
            .ok_or(ReplayError::Unavailable)?
            .map_err(ReplayError::Store)?;
        report.history.unreadable += page.scan.unreadable;
        report.history.stopped_pages += u64::from(page.scan.stopped.is_some());
        for summary in &page.flows {
            if cancel.load(Ordering::Acquire) || cx.is_cancel_requested() {
                report.cancelled = true;
                return Ok(report);
            }
            if report.attempted() >= limit {
                report.limited = true;
                return Ok(report);
            }
            // Only a skipped origin can still be an admitted scan error page,
            // which is decided after the snapshot gives its status.
            let may_run = !skipped_origin(&summary.origin) || limits.all_origins;
            if !may_run && summary.origin != "scan" {
                report.skipped += 1;
                continue;
            }
            let id = summary.id.0;
            let scope = ctx.scope.current();
            let body = limits.body;
            let loaded = reader
                .with(cx, move |r| load(r, id, scope, body))
                .await
                .ok_or(ReplayError::Unavailable)?
                .map_err(ReplayError::Store)?;
            let Loaded::Check(checked) = loaded else {
                report.skipped += 1;
                continue;
            };
            let snapshot = &checked.snapshot;
            if snapshot.flow.request.line.is_none() {
                report.skipped += 1;
                continue;
            }
            let error = snapshot
                .flow
                .response
                .as_ref()
                .is_some_and(|r| r.status().is_some_and(|s| s >= 400));
            let only = match origin_rule(limits.all_origins, &summary.origin, error) {
                OriginRule::All => None,
                OriginRule::Only(checks) => Some(checks),
                OriginRule::Skip => {
                    report.skipped += 1;
                    continue;
                }
            };
            let look = Look {
                kind: Kind::Verdict,
                left: None,
                job: request.job,
                only,
            };
            let ran = run_flow(cx, ctx, &shared, &limits, &checked, look)
                .await
                .map_err(|Retry| ReplayError::Unavailable)?;
            report.open_flows += u64::from(!snapshot.flow.state.is_final());
            report.record_flow(ran.coverage);
            progress(&report);
        }
        progress(&report);
        match page.next {
            Some(next) if Some(next) != after => after = Some(next),
            _ => {
                report.history.exhausted = page.next.is_none() && page.scan.stopped.is_none();
                return Ok(report);
            }
        }
    }
}

#[cfg(test)]
mod timing_tests;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn coverage_records_are_taken_out_of_a_result_and_never_become_reports() {
        let (rest, reasons) =
            split_coverage(&json!({"coverage": ["read-cut", "read-cut", "Bad Word"]}));
        assert_eq!(rest, Value::Null);
        assert_eq!(reasons, ["read-cut", "other"]);
        let (rest, reasons) =
            split_coverage(&json!([{"point": "p"}, {"coverage": ["parser-list"]}]));
        assert_eq!(rest, json!([{"point": "p"}]));
        assert_eq!(reasons, ["parser-list"]);
        let (rest, reasons) = split_coverage(&json!({"point": "p"}));
        assert_eq!((rest, reasons.len()), (json!({"point": "p"}), 0));
        let many: Vec<String> = (0..40).map(|i| format!("r{i}")).collect();
        assert_eq!(
            split_coverage(&json!({"coverage": many})).1.len(),
            MAX_COVERAGE_REASONS
        );
    }

    #[test]
    fn a_return_value_is_none_one_or_a_list_of_reports() {
        assert_eq!(parse_reports(&Value::Null), Ok(Vec::new()));
        assert_eq!(parse_reports(&json!({})), Ok(Vec::new()));
        let one = parse_reports(&json!({"detail": {"a": 1}, "scope": "host", "severity": "high"}))
            .expect("one");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].severity, Some(Severity::High));
        for scope in ["endpoint", "path", "host"] {
            let r = parse_reports(&json!({"scope": scope})).expect(scope);
            assert_eq!(r[0].scope.as_deref(), Some(scope));
        }
        let list = parse_reports(
            &json!([{"point": "p1:query:id"}, {"point": {"id": "p1:cookie:s", "name": "s"}}]),
        )
        .expect("list");
        assert_eq!(list.len(), 2);
        for bad in [
            json!(true),
            json!("text"),
            json!({"detial": {}}),
            json!({"scope": "everywhere"}),
            json!({"severity": "huge"}),
            json!({"point": 3}),
            json!({"point": {"name": "no id"}}),
            json!([{"ok": 1}]),
        ] {
            assert!(parse_reports(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn teapots_own_active_origins_are_skipped_and_a_flow_is_as_far_as_its_row_says() {
        for o in [
            "scan",
            "fuzz",
            "race",
            "minimise",
            "params-discover",
            "token-attack",
        ] {
            assert!(skipped_origin(o), "{o}");
        }
        for o in ["proxy", "replay", "crawl", "script", "import", "a-new-one"] {
            assert!(!skipped_origin(o), "{o}");
        }
        for (state, head, expected) in [
            ("complete", true, Progress::Ended),
            ("error", false, Progress::Ended),
            ("intercepted", false, Progress::Held),
            ("intercepted", true, Progress::Open),
            ("live", true, Progress::Open),
            ("live", false, Progress::Headless),
            ("a-new-state", false, Progress::Ended),
        ] {
            assert_eq!(progress(state, head), expected, "{state}");
        }
    }
}
