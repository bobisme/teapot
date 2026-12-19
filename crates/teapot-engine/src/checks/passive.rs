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
//! skipped: the watermark never passes a flow that was not decided.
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
use teapot_api::registry::Effect;
use teapot_core::filter::Filter;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, PointRef, Severity,
};
use teapot_core::flow::body::Completeness;
use teapot_core::flow::{Flow, FlowId, FlowState, Origin};
use teapot_core::scope::Scope;
use teapot_core::shape::{Input, Shape};
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::lead::{LeadOut, LeadReg, MAX_LEADS_PER_CALL};
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::handoff::{BodyState, FlowSnapshot};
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
    /// The stored watermark: every flow at or below it was decided.
    pub watermark: u64,
    /// The flows decided in this run up to (written at the next batch end).
    pub decided: u64,
    /// The newest flow id seen.
    pub newest: u64,
    /// Flows above `decided`.
    pub backlog: u64,
    /// True while the backlog is past [`BEHIND`].
    pub behind: bool,
    /// Flows processed without a passive check expiring in the queue.
    pub flows_checked: u64,
    /// Flows skipped: out of scope.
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

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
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
struct Row {
    id: u64,
    origin: String,
    ready: bool,
    excluded: bool,
    /// The answer is an error status (400 and up): what a scan payload
    /// makes an application print its traceback in.
    error: bool,
}

const ROWS_SQL: &str = "SELECT f.id, f.state, f.origin, f.status IS NOT NULL, \
     (m.id IS NOT NULL AND (m.body_hash IS NOT NULL OR m.body_observed IS NULL)), \
     m.method IS NOT NULL AND m.target IS NOT NULL AND f.host IS NOT NULL, \
     EXISTS (SELECT 1 FROM flow_tags WHERE flow_id = f.id AND tag = 'browser-own'), \
     coalesce(f.status, 0) >= 400 \
     FROM flows AS f LEFT JOIN messages AS m ON m.flow_id = f.id AND m.kind = 'request' \
     WHERE f.id > ?1 ORDER BY f.id LIMIT ?2";

/// The stored watermark, the newest flow id, and up to [`BATCH`] rows
/// above `from`.
fn read_rows(reader: &FlowReader, from: u64) -> Result<(u64, u64, Vec<Row>), String> {
    let conn = reader.connection();
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let tx = conn.unchecked_transaction().map_err(|e| text(&e))?;
    let stored: i64 = tx
        .query_row(
            "SELECT watermark FROM passive_state WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| text(&e))?;
    let newest: i64 = tx
        .query_row("SELECT coalesce(max(id), 0) FROM flows", [], |r| r.get(0))
        .map_err(|e| text(&e))?;
    let rows = {
        let mut stmt = tx.prepare_cached(ROWS_SQL).map_err(|e| text(&e))?;
        let limit = i64::try_from(BATCH).unwrap_or(i64::MAX);
        stmt.query_map([i64::try_from(from).unwrap_or(i64::MAX), limit], |r| {
            let state: String = r.get(1)?;
            let has_status: bool = r.get(3)?;
            let request_done: bool = r.get(4)?;
            let has_line: bool = r.get(5)?;
            let browser_own: bool = r.get(6)?;
            let error: bool = r.get(7)?;
            let id: i64 = r.get(0)?;
            Ok(Row {
                error,
                id: u64::try_from(id).unwrap_or(0),
                ready: ready(&state, has_status, request_done),
                excluded: browser_own
                    || !has_line
                    || matches!(state.as_str(), "malformed" | "passthrough"),
                origin: r.get(2)?,
            })
        })
        .map_err(|e| text(&e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| text(&e))?
    };
    tx.commit().map_err(|e| text(&e))?;
    Ok((
        u64::try_from(stored).unwrap_or(0),
        u64::try_from(newest).unwrap_or(0),
        rows,
    ))
}

/// A flow the checks can see: final; held at intercept (checked from its
/// request, as the site map folds it, so a held flow never stops the
/// runner); or live with its response head in and its request ended (a
/// long stream is checked from the head and the body so far, which reads
/// back as not complete).
fn ready(state: &str, has_status: bool, request_done: bool) -> bool {
    match state.parse::<FlowState>() {
        Ok(s) if s.is_final() => true,
        Ok(FlowState::Intercepted) => true,
        Ok(FlowState::Live) => has_status && request_done,
        // A state a newer teapot wrote: treat it as ended.
        _ => !matches!(state, "live" | "intercepted"),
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
/// cap). A cut body's completeness becomes `truncated`.
fn body_of(
    reader: &FlowReader,
    flow: &mut Flow,
    kind: MessageKind,
    max: usize,
) -> Result<BodyState, String> {
    let has = match kind {
        MessageKind::Request => flow.request.body.is_some(),
        _ => flow.response.as_ref().is_some_and(|r| r.body.is_some()),
    };
    if !has {
        return Ok(BodyState::None);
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
    let mut decided: Option<u64> = None;
    let mut stored = 0u64;
    let mut warned = false;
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
        let from = decided.unwrap_or(0);
        let read = reader.with(cx, move |r| read_rows(r, from)).await;
        let (watermark, newest, rows) = match read {
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                tracing::warn!(error = %e, "passive checks: the store could not be read");
                drop(ctx);
                sleep(cx.now(), RETRY).await;
                continue;
            }
            None => {
                drop(ctx);
                sleep(cx.now(), RETRY).await;
                continue;
            }
        };
        stored = stored.max(watermark);
        // The first look starts at the stored watermark.
        let Some(at) = decided else {
            decided = Some(watermark);
            continue;
        };
        let mut done = at;
        let mut retry = false;
        for row in &rows {
            if stopping(&shared) {
                break;
            }
            if !row.ready {
                break;
            }
            if decide(cx, &ctx, &shared, &reader, &limits, row)
                .await
                .is_err()
            {
                retry = true;
                break;
            }
            done = row.id;
            publish(&shared, stored, done, newest.max(done), &mut warned);
        }
        decided = Some(done);
        publish(&shared, stored, done, newest.max(done), &mut warned);
        if done > stored && commit_watermark(cx, &ctx, done).await {
            stored = done;
            publish(&shared, stored, done, newest.max(done), &mut warned);
        }
        // bn-mnn6: after the site map follower, a bounded pass of the
        // cross-flow lead rules (`crate::leads::cross`): two indexed reads
        // when nothing is new.
        if let Some((settled, capacity)) = cross_pass(cx, &ctx, &cross, &oauth, &reader).await {
            shared.set_capacity(capacity);
            shared.rules.cross_reached(settled);
        }
        let idle = retry || rows.is_empty() || done == at;
        drop(ctx);
        if idle {
            if retry {
                shared.set_state("waiting");
            }
            sleep(cx.now(), if retry { RETRY } else { IDLE }).await;
        }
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

fn publish(shared: &Shared, stored: u64, decided: u64, newest: u64, warned: &mut bool) {
    publish_status(shared, stored, decided, newest, warned);
    // bn-3li3: after the status lock is let go.
    shared.rules.passive_reached(decided);
}

fn publish_status(shared: &Shared, stored: u64, decided: u64, newest: u64, warned: &mut bool) {
    let mut s = shared.status();
    s.watermark = stored;
    s.decided = decided;
    s.newest = newest;
    s.backlog = newest.saturating_sub(decided);
    s.behind = s.backlog > BEHIND;
    if s.state != "stopped" {
        "running".clone_into(&mut s.state);
    }
    if s.behind && !*warned {
        *warned = true;
        tracing::warn!(
            backlog = s.backlog,
            "passive checks are behind capture; they catch up from the store"
        );
    } else if !s.behind && *warned {
        *warned = false;
        tracing::info!("passive checks caught up");
    }
}

/// Checks one row (or skips it). `Err(Retry)` leaves it for later.
async fn decide(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    reader: &Reader,
    limits: &PassiveLimits,
    row: &Row,
) -> Result<(), Retry> {
    if row.excluded {
        shared.status().skipped_other += 1;
        return Ok(());
    }
    let only = match origin_rule(limits.all_origins, &row.origin, row.error) {
        OriginRule::All => None,
        OriginRule::Only(checks) => {
            shared.status().skipped_origin += 1;
            Some(checks)
        }
        OriginRule::Skip => {
            shared.status().skipped_origin += 1;
            return Ok(());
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
        Loaded::OutOfScope => shared.status().skipped_out_of_scope += 1,
        Loaded::Check(checked) => {
            let coverage = run_flow(cx, ctx, shared, limits, &checked, None, only).await?;
            if only.is_none() {
                shared.status().flows_checked += u64::from(coverage.queue_skips == 0);
            }
        }
    }
    Ok(())
}

/// Commits the watermark once the script store has settled.
async fn commit_watermark(cx: &Cx, ctx: &EngineCtx, to: u64) -> bool {
    stored_values_durable(cx, ctx).await && write_watermark(cx, ctx, to).await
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

/// Writes the watermark (a writer job; deferred while capture records
/// wait). False when the writer did not take it.
async fn write_watermark(cx: &Cx, ctx: &EngineCtx, to: u64) -> bool {
    defer_to_capture(cx, ctx).await;
    let Ok(to) = i64::try_from(to) else {
        return false;
    };
    let written = crate::capture::writer_wait(
        cx,
        ctx.capture.run_on_writer_async(move |conn, _, _, _| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(conn.execute(
                "UPDATE passive_state SET watermark = ?1 WHERE singleton = 1 AND watermark < ?1",
                [to],
            )
            .map_err(|e| e.to_string()))
        }),
    )
    .await;
    match written {
        Ok(Ok(_)) => true,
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

/// Runs every check and every lead rule on one flow and records what they
/// report. Returns the check coverage. `job` is the scan job a replay runs in.
/// Replays run checks only (bn-1fcx: a lead is raised once per flow as it is captured, and a
/// replay would count the same flow's lead as seen again).
async fn run_flow(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    limits: &PassiveLimits,
    checked: &Checked,
    job: Option<u64>,
    only: Option<&[&str]>,
) -> Result<FlowCheckCoverage, Retry> {
    let snapshot = &checked.snapshot;
    let base = checked.base.as_deref();
    let coverage = run_checks(cx, ctx, shared, limits, snapshot, base, job, only).await?;
    if job.is_none() && only.is_none() {
        run_leads(cx, ctx, shared, limits, snapshot).await?;
    }
    Ok(coverage)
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

/// Runs every lead rule on one flow and raises what they return through the
/// leads engine, which redacts, merges, ranks and applies dismissals.
///
/// A rule is called like a passive check (the same check state, read-only
/// flow, budgets, counters under its id, and health: 20 failures in a row
/// quarantine it). It returns leads, never findings. `Err(Retry)` leaves the
/// flow for later (the check state or the store writer is not taking work).
async fn run_leads(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    limits: &PassiveLimits,
    snapshot: &Arc<FlowSnapshot>,
) -> Result<(), Retry> {
    let rules = lead_rules(ctx);
    if rules.is_empty() {
        return Ok(());
    }
    let Some(endpoint) = endpoint_of(&snapshot.flow, Reach::Endpoint) else {
        return Ok(());
    };
    let commands = read_only_commands(ctx);
    let health = shared.health();
    for (script, reg) in rules {
        if !health.allow(&reg.id) {
            shared.counted(&reg.id, |c| c.skipped += 1);
            continue;
        }
        let outcome = call(cx, ctx, limits, &script, &reg.id, snapshot, &commands).await;
        let result = match outcome {
            Called::Unavailable => return Err(Retry),
            Called::QueueSkipped => {
                note_queue_skip(shared, health.as_ref(), &reg.id);
                continue;
            }
            Called::TimedOut => Err("timeout".to_owned()),
            Called::Done(Ok(value)) => Ok(value),
            Called::Done(Err(e)) => match failure_reason(&e) {
                Some(reason) => Err(reason),
                None => return Err(Retry),
            },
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
    Ok(())
}

/// Runs every check on one flow and records what they report, keyed by
/// `base` when there is one ([`Checked::base`]).
#[allow(clippy::too_many_arguments)]
async fn run_checks(
    cx: &Cx,
    ctx: &Arc<EngineCtx>,
    shared: &Shared,
    limits: &PassiveLimits,
    snapshot: &Arc<FlowSnapshot>,
    base: Option<&Flow>,
    job: Option<u64>,
    only: Option<&[&str]>,
) -> Result<FlowCheckCoverage, Retry> {
    let method = method_of(&snapshot.flow);
    let mut checks = checks_for(ctx, &method);
    if let Some(only) = only {
        checks.retain(|(_, c)| only.contains(&c.id.as_str()));
    }
    if checks.is_empty() {
        return Ok(FlowCheckCoverage::default());
    }
    let commands = read_only_commands(ctx);
    run_registered_checks(
        shared,
        snapshot.flow.id,
        &checks,
        |script, check| call(cx, ctx, limits, script, check, snapshot, &commands),
        |check, reports| record_check_reports(cx, ctx, &snapshot.flow, base, job, check, reports),
    )
    .await
}

/// Applies the outcomes of running the registrations for a flow. The
/// caller supplies the Lua runner and the finding recorder.
async fn run_registered_checks<'checks, Call, Record>(
    shared: &Shared,
    flow: FlowId,
    checks: &'checks [(String, CheckReg)],
    mut call: impl FnMut(&'checks str, &'checks str) -> Call,
    mut record: impl FnMut(&'checks CheckReg, Vec<PassiveReport>) -> Record,
) -> Result<FlowCheckCoverage, Retry>
where
    Call: Future<Output = Called> + Send,
    Record: Future<Output = Result<(u64, u64), Retry>> + Send,
{
    let mut coverage = FlowCheckCoverage::default();
    let health = shared.health();
    for (script, check) in checks {
        if !health.allow(&check.id) {
            shared.counted(&check.id, |c| c.skipped += 1);
            continue;
        }
        let result = match call(script, &check.id).await {
            Called::Unavailable => return Err(Retry),
            Called::QueueSkipped => {
                coverage.queue_skips += 1;
                note_queue_skip(shared, health.as_ref(), &check.id);
                continue;
            }
            Called::TimedOut => Err("timeout".to_owned()),
            Called::Done(Ok(value)) => Ok(value),
            Called::Done(Err(error)) => Err(failure_reason(&error).ok_or(Retry)?),
        };
        match result {
            Err(reason) => {
                tracing::debug!(check = %check.id, %flow, reason = %reason, "a passive check failed");
                note_failure(shared, health.as_ref(), &check.id, reason);
            }
            Ok(value) => {
                // Coverage records are not reports: they are counted, never stored.
                let (value, reasons) = split_coverage(&value);
                if !reasons.is_empty() {
                    coverage.incomplete_calls += 1;
                    health.coverage(&check.id, &reasons);
                    shared.counted(&check.id, |c| {
                        for r in &reasons {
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
    Ok(coverage)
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
async fn call(
    cx: &Cx,
    ctx: &EngineCtx,
    limits: &PassiveLimits,
    script: &str,
    check: &str,
    snapshot: &Arc<FlowSnapshot>,
    commands: &Arc<[String]>,
) -> Called {
    let passive = PassiveCall {
        script: script.to_owned(),
        check: check.to_owned(),
        flow: Arc::clone(snapshot),
        instructions: limits.instructions,
        read_only_commands: Arc::clone(commands),
    };
    call_job(
        cx,
        limits.time,
        passive,
        |job, start| ctx.lua.submit_with_start(job, Some(start)),
        |id, error| ctx.lua.cancel_job_with(id, error),
    )
    .await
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
            let coverage = run_flow(cx, ctx, &shared, &limits, &checked, request.job, only)
                .await
                .map_err(|Retry| ReplayError::Unavailable)?;
            report.record_flow(coverage);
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
    fn teapots_own_active_origins_are_skipped_and_held_or_streaming_flows_are_ready() {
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
        assert!(ready("complete", true, true));
        assert!(ready("error", false, false));
        assert!(ready("intercepted", false, false));
        assert!(ready("live", true, true));
        assert!(!ready("live", true, false));
        assert!(!ready("live", false, true));
        assert!(ready("a-new-state", false, false));
    }
}
