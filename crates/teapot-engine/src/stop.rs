//! The stop path (plan 4, 5.4, 9.5): an engine-wide stop of originated
//! traffic, never queued behind data.
//!
//! # One stop state
//!
//! A *pass stop* (revoked, the window ended, the pass unreadable, invalid or
//! another approval) is latched in exactly one place: the gate
//! ([`Gate::latched_stop`], M1's `gate::decide::Stop`). The gate already
//! refuses every bound request under it and ends long-lived connections
//! through their leases (`pass-stopped`, `pass-window-ended`). This module
//! adds no second latch. The [`StopController`] adds what the gate does not
//! have:
//!
//! - a **generation** counter, bumped by every engine-wide stop;
//! - a registry of **originated work** in flight (replays, sends, intercept
//!   resumes with edits, rule-originated requests, job requests), each held
//!   by a [`Ticket`] admitted under one generation;
//! - **one-shot stops** that latch nothing: `operator` (`teapot stop`, the
//!   TUI stop key), `window-ending` (bn-33l), and the job-scoped
//!   `ceiling-reached` (bn-ppz) and `job-budget` (a job's time budget,
//!   bn-1woy). From the `window-ending` stop on,
//!   admission and `teapot resume` are refused until the gate latches the
//!   window's end (`crate::gate::window::ending`);
//! - the stop **history** for `proxy status` and an **audit row** per stop
//!   (`events`: command `stop`, client `engine`, `reason` the stop reason).
//!
//! When the controller sees a pass stop the gate latched that it had not seen
//! yet ([`StopController::sync`]), it acts on it as on any other engine-wide
//! stop: generation bumped, every ticket cancelled, history, audit.
//! [`StopController::resume`] is `teapot resume`: it asks the gate
//! ([`Gate::resume`], which re-reads and re-checks the pass and widens
//! nothing).
//!
//! # How originated work uses it (the API for bn-2gv, bn-ppz, bn-33l, bn-1he, bn-g4f)
//!
//! 1. **Admit**: [`StopController::admit`] with a [`Work`] description,
//!    before anything is resolved or dialled. Refused with [`StopRefused`]
//!    (exit 4, `reason` the stop reason, fix `teapot resume`) while a pass
//!    stop is latched. Admission says nothing about the destination: the
//!    gate's own checks still run.
//! 2. **Check before every write**: [`Ticket::check`] immediately before
//!    each native write of originated bytes (head, each body chunk). It fails
//!    once any stop reached this ticket, or the engine's generation moved
//!    past the one it was admitted under. Count observable native bytes with
//!    [`Ticket::sent`]. An alternate transport instead binds its physical
//!    dispatch cancellation to the ticket; once dispatch may have won, the
//!    stop records that the physical byte count is unknown.
//! 3. **Cut waits**: run every wait on the peer (a write that blocks, the
//!    response read) inside [`Ticket::cut`]. It resolves with the
//!    [`Interruption`] the moment a stop cancels the ticket, including the
//!    end of the window by the clock (a timer at `valid_until`), so the
//!    connection is dropped then and nothing more is written.
//! 4. **Record**: on an [`Interruption`], end the flow with
//!    [`Interruption::capture_events`]: state `interrupted`, the stop's tag,
//!    and either the physical bytes sent before the stop or their explicit
//!    unknown-count state in the error. Never retry it.
//!    Drop the ticket when the work ends (it deregisters).
//!
//! One piece of work can also carry its own absolute deadline
//! ([`Ticket::cut_at`], bn-1968: `doctor --target`). At that time the work
//! is interrupted as if a stop reached it, with the reason `deadline`, so a
//! send ends in band: the transport is closed and the flow ends
//! `interrupted`. Nothing else is stopped, and nothing is audited.
//!
//! Jobs ([`Work::job`]) are cancelled together by [`StopController::stop_job`]
//! (`ceiling-reached`). A Lua job holds a ticket of kind [`WorkKind::Job`]
//! for its whole life and ends when a stop reaches it
//! ([`Ticket::on_interrupt`], `crate::lua::runner::submit`, bn-pba0).
//! Paused intercepted flows are not work in flight: bn-1he admits a ticket
//! when one is resumed with edits, so a resume after a latched stop is
//! refused there.
//!
//! # The engine's shutdown (bn-1n7ys)
//!
//! `StopController::stop_for_shutdown` is the cutoff of the teardown. It
//! cuts the tickets there are and closes admission, in one step under the
//! registry lock: work is admitted wholly before it (and cut) or
//! refused after it, `engine-stopping`. Nothing opens it again in this
//! process, and nothing of it is stored. It is no stop of its own in the
//! history: only the jobs it ends are. What takes no ticket asks
//! `StopController::shutdown_refusal` before it dials.
//!
//! # What a stop does not do
//!
//! Relayed traffic is not stopped: it follows `pass.relay` and the gate as
//! before (an operator stop never touches the gate). New commands are
//! accepted at once after an operator stop. Nothing here waits on the store
//! writer, the event bus or the UI: a stop is a few atomic operations and
//! mutex sections, and its audit row is offered to the writer without
//! waiting (kept and retried while the writer's queue is full).
//!
//! Owner: bn-1ih.

use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::text::stamp;
use asupersync::Cx;
use asupersync::signal::ShutdownReceiver;
use asupersync::time::{Sleep, sleep};
use hallpass::time::OffsetDateTime;
use serde::Serialize;
use serde_json::json;
use teapot_api::registry::{
    AuditRecord, AuditSink, Client, ClientKind, Confirmation, Destructive, ErrorClass, Exit,
    Failure,
};
use teapot_core::flow::FlowState;

use crate::clock::SharedClock;
use crate::gate::Gate;
use crate::gate::decide::Stop;
use crate::gate::lease::{PASS_STOPPED_TAG, PASS_WINDOW_ENDED_TAG};
use crate::gate::refusal::{Refusal, RefusalCode};
use crate::pipeline::capture::{CaptureEvent, FlowFinal};
use crate::upstream::cut_group::{CutGroup, GroupEnd};

/// How many past stops `proxy status` shows.
pub const HISTORY: usize = 32;
/// How many audit rows wait for a full writer queue before the oldest is
/// dropped (and counted).
pub const AUDIT_BACKLOG: usize = 64;
/// How often [`watch`] looks at the gate when nothing else does.
pub const SYNC_PERIOD: Duration = Duration::from_secs(1);

/// The flow tag of originated work an operator stop cut.
pub const OPERATOR_STOPPED_TAG: &str = "operator-stopped";
/// The flow tag of work cut when its waiting caller disconnected.
pub const CALLER_GONE_TAG: &str = "caller-gone";
/// The flow tag of originated work cut before the window's end.
pub const WINDOW_ENDING_TAG: &str = "window-ending";
/// The flow tag of a job's work cut at its exhausted ceiling.
pub const CEILING_REACHED_TAG: &str = "ceiling-reached";
/// The flow tag of a job's work cut when its time budget ran out (bn-1woy).
pub const JOB_BUDGET_TAG: &str = "job-budget";
/// The flow tag of work cut at its own absolute deadline (bn-1968).
pub const DEADLINE_TAG: &str = "deadline";

/// Why originated traffic stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    /// `teapot stop` or the TUI stop key: one-shot.
    Operator,
    /// A waiting caller disconnected: that job only.
    CallerGone,
    /// The engine is shutting down and ending its jobs.
    EngineStopping,
    /// The pass was revoked: latched, resumable once the owner lifts it.
    PassRevoked,
    /// The window ended: latched, not resumable (a later `valid_until` is
    /// ignored until restart).
    PassExpired,
    /// The file now holds another approval (`id` or owner): latched as an
    /// invalid pass for this engine (the gate's `pass-replaced`).
    PassChanged,
    /// The file cannot be read: latched.
    PassUnreadable,
    /// The file no longer validates: latched.
    PassInvalid,
    /// The window is about to end (bn-33l): one-shot.
    WindowEnding,
    /// A job's ceiling is exhausted (bn-ppz): that job only.
    CeilingReached,
    /// A job's own time budget ran out (bn-1woy, `crate::jobs`): that job
    /// only.
    JobBudget,
    /// One piece of work reached its own absolute deadline
    /// ([`Ticket::cut_at`], bn-1968): that work only.
    Deadline,
}

impl StopReason {
    /// Every reason.
    pub const ALL: [Self; 12] = [
        Self::Operator,
        Self::CallerGone,
        Self::EngineStopping,
        Self::PassRevoked,
        Self::PassExpired,
        Self::PassChanged,
        Self::PassUnreadable,
        Self::PassInvalid,
        Self::WindowEnding,
        Self::CeilingReached,
        Self::JobBudget,
        Self::Deadline,
    ];

    /// The stable spelling (audit `reason`, `proxy status`, exit-4 `reason`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::CallerGone => "caller-gone",
            Self::EngineStopping => "engine-stopping",
            Self::PassRevoked => "pass-revoked",
            Self::PassExpired => "pass-expired",
            Self::PassChanged => "pass-changed",
            Self::PassUnreadable => "pass-unreadable",
            Self::PassInvalid => "pass-invalid",
            Self::WindowEnding => "window-ending",
            Self::CeilingReached => "ceiling-reached",
            Self::JobBudget => "job-budget",
            Self::Deadline => "deadline",
        }
    }

    /// True for the reasons the gate latches.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(
            self,
            Self::PassRevoked
                | Self::PassExpired
                | Self::PassChanged
                | Self::PassUnreadable
                | Self::PassInvalid
        )
    }

    /// The tag on a flow this stop cut: the gate's lease tags for pass
    /// stops, so a cut connection and a cut job read the same.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Operator => OPERATOR_STOPPED_TAG,
            Self::CallerGone => CALLER_GONE_TAG,
            Self::EngineStopping => "engine-stopping",
            Self::PassExpired => PASS_WINDOW_ENDED_TAG,
            Self::PassRevoked | Self::PassChanged | Self::PassUnreadable | Self::PassInvalid => {
                PASS_STOPPED_TAG
            }
            Self::WindowEnding => WINDOW_ENDING_TAG,
            Self::CeilingReached => CEILING_REACHED_TAG,
            Self::JobBudget => JOB_BUDGET_TAG,
            Self::Deadline => DEADLINE_TAG,
        }
    }

    /// The reason of a stop the gate latched, from its refusal code.
    #[must_use]
    pub fn of_gate_stop(stop: &Stop) -> Self {
        match stop.refusal.code() {
            "revoked" => Self::PassRevoked,
            "expired" => Self::PassExpired,
            "pass-replaced" => Self::PassChanged,
            "pass-unreadable" => Self::PassUnreadable,
            _ => Self::PassInvalid,
        }
    }
}

impl std::fmt::Display for StopReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A job's identity, for job-scoped stops (`ceiling-reached`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct JobId(pub u64);

/// The exact job life ticket present when an asynchronous reservation began.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JobStopScope {
    job: JobId,
    ticket: u64,
}

/// The outcome of asking a row-less script to stop, including the exact work
/// to wait on even if the job id gets reused.
pub(crate) struct ScriptStop {
    tickets: Vec<u64>,
    pub(crate) reason: Option<StopReason>,
    pub(crate) stopped_now: bool,
}

/// What kind of originated work a ticket holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkKind {
    /// `flows replay` (bn-2gv, bn-21q).
    Replay,
    /// `requests send` (bn-2tc).
    Send,
    /// An intercepted request resumed with edits (bn-1he).
    InterceptResume,
    /// A request a rule originated (bn-g4f).
    Rule,
    /// A message injected toward a live WebSocket server (bn-cad7).
    WebSocketInject,
    /// A job's request (scan, crawl: M4), or a whole Lua job of the check
    /// state, held from submit to its end (bn-pba0).
    Job,
}

impl WorkKind {
    /// The stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replay => "replay",
            Self::Send => "send",
            Self::InterceptResume => "intercept-resume",
            Self::Rule => "rule",
            Self::WebSocketInject => "websocket-inject",
            Self::Job => "job",
        }
    }
}

/// A description of originated work, given at admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Work {
    /// What kind.
    pub kind: WorkKind,
    /// A short label for `teapot stop --json` (`replay of flow 412`). Never
    /// captured bytes.
    pub label: String,
    /// The job it belongs to, if any.
    pub job: Option<JobId>,
    /// Internal work (a passive check call, bn-3j26): a stop ends it like
    /// any other, but it is not counted or listed in the stop's report, the
    /// history, `in_flight` or the audit row: it is not operator work.
    #[serde(skip)]
    pub internal: bool,
}

impl Work {
    /// Work of `kind`, labelled, in no job.
    #[must_use]
    pub fn new(kind: WorkKind, label: impl Into<String>) -> Self {
        Self {
            kind,
            label: label.into(),
            job: None,
            internal: false,
        }
    }

    /// The same work, marked internal (see [`Work::internal`]).
    #[must_use]
    pub const fn internal(mut self) -> Self {
        self.internal = true;
        self
    }

    /// The same work, in `job`.
    #[must_use]
    pub const fn in_job(mut self, job: JobId) -> Self {
        self.job = Some(job);
        self
    }
}

/// How a stop reached one piece of work: why, and how far it had got.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interruption {
    /// Why.
    pub reason: StopReason,
    /// The stop's message (the gate's refusal line for a pass stop).
    pub message: String,
    /// When the stop took effect (`2030-01-01T00:00:00Z`).
    pub at: String,
    /// Originated bytes this work wrote before the stop
    /// ([`Ticket::sent`]): the flow record tells them from anything sent
    /// later, which is a new flow.
    pub sent_before_stop: u64,
    /// Whether [`Self::sent_before_stop`] is an exact known physical count.
    /// False when an alternate transport may have emitted a rebuilt request
    /// without exposing its physical representation.
    pub sent_before_stop_known: bool,
}

impl Interruption {
    /// The flow's error text.
    #[must_use]
    pub fn error(&self) -> String {
        if self.sent_before_stop_known {
            format!(
                "stopped ({}) after {} originated bytes were sent; not retried: {}",
                self.reason, self.sent_before_stop, self.message
            )
        } else {
            format!(
                "stopped ({}) after the alternate transport may have emitted the request; the physical byte count is unknown; not retried: {}",
                self.reason, self.message
            )
        }
    }

    /// The capture events that end the flow this work was recording: the
    /// stop's tag, then the end in state `interrupted` with [`Self::error`].
    #[must_use]
    pub fn capture_events(&self, ended_at: OffsetDateTime) -> [CaptureEvent; 2] {
        [
            CaptureEvent::Tag(self.reason.tag().to_owned()),
            CaptureEvent::End(FlowFinal {
                state: FlowState::Interrupted,
                ended_at,
                error: Some(self.error()),
            }),
        ]
    }
}

/// Admission refused: a pass stop is latched, the window ends, or the engine
/// is shutting down.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("originated traffic is stopped ({reason}); {}", refusal.line_without_fix())]
pub struct StopRefused {
    /// The stop reason.
    pub reason: StopReason,
    /// The gate's refusal.
    pub refusal: Box<Refusal>,
    /// Whether `teapot resume` can lift it once the pass is valid again.
    pub resumable: bool,
}

impl StopRefused {
    fn of(stop: &Stop) -> Self {
        Self {
            reason: StopReason::of_gate_stop(stop),
            refusal: Box::new(stop.refusal.clone()),
            resumable: stop.resumable,
        }
    }

    /// The fixing step.
    #[must_use]
    pub fn fix_text(&self) -> String {
        self.fix_line().as_str().to_owned()
    }

    /// [`fix_text`](Self::fix_text) as a command line.
    #[must_use]
    pub fn fix_line(&self) -> teapot_api::registry::CommandLine {
        use teapot_api::registry::CommandLine;
        if self.reason == StopReason::EngineStopping
            && let Some(fix) = &self.refusal.fix
        {
            return fix.clone();
        }
        if !self.resumable || self.reason == StopReason::PassExpired {
            return CommandLine::fixed(
                "start the engine again under a valid pass (`teapot proxy stop`, then `teapot proxy start`)",
            );
        }
        if self.reason == StopReason::PassRevoked {
            return CommandLine::fixed("once the owner restores approval, run `teapot resume`");
        }
        if self.refusal.code == RefusalCode::Pass(hallpass::RefusalCode::NotYetValid) {
            return CommandLine::fixed("once the approval window opens, run `teapot resume`");
        }
        self.refusal
            .fix
            .clone()
            .unwrap_or_else(|| CommandLine::fixed("teapot resume"))
    }
}

impl Failure for StopRefused {
    fn class(&self) -> ErrorClass {
        ErrorClass::Refused
    }

    fn reason(&self) -> &'static str {
        self.reason.as_str()
    }

    fn fix(&self) -> Option<teapot_api::registry::CommandLine> {
        Some(self.fix_line())
    }
}

/// One piece of work a stop cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cancelled {
    /// The ticket's number.
    pub id: u64,
    /// The work.
    pub work: Work,
    /// Bytes it had written.
    pub sent_before_stop: u64,
    /// Whether `sent_before_stop` is an exact known physical count.
    pub sent_before_stop_known: bool,
}

/// One stop, as `proxy status` and the audit row show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StopRecord {
    /// Why.
    pub reason: StopReason,
    /// What happened, in words.
    pub message: String,
    /// When (`2030-01-01T00:00:00Z`).
    pub at: String,
    /// The generation after it (unchanged for a job-scoped stop).
    pub generation: u64,
    /// The job, for a job-scoped stop.
    pub job: Option<JobId>,
    /// The work it cancelled.
    pub cancelled: Vec<Cancelled>,
    /// The pass in force, `(id, digest)`.
    pub pass: Option<(String, String)>,
}

/// The latched pass stop, as status shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Latched {
    /// The stop reason.
    pub reason: StopReason,
    /// The gate's refusal line without the recovery guidance in `fix`.
    pub message: String,
    /// When it latched (empty for a pass that could not be loaded at start).
    pub at: String,
    /// Whether `teapot resume` can lift it once the pass is valid again.
    pub resumable: bool,
    /// The fixing step.
    pub fix: teapot_api::registry::CommandLine,
}

/// The stop state for `proxy status` (`health.stop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StopStatus {
    /// The engine is ending: it has cut the requests it was sending and
    /// starts no more (bn-1bpsq).
    pub ending: bool,
    /// The latched pass stop, if any.
    pub latched: Option<Latched>,
    /// The current generation (0 until the first stop).
    pub generation: u64,
    /// Originated work in flight.
    pub in_flight: usize,
    /// The last stops, oldest first (at most [`HISTORY`]).
    pub history: Vec<StopRecord>,
    /// Stop audit rows waiting for room in the store writer's queue.
    pub audit_pending: usize,
    /// Stop audit rows dropped because the backlog was full.
    pub audit_dropped: u64,
}

/// What `teapot resume` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resumed {
    /// Nothing was latched.
    NothingStopped,
    /// The stop was lifted.
    Lifted(Latched),
}

/// What [`Ticket::on_interrupt`] runs once a stop reaches the work.
pub type OnInterrupt = Box<dyn FnOnce(&Interruption) + Send>;

/// Typed per-transaction cancellation registered with authoritative stop and
/// pass state. Implementations must be nonblocking.
///
/// bn-1ek8s: it has two steps because one stop cancels many transactions.
/// A transaction that ends frees its host's turn for the next one waiting,
/// so every transaction a stop reaches is cancelled before any is woken;
/// else the stop itself would send the one next in line.
pub(crate) trait DispatchCancel: Send + Sync {
    /// Decides the cancellation and reports whether the worker may already
    /// have emitted. Runs while the authoritative cell lock is held, before
    /// interruption/revocation is published, and must wake nothing.
    fn cancel_dispatch(&self) -> bool;
    /// Wakes the worker to end the transaction. Runs outside the cell lock,
    /// once everything the same stop reaches is cancelled.
    fn wake_dispatch(&self);
}

#[cfg(feature = "impersonate")]
pub(crate) type DispatchCancelHandle = Arc<dyn DispatchCancel>;

type ClaimJobStop = Box<dyn Fn(StopReason, &str) -> bool + Send>;

#[derive(Default)]
struct CellState {
    interrupted: Option<Interruption>,
    waker: Option<Waker>,
    /// bn-pba0: run once, outside every lock, when a stop cancels the cell.
    on_interrupt: Option<OnInterrupt>,
    /// Worker start controls set under the same lock as `interrupted`.
    dispatch_cancels: Vec<Weak<dyn DispatchCancel>>,
    /// bn-20hlw: its job ended, so none of its requests starts any more
    /// ([`StopController::withdraw_job`]). Not an interruption: what is in
    /// flight ends as its task does.
    withdrawn: bool,
    /// bn-1968: this work's own absolute deadline (runtime time) and the
    /// message its interruption carries.
    deadline: Option<(asupersync::types::Time, String)>,
}

impl std::fmt::Debug for CellState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CellState")
            .field("interrupted", &self.interrupted)
            .field("waker", &self.waker)
            .field("on_interrupt", &self.on_interrupt.is_some())
            .field("dispatch_cancels", &self.dispatch_cancels.len())
            .field("withdrawn", &self.withdrawn)
            .field("deadline", &self.deadline)
            .finish()
    }
}

#[derive(Debug)]
struct Cell {
    id: u64,
    work: Work,
    generation: u64,
    sent: AtomicU64,
    state: Mutex<CellState>,
}

#[must_use = "the work is interrupted, but nothing is woken until `Cell::notify`"]
struct PendingInterrupt {
    interruption: Interruption,
    /// The dispatches cancelled and not yet woken (bn-1ek8s).
    dispatches: Vec<Arc<dyn DispatchCancel>>,
    waker: Option<Waker>,
    on_interrupt: Option<OnInterrupt>,
}

impl Cell {
    fn lock(&self) -> MutexGuard<'_, CellState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn interrupted(&self) -> Option<Interruption> {
        self.lock().interrupted.clone()
    }

    fn poll(&self, waker: &Waker) -> Option<Interruption> {
        let mut state = self.lock();
        if state.interrupted.is_none() {
            match &state.waker {
                Some(w) if w.will_wake(waker) => {}
                _ => state.waker = Some(waker.clone()),
            }
        }
        state.interrupted.clone()
    }

    /// Sets the interruption before any tasks, transports or callbacks are
    /// woken ([`Self::notify`]).
    fn mark_interrupted(
        &self,
        reason: StopReason,
        message: &str,
        at: &str,
    ) -> Option<PendingInterrupt> {
        let mut state = self.lock();
        if state.interrupted.is_some() {
            return None;
        }
        // Nothing registers once `interrupted` is set, so the list ends here.
        let dispatches: Vec<_> = std::mem::take(&mut state.dispatch_cancels)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        let mut sent_before_stop_known = true;
        for dispatch in &dispatches {
            sent_before_stop_known &= !dispatch.cancel_dispatch();
        }
        let interruption = Interruption {
            reason,
            message: message.to_owned(),
            at: at.to_owned(),
            sent_before_stop: self.sent.load(Ordering::Acquire),
            sent_before_stop_known,
        };
        state.interrupted = Some(interruption.clone());
        Some(PendingInterrupt {
            interruption,
            dispatches,
            waker: state.waker.take(),
            on_interrupt: state.on_interrupt.take(),
        })
    }

    /// Decides the cancellation of its requests and wakes none
    /// ([`StopController::withdraw_job`]). They stay registered: a stop that
    /// comes later still reads what each may have sent.
    fn withdraw(&self) {
        let mut state = self.lock();
        state.withdrawn = true;
        for dispatch in state.dispatch_cancels.iter().filter_map(Weak::upgrade) {
            let _ = dispatch.cancel_dispatch();
        }
    }

    fn notify(&self, pending: PendingInterrupt) -> Cancelled {
        let PendingInterrupt {
            interruption,
            dispatches,
            waker,
            on_interrupt,
        } = pending;
        for dispatch in dispatches {
            dispatch.wake_dispatch();
        }
        if let Some(waker) = waker {
            waker.wake();
        }
        if let Some(on_interrupt) = on_interrupt {
            on_interrupt(&interruption);
        }
        Cancelled {
            id: self.id,
            work: self.work.clone(),
            sent_before_stop: interruption.sent_before_stop,
            sent_before_stop_known: interruption.sent_before_stop_known,
        }
    }
}

/// The work registry: the generation lives under the same lock, so a ticket
/// admitted while a stop runs is either cancelled by it or admitted under
/// the new generation.
#[derive(Default)]
struct Registry {
    generation: u64,
    next: u64,
    live: BTreeMap<u64, Arc<Cell>>,
    /// A tracked job can keep its first stop on tickets admitted while its
    /// runner unwinds, including replay tickets that bypass `JobRef::admit`.
    jobs: BTreeMap<JobId, JobLife>,
}

struct JobLife {
    cell: Arc<Cell>,
    /// Standalone jobs such as Lua scripts have a life ticket without a job row.
    claim_stop: Option<ClaimJobStop>,
}

impl JobLife {
    fn claim_stop(&self, reason: StopReason, message: &str) -> bool {
        self.claim_stop.as_ref().map_or_else(
            || self.cell.lock().interrupted.is_none(),
            |claim| claim(reason, message),
        )
    }

    /// Whether a stop or the job's own end already cut its work.
    fn cut(&self) -> bool {
        let state = self.cell.lock();
        state.interrupted.is_some() || state.withdrawn
    }
}

/// The tickets one stop marked, each still to be woken.
type Marked = Vec<(Arc<Cell>, PendingInterrupt)>;

/// Wakes what a stop marked. Internal work is not reported.
fn woken(marked: Marked) -> Vec<Cancelled> {
    marked
        .into_iter()
        .map(|(cell, pending)| cell.notify(pending))
        .filter(|cancelled| !cancelled.work.internal)
        .collect()
}

#[derive(Clone, Copy)]
enum StopScope {
    AnyJob,
    Tracked,
    LifeTicket(u64),
}

impl Registry {
    /// Mark every ticket before another stop can run or any callback
    /// can cancel a job's region.
    fn mark_interrupted(
        &self,
        reason: StopReason,
        message: &str,
        at: &str,
        job: Option<JobId>,
    ) -> Marked {
        self.live
            .values()
            .filter(|cell| job.is_none() || cell.work.job == job)
            .filter_map(|cell| {
                cell.mark_interrupted(reason, message, at)
                    .map(|marked| (Arc::clone(cell), marked))
            })
            .collect()
    }

    /// From now on none of the job's requests starts ([`Cell::withdraw`]).
    fn withdraw(&self, job: JobId) {
        for cell in self.live.values().filter(|cell| cell.work.job == Some(job)) {
            cell.withdraw();
        }
    }
}

struct Inner {
    gate: Gate,
    clock: SharedClock,
    registry: Mutex<Registry>,
    /// Mirrors `Registry::generation` for the lock-free fast path.
    generation: AtomicU64,
    /// The gate stop last acted on: `(at, code)`.
    seen: Mutex<Option<(String, &'static str)>>,
    history: Mutex<VecDeque<StopRecord>>,
    audit: OnceLock<Arc<dyn AuditSink>>,
    audit_pending: Mutex<VecDeque<AuditRecord>>,
    audit_dropped: AtomicU64,
    /// bn-1n7ys: the requests of every client connection.
    relayed: CutGroup,
    /// bn-1n7ys: the shutdown's cutoff has passed. Set, and read by
    /// admission, under the registry lock.
    shut: AtomicBool,
}

/// The engine's stop controller (module docs). Clone it freely; clones
/// share state.
#[derive(Clone)]
pub struct StopController {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for StopController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StopController")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl StopController {
    pub(crate) fn gate(&self) -> &Gate {
        &self.inner.gate
    }

    /// A controller over `gate` (whose latched stop it shares) with the
    /// engine's clock.
    #[must_use]
    pub fn new(gate: Gate, clock: SharedClock) -> Self {
        Self {
            inner: Arc::new(Inner {
                gate,
                clock,
                registry: Mutex::new(Registry::default()),
                generation: AtomicU64::new(0),
                seen: Mutex::new(None),
                history: Mutex::new(VecDeque::new()),
                audit: OnceLock::new(),
                audit_pending: Mutex::new(VecDeque::new()),
                audit_dropped: AtomicU64::new(0),
                relayed: CutGroup::default(),
                shut: AtomicBool::new(false),
            }),
        }
    }

    /// Writes one audit row per stop to `sink` (the engine's `events`
    /// sink). The first call wins.
    pub fn attach_audit(&self, sink: Arc<dyn AuditSink>) {
        let _ = self.inner.audit.set(sink);
    }

    /// The current generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    fn now(&self) -> OffsetDateTime {
        self.inner.clock.now_utc()
    }

    /// Admits originated work (module docs, step 1).
    ///
    /// # Errors
    ///
    /// [`StopRefused`] while a pass stop is latched, from the window's
    /// self-stop on (`window-ending`, bn-33l), or once the engine's shutdown
    /// starts nothing more (`engine-stopping`, bn-1n7ys).
    pub fn admit(&self, work: Work) -> Result<Ticket, StopRefused> {
        self.admit_work(work, None)
    }

    /// Admits the life ticket for a standalone job with no terminal row.
    /// Its children can stop this job only for as long as this ticket lives.
    ///
    /// # Errors
    ///
    /// Same as [`Self::admit`].
    pub fn admit_untracked_job(&self, job: JobId, work: Work) -> Result<Ticket, StopRefused> {
        self.admit_work(work.in_job(job), Some(job))
    }

    fn admit_work(&self, work: Work, untracked_job: Option<JobId>) -> Result<Ticket, StopRefused> {
        self.sync();
        if let Some(stop) = self.inner.gate.latched_stop() {
            return Err(StopRefused::of(&stop));
        }
        // bn-33l: the window's self-stop holds from `valid_until - 2 s`.
        if let Some(refused) = crate::gate::window::ending(&self.inner.gate, self.now()) {
            return Err(refused);
        }
        let cell = {
            let mut reg = locked(&self.inner.registry);
            // Under the lock: before the cutoff, which then withdraws this
            // ticket, or after it.
            if let Some(refused) = self.shutdown_refusal() {
                return Err(refused);
            }
            let life = work.job.and_then(|id| reg.jobs.get(&id));
            let withdrawn = life.is_some_and(|life| life.cell.lock().withdrawn);
            let interrupted = life.and_then(|life| {
                life.cell.interrupted().map(|mut interruption| {
                    interruption.sent_before_stop = 0;
                    interruption.sent_before_stop_known = true;
                    interruption
                })
            });
            reg.next += 1;
            let cell = Arc::new(Cell {
                id: reg.next,
                work,
                generation: reg.generation,
                sent: AtomicU64::new(0),
                state: Mutex::new(CellState {
                    interrupted,
                    withdrawn,
                    ..CellState::default()
                }),
            });
            reg.live.insert(cell.id, Arc::clone(&cell));
            if let Some(job) = untracked_job {
                reg.jobs.entry(job).or_insert_with(|| JobLife {
                    cell: Arc::clone(&cell),
                    claim_stop: None,
                });
            }
            cell
        };
        Ok(Ticket {
            controller: self.clone(),
            cell,
        })
    }

    /// The work in flight now.
    #[must_use]
    pub fn in_flight(&self) -> Vec<(u64, Work)> {
        locked(&self.inner.registry)
            .live
            .values()
            .map(|c| (c.id, c.work.clone()))
            .collect()
    }

    /// An engine-wide one-shot stop (`operator`, `window-ending`): bumps the
    /// generation and cancels every ticket. Latches nothing, so new work is
    /// admitted at once. A pass reason given here is treated the same (the
    /// gate is what latches pass stops).
    pub fn stop(&self, reason: StopReason, message: impl Into<String>) -> StopRecord {
        self.stop_then(reason, message, || {})
    }

    /// [`Self::stop`], with `then` run once every ticket is cancelled and
    /// woken, before the stop is recorded or logged: the log may be on a disk
    /// that does not answer (bn-1bpsq).
    pub(crate) fn stop_then(
        &self,
        reason: StopReason,
        message: impl Into<String>,
        then: impl FnOnce(),
    ) -> StopRecord {
        let message = message.into();
        let at = stamp(self.now());
        let (generation, pending) = {
            let mut reg = locked(&self.inner.registry);
            for life in reg.jobs.values() {
                life.claim_stop(reason, &message);
            }
            let pending = reg.mark_interrupted(reason, &message, &at, None);
            reg.generation += 1;
            self.inner
                .generation
                .store(reg.generation, Ordering::Release);
            (reg.generation, pending)
        };
        let cancelled = woken(pending);
        then();
        self.record_stop(reason, message, at, generation, None, cancelled)
    }

    /// A job-scoped stop (`ceiling-reached`): cancels that job's tickets
    /// only; the generation is unchanged. A job that has an end keeps it. A
    /// soft end lets admitted requests finish only until a stop: this cuts
    /// them. A tracked job that a stop or its own end already cut returns
    /// `None`.
    pub fn stop_job(
        &self,
        job: JobId,
        reason: StopReason,
        message: impl Into<String>,
    ) -> Option<StopRecord> {
        self.stop_scoped(job, reason, message.into(), StopScope::AnyJob)
    }

    /// The job ends by itself: from now on none of its requests starts, and
    /// then `set_end` gives it its end.
    ///
    /// bn-20hlw: one step under the registry lock, in this order, so nobody
    /// sees a job with such an end that can still start a request, and a
    /// stop comes wholly before it or after it. In the `impersonate`
    /// transport any request that ends frees its host's turn for the next in
    /// line, which may be this job's. This interrupts nothing and wakes
    /// nothing: a request in flight ends with its task, and is recorded as
    /// before. `set_end` may take the job's own locks, never the registry's.
    /// Not for a job's soft ends (the request budget, the refusal cap, a
    /// window too short for one more), which let admitted requests finish.
    pub(crate) fn withdraw_job(&self, job: JobId, set_end: impl FnOnce()) {
        let reg = locked(&self.inner.registry);
        reg.withdraw(job);
        set_end();
        drop(reg);
    }

    /// Stops a row-backed job only while its life ticket is registered and
    /// no stop or end cut it yet ([`Self::stop_job`]).
    pub(crate) fn stop_running_job(
        &self,
        job: JobId,
        reason: StopReason,
        message: &str,
    ) -> Option<StopRecord> {
        self.stop_scoped(job, reason, message.to_owned(), StopScope::Tracked)
    }

    /// Why nothing new is sent, once the engine's shutdown has passed its
    /// cutoff ([`Self::stop_for_shutdown`]). [`Self::admit`] asks this; what
    /// goes out with no ticket asks it before it dials.
    pub(crate) fn shutdown_refusal(&self) -> Option<StopRefused> {
        self.inner
            .shut
            .load(Ordering::Acquire)
            .then(|| StopRefused {
                reason: StopReason::EngineStopping,
                refusal: Box::new(Refusal::new(
                    RefusalCode::EngineStopping,
                    "the engine is shutting down and starts no request any more; nothing was sent",
                )),
                resumable: false,
            })
    }

    /// The group of every client connection's requests
    /// ([`Self::stop_for_shutdown`]).
    pub(crate) fn relayed(&self) -> &CutGroup {
        &self.inner.relayed
    }

    /// [`Self::stop_running_job`] for every job of an engine that shuts
    /// down, as one stop (bn-20hlw): every job's end is set and every request
    /// cancelled before any is woken, so the first job to end gives no turn
    /// on a host to a request of the next. A job that already ended keeps
    /// its end and gives no record, but a request it still has in flight is
    /// cut like the rest: its end only kept new ones from starting.
    ///
    /// bn-1n7ys: nor does any other request that has not started, relayed
    /// ([`Self::relayed`]) or originated outside these jobs: the turn a job
    /// or a connection frees goes to none of them. bn-1bpsq: what is in
    /// flight and originated outside the jobs is cut here too, since a later
    /// step of the teardown may wait on a file system that does not answer.
    /// Relayed requests end with their connections, the next step. From here
    /// on nothing new is admitted ([`Self::shutdown_refusal`]).
    ///
    /// `then` runs once all of them are woken, before anything is recorded or
    /// logged: the log may be on a disk that does not answer.
    pub(crate) fn stop_for_shutdown(
        &self,
        jobs: &[JobId],
        reason: StopReason,
        message: &str,
        then: impl FnOnce(),
    ) -> Vec<StopRecord> {
        let at = stamp(self.now());
        let (marked, others): (Vec<_>, Marked) = {
            let reg = locked(&self.inner.registry);
            self.inner.shut.store(true, Ordering::Release);
            self.inner.relayed.end(GroupEnd::TaskOver);
            let marked = jobs
                .iter()
                .filter_map(|&job| {
                    Self::mark_scoped(&reg, job, reason, message, &at, StopScope::Tracked)
                        .map(|(generation, pending)| (job, generation, pending))
                })
                .collect();
            // After the claims: a withdrawn job counts as cut.
            let mut others = Vec::new();
            for cell in reg.live.values() {
                cell.withdraw();
                if let Some(cut) = cell.mark_interrupted(reason, message, &at) {
                    others.push((Arc::clone(cell), cut));
                }
            }
            drop(reg);
            (marked, others)
        };
        // Nothing was woken so far, so no turn went to any of them.
        let cut = woken(others).len();
        #[allow(
            clippy::needless_collect,
            reason = "every job is woken before `then` and before the first log line"
        )]
        let marked: Vec<_> = marked
            .into_iter()
            .map(|(job, generation, pending)| (job, generation, woken(pending)))
            .collect();
        then();
        if cut > 0 {
            tracing::info!(cut, "work outside the running jobs was cut with the engine");
        }
        marked
            .into_iter()
            .map(|(job, generation, cancelled)| {
                let (message, at) = (message.to_owned(), at.clone());
                self.record_stop(reason, message, at, generation, Some(job), cancelled)
            })
            .collect()
    }

    /// Selects and stops a standalone script under the same registry lock. A
    /// losing stop keeps the reason on the life ticket. Older callers without
    /// a life ticket can still stop matching work that is actually in flight.
    pub(crate) fn stop_script(&self, job: JobId, message: &str) -> Option<ScriptStop> {
        let at = stamp(self.now());
        let (mut stopped, generation, pending) = {
            let reg = locked(&self.inner.registry);
            let work: Vec<_> = match reg.jobs.get(&job) {
                Some(life) if life.claim_stop.is_none() => vec![&life.cell],
                Some(_) => return None,
                None => reg
                    .live
                    .values()
                    .filter(|cell| cell.work.job == Some(job))
                    .collect(),
            };
            let reason_of = |cell: &Cell| cell.lock().interrupted.as_ref().map(|i| i.reason);
            let reason = reason_of(work.first()?)
                .filter(|reason| work.iter().all(|cell| reason_of(cell) == Some(*reason)));
            let stopped = ScriptStop {
                tickets: work.iter().map(|cell| cell.id).collect(),
                reason,
                stopped_now: false,
            };
            let pending = if reason.is_some() {
                Vec::new()
            } else {
                reg.mark_interrupted(StopReason::Operator, message, &at, Some(job))
            };
            (stopped, reg.generation, pending)
        };
        if !pending.is_empty() {
            stopped.reason = Some(StopReason::Operator);
            stopped.stopped_now = true;
            self.record_stop(
                StopReason::Operator,
                message.to_owned(),
                at,
                generation,
                Some(job),
                woken(pending),
            );
        }
        Some(stopped)
    }

    /// Whether the script lifetime or its unregistered tickets have left the engine.
    pub(crate) fn script_ended(&self, stopped: &ScriptStop) -> bool {
        let reg = locked(&self.inner.registry);
        stopped.tickets.iter().all(|id| !reg.live.contains_key(id))
    }

    /// Takes a reservation's stop authority before it leaves the caller.
    pub(crate) fn job_stop_scope(&self, job: JobId) -> Option<JobStopScope> {
        let ticket = locked(&self.inner.registry).jobs.get(&job)?.cell.id;
        Some(JobStopScope { job, ticket })
    }

    /// A reservation may stop only the exact job lifetime that queued it.
    pub(crate) fn stop_reserved_job(&self, scope: JobStopScope, message: &str) {
        self.stop_scoped(
            scope.job,
            StopReason::CeilingReached,
            message.to_owned(),
            StopScope::LifeTicket(scope.ticket),
        );
    }

    fn stop_scoped(
        &self,
        job: JobId,
        reason: StopReason,
        message: String,
        scope: StopScope,
    ) -> Option<StopRecord> {
        let at = stamp(self.now());
        let (generation, pending) = {
            let reg = locked(&self.inner.registry);
            Self::mark_scoped(&reg, job, reason, &message, &at, scope)?
        };
        let cancelled = woken(pending);
        Some(self.record_stop(reason, message, at, generation, Some(job), cancelled))
    }

    /// Claims the job's end for a stop and marks its tickets, waking
    /// nothing; `None` when the stop does not reach the job.
    ///
    /// bn-2yj11: a job that has an end keeps it, but only an end that cut
    /// its work leaves nothing to stop, and such an end shows on the life
    /// ticket (interrupted by a stop, or withdrawn by the job's own end).
    /// After a soft end the job still sends what it admitted, so the stop
    /// marks its tickets as for a job with no end.
    fn mark_scoped(
        reg: &Registry,
        job: JobId,
        reason: StopReason,
        message: &str,
        at: &str,
        scope: StopScope,
    ) -> Option<(u64, Marked)> {
        let life = reg.jobs.get(&job);
        let claimed = match (scope, life) {
            (StopScope::AnyJob, None) => true,
            (StopScope::Tracked, Some(life)) if life.claim_stop.is_none() => false,
            (StopScope::LifeTicket(ticket), Some(life)) if life.cell.id != ticket => false,
            (_, Some(life)) => life.claim_stop(reason, message) || !life.cut(),
            (_, None) => false,
        };
        claimed.then(|| {
            let pending = reg.mark_interrupted(reason, message, at, Some(job));
            (reg.generation, pending)
        })
    }

    fn record_stop(
        &self,
        reason: StopReason,
        message: String,
        at: String,
        generation: u64,
        job: Option<JobId>,
        cancelled: Vec<Cancelled>,
    ) -> StopRecord {
        let record = StopRecord {
            reason,
            message,
            at,
            generation,
            job,
            cancelled,
            pass: crate::policy_lock::pass_in_force(&self.inner.gate).map(|p| (p.id, p.digest)),
        };
        {
            let mut history = locked(&self.inner.history);
            if history.len() == HISTORY {
                history.pop_front();
            }
            history.push_back(record.clone());
        }
        self.audit(&record);
        // Last: the log may be on a disk that does not answer.
        tracing::warn!(
            reason = record.reason.as_str(),
            generation,
            cancelled = record.cancelled.len(),
            "originated traffic stopped: {}",
            record.message
        );
        record
    }

    /// Acts on a pass stop the gate latched that this controller has not
    /// acted on yet (module docs); notes a lifted one. Cheap when nothing
    /// changed: one gate lock and one compare. Also retries waiting audit
    /// rows. Returns the stop it acted on now.
    #[allow(
        clippy::must_use_candidate,
        reason = "most callers only want the side effect; the record is also in the history"
    )]
    pub fn sync(&self) -> Option<StopRecord> {
        self.flush_audit();
        let latched = self.inner.gate.latched_stop();
        let fresh = {
            let mut seen = locked(&self.inner.seen);
            let key = latched
                .as_ref()
                .map(|stop| (stop.at.clone(), stop.refusal.code()));
            let fresh = key.is_some() && *seen != key;
            *seen = key;
            drop(seen);
            if fresh { latched.as_ref() } else { None }
        };
        fresh.map(|stop| self.stop(StopReason::of_gate_stop(stop), stop.refusal.line()))
    }

    /// The latched pass stop, as status shows it.
    #[must_use]
    pub fn latched(&self) -> Option<Latched> {
        self.inner.gate.latched_stop().map(|stop| latched_of(&stop))
    }

    /// `teapot resume`: lifts the latched pass stop once the pass on disk is
    /// valid again for this engine ([`Gate::resume`]). Widens nothing.
    ///
    /// # Errors
    ///
    /// [`StopRefused`] when the stop stays: the pass is still revoked,
    /// unreadable, invalid or another approval, or the stop is the end of
    /// the window (which needs a new start).
    pub fn resume(&self) -> Result<Resumed, StopRefused> {
        self.sync();
        let Some(stop) = self.inner.gate.latched_stop() else {
            // bn-33l: the window's self-stop cannot be lifted.
            return crate::gate::window::ending(&self.inner.gate, self.now())
                .map_or(Ok(Resumed::NothingStopped), Err);
        };
        let before = latched_of(&stop);
        match self.inner.gate.resume() {
            Ok(()) => {
                self.sync();
                tracing::info!(
                    reason = before.reason.as_str(),
                    "pass stop lifted by resume"
                );
                Ok(Resumed::Lifted(before))
            }
            Err(refusal) => {
                let still = StopRefused {
                    // The stop's own reason when the refusal is the stop
                    // (window ended); otherwise what is wrong now.
                    reason: if refusal == stop.refusal {
                        before.reason
                    } else {
                        reason_of_refusal(&refusal)
                    },
                    refusal: Box::new(refusal),
                    resumable: stop.resumable,
                };
                Err(still)
            }
        }
    }

    /// The state for `proxy status`.
    #[must_use]
    pub fn status(&self) -> StopStatus {
        self.sync();
        StopStatus {
            ending: self.inner.shut.load(Ordering::Acquire),
            latched: self.latched(),
            generation: self.generation(),
            in_flight: locked(&self.inner.registry)
                .live
                .values()
                .filter(|c| !c.work.internal)
                .count(),
            history: locked(&self.inner.history).iter().cloned().collect(),
            audit_pending: locked(&self.inner.audit_pending).len(),
            audit_dropped: self.inner.audit_dropped.load(Ordering::Relaxed),
        }
    }

    fn audit(&self, record: &StopRecord) {
        if self.inner.audit.get().is_none() {
            return;
        }
        let cancelled: Vec<_> = record
            .cancelled
            .iter()
            .map(|c| json!({"id": c.id, "kind": c.work.kind.as_str(), "label": c.work.label, "sent_before_stop": c.sent_before_stop, "sent_before_stop_known": c.sent_before_stop_known}))
            .collect();
        let row = AuditRecord {
            at: self.now(),
            command: "stop".to_owned(),
            client: Client::new(ClientKind::Engine),
            args: json!({
                "reason": record.reason.as_str(),
                "message": record.message,
                "generation": record.generation,
                "job": record.job.map(|j| j.0),
                "cancelled": cancelled,
            }),
            destructive: Destructive::Reversible,
            confirmation: Confirmation::None,
            pass: record
                .pass
                .as_ref()
                .map(|(id, digest)| teapot_api::registry::PassInForce {
                    id: id.clone(),
                    digest: digest.clone(),
                }),
            // A pass stop refuses all originated traffic from now on.
            exit: if record.reason.is_pass() {
                Exit::Refused
            } else {
                Exit::Success
            },
            reason: Some(record.reason.as_str().to_owned()),
        };
        {
            let mut pending = locked(&self.inner.audit_pending);
            if pending.len() == AUDIT_BACKLOG {
                pending.pop_front();
                self.inner.audit_dropped.fetch_add(1, Ordering::Relaxed);
            }
            pending.push_back(row);
        }
        self.flush_audit();
    }

    /// Offers waiting audit rows to the sink, oldest first, without waiting;
    /// stops at the first that does not fit.
    fn flush_audit(&self) {
        let Some(sink) = self.inner.audit.get() else {
            return;
        };
        let mut pending = locked(&self.inner.audit_pending);
        while let Some(row) = pending.front() {
            if sink.write(row).is_err() {
                break;
            }
            pending.pop_front();
        }
        drop(pending);
    }
}

fn latched_of(stop: &Stop) -> Latched {
    let refused = StopRefused::of(stop);
    Latched {
        reason: refused.reason,
        message: stop.refusal.line_without_fix(),
        at: stop.at.clone(),
        resumable: stop.resumable,
        fix: refused.fix_line(),
    }
}

fn reason_of_refusal(refusal: &Refusal) -> StopReason {
    StopReason::of_gate_stop(&Stop {
        refusal: refusal.clone(),
        at: String::new(),
        resumable: false,
    })
}

/// Originated work's hold on the stop path (module docs, steps 2 to 4).
/// Dropping it deregisters the work.
#[derive(Debug)]
pub struct Ticket {
    controller: StopController,
    cell: Arc<Cell>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut reg = locked(&self.controller.inner.registry);
        reg.live.remove(&self.cell.id);
        if let Some(job) = self.cell.work.job
            && reg
                .jobs
                .get(&job)
                .is_some_and(|life| life.cell.id == self.cell.id)
        {
            reg.jobs.remove(&job);
        }
    }
}

impl Ticket {
    /// The ticket's number (as `teapot stop --json` lists it).
    #[must_use]
    pub fn id(&self) -> u64 {
        self.cell.id
    }

    /// The generation it was admitted under.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.cell.generation
    }

    /// Call immediately before every write of originated bytes.
    ///
    /// # Errors
    ///
    /// The [`Interruption`] once a stop reached this work, or the engine's
    /// generation is no longer the one it was admitted under.
    pub fn check(&self) -> Result<(), Interruption> {
        // A pass stop the controller has not acted on yet is acted on now,
        // so this and every other ticket is cancelled.
        self.controller.sync();
        if let Some(now) = Cx::current().map(|cx| cx.now()) {
            self.reach_deadline(now);
        }
        if let Some(interruption) = self.cell.interrupted() {
            return Err(interruption);
        }
        if self.controller.generation() != self.cell.generation {
            if let Some(interruption) = self.cell.interrupted() {
                return Err(interruption);
            }
            // Defensive: a stop moved the generation without reaching this
            // cell (it cannot, the registry lock orders them).
            let last = locked(&self.controller.inner.history).back().cloned();
            let (reason, message, at) = last.map_or_else(
                || (StopReason::Operator, String::new(), String::new()),
                |r| (r.reason, r.message, r.at),
            );
            if let Some(marked) = self.cell.mark_interrupted(reason, &message, &at) {
                self.cell.notify(marked);
            }
            return Err(self.cell.interrupted().unwrap_or_else(|| Interruption {
                reason,
                message,
                at,
                sent_before_stop: self.cell.sent.load(Ordering::Acquire),
                sent_before_stop_known: true,
            }));
        }
        Ok(())
    }

    /// Interrupts this work alone at the runtime time `deadline` (bn-1968),
    /// with the reason [`StopReason::Deadline`] and `message`: every wait
    /// cut by this ticket ([`Self::cut`], [`Self::interrupted`]) ends then,
    /// and [`Self::check`] refuses from then on. An earlier deadline wins.
    pub fn cut_at(&self, deadline: asupersync::types::Time, message: impl Into<String>) {
        let mut state = self.cell.lock();
        if state
            .deadline
            .as_ref()
            .is_none_or(|(armed, _)| deadline < *armed)
        {
            state.deadline = Some((deadline, message.into()));
        }
    }

    /// The deadline [`Self::cut_at`] set, when `now` has reached it and no
    /// stop came first: interrupts the work and wakes its waiter.
    fn reach_deadline(&self, now: asupersync::types::Time) -> bool {
        let message = {
            let state = self.cell.lock();
            match &state.deadline {
                Some((deadline, message)) if now >= *deadline && state.interrupted.is_none() => {
                    message.clone()
                }
                _ => return false,
            }
        };
        let at = stamp(self.controller.now());
        if let Some(pending) = self
            .cell
            .mark_interrupted(StopReason::Deadline, &message, &at)
        {
            self.cell.notify(pending);
        }
        true
    }

    fn deadline(&self) -> Option<asupersync::types::Time> {
        self.cell.lock().deadline.as_ref().map(|(at, _)| *at)
    }

    /// Counts `bytes` originated bytes written.
    pub fn sent(&self, bytes: u64) {
        self.cell.sent.fetch_add(bytes, Ordering::AcqRel);
    }

    /// Atomically counts exact wire evidence unless a stop already won.
    ///
    /// Alternate transports call this only after their response-head-backed
    /// flush succeeds. The cell lock is the same linearization point used by
    /// stop interruption, so the stop snapshot either includes all `bytes` or
    /// this call returns that interruption without adding them.
    ///
    /// # Errors
    ///
    /// Returns the interruption when a stop or generation change already won.
    pub fn sent_if_running(&self, bytes: u64) -> Result<(), Interruption> {
        self.controller.sync();
        let state = self.cell.lock();
        if let Some(interruption) = &state.interrupted {
            return Err(interruption.clone());
        }
        if self.controller.generation() != self.cell.generation {
            drop(state);
            return self.check();
        }
        self.cell.sent.fetch_add(bytes, Ordering::AcqRel);
        Ok(())
    }

    /// Originated bytes written so far.
    #[must_use]
    pub fn sent_total(&self) -> u64 {
        self.cell.sent.load(Ordering::Acquire)
    }

    /// The interruption, once a stop reached this work.
    #[must_use]
    pub fn interruption(&self) -> Option<Interruption> {
        self.cell.interrupted()
    }

    /// Registers the typed worker cancellation under the same lock used to
    /// publish interruption. If already stopped it is cancelled immediately;
    /// otherwise `mark_interrupted` cancels it before publishing the stop.
    #[cfg(feature = "impersonate")]
    pub(crate) fn bind_dispatch_cancel(&self, cancel: &DispatchCancelHandle) {
        let mut state = self.cell.lock();
        if state.interrupted.is_some() {
            drop(state);
            let _ = cancel.cancel_dispatch();
            cancel.wake_dispatch();
        } else {
            if state.withdrawn {
                let _ = cancel.cancel_dispatch();
            }
            state.dispatch_cancels.push(Arc::downgrade(cancel));
        }
    }

    /// Whether its job ended by itself ([`StopController::withdraw_job`]): a
    /// request that failed unsent under it was cut by that end.
    pub(crate) fn withdrawn(&self) -> bool {
        self.cell.lock().withdrawn
    }

    /// Runs `f` once, when a stop reaches this work: at once (here) if one
    /// already has, else from the stop itself, after the stop's locks are
    /// released. For work that waits on nothing the stop could wake, such
    /// as a Lua job in the check state (bn-pba0). `f` must not block; a
    /// second call replaces a callback not yet run.
    pub fn on_interrupt(&self, f: OnInterrupt) {
        let mut state = self.cell.lock();
        let Some(interruption) = state.interrupted.clone() else {
            state.on_interrupt = Some(f);
            return;
        };
        drop(state);
        f(&interruption);
    }

    /// Binds the life ticket to the job's terminal state. The claim runs
    /// under the registry lock and may only update the terminal state.
    pub(crate) fn bind_job_end(&self, claim: ClaimJobStop) {
        let job = self
            .cell
            .work
            .job
            .expect("a job life ticket carries its job id");
        let mut reg = locked(&self.controller.inner.registry);
        if let Some(interruption) = self.cell.interrupted() {
            claim(interruption.reason, &interruption.message);
        }
        reg.jobs.insert(
            job,
            JobLife {
                cell: Arc::clone(&self.cell),
                claim_stop: Some(claim),
            },
        );
    }

    /// Resolves when a stop reaches this work (module docs, step 3),
    /// including the end of the window by the clock.
    #[must_use]
    pub const fn interrupted<'a>(&'a self, cx: &'a Cx) -> Interrupted<'a> {
        Interrupted {
            ticket: self,
            cx,
            timer: None,
            deadline: None,
        }
    }

    /// Checks, then runs `fut` until it finishes or a stop reaches this
    /// work, whichever comes first (the stop is polled first). On a stop
    /// `fut` is dropped, so nothing more it would write is written.
    ///
    /// # Errors
    ///
    /// The [`Interruption`].
    pub async fn cut<F: Future>(&self, cx: &Cx, fut: F) -> Result<F::Output, Interruption> {
        self.check()?;
        let mut fut = pin!(fut);
        let mut stop = self.interrupted(cx);
        poll_fn(|task| {
            if let Poll::Ready(i) = Pin::new(&mut stop).poll(task) {
                return Poll::Ready(Err(i));
            }
            fut.as_mut().poll(task).map(Ok)
        })
        .await
    }
}

/// [`Ticket::interrupted`]'s future.
#[derive(Debug)]
pub struct Interrupted<'a> {
    ticket: &'a Ticket,
    cx: &'a Cx,
    /// A timer at the window's end, and the `valid_until` it is for.
    timer: Option<(OffsetDateTime, Sleep)>,
    /// A timer at the ticket's own deadline ([`Ticket::cut_at`]), and the
    /// deadline it is for.
    deadline: Option<(asupersync::types::Time, Sleep)>,
}

impl Future for Interrupted<'_> {
    type Output = Interruption;

    fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Interruption> {
        let this = self.get_mut();
        let controller = &this.ticket.controller;
        loop {
            if let Some(i) = this.ticket.cell.poll(task.waker()) {
                return Poll::Ready(i);
            }
            // bn-1968: the work's own deadline, on the runtime's clock.
            if let Some(at) = this.ticket.deadline() {
                if this.ticket.reach_deadline(this.cx.now()) {
                    this.deadline = None;
                    continue;
                }
                let sleep = match &mut this.deadline {
                    Some((armed, sleep)) if *armed == at => sleep,
                    slot => &mut slot.insert((at, Sleep::new(at))).1,
                };
                if Pin::new(sleep).poll(task).is_ready() {
                    this.deadline = None;
                    if this.ticket.reach_deadline(at) {
                        continue;
                    }
                }
            }
            let Some(until) = controller.inner.gate.window_end() else {
                return Poll::Pending;
            };
            let left = until - controller.now();
            if !left.is_positive() {
                this.timer = None;
                if controller.sync().is_none() && this.ticket.cell.interrupted().is_none() {
                    // Past the end with nothing latched (no pass bound now):
                    // nothing more to wait for here.
                    return Poll::Pending;
                }
                continue;
            }
            let sleep = match &mut this.timer {
                Some((armed, sleep)) if *armed == until => sleep,
                slot => {
                    let nanos = u64::try_from(left.whole_nanoseconds()).unwrap_or(u64::MAX);
                    let deadline = this.cx.now().saturating_add_nanos(nanos);
                    &mut slot.insert((until, Sleep::new(deadline))).1
                }
            };
            if Pin::new(sleep).poll(task).is_pending() {
                return Poll::Pending;
            }
            this.timer = None;
            if this.cx.is_cancel_requested() {
                return Poll::Pending;
            }
        }
    }
}

/// Looks at the gate every [`SYNC_PERIOD`] (virtual in the lab).
///
/// It acts on a pass stop no one else has seen yet, so its audit row and
/// the cancellation of waiting work do not wait for the next admission or
/// status. Ends when `stop` completes or the task is cancelled.
pub async fn watch(cx: &Cx, controller: &StopController, mut stop: ShutdownReceiver) {
    let mut stopped = pin!(async move { stop.wait().await });
    loop {
        let mut tick = pin!(sleep(cx.now(), SYNC_PERIOD));
        let done = poll_fn(|task| {
            if stopped.as_mut().poll(task).is_ready() {
                return Poll::Ready(true);
            }
            tick.as_mut().poll(task).map(|()| false)
        })
        .await;
        if done || cx.is_cancel_requested() {
            return;
        }
        controller.sync();
    }
}

/// The engine's start-up step (`engine.rs`): a controller over `gate`, its
/// audit rows through `capture`'s writer, and [`watch`] on the runtime
/// until `shutdown` completes.
#[must_use]
pub fn start(
    gate: &Gate,
    clock: &SharedClock,
    capture: &teapot_store::budget::CaptureHandle,
    runtime: &asupersync::runtime::RuntimeHandle,
    shutdown: ShutdownReceiver,
) -> StopController {
    let controller = StopController::new(gate.clone(), clock.clone());
    controller.attach_audit(Arc::new(crate::commands::projects::EngineAudit::new(
        capture.clone(),
    )));
    let watched = controller.clone();
    if let Err(e) = runtime.try_spawn_with_cx(move |cx| async move {
        watch(&cx, &watched, shutdown).await;
    }) {
        // Stops still act at every admission, write check and status; only
        // the prompt audit of a pass stop nobody asks about is lost.
        tracing::warn!(error = ?e, "the stop watch did not start");
    }
    controller
}

#[cfg(all(test, feature = "impersonate"))]
mod together_tests {
    //! bn-20hlw: the requests one event ends are all cancelled first.
    use super::*;
    use crate::gate::GateSettings;

    type Steps = Arc<Mutex<Vec<&'static str>>>;

    struct Dispatch(Steps);

    impl DispatchCancel for Dispatch {
        fn cancel_dispatch(&self) -> bool {
            self.0.lock().expect("steps").push("cancel");
            false
        }

        fn wake_dispatch(&self) {
            self.0.lock().expect("steps").push("wake");
        }
    }

    fn controller() -> StopController {
        let clock: SharedClock = Arc::new(crate::clock::SystemClock::new());
        StopController::new(Gate::unbound(GateSettings::default(), clock.clone()), clock)
    }

    /// A job's life ticket, its request's ticket and that request.
    type Job = (Ticket, Ticket, DispatchCancelHandle);

    /// A running job with one request.
    fn job(stop: &StopController, id: u64, steps: &Steps) -> Job {
        job_with(stop, id, steps, true)
    }

    /// The same; unless `runs`, a stop finds it with a soft end set.
    fn job_with(stop: &StopController, id: u64, steps: &Steps, runs: bool) -> Job {
        let work = || Work::new(WorkKind::Job, "a job").in_job(JobId(id));
        let life = stop.admit(work()).expect("life ticket");
        life.bind_job_end(Box::new(move |_, _| runs));
        let request = stop.admit(work()).expect("request ticket");
        let dispatch: DispatchCancelHandle = Arc::new(Dispatch(Arc::clone(steps)));
        request.bind_dispatch_cancel(&dispatch);
        (life, request, dispatch)
    }

    #[test]
    fn jobs_stopped_together_cancel_every_request_before_one_is_woken() {
        let (stop, steps) = (controller(), Steps::default());
        let _jobs = [job(&stop, 1, &steps), job(&stop, 2, &steps)];
        let ids = [JobId(1), JobId(2), JobId(3)];
        let records = stop.stop_for_shutdown(&ids, StopReason::EngineStopping, "stopping", || {});
        assert_eq!(records.len(), 2, "job 3 does not run");
        assert_eq!(
            *steps.lock().expect("steps"),
            ["cancel", "cancel", "wake", "wake"]
        );
    }

    #[test]
    fn a_stop_of_several_jobs_cuts_what_an_ended_job_has_in_flight_and_keeps_its_end() {
        let (stop, steps) = (controller(), Steps::default());
        let _first = job(&stop, 1, &steps);
        let (_soft_life, soft, _soft_dispatch) = job_with(&stop, 2, &steps, false);
        let (_life, ended, _dispatch) = job_with(&stop, 3, &steps, false);
        stop.withdraw_job(JobId(3), || {});
        steps.lock().expect("steps").clear();
        let ids = [JobId(1), JobId(2), JobId(3)];
        let records = stop.stop_for_shutdown(&ids, StopReason::EngineStopping, "stopping", || {});
        let stopped: Vec<_> = records.iter().filter_map(|record| record.job).collect();
        assert_eq!(stopped, [JobId(1), JobId(2)], "job 3 had ended");
        for request in [&soft, &ended] {
            let cut = request.interruption().expect("cut");
            assert_eq!(cut.reason, StopReason::EngineStopping);
        }
        // Job 3's request is withdrawn once more before it is cut; each is
        // woken once, after every one is cancelled.
        assert_eq!(
            *steps.lock().expect("steps"),
            [
                "cancel", "cancel", "cancel", "cancel", "wake", "wake", "wake"
            ]
        );
    }

    #[test]
    fn a_withdrawn_job_starts_no_request_and_interrupts_none() {
        let (stop, steps) = (controller(), Steps::default());
        let (_life, request, _dispatch) = job(&stop, 1, &steps);
        let (_other_life, other, _other_dispatch) = job(&stop, 2, &steps);
        stop.withdraw_job(JobId(1), || {
            assert_eq!(*steps.lock().expect("steps"), ["cancel"], "before its end");
        });
        assert_eq!(*steps.lock().expect("steps"), ["cancel"]);
        assert!(request.withdrawn() && request.interruption().is_none());
        assert!(!other.withdrawn());

        // A request the ending job still makes is cancelled as it is bound.
        let (late, _late_dispatch) = {
            let work = Work::new(WorkKind::Job, "late").in_job(JobId(1));
            let ticket = stop.admit(work).expect("late ticket");
            let dispatch: DispatchCancelHandle = Arc::new(Dispatch(Arc::clone(&steps)));
            ticket.bind_dispatch_cancel(&dispatch);
            (ticket, dispatch)
        };
        assert!(late.withdrawn());
        assert_eq!(*steps.lock().expect("steps"), ["cancel", "cancel"]);
    }
}
