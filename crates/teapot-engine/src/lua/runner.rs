//! `teapot_lua::ops::OpRunner` on asupersync (plan 5.4; spike 3; bn-1qnr).
//!
//! The check thread calls [`Runner::start`] and [`Runner::cancel`]; both
//! only queue a command on an unbounded asupersync channel (no `Cx`, never
//! blocks), so the Lua thread never waits on the runtime. One task,
//! [`RunnerTask::serve`], reads the commands:
//!
//! - each job gets its own child region, opened at its first operation;
//!   every operation of the job runs in a task of that region, dispatched by
//!   `ops/mod.rs`, and its outcome goes to the job's completion callback;
//! - cancelling the job (or its end: the check thread calls `cancel` for
//!   every job that ends) cancels the region and closes it, so its sockets
//!   close; a completion that still arrives is dropped by the check thread
//!   by its op id;
//! - when every job ends (the check state stops or is given up, or
//!   [`Runner::shutdown`]), none of their requests that has not started is
//!   sent any more, decided before the first job is cancelled
//!   (`OpRunner::all_ending`, bn-1n7ys);
//! - [`Runner::shutdown`] ends the task, cancelling every region left.
//!
//! The runner is made at engine start-up, before the [`EngineCtx`] exists,
//! and attached to it after the registry ([`Runner::attach`], the engine's
//! bn-1qnr slot), which spawns [`RunnerTask::serve`] on the runtime. An
//! operation that needs the engine and runs before then fails with
//! `not-available`. Operations that originate traffic admit their work in
//! the stop path with the job's id (`crate::stop::Work::in_job`), so `teapot
//! stop` cuts them (bn-33ca, bn-125r).
//!
//! The job itself is work on the stop path too ([`submit`], bn-pba0): a
//! ticket of kind `job` held from submit to its end, so a stop ends a job
//! that originates nothing (one sleeping, or looping over `t.flows.list`)
//! as well, and a new job is refused while a pass stop is latched. A Lua
//! job started inside a row-backed engine job uses [`submit_in_job`]: its
//! ticket belongs to the parent job instead of registering a second,
//! independently stoppable lifetime.
//!
//! Owner: bn-1qnr.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::mpsc::{SendError, UnboundedReceiver, UnboundedSender, unbounded};
use asupersync::cx::ChildRegionSpec;
use asupersync::runtime::RuntimeHandle;
use asupersync::types::CancelReason;
use teapot_lua::check::{CheckHost, EVAL_NAME};
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::handoff::OpId;
use teapot_lua::ops::{
    CompletionFn, Job, JobError, JobId, JobStartFn, OpError, OpRequest, OpRunner,
};

use crate::engine::EngineCtx;
use crate::stop::{Interruption, StopController, StopReason, StopRefused, Ticket, Work, WorkKind};
use crate::upstream::cut_group::{CutGroup, GroupEnd};

/// How long a cancelled job's region may take to close before it is left
/// to the runtime's drain.
pub const CLOSE_WITHIN: Duration = Duration::from_secs(1);

enum Command {
    Start {
        job: JobId,
        op: OpId,
        request: OpRequest,
        done: CompletionFn,
        together: CutGroup,
    },
    Cancel(JobId),
    Shutdown,
}

/// The engine's [`OpRunner`]: queues commands for [`RunnerTask::serve`].
pub struct Runner {
    tx: UnboundedSender<Command>,
    task: Mutex<Option<RunnerTask>>,
    engine: OnceLock<Weak<EngineCtx>>,
    /// The requests of every operation started since the last
    /// `OpRunner::all_ending`.
    together: Mutex<CutGroup>,
}

impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("attached", &self.engine.get().is_some())
            .finish_non_exhaustive()
    }
}

/// The task side of a [`Runner`]: run it once with [`RunnerTask::serve`].
pub struct RunnerTask {
    rx: UnboundedReceiver<Command>,
}

impl std::fmt::Debug for RunnerTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunnerTask")
    }
}

impl Runner {
    /// A runner whose task is not running yet ([`Runner::attach`] or
    /// [`Runner::take_task`]).
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (tx, rx) = unbounded();
        Arc::new(Self {
            tx,
            task: Mutex::new(Some(RunnerTask { rx })),
            engine: OnceLock::new(),
            together: Mutex::default(),
        })
    }

    /// Takes the task side, to run it on a runtime of the caller's choosing
    /// (the lab tests). `None` once taken.
    pub fn take_task(&self) -> Option<RunnerTask> {
        self.task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// bn-8gw9: the engine it is attached to, while it lives.
    #[must_use]
    pub fn engine(&self) -> Option<Arc<EngineCtx>> {
        self.engine.get().and_then(Weak::upgrade)
    }

    /// Attaches the runner to the engine and starts its task on `runtime`.
    /// Called once, after the registry exists (`engine.rs`, bn-1qnr slot).
    pub fn attach(&self, engine: &Arc<EngineCtx>, runtime: &RuntimeHandle) {
        let _ = self.engine.set(Arc::downgrade(engine));
        let Some(task) = self.take_task() else {
            return;
        };
        let engine = Arc::downgrade(engine);
        if let Err(e) = runtime.try_spawn_with_cx(move |cx| async move {
            task.serve(&cx, Some(engine)).await;
        }) {
            tracing::warn!(error = ?e, "the check-state runner did not start");
        }
    }

    /// Ends [`RunnerTask::serve`]: every region left is cancelled.
    pub fn shutdown(&self) {
        self.all_ending();
        let _ = self.tx.send(Command::Shutdown);
    }
}

impl OpRunner for Runner {
    fn start(&self, job: JobId, op: OpId, request: OpRequest, done: CompletionFn) {
        let together = self
            .together
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let sent = self.tx.send(Command::Start {
            job,
            op,
            request,
            done,
            together,
        });
        if let Err(
            SendError::Disconnected(Command::Start { done, .. })
            | SendError::Cancelled(Command::Start { done, .. })
            | SendError::Full(Command::Start { done, .. }),
        ) = sent
        {
            // The task has ended: answer now, so the job is not left parked.
            done(Err(stopped()));
        }
    }

    fn cancel(&self, job: JobId) {
        let _ = self.tx.send(Command::Cancel(job));
    }

    fn all_ending(&self) {
        let ending =
            std::mem::take(&mut *self.together.lock().unwrap_or_else(PoisonError::into_inner));
        ending.end(GroupEnd::TaskOver);
    }
}

fn stopped() -> OpError {
    OpError {
        code: 1,
        reason: "stopped".to_owned(),
        message: "the engine is stopping".to_owned(),
        fix: None,
    }
}

/// The completion callback, shared so a failed spawn can still answer.
type Slot = Arc<Mutex<Option<CompletionFn>>>;

fn answer(slot: &Slot, result: teapot_lua::ops::OpResult) {
    let done = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(done) = done {
        done(result);
    }
}

impl RunnerTask {
    /// Runs operations until [`Runner::shutdown`], the runner is dropped, or
    /// `cx` is cancelled. `engine` is what the operations that need the
    /// engine run against.
    pub async fn serve(mut self, cx: &Cx, engine: Option<Weak<EngineCtx>>) {
        let mut regions = HashMap::new();
        while let Ok(command) = self.rx.recv(cx).await {
            match command {
                Command::Start {
                    job,
                    op,
                    request,
                    done,
                    together,
                } => {
                    let slot: Slot = Arc::new(Mutex::new(Some(done)));
                    let region = match regions.entry(job) {
                        Entry::Occupied(e) => e.into_mut(),
                        Entry::Vacant(v) => {
                            match cx.open_child_region(ChildRegionSpec::inherit()).await {
                                Ok(region) => v.insert(region),
                                Err(e) => {
                                    tracing::warn!(%job, error = %e, "cannot open a job region");
                                    answer(&slot, Err(stopped()));
                                    continue;
                                }
                            }
                        }
                    };
                    let engine = engine.clone();
                    let task_slot = Arc::clone(&slot);
                    let spawned = region.cx().spawn(move |ocx| async move {
                        let engine = engine.as_ref().and_then(Weak::upgrade);
                        tracing::trace!(%job, %op, "operation started");
                        let ran = super::ops::run(&ocx, engine.as_deref(), job, request);
                        let result = together.within(Box::pin(ran)).await;
                        answer(&task_slot, result);
                    });
                    if let Err(e) = spawned {
                        tracing::warn!(%job, error = ?e, "cannot spawn an operation");
                        answer(&slot, Err(stopped()));
                    }
                }
                Command::Cancel(job) => {
                    if let Some(region) = regions.remove(&job) {
                        let _ = region.cancel(CancelReason::user("check-state job ended"));
                        // Closed in its own task, so a slow close holds up no
                        // other job; dropping the region also closes it.
                        let _ = cx.spawn(move |_| async move {
                            let _ = region.close_within(CLOSE_WITHIN).await;
                        });
                    }
                }
                Command::Shutdown => break,
            }
        }
        for (_, region) in regions.drain() {
            let _ = region.cancel(CancelReason::user("check-state runner stopped"));
            let _ = region.close_within(CLOSE_WITHIN).await;
        }
    }
}

// bn-pba0: every job of the check state is work on the stop path.

/// The stop path's id of the check state's `job`.
///
/// The same number, so `teapot stop --json` and the audit row name the job
/// as the check state does. (Lua job ids come from [`super::next_job_id`]; job-scoped stops of
/// other job kinds, M4, must take ids from the same counter.)
#[must_use]
pub const fn stop_job(job: JobId) -> crate::stop::JobId {
    crate::stop::JobId(job.0)
}

/// The label of a job on the stop path (`lua job 7 (orders)`). Never
/// captured bytes: the job's id and its script's name only.
fn job_label(job: JobId, script: &str) -> String {
    let script: String = script
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    format!("lua job {job} ({script})")
}

/// Submits `job` to `check` as work on the stop path (plan 8, 9.5;
/// bn-pba0), for its whole life:
///
/// 1. admits a ticket of kind [`WorkKind::Job`] in its own stop-path job
///    ([`stop_job`]). While a pass stop is latched (or the window's
///    self-stop holds) the job is refused before it is queued:
///    [`JobError::Refused`] with exit 4, `reason` the stop reason and the
///    fix (`teapot resume` once the pass is valid again);
/// 2. queues the job, its `done` wrapped to drop the ticket when the job
///    ends, however it ends;
/// 3. when any stop reaches the ticket (`teapot stop`, the TUI stop key, a
///    pass stop, `window-ending`, or a job-scoped stop of this job), ends
///    the job through [`teapot_lua::check::Canceller::cancel_with`]: a job
///    still queued never runs; a parked one (sleeping, waiting on `t.flows.list`,
///    `t.http.send`, `t.cmd`) ends at once, its operations' region
///    cancelled; one running Lua code ends at its next yield or when its
///    resume ends. Its `done` gets [`stopped_error`]. The stop's report
///    (`teapot stop --json`, `cancelled`) lists the job as `job` work.
///
/// Its `t.http.send` sends are admitted in the same stop-path job
/// (`crate::replay::Send::job`), so a job-scoped stop cuts them too.
///
/// # Errors
///
/// The refusal, also given to `done`: the stop above, or the check state's
/// own ([`JobError::Unavailable`]).
pub fn submit(stop: &StopController, check: &CheckHost, job: Job) -> Result<(), JobError> {
    submit_with_start(stop, check, job, None, None, None)
}

/// Submits a Lua job as child work of the row-backed engine job `parent`.
/// Parent stops interrupt the Lua coroutine and its operation region; the
/// Lua id is not registered as a standalone job and cannot outlive or
/// overwrite the parent's terminal reason.
pub(crate) fn submit_in_job(
    stop: &StopController,
    check: &CheckHost,
    parent: crate::stop::JobId,
    job: Job,
    closed: Arc<AtomicBool>,
) -> Result<(), JobError> {
    submit_with_start(stop, check, job, None, Some(parent), Some(closed))
}

pub(crate) fn submit_with_start(
    stop: &StopController,
    check: &CheckHost,
    job: Job,
    before_start: Option<JobStartFn>,
    parent: Option<crate::stop::JobId>,
    closed: Option<Arc<AtomicBool>>,
) -> Result<(), JobError> {
    let id = job.id;
    let script = job
        .caller
        .script
        .clone()
        .unwrap_or_else(|| EVAL_NAME.to_owned());
    let mut work = Work::new(WorkKind::Job, job_label(id, &script));
    // A passive check call is the engine's own work, not the operator's: a
    // stop ends it but does not list or count it (bn-3j26).
    if matches!(job.kind, teapot_lua::ops::JobKind::Passive(_)) {
        work = work.internal();
    }
    let ticket = if let Some(parent) = parent {
        stop.admit(work.in_job(parent))
    } else {
        stop.admit_untracked_job(stop_job(id), work)
    };
    let ticket = match ticket {
        Ok(ticket) => ticket,
        Err(refused) => {
            let error = JobError::Refused(refusal(&refused));
            (job.done)(Err(error.clone()));
            return Err(error);
        }
    };
    let held: Arc<Mutex<Option<Ticket>>> = Arc::new(Mutex::new(Some(ticket)));
    let release = Arc::clone(&held);
    let done = job.done;
    let job = Job {
        done: Box::new(move |result| {
            // Deregisters the work before the caller hears the result.
            let ticket = release
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            drop(ticket);
            done(result);
        }),
        ..job
    };
    // Queued first, so a stop's cancel always arrives behind the job.
    check.submit_with_start(job, before_start)?;
    let canceller = check.canceller();
    let guard = held.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(ticket) = guard.as_ref() {
        ticket.on_interrupt(Box::new(move |interruption| {
            if closed
                .as_ref()
                .is_some_and(|closed| closed.swap(true, Ordering::AcqRel))
            {
                return;
            }
            canceller.cancel_with(id, stopped_error(&script, interruption));
        }));
    }
    drop(guard);
    Ok(())
}

/// The error a job's `done` gets when a stop ended it.
///
/// Kind [`ErrorKind::Stopped`], the message naming the stop's reason, and
/// [`ScriptError::stop`] the stop as an exit-4 refusal (`reason` the stop
/// reason, the fix for a pass stop).
#[must_use]
pub fn stopped_error(script: &str, interruption: &Interruption) -> JobError {
    let reason = interruption.reason;
    let message = format!(
        "the job was stopped ({reason}); {}; not retried",
        interruption.message
    );
    let fix = match reason {
        StopReason::PassExpired => Some(
            "start the engine again under a valid pass (teapot proxy stop, then teapot proxy start)"
                .to_owned(),
        ),
        r if r.is_pass() => Some("teapot resume, once the pass is valid again".to_owned()),
        _ => None,
    };
    JobError::Script(
        ScriptError::new(script, ErrorKind::Stopped, message.clone()).with_stop(OpError {
            code: 4,
            reason: reason.as_str().to_owned(),
            message,
            fix,
        }),
    )
}

/// A refused admission as an operation's refusal: exit 4, the stop reason,
/// the fix.
fn refusal(refused: &StopRefused) -> OpError {
    OpError {
        code: 4,
        reason: refused.reason.as_str().to_owned(),
        message: format!("a script job cannot start: {refused}"),
        fix: Some(refused.fix_text()),
    }
}
