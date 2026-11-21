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
//! Owner: bn-1qnr.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::mpsc::{SendError, UnboundedReceiver, UnboundedSender, unbounded};
use asupersync::cx::ChildRegionSpec;
use asupersync::runtime::RuntimeHandle;
use asupersync::types::CancelReason;
use teapot_lua::handoff::OpId;
use teapot_lua::ops::{CompletionFn, JobId, OpError, OpRequest, OpRunner};

use crate::engine::EngineCtx;

/// How long a cancelled job's region may take to close before it is left
/// to the runtime's drain.
pub const CLOSE_WITHIN: Duration = Duration::from_secs(1);

enum Command {
    Start {
        job: JobId,
        op: OpId,
        request: OpRequest,
        done: CompletionFn,
    },
    Cancel(JobId),
    Shutdown,
}

/// The engine's [`OpRunner`]: queues commands for [`RunnerTask::serve`].
pub struct Runner {
    tx: UnboundedSender<Command>,
    task: Mutex<Option<RunnerTask>>,
    engine: OnceLock<Weak<EngineCtx>>,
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
        let _ = self.tx.send(Command::Shutdown);
    }
}

impl OpRunner for Runner {
    fn start(&self, job: JobId, op: OpId, request: OpRequest, done: CompletionFn) {
        let sent = self.tx.send(Command::Start {
            job,
            op,
            request,
            done,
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
                        let result = super::ops::run(&ocx, engine.as_deref(), job, request).await;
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
