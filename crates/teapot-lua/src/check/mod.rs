//! The check state: a coroutine scheduler (plan 5.4, 8; spike 3; bn-1qnr).
//!
//! [`CheckHost::start`] spawns a std thread with a second `mlua::Lua` and a
//! blocking receive loop over one queue carrying jobs ([`crate::ops::Job`]),
//! completions, cancels and stop. Each job is a coroutine driven with
//! `Thread::resume` and `Thread::status`. A yielding call ([`yielding`]) is a
//! Lua wrapper around `coroutine.yield(op)`: the host gives the operation an
//! [`OpId`], hands it to the [`OpRunner`], parks the coroutine and resumes it
//! with the completion. A completion for an unknown op is ignored; a
//! cancelled or stopped job drops its coroutine. The thread holds a sender to
//! its own queue (completions come back that way), so it ends only on the
//! explicit stop message ([`CheckHost::stop`]). A yielding call outside a
//! coroutine raises [`crate::error::OUTSIDE_COROUTINE`]
//! (`coroutine.isyieldable()`), and one inside a coroutine the script made
//! (`coroutine.wrap`) raises [`crate::error::NESTED_COROUTINE`]: its yield
//! would reach the script, not the host, so the operation would never start
//! (bn-2f2m). A script may still use its own coroutines for anything else.
//!
//! # Queue
//!
//! One std channel, unbounded, so a completion never blocks the asupersync
//! task that delivers it (completions are bounded anyway: one per parked
//! coroutine). New jobs are counted against [`Limits::check_queue`]: a job
//! submitted while that many wait is refused at once
//! ([`JobError::Unavailable`]), never queued. Stop sets a flag before it
//! queues its message, so the thread ends after the message it is handling,
//! not behind the ones queued (plan 5.4: stop is never queued behind data).
//!
//! # What the op bones use
//!
//! An API that waits (`t.http.send` bn-33ca, `t.cmd` bn-125r, `t.flows`
//! bn-2ps4) is made with [`yielding`]: a function from the Lua arguments to
//! an [`OpRequest`], and one from the [`OpValue`] back to a Lua value. An
//! [`OpError`] is raised as a table `{code, reason, message, fix}` whose
//! `tostring` is the message, so `pcall` catches it.
//!
//! # A stop or cancel ends a running job at once (bn-240q, from bn-pba0)
//!
//! [`Canceller::cancel_with`] and [`CheckHost::cancel`] record the job's
//! error and, when that job is the one resuming now, set the limiter's halt
//! flag ([`crate::limits::Gauge::halt_flag`]): its instruction hook trips as
//! on a stop, so a job spinning in pure Lua ends within one hook step, not
//! at the end of its resume. The flag is set and cleared under the same
//! lock that names the job resuming, so it never halts another job.
//!
//! # A stuck state (bn-240q)
//!
//! A resume stuck where the limiter does not reach (a `__close` handler, a
//! long native call) is found by the engine's watchdog through
//! [`CheckHost::gauge`] and given up with [`CheckHost::abandon`]: every job
//! not yet ended (queued, parked, or the stuck one) gets its `done` from
//! the host side, with the error the engine chose, because the stuck thread
//! will never call it. So every job's `done` is held in a table on the host
//! side from submit on, and whoever takes it first calls it. A job's compile
//! (`resolve`: `load` of an eval chunk or a file, which runs no hook) is a
//! run of the gauge of its own, so the watchdog's fixed bound covers it too.
//!
//! # A locked eval runs in a state of its own (bn-2mrh)
//!
//! A [`JobKind::LockedEval`] job gets a fresh state built for it on this
//! thread (`locked.rs`), and its coroutine runs there, not in the check
//! state; the state is dropped with the job. Everything else about the job
//! (queue, ops, cancel, stop, halt, the per-resume budget and the gauge the
//! watchdog reads) is the same as for any job: its state's limiter shares
//! the check state's [`Gauge`].
//!
//! Owner: bn-1qnr. `budget` (the per-resume instruction limit) is bn-3tp9's;
//! `locked` (a locked eval's state) bn-2mrh's.

pub mod budget;
mod locked;

pub use locked::NO_REQUIRE;

use budget::Budget;

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use mlua::chunk::ChunkMode;
use mlua::thread::ThreadStatus;
use mlua::{AnyUserData, Function, Lua, LuaSerdeExt, MultiValue, Table, Thread, UserData, Value};

use crate::api::Role;
use crate::error::{ErrorKind, Reason, ScriptError, api_error, thrower_at};
use crate::handoff::{Asked, OpId};
use crate::limits::{Gauge, Limiter, Limits, TopLevel};
use crate::ops::{
    Job, JobDoneFn, JobError, JobId, JobKind, JobStartFn, OpError, OpRequest, OpResult, OpRunner,
    OpValue, PassiveCall, SessionsOp,
};

/// How long [`CheckHost::stop`] waits for the thread to end (plan 5.4).
pub const STOP_WITHIN: Duration = Duration::from_secs(1);

/// The name a `lua eval` chunk runs under (errors read `eval:3: ...`).
pub const EVAL_NAME: &str = "eval";

/// Runs once on the check thread, after the state is made and before the
/// first job: installs `t` and loads the scripts.
pub type Setup = Box<dyn FnOnce(&Lua) -> mlua::Result<()> + Send>;

/// The engine's [`Setup`]: `require("teapot")` gives the check state's
/// `t` ([`crate::api::module`] with [`Role::Check`]).
pub fn install_module() -> Setup {
    Box::new(|lua: &Lua| {
        let t = crate::api::module(lua, Role::Check)?;
        let loaded: Table = lua.globals().get::<Table>("package")?.get("loaded")?;
        loaded.set("teapot", t)
    })
}

/// A [`Setup`] for tests of the scheduler only (the engine never installs
/// it): a global `sleep(seconds)` that yields [`OpRequest::Sleep`] and
/// returns `"slept"`, plus `t` as in [`install_module`].
pub fn install_test_sleep() -> Setup {
    Box::new(|lua: &Lua| {
        install_module()(lua)?;
        let sleep = yielding(
            lua,
            "sleep",
            |_, args| {
                let secs = match args.into_iter().next() {
                    Some(Value::Integer(n)) => u64::try_from(n).unwrap_or(0),
                    _ => 0,
                };
                Ok(OpRequest::Sleep(Duration::from_secs(secs)))
            },
            |lua, _| Ok(Value::String(lua.create_string("slept")?)),
        )?;
        lua.globals().set("sleep", sleep)
    })
}

/// Counters of the check state, for tests and `proxy status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckStats {
    /// Jobs running (parked or not).
    pub jobs: usize,
    /// Coroutines parked on an operation.
    pub waiting: usize,
    /// Operations handed to the runner.
    pub ops_started: u64,
    /// Jobs that returned a value.
    pub finished: u64,
    /// Jobs that ended in an error.
    pub failed: u64,
    /// Jobs cancelled.
    pub cancelled: u64,
    /// Completions that arrived for an op the host no longer knows.
    pub late_ignored: u64,
}

/// How [`CheckHost::stop`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// The thread ended within [`STOP_WITHIN`] and was joined.
    Joined,
    /// The thread was already stopped (a second call).
    Already,
    /// The thread did not end in time (a native call that does not return);
    /// it is left to end on its own.
    TimedOut,
}

/// Why the check thread could not start.
#[derive(Debug, thiserror::Error)]
#[error("cannot start the check thread: {0}")]
pub struct StartError(#[from] std::io::Error);

enum Msg {
    Job(Job),
    JobWithStart(Box<(Job, JobStartFn)>),
    Completion {
        op: OpId,
        result: OpResult,
    },
    Cancel(JobId),
    Stats(mpsc::SyncSender<CheckStats>),
    /// bn-3vtc: work on the state between two messages (a script load).
    Run(Work),
    Stop,
}

impl Msg {
    fn into_job(self) -> Option<Job> {
        match self {
            Self::Job(job) => Some(job),
            Self::JobWithStart(job) => Some(job.0),
            _ => None,
        }
    }
}

/// Work that runs on the check thread between two messages (bn-3vtc).
///
/// It gets the state, and a [`TopLevel`] that gives each script's top level
/// the per-resume instruction budget and reports an overrun (bn-3tp9). A
/// panic in it is caught and logged.
pub type Work = Box<dyn FnOnce(&Lua, &dyn TopLevel) + Send>;

/// Jobs a [`Canceller`] ended with their own error, not yet acted on by the
/// check thread (bn-pba0), and the job resuming now, whose end is asked of
/// the instruction hook through `flag` (bn-240q).
type Halts = Arc<HaltTable>;

struct HaltTable {
    inner: Mutex<HaltInner>,
    /// The limiter's halt flag ([`Gauge::halt_flag`]).
    flag: Arc<AtomicBool>,
}

#[derive(Default)]
struct HaltInner {
    errors: HashMap<JobId, JobError>,
    /// The job resuming now.
    resuming: Option<JobId>,
}

impl HaltTable {
    fn new(flag: Arc<AtomicBool>) -> Self {
        Self {
            inner: Mutex::new(HaltInner::default()),
            flag,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HaltInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `job`'s error; halts it at once when it is resuming.
    fn halt(&self, job: JobId, error: JobError) {
        let mut inner = self.lock();
        inner.errors.insert(job, error);
        if inner.resuming == Some(job) {
            self.flag.store(true, Ordering::Relaxed);
        }
    }

    fn take(&self, job: JobId) -> Option<JobError> {
        self.lock().errors.remove(&job)
    }

    /// `job` resumes now: halted at once if it was ended before.
    fn enter(&self, job: JobId) {
        let mut inner = self.lock();
        inner.resuming = Some(job);
        self.flag
            .store(inner.errors.contains_key(&job), Ordering::Relaxed);
    }

    /// The resume ended.
    fn leave(&self) {
        let mut inner = self.lock();
        inner.resuming = None;
        self.flag.store(false, Ordering::Relaxed);
        drop(inner);
    }

    fn resuming(&self) -> Option<JobId> {
        self.lock().resuming
    }
}

/// Every job's `done`, held on the host side from submit until whoever
/// ends the job first takes it (bn-240q: an abandoned thread never will).
type Outstanding = Arc<Mutex<HashMap<JobId, JobDoneFn>>>;

/// Ends jobs of the check state with an error of the caller's choosing.
///
/// The engine's stop path ends a job with a stopped error naming the stop
/// (bn-pba0). Cheap to clone, `Send + Sync`, never blocks and never waits
/// on the check thread, so it may run inside a stop.
///
/// A job ended this way is ended before it starts if it is still queued,
/// and otherwise at its next yield or the end of its current resume (a
/// resume is bounded by the per-resume instruction limit). Its coroutine is
/// dropped, its operations' region is cancelled ([`OpRunner::cancel`]) and
/// its `done` gets the error.
#[derive(Clone)]
pub struct Canceller {
    tx: Sender<Msg>,
    halts: Halts,
}

impl fmt::Debug for Canceller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Canceller")
    }
}

impl Canceller {
    /// Ends `job` with `error` (type docs). Unknown or finished jobs are
    /// ignored.
    pub fn cancel_with(&self, job: JobId, error: JobError) {
        self.halts.halt(job, error);
        if self.tx.send(Msg::Cancel(job)).is_err() {
            // The thread has ended: nothing is left to end.
            self.halts.take(job);
        }
    }
}

/// The engine's handle on the check thread. `Send + Sync`: it holds no Lua
/// value, only the queue.
pub struct CheckHost {
    tx: Mutex<Sender<Msg>>,
    /// bn-pba0: what [`Canceller::cancel_with`] left for the thread.
    halts: Halts,
    queued: Arc<AtomicUsize>,
    #[cfg(feature = "test-watchdog")]
    sent_for_test: AtomicUsize,
    stopping: Arc<AtomicBool>,
    limit: usize,
    thread: Mutex<Option<(JoinHandle<()>, Receiver<()>)>>,
    /// bn-240q: every job's `done` until it is called.
    outstanding: Outstanding,
    /// bn-240q: what the watchdog reads.
    gauge: Gauge,
    /// bn-240q: to cancel the ops of the jobs an abandon ends.
    runner: Arc<dyn OpRunner>,
}

impl fmt::Debug for CheckHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckHost")
            .field("queued", &self.queued.load(Ordering::Relaxed))
            .field("stopping", &self.stopping.load(Ordering::Relaxed))
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl CheckHost {
    /// Starts the check thread. `setup` runs on it first; a setup error is
    /// logged and the thread serves anyway (jobs then fail on their own).
    /// Returns at once: nothing here waits on the Lua thread.
    ///
    /// # Errors
    ///
    /// The OS refused the thread.
    pub fn start(
        limits: Limits,
        runner: Arc<dyn OpRunner>,
        setup: Setup,
    ) -> Result<Self, StartError> {
        let (tx, rx) = mpsc::channel::<Msg>();
        let queued = Arc::new(AtomicUsize::new(0));
        let stopping = Arc::new(AtomicBool::new(false));
        let (exit_tx, exit_rx) = mpsc::channel::<()>();
        let self_tx = tx.clone();
        let thread_queued = Arc::clone(&queued);
        let thread_stopping = Arc::clone(&stopping);
        // bn-240q: the gauge (budget, stop and halt flags) is made here, so
        // the engine's watchdog and the Canceller share it with the thread.
        let budget = Budget::new(limits.check_instructions);
        let gauge = Gauge::new(budget.clone(), Arc::clone(&stopping));
        let thread_gauge = gauge.clone();
        let halts: Halts = Arc::new(HaltTable::new(Arc::clone(gauge.halt_flag())));
        let thread_halts = Arc::clone(&halts);
        let host_runner = Arc::clone(&runner);
        let join = std::thread::Builder::new()
            .name("lua-check".into())
            .spawn(move || {
                // Made here: it holds Lua values, which never cross a thread.
                let state = Scheduler {
                    limits,
                    runner,
                    self_tx,
                    queued: thread_queued,
                    stopping: thread_stopping,
                    budget,
                    gauge: thread_gauge,
                    limiter: None,
                    jobs: HashMap::new(),
                    halts: thread_halts,
                    pending: HashMap::new(),
                    next_op: 1,
                    stats: CheckStats::default(),
                };
                state.run(&rx, setup);
                let _ = exit_tx.send(());
            })?;
        Ok(Self {
            tx: Mutex::new(tx),
            halts,
            queued,
            #[cfg(feature = "test-watchdog")]
            sent_for_test: AtomicUsize::new(0),
            stopping,
            limit: limits.check_queue,
            thread: Mutex::new(Some((join, exit_rx))),
            outstanding: Outstanding::default(),
            gauge,
            runner: host_runner,
        })
    }

    fn send(&self, msg: Msg) -> Result<(), Msg> {
        self.tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(msg)
            .map_err(|e| e.0)
    }

    /// Queues `job`. Its `done` is called exactly once: with the result, or
    /// at once with the refusal when the state is stopping or
    /// [`Limits::check_queue`] jobs already wait (also returned here).
    ///
    /// # Errors
    ///
    /// [`JobError::Unavailable`] when refused.
    pub fn submit(&self, job: Job) -> Result<(), JobError> {
        self.submit_with_start(job, None)
    }

    /// Queues `job` with an admission callback on the check thread after
    /// dequeue and before any Lua work. A stop can finish the job before
    /// calling it. If the callback refuses the job, `done` gets that error.
    ///
    /// # Errors
    ///
    /// [`JobError::Unavailable`] when the job cannot be queued.
    pub fn submit_with_start(
        &self,
        job: Job,
        before_start: Option<JobStartFn>,
    ) -> Result<(), JobError> {
        let refuse = |job: Job, why: &str| {
            let error = JobError::Unavailable(why.to_owned());
            (job.done)(Err(error.clone()));
            Err(error)
        };
        if self.stopping.load(Ordering::Acquire) {
            return refuse(job, "the check state is stopping");
        }
        if self.queued.fetch_add(1, Ordering::AcqRel) >= self.limit {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            return refuse(job, "the check queue is full");
        }
        // bn-240q: the `done` waits on the host side; the thread's call
        // takes it from there.
        let id = job.id;
        let mut outstanding = self
            .outstanding
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if outstanding.contains_key(&id) {
            drop(outstanding);
            self.queued.fetch_sub(1, Ordering::AcqRel);
            let error = JobError::Unavailable(format!("job {id} is already running"));
            (job.done)(Err(error.clone()));
            return Err(error);
        }
        let table = Arc::clone(&self.outstanding);
        let (done, job) = (
            job.done,
            Job {
                done: Box::new(move |result| {
                    let done = table
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&id);
                    if let Some(done) = done {
                        done(result);
                    }
                }),
                ..job
            },
        );
        outstanding.insert(id, done);
        drop(outstanding);
        let msg = match before_start {
            Some(start) => Msg::JobWithStart(Box::new((job, start))),
            None => Msg::Job(job),
        };
        if let Some(job) = self.send(msg).err().and_then(Msg::into_job) {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            return refuse(job, "the check thread has ended");
        }
        #[cfg(feature = "test-watchdog")]
        self.sent_for_test.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Number of successfully queued jobs, for deterministic watchdog tests.
    #[cfg(feature = "test-watchdog")]
    #[doc(hidden)]
    #[must_use]
    pub fn sent_for_test(&self) -> usize {
        self.sent_for_test.load(Ordering::Acquire)
    }

    /// Cancels `job`: its coroutine is dropped, its operations are cancelled
    /// ([`OpRunner::cancel`]), its `done` gets [`JobError::Cancelled`], and a
    /// completion that comes later is ignored. Unknown or finished jobs are
    /// ignored.
    pub fn cancel(&self, job: JobId) {
        // bn-240q: through the halt table, so a running job ends at once.
        self.halts.halt(job, JobError::Cancelled);
        if self.send(Msg::Cancel(job)).is_err() {
            self.halts.take(job);
        }
    }

    /// A [`Canceller`] for this state's jobs (bn-pba0).
    #[must_use]
    pub fn canceller(&self) -> Canceller {
        Canceller {
            tx: self
                .tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            halts: Arc::clone(&self.halts),
        }
    }

    /// Queues `work` (bn-3vtc) behind the messages already queued. Never
    /// waits; work still queued at stop is dropped without running.
    ///
    /// # Errors
    ///
    /// The work, handed back, when the state is stopping or has ended.
    pub fn run(&self, work: Work) -> Result<(), Work> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(work);
        }
        match self.send(Msg::Run(work)) {
            Ok(()) => Ok(()),
            Err(Msg::Run(work)) => Err(work),
            Err(_) => unreachable!("only a Run message was sent"),
        }
    }

    /// The counters, asked of the thread; `None` once it has ended or when it
    /// does not answer within [`STOP_WITHIN`].
    #[must_use]
    pub fn stats(&self) -> Option<CheckStats> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.send(Msg::Stats(tx)).ok()?;
        rx.recv_timeout(STOP_WITHIN).ok()
    }

    /// What the watchdog reads of the state: the resume running, whether its
    /// limiter tripped, the script of the job resuming (bn-240q).
    #[must_use]
    pub const fn gauge(&self) -> &Gauge {
        &self.gauge
    }

    /// The job resuming now, if any (bn-240q: the one a stuck state is
    /// stuck in).
    #[must_use]
    pub fn resuming(&self) -> Option<JobId> {
        self.halts.resuming()
    }

    /// Gives the thread up without waiting for it (bn-240q: it is stuck
    /// where no limit reaches).
    ///
    /// New jobs and work are refused from now on; the stop message is
    /// sent; the thread is detached, never joined. Every job not yet ended
    /// (queued, parked on an operation, or the stuck one) gets its `done`
    /// now: the error a stop or cancel already chose for it, else
    /// `error(job)`; its operations are cancelled. A `done` is called once
    /// whoever gets there first (the thread, if it ever comes back, finds
    /// it taken). Never blocks. Returns how many jobs it ended.
    pub fn abandon(&self, error: impl Fn(JobId) -> JobError) -> usize {
        self.stopping.store(true, Ordering::Release);
        let _ = self.send(Msg::Stop);
        // Dropping the handle detaches the thread.
        drop(
            self.thread
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let ended: Vec<(JobId, JobDoneFn)> = self
            .outstanding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .collect();
        let n = ended.len();
        self.runner.all_ending();
        for (job, done) in ended {
            self.runner.cancel(job);
            let why = self.halts.take(job).unwrap_or_else(|| error(job));
            done(Err(why));
        }
        n
    }

    /// Stops the thread: jobs in flight are cancelled (their `done` gets
    /// [`ErrorKind::Stopped`]), jobs still queued are refused, and the thread
    /// is joined within [`STOP_WITHIN`]. Safe to call more than once.
    pub fn stop(&self) -> Stopped {
        self.stopping.store(true, Ordering::Release);
        let _ = self.send(Msg::Stop);
        let Some((join, exited)) = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return Stopped::Already;
        };
        match exited.recv_timeout(STOP_WITHIN) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = join.join();
                Stopped::Joined
            }
            Err(RecvTimeoutError::Timeout) => {
                tracing::warn!("the check thread did not stop within 1 s");
                Stopped::TimedOut
            }
        }
    }
}

impl Drop for CheckHost {
    fn drop(&mut self) {
        // Never join here: a drop may run on an async worker.
        self.stopping.store(true, Ordering::Release);
        let _ = self.send(Msg::Stop);
    }
}

struct Running {
    thread: Thread,
    done: Option<crate::ops::JobDoneFn>,
    script: String,
    /// bn-125r: how deep in script-to-script calls ([`crate::ops::Caller::depth`]).
    depth: u8,
    op: Option<OpId>,
    /// bn-2mrh: a locked eval's own state, which its coroutine runs in;
    /// `None` for a job of the check state. Last, so the coroutine is
    /// dropped before its state.
    own: Option<locked::Own>,
    /// bn-hga0: a passive call's budget and what its `t.cmd` may call;
    /// `None` for every other job.
    passive: Option<PassiveRun>,
}

/// bn-hga0: what the scheduler keeps of a passive call ([`PassiveCall`]).
struct PassiveRun {
    /// The check's id, for the limit's message.
    check: String,
    /// The call's instruction budget.
    limit: u64,
    /// Instructions spent over all its resumes so far.
    spent: u64,
    /// The commands its `t.cmd` may call.
    commands: Arc<[String]>,
    /// The last `not-in-passive` it was answered with: when the call then
    /// ends with that error uncaught, the job ends [`JobError::Refused`]
    /// with it, so the runner counts the reason (a raised table reaches
    /// the host only as its text).
    refused: Option<OpError>,
    /// bn-3k31k: the flow has not ended ([`PassiveCall::open`]).
    open: Option<Asked>,
}

/// bn-3k31k: what a call on a flow in progress is answered when it reads the
/// store ([`PassiveCall::open`]): it asked, since the store holds this flow
/// (and others) as far as they have come, and the call stops there.
fn open_refusal(request: &OpRequest, open: Option<&Asked>) -> Option<OpError> {
    let asked = open?;
    if matches!(request, OpRequest::Sessions(_)) {
        return None;
    }
    asked.note();
    Some(OpError {
        code: 1,
        reason: "flow-in-progress".to_owned(),
        message: crate::flow::edit::STOPPED.to_owned(),
        fix: None,
    })
}

/// bn-hga0: `None` when a passive call may run `request` (it only reads),
/// else the `not-in-passive` error it is answered with. Unknown operations
/// are refused: a new operation is passive only once it is listed here.
fn passive_refusal(request: &OpRequest, commands: &[String]) -> Option<OpError> {
    not_a_read(request, commands).map(|api| api_error(Reason::NotInPassive, api))
}

/// The one rule of a context that only reads.
///
/// Used by bn-hga0's passive call, and in the engine by bn-200o's fuzz
/// payload command and bn-34w5's active check (outside its `ctx`
/// operations): `None` when `request` reads only, else the name of the API
/// that sends or changes something (`"t.http.send"`), for the context's
/// own message (`not-in-passive`, `not-in-payload`, `not-in-check`).
/// `commands` are the commands its `t.cmd` may call. Unknown operations
/// are refused: a new operation reads only once it is listed here.
#[must_use]
pub fn not_a_read(request: &OpRequest, commands: &[String]) -> Option<&'static str> {
    let api = match request {
        OpRequest::FlowsList { .. }
        | OpRequest::FlowsGet { .. }
        | OpRequest::Sessions(SessionsOp::List | SessionsOp::Get { values: false, .. }) => {
            return None;
        }
        OpRequest::Cmd { name, .. } if commands.iter().any(|c| c == name) => return None,
        // bn-3jf5: `OpRequest::Findings` (t.findings.list, get) reads; list it above.
        OpRequest::HttpSend(_) => "t.http.send",
        OpRequest::HttpSendAll(_) => "t.http.send_all",
        OpRequest::Cmd { .. } => "t.cmd",
        OpRequest::Sessions(SessionsOp::Get { .. }) => "t.sessions.get with values = true",
        OpRequest::Sessions(_) => "t.sessions.check",
        _ => "this operation",
    };
    Some(api)
}

struct Scheduler {
    limits: Limits,
    runner: Arc<dyn OpRunner>,
    self_tx: Sender<Msg>,
    queued: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    budget: Budget,
    /// bn-240q: shared with the host and the instruction hook.
    gauge: Gauge,
    /// The instruction hook; `None` only when it could not be installed.
    limiter: Option<Limiter>,
    jobs: HashMap<JobId, Running>,
    /// bn-pba0: jobs to end with their own error ([`Canceller`]).
    halts: Halts,
    pending: HashMap<OpId, JobId>,
    next_op: u64,
    stats: CheckStats,
}

impl Scheduler {
    fn run(mut self, rx: &Receiver<Msg>, setup: Setup) {
        let lua = Lua::new();
        if let Err(e) = lua.set_memory_limit(self.limits.memory) {
            tracing::warn!(error = %e, "the check state has no memory limit");
        }
        // bn-3tp9: before the first coroutine exists (the hook is global).
        match budget::install_gauged(&lua, self.gauge.clone()) {
            Ok(limiter) => self.limiter = Some(limiter),
            Err(e) => tracing::warn!(error = %e, "the check state has no instruction limit"),
        }
        if let Err(e) = setup(&lua) {
            tracing::error!(error = %e, "setting up the check state failed");
        }
        // bn-3vtc: (re)loading scripts into this state arrives as `Msg::Run`.
        while let Ok(msg) = rx.recv() {
            if self.stopping.load(Ordering::Acquire) || matches!(msg, Msg::Stop) {
                if let Some(job) = msg.into_job() {
                    self.refuse_queued(job);
                }
                break;
            }
            self.handle(&lua, msg);
        }
        self.stop_all(rx);
    }

    fn handle(&mut self, lua: &Lua, msg: Msg) {
        match msg {
            Msg::Job(job) => {
                self.queued.fetch_sub(1, Ordering::AcqRel);
                self.begin(lua, job, None);
            }
            Msg::JobWithStart(job) => {
                self.queued.fetch_sub(1, Ordering::AcqRel);
                let (job, start) = *job;
                self.begin(lua, job, Some(start));
            }
            Msg::Completion { op, result } => {
                let Some(job) = self.pending.remove(&op) else {
                    self.stats.late_ignored += 1;
                    tracing::trace!(%op, "late completion ignored");
                    return;
                };
                let resumed = self.jobs.get_mut(&job).map(|r| {
                    r.op = None;
                    (r.thread.clone(), r.own.as_ref().map(|o| o.lua.clone()))
                });
                if let Some((thread, own)) = resumed {
                    // bn-2mrh: made in the state the coroutine runs in.
                    let arg = own
                        .as_ref()
                        .unwrap_or(lua)
                        .create_userdata(OpOutcome(Some(result)));
                    match arg {
                        Ok(arg) => self.step(lua, job, &thread, Value::UserData(arg)),
                        Err(e) => self.fail(job, &e),
                    }
                }
            }
            Msg::Cancel(job) => {
                // bn-pba0: a Canceller's error, else plain cancelled.
                let error = self.halts.take(job);
                if let Some(mut running) = self.end(job) {
                    self.stats.cancelled += 1;
                    if let Some(done) = running.done.take() {
                        done(Err(error.unwrap_or(JobError::Cancelled)));
                    }
                }
            }
            Msg::Stats(reply) => {
                let mut stats = self.stats;
                stats.jobs = self.jobs.len();
                stats.waiting = self.pending.len();
                let _ = reply.try_send(stats);
            }
            Msg::Run(work) => {
                // bn-3tp9: a fresh per-resume budget for each script's top level.
                let top: &dyn TopLevel = match &self.limiter {
                    Some(limiter) => limiter,
                    None => &|| {},
                };
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(lua, top)))
                    .is_err()
                {
                    tracing::error!("panic in work on the check thread");
                }
                // bn-240q: idle after the work, also after a panic.
                self.gauge.end();
                self.gauge.set_label(None);
            }
            Msg::Stop => {}
        }
    }

    fn begin(&mut self, lua: &Lua, job: Job, before_start: Option<JobStartFn>) {
        let Job {
            id,
            kind,
            caller,
            done,
        } = job;
        if self.jobs.contains_key(&id) {
            done(Err(JobError::Unavailable(format!(
                "job {id} is already running"
            ))));
            return;
        }
        // bn-pba0: ended (a stop) before it began: it never runs.
        let halted = self.halts.take(id);
        if let Some(error) = halted {
            self.stats.cancelled += 1;
            self.runner.cancel(id);
            done(Err(error));
            return;
        }
        if let Some(before_start) = before_start
            && let Err(error) = before_start()
        {
            self.stats.cancelled += 1;
            done(Err(error));
            return;
        }
        // bn-hga0: a passive call runs as its check's script, on its own budget.
        let passive = match &kind {
            JobKind::Passive(call) => Some(PassiveRun {
                check: call.check.clone(),
                limit: call.instructions,
                spent: 0,
                commands: Arc::clone(&call.read_only_commands),
                refused: None,
                open: call.open.clone(),
            }),
            _ => None,
        };
        let script = match &kind {
            JobKind::Passive(call) => call.script.clone(),
            JobKind::Active(call) => call.script.clone(),
            _ => caller.script.unwrap_or_else(|| EVAL_NAME.to_owned()),
        };
        let depth = caller.depth;
        // bn-240q: the compile runs no hook (a long `load` is native work):
        // the watchdog watches it as a run of its own, under the job.
        self.gauge.begin();
        self.gauge.set_label(Some(&script));
        self.halts.enter(id);
        // bn-2mrh: a locked eval's state is built here, under the same watch.
        let resolved = match &kind {
            JobKind::LockedEval { chunk } => locked::state(lua, &self.limits, self.gauge.clone())
                .and_then(|own| Ok((locked::compile(&own, chunk)?, Some(own))))
                .map_err(Resolve::Lua),
            _ => resolve(lua, &kind).map(|body| (body, None)),
        };
        self.halts.leave();
        self.gauge.end();
        self.gauge.set_label(None);
        let (body, own) = match resolved {
            Ok(resolved) => resolved,
            Err(Resolve::Lua(e)) => {
                self.stats.failed += 1;
                done(Err(JobError::Script(script_error(&script, &e))));
                return;
            }
            Err(Resolve::NoCommand(name)) => {
                done(Err(JobError::NoCommand(name)));
                return;
            }
        };
        let made = own.as_ref().map_or(lua, |o| &o.lua).create_thread(body);
        let thread = match made {
            Ok(thread) => thread,
            Err(e) => {
                self.stats.failed += 1;
                done(Err(JobError::Script(script_error(&script, &e))));
                return;
            }
        };
        self.jobs.insert(
            id,
            Running {
                thread: thread.clone(),
                done: Some(done),
                script,
                depth,
                op: None,
                own,
                passive,
            },
        );
        self.step(lua, id, &thread, Value::Nil);
    }

    /// Resumes `thread` with `arg` and handles what it does next: wait on an
    /// operation, finish, or fail.
    /// bn-hga0: before a resume, a passive call gets what is left of the
    /// call's budget when that is less than the per-resume limit. The
    /// budget's count before the resume.
    fn passive_enter(&self, job: JobId) -> u64 {
        let left = self
            .jobs
            .get(&job)
            .and_then(|r| r.passive.as_ref())
            .map(|p| p.limit.saturating_sub(p.spent));
        if let Some(left) = left {
            self.budget.leave(left);
        }
        self.budget.used()
    }

    /// bn-hga0: after a resume, what it spent counts against the passive
    /// call; `Some(true)` when the call is now over its budget, `None` for
    /// a job that is not passive.
    fn passive_leave(&mut self, job: JobId, used_before: u64) -> Option<bool> {
        let spent_now = self.budget.used().saturating_sub(used_before);
        self.jobs
            .get_mut(&job)
            .and_then(|r| r.passive.as_mut())
            .map(|p| {
                p.spent = p.spent.saturating_add(spent_now);
                p.spent > p.limit
            })
    }

    /// The error of a job past an instruction limit: the passive call's
    /// own (naming `[checks] passive-instructions`) or the per-resume one.
    fn limit_error(&self, job: JobId, passive_over: Option<bool>) -> ScriptError {
        let script = self
            .jobs
            .get(&job)
            .map_or_else(String::new, |r| r.script.clone());
        match (
            passive_over,
            self.jobs.get(&job).and_then(|r| r.passive.as_ref()),
        ) {
            (Some(true), Some(p)) => {
                budget::passive_error(p.limit, &p.check, &script, self.budget.line())
            }
            _ => budget::job_error(&self.budget, &script, job),
        }
    }

    fn step(&mut self, main: &Lua, job: JobId, thread: &Thread, arg: Value) {
        // bn-2mrh: a locked eval resumes in its own state, under its own
        // state's limiter (over the same gauge and budget).
        let own = self.jobs.get(&job).and_then(|r| r.own.clone());
        let (lua, limiter) = match &own {
            Some(own) => (&own.lua, Some(own.limiter.clone())),
            None => (main, self.limiter.clone()),
        };
        // bn-3tp9: the instruction budget is per resume.
        match &limiter {
            Some(limiter) => limiter.fresh(lua),
            None => self.budget.reset(),
        }
        let used_before = self.passive_enter(job);
        // bn-33ca: the job's script, for the ops it yields (`current_script`).
        let script = self.jobs.get(&job).map(|r| r.script.clone());
        // bn-240q: the watchdog names the job's script if it gets stuck.
        self.gauge.set_label(script.as_deref());
        lua.set_app_data(CurrentScript(script));
        // bn-2f2m: the job's own coroutine: an operation yields to the host
        // only from it (`yielding`).
        lua.set_app_data(JobThread(Some(thread.clone())));
        // bn-125r: and its call depth (`current_depth`).
        lua.set_app_data(CurrentDepth(self.jobs.get(&job).map_or(0, |r| r.depth)));
        // bn-240q: a stop or cancel of this job reaches the hook from now
        // until the resume ends.
        self.halts.enter(job);
        let resumed = thread.resume::<MultiValue>(arg);
        self.halts.leave();
        // bn-16am: the normal step back if the resume hit the limit.
        if let Some(limiter) = &limiter {
            limiter.settle(lua);
        }
        self.gauge.set_label(None);
        // bn-pba0: a Canceller ended the job while it ran: its error wins
        // over whatever the resume did.
        let halted = self.halts.take(job);
        if let Some(error) = halted {
            if let Some(mut running) = self.end(job) {
                self.stats.cancelled += 1;
                if let Some(done) = running.done.take() {
                    done(Err(error));
                }
            }
            return;
        }
        let passive_over = self.passive_leave(job, used_before);
        if self.budget.exceeded() {
            // Also when the script caught the limit error and went on.
            let error = self.limit_error(job, passive_over);
            self.finish(job, Err(JobError::Script(error)));
            return;
        }
        // A job the hook suspended, or one that caught the stop and ended on
        // another error, ends as stopped too.
        if self.stopping.load(Ordering::Acquire)
            || matches!(&resumed, Err(e) if budget::is_interrupt(e))
        {
            let script = self.jobs.get(&job).map(|r| r.script.clone());
            let error = ScriptError::new(
                script.unwrap_or_default(),
                ErrorKind::Stopped,
                "the check state stopped",
            );
            self.finish(job, Err(JobError::Script(error)));
            return;
        }
        match (resumed, thread.status()) {
            (Ok(values), ThreadStatus::Resumable) => {
                let request = values.front().and_then(|v| match v {
                    Value::UserData(ud) => ud.take::<OpYield>().ok(),
                    _ => None,
                });
                match request {
                    Some(OpYield(request)) => self.park(job, request),
                    None => self.fail(
                        job,
                        &mlua::Error::runtime(
                            "a job yielded a value that is not an operation (coroutine.yield at a job's top level)",
                        ),
                    ),
                }
            }
            (Ok(values), _) => {
                let value = values.into_iter().next().unwrap_or(Value::Nil);
                match lua.from_value::<serde_json::Value>(value) {
                    Ok(json) => self.finish(job, Ok(json)),
                    Err(e) => {
                        let script = self.jobs.get(&job).map(|r| r.script.clone());
                        let error = ScriptError::new(
                            script.unwrap_or_default(),
                            ErrorKind::BadResult,
                            format!("the job's result is not JSON: {e}"),
                        );
                        self.finish(job, Err(JobError::Script(error)));
                    }
                }
            }
            (Err(e), _) => self.fail(job, &e),
        }
    }

    fn park(&mut self, job: JobId, request: OpRequest) {
        let op = OpId(self.next_op);
        self.next_op += 1;
        if let Some(running) = self.jobs.get_mut(&job) {
            running.op = Some(op);
        }
        self.pending.insert(op, job);
        // bn-hga0: a passive call's send or change never reaches the runner:
        // it is answered here, as a completion, with `not-in-passive`.
        let refusal = self
            .jobs
            .get(&job)
            .and_then(|r| r.passive.as_ref())
            .and_then(|p| passive_refusal(&request, &p.commands));
        if let Some(error) = refusal {
            if let Some(p) = self.jobs.get_mut(&job).and_then(|r| r.passive.as_mut()) {
                p.refused = Some(error.clone());
            }
            let _ = self.self_tx.send(Msg::Completion {
                op,
                result: Err(error),
            });
            return;
        }
        let stopped = self
            .jobs
            .get(&job)
            .and_then(|r| r.passive.as_ref())
            .and_then(|p| open_refusal(&request, p.open.as_ref()));
        if let Some(error) = stopped {
            let _ = self.self_tx.send(Msg::Completion {
                op,
                result: Err(error),
            });
            return;
        }
        self.stats.ops_started += 1;
        let tx = self.self_tx.clone();
        self.runner.start(
            job,
            op,
            request,
            Box::new(move |result| {
                let _ = tx.send(Msg::Completion { op, result });
            }),
        );
    }

    fn fail(&mut self, job: JobId, error: &mlua::Error) {
        // bn-6keo: an operation's refusal the script did not catch keeps its
        // own code, reason and fix.
        if let Some(refused) = crate::api::command::refusal(error) {
            self.finish(job, Err(JobError::Refused(refused)));
            return;
        }
        let script = self.jobs.get(&job).map(|r| r.script.clone());
        let error = script_error(&script.unwrap_or_default(), error);
        // bn-hga0: a passive call's `not-in-passive`, not caught.
        let refused = self
            .jobs
            .get(&job)
            .and_then(|r| r.passive.as_ref())
            .and_then(|p| p.refused.clone())
            .filter(|r| error.kind == ErrorKind::Runtime && error.message.ends_with(&r.message));
        if let Some(refused) = refused {
            self.finish(job, Err(JobError::Refused(refused)));
            return;
        }
        self.finish(job, Err(JobError::Script(error)));
    }

    fn finish(&mut self, job: JobId, result: crate::ops::JobResult) {
        if let Some(mut running) = self.end(job) {
            if result.is_ok() {
                self.stats.finished += 1;
            } else {
                self.stats.failed += 1;
            }
            if let Some(done) = running.done.take() {
                done(result);
            }
        }
    }

    /// Forgets `job`: its coroutine is dropped, its op is no longer awaited,
    /// and the runner releases (or cancels) its region.
    fn end(&mut self, job: JobId) -> Option<Running> {
        let running = self.jobs.remove(&job)?;
        if let Some(op) = running.op {
            self.pending.remove(&op);
        }
        self.runner.cancel(job);
        Some(running)
    }

    fn refuse_queued(&self, job: Job) {
        self.queued.fetch_sub(1, Ordering::AcqRel);
        (job.done)(Err(JobError::Unavailable(
            "the check state is stopping".to_owned(),
        )));
    }

    fn stop_all(&mut self, rx: &Receiver<Msg>) {
        self.runner.all_ending();
        let ids: Vec<JobId> = self.jobs.keys().copied().collect();
        for id in ids {
            if let Some(mut running) = self.end(id) {
                let error = ScriptError::new(
                    running.script.clone(),
                    ErrorKind::Stopped,
                    "the check state stopped",
                );
                if let Some(done) = running.done.take() {
                    done(Err(JobError::Script(error)));
                }
            }
        }
        while let Ok(msg) = rx.try_recv() {
            if let Some(job) = msg.into_job() {
                self.refuse_queued(job);
            }
        }
    }
}

enum Resolve {
    Lua(mlua::Error),
    /// bn-6keo: the command is not in the running set.
    NoCommand(String),
}

/// The function a job's coroutine runs.
fn resolve(lua: &Lua, kind: &JobKind) -> Result<Function, Resolve> {
    match kind {
        // bn-2mrh: `LockedEval` never compiles here (`begin`, `locked.rs`);
        // as a check-state job it would escape its own state.
        JobKind::LockedEval { .. } => Err(Resolve::Lua(mlua::Error::runtime(
            "a locked eval runs only in its own state",
        ))),
        JobKind::Eval { chunk } => lua
            .load(chunk.as_str())
            .set_name(format!("={EVAL_NAME}"))
            .into_function()
            .map_err(Resolve::Lua),
        JobKind::RunFile { path, args, source } => run_file(lua, path, args, source),
        // bn-hga0: the check's `run`, called with the read-only flow.
        JobKind::Passive(call) => passive_call(lua, call).map_err(Resolve::Lua),
        // bn-2hj1: the active check's `run`, called with its ctx.
        JobKind::Active(call) => crate::api::check_ctx::job(lua, call).map_err(Resolve::Lua),
        // bn-6keo: `JobKind::Command`, the function `t.command` registered.
        JobKind::Command { name, args } => {
            let Some((_, handler)) = crate::loader::command_handler(lua, name) else {
                return Err(Resolve::NoCommand(name.clone()));
            };
            crate::api::command::job(lua, name, handler, args).map_err(Resolve::Lua)
        }
    }
}

/// Runs the file's chunk with `args` as its `...` (bn-3j1u). The chunk
/// runs in the state's globals, so `require("teapot")` gives it `t`; its
/// name is the file's stem, so errors read `name:line: message`.
fn run_file(lua: &Lua, path: &Path, args: &[String], source: &[u8]) -> Result<Function, Resolve> {
    /// A function that calls the chunk with the arguments in the
    /// coroutine itself (a Rust callback could not yield).
    const CALL: &str = "local f, args = ... return function() return f(table.unpack(args)) end";
    let stem = path.file_stem().map_or_else(
        || EVAL_NAME.to_owned(),
        |s| s.to_string_lossy().into_owned(),
    );
    let chunk = lua
        .load(source)
        .set_name(format!("={stem}"))
        .set_mode(ChunkMode::Text)
        .into_function()
        .map_err(Resolve::Lua)?;
    let table = lua
        .create_sequence_from(args.iter().map(String::as_str))
        .map_err(Resolve::Lua)?;
    lua.load(CALL)
        .set_name("=run")
        .call::<Function>((chunk, table))
        .map_err(Resolve::Lua)
}

/// bn-hga0: a function that calls check `call.check`'s `run` with the flow
/// as a read-only object (`crate::flow::flow_object`: an edit raises), in
/// the coroutine itself, so `run` may wait on a read (`t.flows.get`).
fn passive_call(lua: &Lua, call: &PassiveCall) -> mlua::Result<Function> {
    const CALL: &str = "local run, flow = ... return function() return run(flow) end";
    /// bn-1fcx: a lead rule's call, whose return value `collect` checks and
    /// turns into the leads (as JSON) in the same coroutine.
    const LEAD_CALL: &str =
        "local run, flow, collect = ... return function() return collect(run(flow)) end";
    let flow = crate::flow::edit::open_flow_object(lua, (*call.flow).clone(), call.open.clone())?;
    if let Some(run) = crate::loader::check_handler(lua, &call.script, &call.check) {
        return lua
            .load(CALL)
            .set_name("=passive")
            .call::<Function>((run, flow));
    }
    // Ids are unique across checks and lead rules, so an id that is no check
    // of the script may be one of its lead rules (bn-1fcx).
    let rule = crate::loader::lead_handler(lua, &call.script, &call.check).zip(
        crate::loader::lead_registration(lua, &call.script, &call.check),
    );
    let Some((run, reg)) = rule else {
        return Err(mlua::Error::runtime(format!(
            "check {} is not registered by script {} in the running set",
            call.check,
            call.script.escape_debug()
        )));
    };
    let ctx = crate::api::lead::LeadContext {
        flow: call.flow.flow.id,
        host: call
            .flow
            .flow
            .destination
            .as_ref()
            .map_or_else(String::new, |d| d.host.clone()),
    };
    let collect = lua.create_function(move |lua, returned: Value| {
        let leads =
            crate::api::lead::collect(&reg, &ctx, &returned).map_err(mlua::Error::runtime)?;
        let json: Vec<serde_json::Value> = leads
            .iter()
            .map(crate::api::lead::LeadOut::to_json)
            .collect();
        lua.to_value(&json)
    })?;
    lua.load(LEAD_CALL)
        .set_name("=passive")
        .call::<Function>((run, flow, collect))
}

/// A [`ScriptError`] of `script` from a Lua error: the kind from the error,
/// the line and message from Lua's `name:line: message` text.
#[must_use]
pub fn script_error(script: &str, error: &mlua::Error) -> ScriptError {
    let (kind, text) = match error {
        mlua::Error::SyntaxError { message, .. } => (ErrorKind::Syntax, message.clone()),
        mlua::Error::MemoryError(message) => (ErrorKind::MemoryLimit, message.clone()),
        mlua::Error::RuntimeError(message) => (ErrorKind::Runtime, message.clone()),
        mlua::Error::CallbackError { cause, .. } => return script_error(script, cause),
        other => (ErrorKind::Runtime, other.to_string()),
    };
    let first = text.split("\nstack traceback:").next().unwrap_or("");
    match split_position(first) {
        Some((line, message)) => ScriptError::new(script, kind, message).at_line(line),
        None => ScriptError::new(script, kind, first),
    }
}

/// `("eval:3: boom")` gives `(3, "boom")`: the first `:<digits>: ` in the
/// text, as Lua writes a position.
fn split_position(text: &str) -> Option<(u32, &str)> {
    let mut rest = text;
    let mut offset = 0;
    while let Some(i) = rest.find(':') {
        let after = &rest[i + 1..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after[digits..].starts_with(": ") {
            let line = after[..digits].parse().ok()?;
            return Some((line, &text[offset + i + 1 + digits + 2..]));
        }
        offset += i + 1;
        rest = after;
    }
    None
}

/// The value a yielding call yields: the request, taken by the host.
struct OpYield(OpRequest);

impl UserData for OpYield {}

/// The value the host resumes a parked coroutine with.
struct OpOutcome(Option<OpResult>);

impl UserData for OpOutcome {}

/// The coroutine of the job being resumed (bn-2f2m).
struct JobThread(Option<mlua::Thread>);

const WRAPPER: &str = r"
local make, finish, message, nested, on_job = ...
local isyieldable, yield = coroutine.isyieldable, coroutine.yield
return function(...)
  if not isyieldable() then message() end
  if not on_job() then nested() end
  local ok, value = finish(yield(make(...)))
  if not ok then error(value, 0) end
  return value
end
";

/// Makes the Lua function `api` (`"t.http.send"`) of the check state.
///
/// A call turns its arguments into an [`OpRequest`] with `make`, yields it to the
/// host, and turns the outcome back into a Lua value with `finish`. An
/// [`OpError`] is raised as a table (see the module doc). Called outside a
/// coroutine it raises [`crate::error::OUTSIDE_COROUTINE`] for `api`.
///
/// # Errors
///
/// A Lua error while making the function (out of memory).
pub fn yielding<M, F>(lua: &Lua, api: &str, make: M, finish: F) -> mlua::Result<Function>
where
    M: Fn(&Lua, MultiValue) -> mlua::Result<OpRequest> + 'static,
    F: Fn(&Lua, OpValue) -> mlua::Result<Value> + 'static,
{
    let make = lua.create_function(move |lua, args: MultiValue| {
        lua.create_userdata(OpYield(make(lua, args)?))
    })?;
    let finish = lua.create_function(move |lua, outcome: AnyUserData| {
        let OpOutcome(result) = outcome.take::<OpOutcome>()?;
        match result {
            Some(Ok(value)) => Ok((true, finish(lua, value)?)),
            Some(Err(error)) => Ok((false, Value::Table(error_table(lua, &error)?))),
            None => Err(mlua::Error::runtime(
                "the operation's outcome was already read",
            )),
        }
    })?;
    // bn-2f2m: inside a coroutine the script made (`coroutine.wrap`), a
    // yield would go to the script, not the host: the operation would never
    // start and the script would get its request back as a value. Refused.
    let on_job = lua.create_function(|lua, ()| {
        let current = lua.current_thread();
        // No job thread recorded: no runner steps this state (a state
        // resumed by hand), so there is nothing to compare against.
        Ok(lua
            .app_data_ref::<JobThread>()
            .is_none_or(|job| job.0.as_ref() == Some(&current)))
    })?;
    lua.load(WRAPPER).set_name(format!("={api}")).call((
        make,
        finish,
        thrower_at(lua, api_error(Reason::OutsideCoroutine, api), Some(3))?,
        thrower_at(lua, api_error(Reason::NestedCoroutine, api), Some(3))?,
        on_job,
    ))
}

/// The script of the job the check thread is running now (set before each
/// resume; bn-33ca).
struct CurrentScript(Option<String>);

/// The name of the script whose job is running (its [`crate::ops::Caller`]
/// script, [`EVAL_NAME`] for `lua eval`), for an op that records who sent
/// it (`t.http.send` tags its flow `script:<name>`). `None` outside a job.
#[must_use]
pub fn current_script(lua: &Lua) -> Option<String> {
    lua.app_data_ref::<CurrentScript>()
        .and_then(|current| current.0.clone())
}

/// The call depth of the job the check thread is running now (bn-125r).
struct CurrentDepth(u8);

/// How deep in script-to-script calls the running job is: 0 for a job a
/// client started, one more for each `t.cmd` of a script command on the
/// way ([`crate::ops::Caller::depth`]; bn-125r). 0 outside a job.
#[must_use]
pub fn current_depth(lua: &Lua) -> u8 {
    lua.app_data_ref::<CurrentDepth>().map_or(0, |d| d.0)
}

/// bn-2nel: sets the script [`current_script`] names, outside a job: a
/// `start` or `stop` hook of the check state acts for its script
/// (`t.store`, `t.log`). `None` clears it after the hook.
pub fn set_current_script(lua: &Lua, script: Option<String>) {
    lua.set_app_data(CurrentScript(script));
}

/// The table an [`OpError`] is raised as (bn-kmq3 moved it to
/// [`crate::error::error_table`]; the one error shape is described there).
pub use crate::error::error_table;

#[cfg(test)]
mod bundled_active_exposed_tests;
#[cfg(test)]
mod bundled_active_host_cors_tests;
#[cfg(test)]
mod bundled_active_redirect_tests;
#[cfg(test)]
mod bundled_disclosure_tests;
#[cfg(test)]
mod bundled_lead_tests;
#[cfg(test)]
mod bundled_passive_tests;
// bn-3v0p: the bundled SQL-injection checks on built answers.
#[cfg(test)]
mod bundled_sqli_tests;
// bn-1yet: the bundled reflected-XSS check on built answers.
#[cfg(test)]
mod bundled_passive_tokens_tests;
// bn-1stm: the bundled timing-only command-injection check on built answers.
#[cfg(test)]
mod bundled_oscmd_tests;
// bn-3s39: the bundled path-traversal check on built answers.
#[cfg(test)]
mod bundled_path_traversal_tests;
#[cfg(test)]
mod bundled_xss_tests;
// bn-4xv0:
#[cfg(test)]
mod bundled_ssti_tests;
// bn-3bhm: the bundled second-order checks on built answers.
#[cfg(test)]
mod bundled_stored_tests;
#[cfg(test)]
mod bundled_xxe_tests;
// bn-283t: the bundled blind checks on built answers.
#[cfg(test)]
mod bundled_oob_tests;
#[cfg(test)]
mod passive_tests;
#[cfg(test)]
mod tests;
