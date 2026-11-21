//! The per-resume instruction limit in the check state (plan 8, 11; bn-3tp9).
//!
//! Each `resume` of a job's coroutine gets [`crate::Limits::check_instructions`]
//! Lua instructions (config key `lua.check-instructions`, default 10,000,000;
//! `[lua] check-instructions` in `config.toml`). The budget is reset at every
//! resume, so a job that yields often (a long crawl that waits on
//! `t.http.send` between short bursts of work) is never killed, while a job
//! that spins between two yields ends with
//! [`crate::error::ErrorKind::InstructionLimit`] naming the script, the job,
//! the line when Lua knows it, and the limit. The check thread goes on: the
//! state and every other job stay usable, so one job cannot starve the 49
//! others.
//!
//! # How the hook is set
//!
//! mlua allows one hook per state and sets it per Lua thread. A coroutine
//! made with `lua.create_thread` takes the hook of the state's *global* hook
//! slot, not of the thread that happens to be running, so [`install`] uses
//! `Lua::set_global_hook` before any job coroutine exists. (`Lua::set_hook`
//! would cover the main thread only and a job would run unbudgeted. A test
//! runs a spinning job to prove the global hook applies inside coroutines.)
//! The same hook also ends a running job when the host is stopping, so a
//! spinning job cannot hold up [`crate::check::CheckHost::stop`].
//!
//! Counting is in steps of [`crate::limits::INSTRUCTION_STEP`], so the limit
//! is enforced to within one step. A script that catches the limit error
//! with `pcall` is stopped again at its next step (the budget stays spent),
//! and the job ends as a failure even if it then yields or returns.
//!
//! # Not counted
//!
//! Native calls. The hook sees only Lua VM instructions, so one long call
//! into Rust (`t.util` regular expressions, encoders, hashes, JSON) costs a
//! single instruction however long it runs. Those calls are bounded by their
//! own input limits, not by this budget. The wait of a yielding call
//! (`t.http.send`, `t.cmd`) is not counted either: the coroutine is parked
//! and runs nothing.
//!
//! The hook state has the same limit per call (`lua.hook-instructions`,
//! bn-2zqg `hook/limits.rs`) with the same counting and the same wording.
//!
//! Owner: bn-3tp9.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use mlua::{HookTriggers, Lua, VmState};

use crate::error::{ErrorKind, ScriptError};
use crate::limits::INSTRUCTION_STEP;
use crate::ops::JobId;

/// The per-resume instruction budget, shared by the instruction hook (which
/// spends it) and the scheduler (which resets it before each resume).
#[derive(Debug, Clone)]
pub struct Budget {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    /// The limit per resume.
    limit: u64,
    /// Instructions run in the current resume, in steps.
    used: AtomicU64,
    /// The line the hook was on when the budget first ran out (0: unknown).
    line: AtomicU32,
}

impl Budget {
    /// A budget of `limit` instructions per resume.
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self {
            inner: Arc::new(Inner {
                limit,
                used: AtomicU64::new(0),
                line: AtomicU32::new(0),
            }),
        }
    }

    /// Starts a new resume: the spent count goes back to zero.
    pub fn reset(&self) {
        self.inner.used.store(0, Ordering::Relaxed);
        self.inner.line.store(0, Ordering::Relaxed);
    }

    /// True when the current resume has spent more than the limit.
    #[must_use]
    pub fn exceeded(&self) -> bool {
        self.inner.used.load(Ordering::Relaxed) > self.inner.limit
    }

    /// Spends one hook step (at `line`, when known). True when that passes
    /// the limit, and on every step after it until [`Budget::reset`].
    fn step(&self, line: Option<usize>) -> bool {
        let used = self
            .inner
            .used
            .load(Ordering::Relaxed)
            .saturating_add(u64::from(INSTRUCTION_STEP));
        self.inner.used.store(used, Ordering::Relaxed);
        let over = used > self.inner.limit;
        if over && self.inner.line.load(Ordering::Relaxed) == 0 {
            let line = line.and_then(|l| u32::try_from(l).ok()).unwrap_or(0);
            self.inner.line.store(line, Ordering::Relaxed);
        }
        over
    }

    /// The error of the current resume's overrun, for `script`'s `job`.
    #[must_use]
    pub fn error(&self, script: &str, job: JobId) -> ScriptError {
        let error = ScriptError::new(
            script,
            ErrorKind::InstructionLimit,
            format!(
                "job {job} ran more than {} Lua instructions between two yields (limit lua.check-instructions)",
                self.inner.limit
            ),
        );
        match self.inner.line.load(Ordering::Relaxed) {
            0 => error,
            line => error.at_line(line),
        }
    }
}

/// The error the instruction hook raises when a resume runs out of budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the job ran past its per-resume instruction limit (lua.check-instructions)")]
pub struct InstructionLimitHit;

/// The error the instruction hook raises when the host is stopping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the check state is stopping")]
pub struct Interrupted;

/// True when `error` is [`Interrupted`], at any depth of callback wrapping.
#[must_use]
pub fn is_interrupt(error: &mlua::Error) -> bool {
    match error {
        mlua::Error::CallbackError { cause, .. } => is_interrupt(cause),
        mlua::Error::ExternalError(e) => e.downcast_ref::<Interrupted>().is_some(),
        _ => false,
    }
}

/// Installs the instruction hook on `lua` for every coroutine made after this
/// call (see the module doc: it must be the global hook). Call it before the
/// first job.
///
/// # Errors
///
/// mlua's error if the hook cannot be set.
pub fn install(lua: &Lua, budget: Budget, stopping: Arc<AtomicBool>) -> mlua::Result<()> {
    lua.set_global_hook(
        HookTriggers::new().every_nth_instruction(INSTRUCTION_STEP),
        move |_, debug| {
            if stopping.load(Ordering::Relaxed) {
                return Err(mlua::Error::external(Interrupted));
            }
            if budget.step(debug.current_line()) {
                return Err(mlua::Error::external(InstructionLimitHit));
            }
            Ok(VmState::Continue)
        },
    )
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    use super::*;
    use crate::check::{CheckHost, Stopped, install_test_sleep};
    use crate::limits::Limits;
    use crate::ops::{
        Caller, CompletionFn, Job, JobError, JobKind, JobResult, OpRequest, OpRunner, OpValue,
    };

    /// Hang guard only (rule 11).
    const HANG: Duration = Duration::from_secs(30);

    #[test]
    fn the_budget_runs_out_after_limit_over_step_hooks_and_resets() {
        let b = Budget::new(u64::from(INSTRUCTION_STEP) * 3);
        assert!(!b.step(Some(1)) && !b.step(Some(1)) && !b.step(Some(1)));
        assert!(!b.exceeded());
        assert!(b.step(Some(7)));
        assert!(b.exceeded());
        assert!(b.step(Some(9)), "stays spent");
        assert_eq!(b.error("s", JobId(4)).line, Some(7), "first overrun line");
        b.reset();
        assert!(!b.exceeded());
        assert!(!b.step(None));
    }

    /// `Sleep(0)` completes at once; any other sleep is held until released.
    #[derive(Default)]
    struct Runner {
        held: Mutex<Vec<CompletionFn>>,
        changed: Condvar,
    }

    impl Runner {
        fn release_all(&self) {
            let held: Vec<_> = self.held.lock().expect("lock").drain(..).collect();
            for done in held {
                done(Ok(OpValue::Unit));
            }
        }
    }

    impl OpRunner for Runner {
        fn start(&self, _: JobId, _: crate::handoff::OpId, request: OpRequest, done: CompletionFn) {
            match request {
                OpRequest::Sleep(d) if d.is_zero() => done(Ok(OpValue::Unit)),
                _ => {
                    self.held.lock().expect("lock").push(done);
                    self.changed.notify_all();
                }
            }
        }

        fn cancel(&self, _: JobId) {}
    }

    fn host(limit: u64) -> (CheckHost, Arc<Runner>) {
        let runner = Arc::new(Runner::default());
        let limits = Limits {
            check_instructions: limit,
            ..Limits::default()
        };
        let dyn_runner: Arc<dyn OpRunner> = Arc::clone(&runner) as Arc<dyn OpRunner>;
        let host = CheckHost::start(limits, dyn_runner, install_test_sleep()).expect("start");
        (host, runner)
    }

    fn eval(id: u64, chunk: &str, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
        let results = results.clone();
        let id = JobId(id);
        Job {
            id,
            kind: JobKind::Eval {
                chunk: chunk.to_owned(),
            },
            caller: Caller {
                script: None,
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = results.send((id, r));
            }),
        }
    }

    fn limit_error(r: JobResult) -> ScriptError {
        match r {
            Err(JobError::Script(e)) => {
                assert_eq!(e.kind, ErrorKind::InstructionLimit, "{e}");
                e
            }
            other => panic!("expected the limit error, got {other:?}"),
        }
    }

    #[test]
    fn a_spinning_job_is_ended_and_a_waiting_job_completes() {
        let (host, runner) = host(100_000);
        let (tx, rx) = mpsc::channel();
        host.submit(eval(1, "return sleep(5)", &tx))
            .expect("queued");
        // Queries run after job 1 was handled: it is parked on its op.
        assert_eq!(host.stats().expect("stats").waiting, 1);
        host.submit(eval(2, "local x = 0\nwhile true do x = x + 1 end", &tx))
            .expect("queued");
        let (id, r) = rx.recv_timeout(HANG).expect("job 2 ended");
        assert_eq!(id, JobId(2));
        let e = limit_error(r);
        assert_eq!(e.script, "eval");
        assert_eq!(e.line, Some(2));
        assert!(e.message.contains("job 2"), "{e}");
        assert!(e.message.contains("100000"), "{e}");
        assert!(e.message.contains("lua.check-instructions"), "{e}");
        // The state is still usable and the waiting job is untouched.
        runner.release_all();
        let (id, r) = rx.recv_timeout(HANG).expect("job 1 done");
        assert_eq!((id, r), (JobId(1), Ok(serde_json::json!("slept"))));
        host.submit(eval(3, "return 1 + 1", &tx)).expect("queued");
        let (_, r) = rx.recv_timeout(HANG).expect("job 3");
        assert_eq!(r, Ok(serde_json::json!(2)));
        let stats = host.stats().expect("stats");
        assert_eq!((stats.finished, stats.failed, stats.jobs), (2, 1, 0));
        assert_eq!(host.stop(), Stopped::Joined);
    }

    #[test]
    fn the_budget_resets_at_every_resume() {
        // Each burst is about 30,000 instructions (under the limit); ten of
        // them are far over it in total.
        let (host, _runner) = host(100_000);
        let (tx, rx) = mpsc::channel();
        let chunk = "local n = 0\nfor round = 1, 10 do\n  for i = 1, 30000 do n = n + 1 end\n  sleep(0)\nend\nreturn n";
        host.submit(eval(1, chunk, &tx)).expect("queued");
        let (_, r) = rx.recv_timeout(HANG).expect("done");
        assert_eq!(r, Ok(serde_json::json!(300_000)));
        host.stop();
    }

    #[test]
    fn a_job_that_catches_the_limit_still_fails() {
        let (host, _runner) = host(100_000);
        let (tx, rx) = mpsc::channel();
        let chunk = "pcall(function() while true do end end)\nsleep(0)\nreturn 'survived'";
        host.submit(eval(1, chunk, &tx)).expect("queued");
        let (_, r) = rx.recv_timeout(HANG).expect("done");
        let e = limit_error(r);
        assert!(e.message.contains("100000"), "{e}");
        host.stop();
    }

    #[test]
    fn a_spinning_job_does_not_hold_up_stop() {
        let (host, _runner) = host(u64::MAX);
        let (tx, rx) = mpsc::channel();
        host.submit(eval(1, "while true do end", &tx))
            .expect("queued");
        assert_eq!(host.stats().map(|s| s.jobs), None, "the thread is busy");
        assert_eq!(host.stop(), Stopped::Joined);
        let (_, r) = rx.recv_timeout(HANG).expect("answered");
        match r {
            Err(JobError::Script(e)) => assert_eq!(e.kind, ErrorKind::Stopped),
            other => panic!("{other:?}"),
        }
    }
}
