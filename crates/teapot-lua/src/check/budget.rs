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
//! the shared [`crate::limits::Limiter`], a global hook, before any job
//! coroutine exists. (`Lua::set_hook` would cover the main thread only and a
//! job would run unbudgeted. A test runs a spinning job to prove the global
//! hook applies inside coroutines.) The same hook also ends a running job
//! when the host is stopping, so a spinning job cannot hold up
//! [`crate::check::CheckHost::stop`].
//!
//! Each script's top level during a load (bn-3vtc) gets the same budget,
//! fresh per top level: a runaway top level fails its script's load with
//! [`crate::error::ErrorKind::InstructionLimit`] and the others load.
//!
//! Counting is in steps of [`crate::limits::INSTRUCTION_STEP`], so the limit
//! is enforced to within one step. A script cannot catch its way past the
//! limit or a stop (bn-16am): after a hit the hook raises at every
//! instruction, so the error climbs through every `pcall` and `xpcall` to
//! the scheduler (see "The instruction limiter" in `limits.rs`), and the job
//! ends as a failure even if it then yields or returns.
//!
//! # Not counted
//!
//! Native calls. The hook sees only Lua VM instructions, so one long call
//! into Rust (`t.util` regular expressions, encoders, hashes, JSON) costs a
//! single instruction however long it runs. Those calls are bounded by their
//! own input limits and the memory limit, not by this budget. The wait of a
//! yielding call (`t.http.send`, `t.cmd`) is not counted either: the
//! coroutine is parked and runs nothing.
//!
//! The hook state has the same limit per call (`lua.hook-instructions`,
//! bn-2zqg `hook/limits.rs`) with the same counting, the same hook and its
//! own wording.
//!
//! Owner: bn-3tp9; the shared limiter: bn-16am.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use mlua::Lua;

use crate::error::{ErrorKind, ScriptError};
pub use crate::limits::Budget;
use crate::limits::{Gauge, Limiter, Raise};
use crate::ops::JobId;

/// The error of `budget`'s overrun in the current resume, for `script`'s
/// `job`, with the line of the first overrun when Lua knew it.
#[must_use]
pub fn job_error(budget: &Budget, script: &str, job: JobId) -> ScriptError {
    let error = ScriptError::new(
        script,
        ErrorKind::InstructionLimit,
        format!(
            "job {job} ran more than {} Lua instructions between two yields (limit lua.check-instructions)",
            budget.limit()
        ),
    );
    match budget.line() {
        None => error,
        Some(line) => error.at_line(line),
    }
}

/// bn-hga0: the error of a passive call that spent its whole budget
/// (`limit` instructions over all its resumes) in check `check` of
/// `script`, with the line of the overrun when Lua knew it.
#[must_use]
pub fn passive_error(limit: u64, check: &str, script: &str, line: Option<u32>) -> ScriptError {
    let error = ScriptError::new(
        script,
        ErrorKind::InstructionLimit,
        format!(
            "passive check {check} ran more than {limit} Lua instructions on one flow (limit [checks] passive-instructions)"
        ),
    );
    match line {
        None => error,
        Some(line) => error.at_line(line),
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
pub fn install(lua: &Lua, budget: Budget, stopping: Arc<AtomicBool>) -> mlua::Result<Limiter> {
    install_gauged(lua, Gauge::new(budget, stopping))
}

/// [`install`] with a [`Gauge`] the host keeps (bn-240q: the watchdog
/// reads it; bn-pba0: its halt flag ends the running job).
///
/// # Errors
///
/// mlua's error if the hook cannot be set.
pub fn install_gauged(lua: &Lua, gauge: Gauge) -> mlua::Result<Limiter> {
    Limiter::install_gauged(
        lua,
        gauge,
        Raise {
            limit: |_| mlua::Error::external(InstructionLimitHit),
            stop: || mlua::Error::external(Interrupted),
            top_level: |limit| {
                format!(
                    "the top level ran more than {limit} Lua instructions (limit lua.check-instructions)"
                )
            },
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
    fn the_job_error_names_the_job_the_limit_and_the_first_line() {
        let b = Budget::new(u64::from(crate::limits::INSTRUCTION_STEP));
        assert!(!b.step(|| Some(1)));
        assert!(b.step(|| Some(7)));
        assert!(b.step(|| Some(9)));
        let e = job_error(&b, "s", JobId(4));
        assert_eq!((e.line, e.kind), (Some(7), ErrorKind::InstructionLimit));
        assert!(
            e.message.contains("job 4") && e.message.contains("1000"),
            "{e}"
        );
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
    /// bn-16am: the scripts that catch the limit error (the nested-pcall
    /// spinner, deep recursion of pcall, xpcall with a looping handler).
    const SWALLOWERS: &[&str] = &[
        "while true do pcall(function() while true do end end) end",
        "while true do local function g() pcall(g) end g() end",
        "local function g() pcall(g) g() end g()",
        "while true do xpcall(function() while true do end end, function(e) while true do end end) end",
        "while true do pcall(coroutine.wrap(function() while true do end end)) end",
        // Deep: a coroutine's Lua depth is not bounded by the C stack.
        "coroutine.wrap(function() local function g() pcall(g) g() end g() end)()",
        "table.sort({ 3, 1, 2, 5, 4 }, function(a, b) while true do end end)",
        "while true do pcall(table.sort, { 3, 1, 2, 5, 4 }, function(a, b) while true do pcall(function() while true do end end) end end) end",
    ];

    #[test]
    fn a_job_cannot_swallow_the_per_resume_limit_and_the_next_job_works() {
        let (host, _runner) = host(100_000);
        let (tx, rx) = mpsc::channel();
        for (n, chunk) in (1..).zip(SWALLOWERS) {
            host.submit(eval(n * 2, chunk, &tx)).expect("queued");
            let (id, r) = rx.recv_timeout(HANG).expect("the spinner ended");
            assert_eq!(id, JobId(n * 2));
            let e = limit_error(r);
            assert!(e.message.contains("lua.check-instructions"), "{chunk}: {e}");
            // A job of 50,000 instructions passes: the normal step is back
            // and the budget is fresh.
            let next = "local n = 0 for i = 1, 50000 do n = n + 1 end return n";
            host.submit(eval(n * 2 + 1, next, &tx)).expect("queued");
            let (_, r) = rx.recv_timeout(HANG).expect("next job");
            assert_eq!(r, Ok(serde_json::json!(50_000)), "after {chunk}");
        }
        assert_eq!(host.stop(), Stopped::Joined);
    }

    #[test]
    fn stop_joins_with_a_job_that_catches_the_stop() {
        // bn-2358: each swallower has a host of its own, and `stats` of a
        // busy thread answers `None` only after `STOP_WITHIN` (1 s): the
        // chunks run side by side, one thread each, not one after another.
        std::thread::scope(|scope| {
            let runs: Vec<_> = SWALLOWERS
                .iter()
                .map(|&chunk| {
                    scope.spawn(move || {
                        let (host, _runner) = host(u64::MAX);
                        let (tx, rx) = mpsc::channel();
                        host.submit(eval(1, chunk, &tx)).expect("queued");
                        assert_eq!(host.stats().map(|s| s.jobs), None, "the thread is busy");
                        assert_eq!(host.stop(), Stopped::Joined, "{chunk}");
                        let (_, r) = rx.recv_timeout(HANG).expect("answered");
                        match r {
                            Err(JobError::Script(e)) => {
                                assert_eq!(e.kind, ErrorKind::Stopped, "{chunk}");
                            }
                            other => panic!("{chunk}: {other:?}"),
                        }
                    })
                })
                .collect();
            for run in runs {
                run.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            }
        });
    }

    #[test]
    fn a_cancel_behind_a_swallowing_job_is_handled_once_the_limit_ends_it() {
        // bn-240q: a cancel now halts the running resume at once (it used
        // to wait for the limit to end it); whichever comes first ends the
        // job, and the state goes on.
        let (host, _runner) = host(100_000);
        let (tx, rx) = mpsc::channel();
        host.submit(eval(1, SWALLOWERS[0], &tx)).expect("queued");
        host.cancel(JobId(1));
        let (_, r) = rx.recv_timeout(HANG).expect("ended");
        if r != Err(JobError::Cancelled) {
            limit_error(r);
        }
        host.submit(eval(2, "return 2", &tx)).expect("queued");
        assert_eq!(
            rx.recv_timeout(HANG).expect("job 2").1,
            Ok(serde_json::json!(2))
        );
        assert_eq!(host.stop(), Stopped::Joined);
    }

    #[test]
    fn a_runaway_top_level_fails_its_load_and_the_others_load() {
        use crate::loader::{ScriptFile, check_setup, prepare_on_check};
        use crate::script::{Generation, ScriptId, Source};

        let runner: Arc<dyn OpRunner> = Arc::new(Runner::default());
        let limits = Limits {
            check_instructions: 100_000,
            ..Limits::default()
        };
        let host = CheckHost::start(limits, runner, check_setup(&[])).expect("start");
        let file = |name: &str, text: &str| {
            ScriptFile::new(
                ScriptId::new(name, Source::User, None),
                text.as_bytes().to_vec(),
            )
        };
        let files = Arc::new(vec![
            file("before", "x = 1"),
            file("spin", "local n = 0\nwhile true do n = n + 1 end"),
            file("sly", "return pcall(function() while true do end end)"),
            file(
                "swallow",
                "while true do pcall(function() while true do end end) end",
            ),
            file("after", "local n = 0 for i = 1, 50000 do n = n + 1 end"),
        ]);
        let (tx, rx) = mpsc::channel();
        host.run(prepare_on_check(
            Generation(1),
            Arc::clone(&files),
            Box::new(move |answers| {
                let _ = tx.send(answers);
            }),
        ))
        .unwrap_or_else(|_| panic!("queued"));
        let answers = rx.recv_timeout(HANG).expect("prepared");
        assert_eq!(answers.len(), 5);
        assert!(answers[0].is_ok(), "{:?}", answers[0]);
        assert!(answers[4].is_ok(), "{:?}", answers[4]);
        for (at, name) in [(1, "spin"), (2, "sly"), (3, "swallow")] {
            let e = answers[at].as_ref().expect_err(name);
            assert_eq!(
                (e.script.as_str(), e.kind),
                (name, ErrorKind::InstructionLimit),
                "{e}"
            );
            assert!(e.message.contains("100000"), "{e}");
            assert!(e.message.contains("lua.check-instructions"), "{e}");
        }
        assert_eq!(answers[1].as_ref().expect_err("spin").line, Some(2));
        assert_eq!(host.stop(), Stopped::Joined);
    }
}
