//! Lab driver: run one scenario under asupersync's lab runtime with a given seed.
//!
//! A scenario is an async closure that receives the root task's [`Cx`]. It runs on
//! the calling thread, on a seeded single-thread scheduler (`workers` is
//! simulated), with virtual TCP and virtual time. [`Lab::run`] returns the
//! scenario's output together with asupersync's [`LabRunReport`] (`seed`,
//! `steps_total`, `trace_fingerprint`), so callers can assert determinism at the
//! level of their own trace and of the schedule. [`crate::seed_loop`] does that
//! across many seeds.
//!
//! The driver adds three things to asupersync's own one-shot runner
//! (`run_async_under_lab_with_config`):
//!
//! - **Seed guard.** asupersync's runner silently applies
//!   `ASUPERSYNC_LAB_TEST_SEED`, `ASUPERSYNC_WORKERS` and `ASUPERSYNC_MAX_STEPS`
//!   from the environment to every run, so a 100-seed loop can test one seed and
//!   pass. This driver never applies them: it refuses to run when one of them is
//!   set to something other than what the scenario asks for, and names the
//!   variable. To replay one seed, call the driver with that seed.
//! - **Fast deadlock detection.** asupersync spins until `max_steps` when nothing
//!   is runnable, no timer is pending and the run is not quiescent. The driver
//!   uses [`LabRuntime::run_with_auto_advance`], which stops on that condition
//!   after about a thousand empty steps, and reports [`LabError::Deadlock`] with
//!   the tasks still alive (name them with [`name_task`]). The default
//!   [`DEFAULT_MAX_STEPS`] is small, so a livelock (tasks that keep running but
//!   never finish) also fails fast, as [`LabError::StepLimit`].
//! - **Typed failures.** Every way a run can fail is a [`LabError`] whose message
//!   names the scenario and the seed. [`Lab::run`] panics with that message;
//!   [`Lab::try_run`] returns it.
//!
//! Virtual time: auto-advance is always on. When nothing can run, the clock jumps
//! to the next timer, so `asupersync::time::sleep(cx.now(), d)` and
//! `asupersync::time::timeout` cost no wall time. `cx.now()` starts at 0 in every
//! run; the run's end time is `report.now_nanos`. Wall-clock dates come from the
//! clock adapter (bn-2fs), not from here.
//!
//! Crashpacks: unlike asupersync's runner, the driver writes no crashpack to
//! `target/test-artifacts/` on failure. The error carries what a rerun needs
//! (scenario and seed), and the seed loops and deliberate-failure tests would
//! otherwise litter the target directory.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};

use asupersync::Cx;
use asupersync::lab::{AutoAdvanceTermination, LabConfig, LabRunReport, LabRuntime};
use asupersync::record::task::TaskState;
use asupersync::types::{Budget, TaskId};

/// Default step budget for one run.
///
/// Spike 4's heaviest scenario (4 clients, 5 keep-alive requests each, TLS on
/// both legs, 1-byte I/O) needed about 3,100 steps. A run that keeps stepping
/// past this budget is a livelock or a scenario that needs a bigger budget
/// ([`Lab::max_steps`]); either way it fails in milliseconds instead of the
/// seconds a 20,000,000-step budget costs.
pub const DEFAULT_MAX_STEPS: u64 = 50_000;

/// Trace events a run keeps by default: asupersync's own default.
pub const DEFAULT_TRACE_CAPACITY: usize = 4096;

/// Environment variable with which asupersync's own runner replaces the seed.
pub const SEED_VAR: &str = "ASUPERSYNC_LAB_TEST_SEED";
/// Environment variable with which asupersync's own runner replaces the worker count.
pub const WORKERS_VAR: &str = "ASUPERSYNC_WORKERS";
/// Environment variable with which asupersync's own runner replaces `max_steps`.
pub const MAX_STEPS_VAR: &str = "ASUPERSYNC_MAX_STEPS";

/// A named scenario configuration: worker count and step budget.
///
/// ```ignore
/// let run = Lab::new("echo").workers(4).run(seed, |cx| async move { /* … */ trace });
/// assert_eq!(run.report.seed, seed);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lab {
    name: String,
    workers: usize,
    max_steps: u64,
    trace_capacity: usize,
}

impl Lab {
    /// A scenario called `name` (used in every failure message), with one
    /// simulated worker and [`DEFAULT_MAX_STEPS`].
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            workers: 1,
            max_steps: DEFAULT_MAX_STEPS,
            trace_capacity: DEFAULT_TRACE_CAPACITY,
        }
    }

    /// Number of simulated workers. More workers give the seed more
    /// interleavings to choose from; no OS threads are started.
    ///
    /// # Panics
    ///
    /// If `workers` is 0.
    #[must_use]
    pub fn workers(mut self, workers: usize) -> Self {
        assert!(workers > 0, "a lab scenario needs at least one worker");
        self.workers = workers;
        self
    }

    /// Step budget for one run (default [`DEFAULT_MAX_STEPS`]).
    #[must_use]
    pub const fn max_steps(mut self, max_steps: u64) -> Self {
        self.max_steps = max_steps;
        self
    }

    /// Trace events kept for the oracles (default
    /// [`DEFAULT_TRACE_CAPACITY`]). A run that pushes more fails, so a long
    /// scenario (a 1 GiB body, say) raises it instead of being split.
    #[must_use]
    pub const fn trace_capacity(mut self, capacity: usize) -> Self {
        self.trace_capacity = capacity;
        self
    }

    /// The scenario name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Run `scenario` once under `seed`, and panic with the [`LabError`] message
    /// if the run fails.
    ///
    /// # Panics
    ///
    /// On every [`LabError`]: environment override, deadlock, step limit, a
    /// failed root task, a failed oracle, or a panic inside the runtime.
    #[track_caller]
    pub fn run<F, Fut, T>(&self, seed: u64, scenario: F) -> Run<T>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        match self.try_run(seed, scenario) {
            Ok(run) => run,
            Err(error) => panic!("{error}"),
        }
    }

    /// Run `scenario` once under `seed`.
    ///
    /// A run succeeds only if the root task returned, every task finished, the
    /// runtime is quiescent and every asupersync oracle passed.
    ///
    /// # Errors
    ///
    /// See [`LabError`].
    pub fn try_run<F, Fut, T>(&self, seed: u64, scenario: F) -> Result<Run<T>, LabError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        check_overrides(self, seed, |var| std::env::var_os(var))?;

        let mut config = LabConfig::new(seed)
            .worker_count(self.workers)
            .max_steps(self.max_steps)
            .trace_capacity(self.trace_capacity);
        config.auto_advance_time = true;

        let names = NamesScope::enter();
        let driven = catch_unwind(AssertUnwindSafe(|| drive(config, scenario)));
        let names = names.leave();

        let fail = |cause| LabError::new(&self.name, seed, cause);
        let driven = driven.map_err(|payload| {
            fail(Cause::RuntimePanicked {
                message: panic_message(payload.as_ref()),
            })
        })?;
        match driven {
            Driven::Finished { output, report } => {
                if report.seed != seed {
                    // The driver never applies the environment; this catches an
                    // asupersync that starts doing so inside `LabRuntime::new`.
                    return Err(fail(Cause::SeedMismatch {
                        effective: report.seed,
                    }));
                }
                Ok(Run {
                    output,
                    report: *report,
                })
            }
            Driven::RootFailed { error } => Err(fail(Cause::RootFailed { error })),
            Driven::NoContext => Err(fail(Cause::NoContext)),
            Driven::SpawnFailed { error } => Err(fail(Cause::SpawnFailed { error })),
            Driven::OracleFailed { failures } => Err(fail(Cause::OracleFailed { failures })),
            Driven::StepLimit { steps, now_nanos } => Err(fail(Cause::StepLimit {
                max_steps: self.max_steps,
                steps,
                now_nanos,
            })),
            Driven::Deadlock {
                steps,
                now_nanos,
                parked,
            } => Err(fail(Cause::Deadlock {
                steps,
                now_nanos,
                parked: parked
                    .into_iter()
                    .map(|(id, state, polls)| ParkedTask {
                        id,
                        name: names.get(&id).cloned(),
                        state,
                        polls,
                    })
                    .collect(),
            })),
        }
    }
}

/// The result of a successful run.
#[derive(Debug, Clone)]
pub struct Run<T> {
    /// What the scenario returned (usually its trace).
    pub output: T,
    /// asupersync's report for the run: `seed`, `steps_total`,
    /// `trace_fingerprint`, `now_nanos` (virtual end time) and oracle results.
    pub report: LabRunReport,
}

impl<T> Run<T> {
    /// The schedule-level identity of the run: same seed, same scenario must
    /// give the same value.
    #[must_use]
    pub const fn schedule(&self) -> Schedule {
        Schedule {
            fingerprint: self.report.trace_fingerprint,
            steps: self.report.steps_total,
        }
    }
}

/// Schedule-level identity of a run: the lab's trace fingerprint (an
/// equivalence class of interleavings) and the total number of steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Schedule {
    /// `LabRunReport::trace_fingerprint`.
    pub fingerprint: u64,
    /// `LabRunReport::steps_total`.
    pub steps: u64,
}

/// Give the current task a name that a [`LabError::Deadlock`] report shows.
///
/// Call it at the top of a spawned task: `name_task(&cx, "origin accept loop")`.
/// Outside a driver run it does nothing.
pub fn name_task(cx: &Cx, name: impl Into<String>) {
    TASK_NAMES.with(|names| {
        if let Some(map) = names.borrow_mut().as_mut() {
            map.insert(cx.task_id(), name.into());
        }
    });
}

/// A failed lab run. The message names the scenario and the seed.
#[derive(Debug, thiserror::Error)]
#[error("lab scenario {scenario:?} seed {seed}: {cause}")]
pub struct LabError {
    /// Scenario name ([`Lab::new`]).
    pub scenario: String,
    /// Seed the scenario was asked to run with.
    pub seed: u64,
    /// What went wrong.
    pub cause: Cause,
}

impl LabError {
    fn new(scenario: &str, seed: u64, cause: Cause) -> Self {
        Self {
            scenario: scenario.to_owned(),
            seed,
            cause,
        }
    }
}

/// Why a lab run failed.
#[derive(Debug, thiserror::Error)]
pub enum Cause {
    /// An asupersync override variable is set to something other than what the
    /// scenario asks for. asupersync's own runner would silently apply it, so
    /// the driver refuses to run rather than test a different configuration.
    #[error(
        "{var}={value:?} is set in the environment, but this scenario asks for {requested}. \
         The lab driver does not apply {var}; unset it (to replay one seed, run that seed directly)"
    )]
    EnvOverride {
        /// The variable.
        var: &'static str,
        /// Its value.
        value: String,
        /// The value the scenario asked for.
        requested: String,
    },
    /// The runtime ran a different seed from the one requested.
    #[error(
        "the lab ran seed {effective} instead (seed overridden, check {SEED_VAR} and {WORKERS_VAR})"
    )]
    SeedMismatch {
        /// The seed in the run's report.
        effective: u64,
    },
    /// Nothing can run, no timer is pending, and tasks are still alive.
    #[error(
        "deadlock: nothing runnable, no timer pending, not quiescent, after {steps} steps \
         at virtual time {now_nanos} ns; tasks still alive: {}",
        ParkedList(parked)
    )]
    Deadlock {
        /// Steps taken when the deadlock was seen.
        steps: u64,
        /// Virtual time when the deadlock was seen.
        now_nanos: u64,
        /// Every task not yet completed.
        parked: Vec<ParkedTask>,
    },
    /// The step budget ran out before the run finished.
    #[error(
        "did not finish within max_steps {max_steps} (steps {steps}, virtual time {now_nanos} ns): \
         a livelock, or a scenario that needs a bigger Lab::max_steps"
    )]
    StepLimit {
        /// The budget.
        max_steps: u64,
        /// Steps taken.
        steps: u64,
        /// Virtual time at the end.
        now_nanos: u64,
    },
    /// The root task panicked or was cancelled.
    #[error("the scenario's root task failed: {error}")]
    RootFailed {
        /// asupersync's join error, as text.
        error: String,
    },
    /// The run finished but an asupersync oracle or invariant check failed
    /// (for example a leaked task or obligation).
    #[error("oracle or invariant failure: {}", failures.join("; "))]
    OracleFailed {
        /// The failures, as asupersync reports them.
        failures: Vec<String>,
    },
    /// The root task could not be created.
    #[error("could not spawn the root task: {error}")]
    SpawnFailed {
        /// asupersync's spawn error, as text.
        error: String,
    },
    /// The root task started without a current `Cx`.
    #[error("the root task started without a current Cx")]
    NoContext,
    /// The runtime itself panicked (for example asupersync's futurelock check).
    #[error("the lab runtime panicked: {message}")]
    RuntimePanicked {
        /// The panic message.
        message: String,
    },
}

/// A task that was still alive when a deadlock was reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedTask {
    /// asupersync's task id.
    pub id: TaskId,
    /// The name given with [`name_task`], if any.
    pub name: Option<String>,
    /// asupersync's task state (`Running`, `CancelRequested`, …).
    pub state: &'static str,
    /// How many times the task was polled.
    pub polls: u64,
}

impl fmt::Display for ParkedTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{} {name:?}", self.id)?,
            None => write!(f, "{} (unnamed)", self.id)?,
        }
        write!(f, " [{}, {} polls]", self.state, self.polls)
    }
}

struct ParkedList<'a>(&'a [ParkedTask]);

impl fmt::Display for ParkedList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("none (pending obligations or region close)");
        }
        for (i, task) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{task}")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Environment guard
// ---------------------------------------------------------------------------

/// Refuse to run when an asupersync override variable disagrees with `lab`.
fn check_overrides(
    lab: &Lab,
    seed: u64,
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<(), LabError> {
    let checks: [(&'static str, Option<u64>); 3] = [
        (SEED_VAR, Some(seed)),
        (WORKERS_VAR, u64::try_from(lab.workers).ok()),
        (MAX_STEPS_VAR, Some(lab.max_steps)),
    ];
    for (var, requested) in checks {
        let Some(value) = lookup(var) else {
            continue;
        };
        let value = value.to_string_lossy().into_owned();
        let effective = value.trim().parse::<u64>().ok();
        if effective.is_none() || effective != requested {
            return Err(LabError::new(
                &lab.name,
                seed,
                Cause::EnvOverride {
                    var,
                    value,
                    requested: requested.map_or_else(|| "?".to_owned(), |r| r.to_string()),
                },
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Task names
// ---------------------------------------------------------------------------

thread_local! {
    /// Names given with `name_task` during the run on this thread. The lab polls
    /// every task on the calling thread, so a thread-local is per run.
    static TASK_NAMES: RefCell<Option<BTreeMap<TaskId, String>>> = const { RefCell::new(None) };
}

/// The name table that was installed before one run (a run nested inside
/// another run's task has one). `try_run` catches panics, so every `enter` is
/// matched by a `leave`.
struct NamesScope {
    previous: Option<BTreeMap<TaskId, String>>,
}

impl NamesScope {
    /// Install an empty name table for one run.
    fn enter() -> Self {
        Self {
            previous: TASK_NAMES.with(|names| names.replace(Some(BTreeMap::new()))),
        }
    }

    /// Restore the previous table and return the run's names.
    fn leave(self) -> BTreeMap<TaskId, String> {
        TASK_NAMES
            .with(|names| names.replace(self.previous))
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// The run itself
// ---------------------------------------------------------------------------

enum Driven<T> {
    Finished {
        output: T,
        report: Box<LabRunReport>,
    },
    RootFailed {
        error: String,
    },
    NoContext,
    SpawnFailed {
        error: String,
    },
    OracleFailed {
        failures: Vec<String>,
    },
    StepLimit {
        steps: u64,
        now_nanos: u64,
    },
    Deadlock {
        steps: u64,
        now_nanos: u64,
        parked: Vec<(TaskId, &'static str, u64)>,
    },
}

fn drive<F, Fut, T>(config: LabConfig, scenario: F) -> Driven<T>
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut runtime = LabRuntime::new(config);
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let spawned = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            match Cx::current() {
                Some(cx) => Some(scenario(cx).await),
                None => None,
            }
        });
    let (task_id, mut handle) = match spawned {
        Ok(spawned) => spawned,
        Err(error) => {
            return Driven::SpawnFailed {
                error: error.to_string(),
            };
        }
    };
    runtime
        .scheduler
        .lock()
        .schedule(task_id, Budget::INFINITE.priority);

    let termination = runtime.run_with_auto_advance().termination;
    let joined = handle.try_join();
    let report = runtime.report();

    // A failed root task explains everything after it (its children may be
    // parked forever), so it is reported first.
    let output = match joined {
        Err(error) => {
            return Driven::RootFailed {
                error: error.to_string(),
            };
        }
        Ok(output) => output,
    };
    match termination {
        AutoAdvanceTermination::StepLimitReached => Driven::StepLimit {
            steps: report.steps_total,
            now_nanos: report.now_nanos,
        },
        AutoAdvanceTermination::StuckBailout => Driven::Deadlock {
            steps: report.steps_total,
            now_nanos: report.now_nanos,
            parked: runtime
                .state
                .tasks_iter()
                .filter(|(_, task)| !matches!(task.state, TaskState::Completed(_)))
                .map(|(_, task)| (task.id, task.state_name(), task.total_polls))
                .collect(),
        },
        AutoAdvanceTermination::Quiescent => match output {
            None => Driven::RootFailed {
                error: "the runtime is quiescent but the root task never returned".to_owned(),
            },
            Some(None) => Driven::NoContext,
            Some(Some(_)) if !report.lab_test_passed() => {
                let mut failures = report.invariant_violations.clone();
                if failures.is_empty() {
                    failures.push(format!("oracle report: {:?}", report.oracle_report));
                }
                Driven::OracleFailed { failures }
            }
            Some(Some(output)) => Driven::Finished {
                output,
                report: Box::new(report),
            },
        },
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "non-string panic payload".to_owned())
}

/// Scenarios shared by the driver's and the seed loop's tests.
#[cfg(test)]
pub mod testing {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use asupersync::Cx;
    use asupersync::io::{AsyncReadExt, AsyncWriteExt};
    use asupersync::net::tcp::VirtualTcpStream;
    use asupersync::runtime::yield_now;
    use asupersync::time::sleep;

    use super::name_task;

    /// One client's result: (client, completion order, virtual end time in ns,
    /// echoed bytes).
    pub type Trace = Vec<(usize, usize, u64, Vec<u8>)>;

    /// Echo scenario: `clients` clients, each with its own echo task.
    ///
    /// Each client sends a message over a virtual TCP pair in small writes with
    /// yields between, and records when it got the echo back. Every client
    /// finishes at the same virtual time, so the completion order is the
    /// scheduler's choice, that is the seed's.
    ///
    /// # Panics
    ///
    /// If a spawn or an I/O call fails (a test failure).
    pub async fn echo(cx: Cx, clients: usize) -> Trace {
        let done: Arc<Mutex<Trace>> = Arc::default();
        let mut handles = Vec::new();
        for client in 0..clients {
            let done = Arc::clone(&done);
            let handle = cx
                .spawn(move |cx| async move {
                    name_task(&cx, format!("client {client}"));
                    let a = "10.0.0.1:1000".parse().expect("addr");
                    let b = "10.0.0.2:80".parse().expect("addr");
                    let (mut near, mut far) = VirtualTcpStream::pair(a, b);
                    let mut echo = cx
                        .spawn(move |cx| async move {
                            name_task(&cx, format!("echo {client}"));
                            let mut buf = [0_u8; 64];
                            loop {
                                let n = far.read(&mut buf).await.expect("echo read");
                                if n == 0 {
                                    break;
                                }
                                far.write_all(&buf[..n]).await.expect("echo write");
                            }
                        })
                        .expect("spawn echo");
                    sleep(cx.now(), Duration::from_millis(5)).await;
                    let message = format!("hello from client {client}").into_bytes();
                    for chunk in message.chunks(4) {
                        near.write_all(chunk).await.expect("client write");
                        yield_now().await;
                    }
                    let mut got = vec![0_u8; message.len()];
                    near.read_exact(&mut got).await.expect("client read");
                    drop(near);
                    echo.join(&cx).await.expect("echo task");
                    let mut done = done.lock().expect("trace lock");
                    let order = done.len();
                    done.push((client, order, cx.now().as_nanos(), got));
                })
                .expect("spawn client");
            handles.push(handle);
        }
        for mut handle in handles {
            handle.join(&cx).await.expect("client task");
        }
        done.lock().expect("trace lock").clone()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use asupersync::io::AsyncReadExt;
    use asupersync::net::tcp::VirtualTcpStream;
    use asupersync::runtime::yield_now;
    use asupersync::time::sleep;

    use super::*;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |var| {
            vars.iter()
                .find(|(k, _)| *k == var)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn a_run_returns_the_output_and_a_report_for_the_requested_seed() {
        let run = Lab::new("echo").run(7, |cx| testing::echo(cx, 3));
        assert_eq!(run.report.seed, 7);
        assert!(run.report.quiescent);
        assert_eq!(run.output.len(), 3);
        for (client, _, _, bytes) in &run.output {
            assert_eq!(bytes, format!("hello from client {client}").as_bytes());
        }
    }

    #[test]
    fn same_seed_gives_the_same_trace_and_schedule() {
        let lab = Lab::new("echo").workers(4);
        for seed in [0, 1, 99, u64::MAX] {
            let a = lab.run(seed, |cx| testing::echo(cx, 4));
            let b = lab.run(seed, |cx| testing::echo(cx, 4));
            assert_eq!(a.output, b.output, "seed {seed}");
            assert_eq!(a.schedule(), b.schedule(), "seed {seed}");
        }
    }

    #[test]
    fn virtual_time_auto_advances_without_wall_time() {
        let run = Lab::new("long sleep").run(1, |cx| async move {
            sleep(cx.now(), Duration::from_secs(3600)).await;
            cx.now().as_nanos()
        });
        assert_eq!(run.output, 3_600_000_000_000);
        assert_eq!(run.report.now_nanos, 3_600_000_000_000);
    }

    /// The root task waits for a reader whose peer end stays open and silent: no
    /// task can run and no timer is pending.
    async fn deadlocked(cx: Cx) {
        name_task(&cx, "root");
        let a = "10.0.0.1:1".parse().expect("addr");
        let b = "10.0.0.2:2".parse().expect("addr");
        let (mut near, far) = VirtualTcpStream::pair(a, b);
        let mut reader = cx
            .spawn(move |cx| async move {
                name_task(&cx, "stuck reader");
                let mut buf = [0_u8; 1];
                let _ = near.read(&mut buf).await;
            })
            .expect("spawn reader");
        let _ = reader.join(&cx).await;
        drop(far);
    }

    #[test]
    fn a_parked_task_with_no_timers_is_a_deadlock_reported_at_once() {
        let lab = Lab::new("deadlock").max_steps(10_000_000);
        let error = lab
            .try_run(3, deadlocked)
            .expect_err("a deadlocked scenario must fail");

        assert_eq!(error.scenario, "deadlock");
        assert_eq!(error.seed, 3);
        let Cause::Deadlock { steps, parked, .. } = &error.cause else {
            panic!("expected a deadlock, got {error}");
        };
        // Far below the 10,000,000-step budget, which takes seconds to spin through.
        assert!(*steps < 5_000, "deadlock seen only after {steps} steps");
        let names: Vec<_> = parked.iter().filter_map(|t| t.name.as_deref()).collect();
        assert!(names.contains(&"stuck reader"), "{parked:?}");
        assert!(names.contains(&"root"), "{parked:?}");

        let message = error.to_string();
        assert!(message.contains("\"deadlock\" seed 3"), "{message}");
        assert!(message.contains("\"stuck reader\""), "{message}");
    }

    #[test]
    fn run_panics_with_the_scenario_and_seed() {
        let panic = std::panic::catch_unwind(|| Lab::new("deadlock").run(11, deadlocked))
            .expect_err("run must panic");
        let message = panic_message(panic.as_ref());
        assert!(
            message.contains("lab scenario \"deadlock\" seed 11: deadlock"),
            "{message}"
        );
    }

    #[test]
    fn a_livelock_fails_fast_at_the_step_limit() {
        let error = Lab::new("spin")
            .try_run(5, |_cx| async {
                loop {
                    yield_now().await;
                }
            })
            .expect_err("a livelock must fail");
        assert!(
            matches!(
                error.cause,
                Cause::StepLimit {
                    max_steps: DEFAULT_MAX_STEPS,
                    ..
                }
            ),
            "{error}"
        );
        assert!(error.to_string().contains("\"spin\" seed 5"));
    }

    #[test]
    fn a_panicking_scenario_is_a_root_failure() {
        let error = Lab::new("boom")
            .try_run(2, |_cx| async {
                panic!("scenario exploded");
            })
            .map(|_: Run<()>| ())
            .expect_err("must fail");
        assert!(matches!(error.cause, Cause::RootFailed { .. }), "{error}");
        assert!(error.to_string().contains("scenario exploded"), "{error}");
    }

    #[test]
    fn overrides_that_disagree_are_refused_and_named() {
        let lab = Lab::new("guard").workers(2).max_steps(1_000);
        for (var, value) in [
            (SEED_VAR, "5"),
            (SEED_VAR, "junk"),
            (WORKERS_VAR, "1"),
            (MAX_STEPS_VAR, "none"),
            (MAX_STEPS_VAR, "2000"),
        ] {
            let vars = [(var, value)];
            let error = check_overrides(&lab, 9, lookup(&vars)).expect_err(var);
            assert!(
                matches!(&error.cause, Cause::EnvOverride { var: v, .. } if *v == var),
                "{error}"
            );
            let message = error.to_string();
            assert!(message.contains(var), "{message}");
            assert!(message.contains("\"guard\" seed 9"), "{message}");
        }
    }

    #[test]
    fn overrides_that_agree_or_are_absent_are_accepted() {
        let lab = Lab::new("guard").workers(2).max_steps(1_000);
        check_overrides(&lab, 9, lookup(&[])).expect("no variables");
        let vars = [(SEED_VAR, "9"), (WORKERS_VAR, "2"), (MAX_STEPS_VAR, "1000")];
        check_overrides(&lab, 9, lookup(&vars)).expect("agreeing variables");
    }

    #[test]
    fn task_names_are_scoped_to_one_run() {
        let run = Lab::new("names").run(1, |cx| async move {
            name_task(&cx, "root");
            TASK_NAMES.with(|n| n.borrow().as_ref().map(BTreeMap::len))
        });
        assert_eq!(run.output, Some(1));
        TASK_NAMES.with(|n| assert!(n.borrow().is_none()));
    }
}
