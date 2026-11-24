//! A Lua state stuck where no limit reaches is replaced (plan 8; bn-240q).
//!
//! The instruction hook ends a runaway script, but not one stuck in a
//! `__close` handler or a long native call (`teapot_lua::limits`, "What a
//! hook alone cannot reach"; `__gc` is refused outright). A state stuck
//! there holds its thread for ever: every later hook call would time out
//! or be busy, the check state would run no job.
//!
//! # Detection
//!
//! `teapot_lua::watchdog` reads each state's gauge from a thread of its own
//! every 50 ms (no cost on the Lua threads):
//!
//! - hook state: one call (or one script's top level) still running after
//!   [`hook_bound`], twice the hook deadline plus the 1 s stop grace
//!   (`teapot_lua::hook::STOP_BOUND`): 1.2 s by default. By then every call
//!   behind it has timed out already, and the call itself has passed its
//!   instruction budget many times over (10 M instructions run in about
//!   0.1 s).
//! - check state: one resume (or one job's compile) still running after
//!   `[lua] check-stuck-after-ms` (default 10 s), whatever it does: a
//!   resume is at most the per-resume instruction budget plus native
//!   calls, so a generous bound is safe (lead decision). Or one still
//!   running [`CHECK_BOUND`] after its limiter tripped (budget spent, a
//!   stop, or its job halted by a stop or cancel): once tripped a resume
//!   ends within microseconds.
//!
//! # What happens then ([`super::Lua::recover`])
//!
//! 1. The script running is named: the hook state's running-script marker
//!    (`HookTable::running_script`, shared with bn-30oe's health), else the
//!    gauge's label (a top level during a load, a check job's script).
//! 2. An error is logged naming it.
//! 3. The thread is abandoned: it cannot be killed, so it is detached and
//!    counted ([`super::Lua::host_problem`] reports it to `doctor` and
//!    `scripts list`). Calls to the hook state are `Stopped` at once from
//!    then on, so traffic never waits on it: each flow goes on unedited, as
//!    for a timeout. Jobs of the check state (queued, parked, the stuck
//!    one) end with a clear error at once (decided: they are not re-run on
//!    the new state, a job may have done half its work); new jobs are
//!    refused until the new state runs.
//! 4. Unless [`REPLACEMENT_CAP`] replacements were made already, a fresh
//!    state is started on a new thread and the scripts are loaded again
//!    into both states without the script that was running and without
//!    every script health had disabled (`Health::replace` keeps their
//!    records). The stuck script is disabled in health
//!    (`Health::disable_stuck`) until `teapot scripts reload`, so it reads
//!    exactly like a script its failures disabled: state `disabled`, the
//!    reason (`held the hook thread past its limits; state replaced (1 of
//!    3)`), `fix: teapot scripts reload`, counted in `health.scripts`. The
//!    reload reads the files again (and trust checks them) and keeps no
//!    previous revision of a script that now fails, because the fresh state
//!    has none.
//! 5. `EngineEvent::ScriptDisabled` names the script and the reason, after
//!    the reload's `ScriptsChanged`.
//!
//! After [`REPLACEMENT_CAP`] replacements in one engine run the next stuck
//! state turns Lua off: both states are given up, hooks are off (every
//! call `Stopped`, flows relayed unedited), jobs are refused with the
//! reason, and `doctor`, `proxy status` (`health.scripts.lua_off`) and every
//! `scripts list` row say why (`Health::turn_off`). The proxy keeps working.
//! Restarting the engine turns Lua on again.
//!
//! Engine stop never waits on an abandoned thread (it is detached), so a
//! stop with one still spinning ends within its usual bounds.
//!
//! Owner: bn-240q.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::mpsc::{UnboundedReceiver, unbounded};
use asupersync::time::sleep;
use teapot_lua::Limits;
use teapot_lua::check::{CheckHost, EVAL_NAME};
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::hook::{HookHost, STOP_BOUND};
use teapot_lua::limits::Gauge;
use teapot_lua::ops::{JobError, JobId};
use teapot_lua::watchdog::{Report, Rule, Stuck, Watchdog};

use super::loader::{LoadError, STEP_BOUND, off_worker};
use crate::capture::bus::{EngineEvent, EventBus};

/// Replacements of a stuck state per engine run; the next stuck state
/// turns Lua off.
pub const REPLACEMENT_CAP: u32 = 3;

/// How long a check-state resume may run after its limiter tripped.
pub const CHECK_BOUND: Duration = Duration::from_secs(2);

/// The thread a state runs on, as a reason names it.
const fn thread_of(state: StateKind) -> &'static str {
    match state {
        StateKind::Hook => "hook thread",
        StateKind::Check => "check thread",
    }
}

/// How long to wait before trying the reload again when a load runs.
const LOAD_RETRY: Duration = Duration::from_millis(10);

/// The watchdog slot of each state.
const HOOK_SLOT: usize = 0;
const CHECK_SLOT: usize = 1;

/// How long one hook call may run before the state counts as stuck.
#[must_use]
pub fn hook_bound(limits: &Limits) -> Duration {
    limits
        .hook_deadline
        .max(teapot_lua::limits::MIN_HOOK_DEADLINE)
        .saturating_mul(2)
        .saturating_add(STOP_BOUND)
}

/// Which Lua state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateKind {
    /// The hook state.
    Hook,
    /// The check state.
    Check,
}

impl StateKind {
    /// `hook` or `check`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Check => "check",
        }
    }
}

/// How a [`super::Lua::recover`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A fresh state runs, without the script (when one was named and
    /// loaded).
    Replaced {
        /// Replacements so far in this engine run.
        replacements: u32,
    },
    /// The cap was reached: Lua is off.
    Off,
    /// The run had ended by the time it was looked at again.
    NotStuck,
}

/// What one recovery did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// The state that was stuck.
    pub state: StateKind,
    /// The script running in it, when known.
    pub script: Option<String>,
    /// What was done.
    pub outcome: Outcome,
}

/// The check state in use, replaceable like the hook state's
/// (`call.rs`, `HookCaller`).
#[derive(Debug, Default)]
pub struct CheckSlot {
    inner: Mutex<CheckInner>,
}

#[derive(Debug, Default)]
struct CheckInner {
    current: Option<Arc<CheckHost>>,
    closed: bool,
}

impl CheckSlot {
    /// A slot holding `host`.
    #[must_use]
    pub fn new(host: Option<CheckHost>) -> Self {
        Self {
            inner: Mutex::new(CheckInner {
                current: host.map(Arc::new),
                closed: false,
            }),
        }
    }

    /// The check state in use, if any.
    #[must_use]
    pub fn current(&self) -> Option<Arc<CheckHost>> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .clone()
    }

    /// Takes the state in use out of the slot.
    fn take(&self) -> Option<Arc<CheckHost>> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .take()
    }

    /// Puts `host` in use; after [`CheckSlot::stop`] it is stopped instead
    /// (false).
    fn install(&self, host: CheckHost) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.closed {
            drop(inner);
            host.stop();
            return false;
        }
        inner.current = Some(Arc::new(host));
        true
    }

    /// Stops the state in use (joined within 1 s) and closes the slot.
    pub fn stop(&self) {
        let host = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.closed = true;
            inner.current.take()
        };
        if let Some(host) = host {
            host.stop();
        }
    }
}

/// The engine's watchdog: the thread, what it found, and the counts.
pub struct Supervisor {
    dog: Watchdog,
    /// Stuck states as the watchdog reports them; taken by the task that
    /// handles them ([`super::Lua::attach`]) or by a test.
    stuck: Mutex<Option<UnboundedReceiver<Stuck>>>,
    rules: [Rule; 2],
    replacements: AtomicU32,
    abandoned: AtomicU32,
    /// Why Lua is off, once it is.
    off: Mutex<Option<String>>,
    /// The last replacement, for `doctor` and `scripts list`.
    last: Mutex<Option<String>>,
    stopping: AtomicBool,
}

impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor")
            .field("replacements", &self.replacements.load(Ordering::Relaxed))
            .field("abandoned", &self.abandoned.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Supervisor {
    /// Starts the watchdog thread for states under `limits`; a check-state
    /// resume running longer than `check_bound` is stuck
    /// (`[lua] check-stuck-after-ms`).
    #[must_use]
    pub fn start(limits: &Limits, check_bound: Duration) -> Self {
        Self::with_watchdog(limits, check_bound, Watchdog::start)
    }

    #[cfg(feature = "test-watchdog")]
    pub(super) fn manual(
        limits: &Limits,
        check_bound: Duration,
        clock: crate::clock::SharedClock,
    ) -> Self {
        Self::with_watchdog(limits, check_bound, move |report| {
            Watchdog::manual(Box::new(move || clock.monotonic()), report)
        })
    }

    fn with_watchdog(
        limits: &Limits,
        check_bound: Duration,
        start: impl FnOnce(Report) -> Watchdog,
    ) -> Self {
        let (tx, rx) = unbounded::<Stuck>();
        let dog = start(Box::new(move |stuck| {
            // No Cx needed and never blocks; a closed channel (engine
            // stopping) drops the report.
            let _ = tx.send(stuck);
        }));
        Self {
            dog,
            stuck: Mutex::new(Some(rx)),
            rules: [
                Rule::after(hook_bound(limits)),
                Rule {
                    bound: check_bound,
                    tripped_bound: Some(CHECK_BOUND.min(check_bound)),
                },
            ],
            replacements: AtomicU32::new(0),
            abandoned: AtomicU32::new(0),
            off: Mutex::new(None),
            last: Mutex::new(None),
            stopping: AtomicBool::new(false),
        }
    }

    fn watch(&self, state: StateKind, gauge: Option<Gauge>) {
        let slot = slot_of(state);
        match gauge {
            Some(gauge) => self.dog.watch(slot, gauge, self.rules[slot]),
            None => self.dog.unwatch(slot),
        }
    }

    /// Takes the stuck reports (once).
    fn take_reports(&self) -> Option<UnboundedReceiver<Stuck>> {
        self.stuck
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn put_reports(&self, rx: UnboundedReceiver<Stuck>) {
        *self.stuck.lock().unwrap_or_else(PoisonError::into_inner) = Some(rx);
    }

    /// Stops the watchdog thread (within one tick); reports end.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        self.dog.stop();
    }

    /// Why Lua is off, once it is.
    #[must_use]
    pub fn off(&self) -> Option<String> {
        self.off
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

const fn slot_of(state: StateKind) -> usize {
    match state {
        StateKind::Hook => HOOK_SLOT,
        StateKind::Check => CHECK_SLOT,
    }
}

impl super::Lua {
    /// Observes the watchdog at the configured manual time for tests.
    #[cfg(feature = "test-watchdog")]
    #[doc(hidden)]
    #[must_use]
    pub fn sample_watchdog(&self) -> Option<usize> {
        self.watch.dog.sample()
    }

    /// Watches both states from now on (called by [`super::Lua::start`]).
    pub(super) fn watch_states(&self) {
        self.watch.watch(StateKind::Hook, self.hook.gauge());
        self.watch.watch(
            StateKind::Check,
            self.check.current().map(|c| c.gauge().clone()),
        );
    }

    /// Handles the watchdog's reports on the engine's runtime until the
    /// watchdog stops (called once by [`super::Lua::attach`]).
    pub(super) fn spawn_recovery(&self, engine: &Arc<crate::engine::EngineCtx>) {
        let Some(mut rx) = self.watch.take_reports() else {
            return;
        };
        let weak = Arc::downgrade(engine);
        if let Err(e) = engine.tasks.0.try_spawn_with_cx(move |cx| async move {
            while let Ok(stuck) = rx.recv(&cx).await {
                let Some(engine) = weak.upgrade() else { break };
                let bus = engine.bus.clone();
                engine.lua.recover(&cx, &stuck, Some(&bus)).await;
            }
        }) {
            tracing::error!(error = ?e, "the Lua watchdog's recovery did not start: a stuck Lua state will not be replaced");
        }
    }

    /// Waits for the watchdog's next report and handles it (tests of the
    /// host alone; the engine's task does this after [`super::Lua::attach`],
    /// and then this returns `None` at once).
    pub async fn recover_next(&self, cx: &Cx, bus: Option<&EventBus>) -> Option<Recovery> {
        let mut rx = self.watch.take_reports()?;
        let stuck = rx.recv(cx).await;
        self.watch.put_reports(rx);
        let stuck = stuck.ok()?;
        Some(self.recover(cx, &stuck, bus).await)
    }

    /// What is wrong with the Lua host, for `doctor` and `scripts list`:
    /// Lua is off, or a state was replaced (and how many abandoned threads
    /// still run). `None` when nothing happened.
    #[must_use]
    pub fn host_problem(&self) -> Option<String> {
        if let Some(off) = self.watch.off() {
            return Some(off);
        }
        let last = self
            .watch
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        let abandoned = self.watch.abandoned.load(Ordering::Relaxed);
        Some(format!(
            "{last}; {abandoned} abandoned Lua thread(s) still run until the engine stops"
        ))
    }

    /// Lua is off for good in this engine run (the cap was reached).
    #[must_use]
    pub fn lua_off(&self) -> Option<String> {
        self.watch.off()
    }

    /// Replaces the state `stuck` names (the module doc has the steps).
    pub async fn recover(&self, cx: &Cx, stuck: &Stuck, bus: Option<&EventBus>) -> Recovery {
        let state = if stuck.slot == HOOK_SLOT {
            StateKind::Hook
        } else {
            StateKind::Check
        };
        let gauge = match state {
            StateKind::Hook => self.hook.gauge(),
            StateKind::Check => self.check.current().map(|c| c.gauge().clone()),
        };
        let script = self.stuck_script(state, stuck);
        // The run ended (or the state was replaced) since the report.
        if self.watch.stopping.load(Ordering::Acquire)
            || gauge.and_then(|g| g.running()) != Some(stuck.run)
        {
            return Recovery {
                state,
                script,
                outcome: Outcome::NotStuck,
            };
        }
        let bound = stuck.bound;
        let named = script
            .as_deref()
            .unwrap_or("(unknown: not in a hook or job)");
        tracing::error!(
            state = state.as_str(),
            script = %named.escape_debug(),
            bound_ms = bound.as_millis(),
            tripped = stuck.tripped,
            "a Lua state is stuck where the instruction limit cannot stop it (a __close handler or a long native call); its thread is abandoned"
        );
        let done = self.watch.replacements.load(Ordering::Acquire);
        if done >= REPLACEMENT_CAP {
            return self.turn_off(state, script, stuck, bus);
        }
        let replacements = self.watch.replacements.fetch_add(1, Ordering::AcqRel) + 1;
        let jobs = self.abandon(state, script.as_deref(), Some(stuck));
        let started = self.start_fresh(cx, state).await;
        if !started {
            return self.turn_off(state, script, stuck, bus);
        }
        // The script is left out of every load until `scripts reload`.
        let loaded = self
            .scripts()
            .running
            .iter()
            .any(|id| Some(&id.name) == script.as_ref());
        // The one reason health gives every reader (bn-240q, lead's words).
        let reason = format!(
            "held the {} past its limits; state replaced ({replacements} of {REPLACEMENT_CAP})",
            thread_of(state)
        );
        let detail = format!(
            "it ran more than {} ms{} where the instruction limit cannot stop it (a __close handler or a long native call){}",
            bound.as_millis(),
            if stuck.tripped {
                " after its limit or a stop"
            } else {
                ""
            },
            if jobs > 0 {
                format!("; {jobs} job(s) of the old state ended")
            } else {
                String::new()
            },
        );
        if loaded && let Some(name) = &script {
            self.health.disable_stuck(
                name,
                super::health::Failure {
                    hook: String::new(),
                    kind: "stuck".to_owned(),
                    line: None,
                    message: detail,
                },
                reason.clone(),
            );
            // bn-17me: a disabled script's refusals counted are written.
            self.refusals.flush_all();
        }
        *self
            .watch
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(format!(
            "the Lua {} state was replaced {replacements} time(s) of {REPLACEMENT_CAP} after script `{}` got stuck",
            state.as_str(),
            named.escape_debug()
        ));
        self.reload_after_replacement(cx, bus).await;
        if loaded && let (Some(bus), Some(name)) = (bus, &script) {
            bus.publish_engine(EngineEvent::ScriptDisabled {
                script: name.clone(),
                reason,
            });
        }
        Recovery {
            state,
            script,
            outcome: Outcome::Replaced { replacements },
        }
    }

    /// The script `stuck`'s state was running: the hook marker, else the
    /// gauge's label (`eval` for `lua eval` is not a script).
    fn stuck_script(&self, state: StateKind, stuck: &Stuck) -> Option<String> {
        let marked = match state {
            StateKind::Hook => {
                let set = self.scripts();
                set.table
                    .running_script()
                    .and_then(|at| usize::try_from(at).ok())
                    .and_then(|at| set.running.get(at).map(|id| id.name.clone()))
            }
            StateKind::Check => None,
        };
        marked
            .or_else(|| stuck.label.clone())
            .filter(|name| name != EVAL_NAME || state == StateKind::Hook)
    }

    /// Gives up `state`'s thread; for the check state, ends its jobs (the
    /// one `stuck` was running with an error naming its bound). Returns how
    /// many jobs it ended.
    fn abandon(&self, state: StateKind, script: Option<&str>, stuck: Option<&Stuck>) -> usize {
        self.watch.abandoned.fetch_add(1, Ordering::AcqRel);
        self.watch.watch(state, None);
        match state {
            StateKind::Hook => {
                self.hook.abandon();
                0
            }
            StateKind::Check => {
                let Some(host) = self.check.take() else {
                    return 0;
                };
                let stuck_job = host.resuming();
                let who = script.unwrap_or(EVAL_NAME).to_owned();
                let bound = stuck.map(|s| (s.bound, s.tripped));
                host.abandon(|job| stuck_job_error(job, stuck_job, &who, bound))
            }
        }
    }

    /// Starts a fresh `state` and watches it; false when it did not start.
    async fn start_fresh(&self, cx: &Cx, state: StateKind) -> bool {
        match state {
            StateKind::Hook => {
                let limits = self.limits;
                let setup = super::with_access(
                    self.access.engine_access(),
                    teapot_lua::loader::hook_setup_counting(
                        teapot_lua::loader::bundled::LIBRARY,
                        Arc::clone(&self.rematched),
                    ),
                );
                // `start` waits for the new thread's set-up: not on a worker.
                let started = off_worker(cx, move || HookHost::start(&limits, setup)).await;
                match started {
                    Some(Ok(host)) => {
                        let gauge = host.gauge().clone();
                        if !self.hook.install(host) {
                            return false;
                        }
                        self.watch.watch(StateKind::Hook, Some(gauge));
                        true
                    }
                    Some(Err(e)) => {
                        tracing::error!(error = %e, "a fresh Lua hook state did not start");
                        false
                    }
                    None => false,
                }
            }
            StateKind::Check => {
                let Some(host) = super::start_check(
                    self.limits,
                    Arc::clone(&self.runner) as Arc<dyn teapot_lua::ops::OpRunner>,
                    self.access.engine_access(),
                ) else {
                    return false;
                };
                let gauge = host.gauge().clone();
                if !self.check.install(host) {
                    return false;
                }
                self.watch.watch(StateKind::Check, Some(gauge));
                true
            }
        }
    }

    /// Loads the scripts into both states again, waiting for a load that
    /// runs (bounded) to end first.
    async fn reload_after_replacement(&self, cx: &Cx, bus: Option<&EventBus>) {
        let began = cx.now();
        loop {
            match self.reload_without_disabled(cx, bus).await {
                Err(LoadError::Busy) => {
                    let waited = Duration::from_nanos(cx.now().duration_since(began));
                    if waited >= STEP_BOUND.saturating_mul(3) {
                        tracing::error!(
                            "the scripts were not loaded into the fresh Lua state: another load did not end"
                        );
                        return;
                    }
                    sleep(cx.now(), LOAD_RETRY).await;
                }
                Err(e) => {
                    tracing::error!(error = %e, "the scripts were not loaded into the fresh Lua state");
                    return;
                }
                Ok(_) => return,
            }
        }
    }

    /// The cap is reached: both states are given up, Lua is off.
    fn turn_off(
        &self,
        state: StateKind,
        script: Option<String>,
        stuck: &Stuck,
        bus: Option<&EventBus>,
    ) -> Recovery {
        let named = script
            .as_deref()
            .unwrap_or("(unknown)")
            .escape_debug()
            .to_string();
        let why = format!(
            "Lua is off: a Lua state got stuck where the instruction limit cannot stop it {} time(s) (the last in the {} state, script `{named}`), more than the {REPLACEMENT_CAP} replacements allowed per engine run; hooks are off (flows are relayed unedited) and script jobs are refused; restart the engine to turn Lua on again",
            self.watch.replacements.load(Ordering::Acquire) + 1,
            state.as_str(),
        );
        tracing::error!("{why}");
        *self
            .watch
            .off
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(why.clone());
        // Every script row and `proxy status` say so from now on.
        self.health.turn_off(why.clone());
        // The stuck state and the healthy one: both given up (the healthy
        // thread ends by itself on the stop message).
        self.abandon(state, script.as_deref(), Some(stuck));
        let other = match state {
            StateKind::Hook => StateKind::Check,
            StateKind::Check => StateKind::Hook,
        };
        self.abandon(other, None, None);
        // The healthy one is not left running, so it is not counted.
        self.watch.abandoned.fetch_sub(1, Ordering::AcqRel);
        if let (Some(bus), Some(name)) = (bus, &script) {
            bus.publish_engine(EngineEvent::ScriptDisabled {
                script: name.clone(),
                reason: why,
            });
        }
        Recovery {
            state,
            script,
            outcome: Outcome::Off,
        }
    }
}

/// The error a job of an abandoned check state ends with; `bound` is the
/// bound the stuck job passed, and whether it had tripped.
fn stuck_job_error(
    job: JobId,
    stuck: Option<JobId>,
    script: &str,
    bound: Option<(Duration, bool)>,
) -> JobError {
    if stuck == Some(job) {
        let ran = bound.map_or_else(String::new, |(bound, tripped)| {
            if tripped {
                format!(
                    " ran {} ms past its instruction limit or a stop (it got stuck)",
                    bound.as_millis()
                )
            } else {
                format!(
                    " ran longer than {} ms in one resume or compile (lua.check-stuck-after-ms; it got stuck)",
                    bound.as_millis()
                )
            }
        });
        JobError::Script(ScriptError::new(
            script,
            ErrorKind::Stopped,
            format!(
                "job {job}{ran}: it is where the instruction limit cannot stop it (a __close handler or a long native call); its Lua check state was given up"
            ),
        ))
    } else {
        JobError::Unavailable(format!(
            "the Lua check state was given up because a job of script `{}` got stuck; job {job} was ended before it finished: run it again",
            script.escape_debug()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hook_bound_is_twice_the_deadline_plus_the_stop_grace() {
        assert_eq!(hook_bound(&Limits::default()), Duration::from_millis(1_200));
        // A deadline below the minimum counts as the minimum, as the caller
        // waits that long.
        let short = Limits {
            hook_deadline: Duration::from_millis(1),
            ..Limits::default()
        };
        assert_eq!(hook_bound(&short), Duration::from_millis(1_100));
    }
}
