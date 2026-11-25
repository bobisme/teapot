//! The engine's side of Lua (plan 5.4, 8).
//!
//! It starts the two states of `teapot_lua`, sends them hook calls and
//! jobs, runs what their coroutines wait on, and stops them.
//!
//! [`Lua`] is the one field `EngineCtx::lua` (`engine.rs`). It is made at
//! start-up from the `[lua]` config section, before the connections exist,
//! and stopped in teardown after the connections are gone and before
//! capture drains (so a hook's tags and `t.store` writes still reach the
//! store). M3 bones put their state in [`Lua`]'s fields and their steps in
//! [`Lua::start`] and [`Lua::stop`], each under its own slot, so
//! `engine.rs` is not edited again for Lua.
//!
//! Threads: the hook and check states each run on a std thread
//! (`teapot_lua::hook`, `teapot_lua::check`). Nothing here holds a
//! `mlua::Lua`; nothing on an async worker ever blocks on a Lua thread.
//!
//! Owner: bn-3pqx (this file's shape and slots). The files beside it:
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `call.rs` | a hook call: `try_send`, await with the deadline, late replies | bn-2zkj |
//! | `runner.rs` | `teapot_lua::ops::OpRunner` on asupersync: a region per job, cancel | bn-1qnr |
//! | `ops/` | each yielded operation: `http.rs` bn-33ca, `cmd.rs` bn-125r, `flows.rs` bn-2ps4 | bn-1qnr (`ops/mod.rs`) |
//! | `stage.rs` | the `StageSlot::Lua` pipeline stage, body phase; headers phase | bn-39op; bn-s57n |
//! | `change.rs` | `FlowChange` into `RequestChange` / `ResponseChange` | bn-1plx |
//! | `events.rs` | `websocket_message`, `flow_error`, `tls_connect`, `start`, `stop` | bn-2nel |
//! | `loader.rs` | script directories, load into both states, swap, `ScriptsChanged` | bn-3vtc |
//! | `trust.rs` | approval by digest, the change watcher | bn-2o5i |
//! | `follow.rs` | `scripts trust --follow`, held by this engine only | bn-1s43 |
//! | `health.rs` | per-script counters, disable after 20 failures | bn-30oe |
//! | `access.rs` | `t.store` (map + write-through), `t.scope` | bn-1gbx |
//! | `commands.rs` | script commands in the registry, socket and CLI | bn-6keo |
//! | `watchdog.rs` | a stuck state is abandoned and replaced; the cap | bn-240q |
//! | `refusals.rs` | the bounded audit record of script sends the pass or scope refused | bn-17me |

pub mod access;
pub mod call;
pub mod change;
pub mod commands;
pub mod events;
pub mod follow;
pub mod health;
pub mod loader;
pub mod ops;
// bn-200o: a fuzz `cmd:` payload command only reads.
pub mod payload;
pub mod refusals;
pub mod runner;
pub mod stage;
pub mod trust;
pub mod watchdog;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use teapot_lua::Limits;
use teapot_lua::check::{Canceller, CheckHost};
use teapot_lua::ops::{Job, JobError, JobId, JobStartFn, OpRunner};
use teapot_store::config::lua::LuaConfig;

/// The engine's Lua host: both states and what the engine keeps about them.
#[derive(Debug)]
pub struct Lua {
    /// The limits both states run under, from `[lua]`.
    limits: Limits,
    // M3 (notes/m3-layout.md): one field per bone, under its own slot.
    // bn-2zkj: the hook state's handle (`teapot_lua::hook`).
    /// The hook thread and the engine's wait on it (`call.rs`); shared with
    /// the pipeline stage (bn-39op, `stage.rs`).
    hook: Arc<call::HookCaller>,
    // bn-1qnr: the check state's handle (`teapot_lua::check`) and the runner (`runner.rs`).
    /// The check thread (bn-1qnr); empty when the OS refused the thread
    /// (bn-240q: replaceable, `watchdog.rs`).
    check: watchdog::CheckSlot,
    /// What the check state's coroutines wait on (bn-1qnr).
    runner: Arc<runner::Runner>,
    // bn-3vtc: the loaded set and its generation (`loader.rs`).
    /// The scripts running and the load guard (bn-3vtc); shared with the
    /// pipeline stage (bn-39op).
    scripts: Arc<loader::Loader>,
    // bn-2o5i: the trust watcher (`trust.rs`).
    /// The trust watcher's stop flag (bn-2o5i).
    trust: trust::Watch,
    // bn-1s43: `--follow` (`follow.rs`).
    /// The project script files this engine follows (`scripts trust
    /// --follow`), in memory only (bn-1s43).
    follow: Arc<follow::Follow>,
    // bn-30oe: per-script health (`health.rs`).
    /// Per-script counters and the disable after repeated failure (bn-30oe).
    health: Arc<health::Health>,
    // bn-1gbx: `t.store` and `t.scope` (`access.rs`).
    /// `t.store`, `t.scope` and `t.log`, shared by both states (bn-1gbx).
    access: access::Access,
    // bn-6keo: the script commands (`commands.rs`).
    /// The running set's script commands and the job ids (bn-6keo).
    commands: commands::ScriptCommands,
    // bn-pba0: the engine's stop path, which every job registers with.
    /// The stop controller, set by [`Lua::attach`] (bn-pba0).
    stop: std::sync::OnceLock<crate::stop::StopController>,
    // bn-125r: the registry `t.cmd` runs commands in (`ops/cmd.rs`).
    /// Set once after the registry is built (bn-125r).
    cmd: ops::cmd::CmdRegistry,
    // bn-2nel: what the non-stage hooks did (`events.rs`).
    /// Counts of `websocket_message`, `flow_error`, `tls_connect`, `start`
    /// and `stop` calls and failures (bn-2nel).
    events: Arc<events::EventCounters>,
    // bn-240q: the watchdog (`watchdog.rs`).
    /// Finds a stuck state; the replacement count; why Lua is off (bn-240q).
    watch: watchdog::Supervisor,
    // bn-2f2m: hook calls matched again after a reload.
    /// Counted by every hook state's dispatcher, kept across replacements.
    rematched: Arc<std::sync::atomic::AtomicU64>,
    // bn-17me: refused script sends (`refusals.rs`).
    /// The bounded audit record of script sends the pass or scope refused.
    refusals: Arc<refusals::Refusals>,
    // M4 (notes/m4-layout.md): one field per bone, under its own slot.
    // bn-1vwh: what `t.sessions` reads (bound in `attach`, beside `t.store`).
    /// Reads of session VALUES by scripts, counted before each is given
    /// (`ops/sessions.rs`; each is also an audit row).
    session_value_reads: std::sync::atomic::AtomicU64,
    // bn-1jao: the loaded scripts' challenge signatures, for the matcher.
    /// What rebuilds the challenge matcher after each change of the script
    /// set; bound once at start-up (`bind_challenges`, `loader.rs`).
    challenge_signatures: crate::challenge::signatures::Slot,
    // M5 (notes/m5-layout.md): one field per bone, under its own slot.
    // bn-hga0: the passive calls' queue into the check state.

    // bn-gmw9: health per check id and lead rule id (`health.rs`); the
    // passive runner is given it (`Passive::attach_health`) so it asks it
    // before each passive call and quarantines a check failing in a row.
    /// Check and lead-rule quarantine (bn-gmw9), shared with the passive
    /// runner through `attach_health`.
    check_health: Arc<health::CheckHealth>,
}

/// A Lua coroutine submitted under a row-backed parent job. Its result,
/// parent interruption and caller-task drop race through one latch, so the
/// coroutine is cancelled at most once. Dropping it after a normal result
/// does nothing.
pub(crate) struct ParentedJob {
    canceller: Canceller,
    id: JobId,
    closed: Arc<AtomicBool>,
}

impl Drop for ParentedJob {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.canceller.cancel_with(self.id, JobError::Cancelled);
        }
    }
}

impl Lua {
    /// Starts the Lua host with the `[lua]` settings. Called once, at engine
    /// start-up, before the connections.
    #[must_use]
    pub fn start(config: &LuaConfig) -> Self {
        Self::with_watchdog(config, watchdog::Supervisor::start)
    }

    #[cfg(feature = "test-watchdog")]
    pub(crate) fn start_with_manual_watchdog(
        config: &LuaConfig,
        clock: crate::clock::SharedClock,
    ) -> Self {
        Self::with_watchdog(config, move |limits, bound| {
            watchdog::Supervisor::manual(limits, bound, clock)
        })
    }

    fn with_watchdog(
        config: &LuaConfig,
        start: impl FnOnce(&Limits, std::time::Duration) -> watchdog::Supervisor,
    ) -> Self {
        let limits = limits(config);
        // M3 (notes/m3-layout.md): one step per bone, under its own slot.
        // bn-1gbx: the services both states are given (bound in `attach`).
        let access = access::Access::new();
        // bn-30oe: the health record; `t.log` lines are counted in it.
        let health = Arc::new(health::Health::new(config.disable_after));
        access.count_lines_in(Arc::clone(&health));
        // bn-gmw9: check and lead-rule health, the same threshold as the
        // hooks' (`[lua] disable-after-failures`); the passive runner attaches
        // it in `engine.rs`.
        let check_health = Arc::new(health::CheckHealth::new(config.disable_after));
        // bn-2f2m: the re-match count, shared with every hook state.
        let rematched: Arc<std::sync::atomic::AtomicU64> = Arc::default();
        // bn-2zkj: start the hook thread.
        let hook = call::HookCaller::start(
            &limits,
            // bn-3vtc: the loader's dispatcher; scripts arrive with the first load.
            with_access(
                access.engine_access(),
                teapot_lua::loader::hook_setup_counting(
                    teapot_lua::loader::bundled::LIBRARY,
                    Arc::clone(&rematched),
                ),
            ),
        )
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "Lua hooks are off: the hook thread did not start");
            call::HookCaller::unavailable(&limits)
        });
        // bn-1qnr: start the check thread.
        let runner = runner::Runner::new();
        let check = start_check(
            limits,
            Arc::clone(&runner) as Arc<dyn OpRunner>,
            access.engine_access(),
        );
        // bn-1gbx: load `script_store` into memory: in `attach`, which has
        // the project (`access::Access::bind`).
        // bn-3vtc: find, trust-check (bn-2o5i) and load the scripts: after
        // `attach`, in `engine.rs` (`Lua::load_scripts`); the set starts empty.
        // bn-2o5i: start the trust watcher: in `attach`, once the engine's
        // approval store and runtime are there (`trust::watch`).
        let lua = Self {
            limits,
            // M3: the fields above, in the same order.
            // bn-2zkj.
            hook: Arc::new(hook),
            // bn-1qnr.
            check: watchdog::CheckSlot::new(check),
            runner,
            // bn-3vtc.
            scripts: Arc::new(loader::Loader::new()),
            // bn-2o5i.
            trust: trust::Watch::new(),
            // bn-1s43.
            follow: Arc::new(follow::Follow::new()),
            // bn-30oe.
            health,
            // bn-1gbx.
            access,
            // bn-6keo.
            commands: commands::ScriptCommands::new(),
            // bn-pba0.
            stop: std::sync::OnceLock::new(),
            // bn-125r.
            cmd: ops::cmd::CmdRegistry::default(),
            // bn-2nel.
            events: Arc::default(),
            // bn-240q.
            watch: start(&limits, config.check_stuck_after),
            // bn-2f2m.
            rematched,
            // bn-17me: bound to the audit writer in `attach`.
            refusals: Arc::default(),
            // bn-1jao: bound after the registry (`bind_challenges`).
            challenge_signatures: std::sync::OnceLock::new(),
            // bn-1vwh.
            session_value_reads: std::sync::atomic::AtomicU64::new(0),
            // bn-gmw9: check and lead-rule health (M5).
            check_health,
        };
        // bn-240q: watch both states from now on.
        lua.watch_states();
        lua
    }

    /// The limits in force.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The current check state's successful queue admissions, for tests.
    #[cfg(feature = "test-watchdog")]
    #[doc(hidden)]
    #[must_use]
    pub fn check_jobs_sent_for_test(&self) -> Option<usize> {
        self.check.current().map(|host| host.sent_for_test())
    }

    /// Hook calls the hook thread matched again in the current set because
    /// they were planned against a set a reload replaced while they were
    /// queued (`teapot_lua::loader`; bn-3vtc, bn-2f2m). Counted for the
    /// engine's life, across replaced hook states.
    #[must_use]
    pub fn rematched_calls(&self) -> u64 {
        self.rematched.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Stops both states: `stop` hooks run (bounded, bn-2nel), jobs are
    /// cancelled, both threads are joined within 1 s each (about 3 s in all
    /// with the hooks). Called once, in teardown, after the connections are
    /// gone. It blocks its caller: the engine calls it through
    /// [`stop_off_worker`] (bn-2k43).
    pub fn stop(&self) {
        tracing::debug!(
            deadline_ms = self.limits.hook_deadline.as_millis(),
            "stopping the Lua states"
        );
        // M3 (notes/m3-layout.md): one step per bone, under its own slot.
        // bn-240q: no replacement from here on; abandoned threads are never
        // waited on.
        self.watch.stop();
        // bn-2nel: run the `stop` hooks in both states.
        let report = self.run_stop_hooks();
        tracing::debug!(?report, "the scripts' stop hooks");
        // bn-2o5i: stop the trust watcher.
        self.trust.stop();
        // bn-1s43: following ends with the engine.
        self.follow.clear();
        // bn-1qnr: cancel the jobs, stop and join the check thread.
        self.check.stop();
        self.runner.shutdown();
        // bn-2zkj: stop and join the hook thread.
        let stopped = self.hook.stop();
        tracing::debug!(?stopped, "the Lua hook thread");
        // bn-17me: no job sends any more; write the refusals counted.
        self.refusals.stop();
        // bn-1gbx: write the `t.store` changes left, now that no state runs.
        self.access.stop();
    }
}

/// Runs `stop` (a call of [`Lua::stop`]) on its own short-lived thread and
/// waits for it without blocking a runtime worker (bn-2k43).
///
/// `Lua::stop` joins threads and may block for up to about 3 s (stop hooks
/// 1 s, check thread 1 s, hook thread 1 s; a thread stuck in a native call
/// ends `Detached` at its bound). Called on an async worker that would hold
/// the worker for all that time, so the engine's teardown calls this
/// instead. It is the pattern the crate already uses for blocking work: a
/// dedicated thread and a `oneshot` awaited with the context (`allocator`).
///
/// It returns only after `stop` has returned: what runs after it (the
/// capture drain) still sees the Lua states stopped, as with a direct call.
/// If the thread cannot start, or the wait is cancelled, `stop` is run or
/// joined here, on the caller (the old behaviour, same bound).
pub async fn stop_off_worker(cx: &asupersync::Cx, stop: impl FnOnce() + Send + 'static) {
    let (tx, mut rx) = asupersync::channel::oneshot::channel::<()>();
    // The closure moves into the thread; when the thread cannot start it is
    // lost, so it lives in a slot both can take it from.
    let job = Arc::new(std::sync::Mutex::new(Some(stop)));
    let theirs = Arc::clone(&job);
    let spawned = std::thread::Builder::new()
        .name("teapot-lua-stop".to_owned())
        .spawn(move || {
            let taken = theirs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(stop) = taken {
                stop();
            }
            let _ = tx.send_blocking(());
        });
    match spawned {
        Ok(handle) => {
            if rx.recv(cx).await.is_err() {
                // Cancelled, or the thread died: order matters more than
                // the worker, so wait for it here (bounded as `stop` is).
                let _ = handle.join();
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "no thread for the Lua stop: stopping on the caller");
            let taken = job
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(stop) = taken {
                stop();
            }
        }
    }
}

impl Lua {
    /// bn-8gw9: the engine this state is attached to ([`Lua::attach`]), for
    /// work that outlives a command and needs the whole context (a scan
    /// job's task); `None` before the attach or once the engine is gone.
    #[must_use]
    pub fn engine(&self) -> Option<Arc<crate::engine::EngineCtx>> {
        self.runner.engine()
    }

    /// Starts what needs the finished engine: the check state's runner
    /// (bn-1qnr). Called once, after the registry (`engine.rs`).
    pub fn attach(&self, engine: &Arc<crate::engine::EngineCtx>) {
        self.runner.attach(engine, &engine.tasks.0);
        // bn-pba0: jobs register with the engine's stop path from now on.
        let _ = self.stop.set(engine.stop.clone());
        // bn-30oe: `ScriptDisabled` goes out on the engine's bus.
        self.health.bind_bus(engine.bus.clone());
        // bn-30oe: a script health disabled has its `stop` hook run, once.
        let weak = Arc::downgrade(engine);
        self.health.on_disable(move |name| {
            if let Some(engine) = weak.upgrade() {
                engine.lua.stop_script(name);
                // bn-17me: a disabled script's refusals counted are written.
                engine.lua.refusals.flush_all();
            }
        });
        // bn-17me: refused script sends go to the audit log.
        let gate = engine.gate.clone();
        self.refusals.bind(refusals::Sink {
            clock: engine.clock.clone(),
            audit: Arc::new(crate::commands::projects::EngineAudit::new(
                engine.capture.clone(),
            )),
            pass: Arc::new(move || crate::policy_lock::pass_in_force(&gate)),
        });
        // bn-1gbx: `t.store` (read from the project), `t.scope`, `t.log`'s clock.
        self.access.bind(access::Binding {
            clock: engine.clock.clone(),
            scope: engine.scope.clone(),
            rows: stored_values(&engine.project),
            persist: Arc::new(access::WriterPersist(engine.capture.clone())),
        });
        // bn-1vwh: what a hook reads of `t.sessions` (names, no values).
        self.access
            .sessions()
            .bind(engine.sessions.sessions().clone(), engine.clock.clone());
        // bn-2o5i: project scripts are judged by the engine's approval
        // store from the first load on; the trust watcher starts.
        self.attach_trust(engine);
        // bn-240q: stuck states are replaced on the engine's runtime.
        self.spawn_recovery(engine);
    }

    /// Reads of session values by scripts so far (bn-1vwh): one per
    /// `t.sessions.get(name, {values = true})` that gave values, each with
    /// an audit row.
    #[must_use]
    pub fn session_value_reads(&self) -> u64 {
        self.session_value_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Counts one read of session values (bn-1vwh).
    pub(crate) fn count_session_value_read(&self) {
        self.session_value_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The services both states are given (bn-1gbx): tests read the store.
    #[must_use]
    pub const fn access(&self) -> &access::Access {
        &self.access
    }

    /// Queues a job in the check state (bn-6keo, bn-hnd4, bn-3j1u). Its
    /// `done` is called exactly once, also when it is refused (returned
    /// here too: a pass stop is latched, the state is stopping, its queue
    /// is full, or it never started).
    ///
    /// Once attached to an engine, every job is work on the engine's stop
    /// path for its whole life ([`runner::submit`], bn-pba0): `teapot stop`
    /// and the TUI stop key (one handler, `commands/stop.rs`), a pass stop
    /// and the window's self-stop end it, its `done` gets a stopped error
    /// naming the stop's reason, and the stop's report lists it. Before
    /// [`Lua::attach`] there is no engine to stop and the job is queued
    /// as is (tests of the host alone).
    ///
    /// # Errors
    ///
    /// [`JobError::Refused`] (exit 4, the stop's reason and fix) while a
    /// pass stop is latched; [`JobError::Unavailable`] when the check
    /// state refuses it.
    pub fn submit(&self, job: Job) -> Result<(), JobError> {
        self.submit_with_start(job, None)
    }

    /// Queues a Lua job as child work of `parent`, a row-backed engine job.
    /// The Lua coroutine has its own check-state id, but no standalone stop
    /// lifetime: every parent stop cancels it, and only the parent owns the
    /// public terminal reason and audit identity.
    pub(crate) fn submit_in_job(
        &self,
        parent: crate::stop::JobId,
        job: Job,
    ) -> Result<ParentedJob, JobError> {
        let id = job.id;
        let closed = Arc::new(AtomicBool::new(false));
        let finished = Arc::clone(&closed);
        let done = job.done;
        let job = Job {
            done: Box::new(move |result| {
                finished.store(true, Ordering::Release);
                done(result);
            }),
            ..job
        };
        // Keep the canceller for the exact check state that accepted this
        // coroutine. A watchdog replacement must not make task-abort cancel
        // a later state's coincidentally numbered job.
        if let Some(why) = self.lua_off() {
            let error = JobError::Unavailable(why);
            (job.done)(Err(error.clone()));
            return Err(error);
        }
        if let Some(check) = self.check.current() {
            let canceller = check.canceller();
            if let Some(stop) = self.stop.get() {
                runner::submit_in_job(stop, &check, parent, job, Arc::clone(&closed))?;
            } else {
                check.submit(job)?;
            }
            return Ok(ParentedJob {
                canceller,
                id,
                closed,
            });
        }
        let error = JobError::Unavailable(
            "the check state is not running (it did not start, or a fresh one is starting after a stuck one)"
                .to_owned(),
        );
        (job.done)(Err(error.clone()));
        Err(error)
    }

    pub(crate) fn submit_with_start(
        &self,
        job: Job,
        before_start: Option<JobStartFn>,
    ) -> Result<(), JobError> {
        // bn-240q: Lua is off after too many stuck states.
        if let Some(why) = self.lua_off() {
            let error = JobError::Unavailable(why);
            (job.done)(Err(error.clone()));
            return Err(error);
        }
        if let Some(check) = self.check.current() {
            // bn-pba0: on the stop path once attached.
            if let Some(stop) = self.stop.get() {
                return runner::submit_with_start(stop, &check, job, before_start, None, None);
            }
            return check.submit_with_start(job, before_start);
        }
        let error = JobError::Unavailable(
            "the check state is not running (it did not start, or a fresh one is starting after a stuck one)"
                .to_owned(),
        );
        (job.done)(Err(error.clone()));
        Err(error)
    }

    /// Cancels a job of the check state: its coroutine is dropped, its
    /// operations' region is cancelled, its `done` gets
    /// [`JobError::Cancelled`].
    pub fn cancel_job(&self, job: JobId) {
        if let Some(check) = self.check.current() {
            check.cancel(job);
        }
    }

    /// bn-hga0: ends a job of the check state with `error` instead of
    /// [`JobError::Cancelled`] (the passive runner's time budget): a parked
    /// job ends at once, a running one at its next instruction step.
    pub fn cancel_job_with(&self, job: JobId, error: JobError) {
        if let Some(check) = self.check.current() {
            check.canceller().cancel_with(job, error);
        }
    }
}

/// The next id for a job of the check state: unique in the process, so jobs
/// of `scripts run`, `lua eval` and script commands never share one.
#[must_use]
pub fn next_job_id() -> JobId {
    JobId(NEXT_JOB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// The next id for one passive check call (`checks::passive`).
///
/// Its own counter, from a range [`next_job_id`] never reaches. A bundled
/// pack runs tens of calls on every flow; taking those ids from the one job
/// counter made the job numbers a person sees (`crawl start`, `jobs list`)
/// jump by the number of calls the follower happened to have made (bn-3j26).
#[must_use]
pub fn next_call_id() -> JobId {
    JobId(NEXT_CALL_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// Passive call ids start at 2^62: far above any job id, below `i64::MAX`.
static NEXT_CALL_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1 << 62);

/// The one job counter: Lua jobs and the engine's jobs (`crate::jobs`) take
/// their ids here, so job-scoped stops never collide (bn-2ci).
static NEXT_JOB_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// bn-1woy: raises the job counter so the next id is above `stored` (the
/// largest id in the `jobs` table), at engine start-up; never lowers it.
pub fn raise_job_ids_above(stored: u64) {
    NEXT_JOB_ID.fetch_max(
        stored.saturating_add(1),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Starts the check thread with `t` installed as `require("teapot")`.
fn start_check(
    limits: Limits,
    runner: Arc<dyn OpRunner>,
    access: teapot_lua::access::EngineAccess,
) -> Option<CheckHost> {
    // bn-3vtc: `t` plus the script store (`teapot_lua::loader`).
    let loader = teapot_lua::loader::check_setup(teapot_lua::loader::bundled::LIBRARY);
    // bn-6keo: and the names a script command may not take.
    let reserved = commands::reserved();
    // bn-1gbx: and the engine's services (`access.rs`), attached first.
    let setup: teapot_lua::check::Setup = Box::new(move |lua| {
        teapot_lua::access::attach(lua, access);
        loader(lua)?;
        teapot_lua::api::command::set_reserved(lua, reserved);
        Ok(())
    });
    match CheckHost::start(limits, runner, setup) {
        Ok(check) => Some(check),
        Err(e) => {
            tracing::error!(error = %e, "the check state did not start");
            None
        }
    }
}

/// `setup` for the hook state, with the engine's services attached first
/// (bn-1gbx).
fn with_access(
    access: teapot_lua::access::EngineAccess,
    setup: teapot_lua::hook::Setup,
) -> teapot_lua::hook::Setup {
    let wrapped: teapot_lua::hook::Setup = Box::new(move |lua| {
        teapot_lua::access::attach(lua, access);
        setup(lua)
    });
    wrapped
}

/// The `t.store` values of `project`, read once at start (bn-1gbx). A
/// project that cannot be read starts with an empty store, and says so.
fn stored_values(
    project: &teapot_store::project::ProjectDir,
) -> Vec<teapot_store::script_store::Row> {
    let read = teapot_store::open::open_read(project)
        .map_err(|e| e.to_string())
        .and_then(|conn| teapot_store::script_store::load(&conn).map_err(|e| e.to_string()));
    read.unwrap_or_else(|error| {
        tracing::error!(%error, "t.store: the stored values could not be read; scripts start with an empty store");
        Vec::new()
    })
}

/// [`Limits`] from the `[lua]` section; the queue sizes are not settings.
#[must_use]
pub fn limits(config: &LuaConfig) -> Limits {
    Limits {
        hook_deadline: config.hook_deadline,
        hook_instructions: config.hook_instructions,
        memory: usize::try_from(config.memory_bytes).unwrap_or(usize::MAX),
        check_instructions: config.check_instructions,
        ..Limits::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_match_the_config_defaults() {
        assert_eq!(limits(&LuaConfig::default()), Limits::default());
    }

    #[test]
    fn the_host_holds_no_lua_state() {
        // Each state stays on its own thread: the engine's handle must be
        // shareable across async workers (plan 5.4).
        const fn shareable<T: Send + Sync>() {}
        shareable::<Lua>();
    }
}
