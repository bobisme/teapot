//! Loading scripts in the engine (plan 8.3; bn-3vtc).
//!
//! The three directories (bundled, `~/.config/teapot/scripts/`,
//! `.teapot/scripts/` of the project), each project file checked against
//! trust first (`super::trust`, bn-2o5i), then `teapot_lua::loader` loads
//! the set into both states and the new generation is swapped in at once:
//! hooks (with compiled filters) and commands of one script are replaced
//! together. Publishes `EngineEvent::ScriptsChanged` on the bus. `scripts
//! reload` (bn-3j1u) calls this.
//!
//! # A load
//!
//! [`super::Lua::load_scripts`] (start-up) and [`super::Lua::reload_scripts`]
//! (`scripts reload`) run the two phases of `teapot_lua::loader` on the
//! two Lua threads, as work queued behind their calls and jobs, and await
//! the answers on asupersync oneshots (nothing here blocks a worker on a
//! Lua thread):
//!
//! 1. discover, and leave out the project scripts trust does not approve
//!    (`super::trust`, bn-2o5i: such a script overrides nothing, so a user
//!    or bundled script of its name keeps running);
//! 2. prepare in both states at once, await both;
//! 3. decide: a script that loaded in both runs its new revision, one that
//!    failed in either keeps its previous revision (if it had one) in both;
//! 4. commit in both states, await both; the hook state hands back the new
//!    [`HookTable`];
//! 5. swap the engine's [`ScriptSet`] and publish `ScriptsChanged`.
//!
//! The pipeline (bn-39op) matches every hook call in the [`ScriptSet`] it
//! reads at that moment ([`super::Lua::scripts`]); the hook thread runs a
//! call of a replaced set against the current one (`teapot_lua::loader`,
//! "Old or new"), so every flow sees one set: the old or the new.
//!
//! One load runs at a time; a second one is refused at once
//! ([`LoadError::Busy`]).
//!
//! Owner: bn-3vtc; the trust paths (the [`TrustCheck`], untrusted entries,
//! [`ScriptSet::digests`], [`super::Lua::disable_scripts`]), bn-2o5i.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::time::{sleep, timeout};
use teapot_core::dirs::{self, Env};
use teapot_lua::api::on::HookTable;
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::handoff::HookEvent;
use teapot_lua::hook::Refused;
use teapot_lua::loader::{
    self, Answer, Choice, CommitError, Committed, FileOutcome, Places, Planned, Prepared,
    ScriptFile, bundled,
};
use teapot_lua::registrations::Registrations;
use teapot_lua::script::{Digest, Generation, ScriptId, Source};
use teapot_store::project::ProjectDir;

use super::trust::Verdict;
use crate::capture::bus::{EngineEvent, EventBus};
use crate::challenge::signatures;

/// The longest one step of a load may take on a Lua thread (a hang guard:
/// a top level that never returns; WORKER rule 11).
pub const STEP_BOUND: Duration = Duration::from_secs(30);

/// How long to wait before queueing a load step again on a full hook queue.
const BUSY_RETRY: Duration = Duration::from_millis(1);

/// Where the user's and the project's scripts are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptDirs {
    /// `~/.config/teapot/scripts/`; `None` when no home is known.
    pub user: Option<PathBuf>,
    /// `.teapot/scripts/`.
    pub project: Option<PathBuf>,
}

impl ScriptDirs {
    /// The directories of `project` for the user of `env`.
    #[must_use]
    pub fn of(env: &Env, project: &ProjectDir) -> Self {
        Self {
            user: dirs::config_dir(env).ok().map(|d| d.join("scripts")),
            project: Some(project.scripts_dir()),
        }
    }
}

/// Decides whether a project script may run.
///
/// It judges the script as read at discovery (its text and modules:
/// [`ScriptFile::digest`]). Called for project scripts
/// only: bundled and user scripts are trusted as the user's own (lead
/// decision, bn-3pqx). The engine's is `super::trust::ScriptTrust::check`
/// (bn-2o5i): the digest approved for this project at this path.
pub type TrustCheck = Arc<dyn Fn(&ScriptFile) -> Verdict + Send + Sync>;

/// A trust check that trusts no project script, so none runs: the check of
/// a host not attached to an engine (and tests).
#[must_use]
pub fn untrusted() -> TrustCheck {
    Arc::new(|_| Verdict::Untrusted)
}

/// Where one script found by a load stands.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptStatus {
    /// Its new revision runs.
    Loaded,
    /// It failed to load (in either state, or it could not be read).
    Failed {
        /// The error, with the script and line.
        error: ScriptError,
        /// Its previous revision goes on running.
        previous_running: bool,
    },
    /// A project script whose digest is not approved: nothing of it runs,
    /// not even its top level, and it replaces nothing (bn-2o5i).
    Untrusted {
        /// Another revision of this file was trusted: it changed since
        /// (`scripts list`: "changed since trusted").
        changed: bool,
        /// The place of the script of the same name that keeps running and
        /// that this one would replace once trusted.
        would_override: Option<Source>,
    },
    /// A later place has a script of the same name.
    Overridden {
        /// The place of the script that replaced it.
        by: Source,
    },
}

/// One script of a [`ScriptSet`], for `scripts list` (bn-3j1u).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEntry {
    /// Name, place and file.
    pub id: ScriptId,
    /// Where it stands.
    pub status: ScriptStatus,
    /// What it registered: the running revision's (empty when nothing of
    /// it runs).
    pub registrations: Registrations,
}

/// The loaded scripts: what the pipeline matches hooks in and what
/// `scripts list` shows. Replaced whole by each load.
#[derive(Debug, Clone)]
pub struct ScriptSet {
    /// The generation of this set; 0 before the first load.
    pub generation: Generation,
    /// The hooks and their compiled filters (bn-2430): every hook call is
    /// matched here.
    pub table: Arc<HookTable>,
    /// The scripts that run, in load order (`HookRef::script` indexes it).
    pub running: Vec<ScriptId>,
    /// Every script the load found, in load order, then the overridden.
    pub scripts: Vec<ScriptEntry>,
    /// The digest of the revision that runs, for each project script that
    /// runs (bn-2o5i): what the trust watcher compares the files with.
    pub digests: BTreeMap<String, Digest>,
}

impl ScriptSet {
    /// The set before any load: no scripts, no hooks.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            generation: Generation::default(),
            table: Arc::new(HookTable::empty(Generation::default())),
            running: Vec::new(),
            scripts: Vec::new(),
            digests: BTreeMap::new(),
        }
    }

    /// The entry of the script called `name`, if the load found one (the
    /// one that is not overridden).
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&ScriptEntry> {
        self.scripts
            .iter()
            .find(|e| e.id.name == name && !matches!(e.status, ScriptStatus::Overridden { .. }))
    }
}

/// Why a load did not run or did not swap.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// Another load is running.
    #[error("a script load is already running; try again when it ends")]
    Busy,
    /// [`super::Lua::reload_scripts`] before the first
    /// [`super::Lua::load_scripts`].
    #[error("the scripts were never loaded in this engine")]
    NeverLoaded,
    /// The directory scan did not finish (no thread, or it took longer
    /// than [`STEP_BOUND`]).
    #[error("the script directories could not be read in time; try again")]
    Discovery,
    /// A state did not take or finish the commit; the previous set runs.
    #[error("the Lua {state} state did not commit the new scripts: {why}")]
    Commit {
        /// `hook` or `check`.
        state: &'static str,
        /// Why.
        why: String,
    },
}

/// The engine's loader: the current [`ScriptSet`] and the load guard.
pub struct Loader {
    set: Mutex<Arc<ScriptSet>>,
    /// bn-urw5j: `set` has a `websocket_message` hook. Every open WebSocket
    /// asks for each read, without the lock ([`Self::swap`]).
    websocket: AtomicBool,
    dirs: Mutex<Option<ScriptDirs>>,
    trust: Mutex<TrustCheck>,
    loading: AtomicBool,
    /// The project scripts the trust watcher is disabling now (while it
    /// holds the load guard), so a `scripts reload` refused as busy can say
    /// what the load is (bn-slr6). Empty otherwise.
    disabling: Mutex<Vec<String>>,
}

impl fmt::Debug for Loader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loader")
            .field("generation", &self.current().generation)
            .field("loading", &self.loading.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Loader {
    /// No scripts yet; project scripts untrusted until bn-2o5i.
    #[must_use]
    pub fn new() -> Self {
        Self {
            set: Mutex::new(Arc::new(ScriptSet::empty())),
            websocket: AtomicBool::new(false),
            dirs: Mutex::new(None),
            trust: Mutex::new(untrusted()),
            loading: AtomicBool::new(false),
            disabling: Mutex::new(Vec::new()),
        }
    }

    /// The project scripts the trust watcher is disabling right now; empty
    /// when the load that runs (if any) is another kind.
    pub(super) fn disabling(&self) -> Vec<String> {
        self.disabling
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The set running now.
    #[must_use]
    pub fn current(&self) -> Arc<ScriptSet> {
        Arc::clone(&self.set.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts `set` in force. The set is stored first and the flag after it
    /// (`Release`), both under the lock: a relay that reads "yes" (`Acquire`)
    /// and then asks for the set gets this one or a later one, never the one
    /// before. A load answers after this, so what a relay reads after the
    /// answer finds both.
    fn swap(&self, set: Arc<ScriptSet>) {
        let websocket = set.table.wants(HookEvent::WebsocketMessage);
        let mut current = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        *current = set;
        self.websocket.store(websocket, Ordering::Release);
        drop(current);
    }

    /// bn-urw5j: whether a loaded script has a `websocket_message` hook.
    pub(super) fn websocket_wanted(&self) -> bool {
        self.websocket.load(Ordering::Acquire)
    }

    /// The project's scripts directory of the last load, if any.
    pub(super) fn project_dir(&self) -> Option<PathBuf> {
        self.dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|d| d.project.clone())
    }

    /// The trust check in force.
    pub(super) fn trust(&self) -> TrustCheck {
        Arc::clone(&self.trust.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Takes the load guard, or `None` when a load runs.
    fn begin(&self) -> Option<Loading<'_>> {
        if self.loading.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(Loading(&self.loading))
    }
}

impl Default for Loader {
    fn default() -> Self {
        Self::new()
    }
}

/// Clears the load guard when a load ends, however it ends.
struct Loading<'a>(&'a AtomicBool);

impl Drop for Loading<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Holds the names [`Loader::disabling`] reports while the trust watcher
/// disables them, and clears them however the disable ends.
struct Disabling<'a>(&'a Mutex<Vec<String>>);

impl<'a> Disabling<'a> {
    fn new(slot: &'a Mutex<Vec<String>>, names: &[(String, bool)]) -> Self {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) =
            names.iter().map(|(n, _)| n.clone()).collect();
        Self(slot)
    }
}

impl Drop for Disabling<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

impl super::Lua {
    /// The project scripts the trust watcher is disabling at this moment
    /// (a changed file, a withdrawn approval); empty when it is not. A
    /// `scripts reload` refused as busy reads it to say what the load is.
    #[must_use]
    pub fn scripts_being_disabled(&self) -> Vec<String> {
        self.scripts.disabling()
    }

    /// The script set running now: the pipeline matches hook calls in its
    /// [`ScriptSet::table`]; `scripts list` shows its entries.
    #[must_use]
    pub fn scripts(&self) -> Arc<ScriptSet> {
        self.scripts.current()
    }

    /// Replaces the trust check for project scripts (bn-2o5i; tests). Takes
    /// effect at the next load.
    pub fn set_script_trust(&self, trust: TrustCheck) {
        *self
            .scripts
            .trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = trust;
    }

    /// Where the scripts are looked for, once the first load has been
    /// asked for (`scripts run` tells a file inside them from one outside).
    #[must_use]
    pub fn script_dirs(&self) -> Option<ScriptDirs> {
        self.scripts
            .dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The trust check the loader judges project scripts by (bn-2o5i);
    /// `scripts run` asks it before it runs one.
    #[must_use]
    pub fn trust_check(&self) -> TrustCheck {
        self.scripts.trust()
    }

    /// The first load (start-up): remembers `dirs` for later reloads, then
    /// loads as [`Self::reload_scripts`] does.
    ///
    /// # Errors
    ///
    /// [`LoadError`]; script errors are not errors here, they are in the
    /// set's entries.
    pub async fn load_scripts(
        &self,
        cx: &Cx,
        dirs: ScriptDirs,
        bus: Option<&EventBus>,
    ) -> Result<Arc<ScriptSet>, LoadError> {
        *self
            .scripts
            .dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(dirs);
        self.reload_scripts(cx, bus).await
    }

    /// Finds the scripts again, loads them into both states and swaps the
    /// new set in at once (the module doc has the steps). Publishes
    /// `EngineEvent::ScriptsChanged` on `bus` when it swapped. Every
    /// disabled script (by its failures or by the watchdog) loads again.
    ///
    /// # Errors
    ///
    /// [`LoadError::Busy`] at once when a load is running,
    /// [`LoadError::NeverLoaded`] before [`Self::load_scripts`],
    /// [`LoadError::Commit`] when a state did not commit (the previous set
    /// runs on in the engine).
    pub async fn reload_scripts(
        &self,
        cx: &Cx,
        bus: Option<&EventBus>,
    ) -> Result<Arc<ScriptSet>, LoadError> {
        let guard = self.scripts.begin().ok_or(LoadError::Busy)?;
        self.reload_inner(cx, bus, guard, true).await
    }

    /// A reload after a stuck state was replaced (bn-240q): every disabled
    /// script ([`super::health::Health::disabled_names`]: by its failures or
    /// by the watchdog) stays out and keeps its health record, and a script
    /// that fails to load is left out of both states (the fresh state has
    /// no previous revision to keep).
    pub(super) async fn reload_without_disabled(
        &self,
        cx: &Cx,
        bus: Option<&EventBus>,
    ) -> Result<Arc<ScriptSet>, LoadError> {
        let guard = self.scripts.begin().ok_or(LoadError::Busy)?;
        self.reload_inner(cx, bus, guard, false).await
    }

    async fn reload_inner(
        &self,
        cx: &Cx,
        bus: Option<&EventBus>,
        _guard: Loading<'_>,
        // false after a replacement (bn-240q).
        keep_previous: bool,
    ) -> Result<Arc<ScriptSet>, LoadError> {
        let dirs = self
            .scripts
            .dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(LoadError::NeverLoaded)?;
        let trust = self.scripts.trust();
        // 1. What may run: a project script only at a trusted digest, judged
        // on the bytes discovery read, which are the bytes that load. Reads
        // the directories and every file in them: not on an async worker
        // (bn-3j1u).
        let places = Places {
            bundled: bundled::ALL,
            user: dirs.user,
            project: dirs.project,
        };
        let (found, changed) = off_worker(cx, move || {
            let mut changed = HashMap::new();
            let found = loader::discover_opened(
                &places,
                &mut |file| {
                    let verdict = trust(file);
                    changed.insert(file.id.name.clone(), verdict == Verdict::Changed);
                    verdict == Verdict::Trusted
                },
                super::trust::open_nonblocking,
            );
            (found, changed)
        })
        .await
        .ok_or(LoadError::Discovery)?;
        let previous = self.scripts.current();
        let generation = previous.generation.next();
        let untrusted: Vec<(ScriptId, ScriptStatus)> = found
            .untrusted
            .into_iter()
            .map(|u| {
                let status = ScriptStatus::Untrusted {
                    changed: changed.get(&u.id.name).copied().unwrap_or(false),
                    would_override: u.would_override,
                };
                (u.id, status)
            })
            .collect();
        // bn-240q: after a replacement every disabled script stays out.
        let (scripts, left_out) = self.leave_out(found.scripts, keep_previous);
        let files = Arc::new(scripts);

        // 2. Prepare in both states.
        let (hook, check) = self.both(
            |answer| loader::prepare_on_hook(generation, Arc::clone(&files), answer),
            |answer| loader::prepare_on_check(generation, Arc::clone(&files), answer),
        );
        let hook = self.answer(cx, hook).await;
        let check = self.answer(cx, check).await;
        let mut hook = hook.unwrap_or_else(|| no_answer(&files, "hook"));
        let mut check = check.unwrap_or_else(|| no_answer(&files, "check"));
        // bn-1jao: signature clashes fail the script's load (both states).
        self.refuse_signature_clashes([&mut hook, &mut check], &files);

        // 3. Decide.
        // bn-240q: after a replacement no previous revision is kept.
        let running: Vec<String> = (previous.running.iter())
            .filter(|_| keep_previous)
            .map(|id| id.name.clone())
            .collect();
        let (plan, outcomes) = loader::decide(&files, &hook, &check, &running);
        let plan = Arc::new(plan);

        // 4. Commit in both states.
        let (hook, check) = self.both(
            |answer| loader::commit_on_hook(generation, Arc::clone(&plan), answer),
            |answer| loader::commit_on_check(generation, Arc::clone(&plan), answer),
        );
        let hook = committed("hook", self.answer(cx, hook).await)?;
        let check = committed("check", self.answer(cx, check).await)?;
        // bn-2nel: the `start` and `stop` hooks of the swap that failed.
        let counters = self.event_counters();
        for done in [&hook, &check] {
            counters.lifecycle(HookEvent::Stop, done.lifecycle_ran.0, &[]);
            counters.lifecycle(HookEvent::Start, done.lifecycle_ran.1, &[]);
            for (event, error) in &done.lifecycle {
                counters.lifecycle(*event, 0, std::slice::from_ref(error));
            }
        }
        if hook.scripts != check.scripts {
            tracing::error!(hook = ?hook.scripts, check = ?check.scripts, "the two Lua states run different script sets");
        }

        // 5. Swap and tell.
        let digests = running_digests(&files, &plan, &previous);
        let found = (untrusted, found.overridden, found.problems);
        // bn-240q: and each disabled script's entry, which says why.
        let scripts = [entries(&files, outcomes, &previous, found), left_out].concat();
        let set = Arc::new(ScriptSet {
            generation,
            table: hook
                .table
                .unwrap_or_else(|| Arc::new(HookTable::empty(generation))),
            scripts,
            running: hook.scripts,
            digests,
        });
        self.scripts.swap(Arc::clone(&set));
        // bn-1jao: the matcher without what the scripts that left declared.
        self.sync_challenges(&set);
        // bn-30oe: new counters for the new set; a disabled script runs again
        // (bn-240q: not after a replacement, which keeps every record).
        self.count_anew(&set, keep_previous);
        // bn-17me: the refusals counted under the old set are written.
        self.refusals.flush_all();
        log_set(&set);
        if let Some(bus) = bus {
            bus.publish_engine(EngineEvent::ScriptsChanged {
                generation: generation.0,
            });
        }
        Ok(set)
    }

    /// The files to load, and the entries of those left out: none for a
    /// reload, every disabled script after a replacement (bn-240q).
    fn leave_out(
        &self,
        found: Vec<ScriptFile>,
        keep_previous: bool,
    ) -> (Vec<ScriptFile>, Vec<ScriptEntry>) {
        let disabled = if keep_previous {
            Vec::new()
        } else {
            self.health.disabled_names()
        };
        leave_out(found, &disabled, &self.health)
    }

    /// The health counters of `set`: new after a reload, kept (with every
    /// disabled script's record) after a replacement (bn-240q).
    fn count_anew(&self, set: &ScriptSet, keep_previous: bool) {
        let names = set.running.iter().map(|id| id.name.as_str());
        if keep_previous {
            self.health.reset(set.generation, names);
            // bn-gmw9: a person's reload lifts every check/lead-rule
            // quarantine and zeroes its counters; a replacement (bn-240q)
            // keeps them, as it keeps the hook records.
            self.check_health.reset();
        } else {
            self.health.replace(set.generation, names);
        }
        // bn-2eis: the new set's switches, as the record says.
        self.health.adopt(&set.table, keep_previous);
    }

    /// Queues one step on both threads; the receivers of their answers
    /// (`None` for a state that did not take it).
    fn both<T: Send + 'static>(
        &self,
        on_hook: impl FnOnce(Answer<T>) -> teapot_lua::hook::Work,
        on_check: impl FnOnce(Answer<T>) -> teapot_lua::check::Work,
    ) -> (Pending<T>, Pending<T>) {
        let (htx, hrx) = oneshot::channel::<T>();
        let hook = Pending::Hook(
            on_hook(Box::new(move |v| {
                let _ = htx.send_blocking(v);
            })),
            hrx,
        );
        let (ctx, crx) = oneshot::channel::<T>();
        let work = on_check(Box::new(move |v| {
            let _ = ctx.send_blocking(v);
        }));
        let check = match self.check.current() {
            Some(host) if host.run(work).is_ok() => Pending::Queued(crx),
            _ => Pending::Refused,
        };
        tracing::trace!("a script load step queued");
        (hook, check)
    }

    /// Waits for one state's answer, at most [`STEP_BOUND`] (the hook queue
    /// may first be full: the step is queued again until it fits).
    async fn answer<T>(&self, cx: &Cx, pending: Pending<T>) -> Option<T> {
        let began = cx.now();
        let mut rx = match pending {
            Pending::Refused => return None,
            Pending::Queued(rx) => rx,
            Pending::Hook(mut work, rx) => loop {
                match self.hook.try_run(work) {
                    Ok(()) => break rx,
                    Err((Refused::Stopped, _)) => return None,
                    Err((Refused::Busy, back)) => {
                        if Duration::from_nanos(cx.now().duration_since(began)) >= STEP_BOUND {
                            tracing::warn!(
                                "the hook queue stayed full; the script load step was not queued"
                            );
                            return None;
                        }
                        work = back;
                        sleep(cx.now(), BUSY_RETRY).await;
                    }
                }
            },
        };
        match timeout(cx.now(), STEP_BOUND, rx.recv(cx)).await {
            Ok(Ok(value)) => Some(value),
            Ok(Err(_)) => None,
            Err(_) => {
                tracing::warn!(
                    bound_s = STEP_BOUND.as_secs(),
                    "a script load step did not finish in time"
                );
                None
            }
        }
    }
}

impl super::Lua {
    /// bn-1jao: binds the challenge matcher and the config's signatures, and
    /// puts the bundled-plus-config matcher in force. Called once, before
    /// the first load; every later change of the script set rebuilds the
    /// matcher ([`Self::sync_challenges`]).
    ///
    /// # Errors
    ///
    /// [`signatures::BuildError`] when the config's signatures do not build.
    pub fn bind_challenges(
        &self,
        challenges: crate::challenge::Challenges,
        config: Vec<teapot_core::challenge::Signature>,
    ) -> Result<(), signatures::BuildError> {
        let binding = signatures::Binding::new(challenges, config)?;
        let _ = self.challenge_signatures.set(binding);
        Ok(())
    }

    /// bn-1jao: rebuilds the challenge matcher from the config and the
    /// signatures of the scripts that run in `set`. A failure leaves the
    /// previous matcher in force (logged). Nothing before `bind_challenges`.
    fn sync_challenges(&self, set: &ScriptSet) {
        if let Some(binding) = self.challenge_signatures.get() {
            let _ = binding.rebuild(set);
        }
    }

    /// bn-1jao: fails the scripts whose signatures clash with the config or
    /// the total limit, in a state's answer.
    fn refuse_signature_clashes(&self, answers: [&mut Prepared; 2], files: &[ScriptFile]) {
        if let Some(binding) = self.challenge_signatures.get() {
            let names: Vec<String> = files.iter().map(|f| f.id.name.clone()).collect();
            for prepared in answers {
                signatures::refuse_clashes(prepared, &names, binding.config());
            }
        }
    }

    /// Stops the project scripts called `names` at once, without loading
    /// anything: a new generation of the running set without them, swapped
    /// in both states as a load is (the trust watcher, bn-2o5i: a running
    /// script changed on disk or lost its approval). Their entries become
    /// [`ScriptStatus::Untrusted`]; `EngineEvent::ScriptDisabled` for each,
    /// then `ScriptsChanged`, on `bus`.
    ///
    /// # Errors
    ///
    /// [`LoadError::Busy`] when a load runs (try again; the load itself
    /// leaves out what trust does not approve), [`LoadError::Commit`] as for
    /// a load.
    pub async fn disable_scripts(
        &self,
        cx: &Cx,
        names: &[(String, bool)],
        bus: Option<&EventBus>,
    ) -> Result<Arc<ScriptSet>, LoadError> {
        let _guard = self.scripts.begin().ok_or(LoadError::Busy)?;
        // Dropped before `_guard` (declared after it).
        let _disabling = Disabling::new(&self.scripts.disabling, names);
        let previous = self.scripts.current();
        // bn-2eis: off at once on the hook thread, for the calls already
        // queued and those queued while the swap below waits its turn (the
        // new set leaves them out; a failed swap leaves them off until the
        // next try or load).
        for (name, _) in names {
            previous.table.switch_off(name);
        }
        let generation = previous.generation.next();
        let off = |name: &str| names.iter().any(|(n, _)| n == name);
        let none = Arc::new(Vec::new());
        let (hook, check) = self.both(
            |answer| loader::prepare_on_hook(generation, Arc::clone(&none), answer),
            |answer| loader::prepare_on_check(generation, Arc::clone(&none), answer),
        );
        let _ = self.answer(cx, hook).await;
        let _ = self.answer(cx, check).await;
        let plan: Arc<Vec<Planned>> = Arc::new(
            previous
                .running
                .iter()
                .filter(|id| !off(&id.name))
                .map(|id| Planned {
                    name: id.name.clone(),
                    choice: Choice::Keep,
                })
                .collect(),
        );
        let (hook, check) = self.both(
            |answer| loader::commit_on_hook(generation, Arc::clone(&plan), answer),
            |answer| loader::commit_on_check(generation, Arc::clone(&plan), answer),
        );
        let hook = committed("hook", self.answer(cx, hook).await)?;
        let check = committed("check", self.answer(cx, check).await)?;
        if hook.scripts != check.scripts {
            tracing::error!(hook = ?hook.scripts, check = ?check.scripts, "the two Lua states run different script sets");
        }
        let scripts = previous
            .scripts
            .iter()
            .map(|e| {
                let disabled = names.iter().find(|(n, _)| {
                    *n == e.id.name
                        && e.id.source.needs_trust()
                        && !matches!(e.status, ScriptStatus::Overridden { .. })
                });
                disabled.map_or_else(
                    || e.clone(),
                    |(_, changed)| ScriptEntry {
                        id: e.id.clone(),
                        status: ScriptStatus::Untrusted {
                            changed: *changed,
                            would_override: None,
                        },
                        registrations: Registrations::default(),
                    },
                )
            })
            .collect();
        let set = Arc::new(ScriptSet {
            generation,
            table: hook
                .table
                .unwrap_or_else(|| Arc::new(HookTable::empty(generation))),
            running: hook.scripts,
            scripts,
            digests: previous
                .digests
                .iter()
                .filter(|(n, _)| !off(n))
                .map(|(n, d)| (n.clone(), *d))
                .collect(),
        });
        self.scripts.swap(Arc::clone(&set));
        // bn-1jao: a disabled script's signatures leave the matcher.
        self.sync_challenges(&set);
        // bn-30oe: the other scripts keep their counters in the new generation.
        self.health
            .carry(generation, set.running.iter().map(|id| id.name.as_str()));
        self.health.adopt(&set.table, false);
        // bn-17me: the disabled scripts' refusals counted are written.
        self.refusals.flush_all();
        for (name, changed) in names {
            let reason = super::trust::untrusted_message(name, *changed);
            tracing::warn!(script = %name.escape_debug(), "a running project script was disabled: {reason}");
            if let Some(bus) = bus {
                bus.publish_engine(EngineEvent::ScriptDisabled {
                    script: name.clone(),
                    reason,
                });
            }
        }
        if let Some(bus) = bus {
            bus.publish_engine(EngineEvent::ScriptsChanged {
                generation: generation.0,
            });
        }
        Ok(set)
    }
}

/// Runs `work` on a thread of its own and awaits its answer.
///
/// For file system work that must not hold an async worker. Waits at most
/// [`STEP_BOUND`]; `None` when no thread could be made or the work took longer (its thread
/// finishes alone).
pub async fn off_worker<T: Send + 'static>(
    cx: &Cx,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, mut rx) = oneshot::channel::<T>();
    std::thread::Builder::new()
        .name("teapot-scripts-fs".to_owned())
        .spawn(move || {
            let _ = tx.send_blocking(work());
        })
        .ok()?;
    match timeout(cx.now(), STEP_BOUND, rx.recv(cx)).await {
        Ok(Ok(value)) => Some(value),
        _ => None,
    }
}

/// The digest of the revision each project script of `plan` runs: the one
/// just read ([`Choice::New`]) or the one that ran before ([`Choice::Keep`]).
fn running_digests(
    files: &[ScriptFile],
    plan: &[Planned],
    previous: &ScriptSet,
) -> BTreeMap<String, Digest> {
    plan.iter()
        .filter_map(|p| {
            let digest = match p.choice {
                Choice::New => files
                    .iter()
                    .find(|f| f.id.name == p.name && f.id.source.needs_trust())
                    .map(ScriptFile::digest),
                Choice::Keep => previous.digests.get(&p.name).copied(),
            }?;
            Some((p.name.clone(), digest))
        })
        .collect()
}

/// `found` without the `disabled` scripts (bn-240q: a load after a
/// replacement), and their entries: kind `disabled`, with the reason
/// `health` gives (`scripts list` shows them as state `disabled`).
fn leave_out(
    found: Vec<ScriptFile>,
    disabled: &[String],
    health: &super::health::Health,
) -> (Vec<ScriptFile>, Vec<ScriptEntry>) {
    let (scripts, left_out): (Vec<ScriptFile>, Vec<ScriptFile>) = found
        .into_iter()
        .partition(|f| !disabled.contains(&f.id.name));
    let entries = left_out
        .into_iter()
        .map(|file| {
            let reason = health
                .disabled(&file.id.name)
                .map_or_else(|| "disabled".to_owned(), |d| d.reason);
            ScriptEntry {
                status: ScriptStatus::Failed {
                    error: ScriptError::new(file.id.name.clone(), ErrorKind::Disabled, reason),
                    previous_running: false,
                },
                id: file.id,
                registrations: Registrations::default(),
            }
        })
        .collect();
    (scripts, entries)
}

/// A queued (or not yet queued) load step.
enum Pending<T> {
    /// For the hook thread, queued when awaited (its queue is bounded).
    Hook(teapot_lua::hook::Work, oneshot::Receiver<T>),
    /// Queued on the check thread.
    Queued(oneshot::Receiver<T>),
    /// The state is not running.
    Refused,
}

/// Every file failed: `state` did not answer.
fn no_answer(files: &[ScriptFile], state: &str) -> Prepared {
    files
        .iter()
        .map(|f| {
            Err(ScriptError::new(
                f.id.name.clone(),
                ErrorKind::Stopped,
                format!("the Lua {state} state did not load it (not running, or it took longer than {} s)", STEP_BOUND.as_secs()),
            ))
        })
        .collect()
}

fn committed(
    state: &'static str,
    answer: Option<Result<Committed, CommitError>>,
) -> Result<Committed, LoadError> {
    match answer {
        Some(Ok(c)) => Ok(c),
        Some(Err(e)) => Err(LoadError::Commit {
            state,
            why: e.to_string(),
        }),
        None => Err(LoadError::Commit {
            state,
            why: "it is not running or did not answer in time".to_owned(),
        }),
    }
}

/// The scripts a discovery found that do not load: the untrusted, the
/// overridden and the unreadable.
type Others = (
    Vec<(ScriptId, ScriptStatus)>,
    Vec<ScriptId>,
    Vec<(ScriptId, ScriptError)>,
);

/// The entries of a new set: each loaded file, then the untrusted, the
/// unreadable and the overridden.
fn entries(
    files: &[ScriptFile],
    outcomes: Vec<FileOutcome>,
    previous: &ScriptSet,
    (untrusted, overridden, problems): Others,
) -> Vec<ScriptEntry> {
    let mut out = Vec::with_capacity(files.len() + untrusted.len() + overridden.len());
    for (file, outcome) in files.iter().zip(outcomes) {
        let (status, registrations) = match outcome {
            FileOutcome::Loaded(r) => (ScriptStatus::Loaded, r),
            FileOutcome::Failed { error, kept } => {
                // The previous revision's registrations, which still run.
                let registrations = if kept {
                    previous
                        .entry(&file.id.name)
                        .map_or_else(Registrations::default, |e| e.registrations.clone())
                } else {
                    Registrations::default()
                };
                (
                    ScriptStatus::Failed {
                        error,
                        previous_running: kept,
                    },
                    registrations,
                )
            }
        };
        out.push(ScriptEntry {
            id: file.id.clone(),
            status,
            registrations,
        });
    }
    for (id, status) in untrusted {
        out.push(ScriptEntry {
            id,
            status,
            registrations: Registrations::default(),
        });
    }
    for (id, error) in problems {
        out.push(ScriptEntry {
            id,
            status: ScriptStatus::Failed {
                error,
                previous_running: false,
            },
            registrations: Registrations::default(),
        });
    }
    for id in overridden {
        let by = out
            .iter()
            .find(|e| e.id.name == id.name)
            .map_or(Source::Project, |e| e.id.source);
        out.push(ScriptEntry {
            id,
            status: ScriptStatus::Overridden { by },
            registrations: Registrations::default(),
        });
    }
    out
}

fn log_set(set: &ScriptSet) {
    for e in &set.scripts {
        match &e.status {
            ScriptStatus::Failed {
                error,
                previous_running,
            } => tracing::warn!(
                script = %e.id,
                file = ?e.id.path,
                line = error.line,
                kind = %error.kind,
                previous_running,
                "a script did not load: {}",
                error.message.escape_debug()
            ),
            ScriptStatus::Untrusted { changed, .. } => tracing::info!(
                script = %e.id.name.escape_debug(),
                file = ?e.id.path,
                "a project script does not run: {}",
                super::trust::untrusted_message(&e.id.name, *changed)
            ),
            ScriptStatus::Loaded | ScriptStatus::Overridden { .. } => {}
        }
    }
    tracing::info!(
        generation = set.generation.0,
        running = set.running.len(),
        hooks = set.table.len(),
        "scripts loaded"
    );
}
