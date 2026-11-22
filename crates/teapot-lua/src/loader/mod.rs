//! Script discovery and the atomic load into both states (plan 8.3;
//! bn-3vtc).
//!
//! Finds scripts in load order (bundled, then `~/.config/teapot/scripts/`,
//! then `.teapot/scripts/`; a later file of the same name overrides:
//! [`discover`]), runs each file's top level in both states inside its own
//! `_ENV` (`require("teapot")` gives `t`), collects its
//! [`crate::registrations::Registrations`], and swaps the whole set in as
//! one new [`crate::script::Generation`]. A load error in either state
//! leaves that script out of both and keeps its previous revision. The
//! standard library stays whole (scripts are trusted code, plan 8); only C
//! module loading is off (`package.cpath` empty, no `package.loadlib`).
//! Which project files may load at all is decided by the engine before a
//! file reaches here (bn-2o5i).
//!
//! # Two phases
//!
//! A load is two steps on each state's own thread (the engine sends them as
//! [`crate::hook::Work`] and [`crate::check::Work`], `engine/lua/loader.rs`):
//!
//! 1. [`prepare`]: every file's top level runs in a fresh environment; what
//!    it registered is kept aside (staged), nothing that runs changes. The
//!    answer is one `Result` per file.
//! 2. [`commit`]: with both states' answers, [`decide`] picks for each
//!    script the new revision (it loaded in both), the previous one (it
//!    failed in either and had one), or nothing. The plan goes to both
//!    states, which swap their set at once. The hook state builds a new
//!    dispatcher and a new [`HookTable`] (bn-2430) for the generation, and
//!    the engine swaps its table after both commits returned.
//!
//! # Old or new, never neither or both
//!
//! A hook call names the generation it was matched in. The hook state keeps
//! one dispatcher, the current generation's ([`SetDispatch`]); a call
//! matched in another generation (it was queued across a commit) is matched
//! again against the current table on the hook thread and runs the current
//! hooks. So a call runs the hooks of exactly one set: the one it was
//! matched in, or the one that replaced it.
//!
//! # `start` and `stop` (bn-2nel)
//!
//! A script's `start` hooks run when its revision becomes live, in each
//! state, during [`commit`] (after the swap); its `stop` hooks run when that
//! revision leaves: replaced by a new revision or dropped by a reload (in
//! [`commit`], before the swap), stopped alone ([`stop_scripts`]: a script
//! disabled by trust or health), or at engine stop ([`stop_scripts`] of
//! every script). Each revision is started once and stopped at most once,
//! whichever comes first, so across reloads every generation's revision of
//! a script runs `start` and `stop` exactly once in each state. A revision
//! kept because its new one failed to load is neither stopped nor started
//! again.
//!
//! Both are called with one table, `{ role = "hook" }` or `{ role =
//! "check" }`, outside any coroutine (a waiting call raises), under the
//! state's instruction budget (a fresh one per hook, as for a top level),
//! with `t.store` and `t.log` acting for the script. A failure is reported
//! ([`Committed::lifecycle`], [`Stopped::failed`]) and changes nothing
//! else: the script stays loaded. How long they may take in all at engine
//! stop is bounded by the engine (`engine/lua/events.rs`).
//!
//! # A script's environment
//!
//! Each script's top level runs with its own `_ENV`, a table whose reads
//! fall back to the state's globals (`__index = _G`): globals a script
//! defines are its own, and the standard library is shared. `_G` itself is
//! the state's global table, so a script that writes `_G.x` shares `x` on
//! purpose. `require` in a script is its own:
//!
//! - `require("teapot")`, and any name already in `package.loaded` (the
//!   standard library), give that;
//! - otherwise `<the script's directory>/<a/b>.lua` for `require("a.b")`,
//!   then the bundled library ([`bundled::LIBRARY`]). A module runs once per
//!   script, in its own environment, and is cached for that script.
//! - a project script's modules were read with it at discovery
//!   ([`ScriptFile::modules`], bn-2o5i): its `require` takes them from
//!   memory, never from disk, so what trust hashed is what runs, even for a
//!   `require` inside a hook long after the load.
//!
//! The state's own `require` finds nothing on disk (`package.path` and
//! `package.cpath` are empty) and no C loader is left.
//!
//! # Top level
//!
//! A top level runs outside any coroutine: a waiting call there raises
//! [`crate::error::OUTSIDE_COROUTINE`] in the check state (the wrappers of
//! [`crate::check::yielding`]) and [`crate::error::NOT_IN_HOOK`] in the hook
//! state; a bare `coroutine.yield` fails the load with the same
//! [`crate::error::OUTSIDE_COROUTINE`] text. Each top level gets a fresh
//! instruction budget in both states (bn-2zqg, bn-3tp9: the per-call and
//! the per-resume limit); one that runs past it fails its load with
//! [`ErrorKind::InstructionLimit`] (bn-16am).
//!
//! Owner: bn-3vtc (this directory: `discover.rs`, `bundled.rs`, and the
//! bundled scripts in `crates/teapot-lua/bundled/`).

pub mod bundled;
pub mod discover;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mlua::chunk::ChunkMode;
use mlua::{Function, Lua, Table, Value};

use self::bundled::Bundled;
pub use self::discover::{
    Discovered, Modules, Opener, Places, ScriptFile, UntrustedFile, discover, discover_opened,
    discover_trusted, open_plain,
};
use crate::api::Role;
use crate::api::on::{self, Collected, HookTable, ScriptDispatch, ScriptHooks};
use crate::error::{ErrorKind, ScriptError, outside_coroutine};
use crate::handoff::{FlowChange, HookCall, HookEvent};
use crate::hook::{Dispatch, HookFailure};
use crate::limits::TopLevel;
use crate::registrations::Registrations;
use crate::script::{Generation, ScriptId};

/// What one state answered for each file of a [`prepare`], in file order.
pub type Prepared = Vec<Result<Registrations, ScriptError>>;

/// Which revision of a script a committed set runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// The revision just prepared: it loaded in both states.
    New,
    /// The revision of the set being replaced: the new one failed.
    Keep,
}

/// One script of a [`decide`]d set, in load order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The script's name.
    pub name: String,
    /// Which revision.
    pub choice: Choice,
}

/// How the load of one file ended, both states taken together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// It loaded in both states and runs: what it registered (hooks from
    /// the hook state, commands from the check state).
    Loaded(Registrations),
    /// It failed in one state or both: the first error (hook state first).
    /// `kept` is true when its previous revision goes on running.
    Failed {
        /// What went wrong, with the line when Lua knew it.
        error: ScriptError,
        /// The previous revision runs instead.
        kept: bool,
    },
}

/// What a [`commit`] gives back.
#[derive(Debug)]
pub struct Committed {
    /// The generation now running.
    pub generation: Generation,
    /// The hook state's table of the new set (`None` from the check state).
    pub table: Option<Arc<HookTable>>,
    /// The scripts now loaded, in load order (`HookRef::script` indexes
    /// this).
    pub scripts: Vec<ScriptId>,
    /// bn-2nel: the `start` and `stop` hooks of this commit that failed
    /// (the scripts stay loaded), with which of the two.
    pub lifecycle: Vec<(HookEvent, ScriptError)>,
    /// bn-2nel: how many `stop` and `start` hooks this commit ran, in that
    /// order.
    pub lifecycle_ran: (usize, usize),
}

/// What a [`stop_scripts`] ran (bn-2nel).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stopped {
    /// The scripts whose `stop` hooks ran (or that had none), in load order.
    pub scripts: Vec<String>,
    /// The `stop` hooks that failed.
    pub failed: Vec<ScriptError>,
    /// How many `stop` hooks ran.
    pub ran: usize,
}

/// Why a [`commit`] did not swap anything.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CommitError {
    /// The state was not made by [`hook_setup`] or [`check_setup`].
    #[error("this Lua state was not set up for scripts")]
    NotSetUp,
    /// No [`prepare`] of this generation came before (another load
    /// replaced it).
    #[error("nothing was prepared for script generation {0}")]
    NotPrepared(u64),
}

/// A [`crate::hook::Setup`] for the engine's hook state: `t` as
/// `require("teapot")`, C loading off, and the dispatcher of the loaded set
/// (empty until the first [`commit`]).
pub fn hook_setup(library: &'static [Bundled]) -> crate::hook::Setup {
    hook_setup_counting(library, Arc::default())
}

/// [`hook_setup`] whose dispatcher counts its re-matched calls.
///
/// Each call matched again in the current set (a call queued across a
/// reload, see the module doc) adds one to `rematched` (bn-2f2m). The
/// engine keeps one counter across replaced states.
pub fn hook_setup_counting(
    library: &'static [Bundled],
    rematched: Arc<AtomicU64>,
) -> crate::hook::Setup {
    Box::new(move |lua| {
        let t = crate::api::module(lua, Role::Hook)?;
        loaded(lua)?.set("teapot", t)?;
        harden(lua)?;
        let active = Rc::new(RefCell::new(None));
        lua.set_app_data(Store::new(Role::Hook, library, Some(Rc::clone(&active))));
        Ok(Box::new(SetDispatch { active, rematched }) as Box<dyn Dispatch>)
    })
}

/// A [`crate::check::Setup`] for the engine's check state:
/// [`crate::check::install_module`], C loading off, and the script store.
pub fn check_setup(library: &'static [Bundled]) -> crate::check::Setup {
    Box::new(move |lua| {
        crate::check::install_module()(lua)?;
        harden(lua)?;
        lua.set_app_data(Store::new(Role::Check, library, None));
        Ok(())
    })
}

/// Runs the top level of each of `files` in `lua`, each in its own
/// environment, and stages what they registered.
///
/// The stage is for [`commit`] of `generation`. `top` gives each top level a
/// fresh instruction budget and fails a file whose top level ran past it
/// (bn-16am: also when it caught the limit error). Nothing that runs now
/// changes; a second prepare replaces the first.
#[must_use]
pub fn prepare(
    lua: &Lua,
    generation: Generation,
    files: &[ScriptFile],
    top: &dyn TopLevel,
) -> Prepared {
    let Some(mut store) = lua.remove_app_data::<Store>() else {
        return files
            .iter()
            .map(|f| {
                Err(ScriptError::new(
                    f.id.name.clone(),
                    ErrorKind::Load,
                    CommitError::NotSetUp.to_string(),
                ))
            })
            .collect();
    };
    let mut staged = HashMap::with_capacity(files.len());
    // bn-6keo: a command name belongs to the first script that registers it.
    let mut commands: HashMap<String, String> = HashMap::new();
    // bn-1jao: so is a challenge signature id.
    let mut signatures: HashMap<String, String> = HashMap::new();
    // bn-2324: check (and lead rule) ids, one namespace per load.
    let mut rule_ids = crate::api::check::RuleIds::new();
    let answers = files
        .iter()
        .map(|file| {
            // bn-240q: the watchdog names the script whose top level runs.
            top.running(Some(&file.id.name));
            top.begin(lua);
            let loaded = load_one(lua, store.library, file);
            let overran = top.overran(lua, &file.id.name);
            top.running(None);
            if let Some(overran) = overran {
                return Err(overran);
            }
            let instance = loaded?;
            claim_commands(&mut commands, &file.id.name, &instance.registrations)?;
            claim_signatures(&mut signatures, &file.id.name, &instance.registrations)?;
            rule_ids.claim(&file.id, &instance.registrations)?;
            let registrations = instance.registrations.clone();
            staged.insert(file.id.name.clone(), instance);
            Ok(registrations)
        })
        .collect();
    store.staged = Some((generation, staged));
    lua.set_app_data(store);
    answers
}

/// Swaps in the set `plan` names as `generation`.
///
/// Each script runs its prepared revision ([`Choice::New`]) or the running
/// one ([`Choice::Keep`]). The hook state builds the new dispatcher and table; scripts not in `plan`
/// are dropped.
///
/// # Errors
///
/// [`CommitError`]: the state was not set up, or nothing of `generation`
/// was prepared. The running set is unchanged.
pub fn commit(
    lua: &Lua,
    generation: Generation,
    plan: &[Planned],
) -> Result<Committed, CommitError> {
    commit_with(lua, generation, plan, &|| {})
}

/// [`commit`], with `top` giving each `start` and `stop` hook a fresh
/// instruction budget and reporting an overrun (bn-2nel).
///
/// # Errors
///
/// As [`commit`].
pub fn commit_with(
    lua: &Lua,
    generation: Generation,
    plan: &[Planned],
    top: &dyn TopLevel,
) -> Result<Committed, CommitError> {
    let mut store = lua
        .remove_app_data::<Store>()
        .ok_or(CommitError::NotSetUp)?;
    let committed = store.commit(lua, generation, plan, top);
    lua.set_app_data(store);
    committed
}

/// bn-2nel: runs the `stop` hooks of the running scripts called `names`.
///
/// `None` is every running script. Each revision stops at most once: a
/// script disabled while running (trust, health), or every script at engine
/// stop. The scripts stay in the set; a later [`commit`] does not stop them
/// again.
#[must_use]
pub fn stop_scripts(lua: &Lua, names: Option<&[String]>, top: &dyn TopLevel) -> Stopped {
    let Some(mut store) = lua.remove_app_data::<Store>() else {
        return Stopped::default();
    };
    let role = store.role;
    let mut stopped = Stopped::default();
    for instance in &mut store.current {
        let wanted = names.is_none_or(|n| n.contains(&instance.id.name));
        if wanted && !instance.stopped {
            instance.stopped = true;
            let (ran, failed) = lifecycle(lua, role, instance, HookEvent::Stop, top);
            stopped.ran += ran;
            stopped.failed.extend(failed);
            stopped.scripts.push(instance.id.name.clone());
        }
    }
    lua.set_app_data(store);
    stopped
}

/// [`stop_scripts`] as hook-thread work.
pub fn stop_on_hook(names: Option<Vec<String>>, answer: Answer<Stopped>) -> crate::hook::Work {
    Box::new(move |lua, top| answer(stop_scripts(lua, names.as_deref(), top)))
}

/// [`stop_scripts`] as check-thread work.
pub fn stop_on_check(names: Option<Vec<String>>, answer: Answer<Stopped>) -> crate::check::Work {
    Box::new(move |lua, top| answer(stop_scripts(lua, names.as_deref(), top)))
}

/// Runs the `start` or `stop` hooks of `instance` in a state of `role`, in
/// registration order (module doc); the failures.
fn lifecycle(
    lua: &Lua,
    role: Role,
    instance: &Instance,
    event: HookEvent,
    top: &dyn TopLevel,
) -> (usize, Vec<ScriptError>) {
    let name = instance.id.name.as_str();
    let mut failed = Vec::new();
    let mut ran_hooks = 0;
    for collected in &instance.hooks.hooks {
        let Some(function) = collected.function.as_ref() else {
            continue;
        };
        if collected.reg.event != event {
            continue;
        }
        // bn-1gbx: `t.store` and `t.log` act for this script.
        match role {
            Role::Check => crate::check::set_current_script(lua, Some(name.to_owned())),
            _ => crate::api::store::running_hook(lua, name),
        }
        top.begin(lua);
        ran_hooks += 1;
        let ran = lua.create_table().and_then(|info| {
            info.set("role", role.as_str())?;
            function.call::<()>(info)
        });
        let overran = top.overran(lua, name);
        if role == Role::Check {
            crate::check::set_current_script(lua, None);
        }
        let error = overran.or_else(|| {
            ran.err().map(|e| match role {
                Role::Check => crate::check::script_error(name, &e),
                _ => crate::hook::script_error(name, &e),
            })
        });
        if let Some(mut error) = error {
            if error.line.is_none() {
                error.line = collected.reg.line;
            }
            tracing::warn!(script = name, %event, role = role.as_str(), %error, "a script's lifecycle hook failed");
            failed.push(error);
        }
    }
    (ran_hooks, failed)
}

/// Picks the set to commit from both states' answers to one [`prepare`] of
/// `files`.
///
/// A script that loaded in both runs its new revision; one that
/// failed in either runs its previous revision when `running` has it (the
/// names of the set being replaced), else not at all.
///
/// A missing answer (a state that did not answer for every file) counts as
/// a failure of that file.
#[must_use]
pub fn decide(
    files: &[ScriptFile],
    hook: &Prepared,
    check: &Prepared,
    running: &[String],
) -> (Vec<Planned>, Vec<FileOutcome>) {
    let mut plan = Vec::with_capacity(files.len());
    let mut outcomes = Vec::with_capacity(files.len());
    for (at, file) in files.iter().enumerate() {
        let name = &file.id.name;
        let missing = || {
            Err(ScriptError::new(
                name.clone(),
                ErrorKind::Stopped,
                "the Lua state did not answer for this script",
            ))
        };
        let h = hook.get(at).cloned().unwrap_or_else(missing);
        let c = check.get(at).cloned().unwrap_or_else(missing);
        match (h, c) {
            (Ok(hooks), Ok(commands)) => {
                plan.push(Planned {
                    name: name.clone(),
                    choice: Choice::New,
                });
                outcomes.push(FileOutcome::Loaded(Registrations {
                    hooks: hooks.hooks,
                    commands: commands.commands,
                    // bn-1jao: both states run the same top level.
                    signatures: hooks.signatures,
                    // bn-2324: the check state's (it keeps the functions).
                    checks: commands.checks,
                    // bn-3jf5: and its lead rules.
                    leads: commands.leads,
                }));
            }
            (Err(error), _) | (Ok(_), Err(error)) => {
                let kept = running.iter().any(|r| r == name);
                if kept {
                    plan.push(Planned {
                        name: name.clone(),
                        choice: Choice::Keep,
                    });
                }
                outcomes.push(FileOutcome::Failed { error, kept });
            }
        }
    }
    (plan, outcomes)
}

/// Where the answer of a load step goes: called once, on the state's
/// thread (the engine wraps an asupersync `oneshot::Sender::send_blocking`).
pub type Answer<T> = Box<dyn FnOnce(T) + Send>;

/// [`prepare`] of `files` as hook-thread work ([`crate::hook::HookHost::try_run`]):
/// a fresh instruction budget for each top level.
pub fn prepare_on_hook(
    generation: Generation,
    files: Arc<Vec<ScriptFile>>,
    answer: Answer<Prepared>,
) -> crate::hook::Work {
    Box::new(move |lua, top| answer(prepare(lua, generation, &files, top)))
}

/// [`prepare`] of `files` as check-thread work ([`crate::check::CheckHost::run`]).
pub fn prepare_on_check(
    generation: Generation,
    files: Arc<Vec<ScriptFile>>,
    answer: Answer<Prepared>,
) -> crate::check::Work {
    // bn-3tp9: a fresh per-resume budget for each top level.
    Box::new(move |lua, top| answer(prepare(lua, generation, &files, top)))
}

/// [`commit`] of `plan` as hook-thread work.
pub fn commit_on_hook(
    generation: Generation,
    plan: Arc<Vec<Planned>>,
    answer: Answer<Result<Committed, CommitError>>,
) -> crate::hook::Work {
    Box::new(move |lua, top| answer(commit_with(lua, generation, &plan, top)))
}

/// [`commit`] of `plan` as check-thread work.
pub fn commit_on_check(
    generation: Generation,
    plan: Arc<Vec<Planned>>,
    answer: Answer<Result<Committed, CommitError>>,
) -> crate::check::Work {
    Box::new(move |lua, top| answer(commit_with(lua, generation, &plan, top)))
}

/// bn-6keo: records `script`'s command names in `taken`, or fails its load
/// when another script of this load registered one of them first.
fn claim_commands(
    taken: &mut HashMap<String, String>,
    script: &str,
    registrations: &Registrations,
) -> Result<(), ScriptError> {
    for c in &registrations.commands {
        if let Some(owner) = taken.get(&c.name) {
            let e = ScriptError::new(
                script,
                ErrorKind::Load,
                format!(
                    "t.command: `{}` is already a command of script `{owner}`, which loads first; choose another name",
                    c.name
                ),
            );
            return Err(match c.line {
                Some(line) => e.at_line(line),
                None => e,
            });
        }
    }
    for c in &registrations.commands {
        taken.insert(c.name.clone(), script.to_owned());
    }
    Ok(())
}

/// bn-1jao: records `script`'s challenge signature ids in `taken`, or fails
/// its load when another script of this load declared one of them first
/// (a signature id is unique: no script shadows another's).
fn claim_signatures(
    taken: &mut HashMap<String, String>,
    script: &str,
    registrations: &Registrations,
) -> Result<(), ScriptError> {
    for s in &registrations.signatures {
        if let Some(owner) = taken.get(&s.signature.id) {
            let e = ScriptError::new(
                script,
                ErrorKind::Load,
                format!(
                    "t.challenge.signature: id `{}` is already a signature of script `{owner}`, which loads first; choose another id",
                    s.signature.id
                ),
            );
            return Err(match s.line {
                Some(line) => e.at_line(line),
                None => e,
            });
        }
    }
    for s in &registrations.signatures {
        taken.insert(s.signature.id.clone(), script.to_owned());
    }
    Ok(())
}

/// bn-6keo: the handler of the script command `name` in the set this state
/// runs now (check state only; `None` when no running script registered
/// it, or in another state), and the script that registered it.
#[must_use]
pub fn command_handler(lua: &Lua, name: &str) -> Option<(String, Function)> {
    let store = lua.app_data_ref::<Store>()?;
    store.current.iter().find_map(|i| {
        i.commands
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, f)| (i.id.name.clone(), f.clone()))
    })
}

/// bn-2324: the `run` function of check `id` of the running script `script`.
///
/// Check state only; `None` when that script does not run or registered no
/// such check, or in another state.
///
/// The engine's check registry (`teapot_engine::checks`) says which script's
/// check runs for an id (a later place's check replaces an earlier one, and
/// both scripts stay loaded), so the lookup names the script.
#[must_use]
pub fn check_handler(lua: &Lua, script: &str, id: &str) -> Option<Function> {
    let store = lua.app_data_ref::<Store>()?;
    let instance = store.current.iter().find(|i| i.id.name == script)?;
    instance
        .checks
        .iter()
        .find(|(n, _)| n == id)
        .map(|(_, f)| f.clone())
}

/// bn-3jf5: the `run` function of lead rule `id` of the running script
/// `script`.
///
/// Check state only; `None` when that script does not run or registered no
/// such rule, or in another state. As [`check_handler`]: the engine's
/// registry says which script's rule runs for an id.
#[must_use]
pub fn lead_handler(lua: &Lua, script: &str, id: &str) -> Option<Function> {
    let store = lua.app_data_ref::<Store>()?;
    let instance = store.current.iter().find(|i| i.id.name == script)?;
    instance
        .leads
        .iter()
        .find(|(n, _)| n == id)
        .map(|(_, f)| f.clone())
}

/// bn-1fcx: the registration of lead rule `id` of the running script
/// `script` (its weight, title and follow-up template), to go with
/// [`lead_handler`]. Check state only, like it.
#[must_use]
pub fn lead_registration(lua: &Lua, script: &str, id: &str) -> Option<crate::api::lead::LeadReg> {
    let store = lua.app_data_ref::<Store>()?;
    let instance = store.current.iter().find(|i| i.id.name == script)?;
    instance
        .registrations
        .leads
        .iter()
        .find(|r| r.id == id)
        .cloned()
}

/// One loaded revision of a script in one state.
struct Instance {
    id: ScriptId,
    hooks: ScriptHooks,
    /// bn-6keo: its command handlers by name (check state only).
    commands: Vec<(String, Function)>,
    /// bn-2324: its checks' `run` functions by id (check state only).
    checks: Vec<(String, Function)>,
    /// bn-3jf5: its lead rules' `run` functions by id (check state only).
    leads: Vec<(String, Function)>,
    registrations: Registrations,
    /// bn-2nel: its `stop` hooks ran (it is stopped for good).
    stopped: bool,
    /// Holds the script's globals (its functions' upvalue) alive with it.
    _env: Table,
}

/// The current set of the hook state, shared by its dispatcher and its
/// store.
struct Active {
    table: Arc<HookTable>,
    dispatch: ScriptDispatch,
}

/// The loader's state in one Lua state (Lua app data, on its thread).
struct Store {
    /// Which state (bn-2nel: what `start` and `stop` are told).
    role: Role,
    library: &'static [Bundled],
    /// Running, in load order.
    current: Vec<Instance>,
    /// Prepared, not yet committed.
    staged: Option<(Generation, HashMap<String, Instance>)>,
    /// The hook state's dispatcher's set; `None` in the check state.
    active: Option<Rc<RefCell<Option<Active>>>>,
}

impl Store {
    fn new(
        role: Role,
        library: &'static [Bundled],
        active: Option<Rc<RefCell<Option<Active>>>>,
    ) -> Self {
        tracing::trace!(role = role.as_str(), "script store set up");
        Self {
            role,
            library,
            current: Vec::new(),
            staged: None,
            active,
        }
    }

    fn commit(
        &mut self,
        lua: &Lua,
        generation: Generation,
        plan: &[Planned],
        top: &dyn TopLevel,
    ) -> Result<Committed, CommitError> {
        let (prepared, mut staged) = self
            .staged
            .take()
            .ok_or(CommitError::NotPrepared(generation.0))?;
        if prepared != generation {
            return Err(CommitError::NotPrepared(generation.0));
        }
        // bn-2nel: the revisions that leave (replaced or dropped) stop
        // first, in the old load order.
        let mut lifecycle_failed = Vec::new();
        let mut lifecycle_ran = (0, 0);
        for old in &mut self.current {
            let kept = plan
                .iter()
                .any(|p| p.name == old.id.name && p.choice == Choice::Keep);
            if !kept && !old.stopped {
                old.stopped = true;
                let (ran, failed) = lifecycle(lua, self.role, old, HookEvent::Stop, top);
                lifecycle_ran.0 += ran;
                lifecycle_failed.extend(failed.into_iter().map(|e| (HookEvent::Stop, e)));
            }
        }
        let mut running: HashMap<String, Instance> = self
            .current
            .drain(..)
            .map(|i| (i.id.name.clone(), i))
            .collect();
        let mut started = Vec::new();
        for p in plan {
            let instance = match p.choice {
                Choice::New => staged.remove(&p.name),
                Choice::Keep => running.remove(&p.name),
            };
            if let Some(i) = instance {
                if p.choice == Choice::New {
                    started.push(self.current.len());
                }
                self.current.push(i);
            } else {
                tracing::warn!(script = %p.name, choice = ?p.choice, "a planned script is not in this state; left out");
            }
        }
        let table = self.active.as_ref().map(|active| {
            let scripts = self.current.iter().map(|i| copy_hooks(&i.hooks)).collect();
            let (table, dispatch) = on::assemble(generation, scripts);
            // bn-2eis: a kept revision keeps its switch (a disabled script
            // stays off for the calls queued across the swap); the engine
            // then sets them as its health says (a reload turns all on).
            if let Some(old) = active.borrow().as_ref() {
                table.inherit(&old.table, |name| {
                    plan.iter()
                        .any(|p| p.name == name && p.choice == Choice::Keep)
                });
            }
            let table = Arc::new(table);
            *active.borrow_mut() = Some(Active {
                table: Arc::clone(&table),
                dispatch,
            });
            table
        });
        // bn-2nel: the new revisions start, in load order, once the set is
        // in place.
        for at in started {
            if let Some(instance) = self.current.get(at) {
                let (ran, failed) = lifecycle(lua, self.role, instance, HookEvent::Start, top);
                lifecycle_ran.1 += ran;
                lifecycle_failed.extend(failed.into_iter().map(|e| (HookEvent::Start, e)));
            }
        }
        Ok(Committed {
            generation,
            table,
            scripts: self.current.iter().map(|i| i.id.clone()).collect(),
            lifecycle: lifecycle_failed,
            lifecycle_ran,
        })
    }
}

/// A script's collected hooks, copied (the functions are handles).
fn copy_hooks(hooks: &ScriptHooks) -> ScriptHooks {
    ScriptHooks {
        name: hooks.name.clone(),
        hooks: hooks
            .hooks
            .iter()
            .map(|c| Collected {
                reg: c.reg.clone(),
                filter: c.filter.clone(),
                function: c.function.clone(),
            })
            .collect(),
    }
}

/// The production [`Dispatch`] of the hook state: the current set's
/// dispatcher, swapped by [`commit`] (see the module doc for a call of
/// another generation).
pub struct SetDispatch {
    active: Rc<RefCell<Option<Active>>>,
    /// Calls matched again in the current set (bn-2f2m).
    rematched: Arc<AtomicU64>,
}

impl fmt::Debug for SetDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let generation = self.active.borrow().as_ref().map(|a| a.table.generation());
        f.debug_struct("SetDispatch")
            .field("generation", &generation)
            .field("rematched", &self.rematched.load(Ordering::Relaxed))
            .finish()
    }
}

impl Dispatch for SetDispatch {
    fn run(&mut self, lua: &Lua, call: HookCall) -> Result<FlowChange, Box<HookFailure>> {
        let mut active = self.active.borrow_mut();
        let Some(active) = active.as_mut() else {
            if !call.hooks.is_empty() {
                tracing::debug!(op = %call.op, "a hook call before any script was loaded");
            }
            return Ok(FlowChange::default());
        };
        let generation = active.table.generation();
        if call.generation == generation {
            return active.dispatch.run(lua, call);
        }
        // Matched in a set that was replaced while the call was queued: run
        // the current set's hooks for it instead, never none and never both.
        let hooks = active.table.matching(call.event, call.flow.as_deref());
        self.rematched.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(op = %call.op, from = call.generation.0, to = generation.0, "a hook call matched again in the current set");
        if hooks.is_empty() {
            return Ok(FlowChange::default());
        }
        let again = HookCall {
            generation,
            hooks,
            ..call
        };
        active.dispatch.run(lua, again)
    }
}

/// Runs one file's top level in a fresh environment and collects what it
/// registered.
fn load_one(
    lua: &Lua,
    library: &'static [Bundled],
    file: &ScriptFile,
) -> Result<Instance, ScriptError> {
    let name = file.id.name.as_str();
    let host = |e: &mlua::Error| ScriptError::new(name, ErrorKind::Load, e.to_string());
    let env = new_env(lua).map_err(|e| host(&e))?;
    let require = make_require(
        lua,
        name,
        file.dir().map(ToOwned::to_owned),
        file.modules.clone(),
        library,
    )
    .map_err(|e| host(&e))?;
    env.raw_set("require", require).map_err(|e| host(&e))?;
    on::begin(lua, name);
    crate::api::command::begin(lua, name);
    crate::api::challenge::begin(lua, name);
    crate::api::check::begin(lua, name);
    crate::api::lead::begin(lua, name);
    let ran = lua
        .load(file.text.as_slice())
        .set_name(format!("={name}"))
        .set_mode(ChunkMode::Text)
        .set_environment(env.clone())
        .exec();
    let hooks = on::finish(lua).unwrap_or_else(|| ScriptHooks {
        name: name.to_owned(),
        hooks: Vec::new(),
    });
    // bn-6keo: the commands this script registered (`t.command`).
    let collected = crate::api::command::finish(lua);
    // bn-1jao: and the challenge signatures (`t.challenge.signature`).
    let signatures = crate::api::challenge::finish(lua);
    // bn-2324: and the checks (`t.check.passive|active`).
    let checks = crate::api::check::finish(lua);
    // bn-3jf5: and the lead rules (`t.lead`).
    let leads = crate::api::lead::finish(lua);
    ran.map_err(|e| top_level_error(name, &e))?;
    let mut registrations = hooks.registrations();
    registrations.signatures = signatures;
    registrations.commands = collected.iter().map(|c| c.reg.clone()).collect();
    registrations.checks = checks.iter().map(|c| c.reg.clone()).collect();
    registrations.leads = leads.iter().map(|c| c.reg.clone()).collect();
    let commands = collected
        .into_iter()
        .filter_map(|c| c.function.map(|f| (c.reg.name, f)))
        .collect();
    let checks = checks
        .into_iter()
        .filter_map(|c| c.function.map(|f| (c.reg.id, f)))
        .collect();
    let leads = leads
        .into_iter()
        .filter_map(|c| c.function.map(|f| (c.reg.id, f)))
        .collect();
    Ok(Instance {
        id: file.id.clone(),
        hooks,
        commands,
        checks,
        leads,
        registrations,
        stopped: false,
        _env: env,
    })
}

/// The text Lua raises for a yield outside a coroutine.
const LUA_OUTSIDE: &str = "attempt to yield from outside a coroutine";

/// A top level's error as a load failure; a bare `coroutine.yield` gets the
/// documented [`crate::error::OUTSIDE_COROUTINE`] text.
fn top_level_error(script: &str, error: &mlua::Error) -> ScriptError {
    let mut e = on::load_error(script, error);
    if e.message.contains(LUA_OUTSIDE) {
        e.message = outside_coroutine("coroutine.yield");
    }
    e
}

/// A table whose reads fall back to the state's globals.
fn new_env(lua: &Lua) -> mlua::Result<Table> {
    let env = lua.create_table()?;
    let meta = lua.create_table()?;
    meta.raw_set("__index", lua.globals())?;
    env.set_metatable(Some(meta))?;
    Ok(env)
}

fn loaded(lua: &Lua) -> mlua::Result<Table> {
    lua.globals().get::<Table>("package")?.get("loaded")
}

/// No C modules and no file search by the state's own `require`.
fn harden(lua: &Lua) -> mlua::Result<()> {
    let package: Table = lua.globals().get("package")?;
    package.set("cpath", "")?;
    package.set("path", "")?;
    package.set("loadlib", Value::Nil)?;
    let searchers: Table = package.get("searchers")?;
    // 1 preload, 2 Lua files (path is empty), 3 and 4 C libraries.
    searchers.raw_set(4, Value::Nil)?;
    searchers.raw_set(3, Value::Nil)
}

/// The Lua side of a script's `require` (see the module doc). Holds its
/// cache as an upvalue, so it is collected with the script.
const REQUIRE: &str = r#"
local find, loaded, G = ...
local setmetatable, load, pcall, error, type = setmetatable, load, pcall, error, type
local LOADING = {}
local cache = {}
local function require(name)
  if type(name) ~= "string" then
    error("require needs a module name (a string)", 2)
  end
  local std = loaded[name]
  if std ~= nil then return std end
  local hit = cache[name]
  if hit == LOADING then
    error("require loop: module '" .. name .. "' is still loading", 2)
  elseif hit ~= nil then
    return hit
  end
  local text, chunkname = find(name)
  if text == nil then error(chunkname, 2) end
  local env = setmetatable({ require = require }, { __index = G })
  local chunk, why = load(text, chunkname, "t", env)
  if chunk == nil then error("module '" .. name .. "': " .. why, 2) end
  cache[name] = LOADING
  local ok, value = pcall(chunk, name)
  if not ok then
    cache[name] = nil
    if type(value) == "string" then
      error("module '" .. name .. "': " .. value, 2)
    end
    error(value, 0)
  end
  if value == nil then value = true end
  cache[name] = value
  return value
end
return require
"#;

/// A script's own `require`: its modules read at discovery when it has
/// them (a project script), else its directory (`None` for a bundled
/// script), then `library`.
fn make_require(
    lua: &Lua,
    script: &str,
    dir: Option<PathBuf>,
    modules: Option<Arc<discover::Modules>>,
    library: &'static [Bundled],
) -> mlua::Result<Function> {
    let find = lua.create_function(move |lua, name: String| {
        let found = find_module(dir.as_deref(), modules.as_deref(), library, &name);
        Ok(match found {
            Ok((text, chunkname)) => (
                Value::String(lua.create_string(text)?),
                Value::String(lua.create_string(chunkname)?),
            ),
            Err(why) => (Value::Nil, Value::String(lua.create_string(why)?)),
        })
    })?;
    lua.load(REQUIRE)
        .set_name(format!("={script}:require"))
        .call((find, loaded(lua)?, lua.globals()))
}

/// The module `name`: its text and chunk name, or why it was not found.
fn find_module(
    dir: Option<&std::path::Path>,
    modules: Option<&discover::Modules>,
    library: &[Bundled],
    name: &str,
) -> Result<(Vec<u8>, String), String> {
    let valid = !name.is_empty()
        && name.len() <= discover::MAX_MODULE_NAME
        && name.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(format!(
            "bad module name `{}`: use names like `lib.helper` (letters, digits, `-`, `_`, separated by `.`)",
            name.escape_default()
        ));
    }
    let rel = format!("{}.{}", name.replace('.', "/"), discover::EXTENSION);
    if let Some(modules) = modules {
        if let Some(text) = modules.get(&rel) {
            return Ok((text.clone(), format!("={rel}")));
        }
    } else if let Some(dir) = dir {
        let path = dir.join(&rel);
        if path.is_file() {
            let text = discover::read_bounded(&path)?;
            return Ok((text, format!("={rel}")));
        }
    }
    if let Some(b) = library.iter().find(|b| b.name == name) {
        return Ok((b.text.as_bytes().to_vec(), format!("=bundled/{rel}")));
    }
    if modules.is_some() {
        return Err(format!(
            "module '{name}' not found: no {rel} among the project's modules (read when the scripts were loaded, from the subdirectories of .teapot/scripts/; reload after adding one) and no bundled module of that name"
        ));
    }
    Err(dir.map_or_else(
        || format!("module '{name}' not found: a bundled script may require bundled modules only"),
        |dir| {
            format!(
                "module '{name}' not found: no {} and no bundled module of that name",
                dir.join(&rel).display()
            )
        },
    ))
}

#[cfg(test)]
mod tests;
