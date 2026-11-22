//! Checks (plan 8, 9.2): the one check registry and the passive runner.
//!
//! The registry (bn-2324) maps a check id to where it runs: a Lua check
//! (script and function, from `teapot_lua::api::check::CheckReg`, bundled,
//! user or project) or a built-in Rust check (`authz.idor`, bn-3twn). It
//! keeps every registration, not only the winners, so `checks list` can say
//! which one runs for an id and why (a silently replaced bundled check
//! would be a way to turn a scanner off).
//!
//! # Which registration runs (plan 8.3, m5-plan-fixes fix 5)
//!
//! - Places load in order bundled, user, project. A check registered with
//!   an id an earlier place's check has replaces that check alone: the
//!   later place's registration is [`State::Enabled`], the earlier one
//!   [`State::Overridden`]. Both scripts stay loaded (each may have other
//!   checks and hooks), so the check state looks the function up by script
//!   and id (`teapot_lua::loader::check_handler`).
//! - A file with a bundled script's name replaces that whole file (the
//!   loader's rule). The bundled checks that left with it are known from
//!   the bundled catalogue (`teapot_lua::api::check::catalogue`: the
//!   bundled top levels, teapot's own code, run once in a throwaway state):
//!   one the new file registers again is `Overridden`, one it does not is
//!   [`State::FileReplaced`].
//! - Two scripts of one place cannot hold one id (the loader fails the
//!   later script's load naming both lines); should it still happen (a
//!   failed reload kept an older revision), the first in load order runs
//!   and the other is [`State::Conflict`].
//! - Built-in checks ([`BUILTIN`]) always run; a script cannot register
//!   their ids (`teapot_lua::api::check::BUILT_IN`).
//!
//! An untrusted project script is not loaded at all (the trust gate of
//! `crate::lua::trust`, bn-2o5i, decides before the loader runs a byte of
//! it), so it registers nothing; the registry names it in
//! [`Registry::unregistered`] and `checks list` says so.
//!
//! # For the engine
//!
//! [`Checks`] is the `EngineCtx::checks` field: [`Checks::registry`] gives
//! the registry of the script set running now, rebuilt when the set's
//! generation changes (each load, reload and trust-driven disable makes a
//! new one), so there is nothing to bind after a load.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | the registry | bn-2324 |
//! | `passive.rs` | the passive follower behind the writer | bn-hga0 |
//! | `authz.rs` | the built-in `authz.idor` active check | bn-3twn |
//!
//! Owner: bn-2324. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod authz;
pub mod passive;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use teapot_lua::api::check::{BundledChecks, CheckKind, CheckReg, Profile, catalogue};
use teapot_lua::loader::{Discovered, bundled};
use teapot_lua::script::{ScriptId, Source};

use crate::lua::loader::{ScriptSet, ScriptStatus};

/// The checks written in Rust, each a function that gives its registration
/// (`origin` [`Origin::Builtin`]). bn-3twn adds `authz.idor` under its slot.
pub const BUILTIN: &[fn() -> CheckReg] = &[
    // bn-3twn: the built-in authz.idor (`authz::registration`).
    authz::registration,
];

/// Where a registration comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A check written in Rust ([`BUILTIN`]).
    Builtin,
    /// A `t.check` call of a script.
    Script {
        /// The script's name.
        script: String,
        /// Its place.
        source: Source,
        /// Its file; `None` for a bundled script.
        file: Option<PathBuf>,
    },
}

impl Origin {
    fn of(id: &ScriptId) -> Self {
        Self::Script {
            script: id.name.clone(),
            source: id.source,
            file: id.path.clone(),
        }
    }

    /// `builtin`, `bundled`, `user` or `project`.
    #[must_use]
    pub const fn source_str(&self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Script { source, .. } => source.as_str(),
        }
    }

    /// The script's name; `None` for a built-in check.
    #[must_use]
    pub fn script(&self) -> Option<&str> {
        match self {
            Self::Builtin => None,
            Self::Script { script, .. } => Some(script),
        }
    }

    /// The script's file, when it has one.
    #[must_use]
    pub const fn file(&self) -> Option<&PathBuf> {
        match self {
            Self::Builtin => None,
            Self::Script { file, .. } => file.as_ref(),
        }
    }

    /// Load order: built-in first (it is never replaced), then the places.
    const fn rank(&self) -> u8 {
        match self {
            Self::Builtin => 0,
            Self::Script { source, .. } => match source {
                Source::Bundled => 1,
                Source::User => 2,
                Source::Project => 3,
            },
        }
    }
}

/// Where a registration and its line are, for a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The origin.
    pub origin: Origin,
    /// The line of the `t.check` call.
    pub line: Option<u32>,
}

impl Place {
    /// `the project check of script `x` (.teapot/scripts/x.lua line 3)`.
    #[must_use]
    pub fn describe(&self) -> String {
        match &self.origin {
            Origin::Builtin => "the built-in check".to_owned(),
            Origin::Script {
                script,
                source,
                file,
            } => {
                let at = match (file, self.line) {
                    (Some(f), Some(l)) => format!(" ({} line {l})", f.display()),
                    (Some(f), None) => format!(" ({})", f.display()),
                    (None, Some(l)) => format!(" (line {l})"),
                    (None, None) => String::new(),
                };
                format!(
                    "the {source} check of script `{}`{at}",
                    script.escape_debug()
                )
            }
        }
    }
}

/// Whether a registration runs, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum State {
    /// It runs for its id.
    Enabled,
    /// A later place's check with the same id runs instead.
    Overridden {
        /// The registration that runs.
        by: Place,
    },
    /// A bundled check whose file a user or project file of the same name
    /// replaced, and that file does not register the id.
    FileReplaced {
        /// The place of the file that replaced the bundled one.
        by: Source,
        /// That file.
        file: Option<PathBuf>,
    },
    /// Another script of the same place holds the id and runs instead.
    Conflict {
        /// The registration that runs.
        with: Place,
    },
    /// No engine runs (offline): nothing is loaded.
    NotLoaded,
    /// Its runs failed too often in a row (bn-gmw9 sets it from
    /// `Health::disabled`).
    Disabled {
        /// Why, as health says it.
        reason: String,
    },
}

impl State {
    /// The stable spelling (`teapot_api::commands::checks::state`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Overridden { .. } => "overridden",
            Self::FileReplaced { .. } => "file-replaced",
            Self::Conflict { .. } => "conflict",
            Self::NotLoaded => "not-loaded",
            Self::Disabled { .. } => "disabled",
        }
    }
}

/// One registration of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// What was registered.
    pub check: CheckReg,
    /// Where.
    pub origin: Origin,
    /// Whether it runs.
    pub state: State,
    /// For the registration that runs: those of earlier places it replaced.
    pub replaces: Vec<Place>,
}

impl Entry {
    /// Whether this registration is the one that runs for its id.
    #[must_use]
    pub const fn runs(&self) -> bool {
        matches!(self.state, State::Enabled)
    }

    /// Its place.
    #[must_use]
    pub fn place(&self) -> Place {
        Place {
            origin: self.origin.clone(),
            line: self.check.line,
        }
    }
}

/// Why a script registered nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unloaded {
    /// An untrusted project script: nothing of it ran.
    Untrusted {
        /// Another revision of it was trusted before.
        changed: bool,
    },
    /// It failed to load (and no older revision runs).
    Failed {
        /// The error, `script:line: message`.
        error: String,
    },
    /// Offline: a user or project script, which a read-only command never
    /// runs.
    NotRun,
}

/// A script whose checks, if any, are not in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unregistered {
    /// The script.
    pub id: ScriptId,
    /// Why.
    pub why: Unloaded,
}

/// The check registry of one script set (module doc).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    generation: Option<u64>,
    entries: Vec<Entry>,
    unregistered: Vec<Unregistered>,
}

impl Registry {
    /// The registry of the running set `set`: `builtins`, then each loaded
    /// script's checks, with the `bundled` catalogue for the bundled files a
    /// same-named file replaced.
    #[must_use]
    pub fn of_set(set: &ScriptSet, builtins: &[CheckReg], bundled: &[BundledChecks]) -> Self {
        let mut candidates = builtin_candidates(builtins);
        let mut unregistered = Vec::new();
        for entry in &set.scripts {
            match &entry.status {
                ScriptStatus::Loaded
                | ScriptStatus::Failed {
                    previous_running: true,
                    ..
                } => candidates.extend(entry.registrations.checks.iter().map(|c| Candidate {
                    check: c.clone(),
                    origin: Origin::of(&entry.id),
                    file_replaced: None,
                })),
                ScriptStatus::Failed { error, .. } => unregistered.push(Unregistered {
                    id: entry.id.clone(),
                    why: Unloaded::Failed {
                        error: error.to_string(),
                    },
                }),
                ScriptStatus::Untrusted { changed, .. } => unregistered.push(Unregistered {
                    id: entry.id.clone(),
                    why: Unloaded::Untrusted { changed: *changed },
                }),
                ScriptStatus::Overridden { by } if entry.id.source == Source::Bundled => {
                    let file = set
                        .entry(&entry.id.name)
                        .and_then(|winner| winner.id.path.as_ref());
                    candidates.extend(replaced_bundled(&entry.id, bundled, *by, file));
                }
                // An overridden user script: its file did not run.
                _ => {}
            }
        }
        Self {
            generation: Some(set.generation.0),
            entries: resolve(candidates),
            unregistered,
        }
    }

    /// The registry with no engine (offline; see `teapot_api::commands::checks`):
    /// `builtins` and the `bundled` catalogue, every entry
    /// [`State::NotLoaded`], a bundled file that `found` replaces by name
    /// [`State::FileReplaced`]; user and project scripts named, not run.
    #[must_use]
    pub fn offline(found: &Discovered, builtins: &[CheckReg], bundled: &[BundledChecks]) -> Self {
        let mut candidates = builtin_candidates(builtins);
        let mut unregistered = Vec::new();
        for b in bundled {
            let id = ScriptId::new(b.script.clone(), Source::Bundled, None);
            let by_name = found
                .overridden
                .iter()
                .any(|o| o.name == b.script && o.source == Source::Bundled);
            let replacer = by_name.then(|| {
                found
                    .scripts
                    .iter()
                    .find(|f| f.id.name == b.script)
                    .map_or((Source::Project, None), |f| {
                        (f.id.source, f.id.path.clone())
                    })
            });
            match (&b.checks, replacer) {
                (Ok(_), Some((by, file))) => {
                    candidates.extend(replaced_bundled(&id, bundled, by, file.as_ref()));
                }
                (Ok(checks), None) => candidates.extend(checks.iter().map(|c| Candidate {
                    check: c.clone(),
                    origin: Origin::of(&id),
                    file_replaced: None,
                })),
                (Err(e), _) => unregistered.push(Unregistered {
                    id,
                    why: Unloaded::Failed {
                        error: e.to_string(),
                    },
                }),
            }
        }
        for f in &found.scripts {
            if f.id.source != Source::Bundled {
                unregistered.push(Unregistered {
                    id: f.id.clone(),
                    why: Unloaded::NotRun,
                });
            }
        }
        for u in &found.untrusted {
            unregistered.push(Unregistered {
                id: u.id.clone(),
                why: Unloaded::Untrusted { changed: false },
            });
        }
        for (id, error) in &found.problems {
            unregistered.push(Unregistered {
                id: id.clone(),
                why: Unloaded::Failed {
                    error: error.to_string(),
                },
            });
        }
        let mut entries = resolve(candidates);
        for e in &mut entries {
            if e.state == State::Enabled {
                e.state = State::NotLoaded;
            }
        }
        Self {
            generation: None,
            entries,
            unregistered,
        }
    }

    /// The generation of the script set this registry is of; `None`
    /// offline.
    #[must_use]
    pub const fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// Every registration, sorted by id, the one that runs first, then by
    /// place.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The registration that runs for `id`, if any.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.check.id == id && e.runs())
    }

    /// Every registration of `id` (the one that runs first).
    pub fn all_of<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries.iter().filter(move |e| e.check.id == id)
    }

    /// The registrations that run, sorted by id.
    pub fn running(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| e.runs())
    }

    /// The passive checks that run (the passive runner, bn-hga0).
    pub fn passive(&self) -> impl Iterator<Item = &Entry> {
        self.running()
            .filter(|e| e.check.kind == CheckKind::Passive)
    }

    /// The active checks a scan of `profile` runs (the planner, bn-z0m3).
    pub fn active(&self, profile: Profile) -> impl Iterator<Item = &Entry> {
        self.running()
            .filter(move |e| e.check.kind == CheckKind::Active && e.check.profile.runs_in(profile))
    }

    /// The scripts whose checks are not here, and why.
    #[must_use]
    pub fn unregistered(&self) -> &[Unregistered] {
        &self.unregistered
    }
}

/// A registration before [`resolve`] picks who runs.
struct Candidate {
    check: CheckReg,
    origin: Origin,
    /// A bundled check whose file was replaced by name: the replacer.
    file_replaced: Option<(Source, Option<PathBuf>)>,
}

fn builtin_candidates(builtins: &[CheckReg]) -> Vec<Candidate> {
    builtins
        .iter()
        .map(|c| Candidate {
            check: c.clone(),
            origin: Origin::Builtin,
            file_replaced: None,
        })
        .collect()
}

/// The catalogue checks of the bundled script `id`, whose file `by` (at
/// `file`) replaced.
fn replaced_bundled(
    id: &ScriptId,
    bundled: &[BundledChecks],
    by: Source,
    file: Option<&PathBuf>,
) -> Vec<Candidate> {
    bundled
        .iter()
        .filter(|b| b.script == id.name)
        .filter_map(|b| b.checks.as_ref().ok())
        .flatten()
        .map(|c| Candidate {
            check: c.clone(),
            origin: Origin::of(id),
            file_replaced: Some((by, file.cloned())),
        })
        .collect()
}

/// Picks, for each id, the registration that runs (module doc), and sorts.
fn resolve(candidates: Vec<Candidate>) -> Vec<Entry> {
    let mut by_id: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    for c in candidates {
        by_id.entry(c.check.id.clone()).or_default().push(c);
    }
    let mut out = Vec::new();
    for (_, mut group) in by_id {
        // Stable: load order is kept among registrations of one place.
        group.sort_by_key(|c| c.origin.rank());
        let winner = group
            .iter()
            .enumerate()
            .filter(|(_, c)| c.file_replaced.is_none())
            .max_by_key(|(at, c)| (c.origin.rank(), std::cmp::Reverse(*at)))
            .map(|(at, _)| at);
        let winner_place = winner.map(|at| Place {
            origin: group[at].origin.clone(),
            line: group[at].check.line,
        });
        let winner_rank = winner.map(|at| group[at].origin.rank());
        let mut entries: Vec<Entry> = group
            .into_iter()
            .enumerate()
            .map(|(at, c)| {
                let state = match (&winner_place, c.file_replaced) {
                    _ if Some(at) == winner => State::Enabled,
                    (Some(by), _) if Some(c.origin.rank()) == winner_rank => {
                        State::Conflict { with: by.clone() }
                    }
                    (Some(by), _) => State::Overridden { by: by.clone() },
                    (None, Some((by, file))) => State::FileReplaced { by, file },
                    // Every candidate without a file replacement can win.
                    (None, None) => State::Enabled,
                };
                Entry {
                    check: c.check,
                    origin: c.origin,
                    state,
                    replaces: Vec::new(),
                }
            })
            .collect();
        let replaced: Vec<Place> = entries
            .iter()
            .filter(|e| matches!(e.state, State::Overridden { .. }))
            .map(Entry::place)
            .collect();
        if let Some(at) = winner {
            entries[at].replaces = replaced;
            let first = entries.remove(at);
            entries.insert(0, first);
        }
        out.extend(entries);
    }
    out
}

/// The bundled scripts' checks, from the binary, once per process.
#[must_use]
pub fn bundled_catalogue() -> &'static [BundledChecks] {
    static CATALOGUE: OnceLock<Vec<BundledChecks>> = OnceLock::new();
    CATALOGUE.get_or_init(|| catalogue(bundled::ALL, bundled::LIBRARY))
}

/// The built-in checks' registrations ([`BUILTIN`]).
#[must_use]
pub fn builtins() -> Vec<CheckReg> {
    BUILTIN.iter().map(|f| f()).collect()
}

/// The engine's registry holder (`EngineCtx::checks`): the registry of the
/// running script set, cached by generation.
#[derive(Debug, Default)]
pub struct Checks {
    cache: Mutex<Option<Arc<Registry>>>,
}

impl Checks {
    /// An empty holder; the first [`Self::registry`] builds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry of `set` (pass `ctx.lua.scripts()`): the cached one when
    /// it is of this generation, else built and cached.
    #[must_use]
    pub fn registry(&self, set: &ScriptSet) -> Arc<Registry> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = cache.as_ref()
            && r.generation == Some(set.generation.0)
        {
            return Arc::clone(r);
        }
        let built = Arc::new(Registry::of_set(set, &builtins(), bundled_catalogue()));
        *cache = Some(Arc::clone(&built));
        built
    }
}
