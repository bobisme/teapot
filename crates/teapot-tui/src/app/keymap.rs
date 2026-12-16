//! The keymap: the default bindings from the action table, the user's
//! `keymap.toml` on top, and the lists help and the footer draw.
//!
//! The defaults are not written here: each [`ActionDef`] in
//! [`actions::ACTIONS`](super::actions::ACTIONS) names its own default keys,
//! so a view bone adds a key by adding an action. [`Keymap::defaults`] binds
//! them all and labels each with the action's help text (the label is what
//! `Help::from_keymap` lists).
//!
//! # The user keymap
//!
//! `$XDG_CONFIG_HOME/teapot/keymap.toml`, else `~/.config/teapot/keymap.toml`.
//! User level only: there is no project keymap, because it would travel with
//! a copied project. One table per context, chord = action id:
//!
//! ```toml
//! [global]            # every view; replaces the chord in every context
//! "Ctrl+r" = "flows.replay"
//! q = "none"          # "none" removes the chord
//!
//! [flows]             # only while the flow table has the focus
//! x = "flows.replay"
//! "g g" = "app.quit"  # a chord of two keys
//! ```
//!
//! A chord bound here replaces the default for the same chord (in `global`,
//! in every context; in a named context, in that context); other defaults
//! stay, so moving an action to a new key leaves the old key too unless it is
//! set to `"none"`. Action ids are the ones `?` lists. The file is checked
//! whole: one bad chord, unknown action or unknown context rejects it, every
//! problem is reported (log, and [`Keymap::problem`] for the shell), and the
//! defaults are used.
//!
//! Owner: bn-1vd.

use std::fmt;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use teapot_core::dirs::Env;

use super::actions::{ActionDef, ActionId, GLOBAL};
use crate::render_backend::Key;
use crate::render_backend::keys::{BindingInfo, Chord, Dispatch, Keys};

/// The largest keymap file read; a bigger one is rejected, not truncated.
pub const MAX_FILE_BYTES: u64 = 256 * 1024;

/// What the user's `none` means in the file.
const UNBIND: &str = "none";

/// The table name that means "every view".
const GLOBAL_TABLE: &str = "global";

/// Why the user's keymap was not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeymapError {
    /// The file exists but could not be read.
    #[error("cannot read {path}: {reason}")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The system's reason.
        reason: String,
    },
    /// The file is bigger than [`MAX_FILE_BYTES`].
    #[error("{path} is larger than {MAX_FILE_BYTES} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The text is not TOML.
    #[error("not valid TOML: {0}")]
    Syntax(String),
    /// Valid TOML with entries the keymap cannot use; one line each.
    #[error("{}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// The default bindings plus the user's, and the keys' dispatcher state.
pub struct Keymap {
    table: &'static [ActionDef],
    keys: Keys<ActionId>,
    problem: Option<(Option<PathBuf>, KeymapError)>,
}

impl fmt::Debug for Keymap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keymap")
            .field("actions", &self.table.len())
            .field("keys", &self.keys)
            .field("problem", &self.problem)
            .finish()
    }
}

/// Whether two chords of one hint are shown as one entry: two single keys,
/// `h/l`.
fn pairs(a: &str, b: &str) -> bool {
    // cap: one character, a key name, not a width
    a != b && a.chars().count() == 1 && b.chars().count() == 1
}

/// One key the footer shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FooterKey {
    /// The chord as text (`"Ctrl+p"`).
    pub chord: String,
    /// The one-word hint (`"filter"`).
    pub hint: &'static str,
    /// The action the key runs (a group: its first action), so a view can
    /// leave out the keys that do nothing in its current panel.
    pub action: ActionId,
}

/// One line of help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelpKey {
    /// The chord as text.
    pub chord: String,
    /// The context it works in, or `None` everywhere.
    pub context: Option<String>,
    /// The action's id (`flows.replay`), which is also what a user keymap
    /// names.
    pub action: ActionId,
    /// What it does.
    pub help: &'static str,
}

impl Keymap {
    /// The default bindings of `table`.
    #[must_use]
    pub fn defaults(table: &'static [ActionDef]) -> Self {
        let mut keys = Keys::new();
        for def in table {
            for (context, text) in def.keys {
                match Chord::parse(text) {
                    Ok(chord) => keys.bind(&chord, context_of(context), def.id, def.help),
                    // A broken default is a bug the table test catches.
                    Err(e) => tracing::warn!("default key `{text}` of {}: {e}", def.id),
                }
            }
        }
        Self {
            table,
            keys,
            problem: None,
        }
    }

    /// The defaults with the user's `text` on top.
    ///
    /// # Errors
    ///
    /// [`KeymapError`] for TOML that does not parse or entries that cannot be
    /// used; nothing is applied then.
    pub fn with_user(table: &'static [ActionDef], text: &str) -> Result<Self, KeymapError> {
        let mut keymap = Self::defaults(table);
        keymap.apply(text)?;
        Ok(keymap)
    }

    /// The defaults with the user's file (if there is one) on top. A file
    /// that cannot be used is reported through [`tracing`] and
    /// [`Keymap::problem`], and the defaults stand.
    #[must_use]
    pub fn load(table: &'static [ActionDef], path: &Path) -> Self {
        let outcome = read_file(path).and_then(|text| Self::with_user(table, &text).map_err(Some));
        match outcome {
            Ok(keymap) => keymap,
            Err(None) => Self::defaults(table),
            Err(Some(error)) => {
                tracing::warn!("keymap {}: {error}; using the default keys", path.display());
                let mut keymap = Self::defaults(table);
                keymap.problem = Some((Some(path.to_owned()), error));
                keymap
            }
        }
    }

    /// [`Keymap::load`] from the user's config directory (`None` if `env`
    /// names no home).
    #[must_use]
    pub fn load_user(table: &'static [ActionDef], env: &Env) -> Self {
        user_path(env).map_or_else(|| Self::defaults(table), |path| Self::load(table, &path))
    }

    /// Why the user's keymap file was not used, if it was not.
    #[must_use]
    pub fn problem(&self) -> Option<(Option<&Path>, &KeymapError)> {
        self.problem.as_ref().map(|(p, e)| (p.as_deref(), e))
    }

    /// The action table this map was built from.
    #[must_use]
    pub const fn table(&self) -> &'static [ActionDef] {
        self.table
    }

    /// The action with this id.
    #[must_use]
    pub fn find(&self, id: &str) -> Option<&'static ActionDef> {
        self.table.iter().find(|def| def.id == id)
    }

    /// The dispatcher.
    pub const fn keys_mut(&mut self) -> &mut Keys<ActionId> {
        &mut self.keys
    }

    /// The bindings, for overlays that resolve their own keys:
    /// `keymap.keys().lookup("help", key)`.
    #[must_use]
    pub const fn keys(&self) -> &Keys<ActionId> {
        &self.keys
    }

    /// The action `key` runs in `context` right now, with no chord state.
    #[must_use]
    pub fn resolve(&self, context: &str, key: Key) -> Option<ActionId> {
        self.keys.lookup(context, key).copied()
    }

    /// Feeds one key to the dispatcher.
    pub fn feed(&mut self, key: Key, now: Instant) -> Vec<Dispatch<ActionId>> {
        self.keys.feed(key, now)
    }

    /// Lets a waiting chord expire.
    pub fn tick(&mut self, now: Instant) -> Vec<Dispatch<ActionId>> {
        self.keys.tick(now)
    }

    /// The keys that work now, for the footer: global bindings and those of
    /// `contexts`, a context binding hiding a global one on the same chord,
    /// in table order; see [`Self::footer_order`] for the one exception.
    #[must_use]
    pub fn footer(&self, contexts: &[&str]) -> Vec<FooterKey> {
        let mut seen: Vec<&'static str> = Vec::new();
        let mut out: Vec<FooterKey> = Vec::new();
        // bn-1zi2: one key per action: an alias (`h` and `Left`) is not shown
        // twice, and the same hint on two actions (`h` and `l`, both
        // "column") is one entry: `h/l column`.
        let mut done: Vec<(&'static str, Option<String>)> = Vec::new();
        for (info, def) in self.footer_order(contexts) {
            let Some(def) = def else { continue };
            if def.group.is_none() {
                let once = (def.id, info.context.clone());
                if done.contains(&once) {
                    continue;
                }
                done.push(once);
                if let Some(same) = out.iter_mut().find(|k| {
                    k.hint == def.hint && !def.hint.is_empty() && pairs(&k.chord, &info.chord)
                }) {
                    same.chord = format!("{}/{}", same.chord, info.chord);
                    continue;
                }
            }
            // A group is one entry.
            if let Some(group) = def.group {
                if seen.contains(&group.chord) {
                    continue;
                }
                seen.push(group.chord);
                out.push(FooterKey {
                    chord: group.chord.to_owned(),
                    hint: group.hint,
                    action: def.id,
                });
            } else {
                out.push(FooterKey {
                    chord: info.chord,
                    hint: def.hint,
                    action: def.id,
                });
            }
        }
        out
    }

    /// Every binding that works in `contexts`, for the help overlay.
    #[must_use]
    pub fn help(&self, contexts: &[&str]) -> Vec<HelpKey> {
        let mut seen: Vec<&'static str> = Vec::new();
        let mut out = Vec::new();
        for (info, def) in self.applicable(contexts) {
            let Some(def) = def else { continue };
            if let Some(group) = def.group {
                if seen.contains(&group.chord) {
                    continue;
                }
                seen.push(group.chord);
                out.push(HelpKey {
                    chord: group.chord.to_owned(),
                    context: info.context,
                    action: def.id,
                    help: group.help,
                });
            } else {
                out.push(HelpKey {
                    chord: info.chord,
                    context: info.context,
                    action: def.id,
                    help: def.help,
                });
            }
        }
        out
    }

    /// The footer's order (bn-1eo8). Table order puts the Flows view's first
    /// keys ahead of the second block of global keys (`:`, `Ctrl+p`, `?`,
    /// ...), but a view whose actions were added later (Scripts, Sitemap,
    /// Sessions) has every key behind that block, and the footer drops from
    /// the end: at any width it showed global keys and navigation, never the
    /// view's own actions. So when no binding of `contexts` comes before
    /// that block, the context's bindings move up behind the leading global
    /// keys (quit and stop), keeping their own order, with the keys that
    /// show another view last among them. Flows is unchanged.
    fn footer_order(
        &self,
        contexts: &[&str],
    ) -> Vec<(BindingInfo<ActionId>, Option<&'static ActionDef>)> {
        let mut out = self.applicable(contexts);
        let position = |id: ActionId| {
            self.table
                .iter()
                .position(|d| d.id == id)
                .unwrap_or(usize::MAX)
        };
        let has =
            |def: &ActionDef, global: bool| def.keys.iter().any(|(c, _)| c.is_empty() == global);
        // The table's first context action: the global keys before it lead.
        let lead = self.table.iter().position(|d| has(d, false)).unwrap_or(0);
        // The first global action after it: the second global block.
        let block = self
            .table
            .iter()
            .enumerate()
            .skip(lead)
            .find(|(_, d)| has(d, true))
            .map_or(usize::MAX, |(i, _)| i);
        let early = out
            .iter()
            .any(|(info, _)| info.context.is_some() && position(info.action) < block);
        if !early {
            // The keys that only show another view come after the view's own
            // actions: the tab bar names the views already.
            let switches = |def: Option<&ActionDef>| {
                def.is_some_and(|d| {
                    crate::views::View::ALL
                        .iter()
                        .any(|v| v.title().eq_ignore_ascii_case(d.hint))
                })
            };
            out.sort_by_key(|(info, def)| {
                let at = position(info.action);
                if info.context.is_some() {
                    (lead, usize::from(switches(*def)), at)
                } else {
                    (at, 0, at)
                }
            });
        }
        out
    }

    fn applicable(
        &self,
        contexts: &[&str],
    ) -> Vec<(BindingInfo<ActionId>, Option<&'static ActionDef>)> {
        let all = self.keys.bindings();
        let hidden = |info: &BindingInfo<ActionId>| {
            info.context.is_none()
                && all.iter().any(|other| {
                    other.chord == info.chord
                        && other
                            .context
                            .as_deref()
                            .is_some_and(|c| contexts.contains(&c))
                })
        };
        let mut out: Vec<_> = all
            .iter()
            .filter(|info| {
                info.context
                    .as_ref()
                    .map_or_else(|| !hidden(info), |c| contexts.contains(&c.as_str()))
            })
            .map(|info| (info.clone(), self.find(info.action)))
            .collect();
        let position = |id: ActionId| self.table.iter().position(|d| d.id == id);
        out.sort_by_key(|(info, _)| position(info.action));
        out
    }

    fn apply(&mut self, text: &str) -> Result<(), KeymapError> {
        let file: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| KeymapError::Syntax(e.message().to_owned()))?;
        let known: Vec<&str> = self
            .table
            .iter()
            .flat_map(|def| def.keys.iter().map(|(context, _)| *context))
            .filter(|context| !context.is_empty())
            .collect();
        let mut problems = Vec::new();
        let mut edits: Vec<(Option<String>, Chord, Option<ActionId>)> = Vec::new();
        for (context, entries) in &file {
            let named = if context == GLOBAL_TABLE {
                None
            } else if known.contains(&context.as_str()) {
                Some(context.clone())
            } else {
                problems.push(format!(
                    "[{context}] is not a context (known: {GLOBAL_TABLE}, {})",
                    unique(&known).join(", ")
                ));
                continue;
            };
            let Some(entries) = entries.as_table() else {
                problems.push(format!(
                    "{context} must be a table of `chord = \"action\"` lines"
                ));
                continue;
            };
            for (text, action) in entries {
                let at = format!("[{context}] \"{text}\"");
                let chord = match Chord::parse(text) {
                    Ok(chord) => chord,
                    Err(e) => {
                        problems.push(format!("{at}: {e}"));
                        continue;
                    }
                };
                let Some(action) = action.as_str() else {
                    problems.push(format!("{at}: the action must be a string"));
                    continue;
                };
                if action == UNBIND {
                    edits.push((named.clone(), chord, None));
                } else if let Some(def) = self.find(action) {
                    edits.push((named.clone(), chord, Some(def.id)));
                } else {
                    problems.push(format!("{at}: `{action}` is not an action (see `?`)"));
                }
            }
        }
        if !problems.is_empty() {
            return Err(KeymapError::Invalid(problems));
        }
        for (context, chord, action) in edits {
            match &context {
                // A global binding means "everywhere": it replaces the chord
                // in every context, or a default in `flows` would still win.
                None => self.unbind_everywhere(&chord),
                Some(name) => {
                    self.keys.unbind(&chord, Some(name));
                }
            }
            if let Some(id) = action {
                let help = self.find(id).map_or("", |def| def.help);
                self.keys.bind(&chord, context.as_deref(), id, help);
            }
        }
        Ok(())
    }

    fn unbind_everywhere(&mut self, chord: &Chord) {
        let text = chord.to_string();
        let contexts: Vec<Option<String>> = self
            .keys
            .bindings()
            .into_iter()
            .filter(|b| b.chord == text)
            .map(|b| b.context)
            .collect();
        for context in contexts {
            self.keys.unbind(chord, context.as_deref());
        }
    }
}

/// The context name of an action table entry; the empty name is global.
fn context_of(name: &str) -> Option<&str> {
    (name != GLOBAL).then_some(name)
}

fn unique<'a>(names: &[&'a str]) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for name in names {
        if !out.contains(name) {
            out.push(name);
        }
    }
    out
}

/// Where the user's keymap lives.
///
/// `$XDG_CONFIG_HOME/teapot/keymap.toml`, else `$HOME/.config/teapot/keymap.toml`.
/// A variable that is unset, empty or relative is ignored, as for the other
/// directories (`teapot_core::dirs`).
#[must_use]
pub fn user_path(env: &Env) -> Option<PathBuf> {
    let absolute = |name: &str| {
        env.get(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let base =
        absolute("XDG_CONFIG_HOME").or_else(|| absolute("HOME").map(|h| h.join(".config")))?;
    Some(base.join("teapot").join("keymap.toml"))
}

/// The file's text; `Err(None)` when there is no file (not a problem).
fn read_file(path: &Path) -> Result<String, Option<KeymapError>> {
    let unreadable = |e: &std::io::Error| {
        Some(KeymapError::Unreadable {
            path: path.to_owned(),
            reason: e.to_string(),
        })
    };
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(None),
        Err(e) => return Err(unreadable(&e)),
    };
    let mut text = String::new();
    // One byte more than the limit tells "too big" from "exactly full".
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| unreadable(&e))?;
    if u64::try_from(text.len()).map_or(true, |n| n > MAX_FILE_BYTES) {
        return Err(Some(KeymapError::TooLarge {
            path: path.to_owned(),
        }));
    }
    Ok(text)
}
