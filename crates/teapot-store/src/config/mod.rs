//! `config.toml`: load, typed section access, validation and atomic rewrite.
//!
//! `config.toml` holds what a person declares and might commit (plan 6.6):
//! scope, rules, pinned hosts, pass path and policy, rates, browser. Never
//! secrets: a section type must not have a field for a credential value;
//! credentials live in `project.db` and are referred to by name.
//!
//! # Sections
//!
//! Each top-level key is one section, typed in that section's own file
//! (`proxy.rs`, `hosts.rs`, `pass.rs`, ...), so adding a section never edits a
//! shared struct. A section is a serde type that implements [`Section`]:
//!
//! ```
//! use serde::{Deserialize, Serialize};
//! use teapot_store::config::{Applies, KeyInfo, Section};
//!
//! /// Section `example`.
//! #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
//! #[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
//! pub struct Example {
//!     pub listen: Option<String>,
//!     pub max_connections: Option<u32>,
//! }
//!
//! impl Section for Example {
//!     const NAME: &'static str = "example";
//!     // Every key, so `teapot config keys` lists it; a test holds this to
//!     // the struct above.
//!     const KEYS: &'static [KeyInfo] = &[
//!         KeyInfo::new("example.listen", "string", None, Applies::AtStart, "Where to listen."),
//!         KeyInfo::new("example.max-connections", "integer", None, Applies::AtStart, "Most connections.")
//!             .range(1, 4096),
//!     ];
//!
//!     fn check_range(&self) -> Result<(), String> {
//!         Ok(()) // nothing here has a range
//!     }
//! }
//! ```
//!
//! and registers it with one line in [`SECTIONS`] (`entry::<proxy::Proxy>(),`,
//! on its own line). `#[serde(default)]` makes an absent key take its default;
//! `deny_unknown_fields` rejects a misspelt one. Readers call
//! [`Config::section`]; writers [`Config::set_section`] and [`Config::save`].
//! The test `worked_example` below shows the whole cycle.
//!
//! # Unknown keys are rejected
//!
//! A key no section knows is an error at load and at save, naming the key and
//! the known sections. A misspelt `pass.requird = true` silently ignored would
//! be a policy the person thinks is on and is not; and with one home per
//! setting there is nothing legitimate to carry through unread. The cost: a
//! `config.toml` written by a newer teapot with a new section does not load in
//! an older one; the error says which key.
//!
//! # Rewrites
//!
//! The file is held as a `toml_edit` document, so a rewrite keeps the person's
//! comments, order and formatting outside the section that changed. [`Config::save`]
//! validates, writes a temporary file (mode 0600) in the same directory, syncs
//! it, renames it over `config.toml` and syncs the directory: a crash leaves
//! the old file or the new one, never a mix. Two writers race only between
//! themselves: commands that change the config go through the engine when one
//! is running (bn-lxs).
//!
//! Owner: bn-2my (load, atomic rewrite, the registry). Commands that set keys:
//! bn-lxs.

// M4 (notes/m4-layout.md, bn-1d7b): authz, challenge, crawl, jobs, sessions.
// M5 (notes/m5-layout.md, bn-2qw2): checks, report, scan.
pub mod authz;
pub mod browser;
pub mod budget;
pub mod challenge;
pub mod checks;
pub mod crawl;
pub mod hosts;
pub mod ignore;
pub mod intercept;
pub mod jobs;
pub mod log;
pub mod lua;
pub mod noise;
pub mod oob;
pub mod pass;
pub mod proxy;
pub mod report;
pub mod rules;
pub mod scan;
pub mod scope;
pub mod sessions;
pub mod upstream;
pub mod writer;

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use toml_edit::{DocumentMut, Item};

/// The largest `config.toml` read: a hand-written settings file is a few
/// kilobytes, and a hostile project must not make us read a huge one.
pub const MAX_CONFIG_LEN: u64 = 1024 * 1024;

/// A typed section of `config.toml`: the value under the top-level key
/// [`Section::NAME`].
///
/// `Default` is the value when the key is absent.
pub trait Section: Serialize + DeserializeOwned + Default {
    /// The top-level key.
    const NAME: &'static str;

    /// Every key the section accepts, with type, default, range and when a
    /// change takes effect (bn-3pxd; `teapot config keys`). It has no
    /// default, so a section cannot be added without it, and the test
    /// `every_section_lists_exactly_the_keys_it_accepts` holds it to the
    /// section's deserializer and ranges.
    const KEYS: &'static [KeyInfo];

    /// Checks the value is inside the ranges its keys allow, by calling the
    /// section's own `resolve()`-style step (the single source of the
    /// ranges). The message names the key and the valid range. It runs on
    /// every [`Config::validate`], so `config set`, `config reload` and engine
    /// start refuse the same value with the same words.
    ///
    /// Only what needs no context is checked here: a path relative to the
    /// project directory, or anything about the disk or network, stays a
    /// check at engine start.
    ///
    /// # Errors
    ///
    /// The message of the section's range error.
    fn check_range(&self) -> Result<(), String>;
}

/// When a change to a key reaches a running engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// The engine reads it when it starts; restart it to apply a change.
    AtStart,
    /// The engine reads it again at `config reload`. No key uses this yet:
    /// `config reload` only checks the file today.
    OnReload,
    /// A running engine uses the change at once. No key uses this yet: a
    /// change in `config.toml` (`config set`, `config unset` or a hand edit)
    /// is read at the next start for every key, and `config set` says
    /// `restart-to-apply`. What does apply at once is a section's own
    /// command, named in [`KeyInfo::change_with`].
    AtOnce,
}

impl Applies {
    /// The word in `config keys` output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AtStart => "at-start",
            Self::OnReload => "on-reload",
            Self::AtOnce => "at-once",
        }
    }
}

/// What `config keys` says about one key of a section.
///
/// `ty` is one of `integer`, `number` (a TOML float or integer; bn-yur1),
/// `boolean`, `string`, `path`, `address`, `string-list`, `table-list`,
/// `map`, or `enum:a|b|c` (the allowed words).
/// `default` is the TOML text a person would write for the default value, or
/// `None` when the key has no value of its own when absent (its help says
/// what happens). `min` and `max` bound an integer, inclusive, in the key's
/// unit. A key of a list of tables is written `section.list[].key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInfo {
    /// The dotted key.
    pub key: &'static str,
    /// The type, as above.
    pub ty: &'static str,
    /// The default as TOML text.
    pub default: Option<&'static str>,
    /// The least allowed value.
    pub min: Option<u64>,
    /// The largest allowed value.
    pub max: Option<u64>,
    /// When a change takes effect.
    pub applies: Applies,
    /// One line: what the key does, with its unit.
    pub help: &'static str,
    /// The command that changes this setting in a running engine at once
    /// and writes the file, when there is one (read from its handler, which
    /// both puts the change in force and saves it). `None`: only `config
    /// set` or a hand edit, which `applies` describes.
    pub change_with: Option<&'static str>,
}

impl KeyInfo {
    /// A key with no range.
    #[must_use]
    pub const fn new(
        key: &'static str,
        ty: &'static str,
        default: Option<&'static str>,
        applies: Applies,
        help: &'static str,
    ) -> Self {
        Self {
            key,
            ty,
            default,
            min: None,
            max: None,
            applies,
            help,
            change_with: None,
        }
    }

    /// Names the command that changes the key in a running engine at once.
    #[must_use]
    pub const fn change_with(mut self, command: &'static str) -> Self {
        self.change_with = Some(command);
        self
    }

    /// Sets the least allowed value.
    #[must_use]
    pub const fn min(mut self, min: u64) -> Self {
        self.min = Some(min);
        self
    }

    /// Sets the largest allowed value.
    #[must_use]
    pub const fn max(mut self, max: u64) -> Self {
        self.max = Some(max);
        self
    }

    /// Sets both ends of the range.
    #[must_use]
    pub const fn range(self, min: u64, max: u64) -> Self {
        self.min(min).max(max)
    }
}

/// `keys` with `command` as `change_with` on each that has none.
#[must_use]
pub const fn change_all<const N: usize>(
    mut keys: [KeyInfo; N],
    command: &'static str,
) -> [KeyInfo; N] {
    let mut i = 0;
    while i < N {
        if keys[i].change_with.is_none() {
            keys[i].change_with = Some(command);
        }
        i += 1;
    }
    keys
}

/// A registered section: its name, its keys and a check that a value parses
/// as it.
#[derive(Clone, Copy)]
pub struct SectionEntry {
    name: &'static str,
    keys: &'static [KeyInfo],
    check: fn(&toml::Value) -> Result<(), String>,
}

impl SectionEntry {
    /// The section's top-level key.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The section's keys ([`Section::KEYS`]).
    #[must_use]
    pub const fn keys(&self) -> &'static [KeyInfo] {
        self.keys
    }
}

/// Every key of every registered section, in registry order.
pub fn all_keys() -> impl Iterator<Item = &'static KeyInfo> {
    SECTIONS.iter().flat_map(|s| s.keys.iter())
}

impl std::fmt::Debug for SectionEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SectionEntry").field(&self.name).finish()
    }
}

/// The registry entry for `S`.
#[must_use]
pub const fn entry<S: Section>() -> SectionEntry {
    SectionEntry {
        name: S::NAME,
        keys: S::KEYS,
        check: check_value::<S>,
    }
}

fn check_value<S: Section>(value: &toml::Value) -> Result<(), String> {
    let section = value
        .clone()
        .try_into::<S>()
        .map_err(|e| e.message().to_owned())?;
    section.check_range()
}

/// Every section `config.toml` may hold. One line per section, added by the
/// bone that owns the section's file, each on its own line so merges do not
/// touch the same hunk.
pub static SECTIONS: &[SectionEntry] = &[
    // M2 (notes/m2-layout.md): each bone adds its line directly under its own
    // slot (`entry::<scope::Scope>(), // bn-1dh`).
    // bn-1dh: scope::Scope.
    entry::<scope::Scope>(), // bn-1dh
    // bn-g4f: rules::Rules.
    entry::<rules::Rules>(), // bn-g4f
    // bn-1he: intercept::Intercept.
    entry::<intercept::Intercept>(),
    // M3 (notes/m3-layout.md): each bone adds its line directly under its own slot.
    // bn-3pqx: lua::Lua (read by bn-2zkj, bn-2zqg, bn-3tp9).
    entry::<lua::Lua>(),
    // bn-272e: noise::Noise.
    entry::<noise::Noise>(),
    // M4 (notes/m4-layout.md): each bone adds its line directly under its own slot.
    // bn-1woy: jobs::Jobs.
    entry::<jobs::Jobs>(),
    // bn-39r3: sessions::Sessions (bn-4rt6 adds `default` inside it).
    entry::<sessions::Sessions>(),
    // bn-3n26: crawl::Crawl (bn-1gy3 adds `quiet-max` inside it).
    entry::<crawl::Crawl>(),
    // bn-175c: challenge::Challenge (bn-1jao adds `signatures` inside it).
    entry::<challenge::Challenge>(),
    // bn-yur1: authz::Authz.
    entry::<authz::Authz>(),
    // M5 (notes/m5-layout.md): each bone adds its line directly under its own slot.
    // bn-z0m3: scan::Scan (bn-zjj3 adds `repro-max` inside it).
    entry::<scan::Scan>(),
    // bn-hga0: checks::Checks.
    entry::<checks::Checks>(),
    // bn-2zjr: report::Report.
    entry::<report::Report>(),
    // (bn-ouw4: `mode` is a key of proxy::Proxy, below; no new section.)
    entry::<proxy::Proxy>(),        // bn-1kw
    entry::<hosts::Hosts>(),        // bn-3as
    entry::<pass::Pass>(),          // bn-3e1
    entry::<ignore::IgnoreHosts>(), // bn-1v0
    entry::<browser::Browser>(),    // bn-1a5
    entry::<budget::Budget>(),      // bn-ndu
    entry::<writer::Writer>(),      // bn-2m6
    entry::<log::Log>(),            // bn-1du
    // M6 (notes/m6-layout.md): only sections newly required by the owning bone.
    // M7 (plan 9.12): bn-a4rr: oob::Oob, the out-of-band interaction server.
    entry::<oob::Oob>(),
    entry::<upstream::Upstream>(), // bn-x7lj: per-host upstream backend.
                                   // bn-1ym2: Any separate native HTTP/2 limits section. Prefer the existing proxy section.
                                   // bn-2f58: Any separate WebSocket section. Prefer the existing intercept section for its rules.
                                   // bn-rii2: Any separate SOCKS listener section. Prefer the existing proxy section.
                                   // bn-1mm4: Any separate protection section. Prefer the existing challenge section.
                                   // bn-33km: Any separate job clearance section. Prefer the existing challenge section.
];

/// `config.toml` could not be read, validated or written.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A file system operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// `config.toml` is a symlink or not a regular file.
    #[error("{} is not a regular file", path.display())]
    NotAFile {
        /// The file.
        path: PathBuf,
    },
    /// The file is over [`MAX_CONFIG_LEN`].
    #[error("{} is larger than {MAX_CONFIG_LEN} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// Saving would make the file longer than [`MAX_CONFIG_LEN`], which the
    /// loader refuses. Nothing was written.
    #[error("{} would be larger than {MAX_CONFIG_LEN} bytes after this change; nothing was written", path.display())]
    WouldBeTooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The file is not valid TOML.
    #[error("{}: {message}", path.display())]
    Syntax {
        /// The file.
        path: PathBuf,
        /// The parser's message, with line and column.
        message: String,
    },
    /// A top-level key that no section knows.
    #[error("{}: unknown setting `{name}`; known sections: {known}", path.display())]
    UnknownSection {
        /// The file.
        path: PathBuf,
        /// The key.
        name: String,
        /// The registered section names, comma-separated.
        known: String,
    },
    /// A section's value does not fit its type (wrong type, unknown key).
    #[error("{}: in [{name}]: {message}", path.display())]
    Section {
        /// The file.
        path: PathBuf,
        /// The section.
        name: String,
        /// What is wrong.
        message: String,
    },
}

/// A loaded `config.toml`.
#[derive(Debug, Clone)]
pub struct Config {
    path: PathBuf,
    doc: DocumentMut,
    registry: &'static [SectionEntry],
    /// The file's lock, when it was loaded to be changed
    /// ([`Config::load_for_edit`]); released when the last clone goes.
    held: Option<Arc<ConfigLock>>,
}

impl Config {
    /// Loads and validates `path` (`ProjectDir::config_path`) against
    /// [`SECTIONS`]. A missing file is an empty configuration.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for an unreadable, oversized, malformed or invalid file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with(path, SECTIONS)
    }

    /// As [`Config::load`] with another section registry (tests).
    ///
    /// # Errors
    ///
    /// As [`Config::load`].
    pub fn load_with(path: &Path, registry: &'static [SectionEntry]) -> Result<Self, ConfigError> {
        let config = Self::read(path, registry)?;
        config.validate()?;
        Ok(config)
    }

    /// As [`Config::load_with`], after taking the file's [`ConfigLock`],
    /// which this `Config` (and its clones) keep until dropped: no other
    /// command reads the file to change it until this one has saved
    /// (bn-1yqm review th-30yu3f).
    ///
    /// # Errors
    ///
    /// As [`Config::load`], or the lock's.
    pub fn load_for_edit(
        path: &Path,
        registry: &'static [SectionEntry],
    ) -> Result<Self, ConfigError> {
        let held = ConfigLock::acquire(path)?;
        let mut config = Self::load_with(path, registry)?;
        config.held = Some(Arc::new(held));
        Ok(config)
    }

    /// Reads rules for display, including stored patterns that fail to compile.
    ///
    /// # Errors
    /// The file could not be read or parsed, or its rules have invalid fields.
    pub fn read_rules_for_inspection(path: &Path) -> Result<rules::Rules, ConfigError> {
        let config = Self::read(path, SECTIONS)?;
        config.validate_sections(true)?;
        let rules = config.section::<rules::Rules>()?;
        rules
            .check_fields()
            .map_err(|message| config.section_error("rules", message))?;
        Ok(rules)
    }

    fn read(path: &Path, registry: &'static [SectionEntry]) -> Result<Self, ConfigError> {
        let text = match read_limited(path) {
            Ok(text) => text,
            Err(ConfigError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                String::new()
            }
            Err(e) => return Err(e),
        };
        Self::parse_document(path, &text, registry)
    }

    /// Parses `text` as the contents of `path` and validates it against
    /// `registry`. Nothing is read from disk.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Syntax`], [`ConfigError::UnknownSection`] or
    /// [`ConfigError::Section`].
    pub fn parse_with(
        path: &Path,
        text: &str,
        registry: &'static [SectionEntry],
    ) -> Result<Self, ConfigError> {
        let config = Self::parse_document(path, text, registry)?;
        config.validate()?;
        Ok(config)
    }

    fn parse_document(
        path: &Path,
        text: &str,
        registry: &'static [SectionEntry],
    ) -> Result<Self, ConfigError> {
        let doc = text
            .parse::<DocumentMut>()
            .map_err(|e| ConfigError::Syntax {
                path: path.to_owned(),
                message: e.to_string(),
            })?;
        Ok(Self {
            path: path.to_owned(),
            doc,
            registry,
            held: None,
        })
    }

    /// The file this configuration is saved to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Section `S`, or its default when absent.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Section`] when the value does not fit `S`.
    pub fn section<S: Section>(&self) -> Result<S, ConfigError> {
        let Some(item) = self.doc.get(S::NAME) else {
            return Ok(S::default());
        };
        let value =
            item_to_value(S::NAME, item).map_err(|message| self.section_error(S::NAME, message))?;
        value
            .try_into::<S>()
            .map_err(|e| self.section_error(S::NAME, e.message().to_owned()))
    }

    /// Replaces section `S` with `value`. Comments and layout outside the
    /// section are kept; inside it they are rewritten. Call [`Config::save`]
    /// to write the file.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Section`] when `value` cannot be written as TOML.
    pub fn set_section<S: Section>(&mut self, value: &S) -> Result<(), ConfigError> {
        let item = value_to_item(S::NAME, value).map_err(|m| self.section_error(S::NAME, m))?;
        match item {
            Some(item) => {
                self.doc.insert(S::NAME, item);
            }
            None => {
                self.doc.remove(S::NAME);
            }
        }
        Ok(())
    }

    /// Removes a section, so it takes its default.
    pub fn remove_section(&mut self, name: &str) {
        self.doc.remove(name);
    }

    /// The document, for reading keys generically (`config get`, `config
    /// list`).
    #[must_use]
    pub const fn document(&self) -> &DocumentMut {
        &self.doc
    }

    /// The document, for key-level edits that keep comments (`config set`,
    /// `config unset`, bn-lxs). [`Config::save`] validates the result.
    pub const fn document_mut(&mut self) -> &mut DocumentMut {
        &mut self.doc
    }

    /// Checks every top-level key against the registry.
    ///
    /// # Errors
    ///
    /// The first [`ConfigError::UnknownSection`] or [`ConfigError::Section`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_sections(false)
    }

    fn validate_sections(&self, inspect_rules: bool) -> Result<(), ConfigError> {
        for (name, item) in self.doc.iter() {
            if inspect_rules && name == "rules" {
                continue;
            }
            let Some(entry) = self.registry.iter().find(|e| e.name == name) else {
                let mut known = String::new();
                for (i, e) in self.registry.iter().enumerate() {
                    let sep = if i == 0 { "" } else { ", " };
                    let _ = write!(known, "{sep}{}", e.name);
                }
                if known.is_empty() {
                    known.push_str("none");
                }
                return Err(ConfigError::UnknownSection {
                    path: self.path.clone(),
                    name: name.to_owned(),
                    known,
                });
            };
            let value = item_to_value(name, item).map_err(|m| self.section_error(name, m))?;
            (entry.check)(&value).map_err(|m| self.section_error(name, m))?;
        }
        Ok(())
    }

    /// The file's text as it would be saved.
    #[must_use]
    pub fn to_text(&self) -> String {
        self.doc.to_string()
    }

    /// Validates and writes the file atomically: temporary file (0600) in the
    /// same directory, sync, rename over `config.toml`, sync the directory.
    ///
    /// # Errors
    ///
    /// Validation errors (nothing is written), [`ConfigError::WouldBeTooLarge`] when
    /// the result is over [`MAX_CONFIG_LEN`] (the loader would refuse it), or
    /// [`ConfigError::Io`]; on an error the old file is left as it was.
    pub fn save(&self) -> Result<(), ConfigError> {
        self.validate()?;
        write_atomic(&self.path, self.to_text().as_bytes())
    }

    fn section_error(&self, name: &str, message: String) -> ConfigError {
        ConfigError::Section {
            path: self.path.clone(),
            name: name.to_owned(),
            message,
        }
    }
}

/// The value of top-level `item` named `name`, as a plain TOML value.
fn item_to_value(name: &str, item: &Item) -> Result<toml::Value, String> {
    let mut doc = DocumentMut::new();
    doc.insert(name, item.clone());
    let mut table: toml::Table =
        toml::from_str(&doc.to_string()).map_err(|e| e.message().to_owned())?;
    table
        .remove(name)
        .ok_or_else(|| format!("section {name} has no value"))
}

/// `value` as a top-level item named `name`; `None` when it serializes to
/// nothing (an absent option).
fn value_to_item<S: Serialize>(name: &str, value: &S) -> Result<Option<Item>, String> {
    let value = toml::Value::try_from(value).map_err(|e| e.to_string())?;
    let mut table = toml::Table::new();
    table.insert(name.to_owned(), value);
    let text = toml::to_string(&table).map_err(|e| e.to_string())?;
    let mut doc = text.parse::<DocumentMut>().map_err(|e| e.to_string())?;
    Ok(doc.remove(name))
}

/// Reads `path` as UTF-8, refusing symlinks and files over [`MAX_CONFIG_LEN`].
fn read_limited(path: &Path) -> Result<String, ConfigError> {
    let io_err = |source| ConfigError::Io {
        path: path.to_owned(),
        source,
    };
    let meta = path.symlink_metadata().map_err(io_err)?;
    if !meta.file_type().is_file() {
        return Err(ConfigError::NotAFile {
            path: path.to_owned(),
        });
    }
    let file = File::open(path).map_err(io_err)?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if bytes.len() as u64 > MAX_CONFIG_LEN {
        return Err(ConfigError::TooLarge {
            path: path.to_owned(),
        });
    }
    String::from_utf8(bytes).map_err(|e| ConfigError::Syntax {
        path: path.to_owned(),
        message: format!("not UTF-8: {e}"),
    })
}

/// An exclusive hold on a project's `config.toml` (bn-1yqm review th-30yu3f).
///
/// Every command that reads the file to change it takes this first and
/// keeps it until it has written, so no two of them interleave, and a
/// command that checks the file and then writes elsewhere (the session
/// capture) can keep every other writer out until it is done.
///
/// It is a blocking `flock(2)` on the directory that holds the file (the
/// file itself is replaced on every save, so it cannot carry the lock).
/// The kernel releases it when the holder exits. It is taken per open file
/// description: a second [`ConfigLock::acquire`], even on the same thread,
/// waits for the first to be dropped.
///
/// Threat model: the lock is advisory and keeps teapot's own writers apart.
/// A process that writes `config.toml` without it is a local actor with
/// write access to the user's configuration, which can put any value there
/// at any time; nothing teapot proves about the file (such as the session
/// capture's proof that no removed redirect value is declared, which
/// defends against values that arrive in recorded traffic) defends against
/// it, and such a writer is out of scope. Teapot only notices when the file
/// is not what it wrote, and then neither overwrites it nor reports success.
#[derive(Debug)]
pub struct ConfigLock {
    _dir: File,
}

impl ConfigLock {
    /// Waits for, then takes, the lock of the `config.toml` at `path`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`] when its directory cannot be opened or locked.
    pub fn acquire(path: &Path) -> Result<Self, ConfigError> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let io_err = |source| ConfigError::Io {
            path: dir.to_owned(),
            source,
        };
        let file = File::open(dir).map_err(io_err)?;
        file.lock().map_err(io_err)?;
        Ok(Self { _dir: file })
    }
}

/// Replaces the file at `path` with `contents` atomically (a temporary file,
/// mode 0600, renamed over it), as [`Config::save`] writes `config.toml`;
/// for a caller that puts back bytes it read, under the [`ConfigLock`].
///
/// # Errors
///
/// [`ConfigError::Io`]; the old file is then left as it was.
pub fn replace_file(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    write_atomic(path, contents)
}

/// Replaces `path` with `contents` atomically, mode 0600.
///
/// Every writer of `config.toml` ([`Config::save`], [`replace_file`]) ends
/// here, so the read cap is enforced once: a file the loader would refuse
/// ([`MAX_CONFIG_LEN`]) is never written, and the old file is left as it was.
fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    if contents.len() as u64 > MAX_CONFIG_LEN {
        return Err(ConfigError::WouldBeTooLarge {
            path: path.to_owned(),
        });
    }
    let io_err = |p: &Path, source| ConfigError::Io {
        path: p.to_owned(),
        source,
    };
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map_or_else(|| "config".into(), |n| n.to_string_lossy().into_owned());
    let suffix = getrandom::u64().map_err(|e| io_err(path, io::Error::other(e.to_string())))?;
    let tmp = dir.join(format!(".{name}.{suffix:016x}.tmp"));

    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(path, e));
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, e))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use serde::Deserialize;

    use super::*;

    /// The worked example: how a section file (`proxy.rs`, `hosts.rs`, ...)
    /// plugs in.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
    struct Example {
        listen: Option<String>,
        max_connections: Option<u32>,
        hosts: Vec<String>,
    }

    impl Section for Example {
        const NAME: &'static str = "example";
        const KEYS: &'static [KeyInfo] = &[
            KeyInfo::new("example.listen", "string", None, Applies::AtStart, "Listen"),
            KeyInfo::new(
                "example.max-connections",
                "integer",
                None,
                Applies::AtStart,
                "Most connections",
            )
            .range(1, 4096),
            KeyInfo::new(
                "example.hosts",
                "string-list",
                Some("[]"),
                Applies::AtStart,
                "Hosts",
            ),
        ];

        fn check_range(&self) -> Result<(), String> {
            match self.max_connections {
                Some(0 | 4097..) => {
                    Err("example.max-connections must be between 1 and 4096".to_owned())
                }
                _ => Ok(()),
            }
        }
    }

    /// A section whose value is not a table: a top-level array.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    struct IgnoreList(Vec<String>);

    impl Section for IgnoreList {
        const NAME: &'static str = "ignore-hosts";
        const KEYS: &'static [KeyInfo] = &[KeyInfo::new(
            "ignore-hosts",
            "string-list",
            Some("[]"),
            Applies::AtStart,
            "Hosts",
        )];

        fn check_range(&self) -> Result<(), String> {
            Ok(())
        }
    }

    static REGISTRY: &[SectionEntry] = &[entry::<Example>(), entry::<IgnoreList>()];

    const TEXT: &str = "\
# My project. Keep this comment.
ignore-hosts = [\"*.apple.com\"] # trailing comment

# The proxy example.
[example]
listen = \"127.0.0.1:8080\"
";

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
    }

    #[test]
    fn worked_example() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, TEXT).expect("write");

        // Load: absent keys take defaults.
        let mut config = Config::load_with(&path, REGISTRY).expect("load");
        let mut example: Example = config.section().expect("section");
        assert_eq!(
            example,
            Example {
                listen: Some("127.0.0.1:8080".to_owned()),
                ..Example::default()
            }
        );
        assert_eq!(
            config.section::<IgnoreList>().expect("ignore").0,
            ["*.apple.com"]
        );

        // Change, save, reload.
        example.max_connections = Some(64);
        config.set_section(&example).expect("set");
        config.save().expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("# My project. Keep this comment."), "{text}");
        assert!(text.contains("# trailing comment"), "{text}");
        assert!(text.contains("max-connections = 64"), "{text}");
        let reloaded = Config::load_with(&path, REGISTRY).expect("reload");
        assert_eq!(reloaded.section::<Example>().expect("section"), example);
        assert_eq!(mode(&path), 0o600);

        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["config.toml"]);
    }

    #[test]
    fn missing_file_is_empty_and_save_creates_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        let mut config = Config::load_with(&path, REGISTRY).expect("load");
        assert_eq!(
            config.section::<Example>().expect("default"),
            Example::default()
        );
        config
            .set_section(&IgnoreList(vec!["a".to_owned()]))
            .expect("set");
        config.save().expect("save");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "ignore-hosts = [\"a\"]\n"
        );
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let path = Path::new("config.toml");
        let err = Config::parse_with(path, "[exmaple]\nlisten = \"x\"\n", REGISTRY)
            .expect_err("unknown section");
        assert!(
            matches!(&err, ConfigError::UnknownSection { name, known, .. }
                if name == "exmaple" && known == "example, ignore-hosts"),
            "{err}"
        );
        let err = Config::parse_with(path, "[example]\nlisen = \"x\"\n", REGISTRY)
            .expect_err("unknown key");
        assert!(
            matches!(&err, ConfigError::Section { name, message, .. }
                if name == "example" && message.contains("lisen")),
            "{err}"
        );
        let err = Config::parse_with(path, "[example]\nmax-connections = \"many\"\n", REGISTRY)
            .expect_err("wrong type");
        assert!(matches!(err, ConfigError::Section { .. }), "{err}");
        let err = Config::parse_with(path, "[example\n", REGISTRY).expect_err("syntax");
        assert!(matches!(err, ConfigError::Syntax { .. }), "{err}");
        // The real registry starts empty, so any key is unknown until a
        // section bone registers its section.
        let err = Config::parse_with(path, "x = 1\n", SECTIONS).expect_err("empty");
        assert!(err.to_string().contains("unknown setting `x`"), "{err}");
    }

    #[test]
    fn invalid_edit_is_not_saved() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, TEXT).expect("write");
        let mut config = Config::load_with(&path, REGISTRY).expect("load");
        config.document_mut()["example"]["bogus"] = toml_edit::value(1);
        assert!(config.save().is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), TEXT);
        // A valid key-level edit keeps the comments.
        let mut config = Config::load_with(&path, REGISTRY).expect("load");
        config.document_mut()["example"]["max-connections"] = toml_edit::value(8);
        config.save().expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("# The proxy example."), "{text}");
        assert!(text.contains("max-connections = 8"), "{text}");
    }

    #[test]
    fn a_save_over_the_read_cap_is_refused_and_leaves_the_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        // The largest file the loader takes, then one more byte.
        let cap = usize::try_from(MAX_CONFIG_LEN).expect("len");
        let mut text = vec![b'a'; cap - 1];
        text[0] = b'#';
        text.push(b'\n');
        std::fs::write(&path, &text).expect("write");
        let mut config = Config::load_with(&path, REGISTRY).expect("a file at the cap loads");
        config.document_mut()["example"]["listen"] = toml_edit::value("x");
        let err = config.save().expect_err("over the cap");
        assert!(matches!(err, ConfigError::WouldBeTooLarge { .. }), "{err}");
        assert_eq!(std::fs::read(&path).expect("read"), text);
        Config::load_with(&path, REGISTRY).expect("still loads");
        let err = replace_file(&path, &vec![b'#'; cap + 1]).expect_err("over the cap");
        assert!(matches!(err, ConfigError::WouldBeTooLarge { .. }), "{err}");
        assert_eq!(std::fs::read(&path).expect("read"), text);
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(tmp.path()).expect("dir").count(), 1);
    }

    #[test]
    fn hostile_files_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let big = tmp.path().join("big.toml");
        std::fs::write(
            &big,
            vec![b'#'; usize::try_from(MAX_CONFIG_LEN).expect("len") + 1],
        )
        .expect("write");
        assert!(matches!(
            Config::load_with(&big, REGISTRY),
            Err(ConfigError::TooLarge { .. })
        ));
        let link = tmp.path().join("link.toml");
        std::os::unix::fs::symlink(&big, &link).expect("symlink");
        assert!(matches!(
            Config::load_with(&link, REGISTRY),
            Err(ConfigError::NotAFile { .. })
        ));
        let bin = tmp.path().join("bin.toml");
        std::fs::write(&bin, b"\xff\xfe").expect("write");
        assert!(matches!(
            Config::load_with(&bin, REGISTRY),
            Err(ConfigError::Syntax { .. })
        ));
    }

    #[test]
    fn removing_a_section_restores_its_default() {
        let mut config = Config::parse_with(Path::new("c.toml"), TEXT, REGISTRY).expect("parse");
        config.remove_section(Example::NAME);
        assert_eq!(
            config.section::<Example>().expect("default"),
            Example::default()
        );
        assert!(config.to_text().contains("ignore-hosts"));
    }

    #[test]
    fn out_of_range_values_are_refused_naming_key_and_range() {
        let cases = [
            ("[proxy]\nworkers = 0\n", "workers = 0", "1 to 256"),
            (
                "[budget]\nwarn-percent = 5\n",
                "budget.warn-percent",
                "between 50 and 99",
            ),
            (
                "[writer]\nbatch-records = 0\n",
                "writer.batch-records",
                "at least 1",
            ),
            (
                "[log]\nkeep-files = 99\n",
                "log.keep-files",
                "between 1 and 20",
            ),
        ];
        for (text, key, range) in cases {
            let err = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect_err(text);
            let message = err.to_string();
            assert!(matches!(err, ConfigError::Section { .. }), "{message}");
            assert!(
                message.contains(key) && message.contains(range),
                "{message}"
            );
        }
        // The same check refuses an edit before it is saved.
        let mut config = Config::parse_with(Path::new("c.toml"), "", SECTIONS).expect("parse");
        config.document_mut()["budget"]["warn-percent"] = toml_edit::value(5);
        assert!(config.validate().is_err());
        // Sections whose ranges need context validate their types only.
        let text = "[pass]\npath = \"../elsewhere.toml\"\n[hosts]\n\"a.test\" = \"10.0.0.1\"\n";
        Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect("valid");
    }

    // ---- The keys metadata (bn-3pxd) -------------------------------------

    /// A key no section accepts: the probe that makes serde list the fields.
    const PROBE: &str = "zz-probe-key";

    /// Keys that sit beside a flattened map of named tables, which the probe
    /// below cannot see (each is tested by its section).
    const FLATTENED_BESIDE_MAP: &[&str] = &["sessions.default"];

    /// The declared keys of one section as a tree, so a nested key
    /// (`intercept.rules[].name`) is checked against the fields of the
    /// nested table.
    #[derive(Default)]
    struct Node {
        children: std::collections::BTreeMap<String, Self>,
        /// The value is a list of tables.
        list: bool,
    }

    fn tree(entry: &SectionEntry) -> Node {
        let mut root = Node::default();
        for info in entry.keys {
            let rest = info.key.strip_prefix(entry.name).expect("key has prefix");
            let mut node = &mut root;
            for token in rest.split('.').filter(|t| !t.is_empty()) {
                if token == "[]" {
                    node.list = true;
                    continue;
                }
                let (name, list) = token
                    .strip_suffix("[]")
                    .map_or((token, false), |name| (name, true));
                node = node.children.entry(name.to_owned()).or_default();
                node.list |= list;
            }
        }
        root
    }

    /// `inner` at `steps`: a field name is a table, `[]` a one-item list.
    fn wrap(steps: &[String], inner: toml::Value) -> toml::Value {
        steps.iter().rev().fold(inner, |value, step| {
            if step == "[]" {
                toml::Value::Array(vec![value])
            } else {
                let mut table = toml::Table::new();
                table.insert(step.clone(), value);
                toml::Value::Table(table)
            }
        })
    }

    /// The fields the section's deserializer accepts at `steps`, read from
    /// serde's own "unknown field, expected" message; `None` when the value
    /// there is not a struct (a list of strings, a map).
    fn accepted(entry: &SectionEntry, steps: &[String]) -> Option<Vec<String>> {
        let mut probe = toml::Table::new();
        probe.insert(PROBE.to_owned(), toml::Value::Integer(1));
        let message = (entry.check)(&wrap(steps, toml::Value::Table(probe))).err()?;
        if !message.contains(&format!("`{PROBE}`")) {
            return None;
        }
        if message.contains("no fields") {
            return Some(Vec::new());
        }
        let (_, rest) = message.split_once("expected")?;
        Some(
            rest.split('`')
                .skip(1)
                .step_by(2)
                .map(str::to_owned)
                .collect(),
        )
    }

    fn verify(
        entry: &SectionEntry,
        node: &Node,
        mut steps: Vec<String>,
        path: &str,
        out: &mut Vec<String>,
    ) {
        if node.list {
            steps.push("[]".to_owned());
        }
        if node.children.is_empty() && !node.list {
            return;
        }
        let Some(fields) = accepted(entry, &steps) else {
            // Not a struct: the keys are placeholders (`hosts.<name>`).
            for name in node.children.keys() {
                // bn-4rt6: `sessions.default` sits beside a flattened map of
                // named tables, so serde cannot list it; the section's own
                // test (`the_default_session_is_a_key_beside_the_tables_and_is_checked`)
                // holds it to the deserializer.
                if !name.starts_with('<')
                    && !FLATTENED_BESIDE_MAP.contains(&format!("{path}.{name}").as_str())
                {
                    out.push(format!(
                        "{path}.{name}: the section reads no named fields there (is \
                         deny_unknown_fields missing?), so the key cannot be checked"
                    ));
                }
            }
            return;
        };
        for field in &fields {
            if !node.children.contains_key(field) {
                out.push(format!(
                    "{path}.{field} is accepted but KEYS does not list it"
                ));
            }
        }
        for (name, child) in &node.children {
            if !fields.contains(name) {
                out.push(format!(
                    "{path}.{name} is in KEYS but the section does not accept it"
                ));
                continue;
            }
            let mut next = steps.clone();
            next.push(name.clone());
            verify(entry, child, next, &format!("{path}.{name}"), out);
        }
    }

    fn toml_value(text: &str) -> toml::Value {
        let mut table: toml::Table = format!("v = {text}").parse().expect("default is TOML");
        table.remove("v").expect("v")
    }

    /// Everything wrong with the keys of `registry`'s sections.
    fn problems(registry: &[SectionEntry]) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for entry in registry {
            if entry.keys.is_empty() {
                out.push(format!("section {} lists no keys", entry.name));
            }
            verify(entry, &tree(entry), Vec::new(), entry.name, &mut out);
            for info in entry.keys {
                let key = info.key;
                if !seen.insert(key) {
                    out.push(format!("{key} is listed twice"));
                }
                let own = key == entry.name
                    || [".", "[]"].iter().any(|sep| {
                        key.strip_prefix(entry.name)
                            .is_some_and(|r| r.starts_with(sep))
                    });
                if !own {
                    out.push(format!("{key} is not under section {}", entry.name));
                }
                if info.help.trim().is_empty() || info.help.ends_with('.') {
                    out.push(format!("{key}: help is empty or ends with a full stop"));
                }
                let ty_ok = matches!(
                    info.ty,
                    "integer"
                        | "number"
                        | "boolean"
                        | "string"
                        | "path"
                        | "address"
                        | "string-list"
                        | "table-list"
                        | "map"
                ) || info
                    .ty
                    .strip_prefix("enum:")
                    .is_some_and(|w| w.contains('|'));
                if !ty_ok {
                    out.push(format!("{key}: unknown type {}", info.ty));
                }
                if (info.min.is_some() || info.max.is_some()) && info.ty != "integer" {
                    out.push(format!("{key}: only an integer has a range"));
                }
                if let (Some(min), Some(max)) = (info.min, info.max)
                    && min > max
                {
                    out.push(format!("{key}: min is over max"));
                }
                if let Some(default) = info.default
                    && format!("v = {default}").parse::<toml::Table>().is_err()
                {
                    out.push(format!("{key}: default {default} is not TOML"));
                }
                check_values(entry, info, &mut out);
            }
        }
        out
    }

    /// A direct field of a table section (`proxy.port`), or the whole value
    /// of a list section (`ignore-hosts`): the keys whose default, range and
    /// words can be tried against the section's own check.
    fn check_values(entry: &SectionEntry, info: &KeyInfo, out: &mut Vec<String>) {
        let key = info.key;
        let value_at = |value: toml::Value| {
            if key == entry.name {
                value
            } else {
                let field = key
                    .strip_prefix(entry.name)
                    .and_then(|r| r.strip_prefix('.'));
                wrap(&[field.unwrap_or_default().to_owned()], value)
            }
        };
        let direct = key == entry.name
            || key
                .strip_prefix(entry.name)
                .and_then(|r| r.strip_prefix('.'))
                .is_some_and(|f| !f.contains(['.', '[', '<']));
        if !direct {
            return;
        }
        let mut expect = |value: toml::Value, ok: bool, what: &str| {
            let result = (entry.check)(&value_at(value));
            if result.is_ok() != ok {
                out.push(format!(
                    "{key}: {what} should be {} but the section says {result:?}",
                    if ok { "accepted" } else { "refused" }
                ));
            }
        };
        if let Some(default) = info.default {
            expect(toml_value(default), true, &format!("the default {default}"));
        }
        if info.ty == "integer" {
            let int = |n: u64| toml::Value::Integer(i64::try_from(n).expect("fits"));
            if let Some(min) = info.min {
                expect(int(min), true, &format!("the minimum {min}"));
                if min > 0 {
                    expect(
                        int(min - 1),
                        false,
                        &format!("{}, under the minimum", min - 1),
                    );
                }
            }
            if let Some(max) = info.max {
                expect(int(max), true, &format!("the maximum {max}"));
                expect(
                    int(max + 1),
                    false,
                    &format!("{}, over the maximum", max + 1),
                );
            }
        }
        if let Some(words) = info.ty.strip_prefix("enum:") {
            for word in words.split('|') {
                expect(toml::Value::String(word.to_owned()), true, word);
            }
            expect(
                toml::Value::String("zz-not-a-word".to_owned()),
                false,
                "a word that is not listed",
            );
        }
        if info.ty == "boolean" {
            expect(toml::Value::Boolean(true), true, "true");
            expect(toml::Value::Boolean(false), true, "false");
            expect(toml::Value::String("zz".to_owned()), false, "a string");
        }
    }

    #[test]
    fn every_section_lists_exactly_the_keys_it_accepts() {
        // Walks the real registry: a section added to `SECTIONS` without its
        // keys, with a key its deserializer does not accept, or with a key
        // missing, fails here, as does a default, range or word that the
        // section's own check does not agree with.
        let found = problems(SECTIONS);
        assert!(found.is_empty(), "{}", found.join("\n"));
        assert!(all_keys().count() > 60, "the registry lists its keys");
    }

    #[test]
    fn every_key_applies_at_start_while_config_set_says_restart_to_apply() {
        // `config set`, `config unset` and `config reload` always advise
        // `restart-to-apply` (crates/teapot-engine/src/commands/config.rs,
        // `restart_advice`): the engine has no live-reload hook, so no key may
        // claim more. Change this test together with the first key that the
        // engine really reloads, and with `restart_advice`.
        let wrong: Vec<_> = all_keys()
            .filter(|k| k.applies != Applies::AtStart)
            .map(|k| k.key)
            .collect();
        assert!(wrong.is_empty(), "not at-start: {wrong:?}");
    }

    /// A section that forgot a key.
    #[derive(Debug, Default, Serialize, Deserialize)]
    #[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
    struct Lacking {
        a: Option<u32>,
        b: Option<u32>,
    }

    impl Section for Lacking {
        const NAME: &'static str = "lacking";
        const KEYS: &'static [KeyInfo] = &[KeyInfo::new(
            "lacking.a",
            "integer",
            None,
            Applies::AtStart,
            "One",
        )];

        fn check_range(&self) -> Result<(), String> {
            Ok(())
        }
    }

    /// A section whose metadata lists a key it does not accept and a wrong
    /// range.
    #[derive(Debug, Default, Serialize, Deserialize)]
    #[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
    struct Invented {
        a: Option<u32>,
    }

    impl Section for Invented {
        const NAME: &'static str = "invented";
        const KEYS: &'static [KeyInfo] = &[
            KeyInfo::new("invented.a", "integer", Some("1"), Applies::AtStart, "One").range(1, 9),
            KeyInfo::new("invented.c", "boolean", None, Applies::AtStart, "Two"),
        ];

        fn check_range(&self) -> Result<(), String> {
            match self.a {
                Some(10..) => Err("too big".to_owned()),
                _ => Ok(()),
            }
        }
    }

    #[test]
    fn the_keys_test_catches_a_missing_a_invented_and_a_wrong_key() {
        static BAD: &[SectionEntry] = &[entry::<Lacking>(), entry::<Invented>()];
        let found = problems(BAD).join("\n");
        assert!(
            found.contains("lacking.b is accepted but KEYS does not list it"),
            "{found}"
        );
        assert!(
            found.contains("invented.c is in KEYS but the section does not accept it"),
            "{found}"
        );
        // `min = 1` is wrong too: the section accepts 0, and the test says so.
        assert!(
            found.contains("invented.a: 0, under the minimum"),
            "{found}"
        );
        // The worked example's keys are complete.
        assert!(problems(REGISTRY).is_empty(), "{:?}", problems(REGISTRY));
    }
}
