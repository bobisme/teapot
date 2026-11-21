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
//! use teapot_store::config::Section;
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

pub mod browser;
pub mod budget;
pub mod hosts;
pub mod ignore;
pub mod intercept;
pub mod log;
pub mod lua;
pub mod noise;
pub mod pass;
pub mod proxy;
pub mod rules;
pub mod scope;
pub mod writer;

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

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

/// A registered section: its name and a check that a value parses as it.
#[derive(Clone, Copy)]
pub struct SectionEntry {
    name: &'static str,
    check: fn(&toml::Value) -> Result<(), String>,
}

impl SectionEntry {
    /// The section's top-level key.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }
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
    entry::<proxy::Proxy>(),        // bn-1kw
    entry::<hosts::Hosts>(),        // bn-3as
    entry::<pass::Pass>(),          // bn-3e1
    entry::<ignore::IgnoreHosts>(), // bn-1v0
    entry::<browser::Browser>(),    // bn-1a5
    entry::<budget::Budget>(),      // bn-ndu
    entry::<writer::Writer>(),      // bn-2m6
    entry::<log::Log>(),            // bn-1du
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
        let text = match read_limited(path) {
            Ok(text) => text,
            Err(ConfigError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                String::new()
            }
            Err(e) => return Err(e),
        };
        Self::parse_with(path, &text, registry)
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
        let doc = text
            .parse::<DocumentMut>()
            .map_err(|e| ConfigError::Syntax {
                path: path.to_owned(),
                message: e.to_string(),
            })?;
        let config = Self {
            path: path.to_owned(),
            doc,
            registry,
        };
        config.validate()?;
        Ok(config)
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
        for (name, item) in self.doc.iter() {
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
    /// Validation errors (nothing is written), or [`ConfigError::Io`]; on an
    /// I/O error the old file is left as it was.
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

/// Replaces `path` with `contents` atomically, mode 0600.
fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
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

        fn check_range(&self) -> Result<(), String> {
            match self.max_connections {
                Some(0) => Err("example.max-connections must be between 1 and 4096".to_owned()),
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
}
