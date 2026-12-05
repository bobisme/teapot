//! Macro files.
//!
//! Under `.teapot/macros/` (plan 6.6, 9.8): read, list and
//! write `<name>.toml` atomically (temporary file, sync, rename), owner-only
//! (0600 in the 0700 directory `ProjectDir::acquire` makes), never following
//! a link. The model and its TOML form are `teapot_core::macros`; a file
//! with a literal credential value is refused on load.
//!
//! # Reading: a file is hostile input
//!
//! A project can come from someone else, so a macro file is read as the
//! script loader reads project scripts (`teapot_lua::loader::discover`,
//! `read_regular`): the macros directory must not be a symbolic link; a
//! file is looked at without following a link and must be a regular file;
//! it is opened `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and the opened handle
//! must be the file that was looked at (device and inode), so a file swapped
//! for a link or a FIFO in between is refused, not followed or waited on.
//! At most [`MAX_FILE_BYTES`] are read, as UTF-8. At most [`MAX_LISTED`]
//! files are listed.
//!
//! Then, in order: TOML is parsed into the model with unknown keys refused
//! (a [`MacroError::Syntax`] names the line and column); the model's rules
//! are checked ([`Macro::validate`]: bounds, names, URLs, expressions,
//! variables defined before use); a literal sensitive value is refused
//! ([`MacroError::LiteralSecret`] names the step and field and says how to
//! move the value into `session_secrets`); and `[verified]` is cleared when
//! its digest is not the digest of the macro as read ([`Loaded::verified_cleared`]).
//!
//! # The digest
//!
//! [`digest`] is BLAKE3 over the canonical TOML ([`canonical_toml`]: the
//! macro serialised by this module, without `[verified]`), written
//! `blake3:<hex>`. Any change to what the macro sends or reads changes it;
//! a change to comments or layout alone does not.
//!
//! # Writing
//!
//! [`MacroDir::write`] first replaces what has an obvious reference
//! ([`sanitize`]: session secret values, cookie values, `Authorization` and
//! other sensitive headers), then checks the result as a load would, then
//! checks that no secret value it was given is anywhere in the text, and
//! only then writes.
//!
//! Owner: bn-3k9g (M4, notes/m4-layout.md).

mod literal;

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

pub use literal::{
    MIN_SECRET_LEN, SecretValue, contains_secret, decoded_forms, disclosure_safe, find_literal,
    forms_hold, literal_forms, literal_holds, macro_text_holds, mask_exempt, overlaps, sanitize,
    text_view,
};
pub use teapot_core::macros::{DIGEST_PREFIX, MAX_FILE_BYTES, check_name};
use teapot_core::macros::{Macro, Problem, Site, Verified};
use time::OffsetDateTime;

use crate::export::redact::Redactor;
use crate::project::ProjectDir;

/// The file name extension.
pub const EXTENSION: &str = "toml";

/// Most files [`MacroDir::list`] reads.
pub const MAX_LISTED: usize = 1024;

/// The first line of every written file.
const HEADER: &str = "# teapot macro (plan 9.8). Credential values are never written here: they live in project.db\n# (session_secrets) and are referred to as {{secret:<session>.<name>}}. Unknown keys are refused.\n\n";

/// How a sensitive literal is fixed, for every refusal.
pub const LITERAL_FIX: &str = "macros never hold credential values: store the value as a session secret (project.db, session_secrets) and write {{secret:<session>.<name>}} in its place, or use {{session.cookie.<name>}} or {{session.header.<Name>}} for the running session's cookie or header";

/// Why a macro could not be read, listed, written or removed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MacroError {
    /// An I/O error.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// A symbolic link where a file or the directory must be.
    #[error(
        "{} is a symbolic link; macros must be regular files in the project itself (replace the link with the file)",
        path.display()
    )]
    Link {
        /// The path.
        path: PathBuf,
    },
    /// Not a regular file (or, for the directory, not a directory).
    #[error("{} is not a regular {what}", path.display())]
    NotRegular {
        /// The path.
        path: PathBuf,
        /// `file` or `directory`.
        what: &'static str,
    },
    /// The file changed between the look and the open.
    #[error("{} was replaced while it was read; read it again", path.display())]
    Replaced {
        /// The path.
        path: PathBuf,
    },
    /// Larger than [`MAX_FILE_BYTES`].
    #[error("{} is larger than {MAX_FILE_BYTES} bytes", path.display())]
    TooLarge {
        /// The path.
        path: PathBuf,
    },
    /// More than [`MAX_LISTED`] macro files.
    #[error("{} has more than {MAX_LISTED} macro files", path.display())]
    TooMany {
        /// The directory.
        path: PathBuf,
    },
    /// Not UTF-8.
    #[error("{} is not UTF-8", path.display())]
    NotUtf8 {
        /// The path.
        path: PathBuf,
    },
    /// Not valid TOML for a macro: bad syntax, a missing or unknown key, a
    /// wrong type, a bad template.
    #[error("{}: line {line}, column {column}: {message}", path.display())]
    Syntax {
        /// The file.
        path: PathBuf,
        /// From 1.
        line: usize,
        /// From 1.
        column: usize,
        /// The parser's message (secret formats masked, clipped).
        message: String,
    },
    /// A rule of the model is broken.
    #[error("{}: {problem}", path.display())]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What and where.
        problem: Problem,
    },
    /// A literal credential value. The value is not shown.
    #[error("{}: {site} holds a literal credential value; {LITERAL_FIX}", path.display())]
    LiteralSecret {
        /// The file.
        path: PathBuf,
        /// The step and field.
        site: Site,
    },
    /// A bad macro name.
    #[error("{0}")]
    BadName(String),
    /// No such macro.
    #[error("no macro named `{name}` ({} does not exist); teapot macros list shows the macros", path.display())]
    NotFound {
        /// The name.
        name: String,
        /// Where it was looked for.
        path: PathBuf,
    },
    /// The macro exists and the write was to create it.
    #[error("a macro named `{name}` exists ({}); remove it first or replace it", path.display())]
    Exists {
        /// The name.
        name: String,
        /// The file.
        path: PathBuf,
    },
    /// The model could not be written as TOML.
    #[error("cannot write the macro as TOML: {0}")]
    Serialize(String),
}

/// A macro as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The macro (its name is the file's).
    pub mac: Macro,
    /// The file had `[verified]` and its digest did not match, so it was
    /// cleared: the macro changed since it was verified.
    pub verified_cleared: bool,
}

/// One entry of [`MacroDir::list`].
#[derive(Debug)]
pub struct Listed {
    /// The name (the file name without `.toml`).
    pub name: String,
    /// The file.
    pub path: PathBuf,
    /// The macro, or why it was refused.
    pub result: Result<Loaded, MacroError>,
}

/// Create a new macro, or replace one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    /// Refuse when the macro exists.
    Create,
    /// Replace it when it exists.
    Replace,
}

/// The canonical TOML of `mac` without `[verified]`: what [`digest`] hashes.
///
/// # Errors
///
/// [`MacroError::Serialize`].
pub fn canonical_toml(mac: &Macro) -> Result<String, MacroError> {
    let mut bare = mac.clone();
    bare.verified = None;
    toml::to_string_pretty(&bare).map_err(|e| MacroError::Serialize(e.to_string()))
}

/// `blake3:<hex>` over [`canonical_toml`].
///
/// # Errors
///
/// [`MacroError::Serialize`].
pub fn digest(mac: &Macro) -> Result<String, MacroError> {
    let text = canonical_toml(mac)?;
    Ok(format!(
        "{DIGEST_PREFIX}{}",
        blake3::hash(text.as_bytes()).to_hex()
    ))
}

/// A `[verified]` for `mac` as it is now, at `at` (for `macros verify`).
///
/// # Errors
///
/// [`MacroError::Serialize`].
pub fn verified_now(mac: &Macro, at: OffsetDateTime) -> Result<Verified, MacroError> {
    Ok(Verified {
        digest: digest(mac)?,
        at,
    })
}

/// The file text of `mac`: a comment header, then the TOML with
/// `[verified]` if it has one.
///
/// # Errors
///
/// [`MacroError::Serialize`].
pub fn to_file_text(mac: &Macro) -> Result<String, MacroError> {
    let body = toml::to_string_pretty(mac).map_err(|e| MacroError::Serialize(e.to_string()))?;
    Ok(format!("{HEADER}{body}"))
}

/// Parses and checks the text of the macro file named `name` (no I/O):
/// TOML into the model with unknown keys refused, the model's rules, the
/// literal credential check with `rules`, then the digest.
///
/// # Errors
///
/// [`MacroError::Syntax`], [`MacroError::Invalid`] or
/// [`MacroError::LiteralSecret`]; `path` is only for the messages.
pub fn parse(name: &str, path: &Path, text: &str, rules: &Redactor) -> Result<Loaded, MacroError> {
    check_name(name).map_err(MacroError::BadName)?;
    if text.len() > MAX_FILE_BYTES {
        return Err(MacroError::TooLarge {
            path: path.to_owned(),
        });
    }
    let mut mac: Macro = toml::from_str(text).map_err(|e| {
        let (line, column) = e
            .span()
            .map_or((1, 1), |span| line_column(text, span.start));
        MacroError::Syntax {
            path: path.to_owned(),
            line,
            column,
            message: clean_message(e.message(), rules),
        }
    })?;
    name.clone_into(&mut mac.name);
    check(&mac, path, rules)?;
    let stale = match &mac.verified {
        Some(v) => v.digest != digest(&mac)?,
        None => false,
    };
    let verified_cleared = stale;
    if stale {
        mac.verified = None;
    }
    Ok(Loaded {
        mac,
        verified_cleared,
    })
}

/// The model's rules, then the literal check.
fn check(mac: &Macro, path: &Path, rules: &Redactor) -> Result<(), MacroError> {
    mac.validate().map_err(|problem| MacroError::Invalid {
        path: path.to_owned(),
        problem,
    })?;
    if let Some(site) = find_literal(mac, rules) {
        return Err(MacroError::LiteralSecret {
            path: path.to_owned(),
            site,
        });
    }
    Ok(())
}

fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let mut at = offset.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    let head = &text[..at];
    let line = head.bytes().filter(|&b| b == b'\n').count() + 1;
    let column = head.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// A parser message fit for a terminal and a log: secret formats masked,
/// control characters escaped, at most 300 characters.
fn clean_message(message: &str, rules: &Redactor) -> String {
    let masked = rules.text(message);
    let mut out = String::new();
    // bn-13yf: never cut before the record: a long text that could hide a
    // credential is withheld whole.
    for c in teapot_core::redact::cut_for_message(&masked, 300).chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

/// A project's macros directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroDir {
    dir: PathBuf,
}

impl MacroDir {
    /// The macros directory `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `.teapot/macros/` of `project`.
    #[must_use]
    pub fn of(project: &ProjectDir) -> Self {
        Self::new(project.macros_dir())
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The file of the macro `name`.
    ///
    /// # Errors
    ///
    /// [`MacroError::BadName`].
    pub fn path_of(&self, name: &str) -> Result<PathBuf, MacroError> {
        check_name(name).map_err(MacroError::BadName)?;
        Ok(self.dir.join(format!("{name}.{EXTENSION}")))
    }

    /// Whether the directory exists; refuses a link or a non-directory.
    fn dir_exists(&self) -> Result<bool, MacroError> {
        match fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(MacroError::Io {
                path: self.dir.clone(),
                source,
            }),
            Ok(m) if m.file_type().is_symlink() => Err(MacroError::Link {
                path: self.dir.clone(),
            }),
            Ok(m) if !m.is_dir() => Err(MacroError::NotRegular {
                path: self.dir.clone(),
                what: "directory",
            }),
            Ok(_) => Ok(true),
        }
    }

    /// Reads and checks the macro `name` (see the module doc).
    ///
    /// # Errors
    ///
    /// Any [`MacroError`] but `Exists` and `Serialize`.
    pub fn load(&self, name: &str, rules: &Redactor) -> Result<Loaded, MacroError> {
        let path = self.path_of(name)?;
        if !self.dir_exists()? {
            return Err(MacroError::NotFound {
                name: name.to_owned(),
                path,
            });
        }
        let text = read_regular(&path).map_err(|e| match e {
            MacroError::Io { source, path } if source.kind() == io::ErrorKind::NotFound => {
                MacroError::NotFound {
                    name: name.to_owned(),
                    path,
                }
            }
            other => other,
        })?;
        parse(name, &path, &text, rules)
    }

    /// Every `*.toml` file in the directory, in name order, each loaded or
    /// with why it was refused. A missing directory has none. Hidden files
    /// (`.x.toml`, the temporary files of a write) are left out.
    ///
    /// # Errors
    ///
    /// The directory cannot be listed, is a link, or holds more than
    /// [`MAX_LISTED`] macro files.
    pub fn list(&self, rules: &Redactor) -> Result<Vec<Listed>, MacroError> {
        if !self.dir_exists()? {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.dir).map_err(|source| MacroError::Io {
            path: self.dir.clone(),
            source,
        })?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| MacroError::Io {
                path: self.dir.clone(),
                source,
            })?;
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            if file_name.starts_with('.') {
                continue;
            }
            let Some(stem) = file_name.strip_suffix(".toml") else {
                continue;
            };
            if names.len() >= MAX_LISTED {
                return Err(MacroError::TooMany {
                    path: self.dir.clone(),
                });
            }
            names.push(stem.to_owned());
        }
        names.sort();
        Ok(names
            .into_iter()
            .map(|name| {
                let path = self.dir.join(format!("{name}.{EXTENSION}"));
                let result = self.load(&name, rules);
                Listed { name, path, result }
            })
            .collect())
    }

    /// The exact text [`MacroDir::write`] writes for `mac` with `rules` and
    /// `secrets` (its values made references, a stale verification
    /// dropped), byte for byte, for a caller that must check what is stored
    /// before it writes (bn-1yqm review th-29ge74).
    ///
    /// # Errors
    ///
    /// [`MacroError::Serialize`] when it cannot be written as text.
    pub fn file_text(
        mac: &Macro,
        rules: &Redactor,
        secrets: &[SecretValue],
    ) -> Result<String, MacroError> {
        file_text_of(sanitize(mac, rules, secrets)).map(|(_, text)| text)
    }

    /// Writes `mac` as `<name>.toml`, mode 0600, atomically.
    ///
    /// Values with an obvious reference are replaced first ([`sanitize`],
    /// with `secrets` the project's session secrets); then the result is
    /// checked as a load would check it (a literal that is left is refused
    /// with [`MacroError::LiteralSecret`]); `[verified]` is dropped when it
    /// does not match the macro written; and the text is refused if any of
    /// `secrets` is still in it, or in what the macro sends
    /// ([`literal_holds`]: a short one as a whole word). Creates the directory (0700) when missing.
    ///
    /// Returns the macro as written.
    ///
    /// # Errors
    ///
    /// Any [`MacroError`] but `NotFound`.
    pub fn write(
        &self,
        mac: &Macro,
        mode: WriteMode,
        rules: &Redactor,
        secrets: &[SecretValue],
    ) -> Result<Macro, MacroError> {
        let path = self.path_of(&mac.name)?;
        let clean = sanitize(mac, rules, secrets);
        check(&clean, &path, rules)?;
        let (clean, text) = file_text_of(clean)?;
        let values: Vec<&[u8]> = secrets.iter().map(|s| s.value.as_slice()).collect();
        // bn-oy72: a short value too, as a whole word of what is sent.
        if macro_text_holds(&clean, &text, secrets) || literal_holds(&clean, &values, secrets) {
            return Err(MacroError::LiteralSecret {
                path,
                site: Site {
                    step: None,
                    field: "a value that matches a session secret where no reference can stand (an encoded form, an extract expression)".to_owned(),
                },
            });
        }
        if text.len() > MAX_FILE_BYTES {
            return Err(MacroError::TooLarge { path });
        }
        // The text must read back as the same macro.
        let back = parse(&clean.name, &path, &text, rules)?;
        if back.mac != clean {
            return Err(MacroError::Serialize(
                "the written text does not read back as the same macro".to_owned(),
            ));
        }
        if !self.dir_exists()? {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&self.dir)
                .map_err(|source| MacroError::Io {
                    path: self.dir.clone(),
                    source,
                })?;
        }
        if mode == WriteMode::Create {
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    return Err(MacroError::Exists {
                        name: clean.name,
                        path,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(MacroError::Io { path, source }),
            }
        }
        crate::export::write_private_file(&path, text.as_bytes()).map_err(|source| {
            MacroError::Io {
                path: path.clone(),
                source,
            }
        })?;
        sync_dir(&self.dir)?;
        Ok(clean)
    }

    /// Removes the macro `name` (a link of that name is removed, never
    /// followed).
    ///
    /// # Errors
    ///
    /// [`MacroError::NotFound`], [`MacroError::NotRegular`] for a
    /// directory, or the I/O error.
    pub fn remove(&self, name: &str) -> Result<(), MacroError> {
        let path = self.path_of(name)?;
        if !self.dir_exists()? {
            return Err(MacroError::NotFound {
                name: name.to_owned(),
                path,
            });
        }
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(MacroError::NotFound {
                    name: name.to_owned(),
                    path,
                });
            }
            Err(source) => return Err(MacroError::Io { path, source }),
            Ok(m) if m.is_dir() => {
                return Err(MacroError::NotRegular { path, what: "file" });
            }
            Ok(_) => {}
        }
        fs::remove_file(&path).map_err(|source| MacroError::Io {
            path: path.clone(),
            source,
        })?;
        sync_dir(&self.dir)
    }
}

fn sync_dir(dir: &Path) -> Result<(), MacroError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|source| MacroError::Io {
            path: dir.to_owned(),
            source,
        })
}

/// Reads `path`, at most [`MAX_FILE_BYTES`], only when it is a regular
/// file and not a link, and the opened handle is the file looked at.
fn read_regular(path: &Path) -> Result<String, MacroError> {
    use rustix::fs::{Mode, OFlags};
    let io_err = |source| MacroError::Io {
        path: path.to_owned(),
        source,
    };
    let looked = fs::symlink_metadata(path).map_err(io_err)?;
    if looked.file_type().is_symlink() {
        return Err(MacroError::Link {
            path: path.to_owned(),
        });
    }
    if !looked.is_file() {
        return Err(MacroError::NotRegular {
            path: path.to_owned(),
            what: "file",
        });
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err(e.into()))?;
    let file = File::from(fd);
    let opened = file.metadata().map_err(io_err)?;
    if !opened.is_file() || opened.dev() != looked.dev() || opened.ino() != looked.ino() {
        return Err(MacroError::Replaced {
            path: path.to_owned(),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(MacroError::TooLarge {
            path: path.to_owned(),
        });
    }
    String::from_utf8(bytes).map_err(|_| MacroError::NotUtf8 {
        path: path.to_owned(),
    })
}

/// `clean` with a verification that no longer matches it dropped, and its
/// file text.
fn file_text_of(mut clean: Macro) -> Result<(Macro, String), MacroError> {
    if let Some(v) = &clean.verified
        && v.digest != digest(&clean)?
    {
        clean.verified = None;
    }
    let text = to_file_text(&clean)?;
    Ok((clean, text))
}

#[cfg(test)]
mod tests;
