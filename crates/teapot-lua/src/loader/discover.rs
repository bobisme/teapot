//! Finding script files in the three places, in load order (plan 8.3;
//! bn-3vtc).
//!
//! Pure file-system code: the directories are passed in (the engine takes
//! them from `teapot_core::dirs` and the project).
//!
//! A script is a `*.lua` file directly in a scripts directory (not in a
//! subdirectory: those hold the modules a script `require`s). Its name is
//! the file stem, which may hold ASCII letters, digits, `-` and `_` only (it
//! names the script's commands, `<script>.<name>`, and its flow tags). Files
//! whose name starts with `.` (editor swap files) are skipped. Within one
//! place the files are taken in byte order of their names, so the load
//! order is the same on every machine.
//!
//! Places are read in [`Source`] order (bundled, user, project). A later
//! script with the name of an earlier one replaces it: the earlier one is
//! not loaded at all, and [`Discovered::overridden`] records it.
//!
//! # Project scripts (bn-2o5i)
//!
//! A project directory may come from someone else, so its scripts run only
//! at a digest the user trusted, and the bytes trust judged are the bytes
//! that run:
//!
//! - **Read once.** A project script and every module it can `require` are
//!   read here, once, into memory ([`ScriptFile::modules`]); the loader runs
//!   them from memory and a project script's `require` never reads the disk
//!   again. [`ScriptFile::digest`] hashes exactly those bytes. A file
//!   replaced after discovery changes nothing that runs until the next
//!   discovery, which hashes the new bytes.
//! - **What a script can `require`.** Every `*.lua` file in the
//!   subdirectories of `.teapot/scripts/` whose path is a valid module name
//!   (`lib/helper.lua` for `require("lib.helper")`: segments of ASCII
//!   letters, digits, `-` and `_`), at most [`MAX_MODULE_DEPTH`] deep,
//!   [`MAX_MODULES`] files and [`MAX_MODULE_TOTAL`] bytes. Any one project
//!   script can `require` any of them, so the digest of each project script
//!   covers all of them: changing a module changes every project script's
//!   digest. Files at the top level are scripts, not modules; names a
//!   `require` cannot spell are not read and cannot run.
//! - **Regular files inside the project only.** A symbolic link (to a file
//!   or a directory) where a script or a requirable module would be, a FIFO
//!   or device there, or a `.teapot/scripts` that is itself a link, is
//!   refused: the script (or every project script) is a problem and does not
//!   run. A file is checked on the opened handle, not only the path: the
//!   file opened must be the regular file that was looked at.
//! - **No override while untrusted** (lead decision, bn-2o5i). A project
//!   script that trust does not approve takes no part in override: a user or
//!   bundled script of the same name keeps running, and
//!   [`UntrustedFile::would_override`] says which place it would replace
//!   once trusted. Nor does a project file that cannot be read.
//!
//! Owner: bn-3vtc; the project-script rules above, bn-2o5i.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::error::{ErrorKind, ScriptError};
use crate::loader::bundled::Bundled;
use crate::script::{Digest, ScriptId, Source};

/// The largest script file read (a script is trusted code, but a bound
/// keeps a stray file in the directory from filling memory).
pub const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;

/// The extension of a script file.
pub const EXTENSION: &str = "lua";

/// How deep under `.teapot/scripts/` a project script's modules may be.
pub const MAX_MODULE_DEPTH: usize = 8;

/// The most module files a project's scripts may have.
pub const MAX_MODULES: usize = 256;

/// The most bytes all module files of a project may hold together.
pub const MAX_MODULE_TOTAL: u64 = 16 * 1024 * 1024;

/// The longest module name `require` accepts (`lib.helper`).
pub const MAX_MODULE_NAME: usize = 200;

/// The module files a project script can `require`, read at discovery:
/// path relative to the scripts directory (`lib/helper.lua`) to bytes.
pub type Modules = BTreeMap<String, Vec<u8>>;

/// Where to look.
#[derive(Debug, Clone, Default)]
pub struct Places<'a> {
    /// The scripts compiled into the binary ([`crate::loader::bundled::ALL`]).
    pub bundled: &'a [Bundled],
    /// `~/.config/teapot/scripts/`; `None` when the home directory is not
    /// known.
    pub user: Option<PathBuf>,
    /// `.teapot/scripts/` of the project.
    pub project: Option<PathBuf>,
}

/// One script found: who it is and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptFile {
    /// Its name, place and file.
    pub id: ScriptId,
    /// The file's bytes (Lua source need not be UTF-8).
    pub text: Vec<u8>,
    /// A project script's modules, read with it (see the module doc): its
    /// `require` resolves here and in the bundled library only, never on
    /// disk. `None`: modules are read from the script's directory when
    /// required (user scripts, trusted as the user's own; bundled ones).
    pub modules: Option<Arc<Modules>>,
}

impl ScriptFile {
    /// A script whose modules are read from disk when required.
    #[must_use]
    pub const fn new(id: ScriptId, text: Vec<u8>) -> Self {
        Self {
            id,
            text,
            modules: None,
        }
    }

    /// The SHA-256 of what this script runs: its file and every module it
    /// can `require` ([`Self::modules`]), each length-prefixed and named,
    /// so no two different sets of files share a digest. What `scripts
    /// trust` approves (plan 8.3, 13; bn-2o5i).
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"teapot-script-v1\0");
        let field = |h: &mut Sha256, bytes: &[u8]| {
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        field(&mut h, &self.text);
        let modules = self.modules.as_deref();
        h.update((modules.map_or(0, BTreeMap::len) as u64).to_le_bytes());
        for (rel, text) in modules.into_iter().flatten() {
            field(&mut h, rel.as_bytes());
            field(&mut h, text);
        }
        Digest(h.finalize().into())
    }

    /// The size of what [`Self::digest`] covers, in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        let modules: usize = self
            .modules
            .as_deref()
            .map_or(0, |m| m.values().map(Vec::len).sum());
        (self.text.len() + modules) as u64
    }
    /// The directory its `require`s look in: the file's directory; `None`
    /// for a bundled script (it may require the bundled library only).
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.id.path.as_deref().and_then(Path::parent)
    }
}

/// What [`discover`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovered {
    /// The scripts to load, in load order, one per name.
    pub scripts: Vec<ScriptFile>,
    /// Scripts replaced by a later one of the same name.
    pub overridden: Vec<ScriptId>,
    /// Files that could not be taken: unreadable, too large, a bad name.
    /// Each names the file's stem as its script.
    pub problems: Vec<(ScriptId, ScriptError)>,
    /// Project scripts trust did not approve ([`discover_trusted`]): not
    /// loaded, and they replaced nothing.
    pub untrusted: Vec<UntrustedFile>,
}

/// A project script that is not trusted: nothing of it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedFile {
    /// The script.
    pub id: ScriptId,
    /// The place of the script of the same name that keeps running instead
    /// and that this one would replace once trusted.
    pub would_override: Option<Source>,
}

/// Finds the scripts of `places`, in load order, every one trusted (tools
/// and tests; the engine uses [`discover_trusted`]). A missing directory
/// has no scripts; a directory that cannot be listed is one problem.
#[must_use]
pub fn discover(places: &Places<'_>) -> Discovered {
    discover_trusted(places, &mut |_| true)
}

/// Opens a project file for reading (the engine passes one that does not
/// wait on a FIFO: `O_NONBLOCK | O_NOFOLLOW`). What it opened is checked
/// to be the regular file that was looked at before it is read.
pub type Opener = fn(&Path) -> io::Result<fs::File>;

/// The [`Opener`] of [`discover_trusted`]: a plain open. A FIFO put in
/// place between the look and the open can make it wait for a writer;
/// callers that must not wait pass their own to [`discover_opened`].
///
/// # Errors
///
/// The open's error.
pub fn open_plain(path: &Path) -> io::Result<fs::File> {
    fs::File::open(path)
}

/// As [`discover_opened`] with [`open_plain`].
#[must_use]
pub fn discover_trusted(
    places: &Places<'_>,
    trusted: &mut dyn FnMut(&ScriptFile) -> bool,
) -> Discovered {
    discover_opened(places, trusted, open_plain)
}

/// As [`discover`], but only trusted project scripts are taken; project
/// files are opened with `open`.
///
/// A script whose place needs trust ([`Source::needs_trust`]) is taken only
/// when `trusted` says yes for it, as read (its text and modules,
/// [`ScriptFile::digest`]). One that is not is in [`Discovered::untrusted`]
/// and overrides nothing.
#[must_use]
pub fn discover_opened(
    places: &Places<'_>,
    trusted: &mut dyn FnMut(&ScriptFile) -> bool,
    open: Opener,
) -> Discovered {
    let mut found = Discovered::default();
    for b in places.bundled {
        let id = ScriptId::new(b.name, Source::Bundled, None);
        add(&mut found, ScriptFile::new(id, b.text.as_bytes().to_vec()));
    }
    for (source, dir) in [
        (Source::User, places.user.as_deref()),
        (Source::Project, places.project.as_deref()),
    ] {
        if let Some(dir) = dir {
            read_place(&mut found, source, dir, trusted, open);
        }
    }
    found
}

/// Adds `file`, replacing a script of the same name found earlier.
fn add(found: &mut Discovered, file: ScriptFile) {
    if let Some(at) = found.scripts.iter().position(|s| s.id.name == file.id.name) {
        let earlier = found.scripts.remove(at);
        found.overridden.push(earlier.id);
    }
    // A problem of an earlier place under the same name is overridden too.
    found.problems.retain(|(id, _)| id.name != file.id.name);
    found.scripts.push(file);
}

fn read_place(
    found: &mut Discovered,
    source: Source,
    dir: &Path,
    trusted: &mut dyn FnMut(&ScriptFile) -> bool,
    open: Opener,
) {
    let place_problem = |found: &mut Discovered, why: String| {
        let id = ScriptId::new(source.as_str(), source, Some(dir.to_owned()));
        found
            .problems
            .push((id, ScriptError::new(source.as_str(), ErrorKind::Load, why)));
    };
    let strict = source.needs_trust();
    if strict {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Ok(meta) if meta.file_type().is_symlink() => {
                place_problem(
                    found,
                    format!(
                        "{} is a symbolic link; project scripts must be in the project itself (replace the link with a directory)",
                        dir.display()
                    ),
                );
                return;
            }
            _ => {}
        }
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            place_problem(found, format!("cannot list {}: {e}", dir.display()));
            return;
        }
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == EXTENSION)
                && p.file_name()
                    .is_some_and(|n| !n.as_encoded_bytes().starts_with(b"."))
        })
        .collect();
    files.sort();
    // A project's modules, read once for all its scripts.
    let modules = if strict && !files.is_empty() {
        Some(read_modules(dir, open).map(Arc::new))
    } else {
        None
    };
    let modules = modules.as_ref().map(|m| m.as_ref().map_err(String::as_str));
    for path in files {
        take_file(found, source, &path, modules, trusted, open);
    }
}

/// Takes the script file at `path` of `source` (`modules`: the project's,
/// or why they cannot be read).
fn take_file(
    found: &mut Discovered,
    source: Source,
    path: &Path,
    modules: Option<Result<&Arc<Modules>, &str>>,
    trusted: &mut dyn FnMut(&ScriptFile) -> bool,
    open: Opener,
) {
    let strict = source.needs_trust();
    // Directories named `x.lua` are not scripts.
    let kind = if strict {
        fs::symlink_metadata(path).map(|m| m.file_type())
    } else {
        fs::metadata(path).map(|m| m.file_type())
    };
    let skip = if strict {
        kind.as_ref().is_ok_and(fs::FileType::is_dir)
    } else {
        !kind.as_ref().is_ok_and(fs::FileType::is_file)
    };
    if skip {
        return;
    }
    let stem = path
        .file_stem()
        .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
    let id = ScriptId::new(stem.clone(), source, Some(path.to_owned()));
    if let Err(why) = check_name(&stem) {
        found
            .problems
            .push((id, ScriptError::new(stem, ErrorKind::Load, why)));
        return;
    }
    let read = match modules {
        Some(Err(why)) => Err(why.to_owned()),
        _ if strict => read_regular(path, open),
        _ => read_bounded(path),
    };
    match read {
        Ok(text) => {
            let file = ScriptFile {
                id,
                text,
                modules: modules.and_then(Result::ok).cloned(),
            };
            if strict && !trusted(&file) {
                let would_override = found
                    .scripts
                    .iter()
                    .find(|s| s.id.name == stem)
                    .map(|s| s.id.source);
                found.untrusted.push(UntrustedFile {
                    id: file.id,
                    would_override,
                });
            } else {
                add(found, file);
            }
        }
        Err(why) => {
            // Drop an earlier script of this name: this place overrides it
            // even though its file cannot be read. Not so for a place that
            // needs trust: what cannot be read cannot be trusted, so it
            // replaces nothing.
            if !strict && let Some(at) = found.scripts.iter().position(|s| s.id.name == stem) {
                let earlier = found.scripts.remove(at);
                found.overridden.push(earlier.id);
            }
            found
                .problems
                .push((id, ScriptError::new(stem, ErrorKind::Load, why)));
        }
    }
}

/// Whether `seg` can be one segment of a module name (`lib` in
/// `lib.helper`).
fn module_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Reads every module file a project script under `dir` can `require`
/// (the module doc says which), at most [`MAX_MODULES`] files and
/// [`MAX_MODULE_TOTAL`] bytes.
///
/// # Errors
///
/// Why the modules cannot be taken (a link, a special file, too many, too
/// large, unreadable): then no project script runs.
fn read_modules(dir: &Path, open: Opener) -> Result<Modules, String> {
    let mut modules = Modules::new();
    let mut total = 0_u64;
    let mut stack: Vec<(PathBuf, String, usize)> = Vec::new();
    for (path, name) in sorted_entries(dir)? {
        if module_segment(&name) {
            stack.push((path, name, 1));
        }
    }
    // Depth first, in name order (the stack is reversed per directory).
    stack.reverse();
    while let Some((path, rel, depth)) = stack.pop() {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let kind = meta.file_type();
        if kind.is_symlink() {
            return Err(format!(
                "{} is a symbolic link; a project script's modules must be regular files in the project itself (replace the link with the file)",
                path.display()
            ));
        }
        if !kind.is_dir() {
            continue; // `lib` as a file: no module name reaches it.
        }
        if depth > MAX_MODULE_DEPTH {
            return Err(format!(
                "{} is more than {MAX_MODULE_DEPTH} directories deep; project modules must be shallower",
                path.display()
            ));
        }
        let mut subdirs = Vec::new();
        for (child, name) in sorted_entries(&path)? {
            let child_rel = format!("{rel}/{name}");
            if module_segment(&name) {
                subdirs.push((child, child_rel, depth + 1));
                continue;
            }
            let Some(stem) = name.strip_suffix(".lua") else {
                continue;
            };
            if !module_segment(stem) || child_rel.len() - 4 > MAX_MODULE_NAME {
                continue; // `require` cannot spell it, so it never runs.
            }
            if modules.len() >= MAX_MODULES {
                return Err(format!(
                    "the project's scripts have more than {MAX_MODULES} module files under {}",
                    dir.display()
                ));
            }
            let text = read_regular(&child, open)?;
            total += text.len() as u64;
            if total > MAX_MODULE_TOTAL {
                return Err(format!(
                    "the module files under {} are larger than {} MiB together",
                    dir.display(),
                    MAX_MODULE_TOTAL / (1024 * 1024)
                ));
            }
            modules.insert(child_rel, text);
        }
        subdirs.reverse();
        stack.extend(subdirs);
    }
    Ok(modules)
}

/// The entries of `dir` whose names are UTF-8, in byte order of their
/// names. A name that is not UTF-8 is no module name, so it is left out.
fn sorted_entries(dir: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    let mut out: Vec<(PathBuf, String)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            Some((e.path(), name))
        })
        .collect();
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

/// Reads `path`, at most [`MAX_SCRIPT_BYTES`], only when it is a regular
/// file and not a link: the path is looked at without following a link,
/// and the opened handle must be that same file (device and inode), so a
/// file swapped for a link or a FIFO between the look and the open is
/// refused, not followed.
///
/// # Errors
///
/// Why it was refused, for people.
pub(crate) fn read_regular(path: &Path, open: Opener) -> Result<Vec<u8>, String> {
    let looked =
        fs::symlink_metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if looked.file_type().is_symlink() {
        return Err(format!(
            "{} is a symbolic link; project scripts must be regular files in the project itself (replace the link with the file)",
            path.display()
        ));
    }
    if !looked.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let file = open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !opened.is_file() || opened.dev() != looked.dev() || opened.ino() != looked.ino() {
        return Err(format!(
            "{} was replaced while it was read; reload to read it again",
            path.display()
        ));
    }
    bounded(file, path)
}

/// Checks a script name: 1 to 64 ASCII letters, digits, `-` and `_`.
///
/// # Errors
///
/// Why the name is refused, for people.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "the script name `{}` is not allowed: use 1 to 64 letters, digits, `-` and `_` (rename the file)",
            name.escape_default()
        ))
    }
}

/// Reads `path`, at most [`MAX_SCRIPT_BYTES`].
pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    bounded(file, path)
}

fn bounded(file: fs::File, path: &Path) -> Result<Vec<u8>, String> {
    let mut text = Vec::new();
    file.take(MAX_SCRIPT_BYTES + 1)
        .read_to_end(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_SCRIPT_BYTES {
        return Err(format!(
            "{} is larger than {} MiB",
            path.display(),
            MAX_SCRIPT_BYTES / (1024 * 1024)
        ));
    }
    Ok(text)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A scratch directory under the system temp directory, removed on drop.
    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "teapot-lua-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("scratch");
            Self(dir)
        }

        pub fn file(&self, rel: &str, text: &str) -> PathBuf {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::write(&path, text).expect("write");
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const BUNDLED: &[Bundled] = &[
        Bundled {
            name: "common",
            text: "-- bundled common",
        },
        Bundled {
            name: "only-bundled",
            text: "-- bundled only",
        },
    ];

    #[test]
    fn load_order_is_bundled_user_project_and_a_later_name_overrides() {
        let s = Scratch::new("discover-order");
        s.file("user/common.lua", "-- user common");
        s.file("user/only-user.lua", "-- user only");
        s.file("project/common.lua", "-- project common");
        s.file("project/b.lua", "-- b");
        s.file("project/a.lua", "-- a");
        s.file("project/.a.lua.swp", "x");
        s.file("project/notes.txt", "x");
        s.file("project/lib/helper.lua", "-- a module, not a script");
        let found = discover(&Places {
            bundled: BUNDLED,
            user: Some(s.0.join("user")),
            project: Some(s.0.join("project")),
        });
        let order: Vec<(&str, Source)> = found
            .scripts
            .iter()
            .map(|f| (f.id.name.as_str(), f.id.source))
            .collect();
        assert_eq!(
            order,
            [
                ("only-bundled", Source::Bundled),
                ("only-user", Source::User),
                ("a", Source::Project),
                ("b", Source::Project),
                ("common", Source::Project),
            ]
        );
        let common = found.scripts.iter().find(|f| f.id.name == "common");
        assert_eq!(
            common.map(|f| f.text.as_slice()),
            Some(&b"-- project common"[..])
        );
        let replaced: Vec<Source> = found.overridden.iter().map(|id| id.source).collect();
        assert_eq!(replaced, [Source::Bundled, Source::User]);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
        assert_eq!(found.scripts[2].dir(), Some(s.0.join("project").as_path()));
    }

    #[test]
    fn missing_places_have_no_scripts_and_bad_names_are_problems() {
        let s = Scratch::new("discover-bad");
        s.file("project/bad name.lua", "--");
        s.file("project/dotted.name.lua", "--");
        let found = discover(&Places {
            bundled: &[],
            user: Some(s.0.join("nowhere")),
            project: Some(s.0.join("project")),
        });
        assert_eq!(found.scripts, []);
        let names: Vec<&str> = found
            .problems
            .iter()
            .map(|(id, _)| id.name.as_str())
            .collect();
        assert_eq!(names, ["bad name", "dotted.name"]);
        assert!(found.problems[0].1.message.contains("not allowed"));
    }

    fn places(s: &Scratch) -> Places<'static> {
        Places {
            bundled: BUNDLED,
            user: Some(s.0.join("user")),
            project: Some(s.0.join("project")),
        }
    }

    fn names(found: &Discovered) -> Vec<(&str, Source)> {
        found
            .scripts
            .iter()
            .map(|f| (f.id.name.as_str(), f.id.source))
            .collect()
    }

    #[test]
    fn an_untrusted_project_script_overrides_nothing() {
        // Lead decision (bn-2o5i): a cloned project must not switch off the
        // user's own script by naming a file after it.
        let s = Scratch::new("discover-untrusted");
        s.file("user/common.lua", "-- user common");
        s.file("project/common.lua", "-- project common");
        s.file(
            "project/only-bundled.lua",
            "-- project shadow of a bundled one",
        );
        s.file("project/p.lua", "-- p");
        let mut asked = Vec::new();
        let found = discover_trusted(&places(&s), &mut |f| {
            asked.push(f.id.name.clone());
            false
        });
        assert_eq!(asked, ["common", "only-bundled", "p"], "project files only");
        assert_eq!(
            names(&found),
            [("only-bundled", Source::Bundled), ("common", Source::User)]
        );
        let untrusted: Vec<(&str, Option<Source>)> = found
            .untrusted
            .iter()
            .map(|u| (u.id.name.as_str(), u.would_override))
            .collect();
        assert_eq!(
            untrusted,
            [
                ("common", Some(Source::User)),
                ("only-bundled", Some(Source::Bundled)),
                ("p", None)
            ]
        );
        // Only the bundled `common` was replaced, by the user's.
        let replaced: Vec<Source> = found.overridden.iter().map(|id| id.source).collect();
        assert_eq!(replaced, [Source::Bundled]);

        // Trusted, the project's replaces the user's as before.
        let found = discover_trusted(&places(&s), &mut |_| true);
        assert_eq!(found.untrusted, []);
        let common = found.scripts.iter().find(|f| f.id.name == "common");
        assert_eq!(common.map(|f| f.id.source), Some(Source::Project));
    }

    #[test]
    fn an_unreadable_project_file_overrides_nothing() {
        let s = Scratch::new("discover-unreadable");
        s.file("user/common.lua", "-- user common");
        std::fs::create_dir_all(s.0.join("project")).expect("dir");
        // skip-guard: test data: a path given to the code under test, never looked up here
        std::os::unix::fs::symlink("/etc/hostname", s.0.join("project/common.lua")).expect("link");
        let found = discover_trusted(&places(&s), &mut |_| true);
        assert!(
            found
                .scripts
                .iter()
                .any(|f| f.id.name == "common" && f.id.source == Source::User),
            "{found:?}"
        );
        assert_eq!(found.problems.len(), 1);
        assert!(
            found.problems[0].1.message.contains("symbolic link"),
            "{:?}",
            found.problems
        );
    }

    #[test]
    fn a_project_script_carries_every_module_it_can_require() {
        let s = Scratch::new("discover-modules");
        s.file("project/a.lua", "-- a");
        s.file("project/b.lua", "-- b");
        s.file("project/lib/helper.lua", "-- helper");
        s.file("project/lib/deep/more.lua", "-- more");
        // Not modules: a `require` cannot spell these, so they never run.
        s.file("project/lib/two.dots.lua", "x");
        s.file("project/lib/.hidden.lua", "x");
        s.file("project/lib/caf\u{e9}.lua", "x");
        s.file("project/lib/readme.txt", "x");
        s.file("project/.git/x.lua", "x");
        s.file("user/u.lua", "-- user");
        s.file("user/lib/u.lua", "-- user module");
        let found = discover(&places(&s));
        let a = found.scripts.iter().find(|f| f.id.name == "a").expect("a");
        let b = found.scripts.iter().find(|f| f.id.name == "b").expect("b");
        let modules: Vec<&str> = a
            .modules
            .as_deref()
            .expect("a project script has its modules")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(modules, ["lib/deep/more.lua", "lib/helper.lua"]);
        assert_eq!(a.modules, b.modules, "one set for the project");
        let u = found.scripts.iter().find(|f| f.id.name == "u").expect("u");
        assert_eq!(u.modules, None, "a user script reads its modules from disk");
        assert_eq!(a.size(), 4 + 7 + 9);
    }

    #[test]
    fn the_digest_covers_the_script_and_every_module() {
        let s = Scratch::new("discover-digest");
        s.file("project/a.lua", "-- a");
        s.file("project/lib/helper.lua", "-- helper");
        let digest = || {
            let found = discover(&places(&s));
            found
                .scripts
                .iter()
                .find(|f| f.id.name == "a")
                .expect("a")
                .digest()
        };
        let first = digest();
        assert_eq!(first, digest(), "stable");
        s.file("project/lib/helper.lua", "-- helpeR");
        let module_changed = digest();
        assert_ne!(first, module_changed, "a changed module");
        s.file("project/lib/helper.lua", "-- helper");
        assert_eq!(first, digest(), "back to the trusted bytes");
        s.file("project/lib/new.lua", "");
        assert_ne!(first, digest(), "a new module, even an empty one");
        std::fs::remove_file(s.0.join("project/lib/new.lua")).expect("rm");
        std::fs::rename(s.0.join("project/lib"), s.0.join("project/lab")).expect("mv");
        assert_ne!(first, digest(), "a renamed module");
        // Field boundaries are part of the digest.
        let with = |text: &str, modules: &[(&str, &str)]| {
            ScriptFile {
                id: ScriptId::new("x", Source::Project, None),
                text: text.as_bytes().to_vec(),
                modules: Some(Arc::new(
                    modules
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), v.as_bytes().to_vec()))
                        .collect(),
                )),
            }
            .digest()
        };
        assert_ne!(with("ab", &[]), with("a", &[("b", "")]));
        assert_ne!(with("", &[("a", "bc")]), with("", &[("ab", "c")]));
    }

    #[test]
    fn links_and_special_files_in_the_project_are_refused() {
        use std::os::unix::fs::symlink;
        let outside = Scratch::new("discover-outside");
        let target = outside.file("evil.lua", "-- outside the project");
        outside.file("lib/x.lua", "-- outside module");

        // A script that is a link.
        let s = Scratch::new("discover-link-script");
        s.file("project/ok.lua", "-- ok");
        symlink(&target, s.0.join("project/linked.lua")).expect("link");
        let found = discover(&places(&s));
        assert_eq!(
            found
                .scripts
                .iter()
                .map(|f| f.id.name.as_str())
                .collect::<Vec<_>>(),
            ["common", "only-bundled", "ok"]
        );
        let (id, e) = &found.problems[0];
        assert_eq!(id.name, "linked");
        assert!(e.message.contains("symbolic link"), "{e}");

        // A module (file or directory) that is a link: no project script runs.
        for (what, make) in [
            (
                "file",
                Box::new(|p: &Path| {
                    fs::create_dir_all(p.join("lib")).expect("lib");
                    symlink(&target, p.join("lib/x.lua")).expect("link");
                }) as Box<dyn Fn(&Path)>,
            ),
            (
                "directory",
                Box::new(|p: &Path| {
                    symlink(outside.0.join("lib"), p.join("lib")).expect("link");
                }),
            ),
        ] {
            let s = Scratch::new(&format!("discover-link-module-{what}"));
            s.file("project/ok.lua", "-- ok");
            make(&s.0.join("project"));
            let found = discover(&places(&s));
            assert!(
                !found.scripts.iter().any(|f| f.id.source == Source::Project),
                "{what}: {found:?}"
            );
            assert!(
                found
                    .problems
                    .iter()
                    .any(|(id, e)| id.name == "ok" && e.message.contains("symbolic link")),
                "{what}: {:?}",
                found.problems
            );
        }

        // The scripts directory itself a link.
        let s = Scratch::new("discover-link-dir");
        symlink(&outside.0, s.0.join("project")).expect("link");
        let found = discover(&places(&s));
        assert!(!found.scripts.iter().any(|f| f.id.source == Source::Project));
        assert!(found.problems[0].1.message.contains("symbolic link"));

        // A FIFO where a script would be: refused, and not waited on.
        let s = Scratch::new("discover-fifo");
        fs::create_dir_all(s.0.join("project")).expect("dir");
        let made = std::process::Command::new("mkfifo")
            .arg(s.0.join("project/pipe.lua"))
            .status();
        if made.is_ok_and(|m| m.success()) {
            let found = discover(&places(&s));
            assert!(found.problems[0].1.message.contains("not a regular file"));
        }
    }

    #[test]
    fn hard_to_see_names_are_problems_shown_escaped() {
        let s = Scratch::new("discover-names");
        // A right-to-left override, a trailing space, a look-alike Cyrillic `а`.
        s.file("project/a\u{202e}gnp.lua", "--");
        s.file("project/common .lua", "--");
        s.file("project/\u{430}dd-header.lua", "--");
        let found = discover_trusted(&places(&s), &mut |_| true);
        assert!(!found.scripts.iter().any(|f| f.id.source == Source::Project));
        assert_eq!(found.problems.len(), 3);
        for (_, e) in &found.problems {
            assert!(e.message.contains("not allowed"), "{e}");
            assert!(
                e.message.is_ascii() && !e.message.chars().any(char::is_control),
                "escaped: {e}"
            );
        }
    }

    #[test]
    fn module_bounds_are_kept() {
        let s = Scratch::new("discover-bounds");
        s.file("project/a.lua", "-- a");
        let deep = (0..=MAX_MODULE_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>();
        s.file(&format!("project/{}/m.lua", deep.join("/")), "--");
        let found = discover(&places(&s));
        assert!(!found.scripts.iter().any(|f| f.id.source == Source::Project));
        assert!(
            found.problems[0].1.message.contains("deep"),
            "{:?}",
            found.problems
        );

        let s = Scratch::new("discover-many");
        s.file("project/a.lua", "-- a");
        for i in 0..=MAX_MODULES {
            s.file(&format!("project/lib/m{i}.lua"), "");
        }
        let found = discover(&places(&s));
        assert!(
            found.problems[0].1.message.contains("more than"),
            "{:?}",
            found.problems
        );
    }

    #[test]
    fn names_are_checked() {
        assert!(check_name("add-debug_header2").is_ok());
        assert!(check_name("").is_err());
        assert!(check_name("a.b").is_err());
        assert!(check_name(&"x".repeat(65)).is_err());
    }
}
