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
//! Owner: bn-3vtc.

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use crate::error::{ErrorKind, ScriptError};
use crate::loader::bundled::Bundled;
use crate::script::{ScriptId, Source};

/// The largest script file read (a script is trusted code, but a bound
/// keeps a stray file in the directory from filling memory).
pub const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;

/// The extension of a script file.
pub const EXTENSION: &str = "lua";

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
}

impl ScriptFile {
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
}

/// Finds the scripts of `places`, in load order. A missing directory has no
/// scripts; a directory that cannot be listed is one problem.
#[must_use]
pub fn discover(places: &Places<'_>) -> Discovered {
    let mut found = Discovered::default();
    for b in places.bundled {
        let id = ScriptId::new(b.name, Source::Bundled, None);
        add(
            &mut found,
            ScriptFile {
                id,
                text: b.text.as_bytes().to_vec(),
            },
        );
    }
    for (source, dir) in [
        (Source::User, places.user.as_deref()),
        (Source::Project, places.project.as_deref()),
    ] {
        if let Some(dir) = dir {
            read_place(&mut found, source, dir);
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

fn read_place(found: &mut Discovered, source: Source, dir: &Path) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            let id = ScriptId::new(source.as_str(), source, Some(dir.to_owned()));
            let error = ScriptError::new(
                source.as_str(),
                ErrorKind::Load,
                format!("cannot list {}: {e}", dir.display()),
            );
            found.problems.push((id, error));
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
    for path in files {
        // Directories named `x.lua` are not scripts.
        if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let stem = path
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        let id = ScriptId::new(stem.clone(), source, Some(path.clone()));
        if let Err(why) = check_name(&stem) {
            found
                .problems
                .push((id, ScriptError::new(stem, ErrorKind::Load, why)));
            continue;
        }
        match read_bounded(&path) {
            Ok(text) => add(found, ScriptFile { id, text }),
            Err(why) => {
                // Drop an earlier script of this name: this place overrides
                // it even though its file cannot be read.
                if let Some(at) = found.scripts.iter().position(|s| s.id.name == stem) {
                    let earlier = found.scripts.remove(at);
                    found.overridden.push(earlier.id);
                }
                found
                    .problems
                    .push((id, ScriptError::new(stem, ErrorKind::Load, why)));
            }
        }
    }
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

    #[test]
    fn names_are_checked() {
        assert!(check_name("add-debug_header2").is_ok());
        assert!(check_name("").is_err());
        assert!(check_name("a.b").is_err());
        assert!(check_name(&"x".repeat(65)).is_err());
    }
}
