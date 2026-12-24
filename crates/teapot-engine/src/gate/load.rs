//! Load the pass (project config, `--pass`, `TEAPOT_PASS`); unreadable or invalid
//! permits nothing; no pass is `unbound`.
//!
//! Where the pass comes from, first match wins (plan 9.5, "Attaching"):
//! `--pass FILE` for this run, then `TEAPOT_PASS` for this run, then
//! `[pass] path` in `config.toml` (written by `teapot pass attach`). A
//! relative `[pass] path` is relative to the project directory; `--pass` and
//! `TEAPOT_PASS` are used as given (the CLI makes `--pass` absolute against
//! its working directory). An empty `TEAPOT_PASS` counts as unset.
//!
//! [`open`] reads the file once with `hallpass::load`, which refuses symlinks,
//! non-regular files, group- or other-writable files and files over 1 MiB,
//! and keeps the `LoadedPass { pass, digest, path }`. A pass that cannot be
//! loaded gives a gate that permits nothing ([`Gate::failed`]); no pass gives
//! an `unbound` gate. The re-read while running is `super::watch`.
//!
//! Owner: bn-3e1.

use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use teapot_core::dirs::Env;
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::project::StoreWatch;

use super::decide::{Gate, GateSettings};
use super::refusal::{Refusal, RefusalCode, safe};
use crate::clock::SharedClock;

/// The pass and digest the engine uses for one scope decision.
#[derive(Clone, Debug)]
pub struct PassSnapshot {
    /// The validated pass.
    pub pass: hallpass::Pass,
    /// The digest of the bytes parsed into the pass.
    pub digest: hallpass::Digest,
    /// The path of the authoritative pass on the host.
    pub path: PathBuf,
}

impl From<hallpass::LoadedPass> for PassSnapshot {
    fn from(loaded: hallpass::LoadedPass) -> Self {
        Self {
            pass: loaded.pass,
            digest: loaded.digest,
            path: loaded.path,
        }
    }
}

pub(crate) fn read(
    path: &Path,
    broker: Option<&crate::enforce::broker::Broker>,
) -> Result<PassSnapshot, hallpass::Error> {
    broker.map_or_else(
        || hallpass::load(path).map(Into::into),
        |broker| broker.load(path),
    )
}

/// A pass inside the project, for the checks while the engine runs (bn-1922t).
///
/// While the project is where the engine started, the pass is read by its path
/// as given. Once it moved, it is read through the directory the engine holds:
/// a copy of the project at the old path has no say.
#[derive(Debug)]
pub(crate) struct HeldPass {
    store: StoreWatch,
    /// Where the project was at the start.
    project: PathBuf,
    /// The pass under the project. Links in it are not resolved, so every
    /// read follows them anew.
    inside: PathBuf,
}

impl HeldPass {
    /// The pass at `path`, or `None` when it is outside the project: it is then
    /// read and charged by its path, so an operator who points a link of their
    /// own on that path elsewhere, during the start or later, changes which
    /// pass that is.
    ///
    /// Whether it is outside rests on what a move does not change
    /// ([`inside`]). Only then is it looked whether the project is still in
    /// its place, to end a start that lost it, and whether the place recorded
    /// when it was opened is still true, to end one that recorded a wrong one;
    /// that look, whatever it finds, makes no pass count as outside.
    ///
    /// This is for a project that is moved, copied or restored in the ordinary
    /// course, at any moment, also during a start. It is no guard against who
    /// renames directories between two looks to draw a pass outside into the
    /// project. They can write the pass and its ledger, and hallpass does not
    /// protect against "anyone determined to cheat with write access to their
    /// own files" (its docs/spec.md, "Threat model and known limits").
    ///
    /// `look` is called before each look at the file system, for the tests.
    ///
    /// # Errors
    ///
    /// The project moved, or it cannot be told.
    pub(crate) fn attach(
        path: &Path,
        project: &Path,
        store: &StoreWatch,
        look: &mut dyn FnMut(),
    ) -> Result<Option<Self>, NotAttached> {
        let unknown = |source| NotAttached::Unknown {
            project: project.to_owned(),
            source,
        };
        let inside = inside(path, project, store, look);
        look();
        if !store.is_at(project).unwrap_or(false) {
            return Err(match store.moved_from(project) {
                Ok(Some(now)) => NotAttached::Moved {
                    from: project.to_owned(),
                    // The kernel's text may name nothing, or another directory.
                    now: store.is_at(&now).unwrap_or(false).then_some(now),
                },
                Ok(None) => unknown(io::Error::other("the project is not there")),
                Err(error) => unknown(error),
            });
        }
        if !store.still_in_place().map_err(unknown)? {
            return Err(NotAttached::PlaceChanged {
                project: project.to_owned(),
            });
        }
        let Some(inside) = inside.map_err(unknown)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            store: store.clone(),
            project: std::path::absolute(project).map_err(unknown)?,
            inside,
        }))
    }

    /// The project's directory as this opens it, and where it is.
    fn root(&self) -> HeldRoot {
        HeldRoot {
            held: self.store.held().root().display().to_string(),
            real: match self.store.moved_from(&self.project) {
                Ok(Some(now)) => now,
                _ => self.project.clone(),
            },
        }
    }

    /// Reads it, and reports it under `given`, the path the operator knows.
    pub(crate) fn read(&self, given: &Path) -> Result<PassSnapshot, Refusal> {
        if !self.moved() {
            let loaded = read(given, None);
            // A move during the read may have led it to a copy.
            if !self.moved() {
                return loaded.map_err(|error| load_refusal(&error));
            }
        }
        let path = self.resolve(given)?;
        let mut pass = read(&path, None).map_err(|error| {
            let mut refusal = load_refusal(&error);
            refusal.message = self.root().name_in(&refusal.message);
            refusal
        })?;
        given.clone_into(&mut pass.path);
        Ok(pass)
    }

    /// Where a charge goes: always through the directory the engine holds, so
    /// a move at any moment leads none to a copy (bn-v362f).
    pub(crate) fn place(&self, given: &Path) -> Result<PassPlace, Refusal> {
        let path = self.resolve(given)?;
        let root = self.root();
        let shown = if root.real == self.project {
            given.to_owned()
        } else {
            root.real.join(&self.inside)
        };
        Ok(PassPlace {
            path,
            shown,
            root: Some(root),
        })
    }

    /// Not when it cannot be told: the read by path then fails by itself.
    fn moved(&self) -> bool {
        matches!(self.store.moved_from(&self.project), Ok(Some(_)))
    }

    /// The pass file of a moved project, its directory resolved once and
    /// judged: a link swapped after that does not change what is read, and
    /// the next check resolves anew. What is left is a real directory on the
    /// resolved path replaced within that instant. The file's own name is not
    /// resolved: a pass that is a link is refused when it is read.
    fn resolve(&self, given: &Path) -> Result<PathBuf, Refusal> {
        let unreadable = |why: String| {
            let moved = if self.moved() {
                "the project was moved, and "
            } else {
                ""
            };
            Refusal::new(
                RefusalCode::PassUnreadable,
                format!(
                    "the pass permits nothing until this is fixed: {moved}{} {why}",
                    given.display()
                ),
            )
        };
        let failed = |error: std::io::Error| unreadable(format!("cannot be resolved: {error}"));
        let (inside, name) = (self.inside.parent(), self.inside.file_name());
        let (Some(inside), Some(name)) = (inside, name) else {
            return Err(unreadable("names no file".to_owned()));
        };
        let held = self.store.held();
        let own = held.root().canonicalize().map_err(failed)?;
        let dir = held.root().join(inside).canonicalize().map_err(failed)?;
        // By the handle, so one more move changes nothing either.
        if let Ok(inside) = dir.strip_prefix(&own) {
            return Ok(held.root().join(inside).join(name));
        }
        // The project itself may be under its old place; nothing else there
        // has a say.
        if self
            .project
            .canonicalize()
            .is_ok_and(|old| dir.starts_with(old))
        {
            return Err(unreadable(format!(
                "leads by a link to its old place, {}",
                self.project.display()
            )));
        }
        Ok(dir.join(name))
    }
}

/// Links followed on one path at most, as the kernel does.
const MAX_LINKS: usize = 40;

/// Where the pass at `path` is under the project; `None` when it is outside.
///
/// While this looks, the project may be moved away, a copy put in its place,
/// and all of it undone, any number of times. So what is in the project's
/// place at some moment decides nothing. The place itself does:
///
/// 1. A path under the project's path as written is inside. Nothing is looked
///    at.
/// 2. Any other path is followed link by link, and each place it comes by is
///    compared with the project's: by its path, and by its name in the
///    directory it is in ([`StoreWatch::is_place`]), which a mount of a
///    directory above the project does not change. A move changes neither these
///    nor a link's text, so the original and a copy in its place give the same
///    answer; with nothing there the path cannot be followed, which is an
///    error.
///
///    The project's path is not followed: where it leads at some moment may be
///    a directory of another pass. Nothing is lost by that, since a path that
///    comes by a link on the way to the project ends in the same place.
///
/// A pass given through a mount of the project itself, or of a directory in it,
/// counts as outside. The mount stays with that directory wherever the project
/// goes, so the path leads to the project's own pass and never to a copy.
fn inside(
    path: &Path,
    project: &Path,
    store: &StoreWatch,
    look: &mut dyn FnMut(),
) -> io::Result<Option<PathBuf>> {
    let (path, project) = (std::path::absolute(path)?, std::path::absolute(project)?);
    if let Ok(rest) = path.strip_prefix(&project)
        && !rest.components().any(|c| c == Component::ParentDir)
    {
        return Ok(Some(rest.to_owned()));
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::other("the pass's path names no file"));
    };
    // Only what cannot change while this looks.
    let is_place = |place: &Path| -> io::Result<bool> {
        Ok(place == project || place == store.opened_at() || store.is_place(place)?)
    };
    let mut rest = None;
    let end = follow(dir, look, &mut |place, left| {
        // A `..` further on may lead out again; the end tells.
        if left.iter().any(|part| part == "..") || !is_place(place)? {
            return Ok(false);
        }
        rest = Some(left.iter().rev().collect::<PathBuf>());
        Ok(true)
    })?;
    if let Some(rest) = rest {
        return Ok(Some(rest.join(name)));
    }
    look();
    for place in end.ancestors() {
        if is_place(place)? {
            let rest = end.strip_prefix(place).map_err(io::Error::other)?;
            return Ok(Some(rest.join(name)));
        }
    }
    Ok(None)
}

/// Follows the absolute `path` as the kernel does and returns where it ends,
/// without links. `at` gets each place come by, before it is known to be a
/// link, and the parts still to go, the next one last; it ends this with true.
fn follow(
    path: &Path,
    look: &mut dyn FnMut(),
    at: &mut dyn FnMut(&Path, &[OsString]) -> io::Result<bool>,
) -> io::Result<PathBuf> {
    let parts = |path: &Path| {
        let mut parts: Vec<_> = path
            .components()
            .filter(|c| matches!(c, Component::Normal(_) | Component::ParentDir))
            .map(|c| c.as_os_str().to_owned())
            .collect();
        parts.reverse();
        parts
    };
    let mut left = parts(path);
    let mut place = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = left.pop() {
        if part == ".." {
            place.pop();
            continue;
        }
        place.push(part);
        if at(&place, &left)? {
            break;
        }
        look();
        match std::fs::read_link(&place) {
            Ok(target) => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(rustix::io::Errno::LOOP.into());
                }
                place.pop();
                if target.is_absolute() {
                    place = PathBuf::from("/");
                }
                left.extend(parts(&target));
            }
            // Not a link.
            Err(e) if e.kind() == ErrorKind::InvalidInput => {}
            Err(e) => return Err(e),
        }
    }
    Ok(place)
}

/// Why a start stopped at its pass (bn-v362f).
#[derive(Debug, thiserror::Error)]
pub enum NotAttached {
    /// The project is not at its path any more.
    #[error(
        "the project moved while the engine started: {} is not the directory it took any more{}; nothing was started, so start it again where the project is now",
        safe(&from.to_string_lossy()),
        now.as_ref().map_or_else(String::new, |now| format!(", which is {} now", safe(&now.to_string_lossy())))
    )]
    Moved {
        /// Where it was.
        from: PathBuf,
        /// Where it is, when that is known.
        now: Option<PathBuf>,
    },
    /// The project is at its path, and not where it was when it was opened.
    #[error(
        "the project {} was moved while the engine started and is back, or its path has another name now; nothing was started, so start it again",
        safe(&project.to_string_lossy())
    )]
    PlaceChanged {
        /// The project.
        project: PathBuf,
    },
    /// Whether the pass is inside the project could not be told.
    #[error(
        "it could not be checked whether the pass is inside the project {}: {source}; nothing was started",
        safe(&project.to_string_lossy())
    )]
    Unknown {
        /// The project.
        project: PathBuf,
        /// Why.
        source: io::Error,
    },
}

/// The project's directory as the engine opens it, and where it is.
#[derive(Clone, Debug)]
struct HeldRoot {
    /// `/proc/self/fd/N`.
    held: String,
    real: PathBuf,
}

impl HeldRoot {
    /// `text` with the directory as an operator names it. hallpass has already
    /// written its paths as shell words, so the name goes into them only when
    /// it is the same quoted or not; any other is told beside the text.
    fn name_in(&self, text: &str) -> String {
        let name = self.real.to_string_lossy();
        let word = teapot_core::shell::word(&name);
        let mut pieces = text.split(&self.held);
        let mut named = pieces.next().unwrap_or_default().to_owned();
        for piece in pieces {
            // `/proc/self/fd/1` is not the start of `/proc/self/fd/12`.
            let other = piece.starts_with(|c: char| c.is_ascii_digit());
            named.push_str(if other { &self.held } else { &word });
            named.push_str(piece);
        }
        if named == text || self.real.to_str() == Some(&word) {
            return named;
        }
        let beside = format!(
            "{text} ({} is this engine's own name for the directory",
            self.held
        );
        // Quoting comes last: an escape would double the backslashes of the
        // quoting and open the word again.
        let escaped = safe(&name);
        if self.real.to_str().is_some() && escaped == name.replace('\\', r"\\") {
            return format!("{beside} {word}; in a command, use that directory instead)");
        }
        format!(
            "{beside} shown here with escapes as {}; that is not its exact name, so do not use it in a command)",
            teapot_core::shell::word(&escaped)
        )
    }
}

/// Where the pass is now, for a charge to the ledger beside it (bn-v362f).
#[derive(Clone, Debug)]
pub(crate) struct PassPlace {
    /// What to open: through the directory the engine holds, for a pass
    /// inside the project. Good only while the gate lives.
    pub(crate) path: PathBuf,
    /// The same place as an operator names it.
    pub(crate) shown: PathBuf,
    /// The project's directory, for a pass inside it.
    root: Option<HeldRoot>,
}

impl PassPlace {
    /// A pass that is read by its path.
    pub(crate) fn by_path(path: PathBuf) -> Self {
        Self {
            shown: path.clone(),
            path,
            root: None,
        }
    }

    /// hallpass's `text` with the project's directory as an operator names it.
    pub(crate) fn name_in(&self, text: &str) -> String {
        self.root
            .as_ref()
            .map_or_else(|| text.to_owned(), |root| root.name_in(text))
    }
}

pub(crate) fn local_tally(snapshot: &PassSnapshot) -> Option<hallpass::Tally> {
    tally_at(&snapshot.path, snapshot.digest)
}

/// The tally beside the pass at `path`, when that pass has `digest`.
pub(crate) fn tally_at(path: &Path, digest: hallpass::Digest) -> Option<hallpass::Tally> {
    let hallpass = hallpass::Hallpass::open(path);
    if hallpass.load().ok()?.digest != digest {
        return None;
    }
    // Read-only: verifies the ledger and compares it with the witness in
    // the environment's state directory, never writes either.
    hallpass.ledger().ok().map(|ledger| ledger.tally)
}

/// The environment variable that names a pass for one run.
pub const PASS_ENV: &str = "TEAPOT_PASS";

/// Where the pass path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PassSource {
    /// `--pass FILE`.
    Flag,
    /// `TEAPOT_PASS`.
    Env,
    /// `[pass] path` in `config.toml`.
    Config,
}

/// The pass to load and where its path came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassLocation {
    /// The file.
    pub path: PathBuf,
    /// Where the path came from.
    pub source: PassSource,
}

/// The pass this run uses, if any (see the module docs).
#[must_use]
pub fn locate(
    flag: Option<&Path>,
    env: &Env,
    config: &PassConfig,
    project: &Path,
) -> Option<PassLocation> {
    if let Some(path) = flag {
        return Some(PassLocation {
            path: path.to_owned(),
            source: PassSource::Flag,
        });
    }
    if let Some(value) = env.get(PASS_ENV).filter(|v| !v.is_empty()) {
        return Some(PassLocation {
            path: PathBuf::from(value),
            source: PassSource::Env,
        });
    }
    config.path.as_ref().map(|path| PassLocation {
        path: project.join(path),
        source: PassSource::Config,
    })
}

/// The gate for `location`: unbound for `None`, bound to the loaded pass, or
/// failed (permitting nothing) when the file cannot be loaded.
#[must_use]
pub fn open(location: Option<&PassLocation>, settings: GateSettings, clock: SharedClock) -> Gate {
    let Some(location) = location else {
        return Gate::unbound(settings, clock);
    };
    match hallpass::load(&location.path) {
        Ok(loaded) => Gate::bound(loaded, settings, clock),
        Err(error) => {
            let refusal = load_refusal(&error);
            tracing::warn!(
                code = refusal.code(),
                "pass not loaded: {}",
                refusal.message
            );
            Gate::failed(location.path.clone(), refusal, settings, clock)
        }
    }
}

/// The refusal for a pass that cannot be loaded: `pass-invalid` when it does
/// not validate, `pass-unreadable` for everything else (missing, unreadable,
/// a link, insecure mode, too large).
#[must_use]
pub fn load_refusal(error: &hallpass::Error) -> Refusal {
    let code = match error {
        hallpass::Error::Invalid { .. } => RefusalCode::PassInvalid,
        _ => RefusalCode::PassUnreadable,
    };
    Refusal::new(
        code,
        format!("the pass permits nothing until this is fixed: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(path: Option<&str>) -> PassConfig {
        PassConfig {
            path: path.map(PathBuf::from),
            ..PassConfig::default()
        }
    }

    #[test]
    fn flag_then_env_then_config() {
        let project = Path::new("/p");
        let env = Env::new().with(PASS_ENV, "/env.pass.toml");
        let flag = Path::new("/flag.pass.toml");
        let got = locate(Some(flag), &env, &config(Some("c.toml")), project).expect("some");
        assert_eq!((got.path.as_path(), got.source), (flag, PassSource::Flag));
        let got = locate(None, &env, &config(Some("c.toml")), project).expect("some");
        assert_eq!(
            (got.path.as_path(), got.source),
            (Path::new("/env.pass.toml"), PassSource::Env)
        );
        let empty = Env::new().with(PASS_ENV, "");
        let got = locate(None, &empty, &config(Some("c.toml")), project).expect("some");
        assert_eq!(
            (got.path.as_path(), got.source),
            (Path::new("/p/c.toml"), PassSource::Config)
        );
        assert_eq!(locate(None, &Env::new(), &config(None), project), None);
    }

    /// bn-v362f (review cr-3p5pi7, th-1jf49f): a name goes into hallpass's text
    /// only where it is one shell word as it is.
    #[test]
    fn a_name_that_needs_quotes_is_not_put_into_text_that_has_them() {
        let named = |real: &str, text: &str| {
            HeldRoot {
                held: "/proc/self/fd/9".to_owned(),
                real: PathBuf::from(real),
            }
            .name_in(text)
        };
        // hallpass quotes the whole path when a part under the project needs
        // it; a plain name is right inside each kind of quotes.
        for (held, plain) in [
            ("run chmod go-w /proc/self/fd/9", "run chmod go-w /tmp/p"),
            ("x '/proc/self/fd/9/a b/c' y", "x '/tmp/p/a b/c' y"),
            (r"x $'/proc/self/fd/9/a\n/c'", r"x $'/tmp/p/a\n/c'"),
            (
                r#"x "/proc/self/fd/9/a\u{000a}""#,
                r#"x "/tmp/p/a\u{000a}""#,
            ),
            (
                "/proc/self/fd/9/a /proc/self/fd/91/b",
                "/tmp/p/a /proc/self/fd/91/b",
            ),
            ("/proc/self/fd/91/b", "/proc/self/fd/91/b"),
        ] {
            assert_eq!(named("/tmp/p", held), plain);
        }
        for (real, word) in [
            ("/tmp/p;touch marker;#", "'/tmp/p;touch marker;#'"),
            ("/tmp/a b", "'/tmp/a b'"),
            ("/tmp/it's", r"'/tmp/it'\''s'"),
            ("/tmp/$(id)", "'/tmp/$(id)'"),
            (r"/tmp/a\b", r"'/tmp/a'\\'b'"),
        ] {
            let text = "run `chmod go-w /proc/self/fd/9/passes`";
            let named = named(real, text);
            assert!(named.starts_with(text), "{named}");
            assert!(named.contains(&format!("the directory {word};")), "{named}");
            assert!(!named.replace(word, "").contains(real), "{named}");
        }
        // A name that cannot be shown as it is: escaped, then quoted, so the
        // quote in it does not end the word.
        let escaped = named("/tmp/a\nb';id\u{1b}[2J", "run chmod go-w /proc/self/fd/9");
        assert!(!escaped.contains(char::is_control), "{escaped:?}");
        let word = teapot_core::shell::word(r"/tmp/a\u{000a}b';id\u{001b}[2J");
        assert!(escaped.contains(&format!("as {word};")), "{escaped}");
        assert!(escaped.contains("do not use it in a command"), "{escaped}");
        // Text without the directory stays as it is.
        assert_eq!(
            super::HeldRoot {
                held: "/proc/self/fd/9".to_owned(),
                real: "/a b".into()
            }
            .name_in("no pass"),
            "no pass"
        );
    }

    /// bn-1922t (review cr-39h0j6, th-2szopd): what is judged is what is read,
    /// though a link is turned to the copy in between.
    #[test]
    fn a_link_turned_after_the_judgement_does_not_change_what_is_read() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("path");
        let (old, moved) = (base.join("p"), base.join("moved"));
        let store = teapot_store::project::ProjectDir::new(&old)
            .acquire("one")
            .expect("acquire")
            .store_watch()
            .expect("watch");
        std::fs::create_dir(old.join("a")).expect("pass directory");
        symlink("a", old.join("current")).expect("link");
        std::fs::write(old.join("a/x.pass.toml"), "own").expect("pass");
        let given = old.join("current/x.pass.toml");
        let held = HeldPass::attach(&given, &old, &store, &mut || {})
            .expect("told")
            .expect("inside");
        std::fs::rename(&old, &moved).expect("move");
        std::fs::create_dir_all(old.join("a")).expect("copy");
        std::fs::write(old.join("a/x.pass.toml"), "copy").expect("copy's pass");

        let judged = held.resolve(&given).expect("the project's own");
        let link = moved.join("current");
        std::fs::remove_file(&link).expect("link");
        symlink(old.join("a"), &link).expect("a link to the copy");
        assert_eq!(std::fs::read_to_string(judged).expect("read"), "own");
        // The next check sees it, and so it does a link that leads nowhere.
        for target in [old.join("a"), base.join("nothing")] {
            std::fs::remove_file(&link).expect("link");
            symlink(target, &link).expect("link");
            let refusal = held.resolve(&given).expect_err("refused");
            assert_eq!(refusal.code, RefusalCode::PassUnreadable, "{refusal:?}");
        }
    }
}
