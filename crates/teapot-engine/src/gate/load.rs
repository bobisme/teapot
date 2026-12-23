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

use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use teapot_core::dirs::Env;
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::project::StoreWatch;

use super::decide::{Gate, GateSettings};
use super::refusal::{Refusal, RefusalCode};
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
    /// `None` when `path` does not lead through the directory `store` holds,
    /// or only with a `..` after it.
    pub(crate) fn of(path: &Path, project: &Path, store: &StoreWatch) -> Option<Self> {
        let path = std::path::absolute(path).ok()?;
        // The outermost such directory: the most of the path stays as given.
        let inside = path
            .ancestors()
            .skip(1)
            .filter(|dir| store.is_at(dir).unwrap_or(false))
            .filter_map(|dir| path.strip_prefix(dir).ok())
            .filter(|rest| !rest.components().any(|c| c == Component::ParentDir))
            .last()?;
        Some(Self {
            store: store.clone(),
            project: std::path::absolute(project).ok()?,
            inside: inside.to_owned(),
        })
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
            let given = Refusal::new(refusal.code, given.to_string_lossy()).message;
            refusal.message = refusal.message.replace(&*path.to_string_lossy(), &given);
            refusal
        })?;
        given.clone_into(&mut pass.path);
        Ok(pass)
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
            Refusal::new(
                RefusalCode::PassUnreadable,
                format!(
                    "the pass permits nothing until this is fixed: the project was moved, and {} {why}",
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

pub(crate) fn local_tally(snapshot: &PassSnapshot) -> Option<hallpass::Tally> {
    let hallpass = hallpass::Hallpass::open(&snapshot.path);
    if hallpass.load().ok()?.digest != snapshot.digest {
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
        let held = HeldPass::of(&given, &old, &store).expect("inside");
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
