//! User directories.
//!
//! Pure functions over environment values passed in; no environment or file
//! access here. The caller builds an [`Env`] once (the binary from
//! `std::env::vars_os()`, a test from literals) and every function reads only
//! that, so tests never touch the process environment.
//!
//! | Directory | From | Fallback | Holds |
//! |---|---|---|---|
//! | data | `$XDG_DATA_HOME/teapot` | `$HOME/.local/share/teapot` | the CA, the default project |
//! | state | `$XDG_STATE_HOME/teapot` | `$HOME/.local/state/teapot` | logs, script approvals |
//! | cache | `$XDG_CACHE_HOME/teapot` | `$HOME/.cache/teapot` | browser profiles |
//! | runtime | `$XDG_RUNTIME_DIR/teapot` | `<state>/run` | control sockets |
//! | config | `$XDG_CONFIG_HOME/teapot` | `$HOME/.config/teapot` | user scripts (`scripts/`, bn-3vtc) |
//!
//! As the XDG base directory specification says, a variable that is unset,
//! empty or not an absolute path is ignored and the fallback is used. `HOME`
//! must be absolute when a fallback needs it.
//!
//! The runtime fallback is under the state directory rather than `/tmp`,
//! because it must be private to the user and `/tmp` is shared. Callers that
//! want to warn about it ask [`runtime_dir_is_fallback`].
//!
//! Owner: bn-2my (default project location). One function per directory: a bone
//! that needs a directory before bn-2my lands adds its own function here
//! (bn-2t4 data, bn-1du state, bn-2rt runtime, bn-1a5 cache).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// The application's directory name under each base directory.
pub const APP: &str = "teapot";

/// A snapshot of environment variables, passed to the functions here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    vars: BTreeMap<OsString, OsString>,
}

impl Env {
    /// An empty environment.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same environment with `name` set to `value`.
    #[must_use]
    pub fn with(mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.vars.insert(name.into(), value.into());
        self
    }

    /// The value of `name`, if set.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&OsStr> {
        self.vars.get(OsStr::new(name)).map(OsString::as_os_str)
    }

    /// `name` as an absolute path; `None` when unset, empty or relative.
    fn absolute(&self, name: &str) -> Option<&Path> {
        self.get(name)
            .map(Path::new)
            .filter(|path| path.is_absolute())
    }
}

impl<K: Into<OsString>, V: Into<OsString>> FromIterator<(K, V)> for Env {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self {
            vars: iter
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }
}

/// A directory could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DirsError {
    /// Neither the XDG variable nor an absolute `HOME` is set.
    #[error(
        "cannot find the {kind} directory: ${xdg} is not set and $HOME is not an absolute path"
    )]
    NoHome {
        /// Which directory (`data`, `state`, `cache`).
        kind: &'static str,
        /// The XDG variable that was looked at first.
        xdg: &'static str,
    },
}

/// `$XDG_*/teapot` when the variable is usable, else `$HOME/<fallback>/teapot`.
fn base(
    env: &Env,
    kind: &'static str,
    xdg: &'static str,
    fallback: &str,
) -> Result<PathBuf, DirsError> {
    if let Some(dir) = env.absolute(xdg) {
        return Ok(dir.join(APP));
    }
    env.absolute("HOME")
        .map(|home| home.join(fallback).join(APP))
        .ok_or(DirsError::NoHome { kind, xdg })
}

/// The data directory: the CA and the default project.
///
/// # Errors
///
/// [`DirsError::NoHome`] when neither `XDG_DATA_HOME` nor `HOME` is usable.
pub fn data_dir(env: &Env) -> Result<PathBuf, DirsError> {
    base(env, "data", "XDG_DATA_HOME", ".local/share")
}

/// The state directory: logs and script approvals (kept outside projects so a
/// copied project cannot bring its own approvals, plan 13).
///
/// # Errors
///
/// [`DirsError::NoHome`] when neither `XDG_STATE_HOME` nor `HOME` is usable.
pub fn state_dir(env: &Env) -> Result<PathBuf, DirsError> {
    base(env, "state", "XDG_STATE_HOME", ".local/state")
}

/// The cache directory: browser profiles and other things safe to delete.
///
/// # Errors
///
/// [`DirsError::NoHome`] when neither `XDG_CACHE_HOME` nor `HOME` is usable.
pub fn cache_dir(env: &Env) -> Result<PathBuf, DirsError> {
    base(env, "cache", "XDG_CACHE_HOME", ".cache")
}

/// The user's config directory: the user's own scripts in `scripts/`
/// (plan 8.3, bn-3vtc).
///
/// # Errors
///
/// [`DirsError::NoHome`] when neither `XDG_CONFIG_HOME` nor `HOME` is usable.
pub fn config_dir(env: &Env) -> Result<PathBuf, DirsError> {
    base(env, "config", "XDG_CONFIG_HOME", ".config")
}

/// The runtime directory: control sockets (`<runtime>/<project-id>/`, bn-2rt).
/// `$XDG_RUNTIME_DIR/teapot`, else `<state>/run`.
///
/// # Errors
///
/// [`DirsError::NoHome`] when `XDG_RUNTIME_DIR` is not usable and the state
/// directory cannot be found either.
pub fn runtime_dir(env: &Env) -> Result<PathBuf, DirsError> {
    env.absolute("XDG_RUNTIME_DIR").map_or_else(
        || state_dir(env).map(|state| state.join("run")),
        |dir| Ok(dir.join(APP)),
    )
}

/// True when [`runtime_dir`] uses its fallback because `XDG_RUNTIME_DIR` is
/// unset, empty or relative.
#[must_use]
pub fn runtime_dir_is_fallback(env: &Env) -> bool {
    env.absolute("XDG_RUNTIME_DIR").is_none()
}

/// The default scratch project: `<data>/projects/default`.
///
/// Used when there is no `--project` and no `.teapot/` above the working
/// directory. Its store is the `.teapot/` directory inside it, as for any
/// project.
///
/// # Errors
///
/// As [`data_dir`].
pub fn default_project_dir(env: &Env) -> Result<PathBuf, DirsError> {
    data_dir(env).map(|data| data.join("projects").join("default"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> Env {
        Env::new().with("HOME", "/home/u") // skip-guard: test data: a path given to the code under test, never looked up here
    }

    #[test]
    fn fallbacks_under_home() {
        let env = home();
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(data_dir(&env), Ok("/home/u/.local/share/teapot".into()));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(state_dir(&env), Ok("/home/u/.local/state/teapot".into()));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(cache_dir(&env), Ok("/home/u/.cache/teapot".into()));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(config_dir(&env), Ok("/home/u/.config/teapot".into()));
        assert_eq!(
            runtime_dir(&env),
            Ok("/home/u/.local/state/teapot/run".into()) // skip-guard: test data: a path given to the code under test, never looked up here
        );
        assert!(runtime_dir_is_fallback(&env));
        assert_eq!(
            default_project_dir(&env),
            Ok("/home/u/.local/share/teapot/projects/default".into()) // skip-guard: test data: a path given to the code under test, never looked up here
        );
    }

    #[test]
    fn xdg_variables_win() {
        let env = home()
            .with("XDG_DATA_HOME", "/d")
            .with("XDG_STATE_HOME", "/s")
            .with("XDG_CACHE_HOME", "/c")
            .with("XDG_CONFIG_HOME", "/cf")
            .with("XDG_RUNTIME_DIR", "/run/user/1000"); // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(config_dir(&env), Ok("/cf/teapot".into()));
        assert_eq!(data_dir(&env), Ok("/d/teapot".into()));
        assert_eq!(state_dir(&env), Ok("/s/teapot".into()));
        assert_eq!(cache_dir(&env), Ok("/c/teapot".into()));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(runtime_dir(&env), Ok("/run/user/1000/teapot".into()));
        assert!(!runtime_dir_is_fallback(&env));
        assert_eq!(
            default_project_dir(&env),
            Ok("/d/teapot/projects/default".into())
        );
    }

    #[test]
    fn empty_and_relative_values_are_ignored() {
        let env = home()
            .with("XDG_DATA_HOME", "")
            .with("XDG_STATE_HOME", "relative/state")
            .with("XDG_RUNTIME_DIR", "run");
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(data_dir(&env), Ok("/home/u/.local/share/teapot".into()));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(state_dir(&env), Ok("/home/u/.local/state/teapot".into()));
        assert!(runtime_dir_is_fallback(&env));
    }

    #[test]
    fn no_home_is_an_error() {
        let env = Env::new().with("HOME", "relative");
        assert_eq!(
            data_dir(&env),
            Err(DirsError::NoHome {
                kind: "data",
                xdg: "XDG_DATA_HOME"
            })
        );
        assert!(runtime_dir(&Env::new()).is_err());
        // The runtime directory alone needs no HOME.
        let env = Env::new().with("XDG_RUNTIME_DIR", "/run/user/7"); // skip-guard: test data: a path given to the code under test, never looked up here
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(runtime_dir(&env), Ok("/run/user/7/teapot".into()));
    }

    #[test]
    fn built_from_an_iterator() {
        let env: Env = [("HOME", "/h"), ("XDG_CACHE_HOME", "/x")]
            .into_iter()
            .collect();
        assert_eq!(cache_dir(&env), Ok("/x/teapot".into()));
        assert_eq!(env.get("HOME"), Some(OsStr::new("/h")));
    }
}
