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

use std::path::{Path, PathBuf};

use serde::Serialize;
use teapot_core::dirs::Env;
use teapot_store::config::pass::Pass as PassConfig;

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
}
