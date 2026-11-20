//! Command handlers, one file per noun, registered into the `teapot-api`
//! registry. Argument and result types are in `teapot-api::commands`.
//!
//! Owner: bn-1qi (registration). Each command bone adds one registration line for
//! its noun here and nothing else.
//!
//! Two registries are built from these handlers:
//!
//! - The engine's own, for every command, with the engine as context. bn-1kw
//!   (`engine.rs`) builds it at start-up; its list goes here beside
//!   [`OFFLINE`]: [`ENGINE`], with `crate::engine::EngineCtx` as context.
//! - [`offline_registry`], for the commands that run offline
//!   (`CommandSpec::runs_offline`: read-only ones, and mutating ones declared
//!   `.offline()`), with [`Offline`] as context.
//!   The `teapot` binary runs it in its own process when no engine is running
//!   for the project (plan 5.1), so recorded projects stay inspectable.

pub mod browser;
pub mod ca;
pub mod config;
pub mod flows;
pub mod hosts;
pub mod pass;
pub mod projects;
pub mod proxy;
pub mod run;

use std::path::PathBuf;

use teapot_api::registry::{Registry, RegistryError};

use crate::engine::EngineCtx;

/// The context of handlers the CLI runs in its own process when no engine runs.
///
/// Read-only commands run against the project opened read-only, and
/// `.offline()` mutating commands against the project files. bn-lxs: an
/// offline mutating command must still be audited; add the audit middleware
/// to [`offline_registry`] with the first one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offline {
    /// The project directory from `--project`, or `None` to look it up from
    /// the working directory. bn-2my adds the read-only store handle beside it.
    pub project: Option<PathBuf>,
}

impl Offline {
    /// A context for the given project directory.
    #[must_use]
    pub const fn new(project: Option<PathBuf>) -> Self {
        Self { project }
    }
}

/// Registers one handler: `Registry::<Offline>::register::<K>` or
/// `Registry::<Offline>::register_streaming::<K>`.
pub type Register<C> = fn(&mut Registry<C>) -> Result<(), RegistryError>;

/// The handlers that run with no engine.
///
/// Add one line per command that runs offline, such as `Registry::register::<teapot_api::commands::flows::FlowsList>,`,
/// in your bone's block. The handler implements `Handler<Offline>`.
pub const OFFLINE: &[Register<Offline>] = &[
    // bn-6vy: proxy status (reports "not running"), version.

    // bn-2sh: pass show, pass check, hosts list.

    // bn-p77: ca show|export|install|regenerate (regenerate is `.offline()`).
    Registry::register::<teapot_api::commands::ca::CaShow>,
    Registry::register::<teapot_api::commands::ca::CaExport>,
    Registry::register::<teapot_api::commands::ca::CaInstall>,
    Registry::register::<teapot_api::commands::ca::CaRegenerate>,
    // bn-30v: flows list, flows show, flows export.

    // bn-lxs: config list|get|path, projects list|show|verify.
];

/// The handlers of a running engine, with [`EngineCtx`] as context. Add one
/// line per command, in your bone's block. The handler implements
/// `Handler<EngineCtx>`.
pub const ENGINE: &[Register<EngineCtx>] = &[
    // bn-6vy: proxy status, proxy stop, version.

    // bn-p77 (wired by bn-1du): ca show|export|install|regenerate.
    Registry::register::<teapot_api::commands::ca::CaShow>,
    Registry::register::<teapot_api::commands::ca::CaExport>,
    Registry::register::<teapot_api::commands::ca::CaInstall>,
    Registry::register::<teapot_api::commands::ca::CaRegenerate>,
];

/// The registry a running engine serves on its control socket.
///
/// # Errors
///
/// As [`offline_registry`].
pub fn engine_registry() -> Result<Registry<EngineCtx>, RegistryError> {
    let mut registry = Registry::new();
    for register in ENGINE {
        register(&mut registry)?;
    }
    Ok(registry)
}

/// The registry the CLI runs read-only commands in when no engine runs.
///
/// # Errors
///
/// [`RegistryError`] if a declaration breaks a rule or a name is registered
/// twice (a bug).
pub fn offline_registry() -> Result<Registry<Offline>, RegistryError> {
    let mut registry = Registry::new();
    for register in OFFLINE {
        register(&mut registry)?;
    }
    Ok(registry)
}
