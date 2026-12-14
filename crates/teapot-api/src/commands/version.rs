//! `version` result with build details for bug reports.
//!
//! The build details are those of the process that answers: the engine when
//! one runs for the project (the CLI sends every command to it), the CLI
//! otherwise. `answered_by` says which, and `engine` names the instance.
//!
//! Owner: bn-6vy.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::names::public_suffix::snapshot_date;
use teapot_core::param_candidates;

use super::proxy::EngineInfo;
use crate::registry::{Command, CommandSpec, Example, NoArgs};
use crate::socket::protocol::{BUILD_VERSION, PROTOCOL_VERSION};

/// Which process answered `version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AnsweredBy {
    /// The CLI's own process: no engine runs.
    Cli,
    /// The running engine.
    Engine,
}

/// Compile-time feature flags of the process answering `version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BuildFeatures {
    /// Whether the optional transport was compiled in.
    pub impersonate: bool,
}

/// A word list compiled into the binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BundledWordList {
    /// The list's name.
    pub name: String,
    /// Its version.
    pub version: u32,
    /// The date of that version (`YYYY-MM-DD`).
    pub date: String,
    /// Its SPDX licence expression.
    pub license: String,
    /// How many names it holds.
    pub count: usize,
}

impl BundledWordList {
    /// The hidden-parameter word list of `params discover` (bn-39uj).
    #[must_use]
    pub fn param_names() -> Self {
        let list = param_candidates::WORD_LIST;
        Self {
            name: list.name.to_owned(),
            version: list.version,
            date: list.date.to_owned(),
            license: list.license.to_owned(),
            count: param_candidates::bundled().len(),
        }
    }
}

/// The result of `teapot version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VersionInfo {
    /// The teapot version.
    pub version: String,
    /// The control socket protocol version.
    pub protocol: u32,
    /// The operating system the binary was built for.
    pub os: String,
    /// The CPU architecture the binary was built for.
    pub arch: String,
    /// The Cargo target triple.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// `debug` or `release`.
    pub profile: String,
    /// The git commit, when the build recorded one (`TEAPOT_GIT_COMMIT` at
    /// build time).
    #[serde(default)]
    pub commit: Option<String>,
    /// Compile-time feature flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<BuildFeatures>,
    /// The asupersync version resolved in Cargo.lock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asupersync_version: Option<String>,
    /// The ftui-core version resolved in Cargo.lock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ftui_version: Option<String>,
    /// Date of the bundled Public Suffix List (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_suffix_list_date: Option<String>,
    // bn-39uj.
    /// The bundled word list of hidden-parameter names (`params discover`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_word_list: Option<BundledWordList>,
    /// Which process answered.
    pub answered_by: AnsweredBy,
    /// The engine, when it answered.
    #[serde(default)]
    pub engine: Option<EngineInfo>,
}

impl VersionInfo {
    /// This binary's build details, answered by `answered_by`.
    #[must_use]
    pub fn this_build(answered_by: AnsweredBy, features: BuildFeatures) -> Self {
        Self {
            version: BUILD_VERSION.to_owned(),
            protocol: PROTOCOL_VERSION,
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            target: Some(env!("TEAPOT_BUILD_TARGET").to_owned()),
            profile: if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
            .to_owned(),
            commit: option_env!("TEAPOT_GIT_COMMIT").map(str::to_owned),
            features: Some(features),
            asupersync_version: Some(env!("TEAPOT_ASUPERSYNC_VERSION").to_owned()),
            ftui_version: Some(env!("TEAPOT_FTUI_VERSION").to_owned()),
            public_suffix_list_date: snapshot_date().map(str::to_owned),
            param_word_list: Some(BundledWordList::param_names()),
            answered_by,
            engine: None,
        }
    }
}

/// `teapot version`: version and build details.
#[derive(Debug)]
pub struct Version;

impl Command for Version {
    type Args = NoArgs;
    type Output = VersionInfo;
    const SPEC: CommandSpec = CommandSpec::new(
        "version",
        "Show the version and build details for bug reports",
        "version",
    )
    .about(
        "Prints the teapot version, the control protocol version, the target and the build \
         profile. When an engine runs for the project, the engine answers and names itself, \
         so a report shows what actually runs.",
    )
    .examples(&[
        Example::new("Show the version", "teapot version"),
        Example::new("As JSON for a bug report", "teapot version --json"),
    ])
    .workflow(&[
        Example::new("Collect build details", "teapot version --json"),
        Example::new("And the machine's state", "teapot doctor --json"),
    ]);
}
