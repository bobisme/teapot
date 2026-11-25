//! `teapot doctor`: a list of independent checks of the installation, each
//! reported as ok, warn or fail with a one-line finding and the fix.
//!
//! Owner: bn-2sw.
//!
//! `doctor` is read-only. It changes nothing on disk, starts no engine and
//! makes no network request (in M1). It runs with or without an engine. When
//! any check fails the command exits 3 (the gate code) and still prints every
//! result, so one run shows everything that is wrong.
//!
//! Not in M1: `--fix` (every M1 check finds a problem the owner must decide
//! on: modes, a CA, a pass file), `--target <url>` (M6), and the browser
//! sandbox check (needs the launcher of bn-1a5).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{Command, CommandSpec, Example, NoArgs};

/// How one check came out.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    // Declaration order is severity order: `Ord` ranks `Fail` highest.
    /// Nothing wrong.
    Ok,
    /// Works, but something deserves attention (a CA close to expiry, a tool
    /// that is optional and missing).
    Warn,
    /// Something is broken that teapot needs. `doctor` exits 3.
    Fail,
}

impl CheckStatus {
    /// The status as a word, as it appears in text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorCheck {
    /// The check's name: `platform`, `reactor`, `directories`, `config`,
    /// `database`, `ca`, `engine`, `socks5`, `pass`, `disk`, `playpen`, `fds`.
    pub id: String,
    /// `ok`, `warn` or `fail`.
    pub status: CheckStatus,
    /// True unless the check failed: a warning does not make `doctor` fail.
    pub ok: bool,
    /// What the check found, in one line.
    pub detail: String,
    /// The command or step that fixes it; absent when the status is `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// Arguments for target diagnostics, reserved for bn-yzb1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DoctorArgs {
    /// Optional target URL for diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// `teapot doctor`.
#[derive(Debug)]
pub struct Doctor;

impl Command for Doctor {
    type Args = NoArgs;
    type Output = Vec<DoctorCheck>;
    const SPEC: CommandSpec = CommandSpec::new(
        "doctor",
        "Check the installation and say what is wrong",
        "checks",
    )
    .about(
        "Runs independent checks and reports each as ok, warn or fail with a one-line \
         finding and a fix: platform and kernel, the I/O reactor, directories and their \
         modes, config.toml (ranges included), the project database, the CA (modes and \
         expiry), whether an engine holds the project and answers, SOCKS5 availability and listener exposure, \
         the pass file (from `TEAPOT_PASS` or `[pass] path` in config.toml), free \
         disk space against the budget, playpen, and the file-descriptor limit against \
         the connection cap. It changes nothing, uses no network and works with or without \
         an engine. Exits 0 when no check failed and 3 when one did (warnings do not \
         fail). With --json each check has `id`, `status`, `ok`, `detail` and `fix`.",
    )
    .columns(&["id", "status", "detail", "fix"])
    .wide_as_blocks()
    .examples(&[
        Example::new("Check everything", "teapot doctor"),
        Example::new("As JSON for a script", "teapot doctor --json"),
        Example::new("Check one project", "teapot doctor --project ~/tests/acme"),
    ])
    .workflow(&[
        Example::new("Find what is wrong", "teapot doctor --json"),
        Example::new("Fix the CA it names", "teapot ca regenerate --dry-run"),
        Example::new("Check again", "teapot doctor"),
    ]);
}
