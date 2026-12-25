//! Run the engine under playpen.
//!
//! The command is `playpen run --pass P [--only L]... --host NAME=ADDR ...
//! --expose DIR --report R [--display] -- teapot ...`, with one `--host` per
//! pinned address the pass's destinations in use contain, the project's
//! control socket directory as `DIR` (created 0700 on the host first: inside
//! the sandbox the runtime directory is a fresh private tmpfs where it cannot
//! be made) and a private per-launch report file as `R` (see [`super::report`]).
//!
//! # When it runs (plan 1.5 point 4, decided 2026-11-19)
//!
//! [`decide`] makes the choice, in this order:
//!
//! 1. Already inside playpen ([`super::shutdown::ENFORCED_ENV`] is set): run
//!    the engine here, never a second sandbox.
//! 2. `--no-enforce`, or `pass.enforce = false` without `--enforce`: off.
//! 3. No pass attached: off, since playpen enforces a pass. With `--enforce`
//!    this is an error: there is nothing to enforce and teapot never builds
//!    an approval of its own.
//! 4. Not Linux, playpen not found ([`PLAYPEN_ENV`], then `PATH`), playpen
//!    too old (`--version` below [`MIN_VERSION`], or `run --help` without a
//!    flag of [`REQUIRED_RUN_FLAGS`]), or `playpen doctor --format json` not
//!    ok: with `--enforce` an error with the fix; otherwise off, and the
//!    reason is printed ([`Unenforced::message`]).
//! 5. Otherwise: on.
//!
//! Playpen builds that protect the original pass directory by hiding the pass
//! and ledger cannot run an engine that loads and charges that same pass. An
//! engine start refuses those builds before launch, including automatic starts.
//!
//! Fail closed: when `--enforce` was asked for and enforcement cannot be
//! established, nothing starts.
//!
//! # A pass playpen cannot enforce (bn-2803)
//!
//! playpen refuses a destination that includes a loopback address (inside
//! the sandbox loopback is the sandbox's own, and the host's cannot be
//! approved), and hallpass accepts one. teapot never drops enforcement on
//! its own, so when enforcement is on (by default or by `--enforce`) and a
//! destination in use includes loopback, [`Launch::prepare`] refuses before
//! playpen is started: exit 4, [`PASS_NOT_ENFORCEABLE`], the destinations,
//! and the same command with `--no-enforce` as the fix
//! ([`no_enforce_command`]). The rule is [`includes_loopback`], a copy of
//! playpen's (`approval::Net::check_approvable`, playpen `38bd74a`): playpen
//! offers it neither as a library teapot links nor as a subcommand. Every
//! other address class playpen refuses, hallpass refuses in the pass already.
//!
//! Once playpen runs, every failure of its own
//! (it refused, the sandbox could not be built, it failed) is an
//! [`EnforceError`]; there is no fallback to an engine without the sandbox.
//!
//! # A parent, not an `exec`
//!
//! The plan says the launcher "replaces itself" with playpen. It stays as
//! playpen's parent instead, because what it must do after playpen exits
//! cannot be done from a replaced process: translate playpen's exit 2 into
//! teapot's 4, print the drop list and the owner's stop reason, keep the
//! report, and remove what a crashed engine left (its socket and the socket
//! directory). While it waits it passes SIGTERM on to playpen, which passes
//! it to the engine (playpen forwards SIGINT, SIGTERM, SIGHUP and others).
//! SIGINT and SIGHUP are caught and not passed on: from a terminal the kernel
//! already sends them to playpen's process group, and passing them again
//! would reach the engine twice (a second signal makes the engine exit at
//! once). To stop an enforced engine from a script, use `teapot proxy stop`
//! or SIGTERM to the launcher.
//!
//! If the launcher itself is killed with SIGKILL, playpen and the engine keep
//! running and stay reachable through the socket; only the after-exit report
//! is lost.
//!
//! # Seams
//!
//! - bn-6vy (`proxy start`) calls [`decide`] with the parsed flags, then
//!   either runs the engine in-process (off, or already inside) or builds a
//!   [`Launch`] with the same command line ([`std::env::current_exe`] and its
//!   arguments) and returns [`Finished::exit`]. With [`Decision::Enforce`] it
//!   must not open the store itself: the engine inside does.
//! - bn-1a5 (`teapot run`) calls [`check_run_from_outside`].
//! - bn-2sh (`pass show`) reads the kept report with `super::report::last`.
//!
//! Owner: bn-wzw.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::File;
use std::future::poll_fn;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Child, Command, ExitStatus};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::signal::{Signal, SignalKind, signal};
use serde::Deserialize;
use teapot_api::registry::{ArgClass, CommandLine, ErrorClass, Exit, Failure};
use teapot_api::socket::dir::{BadProjectKey, ProjectKey, SocketDirError, SocketPaths};
use teapot_api::socket::protocol::reason;
use teapot_core::dirs::{self, DirsError, Env};
use teapot_store::config::hosts::Hosts;
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::project::{ProjectDir, ProjectError, StoreWatch};
use tempfile::TempDir;
use thiserror::Error;
use time::OffsetDateTime;

use super::report::{self, Outcome, Report, ReportError};
use super::shutdown::{self, ENFORCED_ENV, PASS_DIGEST_ENV};
use crate::clock::{SharedClock, SystemClock};
use crate::runtime::{self, RuntimeError, RuntimeSettings};

/// Names the playpen program (a path, or a name looked up in `PATH`). Unset:
/// `playpen` in `PATH`.
pub const PLAYPEN_ENV: &str = "TEAPOT_PLAYPEN";

/// The oldest playpen the launcher accepts: the version spike 5 proved
/// (`8d659a4`, which reports itself as 0.1.0).
pub const MIN_VERSION: Version = Version {
    major: 0,
    minor: 1,
    patch: 0,
};

/// Flags `teapot proxy start` and the browser launcher need from `playpen run`.
pub const REQUIRED_RUN_FLAGS: &[&str] = &["--pass", "--host", "--expose", "--report", "--display"];

/// The reason code of a run the pass's window ended, by teapot's own stop
/// or playpen's SIGTERM (exit 4).
pub const PASS_WINDOW_ENDED: &str = shutdown::PASS_WINDOW_ENDED;

/// The reason code of a run playpen stopped because the pass no longer
/// permits it (revoked, or narrowed past the run; exit 4).
pub const PASS_STOPPED_RUN: &str = "pass-stopped-run";

/// The reason code of a start refused because playpen cannot enforce the
/// pass: a destination in use includes loopback (exit 4, bn-2803).
pub const PASS_NOT_ENFORCEABLE: &str = "pass-not-enforceable";

/// The selected playpen masks the original pass and ledger from the engine.
pub const PASS_ACCOUNTING_UNSUPPORTED: &str = "playpen-pass-accounting-unsupported";

/// Slack for reading the engine's self-stop: the launcher reads the clock
/// after the engine did, so this only covers clock steps between the two.
const WINDOW_SLACK: time::Duration = time::Duration::seconds(1);

/// How often the launcher looks whether playpen has exited, between
/// signals.
const WAIT_POLL: Duration = Duration::from_millis(20);

/// The lock-holder instance the launcher writes while it cleans up.
const CLEANUP_INSTANCE: &str = "enforce-launcher-cleanup";

/// A playpen version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch.
    pub patch: u32,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Reads `playpen 0.1.0` (the output of `playpen --version`).
#[must_use]
pub fn parse_version(text: &str) -> Option<Version> {
    let text = crate::plain_text::strip_escapes(text);
    let rest = text.trim().strip_prefix("playpen ")?;
    let number = rest.split_whitespace().next()?;
    let number = number.split(['-', '+']).next()?;
    let mut parts = number.split('.').map(str::parse::<u32>);
    let version = Version {
        major: parts.next()?.ok()?,
        minor: parts.next()?.ok()?,
        patch: parts.next()?.ok()?,
    };
    parts.next().is_none().then_some(version)
}

/// The flags of [`REQUIRED_RUN_FLAGS`] that `help` (`playpen run --help`)
/// does not mention.
#[must_use]
pub fn missing_flags(help: &str) -> Vec<&'static str> {
    // Colour escapes around a flag must not hide it (bn-3huj); a flag still
    // has to be a whole word (`--expose-this` does not match `--expose`).
    let plain = crate::plain_text::strip_escapes(help);
    REQUIRED_RUN_FLAGS
        .iter()
        .copied()
        .filter(|flag| !has_flag(&plain, flag))
        .collect()
}

fn has_flag(help: &str, flag: &str) -> bool {
    help.split(|c: char| c.is_whitespace() || c == ',')
        .any(|word| word == flag)
}

/// One check of `playpen doctor --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DoctorCheck {
    /// The check.
    pub name: String,
    /// Passed.
    pub ok: bool,
    /// What was found.
    #[serde(default)]
    pub detail: String,
}

/// `playpen doctor --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Doctor {
    /// Every check passed.
    pub ok: bool,
    /// The checks.
    #[serde(default)]
    pub checks: Vec<DoctorCheck>,
}

impl Doctor {
    /// The failed checks as `name: detail`.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| format!("{}: {}", c.name, c.detail))
            .collect()
    }
}

/// How the launcher learns about the machine and playpen. [`SystemProbe`] in
/// production; tests give answers.
pub trait Probe {
    /// True on Linux.
    fn is_linux(&self) -> bool;
    /// The playpen program, if one is found.
    fn find(&self) -> Option<PathBuf>;
    /// The output of `playpen --version`.
    ///
    /// # Errors
    ///
    /// Why it could not be run.
    fn version(&self, program: &Path) -> Result<String, String>;
    /// The output of `playpen version --format json`.
    ///
    /// # Errors
    ///
    /// Why version discovery failed.
    fn version_json(&self, program: &Path) -> Result<String, String>;
    /// The output of `playpen run --help`.
    ///
    /// # Errors
    ///
    /// Why it could not be run.
    fn run_help(&self, program: &Path) -> Result<String, String>;
    /// `playpen doctor --format json`.
    ///
    /// # Errors
    ///
    /// Why it could not be run or read.
    fn doctor(&self, program: &Path) -> Result<Doctor, String>;
}

/// The real machine: runs playpen.
#[derive(Debug, Clone)]
pub struct SystemProbe {
    env: Env,
}

impl SystemProbe {
    /// A probe that looks for playpen with `env` ([`PLAYPEN_ENV`], `PATH`).
    #[must_use]
    pub const fn new(env: Env) -> Self {
        Self { env }
    }
}

fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Finds `name` the way a shell would: a path with a `/` as given, else the
/// first executable of that name in `path` (a `PATH` value).
#[must_use]
pub fn find_program(name: &OsStr, path: Option<&OsStr>) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        return is_executable(candidate).then(|| candidate.to_owned());
    }
    std::env::split_paths(path?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| is_executable(p))
}

/// Finds playpen: the one place that does (bn-2lnm).
///
/// The program [`PLAYPEN_ENV`] names (a path, or a name looked up in `PATH`),
/// else `playpen` in `PATH`. The launcher and `pass show` / `pass check` both use it, so they never
/// disagree about whether playpen is there.
#[must_use]
pub fn find_playpen(env: &Env) -> Option<PathBuf> {
    let name = env
        .get(PLAYPEN_ENV)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsStr::new("playpen"));
    find_program(name, env.get("PATH"))
}

fn output_of(program: &Path, args: &[&str]) -> Result<String, String> {
    // Colour off in the child (bn-3huj): `CLICOLOR_FORCE=1` makes playpen
    // colour its help even into a pipe, and teapot reads that text.
    let out = crate::spawn_retry::output(crate::plain_text::colour_off(
        teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(
            Command::new(program).args(args),
        )),
    ))
    .map_err(|e| format!("cannot run {} {}: {e}", program.display(), args.join(" ")))?;
    Ok(crate::plain_text::strip_escapes(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

impl Probe for SystemProbe {
    fn is_linux(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn find(&self) -> Option<PathBuf> {
        find_playpen(&self.env)
    }

    fn version(&self, program: &Path) -> Result<String, String> {
        output_of(program, &["--version"])
    }

    fn version_json(&self, program: &Path) -> Result<String, String> {
        output_of(program, &["version", "--format", "json"])
    }

    fn run_help(&self, program: &Path) -> Result<String, String> {
        output_of(program, &["run", "--help"])
    }

    fn doctor(&self, program: &Path) -> Result<Doctor, String> {
        // Exit 1 means a failed check; the JSON says which.
        let text = output_of(program, &["doctor", "--format", "json"])?;
        serde_json::from_str(&text).map_err(|e| format!("playpen doctor printed no report: {e}"))
    }
}

/// The playpen that will run the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Playpen {
    /// The program.
    pub program: PathBuf,
    /// Its version.
    pub version: Version,
}

/// What the operator asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Choice {
    /// `Some(true)` for `--enforce`, `Some(false)` for `--no-enforce`.
    pub flag: Option<bool>,
    /// `pass.enforce` in the project config.
    pub config: Option<bool>,
}

impl Choice {
    /// `--enforce` given: failures are errors, not a fallback.
    #[must_use]
    pub const fn explicit(self) -> bool {
        matches!(self.flag, Some(true))
    }

    const fn opted_out(self) -> Option<OptOut> {
        match (self.flag, self.config) {
            (Some(false), _) => Some(OptOut::Flag),
            (None, Some(false)) => Some(OptOut::Config),
            _ => None,
        }
    }
}

/// How enforcement was turned off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptOut {
    /// `--no-enforce`.
    Flag,
    /// `pass.enforce = false`.
    Config,
}

/// Why the engine runs on teapot's own gate only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unenforced {
    /// No pass is attached.
    NoPass,
    /// The operator turned it off.
    OptedOut(OptOut),
    /// Not Linux.
    NotLinux,
    /// playpen was not found.
    PlaypenMissing,
    /// playpen is too old or does not say its version.
    PlaypenTooOld(String),
    /// `playpen doctor` failed.
    DoctorFailed(Vec<String>),
}

impl Unenforced {
    /// The line printed at start: enforcement is off and why.
    #[must_use]
    pub fn message(&self) -> String {
        let why = match self {
            Self::NoPass => "no pass is attached".to_owned(),
            Self::OptedOut(OptOut::Flag) => "--no-enforce was given".to_owned(),
            Self::OptedOut(OptOut::Config) => "pass.enforce = false in config.toml".to_owned(),
            Self::NotLinux => "playpen runs only on Linux".to_owned(),
            Self::PlaypenMissing => {
                format!("playpen was not found (set {PLAYPEN_ENV} or put it in PATH)")
            }
            Self::PlaypenTooOld(why) => why.clone(),
            Self::DoctorFailed(failed) => format!("playpen doctor failed: {}", failed.join("; ")),
        };
        format!("not enforced by playpen: {why}; teapot's own gate applies the pass")
    }
}

/// What [`decide`] chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Launch under this playpen.
    Enforce(Playpen),
    /// This process already runs under playpen: start the engine here.
    AlreadyInside,
    /// Run without playpen, for this reason.
    Unenforced(Unenforced),
}

/// Enforcement was asked for and cannot be established, or the enforced run
/// failed. Each has an exit code (its [`ErrorClass`]) and, where one exists,
/// the command that fixes it.
#[derive(Debug, Error)]
pub enum EnforceError {
    /// `--enforce` without a pass.
    #[error(
        "--enforce needs a pass: playpen enforces the pass's destinations, and none is attached"
    )]
    NoPass,
    /// `--enforce` off Linux.
    #[error("--enforce needs Linux: playpen uses Linux namespaces, nftables and Landlock")]
    NotLinux,
    /// playpen is not installed.
    #[error(
        "--enforce needs playpen, and it was not found ({PLAYPEN_ENV} unset or wrong, and not in PATH)"
    )]
    PlaypenMissing,
    /// playpen is too old or does not answer as playpen.
    #[error("{0}")]
    PlaypenTooOld(String),
    /// Playpen does not advertise the matching pass broker.
    #[error(
        "playpen {0} must advertise pass-broker-v1 with the Hallpass revision bundled in teapot"
    )]
    PassAccountingUnsupported(Version),
    /// `playpen doctor` failed.
    #[error("playpen cannot run on this machine: {}", .0.join("; "))]
    DoctorFailed(Vec<String>),
    /// The project could not be created or read for its ID.
    #[error(transparent)]
    Project(#[from] ProjectError),
    /// The runtime directory for the socket is unknown.
    #[error(transparent)]
    Dirs(#[from] DirsError),
    /// The project ID does not make a socket path (a bug).
    #[error(transparent)]
    ProjectKey(#[from] BadProjectKey),
    /// The socket directory cannot be made safe.
    #[error(transparent)]
    SocketDir(#[from] SocketDirError),
    /// The pass cannot be read to choose the pins.
    #[error("the pass {} cannot be loaded: {source}", path.display())]
    Pass {
        /// The pass file.
        path: PathBuf,
        /// hallpass's error.
        source: hallpass::Error,
    },
    /// playpen could not be started.
    #[error("cannot start playpen ({}); {source}", program.display())]
    Spawn {
        /// The program.
        program: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// The launcher's signal handling or runtime could not be set up.
    #[error("cannot set up the launcher: {0}")]
    Setup(String),
    /// playpen refused to run (its exit 2): teapot's exit 4.
    #[error("playpen refused to start the engine: {0}")]
    Refused(String),
    /// playpen could not build the sandbox; nothing ran.
    #[error("playpen could not build the sandbox, so the engine did not start: {0}")]
    NotStarted(String),
    /// playpen failed after the engine started.
    #[error("playpen failed while the engine ran: {0}")]
    Failed(String),
    /// playpen exited without a usable report.
    #[error("playpen exited with {status} and left no usable report: {source}")]
    NoReport {
        /// How playpen exited.
        status: String,
        /// Its exit code, if it exited.
        code: Option<i32>,
        /// Why the report could not be read.
        source: ReportError,
    },
    /// `teapot run` typed outside an enforced engine's sandbox.
    #[error(
        "the engine runs under playpen, and a command started from here would run outside the sandbox"
    )]
    RunOutside,
    /// Enforcement is on and playpen cannot enforce the pass: a destination
    /// in use includes loopback. Refused before playpen starts (exit 4).
    #[error("{}", not_enforceable_message(.destinations))]
    NotEnforceable {
        /// The destinations playpen refuses.
        destinations: Vec<NotEnforceable>,
        /// The same command with `--no-enforce` ([`no_enforce_command`]).
        fix: CommandLine,
    },
}

impl Failure for EnforceError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::NoPass => ErrorClass::Usage,
            Self::Refused(_)
            | Self::RunOutside
            | Self::NotEnforceable { .. }
            | Self::PassAccountingUnsupported(_)
            | Self::NoReport { code: Some(2), .. } => ErrorClass::Refused,
            Self::SocketDir(e) => e.class(),
            _ => ErrorClass::System,
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::NoPass => "enforce-needs-pass",
            Self::NotLinux => "enforce-not-linux",
            Self::PlaypenMissing => "playpen-missing",
            Self::PlaypenTooOld(_) => "playpen-too-old",
            Self::PassAccountingUnsupported(_) => PASS_ACCOUNTING_UNSUPPORTED,
            Self::DoctorFailed(_) => "playpen-doctor-failed",
            Self::Project(_) => "project-unavailable",
            Self::Dirs(_) => "runtime-dir-unknown",
            Self::ProjectKey(_) => "internal",
            Self::SocketDir(e) => e.reason(),
            Self::Pass { .. } => "pass-unreadable",
            Self::Spawn { .. } | Self::Setup(_) | Self::NotStarted(_) => "sandbox-setup-failed",
            Self::Refused(_) => "playpen-refused",
            Self::Failed(_) | Self::NoReport { .. } => "playpen-failed",
            Self::RunOutside => "run-outside-sandbox",
            Self::NotEnforceable { .. } => PASS_NOT_ENFORCEABLE,
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::NoPass => Some(CommandLine::fixed(
                "teapot pass attach FILE (or --pass FILE), or --no-enforce",
            )),
            Self::NotLinux => Some(CommandLine::fixed(
                "run without --enforce: teapot's own gate applies the pass",
            )),
            Self::PlaypenMissing => Some(CommandLine::with_classed(
                "install playpen (cargo build --release in its repository) and put it in PATH or set {}, or --no-enforce",
                &[(ArgClass::Kept, &PLAYPEN_ENV)],
            )),
            Self::PlaypenTooOld(_) => Some(CommandLine::with_classed(
                "install playpen {} or later, or --no-enforce",
                &[(ArgClass::Kept, &MIN_VERSION)],
            )),
            Self::PassAccountingUnsupported(_) => Some(CommandLine::fixed(
                "install a playpen with the matching pass broker, or explicitly use --no-enforce",
            )),
            Self::DoctorFailed(_) | Self::NotStarted(_) => {
                Some(CommandLine::fixed("playpen doctor"))
            }
            Self::Refused(_) => Some(CommandLine::fixed("teapot pass show")),
            Self::Project(ProjectError::Lock(LockError::Held { .. })) => {
                Some(CommandLine::fixed("teapot proxy status"))
            }
            Self::SocketDir(e) => e.fix(),
            Self::Pass { path, .. } => Some(CommandLine::with_classed(
                "hallpass status --pass {}",
                &[(ArgClass::Filter, &path.display())],
            )),
            Self::RunOutside => Some(CommandLine::fixed(
                "start the command from a shell inside the sandbox: teapot run -- sh, from the enforced engine's terminal",
            )),
            // A line recording changed is no fix (its words are in the pass's command).
            Self::NotEnforceable { fix, .. } => fix.clone().runnable().0,
            _ => None,
        }
    }
}

/// Chooses whether to run under playpen (see the module docs).
///
/// # Errors
///
/// With `--enforce`, an [`EnforceError`] for every reason enforcement cannot
/// be established. Without it, never: the reason is in
/// [`Decision::Unenforced`].
pub fn decide(
    choice: Choice,
    has_pass: bool,
    env: &Env,
    probe: &dyn Probe,
) -> Result<Decision, EnforceError> {
    if super::shutdown::Enforced::marker(env).is_some() {
        return Ok(Decision::AlreadyInside);
    }
    if let Some(out) = choice.opted_out() {
        return Ok(Decision::Unenforced(Unenforced::OptedOut(out)));
    }
    let explicit = choice.explicit();
    let off = |reason: Unenforced, error: EnforceError| {
        if explicit {
            Err(error)
        } else {
            Ok(Decision::Unenforced(reason))
        }
    };
    if !has_pass {
        return off(Unenforced::NoPass, EnforceError::NoPass);
    }
    if !probe.is_linux() {
        return off(Unenforced::NotLinux, EnforceError::NotLinux);
    }
    let Some(program) = probe.find() else {
        return off(Unenforced::PlaypenMissing, EnforceError::PlaypenMissing);
    };
    let version = match check_version(probe, &program) {
        Ok(info) => info,
        Err(why) => {
            return off(
                Unenforced::PlaypenTooOld(why.clone()),
                EnforceError::PlaypenTooOld(why),
            );
        }
    };
    if !probe
        .version_json(&program)
        .is_ok_and(|text| super::broker::supports_version(&text))
    {
        return Err(EnforceError::PassAccountingUnsupported(version));
    }
    match probe.doctor(&program) {
        Ok(doctor) if doctor.ok => Ok(Decision::Enforce(Playpen { program, version })),
        Ok(doctor) => {
            let failed = doctor.failures();
            let failed = if failed.is_empty() {
                vec!["a check failed".to_owned()]
            } else {
                failed
            };
            off(
                Unenforced::DoctorFailed(failed.clone()),
                EnforceError::DoctorFailed(failed),
            )
        }
        Err(why) => off(
            Unenforced::DoctorFailed(vec![why.clone()]),
            EnforceError::DoctorFailed(vec![why]),
        ),
    }
}

fn check_version(probe: &dyn Probe, program: &Path) -> Result<Version, String> {
    let shown = program.display();
    let text = probe.version(program)?;
    let version = parse_version(&text).ok_or_else(|| {
        format!(
            "{shown} does not answer --version as playpen does (it printed {:?})",
            text.chars().take(80).collect::<String>()
        )
    })?;
    if version < MIN_VERSION {
        return Err(format!(
            "{shown} is playpen {version}; teapot needs {MIN_VERSION} or later"
        ));
    }
    let help = probe.run_help(program)?;
    let missing = missing_flags(&help);
    if !missing.is_empty() {
        return Err(format!(
            "{shown} (playpen {version}) is too old: `playpen run` lacks {}",
            missing.join(", ")
        ));
    }
    Ok(version)
}

/// Refuses `teapot run` from a shell outside an enforced engine's sandbox.
///
/// Its command would run outside the sandbox (plan 9.5, "Under playpen").
/// `engine_enforced` is what the engine reports; `env` is this process's.
///
/// # Errors
///
/// [`EnforceError::RunOutside`] when the engine is enforced and this process
/// is not inside playpen.
pub fn check_run_from_outside(engine_enforced: bool, env: &Env) -> Result<(), EnforceError> {
    if engine_enforced && super::shutdown::Enforced::marker(env).is_none() {
        Err(EnforceError::RunOutside)
    } else {
        Ok(())
    }
}

/// A destination of the pass that playpen refuses to enforce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotEnforceable {
    /// The destination's label.
    pub label: String,
    /// Its address or network, as the pass writes it.
    pub network: String,
}

impl NotEnforceable {
    /// Why playpen refuses it, naming the label and the address.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "destination '{}' ({}) includes loopback addresses, which playpen refuses: inside the \
             sandbox loopback is the sandbox's own, and the host's cannot be approved",
            crate::text::display_safe(&self.label),
            self.network
        )
    }
}

fn not_enforceable_message(destinations: &[NotEnforceable]) -> String {
    let each: Vec<String> = destinations.iter().map(NotEnforceable::describe).collect();
    let which = if destinations.len() == 1 {
        "that destination"
    } else {
        "those destinations"
    };
    format!(
        "playpen cannot enforce this pass, so nothing was started: {}. Start with --no-enforce \
         to run on teapot's own gate; a pass without {which} can be enforced",
        each.join("; ")
    )
}

/// Whether `network` includes a loopback address (`127.0.0.0/8`, `::1`).
///
/// A copy of playpen's rule (`approval::Net::check_approvable`, playpen
/// `38bd74a`), which refuses a destination that overlaps either: playpen
/// offers it neither as a library teapot links nor as a subcommand. Two
/// prefixes overlap when one contains the other's network address. An
/// IPv4-mapped form never gets here: hallpass refuses it in the pass.
#[must_use]
pub fn includes_loopback(network: &hallpass::Network) -> bool {
    match network.addr() {
        IpAddr::V4(addr) => {
            addr.octets()[0] == 127 || network.contains(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)))
        }
        IpAddr::V6(_) => network.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    }
}

/// The destinations in use (`only`'s labels, or every one) that playpen
/// cannot enforce; empty when it can enforce the pass.
#[must_use]
pub fn not_enforceable(pass: &hallpass::Pass, only: &[String]) -> Vec<NotEnforceable> {
    pass.destinations
        .iter()
        .filter(|d| only.is_empty() || only.contains(&d.label))
        .filter(|d| includes_loopback(&d.network))
        .map(|d| NotEnforceable {
            label: d.label.clone(),
            network: d.network.to_string(),
        })
        .collect()
}

/// `command` (its program first) as a `teapot` command run without enforcement.
///
/// `--enforce` and `--no-enforce` are removed; `--no-enforce` and, when it
/// has none, `--project project` are added.
///
/// bn-3o32: the arguments are parsed as the registered command they are and
/// printed from the arguments as the audit log records them (a header, a
/// body, a setting, a rule's words or a program's words is a reference), so
/// no argument is repeated as typed; the line is marked redacted when
/// recording changed it. Words that are no registered command give a line
/// with no arguments, also marked.
#[must_use]
pub fn no_enforce_command(command: &[OsString], project: &Path) -> CommandLine {
    let args: Vec<String> = command
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // `--enforce` and `--no-enforce` before the `--` that ends the options.
    let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let args: Vec<String> = args
        .into_iter()
        .enumerate()
        .filter(|(i, a)| *i >= end || (a != "--enforce" && a != "--no-enforce"))
        .map(|(_, a)| a)
        .collect();
    let project = project.to_string_lossy().into_owned();
    CommandLine::from_words_with(&args, move |globals| {
        globals.enforce = Some(false);
        globals.project.get_or_insert(project);
    })
    .unwrap_or_else(|| CommandLine::withheld("teapot --no-enforce"))
}

/// A pinned name and address passed to playpen as `--host NAME=ADDR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPin {
    /// The name.
    pub name: String,
    /// The address.
    pub addr: IpAddr,
}

/// The pins playpen accepts, and a note for each one left out.
///
/// A pin is passed when a destination in use (`only`'s labels, or every one)
/// contains its address and playpen writes its name into its hosts file
/// (letters, digits, `-` and `.`). The others are left out, since playpen
/// refuses a `--host` to an address it does not admit and such a name could
/// lead nowhere inside anyway.
#[must_use]
pub fn usable_pins(
    pass: &hallpass::Pass,
    only: &[String],
    hosts: &Hosts,
) -> (Vec<HostPin>, Vec<String>) {
    let mut pins = Vec::new();
    let mut notes = Vec::new();
    let in_use = |ip: IpAddr| {
        pass.destinations
            .iter()
            .filter(|d| only.is_empty() || only.contains(&d.label))
            .any(|d| d.network.contains(ip.to_canonical()))
    };
    for (name, addrs) in hosts.iter() {
        let name = name.as_str();
        for addr in addrs {
            if name.contains('_') {
                notes.push(format!(
                    "pin {name}={addr} is not passed to playpen: its hosts file takes no '_' in names"
                ));
            } else if in_use(*addr) {
                pins.push(HostPin {
                    name: name.to_owned(),
                    addr: *addr,
                });
            } else {
                notes.push(format!(
                    "pin {name}={addr} is not passed to playpen: no destination in use lists {addr}, so the sandbox cannot reach it"
                ));
            }
        }
    }
    (pins, notes)
}

/// The arguments of `playpen run` (everything after the program).
#[must_use]
pub fn playpen_args(
    pass: &Path,
    only: &[String],
    pins: &[HostPin],
    expose: &Path,
    report: &Path,
    display: bool,
    command: &[OsString],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "run".into(),
        "--pass".into(),
        pass.into(),
        "--pass-broker".into(),
    ];
    for label in only {
        args.push("--only".into());
        args.push(label.into());
    }
    for pin in pins {
        args.push("--host".into());
        args.push(format!("{}={}", pin.name, pin.addr).into());
    }
    args.push("--expose".into());
    args.push(expose.into());
    args.push("--report".into());
    args.push(report.into());
    if display {
        args.push("--display".into());
    }
    args.push("--".into());
    args.extend(command.iter().cloned());
    args
}

/// What to launch.
#[derive(Debug, Clone)]
pub struct LaunchSpec<'a> {
    /// The project.
    pub project: &'a ProjectDir,
    /// The pass file (absolute: playpen runs in this directory, but the
    /// engine inside resolves it the same way only if it is).
    pub pass: &'a Path,
    /// `--only` labels; empty for every destination.
    pub only: &'a [String],
    /// The project's pinned names (`[hosts]`).
    pub hosts: &'a Hosts,
    /// A headed browser will run: `--display`.
    pub display: bool,
    /// The command playpen runs: the program and its arguments.
    pub command: &'a [OsString],
    /// The environment: where the socket directory goes.
    pub env: &'a Env,
}

/// A prepared enforced run: the socket directory exists, the command line is
/// built.
#[derive(Debug)]
pub struct Launch {
    program: PathBuf,
    args: Vec<OsString>,
    paths: SocketPaths,
    project: ProjectDir,
    /// The launch files, by the held store: however this ends, they are
    /// removed there, never from a store that took its place.
    files: TempDir,
    /// The same directory by its ordinary path, for playpen and the engine.
    shared: PathBuf,
    /// bn-2025i: the store the launch files are in. After `files`, whose path
    /// goes through it.
    store: StoreWatch,
    report_file: File,
    notes: Vec<String>,
    /// The pass file, its id and owner, and its window's end as read at the
    /// start.
    pass: PathBuf,
    approval: (String, String),
    valid_until: OffsetDateTime,
    pass_digest: hallpass::Digest,
    clock: SharedClock,
}

impl Launch {
    /// Prepares the run: creates the project if it does not exist yet (under
    /// the engine lock, released at once, as `projects init` does) to learn
    /// its ID, creates the socket directory 0700 on the host and checks it
    /// holds nothing but the socket, and chooses the pins.
    ///
    /// # Errors
    ///
    /// [`EnforceError::Project`] (another engine holds the project, among
    /// others), the socket directory's errors, an unreadable pass, and
    /// [`EnforceError::NotEnforceable`] for a pass playpen would refuse
    /// (checked first, so nothing is created and playpen never starts).
    pub fn prepare(playpen: &Playpen, spec: &LaunchSpec<'_>) -> Result<Self, EnforceError> {
        let loaded = hallpass::load(spec.pass).map_err(|source| EnforceError::Pass {
            path: spec.pass.to_owned(),
            source,
        })?;
        let refused = not_enforceable(&loaded.pass, spec.only);
        if !refused.is_empty() {
            return Err(EnforceError::NotEnforceable {
                destinations: refused,
                fix: no_enforce_command(spec.command, spec.project.root()),
            });
        }
        let acquired = spec.project.acquire(CLEANUP_INSTANCE)?;
        let id = acquired.id;
        let store = acquired.store_watch()?;
        drop(acquired);
        let key = ProjectKey::parse(&id.to_string())?;
        let paths = SocketPaths::new(&dirs::runtime_dir(spec.env)?, &key)?;
        paths.prepare()?;
        let (pins, notes) = usable_pins(&loaded.pass, spec.only, spec.hosts);
        let (files, report_file) = launch_files(store.held().store()).map_err(|error| {
            EnforceError::Setup(format!("cannot reserve private launch files: {error}"))
        })?;
        let shared = spec
            .project
            .store()
            .join(files.path().file_name().unwrap_or_default());
        let args = playpen_args(
            spec.pass,
            spec.only,
            &pins,
            paths.dir(),
            &shared.join("report.json"),
            spec.display,
            spec.command,
        );
        Ok(Self {
            program: playpen.program.clone(),
            args,
            paths,
            project: spec.project.clone(),
            files,
            shared,
            store,
            report_file,
            notes,
            pass: spec.pass.to_owned(),
            valid_until: loaded.pass.approval.valid_until,
            approval: (loaded.pass.id, loaded.pass.approval.owner),
            pass_digest: loaded.digest,
            clock: SystemClock::shared(),
        })
    }

    /// The playpen program.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Its arguments.
    #[must_use]
    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    /// The exposed socket directory.
    #[must_use]
    pub fn socket_dir(&self) -> &Path {
        self.paths.dir()
    }

    /// Notes for the operator: pins left out.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// The result side channel for this specific inner engine.
    #[must_use]
    fn result_path(&self) -> PathBuf {
        self.files.path().join(RESULT_FILE)
    }

    /// Runs playpen and waits for it, passing SIGTERM on (see the module
    /// docs); then reads the report, keeps it, and removes what a dead
    /// engine left.
    ///
    /// # Errors
    ///
    /// [`EnforceError`] when playpen cannot start, refuses, cannot build the
    /// sandbox, fails, or leaves no report. A run that ended (cleanly, by
    /// the owner's stop, or by a crash of the engine) is a [`Finished`].
    pub fn run(self) -> Result<Finished, EnforceError> {
        self.run_and_read(|_| ()).map(|(finished, ())| finished)
    }

    /// When the window ended for the engine: the earlier of the pass's end at
    /// the start and now, as its gate has it (`Gate::window_end`). bn-2w81z:
    /// the owner may have shortened it while the engine ran. A pass that
    /// cannot be read any more says nothing of that, nor does another
    /// approval (another id or owner), which the gate does not run under
    /// (`gate::watch`, `pass-replaced`).
    fn window_end(&self) -> OffsetDateTime {
        hallpass::load(&self.pass)
            .ok()
            .filter(|now| {
                let (id, owner) = &self.approval;
                now.pass.id == *id && now.pass.approval.owner == *owner
            })
            .map_or(self.valid_until, |now| {
                self.valid_until.min(now.pass.approval.valid_until)
            })
    }

    pub(crate) fn run_and_read<T>(
        self,
        read_inner: impl FnOnce(&Path) -> T,
    ) -> Result<(Finished, T), EnforceError> {
        let status = self.spawn_and_wait()?;
        // bn-2025i: the engine inside may not have been able to say why it
        // ended: its result file went with the store.
        let lost = self.store.look().ok().flatten();
        let own = self.store.held();
        let read = Report::read_from(&self.report_file, &self.files.path().join("report.json"))
            .map(|(report, bytes)| {
                // The held store may have another database in it by now.
                if lost.is_none()
                    && let Err(error) = publish_report(&own, &bytes)
                {
                    tracing::warn!(%error, "cannot publish the finished playpen report");
                }
                report
            });
        let cleaned = if lost.is_none() {
            cleanup(&own, &self.project, &self.paths)
        } else {
            // The socket directory is outside the store and this run's own;
            // one that holds another engine's socket is not empty.
            if !self.project.root_held().unwrap_or(true) {
                let _ = std::fs::remove_dir(self.paths.dir());
            }
            None
        };
        // The engine's own stop before the window ends (exit 4 once its
        // self-stop moment has passed) is a window end like playpen's.
        let until = self.window_end();
        let window_end = (self.clock.now_utc() + WINDOW_SLACK >= until - shutdown::SELF_STOP_LEAD)
            .then_some(until);
        let mut finished = translate(status, read, window_end)?;
        if let Some(line) = cleaned {
            finished.lines.push(line);
        }
        if let Some(loss) = lost
            && finished.exit == Exit::System
        {
            finished.reason = Some(reason::STORE_GONE);
            finished.stop_reason = Some(crate::engine::store_gone_message(&self.project, loss));
        }
        let inner = read_inner(&self.result_path());
        Ok((finished, inner))
    }

    fn spawn_and_wait(&self) -> Result<ExitStatus, EnforceError> {
        let setup =
            |what: &str, e: &dyn std::fmt::Display| EnforceError::Setup(format!("{what}: {e}"));
        // Handlers before the child exists, so no SIGTERM finds the launcher
        // with the default action.
        let rt = runtime::build(RuntimeSettings {
            workers: 1,
            platform_reactor: true,
        })
        .map_err(|e: RuntimeError| setup("runtime", &e))?;
        let term = signal(SignalKind::terminate()).map_err(|e| setup("SIGTERM", &e))?;
        let int = signal(SignalKind::interrupt()).map_err(|e| setup("SIGINT", &e))?;
        let hup = signal(SignalKind::hangup()).map_err(|e| setup("SIGHUP", &e))?;
        // engine-child: playpen runs the inner engine, which is the engine
        // the markers (TEAPOT_ENGINE_LOG, TEAPOT_DETACHED) and the lock on
        // standard input are for: this one start keeps them, on purpose
        // (bn-3mc2), and so does not go through `teapot_core::child` for
        // them. bn-rjsa0: it gets no other descriptor this process
        // inherited.
        let mut child = crate::spawn_retry::spawn(
            teapot_core::child::no_inherited_fds(&mut Command::new(&self.program))
                .args(&self.args)
                .env(ENFORCED_ENV, self.paths.dir())
                .env(PASS_DIGEST_ENV, self.pass_digest.to_string())
                .env(ENGINE_RESULT_ENV, self.shared.join(RESULT_FILE))
                // bn-1zne: this launcher watches the test; inside playpen
                // (perhaps a pid namespace) its pid means nothing.
                .env_remove(crate::test_owner::TEST_OWNER_ENV),
        )
        .map_err(|source| EnforceError::Spawn {
            program: self.program.clone(),
            source,
        })?;
        let waited = rt.runtime.block_on(async move {
            let Some(cx) = Cx::current() else {
                return Err(io::Error::other("the runtime gave the launcher no context"));
            };
            wait_forwarding(&cx, &mut child, Signals { term, int, hup }).await
        });
        waited.map_err(|e| EnforceError::Failed(format!("waiting for playpen: {e}")))
    }
}

/// The private result path passed to the inner engine by the launcher.
pub(crate) const ENGINE_RESULT_ENV: &str = "TEAPOT_ENGINE_RESULT";
/// Its name in the launch directory.
pub(crate) const RESULT_FILE: &str = "result.json";

fn launch_files(store: &Path) -> io::Result<(TempDir, File)> {
    let files = tempfile::Builder::new()
        .prefix("playpen-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(store)?;
    let report = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(files.path().join("report.json"))?;
    Ok((files, report))
}

fn publish_report(project: &ProjectDir, bytes: &[u8]) -> io::Result<()> {
    let mut staged = tempfile::NamedTempFile::new_in(project.store())?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged.persist(report::last_report_path(project))?;
    Ok(())
}

struct Signals {
    term: Signal,
    int: Signal,
    hup: Signal,
}

/// Waits for `child`, passing SIGTERM on to it; SIGINT and SIGHUP are caught
/// and dropped (the terminal sends them to playpen's group already).
async fn wait_forwarding(
    cx: &Cx,
    child: &mut Child,
    mut signals: Signals,
) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let got = {
            let mut term = pin!(signals.term.recv());
            let mut int = pin!(signals.int.recv());
            let mut hup = pin!(signals.hup.recv());
            let mut tick = pin!(asupersync::time::sleep(cx.now(), WAIT_POLL));
            poll_fn(|task| {
                if term.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Some(true));
                }
                if int.as_mut().poll(task).is_ready() || hup.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Some(false));
                }
                tick.as_mut().poll(task).map(|()| None)
            })
            .await
        };
        if got == Some(true) {
            forward_term(child);
        }
    }
}

fn forward_term(child: &Child) {
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        tracing::info!("passing SIGTERM on to playpen");
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
}

/// After playpen exited: when no engine holds the project, removes a socket
/// a killed or crashed engine left and the empty socket directory, under the
/// engine lock (only a lock holder removes a socket, bn-2rt). Returns a line
/// for the operator when it removed a stale socket. `own` is the project of
/// this run; what is at `project`, its path, may be a copy by now, whose
/// engine has the same socket.
fn cleanup(own: &ProjectDir, project: &ProjectDir, paths: &SocketPaths) -> Option<String> {
    let lock = match EngineLock::acquire(&own.lock_path(), CLEANUP_INSTANCE) {
        Ok(lock) => lock,
        // Another engine started meanwhile: what is there is its own.
        Err(LockError::Held { .. }) => return None,
        Err(e) => return Some(format!("could not check for a stale control socket: {e}")),
    };
    // bn-3n727: one may run without its lock file.
    if own.root_held().unwrap_or(true) || project.root_held().unwrap_or(true) {
        return None;
    }
    let socket = paths.socket();
    let line = (std::fs::symlink_metadata(socket).is_ok() && std::fs::remove_file(socket).is_ok())
        .then(|| {
            format!(
                "removed the control socket {} the engine left behind",
                socket.display()
            )
        });
    // Fresh per engine: the next launch makes it again.
    let _ = std::fs::remove_dir(paths.dir());
    drop(lock);
    line
}

/// How an enforced run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    /// teapot's exit code for the run.
    pub exit: Exit,
    /// The reason code of an owner's stop: [`PASS_WINDOW_ENDED`] or
    /// [`PASS_STOPPED_RUN`].
    pub reason: Option<&'static str>,
    /// The owner's reason, when the pass or its window stopped the run.
    pub stop_reason: Option<String>,
    /// Lines for the operator: the stop, a crash, the drop list.
    pub lines: Vec<String>,
    /// playpen's report.
    pub report: Report,
}

fn describe(status: ExitStatus) -> String {
    status.code().map_or_else(
        || {
            use std::os::unix::process::ExitStatusExt as _;
            status
                .signal()
                .map_or_else(|| "an unknown status".to_owned(), |s| format!("signal {s}"))
        },
        |c| format!("status {c}"),
    )
}

/// Turns playpen's exit and report into teapot's result.
///
/// playpen's refusals, set-up failures and errors are errors; a run is a
/// [`Finished`] with the engine's own exit code, 4 when the owner stopped
/// it, 2 when it crashed. `window_end` is the pass's `valid_until` when the
/// engine's self-stop moment has passed: an engine exit 4 then is that stop
/// ([`PASS_WINDOW_ENDED`], with [`shutdown::self_stop_message`]).
///
/// # Errors
///
/// [`EnforceError::Refused`] (exit 4), [`EnforceError::NotStarted`],
/// [`EnforceError::Failed`], [`EnforceError::NoReport`].
pub fn translate(
    status: ExitStatus,
    report: Result<Report, ReportError>,
    window_end: Option<OffsetDateTime>,
) -> Result<Finished, EnforceError> {
    let report = match report {
        Ok(r) => r,
        Err(source) => {
            return Err(EnforceError::NoReport {
                status: describe(status),
                code: status.code(),
                source,
            });
        }
    };
    let message = || {
        report
            .message
            .clone()
            .unwrap_or_else(|| format!("playpen exited with {}", describe(status)))
    };
    match report.outcome {
        Outcome::Refused => return Err(EnforceError::Refused(message())),
        Outcome::NotStarted => return Err(EnforceError::NotStarted(message())),
        Outcome::Error => return Err(EnforceError::Failed(message())),
        Outcome::Ran => {}
    }
    let mut lines = Vec::new();
    let mut stop_reason = None;
    let mut reason_code = None;
    let self_stopped =
        window_end.filter(|_| report.exit_code == Some(i32::from(Exit::Refused.code())));
    let exit = if report.stopped_by_owner() {
        let reason = report.stop_reason.clone().unwrap_or_else(|| {
            if report.stopped_by_until {
                "the pass's window ended".to_owned()
            } else {
                "the pass no longer permits this run".to_owned()
            }
        });
        lines.push(format!("stopped by the owner's pass: {reason}"));
        stop_reason = Some(reason);
        reason_code = Some(if report.stopped_by_until {
            PASS_WINDOW_ENDED
        } else {
            PASS_STOPPED_RUN
        });
        Exit::Refused
    } else if let Some(until) = self_stopped {
        let reason = shutdown::self_stop_message(until);
        lines.push(format!("stopped by the owner's pass: {reason}"));
        stop_reason = Some(reason);
        reason_code = Some(PASS_WINDOW_ENDED);
        Exit::Refused
    } else {
        match (report.exit_code, report.signal) {
            (Some(code), _) => u8::try_from(code)
                .ok()
                .and_then(Exit::from_code)
                .unwrap_or_else(|| {
                    lines.push(format!("the engine exited with status {code}"));
                    Exit::System
                }),
            (None, Some(sig)) => {
                lines.push(format!("the engine was killed by signal {sig}"));
                Exit::System
            }
            (None, None) => {
                lines.push("playpen did not say how the engine ended".to_owned());
                Exit::System
            }
        }
    };
    lines.extend(report.drop_lines());
    Ok(Finished {
        exit,
        reason: reason_code,
        stop_reason,
        lines,
        report,
    })
}

impl Finished {
    /// The lines as one text block, each ending in a newline.
    #[must_use]
    pub fn text(&self) -> String {
        self.lines.iter().fold(String::new(), |mut out, line| {
            let _ = writeln!(out, "{line}");
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    /// bn-37n0h: an engine that lost its lock file still holds the project
    /// directory, so the launcher leaves its socket alone, whichever of the
    /// two places it holds; when nobody holds them the socket goes.
    #[test]
    fn the_cleanup_leaves_the_socket_of_an_engine_without_its_lock_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let project = |name: &str| {
            let root = tmp.path().join(name);
            std::fs::create_dir(&root).expect("directory");
            let dir = ProjectDir::new(root);
            drop(dir.acquire("make").expect("project"));
            dir
        };
        let (own, copy) = (project("own"), project("copy"));
        let runtime = tmp.path().join("run");
        let key = ProjectKey::parse(&"0".repeat(32)).expect("key");
        let paths = SocketPaths::new(&runtime, &key).expect("paths");
        std::fs::create_dir_all(paths.dir()).expect("socket directory");
        std::fs::write(paths.socket(), "").expect("socket");
        for held in [&own, &copy] {
            let engine = held.acquire("engine").expect("acquire");
            std::fs::remove_file(held.lock_path()).expect("the lock file");
            assert_eq!(cleanup(&own, &copy, &paths), None);
            assert!(paths.socket().exists(), "removed a running engine's socket");
            drop(engine);
        }
        let line = cleanup(&own, &copy, &paths).expect("a line");
        assert!(line.contains("removed the control socket"), "{line}");
        assert!(!paths.dir().exists());
    }

    /// Answers [`Probe`] questions from fields.
    struct Fake {
        linux: bool,
        found: Option<PathBuf>,
        version: Result<String, String>,
        version_json: String,
        help: String,
        doctor: Result<Doctor, String>,
        doctor_calls: Cell<u32>,
    }

    const HELP: &str = "Usage: playpen run [OPTIONS] -- <COMMAND>...\n      --pass <FILE>  x\n      --host <NAME=ADDR>  x\n      --expose <PATH>  x\n      --display  x\n      --report <FILE>  x\n";

    impl Fake {
        fn good() -> Self {
            Self {
                linux: true,
                found: Some(PathBuf::from("/opt/playpen")), // skip-guard: test data: a path given to the code under test, never looked up here
                version: Ok("playpen 0.1.0\n".into()),
                version_json: serde_json::json!({
                    "capabilities": [super::super::broker::PROTOCOL],
                    "hallpass_revision": super::super::broker::HALLPASS_REVISION,
                })
                .to_string(),
                help: HELP.into(),
                doctor: Ok(Doctor {
                    ok: true,
                    checks: vec![],
                }),
                doctor_calls: Cell::new(0),
            }
        }
    }

    impl Probe for Fake {
        fn is_linux(&self) -> bool {
            self.linux
        }
        fn find(&self) -> Option<PathBuf> {
            self.found.clone()
        }
        fn version(&self, _: &Path) -> Result<String, String> {
            self.version.clone()
        }
        fn version_json(&self, _: &Path) -> Result<String, String> {
            Ok(self.version_json.clone())
        }
        fn run_help(&self, _: &Path) -> Result<String, String> {
            Ok(self.help.clone())
        }
        fn doctor(&self, _: &Path) -> Result<Doctor, String> {
            self.doctor_calls.set(self.doctor_calls.get() + 1);
            self.doctor.clone()
        }
    }

    const DEFAULT: Choice = Choice {
        flag: None,
        config: None,
    };
    const ENFORCE: Choice = Choice {
        flag: Some(true),
        config: None,
    };

    fn on() -> Decision {
        Decision::Enforce(Playpen {
            program: PathBuf::from("/opt/playpen"), // skip-guard: test data: a path given to the code under test, never looked up here
            version: MIN_VERSION,
        })
    }

    #[test]
    fn protected_pass_playpen_is_refused_before_doctor_without_downgrading() {
        let env = Env::new();
        let mut fake = Fake::good();
        fake.version_json =
            "{\"capabilities\":[\"pass-broker-v1\"],\"hallpass_revision\":\"different\"}"
                .to_owned();
        for choice in [DEFAULT, ENFORCE] {
            let refused = decide(choice, true, &env, &fake).expect_err("fail closed");
            assert_eq!(refused.reason(), PASS_ACCOUNTING_UNSUPPORTED);
            assert_eq!(refused.class().exit(), Exit::Refused);
        }
        assert_eq!(fake.doctor_calls.get(), 0);
    }

    #[test]
    fn on_by_default_with_a_pass_on_linux_and_a_passing_doctor() {
        let env = Env::new();
        assert_eq!(
            decide(DEFAULT, true, &env, &Fake::good()).expect("ok"),
            on()
        );
        assert_eq!(
            decide(ENFORCE, true, &env, &Fake::good()).expect("ok"),
            on()
        );
        // pass.enforce = true is the default spelled out.
        let config_on = Choice {
            flag: None,
            config: Some(true),
        };
        assert_eq!(
            decide(config_on, true, &env, &Fake::good()).expect("ok"),
            on()
        );
    }

    #[test]
    fn no_enforce_and_the_config_key_each_turn_it_off_without_asking_playpen() {
        let env = Env::new();
        let fake = Fake::good();
        let flag_off = Choice {
            flag: Some(false),
            config: None,
        };
        let config_off = Choice {
            flag: None,
            config: Some(false),
        };
        assert_eq!(
            decide(flag_off, true, &env, &fake).expect("ok"),
            Decision::Unenforced(Unenforced::OptedOut(OptOut::Flag))
        );
        assert_eq!(
            decide(config_off, true, &env, &fake).expect("ok"),
            Decision::Unenforced(Unenforced::OptedOut(OptOut::Config))
        );
        assert_eq!(fake.doctor_calls.get(), 0);
        // --enforce wins over the config key.
        let both = Choice {
            flag: Some(true),
            config: Some(false),
        };
        assert_eq!(decide(both, true, &env, &fake).expect("ok"), on());
        let msg = Unenforced::OptedOut(OptOut::Config).message();
        assert!(
            msg.contains("pass.enforce = false") && msg.contains("own gate"),
            "{msg}"
        );
    }

    #[test]
    fn a_failing_doctor_runs_without_and_says_so_unless_enforce_was_asked() {
        let env = Env::new();
        let mut fake = Fake::good();
        fake.doctor = Ok(Doctor {
            ok: false,
            checks: vec![
                DoctorCheck {
                    name: "pasta".into(),
                    ok: false,
                    detail: "not found".into(),
                },
                DoctorCheck {
                    name: "nft".into(),
                    ok: true,
                    detail: "ok".into(),
                },
            ],
        });
        let Decision::Unenforced(why) = decide(DEFAULT, true, &env, &fake).expect("ok") else {
            panic!("must not enforce");
        };
        assert_eq!(
            why,
            Unenforced::DoctorFailed(vec!["pasta: not found".into()])
        );
        assert!(
            why.message()
                .contains("playpen doctor failed: pasta: not found")
        );
        // Fail closed with --enforce.
        let err = decide(ENFORCE, true, &env, &fake).expect_err("closed");
        assert!(matches!(err, EnforceError::DoctorFailed(_)), "{err}");
        assert_eq!(err.class(), ErrorClass::System);
        assert_eq!(err.fix().as_deref(), Some("playpen doctor"));
    }

    #[test]
    fn missing_playpen_old_playpen_no_pass_and_not_linux() {
        let env = Env::new();
        let mut missing = Fake::good();
        missing.found = None;
        assert_eq!(
            decide(DEFAULT, true, &env, &missing).expect("ok"),
            Decision::Unenforced(Unenforced::PlaypenMissing)
        );
        let err = decide(ENFORCE, true, &env, &missing).expect_err("closed");
        assert_eq!(
            (err.reason(), err.class()),
            ("playpen-missing", ErrorClass::System)
        );
        assert!(err.fix().expect("fix").contains(PLAYPEN_ENV));

        let mut old = Fake::good();
        old.version = Ok("playpen 0.0.9".into());
        let err = decide(ENFORCE, true, &env, &old).expect_err("old");
        assert_eq!(err.reason(), "playpen-too-old");
        assert!(
            err.to_string().contains("0.0.9") && err.to_string().contains("0.1.0"),
            "{err}"
        );
        assert!(err.fix().expect("fix").contains("0.1.0"));
        let mut no_expose = Fake::good();
        no_expose.help = HELP.replace("--expose", "--exposure");
        let err = decide(ENFORCE, true, &env, &no_expose).expect_err("old");
        assert!(err.to_string().contains("lacks --expose"), "{err}");
        let mut impostor = Fake::good();
        impostor.version = Ok("curl 8.0".into());
        assert!(matches!(
            decide(DEFAULT, true, &env, &impostor).expect("ok"),
            Decision::Unenforced(Unenforced::PlaypenTooOld(_))
        ));

        assert_eq!(
            decide(DEFAULT, false, &env, &Fake::good()).expect("ok"),
            Decision::Unenforced(Unenforced::NoPass)
        );
        let err = decide(ENFORCE, false, &env, &Fake::good()).expect_err("no pass");
        assert_eq!(
            (err.reason(), err.class()),
            ("enforce-needs-pass", ErrorClass::Usage)
        );
        assert!(err.fix().expect("fix").contains("pass attach"));

        let mut mac = Fake::good();
        mac.linux = false;
        assert_eq!(
            decide(DEFAULT, true, &env, &mac).expect("ok"),
            Decision::Unenforced(Unenforced::NotLinux)
        );
        assert!(matches!(
            decide(ENFORCE, true, &env, &mac),
            Err(EnforceError::NotLinux)
        ));
    }

    #[test]
    fn inside_the_sandbox_the_engine_runs_here() {
        // skip-guard: test data: a path given to the code under test, never looked up here
        let env = Env::new().with(ENFORCED_ENV, "/run/user/1000/teapot/x");
        let mut missing = Fake::good();
        missing.found = None;
        assert_eq!(
            decide(ENFORCE, true, &env, &missing).expect("ok"),
            Decision::AlreadyInside
        );
        // teapot run: refused outside an enforced engine, fine inside or
        // against an engine that is not enforced.
        assert!(check_run_from_outside(true, &env).is_ok());
        assert!(check_run_from_outside(false, &Env::new()).is_ok());
        let err = check_run_from_outside(true, &Env::new()).expect_err("outside");
        assert_eq!(err.class(), ErrorClass::Refused);
        assert!(err.fix().expect("fix").contains("inside"));
    }

    #[test]
    fn versions_and_flags() {
        assert_eq!(parse_version("playpen 0.1.0\n"), Some(MIN_VERSION));
        assert_eq!(
            parse_version("playpen 1.12.3-rc1"),
            Some(Version {
                major: 1,
                minor: 12,
                patch: 3
            })
        );
        for bad in [
            "",
            "playpen",
            "playpen x.y.z",
            "playpen 1.2",
            "playpen 1.2.3.4",
            "hallpass 0.1.0",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert_eq!(missing_flags(HELP), Vec::<&str>::new());
        assert_eq!(
            missing_flags("--pass --host"),
            ["--expose", "--report", "--display"]
        );
    }

    #[test]
    fn find_program_takes_a_path_or_searches_path() {
        let tmp = tempfile::tempdir().expect("tmp");
        let exe = tmp.path().join("playpen");
        std::fs::write(&exe, "#!/bin/sh\n").expect("write");
        assert_eq!(find_program(exe.as_os_str(), None), None, "not executable");
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert_eq!(find_program(exe.as_os_str(), None), Some(exe.clone()));
        let path = std::env::join_paths([Path::new("/nonexistent"), tmp.path()]).expect("join");
        assert_eq!(find_program(OsStr::new("playpen"), Some(&path)), Some(exe));
        assert_eq!(find_program(OsStr::new("playpen"), None), None);
        assert_eq!(find_program(OsStr::new("nope"), Some(&path)), None);
    }

    /// Pins the copy of playpen's loopback rule (playpen `38bd74a`,
    /// `approval::Net::check_approvable`): `127.0.0.0/8` and `::1`, a network
    /// that contains either, and what hallpass refuses before it matters.
    #[test]
    fn the_loopback_rule_is_playpens() {
        // hallpass 0.2.0 keeps its network parser private: a pass with one
        // destination at `text` parses it the same way.
        let parsed = |text: &str| {
            let at = if text.contains('/') {
                format!("network = \"{text}\"\nwhole_network_approved = true")
            } else {
                format!("address = \"{text}\"")
            };
            hallpass::Pass::parse(&format!(
                "format = 1\nid = \"t\"\nname = \"t\"\n\n[approval]\nowner = \"o\"\nreference = \"r\"\noperator = \"p\"\nvalid_from = 2020-01-01T00:00:00Z\nvalid_until = 2099-01-01T00:00:00Z\nrevoked = false\n\n[[destination]]\nlabel = \"d\"\n{at}\nprotocol = \"tcp\"\nports = [443]\n"
            ))
            .map(|pass| pass.destinations[0].network)
        };
        let net = |text: &str| parsed(text).expect(text);
        for loopback in [
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.254",
            "127.0.0.0/8",
            "127.1.0.0/16",
            "::1",
        ] {
            assert!(includes_loopback(&net(loopback)), "{loopback}");
        }
        for not in [
            "192.0.2.20",
            "10.0.0.0/8",
            "126.0.0.0/8",
            "2001:db8::1",
            "2001:db8::/32",
        ] {
            assert!(!includes_loopback(&net(not)), "{not}");
        }
        // The unspecified address, the IPv4-mapped and the IPv4-compatible
        // forms of loopback (playpen refuses them too) never reach the
        // rule: a pass cannot name them. Nor, since hallpass 0.2.0, a
        // network broader than /8, such as the two that hold loopback.
        for refused in [
            "126.0.0.0/7",
            "64.0.0.0/2",
            "128.0.0.0/3",
            "0.0.0.0",
            "0.0.0.0/0",
            "::",
            "::ffff:127.0.0.1",
            "::2",
            "::/127",
        ] {
            assert!(parsed(refused).is_err(), "{refused}");
        }
    }

    fn pass_with(destinations: &str) -> hallpass::Pass {
        hallpass::Pass::parse(&format!(
            "format = 1\nid = \"t\"\nname = \"t\"\n\n[approval]\nowner = \"o\"\nreference = \"r\"\noperator = \"p\"\nvalid_from = 2020-01-01T00:00:00Z\nvalid_until = 2099-01-01T00:00:00Z\nrevoked = false\n{destinations}"
        ))
        .expect("pass")
    }

    #[test]
    fn a_pass_is_not_enforceable_when_a_destination_in_use_includes_loopback() {
        let pass = pass_with(
            "\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 80\nnames = [\"localhost\"]\n\
             \n[[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = 8080\n\
             \n[[destination]]\nlabel = \"lo-net\"\nnetwork = \"127.0.0.0/8\"\nprotocol = \"tcp\"\nports = 80\nwhole_network_approved = true\n\
             \n[[destination]]\nlabel = \"v6\"\naddress = \"::1\"\nprotocol = \"tcp\"\nports = 443\n",
        );
        let found = not_enforceable(&pass, &[]);
        let labels: Vec<&str> = found.iter().map(|d| d.label.as_str()).collect();
        // A destination whose names include `localhost` is judged by its
        // address alone, as playpen does: names never reach the kernel.
        assert_eq!(labels, ["testbed", "lo-net", "v6"]);
        assert_eq!(found[0].network, "127.0.0.1");
        assert_eq!(found[1].network, "127.0.0.0/8");
        assert!(
            found[0]
                .describe()
                .contains("destination 'testbed' (127.0.0.1)"),
            "{}",
            found[0].describe()
        );
        // `--only` leaves them out.
        assert_eq!(not_enforceable(&pass, &["web".to_owned()]), Vec::new());
        // A name is never an address in a pass.
        let named = hallpass::Pass::parse(
            "format = 1\nid = \"t\"\nname = \"t\"\n\n[approval]\nowner = \"o\"\nreference = \"r\"\noperator = \"p\"\nvalid_from = 2020-01-01T00:00:00Z\nvalid_until = 2099-01-01T00:00:00Z\nrevoked = false\n\n[[destination]]\nlabel = \"x\"\naddress = \"localhost\"\nprotocol = \"tcp\"\nports = 80\n",
        );
        assert!(named.is_err());
    }

    #[test]
    fn the_refusal_is_exit_4_with_the_same_command_and_no_enforce_as_the_fix() {
        let argv = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        let project = Path::new("/w/my project");
        assert_eq!(
            no_enforce_command(
                // skip-guard: test data: a path given to the code under test, never looked up here
                &argv(&["/usr/bin/teapot", "proxy", "start", "--detach", "--enforce"]),
                project
            ),
            "teapot proxy start --detach --project '/w/my project' --no-enforce"
        );
        assert_eq!(
            no_enforce_command(
                &argv(&["teapot", "browser", "--project=/p", "--no-enforce"]),
                project
            ),
            "teapot browser --project /p --no-enforce"
        );
        // The TUI's own line has no command: its global flags only.
        assert_eq!(
            no_enforce_command(&argv(&["teapot", "--pass", "p.toml"]), project),
            "teapot --project '/w/my project' --pass p.toml --no-enforce"
        );
        // bn-3o32: the words of a program are references to the audit log,
        // so a line that repeats them is not offered as a command.
        let run = no_enforce_command(
            &argv(&["teapot", "--project", "/p", "run", "--", "sh", "--enforce"]),
            project,
        );
        assert!(run.is_redacted(), "{run}");
        assert!(!run.as_str().contains("--enforce"), "{run}");
        // A header argument is a reference in the audit log: never printed.
        let header = no_enforce_command(
            &argv(&[
                "teapot",
                "requests",
                "send",
                "GET",
                "http://app.test/a",
                "--header",
                "X-Custom: zq8Lw2vT0pOpaqueMarker",
            ]),
            project,
        );
        assert!(header.is_redacted(), "{header}");
        assert!(
            !header.as_str().contains("zq8Lw2vT0pOpaqueMarker"),
            "{header}"
        );
        // Words that are no registered command: a line with no arguments,
        // never a command.
        let unknown = no_enforce_command(
            &argv(&[
                "teapot",
                "nonesuch",
                "--header",
                "X: zq8Lw2vT0pOpaqueMarker",
            ]),
            project,
        );
        assert!(unknown.is_redacted(), "{unknown}");
        assert!(
            !unknown.as_str().contains("zq8Lw2vT0pOpaqueMarker"),
            "{unknown}"
        );
        let err = EnforceError::NotEnforceable {
            destinations: vec![NotEnforceable {
                label: "testbed".into(),
                network: "127.0.0.1".into(),
            }],
            fix: "teapot proxy start --no-enforce --project /p".into(),
        };
        assert_eq!(err.class(), ErrorClass::Refused);
        assert_eq!(err.class().exit(), Exit::Refused);
        assert_eq!(err.reason(), PASS_NOT_ENFORCEABLE);
        assert_eq!(
            err.fix().as_deref(),
            Some("teapot proxy start --no-enforce --project /p")
        );
        let text = err.to_string();
        assert!(
            text.contains("destination 'testbed' (127.0.0.1)")
                && text.contains("a pass without that destination can be enforced"),
            "{text}"
        );
    }

    #[test]
    fn prepare_refuses_a_loopback_pass_before_anything_is_created() {
        let tmp = tempfile::tempdir().expect("tmp");
        let pass = tmp.path().join("lo.pass.toml");
        std::fs::write(
            &pass,
            "format = 1\nid = \"t\"\nname = \"t\"\n\n[approval]\nowner = \"o\"\nreference = \"r\"\noperator = \"p\"\nvalid_from = 2020-01-01T00:00:00Z\nvalid_until = 2099-01-01T00:00:00Z\nrevoked = false\n\n[[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = 8080\n",
        )
        .expect("write");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let project = ProjectDir::new(tmp.path().join("p"));
        let env = Env::new().with("XDG_RUNTIME_DIR", tmp.path().join("run"));
        // skip-guard: test data: a path given to the code under test, never looked up here
        let command: Vec<OsString> = vec!["/bin/teapot".into(), "proxy".into(), "start".into()];
        let spec = LaunchSpec {
            project: &project,
            pass: &pass,
            only: &[],
            hosts: &Hosts::default(),
            display: false,
            command: &command,
            env: &env,
        };
        let playpen = Playpen {
            program: PathBuf::from("/nonexistent/playpen"),
            version: MIN_VERSION,
        };
        let err = Launch::prepare(&playpen, &spec).expect_err("refused");
        assert_eq!(err.reason(), PASS_NOT_ENFORCEABLE);
        let fix = err.fix().expect("fix");
        assert!(
            fix.starts_with("teapot proxy start --project ") && fix.ends_with(" --no-enforce"),
            "{fix}"
        );
        // Nothing was made: no project, no socket directory.
        assert!(!tmp.path().join("p").exists());
        assert!(!tmp.path().join("run").exists());
    }

    fn lab_pass(dir: &Path) -> PathBuf {
        let path = dir.join("lab.pass.toml");
        std::fs::write(
            &path,
            "format = 1\nid = \"t\"\nname = \"t\"\n\n[approval]\nowner = \"o\"\nreference = \"r\"\noperator = \"p\"\nvalid_from = 2020-01-01T00:00:00Z\nvalid_until = 2099-01-01T00:00:00Z\nrevoked = false\n\n[[destination]]\nlabel = \"origin\"\naddress = \"10.99.1.1\"\nprotocol = \"tcp\"\nports = 8080\n\n[[destination]]\nlabel = \"stray\"\naddress = \"10.99.1.2\"\nprotocol = \"tcp\"\nports = 8080\n",
        )
        .expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    #[test]
    fn pins_outside_the_destinations_in_use_are_left_out_with_a_note() {
        let tmp = tempfile::tempdir().expect("tmp");
        let pass = hallpass::load(&lab_pass(tmp.path())).expect("pass").pass;
        let hosts = Hosts::try_from_pins([
            ("origin.lab.test", vec!["10.99.1.1".parse().expect("ip")]),
            ("stray.lab.test", vec!["10.99.1.2".parse().expect("ip")]),
            ("elsewhere.test", vec!["192.0.2.1".parse().expect("ip")]),
            ("under_score.test", vec!["10.99.1.1".parse().expect("ip")]),
        ])
        .expect("hosts");
        let (pins, notes) = usable_pins(&pass, &[], &hosts);
        let names: Vec<&str> = pins.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["origin.lab.test", "stray.lab.test"]);
        assert_eq!(notes.len(), 2, "{notes:?}");
        let (pins, notes) = usable_pins(&pass, &["origin".to_owned()], &hosts);
        assert_eq!(pins.len(), 1);
        assert!(
            notes.iter().any(|n| n.contains("stray.lab.test=10.99.1.2")),
            "{notes:?}"
        );
    }

    #[test]
    fn the_command_line_is_the_one_spike_5_ran() {
        let pins = [HostPin {
            name: "origin.lab.test".into(),
            addr: "10.99.1.1".parse().expect("ip"),
        }];
        let args = playpen_args(
            Path::new("/p/lab.pass.toml"),
            &["origin".to_owned()],
            &pins,
            Path::new("/run/user/1000/teapot/abc"), // skip-guard: test data: a path given to the code under test, never looked up here
            Path::new("/p/.teapot/playpen-run.json"),
            false,
            // skip-guard: test data: a path given to the code under test, never looked up here
            &["/usr/bin/teapot".into(), "proxy".into(), "start".into()],
        );
        let args: Vec<&str> = args.iter().map(|a| a.to_str().expect("utf-8")).collect();
        assert_eq!(
            args,
            [
                "run",
                "--pass",
                "/p/lab.pass.toml",
                "--pass-broker",
                "--only",
                "origin",
                "--host",
                "origin.lab.test=10.99.1.1",
                "--expose",
                "/run/user/1000/teapot/abc", // skip-guard: test data: a path given to the code under test, never looked up here
                "--report",
                "/p/.teapot/playpen-run.json",
                "--",
                "/usr/bin/teapot", // skip-guard: test data: a path given to the code under test, never looked up here
                "proxy",
                "start",
            ]
        );
        let headed = playpen_args(
            Path::new("/p"),
            &[],
            &[],
            Path::new("/d"),
            Path::new("/r"),
            true,
            &[],
        );
        assert!(headed.iter().any(|a| a == "--display"));
    }

    /// Runs before or long after the window's end: no self-stop.
    fn translate(
        status: ExitStatus,
        report: Result<Report, ReportError>,
    ) -> Result<Finished, EnforceError> {
        super::translate(status, report, None)
    }

    #[test]
    fn the_engines_own_stop_before_the_window_end_is_exit_4_pass_window_ended() {
        let until = time::macros::datetime!(2030-01-01 12:00:00 UTC);
        let ran4 =
            r#"{"outcome":"ran","exit_code":4,"playpen_exit_status":4,"dropped":{"packets":0}}"#;
        let f = super::translate(status(4), report(ran4), Some(until)).expect("ran");
        assert_eq!((f.exit, f.reason), (Exit::Refused, Some(PASS_WINDOW_ENDED)));
        let reason = f.stop_reason.as_deref().expect("reason");
        assert!(reason.contains("2030-01-01T12:00:00Z"), "{reason}");
        assert!(
            f.lines[0].starts_with("stopped by the owner's pass: "),
            "{:?}",
            f.lines
        );
        // Exit 0 near the window end is not a window stop.
        let ran0 = r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0}"#;
        let f = super::translate(status(0), report(ran0), Some(until)).expect("ran");
        assert_eq!((f.exit, f.reason), (Exit::Success, None));
        // playpen's own window-end SIGTERM has the same code.
        let timer =
            r#"{"outcome":"ran","exit_code":0,"stopped_by_until":true,"playpen_exit_status":0}"#;
        let f = translate(status(0), report(timer)).expect("ran");
        assert_eq!((f.exit, f.reason), (Exit::Refused, Some(PASS_WINDOW_ENDED)));
    }

    fn status(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    fn report(text: &str) -> Result<Report, ReportError> {
        Ok(Report::parse(text.as_bytes()).expect("parse"))
    }

    #[test]
    fn playpen_exit_2_is_teapot_exit_4_with_the_reason() {
        let err = translate(
            status(2),
            report(r#"{"outcome":"refused","message":"refused: pass-expired: the approval ended; nothing was run","playpen_exit_status":2}"#),
        )
        .expect_err("refused");
        assert_eq!(err.class().exit(), Exit::Refused);
        assert!(err.to_string().contains("pass-expired"), "{err}");
        // No report at all, exit 2: still 4.
        let missing = Report::read(Path::new("/nonexistent/report.json")).map(|_| unreachable!());
        let err = translate(status(2), missing).expect_err("no report");
        assert_eq!(err.class().exit(), Exit::Refused);
        let missing = Report::read(Path::new("/nonexistent/report.json")).map(|_| unreachable!());
        assert_eq!(
            translate(status(1), missing).expect_err("x").class().exit(),
            Exit::System
        );
    }

    #[test]
    fn set_up_failures_runs_stops_and_crashes() {
        let err = translate(status(1), report(r#"{"outcome":"not_started","message":"pasta failed; nothing was run","playpen_exit_status":1}"#))
            .expect_err("not started");
        assert_eq!(
            (err.reason(), err.class().exit()),
            ("sandbox-setup-failed", Exit::System)
        );

        let clean = translate(status(0), report(r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0,"dropped":{"packets":0}}"#))
            .expect("ran");
        assert_eq!(
            (clean.exit, clean.stop_reason.as_deref()),
            (Exit::Success, None)
        );
        assert!(clean.text().contains("no packets"));

        let inner4 = translate(
            status(4),
            report(r#"{"outcome":"ran","exit_code":4,"playpen_exit_status":4}"#),
        )
        .expect("ran");
        assert_eq!(inner4.exit, Exit::Refused);

        let revoked = translate(
            status(0),
            report(r#"{"outcome":"ran","exit_code":0,"stopped_by_pass":true,"stop_reason":"the pass no longer permits anything (revoked): r","playpen_exit_status":0,"dropped":{"packets":0}}"#),
        )
        .expect("ran");
        assert_eq!(revoked.exit, Exit::Refused);
        assert_eq!(revoked.reason, Some(PASS_STOPPED_RUN));
        assert_eq!(
            revoked.stop_reason.as_deref(),
            Some("the pass no longer permits anything (revoked): r")
        );
        assert!(revoked.lines[0].starts_with("stopped by the owner's pass: "));

        let killed = translate(
            ExitStatus::from_raw(0),
            report(
                r#"{"outcome":"ran","signal":9,"stopped_by_until":true,"playpen_exit_status":137}"#,
            ),
        )
        .expect("ran");
        assert_eq!(
            killed.stop_reason.as_deref(),
            Some("the pass's window ended")
        );

        let crash = translate(
            status(134),
            report(r#"{"outcome":"ran","signal":6,"playpen_exit_status":134}"#),
        )
        .expect("ran");
        assert_eq!(crash.exit, Exit::System);
        assert!(crash.lines[0].contains("signal 6"));
        let odd = translate(
            status(9),
            report(r#"{"outcome":"ran","exit_code":9,"playpen_exit_status":9}"#),
        )
        .expect("ran");
        assert_eq!(odd.exit, Exit::System);
    }

    /// `playpen run --help` with colour forced on, as clap prints it under
    /// `CLICOLOR_FORCE=1` (bn-3huj).
    const COLOURED_HELP: &str = "Usage: playpen run [OPTIONS] -- <COMMAND>...\n      \u{1b}[1m--pass\u{1b}[0m <FILE>  x\n      \u{1b}[1m--host\u{1b}[0m <NAME=ADDR>  x\n      \u{1b}[1m--expose\u{1b}[0m <PATH>  x\n      \u{1b}[1m--display\u{1b}[0m  x\n      \u{1b}[1m--report\u{1b}[0m <FILE>  x\n";

    #[test]
    fn coloured_help_still_has_its_flags_and_a_longer_flag_is_not_a_match() {
        assert!(
            !COLOURED_HELP.contains(" --expose "),
            "the input is coloured"
        );
        assert_eq!(missing_flags(COLOURED_HELP), Vec::<&str>::new());
        assert_eq!(missing_flags(HELP), Vec::<&str>::new());
        assert_eq!(
            parse_version("\u{1b}[1mplaypen 0.1.0\u{1b}[0m\n"),
            Some(MIN_VERSION)
        );
        // Whole words only, plain or coloured.
        let near = "--pass --host --expose-this --report --display";
        assert_eq!(missing_flags(near), ["--expose"]);
        let near = "--pass --host \u{1b}[1m--expose-this\u{1b}[0m --report --display";
        assert_eq!(missing_flags(near), ["--expose"]);
    }

    /// A playpen that colours its help when forced, and says what colour
    /// variables it was started with.
    fn colour_sensitive_playpen(dir: &Path) -> PathBuf {
        let path = dir.join("playpen-colour");
        let script = r#"#!/bin/sh
b=''; e=''
if [ -n "$CLICOLOR_FORCE" ] || [ -n "$CLICOLOR" ] || [ -n "$FORCE_COLOR" ] || [ -n "$CARGO_TERM_COLOR" ]; then
  b="$(printf '\033[1m')"; e="$(printf '\033[0m')"
fi
case "$1" in
  --version) echo "playpen 0.1.0" ;;
  run) printf '      %s--pass%s <F>\n      %s--host%s <H>\n      %s--expose%s <P>\n      %s--display%s\n      %s--report%s <F>\n' "$b" "$e" "$b" "$e" "$b" "$e" "$b" "$e" "$b" "$e"
       echo "NO_COLOR=$NO_COLOR" ;;
  doctor) echo '{"ok":true,"checks":[]}' ;;
esac
"#;
        std::fs::write(&path, script).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    #[test]
    fn the_probes_run_playpen_with_colour_off() {
        let tmp = tempfile::tempdir().expect("tmp");
        let program = colour_sensitive_playpen(tmp.path());
        let probe = SystemProbe::new(Env::new());
        assert_eq!(probe.version(&program).expect("version"), "playpen 0.1.0\n");
        let help = probe.run_help(&program).expect("help");
        assert!(
            help.contains("NO_COLOR=1"),
            "NO_COLOR reaches the child: {help}"
        );
        assert!(!help.contains('\u{1b}'), "no escapes: {help}");
        assert_eq!(missing_flags(&help), Vec::<&str>::new());
        assert!(probe.doctor(&program).expect("doctor").ok);
    }

    /// A stub playpen: a shell script that writes `report` to the file after
    /// `--report` and exits `code`; it also records its arguments.
    fn stub(dir: &Path, report: &str, code: i32) -> PathBuf {
        let path = dir.join("playpen-stub");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{args}\"\nprintf '%s' \"$TEAPOT_ENFORCED\" > \"{marker}\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --report ]; then printf '%s' '{report}' > \"$2\"; fi\n  shift\ndone\nexit {code}\n",
            args = dir.join("args.txt").display(),
            marker = dir.join("marker.txt").display(),
        );
        std::fs::write(&path, script).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    struct Scratch {
        _tmp: tempfile::TempDir,
        dir: PathBuf,
        env: Env,
        project: ProjectDir,
        pass: PathBuf,
    }

    fn scratch() -> Scratch {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().to_owned();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        // A short runtime directory: socket paths are at most 107 bytes.
        let run = dir.join("r");
        std::fs::create_dir(&run).expect("mkdir");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", &run)
            .with("XDG_DATA_HOME", dir.join("data"))
            .with("HOME", &dir);
        let pass = lab_pass(&dir);
        Scratch {
            project: ProjectDir::new(dir.join("project")),
            _tmp: tmp,
            dir,
            env,
            pass,
        }
    }

    fn launch(s: &Scratch, program: PathBuf) -> Launch {
        let hosts =
            Hosts::try_from_pins([("origin.lab.test", vec!["10.99.1.1".parse().expect("ip")])])
                .expect("hosts");
        let command: Vec<OsString> = vec!["teapot".into(), "proxy".into(), "start".into()];
        let playpen = Playpen {
            program,
            version: MIN_VERSION,
        };
        Launch::prepare(
            &playpen,
            &LaunchSpec {
                project: &s.project,
                pass: &s.pass,
                only: &["origin".to_owned()],
                hosts: &hosts,
                display: false,
                command: &command,
                env: &s.env,
            },
        )
        .expect("prepare")
    }

    #[test]
    fn a_stub_playpen_that_refuses_makes_exit_4_and_the_expose_dir_is_0700() {
        let s = scratch();
        let refused = r#"{"outcome":"refused","message":"refused: pass-revoked: the owner revoked it; nothing was run","playpen_exit_status":2}"#;
        let program = stub(&s.dir, refused, 2);
        let launch = launch(&s, program);
        let dir = launch.socket_dir().to_owned();
        let mode = std::fs::metadata(&dir).expect("dir").permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        assert_eq!(
            std::fs::read_dir(&dir).expect("ls").count(),
            0,
            "holds nothing yet"
        );
        let err = launch.run().expect_err("refused");
        assert_eq!(err.class().exit(), Exit::Refused);
        assert!(err.to_string().contains("pass-revoked"), "{err}");
        // The command line playpen got, and the marker in its environment.
        let args = std::fs::read_to_string(s.dir.join("args.txt")).expect("args");
        let args: Vec<&str> = args.lines().collect();
        assert_eq!(
            args[..3],
            ["run", "--pass", s.pass.to_str().expect("utf-8")]
        );
        assert!(args.contains(&"origin.lab.test=10.99.1.1"));
        let expose = args
            .iter()
            .position(|a| *a == "--expose")
            .expect("--expose");
        assert_eq!(Path::new(args[expose + 1]), dir);
        assert_eq!(args[args.len() - 3..], ["teapot", "proxy", "start"]);
        let marker = std::fs::read_to_string(s.dir.join("marker.txt")).expect("marker");
        assert_eq!(Path::new(&marker), dir);
        // Cleaned up: the directory is fresh per engine.
        assert!(!dir.exists());
        // The report of a refusal is kept like any other.
        assert!(report::last_report_path(&s.project).exists());
    }

    #[test]
    fn a_stub_run_keeps_the_report_and_removes_a_stale_socket() {
        let s = scratch();
        let ran = r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0,"dropped":{"packets":2,"destinations":[{"address":"10.99.1.2","protocol":"tcp","port":8080,"packets":2}]}}"#;
        let program = stub(&s.dir, ran, 0);
        let launch = launch(&s, program);
        // What a killed engine leaves: a socket file in the directory.
        let sock = launch.socket_dir().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        drop(listener);
        let launch_dir = launch.files.path().to_owned();
        let finished = launch.run().expect("ran");
        assert_eq!(finished.exit, Exit::Success);
        assert!(
            finished
                .text()
                .contains("10.99.1.2 tcp port 8080: 2 packet(s)"),
            "{}",
            finished.text()
        );
        assert!(
            finished
                .lines
                .iter()
                .any(|l| l.contains("removed the control socket"))
        );
        assert!(!sock.exists());
        assert_eq!(report::last_drops(&s.project), Some(2));
        assert!(!launch_dir.exists());
        // The lock is free again.
        assert_eq!(
            EngineLock::holder(&s.project.lock_path()).expect("holder"),
            None
        );
    }

    /// bn-2w81z: the owner shortens the pass while the engine runs, and the
    /// engine ends itself with exit 4: that is the window's end. An exit 4
    /// under a pass that goes on, is another one or is gone is not.
    #[test]
    fn a_pass_shortened_while_it_ran_is_a_window_end() {
        let ran = r#"{"outcome":"ran","exit_code":4,"playpen_exit_status":4}"#;
        let end = |edit: &dyn Fn(&str) -> Option<String>| {
            let s = scratch();
            let launch = launch(&s, stub(&s.dir, ran, 4));
            let text = std::fs::read_to_string(&s.pass).expect("pass");
            match edit(&text) {
                Some(text) => std::fs::write(&s.pass, text).expect("edit in place"),
                None => std::fs::remove_file(&s.pass).expect("remove"),
            }
            let finished = launch.run().expect("ran");
            assert_eq!(finished.exit, Exit::Refused);
            (finished.reason, finished.stop_reason)
        };
        let (start, short) = ("2099-01-01T00:00:00Z", "2021-01-01T00:00:00Z");
        let shortened = |text: &str| text.replace(start, short);

        let (reason, why) = end(&|text| Some(shortened(text)));
        assert_eq!(reason, Some(PASS_WINDOW_ENDED));
        assert!(why.is_some_and(|why| why.contains("2021-01-01")));
        let longer = |text: &str| text.replace(start, "2100-01-01T00:00:00Z");
        assert_eq!(end(&|text| Some(longer(text))), (None, None));
        let other = |text: &str| shortened(text).replacen("id = \"t\"", "id = \"u\"", 1);
        assert_eq!(end(&|text| Some(other(text))), (None, None));
        // Review cr-3ru8im, th-nvml5q: another owner's approval too.
        let owner = |text: &str| shortened(text).replacen("owner = \"o\"", "owner = \"x\"", 1);
        assert_eq!(end(&|text| Some(owner(text))), (None, None));
        assert_eq!(end(&|_| None), (None, None));
    }

    /// bn-2025i (review cr-ehlpb5): however a launch ends, it removes its
    /// files from the store it made them in, not from one that took its place.
    #[test]
    fn no_exit_of_a_launch_touches_a_store_that_took_the_place_of_its_own() {
        let ends = ["cannot start", "leaves no report", "is dropped"];
        for end in ends {
            let s = scratch();
            let program = s.dir.join("fails");
            if end != "cannot start" {
                std::fs::write(&program, "#!/bin/sh\nexit 1\n").expect("write");
                let mode = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(&program, mode).expect("chmod");
            }
            let launch = launch(&s, program);
            let name = launch.files.path().file_name().expect("name").to_owned();
            let (own, store) = (s.dir.join("own"), s.project.store());
            std::fs::rename(store, &own).expect("take the store");
            let copied = Command::new("cp").arg("-a").args([&own, store]).status();
            assert!(copied.expect("cp").success());
            let list = |dir: &Path| {
                let mut all: Vec<_> = std::fs::read_dir(dir)
                    .expect("ls")
                    .map(|e| e.expect("entry").file_name())
                    .collect();
                all.sort();
                all
            };
            let before = list(store);

            if end == "is dropped" {
                drop(launch);
            } else {
                launch.run().expect_err(end);
            }
            assert_eq!(list(store), before, "{end}");
            assert!(store.join(&name).join("report.json").exists(), "{end}");
            assert!(!own.join(&name).exists(), "{end}: its own files are left");
        }
    }

    /// bn-2025i (review cr-ehlpb5): with only `project.db` replaced, `.teapot`
    /// is the new database's store. The report is not kept there; the launch's
    /// own files are still removed.
    #[test]
    fn no_report_is_kept_beside_another_database() {
        let s = scratch();
        let ran = r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0}"#;
        let launch = launch(&s, stub(&s.dir, ran, 0));
        let files = launch.files.path().file_name().expect("name").to_owned();
        let other = s.dir.join("other.db");
        std::fs::copy(s.project.db_path(), &other).expect("copy");
        std::fs::rename(&other, s.project.db_path()).expect("replace");
        launch.run().expect("ran");
        assert!(!report::last_report_path(&s.project).exists());
        assert!(!s.project.store().join(files).exists());
    }

    #[test]
    fn overlapping_launches_keep_distinct_artifacts_and_replace_only_the_report_link() {
        let s = scratch();
        let first_json =
            r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0,"unknown":"first"}"#;
        let second_json =
            r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0,"unknown":"second"}"#;
        let first = launch(&s, stub(&s.dir, first_json, 0));
        let second_binary = s.dir.join("second");
        std::fs::create_dir(&second_binary).expect("dir");
        let second = launch(&s, stub(&second_binary, second_json, 0));
        assert_ne!(first.files.path(), second.files.path());
        assert_ne!(first.result_path(), second.result_path());
        assert_eq!(
            first
                .report_file
                .metadata()
                .expect("report")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(first.files.path())
                .expect("directory")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let target = s.dir.join("keep");
        std::fs::write(&target, "keep").expect("target");
        let old_run = s.project.store().join("playpen-run.json");
        let last = report::last_report_path(&s.project);
        std::os::unix::fs::symlink(&target, &old_run).expect("legacy run link");
        std::os::unix::fs::symlink(&target, &last).expect("last report link");
        std::fs::write(first.result_path(), "first result").expect("first result");
        std::fs::write(second.result_path(), "second result").expect("second result");
        let (_, first_result) = first
            .run_and_read(|path| std::fs::read_to_string(path))
            .expect("first");
        assert_eq!(first_result.expect("result"), "first result");
        assert_eq!(
            std::fs::read_to_string(&last).expect("first report"),
            first_json
        );
        let (_, second_result) = second
            .run_and_read(|path| std::fs::read_to_string(path))
            .expect("second");
        assert_eq!(second_result.expect("result"), "second result");
        assert_eq!(
            std::fs::read_to_string(&last).expect("second report"),
            second_json
        );
        assert_eq!(std::fs::read_to_string(&target).expect("target"), "keep");
        assert!(old_run.is_symlink());
        assert!(!last.is_symlink());
    }

    #[test]
    fn a_foreign_entry_in_the_socket_directory_is_refused_before_playpen_runs() {
        let s = scratch();
        let first = launch(&s, stub(&s.dir, "{}", 0));
        std::fs::write(first.socket_dir().join("other.sock"), b"").expect("write");
        let playpen = Playpen {
            program: s.dir.join("never-run"),
            version: MIN_VERSION,
        };
        let hosts = Hosts::default();
        let err = Launch::prepare(
            &playpen,
            &LaunchSpec {
                project: &s.project,
                pass: &s.pass,
                only: &[],
                hosts: &hosts,
                display: false,
                command: &[],
                env: &s.env,
            },
        )
        .expect_err("foreign");
        assert!(
            matches!(err, EnforceError::SocketDir(SocketDirError::Foreign { .. })),
            "{err}"
        );
    }
}
