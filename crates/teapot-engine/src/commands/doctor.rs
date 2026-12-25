//! `teapot doctor`: independent checks of the installation.
//!
//! Owner: bn-2sw.
//!
//! The installation checks are read-only. They change nothing on disk, start
//! no engine and make no network request. They work with or without an engine: the handler
//! is stamped on both [`Offline`] and [`EngineCtx`] by [`doctor_handlers!`].
//!
//! # Shape
//!
//! Each check is a small unit struct behind one trait, [`Check`], and one line
//! in [`CHECKS`]; a later bone adds its check with one line. A check reads its
//! surroundings only through a [`DoctorCx`]: the environment (so the data,
//! state and runtime directories are injected), the working directory, the
//! clock, and a [`System`] for the facts that come from the machine (kernel,
//! free disk space, the file-descriptor limit, running `playpen --version`).
//! Tests build a context over temporary directories and a fake `System`, so
//! nothing touches the real home.
//!
//! A finding is [`Outcome`]: ok, warn or fail with one line of detail and the
//! fix. `fail` means teapot cannot do something it needs; `warn` means it
//! works but deserves attention. When any check fails the reply is a failed
//! gate (exit 3) and still carries every result.
//!
//! # Not here
//!
//! - `--fix`: every M1 finding is a decision for the owner (modes, a CA, a
//!   pass file), so nothing is repaired.
//! - `--target <url>` is implemented separately in `doctor_target`: its
//!   explicitly bounded request goes through the running engine's normal gates.
//! - The browser checks (a Chromium found, its version, and that its sandbox
//!   starts: renderer seccomp mode from `/proc`, plan 9.1) are bn-1a5's,
//!   in `commands/browser.rs`, listed in [`CHECKS`].
//! - `playpen doctor --format json` and the verdict on whether enforcement
//!   will be on: bn-wzw owns the launcher. [`Playpen`] reports presence and
//!   version only.

use std::ffi::OsStr;
use std::fs;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::doctor::{CheckStatus, Doctor, DoctorArgs, DoctorCheck};
use teapot_api::registry::ClientKind;
use teapot_api::registry::{CommandError, Handler, Reply, reason};
use teapot_api::socket::dir::{ProjectKey, SocketDirError, SocketPaths};
use teapot_api::socket::discovery::{Discovered, DiscoveryConfig, discover};
use teapot_core::dirs::{self, Env};
use teapot_store::config::Config;
use teapot_store::config::budget::{Budget, BudgetConfig};
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::config::proxy::{Proxy, ProxySettings};
use teapot_store::lock::EngineLock;
use teapot_store::open;
use teapot_store::project::{Located, ProjectDir};
use teapot_store::schema;

use super::Offline;
use super::ca::P256_ROOT_NOTE;
use crate::ca::authority::CaStore;
use crate::ca::key_type::KeyType;
use crate::clock::{SharedClock, SystemClock};
use crate::dispatch::SocksDispatch;
use crate::engine::EngineCtx;
use crate::gate::load::{self as pass_load};
use crate::runtime::{self, ReactorReport, ReactorVerdict, RuntimeError, RuntimeSettings};

const MIB: u64 = 1024 * 1024;

/// Days before the CA's end of validity at which the check starts to warn.
const CA_WARN_DAYS: i64 = 30;

/// Kernels older than this are not what teapot was tested on.
const KERNEL_MIN: (u32, u32) = (5, 4);

/// File descriptors one proxied connection can use at its peak: the client's
/// and the upstream's.
const FDS_PER_CONNECTION: u64 = 2;

/// Descriptors the engine itself needs beyond its connections (database,
/// blobs, listeners, logs, the control socket).
const FDS_HEADROOM: u64 = 128;

/// How long `playpen --version` may take.
const PLAYPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// The most `--version` output kept.
const VERSION_CAP: usize = 4096;

/// How often `--version` looks at its child and the cancel flag.
const VERSION_POLL: Duration = Duration::from_millis(20);

/// How long the engine check waits for a lock holder's socket to appear.
const ENGINE_GRACE: Duration = Duration::from_millis(500);

// ---- Results ------------------------------------------------------------------

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Ok, warn or fail.
    pub status: CheckStatus,
    /// One line.
    pub detail: String,
    /// What to do about it; absent for ok.
    pub fix: Option<CommandLine>,
    /// The type of the root's key, from the `ca` check only.
    pub key_type: Option<KeyType>,
}

impl Outcome {
    fn ok(detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Ok,
            detail: one_line(&detail.into()),
            fix: None,
            key_type: None,
        }
    }

    fn warn(detail: impl Into<String>, fix: impl Into<CommandLine>) -> Self {
        Self {
            status: CheckStatus::Warn,
            detail: one_line(&detail.into()),
            fix: Some(fix.into()),
            key_type: None,
        }
    }

    fn fail(detail: impl Into<String>, fix: impl Into<CommandLine>) -> Self {
        Self {
            status: CheckStatus::Fail,
            detail: one_line(&detail.into()),
            fix: Some(fix.into()),
            key_type: None,
        }
    }

    /// The same finding, with the type of the root's key.
    const fn with_key_type(mut self, key_type: KeyType) -> Self {
        self.key_type = Some(key_type);
        self
    }

    /// The worst of several findings about one check: the worst status, every
    /// detail in order, and the first fix of that status.
    fn worst(parts: &[Self]) -> Self {
        let status = parts
            .iter()
            .map(|p| p.status)
            .max()
            .unwrap_or(CheckStatus::Ok);
        let detail = parts
            .iter()
            .map(|p| p.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let fix = parts
            .iter()
            .find(|p| p.status == status)
            .and_then(|p| p.fix.clone());
        Self {
            status,
            detail,
            fix,
            key_type: parts.iter().find_map(|p| p.key_type),
        }
    }
}

/// Text on one line: line breaks become `; ` (a pass file's problems arrive
/// one per line).
fn one_line(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines.join("; ")
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

// ---- The machine --------------------------------------------------------------

/// Facts that come from the machine rather than from files under the
/// injected directories. Tests replace it.
pub trait System: Sync {
    /// The operating system: `linux`, `macos`, ...
    fn os(&self) -> &str;

    /// The kernel release, such as `6.8.0-45-generic`, when it can be read.
    fn kernel(&self) -> Option<String>;

    /// Bytes available to this user on the file system holding `path`.
    ///
    /// # Errors
    ///
    /// The `statvfs` error.
    fn free_bytes(&self, path: &Path) -> io::Result<u64>;

    /// The soft limit on open files; `u64::MAX` when there is none.
    fn nofile_soft(&self) -> u64;

    /// The first line `exe --version` prints.
    ///
    /// The call returns within its bound (5 s) or at a cancel, whatever the
    /// program does, and it kills the program's process group first. A
    /// descendant that leaves the group (`setsid`) is not contained. Doctor
    /// runs only the browser and playpen binaries the operator configured or
    /// that discovery found, so that is the trust it relies on.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    fn version_of(&self, exe: &Path, limits: &ProbeLimits) -> Result<String, String>;

    /// bn-1a5: starts `exe` headless with a throwaway profile and reports
    /// its renderers' seccomp mode (`browser-sandbox` check).
    ///
    /// # Errors
    ///
    /// Why the browser did not run with its sandbox.
    fn browser_sandbox(
        &self,
        exe: &Path,
        env: &Env,
        limits: &ProbeLimits,
    ) -> Result<teapot_api::commands::browser::SandboxReport, String> {
        super::browser::probe_sandbox(exe, env, limits)
    }
}

/// This machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealSystem;

impl System for RealSystem {
    fn os(&self) -> &str {
        std::env::consts::OS
    }

    fn kernel(&self) -> Option<String> {
        let text = fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
        Some(text.trim().to_owned()).filter(|t| !t.is_empty())
    }

    fn free_bytes(&self, path: &Path) -> io::Result<u64> {
        let stat = rustix::fs::statvfs(path)?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }

    fn nofile_soft(&self) -> u64 {
        rustix::process::getrlimit(rustix::process::Resource::Nofile)
            .current
            .unwrap_or(u64::MAX)
    }

    fn version_of(&self, exe: &Path, limits: &ProbeLimits) -> Result<String, String> {
        use std::os::unix::process::CommandExt as _;
        if limits.cancel.load(Ordering::SeqCst) {
            return Err("`--version` was cancelled before it started".to_owned());
        }
        // Its own process group, so a timeout or a cancel kills the program
        // and anything it started (bn-9lrq).
        let mut child = crate::spawn_retry::spawn(crate::plain_text::colour_off(
            teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(
                Command::new(exe).arg("--version"),
            ))
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .process_group(0),
        ))
        .map_err(|e| e.to_string())?;
        // Read in this loop, never on a thread of its own: EOF, the size cap,
        // the deadline and cancel are all decided here, so returning never
        // waits for a pipe a descendant may hold open.
        let mut stdout = child.stdout.take();
        if let Some(out) = &stdout {
            let _ = rustix::fs::fcntl_setfl(out, rustix::fs::OFlags::NONBLOCK);
        }
        let mut bytes = Vec::<u8>::new();
        let mut end = ReadEnd::Open;
        let polls = PLAYPEN_TIMEOUT.as_millis() / VERSION_POLL.as_millis();
        let mut waited = 0_u128;
        let mut exited = false;
        let stopped = loop {
            if !exited {
                // Look at the leader without reaping it: while it is a
                // zombie its PID, and so its group ID, cannot be reused.
                match leader_exited(&child) {
                    Ok(found) => exited = found,
                    Err(e) => break Some(e),
                }
            }
            if end == ReadEnd::Open {
                end = drain(stdout.as_mut(), &mut bytes);
            }
            if exited && end != ReadEnd::Open {
                break None;
            }
            if limits.cancel.load(Ordering::SeqCst) {
                break Some("`--version` was cancelled".to_owned());
            }
            if waited >= polls {
                break Some("`--version` did not finish in time".to_owned());
            }
            std::thread::sleep(VERSION_POLL);
            waited += 1;
        };
        // Every path ends here: the leader's group is killed while the
        // leader is still unreaped (a no-op when the group is empty), and
        // only then reaped. A descendant that left the group (`setsid`) is
        // not contained, but it cannot hold this call: nothing waits on the
        // pipe.
        kill_group(&child);
        let status = child.wait().ok();
        drop(stdout);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        match (status, end) {
            (Some(status), ReadEnd::Eof | ReadEnd::Open) if status.success() => {
                parse_version(&text)
            }
            (Some(status), ReadEnd::Eof) if stopped.is_none() => {
                Err(format!("`--version` exited with {status}"))
            }
            (_, ReadEnd::Capped | ReadEnd::Error) if stopped.is_none() => {
                Err("the version output was not usable".to_owned())
            }
            _ => Err(stopped.unwrap_or_else(|| "the version output was not usable".to_owned())),
        }
    }
}

/// Whether `child` has exited, without reaping it (`waitid` with `WNOWAIT`).
fn leader_exited(child: &std::process::Child) -> Result<bool, String> {
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| "the `--version` process has no usable pid".to_owned())?;
    rustix::process::waitid(
        rustix::process::WaitId::Pid(pid),
        rustix::process::WaitIdOptions::EXITED
            | rustix::process::WaitIdOptions::NOHANG
            | rustix::process::WaitIdOptions::NOWAIT,
    )
    .map(|found| found.is_some())
    .map_err(|e| e.to_string())
}

/// SIGKILL to `child`'s process group. Call it only while `child` is not
/// reaped, so the group ID still belongs to it.
fn kill_group(child: &std::process::Child) {
    if let Some(pid) = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// How far the `--version` read got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadEnd {
    /// Not at the end yet.
    Open,
    /// The pipe closed.
    Eof,
    /// It stopped at the size cap with the pipe still open.
    Capped,
    /// A read failed.
    Error,
}

/// Reads what is ready on the non-blocking `stdout`, up to the cap.
fn drain(stdout: Option<&mut std::process::ChildStdout>, bytes: &mut Vec<u8>) -> ReadEnd {
    let Some(out) = stdout else {
        return ReadEnd::Eof;
    };
    let mut chunk = [0_u8; 512];
    loop {
        match io::Read::read(out, &mut chunk) {
            Ok(0) => return ReadEnd::Eof,
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() >= VERSION_CAP {
                    return ReadEnd::Capped;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return ReadEnd::Open,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return ReadEnd::Error,
        }
    }
}

/// The first line of what `--version` printed.
fn parse_version(text: &str) -> Result<String, String> {
    crate::plain_text::strip_escapes(text)
        .lines()
        .next()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "it printed no version".to_owned())
}

// ---- The context --------------------------------------------------------------

/// Where the reactor result comes from.
#[derive(Debug, Clone)]
pub enum ReactorSource {
    /// Build a runtime and read its reactor, as the engine does at start-up.
    /// `platform_reactor: false` is `enable_platform_reactor(false)`, which
    /// gives the timer fallback (tests).
    Probe {
        /// Whether to start the platform reactor.
        platform_reactor: bool,
    },
    /// A running engine's own report: building a second runtime inside it
    /// would tell nothing more.
    Running(ReactorReport),
}

/// The engine the check is running inside of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSelf {
    /// Its process ID.
    pub pid: u32,
    /// Its instance ID.
    pub instance: String,
    /// bn-240q: what is wrong with its Lua host (a stuck state replaced,
    /// abandoned threads, Lua off); `None` when nothing.
    pub lua: Option<String>,
    /// The running main listener and its SOCKS dispatch settings.
    pub(crate) socks: (SocketAddr, SocksDispatch),
    /// The pass file bound to this running engine, when it has one.
    pub(crate) pass: Option<PathBuf>,
    /// bn-3rgp: the project ID it holds, so a check never reopens the
    /// database for it.
    pub(crate) project_id: String,
}

/// Everything a check may look at.
pub struct DoctorCx {
    /// The environment the directories are worked out from.
    pub env: Env,
    /// The working directory, for finding the project.
    pub cwd: PathBuf,
    /// `--project`.
    pub project: Option<PathBuf>,
    /// A pass file to check first (tests; the command line has no flag for it).
    pub pass: Option<PathBuf>,
    /// "Now".
    pub clock: SharedClock,
    /// How to learn the reactor.
    pub reactor: ReactorSource,
    /// Set when the command runs inside an engine.
    pub engine: Option<EngineSelf>,
    /// The CA's location; `None` means the default under the data directory.
    pub ca_store: Option<CaStore>,
    /// The machine.
    pub system: Box<dyn System + Send>,
    /// The bound and the cancel flag of the browser probe (bn-9lrq).
    pub probe: ProbeLimits,
}

/// How long the browser-sandbox probe may run: the whole probe, not one step.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// The bound and the cancellation of the blocking browser probe (bn-9lrq).
/// The probe polls `cancel` and gives up at `timeout`; either way it kills
/// the browser and reaps it before it returns.
#[derive(Debug, Clone)]
pub struct ProbeLimits {
    /// The most time the whole probe may take.
    pub timeout: Duration,
    /// Set to stop the probe now.
    pub cancel: Arc<AtomicBool>,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        Self {
            timeout: PROBE_TIMEOUT,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl std::fmt::Debug for DoctorCx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoctorCx")
            .field("cwd", &self.cwd)
            .field("project", &self.project)
            .finish_non_exhaustive()
    }
}

impl DoctorCx {
    /// The project this run is about.
    fn located(&self) -> Result<Located, teapot_store::project::ProjectError> {
        teapot_store::project::locate(self.project.as_deref(), &self.cwd, &self.env)
    }

    /// The project, when it exists.
    pub(crate) fn existing_project(&self) -> Option<ProjectDir> {
        self.located()
            .ok()
            .map(|l| l.dir)
            .filter(ProjectDir::exists)
    }

    /// The settings the other checks measure against: those in `config.toml`,
    /// or the defaults when the file does not load (the `config` check says so).
    fn settings(&self) -> Settings {
        let config = self
            .existing_project()
            .and_then(|dir| Config::load(&dir.config_path()).ok());
        let section = |config: &Config| -> Settings {
            Settings {
                budget: config
                    .section::<Budget>()
                    .ok()
                    .and_then(|b| b.resolve().ok())
                    .unwrap_or_default(),
                proxy: config
                    .section::<Proxy>()
                    .ok()
                    .and_then(|p| p.settings().ok())
                    .unwrap_or_default(),
                pass: config.section::<PassConfig>().unwrap_or_default(),
            }
        };
        config.as_ref().map_or_else(Settings::default, section)
    }
}

/// The configured values the checks compare against.
#[derive(Debug, Default)]
struct Settings {
    budget: BudgetConfig,
    proxy: ProxySettings,
    pass: PassConfig,
}

// ---- The checks ---------------------------------------------------------------

/// One independent check.
pub trait Check: Sync {
    /// The check's name in the output.
    fn id(&self) -> &'static str;

    /// Runs it. Never changes anything.
    fn run(&self, cx: &DoctorCx) -> Outcome;
}

/// Every check, in the order they are shown. A later bone adds one line.
pub const CHECKS: &[&dyn Check] = &[
    &Platform,
    &Reactor,
    &Directories,
    &ConfigFile,
    &Database,
    &CertificateAuthority,
    &EngineState,
    &Socks,
    &PassFile,
    &Disk,
    &Playpen,
    &Descriptors,
    // bn-1a5: a Chromium found and its version; its sandbox starts
    // (renderers' `Seccomp:` from /proc/<pid>/status is 2).
    &super::browser::BrowserCheck,
    &super::browser::BrowserSandboxCheck,
];

/// Runs `checks` and returns their results.
#[must_use]
pub fn run_checks(cx: &DoctorCx, checks: &[&dyn Check]) -> Vec<DoctorCheck> {
    checks
        .iter()
        // A cancelled run starts no more checks (bn-9lrq).
        .take_while(|_| !cx.probe.cancel.load(Ordering::SeqCst))
        .map(|check| {
            let outcome = check.run(cx);
            DoctorCheck {
                id: check.id().to_owned(),
                status: outcome.status,
                ok: outcome.status != CheckStatus::Fail,
                detail: outcome.detail,
                fix: outcome.fix,
                key_type: outcome.key_type.map(KeyType::name),
                target: None,
            }
        })
        .collect()
}

/// [`run_checks`] on a thread of its own (bn-9lrq).
///
/// A slow check (the browser sandbox probe, up to [`PROBE_TIMEOUT`]) then
/// never holds an async runtime worker. Dropping the future, or the runtime cancelling it, sets
/// the probe's cancel flag: the probe kills its browser and the thread ends.
///
/// # Errors
///
/// A system error when the thread cannot start or ends without a result.
pub async fn run_checks_off_runtime(
    cx: DoctorCx,
    checks: &'static [&'static dyn Check],
) -> Result<Vec<DoctorCheck>, CommandError> {
    /// Sets the cancel flag and hands the worker to a joiner thread. The
    /// worker stops at its next check, or kills and reaps the child it
    /// waits on.
    struct CancelOnDrop(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            // Never join here: this runs on a runtime thread. The worker
            // ends within the probe bound; a small thread reaps it.
            if let Some(worker) = self.1.take() {
                let _ = std::thread::Builder::new()
                    .name("teapot-doctor-join".to_owned())
                    .spawn(move || {
                        let _ = worker.join();
                    });
            }
        }
    }
    let internal = |why: &str| CommandError::system(reason::INTERNAL, why.to_owned());
    // No runtime task (the offline command line): nothing to keep free, so
    // the checks run here; the probe still has its own bound.
    let Some(task) = asupersync::Cx::current() else {
        return Ok(run_checks(&cx, checks));
    };
    let mut guard = CancelOnDrop(Arc::clone(&cx.probe.cancel), None);
    let (tx, mut rx) = asupersync::channel::oneshot::channel();
    guard.1 = Some(
        std::thread::Builder::new()
            .name("teapot-doctor-checks".to_owned())
            .spawn(move || {
                let _ = tx.send_blocking(run_checks(&cx, checks));
            })
            .map_err(|e| internal(&format!("cannot start the doctor checks thread: {e}")))?,
    );
    rx.recv(&task)
        .await
        .map_err(|_| internal("the doctor checks ended without a result"))
}

/// The reply for a list of results: exit 3 when any check failed.
#[must_use]
pub fn reply(checks: Vec<DoctorCheck>) -> Reply<Vec<DoctorCheck>> {
    let failed: Vec<&DoctorCheck> = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .collect();
    let next = failed
        .iter()
        .filter_map(|c| c.fix.as_deref())
        .find_map(CommandLine::stored);
    let summary = (!failed.is_empty()).then(|| {
        let names: Vec<&str> = failed.iter().map(|c| c.id.as_str()).collect();
        format!("{} check(s) failed: {}", failed.len(), names.join(", "))
    });
    let mut reply = Reply::new(checks);
    if let Some(summary) = summary {
        reply = reply.fail_gate("checks-failed", summary);
    }
    match next {
        Some(command) => reply.next(command),
        None => reply,
    }
}

// -- platform

/// The operating system and kernel.
#[derive(Debug, Clone, Copy)]
pub struct Platform;

impl Check for Platform {
    fn id(&self) -> &'static str {
        "platform"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let os = cx.system.os();
        if os != "linux" {
            return Outcome::warn(
                format!("{os}: only Linux is tested, and playpen enforcement is Linux only"),
                "run teapot on its own gate (`--no-enforce`) or on Linux",
            );
        }
        let Some(kernel) = cx.system.kernel() else {
            return Outcome::warn(
                "linux, but the kernel release cannot be read from /proc/sys/kernel/osrelease",
                "mount /proc",
            );
        };
        match parse_kernel(&kernel) {
            Some(version) if version >= KERNEL_MIN => Outcome::ok(format!("linux {kernel}")),
            Some(_) => Outcome::warn(
                format!(
                    "linux {kernel} is older than {}.{}, which teapot was not tested on",
                    KERNEL_MIN.0, KERNEL_MIN.1
                ),
                "update the kernel",
            ),
            None => Outcome::warn(
                format!("linux {kernel}: the release is not in major.minor form"),
                "check `uname -r`",
            ),
        }
    }
}

/// `6.8.0-45-generic` as `(6, 8)`.
fn parse_kernel(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(['.', '-', '+']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

// -- reactor

/// The I/O reactor asupersync chose.
#[derive(Debug, Clone, Copy)]
pub struct Reactor;

impl Check for Reactor {
    fn id(&self) -> &'static str {
        "reactor"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let report = match &cx.reactor {
            ReactorSource::Running(report) => Ok(report.clone()),
            ReactorSource::Probe { platform_reactor } => {
                // The runtime is dropped, and its threads stop, before the
                // result is looked at.
                runtime::build(RuntimeSettings {
                    workers: 1,
                    platform_reactor: *platform_reactor,
                })
                .map(|built| built.reactor)
            }
        };
        reactor_outcome(report)
    }
}

/// teapot's verdict on a reactor result (see `runtime::check_reactor`).
fn reactor_outcome(report: Result<ReactorReport, RuntimeError>) -> Outcome {
    match report {
        Ok(report) => {
            let fallback = report
                .selection_fallback
                .as_deref()
                .map_or_else(String::new, |f| format!(" (io_uring not selected: {f})"));
            match report.verdict {
                ReactorVerdict::Ready => {
                    Outcome::ok(format!("the I/O reactor is {}{fallback}", report.backend))
                }
                ReactorVerdict::Untested => Outcome::warn(
                    format!(
                        "the I/O reactor is {}, which teapot was not tested on{fallback}",
                        report.backend
                    ),
                    "run teapot on Linux",
                ),
            }
        }
        Err(RuntimeError::FallbackReactor { selection_fallback }) => Outcome::fail(
            format!(
                "the I/O reactor is the timer fallback (backend unavailable, selection fallback {selection_fallback}); everything would run, slower, and teapot refuses to start"
            ),
            "check that the system allows epoll (a seccomp filter or container policy may block it)",
        ),
        Err(other) => Outcome::fail(
            other.to_string(),
            "check the system's thread and memory limits",
        ),
    }
}

// -- directories

/// How private a directory must be.
#[derive(Debug, Clone, Copy)]
enum Privacy {
    /// Others must not write; group or other access is a warning.
    Shared,
    /// Nobody else may read or write: stored traffic is private.
    Private,
}

/// The data, state and runtime directories, and the project's `.teapot/`.
#[derive(Debug, Clone, Copy)]
pub struct Directories;

impl Check for Directories {
    fn id(&self) -> &'static str {
        "directories"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let uid = rustix::process::getuid().as_raw();
        let mut parts = Vec::new();
        let named = [
            ("data", dirs::data_dir(&cx.env), None),
            ("state", dirs::state_dir(&cx.env), None),
            (
                "runtime",
                dirs::runtime_dir(&cx.env),
                dirs::runtime_dir_is_fallback(&cx.env).then_some(
                    "XDG_RUNTIME_DIR is not set, so the control socket lives under the state directory",
                ),
            ),
        ];
        for (label, path, note) in named {
            match path {
                Ok(path) => {
                    let mut part = directory(label, &path, uid, Privacy::Shared);
                    if label == "runtime" {
                        parts.extend(socket_path_too_long(&path));
                    }
                    if let (Some(note), CheckStatus::Ok) = (note, part.status) {
                        part = Outcome::warn(
                            format!("{} ({note})", part.detail),
                            "log in through a session that sets XDG_RUNTIME_DIR",
                        );
                    }
                    parts.push(part);
                }
                Err(e) => parts.push(Outcome::fail(
                    format!("{label}: {e}"),
                    "set HOME (or the XDG variable the message names)",
                )),
            }
        }
        match cx.located() {
            Ok(located) if located.dir.exists() => parts.push(directory(
                "project",
                located.dir.store(),
                uid,
                Privacy::Private,
            )),
            Ok(_) => {}
            Err(e) => parts.push(Outcome::fail(
                format!("project: {e}"),
                "use a project of your own: teapot projects init <dir>",
            )),
        }
        Outcome::worst(&parts)
    }
}

/// A failure when a project's control socket path under `runtime` would
/// pass the Unix limit. Every project ID is 32 characters, so a placeholder
/// ID gives the real length without opening a database.
fn socket_path_too_long(runtime: &Path) -> Option<Outcome> {
    let placeholder = ProjectKey::parse(&"0".repeat(32)).ok()?;
    match SocketPaths::new(runtime, &placeholder) {
        Err(SocketDirError::PathTooLong { len, max, .. }) => Some(Outcome::fail(
            format!(
                "the control socket path under {} would be {len} bytes, over the {max} a Unix \
                 socket allows, so no engine can start",
                shown(runtime)
            ),
            "set XDG_RUNTIME_DIR to a shorter directory you own, such as /run/user/$(id -u)",
        )),
        _ => None,
    }
}

fn directory(label: &str, path: &Path, uid: u32, privacy: Privacy) -> Outcome {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Outcome::ok(format!(
                "{label} {} does not exist yet (created on first use)",
                shown(path)
            ));
        }
        Err(e) => {
            return Outcome::fail(
                format!("{label} {} cannot be inspected: {e}", shown(path)),
                CommandLine::with_classed(
                    "check the permissions of {}",
                    &[(ArgClass::Filter, &shown(path))],
                ),
            );
        }
    };
    if meta.file_type().is_symlink() {
        return Outcome::fail(
            format!("{label} {} is a symbolic link", shown(path)),
            CommandLine::with_classed(
                "replace the link with a real directory: {}",
                &[(ArgClass::Filter, &shown(path))],
            ),
        );
    }
    if !meta.is_dir() {
        return Outcome::fail(
            format!("{label} {} is not a directory", shown(path)),
            CommandLine::with_classed("move {} away", &[(ArgClass::Filter, &shown(path))]),
        );
    }
    let mode = meta.permissions().mode() & 0o7777;
    if meta.uid() != uid {
        return Outcome::fail(
            format!(
                "{label} {} belongs to uid {}, not you (uid {uid})",
                shown(path),
                meta.uid()
            ),
            "use a directory of your own",
        );
    }
    let fix = CommandLine::with_classed("chmod 700 {}", &[(ArgClass::Filter, &shown(path))]);
    let (open_bits, wide) = match privacy {
        Privacy::Shared => (mode & 0o022, mode & 0o077),
        Privacy::Private => (mode & 0o077, 0),
    };
    if open_bits != 0 {
        return Outcome::fail(
            format!(
                "{label} {} has mode {mode:04o}: other users can get at it",
                shown(path)
            ),
            fix,
        );
    }
    if wide != 0 {
        return Outcome::warn(
            format!(
                "{label} {} has mode {mode:04o}; teapot creates it 0700",
                shown(path)
            ),
            fix,
        );
    }
    Outcome::ok(format!("{label} {} mode {mode:04o}", shown(path)))
}

// -- config

/// `config.toml` parses and its values are in range.
#[derive(Debug, Clone, Copy)]
pub struct ConfigFile;

impl Check for ConfigFile {
    fn id(&self) -> &'static str {
        "config"
    }

    #[allow(
        clippy::match_same_arms,
        reason = "the arms bind errors of different types, so they cannot be one pattern"
    )]
    fn run(&self, cx: &DoctorCx) -> Outcome {
        let Some(dir) = cx.existing_project() else {
            return Outcome::ok("no project here yet, so the defaults apply");
        };
        let path = dir.config_path();
        match Config::load(&path) {
            Ok(config) => {
                // `load` checked every section's ranges; resolving the two
                // that are read at start-up shows the values that will be used.
                match (
                    config.section::<Proxy>().map(|p| p.settings()),
                    config.section::<Budget>().map(|b| b.resolve()),
                ) {
                    // bn-ouw4: the listener mode the next start will use.
                    (Ok(Ok(proxy)), Ok(Ok(_))) => Outcome::ok(format!(
                        "{} is valid (listener mode: {})",
                        shown(&path),
                        proxy.mode
                    )),
                    (Err(e), _) => Outcome::fail(e.to_string(), config_fix(&path)),
                    (Ok(Err(e)), _) => Outcome::fail(e.to_string(), config_fix(&path)),
                    (_, Err(e)) => Outcome::fail(e.to_string(), config_fix(&path)),
                    (_, Ok(Err(e))) => Outcome::fail(e.to_string(), config_fix(&path)),
                }
            }
            Err(e) => Outcome::fail(e.to_string(), config_fix(&path)),
        }
    }
}

fn config_fix(path: &Path) -> CommandLine {
    CommandLine::with_classed(
        "edit {}, then run `teapot config reload`",
        &[(ArgClass::Filter, &shown(path))],
    )
}

// -- database

/// The project database is a SQLite file of the schema version this build
/// expects.
///
/// It reads the file's 100-byte header and nothing else. Opening the database
/// with SQLite, even read-only, creates the `-wal` and `-shm` files of a WAL
/// database, and `doctor` changes nothing on disk. The full check (SQLite's
/// `integrity_check`, the schema's objects, every blob's hash) reads the whole
/// store and is `teapot projects verify`.
#[derive(Debug, Clone, Copy)]
pub struct Database;

/// Offset of SQLite's `user_version`, which teapot keeps its schema version in.
const USER_VERSION_OFFSET: usize = 60;

impl Check for Database {
    fn id(&self) -> &'static str {
        "database"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let Some(dir) = cx.existing_project() else {
            return Outcome::ok("no project here yet (`teapot projects init` makes one)");
        };
        let path = dir.db_path();
        let verify = CommandLine::fixed("teapot projects verify");
        let header = match read_header(&path) {
            Ok(header) => header,
            Err(why) => return Outcome::fail(format!("{}: {why}", shown(&path)), verify),
        };
        if !header.starts_with(b"SQLite format 3\0") {
            return Outcome::fail(format!("{} is not a SQLite database", shown(&path)), verify);
        }
        let mut raw = [0_u8; 4];
        raw.copy_from_slice(&header[USER_VERSION_OFFSET..USER_VERSION_OFFSET + 4]);
        let version = u32::from_be_bytes(raw);
        match version.cmp(&schema::LATEST) {
            std::cmp::Ordering::Equal => Outcome::ok(format!(
                "{} is a SQLite database at schema version {version}; `{verify}` checks it in full",
                shown(&path)
            )),
            std::cmp::Ordering::Greater => Outcome::fail(
                format!(
                    "{} has schema version {version}, newer than this teapot's {}",
                    shown(&path),
                    schema::LATEST
                ),
                "use the teapot that wrote it, or a newer one",
            ),
            std::cmp::Ordering::Less => Outcome::warn(
                format!(
                    "{} has schema version {version}; this teapot's is {} and the next engine start migrates it",
                    shown(&path),
                    schema::LATEST
                ),
                "teapot proxy start",
            ),
        }
    }
}

/// The first 100 bytes of the database file, which must be a regular file.
fn read_header(path: &Path) -> Result<[u8; 100], String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("is not a regular file".to_owned());
    }
    let mut header = [0_u8; 100];
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    io::Read::read_exact(&mut file, &mut header)
        .map_err(|e| format!("cannot read the header: {e}"))?;
    Ok(header)
}

// -- CA

/// The CA is present, loads with safe modes, and is not near its end.
///
/// It names the type of the root's key. That a root is P-256 is information: the
/// check stays ok and the detail says how to change it (bn-1it7i).
#[derive(Debug, Clone, Copy)]
pub struct CertificateAuthority;

impl Check for CertificateAuthority {
    fn id(&self) -> &'static str {
        "ca"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let store = match &cx.ca_store {
            Some(store) => store.clone(),
            None => match CaStore::default_location(&cx.env) {
                Ok(store) => store,
                Err(e) => {
                    return Outcome::fail(e.to_string(), "set HOME or XDG_DATA_HOME");
                }
            },
        };
        let absent = |p: PathBuf| {
            fs::symlink_metadata(p).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        };
        if absent(store.cert_path()) && absent(store.key_path()) {
            return Outcome::ok(format!(
                "no CA in {} yet; the first `teapot proxy start` creates it",
                shown(store.dir())
            ));
        }
        // `load` refuses a link, a foreign owner, a key readable by others and
        // a certificate that does not match its key.
        let ca = match store.load() {
            Ok(ca) => ca,
            Err(e) => {
                return Outcome::fail(e.to_string(), "teapot ca show");
            }
        };
        let now = cx.clock.now_utc();
        let not_after = ca.not_after();
        let days = (not_after - now).whole_days();
        let key_type = ca.key_type();
        if days < 0 {
            return Outcome::fail(
                format!(
                    "the CA expired on {} ({} days ago); browsers reject everything it signs",
                    not_after.date(),
                    -days
                ),
                "teapot ca regenerate",
            )
            .with_key_type(key_type);
        }
        if days <= CA_WARN_DAYS {
            return Outcome::warn(
                format!("the CA expires on {} ({days} days left)", not_after.date()),
                "teapot ca regenerate",
            )
            .with_key_type(key_type);
        }
        let mut detail = format!(
            "the CA loads with safe modes and is valid until {} ({days} days); its key is {key_type}",
            not_after.date()
        );
        if key_type == KeyType::EcdsaP256 {
            detail.push_str(". ");
            detail.push_str(P256_ROOT_NOTE);
        }
        Outcome::ok(detail).with_key_type(key_type)
    }
}

// -- engine

/// Whether an engine holds the project and, if so, whether its control socket
/// answers.
#[derive(Debug, Clone, Copy)]
pub struct EngineState;

impl Check for EngineState {
    fn id(&self) -> &'static str {
        "engine"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        if let Some(me) = &cx.engine {
            let answered = format!(
                "this engine (pid {}, instance {}) answered the request",
                me.pid, me.instance
            );
            // bn-240q: a stuck Lua state was replaced, or Lua is off.
            return match &me.lua {
                None => Outcome::ok(answered),
                Some(lua) => Outcome::warn(
                    format!("{answered}; {}", one_line(lua)),
                    "teapot scripts list shows the disabled scripts; fix them, then `teapot scripts reload`, or restart the engine (teapot proxy stop, then teapot proxy start) when Lua is off",
                ),
            };
        }
        // bn-3n727: an engine may run on without its `.teapot/`.
        let dir = cx.located().ok().map(|located| located.dir);
        let Some(dir) = dir.filter(|dir| dir.exists() || dir.root_held().unwrap_or(true)) else {
            return Outcome::ok("no project here yet, so no engine");
        };
        let lock_path = dir.lock_path();
        if let Err(e) = EngineLock::holder(&lock_path) {
            return Outcome::fail(
                format!("cannot tell whether an engine runs: {e}"),
                CommandLine::with_classed(
                    "check the permissions of {}",
                    &[(ArgClass::Filter, &shown(&lock_path))],
                ),
            );
        }
        let config = DiscoveryConfig {
            start_grace: ENGINE_GRACE,
            ..DiscoveryConfig::default()
        };
        let holder = match super::proxy::project_holder(&dir, &cx.env, &config, None) {
            Ok(holder) => holder,
            Err(e) => return Outcome::fail(e.message(), "teapot proxy status"),
        };
        let Some(holder) = holder else {
            // Nobody holds the lock: nothing to ask. (A socket a dead engine
            // left behind is removed by the next one; finding it would mean
            // opening the database for the project ID, which creates its
            // WAL files, and `doctor` changes nothing.)
            return Outcome::ok("no engine runs for this project");
        };
        if let Some(busy) = super::proxy::busy_with(&dir, &holder) {
            return Outcome::warn(busy.message(), "teapot proxy status");
        }
        // An engine runs, so the database is open in it and reading the
        // project ID leaves no new files.
        let key = open::open_read(&dir)
            .ok()
            .and_then(|conn| open::project_id(&conn).ok())
            .and_then(|id| ProjectKey::parse(&id.to_string()).ok());
        let paths = key.as_ref().and_then(|key| {
            dirs::runtime_dir(&cx.env)
                .ok()
                .and_then(|runtime| SocketPaths::new(&runtime, key).ok())
        });
        let (Some(key), Some(paths)) = (key, paths) else {
            return Outcome::fail(
                format!(
                    "an engine (pid {}) holds this project, but its control socket path cannot be worked out",
                    holder.pid
                ),
                "teapot proxy status",
            );
        };
        let probe = || super::proxy::holder_now(&dir, Some(&holder));
        match discover(&paths, &key, ClientKind::Cli, probe, &config) {
            Ok(Discovered::Running(_)) => Outcome::ok(format!(
                "engine pid {} holds the project and answers on {}",
                holder.pid,
                shown(paths.socket())
            )),
            Ok(Discovered::NotRunning { .. }) => {
                Outcome::ok("no engine runs for this project".to_owned())
            }
            Err(e) => Outcome::fail(e.to_string(), "teapot proxy status"),
        }
    }
}

// -- SOCKS5

#[derive(Debug, Clone, Copy)]
struct Socks;

impl Check for Socks {
    fn id(&self) -> &'static str {
        "socks5"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let (dispatch, address, endpoint) = cx.engine.as_ref().map_or_else(
            || {
                let proxy = cx.settings().proxy;
                (
                    SocksDispatch::for_listener(&proxy.mode, proxy.socks),
                    proxy.address,
                    format!("next start on {}", proxy.address),
                )
            },
            |engine| {
                let (listener, dispatch) = engine.socks;
                (
                    dispatch,
                    listener.ip(),
                    dispatch
                        .url(listener)
                        .unwrap_or_else(|| listener.to_string()),
                )
            },
        );
        socks_description(dispatch, address, &endpoint)
    }
}

fn socks_description(dispatch: SocksDispatch, address: IpAddr, endpoint: &str) -> Outcome {
    if dispatch == SocksDispatch::Off {
        return Outcome::ok(format!(
            "SOCKS5 disabled ({endpoint}). See teapot guide socks for regular mode and proxy.socks settings"
        ));
    }
    let mode = match dispatch {
        SocksDispatch::Only => "SOCKS5 only",
        _ => "SOCKS5 and HTTP",
    };
    let detail = format!(
        "{mode} ({endpoint}). SOCKS5 uses no authentication and supports CONNECT only. Configure tools with the socks5h:// URL from teapot proxy status --json"
    );
    if address.is_loopback() {
        Outcome::ok(detail)
    } else {
        Outcome::warn(
            format!("{detail}. {address} is a non-loopback bind"),
            "teapot proxy stop && teapot proxy start --detach --listen 127.0.0.1:0",
        )
    }
}

// -- pass

/// The pass file, if one is configured, loads.
#[derive(Debug, Clone, Copy)]
pub struct PassFile;

impl Check for PassFile {
    fn id(&self) -> &'static str {
        "pass"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        if let Some(path) = cx.engine.as_ref().and_then(|engine| engine.pass.as_ref()) {
            return match hallpass::load(path) {
                Ok(_) => Outcome::ok(format!(
                    "pass {} loads (bound to the running engine)",
                    shown(path)
                )),
                Err(e) => Outcome::fail(
                    e.to_string(),
                    CommandLine::with_classed(
                        "teapot pass check {}",
                        &[(ArgClass::Filter, &shown(path))],
                    ),
                ),
            };
        }
        let settings = cx.settings();
        let root = cx
            .existing_project()
            .map_or_else(|| cx.cwd.clone(), |dir| dir.root().to_owned());
        let Some(location) = pass_load::locate(cx.pass.as_deref(), &cx.env, &settings.pass, &root)
        else {
            return if settings.pass.required == Some(true) {
                Outcome::warn(
                    "no pass is attached and `pass.required` is set, so every request would be refused",
                    "teapot pass attach <file>",
                )
            } else {
                Outcome::ok("no pass is configured")
            };
        };
        // hallpass's own message, as it says what is wrong with the file.
        match hallpass::load(&location.path) {
            Ok(_) => Outcome::ok(format!(
                "pass {} loads (named by {})",
                shown(&location.path),
                serde_json::to_value(location.source)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            )),
            Err(e) => Outcome::fail(
                e.to_string(),
                CommandLine::with_classed(
                    "teapot pass check {}",
                    &[(ArgClass::Filter, &shown(&location.path))],
                ),
            ),
        }
    }
}

// -- disk

/// Free space against the `budget` section.
#[derive(Debug, Clone, Copy)]
pub struct Disk;

impl Check for Disk {
    fn id(&self) -> &'static str {
        "disk"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let budget = cx.settings().budget;
        let target = cx.existing_project().map_or_else(
            || dirs::data_dir(&cx.env).ok(),
            |dir| Some(dir.store().to_owned()),
        );
        let Some(target) = target else {
            return Outcome::warn("no data directory to measure", "set HOME or XDG_DATA_HOME");
        };
        let probe = nearest_existing(&target);
        let free = match cx.system.free_bytes(&probe) {
            Ok(free) => free,
            Err(e) => {
                return Outcome::warn(
                    format!("cannot read free space of {}: {e}", shown(&probe)),
                    "check that the directory is on a mounted file system",
                );
            }
        };
        let free_mib = free / MIB;
        let min_free_mib = budget.min_free / MIB;
        let max_store_mib = budget.max_store / MIB;
        let facts = format!(
            "{free_mib} MiB free where {} is; the budget keeps {min_free_mib} MiB free and caps the store at {max_store_mib} MiB",
            shown(&probe)
        );
        let set = "teapot config set budget.min-free-mib <MiB>";
        if free < budget.min_free {
            return Outcome::fail(
                format!("{facts}: capture would stop at once"),
                CommandLine::with_classed(
                    "free disk space, or lower the budget (`{}`)",
                    &[(ArgClass::Kept, &set)],
                ),
            );
        }
        if free < budget.min_free.saturating_add(budget.max_store) {
            return Outcome::warn(
                format!("{facts}: the store could not grow to its cap"),
                "free disk space, or lower `budget.max-store-mib` (`teapot config set budget.max-store-mib <MiB>`)",
            );
        }
        Outcome::ok(facts)
    }
}

/// `path`, or its closest ancestor that exists.
fn nearest_existing(path: &Path) -> PathBuf {
    path.ancestors()
        .find(|p| fs::symlink_metadata(p).is_ok())
        .unwrap_or_else(|| Path::new("/"))
        .to_owned()
}

// -- playpen

/// playpen is on `PATH`.
///
/// bn-wzw owns the launcher and with it `playpen doctor --format json` and
/// the verdict on whether enforcement will be on; this reports presence and
/// version only, and does not depend on that code.
#[derive(Debug, Clone, Copy)]
pub struct Playpen;

impl Check for Playpen {
    fn id(&self) -> &'static str {
        "playpen"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        if cx.system.os() != "linux" {
            return Outcome::ok("not applicable here: enforcement by playpen is Linux only");
        }
        let Some(exe) = find_in_path("playpen", cx.env.get("PATH")) else {
            return Outcome::warn(
                "playpen is not on PATH; teapot runs on its own gate, without kernel enforcement",
                "install playpen and put it on PATH",
            );
        };
        match cx.system.version_of(&exe, &cx.probe) {
            Ok(version) => Outcome::ok(format!("{version} at {}", shown(&exe))),
            Err(why) => Outcome::warn(
                format!("playpen at {} gave no version: {why}", shown(&exe)),
                "run `playpen --version` and fix what it reports",
            ),
        }
    }
}

/// The first executable regular file called `name` in `path`.
fn find_in_path(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| {
            fs::metadata(candidate)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

// -- file descriptors

/// The open-file limit against the connection cap.
#[derive(Debug, Clone, Copy)]
pub struct Descriptors;

impl Check for Descriptors {
    fn id(&self) -> &'static str {
        "fds"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let cap = cx.settings().proxy.max_connections as u64;
        let limit = cx.system.nofile_soft();
        let wanted = cap
            .saturating_mul(FDS_PER_CONNECTION)
            .saturating_add(FDS_HEADROOM);
        let facts = format!(
            "the open-file limit is {limit} and `proxy.max-connections` is {cap} (about {wanted} descriptors at the cap)"
        );
        let fix = CommandLine::with_classed(
            "raise the limit (`ulimit -n {}`), or lower `proxy.max-connections` (`teapot config set proxy.max-connections <n>`)",
            &[(ArgClass::Kept, &wanted)],
        );
        if limit < cap {
            Outcome::fail(
                format!("{facts}: the engine would run out of descriptors before reaching the cap"),
                fix,
            )
        } else if limit < wanted {
            Outcome::warn(format!("{facts}: a busy engine could run out"), fix)
        } else {
            Outcome::ok(facts)
        }
    }
}

// ---- Handlers -----------------------------------------------------------------

/// What the handler needs from the context it runs in.
pub trait DoctorHost: Sync {
    /// The context the checks run in.
    ///
    /// # Errors
    ///
    /// A system error when the working directory cannot be read.
    fn doctor_cx(&self) -> Result<DoctorCx, CommandError>;

    /// bn-9lrq: a host with no engine around it (the offline command line)
    /// turns SIGINT and SIGTERM into `cancel`, so the helper programs doctor
    /// starts are stopped and reaped before the process ends. The helper runs
    /// in a group of its own, so the terminal's signal does not reach it.
    fn watch_signals(&self, _cancel: &Arc<AtomicBool>) -> Option<SignalWatch> {
        None
    }
}

/// Signal flags for the offline doctor. [`SignalWatch::finish`] ends it the
/// way the signal would have.
#[derive(Debug)]
pub struct SignalWatch {
    ids: Vec<signal_hook::SigId>,
    fired: Arc<std::sync::atomic::AtomicUsize>,
}

impl SignalWatch {
    fn new(cancel: &Arc<AtomicBool>) -> Option<Self> {
        use signal_hook::consts::{SIGINT, SIGTERM};
        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut ids = Vec::new();
        for signal in [SIGINT, SIGTERM] {
            let cancel_id = signal_hook::flag::register(signal, Arc::clone(cancel)).ok()?;
            let which = usize::try_from(signal).ok()?;
            let fired_id =
                signal_hook::flag::register_usize(signal, Arc::clone(&fired), which).ok()?;
            ids.extend([cancel_id, fired_id]);
        }
        Some(Self { ids, fired })
    }

    /// Removes the handlers. When a signal arrived, the process ends as the
    /// signal's default action would end it (the shell sees 130 for SIGINT).
    fn finish(self) {
        for id in &self.ids {
            signal_hook::low_level::unregister(*id);
        }
        let signal = self.fired.load(Ordering::SeqCst);
        if let Ok(signal) = i32::try_from(signal)
            && signal != 0
        {
            let _ = signal_hook::low_level::emulate_default_handler(signal);
        }
    }
}

fn process_env() -> Env {
    std::env::vars_os().collect()
}

fn cwd() -> Result<PathBuf, CommandError> {
    std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
        .with_fix("teapot doctor --project <dir>")
    })
}

impl DoctorHost for Offline {
    fn watch_signals(&self, cancel: &Arc<AtomicBool>) -> Option<SignalWatch> {
        SignalWatch::new(cancel)
    }

    fn doctor_cx(&self) -> Result<DoctorCx, CommandError> {
        Ok(DoctorCx {
            env: process_env(),
            cwd: cwd()?,
            project: self.project.clone(),
            pass: None,
            clock: SystemClock::shared(),
            reactor: ReactorSource::Probe {
                platform_reactor: true,
            },
            engine: None,
            ca_store: None,
            system: Box::new(RealSystem),
            probe: ProbeLimits::default(),
        })
    }
}

impl DoctorHost for EngineCtx {
    fn doctor_cx(&self) -> Result<DoctorCx, CommandError> {
        Ok(DoctorCx {
            env: process_env(),
            cwd: self.project.root().to_owned(),
            project: Some(self.project.root().to_owned()),
            pass: None,
            clock: self.clock.clone(),
            reactor: ReactorSource::Running(self.runtime.reactor.clone()),
            engine: Some(EngineSelf {
                pid: std::process::id(),
                instance: self.instance.clone(),
                // bn-240q.
                lua: self.lua.host_problem(),
                socks: (self.listener, self.socks),
                pass: self.gate.start_pass().map(|pass| pass.path.clone()),
                project_id: self.project_id.to_string(),
            }),
            ca_store: Some(self.ca_store.clone()),
            system: Box::new(RealSystem),
            probe: ProbeLimits::default(),
        })
    }
}

fn target_needs_engine() -> CommandError {
    CommandError::system(
        "engine-not-running",
        "doctor --target sends a bounded originated GET, so it needs a running engine",
    )
    .with_fix("teapot proxy start --detach")
}

/// Runs every check for `host`.
///
/// # Errors
///
/// As [`DoctorHost::doctor_cx`].
pub async fn doctor(host: &impl DoctorHost) -> Result<Reply<Vec<DoctorCheck>>, CommandError> {
    let cx = host.doctor_cx()?;
    let watch = host.watch_signals(&cx.probe.cancel);
    let checks = run_checks_off_runtime(cx, CHECKS).await;
    if let Some(watch) = watch {
        watch.finish();
    }
    Ok(reply(checks?))
}

/// Stamps out the `Handler` impl for a context type (the orphan rule allows
/// it only for a concrete type).
macro_rules! doctor_handlers {
    ($ctx:ty, $target:expr) => {
        impl Handler<$ctx> for Doctor {
            fn run(
                ctx: &$ctx,
                args: DoctorArgs,
            ) -> impl Future<Output = Result<Reply<Vec<DoctorCheck>>, CommandError>> + Send {
                let target = $target;
                async move {
                    if args.fingerprint_trial && args.target.is_none() {
                        return Err(CommandError::usage(
                            "target-missing",
                            "--fingerprint-trial needs --target URL",
                        )
                        .with_fix("teapot doctor --target https://127.0.0.1:8443/ --fingerprint-trial --dry-run"));
                    }
                    match args.target {
                        Some(url) => target(ctx, &url, args.fingerprint_trial, args.dry_run).await,
                        None => doctor(ctx).await,
                    }
                }
            }
        }
    };
}

doctor_handlers!(Offline, |_: &Offline, _: &str, _: bool, _: bool| async {
    Err(target_needs_engine())
});
doctor_handlers!(EngineCtx, super::doctor_target::run);

#[cfg(test)]
mod tests;
