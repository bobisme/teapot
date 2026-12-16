//! Start a browser, watch it, end it, remove its profile.
//!
//! # The one launch path
//!
//! [`LiveBrowser::launch`] is the only way teapot starts a browser: `teapot
//! browser` (through [`Session`]) and the browser crawl
//! (`crate::crawl::browser`) both call it. It takes a [`LaunchSpec`], never
//! a list of switches: the flags are built here, by
//! [`flags::chromium_args`] from the spec's fields (the profile, the
//! listener, the CA pin, headless or not, the approved `browser.args`,
//! which `flags::check_extra` refuses when one turns the sandbox off) plus
//! the fixed switches of the spec's [`Purpose`] ([`CRAWL_ARGS`]). No caller
//! can add a switch, so no caller can turn the sandbox off.
//!
//! The browser is started through a `/bin/sh` trampoline that moves the two
//! pipe ends from its standard input and output to fds 3 and 4, where
//! `--remote-debugging-pipe` expects them (`exec "$0" "$@" 3<&0 4>&1
//! 0</dev/null 1>&2`), in a process group of its own, with the profile's
//! `HOME` and XDG variables, and `DISPLAY`/`WAYLAND_DISPLAY` cleared when
//! headless.
//!
//! A [`LiveBrowser`] owns the process, the `DevTools` pipe and the profile:
//! [`LiveBrowser::finish`] (or its `Drop`) ends the browser (`Browser.close`,
//! then SIGTERM, then SIGKILL to its process group) and removes the profile,
//! even when the browser was killed. A [`Killer`] ends it from another
//! thread by the PID the launcher recorded (a watchdog, a stop): it signals
//! the process group only while the child is not yet reaped, so the PID
//! cannot belong to another program by then.
//!
//! # The sandbox gate (bn-3a3c)
//!
//! Every browser starts on `about:blank` (no page is ever on its command
//! line), and its proxy listener holds a closed [`SandboxGate`]: its port
//! is bound but does not listen until the gate opens
//! (`browser::gate_listener`), so no target request leaves; a close stops
//! it listening again and drops every live connection and tunnel
//! (`browser::gate`). [`LiveBrowser::pass_sandbox_gate`] is the
//! one gate every launch path calls before it asks for a page: headed with
//! a URL, headed with none (the person navigates), headless, the crawl and
//! the clearance solve. It reads the renderers until at least one is seen
//! and every one runs seccomp mode 2, for at most [`sandbox::GATE_WAIT`];
//! then it logs the verified renderers and opens the gate. Otherwise the
//! browser is ended with [`LaunchError::SandboxOff`] and the fix.
//!
//! From the open until the browser ends, its renderers are watched while
//! the page operations run (`browser::census`, th-ipnd1r): a
//! [`Sentinel`] thread reads every process under the browser every
//! [`census::WATCH_POLL`], and the gate asks the census before every byte
//! it lets through, either way. A reading with a renderer without its
//! filter closes the gate at once; only then is it read again, with the
//! gate closed, for up to [`sandbox::SETTLE`] (it may be just starting,
//! bn-1nz3). When every renderer then has its filter the gate opens in a
//! new generation; otherwise the browser is ended. After each crawl page,
//! after a headless load, and every [`WATCH`] while a headed or kept-open
//! browser runs, [`LiveBrowser::recheck_sandbox`] does the same as a
//! second line. A browser that says its sandbox cannot start is
//! [`LaunchError::SandboxUnavailable`]. Neither is retried any other way.
//!
//! # `teapot browser`
//!
//! One [`Session`] per browser, on its own plain thread (the CDP pipe and
//! the child process block). The thread launches, reports it, then attaches
//! to a blank tab over CDP (headless opens one; headed uses the initial
//! `about:blank` window), passes the gate, and only then navigates to the
//! page. Headless checks again and closes the browser; headed waits for the
//! browser to exit, watching its renderers. Dropping the [`Session`] (the
//! command was cancelled) actively kills the browser process group and
//! joins the thread after it removes the profile.
//!
//! Owner: bn-1a5; the public launch path, [`Killer`] and `need_one`:
//! bn-11yf.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use teapot_api::commands::browser::{BrowserClosed, BrowserLaunched, PageLoad, SandboxReport};
use teapot_core::session::Secret;

use super::cdp::{self, Cdp, CdpError};
use super::census::{self, RendererCensus, Sentinel};
use super::discover::FoundBy;
use super::flags::{self, FlagError, FlagInput};
use super::gate::{Census, CloseCause};
use super::profile::Profile;
use super::sandbox::{self, RendererReader, SandboxGate};
use crate::clock::SharedClock;

/// Moves the pipe ends to fds 3 and 4 and execs the browser.
pub const TRAMPOLINE: &str = r#"exec "$0" "$@" 3<&0 4>&1 0</dev/null 1>&2"#;

/// The shell that runs [`TRAMPOLINE`].
pub const SHELL: &str = "/bin/sh";

/// How much of the browser's standard error is kept for error reports.
pub const STDERR_TAIL: usize = 16 * 1024;

/// The switches a crawl browser gets besides [`flags::chromium_args`]:
/// a permission request (camera, location, notifications, ...) is denied,
/// never shown or granted.
pub const CRAWL_ARGS: &[&str] = &["--deny-permission-prompts"];

/// How often the thread looks at the browser.
const POLL: Duration = Duration::from_millis(50);
/// How long an exited browser's stderr is waited for.
const STDERR_DRAIN: Duration = Duration::from_secs(2);

/// How often a running browser's renderers are read again (module docs,
/// "The sandbox gate").
pub const WATCH: Duration = Duration::from_millis(250);

/// The most `DevTools` events a watching loop drops in one turn.
const DRAIN: usize = 256;

/// How long `Browser.close` and SIGTERM each get before the next step.
pub const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// How long cancellation waits for the launch thread to publish its process
/// handle. Once published, the process is killed and the thread is joined.
const DROP_WAIT: Duration = Duration::from_secs(20);

/// What the browser is for: which fixed switches it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// `teapot browser`: the user's browsing.
    Browse,
    /// A crawl job: [`CRAWL_ARGS`] as well.
    Crawl,
}

/// What a browser is launched with (module docs, "The one launch path").
#[derive(Debug)]
pub struct LaunchSpec {
    /// The browser.
    pub executable: PathBuf,
    /// How it was found.
    pub found_by: FoundBy,
    /// Its throwaway profile; the launched browser removes it.
    pub profile: Profile,
    /// The proxy listener it uses.
    pub proxy: SocketAddr,
    /// The CA pin (`--ignore-certificate-errors-spki-list`).
    pub spki_pin: String,
    /// Headless.
    pub headless: bool,
    /// `browser.args`, approved; each is checked again here
    /// (`flags::check_extra`: a sandbox switch is refused).
    pub config_args: Vec<String>,
    /// The page on the command line (headed `teapot browser`); `None`:
    /// `about:blank`.
    pub start_url: Option<String>,
    /// What it is for.
    pub purpose: Purpose,
    /// Extra variables for the child (headed: `XAUTHORITY` from the real
    /// home, which the profile's `HOME` would hide).
    pub extra_env: Vec<(String, PathBuf)>,
    /// The engine's clock, for deadlines.
    pub clock: SharedClock,
}

/// The arguments [`LiveBrowser::launch`] starts the browser with for
/// these fields: what `--dry-run` shows.
///
/// # Errors
///
/// [`FlagError`] when a `browser.args` entry is refused.
pub fn launch_args(
    profile: &Path,
    proxy: SocketAddr,
    spki_pin: &str,
    headless: bool,
    config_args: &[String],
    start_url: Option<&str>,
    purpose: Purpose,
) -> Result<Vec<String>, FlagError> {
    let mut args = flags::chromium_args(&FlagInput {
        profile,
        proxy,
        spki_pin,
        headless,
        extra: config_args,
        url: start_url,
    })?;
    if purpose == Purpose::Crawl {
        // Before the page, which stays the last argument.
        let at = args.len().saturating_sub(1);
        for (i, arg) in CRAWL_ARGS.iter().enumerate() {
            args.insert(at + i, (*arg).to_owned());
        }
    }
    Ok(args)
}

/// Why a browser session failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaunchError {
    /// The process could not be started (or its flags were refused).
    #[error("cannot start {executable}: {why}")]
    Spawn {
        /// The browser.
        executable: String,
        /// The system's error.
        why: String,
    },
    /// The browser said its sandbox cannot start.
    #[error("the browser cannot start its sandbox, so it was not run: {stderr}")]
    SandboxUnavailable {
        /// The end of its standard error.
        stderr: String,
    },
    /// A renderer was still without the seccomp filter after being read
    /// again for [`sandbox::SETTLE`] (or, at the gate, no renderer showed
    /// in [`sandbox::GATE_WAIT`]); the browser was ended.
    #[error("the browser's sandbox was not verified after {:.1} s of re-reading, so the browser was ended before teapot let it reach a target: {}", waited.as_secs_f64(), report.detail)]
    SandboxOff {
        /// The last reading.
        report: SandboxReport,
        /// How long the renderer was re-read.
        waited: Duration,
    },
    /// The thread that watches the renderers could not start or its first
    /// reading did not hold (`browser::census`): the gate never opened and
    /// the browser was ended.
    #[error(
        "teapot could not watch the browser's sandbox ({why}), so the browser was ended before teapot let it reach a target"
    )]
    SandboxUnwatched {
        /// Why the watcher is not running.
        why: String,
    },
    /// The browser exited before the page loaded.
    #[error("the browser exited ({status}) before the page loaded: {stderr}")]
    Exited {
        /// How it exited.
        status: String,
        /// The end of its standard error.
        stderr: String,
    },
    /// The `DevTools` session failed.
    #[error("{0}")]
    Cdp(#[from] CdpError),
}

/// The browser's process, shared with a [`Killer`]: reaped only under its
/// lock, so a kill never reaches a PID that was given to another program.
#[derive(Debug)]
struct ProcGuard {
    pid: u32,
    reaped: Mutex<bool>,
}

/// Ends a [`LiveBrowser`] from another thread, by the PID the launcher
/// recorded (module docs). Cheap to clone.
#[derive(Debug, Clone)]
pub struct Killer(Arc<ProcGuard>);

impl Killer {
    /// The browser's PID (its process group's id too).
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.0.pid
    }

    /// SIGKILL to the browser's process group, unless the browser was
    /// already reaped. True when the signal was sent.
    pub fn kill(&self) -> bool {
        let reaped = self.0.reaped.lock().unwrap_or_else(PoisonError::into_inner);
        let send = !*reaped;
        if send {
            signal_group(self.0.pid, rustix::process::Signal::KILL);
        }
        drop(reaped);
        send
    }

    /// Whether the browser's process was reaped (it is gone).
    #[must_use]
    pub fn reaped(&self) -> bool {
        *self.0.reaped.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn signal_group(pid: u32, signal: rustix::process::Signal) {
    if let Some(pid) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, signal);
    }
}

/// How a [`LiveBrowser`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Its exit status.
    pub status: ExitStatus,
    /// The profile directory is gone.
    pub profile_removed: bool,
}

/// A running browser (module docs): its process, `DevTools` pipe and
/// profile, until [`LiveBrowser::finish`] or `Drop`.
pub struct LiveBrowser {
    child: Child,
    cdp: Option<Cdp>,
    stderr: Arc<Mutex<Vec<u8>>>,
    /// Set by the reader thread when the browser's stderr reached its end.
    stderr_done: Arc<AtomicBool>,
    clock: SharedClock,
    status: Option<ExitStatus>,
    guard: Arc<ProcGuard>,
    renderers: RendererReader,
    sandbox_settle: Duration,
    gate_wait: Duration,
    /// How often its [`Sentinel`] reads every process under it.
    watch_poll: Duration,
    /// Tests: its [`Sentinel`]'s thread fails to start.
    watcher_spawn_fails: bool,
    /// Watches its renderers from the gate's first open until it ends
    /// (`browser::census`).
    sentinel: Mutex<Option<Sentinel>>,
    profile: Option<Profile>,
    args: Vec<String>,
    executable: PathBuf,
    found_by: FoundBy,
    headless: bool,
    ended: Option<Ended>,
}

impl std::fmt::Debug for LiveBrowser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveBrowser")
            .field("pid", &self.guard.pid)
            .field("executable", &self.executable)
            .field("headless", &self.headless)
            .finish_non_exhaustive()
    }
}

fn keep_tail(tail: &Mutex<Vec<u8>>, bytes: &[u8]) {
    let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
    tail.extend_from_slice(bytes);
    if tail.len() > STDERR_TAIL {
        let cut = tail.len() - STDERR_TAIL;
        tail.drain(..cut);
    }
}

use std::os::unix::process::CommandExt as _;

fn describe(status: ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt as _;
    status.code().map_or_else(
        || {
            status
                .signal()
                .map_or_else(|| "unknown status".to_owned(), |s| format!("signal {s}"))
        },
        |c| format!("status {c}"),
    )
}

impl LiveBrowser {
    /// Starts the browser (module docs). On an error nothing runs and the
    /// profile is removed (the bool: whether that worked).
    ///
    /// # Errors
    ///
    /// [`LaunchError::Spawn`] when the flags are refused or the process
    /// cannot start.
    pub fn launch(spec: LaunchSpec) -> Result<Self, (LaunchError, bool)> {
        let LaunchSpec {
            executable,
            found_by,
            mut profile,
            proxy,
            spki_pin,
            headless,
            config_args,
            start_url,
            purpose,
            extra_env,
            clock,
        } = spec;
        let fail = |why: String| LaunchError::Spawn {
            executable: executable.display().to_string(),
            why,
        };
        let started = (|| {
            let args = launch_args(
                &profile.user_data_dir(),
                proxy,
                &spki_pin,
                headless,
                &config_args,
                start_url.as_deref(),
                purpose,
            )
            .map_err(|e| fail(e.to_string()))?;
            let pipes = cdp::pipes().map_err(|e| fail(e.to_string()))?;
            let mut command = Command::new(SHELL);
            command
                .arg("-c")
                .arg(TRAMPOLINE)
                .arg(&executable)
                .args(&args)
                .stdin(Stdio::from(pipes.child_commands))
                .stdout(Stdio::from(pipes.child_messages))
                .stderr(Stdio::piped())
                .process_group(0);
            // bn-3mc2: the browser's own standard input is its pipe; it, and
            // anything it runs, gets none of the engine's markers.
            teapot_core::child::without_engine_markers(&mut command);
            // bn-rjsa0: the shell moves the DevTools pipes to 3 and 4 after
            // this; nothing else above 2 reaches the browser.
            teapot_core::child::no_inherited_fds(&mut command);
            for (name, value) in profile.env() {
                command.env(name, value);
            }
            for (name, value) in &extra_env {
                command.env(name, value);
            }
            if headless {
                command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
            }
            let child = command.spawn().map_err(|e| fail(e.to_string()))?;
            // The child's pipe ends were moved into `command`; drop them here
            // so the browser's exit closes the pipes.
            drop(command);
            Ok((
                child,
                args,
                Cdp::new(pipes.commands, pipes.messages, clock.clone()),
            ))
        })();
        let (child, args, cdp) = match started {
            Ok(parts) => parts,
            Err(e) => return Err((e, profile.remove())),
        };
        let mut browser = Self::from_parts(child, cdp, Some(profile), clock);
        browser.args = args;
        browser.executable = executable;
        browser.found_by = found_by;
        browser.headless = headless;
        Ok(browser)
    }

    /// A browser from parts already running: `child` in a process group of
    /// its own, its `DevTools` pipe, the profile it removes. For a fake
    /// browser in tests; [`LiveBrowser::launch`] is the product's path.
    #[must_use]
    pub fn from_parts(
        mut child: Child,
        cdp: Cdp,
        profile: Option<Profile>,
        clock: SharedClock,
    ) -> Self {
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stderr_done = Arc::new(AtomicBool::new(false));
        if let Some(mut out) = child.stderr.take() {
            let tail = Arc::clone(&stderr);
            let done = Arc::clone(&stderr_done);
            let _ = std::thread::Builder::new()
                .name("teapot-browser-stderr".to_owned())
                .spawn(move || {
                    let mut buf = [0_u8; 4096];
                    while let Ok(n) = out.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        keep_tail(&tail, &buf[..n]);
                    }
                    done.store(true, Ordering::Release);
                });
        } else {
            stderr_done.store(true, Ordering::Release);
        }
        let guard = Arc::new(ProcGuard {
            pid: child.id(),
            reaped: Mutex::new(false),
        });
        Self {
            child,
            cdp: Some(cdp),
            stderr,
            stderr_done,
            clock,
            status: None,
            guard,
            renderers: RendererReader::proc(),
            sandbox_settle: sandbox::SETTLE,
            gate_wait: sandbox::GATE_WAIT,
            watch_poll: census::WATCH_POLL,
            watcher_spawn_fails: false,
            sentinel: Mutex::new(None),
            profile,
            args: Vec::new(),
            executable: PathBuf::new(),
            found_by: FoundBy::Path,
            headless: true,
            ended: None,
        }
    }

    /// Reads the renderers from the procfs at `procfs` instead of `/proc`:
    /// only for a fake browser in a test, whose renderers are written into a
    /// fake procfs.
    #[must_use]
    pub fn with_procfs(mut self, procfs: PathBuf) -> Self {
        self.renderers = RendererReader::procfs(procfs);
        self
    }

    /// Sets the settling window, and the gate's wait, for a fake browser
    /// whose procfs is controlled by a test. Production browsers retain
    /// [`sandbox::SETTLE`] and [`sandbox::GATE_WAIT`].
    #[must_use]
    pub const fn with_sandbox_settle(mut self, settle: Duration) -> Self {
        self.sandbox_settle = settle;
        self.gate_wait = settle;
        self
    }

    /// Reads the renderers, and bounds the reading, as `watch` says (a
    /// session's [`SandboxWatch`]).
    #[must_use]
    pub fn with_watch(mut self, watch: SandboxWatch) -> Self {
        self.renderers = watch.reader;
        self.sandbox_settle = watch.settle;
        self.gate_wait = watch.gate_wait;
        self.watch_poll = watch.poll;
        self.watcher_spawn_fails = watch.watcher_spawn_fails;
        self
    }

    /// The browser's PID (and process group).
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.guard.pid
    }

    /// A handle that ends the browser from another thread.
    #[must_use]
    pub fn killer(&self) -> Killer {
        Killer(Arc::clone(&self.guard))
    }

    /// The arguments it was started with.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// The executable.
    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// How it was found.
    #[must_use]
    pub const fn found_by(&self) -> FoundBy {
        self.found_by
    }

    /// The profile's root directory, while it exists.
    #[must_use]
    pub fn profile_root(&self) -> Option<&Path> {
        self.profile.as_ref().map(Profile::root)
    }

    /// The `DevTools` session, unless it was taken.
    pub const fn cdp(&mut self) -> Option<&mut Cdp> {
        self.cdp.as_mut()
    }

    /// Takes the `DevTools` session (for the crawl driver, which then owns
    /// closing it).
    pub const fn take_cdp(&mut self) -> Option<Cdp> {
        self.cdp.take()
    }

    /// What the browser wrote last. Once the browser has exited, this waits
    /// (bounded: something it started may still hold the pipe) for the
    /// reader to reach the end, so that its last words are not missed.
    #[must_use]
    pub fn stderr_text(&self) -> String {
        if self.status.is_some() {
            let until = self.clock.monotonic() + STDERR_DRAIN;
            while !self.stderr_done.load(Ordering::Acquire) && self.clock.monotonic() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let tail = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&tail).trim().to_owned()
    }

    /// Its exit status, once it has exited (reaped under the guard's lock).
    pub fn exited(&mut self) -> Option<ExitStatus> {
        if self.status.is_none() {
            let mut reaped = self
                .guard
                .reaped
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.status = self.child.try_wait().ok().flatten();
            if self.status.is_some() {
                *reaped = true;
            }
        }
        self.status
    }

    fn wait_for(&mut self, grace: Duration) -> Option<ExitStatus> {
        let until = self.clock.monotonic() + grace;
        loop {
            if let Some(status) = self.exited() {
                return Some(status);
            }
            if self.clock.monotonic() >= until {
                return None;
            }
            std::thread::sleep(POLL);
        }
    }

    /// Reads the renderers' seccomp modes, again and again for up to
    /// [`sandbox::SETTLE`] by default while one has no filter (and, with
    /// `need_one`, while none is visible). The report when it held;
    /// [`LaunchError::SandboxOff`] otherwise.
    ///
    /// # Errors
    ///
    /// [`LaunchError::SandboxOff`].
    pub fn sandbox_must_hold(&self, need_one: bool) -> Result<SandboxReport, LaunchError> {
        self.settle(need_one, self.sandbox_settle)
    }

    fn settle(&self, need_one: bool, bound: Duration) -> Result<SandboxReport, LaunchError> {
        let settled = sandbox::settle(
            &self.renderers,
            self.pid(),
            need_one,
            bound,
            &*self.clock,
            &mut std::thread::sleep,
        );
        if settled.passed {
            Ok(settled.report)
        } else {
            Err(LaunchError::SandboxOff {
                report: settled.report,
                waited: settled.waited,
            })
        }
    }

    /// The one sandbox gate (module docs, "The sandbox gate"): every launch
    /// path calls it on the blank page, before it asks for any page. Closes
    /// `gate`, then reads the renderers for up to [`sandbox::GATE_WAIT`]
    /// until at least one shows and every one runs seccomp mode 2; then
    /// logs them and opens `gate`. The caller ends the browser on an error.
    ///
    /// # Errors
    ///
    /// [`LaunchError::SandboxOff`]: no renderer showed, or one stayed
    /// without its filter; `gate` stays closed.
    pub fn pass_sandbox_gate(&self, gate: &SandboxGate) -> Result<SandboxReport, LaunchError> {
        let old = self.lock_sentinel().take();
        if let Some(mut old) = old {
            old.stop();
        }
        gate.close_for(&CloseCause::Recheck);
        let verified = self.settle(true, self.gate_wait).and_then(|report| {
            // The census reads every process once before the gate opens;
            // a renderer started since the reading above settles first.
            let census = Arc::new(RendererCensus::new(self.renderers.clone(), self.pid()));
            if Census::holds(&*census, true) {
                return Ok((report, census));
            }
            let report = self.settle(false, self.sandbox_settle)?;
            if Census::holds(&*census, true) {
                Ok((report, census))
            } else {
                Err(LaunchError::SandboxOff {
                    report: self.renderers(),
                    waited: self.sandbox_settle,
                })
            }
        });
        // The watcher and the census are on the gate before it opens, and
        // the watcher's first reading has held: no gated byte moves unasked
        // or unwatched (th-c9r3rj).
        let watched = verified.and_then(|(report, census)| {
            Sentinel::start(
                census,
                gate.clone(),
                self.sandbox_settle,
                self.clock.clone(),
                self.watch_poll,
                self.watcher_spawn_fails,
            )
            .map(|sentinel| (report, sentinel))
            .map_err(|why| LaunchError::SandboxUnwatched { why })
        });
        match watched {
            Ok((report, sentinel)) => {
                let pids: Vec<u32> = report.renderers.iter().map(|r| r.pid).collect();
                tracing::info!(
                    pid = self.pid(),
                    renderers = ?pids,
                    "browser sandbox verified (every renderer under seccomp mode 2); its listener now lets target traffic through"
                );
                gate.open();
                *self.lock_sentinel() = Some(sentinel);
                Ok(report)
            }
            Err(error) => {
                tracing::warn!(pid = self.pid(), %error, "browser sandbox not verified; no page is loaded and the browser is ended");
                Err(error)
            }
        }
    }

    fn lock_sentinel(&self) -> std::sync::MutexGuard<'_, Option<Sentinel>> {
        self.sentinel.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the renderers again once the gate is open (module docs, "The
    /// sandbox gate"), the second line behind the browser's [`Sentinel`]:
    /// a renderer without its filter (or, with `need_one`, no renderer at
    /// all) closes `gate` first; then it is re-read, with the gate closed,
    /// for up to [`sandbox::SETTLE`]. When every renderer is then verified
    /// the gate opens in a new generation.
    ///
    /// # Errors
    ///
    /// [`LaunchError::SandboxOff`], with `gate` closed: the caller ends the
    /// browser.
    pub fn recheck_sandbox(
        &self,
        gate: &SandboxGate,
        need_one: bool,
    ) -> Result<SandboxReport, LaunchError> {
        let sentinel = self.lock_sentinel();
        let checked = sentinel.as_ref().map_or_else(
            || {
                // No gate passed yet: the same order, without a watcher.
                let first = self.renderers();
                if sandbox::any_unsandboxed(&first.renderers)
                    || (need_one && first.renderers.is_empty())
                {
                    gate.close_for(&CloseCause::Unverified(first.detail));
                    self.sandbox_must_hold(need_one)
                } else {
                    Ok(first)
                }
            },
            |sentinel| {
                sentinel
                    .recheck(need_one)
                    .map_err(|failed| LaunchError::SandboxOff {
                        report: failed.report,
                        waited: failed.waited,
                    })
            },
        );
        drop(sentinel);
        checked.inspect_err(|error| {
            gate.close_for(&CloseCause::Unverified(error.to_string()));
            tracing::warn!(pid = self.pid(), %error, "a browser renderer runs without the sandbox; the gate is closed and the browser is ended");
        })
    }

    /// The error when the browser's [`Sentinel`] found a renderer that
    /// stayed without its filter: the gate is closed and the browser is to
    /// be ended.
    #[must_use]
    pub fn sandbox_failure(&self) -> Option<LaunchError> {
        self.lock_sentinel()
            .as_ref()
            .and_then(Sentinel::failed)
            .map(|failed| LaunchError::SandboxOff {
                report: failed.report,
                waited: failed.waited,
            })
    }

    /// The renderers now, from the reader it uses.
    #[must_use]
    pub fn renderers(&self) -> SandboxReport {
        sandbox::report(self.renderers.read(self.pid()))
    }

    /// Ends the browser: `Browser.close` (when the pipe is still ours),
    /// then SIGTERM, then SIGKILL; then SIGKILL to whatever is left of its
    /// process group (crashpad). Runs once; later calls give the same
    /// status.
    pub fn end(&mut self) -> ExitStatus {
        if let Some(ended) = self.ended {
            return ended.status;
        }
        // The watcher first: it closes the gate and stops reading.
        let sentinel = self.lock_sentinel().take();
        if let Some(mut sentinel) = sentinel {
            sentinel.stop();
        }
        let status = self.exited().or_else(|| {
            if let Some(cdp) = self.cdp.as_mut() {
                cdp.close_browser();
            }
            self.wait_for(CLOSE_GRACE).or_else(|| {
                self.signal_unreaped(rustix::process::Signal::TERM);
                self.wait_for(CLOSE_GRACE)
            })
        });
        let status = status.unwrap_or_else(|| {
            let mut reaped = self
                .guard
                .reaped
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            signal_group(self.guard.pid, rustix::process::Signal::KILL);
            let _ = self.child.kill();
            let status = self.child.wait().unwrap_or_else(|_| {
                use std::os::unix::process::ExitStatusExt as _;
                ExitStatus::from_raw(9)
            });
            *reaped = true;
            status
        });
        self.status = Some(status);
        // The group outlives its leader while a member lives (crashpad);
        // its id is not reused meanwhile.
        signal_group(self.guard.pid, rustix::process::Signal::KILL);
        self.cdp = None;
        status
    }

    fn signal_unreaped(&self, signal: rustix::process::Signal) {
        let reaped = self
            .guard
            .reaped
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !*reaped {
            signal_group(self.guard.pid, signal);
        }
    }

    /// Ends the browser and removes its profile (module docs).
    pub fn finish(&mut self) -> Ended {
        if let Some(ended) = self.ended {
            return ended;
        }
        let status = self.end();
        let profile_removed = self.profile.as_mut().is_none_or(Profile::remove);
        let ended = Ended {
            status,
            profile_removed,
        };
        tracing::info!(pid = self.guard.pid, status = %describe(status), profile_removed, "browser ended");
        self.ended = Some(ended);
        ended
    }

    /// The error for a browser that stopped answering: its sandbox could not
    /// start, it exited, or the session failed.
    pub fn failure(&mut self, error: CdpError) -> LaunchError {
        // Give a dying browser a moment to finish its message and exit.
        let status = self.wait_for(Duration::from_millis(500));
        let stderr = self.stderr_text();
        if sandbox::sandbox_refused(&stderr) {
            return LaunchError::SandboxUnavailable { stderr };
        }
        status.map_or(LaunchError::Cdp(error), |status| LaunchError::Exited {
            status: describe(status),
            stderr,
        })
    }
}

impl Drop for LiveBrowser {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// What a session needs.
#[derive(Debug)]
pub struct SessionSpec {
    /// The browser to launch.
    pub launch: LaunchSpec,
    /// The page to load headless.
    pub url: Option<String>,
    /// How long a headless page may take.
    pub timeout: Duration,
    /// Private, short-lived proxy capability for a `teapot browser`
    /// listener. Crawl and doctor browsers have none.
    pub capture_capability: Option<Secret>,
    /// Keep a successful headless navigation alive until cancellation. Job
    /// clearance solves need the page's asynchronous challenge JavaScript;
    /// ordinary one-shot browser commands stop after the first load.
    pub keep_open: bool,
    /// The gate the browser's proxy listener holds (module docs, "The
    /// sandbox gate"): the session opens it only once the sandbox is
    /// verified, and closes it when the browser ends.
    pub gate: SandboxGate,
    /// How the renderers are read: [`SandboxWatch::default`] in the product.
    pub watch: SandboxWatch,
}

/// How a session reads its browser's renderers and how long it waits.
/// `/proc`, [`sandbox::SETTLE`] and [`sandbox::GATE_WAIT`] in the product;
/// a test gives a fake reader and short bounds.
#[derive(Debug, Clone)]
pub struct SandboxWatch {
    /// Reads the renderers under the browser's PID.
    pub reader: RendererReader,
    /// How long a renderer without its filter is re-read.
    pub settle: Duration,
    /// How long the gate waits for the first renderer.
    pub gate_wait: Duration,
    /// How often the browser's [`Sentinel`] reads every process under it.
    pub poll: Duration,
    /// Tests only: the [`Sentinel`]'s thread fails to start.
    #[doc(hidden)]
    pub watcher_spawn_fails: bool,
}

impl Default for SandboxWatch {
    fn default() -> Self {
        Self {
            reader: RendererReader::proc(),
            settle: sandbox::SETTLE,
            gate_wait: sandbox::GATE_WAIT,
            poll: census::WATCH_POLL,
            watcher_spawn_fails: false,
        }
    }
}

/// What the session thread reports.
#[derive(Debug)]
pub enum SessionEvent {
    /// The browser runs.
    Launched(BrowserLaunched),
    /// It has ended and its profile is removed (or could not be).
    Done(Box<Result<BrowserClosed, (LaunchError, bool)>>),
}

/// A browser session on its own thread.
#[derive(Debug)]
pub struct Session {
    events: Receiver<SessionEvent>,
    killer: Receiver<Killer>,
    cancel: Arc<AtomicBool>,
    done: bool,
    thread: Option<JoinHandle<()>>,
}

impl Session {
    /// Starts the browser on a new thread.
    #[must_use]
    pub fn start(spec: SessionSpec) -> Self {
        let (tx, events) = mpsc::channel();
        let (killer_tx, killer) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("teapot-browser".to_owned())
            .spawn(move || run(spec, &tx, &killer_tx, &flag))
            .map_err(|e| tracing::error!(error = %e, "cannot start the browser thread"))
            .ok();
        Self {
            events,
            killer,
            cancel,
            done: thread.is_none(),
            thread,
        }
    }

    /// The next event, if one is ready. `None` also once the thread is gone.
    pub fn try_next(&mut self) -> Option<SessionEvent> {
        match self.events.try_recv() {
            Ok(event) => {
                if matches!(event, SessionEvent::Done(_)) {
                    self.done = true;
                }
                Some(event)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.done = true;
                None
            }
        }
    }

    /// Whether the thread is gone without reporting (a bug, or no thread).
    #[must_use]
    pub fn vanished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished) && !self.done
    }

    /// Blocks until the session is done (doctor, tests).
    #[must_use]
    pub fn wait(mut self) -> Vec<SessionEvent> {
        let mut out = Vec::new();
        while let Ok(event) = self.events.recv() {
            let last = matches!(event, SessionEvent::Done(_));
            out.push(event);
            if last {
                self.done = true;
                break;
            }
        }
        out
    }

    /// Cancel an active session, kill its browser process group, and wait
    /// until the worker has reaped it and removed the throwaway profile.
    /// This is the stop path for short-lived job browsers: it never leaves
    /// Chromium detached behind a bounded `Drop` wait.
    pub fn terminate_and_wait(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        let killer = match self.killer.try_recv() {
            Ok(killer) => Some(killer),
            Err(TryRecvError::Empty) if !self.done => self.killer.recv_timeout(DROP_WAIT).ok(),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        };
        if let Some(killer) = &killer {
            let _ = killer.kill();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        while let Ok(event) = self.events.try_recv() {
            if matches!(event, SessionEvent::Done(_)) {
                self.done = true;
            }
        }
        self.done = true;
        debug_assert!(killer.as_ref().is_none_or(Killer::reaped));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

fn exit_parts(status: ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt as _;
    (status.code(), status.signal())
}

struct Watched {
    page: Option<PageLoad>,
    sandbox: SandboxReport,
    ended_by: &'static str,
}

fn headless(
    url: Option<&str>,
    timeout: Duration,
    capture_capability: Option<&Secret>,
    browser: &mut LiveBrowser,
    gate: &SandboxGate,
) -> Result<Watched, LaunchError> {
    let url = url.unwrap_or("about:blank");
    let Some(cdp) = browser.cdp() else {
        return Err(LaunchError::Cdp(CdpError::Closed));
    };
    // The blank tab first: its renderer is checked before the browser is
    // asked for the page, so a browser without its sandbox never gets a
    // navigation from teapot (bn-1nz3, bn-3a3c).
    let session = match cdp::open_page(cdp, timeout) {
        Ok(session) => session,
        Err(e) => return Err(browser.failure(e)),
    };
    if let Some(value) = capture_capability
        && let Err(e) = cdp::set_capture_capability(cdp, &session, value.expose_secret(), timeout)
    {
        return Err(browser.failure(e));
    }
    if let Some(value) = capture_capability
        && let Err(e) = cdp.enable_capture_for_new_targets(value.expose_secret(), timeout)
    {
        return Err(browser.failure(e));
    }
    browser.pass_sandbox_gate(gate)?;
    let Some(cdp) = browser.cdp() else {
        return Err(LaunchError::Cdp(CdpError::Closed));
    };
    let page = match cdp::navigate_page(cdp, &session, url, timeout) {
        Ok(page) => page,
        Err(e) => return Err(browser.failure(e)),
    };
    // Whatever the page started (more renderers) is read as well.
    let report = browser.recheck_sandbox(gate, false)?;
    Ok(Watched {
        page: Some(page),
        sandbox: report,
        ended_by: "teapot",
    })
}

fn headed(
    url: Option<&str>,
    timeout: Duration,
    capture_capability: Option<&Secret>,
    browser: &mut LiveBrowser,
    gate: &SandboxGate,
    cancel: &AtomicBool,
) -> Result<Watched, LaunchError> {
    // The initial `about:blank` window, attached in every case: its
    // renderer passes the gate before teapot navigates it, and before the
    // listener lets anything the person asks for through (bn-3a3c).
    let Some(cdp) = browser.cdp() else {
        return Err(LaunchError::Cdp(CdpError::Closed));
    };
    let session = match cdp::attach_initial_page(cdp, timeout) {
        Ok(session) => session,
        Err(e) => return Err(browser.failure(e)),
    };
    if let Some(value) = capture_capability
        && let Err(e) = cdp::set_capture_capability(cdp, &session, value.expose_secret(), timeout)
    {
        return Err(browser.failure(e));
    }
    if let Some(value) = capture_capability
        && let Err(e) = cdp.enable_capture_for_new_targets(value.expose_secret(), timeout)
    {
        return Err(browser.failure(e));
    }
    let report = browser.pass_sandbox_gate(gate)?;
    if let Some(url) = url {
        let Some(cdp) = browser.cdp() else {
            return Err(LaunchError::Cdp(CdpError::Closed));
        };
        if let Err(e) = cdp::navigate_page(cdp, &session, url, timeout) {
            return Err(browser.failure(e));
        }
    }
    watch_until_end(
        Watched {
            page: None,
            sandbox: report,
            ended_by: "browser",
        },
        browser,
        gate,
        cancel,
    )
}

/// Waits for a gated browser to exit or the session to be cancelled,
/// serving its `DevTools` events (a paused new target gets the capture
/// capability) and reading its renderers every [`WATCH`].
fn watch_until_end(
    mut watched: Watched,
    browser: &mut LiveBrowser,
    gate: &SandboxGate,
    cancel: &AtomicBool,
) -> Result<Watched, LaunchError> {
    let mut last_read = browser.clock.monotonic();
    loop {
        if let Some(status) = browser.exited() {
            let stderr = browser.stderr_text();
            if !status.success() && sandbox::sandbox_refused(&stderr) {
                return Err(LaunchError::SandboxUnavailable { stderr });
            }
            watched.ended_by = "browser";
            return Ok(watched);
        }
        if cancel.load(Ordering::SeqCst) {
            watched.ended_by = "cancelled";
            return Ok(watched);
        }
        if let Some(error) = browser.sandbox_failure() {
            gate.close_for(&CloseCause::Unverified(error.to_string()));
            return Err(error);
        }
        // Auto-attached pages start paused: servicing `DevTools` gives each
        // new target the private capture header before it is resumed. The
        // other events are dropped, so none pile up.
        let mut lost = None;
        if let Some(cdp) = browser.cdp() {
            for _ in 0..DRAIN {
                match cdp.next_message(Duration::from_millis(1)) {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(error) => {
                        lost = Some(error);
                        break;
                    }
                }
            }
        }
        if let Some(error) = lost {
            // The person closed the browser: its pipe closes as it exits,
            // which the top of the loop reports.
            if browser.wait_for(Duration::from_millis(500)).is_some() {
                continue;
            }
            return Err(browser.failure(error));
        }
        let now = browser.clock.monotonic();
        if now.saturating_sub(last_read) >= WATCH {
            last_read = now;
            // The second line behind the watcher: a reading without the
            // filter closes the gate before it is read again.
            let seen = browser.recheck_sandbox(gate, false)?;
            if !seen.renderers.is_empty() {
                watched.sandbox = seen;
            }
        }
        std::thread::sleep(POLL);
    }
}

/// The session thread.
fn run(
    spec: SessionSpec,
    tx: &Sender<SessionEvent>,
    killer_tx: &Sender<Killer>,
    cancel: &AtomicBool,
) {
    let SessionSpec {
        launch,
        url,
        timeout,
        capture_capability,
        keep_open,
        gate,
        watch,
    } = spec;
    // Closed until this session's browser passes it.
    gate.close_for(&CloseCause::Ended);
    let headless_run = launch.headless;
    let proxy = flags::proxy_url(launch.proxy);
    let spki_pin = launch.spki_pin.clone();
    let profile = launch.profile.root().display().to_string();
    let mut browser = match LiveBrowser::launch(launch) {
        Ok(browser) => browser.with_watch(watch),
        Err(failed) => {
            let _ = tx.send(SessionEvent::Done(Box::new(Err(failed))));
            return;
        }
    };
    let _ = killer_tx.send(browser.killer());
    let launched = BrowserLaunched {
        pid: browser.pid(),
        executable: browser.executable().display().to_string(),
        found_by: browser.found_by().as_str().to_owned(),
        profile,
        proxy,
        spki_pin,
        headless: headless_run,
        args: browser.args().to_vec(),
        clearance_capture_window_seconds: capture_capability
            .as_ref()
            .map(|_| crate::clearance::capture::CAPABILITY_LIFETIME.as_secs()),
        clearance_capture_rearm: capture_capability
            .as_ref()
            .map(|_| crate::clearance::capture::REARM_INSTRUCTION.to_owned()),
    };
    tracing::info!(pid = launched.pid, executable = %launched.executable, headless = headless_run, "browser launched");
    let _ = tx.send(SessionEvent::Launched(launched.clone()));
    let watched = if headless_run {
        headless(
            url.as_deref(),
            timeout,
            capture_capability.as_ref(),
            &mut browser,
            &gate,
        )
        .and_then(|watched| {
            if keep_open {
                watch_until_end(watched, &mut browser, &gate, cancel)
            } else {
                Ok(watched)
            }
        })
    } else {
        headed(
            url.as_deref(),
            timeout,
            capture_capability.as_ref(),
            &mut browser,
            &gate,
            cancel,
        )
    };
    gate.close_for(&CloseCause::Ended);
    let ended = browser.finish();
    drop(browser);
    let removed = ended.profile_removed;
    let result = watched.map(|w| {
        let (exit_code, signal) = exit_parts(ended.status);
        BrowserClosed {
            launched,
            exit_code,
            signal,
            ended_by: w.ended_by.to_owned(),
            page: w.page,
            sandbox: w.sandbox,
            profile_removed: removed,
            engine_started: false,
            refused_own_traffic: 0,
            refused_unknown_hosts: Vec::new(),
        }
    });
    let _ = tx.send(SessionEvent::Done(Box::new(
        result.map_err(|e| (e, removed)),
    )));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_crawl_flags_are_the_browse_flags_plus_the_fixed_crawl_switches() {
        let proxy = SocketAddr::from(([127, 0, 0, 1], 9));
        let profile = Path::new("/cache/p/profile");
        let browse =
            launch_args(profile, proxy, "PIN", true, &[], None, Purpose::Browse).expect("browse");
        let crawl =
            launch_args(profile, proxy, "PIN", true, &[], None, Purpose::Crawl).expect("crawl");
        assert_eq!(crawl.len(), browse.len() + CRAWL_ARGS.len());
        assert_eq!(crawl.last().map(String::as_str), Some("about:blank"));
        for arg in CRAWL_ARGS {
            assert!(crawl.iter().any(|a| a == arg), "{arg}");
        }
        // A sandbox switch from browser.args is refused, never passed.
        for bad in teapot_store::config::browser::SANDBOX_OFF {
            let refused = launch_args(
                profile,
                proxy,
                "PIN",
                true,
                &[(*bad).to_owned()],
                None,
                Purpose::Crawl,
            );
            assert!(
                matches!(refused, Err(FlagError::SandboxOff(_))),
                "{bad}: {refused:?}"
            );
        }
    }
}
