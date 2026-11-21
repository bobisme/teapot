//! Start a browser, watch it, end it, remove its profile.
//!
//! One [`Session`] per browser, on its own plain thread (the CDP pipe and
//! the child process block). The thread:
//!
//! 1. starts the browser through a `/bin/sh` trampoline that moves the two
//!    pipe ends from its standard input and output to fds 3 and 4, where
//!    `--remote-debugging-pipe` expects them (`exec "$0" "$@" 3<&0 4>&1
//!    0</dev/null 1>&2`), in a process group of its own, with the profile's
//!    `HOME` and XDG variables, and `DISPLAY`/`WAYLAND_DISPLAY` cleared when
//!    headless;
//! 2. reports it as launched;
//! 3. headless: opens a blank tab over CDP, reads the renderers' seccomp
//!    mode, and only then navigates to the page, reads the mode again, and
//!    closes the browser. Headed: waits for the browser to exit, reading the
//!    renderers' seccomp mode once one appears;
//! 4. ends the browser if it still runs (`Browser.close`, then SIGTERM, then
//!    SIGKILL to its process group) and removes the profile;
//! 5. reports the result.
//!
//! A renderer without the seccomp filter is read again for a few seconds (it
//! may be between its start and its filter); one that still has none ends the
//! browser with [`LaunchError::SandboxOff`]; a browser that says its sandbox cannot start
//! is [`LaunchError::SandboxUnavailable`]. Neither is retried any other way.
//!
//! Dropping the [`Session`] (the command was cancelled: its client went
//! away, or the engine is stopping) ends the browser and waits, bounded,
//! for the thread to remove the profile.
//!
//! Owner: bn-1a5.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use teapot_api::commands::browser::{BrowserClosed, BrowserLaunched, PageLoad, SandboxReport};

use super::cdp::{self, Cdp, CdpError};
use super::discover::FoundBy;
use super::profile::Profile;
use super::sandbox;
use crate::clock::SharedClock;

/// Moves the pipe ends to fds 3 and 4 and execs the browser.
pub const TRAMPOLINE: &str = r#"exec "$0" "$@" 3<&0 4>&1 0</dev/null 1>&2"#;

/// The shell that runs [`TRAMPOLINE`].
pub const SHELL: &str = "/bin/sh";

/// How much of the browser's standard error is kept for error reports.
pub const STDERR_TAIL: usize = 16 * 1024;

/// How often the thread looks at the browser.
const POLL: Duration = Duration::from_millis(50);
/// How long an exited browser's stderr is waited for.
const STDERR_DRAIN: Duration = Duration::from_secs(2);

/// How long a headed browser's renderers are looked for.
const SANDBOX_LOOK: Duration = Duration::from_secs(30);

/// How long `Browser.close` and SIGTERM each get before the next step.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// How long a dropped session waits for its thread to clean up.
const DROP_WAIT: Duration = Duration::from_secs(20);

/// What a session needs.
#[derive(Debug)]
pub struct SessionSpec {
    /// The browser.
    pub executable: PathBuf,
    /// How it was found.
    pub found_by: FoundBy,
    /// Its arguments (`flags::chromium_args`).
    pub args: Vec<String>,
    /// Its throwaway profile; the session removes it.
    pub profile: Profile,
    /// Headless.
    pub headless: bool,
    /// The page to load headless.
    pub url: Option<String>,
    /// How long a headless page may take.
    pub timeout: Duration,
    /// The proxy URL, for the report.
    pub proxy: String,
    /// The CA pin, for the report.
    pub spki_pin: String,
    /// Extra variables for the child (headed: `XAUTHORITY` from the real
    /// home, which the profile's `HOME` would hide).
    pub extra_env: Vec<(String, PathBuf)>,
    /// The engine's clock, for deadlines.
    pub clock: SharedClock,
}

/// Why a browser session failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaunchError {
    /// The process could not be started.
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
    /// again for [`sandbox::SETTLE`]; the browser was ended.
    #[error("a renderer still ran without the sandbox's seccomp filter after {:.1} s of re-reading; the browser was ended: {}", waited.as_secs_f64(), report.detail)]
    SandboxOff {
        /// The last reading.
        report: SandboxReport,
        /// How long the renderer was re-read.
        waited: Duration,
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
    cancel: Arc<AtomicBool>,
    done: bool,
    thread: Option<JoinHandle<()>>,
}

impl Session {
    /// Starts the browser on a new thread.
    #[must_use]
    pub fn start(spec: SessionSpec) -> Self {
        let (tx, events) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("teapot-browser".to_owned())
            .spawn(move || run(spec, &tx, &flag))
            .map_err(|e| tracing::error!(error = %e, "cannot start the browser thread"))
            .ok();
        Self {
            events,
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
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if self.done {
            return;
        }
        // Bounded: the thread ends the browser within its grace periods.
        loop {
            match self.events.recv_timeout(DROP_WAIT) {
                Ok(SessionEvent::Done(_)) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(SessionEvent::Launched(_)) => {}
                Err(RecvTimeoutError::Timeout) => {
                    tracing::warn!("the browser thread did not finish in time");
                    break;
                }
            }
        }
        if let Some(thread) = self.thread.take()
            && thread.is_finished()
        {
            let _ = thread.join();
        }
    }
}

/// The running browser.
struct Running {
    child: Child,
    cdp: Cdp,
    stderr: Arc<Mutex<Vec<u8>>>,
    /// Set by the reader thread when the browser's stderr reached its end.
    stderr_done: Arc<AtomicBool>,
    clock: SharedClock,
    status: Option<ExitStatus>,
}

fn keep_tail(tail: &Mutex<Vec<u8>>, bytes: &[u8]) {
    let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
    tail.extend_from_slice(bytes);
    if tail.len() > STDERR_TAIL {
        let cut = tail.len() - STDERR_TAIL;
        tail.drain(..cut);
    }
}

fn spawn(spec: &SessionSpec) -> Result<Running, LaunchError> {
    let fail = |why: String| LaunchError::Spawn {
        executable: spec.executable.display().to_string(),
        why,
    };
    let pipes = cdp::pipes().map_err(|e| fail(e.to_string()))?;
    let mut command = Command::new(SHELL);
    command
        .arg("-c")
        .arg(TRAMPOLINE)
        .arg(&spec.executable)
        .args(&spec.args)
        .stdin(Stdio::from(pipes.child_commands))
        .stdout(Stdio::from(pipes.child_messages))
        .stderr(Stdio::piped())
        .process_group(0);
    for (name, value) in spec.profile.env() {
        command.env(name, value);
    }
    for (name, value) in &spec.extra_env {
        command.env(name, value);
    }
    if spec.headless {
        command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
    }
    let mut child = command.spawn().map_err(|e| fail(e.to_string()))?;
    // The child's pipe ends were moved into `command`; drop them here so
    // the browser's exit closes the pipes.
    drop(command);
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
    Ok(Running {
        child,
        cdp: Cdp::new(pipes.commands, pipes.messages, spec.clock.clone()),
        stderr,
        stderr_done,
        clock: spec.clock.clone(),
        status: None,
    })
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

impl Running {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// What the browser wrote last. Once the browser has exited, this waits
    /// (bounded: something it started may still hold the pipe) for the
    /// reader to reach the end, so that its last words are not missed.
    fn stderr_text(&self) -> String {
        if self.status.is_some() {
            let until = self.clock.monotonic() + STDERR_DRAIN;
            while !self.stderr_done.load(Ordering::Acquire) && self.clock.monotonic() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let tail = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&tail).trim().to_owned()
    }

    fn exited(&mut self) -> Option<ExitStatus> {
        if self.status.is_none() {
            self.status = self.child.try_wait().ok().flatten();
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
    /// [`sandbox::SETTLE`] while one has no filter. The report when none is
    /// left without it; [`LaunchError::SandboxOff`] otherwise. With no
    /// renderer visible it passes (nothing is known to be off).
    fn sandbox_must_hold(&self) -> Result<SandboxReport, LaunchError> {
        let settled = sandbox::settle(
            std::path::Path::new("/proc"),
            self.pid(),
            false,
            sandbox::SETTLE,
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

    fn signal_group(&self, signal: rustix::process::Signal) {
        if let Some(pid) = i32::try_from(self.pid())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, signal);
        }
    }

    /// Ends the browser: `Browser.close`, then SIGTERM, then SIGKILL; then
    /// SIGKILL to whatever is left of its process group (crashpad).
    fn end(&mut self) -> ExitStatus {
        let status = self.exited().or_else(|| {
            self.cdp.close_browser();
            self.wait_for(CLOSE_GRACE).or_else(|| {
                self.signal_group(rustix::process::Signal::TERM);
                self.wait_for(CLOSE_GRACE)
            })
        });
        let status = status.unwrap_or_else(|| {
            self.signal_group(rustix::process::Signal::KILL);
            let _ = self.child.kill();
            self.child.wait().unwrap_or_else(|_| {
                use std::os::unix::process::ExitStatusExt as _;
                ExitStatus::from_raw(9)
            })
        });
        self.status = Some(status);
        self.signal_group(rustix::process::Signal::KILL);
        status
    }

    /// The error for a browser that stopped answering: its sandbox could not
    /// start, it exited, or the session failed.
    fn failure(&mut self, error: CdpError) -> LaunchError {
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

fn exit_parts(status: ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt as _;
    (status.code(), status.signal())
}

struct Watched {
    page: Option<PageLoad>,
    sandbox: SandboxReport,
    ended_by: &'static str,
}

fn headless(spec: &SessionSpec, running: &mut Running) -> Result<Watched, LaunchError> {
    let url = spec.url.as_deref().unwrap_or("about:blank");
    // The blank tab first: its renderer is checked before the browser is
    // asked for the page, so a browser without its sandbox never gets a
    // navigation from teapot (bn-1nz3).
    let session = match cdp::open_page(&mut running.cdp, spec.timeout) {
        Ok(session) => session,
        Err(e) => return Err(running.failure(e)),
    };
    running.sandbox_must_hold()?;
    let page = match cdp::navigate_page(&mut running.cdp, &session, url, spec.timeout) {
        Ok(page) => page,
        Err(e) => return Err(running.failure(e)),
    };
    // Whatever the page started (more renderers) is read as well.
    let report = running.sandbox_must_hold()?;
    Ok(Watched {
        page: Some(page),
        sandbox: report,
        ended_by: "teapot",
    })
}

fn headed(running: &mut Running, cancel: &AtomicBool) -> Result<Watched, LaunchError> {
    let began = running.clock.monotonic();
    let mut report = sandbox::report(Vec::new());
    let mut looking = true;
    loop {
        if let Some(status) = running.exited() {
            let stderr = running.stderr_text();
            if !status.success() && sandbox::sandbox_refused(&stderr) {
                return Err(LaunchError::SandboxUnavailable { stderr });
            }
            return Ok(Watched {
                page: None,
                sandbox: report,
                ended_by: "browser",
            });
        }
        if cancel.load(Ordering::SeqCst) {
            return Ok(Watched {
                page: None,
                sandbox: report,
                ended_by: "cancelled",
            });
        }
        if looking {
            let seen = sandbox::renderers(running.pid());
            if !seen.is_empty() {
                report = sandbox::report(seen);
                if sandbox::any_unsandboxed(&report.renderers) {
                    report = running.sandbox_must_hold()?;
                }
                looking = !report.verified;
            }
            if running.clock.monotonic().saturating_sub(began) >= SANDBOX_LOOK {
                looking = false;
            }
        }
        std::thread::sleep(POLL);
    }
}

/// The session thread.
fn run(mut spec: SessionSpec, tx: &Sender<SessionEvent>, cancel: &AtomicBool) {
    let launched_at = |pid: u32, spec: &SessionSpec| BrowserLaunched {
        pid,
        executable: spec.executable.display().to_string(),
        found_by: spec.found_by.as_str().to_owned(),
        profile: spec.profile.root().display().to_string(),
        proxy: spec.proxy.clone(),
        spki_pin: spec.spki_pin.clone(),
        headless: spec.headless,
        args: spec.args.clone(),
    };
    let mut running = match spawn(&spec) {
        Ok(r) => r,
        Err(e) => {
            let removed = spec.profile.remove();
            let _ = tx.send(SessionEvent::Done(Box::new(Err((e, removed)))));
            return;
        }
    };
    let launched = launched_at(running.pid(), &spec);
    tracing::info!(pid = launched.pid, executable = %launched.executable, headless = spec.headless, "browser launched");
    let _ = tx.send(SessionEvent::Launched(launched.clone()));
    let watched = if spec.headless {
        headless(&spec, &mut running)
    } else {
        headed(&mut running, cancel)
    };
    let status = running.end();
    drop(running);
    let removed = spec.profile.remove();
    tracing::info!(status = %describe(status), profile_removed = removed, "browser ended");
    let result = watched.map(|w| {
        let (exit_code, signal) = exit_parts(status);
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
        }
    });
    let _ = tx.send(SessionEvent::Done(Box::new(
        result.map_err(|e| (e, removed)),
    )));
}
