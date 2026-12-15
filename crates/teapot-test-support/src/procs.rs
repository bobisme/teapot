//! Waiting for a process that is not the test's child (bn-7v4mk).
//!
//! A test that stops a product and then asserts on what the product held (a
//! lock, a socket, a file) must wait for the holder's exit, not for the holder
//! to vanish from a scan of `/proc/*/cmdline`.
//!
//! The scan is wrong for this on Linux. A process that is ending gives up its
//! address space first (`/proc/PID/cmdline` then reads empty) and closes its
//! files after that. For that window the process still holds its locks, but a
//! scan for command lines that name the test's directory no longer sees it.
//! Under load the window is long enough to hit: the wrapper of an enforced
//! engine held the engine's log lock after the scan said nothing was left,
//! and `lock_is_held` failed with "the lock outlived the engine".
//!
//! The rule: note the pids of the holders while they run, and after the stop
//! call [`wait_gone`] on each, then assert. [`wait_gone`] returns when the
//! process has exited, and by then the kernel has closed its files and
//! dropped its locks. It waits on a pidfd, so it is an event and not a poll,
//! and it works for a process that is not the caller's child (the wrapper is
//! the launcher's child, and init reaps it).
//!
//! # The scan for a test's processes (bn-e09fy)
//!
//! A CLI test starts an engine, a launcher, a browser: processes that are not
//! its children, and each names the test's scratch directory on its command
//! line. [`mentioning`] is the one scan for them, [`kill_mentioning`] ends
//! them after a failed assertion, and [`wait_none_left`] is the wait for them
//! to end.
//!
//! The mechanism of [`wait_none_left`]: it scans, takes the pids the scan
//! saw (their command lines were known), and waits on each with
//! [`wait_gone`], an event, then scans again for what those started. It
//! never takes "the scan came up empty" as proof that a process is gone while
//! the process may still be ending. There is no poll and no sleep.
//!
//! What it cannot see: a process that already reads an empty command line
//! (ending, or a zombie) when the first scan runs. Its pid was never known,
//! so the helper cannot wait on it. A test that asserts on a lock or a file
//! after the stop must note the holders' pids while they run and call
//! [`wait_gone`] on them (the `proxy.rs` lock test does).

use std::path::Path;
use std::time::{Duration, Instant};

/// Waits until process `pid` has exited, or `within` has passed.
///
/// `Ok` means the process is gone, or a zombie waiting to be reaped: either
/// way its files are closed and its locks are free. A pid that is already
/// gone is `Ok`. A process that has already exited is `Ok` whatever `within`
/// is, a zero budget included: the process is checked before the time is.
///
/// The one weakness is pid reuse: a pid that is reaped and given to a new
/// process between the test noting it and this call makes the wait last for
/// the new process. The wait then ends in the `within` error, never in a
/// false pass.
///
/// # Errors
///
/// A message when the process is still running after `within`, or when it
/// cannot be watched.
#[cfg(target_os = "linux")]
pub fn wait_gone(pid: u32, within: Duration) -> Result<(), String> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, pidfd_open};

    let raw = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| format!("process id {pid} is out of range"))?;
    let fd = match pidfd_open(raw, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(Errno::SRCH) => return Ok(()),
        Err(e) => return Err(format!("no pidfd on process {pid} ({e})")),
    };
    let end = Instant::now() + within;
    loop {
        // Poll before the time is judged: with nothing left of the budget the
        // poll has a zero timeout, and it still reports an exited process.
        let left = end.saturating_duration_since(Instant::now());
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(n) if n > 0 => return Ok(()),
            Ok(_) => return Err(format!("process {pid} still running after {within:?}")),
            Err(Errno::INTR) => {}
            Err(e) => return Err(format!("cannot wait on process {pid} ({e})")),
        }
    }
}

/// Without Linux there is no pidfd.
///
/// # Errors
///
/// Always.
#[cfg(not(target_os = "linux"))]
pub fn wait_gone(_pid: u32, _within: Duration) -> Result<(), String> {
    Err("waiting on a process needs a pidfd (Linux)".into())
}

/// [`wait_gone`] on each of `pids`, `within` in all.
///
/// # Errors
///
/// The message of the first one that is still running when the time is up.
pub fn wait_all_gone(pids: &[u32], within: Duration) -> Result<(), String> {
    let end = Instant::now() + within;
    for pid in pids {
        wait_gone(*pid, end.saturating_duration_since(Instant::now()))?;
    }
    Ok(())
}

/// Processes, other than the caller, whose command line names `dir`: pid and
/// command line (arguments joined by spaces).
///
/// A process that is ending reads an empty command line and is not listed,
/// whatever it still holds. See the module docs for what to do about that.
///
/// # Panics
///
/// When `/proc` cannot be read.
#[must_use]
pub fn mentioning(dir: &Path) -> Vec<(u32, String)> {
    let needle = dir.to_string_lossy().into_owned();
    let me = std::process::id();
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").expect("read /proc").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let line = String::from_utf8_lossy(&raw).replace('\0', " ");
        if line.contains(&needle) && !line.trim().is_empty() {
            found.push((pid, line));
        }
    }
    found
}

/// Sends SIGKILL to every process [`mentioning`] `dir`. For a test's `Drop`
/// after a failed assertion; it does not wait.
pub fn kill_mentioning(dir: &Path) {
    #[cfg(target_os = "linux")]
    for (pid, _) in mentioning(dir) {
        use rustix::process::{Pid, Signal, kill_process};
        if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
            let _ = kill_process(pid, Signal::KILL);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dir;
}

/// Waits until no process [`mentioning`] `dir` is left, or `within` has
/// passed. See the module docs for how.
///
/// # Errors
///
/// The processes still running when the time is up, or a failed wait.
pub fn wait_none_left(dir: &Path, within: Duration) -> Result<(), String> {
    let end = Instant::now() + within;
    loop {
        let live = mentioning(dir);
        if live.is_empty() {
            return Ok(());
        }
        let pids: Vec<u32> = live.iter().map(|(pid, _)| *pid).collect();
        wait_all_gone(&pids, end.saturating_duration_since(Instant::now()))
            .map_err(|e| format!("{e}; of {}: {live:?}", dir.display()))?;
    }
}
