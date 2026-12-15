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

use std::time::{Duration, Instant};

/// Waits until process `pid` has exited, or `within` has passed.
///
/// `Ok` means the process is gone, or a zombie waiting to be reaped: either
/// way its files are closed and its locks are free. A pid that is already
/// gone is `Ok`.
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
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("process {pid} still running after {within:?}"));
        }
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(n) if n > 0 => return Ok(()),
            Ok(_) | Err(Errno::INTR) => {}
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
