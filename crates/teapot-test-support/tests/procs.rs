//! `procs::wait_gone` (bn-7v4mk): it returns on the holder's exit, and by
//! then the holder's lock is free.

use std::fs::File;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use teapot_test_support::procs::{wait_all_gone, wait_gone};

/// Hang guard, not a duration under test: the wait wakes when the process
/// exits.
const GUARD: Duration = Duration::from_secs(30);

fn sleeper(stdin: Stdio) -> std::process::Child {
    Command::new("sleep")
        .arg("300")
        .stdin(stdin)
        .spawn()
        .expect("spawn sleep")
}

#[test]
fn a_pid_that_is_already_gone_is_gone() {
    let mut child = Command::new("true").spawn().expect("spawn true");
    let pid = child.id();
    child.wait().expect("reap");
    wait_gone(pid, GUARD).expect("a reaped process is gone");
}

#[test]
fn a_running_process_is_still_there_when_the_time_is_up() {
    let mut child = sleeper(Stdio::null());
    let began = Instant::now();
    let error = wait_gone(child.id(), Duration::from_millis(200)).expect_err("still running");
    assert!(error.contains("still running"), "{error}");
    assert!(began.elapsed() < GUARD, "the wait outlasted its deadline");
    child.kill().expect("kill");
    child.wait().expect("reap");
}

#[test]
fn a_process_that_ends_wakes_the_wait_before_it_is_reaped() {
    let mut child = sleeper(Stdio::null());
    let pid = child.id();
    child.kill().expect("kill");
    // Not reaped yet: a zombie, which has closed its files.
    wait_gone(pid, GUARD).expect("an ended process is gone");
    child.wait().expect("reap");
}

/// The point of the wait: once it returns, the lock the process held is free.
#[test]
fn the_holders_lock_is_free_when_the_wait_returns() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("held.lock");
    let file = File::create(&path).expect("lock file");
    file.lock().expect("lock");
    // The child's standard input is the only other reference to the open
    // file description; dropping ours leaves the child as the holder.
    let mut child = sleeper(Stdio::from(file));
    let pid = child.id();
    let probe = File::open(&path).expect("probe");
    assert!(probe.try_lock_shared().is_err(), "the child holds the lock");
    drop(probe);

    child.kill().expect("kill");
    wait_all_gone(&[pid], GUARD).expect("gone");
    let probe = File::open(&path).expect("probe");
    probe
        .try_lock_shared()
        .expect("the lock is free once the holder is gone");
    child.wait().expect("reap");
}
