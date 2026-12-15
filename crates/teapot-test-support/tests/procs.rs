//! `procs::wait_gone` (bn-7v4mk): it returns on the holder's exit, and by
//! then the holder's lock is free. And the shared scan for a test's processes
//! (bn-e09fy): `mentioning`, `kill_mentioning`, `wait_none_left`.

use std::fs::File;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use teapot_test_support::procs::{
    kill_mentioning, mentioning, wait_all_gone, wait_gone, wait_none_left,
};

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

/// bn-17dbx: an exited process is `Ok` with no budget left. The deadline was
/// judged before the pidfd, so a spent budget reported "still running" for a
/// process that had already ended.
#[test]
fn an_exited_process_is_gone_with_a_zero_budget() {
    let mut child = sleeper(Stdio::null());
    let pid = child.id();
    child.kill().expect("kill");
    // A zombie now, and it stays one until the reap below.
    wait_gone(pid, GUARD).expect("an ended process is gone");
    wait_gone(pid, Duration::ZERO).expect("a zero budget still sees the exit");
    // The shared budget of `wait_all_gone` is spent by the first holder.
    wait_all_gone(&[pid, pid], Duration::ZERO).expect("every holder had exited");
    child.wait().expect("reap");
    wait_gone(pid, Duration::ZERO).expect("a reaped pid is gone");
}

#[test]
fn a_running_process_is_still_there_with_a_zero_budget() {
    let mut child = sleeper(Stdio::null());
    let error = wait_gone(child.id(), Duration::ZERO).expect_err("still running");
    assert!(error.contains("still running"), "{error}");
    child.kill().expect("kill");
    child.wait().expect("reap");
}

/// A process that names `dir` on its command line and blocks until killed.
fn namer(dir: &std::path::Path) -> std::process::Child {
    let file = dir.join("log");
    File::create(&file).expect("log file");
    Command::new("tail")
        .arg("-f")
        .arg(&file)
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn tail")
}

#[test]
fn the_scan_lists_a_process_that_names_the_directory_and_no_other() {
    let dir = tempfile::tempdir().expect("tempdir");
    let other = tempfile::tempdir().expect("tempdir");
    let mut child = namer(dir.path());
    let listed = mentioning(dir.path());
    assert_eq!(
        listed.iter().map(|(pid, _)| *pid).collect::<Vec<_>>(),
        [child.id()],
        "{listed:?}"
    );
    assert!(listed[0].1.contains("tail -f"), "{listed:?}");
    assert_eq!(mentioning(other.path()), Vec::new());
    child.kill().expect("kill");
    child.wait().expect("reap");
    assert_eq!(mentioning(dir.path()), Vec::new());
}

#[test]
fn kill_mentioning_ends_the_processes_that_name_the_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut named = namer(dir.path());
    let other = tempfile::tempdir().expect("tempdir");
    let mut unnamed = namer(other.path());
    kill_mentioning(dir.path());
    let status = named.wait().expect("reap");
    assert!(!status.success(), "{status:?}");
    assert!(
        unnamed.try_wait().expect("try_wait").is_none(),
        "a process of another directory was killed"
    );
    unnamed.kill().expect("kill");
    unnamed.wait().expect("reap");
}

#[test]
fn wait_none_left_returns_when_the_processes_have_ended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child = namer(dir.path());
    child.kill().expect("kill");
    // Not reaped: the child may still read its command line when the scan
    // runs, and then the wait is on its exit, not on the scan.
    wait_none_left(dir.path(), GUARD).expect("nothing left");
    child.wait().expect("reap");
    wait_none_left(dir.path(), Duration::ZERO).expect("nothing to wait for takes no time");
}

#[test]
fn wait_none_left_names_what_is_still_running_when_the_time_is_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child = namer(dir.path());
    let error = wait_none_left(dir.path(), Duration::from_millis(200)).expect_err("still running");
    assert!(error.contains("still running"), "{error}");
    assert!(error.contains(&child.id().to_string()), "{error}");
    assert!(error.contains("tail -f"), "{error}");
    child.kill().expect("kill");
    child.wait().expect("reap");
}
