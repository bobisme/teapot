//! The role watch (bn-2sce), with this test binary's own roles: a role ends
//! when its launcher is killed with `SIGKILL`, whether it is the launcher's
//! child or a grandchild behind a shell, and a bound role that cannot watch
//! its launcher refuses to run.

use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use teapot_test_support::pipe::{Line, LineReader, first_line};
use teapot_test_support::{
    EXIT_UNWATCHED, PARENT_ENV, binding_for, command, exit_with_parent, role_command, test_binary,
};

/// Set for a role; nothing else runs it.
const ROLE_ENV: &str = "TEAPOT_SUPPORT_TEST_ROLE";

/// Hang guard, not a duration under test: the watch wakes when the launcher
/// exits.
const GUARD: Duration = Duration::from_secs(30);

/// True while process `pid` exists and is not a zombie.
fn is_running(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit(')')
            .next()
            .is_some_and(|rest| !rest.trim_start().starts_with('Z'))
    })
}

fn is_role() -> bool {
    if std::env::var_os(ROLE_ENV).is_none() {
        return false;
    }
    exit_with_parent();
    true
}

/// The first line of `child`'s stdout that starts with `prefix`, without it.
///
/// A line at a time, and the pipe is left unread after the line: the reader
/// is gone once the line is found, and the watch must still end the role.
fn read_line(child: &mut Child, prefix: &str) -> String {
    let mut out = child.stdout.take().expect("stdout");
    let deadline = Instant::now() + GUARD;
    while Instant::now() < deadline {
        let (line, rest) = first_line(out, GUARD, &format!("the role printed {prefix}"));
        out = rest;
        // libtest may print the test name on the same line first.
        if let Some((_, rest)) = line.split_once(prefix) {
            return rest.trim().to_owned();
        }
    }
    panic!("the role did not print {prefix} within {GUARD:?}");
}

fn wait_exit(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + GUARD;
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return status;
        }
        assert!(Instant::now() < deadline, "the role did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait_gone(pid: u32) {
    let deadline = Instant::now() + GUARD;
    while is_running(pid) {
        assert!(
            Instant::now() < deadline,
            "role {pid} outlived its killed launcher"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn sigkill(child: &mut Child) {
    let killed = Command::new("kill")
        .args(["-KILL", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let _ = child.wait();
}

// ---------------------------------------------------------------- the roles

/// Runs until killed (bounded), after printing its pid.
#[test]
#[ignore = "a role of the watch tests, run by them"]
fn role_sleeper() {
    if !is_role() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    println!("RAN {}", std::process::id());
    std::thread::sleep(Duration::from_secs(300));
}

/// A launcher: starts [`role_sleeper`] (directly, or behind a shell that
/// forks it when `TEAPOT_SUPPORT_TEST_SHELL` is set), prints its pid, then
/// waits to be killed.
#[test]
#[ignore = "a role of the watch tests, run by them"]
fn role_launcher() {
    if !is_role() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    let mut sleeper = if std::env::var_os("TEAPOT_SUPPORT_TEST_SHELL").is_some() {
        // `; true`: the shell cannot exec the role, so it stays between.
        let mut c = command("sh", "role_sleeper");
        c.args([
            "-c",
            "\"$0\" --exact role_sleeper --ignored --nocapture; true",
        ])
        .arg(test_binary());
        c
    } else {
        let mut c = role_command("role_sleeper");
        c.args(["--ignored", "--nocapture"]);
        c
    };
    // Its stderr a pipe to this process, as most launchers give: the watch
    // must still end the role when the reader is gone.
    let mut sleeper = sleeper
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the sleeper");
    let pid = read_line(&mut sleeper, "RAN ");
    println!("SLEEPER {pid}");
    std::thread::sleep(Duration::from_secs(300));
}

// ---------------------------------------------------------------- the tests

fn launcher(shell: bool) -> Child {
    let mut c = role_command("role_launcher");
    c.args(["--ignored", "--nocapture"])
        .env(ROLE_ENV, "1")
        .stdout(Stdio::piped());
    if shell {
        c.env("TEAPOT_SUPPORT_TEST_SHELL", "1");
    } else {
        c.env_remove("TEAPOT_SUPPORT_TEST_SHELL");
    }
    c.spawn().expect("spawn the launcher")
}

/// The chain: this test, a launcher role, a sleeper role. The launcher is
/// killed with `SIGKILL`; the sleeper must go.
#[test]
fn a_role_ends_when_its_launcher_is_killed() {
    for shell in [false, true] {
        let mut launcher = launcher(shell);
        let sleeper: u32 = read_line(&mut launcher, "SLEEPER ")
            .parse()
            .expect("sleeper pid");
        assert!(is_running(sleeper));
        sigkill(&mut launcher);
        wait_gone(sleeper);
    }
}

/// Starts [`role_sleeper`] with [`PARENT_ENV`] set to `value` (or unset)
/// and waits for it to end or print `RAN`.
fn bound(value: Option<&str>) -> (ExitStatus, bool) {
    let mut c = Command::new(test_binary());
    c.args(["--exact", "role_sleeper", "--ignored", "--nocapture"])
        .env(ROLE_ENV, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    match value {
        Some(v) => c.env(PARENT_ENV, v),
        None => c.env_remove(PARENT_ENV),
    };
    let mut child = c.spawn().expect("spawn");
    let lines = LineReader::spawn(child.stdout.take().expect("stdout"));
    // `RAN`, or the end of the role's output (it was refused and exited).
    let deadline = Instant::now() + GUARD;
    let ran = loop {
        match lines.recv_until(deadline) {
            Line::Text(line) if line.contains("RAN ") => break true,
            Line::Text(_) => {}
            Line::Eof => break false,
            other => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the role neither printed RAN nor ended: {other:?}");
            }
        }
    };
    if ran {
        let _ = child.kill();
    }
    (wait_exit(&mut child), ran)
}

/// Fail closed: a role bound to a process that is not its ancestor, to one
/// that is gone, or by a value that does not parse exits with status 1
/// before it runs.
#[test]
fn a_bound_role_that_cannot_watch_its_launcher_does_not_run() {
    let mut stranger = Command::new("sleep").arg("30").spawn().expect("sleep");
    let mut gone = Command::new("true").spawn().expect("true");
    let dead = gone.id();
    gone.wait().expect("reap");
    let values = [
        binding_for(stranger.id(), "role_sleeper"),
        binding_for(dead, "role_sleeper"),
        "role_sleeper".to_owned(),
        "x:role_sleeper".to_owned(),
        "0:role_sleeper".to_owned(),
        format!("{}:", std::process::id()),
    ];
    for value in values {
        let (status, ran) = bound(Some(&value));
        assert!(!ran, "{value}: the role ran");
        assert_eq!(status.code(), Some(EXIT_UNWATCHED), "{value}: {status}");
    }
    stranger.kill().expect("kill");
    stranger.wait().expect("reap");
}

/// Not bound: no value, or a value for another role (inherited from a role
/// further up). The role runs, unwatched.
#[test]
fn a_role_not_bound_to_a_launcher_runs_unwatched() {
    let other = binding_for(1, "role_launcher");
    for value in [None, Some(other.as_str())] {
        let (_, ran) = bound(value);
        assert!(ran, "{value:?}: the role did not run");
    }
}
