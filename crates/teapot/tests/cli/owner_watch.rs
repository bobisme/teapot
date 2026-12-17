//! bn-1zne: a detached engine ends with the test that started it, even when
//! that test is killed with `SIGKILL` and no `Drop` guard runs
//! (`TEAPOT_TEST_OWNER`, crates/teapot-engine/src/test_owner.rs).
//!
//! A "test-like parent" here is a shell in a process group of its own, as
//! nextest runs each test: it runs `teapot proxy start --detach` and then
//! sleeps, and this test kills it with `SIGKILL`. The engine must be gone
//! within [`BOUND`]. Without the variable, the engine outlives the parent,
//! as it always has for a real user.

use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_engine::test_owner::{FAULT_ENV, PROCESS_GROUP, Stat, TEST_OWNER_ENV, pidfd_supported};

use teapot_test_support::facility::{Facility, has, needs};

use crate::kill::{GUARD, Scratch};

/// How soon the engine must be gone after its owner is killed. The watch
/// sees the death at once (a pidfd); the engine's ordinary shutdown takes
/// well under a second; its hard stop comes 10 s after the owner died.
const BOUND: Duration = Duration::from_secs(15);

const CONFIG: &str = "[proxy]\nport = 0\n[log]\nlevel = \"warn\"\n";

/// Stops the engine at the end, whatever happened.
struct Stop<'a>(&'a Scratch);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = self.0.teapot(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// True while `pid` runs (not gone, not a zombie). The stat is read as
/// bytes: a command name need not be UTF-8.
fn alive(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|bytes| Stat::parse(&bytes))
        .is_some_and(|stat| !matches!(stat.state, b'Z' | b'X' | b'x'))
}

/// Kills `child` with `SIGKILL` and reaps it.
fn sigkill(child: &mut Child) {
    let status = Command::new("kill")
        .args(["-KILL", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    child.wait().expect("reap");
}

/// A shell in a process group of its own, with `owner` as
/// `TEAPOT_TEST_OWNER` (or none), that starts a detached engine, writes the
/// start's JSON to `started.json` and sleeps. Returns it and the engine's pid.
fn parent_with_engine(scratch: &Scratch, owner: Option<&str>) -> (Child, u32) {
    let started = scratch.root.join("started.json");
    let mut command = Command::new("sh");
    command
        .args([
            "-c",
            r#""$0" proxy start --detach --project "$1" --json > "$2.tmp" && mv "$2.tmp" "$2"; exec sleep 600"#,
            env!("CARGO_BIN_EXE_teapot"),
        ])
        .arg(scratch.root.join("p"))
        .arg(&started)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .process_group(0);
    scratch.apply(&mut command);
    command
        .env_remove(crate::kill::ROLE_DIR)
        .env_remove(TEST_OWNER_ENV)
        .env_remove(FAULT_ENV);
    if let Some(owner) = owner {
        command.env(TEST_OWNER_ENV, owner);
    }
    let mut parent = command.spawn().expect("sh");
    let began = Instant::now();
    let text = loop {
        if let Ok(text) = std::fs::read_to_string(&started) {
            break text;
        }
        if let Some(status) = parent.try_wait().expect("wait") {
            panic!("the parent ended ({status}) before the engine answered");
        }
        assert!(
            began.elapsed() < GUARD,
            "no detached start within {GUARD:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let value: Value = serde_json::from_str(text.trim()).expect("start JSON");
    assert_eq!(value["proxy"]["state"], "running", "{value:#}");
    let pid = value["proxy"]["engine"]["pid"]
        .as_u64()
        .expect("engine pid");
    (parent, u32::try_from(pid).expect("pid fits"))
}

/// Waits up to [`BOUND`] for `pid` to end; true when it did.
fn ends_within_bound(pid: u32) -> bool {
    let began = Instant::now();
    while alive(pid) {
        if began.elapsed() > BOUND {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn engine_gone_cleanly(scratch: &Scratch, pid: u32) {
    assert!(
        ends_within_bound(pid),
        "engine {pid} still runs {BOUND:?} after its owner was killed"
    );
    assert!(scratch.lock_is_free(), "the engine left the project locked");
    let status = scratch.teapot(&["proxy", "status"]);
    let value: Value = serde_json::from_slice(&status.stdout).unwrap_or(Value::Null);
    assert!(
        value["proxy"]["engine"].is_null(),
        "an engine still answers: {value:#}"
    );
}

/// Whether a pidfd opens here: teapot refuses a test owner it cannot
/// watch. A facility of the host (bn-1ct1r).
fn pidfd_here() -> bool {
    let found = if pidfd_supported() {
        Ok(())
    } else {
        Err(
            "pidfd_open is unavailable here (Linux 5.3+, not blocked by seccomp, needed)"
                .to_owned(),
        )
    };
    needs(Facility::Pidfd, found).is_some()
}

/// The nextest case: `pgid` names the leader of the starting process's
/// group, the parent shell; `SIGKILL` it and the engine ends.
#[test]
fn a_detached_engine_ends_when_its_sigkilled_owner_group_leader_does() {
    if !pidfd_here() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), CONFIG);
    let _stop = Stop(&scratch);
    let (mut parent, engine) = parent_with_engine(&scratch, Some(PROCESS_GROUP));
    assert!(alive(engine));
    sigkill(&mut parent);
    engine_gone_cleanly(&scratch, engine);
}

/// An explicit pid names the owner even from another process group (the
/// TUI tests' case).
#[test]
fn a_detached_engine_ends_when_its_sigkilled_owner_pid_does() {
    if !pidfd_here() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), CONFIG);
    let _stop = Stop(&scratch);
    let mut owner = Command::new("sleep")
        .arg("600")
        .process_group(0)
        .spawn()
        .expect("sleep");
    let (mut parent, engine) = parent_with_engine(&scratch, Some(&owner.id().to_string()));
    // The parent is not the owner: its death changes nothing.
    sigkill(&mut parent);
    std::thread::sleep(Duration::from_secs(1));
    assert!(
        alive(engine),
        "the engine ended with a process that was not its owner"
    );
    sigkill(&mut owner);
    engine_gone_cleanly(&scratch, engine);
}

/// `proxy start --detach --json` with `owner` as the owner and `extra`
/// set: its output.
fn start_with(scratch: &Scratch, owner: &str, extra: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
    command
        .args(["proxy", "start", "--detach", "--json", "--project"])
        .arg(scratch.root.join("p"))
        .stdin(Stdio::null());
    scratch.apply(&mut command);
    command
        .env_remove(crate::kill::ROLE_DIR)
        .env_remove(teapot_test_support::PARENT_ENV)
        .env_remove(FAULT_ENV)
        .env(TEST_OWNER_ENV, owner)
        .envs(extra.iter().copied());
    command.output().expect("teapot runs")
}

/// An owner that cannot be resolved or watched: nothing could end the
/// engine, so teapot refuses to run, before any work, and the start says
/// so. Both where the starting command itself refuses and where only the
/// detached engine does (it exits before it answers).
#[test]
fn an_owner_that_cannot_be_resolved_or_watched_makes_teapot_refuse_to_run() {
    if !pidfd_here() {
        return;
    }
    let me = std::process::id().to_string();
    let cases: [(&str, Option<&str>, &str); 6] = [
        ("junk", None, "the owner cannot be resolved"),
        ("0", None, "the owner cannot be resolved"),
        (
            PROCESS_GROUP,
            Some("unresolvable"),
            "the owner cannot be resolved",
        ),
        (
            &me,
            Some("detached:unresolvable"),
            "the owner cannot be resolved",
        ),
        (&me, Some("no-pidfd"), "pidfd unavailable"),
        (&me, Some("detached:no-pidfd"), "pidfd unavailable"),
    ];
    for (owner, fault, said) in cases {
        let tmp = tempfile::tempdir().expect("tempdir");
        let scratch = Scratch::new(tmp.path(), CONFIG);
        let _stop = Stop(&scratch);
        let extra: Vec<(&str, &str)> = fault.map(|f| (FAULT_ENV, f)).into_iter().collect();
        let out = start_with(&scratch, owner, &extra);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let case = format!("{owner} {fault:?}");
        assert!(!out.status.success(), "{case}: started: {text}");
        assert!(
            text.contains(said) && text.contains("refusing to run"),
            "{case}: {text}"
        );
        assert!(scratch.lock_is_free(), "{case}: the project is locked");
        let status = scratch.teapot(&["proxy", "status"]);
        let value: Value = serde_json::from_slice(&status.stdout).unwrap_or(Value::Null);
        assert!(value["proxy"]["engine"].is_null(), "{case}: {value:#}");
    }
}

/// No variable, as for every real user: the engine outlives the process that
/// started it, until it is stopped.
#[test]
fn without_an_owner_a_detached_engine_outlives_its_parent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), CONFIG);
    let _stop = Stop(&scratch);
    let (mut parent, engine) = parent_with_engine(&scratch, None);
    sigkill(&mut parent);
    // Longer than the watch takes to end an owned engine (the tests above).
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        alive(engine),
        "an engine with no owner ended with its parent"
    );
    let out = scratch.teapot(&["proxy", "stop", "--timeout", "10"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(ends_within_bound(engine));
}

/// The premise of `TEAPOT_TEST_OWNER=pgid`: under nextest each test leads
/// its own process group, and where `.config/nextest.toml`'s setup script
/// set the variable, a pidfd can be opened.
#[test]
fn under_nextest_each_test_leads_its_process_group_and_is_the_owner() {
    if !has(Facility::Nextest) {
        return;
    }
    let stat = std::fs::read("/proc/self/stat").expect("stat");
    let group = Stat::parse(&stat).expect("stat parses").group;
    assert_eq!(
        group,
        std::process::id(),
        "this test does not lead its group"
    );
    // One way only: the unsafe state is an owner set where no pidfd can be
    // opened (teapot would refuse every command). No owner is safe: the
    // script found no pidfd_open or no perl to probe it, and warned.
    match std::env::var(TEST_OWNER_ENV) {
        Ok(owner) => {
            assert_eq!(owner, PROCESS_GROUP, "the setup script sets only pgid");
            assert!(
                pidfd_supported(),
                "{TEST_OWNER_ENV} is set but pidfd_open fails here: teapot would refuse every command"
            );
        }
        Err(_) => eprintln!(
            "{TEST_OWNER_ENV} is unset (see the setup script's warning): owner watching is off, \
             the owner tests check pidfd themselves"
        ),
    }
}

/// Runs the setup script (`scripts/nextest-test-owner.sh`) with `vars` and
/// `path` as `PATH`: what it wrote to `NEXTEST_ENV`, and its stderr.
fn setup_script(vars: &[(&str, &str)], path: &std::ffi::OsStr) -> (String, String) {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/nextest-test-owner.sh"
    );
    let tmp = tempfile::tempdir().expect("tempdir");
    let env_file = tmp.path().join("env");
    std::fs::write(&env_file, "").expect("env file");
    let out = Command::new("/bin/sh") // skip-guard: a fixture program, run with expect: the test fails without it
        .arg(script)
        .env_clear()
        .env("PATH", path)
        .env("NEXTEST_ENV", &env_file)
        .envs(vars.iter().copied())
        .output()
        .expect("sh");
    assert!(out.status.success(), "{vars:?}: {out:?}");
    let written = std::fs::read_to_string(&env_file).expect("env file");
    (written, String::from_utf8_lossy(&out.stderr).into_owned())
}

const OWNER_LINE: &str = "TEAPOT_TEST_OWNER=pgid\n";

fn warned(stderr: &str, reason: &str) -> bool {
    stderr.contains("pidfd_open unavailable")
        && stderr.contains(reason)
        && stderr.contains("leaked engines possible")
}

/// The setup script sets the owner exactly when its probe says `pidfd_open`
/// works; else it warns, with the reason, and sets nothing.
#[test]
fn the_setup_script_sets_an_owner_only_when_its_pidfd_probe_passes() {
    let path = std::env::var_os("PATH").expect("PATH");
    let forced = |answer| setup_script(&[("TEAPOT_TEST_PIDFD_PROBE", answer)], &path);
    let (written, stderr) = forced("ok");
    assert_eq!((written.as_str(), stderr.as_str()), (OWNER_LINE, ""));
    let (written, stderr) = forced("fail");
    assert_eq!(written, "");
    assert!(warned(&stderr, "forced"), "{stderr}");
    // The real probe agrees with this test's own pidfd_open, when perl is
    // there to run it.
    if has(Facility::Perl) {
        let (written, stderr) = setup_script(&[], &path);
        if pidfd_supported() {
            assert_eq!((written.as_str(), stderr.as_str()), (OWNER_LINE, ""));
        } else {
            assert_eq!(written, "");
            assert!(warned(&stderr, "pidfd_open: "), "{stderr}");
        }
    }
}

/// No perl to run the probe: a warning naming that, and no owner.
#[test]
fn the_setup_script_without_perl_warns_and_sets_no_owner() {
    let bin = tempfile::tempdir().expect("tempdir");
    let uname = ["/usr/bin/uname", "/bin/uname"] // skip-guard: test data: a path given to the code under test, never looked up here
        .into_iter()
        // skip-guard: a fixture tool: the test fails without it
        .find(|p| std::path::Path::new(p).exists())
        .expect("uname");
    std::os::unix::fs::symlink(uname, bin.path().join("uname")).expect("link");
    let (written, stderr) = setup_script(&[], bin.path().as_os_str());
    assert_eq!(written, "");
    assert!(warned(&stderr, "no perl"), "{stderr}");
}
