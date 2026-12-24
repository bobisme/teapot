//! bn-1n7m: `teapot --remote DEST`, the built binary against a real engine
//! (`proxy start --detach` on loopback) reached through ssh.
//!
//! Two kinds of ssh:
//!
//! - the fake ssh of [`crate::fake_ssh`], which checks the arguments teapot
//!   gives it and runs the remote command with a real `/bin/sh`: the argv,
//!   the quoting of `--project`, fail-closed refusals and each failure's
//!   reason;
//! - a real `sshd` on a loopback port the test holds, run (once per
//!   connection, in inetd mode: `sshd -i`, handed the accepted socket, because
//!   `sshd` cannot bind port 0 and a port chosen in advance is a race with
//!   every other test) as this user with a fresh
//!   host key and user key under the test's directory (in `target/`), and a
//!   client `ssh` wrapper first on `PATH` that runs `/usr/bin/ssh -F` with
//!   the fixture's config (ssh reads `~/.ssh` from the passwd home, not
//!   `$HOME`). The fixture puts the built `teapot` on the session's `PATH`
//!   with a `ForceCommand` script that sets the test's environment and runs
//!   `$SSH_ORIGINAL_COMMAND` with `/bin/sh -c`. Host keys are checked
//!   (`StrictHostKeyChecking yes`, a known-hosts file that holds the
//!   fixture's key). Without sshd here the test says why and skips.
//!
//! Every wait has a hang guard; nothing asserts a wall-clock duration.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::shell;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::facility::{self, Facility, has, needs};
use teapot_test_support::pipe::PipeReader;

use crate::exit_codes::{code, stderr, stdout};
use crate::fake_ssh::FakeSsh;
use teapot_test_support::sock::bounded;

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// The destination the fake ssh is given.
const DEST: &str = "me@jump.test";

/// The 0.1.0 release's answer to `teapot engine pipe` with no engine
/// running (it has no such command).
const OLD_TEAPOT: &str = "echo 'Error: teapot engine is not a built-in command; if a script defines it (t.command), it needs a running engine that loaded the script, and none runs for this project (engine-not-running)' >&2; echo 'Fix: teapot proxy start' >&2; exit 2";

struct World {
    /// bn-1kh7c: a new directory in `/tmp` by its real path, as `tui_tmp`:
    /// the CLI under `--remote` makes ssh's log in a private directory
    /// under its runtime directory (`run/`), on a path without a link.
    tmp: tempfile::TempDir,
    fake: FakeSsh,
    /// bn-1j78: the TUI's `XDG_RUNTIME_DIR`, a new directory in `/tmp` by
    /// its real path: the tests' `TMPDIR` is a link, and no directory on
    /// the path of the TUI's ssh master may be one.
    tui_tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("tp-remote-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        for dir in ["run", "data", "state"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let fake = FakeSsh::new(tmp.path());
        fake.remote_teapot();
        let tui_tmp = tempfile::Builder::new()
            .prefix("tp-tui-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let run = tui_tmp.path().join("run");
        fs::create_dir(&run).expect("dir");
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).expect("chmod");
        Self { tmp, fake, tui_tmp }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    /// The TUI's `XDG_RUNTIME_DIR` (bn-1j78).
    fn tui_run(&self) -> PathBuf {
        self.tui_tmp.path().join("run")
    }

    /// The project, with a blank in its name: it reaches the remote shell
    /// single-quoted.
    fn project(&self) -> PathBuf {
        self.root().join("my proj")
    }

    fn project_text(&self) -> String {
        self.project().to_str().expect("utf-8").to_owned()
    }

    /// `teapot ARGS` with the test's directories and the fake ssh.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        self.environment(&mut cmd);
        self.fake.apply(&mut cmd);
        cmd.args(args).stdin(Stdio::null());
        cmd
    }

    fn environment(&self, cmd: &mut Command) {
        cmd.env("HOME", self.root())
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("TEAPOT_STARTED_BY_TUI")
            .env_remove("SSH_AUTH_SOCK")
            .env("NO_COLOR", "1")
            .current_dir(self.root());
    }

    /// The exit code and the last JSON line of stdout (success) or stderr.
    fn json_of(out: &Output) -> (i32, Value) {
        let text = if code(out) == 0 {
            stdout(out)
        } else {
            stderr(out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        (code(out), serde_json::from_str(last).unwrap_or(Value::Null))
    }

    /// `teapot ARGS --project p --json`, here.
    fn local(&self, args: &[&str]) -> (i32, Value) {
        let project = self.project_text();
        let mut all = args.to_vec();
        all.extend(["--project", &project, "--json"]);
        Self::json_of(&self.command(&all).output().expect("teapot runs"))
    }

    /// `teapot --remote DEST --project p ARGS --json`.
    fn remote(&self, args: &[&str]) -> (i32, Value) {
        let out = self.remote_output(args, &["--json"]);
        Self::json_of(&out)
    }

    fn remote_output(&self, args: &[&str], extra: &[&str]) -> Output {
        let project = self.project_text();
        let mut all = vec!["--remote", DEST, "--project", &project];
        all.extend_from_slice(args);
        all.extend_from_slice(extra);
        self.command(&all).output().expect("teapot runs")
    }

    /// Starts the project's engine; its proxy listener.
    fn start(&self) -> String {
        let (exit, value) = self.local(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["engine"]["listener"]
            .as_str()
            .expect("listener")
            .to_owned()
    }

    fn holder(&self) -> Option<teapot_store::lock::Holder> {
        EngineLock::holder(&ProjectDir::new(self.project()).lock_path()).expect("lock readable")
    }

    fn stop(&self) {
        let (exit, value) = self.local(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{value:#}");
        wait_for("the engine to be gone", || self.holder().is_none());
    }

    /// `ssh DEST teapot WORDS --project DIR` as teapot prints a fix: each
    /// remote word quoted for the remote shell, then for the shell here.
    fn fix_line(&self, words: &[&str]) -> String {
        let project = self.project_text();
        let mut all = vec!["teapot"];
        all.extend_from_slice(words);
        all.extend(["--project", &project]);
        let mut line = format!("ssh {DEST}");
        for word in all {
            line.push(' ');
            line.push_str(&shell::word(&shell::word(word)));
        }
        line
    }

    /// The `--project` word the remote shell is given.
    fn quoted_project(&self) -> String {
        shell::word(&self.project_text())
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if self.holder().is_some() {
            let _ = self.local(&["proxy", "stop", "--timeout", "10"]);
        }
        teapot_test_support::procs::kill_mentioning(self.root());
        teapot_test_support::procs::kill_mentioning(self.tui_tmp.path());
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + GUARD;
    while !done() {
        assert!(Instant::now() < deadline, "no {what} within {GUARD:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// bn-1kh7c (th-1l8imt): each of `runs` ssh runs was given
/// `-E /proc/<teapot pid>/fd/<n> -o LogLevel=ERROR` first.
fn assert_log_options(logs: &[Vec<String>], runs: usize) {
    assert_eq!(logs.len(), runs, "{logs:?}");
    for log in logs {
        assert_eq!(log.len(), 4, "{logs:?}");
        assert_eq!(
            (log[0].as_str(), log[2].as_str(), log[3].as_str()),
            ("-E", "-o", "LogLevel=ERROR")
        );
        let named: Vec<&str> = log[1].split('/').collect();
        assert!(
            matches!(named.as_slice(), ["", "proc", pid, "fd", fd]
                if pid.parse::<u32>().is_ok() && fd.parse::<u32>().is_ok()),
            "{logs:?}"
        );
    }
}

/// bn-1kh7c (th-ntbvv6): a command over `--remote` makes nothing under the
/// runtime directory, so one too long for a socket path, or holding a
/// blank, is no matter to it (only the TUI's master has a socket).
#[test]
fn a_command_over_ssh_works_under_any_runtime_directory() {
    let world = World::new();
    world.start();
    let long = world.root().join(format!("x y{}", "a".repeat(80)));
    fs::create_dir(&long).expect("made");
    fs::set_permissions(&long, fs::Permissions::from_mode(0o700)).expect("private");
    assert!(long.as_os_str().len() > 90, "{}", long.display());
    let project = world.project_text();
    let out = world
        .command(&[
            "--remote",
            DEST,
            "--project",
            &project,
            "proxy",
            "status",
            "--json",
        ])
        .env("XDG_RUNTIME_DIR", &long)
        // The engine's own runtime directory on the "remote" side.
        .env("FAKE_SSH_REMOTE_RUNTIME", world.root().join("run"))
        .output()
        .expect("teapot runs");
    let (exit, value) = World::json_of(&out);
    assert_eq!(exit, 0, "{value:#} {}", stderr(&out));
    assert_eq!(value["proxy"]["remote"]["dest"], DEST, "{value:#}");
    assert_log_options(&world.fake.logs(), 1);
    assert_eq!(
        fs::read_dir(&long).expect("there").count(),
        0,
        "made under it"
    );
}

fn reason(value: &Value) -> &str {
    value["error"]["reason"].as_str().unwrap_or_default()
}

fn message(value: &Value) -> &str {
    value["error"]["message"].as_str().unwrap_or_default()
}

fn fix(value: &Value) -> &str {
    value["error"]["fix"].as_str().unwrap_or_default()
}

/// The argv teapot gives ssh is exactly `-T -- DEST teapot engine pipe
/// --project '<DIR>'`, the remote shell gets the directory back, and
/// `proxy status` names the remote engine: DEST, project ID, instance and
/// build. The engine keeps running after the client is gone.
#[test]
fn proxy_status_through_ssh_names_the_remote_engine() {
    let world = World::new();
    world.start();
    let holder = world.holder().expect("an engine");
    let (exit, local) = world.local(&["proxy", "status"]);
    assert_eq!(exit, 0, "{local:#}");

    let (exit, value) = world.remote(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}");
    // bn-1kh7c (th-1l8imt): ssh's own log first, a pipe of teapot's that
    // ssh opens by its name in /proc, and errors only; no directory is
    // made for it.
    assert_log_options(&world.fake.logs(), 1);
    assert!(
        fs::read_dir(world.root().join("run/teapot"))
            .into_iter()
            .flatten()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with("ssh-")),
        "a directory for ssh under the runtime directory"
    );
    assert_eq!(
        world.fake.calls(),
        vec![vec![
            "-T".to_owned(),
            "--".to_owned(),
            DEST.to_owned(),
            "teapot".to_owned(),
            "engine".to_owned(),
            "pipe".to_owned(),
            "--project".to_owned(),
            world.quoted_project(),
        ]]
    );
    let remote = &value["proxy"]["remote"];
    assert_eq!(remote["dest"], DEST, "{value:#}");
    assert_eq!(remote["dir"], world.project_text().as_str());
    assert_eq!(remote["instance"], holder.instance.as_str());
    assert_eq!(remote["build"], env!("CARGO_PKG_VERSION"));
    let id = remote["project"].as_str().expect("project ID");
    assert!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{id}"
    );
    // The engine's own record is the same as the local client's.
    assert_eq!(value["proxy"]["engine"], local["proxy"]["engine"]);

    // The text summary shows the remote identity too.
    let out = world.remote_output(&["proxy", "status"], &[]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for want in [DEST, holder.instance.as_str(), id] {
        assert!(text.contains(want), "no {want} in:\n{text}");
    }

    // A printed command carries --remote and the remote --project.
    assert_eq!(world.holder().map(|h| h.instance), Some(holder.instance));
    world.stop();
}

/// With `--remote` nothing runs here: no engine there is the remote's
/// error (read-only commands included), commands that start an engine or
/// run a program here, a relative file argument, a destination ssh could
/// read as an option and a project the remote shell cannot be given safely
/// are all refused before ssh starts, and no local project is opened.
#[test]
fn remote_fails_closed_and_never_runs_here() {
    let world = World::new();
    let project = world.project_text();

    let (exit, value) = world.remote(&["flows", "list"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "remote-engine-not-running", "{value:#}");
    assert_eq!(fix(&value), world.fix_line(&["proxy", "start", "--detach"]));
    assert_eq!(world.fake.calls().len(), 1);
    assert!(
        !world.project().join(".teapot").exists(),
        "a local project was created"
    );

    world.fake.clear();
    for (args, want) in [
        (&["proxy", "start", "--detach"][..], "remote-unsupported"),
        (&["demo"], "remote-unsupported"),
        (
            &["findings", "export", "--output", "report.md"],
            "remote-relative-path",
        ),
    ] {
        let (exit, value) = world.remote(args);
        assert_eq!(exit, 1, "{args:?}: {value:#}");
        assert_eq!(reason(&value), want, "{args:?}: {value:#}");
    }
    // `run`: its own --json goes before the program's words.
    let (exit, value) = World::json_of(&world.remote_output(&["run", "--json", "--", "true"], &[]));
    assert_eq!(
        (exit, reason(&value)),
        (1, "remote-unsupported"),
        "{value:#}"
    );
    let (_, value) = world.remote(&["proxy", "start"]);
    assert_eq!(fix(&value), world.fix_line(&["proxy", "start", "--detach"]));

    for (dest, dir, want) in [
        (
            "-oProxyCommand=touch /x",
            project.as_str(),
            "remote-destination",
        ),
        ("two words", project.as_str(), "remote-destination"),
        (DEST, "/it's/here", "remote-project-path"),
        (DEST, "relative/p", "remote-project-path"),
    ] {
        let out = world
            .command(&[
                "--remote",
                dest,
                "--project",
                dir,
                "proxy",
                "status",
                "--json",
            ])
            .output()
            .expect("teapot runs");
        let (exit, value) = World::json_of(&out);
        assert_eq!(exit, 1, "{dest} {dir}: {value:#}");
        assert_eq!(reason(&value), want, "{dest} {dir}: {value:#}");
        if want == "remote-project-path" {
            assert!(message(&value).contains("/._-+@%,:="), "{value:#}");
        }
    }
    assert!(world.fake.calls().is_empty(), "{:?}", world.fake.calls());

    // An ssh that fails: its error, and still nothing here.
    let elsewhere = world.root().join("elsewhere");
    fs::create_dir(&elsewhere).expect("dir");
    let out = world
        .command(&[
            "--remote",
            DEST,
            "--project",
            elsewhere.to_str().expect("utf-8"),
            "flows",
            "list",
            "--json",
        ])
        .env("FAKE_SSH_EXIT", "255")
        .env(
            "FAKE_SSH_STDERR",
            "ssh: connect to host jump.test port 22: Connection refused",
        )
        .output()
        .expect("teapot runs");
    let (exit, value) = World::json_of(&out);
    assert_eq!((exit, reason(&value)), (2, "ssh-failed"), "{value:#}");
    assert!(message(&value).contains("Connection refused"), "{value:#}");
    assert!(!elsewhere.join(".teapot").exists());
}

/// Each way the connection fails has its own reason, from ssh's exit code
/// and the remote side's standard error.
#[test]
fn each_remote_failure_has_its_own_reason() {
    let world = World::new();

    let out = world.remote_output(&["proxy", "status"], &["--json"]);
    assert_eq!(reason(&World::json_of(&out).1), "remote-engine-not-running");

    let ssh_failed = world
        .command(&["--remote", DEST, "proxy", "status", "--json"])
        .env("FAKE_SSH_EXIT", "255")
        .env("FAKE_SSH_STDERR", "Host key verification failed.")
        .output()
        .expect("teapot runs");
    let (exit, value) = World::json_of(&ssh_failed);
    assert_eq!((exit, reason(&value)), (2, "ssh-failed"), "{value:#}");
    assert!(message(&value).contains("Host key verification failed"));

    // No teapot on the remote PATH: the real shell says so (exit 127).
    world.fake.no_remote_teapot();
    let (exit, value) = world.remote(&["proxy", "status"]);
    assert_eq!(
        (exit, reason(&value)),
        (2, "remote-pipe-missing"),
        "{value:#}"
    );
    assert!(
        message(&value).contains("not on the PATH") && message(&value).contains("older than 0.2.0"),
        "{value:#}"
    );

    // A teapot without `engine pipe`.
    world.fake.remote_script(OLD_TEAPOT);
    let (exit, value) = world.remote(&["proxy", "status"]);
    assert_eq!(
        (exit, reason(&value)),
        (2, "remote-pipe-missing"),
        "{value:#}"
    );

    // The pipe refused the engine that answered.
    world.fake.remote_script(
        "read hello; echo \"Error: the engine answering (instance b, pid 7) is not the one holding this project's lock (instance a); another project with the same ID (a copy) has an engine running (wrong-engine)\" >&2; exit 2",
    );
    let (exit, value) = world.remote(&["proxy", "status"]);
    assert_eq!(
        (exit, reason(&value)),
        (2, "remote-identity-mismatch"),
        "{value:#}"
    );

    // The remote pipe and its engine disagree on the protocol.
    world.fake.remote_script(
        "read hello; echo \"Error: this teapot (build 0.3.0) speaks control protocol 3, but the running engine (build 0.2.0) speaks 2; restart the engine with this build (protocol-mismatch)\" >&2; exit 2",
    );
    let (exit, value) = world.remote(&["proxy", "status"]);
    assert_eq!(
        (exit, reason(&value)),
        (2, "protocol-mismatch"),
        "{value:#}"
    );
    assert!(
        message(&value).contains("install matching versions"),
        "{value:#}"
    );

    // The remote engine speaks another protocol than this client.
    world.fake.remote_script(
        "read hello; printf '%s\\n' '{\"type\":\"welcome\",\"protocol\":99,\"build\":\"9.9.9\",\"project\":\"0123456789abcdef0123456789abcdef\",\"instance\":\"x\",\"pid\":1}'",
    );
    let (exit, value) = world.remote(&["proxy", "status"]);
    assert_eq!(
        (exit, reason(&value)),
        (2, "protocol-mismatch"),
        "{value:#}"
    );
    let m = message(&value);
    assert!(
        m.contains("9.9.9")
            && m.contains(env!("CARGO_PKG_VERSION"))
            && m.contains("speaks 99")
            && m.contains("install matching versions")
            && !m.contains("restart the engine"),
        "{m}"
    );
    assert_eq!(fix(&value), format!("ssh {DEST} teapot --version"));
}

/// A real sshd fixture (the module docs). The test binds port 0 and keeps the
/// listener; a thread accepts and runs one `sshd -i` per connection with the
/// connection as its stdin and stdout (bn-sby1).
struct Sshd {
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    children: Arc<Mutex<Vec<Child>>>,
    acceptor: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(acceptor) = self.acceptor.take() {
            let _ = acceptor.join();
        }
        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        for child in children.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Sshd {
    /// Starts it for `world`; `Err` says why it cannot run here.
    fn start(world: &World) -> Result<Self, String> {
        Self::start_with(world, None)
    }

    /// bn-1kh7c: [`Sshd::start`] with `MaxSessions` set to `max`.
    fn start_max_sessions(world: &World, max: usize) -> Result<Self, String> {
        Self::start_config(world, None, &format!("MaxSessions {max}\n"))
    }

    /// [`Sshd::start`] with a user key that needs `passphrase`, and the
    /// client allowed to ask for it (no `BatchMode`).
    fn start_with(world: &World, passphrase: Option<&str>) -> Result<Self, String> {
        Self::start_config(world, passphrase, "")
    }

    /// [`Sshd::start_with`], with `extra` at the end of sshd's config.
    fn start_config(world: &World, passphrase: Option<&str>, extra: &str) -> Result<Self, String> {
        // sshd is in /usr/sbin on Debian and Ubuntu (CI), /usr/bin on Arch.
        let sshd = facility::probe(Facility::Sshd)?.expect("the probe names sshd");
        let dir = world.root().join("sshd");
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("no socket: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        write_fixture(world, &dir, port, passphrase, extra);
        let config = dir.join("sshd_config");
        // The config and the host key are read per connection: say now when
        // sshd cannot run here, as a skip, not as a failed login later.
        let check = Command::new(&sshd)
            .arg("-t")
            .arg("-f")
            .arg(&config)
            .output()
            // skip-guard: the fixture's config check; its failure is needs(Facility::Sshd)'s reason
            .map_err(|e| format!("sshd does not start: {e}"))?;
        if !check.status.success() {
            return Err(format!(
                "sshd does not accept its config: {}",
                String::from_utf8_lossy(&check.stderr)
            ));
        }
        let log = fs::File::create(dir.join("sshd.log")).expect("log");
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let children: Arc<Mutex<Vec<Child>>> = Arc::default();
        let acceptor = {
            let (stop, children) = (Arc::clone(&stop), Arc::clone(&children));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let Ok((stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    stream.set_nonblocking(false).expect("blocking");
                    let socket = std::os::fd::OwnedFd::from(stream);
                    let spawned = Command::new(&sshd)
                        .args(["-i", "-e", "-f"])
                        .arg(&config)
                        .stdin(Stdio::from(socket.try_clone().expect("dup socket")))
                        .stdout(Stdio::from(socket))
                        .stderr(log.try_clone().expect("dup log"))
                        .spawn();
                    match spawned {
                        Ok(child) => {
                            let mut all = children.lock().unwrap_or_else(PoisonError::into_inner);
                            // Finished sessions are reaped as new ones start.
                            all.retain_mut(|c| c.try_wait().is_ok_and(|done| done.is_none()));
                            all.push(child);
                        }
                        Err(e) => {
                            use std::io::Write as _;
                            let _ = writeln!(&log, "the test could not start sshd -i: {e}");
                        }
                    }
                }
            })
        };
        Ok(Self {
            dir,
            stop,
            children,
            acceptor: Some(acceptor),
        })
    }

    /// `PATH` with the client wrapper first.
    fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.dir.join("client-bin").display())
    }

    /// bn-1kh7c: `PATH` with the counting client wrapper first: it counts
    /// the ssh processes that run a session at once (all but `ssh -O`), and
    /// keeps the most ([`Sshd::most_at_once`]).
    fn counting_path(&self) -> String {
        format!(
            "{}:/usr/bin:/bin",
            self.dir.join("client-count-bin").display()
        )
    }

    /// bn-1kh7c: the most ssh sessions the counting wrapper saw run at
    /// once.
    fn most_at_once(&self) -> usize {
        fs::read_to_string(self.dir.join("count.peak"))
            .unwrap_or_default()
            .trim()
            .parse()
            .unwrap_or(0)
    }

    /// bn-1kh7c: how many sessions sshd refused (`MaxSessions`).
    fn refused(&self) -> usize {
        self.log().matches("no more sessions").count()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("sshd.log")).unwrap_or_default()
    }

    /// bn-1j78: how many logins sshd accepted (one per ssh connection that
    /// authenticated).
    fn logins(&self) -> usize {
        self.log().matches("Accepted publickey for ").count()
    }

    /// bn-1j78: how many sessions sshd started (one per `teapot engine
    /// pipe`, whether it came on its own connection or a shared one).
    fn sessions(&self) -> usize {
        self.log().matches("Starting session: ").count()
    }

    /// bn-w1ky2: from now on each session's requests are counted
    /// ([`Sshd::requests`]).
    fn count_requests(&self) {
        fs::create_dir_all(self.dir.join("requests")).expect("made");
        fs::create_dir_all(self.dir.join("fifos")).expect("made");
        fs::write(self.dir.join("count-requests"), "").expect("written");
    }

    /// bn-w1ky2: the requests each counted session carried, one entry a
    /// session, and how many of them were `command`.
    fn requests(&self, command: &str) -> Vec<(usize, usize)> {
        let Ok(entries) = fs::read_dir(self.dir.join("requests")) else {
            return Vec::new();
        };
        let name = format!("\"command\":\"{command}\"");
        entries
            .flatten()
            .map(|e| {
                let text = fs::read_to_string(e.path()).unwrap_or_default();
                let requests: Vec<&str> = text
                    .lines()
                    .filter(|l| l.contains("\"type\":\"request\""))
                    .collect();
                (
                    requests.len(),
                    requests.iter().filter(|l| l.contains(&name)).count(),
                )
            })
            .collect()
    }

    /// `/usr/bin/ssh` with the fixture's config.
    /// bn-1kh7c: `lines` added to the client's `Host fixture` entry.
    fn client_config(&self, lines: &str) {
        let config = self.dir.join("ssh_config");
        let mut text = fs::read_to_string(&config).expect("the client's config");
        text.push_str(lines);
        fs::write(&config, text).expect("written");
    }

    fn ssh(&self) -> Command {
        let mut cmd = Command::new("/usr/bin/ssh"); // skip-guard: a fixture program, run with expect: the test fails without it
        cmd.arg("-F").arg(self.dir.join("ssh_config"));
        cmd.stdin(Stdio::null());
        cmd
    }
}

/// The fixture's keys, configs and scripts under `dir` (the module docs):
/// sshd's config and `ForceCommand` session script, the client's config,
/// known hosts and `ssh` wrapper.
fn write_fixture(world: &World, dir: &Path, port: u16, passphrase: Option<&str>, extra: &str) {
    fs::create_dir_all(dir.join("client-bin")).expect("dirs");
    fs::create_dir_all(dir.join("client-count-bin")).expect("dirs");
    fs::create_dir_all(dir.join("remote-bin")).expect("dirs");
    keygen(&dir.join("host_key"));
    keygen_with(&dir.join("user_key"), passphrase.unwrap_or_default());
    fs::copy(dir.join("user_key.pub"), dir.join("authorized_keys")).expect("authorized keys");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_teapot"), dir.join("remote-bin/teapot"))
        .expect("link teapot");
    let quote = |p: &Path| shell::word(&p.to_string_lossy());
    // bn-w1ky2: with the file `count-requests` there, each session's
    // standard input is also copied to `requests/<pid>` (the hello, then a
    // line per request), and on through a FIFO to the command. The copy and
    // the command are separate jobs, and this shell waits for the command
    // alone: the copy ends only when the client closes the session's input,
    // which a client waiting for a failed command's ssh to exit never does.
    // The copy holds no session output, and this shell lets go of it, so
    // the session's output ends when the command's does.
    let session = format!(
        "#!/bin/sh\nexport PATH={}:/usr/bin:/bin\nexport HOME={}\nexport XDG_RUNTIME_DIR={}\nexport XDG_DATA_HOME={}\nexport XDG_STATE_HOME={}\nunset XDG_CACHE_HOME TEAPOT_FORMAT\nif [ -e {count} ]; then\n    fifo={fifos}/$$\n    mkfifo \"$fifo\" || exit 1\n    exec 3<&0\n    tee -a {requests}/$$ <&3 >\"$fifo\" 2>/dev/null 3<&- &\n    /bin/sh -c \"$SSH_ORIGINAL_COMMAND\" <\"$fifo\" 3<&- &\n    command=$!\n    exec 0<&- 1>&- 2>&- 3<&-\n    wait \"$command\"\n    status=$?\n    rm -f \"$fifo\"\n    exit $status\nfi\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n",
        quote(&dir.join("remote-bin")),
        quote(world.root()),
        quote(&world.root().join("run")),
        quote(&world.root().join("data")),
        quote(&world.root().join("state")),
        count = quote(&dir.join("count-requests")),
        requests = quote(&dir.join("requests")),
        fifos = quote(&dir.join("fifos")),
    );
    write_script(&dir.join("session.sh"), &session);
    fs::write(
        dir.join("sshd_config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile none\nUsePAM no\nStrictModes no\nAuthorizedKeysFile {}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserEnvironment no\nForceCommand {}\nLogLevel VERBOSE\n{extra}",
            dir.join("host_key").display(),
            dir.join("authorized_keys").display(),
            dir.join("session.sh").display(),
        ),
    )
    .expect("sshd config");
    let user = String::from_utf8(
        Command::new("id")
            .arg("-un")
            .output()
            .expect("id runs")
            .stdout,
    )
    .expect("utf-8")
    .trim()
    .to_owned();
    fs::write(
        dir.join("ssh_config"),
        format!(
            "Host fixture\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n  IdentityFile {}\n  IdentitiesOnly yes\n  BatchMode {}\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  ControlMaster no\n  ControlPath none\n  ControlPersist no\n",
            dir.join("user_key").display(),
            if passphrase.is_some() { "no" } else { "yes" },
            dir.join("known_hosts").display(),
        ),
    )
    .expect("ssh config");
    let host_key = fs::read_to_string(dir.join("host_key.pub")).expect("host key");
    fs::write(
        dir.join("known_hosts"),
        format!("[127.0.0.1]:{port} {host_key}"),
    )
    .expect("known hosts");
    write_script(
        &dir.join("client-bin/ssh"),
        &format!(
            "#!/bin/sh\nexec /usr/bin/ssh -F {} \"$@\"\n",
            quote(&dir.join("ssh_config"))
        ),
    );
    // bn-1kh7c: the same ssh, counted while it runs, under a lock: `now`
    // is how many run, `peak` the most at once. It exits only after its ssh
    // has, so teapot sees a session end after the count went down.
    write_script(
        &dir.join("client-count-bin/ssh"),
        &format!(
            "#!/bin/sh\n\
             case \" $* \" in *\" -O \"*) exec /usr/bin/ssh -F {config} \"$@\";; esac\n\
             /usr/bin/flock {count}.lock /bin/sh -c 'n=$(( $(cat \"$1.now\" 2>/dev/null || echo 0) + 1 )); echo $n > \"$1.now\"; [ $n -le $(cat \"$1.peak\" 2>/dev/null || echo 0) ] || echo $n > \"$1.peak\"' - {count}\n\
             /usr/bin/ssh -F {config} \"$@\"\n\
             status=$?\n\
             /usr/bin/flock {count}.lock /bin/sh -c 'echo $(( $(cat \"$1.now\") - 1 )) > \"$1.now\"' - {count}\n\
             exit $status\n",
            config = quote(&dir.join("ssh_config")),
            count = quote(&dir.join("count")),
        ),
    );
}

fn keygen(path: &Path) {
    keygen_with(path, "");
}

fn keygen_with(path: &Path, passphrase: &str) {
    let out = Command::new("/usr/bin/ssh-keygen") // skip-guard: a fixture program, run with expect: the test fails without it
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            passphrase,
            "-C",
            "teapot-test",
            "-f",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen runs");
    assert!(out.status.success(), "ssh-keygen: {out:?}");
}

fn write_script(path: &Path, text: &str) {
    fs::write(path, text).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// The TUI under `script(1)`: its terminal output so far and its keyboard.
struct Tui {
    child: Child,
    stdin: ChildStdin,
    output: PipeReader,
}

impl Tui {
    fn open(world: &World, sshd: &Sshd) -> Self {
        Self::open_with(world, sshd, &[])
    }

    /// [`Tui::open`] with more environment: a variable set, or with `None`
    /// unset.
    fn open_with(world: &World, sshd: &Sshd, env: &[(&str, Option<&Path>)]) -> Self {
        let inner = "stty cols 120 rows 30\nexec \"$TEAPOT_TEST_TUI_BIN\" --remote fixture --project \"$TEAPOT_TEST_TUI_PROJECT\"\n";
        let mut cmd = Command::new("/usr/bin/script"); // skip-guard: a fixture program, run with expect: the test fails without it
        cmd.args(["-qec", inner, "/dev/null"]);
        world.environment(&mut cmd);
        cmd.env("PATH", sshd.path())
            .env("TERM", "xterm")
            .env("SHELL", "/bin/sh") // skip-guard: test data: a path given to the code under test, never looked up here
            .env("TEAPOT_TEST_TUI_BIN", env!("CARGO_BIN_EXE_teapot"))
            .env("TEAPOT_TEST_TUI_PROJECT", world.project())
            .env("XDG_RUNTIME_DIR", world.tui_run())
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_ASKPASS_REQUIRE")
            .env_remove("DISPLAY");
        for (name, value) in env {
            match value {
                Some(value) => cmd.env(name, value),
                None => cmd.env_remove(name),
            };
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script(1) runs");
        let stdin = child.stdin.take().expect("stdin");
        let output = PipeReader::spawn(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin,
            output,
        }
    }

    fn seen(&self) -> String {
        self.output.text()
    }

    /// bn-1j78: until `text` is on the screen, compared without blanks or
    /// terminal escapes (the renderer skips cells that did not change, a
    /// blank among them).
    fn wait_for_words(&self, text: &str) {
        let want: String = text.split_whitespace().collect();
        let deadline = Instant::now() + GUARD;
        while !plain(&self.seen()).contains(&want) {
            assert!(
                Instant::now() < deadline,
                "never saw {text:?} in {:?}",
                plain(&self.seen())
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// Until the TUI has exited and its output has been read to the end
    /// (bn-16vk: the exit alone does not mean the reader thread has taken
    /// the last bytes from the pipe); its exit code.
    fn wait_exit(&mut self) -> Option<i32> {
        let deadline = Instant::now() + GUARD;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                self.output.drain();
                return status.code();
            }
            assert!(
                Instant::now() < deadline,
                "still running: {:?}",
                self.seen()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn wait_for(&self, text: &str) {
        let deadline = Instant::now() + GUARD;
        while !self.seen().contains(text) {
            assert!(
                Instant::now() < deadline,
                "never saw {text:?} in {:?}",
                self.seen()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// `q`; the exit code once it is gone.
    fn quit(&mut self) -> Option<i32> {
        self.stdin.write_all(b"q").expect("key");
        self.stdin.flush().expect("flush");
        self.wait_exit()
    }
}

impl Drop for Tui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Terminal output without its escape sequences and blanks.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.next() {
                Some('[') => {
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    for c in chars.by_ref() {
                        if c == '\u{7}' {
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else if !c.is_whitespace() && !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// An origin on loopback that answers every request with 200.
fn origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin");
    let address = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut stream = bounded(stream);
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        }
    });
    address
}

/// Through a real sshd: `proxy status` names the remote engine, the TUI
/// attaches and shows a flow the engine captured, quitting it leaves the
/// engine running, and a host key that does not match is refused by SSH.
#[test]
fn a_real_ssh_session_attaches_the_cli_and_the_tui() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    let listener = world.start();
    let holder = world.holder().expect("an engine");
    let remote = |args: &[&str]| -> (i32, Value) {
        let project = world.project_text();
        let mut all = vec!["--remote", "fixture", "--project", &project];
        all.extend_from_slice(args);
        all.push("--json");
        let mut cmd = world.command(&all);
        cmd.env("PATH", sshd.path());
        World::json_of(&cmd.output().expect("teapot runs"))
    };

    let (exit, value) = remote(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}\nsshd: {}", sshd.log());
    let identity = &value["proxy"]["remote"];
    assert_eq!(identity["dest"], "fixture");
    assert_eq!(identity["instance"], holder.instance.as_str());
    assert_eq!(identity["build"], env!("CARGO_PKG_VERSION"));
    assert!(identity["project"].as_str().is_some_and(|p| p.len() == 32));

    let mut tui = Tui::open(&world, &sshd);
    tui.wait_for("fixture:my proj");
    let origin = origin();
    let mut stream = bounded(TcpStream::connect(&listener).expect("proxy"));
    write!(
        stream,
        "GET http://{origin}/over-ssh-event HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("request");
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tui.wait_for("/over-ssh-event");
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());

    // Quitting detached: the same engine runs, and no TUI stays attached.
    assert_eq!(world.holder().map(|h| h.instance), Some(holder.instance));
    wait_for("the TUI to detach", || {
        let (exit, value) = world.local(&["clients", "list"]);
        exit == 0 && value["clients"].as_array().is_some_and(Vec::is_empty)
    });
    let (exit, value) = world.local(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["proxy"]["engine"]["listener"], listener.as_str());

    // Another host key under the fixture's name: SSH refuses it.
    keygen(&sshd.dir.join("other_key"));
    let other = fs::read_to_string(sshd.dir.join("other_key.pub")).expect("key");
    let known = fs::read_to_string(sshd.dir.join("known_hosts")).expect("known");
    let host = known.split(' ').next().expect("host").to_owned();
    fs::write(sshd.dir.join("known_hosts"), format!("{host} {other}")).expect("write");
    let (exit, value) = remote(&["proxy", "status"]);
    assert_eq!((exit, reason(&value)), (2, "ssh-failed"), "{value:#}");
    assert!(
        message(&value).contains("Host key verification failed"),
        "{value:#}"
    );

    world.stop();
}

/// bn-1j78: the directories of the ssh masters of the TUIs attached now,
/// under the runtime directory (`$XDG_RUNTIME_DIR/teapot/ssh-*`).
fn control_dirs(world: &World) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(world.tui_run().join("teapot")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("ssh-"))
        .map(|e| e.path())
        .collect()
}

/// The master on `socket`'s pid, from `ssh -O check`; `None` when none
/// answers there.
fn master_pid(sshd: &Sshd, socket: &Path) -> Option<u32> {
    let out = sshd
        .ssh()
        .arg("-o")
        .arg(format!("ControlPath={}", socket.display()))
        .args(["-O", "check", "fixture"])
        .output()
        .expect("ssh runs");
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return None;
    }
    let pid = said.split("pid=").nth(1)?.split(')').next()?;
    pid.trim().parse().ok()
}

/// The TUI's first connection and the wait until the engine has answered
/// `polls` status requests (bn-wrh3k: not a count of sessions, which the
/// pool of kept sessions decides); the one master directory. The caller
/// has called [`Sshd::count_requests`] before it opened the TUI.
fn attached(world: &World, sshd: &Sshd, tui: &Tui, polls: usize) -> PathBuf {
    tui.wait_for("fixture:my proj");
    wait_for(&format!("{polls} status polls"), || {
        sshd.requests("proxy.status")
            .iter()
            .map(|r| r.1)
            .sum::<usize>()
            >= polls
    });
    let dirs = control_dirs(world);
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    dirs.into_iter().next().expect("one")
}

/// bn-1j78: a TUI attach logs in to sshd once. Its first connection starts
/// an ssh master, and the event stream and every status poll (one each
/// 2 s) run through it on sessions. Four status polls (about 6 s) are
/// enough, and bn-wrh3k counts them as requests, not sessions, since the
/// pool decides how many sessions they use: without the master every
/// session is its own login, and the login count does not grow with time,
/// only with connections. The fixture's ssh config says `ControlMaster no`,
/// `ControlPath none` and `ControlPersist no`: teapot's own options win.
/// The master's directory is 0700 while the TUI runs; after quit it and the
/// master are gone.
#[test]
fn a_tui_attach_logs_in_once_for_all_its_connections() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    world.start();
    sshd.count_requests();
    let mut tui = Tui::open(&world, &sshd);
    attached(&world, &sshd, &tui, 4);
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());

    let dirs = control_dirs(&world);
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    let dir = &dirs[0];
    let meta = fs::symlink_metadata(dir).expect("the master's directory");
    assert!(meta.is_dir(), "{meta:?}");
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    let socket = dir.join("m");
    let pid = master_pid(&sshd, &socket).expect("a master");
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());

    assert!(
        control_dirs(&world).is_empty(),
        "{:?}",
        control_dirs(&world)
    );
    wait_for("the master to end", || {
        !Path::new(&format!("/proc/{pid}")).exists()
    });
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    world.stop();
}

/// bn-1kh7c: the most sessions a TUI attach keeps open at once over its
/// shared ssh connection (`remote::SESSIONS` in the binary: two fewer than
/// sshd's default `MaxSessions`, 10).
const TUI_SESSIONS: usize = 8;

/// bn-1kh7c: a TUI attach works within sshd's default `MaxSessions` (10).
/// Its event stream and flow streams each run a session of their own
/// through the master, its pollers and calls run on sessions it keeps
/// between calls (bn-w1ky2), and more of them want one at once than sshd
/// allows, most of all at start and under load. The TUI keeps at most
/// eight open, kept ones included: the counting ssh wrapper never sees
/// more running at once, and sshd refuses none. Before bn-1kh7c the TUI opened one whenever it
/// wanted, and sshd refused sessions in every run of
/// `a_real_ssh_session_attaches_the_cli_and_the_tui` under load.
#[test]
fn a_tui_attach_keeps_within_sshds_default_max_sessions() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    if !has(Facility::Flock) {
        return;
    }
    sshd.count_requests();
    world.start();
    let counting = PathBuf::from(sshd.counting_path());
    let mut tui = Tui::open_with(&world, &sshd, &[("PATH", Some(&counting))]);
    tui.wait_for("fixture:my proj");
    // The start's burst, then the pollers beside the streams: sixty
    // requests in all.
    wait_for("sixty requests", || {
        sshd.requests("").iter().map(|r| r.0).sum::<usize>() >= 60
    });
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    let most = sshd.most_at_once();
    assert!(
        (1..=TUI_SESSIONS).contains(&most),
        "{most} ssh sessions ran at once\nsshd: {}",
        sshd.log()
    );
    assert_eq!(sshd.refused(), 0, "{}", sshd.log());
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    world.stop();
}

/// bn-1kh7c: sshd that allows fewer sessions than the TUI keeps open
/// (`MaxSessions 4`: enough for the attach, not for the streams and
/// pollers after it). The refusal is said once, clearly: the status line
/// names it and `MaxSessions`, and stays until quit. The TUI fails closed:
/// it asks sshd for no session after that (sessions already asked for may
/// still be answered, so the count is taken a moment later), and it never
/// logs in again.
#[test]
fn a_session_sshd_refuses_is_said_once_and_no_more_are_opened() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start_max_sessions(&world, 4)) else {
        return;
    };
    world.start();
    let mut tui = Tui::open(&world, &sshd);
    tui.wait_for("fixture:my proj");
    tui.wait_for_words(
        "sshd on fixture refused a session (MaxSessions under 10); the TUI opens no more",
    );
    assert!(sshd.refused() >= 1, "{}", sshd.log());
    // Sessions asked for before the refusal was known are answered.
    std::thread::sleep(Duration::from_secs(2));
    // Then none is asked for: over two more status polls and four scope
    // polls, sshd neither starts nor refuses one.
    let asked = sshd.sessions() + sshd.refused();
    std::thread::sleep(Duration::from_millis(4500));
    assert_eq!(sshd.sessions() + sshd.refused(), asked, "{}", sshd.log());
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// bn-w1ky2: short calls (the status poll every 2 s, the other pollers, a
/// view's reads, each tick a burst of about six at once) run on sessions
/// the attach keeps idle between calls, so sshd starts fewer sessions than
/// the TUI makes requests, and a session carries more than one status
/// poll. Before bn-w1ky2 each call was a session of
/// its own: no session carried more than one request, and the sessions
/// outnumbered the requests (the first connection carries none). The ssh
/// processes of the attach are counted while it runs, and after quit none
/// is left: the kept sessions and the master end with the attach.
#[test]
fn short_calls_reuse_kept_sessions_and_no_ssh_is_left_after_quit() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    sshd.count_requests();
    world.start();
    let mut tui = Tui::open(&world, &sshd);
    tui.wait_for("fixture:my proj");
    // Which kept session a poll gets is the pool's business, so this waits
    // for a session with two of them, not for a number of polls. The sessions
    // are counted before the requests: one opened in between can only add
    // requests.
    let (mut sessions, mut counted) = (0, Vec::new());
    wait_for("six status polls, two of them on one session", || {
        sessions = sshd.sessions();
        counted = sshd.requests("proxy.status");
        counted.iter().map(|r| r.1).sum::<usize>() >= 6 && counted.iter().any(|r| r.1 >= 2)
    });
    let requests: usize = counted.iter().map(|r| r.0).sum();
    assert!(
        sessions < requests,
        "{sessions} sessions for {requests} requests: {counted:?}"
    );
    let running = teapot_test_support::procs::mentioning(world.tui_tmp.path());
    assert!(
        (2..=TUI_SESSIONS + 1).contains(&running.len()),
        "the master and the sessions: {running:?}"
    );

    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    teapot_test_support::procs::wait_none_left(world.tui_tmp.path(), GUARD)
        .expect("no ssh of the attach is left");
    assert_eq!(
        teapot_test_support::procs::mentioning(world.tui_tmp.path()),
        Vec::<(u32, String)>::new()
    );
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    world.stop();
}

/// bn-w1ky2: an attach is bound to the canonical project root its first
/// session found; every later session names it absolutely. The TUI
/// attaches with `--project` naming a link to the project. Its first ssh
/// names the link; every later one names the project's canonical
/// directory. After the attach the link is repointed to a directory with
/// no engine: the status polls go on, on the project attached to, and the
/// TUI shows no error.
#[test]
fn an_attach_names_its_first_sessions_project_root_in_every_later_session() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    // Every ssh the TUI runs, its arguments on a line.
    let runs = sshd.dir.join("runs");
    let bin = sshd.dir.join("args-bin");
    fs::create_dir_all(&bin).expect("made");
    write_script(
        &bin.join("ssh"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec /usr/bin/ssh -F {} \"$@\"\n",
            shell::word(&runs.to_string_lossy()),
            shell::word(&sshd.dir.join("ssh_config").to_string_lossy()),
        ),
    );
    let path = format!("{}:/usr/bin:/bin", bin.display());
    world.start();
    sshd.count_requests();
    let status = || -> usize { sshd.requests("proxy.status").iter().map(|r| r.1).sum() };
    let links = world.root().join("links");
    fs::create_dir_all(&links).expect("made");
    // Named as the project is: the TUI shows the name it was given.
    let link = links.join("my proj");
    std::os::unix::fs::symlink(world.project(), &link).expect("a link");
    let mut tui = Tui::open_with(
        &world,
        &sshd,
        &[
            ("PATH", Some(Path::new(&path))),
            ("TEAPOT_TEST_TUI_PROJECT", Some(&link)),
        ],
    );
    tui.wait_for("fixture:my proj");
    wait_for("two status polls", || status() >= 2);

    let elsewhere = world.root().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("made");
    let new = links.join("my proj.new");
    std::os::unix::fs::symlink(&elsewhere, &new).expect("a link");
    fs::rename(&new, &link).expect("swapped at once");
    let polled = status();
    wait_for("four more status polls", || status() >= polled + 4);

    let root = fs::canonicalize(world.project()).expect("the project");
    let root_word = shell::word(root.to_str().expect("utf-8"));
    let link_word = shell::word(&link.to_string_lossy());
    let ran = fs::read_to_string(&runs).expect("the TUI ran ssh");
    let pipes: Vec<&str> = ran.lines().filter(|r| r.contains("engine pipe")).collect();
    assert!(pipes.len() >= 2, "{ran}");
    assert!(
        pipes[0].ends_with(&format!("--project {link_word}")),
        "{ran}"
    );
    for run in &pipes[1..] {
        assert!(run.ends_with(&format!("--project {root_word}")), "{ran}");
    }
    let seen = plain(&tui.seen());
    assert!(
        !seen.contains("wrong-engine") && !seen.contains("engine has stopped"),
        "{seen}"
    );
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// bn-2w3gf: the project's real directory holds a character the remote
/// shell cannot be given (`#`), and `--project` names it by a link that
/// passes. The attach is refused, naming the directory and the character;
/// it does not go on bound to the link, which a later repoint would send to
/// another project. No ssh of the attach is left.
#[test]
fn an_attach_whose_project_root_cannot_be_named_is_refused() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    let real = world.root().join("real#1");
    fs::create_dir_all(&real).expect("made");
    let real = fs::canonicalize(&real).expect("the project");
    let real_text = real.to_str().expect("utf-8").to_owned();
    let started = world
        .command(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--project",
            &real_text,
            "--json",
        ])
        .output()
        .expect("teapot runs");
    assert_eq!(code(&started), 0, "{}", stderr(&started));
    let links = world.root().join("links");
    fs::create_dir_all(&links).expect("made");
    let link = links.join("my proj");
    std::os::unix::fs::symlink(&real, &link).expect("a link");
    let mut tui = Tui::open_with(&world, &sshd, &[("TEAPOT_TEST_TUI_PROJECT", Some(&link))]);
    let exit = tui.wait_exit();
    let seen = plain(&tui.seen());
    assert_eq!(exit, Some(1), "{seen}");
    assert!(seen.contains("real#1"), "{seen}");
    assert!(seen.contains("remote-project-path"), "{seen}");
    // `plain` drops the blanks.
    assert!(seen.contains("cannotattach"), "{seen}");
    teapot_test_support::procs::wait_none_left(world.tui_tmp.path(), GUARD)
        .expect("no ssh of the attach is left");
    let stopped = world
        .command(&["proxy", "stop", "--timeout", "10", "--project", &real_text])
        .output()
        .expect("teapot runs");
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
}

/// bn-2w3gf (th-3of95h): the project's real directory has a byte that is
/// not UTF-8, so the pipe cannot name it in its welcome. `--project` is an
/// ASCII link to it. The attach is refused all the same, and does not go on
/// bound to the link. No ssh of the attach is left.
#[test]
fn an_attach_whose_project_root_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStringExt as _;
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    let real = world.root().join(std::ffi::OsString::from_vec(vec![
        b'r', b'e', b'a', b'l', 0xff,
    ]));
    fs::create_dir_all(&real).expect("made");
    let links = world.root().join("links");
    fs::create_dir_all(&links).expect("made");
    let link = links.join("my proj");
    std::os::unix::fs::symlink(&real, &link).expect("a link");
    let project = |args: &[&str]| {
        let mut cmd = world.command(args);
        cmd.arg("--project").arg(&link).arg("--json");
        cmd.output().expect("teapot runs")
    };
    let started = project(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(code(&started), 0, "{}", stderr(&started));
    let mut tui = Tui::open_with(&world, &sshd, &[("TEAPOT_TEST_TUI_PROJECT", Some(&link))]);
    let exit = tui.wait_exit();
    let seen = plain(&tui.seen());
    assert_eq!(exit, Some(1), "{seen}");
    assert!(seen.contains("remote-project-path"), "{seen}");
    // `plain` drops the blanks.
    assert!(seen.contains("cannotattach"), "{seen}");
    assert!(seen.contains("notUTF-8"), "{seen}");
    teapot_test_support::procs::wait_none_left(world.tui_tmp.path(), GUARD)
        .expect("no ssh of the attach is left");
    let stopped = project(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
}

/// bn-w1ky2: the engine at the attach's project root changes: it stops
/// and a new one starts there. The kept sessions end with the old engine;
/// each new session names the same root and reaches the new engine, whose
/// instance is not the one attached to, so the call is refused
/// (`wrong-engine`) before any request is sent: sshd starts sessions, but
/// none carries a request, and the TUI shows the proxy offline, never the
/// new engine's listener.
#[test]
fn a_new_engine_at_the_attached_root_is_refused() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    world.start();
    sshd.count_requests();
    let status = || -> usize { sshd.requests("proxy.status").iter().map(|r| r.1).sum() };
    let mut tui = Tui::open(&world, &sshd);
    tui.wait_for("fixture:my proj");
    wait_for("two status polls", || status() >= 2);
    let first = world.holder().expect("an engine");
    world.stop();
    teapot_test_support::procs::wait_gone(first.pid, GUARD).expect("the engine ended");
    let listener = world.start();
    assert_ne!(world.holder().expect("an engine").instance, first.instance);
    let requests = || -> usize { sshd.requests("").iter().map(|r| r.0).sum() };
    let (sessions, sent) = (sshd.sessions(), requests());
    // The next poll needs a session: the kept ones ended with the old
    // engine. How many more the pool opens after that is its own business
    // (bn-wrh3k), so the wait is for one.
    wait_for("a new session", || sshd.sessions() > sessions);
    tui.wait_for("proxy offline");
    assert_eq!(requests(), sent, "a request reached the new engine");
    let port = listener.rsplit(':').next().expect("a port");
    assert!(
        !plain(&tui.seen()).contains(&format!("proxy:{port}")),
        "{}",
        plain(&tui.seen())
    );
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// bn-1kh7c (th-1l8imt): a pipe of this test's that ssh opens by its name
/// in `/proc`, as teapot gives it (`-E /proc/<pid>/fd/<n>`), read on a
/// thread until every writer has closed it: ssh's, and the one returned
/// (drop it once ssh has exited). Both ends are close-on-exec: ssh, which
/// closes what it inherits above standard error, opens it by name.
fn proc_pipe() -> (
    String,
    std::io::PipeWriter,
    std::thread::JoinHandle<Vec<u8>>,
) {
    use std::os::fd::AsRawFd as _;
    let (mut reader, writer) = std::io::pipe().expect("a pipe");
    let path = format!("/proc/{}/fd/{}", std::process::id(), writer.as_raw_fd());
    let read = std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = reader.read_to_end(&mut all);
        all
    });
    (path, writer, read)
}

/// bn-1kh7c (th-2dw9ja, th-1l8imt): OpenSSH logs a refused session to the
/// pipe `-E /proc/<pid>/fd/<n>` names, and not to standard error. sshd
/// allows one session (`MaxSessions 1`), and a master's own session holds
/// it. A second session through the master is refused: the mux client's
/// line comes through teapot's kind of pipe, and standard error, which
/// carries only the remote side's words, holds no refusal. So teapot
/// reads a refusal from that pipe alone, and nothing the remote side
/// writes can be one.
#[test]
fn ssh_logs_a_refused_session_to_teapots_pipe_not_standard_error() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start_max_sessions(&world, 1)) else {
        return;
    };
    let socket = world.tui_run().join("m");
    let control = format!("ControlPath={}", socket.display());
    let mut master = sshd
        .ssh()
        .args([
            "-o",
            "ControlMaster=yes",
            "-o",
            &control,
            "-o",
            "ControlPersist=no",
        ])
        .args(["-T", "fixture", "sleep 600"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("ssh runs");
    wait_for("the master's session", || {
        sshd.sessions() >= 1 && master_pid(&sshd, &socket).is_some()
    });
    let (log, own, read) = proc_pipe();
    let second = sshd
        .ssh()
        .args(["-E", &log])
        .args([
            "-o",
            "ControlMaster=no",
            "-o",
            &control,
            "-o",
            "ControlPersist=no",
        ])
        .args(["-o", "ProxyCommand=false", "-o", "LogLevel=ERROR"])
        .args(["-T", "fixture", "true"])
        .output()
        .expect("ssh runs");
    drop(own);
    let logged = String::from_utf8_lossy(&read.join().expect("read")).into_owned();
    let _ = master.kill();
    let _ = master.wait();
    assert_eq!(second.status.code(), Some(255), "{second:?}");
    assert!(
        logged.lines().any(|line| line.trim_end_matches('\r')
            == "mux_client_request_session: session request failed: Session open refused by peer"),
        "{logged:?}"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(!stderr.contains("refused"), "{stderr:?}");
    assert_eq!(sshd.refused(), 1, "{}", sshd.log());
}

/// bn-1kh7c (th-1l8imt): `-o LogLevel=ERROR` on the command line wins over
/// a user's `LogLevel DEBUG3`: over 20 MB of remote output ssh logs
/// nothing to its pipe (it had no error), where without the option the
/// same run logs its packet traces, far past what teapot keeps. So the
/// remote side's traffic cannot grow ssh's log.
#[test]
fn a_users_debug3_cannot_raise_what_ssh_logs() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    sshd.client_config("  LogLevel DEBUG3\n");
    let bytes = 20_000_000_usize;
    let run = |options: &[&str]| -> Vec<u8> {
        let (log, own, read) = proc_pipe();
        let out = sshd
            .ssh()
            .args(["-E", &log])
            .args(options)
            .args(["-T", "fixture", &format!("head -c {bytes} /dev/zero")])
            .stderr(Stdio::null())
            .output()
            .expect("ssh runs");
        drop(own);
        assert_eq!(out.status.code(), Some(0), "{}", sshd.log());
        assert_eq!(out.stdout.len(), bytes);
        read.join().expect("read")
    };
    let debug = run(&[]);
    let text = String::from_utf8_lossy(&debug);
    assert!(text.contains("debug3:"), "{text}");
    assert!(debug.len() > 16 * 1024, "{}", debug.len());
    let errors_only = run(&["-o", "LogLevel=ERROR"]);
    assert_eq!(
        String::from_utf8_lossy(&errors_only),
        "",
        "ssh logged more than errors"
    );
}

/// bn-1kh7c (th-1l8imt): a TUI attach whose user's ssh config says
/// `LogLevel DEBUG3`, under sustained traffic (150 requests through the
/// engine, each an event the stream carries over ssh, and the status
/// polls). Every ssh the TUI ran (the first connection, whose ssh forks the
/// master, and each connection through it) was given `-o LogLevel=ERROR`
/// and `-E` a pipe of the TUI's named in `/proc`; no ssh of the attach,
/// the master included, holds a file open, and nothing but the master's
/// socket is made in the attach's directory.
#[test]
#[expect(clippy::too_many_lines, reason = "one attach, checked in full")]
fn a_tui_attach_under_debug3_logs_to_pipes_only() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    sshd.client_config("  LogLevel DEBUG3\n");
    // Every ssh the TUI runs, its arguments on a line.
    let runs = sshd.dir.join("runs");
    let bin = sshd.dir.join("args-bin");
    fs::create_dir_all(&bin).expect("made");
    write_script(
        &bin.join("ssh"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec /usr/bin/ssh -F {} \"$@\"\n",
            shell::word(&runs.to_string_lossy()),
            shell::word(&sshd.dir.join("ssh_config").to_string_lossy()),
        ),
    );
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let listener = world.start();
    // bn-w1ky2: status polls run on kept sessions, so they are counted as
    // requests, not as sessions.
    sshd.count_requests();
    let status = || -> usize { sshd.requests("proxy.status").iter().map(|r| r.1).sum() };
    let mut tui = Tui::open_with(&world, &sshd, &[("PATH", Some(Path::new(&path)))]);
    let dir = attached(&world, &sshd, &tui, 2);
    let origin = origin();
    for i in 0..150 {
        let mut stream = bounded(TcpStream::connect(&listener).expect("proxy"));
        write!(
            stream,
            "GET http://{origin}/debug3-{i} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("request");
        let mut reply = String::new();
        let _ = stream.read_to_string(&mut reply);
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }
    tui.wait_for("/debug3-149");
    let polled = status();
    wait_for("two more status polls", || status() >= polled + 2);
    let ran = fs::read_to_string(&runs).expect("the TUI ran ssh");
    assert!(ran.lines().count() >= 3, "{ran}");
    assert!(
        ran.lines()
            .next()
            .is_some_and(|first| first.contains("ControlMaster=yes")),
        "{ran}"
    );
    for run in ran.lines() {
        let words: Vec<&str> = run.split(' ').collect();
        assert!(
            words.starts_with(&["-E"])
                && words
                    .get(1)
                    // skip-guard: test data: a path given to the code under test, never looked up here
                    .is_some_and(|log| log.starts_with("/proc/") && log.contains("/fd/"))
                && words.windows(2).any(|w| w == ["-o", "LogLevel=ERROR"]),
            "{run}"
        );
    }

    let socket = dir.join("m");
    let master = master_pid(&sshd, &socket).expect("the master");
    let control = format!("ControlPath={}", socket.display());
    let mut pids = vec![master];
    pids.extend(processes_with(&control));
    pids.sort_unstable();
    pids.dedup();
    assert!(pids.len() >= 2, "{pids:?}");
    let mut connections = 0;
    for pid in &pids {
        let Ok(args) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue; // a connection that ended meanwhile
        };
        let args: Vec<String> = args
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        // The master names itself `ssh: SOCKET [mux]`: it has the options
        // of the first connection, whose ssh forked it (one checked here).
        if *pid != master {
            connections += 1;
            assert!(
                args.iter().any(|a| a == "LogLevel=ERROR"),
                "{pid}: {args:?}"
            );
            let log = args
                .iter()
                .position(|a| a == "-E")
                .and_then(|i| args.get(i + 1))
                .unwrap_or_else(|| panic!("{pid}: no -E in {args:?}"));
            assert!(
                log.starts_with("/proc/") && log.contains("/fd/"), // skip-guard: test data: a path given to the code under test, never looked up here
                "{pid}: {log}"
            );
        }
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(to) = fs::read_link(fd.path()) else {
                continue;
            };
            let to = to.to_string_lossy().into_owned();
            assert!(
                // skip-guard: classifies a descriptor ssh holds; no probe of the host
                !to.starts_with('/') || to.starts_with("/dev/"),
                "ssh {pid} holds {to} open"
            );
        }
    }
    assert!(connections >= 1, "{pids:?}");
    let made: Vec<String> = fs::read_dir(&dir)
        .expect("the attach's directory")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(made, ["m"], "{made:?}");
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// bn-rjsa0: the processes that hold `path` open, from `/proc/*/fd`.
fn holders(path: &Path) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|fds| {
                fds.flatten()
                    .any(|fd| fs::read_link(fd.path()).is_ok_and(|to| to == path))
            })
        })
        .collect();
    pids.sort_unstable();
    pids
}

/// bn-rjsa0: teapot started with a descriptor its shell left open (fd 7, to
/// a file, without `FD_CLOEXEC`), as `flock FILE teapot ...` does. The
/// detached engine `proxy start --detach` starts does not hold the file,
/// nor, in a TUI attach over a real ssh, any ssh the attach runs (the first
/// connection, the `ControlMaster` it forks, each later connection); teapot
/// itself does. The `ssh` on `PATH` is a wrapper that runs OpenSSH and
/// stays, as a user's wrapper may: OpenSSH closes what it inherits on its
/// own (`closefrom(3)`), the wrapper does not. Before bn-rjsa0 the engine
/// and every wrapper held the file for as long as they ran.
#[test]
fn no_ssh_master_or_engine_keeps_a_descriptor_teapot_inherited() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    let marker = world.root().join("inherited.marker");
    fs::write(&marker, "").expect("made");
    let marker = marker.canonicalize().expect("real path");
    let teapot = Path::new(env!("CARGO_BIN_EXE_teapot"))
        .canonicalize()
        .expect("teapot");
    let wrapper = world.root().join("fd7-teapot");
    write_script(
        &wrapper,
        &format!(
            "#!/bin/sh\nexec 7>>{}\nexec {} \"$@\"\n",
            shell::word(&marker.to_string_lossy()),
            shell::word(&teapot.to_string_lossy()),
        ),
    );

    let project = world.project_text();
    let mut start = Command::new(&wrapper);
    world.environment(&mut start);
    world.fake.apply(&mut start);
    let out = start
        .args(["proxy", "start", "--detach", "--listen", "127.0.0.1:0"])
        .args(["--project", &project, "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs");
    let (exit, value) = World::json_of(&out);
    assert_eq!(exit, 0, "{value:#}");
    let engine = value["proxy"]["engine"]["pid"].as_u64().expect("pid");
    assert!(
        Path::new(&format!("/proc/{engine}")).exists(),
        "the engine runs"
    );
    assert_eq!(holders(&marker), Vec::<u32>::new(), "engine {engine}");

    let stay = world.root().join("stay-bin");
    fs::create_dir(&stay).expect("made");
    write_script(
        &stay.join("ssh"),
        &format!(
            "#!/bin/sh\n/usr/bin/ssh -F {} \"$@\"\n",
            shell::word(&sshd.dir.join("ssh_config").to_string_lossy()),
        ),
    );
    let path = PathBuf::from(format!("{}:/usr/bin:/bin", stay.display()));
    sshd.count_requests();
    let mut tui = Tui::open_with(
        &world,
        &sshd,
        &[
            ("TEAPOT_TEST_TUI_BIN", Some(&wrapper)),
            ("PATH", Some(&path)),
        ],
    );
    let dir = attached(&world, &sshd, &tui, 2);
    let socket = dir.join("m");
    let master = master_pid(&sshd, &socket).expect("the master");
    let connections = processes_with(&format!("ControlPath={}", socket.display()));
    assert!(!connections.is_empty(), "no connection through the master");
    let wrappers = processes_with(&stay.join("ssh").to_string_lossy());
    assert!(!wrappers.is_empty(), "no ssh wrapper runs");
    let held = holders(&marker);
    // The TUI holds it: the descriptor was there to inherit.
    assert!(!held.is_empty(), "the TUI does not hold the file");
    for pid in &held {
        let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
        assert_eq!(
            exe, teapot,
            "{pid} holds the file teapot inherited (master {master}, connections {connections:?}, wrappers {wrappers:?}, engine {engine})"
        );
    }
    assert!(!held.contains(&master), "the master {master} holds it");
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// The processes whose command line holds `arg`.
fn processes_with(arg: &str) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|line| line.split(|b| *b == 0).any(|a| a == arg.as_bytes()))
        })
        .collect()
}

/// bn-1kh7c (th-2dw9ja): the remote side writes the mux client's refusal
/// line on standard error and exits 255, while the master is alive. It is
/// the remote command's own failure, not a refusal: nothing is recorded,
/// and once the remote command works again the status polls (every 2 s)
/// go on. A refusal would close the attach's sessions, kept ones
/// included, and stop them. bn-w1ky2: the polls are counted as requests,
/// since they run on kept sessions. sshd refused nothing.
#[test]
fn a_refusal_the_remote_side_writes_is_not_one() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    world.start();
    sshd.count_requests();
    let status = || -> usize { sshd.requests("proxy.status").iter().map(|r| r.1).sum() };
    let mut tui = Tui::open(&world, &sshd);
    attached(&world, &sshd, &tui, 4);
    let teapot = sshd.dir.join("remote-bin/teapot");
    let ran = sshd.dir.join("spoof-ran");
    fs::remove_file(&teapot).expect("the remote teapot");
    write_script(
        &teapot,
        &format!(
            "#!/bin/sh\necho >> {}\necho 'mux_client_request_session: session request failed: Session open refused by peer' >&2\nexit 255\n",
            shell::word(&ran.to_string_lossy())
        ),
    );
    let spoofed = || fs::read_to_string(&ran).map_or(0, |t| t.lines().count());
    // bn-wrh3k: kept sessions run the real teapot and serve every call, so
    // the stand-in runs only on a new session, and how many the pool opens
    // is its own business. End the remote side of every kept session: the
    // attach needs new ones, each of which runs the stand-in and fails
    // until it is put back.
    for (pid, line) in teapot_test_support::procs::mentioning(world.root()) {
        if line.contains(" engine pipe ") && !line.contains("ssh") {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
    }
    wait_for("the stand-in to run", || spoofed() >= 1);
    fs::remove_file(&teapot).expect("the stand-in");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_teapot"), &teapot).expect("link teapot");
    let polled = status();
    wait_for("three more status polls", || status() >= polled + 3);
    assert!(
        !plain(&tui.seen()).contains("MaxSessions"),
        "{}",
        plain(&tui.seen())
    );
    assert_eq!(sshd.refused(), 0, "{}", sshd.log());
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// bn-1j78: a key that needs a passphrase, with no agent. SSH asks once,
/// for the first connection (the fixture answers through `SSH_ASKPASS`,
/// which teapot leaves to the first connection), and every later
/// connection still works: each one goes through the master and needs no
/// key. Without the master the second connection would fail, as it cannot
/// ask.
#[test]
fn a_key_passphrase_is_asked_for_once() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start_with(&world, Some("tea-secret"))) else {
        return;
    };
    world.start();
    let asked = world.root().join("askpass.log");
    let askpass = world.root().join("askpass.sh");
    write_script(
        &askpass,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$1\" >> {}\necho tea-secret\n",
            shell::word(&asked.to_string_lossy())
        ),
    );
    sshd.count_requests();
    let mut tui = Tui::open_with(
        &world,
        &sshd,
        &[
            ("SSH_ASKPASS", Some(&askpass)),
            ("SSH_ASKPASS_REQUIRE", Some(Path::new("force"))),
        ],
    );
    attached(&world, &sshd, &tui, 4);
    let prompts = fs::read_to_string(&asked).unwrap_or_default();
    assert_eq!(prompts.lines().count(), 1, "{prompts}");
    assert!(prompts.contains("passphrase"), "{prompts}");
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    world.stop();
}

/// bn-1j78: the master ends (killed here). The TUI's next connection fails
/// with the message, and nothing logs in again. Then something else
/// answers on the master's socket (a listener that closes each
/// connection): ssh, finding no master there, would make a connection of
/// its own, and teapot's options make that fail before it reaches sshd.
#[test]
fn a_tui_whose_shared_ssh_ends_never_logs_in_again() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    world.start();
    sshd.count_requests();
    let mut tui = Tui::open(&world, &sshd);
    let dir = attached(&world, &sshd, &tui, 2);
    let socket = dir.join("m");
    let pid = master_pid(&sshd, &socket).expect("a master");
    let killed = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(killed.success());
    tui.wait_for_words("the shared ssh connection to fixture has closed");
    // Two more polls.
    std::thread::sleep(Duration::from_millis(4500));
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());

    // A stale socket replaced by something that is no master.
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    wait_for("ssh to try the socket", || {
        accepted.load(Ordering::SeqCst) >= 6
    });
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(sshd.logins(), 1, "{}", sshd.log());
    assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
    assert!(
        control_dirs(&world).is_empty(),
        "{:?}",
        control_dirs(&world)
    );
    world.stop();
}

/// bn-1j78: the master's socket is in a directory teapot makes under the
/// runtime directory, which must be the user's own and writable by nobody
/// else, on a path no other user can change. One open to others, a
/// symbolic link, one under a directory open to all, and no
/// `XDG_RUNTIME_DIR` at all are refused before ssh starts, with the fix;
/// nothing logs in.
#[test]
fn a_hostile_control_directory_is_refused_before_ssh() {
    let world = World::new();
    let Some(sshd) = needs(Facility::Sshd, Sshd::start(&world)) else {
        return;
    };
    let runtime = world.tui_run().join("teapot");
    fs::create_dir(&runtime).expect("dir");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o777)).expect("chmod");
    let mut tui = Tui::open(&world, &sshd);
    assert_eq!(tui.wait_exit(), Some(2), "{}", tui.seen());
    let seen = plain(&tui.seen());
    assert!(seen.contains("mode0777"), "{seen}");
    assert!(
        seen.contains(&format!("Fix:chmod700{}", runtime.display())),
        "{seen}"
    );
    assert_eq!(sshd.logins(), 0, "{}", sshd.log());

    fs::remove_dir(&runtime).expect("rmdir");
    let elsewhere = world.root().join("elsewhere");
    fs::create_dir(&elsewhere).expect("dir");
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).expect("chmod");
    std::os::unix::fs::symlink(&elsewhere, &runtime).expect("symlink");
    let mut tui = Tui::open(&world, &sshd);
    assert_eq!(tui.wait_exit(), Some(2), "{}", tui.seen());
    let seen = plain(&tui.seen());
    assert!(seen.contains("symboliclink"), "{seen}");
    assert_eq!(sshd.logins(), 0, "{}", sshd.log());
    assert!(fs::read_dir(&elsewhere).expect("dir").next().is_none());

    // XDG_RUNTIME_DIR under a directory anyone may write in (not sticky).
    let open = world.tui_tmp.path().join("open");
    let xdg = open.join("run");
    fs::create_dir_all(&xdg).expect("dirs");
    fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).expect("chmod");
    let mut tui = Tui::open_with(&world, &sshd, &[("XDG_RUNTIME_DIR", Some(&xdg))]);
    assert_eq!(tui.wait_exit(), Some(2), "{}", tui.seen());
    let seen = plain(&tui.seen());
    assert!(
        seen.contains(&format!("{}hasmode0777", open.display())),
        "{seen}"
    );
    assert!(seen.contains("Fix:setXDG_RUNTIME_DIR"), "{seen}");
    assert!(fs::read_dir(&xdg).expect("dir").next().is_none());
    assert_eq!(sshd.logins(), 0, "{}", sshd.log());

    // No XDG_RUNTIME_DIR: no other place is used.
    let mut tui = Tui::open_with(&world, &sshd, &[("XDG_RUNTIME_DIR", None)]);
    assert_eq!(tui.wait_exit(), Some(2), "{}", tui.seen());
    let seen = plain(&tui.seen());
    assert!(seen.contains("runtime-dir-unknown"), "{seen}");
    assert!(seen.contains("Fix:exportXDG_RUNTIME_DIR="), "{seen}");
    assert_eq!(sshd.logins(), 0, "{}", sshd.log());
}

/// Every shell metacharacter, and the characters fish reads otherwise.
const METACHARACTERS: &[char] = &[
    ';', '&', '|', '<', '>', '$', '`', '\'', '"', '\\', '(', ')', '{', '}', '*', '?', '!', '#',
    '~', '\t', '\n', '^', '[', ']',
];

/// th-ftfic9: a destination or a directory holding any shell
/// metacharacter is refused before ssh starts, and the message gives the
/// characters allowed.
#[test]
fn a_destination_or_directory_with_shell_syntax_is_refused_before_ssh() {
    let world = World::new();
    let project = world.project_text();
    let mut cases: Vec<(String, String, &str)> = METACHARACTERS
        .iter()
        .filter(|c| !matches!(c, '[' | ']'))
        .map(|c| (format!("me@h{c}x"), project.clone(), "remote-destination"))
        .collect();
    cases.extend(
        ["=", ",", "+", "/", " "]
            .map(|c| (format!("me@h{c}x"), project.clone(), "remote-destination")),
    );
    cases.push((
        "h;id>/tmp/pwn;#".to_owned(),
        project.clone(),
        "remote-destination",
    ));
    cases.extend(METACHARACTERS.iter().map(|c| {
        (
            DEST.to_owned(),
            format!("/srv/p{c}x"), // skip-guard: test data: a path given to the code under test, never looked up here
            "remote-project-path",
        )
    }));
    for (dest, dir, want) in &cases {
        let out = world
            .command(&[
                "--remote",
                dest,
                "--project",
                dir,
                "proxy",
                "start",
                "--json",
            ])
            .output()
            .expect("teapot runs");
        let (exit, value) = World::json_of(&out);
        assert_eq!(
            (exit, reason(&value)),
            (1, *want),
            "{dest:?} {dir:?}: {value:#}"
        );
        let set = if *want == "remote-destination" {
            "._-@:[]%"
        } else {
            "/._-+@%,:="
        };
        assert!(message(&value).contains(set), "{value:#}");
    }
    assert!(world.fake.calls().is_empty(), "{:?}", world.fake.calls());
}

/// th-ftfic9: what the remote side writes on standard error is data. A
/// `Fix:` line with shell syntax is not printed as a fix: the fix is built
/// from known words, and the remote's words are in the message, quoted.
#[test]
fn a_remote_fix_with_shell_syntax_is_never_printed_as_a_command() {
    let world = World::new();
    for fix_line in [
        "teapot proxy status;id>/tmp/pwn;#",
        "teapot proxy status $(id) `id`",
        "chmod -R 777 ~",
    ] {
        world.fake.remote_script(&format!(
            "read hello; echo 'Error: bad (socket-unsafe)' >&2; printf 'Fix: %s\\n' {} >&2; exit 2",
            shell::word(fix_line)
        ));
        for json in [true, false] {
            let extra: &[&str] = if json { &["--json"] } else { &[] };
            let out = world.remote_output(&["proxy", "status"], extra);
            assert_eq!(code(&out), 2, "{}", stderr(&out));
            let text = stderr(&out);
            assert!(!text.contains(fix_line), "{fix_line}: {text}");
            if json {
                let (_, value) = World::json_of(&out);
                assert_eq!(reason(&value), "remote-pipe-failed", "{value:#}");
                assert_eq!(fix(&value), world.fix_line(&["doctor"]), "{value:#}");
                assert!(message(&value).contains("it said: \"bad\""), "{value:#}");
            } else {
                assert!(
                    text.contains(&format!("Fix: {}", world.fix_line(&["doctor"]))),
                    "{text}"
                );
            }
        }
    }
}

/// The welcome a stand-in remote engine sends.
fn welcome() -> String {
    format!(
        r#"{{"type":"welcome","protocol":{},"build":"{}","project":"0123456789abcdef0123456789abcdef","instance":"i-1","pid":1}}"#,
        teapot_api::socket::protocol::PROTOCOL_VERSION,
        env!("CARGO_PKG_VERSION")
    )
}

/// th-ftfic9: a reply of the engine on DEST is that host's text. The
/// commands in it are rebuilt from their words, with `--remote` and each
/// word quoted, and a fix that is no teapot command is labelled, not a
/// command.
#[test]
fn the_remote_engines_commands_are_rebuilt_from_their_words() {
    let world = World::new();
    let project = world.project_text();
    let error = r#"{"type":"done","id":1,"exit":2,"body":{"error":{"code":2,"reason":"not-found","message":"no flow; run `teapot x;id` or `rm x`","fix":"teapot flows list; id>/tmp/pwn"},"advice":[]}}"#;
    world.fake.remote_script(&format!(
        "read hello; printf '%s\\n' {}; read request; printf '%s\\n' {}",
        shell::word(&welcome()),
        shell::word(error)
    ));
    let (exit, value) = world.remote(&["flows", "show", "1"]);
    assert_eq!((exit, reason(&value)), (2, "not-found"), "{value:#}");
    let quoted = shell::word(&project);
    assert_eq!(
        fix(&value),
        format!("teapot flows list --remote {DEST} --project {quoted}")
    );
    assert_eq!(
        message(&value),
        format!("no flow; run `teapot 'x;id' --remote {DEST} --project {quoted}` or `rm x`")
    );

    let error = r#"{"type":"done","id":1,"exit":2,"body":{"error":{"code":2,"reason":"not-found","message":"m","fix":"chmod -R 777 ~"},"advice":[]}}"#;
    world.fake.remote_script(&format!(
        "read hello; printf '%s\\n' {}; read request; printf '%s\\n' {}",
        shell::word(&welcome()),
        shell::word(error)
    ));
    let (_, value) = world.remote(&["flows", "show", "1"]);
    assert_eq!(
        fix(&value),
        format!("on {DEST}, the engine suggests: \"chmod -R 777 ~\""),
        "{value:#}"
    );
}

/// th-ftfic9 round 2: an `error` frame whose fix and message hold shell
/// syntax, as a stand-in engine on DEST sends it.
const SHELL_ERROR: &str = r#"{"type":"error","exit":2,"body":{"error":{"code":2,"reason":"not-found","message":"no flow; run `teapot x;id`","fix":"teapot flows list;id>/tmp/pwn;#"},"advice":[]}}"#;

/// th-ftfic9 round 2, the reviewer's path: the engine closes its input,
/// sends its welcome and an error, and keeps its output open. The request
/// write fails with EPIPE and the error read after it is the reply; it is
/// filtered like any other, in JSON and in text.
#[test]
fn an_error_read_after_a_failed_write_is_rebuilt_from_its_words() {
    let world = World::new();
    world.fake.remote_script(&format!(
        "read hello; exec 0<&-; printf '%s\\n' {} {}; sleep 2",
        shell::word(&welcome()),
        shell::word(SHELL_ERROR)
    ));
    let quoted = shell::word(&world.project_text());
    let want_fix = format!("teapot flows 'list;id>/tmp/pwn;#' --remote {DEST} --project {quoted}");
    let (exit, value) = world.remote(&["flows", "show", "1"]);
    assert_eq!((exit, reason(&value)), (2, "not-found"), "{value:#}");
    assert_eq!(fix(&value), want_fix, "{value:#}");
    assert_eq!(
        message(&value),
        format!("no flow; run `teapot 'x;id' --remote {DEST} --project {quoted}`")
    );
    let out = world.remote_output(&["flows", "show", "1"], &[]);
    let text = stderr(&out);
    assert!(text.contains(&format!("Fix: {want_fix}")), "{text}");
    assert!(!text.contains("list;id>/tmp/pwn;# --remote"), "{text}");
}

/// th-ftfic9 round 2: an engine that refuses the connection itself (an
/// `error` frame for a welcome) is quoted as data. No part of what it said
/// reads as a command in backticks, and the fix is built here.
#[test]
fn a_refused_handshake_quotes_the_engine_as_data() {
    let world = World::new();
    world.fake.remote_script(&format!(
        "read hello; printf '%s\\n' {}",
        shell::word(SHELL_ERROR)
    ));
    let (exit, value) = world.remote(&["flows", "show", "1"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(fix(&value), world.fix_line(&["doctor"]), "{value:#}");
    let said = message(&value);
    assert!(said.contains("refused the connection"), "{value:#}");
    assert!(!said.contains('`'), "{value:#}");
    assert!(!said.contains("x;id --remote"), "{value:#}");
}

/// th-ftfic9 round 2: a frame that does not parse. The parser's words quote
/// what the engine sent, so they are shown as data, with no command in
/// backticks.
#[test]
fn a_frame_that_does_not_parse_is_quoted_as_data() {
    let world = World::new();
    world.fake.remote_script(&format!(
        "read hello; printf '%s\\n' {}; read request; printf '%s\\n' {}",
        shell::word(&welcome()),
        shell::word(r#"{"type":"teapot flows list;id>x"}"#)
    ));
    let (exit, value) = world.remote(&["flows", "show", "1"]);
    assert_eq!((exit, reason(&value)), (2, "malformed-frame"), "{value:#}");
    let said = message(&value);
    assert!(
        said.contains(r"\u{60}teapot flows list;id>x\u{60}"),
        "{value:#}"
    );
    assert!(!said.contains('`'), "{value:#}");
}

/// th-ftfic9 round 2: the remote's words in a field or in ssh's standard
/// error hold a command in backticks. They stay data: the printed commands
/// add no flag inside them.
#[test]
fn backticks_in_the_remotes_words_never_quote_a_command() {
    let world = World::new();
    let error = r#"{"type":"done","id":1,"exit":2,"body":{"error":{"code":2,"reason":"not-found","message":"m","fix":"see `teapot x;id`"},"advice":[]}}"#;
    world.fake.remote_script(&format!(
        "read hello; printf '%s\\n' {}; read request; printf '%s\\n' {}",
        shell::word(&welcome()),
        shell::word(error)
    ));
    let (_, value) = world.remote(&["flows", "show", "1"]);
    assert_eq!(
        fix(&value),
        format!(r#"on {DEST}, the engine suggests: "see \u{{60}}teapot x;id\u{{60}}""#),
        "{value:#}"
    );

    let out = world
        .command(&[
            "--remote",
            DEST,
            "--project",
            &world.project_text(),
            "flows",
            "list",
            "--json",
        ])
        .env("FAKE_SSH_EXIT", "255")
        .env("FAKE_SSH_STDERR", "banner: run `teapot x;id` first")
        .output()
        .expect("teapot runs");
    let (_, value) = World::json_of(&out);
    let said = message(&value);
    assert!(said.contains(r"\u{60}teapot x;id\u{60}"), "{value:#}");
    assert!(!said.contains('`'), "{value:#}");
}

/// th-3q7vr1: every input that names a file is one of two kinds. One the
/// engine reads (a path form in the registry) names a file on DEST, and a
/// relative one is refused before ssh starts.
#[test]
fn relative_files_the_engine_reads_are_refused_before_ssh() {
    let world = World::new();
    for args in [
        &["flows", "replay", "1", "--body", "@rel.txt", "--yes"][..],
        &["flows", "replay", "1", "--set", "json:a=@rel.txt", "--yes"],
        &["intercept", "queue", "resume", "1", "--body", "@rel.txt"],
        &[
            "intercept",
            "queue",
            "resume",
            "1",
            "--set",
            "json:a=@rel.txt",
        ],
        &[
            "requests",
            "send",
            "GET",
            "http://a.test/",
            "--body",
            "@rel.txt",
        ],
        &[
            "requests",
            "send",
            "GET",
            "http://a.test/",
            "--set",
            "json:a=@rel.txt",
        ],
        &["flows", "replay", "1", "--raw-file", "rel.txt", "--yes"],
        &["token", "crack", "a.b.c", "--wordlist", "rel.txt"],
    ] {
        let (exit, value) = world.remote(args);
        assert_eq!(
            (exit, reason(&value)),
            (1, "remote-relative-path"),
            "{args:?}: {value:#}"
        );
    }
    assert!(world.fake.calls().is_empty(), "{:?}", world.fake.calls());
}

/// th-3q7vr1: an input teapot reads here (`remote::READ_HERE`) is read in
/// this directory and its bytes go in the request; an absolute `@FILE` the
/// engine reads goes as it is.
#[test]
fn file_inputs_read_here_go_as_bytes() {
    let world = World::new();
    // A stand-in engine keeps the request it is sent.
    let dir = world.root().join("here");
    fs::create_dir(&dir).expect("dir");
    for (name, text) in [
        ("req.txt", "GET /from-here HTTP/1.1\r\nhost: a.test\r\n\r\n"),
        ("resp.txt", "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"),
        ("cookie.txt", "cookie-from-here"),
        ("token.txt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJoZXJlIn0.sig"),
        ("key.txt", "key-from-here"),
        ("text.txt", "text-from-here"),
    ] {
        fs::write(dir.join(name), text).expect("write");
    }
    let capture = world.root().join("requests.log");
    world.fake.remote_script(&format!(
        "read hello; printf '%s\\n' {}; read request; printf '%s\\n' \"$request\" >> {}",
        shell::word(&welcome()),
        shell::word(capture.to_str().expect("utf-8"))
    ));
    let project = world.project_text();
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["flows", "replay", "1", "--request", "req.txt", "--yes"],
            "request",
            "/from-here",
        ),
        (
            &["intercept", "queue", "resume", "1", "--request", "req.txt"],
            "request",
            "/from-here",
        ),
        (
            &[
                "intercept",
                "queue",
                "resume",
                "1",
                "--response",
                "resp.txt",
            ],
            "response",
            "200 OK",
        ),
        (
            &["sessions", "create", "s", "--cookie", "c=@cookie.txt"],
            "cookie",
            "cookie-from-here",
        ),
        (
            &["token", "decode", "@token.txt"],
            "token",
            "eyJzdWIiOiJoZXJlIn0",
        ),
        (
            &[
                "token",
                "sign",
                "@token.txt",
                "--key",
                "@key.txt",
                "--alg",
                "HS256",
            ],
            "key",
            "key-from-here",
        ),
        (&["decode", "@text.txt"], "text", "text-from-here"),
    ];
    for (args, field, want) in cases {
        let _ = fs::remove_file(&capture);
        let mut all = vec!["--remote", DEST, "--project", &project];
        all.extend_from_slice(args);
        all.push("--json");
        let out = world
            .command(&all)
            .current_dir(&dir)
            .output()
            .expect("teapot runs");
        let sent = fs::read_to_string(&capture)
            .unwrap_or_else(|_| panic!("{args:?}: nothing sent: {}", stderr(&out)));
        let frame: Value = serde_json::from_str(sent.trim()).expect("a request frame");
        let value = frame["args"][field].to_string();
        assert!(value.contains(want), "{args:?}: {frame:#}");
        assert!(!value.contains(".txt"), "{args:?}: {frame:#}");
    }

    // An absolute `@FILE` the engine reads goes as it is: a path on DEST.
    let _ = fs::remove_file(&capture);
    let (_, value) = world.remote(&["flows", "replay", "1", "--body", "@/srv/body.bin", "--yes"]);
    let sent = fs::read_to_string(&capture).unwrap_or_else(|_| panic!("{value:#}"));
    let frame: Value = serde_json::from_str(sent.trim()).expect("a request frame");
    assert_eq!(frame["args"]["body"], "@/srv/body.bin", "{frame:#}");
}
