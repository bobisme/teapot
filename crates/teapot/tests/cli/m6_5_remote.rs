//! bn-1n7m: `teapot --remote DEST`, the built binary against a real engine
//! (`proxy start --detach` on loopback) reached through ssh.
//!
//! Two kinds of ssh:
//!
//! - the fake ssh of [`crate::fake_ssh`], which checks the arguments teapot
//!   gives it and runs the remote command with a real `/bin/sh`: the argv,
//!   the quoting of `--project`, fail-closed refusals and each failure's
//!   reason;
//! - a real `sshd` on a free loopback port, run as this user with a fresh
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
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::shell;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::fake_ssh::FakeSsh;
use crate::interop::processes_mentioning;

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// The destination the fake ssh is given.
const DEST: &str = "me@jump.test";

/// The 0.1.0 release's answer to `teapot engine pipe` with no engine
/// running (it has no such command).
const OLD_TEAPOT: &str = "echo 'Error: teapot engine is not a built-in command; if a script defines it (t.command), it needs a running engine that loaded the script, and none runs for this project (engine-not-running)' >&2; echo 'Fix: teapot proxy start' >&2; exit 2";

struct World {
    tmp: tempfile::TempDir,
    fake: FakeSsh,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["run", "data", "state"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let fake = FakeSsh::new(tmp.path());
        fake.remote_teapot();
        Self { tmp, fake }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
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
        for (pid, _) in processes_mentioning(self.root()) {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + GUARD;
    while !done() {
        assert!(Instant::now() < deadline, "no {what} within {GUARD:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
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

/// A real sshd fixture (the module docs).
struct Sshd {
    child: Child,
    dir: PathBuf,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Sshd {
    /// Starts it for `world`; `Err` says why it cannot run here.
    fn start(world: &World) -> Result<Self, String> {
        for tool in [
            "/usr/bin/sshd",
            "/usr/bin/ssh",
            "/usr/bin/ssh-keygen",
            "/usr/bin/script",
        ] {
            if !Path::new(tool).exists() {
                return Err(format!("{tool} is not installed"));
            }
        }
        let dir = world.root().join("sshd");
        let port = TcpListener::bind("127.0.0.1:0")
            .expect("free port")
            .local_addr()
            .expect("addr")
            .port();
        write_fixture(world, &dir, port);
        let log = fs::File::create(dir.join("sshd.log")).expect("log");
        let child = Command::new("/usr/bin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(dir.join("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .map_err(|e| format!("sshd does not start: {e}"))?;
        let mut sshd = Self { child, dir };
        let deadline = Instant::now() + GUARD;
        loop {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Ok(sshd);
            }
            if let Ok(Some(status)) = sshd.child.try_wait() {
                return Err(format!(
                    "sshd exited ({status}) before it listened: {}",
                    fs::read_to_string(sshd.dir.join("sshd.log")).unwrap_or_default()
                ));
            }
            if Instant::now() > deadline {
                return Err("sshd never listened".to_owned());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// `PATH` with the client wrapper first.
    fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.dir.join("client-bin").display())
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("sshd.log")).unwrap_or_default()
    }
}

/// The fixture's keys, configs and scripts under `dir` (the module docs):
/// sshd's config and `ForceCommand` session script, the client's config,
/// known hosts and `ssh` wrapper.
fn write_fixture(world: &World, dir: &Path, port: u16) {
    fs::create_dir_all(dir.join("client-bin")).expect("dirs");
    fs::create_dir_all(dir.join("remote-bin")).expect("dirs");
    keygen(&dir.join("host_key"));
    keygen(&dir.join("user_key"));
    fs::copy(dir.join("user_key.pub"), dir.join("authorized_keys")).expect("authorized keys");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_teapot"), dir.join("remote-bin/teapot"))
        .expect("link teapot");
    let quote = |p: &Path| shell::word(&p.to_string_lossy());
    let session = format!(
        "#!/bin/sh\nexport PATH={}:/usr/bin:/bin\nexport HOME={}\nexport XDG_RUNTIME_DIR={}\nexport XDG_DATA_HOME={}\nexport XDG_STATE_HOME={}\nunset XDG_CACHE_HOME TEAPOT_FORMAT\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n",
        quote(&dir.join("remote-bin")),
        quote(world.root()),
        quote(&world.root().join("run")),
        quote(&world.root().join("data")),
        quote(&world.root().join("state")),
    );
    write_script(&dir.join("session.sh"), &session);
    fs::write(
        dir.join("sshd_config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile none\nUsePAM no\nStrictModes no\nAuthorizedKeysFile {}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserEnvironment no\nForceCommand {}\nLogLevel VERBOSE\n",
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
            "Host fixture\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n  IdentityFile {}\n  IdentitiesOnly yes\n  BatchMode yes\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  ControlMaster no\n  ControlPath none\n",
            dir.join("user_key").display(),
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
}

fn keygen(path: &Path) {
    let out = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "teapot-test", "-f"])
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
    output: Arc<Mutex<String>>,
}

impl Tui {
    fn open(world: &World, sshd: &Sshd) -> Self {
        let inner = "stty cols 120 rows 30\nexec \"$TEAPOT_TEST_TUI_BIN\" --remote fixture --project \"$TEAPOT_TEST_TUI_PROJECT\"\n";
        let mut cmd = Command::new("/usr/bin/script");
        cmd.args(["-qec", inner, "/dev/null"]);
        world.environment(&mut cmd);
        cmd.env("PATH", sshd.path())
            .env("TERM", "xterm")
            .env("SHELL", "/bin/sh")
            .env("TEAPOT_TEST_TUI_BIN", env!("CARGO_BIN_EXE_teapot"))
            .env("TEAPOT_TEST_TUI_PROJECT", world.project());
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script(1) runs");
        let stdin = child.stdin.take().expect("stdin");
        let mut out = child.stdout.take().expect("stdout");
        let output = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&output);
        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .expect("lock")
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Self {
            child,
            stdin,
            output,
        }
    }

    fn seen(&self) -> String {
        self.output.lock().expect("lock").clone()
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
        let deadline = Instant::now() + GUARD;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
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
}

impl Drop for Tui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An origin on loopback that answers every request with 200.
fn origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin");
    let address = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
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
    let sshd = match Sshd::start(&world) {
        Ok(sshd) => sshd,
        Err(why) => {
            println!("SKIPPED a_real_ssh_session_attaches_the_cli_and_the_tui: {why}");
            return;
        }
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
    let mut stream = TcpStream::connect(&listener).expect("proxy");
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
            format!("/srv/p{c}x"),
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
