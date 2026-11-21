//! The TUI on a pseudo-terminal: leaving the engine running, and a lost
//! terminal (bn-1cq).
//!
//! The built binary runs under `script(1)`, which gives it a controlling
//! terminal. The test is its own client: the CLI in the same directories asks
//! the engine the TUI started in its process. Signals go only to the PID the
//! engine reports for itself, which is the process this test started.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test ends by stopping the engine and checking
//! that no process it started is left.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_testbed::server::Testbed;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

struct World {
    tmp: tempfile::TempDir,
}

/// The TUI under `script`: its terminal output so far and its keyboard.
struct Tui {
    child: Child,
    stdin: ChildStdin,
    output: Arc<Mutex<String>>,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let w = Self { tmp };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let out = w.run(&["config", "set", "proxy.port", "0"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args).arg("--project").arg(self.project());
        self.environment(&mut cmd);
        cmd.stdin(Stdio::null());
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
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root());
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `args --json` as the CLI: the exit code and the last JSON line.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let value = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .and_then(|l| serde_json::from_str(l).ok())
            .unwrap_or(Value::Null);
        (code(&out), value)
    }

    /// Opens the TUI under a pty (the engine starts in its process).
    fn open_tui(&self) -> Tui {
        let exe = env!("CARGO_BIN_EXE_teapot");
        let inner = format!(
            "stty cols 100 rows 30; exec {exe} --project {}",
            self.project().display()
        );
        let mut cmd = Command::new("script");
        cmd.args(["-qec", &inner, "/dev/null"]);
        self.environment(&mut cmd);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script(1) is needed for the pty test");
        let stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let output = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&output);
        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            while let Ok(n) = stdout.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .expect("lock")
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Tui {
            child,
            stdin,
            output,
        }
    }

    /// Waits until the engine answers `proxy status`: its PID and listener.
    fn engine_up(&self) -> (u32, String) {
        let began = Instant::now();
        loop {
            let (exit, value) = self.json(&["proxy", "status"]);
            // `proxy status` also exits 0 before the engine is up (it then
            // reports no engine), so wait for the PID and the listener.
            let engine = &value["proxy"]["engine"];
            if let (0, Some(pid), Some(listener)) =
                (exit, engine["pid"].as_u64(), engine["listener"].as_str())
            {
                return (u32::try_from(pid).expect("pid fits"), listener.to_owned());
            }
            assert!(began.elapsed() < GUARD, "no engine: {value}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until no TUI is attached to the engine.
    fn detached(&self) {
        let began = Instant::now();
        loop {
            let (exit, value) = self.json(&["clients", "list"]);
            if exit == 0 && value["clients"].as_array().is_some_and(Vec::is_empty) {
                return;
            }
            assert!(began.elapsed() < GUARD, "still attached: {value}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Processes whose command line names this test's directory.
    fn leftovers(&self) -> Vec<String> {
        let needle = self.root().to_string_lossy().into_owned();
        let me = std::process::id().to_string();
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").expect("proc").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
                continue;
            }
            let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let line = String::from_utf8_lossy(&raw).replace('\0', " ");
            if line.contains(&needle) && !line.trim().is_empty() {
                out.push(format!("{name}: {line}"));
            }
        }
        out
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: stop the engine, then kill
        // only processes that name this test's directory.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

impl Tui {
    fn seen(&self) -> String {
        self.output.lock().expect("lock").clone()
    }

    fn wait_for(&self, text: &str) {
        let began = Instant::now();
        while !self.seen().contains(text) {
            assert!(
                began.elapsed() < GUARD,
                "never saw {text:?} in {:?}",
                self.seen()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stdin.write_all(bytes).expect("write to the pty");
        self.stdin.flush().expect("flush");
    }

    /// The exit code once the process is gone.
    fn exit_code(&mut self) -> Option<i32> {
        let began = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status.code();
            }
            assert!(began.elapsed() < GUARD, "the process is still running");
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn signal(name: &str, pid: u32) {
    let status = Command::new("kill")
        .args([&format!("-{name}"), &pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success(), "kill -{name} {pid}");
}

fn alive(world: &World) -> bool {
    world.json(&["proxy", "status"]).0 == 0
}

fn no_leftovers(world: &World) {
    let began = Instant::now();
    while !world.leftovers().is_empty() {
        assert!(began.elapsed() < GUARD, "left: {:?}", world.leftovers());
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Acceptance: SIGHUP to the TUI leaves an engine that answers
/// `proxy status`, with no client attached, and a second hangup (the shell
/// sends one when it exits) does not end it either.
#[test]
fn sighup_leaves_an_engine_that_answers_proxy_status() {
    let world = World::new();
    let mut tui = world.open_tui();
    let (pid, _) = world.engine_up();
    // The TUI is on screen once it has attached.
    let began = Instant::now();
    loop {
        let (_, value) = world.json(&["clients", "list"]);
        if value["clients"].as_array().is_some_and(|c| !c.is_empty()) {
            break;
        }
        assert!(began.elapsed() < GUARD, "never attached: {value}");
        std::thread::sleep(Duration::from_millis(50));
    }

    signal("HUP", pid);
    world.detached();
    assert!(alive(&world), "the engine answers after SIGHUP");

    signal("HUP", pid);
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(50));
        assert!(alive(&world), "the engine survives a second hangup");
    }
    let (exit, value) = world.json(&["proxy", "stop"]);
    assert_eq!(exit, 0, "{value}");
    assert_eq!(tui.exit_code(), Some(0), "a lost terminal is not a failure");
    no_leftovers(&world);
}

/// bn-dqg3 (M3 exit F8): the engine this TUI owns is stopped from the CLI.
/// The status line says so in a sentence, `q` quits at once with no dialog and
/// no raw socket error, and the way out says the engine had already stopped.
#[test]
fn an_engine_stopped_from_the_cli_lets_the_owner_quit_at_once() {
    let world = World::new();
    let mut tui = world.open_tui();
    world.engine_up();
    let began = Instant::now();
    loop {
        let (_, value) = world.json(&["clients", "list"]);
        if value["clients"].as_array().is_some_and(|c| !c.is_empty()) {
            break;
        }
        assert!(began.elapsed() < GUARD, "never attached: {value}");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (exit, value) = world.json(&["proxy", "stop"]);
    assert_eq!(exit, 0, "{value}");

    tui.wait_for("the engine has stopped; q quits");
    tui.send(b"q");
    tui.wait_for("the engine had already stopped");
    assert_eq!(tui.exit_code(), Some(0), "nothing failed");
    let seen = tui.seen();
    for raw in [
        "os error",
        "No such file",
        "Leave running",
        "leaving the engine",
    ] {
        assert!(!seen.contains(raw), "{raw:?} in {seen:?}");
    }
    no_leftovers(&world);
}

/// bn-2nfo: a key typed once the first frame is drawn is acted on. `q`,
/// typed once, quits the TUI and its engine (nothing is paused). A key typed
/// before the first frame is discarded on purpose (see
/// `teapot_tui::render_backend::program`), so the test waits for the footer.
#[test]
fn a_key_typed_after_the_first_frame_is_acted_on() {
    let world = World::new();
    let mut tui = world.open_tui();
    tui.wait_for("quit");
    tui.send(b"q");
    assert_eq!(tui.exit_code(), Some(0), "q after the first frame was lost");
    no_leftovers(&world);
}

/// Acceptance: quit with a paused flow asks; "leave running" keeps the flow
/// paused and visible to `intercept queue list`, the terminal is given back
/// with a message, and the engine (this process) still stops on SIGINT.
#[test]
fn leave_running_keeps_the_paused_flow_and_the_engine() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let mut tui = world.open_tui();
    let (pid, listener) = world.engine_up();
    for args in [
        &["intercept", "rules", "add", "method:GET"][..],
        &["intercept", "on"],
    ] {
        assert_eq!(world.json(args).0, 0, "{args:?}");
    }
    let sender = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(&listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        write!(
            stream,
            "GET http://{origin}/held HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
    });
    let began = Instant::now();
    while world.json(&["intercept", "status"]).1["intercept"]["paused"] != 1 {
        assert!(began.elapsed() < GUARD, "nothing paused");
        std::thread::sleep(Duration::from_millis(50));
    }

    tui.send(b"q");
    tui.wait_for("Leave running");
    tui.send(b"n");
    tui.wait_for("leaving the engine running");
    world.detached();

    assert!(alive(&world));
    let (exit, queue) = world.json(&["intercept", "queue", "list"]);
    assert_eq!(exit, 0);
    assert_eq!(
        queue["queue"].as_array().map(Vec::len),
        Some(1),
        "the flow is still paused: {queue}"
    );

    // The terminal library's hooks are gone: SIGINT is the engine's.
    signal("INT", pid);
    assert_eq!(tui.exit_code(), Some(0), "the engine stopped gracefully");
    drop(sender);
    no_leftovers(&world);
}
