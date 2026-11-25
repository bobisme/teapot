//! The TUI on a pseudo-terminal: leaving the engine running, and a lost
//! terminal (bn-1cq).
//!
//! The built binary runs under `script(1)`, which gives it a controlling
//! terminal. The test is its own client: the CLI in the same directories asks
//! the detached engine the TUI started. Signals target the TUI or the engine
//! as appropriate for each test.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test ends by stopping the engine and checking
//! that no process it started is left.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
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
            .env("SHELL", "/bin/sh")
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

    /// Opens the TUI under a pty (the engine starts as a separate process).
    fn open_tui(&self) -> Tui {
        let exe = env!("CARGO_BIN_EXE_teapot");
        let inner = format!(
            "stty cols 100 rows 30; echo $$ > {}/tui-pid; exec {exe} --project {}",
            self.root().display(),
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

fn compact_terminal_text(text: &str) -> String {
    let mut compact = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for control in chars.by_ref() {
                        if ('@'..='~').contains(&control) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(control) = chars.next() {
                        if control == '\x07'
                            || (control == '\x1b' && chars.next_if_eq(&'\\').is_some())
                        {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else if !ch.is_whitespace() && !ch.is_control() {
            compact.push(ch);
        }
    }
    compact
}

#[test]
fn startup_log_detection_survives_wrapping_and_rejects_unrelated_log_text() {
    let wrapped = "Engine startup failed\r\nSee startup\r\nlog: /tmp/engine.log";
    assert!(compact_terminal_text(wrapped).contains("startuplog:"));

    let failure_heading_and_engine_log = "Engine startup failed\r\nSee engine log: /tmp/engine.log";
    assert!(!compact_terminal_text(failure_heading_and_engine_log).contains("startuplog:"));
    assert!(!compact_terminal_text("Engine startup failed").contains("startuplog:"));
}

fn signal(name: &str, pid: u32) {
    let status = Command::new("kill")
        .args([&format!("-{name}"), &pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success(), "kill -{name} {pid}");
}

fn alive(world: &World) -> bool {
    let (exit, status) = world.json(&["proxy", "status"]);
    exit == 0 && status["proxy"]["running"] == true
}

fn no_leftovers(world: &World) {
    let began = Instant::now();
    while !world.leftovers().is_empty() {
        assert!(began.elapsed() < GUARD, "left: {:?}", world.leftovers());
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
        let mut chunk = [0_u8; 1024];
        let n = stream.read(&mut chunk).expect("HTTP head");
        assert_ne!(n, 0, "connection ended before the HTTP head");
        head.extend_from_slice(&chunk[..n]);
    }
    head
}

fn read_small_websocket_payload(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).expect("WebSocket frame head");
    let masked = head[1] & 0x80 != 0;
    let len = usize::from(head[1] & 0x7f);
    assert!(len < 126, "test frame uses the short length form");
    let mut mask = [0_u8; 4];
    if masked {
        stream.read_exact(&mut mask).expect("WebSocket mask");
    }
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload).expect("WebSocket payload");
    if masked {
        for (at, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[at % mask.len()];
        }
    }
    payload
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

    let tui_pid: u32 = fs::read_to_string(world.root().join("tui-pid"))
        .expect("tui pid")
        .trim()
        .parse()
        .expect("pid");
    assert_ne!(pid, tui_pid);
    signal("HUP", tui_pid);
    assert_eq!(tui.exit_code(), Some(0));
    world.detached();
    assert!(alive(&world), "the engine answers after SIGHUP");

    let mut second = world.open_tui();
    second.wait_for("quit");
    assert_eq!(world.engine_up().0, pid);
    second.send(b"q");
    assert_eq!(second.exit_code(), Some(0));
    assert!(alive(&world));
    let (exit, value) = world.json(&["proxy", "stop"]);
    assert_eq!(exit, 0, "{value}");
    no_leftovers(&world);
}

/// Termination cleans up an owned engine, but never a pre-existing one.
/// Exercise both signals in bootstrap and after an attachment is visible.
#[test]
fn termination_signals_respect_ownership_during_bootstrap_and_after_attach() {
    for name in ["INT", "TERM"] {
        for bootstrap in [true, false] {
            for preexisting in [false, true] {
                let world = World::new();
                let previous = if preexisting {
                    let (exit, value) = world.json(&["proxy", "start", "--detach"]);
                    assert_eq!(exit, 0, "{value}");
                    Some(world.engine_up().0)
                } else {
                    None
                };
                let mut tui = world.open_tui();
                if bootstrap {
                    tui.wait_for("Starting or connecting to the engine");
                } else {
                    tui.wait_for("quit");
                }
                let tui_pid: u32 = fs::read_to_string(world.root().join("tui-pid"))
                    .expect("tui pid")
                    .trim()
                    .parse()
                    .expect("pid");
                let (engine_pid, socket) = if bootstrap && !preexisting {
                    // Signal while startup is visible, before waiting for the child.
                    signal(name, tui_pid);
                    (None, None)
                } else {
                    let (pid, _) = world.engine_up();
                    let (_, status) = world.json(&["proxy", "status"]);
                    let socket = status["proxy"]["engine"]["control_socket"]
                        .as_str()
                        .expect("control socket")
                        .to_owned();
                    signal(name, tui_pid);
                    (Some(pid), Some(socket))
                };
                assert_eq!(
                    tui.exit_code(),
                    Some(if name == "INT" { 130 } else { 143 }),
                    "signal={name} bootstrap={bootstrap} preexisting={preexisting}: {}",
                    tui.seen()
                );
                if let Some(pid) = previous {
                    assert_eq!(world.engine_up().0, pid, "pre-existing engine was stopped");
                    assert!(alive(&world));
                    let (exit, value) = world.json(&["proxy", "stop"]);
                    assert_eq!(exit, 0, "{value}");
                } else {
                    assert!(!alive(&world), "owned engine survived termination");
                    if let Some(socket) = socket {
                        assert!(
                            !Path::new(&socket).exists(),
                            "socket still exists: {socket}"
                        );
                    }
                    if let Some(pid) = engine_pid {
                        let began = Instant::now();
                        while Path::new(&format!("/proc/{pid}")).exists() {
                            assert!(began.elapsed() < GUARD, "engine {pid} was not reaped");
                            std::thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
                no_leftovers(&world);
            }
        }
    }
}

/// SIGINT and SIGTERM use the ordinary fail-closed shutdown policy: a held
/// request gets the local stop response and never reaches the origin.
#[test]
fn termination_signals_abort_a_paused_request() {
    for name in ["INT", "TERM"] {
        let world = World::new();
        let origin = TcpListener::bind("127.0.0.1:0").expect("origin");
        origin.set_nonblocking(true).expect("nonblocking origin");
        let address = origin.local_addr().expect("origin address");
        let mut tui = world.open_tui();
        let (_, listener) = world.engine_up();
        tui.wait_for("quit");
        assert_eq!(
            world.json(&["intercept", "rules", "add", "method:POST"]).0,
            0
        );
        assert_eq!(world.json(&["intercept", "on"]).0, 0);
        let sender = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(listener).expect("connect");
            stream.set_read_timeout(Some(GUARD)).expect("timeout");
            write!(
                stream,
                "POST http://{address}/held HTTP/1.1\r\nhost: {address}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            )
            .expect("request");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).expect("stop response");
            reply
        });
        let began = Instant::now();
        while world.json(&["intercept", "status"]).1["intercept"]["paused"] != 1 {
            assert!(began.elapsed() < GUARD, "nothing paused");
            std::thread::sleep(Duration::from_millis(25));
        }
        let tui_pid: u32 = fs::read_to_string(world.root().join("tui-pid"))
            .expect("tui pid")
            .trim()
            .parse()
            .expect("pid");
        signal(name, tui_pid);
        assert_eq!(
            tui.exit_code(),
            Some(if name == "INT" { 130 } else { 143 }),
            "{}",
            tui.seen()
        );
        let reply = sender.join().expect("sender");
        assert!(reply.starts_with("HTTP/1.1 502 "), "{reply:?}");
        assert!(
            reply.contains("teapot stopped; nothing was sent"),
            "{reply:?}"
        );
        assert_eq!(
            origin
                .accept()
                .expect_err("held request reached the origin")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(!alive(&world), "owned engine survived {name}");
        no_leftovers(&world);
    }
}

/// Hold the spawned child before its handshake so termination is delivered
/// while bootstrap owns an in-progress detached launch.
#[test]
fn termination_during_an_in_progress_detached_launch_reaps_the_child() {
    for name in ["INT", "TERM"] {
        let world = World::new();
        let mut tui = world.open_tui();
        tui.wait_for("Starting or connecting to the engine");
        let tui_pid: u32 = fs::read_to_string(world.root().join("tui-pid"))
            .expect("tui pid")
            .trim()
            .parse()
            .expect("pid");
        let began = Instant::now();
        let child = loop {
            let task_dir = format!("/proc/{tui_pid}/task");
            let pid = fs::read_dir(task_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|task| fs::read_to_string(task.path().join("children")).ok())
                .flat_map(|children| {
                    children
                        .split_whitespace()
                        .filter_map(|pid| pid.parse::<u32>().ok())
                        .collect::<Vec<_>>()
                })
                .next();
            if let Some(pid) = pid {
                break pid;
            }
            assert!(began.elapsed() < GUARD, "detached child was not spawned");
            std::thread::sleep(Duration::from_millis(1));
        };
        signal("STOP", child);
        assert!(
            !tui.seen().contains("quit"),
            "bootstrap already completed: {}",
            tui.seen()
        );
        signal(name, tui_pid);
        signal("CONT", child);
        assert_eq!(
            tui.exit_code(),
            Some(if name == "INT" { 130 } else { 143 }),
            "{}",
            tui.seen()
        );
        assert!(!alive(&world));
        let began = Instant::now();
        while Path::new(&format!("/proc/{child}")).exists() {
            assert!(began.elapsed() < GUARD, "child {child} was not reaped");
            std::thread::sleep(Duration::from_millis(25));
        }
        no_leftovers(&world);
    }
}

/// A hung owned engine cannot be reported as a successful signal shutdown.
#[test]
fn termination_reports_failure_when_the_owned_engine_cannot_answer() {
    let world = World::new();
    let mut tui = world.open_tui();
    tui.wait_for("quit");
    let (engine_pid, _) = world.engine_up();
    let tui_pid: u32 = fs::read_to_string(world.root().join("tui-pid"))
        .expect("tui pid")
        .trim()
        .parse()
        .expect("pid");
    signal("STOP", engine_pid);
    signal("TERM", tui_pid);
    let status = tui.exit_code();
    // Resume before asserting so even a failing witness can clean up safely.
    if Path::new(&format!("/proc/{engine_pid}")).exists() {
        signal("CONT", engine_pid);
    }
    assert_eq!(
        status,
        Some(2),
        "a failed stop must not report success: {}",
        tui.seen()
    );
    let (exit, value) = world.json(&["proxy", "stop"]);
    assert_eq!(exit, 0, "{value}");
    no_leftovers(&world);
}

/// bn-dqg3 (M3 exit F8): the engine this TUI owns is stopped from the CLI.
/// The status line says so in a sentence, `q` quits at once with no dialog and
/// no raw socket error, and the way out says the engine had already stopped.
#[test]
fn an_engine_stopped_from_the_cli_lets_the_owner_quit_at_once() {
    let world = World::new();
    let mut tui = world.open_tui();
    let (engine_pid, _) = world.engine_up();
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
    let began = Instant::now();
    while Path::new(&format!("/proc/{engine_pid}")).exists() {
        assert!(
            began.elapsed() < GUARD,
            "engine was not reaped while TUI remained open"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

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
    tui.wait_for("\x1b[?1049l");
    no_leftovers(&world);
}

/// Acceptance: quit with a paused flow asks; "leave running" keeps the flow
/// paused and visible to `intercept queue list`, the terminal is given back
/// with a message, and the separate engine still stops on SIGINT.
#[test]
fn leave_running_keeps_the_paused_flow_and_the_engine() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let began = Instant::now();
    let mut tui = world.open_tui();
    let (pid, listener) = world.engine_up();
    eprintln!(
        "detached PTY startup to status response: {:?}",
        began.elapsed()
    );
    let (_, status) = world.json(&["proxy", "status"]);
    assert_eq!(status["proxy"]["engine"]["started_by"], "tui");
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
    tui.wait_for("engine left running");
    assert_eq!(
        tui.exit_code(),
        Some(0),
        "the prompt returns before the engine stops"
    );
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
    drop(sender);
    no_leftovers(&world);
}

#[test]
fn startup_failure_returns_an_error_without_an_engine() {
    let world = World::new();
    fs::write(world.project().join(".teapot/config.toml"), "[proxy\n").expect("bad config");
    let mut tui = world.open_tui();
    tui.wait_for("Starting or connecting to the engine");
    tui.wait_for("Engine startup failed");
    tui.wait_for("config");
    assert!(
        tui.seen().contains("\x1b[?1049h"),
        "failure appears on the TUI screen"
    );
    tui.send(b"q");
    assert_ne!(tui.exit_code(), Some(0));
    no_leftovers(&world);
}

#[test]
fn detached_child_failure_reports_its_startup_log_and_is_reaped() {
    let world = World::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let port = listener.local_addr().expect("address").port().to_string();
    let output = world.run(&["config", "set", "proxy.port", &port]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let mut tui = world.open_tui();
    tui.wait_for("Engine startup failed");
    // The absolute startup-log path may wrap the message across terminal
    // rows. Strip terminal controls and whitespace before checking the label.
    tui.wait_for("log:");
    let screen = tui.seen();
    assert!(
        compact_terminal_text(&screen).contains("startuplog:"),
        "startup log is reported in order on the TUI screen"
    );
    assert!(
        screen.contains("\x1b[?1049h"),
        "startup log is on the TUI screen"
    );
    tui.send(b"q");
    assert_ne!(tui.exit_code(), Some(0));
    assert!(!alive(&world));
    no_leftovers(&world);
}

#[test]
fn stop_everything_forwards_the_paused_request_and_exits() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let mut tui = world.open_tui();
    let (_, listener) = world.engine_up();
    for args in [
        &["intercept", "rules", "add", "method:GET"][..],
        &["intercept", "on"],
    ] {
        assert_eq!(world.json(args).0, 0, "{args:?}");
    }
    let sender = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("timeout");
        write!(
            stream,
            "GET http://{origin}/held HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("request");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("response");
        reply
    });
    let began = Instant::now();
    while world.json(&["intercept", "status"]).1["intercept"]["paused"] != 1 {
        assert!(began.elapsed() < GUARD, "nothing paused");
        std::thread::sleep(Duration::from_millis(50));
    }
    tui.send(b"q");
    tui.wait_for("Stop everything");
    tui.send(b"y");
    assert_eq!(tui.exit_code(), Some(0));
    assert!(sender.join().expect("sender").starts_with("HTTP/1.1 404"));
    assert!(!alive(&world));
    no_leftovers(&world);
}

#[test]
fn stop_forwards_a_paused_websocket_message_without_waiting_for_the_open_upgrade() {
    let world = World::new();
    let output = world.run(&["config", "set", "proxy.shutdown-grace-secs", "2"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(world.project().join(".teapot/config.toml"))
        .expect("config");
    write!(
        config,
        "\n[intercept]\nenabled = true\n[[intercept.websocket-rules]]\nname = \"shutdown\"\nfilter = \"host:127.0.0.1\"\ndirection = \"client-to-server\"\nopcode = \"text\"\npayload-contains = \"pause\"\n"
    )
    .expect("WebSocket intercept config");
    drop(config);

    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("WebSocket origin");
    let address = origin.local_addr().expect("origin address");
    let (delivered_tx, delivered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = origin.accept().expect("upgrade at origin");
        stream.set_read_timeout(Some(GUARD)).expect("origin guard");
        let head = read_head(&mut stream);
        assert!(String::from_utf8_lossy(&head).contains("/socket"));
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .expect("switch protocols");
        delivered_tx
            .send(read_small_websocket_payload(&mut stream))
            .expect("report delivered message");
        let _ = release_rx.recv_timeout(GUARD);
    });

    let mut tui = world.open_tui();
    let (_, listener) = world.engine_up();
    tui.wait_for("quit");
    let log = world.json(&["proxy", "status"]).1["proxy"]["health"]["log"]["file"]["path"]
        .as_str()
        .expect("engine log")
        .to_owned();
    let mut websocket = TcpStream::connect(listener).expect("connect to proxy");
    websocket
        .set_read_timeout(Some(GUARD))
        .expect("client guard");
    write!(
        websocket,
        "GET http://{address}/socket HTTP/1.1\r\nhost: {address}\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n"
    )
    .expect("upgrade request");
    assert!(
        String::from_utf8_lossy(&read_head(&mut websocket)).starts_with("HTTP/1.1 101"),
        "proxy completed the upgrade"
    );
    websocket
        .write_all(&[0x81, 0x85, 1, 2, 3, 4, 113, 99, 118, 119, 100])
        .expect("masked pause message");
    let began = Instant::now();
    loop {
        let status = world.json(&["proxy", "status"]).1;
        if status["proxy"]["health"]["paused_ws_messages"] == 1 {
            break;
        }
        assert!(
            began.elapsed() < GUARD,
            "WebSocket message never paused: {status}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    tui.send(b"q");
    let delivered = delivered_rx.recv_timeout(GUARD).unwrap_or_else(|error| {
        panic!(
            "message was not forwarded ({error}); engine log:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        )
    });
    assert_eq!(delivered, b"pause");
    assert_eq!(
        tui.exit_code(),
        Some(0),
        "the still-open upgraded connection is not part of the finite drain"
    );
    drop(websocket);
    let _ = release_tx.send(());
    server.join().expect("WebSocket origin");
    no_leftovers(&world);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the coordinated requests form one shutdown witness"
)]
fn shutdown_waits_for_the_released_flow_after_an_unrelated_flow_finishes() {
    let world = World::new();
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("origin");
    let address = origin.local_addr().expect("address");
    let (tx, rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = origin.accept().expect("accept");
            stream.set_read_timeout(Some(GUARD)).expect("timeout");
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut chunk = [0; 4096];
                let n = stream.read(&mut chunk).expect("request");
                assert_ne!(n, 0, "origin request ended before headers");
                request.extend_from_slice(&chunk[..n]);
            }
            tx.send((String::from_utf8_lossy(&request).into_owned(), stream))
                .expect("report request");
        }
    });
    let mut tui = world.open_tui();
    let (_, listener) = world.engine_up();
    let (_, status) = world.json(&["proxy", "status"]);
    let log = status["proxy"]["health"]["log"]["file"]["path"]
        .as_str()
        .expect("engine log")
        .to_owned();
    assert_eq!(
        world.json(&["intercept", "rules", "add", "method:POST"]).0,
        0
    );
    assert_eq!(world.json(&["intercept", "on"]).0, 0);
    let request = |method: &'static str, path: &'static str| {
        let listener = listener.clone();
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(listener).expect("connect");
            stream.set_read_timeout(Some(GUARD)).expect("timeout");
            write!(stream, "{method} http://{address}{path} HTTP/1.1\r\nhost: {address}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").expect("request");
            let mut response = String::new();
            stream.read_to_string(&mut response).expect("response");
            response
        })
    };
    let unrelated = request("GET", "/unrelated");
    let (seen, mut unrelated_origin) = rx.recv_timeout(GUARD).expect("unrelated at origin");
    assert!(seen.contains("/unrelated"));
    let held = request("POST", "/held");
    let began = Instant::now();
    while world.json(&["intercept", "status"]).1["intercept"]["paused"] != 1 {
        assert!(began.elapsed() < GUARD, "nothing paused");
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut late = TcpStream::connect(&listener).expect("late connect");
    late.set_read_timeout(Some(GUARD)).expect("timeout");
    write!(late, "POST http://{address}/late HTTP/1.1\r\nhost: {address}\r\ncontent-length: 2\r\nconnection: close\r\n\r\na").expect("partial request");
    let began = Instant::now();
    while !world
        .json(&["flows", "list"])
        .1
        .to_string()
        .contains("/late")
    {
        assert!(began.elapsed() < GUARD, "late exchange did not start");
        std::thread::sleep(Duration::from_millis(25));
    }
    // This connection is accepted and completes protocol negotiation before
    // shutdown, but has not yet asked to admit a target.
    let mut late_socks = TcpStream::connect(&listener).expect("late SOCKS connect");
    late_socks
        .set_read_timeout(Some(GUARD))
        .expect("SOCKS timeout");
    late_socks.write_all(&[5, 1, 0]).expect("SOCKS greeting");
    let mut greeting = [0_u8; 2];
    late_socks
        .read_exact(&mut greeting)
        .expect("SOCKS greeting reply");
    assert_eq!(greeting, [5, 0]);
    tui.send(b"q");
    tui.wait_for("Stop everything");
    tui.send(b"y");
    let (seen, mut held_origin) = rx.recv_timeout(GUARD).expect("held request forwarded");
    assert!(seen.contains("/held"));
    assert!(
        TcpStream::connect(&listener).is_err(),
        "the listener is closed before draining admitted work"
    );
    let port = address.port().to_be_bytes();
    late_socks
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .expect("late SOCKS target");
    let mut socks_reply = [0_u8; 10];
    assert_eq!(
        late_socks.read(&mut socks_reply).expect("SOCKS close"),
        0,
        "an accepted SOCKS connection cannot admit a target during drain"
    );
    late.write_all(b"b").expect("complete late request");
    let (seen, mut late_origin) = rx.recv_timeout(GUARD).expect("late hold forwarded");
    assert!(seen.contains("/late"));
    unrelated_origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .expect("unrelated response");
    drop(unrelated_origin);
    assert!(
        unrelated
            .join()
            .expect("unrelated")
            .starts_with("HTTP/1.1 200")
    );
    held_origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .expect("held response");
    drop(held_origin);
    assert!(held.join().expect("held").starts_with("HTTP/1.1 200"));
    let began = Instant::now();
    loop {
        let saw_one = fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|event| {
                    event["message"] == "shutdown waiting for active flows" && event["active"] == 1
                })
            });
        if saw_one {
            break;
        }
        assert!(
            began.elapsed() < GUARD,
            "shutdown never waited for the held flow"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    late_origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .expect("late response");
    drop(late_origin);
    let mut late_response = String::new();
    late.read_to_string(&mut late_response)
        .expect("late response");
    assert!(late_response.starts_with("HTTP/1.1 200"));
    assert_eq!(tui.exit_code(), Some(0));
    server.join().expect("server");
    no_leftovers(&world);
}

#[test]
fn forwarding_shutdown_reports_a_drain_timeout() {
    let world = World::new();
    assert_eq!(
        world
            .run(&["config", "set", "proxy.shutdown-grace-secs", "1"])
            .status
            .code(),
        Some(0)
    );
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("origin");
    let address = origin.local_addr().expect("address");
    let mut tui = world.open_tui();
    let (_, listener) = world.engine_up();
    assert_eq!(
        world.json(&["intercept", "rules", "add", "method:GET"]).0,
        0
    );
    assert_eq!(world.json(&["intercept", "on"]).0, 0);
    let client = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("timeout");
        write!(
            stream,
            "GET http://{address}/held HTTP/1.1\r\nhost: {address}\r\nconnection: close\r\n\r\n"
        )
        .expect("request");
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response);
    });
    let began = Instant::now();
    while world.json(&["intercept", "status"]).1["intercept"]["paused"] != 1 {
        assert!(began.elapsed() < GUARD, "nothing paused");
        std::thread::sleep(Duration::from_millis(25));
    }
    tui.send(b"q");
    tui.wait_for("Stop everything");
    tui.send(b"y");
    let (origin_stream, _) = origin.accept().expect("held request forwarded");
    assert_ne!(tui.exit_code(), Some(0), "timed-out drain must fail");
    tui.wait_for("shutdown-drain-failed");
    drop(origin_stream);
    client.join().expect("client");
    no_leftovers(&world);
}
