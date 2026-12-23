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
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_test_support::pipe::PipeReader;
use teapot_testbed::server::Testbed;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::{Bounded, bounded_within};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

struct World {
    tmp: tempfile::TempDir,
}

/// The TUI under `script`: its terminal output so far and its keyboard.
struct Tui {
    child: Child,
    stdin: ChildStdin,
    output: PipeReader,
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
            .env_remove("TEAPOT_STARTED_BY_TUI")
            .env("SHELL", "/bin/sh") // skip-guard: test data: a path given to the code under test, never looked up here
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root());
        // bn-1zne: the TUI runs on a terminal of its own (a process group of
        // its own), so `pgid` would name the TUI, and an engine it starts
        // would end with it. Name this test, where a pidfd can watch it;
        // without one (Linux before 5.3) set none, as before bn-1zne, since
        // teapot refuses an owner it cannot watch.
        if teapot_engine::test_owner::pidfd_supported() {
            cmd.env(
                teapot_engine::test_owner::TEST_OWNER_ENV,
                std::process::id().to_string(),
            );
        } else {
            cmd.env_remove(teapot_engine::test_owner::TEST_OWNER_ENV);
        }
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
        self.open_tui_with(None, None)
    }

    fn open_tui_with(&self, flag: Option<&str>, playpen: Option<&Path>) -> Tui {
        let inner = r#"stty cols 100 rows 30
echo $$ > "$TEAPOT_TEST_TUI_PID_FILE"
if [ -n "$TEAPOT_TEST_TUI_FLAG" ]; then set -- "$TEAPOT_TEST_TUI_FLAG"; fi
exec "$TEAPOT_TEST_TUI_BIN" --project "$TEAPOT_TEST_TUI_PROJECT" "$@"
"#;
        let mut cmd = Command::new("script");
        cmd.args(["-qec", inner, "/dev/null"])
            .env("TEAPOT_TEST_TUI_PID_FILE", self.root().join("tui-pid"))
            .env("TEAPOT_TEST_TUI_FLAG", flag.unwrap_or_default())
            .env("TEAPOT_TEST_TUI_BIN", env!("CARGO_BIN_EXE_teapot"))
            .env("TEAPOT_TEST_TUI_PROJECT", self.project());
        self.environment(&mut cmd);
        if let Some(playpen) = playpen {
            cmd.env("TEAPOT_PLAYPEN", playpen);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script(1) is needed for the pty test");
        let stdin = child.stdin.take().expect("piped stdin");
        let output = PipeReader::spawn(child.stdout.take().expect("piped stdout"));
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
}

#[cfg(target_os = "linux")]
fn attach_launch_pass(world: &World, address: &str) {
    use time::format_description::well_known::Rfc3339;
    use time::{Duration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("second");
    let from = (now - Duration::hours(1)).format(&Rfc3339).expect("time");
    let until = (now + Duration::days(1)).format(&Rfc3339).expect("time");
    let pass = world.root().join("passes/tui.pass.toml");
    fs::create_dir_all(pass.parent().expect("pass directory")).expect("pass directory");
    fs::write(
        &pass,
        format!(
            "format = 1\nid = \"tui-launch\"\nname = \"TUI launch test\"\n\
             [approval]\nowner = \"test\"\nreference = \"bn-qfk4\"\noperator = \"test\"\n\
             valid_from = {from}\nvalid_until = {until}\nrevoked = false\n\
             [[destination]]\nlabel = \"fixture\"\naddress = \"{address}\"\nprotocol = \"tcp\"\nports = 8080\n"
        ),
    )
    .expect("pass file");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("private pass");
    let output = world.run(&["pass", "attach", pass.to_str().expect("pass path")]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[cfg(target_os = "linux")]
fn stand_in_playpen(world: &World) -> (PathBuf, PathBuf) {
    let playpen = world.root().join("playpen");
    fs::write(
        &playpen,
        r#"#!/bin/sh
case "$1" in
--version)
  if [ -e "${0%/*}/stall-probe" ]; then
    printf '%s\n' "$$" > "${0%/*}/probe.pid"
    exec /bin/sleep 30
  fi
  echo 'playpen 0.1.0'; exit 0 ;;
version)
  if [ -e "${0%/*}/incompatible-broker" ]; then
    echo '{"capabilities":[],"hallpass_revision":"unknown"}'; exit 0
  fi
  echo '{"capabilities":["pass-broker-v1"],"hallpass_revision":"c49daca22181193d5b0299a6767336c96d3707f8"}'; exit 0 ;;
doctor) echo '{"ok":true,"checks":[]}'; exit 0 ;;
run)
  if [ "$2" = "--help" ]; then
    echo 'Usage: playpen run --pass P --host H --expose D --report R --display -- CMD'
    exit 0
  fi
  printf '%s\n' "$@" > "${0%/*}/playpen.argv"
  printf '%s\n' "$PPID" "$$" > "${0%/*}/playpen.pids"
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --pass) pass="$2"; shift 2 ;;
      --report) report="$2"; shift 2 ;;
      --display|--pass-broker) shift ;;
      --) shift; break ;;
      *) shift 2 ;;
    esac
  done
  if [ -e "${0%/*}/edit-pass-during-launch" ]; then
    printf '\n# edit while playpen launches\n' >> "$pass"
  fi
  broker_script="${0%/*}/fake_pass_broker.py"
  export PLAYPEN_PASS_BROKER="${pass%/*}/fake-pass-$$.sock"
  /usr/bin/python3 "$broker_script" "$PLAYPEN_PASS_BROKER" "$pass" &
  broker_pid=$!
  trap 'kill "$broker_pid" 2>/dev/null; wait "$broker_pid" 2>/dev/null' EXIT
  probe=0
  while [ ! -S "$PLAYPEN_PASS_BROKER" ] && [ "$probe" -lt 50 ]; do
    /bin/sleep 0.02
    probe=$((probe+1))
  done
  [ -S "$PLAYPEN_PASS_BROKER" ] || exit 1
  "$@" &
  pid=$!
  trap 'kill -TERM "$pid" 2>/dev/null' TERM
  while :; do
    wait "$pid"
    code=$?
    kill -0 "$pid" 2>/dev/null || break
  done
  if [ -e "${0%/*}/fail-wrapper-report" ]; then
    printf '%s\n' '{"outcome":"error","message":"fixture wrapper diagnostics","playpen_exit_status":1}' > "$report"
    exit 1
  fi
  printf '{"outcome":"ran","exit_code":%d,"playpen_exit_status":%d,"dropped":{"packets":0,"destinations":[]}}' "$code" "$code" > "$report"
  exit "$code" ;;
esac
exit 1
"#,
    )
    .expect("stand-in playpen");
    fs::set_permissions(&playpen, fs::Permissions::from_mode(0o755)).expect("make executable");
    fs::write(
        world.root().join("fake_pass_broker.py"),
        include_str!("fake_pass_broker.py"),
    )
    .expect("fake broker");
    (playpen, world.root().join("playpen.argv"))
}

#[cfg(target_os = "linux")]
#[test]
fn attached_pass_starts_an_owned_engine_through_playpen() {
    let world = World::new();
    let (playpen, trace_file) = stand_in_playpen(&world);
    attach_launch_pass(&world, "192.0.2.20");
    let mut tui = world.open_tui_with(None, Some(&playpen));
    let (pid, _) = world.engine_up();
    tui.wait_for("(enforced)");
    let trace = fs::read_to_string(trace_file).expect("playpen ran");
    let args = trace.lines().collect::<Vec<_>>();
    assert!(args.windows(2).any(|pair| pair == ["proxy", "start"]));
    assert!(args.contains(&"--detach"));
    assert!(args.contains(&"--pass-broker"));
    let (_, status) = world.json(&["proxy", "status"]);
    assert_eq!(status["proxy"]["engine"]["enforced"], true);
    assert_eq!(status["proxy"]["engine"]["started_by"], "tui");
    let processes = fs::read_to_string(world.root().join("playpen.pids")).expect("launcher pids");
    let [wrapper, playpen]: [&str; 2] = processes
        .lines()
        .collect::<Vec<_>>()
        .try_into()
        .expect("wrapper and playpen pids");
    let process_paths = [
        ("wrapper", format!("/proc/{wrapper}")),
        ("playpen", format!("/proc/{playpen}")),
        ("engine", format!("/proc/{pid}")),
    ];
    for (name, path) in &process_paths {
        assert!(Path::new(path).exists(), "{name} running as {path}");
    }

    tui.send(b"q");
    tui.wait_for("Quit and stop");
    tui.send(b"y");
    assert_eq!(tui.exit_code(), Some(0));
    assert!(!alive(&world), "quitting the owner stopped its engine");
    no_leftovers(&world);
    // `no_leftovers` waits for the processes its scan saw, and an ending
    // process reads an empty command line while it is still there, so the
    // scan never saw it (bn-7v4mk): wait for each to be reaped, the real
    // event, instead of asserting at once.
    for (name, path) in &process_paths {
        let began = Instant::now();
        while Path::new(path).exists() {
            assert!(began.elapsed() < GUARD, "{name} not reaped at {path}");
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn no_enforce_keeps_the_tui_engine_outside_playpen() {
    let world = World::new();
    let (playpen, trace_file) = stand_in_playpen(&world);
    attach_launch_pass(&world, "192.0.2.20");
    let mut tui = world.open_tui_with(Some("--no-enforce"), Some(&playpen));
    tui.wait_for("(not enforced)");
    let (_, status) = world.json(&["proxy", "status"]);
    assert_eq!(status["proxy"]["engine"]["enforced"], false);
    assert!(!trace_file.exists(), "opt-out must not launch playpen");
    tui.send(b"q");
    tui.wait_for("Quit and stop");
    tui.send(b"y");
    assert_eq!(tui.exit_code(), Some(0));
    no_leftovers(&world);
}

#[cfg(target_os = "linux")]
#[test]
fn enforced_tui_refuses_a_loopback_pass_before_playpen_runs() {
    let world = World::new();
    let (playpen, trace_file) = stand_in_playpen(&world);
    attach_launch_pass(&world, "127.0.0.1");
    let mut tui = world.open_tui_with(None, Some(&playpen));
    tui.wait_for("Engine startup failed");
    tui.wait_for("Press q, Enter or Escape to exit");
    assert!(compact_terminal_text(&tui.seen()).contains(&format!(
        "Fix:teapot--project{}--no-enforce",
        world.project().display()
    )));
    assert!(
        !trace_file.exists(),
        "no sandbox launch for a loopback pass"
    );
    assert!(!alive(&world));
    tui.send(b"q");
    assert_eq!(tui.exit_code(), Some(4));
    no_leftovers(&world);
}

#[cfg(target_os = "linux")]
#[test]
fn the_tui_refuses_playpen_without_a_compatible_broker() {
    let world = World::new();
    let (playpen, trace_file) = stand_in_playpen(&world);
    fs::write(world.root().join("incompatible-broker"), []).expect("fixture");
    attach_launch_pass(&world, "192.0.2.20");
    let mut tui = world.open_tui_with(None, Some(&playpen));
    tui.wait_for("Engine startup failed");
    tui.wait_for("Press q, Enter or Escape to exit");
    assert!(compact_terminal_text(&tui.seen()).contains("mustadvertisepass-broker-v1"));
    assert!(
        !trace_file.exists(),
        "the launch was refused before playpen ran"
    );
    assert!(!alive(&world), "no unsandboxed fallback");
    tui.send(b"q");
    assert_eq!(tui.exit_code(), Some(4));
    no_leftovers(&world);
}

#[cfg(target_os = "linux")]
#[test]
fn the_tui_refuses_a_pass_edited_between_launcher_and_engine() {
    let world = World::new();
    let (playpen, trace_file) = stand_in_playpen(&world);
    fs::write(world.root().join("edit-pass-during-launch"), []).expect("fixture");
    attach_launch_pass(&world, "192.0.2.20");
    let mut tui = world.open_tui_with(None, Some(&playpen));
    tui.wait_for("Engine startup failed");
    tui.wait_for("Press q, Enter or Escape to exit");
    assert!(compact_terminal_text(&tui.seen()).contains("passchangedduringstartup"));
    assert!(trace_file.exists(), "the outer launcher ran Playpen");
    assert!(!alive(&world), "the changed pass never reached readiness");
    tui.send(b"q");
    assert_eq!(tui.exit_code(), Some(2));
    no_leftovers(&world);
}

#[cfg(target_os = "linux")]
#[test]
fn termination_cancels_a_playpen_probe_before_startup_finishes() {
    let world = World::new();
    let (playpen, trace_file) = stand_in_playpen(&world);
    fs::write(world.root().join("stall-probe"), []).expect("fixture");
    attach_launch_pass(&world, "192.0.2.20");
    let mut tui = world.open_tui_with(None, Some(&playpen));
    let began = Instant::now();
    let probe_path = world.root().join("probe.pid");
    let probe_pid = loop {
        if let Ok(pid) = fs::read_to_string(&probe_path)
            && let Ok(pid) = pid.trim().parse::<u32>()
        {
            break pid;
        }
        assert!(began.elapsed() < GUARD, "playpen probe did not start");
        std::thread::sleep(Duration::from_millis(25));
    };
    let tui_pid = fs::read_to_string(world.root().join("tui-pid"))
        .expect("tui pid")
        .trim()
        .parse()
        .expect("pid");
    let began = Instant::now();
    signal("TERM", tui_pid);
    assert_eq!(tui.exit_code(), Some(143));
    assert!(began.elapsed() < Duration::from_secs(8));
    assert!(!trace_file.exists(), "no playpen launch followed the probe");
    assert!(!alive(&world));
    // An adopted probe may briefly be a zombie. It cannot keep running.
    let proc = format!("/proc/{probe_pid}/stat");
    while fs::read_to_string(&proc)
        .ok()
        .and_then(|stat| {
            stat.rsplit_once(") ")
                .map(|(_, rest)| rest.starts_with("Z "))
        })
        .is_some_and(|is_zombie| !is_zombie)
    {
        assert!(began.elapsed() < GUARD, "probe is still running");
        std::thread::sleep(Duration::from_millis(25));
    }
    no_leftovers(&world);
}

#[cfg(target_os = "linux")]
#[test]
fn owner_quit_reports_a_failed_wrapper_and_its_diagnostics() {
    let world = World::new();
    let (playpen, _) = stand_in_playpen(&world);
    fs::write(world.root().join("fail-wrapper-report"), []).expect("fixture");
    attach_launch_pass(&world, "192.0.2.20");
    let mut tui = world.open_tui_with(None, Some(&playpen));
    tui.wait_for("(enforced)");
    tui.send(b"q");
    tui.wait_for("Quit and stop");
    tui.send(b"y");
    assert_eq!(tui.exit_code(), Some(2));
    tui.wait_for("background engine launcher exited");
    tui.wait_for("fixture wrapper diagnostics");
    assert!(!alive(&world));
    no_leftovers(&world);
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: stop the engine, then kill
        // only processes that name this test's directory.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        teapot_test_support::procs::kill_mentioning(self.root());
    }
}

impl Tui {
    fn seen(&self) -> String {
        self.output.text()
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

    /// The exit code of a TUI that has exited, once the reader has the whole
    /// screen.
    fn exited(&mut self, status: std::process::ExitStatus) -> Option<i32> {
        self.output.drain();
        status.code()
    }

    /// Sends `q` and, when the quit dialog opens (a session that started
    /// its own engine), confirms it with `y`; returns the exit code.
    fn quit(&mut self) -> Option<i32> {
        let before = self.seen().len();
        self.send(b"q");
        let began = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return self.exited(status);
            }
            if self.seen()[before..].contains("Quit and stop") {
                self.send(b"y");
                return self.exit_code();
            }
            assert!(
                began.elapsed() < GUARD,
                "neither quit nor the quit dialog; the screen:\n{}",
                compact_terminal_text(&self.seen())
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// The exit code once the process is gone and its output has been read
    /// to the end (bn-16vk: the exit alone does not mean the reader thread
    /// has taken the last bytes from the pipe).
    fn exit_code(&mut self) -> Option<i32> {
        let began = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return self.exited(status);
            }
            assert!(
                began.elapsed() < GUARD,
                "the process is still running; the screen:\n{}",
                compact_terminal_text(&self.seen())
            );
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

/// bn-3qv6: `kill -CONT pid` for a process that may end by itself meanwhile.
/// The stopped engine is resumed without us: it leads its own process group
/// and its parent is the TUI, so when the TUI exits that group is orphaned
/// with a stopped member, and the kernel sends it SIGHUP and SIGCONT. The
/// engine goes on and can exit at once (the stop the TUI asked for is
/// queued). A check of `/proc/pid` before `kill` races with that exit. A
/// failed `kill` is fine when the process is gone.
fn resume(pid: u32) {
    let status = Command::new("kill")
        .args(["-CONT", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("kill runs");
    assert!(
        status.success() || !Path::new(&format!("/proc/{pid}")).exists(),
        "kill -CONT {pid}: the process is still there"
    );
}

fn alive(world: &World) -> bool {
    let (exit, status) = world.json(&["proxy", "status"]);
    exit == 0 && status["proxy"]["running"] == true
}

fn no_leftovers(world: &World) {
    teapot_test_support::procs::wait_none_left(world.root(), GUARD)
        .expect("no process of the test is left");
}

fn read_head(stream: &mut Bounded<TcpStream>) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
        let mut chunk = [0_u8; 1024];
        let n = stream.read(&mut chunk).expect("HTTP head");
        assert_ne!(n, 0, "connection ended before the HTTP head");
        head.extend_from_slice(&chunk[..n]);
    }
    head
}

fn read_small_websocket_payload(stream: &mut Bounded<TcpStream>) -> Vec<u8> {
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
            let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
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
    resume(engine_pid);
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
    tui.wait_for("Quit and stop");
    tui.send(b"y");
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
        let mut stream = bounded_within(TcpStream::connect(&listener).expect("connect"), GUARD);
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
fn detached_child_failure_reports_its_engine_log_and_is_reaped() {
    let world = World::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let port = listener.local_addr().expect("address").port().to_string();
    let output = world.run(&["config", "set", "proxy.port", &port]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let mut tui = world.open_tui();
    tui.wait_for("Engine startup failed");
    // The absolute engine-log path may wrap the message across terminal
    // rows. Strip terminal controls and whitespace before checking the label.
    // The engine got as far as its log (bn-mnt4), and the startup capture is
    // gone, so the log is what the failure points at.
    tui.wait_for("log:");
    let screen = tui.seen();
    assert!(
        compact_terminal_text(&screen).contains("enginelog:"),
        "the engine log is reported in order on the TUI screen"
    );
    assert!(
        screen.contains("\x1b[?1049h"),
        "the engine log is on the TUI screen"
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
        let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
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
        let mut stream = bounded_within(origin.accept().expect("upgrade at origin").0, GUARD);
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
    let mut websocket = bounded_within(
        TcpStream::connect(listener).expect("connect to proxy"),
        GUARD,
    );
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
    tui.wait_for("Stop everything");
    tui.send(b"y");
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
    // The drain bound is wall-clock (default 5 s) and this test releases the
    // flows itself, in steps that a loaded machine can stretch past it. A
    // grace far above any step keeps the drain waiting for the test's signal
    // (bn-1s6bv); every read below still has its own `GUARD` bound.
    let output = world.run(&["config", "set", "proxy.shutdown-grace-secs", "120"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("origin");
    let address = origin.local_addr().expect("address");
    let (tx, rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = origin.accept().expect("accept");
            let mut stream = bounded_within(stream, GUARD);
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
            let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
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
    let mut late = bounded_within(TcpStream::connect(&listener).expect("late connect"), GUARD);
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
    let mut late_socks = bounded_within(
        TcpStream::connect(&listener).expect("late SOCKS connect"),
        GUARD,
    );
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
    // The drain began since: each step below has the whole bound again.
    late_socks.restart();
    late_socks
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .expect("late SOCKS target");
    let mut socks_reply = [0_u8; 10];
    assert_eq!(
        late_socks.read(&mut socks_reply).expect("SOCKS close"),
        0,
        "an accepted SOCKS connection cannot admit a target during drain"
    );
    late.restart();
    late.write_all(b"b").expect("complete late request");
    let (seen, mut late_origin) = rx.recv_timeout(GUARD).expect("late hold forwarded");
    assert!(seen.contains("/late"));
    unrelated_origin.restart();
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
    held_origin.restart();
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
    late_origin.restart();
    late_origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .expect("late response");
    drop(late_origin);
    let mut late_response = String::new();
    late.restart();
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
        let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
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

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_tui_accounting_and_host_withdrawal() {
    const LAB: &str = r#"
set -eu
ip link set lo up
ip link add d0 type dummy
ip addr add 10.99.0.1/24 dev d0
ip link set d0 up
ip link add d1 type dummy
ip addr add 10.99.1.1/32 dev d1
ip link set d1 up
ip route add default via 10.99.0.254 dev d0 onlink
exec unshare -U --map-user="$1" --map-group="$2" "$3" --exact tui_quit::enforced_tui_role --ignored --nocapture
"#;
    let id = |flag| {
        let out = Command::new("id").arg(flag).output().expect("id");
        assert!(out.status.success());
        String::from_utf8(out.stdout)
            .expect("id text")
            .trim()
            .to_owned()
    };
    // No pid namespace: the role is bound to this test.
    let output = teapot_test_support::command("unshare", "tui_quit::enforced_tui_role")
        .args(["-Urn", "--kill-child", "sh", "-c", LAB, "enforced-tui"])
        .args([id("-u"), id("-g")])
        .arg(std::env::current_exe().expect("test executable"))
        .env("TEAPOT_ENFORCED_TUI_ROLE", "1")
        .output()
        .expect("fork isolated Playpen test");
    assert!(
        output.status.success(),
        "{}\n{}",
        stdout(&output),
        stderr(&output)
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "a role of real_playpen_tui_accounting_and_host_withdrawal, run by it"]
fn enforced_tui_role() {
    if std::env::var_os("TEAPOT_ENFORCED_TUI_ROLE").is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();

    let playpen =
        std::env::var_os("TEAPOT_PLAYPEN").map_or_else(|| PathBuf::from("playpen"), PathBuf::from);
    let listener = TcpListener::bind("10.99.1.1:8080").expect("private origin");
    let origin = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = bounded_within(stream, Duration::from_secs(2));
            read_head(&mut stream);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    for action in ["quit", "revoke", "narrow"] {
        eprintln!("real playpen TUI: {action}");
        let world = World::new();
        attach_launch_pass(&world, "10.99.1.1");
        let pass = world.root().join("passes/tui.pass.toml");
        let mut text = fs::read_to_string(&pass).expect("pass");
        text.push_str("\n[ceilings]\nrequests = 4\n");
        fs::write(&pass, &text).expect("add ceiling");
        let out = world.run(&["scope", "add", "10.99.1.1"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));

        let mut tui = world.open_tui_with(None, Some(&playpen));
        tui.wait_for("(enforced)");
        let (_, status) = world.json(&["proxy", "status"]);
        assert_eq!(status["proxy"]["engine"]["enforced"], true, "{status:#}");
        assert_eq!(status["proxy"]["engine"]["started_by"], "tui", "{status:#}");

        let accepted = broker_tui_spends(&world);
        check_broker_tui_receipts(&world, &accepted);

        let ledger =
            fs::read_to_string(pass.with_file_name("tui.pass.toml.ledger")).expect("host ledger");
        assert_eq!(ledger.lines().count(), 5, "{ledger}");
        // hallpass 0.2.0 keeps the witness in one `<pass id>.state`.
        let witness = world.root().join("state/hallpass/tui-launch.state");
        assert!(
            witness.is_file(),
            "missing host witness {}",
            witness.display()
        );

        finish_broker_tui(&world, &mut tui, &pass, &text, action);
        assert!(!alive(&world));
        no_leftovers(&world);
        let report: Value = serde_json::from_str(
            &fs::read_to_string(world.project().join(".teapot/playpen-report.json"))
                .expect("host report"),
        )
        .expect("Playpen report");
        assert_eq!(
            report["pass"]["broker"]["activity"]["recorded"], 4,
            "{report:#}"
        );
        assert_eq!(report["stopped_by_pass"], action != "quit", "{report:#}");
        check_broker_tui_receipts(&world, &accepted);
    }
    drop(origin);
}

#[cfg(target_os = "linux")]
fn broker_tui_spends(world: &World) -> Vec<String> {
    const URL: &str = "http://10.99.1.1:8080/";
    let (exit, shared) = world.json(&["requests", "send", "GET", URL]);
    assert_eq!(exit, 0, "shared debit {shared:#}");
    let ready = std::sync::Barrier::new(7);
    let results = std::thread::scope(|scope| {
        let handles: [_; 6] = std::array::from_fn(|n| {
            let ready = &ready;
            scope.spawn(move || {
                ready.wait();
                let reference = format!("broker-{n}");
                let (exit, send) =
                    world.json(&["requests", "send", "GET", URL, "--ref", &reference]);
                (reference, exit, send)
            })
        });
        ready.wait();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("send"))
            .collect::<Vec<_>>()
    });
    let accepted: Vec<_> = results
        .iter()
        .filter(|(_, exit, _)| *exit == 0)
        .map(|(reference, _, _)| reference.clone())
        .collect();
    assert_eq!(accepted.len(), 3, "{results:#?}");
    assert!(
        results.iter().all(|(_, exit, _)| matches!(exit, 0 | 4)),
        "{results:#?}"
    );
    accepted
}

#[cfg(target_os = "linux")]
fn check_broker_tui_receipts(world: &World, references: &[String]) {
    for reference in references {
        let (exit, lookup) = world.json(&["requests", "lookup", reference]);
        assert_eq!(exit, 0, "{lookup:#}");
        assert_eq!(
            lookup["lookup"]["accounting"]["established"], true,
            "{lookup:#}"
        );
    }
}

#[cfg(target_os = "linux")]
fn finish_broker_tui(world: &World, tui: &mut Tui, pass: &Path, text: &str, action: &str) {
    if action == "quit" {
        assert_eq!(tui.quit(), Some(0), "{}", tui.seen());
        return;
    }

    let replacement = if action == "revoke" {
        text.replace("revoked = false", "revoked = true")
    } else {
        text.replace("ports = 8080", "ports = 8081")
    };
    let mut updated =
        tempfile::NamedTempFile::new_in(pass.parent().expect("pass directory")).expect("pass edit");
    updated
        .write_all(replacement.as_bytes())
        .expect("write pass edit");
    updated.persist(pass).expect("replace pass");
    let began = Instant::now();
    while alive(world) {
        assert!(
            began.elapsed() < GUARD,
            "Playpen kept running after {action}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = tui.quit();
}

/// bn-2025i: an engine that ends because its store is gone says so on the
/// screen of an attached TUI.
#[test]
fn the_screen_says_that_the_store_is_gone() {
    let world = World::new();
    let mut tui = world.open_tui();
    world.engine_up();
    tui.wait_for("Flows");
    fs::rename(world.project().join(".teapot"), world.root().join("moved")).expect("rename");
    // Only changed cells are drawn: this part has none in common with the
    // note that was there. The line is cut at the width of the screen, so
    // what happened must come before the project's path.
    tui.wait_for("while it was in use");
    tui.quit();
    no_leftovers(&world);
}
