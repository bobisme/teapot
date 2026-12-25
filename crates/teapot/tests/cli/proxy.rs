//! Process tests of `proxy start|stop|status`, `proxy capture resume` and
//! `version` (bn-6vy): the built binary, real engines on loopback, a
//! private HOME and XDG directories in a temporary directory, and a fake
//! playpen on `PATH` for the enforcement decision.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test ends by checking that no process it
//! started is left (its command lines name the test's directory).

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use teapot_test_support::pipe::{Line, LineReader, read_all};

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::sleep;
use serde_json::Value;
use teapot_api::commands::proxy::{ProxyStop, ProxyStopArgs, ProxyStopped};
use teapot_api::registry::{CommandError, Handler, Registry, Reply};
use teapot_api::socket::dir::{ProjectKey, SocketPaths};
use teapot_api::socket::handshake::EngineIdentity;
use teapot_api::socket::protocol::PROTOCOL_VERSION;
use teapot_api::socket::server::{ControlServer, ServerConfig, UtcNow};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::test_support::LockedWrongEngine;
use teapot_test_support::sock::bounded_within;

/// Hang guard for one wait (an engine up, a line, a process gone): far
/// above what it takes, so a slow machine never trips it.
const GUARD: Duration = Duration::from_secs(45);

/// What `proxy status --json` carries under `health` (bn-1du's snapshot,
/// with the pass line, index backlog, policy lock, playpen slot and
/// `ignore-hosts` pass-through report filled in by the engine).
const HEALTH: &[&str] = &[
    "/at",
    "/uptime_secs",
    "/connections/accepted",
    "/connections/active",
    "/connections/over_cap",
    "/counters/flows/completed",
    "/counters/flows/refused",
    "/counters/upstream/dials",
    "/counters/upstream/dial_failures",
    "/counters/upstream/open",
    "/counters/tls/client_handshakes",
    "/counters/tls/upstream_failures",
    "/counters/gate_refusals",
    "/counters/events_dropped",
    "/capture/state",
    "/capture/reason",
    "/capture/since",
    "/capture/store_bytes",
    "/capture/free_bytes",
    "/capture/max_store_bytes",
    "/capture/min_free_bytes",
    "/capture/warning",
    "/capture/writer/queued_bytes",
    "/capture/writer/queued_records",
    "/capture/writer/oldest_uncommitted_ms",
    "/capture/writer/committed_records",
    "/capture/flows_not_captured",
    "/capture/gc_runs",
    "/capture/resumes",
    "/process/runtime/workers",
    "/process/runtime/reactor/backend",
    "/process/tasks/total",
    "/process/open_fds",
    "/log",
    "/pending/index_backlog",
    "/pending/pass",
    "/pending/playpen_last_drops",
    "/policy_lock/locked",
    "/policy_lock/reasons",
    "/passthrough/ignore_hosts",
    "/passthrough/auto_switch_after",
    "/passthrough/auto_passthrough",
    "/passthrough/client_trusts_ca",
    "/passthrough/switched",
    "/passthrough/findings",
];

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Self { tmp }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn dir(&self) -> ProjectDir {
        ProjectDir::new(self.project())
    }

    /// bn-20av: the `--project` a printed command carries here: the working
    /// directory does not lead to the project.
    fn flag(&self) -> String {
        format!(
            " --project {}",
            crate::test_support::canonical_path(&self.project()).display()
        )
    }

    /// The binary with a private HOME and XDG directories, `PATH` the
    /// test's own `bin` (nothing but a fake playpen, when a test puts one
    /// there) and the project given.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = self.bare_command(args);
        cmd.arg("--project").arg(self.project());
        cmd
    }

    /// [`World::command`] without the `--project` it adds.
    fn bare_command<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`; the exit code and the parsed last line of stdout.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    fn config(&self, text: &str) {
        let store = self.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), text).expect("config");
    }

    /// `proxy start --detach` on a free loopback port; the engine.
    fn start_detached(&self, extra: &[&str]) -> Value {
        let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        assert_eq!(value["proxy"]["state"], "running", "{value:#}");
        value["proxy"]["engine"].clone()
    }

    fn status(&self) -> Value {
        let (exit, value) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"].clone()
    }

    fn health(&self) -> Value {
        self.status()["health"].clone()
    }

    fn stop(&self) -> Value {
        let (exit, value) = self.json(&["proxy", "stop"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"].clone()
    }

    /// Waits until no process of this test is left.
    fn assert_no_leftovers(&self) {
        teapot_test_support::procs::wait_none_left(self.root(), GUARD)
            .expect("no process of the test is left");
    }

    /// The engine is gone: lock free, socket removed.
    ///
    /// bn-2umrd: once the engine under playpen has let the lock go, its
    /// launcher takes it for a moment, to remove what a dead engine leaves. It
    /// alone may still hold it here, and ends right after.
    fn assert_gone(&self, engine: &Value) {
        let socket = PathBuf::from(engine["control_socket"].as_str().expect("socket"));
        assert!(
            fs::symlink_metadata(&socket).is_err(),
            "socket {} left",
            socket.display()
        );
        let mut holder = self.lock_holder();
        if let Some(launcher) = &holder
            && launcher.instance == "enforce-launcher-cleanup"
        {
            teapot_test_support::procs::wait_gone(launcher.pid, GUARD).expect("the launcher ends");
            holder = self.lock_holder();
        }
        assert_eq!(holder, None, "the lock is still held");
        let pid = engine["pid"].as_u64().expect("pid");
        wait_for("the engine process to exit", || {
            !Path::new(&format!("/proc/{pid}")).exists()
        });
    }

    fn lock_holder(&self) -> Option<teapot_store::lock::Holder> {
        EngineLock::holder(&self.dir().lock_path()).expect("lock readable")
    }

    /// A fake playpen in `bin`: `--version`, `run --help`, `doctor` (ok or
    /// failing), and `run ... --report R ... -- CMD...`, which runs CMD with
    /// the environment kept (as playpen does), passes SIGTERM on and writes
    /// a report.
    fn fake_playpen(&self, doctor_ok: bool) {
        let doctor = if doctor_ok {
            r#"{"ok":true,"checks":[{"name":"namespaces","ok":true,"detail":"fine"}]}"#
        } else {
            r#"{"ok":false,"checks":[{"name":"nftables","ok":false,"detail":"nft is not installed"}]}"#
        };
        let script = format!(
            r#"#!/bin/sh
case "$1" in
--version) echo "playpen 0.1.0"; exit 0 ;;
version) echo '{{"capabilities":["pass-broker-v1"],"hallpass_revision":"c49daca22181193d5b0299a6767336c96d3707f8"}}'; exit 0 ;;
doctor) echo '{doctor}'; [ "{ok}" = yes ]; exit $? ;;
run)
  if [ "$2" = "--help" ]; then
    # Like clap under CLICOLOR_FORCE: every flag in escapes, even into a pipe (bn-3huj).
    b=""; e=""
    if [ -n "$CLICOLOR_FORCE" ]; then b="$(printf '\033[1m')"; e="$(printf '\033[0m')"; fi
    printf 'Usage: playpen run %s--pass%s P %s--host%s H %s--expose%s D %s--report%s R %s--display%s -- CMD\n' "$b" "$e" "$b" "$e" "$b" "$e" "$b" "$e" "$b" "$e"
    exit 0
  fi
  shift
  report=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --pass) pass="$2"; shift 2 ;;
      --report) report="$2"; shift 2 ;;
      --display|--pass-broker) shift ;;
      --) shift; break ;;
      *) shift 2 ;;
    esac
  done
  broker_script="${{0%/*}}/fake_pass_broker.py"
  export PLAYPEN_PASS_BROKER="${{pass%/*}}/fake-pass-$$.sock"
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
  trap 'kill -TERM $pid 2>/dev/null' TERM
  while :; do
    wait $pid
    code=$?
    kill -0 $pid 2>/dev/null || break
  done
  printf '{{"outcome":"ran","exit_code":%d,"playpen_exit_status":%d,"dropped":{{"packets":0,"destinations":[]}}}}' $code $code > "$report"
  exit $code ;;
esac
exit 1
"#,
            ok = if doctor_ok { "yes" } else { "no" },
        );
        let path = self.root().join("bin/playpen");
        fs::write(&path, script).expect("fake playpen");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::write(
            self.root().join("bin/fake_pass_broker.py"),
            include_str!("fake_pass_broker.py"),
        )
        .expect("fake broker");
    }

    /// A fake playpen whose doctor passes and whose `run` refuses as the
    /// real one does for a loopback destination (exit 2, a `refused`
    /// report), leaving a mark in `playpen-ran` that it was run at all.
    fn fake_playpen_refusing_loopback(&self) {
        let script = format!(
            r#"#!/bin/sh
case "$1" in
--version) echo "playpen 0.1.0"; exit 0 ;;
version) echo '{{"capabilities":["pass-broker-v1"],"hallpass_revision":"c49daca22181193d5b0299a6767336c96d3707f8"}}'; exit 0 ;;
doctor) echo '{{"ok":true,"checks":[{{"name":"namespaces","ok":true,"detail":"fine"}}]}}'; exit 0 ;;
run)
  if [ "$2" = "--help" ]; then echo "Usage: playpen run --pass P --host H --expose D --report R --display -- CMD"; exit 0; fi
  echo run >> "{mark}"
  shift
  report=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --report) report="$2"; shift 2 ;;
      --display|--pass-broker) shift ;;
      --) shift; break ;;
      *) shift 2 ;;
    esac
  done
  printf '{{"outcome":"refused","message":"refused: --pass: destination testbed (127.0.0.1): 127.0.0.1 includes loopback addresses, which cannot be approved","playpen_exit_status":2}}' > "$report"
  exit 2 ;;
esac
exit 1
"#,
            mark = self.playpen_mark().display(),
        );
        let path = self.root().join("bin/playpen");
        fs::write(&path, script).expect("fake playpen");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// Where [`World::fake_playpen_refusing_loopback`] notes each `run`.
    fn playpen_mark(&self) -> PathBuf {
        self.root().join("playpen-ran")
    }

    /// A pass valid for a day, attached in `config.toml` with `extra` lines
    /// in `[pass]`.
    fn attach_pass(&self, extra: &str) -> PathBuf {
        self.attach_pass_until(extra, OffsetDateTime::now_utc() + time::Duration::days(1))
    }

    fn attach_pass_until(&self, extra: &str, valid_until: OffsetDateTime) -> PathBuf {
        // A documentation address, never contacted: playpen refuses a
        // loopback destination (bn-2803).
        self.attach_pass_with(
            extra,
            valid_until,
            "[[destination]]\nlabel = \"doc\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 8080\n",
        )
    }

    /// A pass as a local testbed has it: a loopback destination, and one
    /// playpen could enforce.
    fn attach_loopback_pass(&self) -> PathBuf {
        self.attach_pass_with(
            "",
            OffsetDateTime::now_utc() + time::Duration::days(1),
            "[[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = 8080\n\n\
             [[destination]]\nlabel = \"doc\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 80\n",
        )
    }

    fn attach_pass_with(
        &self,
        extra: &str,
        valid_until: OffsetDateTime,
        destinations: &str,
    ) -> PathBuf {
        let now = OffsetDateTime::now_utc();
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let text = format!(
            "format = 1\nid = \"teapot-proxy-cli\"\nname = \"teapot proxy cli tests\"\n\n[approval]\n\
             owner = \"teapot tests\"\nreference = \"bn-6vy\"\noperator = \"teapot tests\"\n\
             valid_from = {}\nvalid_until = {}\nrevoked = false\n\n{destinations}",
            stamp(now - time::Duration::hours(1)),
            stamp(valid_until),
        );
        let path = self.root().join("engagement.pass.toml");
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        self.config(&format!("[pass]\npath = \"{}\"\n{extra}", path.display()));
        path
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: stop the engine, then kill
        // whatever of this test is left, so nothing outlives it.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        teapot_test_support::procs::kill_mentioning(self.root());
    }
}

/// Polls `done` until it holds; panics after [`GUARD`].
fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A foreground `proxy start --json`: the child, and the engine it printed
/// first.
struct Foreground {
    child: Child,
    lines: LineReader,
    stderr: Option<ChildStderr>,
}

impl Foreground {
    fn start(world: &World, extra: &[&str]) -> (Self, Value) {
        let mut args = vec!["proxy", "start", "--listen", "127.0.0.1:0", "--json"];
        args.extend_from_slice(extra);
        let mut child = world
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let out = child.stdout.take().expect("stdout");
        let lines = LineReader::spawn(out);
        let stderr = child.stderr.take();
        let mut fg = Self {
            child,
            lines,
            stderr,
        };
        let first = fg.next_line();
        let engine: Value = serde_json::from_str(&first).expect("the engine as JSON");
        (fg, engine)
    }

    fn next_line(&mut self) -> String {
        match self.lines.recv_until(Instant::now() + GUARD) {
            Line::Text(line) => line,
            other => {
                let _ = self.child.kill();
                let err = self.stderr.take().map_or_else(String::new, read_all);
                panic!("no line from the foreground engine ({other:?}): {err}");
            }
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()
            .expect("kill");
        assert!(status.success());
    }

    /// Waits for the exit; the exit code, the last stdout line and stderr.
    fn finish(self) -> (i32, Value, String) {
        let (exit, rest, err) = self.finish_lines();
        let last = rest
            .iter()
            .rev()
            .find(|l| l.starts_with('{'))
            .map_or(Value::Null, |l| serde_json::from_str(l).expect("JSON"));
        (exit, last, err)
    }

    /// Waits for the exit; the exit code, the stdout lines after the first
    /// and stderr.
    fn finish_lines(mut self) -> (i32, Vec<String>, String) {
        let began = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                break status;
            }
            assert!(
                began.elapsed() < GUARD,
                "the foreground engine did not exit"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        let err = self.stderr.take().map_or_else(String::new, read_all);
        // Everything until stdout closes, with a hang guard.
        let rest = self.lines.drain(GUARD);
        (status.code().unwrap_or(-1), rest, err)
    }
}

// ---------------------------------------------------------------- tests

#[test]
fn start_twice_returns_the_same_engine_and_status_shows_its_health() {
    let world = World::new();
    // No engine: status and stop say so and succeed.
    let status = world.status();
    assert_eq!(status["running"], false, "{status:#}");
    assert!(status["health"].is_null());

    let engine = world.start_detached(&[]);
    let instance = engine["instance"].as_str().expect("instance").to_owned();
    assert_eq!(engine["enforced"], false);
    assert_eq!(engine["policy_locked"], false);

    // Idempotent: a second start, foreground or detached, returns it.
    for args in [vec!["proxy", "start"], vec!["proxy", "start", "--detach"]] {
        let (exit, again) = world.json(&args);
        assert_eq!(exit, 0, "{again:#}");
        assert_eq!(again["proxy"]["state"], "already-running");
        assert_eq!(again["proxy"]["engine"]["instance"], instance.as_str());
    }

    // Asking for other settings is refused, with the fix.
    let (exit, refused) = world.json(&["proxy", "start", "--listen", "127.0.0.1:1"]);
    assert_eq!(exit, 2, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "engine-running");
    assert!(
        refused["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.contains("teapot proxy stop")),
        "{refused:#}"
    );

    // Status, from another process over the socket.
    let status = world.status();
    assert_eq!(status["running"], true);
    assert_eq!(status["engine"]["instance"], instance.as_str());
    assert_eq!(status["engine"]["listener"], engine["listener"]);
    let health = &status["health"];
    for pointer in HEALTH {
        assert!(
            health.pointer(pointer).is_some(),
            "{pointer} missing: {health:#}"
        );
    }
    assert_eq!(health["capture"]["state"], "capturing");
    assert!(health["pending"]["index_backlog"].is_u64(), "{health:#}");
    assert_eq!(health["pending"]["pass"], "unbound");
    // Text output too.
    let text = stdout(&world.run(&["proxy", "status"]));
    assert!(
        text.contains(engine["listener"].as_str().expect("listener")),
        "{text}"
    );
    // bn-2ru6: text is a summary that fits a screen, under the JSON paths,
    // and says where the rest is.
    assert!(
        text.lines()
            .any(|l| l.starts_with("health.capture.state ") && l.trim_end().ends_with("capturing")),
        "{text}"
    );
    assert!(text.lines().count() <= 24, "{text}");
    assert!(text.lines().all(|l| l.chars().count() <= 80), "{text}");
    assert!(
        text.contains("teapot proxy status --fields health"),
        "{text}"
    );
    // bn-32pm: the full record, one fact per line, as `pass show`: no
    // `key=value, ...` run; bn-2ru6: without the empty facts.
    let full = stdout(&world.run(&["proxy", "status", "--fields", "engine,health"]));
    assert!(
        full.lines()
            .any(|l| l.starts_with("health.capture.state ") && l.trim_end().ends_with("capturing")),
        "{full}"
    );
    assert!(
        full.lines().any(|l| l.starts_with("engine.instance ")),
        "{full}"
    );
    assert!(!full.lines().any(|l| l.starts_with("health ")), "{full}");
    assert!(
        !full.lines().any(|l| l.trim_end().ends_with("  -")),
        "{full}"
    );

    // version: the engine answers and names itself.
    let (exit, version) = world.json(&["version"]);
    assert_eq!(exit, 0);
    assert_eq!(version["version"]["answered_by"], "engine");
    assert_eq!(version["version"]["engine"]["instance"], instance.as_str());
    assert_eq!(version["version"]["protocol"], PROTOCOL_VERSION);
    let list_date = teapot_core::names::public_suffix::snapshot_date().expect("bundled list date");
    assert_eq!(version["version"]["public_suffix_list_date"], list_date);

    // Nothing to resume while capturing: a usage error.
    let (exit, resume) = world.json(&["proxy", "capture", "resume"]);
    assert_eq!(exit, 1, "{resume:#}");
    assert_eq!(resume["error"]["reason"], "capture-not-failed");

    // Stop: graceful, and nothing is left.
    let stopped = world.stop();
    assert_eq!(stopped["was_running"], true);
    assert_eq!(stopped["stopped"], true);
    assert_eq!(stopped["instance"], instance.as_str());
    world.assert_gone(&engine);
    assert_eq!(world.status()["running"], false);
    let again = world.stop();
    assert_eq!(again["was_running"], false);
    let (_, version) = world.json(&["version"]);
    assert_eq!(version["version"]["answered_by"], "cli");
    assert_eq!(version["version"]["public_suffix_list_date"], list_date);
    world.assert_no_leftovers();
}

#[test]
fn a_request_through_the_engine_raises_the_flow_count() {
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start_detached(&[]);
    assert_eq!(world.health()["counters"]["flows"]["completed"], 0);

    let listener = engine["listener"].as_str().expect("listener");
    let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
    write!(
        stream,
        "GET http://{origin}/hello HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\nproxy-connection: keep-alive\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    assert!(
        reply.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    wait_for("the flow in the counters and the store", || {
        let health = world.health();
        health["counters"]["flows"]["completed"] == 1
            && health["capture"]["writer"]["committed_records"]
                .as_u64()
                .is_some_and(|n| n >= 1)
    });
    let health = world.health();
    assert_eq!(health["connections"]["accepted"], 1);
    assert_eq!(health["counters"]["upstream"]["dials"], 1);
    let (exit, shown) = world.json(&["flows", "show", "1"]);
    assert_eq!(exit, 0, "{shown}");
    assert_eq!(shown["flow"]["provenance"], "relayed");
    assert!(
        shown["flow"]["request_head"]
            .as_str()
            .is_some_and(|head| head.starts_with(&format!("GET http://{origin}/hello "))),
        "{shown}"
    );
    assert!(
        shown["flow"]["request_sent_head"]
            .as_str()
            .is_some_and(|head| head.starts_with("GET /hello ")),
        "{shown}"
    );
    assert!(
        shown["advice"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| {
                item["type"] == "request-changed"
                    && item["message"].as_str().is_some_and(|message| {
                        message.contains("relayed the request with HTTP forwarding changes")
                    })
            })),
        "{shown}"
    );

    world.stop();
    world.assert_gone(&engine);
    testbed.shutdown();
    world.assert_no_leftovers();
}

#[test]
fn capture_resume_while_the_disk_is_still_short_is_exit_2_with_the_fix() {
    let world = World::new();
    // No filesystem has an exbibyte free: capture fails at the first look.
    world.config("[budget]\nmin-free-mib = 1099511627776\ncheck-ms = 100\n");
    let engine = world.start_detached(&[]);
    wait_for("capture to fail", || {
        world.health()["capture"]["state"] == "capture-failed"
    });
    let (exit, status) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0);
    assert_eq!(
        status["proxy"]["health"]["capture"]["reason"],
        "budget-free"
    );
    assert!(
        status["advice"].as_array().is_some_and(|a| a
            .iter()
            .any(|x| x["command"] == format!("teapot proxy capture resume{}", world.flag()))),
        "{status:#}"
    );

    let (exit, resume) = world.json(&["proxy", "capture", "resume"]);
    assert_eq!(exit, 2, "{resume:#}");
    assert_eq!(resume["error"]["reason"], "capture-still-exhausted");
    assert!(
        resume["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.contains("[budget]")),
        "{resume:#}"
    );
    // Still failed, and the engine still runs and stops cleanly.
    assert_eq!(world.health()["capture"]["state"], "capture-failed");
    world.stop();
    world.assert_gone(&engine);
    world.assert_no_leftovers();
}

#[test]
fn a_foreground_engine_stops_cleanly_on_sigterm_and_on_sigint() {
    for signal in ["TERM", "INT"] {
        let world = World::new();
        let (fg, engine) = Foreground::start(&world, &[]);
        assert_eq!(world.status()["engine"]["instance"], engine["instance"]);
        fg.signal(signal);
        let (exit, last, err) = fg.finish();
        assert_eq!(exit, 0, "SIG{signal}: {err}");
        assert_eq!(last["proxy"]["state"], "stopped", "{last:#}");
        assert_eq!(last["proxy"]["stopped"]["quiescent"], true, "{last:#}");
        assert!(err.contains(&format!("SIG{signal} received")), "{err}");
        world.assert_gone(&engine);
        world.assert_no_leftovers();
    }
}

#[test]
fn a_held_project_with_a_mismatched_engine_is_exit_2_with_the_fix() {
    let world = World::new();
    let out = world.run(&["projects", "init"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // The lock stays held, but another identity answers immediately. This is
    // the same refusal path without waiting through real start-up grace.
    let lock = LockedWrongEngine::start(&world.project(), &world.root().join("run"));
    let (exit, refused) = world.json(&["proxy", "start"]);
    assert_eq!(exit, 2, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "wrong-engine");
    assert_eq!(
        refused["error"]["fix"],
        format!("teapot proxy status{}", world.flag())
    );
    drop(lock);
    world.assert_no_leftovers();
}

// ------------------------------------------------- the enforcement decision

#[test]
fn with_a_pass_and_playpen_the_engine_runs_enforced_by_default() {
    let world = World::new();
    world.fake_playpen(true);
    world.attach_pass("");
    let engine = world.start_detached(&[]);
    assert_eq!(engine["enforced"], true, "{engine:#}");
    assert_eq!(engine["policy_locked"], true, "{engine:#}");
    let status = world.status();
    assert_eq!(status["health"]["policy_lock"]["locked"], true);
    assert!(
        status["health"]["pending"]["pass"]
            .as_str()
            .is_some_and(|p| p.starts_with("bound")),
        "{status:#}"
    );
    let stopped = world.stop();
    assert_eq!(stopped["stopped"], true);
    world.assert_gone(&engine);
    world.assert_no_leftovers();
    // The launcher kept playpen's report of the finished run.
    assert!(
        world.project().join(".teapot/playpen-report.json").exists(),
        "no kept report"
    );
}

// --------------------------------- the lock held by playpen's wrapper

/// The processes that have `path` open, `(pid, command line)`.
fn holders_of(path: &Path) -> Vec<(u32, String)> {
    use std::os::unix::fs::MetadataExt as _;
    // By inode: the lock was opened under a staging name that is gone.
    let wanted = fs::metadata(path).expect("the file");
    let wanted = (wanted.dev(), wanted.ino());
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").expect("proc").flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        if fds
            .flatten()
            .any(|fd| fs::metadata(fd.path()).is_ok_and(|m| (m.dev(), m.ino()) == wanted))
        {
            let line = fs::read(entry.path().join("cmdline")).unwrap_or_default();
            found.push((pid, String::from_utf8_lossy(&line).replace('\0', " ")));
        }
    }
    found
}

/// True while some open file description holds a lock on `path`.
fn lock_is_held(path: &Path) -> bool {
    let file = fs::File::open(path).expect("lock file");
    match file.try_lock_shared() {
        Ok(()) => false,
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(e) => panic!("cannot tell: {e}"),
    }
}

/// The files of the engines in the world's logs directory.
fn engine_files(world: &World) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(world.root().join("state/teapot/logs"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("engine-") || name.starts_with("detach-"))
        .collect();
    names.sort();
    names
}

/// Makes the files of a dead engine: a log, a rotated log and a lock that
/// nobody holds, all dated `ahead` seconds from now (so they are newer than
/// any engine started now). Returns the lock's name.
fn plant_dead_set(world: &World, pid: u32, ahead: u64) -> String {
    let logs = world.root().join("state/teapot/logs");
    fs::create_dir_all(&logs).expect("logs dir");
    let key = teapot_engine::obs::engine_logs::key(pid, u64::from(pid));
    let at = std::time::SystemTime::now() + Duration::from_secs(ahead);
    for name in [
        teapot_engine::obs::engine_logs::log_name(&key),
        format!("{}.1", teapot_engine::obs::engine_logs::log_name(&key)),
        teapot_engine::obs::engine_logs::lock_name(&key),
    ] {
        let path = logs.join(name);
        fs::write(&path, b"{}\n").expect("write");
        fs::File::options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(at)
            .expect("mtime");
    }
    teapot_engine::obs::engine_logs::lock_name(&key)
}

/// bn-3mc2 (item 2 of bn-mnt4's follow-ups): under enforcement the engine's
/// liveness lock is held by playpen's wrapper (here the fake playpen script,
/// which keeps the lock on its standard input as the real one does) and not
/// by the inner engine, whose standard input is `/dev/null`. Liveness, stop
/// and the stale-lock prune work all the same.
///
/// playpen is not installed on every machine: this is the lab test with the
/// stub wrapper; the real one is `real_playpen_*` in `enforce.rs`.
#[test]
fn an_enforced_engines_lock_is_held_by_the_wrapper_and_liveness_stop_and_prune_work() {
    let world = World::new();
    world.fake_playpen(true);
    world.attach_pass("");
    // Seven dead sets, all dated in the future: newer than any engine
    // started now, so a live engine whose lock is not seen as held would be
    // the oldest set and the first to go.
    let planted: Vec<String> = (1..=7)
        .map(|n| plant_dead_set(&world, 4_000_000 + n, 3600 + u64::from(n) * 10))
        .collect();

    let engine = world.start_detached(&[]);
    assert_eq!(engine["enforced"], true, "{engine:#}");
    let status = world.status();
    let log = PathBuf::from(
        status["health"]["log"]["file"]["path"]
            .as_str()
            .expect("log path in status"),
    );
    let lock = log.with_extension("lock");
    assert!(lock.exists(), "no lock beside {}", log.display());

    // Liveness: the lock is held, by the wrapper and the launcher, never by
    // the inner engine.
    assert!(lock_is_held(&lock), "an enforced engine's lock is free");
    let holders = holders_of(&lock);
    let engine_pid = u32::try_from(engine["pid"].as_u64().expect("engine pid")).expect("pid");
    assert!(
        holders.iter().any(|(_, line)| line.contains("playpen")),
        "the wrapper does not hold the lock: {holders:?}"
    );
    assert!(
        holders.iter().all(|(pid, _)| *pid != engine_pid),
        "the inner engine holds the lock: {holders:?}"
    );

    // The start pruned the dead sets to five, oldest first, and kept its own.
    let locks_of = |names: &[String]| {
        names
            .iter()
            .filter(|n| Path::new(n).extension().is_some_and(|e| e == "lock"))
            .cloned()
            .collect::<Vec<_>>()
    };
    let names = engine_files(&world);
    let locks = locks_of(&names);
    assert_eq!(locks.len(), 6, "five dead sets and this one: {names:?}");
    for gone in &planted[..2] {
        assert!(!locks.contains(gone), "{gone} was not pruned: {names:?}");
    }
    for kept in &planted[2..] {
        assert!(locks.contains(kept), "{kept} was pruned: {names:?}");
    }

    // A second start prunes again (and reports the engine already running):
    // the live set is the oldest of six, and stays, because its lock is held.
    let (exit, again) = world.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(exit, 0, "{again:#}");
    assert!(log.exists() && lock.exists(), "the live set was pruned");
    assert!(lock_is_held(&lock));

    // Stop: the engine, the wrapper and the launcher all end, the lock is
    // free, and the set is counted with its own in the five that stay.
    let stopped = world.stop();
    assert_eq!(stopped["stopped"], true);
    world.assert_gone(&engine);
    world.assert_no_leftovers();
    // The wrapper holds the lock and is not the engine: it ends after the
    // engine, when it has written its report. A scan for command lines is
    // not the event to wait for: an ending process reads an empty command
    // line while it still holds its lock. Wait for each holder's exit; its
    // files are closed by then (bn-7v4mk).
    let holder_pids: Vec<u32> = holders.iter().map(|(pid, _)| *pid).collect();
    teapot_test_support::procs::wait_all_gone(&holder_pids, GUARD)
        .expect("the holders of the lock end with the engine");
    assert!(!lock_is_held(&lock), "the lock outlived its holders");
    assert_eq!(holders_of(&lock).len(), 0);
    assert!(log.exists(), "the log outlives its engine");
    let names = engine_files(&world);
    assert_eq!(locks_of(&names).len(), 5, "{names:?}");
    assert!(
        names.iter().all(|n| !n.starts_with("detach-")),
        "a capture is left: {names:?}"
    );
}

/// Starts in the foreground, stops it from another process, and returns
/// the engine and what was printed on stderr.
fn foreground_run(world: &World, extra: &[&str]) -> (Value, String) {
    let (fg, engine) = Foreground::start(world, extra);
    world.stop();
    let (exit, last, err) = fg.finish();
    assert_eq!(exit, 0, "{err}");
    assert_eq!(last["proxy"]["state"], "stopped", "{last:#}");
    world.assert_gone(&engine);
    world.assert_no_leftovers();
    (engine, err)
}

#[test]
fn an_invalid_replace_pattern_refuses_start_without_echoing_the_pattern() {
    let world = World::new();
    let init = world.run(&["projects", "init"]);
    assert_eq!(code(&init), 0, "{}", stderr(&init));
    let name = "invalid-replace";
    let marker = "TEST-SECRET-INVALID-REPLACE";
    world.config(&format!(
        r#"
[log]
level = "trace"

[[rules]]
name = "{name}"
kind = "replace"
pattern = "({marker}"
replacement = ""
regex = true
"#
    ));

    let start = world.run(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--json",
    ]);
    assert_ne!(code(&start), 0, "{}", stdout(&start));
    let err = stderr(&start);
    assert!(
        err.contains(name) && err.contains("invalid regex syntax"),
        "{err}"
    );
    assert!(!err.contains(marker), "{err}");

    let listed = world.run(&["rules", "list"]);
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let listing = stdout(&listed);
    assert!(
        listing.contains(name) && listing.contains(marker),
        "{listing}"
    );
}

/// bn-3huj: a person with `CLICOLOR_FORCE=1` in the shell has a playpen that
/// colours its help into a pipe; teapot must still find the flags and run
/// enforced, not report playpen-too-old.
#[test]
fn forced_colour_in_the_environment_does_not_make_playpen_too_old() {
    let world = World::new();
    world.fake_playpen(true);
    world.attach_pass("");
    let mut cmd = world.command(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--json",
    ]);
    cmd.env("CLICOLOR_FORCE", "1")
        .env("CARGO_TERM_COLOR", "always");
    let out = cmd.output().expect("teapot runs");
    assert_eq!(code(&out), 0, "{} {}", stdout(&out), stderr(&out));
    let last = stdout(&out)
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .expect("json")
        .to_owned();
    let value: Value = serde_json::from_str(&last).expect("json");
    let engine = value["proxy"]["engine"].clone();
    assert_eq!(engine["enforced"], true, "{engine:#}");
    assert!(!stderr(&out).contains("too old"), "{}", stderr(&out));
    let stopped = world.stop();
    assert_eq!(stopped["stopped"], true);
    world.assert_gone(&engine);
    world.assert_no_leftovers();
}

#[test]
fn no_enforce_runs_without_playpen_and_says_so() {
    let world = World::new();
    world.fake_playpen(true);
    world.attach_pass("");
    let (engine, err) = foreground_run(&world, &["--no-enforce"]);
    assert_eq!(engine["enforced"], false);
    assert_eq!(
        engine["policy_locked"], true,
        "a pass still locks the policy"
    );
    assert!(
        err.contains("not enforced by playpen: --no-enforce was given"),
        "{err}"
    );
}

#[test]
fn pass_enforce_false_runs_without_playpen_and_says_so() {
    let world = World::new();
    world.fake_playpen(true);
    world.attach_pass("enforce = false\n");
    let (engine, err) = foreground_run(&world, &[]);
    assert_eq!(engine["enforced"], false);
    assert!(
        err.contains("not enforced by playpen: pass.enforce = false in config.toml"),
        "{err}"
    );
}

#[test]
fn a_failing_playpen_doctor_runs_without_and_says_so_unless_enforce_was_asked() {
    let world = World::new();
    world.fake_playpen(false);
    world.attach_pass("");
    let (engine, err) = foreground_run(&world, &[]);
    assert_eq!(engine["enforced"], false);
    assert!(
        err.contains(
            "not enforced by playpen: playpen doctor failed: nftables: nft is not installed"
        ),
        "{err}"
    );

    // With --enforce it is an error and nothing starts.
    let (exit, refused) = world.json(&["proxy", "start", "--enforce", "--listen", "127.0.0.1:0"]);
    assert_eq!(exit, 2, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "playpen-doctor-failed");
    assert_eq!(refused["error"]["fix"], "playpen doctor");
    assert_eq!(world.status()["running"], false);
    world.assert_no_leftovers();
}

/// The fix's words (it is printed for a shell).
fn fix_words(refused: &Value) -> Vec<String> {
    let fix = refused["error"]["fix"].as_str().expect("fix");
    teapot_api::registry::argv::split(fix)
        .expect("one shell line")
        .into_iter()
        .map(|w| w.text)
        .collect()
}

/// bn-2803: with playpen found, a pass whose destination includes loopback
/// is refused before playpen is run (in the foreground, with `--detach`,
/// with `--enforce`, and for `teapot run`), exit 4 with the destination and
/// a fix that works; `pass show` and `pass check` say so first.
#[test]
fn a_loopback_pass_is_refused_before_playpen_runs_with_a_fix_that_works() {
    let world = World::new();
    world.fake_playpen_refusing_loopback();
    world.attach_loopback_pass();
    let project = world.project().display().to_string();
    for extra in [
        &["--detach"][..],
        &[],
        &["--enforce"],
        &["--detach", "--enforce"],
    ] {
        let mut args = vec!["proxy", "start", "--listen", "127.0.0.1:0"];
        args.extend_from_slice(extra);
        let (exit, refused) = world.json(&args);
        assert_eq!(exit, 4, "{extra:?}: {refused:#}");
        assert_eq!(
            refused["error"]["reason"], "pass-not-enforceable",
            "{refused:#}"
        );
        let message = refused["error"]["message"].as_str().expect("message");
        assert!(
            message.contains("destination 'testbed' (127.0.0.1) includes loopback addresses")
                && message.contains("a pass without that destination can be enforced")
                && !message.contains("'doc'"),
            "{message}"
        );
        let words = fix_words(&refused);
        assert_eq!(&words[..3], ["teapot", "proxy", "start"], "{words:?}");
        assert!(words.iter().any(|w| w == "--no-enforce"), "{words:?}");
        assert!(!words.iter().any(|w| w == "--enforce"), "{words:?}");
        assert!(
            words
                .windows(2)
                .any(|p| p == ["--project", project.as_str()]),
            "{words:?}"
        );
        assert_eq!(
            words.iter().any(|w| w == "--detach"),
            extra.contains(&"--detach"),
            "{words:?}"
        );
        assert!(!world.playpen_mark().exists(), "playpen was run");
        assert_eq!(world.status()["running"], false);
    }

    // In text: the reason, the destination and the fix.
    let out = world.run(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Error: playpen cannot enforce this pass")
            && err.contains("(pass-not-enforceable)")
            && err.contains("--no-enforce"),
        "{err}"
    );
    assert!(
        err.lines()
            .any(|l| l.starts_with("Fix: teapot proxy start") && l.contains("--no-enforce")),
        "{err}"
    );

    // The fix works: the engine runs on teapot's own gate.
    let (_, refused) = world.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    let words = fix_words(&refused);
    let out = world.bare_command(&words[1..]).output().expect("start");
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    let started: Value = serde_json::from_str(
        stdout(&out)
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .expect("envelope"),
    )
    .expect("JSON");
    let engine = started["proxy"]["engine"].clone();
    assert_eq!(engine["enforced"], false, "{started:#}");
    assert!(!world.playpen_mark().exists(), "playpen was run");
    world.stop();
    world.assert_gone(&engine);
    world.assert_no_leftovers();
}

/// bn-2803: `pass show` and `pass check` say first that playpen cannot
/// enforce a loopback pass, and why.
#[test]
fn pass_show_and_check_say_first_that_a_loopback_pass_cannot_be_enforced() {
    let world = World::new();
    world.fake_playpen_refusing_loopback();
    world.attach_loopback_pass();
    let (exit, show) = world.json(&["pass", "show"]);
    assert_eq!(exit, 0, "{show:#}");
    assert_eq!(
        show["pass"]["enforcement"]["enforceable"], false,
        "{show:#}"
    );
    assert_eq!(
        show["pass"]["enforcement"]["code"], "not-enforceable",
        "{show:#}"
    );
    assert!(
        show["pass"]["enforcement"]["not_enforceable"][0]
            .as_str()
            .is_some_and(|r| r.contains("'testbed' (127.0.0.1)")),
        "{show:#}"
    );
    assert_eq!(
        show["advice"][0]["type"], "pass-not-enforceable",
        "{show:#}"
    );
    let out = world.run(&["pass", "show"]);
    assert!(
        stdout(&out).contains("playpen cannot enforce this pass"),
        "{}",
        stdout(&out)
    );
    let (exit, check) = world.json(&["pass", "check", "192.0.2.20:80"]);
    assert_eq!(exit, 0, "{check:#}");
    assert_eq!(check["check"]["enforceable"], false, "{check:#}");
    assert_eq!(
        check["advice"][0]["type"], "pass-not-enforceable",
        "{check:#}"
    );
    assert!(!world.playpen_mark().exists(), "playpen was run");
}

/// bn-2803: `teapot run` starts its engine through `proxy start --detach`;
/// refused for a loopback pass, its fix is a command with `--no-enforce` that
/// works.
///
/// bn-3o32: the words of the program are typed values (the audit log records
/// them as references), so the `run` line is not repeated as a fix; the fix
/// is the engine start without enforcement, and the message names the line
/// that was left out, with the note.
#[test]
fn run_with_a_loopback_pass_is_refused_with_its_own_command_as_the_fix() {
    let world = World::new();
    world.fake_playpen_refusing_loopback();
    world.attach_loopback_pass();
    let project = world.project().display().to_string();
    let run = [
        "run",
        "--project",
        project.as_str(),
        "--json",
        "--",
        "/bin/sh", // skip-guard: test data: a path given to the code under test, never looked up here
        "-c",
        "exit 0",
        crate::markers::OPAQUE,
    ];
    let out = world.bare_command(&run[..]).output().expect("run");
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    let refused: Value = serde_json::from_str(
        stderr(&out)
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .expect("envelope"),
    )
    .expect("JSON");
    assert_eq!(
        refused["error"]["reason"], "pass-not-enforceable",
        "{refused:#}"
    );
    // The program's words are typed values: none of them is printed.
    assert!(
        !stderr(&out).contains(crate::markers::OPAQUE)
            && !stdout(&out).contains(crate::markers::OPAQUE),
        "{}",
        stderr(&out)
    );
    let message = refused["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("redacted in that command") && !message.contains("exit 0"),
        "{refused:#}"
    );
    let words = fix_words(&refused);
    assert_eq!(
        words,
        [
            "teapot",
            "proxy",
            "start",
            "--detach",
            "--project",
            project.as_str(),
            "--no-enforce"
        ]
    );
    assert!(!world.playpen_mark().exists(), "playpen was run");
    // The fix works: the engine starts on teapot's own gate.
    let out = world.bare_command(&words[1..]).output().expect("start");
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    assert!(!world.playpen_mark().exists(), "playpen was run");
    assert_eq!(world.status()["running"], true);
    world.stop();
    world.assert_no_leftovers();
}

#[test]
fn an_enforced_engine_whose_pass_window_ends_exits_4() {
    let world = World::new();
    world.fake_playpen(true);
    // The engine stops itself 2 s before the window ends.
    world.attach_pass_until("", OffsetDateTime::now_utc() + time::Duration::seconds(6));
    let (fg, engine) = Foreground::start(&world, &[]);
    assert_eq!(engine["enforced"], true, "{engine:#}");
    let (exit, _, err) = fg.finish();
    assert_eq!(exit, 4, "{err}");
    let last = err
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .map_or_default(|l| serde_json::from_str::<Value>(l).expect("JSON"));
    assert_eq!(last["error"]["reason"], "pass-window-ended", "{err}");
    world.assert_gone(&engine);
    world.assert_no_leftovers();
}

#[test]
fn an_enforced_foreground_start_prints_its_items_then_one_final_envelope() {
    let world = World::new();
    world.fake_playpen(true);
    world.attach_pass("");
    let (fg, engine) = Foreground::start(&world, &["--enforce"]);
    assert_eq!(engine["enforced"], true, "{engine:#}");
    world.stop();
    let (exit, rest, err) = fg.finish_lines();
    assert_eq!(exit, 0, "{err}");
    // stdout: N stream items (the engine), then exactly one final envelope.
    let mut lines = vec![engine.clone()];
    lines.extend(
        rest.iter()
            .map(|l| serde_json::from_str::<Value>(l).expect("every stdout line is JSON")),
    );
    let finals: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.get("advice").is_some())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(finals, vec![lines.len() - 1], "{lines:#?}");
    for item in &lines[..lines.len() - 1] {
        assert_eq!(item["instance"], engine["instance"], "{item:#}");
    }
    // The one envelope: the engine's own result with the launcher's lines.
    let last = &lines[lines.len() - 1]["proxy"];
    assert_eq!(last["state"], "stopped", "{last:#}");
    assert_eq!(last["engine"]["instance"], engine["instance"], "{last:#}");
    assert_eq!(last["stopped"]["quiescent"], true, "{last:#}");
    assert!(last["stopped"]["lines"].is_array(), "{last:#}");
    // And stderr has no second envelope, success or error.
    assert!(!err.lines().any(|l| l.starts_with('{')), "{err}");
    assert!(
        !world.project().join(".teapot/engine-result.json").exists(),
        "the inner result was not taken"
    );
    world.assert_gone(&engine);
    world.assert_no_leftovers();
}

// ------------------------------------------------- a stop that never ends

/// A stub engine: it may answer `proxy stop`, but never exits.
struct Stub {
    reply: StubReply,
}

/// How a [`Stub`] answers `proxy stop`.
#[derive(Clone, Copy)]
enum StubReply {
    Accepted,
    Never,
    /// As an engine that is already far into its end (bn-2b6i8).
    Stopping,
}

impl Handler<Stub> for ProxyStop {
    fn run(
        ctx: &Stub,
        _args: ProxyStopArgs,
    ) -> impl Future<Output = Result<Reply<ProxyStopped>, CommandError>> + Send {
        let reply = ctx.reply;
        async move {
            match reply {
                StubReply::Accepted => {}
                StubReply::Never => return std::future::pending().await,
                StubReply::Stopping => {
                    return Err(CommandError::system("engine-stopping", "stopping"));
                }
            }
            Ok(Reply::new(ProxyStopped {
                was_running: true,
                instance: Some(STUB.to_owned()),
                pid: Some(std::process::id()),
                stopped: false,
            }))
        }
    }
}

const STUB: &str = "stub-engine";

/// Holds the engine lock as [`STUB`] and serves the control socket with
/// only `proxy stop`, until dropped.
struct StubEngine {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    _lock: EngineLock,
}

impl StubEngine {
    fn start(world: &World, reply: StubReply) -> Self {
        let out = world.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let dir = world.dir();
        let id = teapot_store::open::project_id(&teapot_store::open::open_read(&dir).expect("db"))
            .expect("project id");
        let key = ProjectKey::parse(&id.to_string()).expect("key");
        let lock = EngineLock::acquire(&dir.lock_path(), STUB).expect("lock");
        let paths = SocketPaths::new(&world.root().join("run/teapot"), &key).expect("paths");
        let server =
            ControlServer::bind(&paths, EngineIdentity::this_process(key, STUB)).expect("bind");
        let mut registry = Registry::new();
        registry.register::<ProxyStop>().expect("register");
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let rt = RuntimeBuilder::new()
                    .worker_threads(1)
                    .build()
                    .expect("runtime");
                rt.block_on(async move {
                    let cx = Cx::current().expect("cx");
                    let now: UtcNow = Arc::new(|| OffsetDateTime::UNIX_EPOCH);
                    let shutdown = async {
                        while !stop.load(Ordering::SeqCst) {
                            sleep(cx.now(), Duration::from_millis(25)).await;
                        }
                    };
                    server
                        .serve(
                            &cx,
                            Arc::new(registry),
                            Arc::new(Stub { reply }),
                            now,
                            ServerConfig::default(),
                            shutdown,
                        )
                        .await
                        .expect("serve");
                });
            })
        };
        Self {
            stop,
            thread: Some(thread),
            _lock: lock,
        }
    }
}

impl Drop for StubEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn a_stop_the_engine_accepts_but_never_finishes_is_exit_2_with_the_fix() {
    a_stop_that_never_ends(StubReply::Accepted);
}

/// bn-2b6i8: the stop is asked for again while the engine is ending and takes
/// no more commands. It is waited for all the same.
#[test]
fn a_stop_of_an_engine_that_is_already_stopping_waits_for_its_end() {
    a_stop_that_never_ends(StubReply::Stopping);
}

fn a_stop_that_never_ends(reply: StubReply) {
    let world = World::new();
    let stub = StubEngine::start(&world, reply);
    let (exit, refused) = world.json(&["proxy", "stop", "--timeout", "1"]);
    assert_eq!(exit, 2, "{refused:#}");
    assert_eq!(
        refused["error"]["reason"], "engine-stop-timeout",
        "{refused:#}"
    );
    assert_eq!(
        refused["error"]["fix"],
        format!("teapot proxy stop --timeout 2{}", world.flag()),
        "{refused:#}"
    );
    // The stub still holds the project: nothing was taken from it.
    let holder = EngineLock::holder(&world.dir().lock_path()).expect("lock readable");
    assert_eq!(holder.map(|h| h.instance).as_deref(), Some(STUB));
    drop(stub);
    assert_eq!(world.status()["running"], false);
    world.assert_no_leftovers();
}

#[test]
fn stop_timeout_bounds_the_control_rpc_that_never_replies() {
    let world = World::new();
    let stub = StubEngine::start(&world, StubReply::Never);
    let (exit, refused) = world.json(&["proxy", "stop", "--timeout", "1"]);
    assert_eq!(exit, 2, "{refused:#}");
    assert_eq!(
        refused["error"]["reason"], "engine-stop-timeout",
        "{refused:#}"
    );
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("deadline elapsed")),
        "{refused:#}"
    );
    let holder = EngineLock::holder(&world.dir().lock_path()).expect("lock readable");
    assert_eq!(holder.map(|h| h.instance).as_deref(), Some(STUB));
    drop(stub);
    assert_eq!(world.status()["running"], false);
    world.assert_no_leftovers();
}

/// bn-2lnm: `pass show` finds playpen as the launcher does: `TEAPOT_PLAYPEN`
/// first, then `PATH`. The stand-in is outside `PATH`, so only the variable
/// can lead to it; it only answers `doctor` (a real playpen is never run).
#[test]
fn pass_show_finds_playpen_through_teapot_playpen() {
    let world = World::new();
    world.attach_pass("");
    let code_of = |extra: Option<&Path>| {
        let mut cmd = world.command(&["pass", "show", "--json"]);
        if let Some(program) = extra {
            cmd.env("TEAPOT_PLAYPEN", program);
        }
        let out = cmd.output().expect("teapot runs");
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let value: Value = serde_json::from_str(
            stdout(&out)
                .lines()
                .rev()
                .find(|l| l.starts_with('{'))
                .expect("envelope"),
        )
        .expect("JSON");
        (
            value["pass"]["enforcement"]["code"]
                .as_str()
                .expect("code")
                .to_owned(),
            value["pass"]["enforcement"]["why"]
                .as_str()
                .expect("why")
                .to_owned(),
        )
    };

    // Neither set nor on PATH: unavailable, and it says where it looked.
    let (code, why) = code_of(None);
    assert_eq!(code, "playpen-unavailable", "{why}");
    assert!(why.contains("TEAPOT_PLAYPEN"), "{why}");

    let elsewhere = world.root().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("dir");
    let stand_in = elsewhere.join("my-playpen");
    fs::write(
        &stand_in,
        "#!/bin/sh\ncase \"$1\" in doctor) echo '{\"ok\":true,\"checks\":[]}'; exit 0 ;; esac\nexit 1\n",
    )
    .expect("stand-in");
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755)).expect("chmod");
    let (code, why) = code_of(Some(&stand_in));
    assert_eq!(code, "default-on", "{why}");

    // A stand-in whose doctor fails is reported with its reason, not as missing.
    fs::write(
        &stand_in,
        "#!/bin/sh\necho 'nft is not installed' >&2\nexit 1\n",
    )
    .expect("stand-in");
    let (code, why) = code_of(Some(&stand_in));
    assert_eq!(code, "playpen-unavailable", "{why}");
    assert!(why.contains("nft is not installed"), "{why}");
}

/// bn-3n727: takes the engine's lock file away: deleted, or replaced by a
/// new empty one. The engine still holds the lock on the project directory.
fn take_lock_file(world: &World, emptied: bool) {
    let lock = world.dir().lock_path();
    fs::remove_file(&lock).expect("the lock file");
    if emptied {
        fs::write(&lock, "").expect("an empty lock file");
    }
}

/// bn-3n727: `teapot stop` reaches an engine whose lock file is gone, and
/// cuts the request in flight.
#[test]
fn teapot_stop_cuts_a_request_in_flight_without_the_lock_file() {
    for emptied in [false, true] {
        let world = World::new();
        assert_eq!(world.json(&["projects", "init"]).0, 0);
        assert_eq!(world.json(&["scope", "add", "127.0.0.1"]).0, 0);
        world.start_detached(&[]);
        let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/slow", origin.local_addr().expect("address"));
        let (arrived, request) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (stream, _) = origin.accept().expect("accept");
            let mut stream = bounded_within(stream, GUARD);
            let mut head = [0; 16];
            stream.read_exact(&mut head).expect("the request");
            // Never answered; open until the test ends.
            let _ = arrived.send(stream);
        });
        let send = world
            .command(&["requests", "send", "GET", &url, "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the send");
        let _held = request.recv_timeout(GUARD).expect("it is in flight");
        take_lock_file(&world, emptied);

        let (exit, stopped) = world.json(&["stop"]);
        assert_eq!(exit, 0, "{stopped:#}");
        assert_eq!(stopped["stop"]["running"], true, "{emptied}: {stopped:#}");
        assert_eq!(
            stopped["stop"]["cancelled"][0]["kind"], "send",
            "{emptied}: {stopped:#}"
        );
        let send = send.wait_with_output().expect("the send ends");
        assert_eq!(code(&send), 4, "{}", stderr(&send));
        assert!(stderr(&send).contains("operator"), "{}", stderr(&send));
        world.stop();
        world.assert_no_leftovers();
    }
}

/// bn-3n727: without the lock file the engine is still found: status, doctor
/// and `engine pipe` see it, a second start returns it, and a stop ends it
/// before it says so.
#[test]
fn an_engine_without_its_lock_file_is_found_and_stopped() {
    for emptied in [false, true] {
        let world = World::new();
        let engine = world.start_detached(&[]);
        take_lock_file(&world, emptied);

        let status = world.status();
        assert_eq!(status["running"], true, "{emptied}: {status:#}");
        assert_eq!(status["engine"]["instance"], engine["instance"]);
        let (exit, again) = world.json(&["proxy", "start", "--detach"]);
        assert_eq!(exit, 0, "{again:#}");
        assert_eq!(again["proxy"]["engine"]["instance"], engine["instance"]);
        let doctor = stdout(&world.run(&["doctor"]));
        let pid = engine["pid"].as_u64().expect("pid");
        assert!(doctor.contains(&format!("pid {pid}")), "{doctor}");
        let (exit, shown) = world.json(&["projects", "show"]);
        assert_eq!(exit, 0, "{shown:#}");
        assert_eq!(shown["project"]["engine_pid"], engine["pid"], "{shown:#}");
        // No client on standard input: a pipe that found its engine ends.
        let pipe = world.run(&["engine", "pipe"]);
        assert_eq!(code(&pipe), 0, "{}", stderr(&pipe));

        let stopped = world.stop();
        assert_eq!(stopped["was_running"], true, "{emptied}: {stopped:#}");
        assert_eq!(stopped["instance"], engine["instance"]);
        assert!(!world.dir().root_held().expect("root lock"), "still held");
        assert_eq!(world.status()["running"], false);
        let (exit, none) = world.json(&["stop"]);
        assert_eq!((exit, &none["stop"]["running"]), (0, &Value::Bool(false)));
        world.assert_no_leftovers();
    }
}

/// bn-3n727: with the lock file gone, commands that change the project still
/// go to the engine that runs, and its store is not removed.
#[test]
fn changes_reach_an_engine_without_its_lock_file() {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    assert_eq!(world.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let engine = world.start_detached(&["--lock-policy"]);
    take_lock_file(&world, false);

    let (exit, refused) = world.json(&["config", "set", "proxy.mode", "socks5"]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "policy-locked");
    let (exit, removed) = world.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{removed:#}");
    let (exit, send) = world.json(&["requests", "send", "GET", "http://127.0.0.1:9/"]);
    assert_eq!(exit, 4, "{send:#}");
    assert_eq!(send["error"]["reason"], "out-of-scope", "{send:#}");
    let (exit, kept) = world.json(&["projects", "remove", "--yes"]);
    assert_eq!(exit, 2, "{kept:#}");
    assert_eq!(kept["error"]["reason"], "engine-running", "{kept:#}");
    assert!(world.dir().exists(), "the live store was removed");
    assert_eq!(world.stop()["instance"], engine["instance"]);
    world.assert_no_leftovers();
}

/// bn-292ew: `doctor` prints its whole report, with the failed `engine`
/// check, for a project it cannot reach the holder of.
fn doctor_reports_the_holder(world: &World) {
    // bn-37n0h: `projects list` only reads too, and marks this project, also
    // when its store is gone.
    let (exit, listed) = world.json(&["projects", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    let entries = listed["projects"].as_array().expect("projects");
    let current = (entries.iter()).find(|e| e["current"] == true);
    let current = current.unwrap_or_else(|| panic!("the current project: {listed:#}"));
    assert_eq!(
        current["id"].is_string(),
        world.dir().exists(),
        "{current:#}"
    );
    let problem = current["problem"].as_str().expect("a problem");
    assert!(
        problem.contains("something holds this project"),
        "{problem}"
    );

    let out = world.run(&["doctor", "--json"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let report: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    let checks = report["checks"].as_array().expect("checks");
    assert!(checks.len() > 5, "{report:#}");
    let engine = (checks.iter())
        .find(|check| check["id"] == "engine")
        .expect("the engine check");
    assert_eq!(engine["status"], "fail", "{report:#}");
    assert!(
        engine.to_string().contains("something holds this project"),
        "{engine:#}"
    );
}

/// Review cr-1novcc, th-g20uao: with its lock file whole and only its control
/// socket gone, the engine that holds the project is named in the list.
#[test]
fn projects_list_names_an_engine_that_cannot_be_reached() {
    let world = World::new();
    let engine = world.start_detached(&[]);
    let socket = PathBuf::from(engine["control_socket"].as_str().expect("socket"));
    let aside = world.root().join("aside");
    fs::rename(&socket, &aside).expect("the socket");
    let (exit, listed) = world.json(&["projects", "list"]);
    fs::rename(&aside, &socket).expect("the socket");
    assert_eq!(exit, 0, "{listed:#}");
    let entries = listed["projects"].as_array().expect("projects");
    let current = (entries.iter()).find(|e| e["current"] == true);
    let problem = current.and_then(|e| e["problem"].as_str());
    let problem = problem.unwrap_or_else(|| panic!("a problem: {listed:#}"));
    let pid = engine["pid"].as_u64().expect("pid");
    assert!(problem.contains(&format!("pid {pid}")), "{problem}");
    assert!(problem.contains("does not answer"), "{problem}");
    let (_, listed) = world.json(&["projects", "list"]);
    assert!(
        !listed.to_string().contains("does not answer"),
        "{listed:#}"
    );
    assert_eq!(world.stop()["instance"], engine["instance"]);
    world.assert_no_leftovers();
}

/// bn-292ew (review cr-3ru8im, th-1kbpn6): while a command writes with no
/// engine, another one and a start say which command it is, and never that an
/// engine runs; without its lock file no engine starts beside it either.
#[test]
fn a_command_at_work_on_the_project_is_named_and_keeps_an_engine_out() {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    let writer = world.dir().lock_offline("import").expect("free");
    let start = ["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
    for args in [
        &start[..],
        &["flows", "list"],
        &["scope", "add", "127.0.0.1"],
    ] {
        let (exit, error) = world.json(args);
        assert_eq!(exit, 2, "{args:?}: {error:#}");
        assert_eq!(
            error["error"]["reason"], "project-busy",
            "{args:?}: {error:#}"
        );
        let message = error["error"]["message"].as_str().expect("a message");
        assert!(message.contains("command (import, pid"), "{message}");
        assert!(message.contains("no engine runs"), "{message}");
    }
    let out = world.run(&["doctor", "--json"]);
    assert!(
        stdout(&out).contains("command (import, pid"),
        "{}",
        stdout(&out)
    );

    take_lock_file(&world, false);
    let (exit, error) = world.json(&start);
    assert_eq!(exit, 2, "{error:#}");
    assert_eq!(error["error"]["reason"], "project-held", "{error:#}");
    assert!(!world.dir().lock_path().exists(), "a lock file was made");
    drop(writer);
    assert_eq!(world.json(&["scope", "add", "127.0.0.1"]).0, 0);
    world.assert_no_leftovers();
}

/// bn-3n727: a project that something holds and nothing answers for is never
/// "not running": every command fails, `teapot stop` first of all.
#[test]
fn a_held_project_that_cannot_be_reached_fails_loudly() {
    let world = World::new();
    let engine = world.start_detached(&[]);
    take_lock_file(&world, false);
    fs::remove_file(engine["control_socket"].as_str().expect("socket")).expect("the socket");
    let held = |args: &[&str]| {
        let (exit, error) = world.json(args);
        assert_eq!(exit, 2, "{args:?}: {error:#}");
        assert_eq!(
            error["error"]["reason"], "project-held",
            "{args:?}: {error:#}"
        );
    };
    held(&["stop"]);
    held(&["proxy", "status"]);
    held(&["proxy", "stop"]);
    held(&["projects", "remove", "--yes"]);
    doctor_reports_the_holder(&world);
    // The project ID is gone too. The engine is suspended: it would end
    // itself (bn-2025i).
    let pid = engine["pid"].as_u64().expect("pid").to_string();
    let suspended = Command::new("kill").args(["-STOP", &pid]).status();
    assert!(suspended.expect("kill").success());
    fs::rename(world.dir().store(), world.root().join("moved")).expect("rename");
    held(&["stop"]);
    doctor_reports_the_holder(&world);
    teapot_test_support::procs::kill_mentioning(world.root());
    world.assert_no_leftovers();
}

/// `world.json` for the project at `project`.
fn json_at(world: &World, project: &Path, args: &[&str]) -> (i32, Value) {
    let mut all: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
    all.extend(["--json".as_ref(), "--project".as_ref(), project.as_os_str()]);
    let out = world.bare_command(&all).output().expect("teapot runs");
    let text = if code(&out) == 0 {
        stdout(&out)
    } else {
        stderr(&out)
    };
    let last = text.lines().rev().find(|l| l.starts_with('{'));
    let value = serde_json::from_str(last.unwrap_or("null")).expect("JSON");
    (code(&out), value)
}

/// Copies the project at `from`, its ID too, to a new directory `to`.
fn copy_project(from: &Path, to: &Path) {
    let (from, to) = (from.join(".teapot"), to.join(".teapot"));
    fs::create_dir_all(&to).expect("the copy");
    fs::set_permissions(&to, fs::Permissions::from_mode(0o700)).expect("chmod");
    for entry in fs::read_dir(&from).expect("store") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("type").is_file() {
            fs::copy(entry.path(), to.join(entry.file_name())).expect("copy");
        }
    }
}

/// bn-3n727 (review cr-12iult): a copy of a project has its ID, and so its
/// control socket. With the project held by something else, a command for it
/// never reaches the engine that runs for the copy.
#[test]
fn a_held_project_is_not_mistaken_for_its_running_copy() {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    let copy = world.root().join("copy");
    copy_project(&world.project(), &copy);
    let start = ["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
    let (exit, started) = json_at(&world, &copy, &start);
    assert_eq!(exit, 0, "{started:#}");
    let root = fs::File::open(world.project()).expect("root");
    root.lock().expect("held by something else");

    let commands: [&[&str]; 5] = [
        &["scope", "add", "127.0.0.1"],
        &["projects", "show"],
        &["proxy", "status"],
        &["proxy", "stop"],
        &["stop"],
    ];
    for args in commands {
        let (exit, error) = world.json(args);
        assert_eq!(exit, 2, "{args:?}: {error:#}");
        assert_eq!(
            error["error"]["reason"], "project-held",
            "{args:?}: {error:#}"
        );
    }
    let (_, status) = json_at(&world, &copy, &["proxy", "status"]);
    assert_eq!(
        status["proxy"]["engine"]["instance"], started["proxy"]["engine"]["instance"],
        "the copy's engine runs on: {status:#}"
    );
    let (_, scope) = json_at(&world, &copy, &["scope", "list"]);
    assert!(!scope.to_string().contains("127.0.0.1"), "{scope:#}");
    let (exit, stopped) = json_at(&world, &copy, &["proxy", "stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    drop(root);
    world.assert_no_leftovers();
}

/// bn-3n727 (review cr-12iult): the directory is told by what it is, not by
/// its path: an engine whose project was moved is found where the project is
/// now, and not for a copy at the path it started with.
#[test]
fn an_engine_is_known_by_its_directory_not_by_its_path() {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    let copy = world.root().join("copy");
    copy_project(&world.project(), &copy);
    let engine = world.start_detached(&[]);
    let moved = world.root().join("moved");
    fs::rename(world.project(), &moved).expect("move the project");
    fs::rename(&copy, world.project()).expect("the copy in its place");
    fs::remove_file(moved.join(".teapot/lock")).expect("the lock file");
    let root = fs::File::open(world.project()).expect("root");
    root.lock().expect("held by something else");

    let (exit, error) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 2, "{error:#}");
    assert_eq!(error["error"]["reason"], "project-held", "{error:#}");
    let (exit, status) = json_at(&world, &moved, &["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(
        status["proxy"]["engine"]["instance"], engine["instance"],
        "{status:#}"
    );
    teapot_test_support::procs::kill_mentioning(world.root());
    world.assert_no_leftovers();
}

/// bn-3n727 (review cr-12iult): a project directory that cannot be read
/// cannot be tested for its lock. That is not "no engine".
#[test]
fn an_unreadable_project_directory_is_not_a_free_one() {
    let world = World::new();
    let engine = world.start_detached(&["--lock-policy"]);
    take_lock_file(&world, false);
    let mode = |mode| {
        fs::set_permissions(world.project(), fs::Permissions::from_mode(mode)).expect("chmod");
    };
    mode(0o300);
    let commands: [&[&str]; 5] = [
        &["config", "set", "proxy.mode", "socks5"],
        &["proxy", "status"],
        &["proxy", "stop"],
        &["stop"],
        &["projects", "remove", "--yes"],
    ];
    let answers = commands.map(|args| (args, world.json(args)));
    mode(0o700);
    for (args, (exit, error)) in answers {
        assert_eq!(exit, 2, "{args:?}: {error:#}");
        assert_eq!(
            error["error"]["reason"], "lock-unreadable",
            "{args:?}: {error:#}"
        );
        let fix = error["error"]["fix"].as_str().expect("a fix");
        assert!(fix.starts_with("check the permissions of /"), "{fix}");
    }
    assert!(world.dir().exists(), "the live store was removed");
    assert_eq!(world.stop()["instance"], engine["instance"]);
    world.assert_no_leftovers();
}

/// Starts an engine in the foreground and waits until it answers.
fn start_foreground(world: &World) -> Child {
    let child = world
        .command(&["proxy", "start", "--listen", "127.0.0.1:0", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the engine");
    wait_for("the engine", || world.status()["running"] == true);
    child
}

/// The output of `child` once it has ended, which it must within [`GUARD`].
fn ended(what: &str, mut child: Child) -> Output {
    wait_for(what, || child.try_wait().expect("wait").is_some());
    child.wait_with_output().expect("its output")
}

/// The entries under `dir` with the contents of the files, sorted.
fn contents(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all: Vec<_> = fs::read_dir(dir)
        .expect("list")
        .map(|entry| {
            let path = entry.expect("entry").path();
            let bytes = fs::read(&path).unwrap_or_default();
            (path, bytes)
        })
        .collect();
    all.sort();
    all
}

/// bn-2025i: takes the store away from a running engine with `take` and
/// checks that the engine ends itself: the request in flight is cut, the
/// reason is in its exit, its log and its flow stream, and nothing is written
/// where its store was.
fn the_engine_ends_without_its_store(take: impl FnOnce(&World)) {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    assert_eq!(world.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let engine = start_foreground(&world);
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/slow", origin.local_addr().expect("address"));
    let (arrived, request) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let accept = || {
            let (stream, _) = origin.accept().expect("accept");
            let mut stream = bounded_within(stream, GUARD);
            stream.read_exact(&mut [0; 16]).expect("the request");
            stream
        };
        let answer = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        accept().write_all(answer).expect("answer");
        // Never answered; open until the test ends.
        let stream = accept();
        let _ = arrived.send(stream);
    });
    let client = |args: &[&str]| {
        world
            .command(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("teapot")
    };
    // The first flow, replayed, shows that the stream is attached.
    assert_eq!(world.json(&["requests", "send", "GET", &url]).0, 0);
    let mut tail = client(&["flows", "tail", "--since", "0", "--json"]);
    let flows = LineReader::spawn(tail.stdout.take().expect("stdout"));
    let _ = flows.expect_line("the first flow");
    let send = client(&["requests", "send", "GET", &url, "--json"]);
    let _held = request.recv_timeout(GUARD).expect("it is in flight");

    take(&world);
    let store = world.dir().store().to_owned();
    let before = store.exists().then(|| contents(&store));

    let engine = ended("the engine to end itself", engine);
    assert_eq!(code(&engine), 2, "{}", stderr(&engine));
    assert!(
        stderr(&engine).contains("store-gone"),
        "{}",
        stderr(&engine)
    );
    let send = ended("the send", send);
    assert_ne!(code(&send), 0, "{}", stdout(&send));
    assert!(
        stderr(&send).contains("while it was in use"),
        "{}",
        stderr(&send)
    );
    let tail = ended("the flow stream", tail);
    assert_eq!(code(&tail), 2, "{}", stderr(&tail));
    assert!(stderr(&tail).contains("store-gone"), "{}", stderr(&tail));
    let logged = Command::new("grep")
        .args(["-rlF", "the engine stopped itself"])
        .arg(world.root().join("state"))
        .output()
        .expect("grep");
    assert!(!logged.stdout.is_empty(), "the reason is in the log");

    let after = store.exists().then(|| contents(&store));
    assert_eq!(after, before, "something was written where the store was");
    assert!(!world.dir().root_held().expect("root lock"), "still held");
    world.assert_no_leftovers();
}

#[test]
fn an_engine_whose_store_is_renamed_ends_itself() {
    the_engine_ends_without_its_store(|world| {
        fs::rename(world.dir().store(), world.root().join("moved")).expect("rename");
    });
}

#[test]
fn an_engine_whose_store_is_deleted_ends_itself() {
    the_engine_ends_without_its_store(|world| {
        fs::remove_dir_all(world.dir().store()).expect("remove");
    });
}

/// The new store is a copy: it has the same project ID, and the files an
/// engine removes when it stops.
#[test]
fn an_engine_whose_store_is_replaced_ends_itself() {
    the_engine_ends_without_its_store(|world| {
        let copy = world.root().join("copy");
        copy_project(&world.project(), &copy);
        fs::rename(world.dir().store(), world.root().join("moved")).expect("rename");
        fs::rename(copy.join(".teapot"), world.dir().store()).expect("replace");
    });
}

#[test]
fn an_engine_whose_database_is_replaced_ends_itself() {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    let engine = start_foreground(&world);
    let db = world.dir().db_path();
    let other = world.root().join("other.db");
    fs::copy(&db, &other).expect("copy");
    let expected = fs::read(&other).expect("read");
    fs::rename(&other, &db).expect("replace");
    let engine = ended("the engine to end itself", engine);
    assert_eq!(code(&engine), 2, "{}", stderr(&engine));
    assert!(
        stderr(&engine).contains("project.db was replaced"),
        "{}",
        stderr(&engine)
    );
    assert_eq!(
        fs::read(&db).expect("read"),
        expected,
        "the new file changed"
    );
    // A log of the old file must not be replayed into the new one.
    let wal = world.dir().store().join("project.db-wal");
    assert!(
        fs::metadata(&wal).map_or(0, |m| m.len()) == 0,
        "a WAL is left"
    );
    let (exit, verified) = world.json(&["projects", "verify"]);
    assert_eq!(exit, 0, "{verified:#}");
}

/// bn-2025i: a moved project is the same store, and a lost lock file alone is
/// no reason: the engine runs on.
#[test]
fn an_engine_runs_on_when_its_project_moves_or_its_lock_file_goes() {
    let world = World::new();
    let engine = world.start_detached(&[]);
    take_lock_file(&world, false);
    let moved = world.root().join("moved");
    fs::rename(world.project(), &moved).expect("move the project");
    // Well past the two looks, a second apart, that find a lost store.
    std::thread::sleep(Duration::from_secs(4));
    let (exit, status) = json_at(&world, &moved, &["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["proxy"]["engine"]["instance"], engine["instance"]);
    assert_eq!(status["proxy"]["health"]["capture"]["state"], "capturing");
    let (exit, stopped) = json_at(&world, &moved, &["proxy", "stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    world.assert_no_leftovers();
}

/// bn-2025i (review cr-ehlpb5): the project moved and a copy is at its old
/// path. The engine stops cleanly, removes its own policy marker in the moved
/// project and touches nothing of the copy, whose marker names it too.
#[test]
fn an_engine_of_a_moved_project_leaves_a_copy_at_the_old_path_alone() {
    let world = World::new();
    world.start_detached(&["--lock-policy"]);
    let (copy, moved) = (world.root().join("copy"), world.root().join("moved"));
    copy_project(&world.project(), &copy);
    fs::rename(world.project(), &moved).expect("move the project");
    fs::rename(&copy, world.project()).expect("put the copy there");
    let marker = Path::new(".teapot/policy-lock.json");
    assert!(
        world.project().join(marker).exists(),
        "no marker was copied"
    );
    let before = contents(world.dir().store());

    let (exit, stopped) = json_at(&world, &moved, &["proxy", "stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    world.assert_no_leftovers();
    let after = contents(world.dir().store());
    let names = |all: &[(PathBuf, Vec<u8>)]| all.iter().map(|e| e.0.clone()).collect::<Vec<_>>();
    assert_eq!(names(&after), names(&before));
    assert!(after == before, "a file of the copy changed");
    assert!(!moved.join(marker).exists(), "its own marker is left");
}

/// bn-2025i (review cr-ehlpb5): with only `project.db` replaced, `.teapot` is
/// the new database's store. The engine leaves no note of unused units there,
/// whether it ends itself or is stopped before it noticed.
#[test]
fn no_note_of_unused_units_is_left_beside_another_database() {
    for (replaced, stopped) in [(false, true), (true, true), (true, false)] {
        let world = World::new();
        let stamp = |hours: i64| {
            let at = OffsetDateTime::now_utc() + time::Duration::hours(hours);
            at.format(&Rfc3339).expect("format")
        };
        let pass = world.root().join("unused.pass.toml");
        let text = format!(
            "format = 1\nid = \"unused\"\nname = \"unused\"\n\n[approval]\nowner = \"o\"\n\
             reference = \"r\"\noperator = \"o\"\nvalid_from = {}\nvalid_until = {}\n\
             revoked = false\n\n[[destination]]\nlabel = \"doc\"\naddress = \"192.0.2.20\"\n\
             protocol = \"tcp\"\nports = 80\n\n[ceilings]\nrequests = 5\n",
            stamp(-1),
            stamp(1)
        );
        fs::write(&pass, text).expect("pass");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        let pass = pass.to_str().expect("UTF-8");
        let engine = world.start_detached(&["--pass", pass]);
        let pid = engine["pid"].as_u64().expect("pid").to_string();
        if replaced {
            let other = world.root().join("other.db");
            fs::copy(world.dir().db_path(), &other).expect("copy");
            fs::rename(&other, world.dir().db_path()).expect("replace");
        }
        if stopped {
            let term = Command::new("kill").args(["-TERM", &pid]).status();
            assert!(term.expect("kill").success());
        }
        wait_for("the engine to end", || {
            !world.dir().root_held().expect("root lock")
        });
        world.assert_no_leftovers();
        let note = world.dir().store().join("requests-unused.json");
        assert_eq!(note.exists(), !replaced, "{replaced} {stopped}");
    }
}

/// bn-2025i: a TUI whose flow stream starts over once the store is gone is
/// told why the engine ends, not that there is no project: the stream waits
/// for the engine to be sure.
#[test]
fn a_flow_stream_begun_without_a_store_says_that_it_is_gone() {
    use teapot_api::registry::{ClientKind, Confirmation, NoItems};
    use teapot_api::socket::client::{ClientConfig, Connection};
    use teapot_api::socket::protocol::Hello;
    let world = World::new();
    let engine = world.start_detached(&[]);
    let socket = PathBuf::from(engine["control_socket"].as_str().expect("socket"));
    let hello = Hello::new(ClientKind::Tui, None);
    let config = ClientConfig {
        request_timeout: Some(GUARD),
        ..ClientConfig::default()
    };
    let mut conn = Connection::connect(&socket, &hello, &config).expect("connect");
    fs::rename(world.dir().store(), world.root().join("moved")).expect("rename");
    let args = serde_json::json!({"watch_changes": true});
    let error = conn
        .invoke("flows.tail", &args, Confirmation::None, &mut NoItems)
        .expect("an answer")
        .expect_err("the engine ends");
    assert_eq!(error.reason(), "store-gone", "{error}");
    world.assert_no_leftovers();
}

/// bn-1922t: the project moved while its engine runs, with a copy at its old
/// path or nothing. Commands that work by path are refused, whatever they
/// would do, and change neither directory; those that act on the engine alone
/// go on, and it can be stopped.
#[test]
fn an_engine_of_a_moved_project_refuses_what_works_by_path() {
    for with_copy in [true, false] {
        let world = World::new();
        let engine = world.start_detached(&[]);
        let (copy, moved) = (world.root().join("copy"), world.root().join("moved"));
        copy_project(&world.project(), &copy);
        fs::rename(world.project(), &moved).expect("move the project");
        if with_copy {
            fs::rename(&copy, world.project()).expect("put the copy there");
        }
        let copied = || with_copy.then(|| contents(world.dir().store()));
        let config = || fs::read(moved.join(".teapot/config.toml")).ok();
        let before = (copied(), config());
        let refused: [&[&str]; 12] = [
            &["resume"],
            &["intercept", "queue", "resume", "1"],
            &["projects", "remove", "--yes"],
            &["projects", "remove", "--dry-run"],
            &["scope", "add", "192.0.2.20"],
            &["config", "set", "log.level", "debug"],
            &["pass", "detach"],
            &["scripts", "new", "mine"],
            &["proxy", "capture", "resume"],
            &["projects", "show"],
            &["flows", "list"],
            &["scope", "list"],
        ];
        for args in refused {
            let (exit, error) = json_at(&world, &moved, args);
            let error = &error["error"];
            assert_eq!(
                (exit, error["reason"].as_str()),
                (2, Some("project-moved")),
                "{args:?}: {error:#}"
            );
            let message = error["message"].as_str().expect("message");
            for path in [&moved, &world.project()] {
                let path = path.canonicalize().unwrap_or_else(|_| path.clone());
                let name = path.file_name().expect("name").to_str().expect("UTF-8");
                assert!(message.contains(&format!("/{name}")), "{message}");
            }
            assert!(
                error["fix"].to_string().contains("teapot proxy stop"),
                "{error:#}"
            );
        }
        assert!((copied(), config()) == before, "a file changed");

        let works: [&[&str]; 6] = [
            &["proxy", "status"],
            &["version"],
            &["clients", "list"],
            &["intercept", "queue", "list"],
            &["stop"],
            &["proxy", "stop"],
        ];
        for args in works {
            let (exit, answer) = json_at(&world, &moved, args);
            assert_eq!(exit, 0, "{args:?}: {answer:#}");
            if args == ["proxy", "stop"] {
                assert_eq!(answer["proxy"]["instance"], engine["instance"]);
            }
        }
        world.assert_no_leftovers();
        // With no engine the moved project is one like any other.
        let (exit, removed) = json_at(&world, &moved, &["projects", "remove", "--yes"]);
        assert_eq!(exit, 0, "{removed:#}");
        assert_eq!(world.dir().exists(), with_copy, "the copy was removed");
    }
}

/// Writes a pass at `to` that is valid for an hour, or revoked.
fn write_pass(to: &Path, revoked: bool) {
    let stamp = |hours: i64| {
        let at = OffsetDateTime::now_utc() + time::Duration::hours(hours);
        at.format(&Rfc3339).expect("format")
    };
    let text = format!(
        "format = 1\nid = \"own\"\nname = \"own\"\n\n[approval]\nowner = \"o\"\n\
         reference = \"r\"\noperator = \"o\"\nvalid_from = {}\nvalid_until = {}\n\
         revoked = {revoked}\n\n[[destination]]\nlabel = \"doc\"\n\
         address = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 80\n",
        stamp(-1),
        stamp(1)
    );
    fs::write(to, text).expect("pass");
    fs::set_permissions(to, fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// A project with a valid pass inside it, `own.pass.toml`, attached.
fn world_with_own_pass() -> (World, PathBuf) {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    let pass = world.project().join("own.pass.toml");
    write_pass(&pass, false);
    let (exit, attached) = world.json(&["pass", "attach", pass.to_str().expect("UTF-8")]);
    assert_eq!(exit, 0, "{attached:#}");
    assert!(
        fs::read_to_string(world.dir().config_path())
            .expect("config")
            .contains("\"own.pass.toml\""),
        "the pass is not kept relative to the project"
    );
    (world, pass)
}

/// bn-1922t (review cr-39h0j6): the engine checks a pass inside the project in
/// the directory it holds: a revocation there stops it though a copy at the
/// old path has a valid pass.
#[test]
fn a_pass_revoked_in_a_moved_project_stops_the_engine() {
    let (world, _) = world_with_own_pass();
    world.start_detached(&["--no-enforce"]);
    let (copy, moved) = (world.root().join("copy"), world.root().join("moved"));
    copy_project(&world.project(), &copy);
    write_pass(&copy.join("own.pass.toml"), false);
    fs::rename(world.project(), &moved).expect("move the project");
    fs::rename(&copy, world.project()).expect("put the copy there");
    let gate = || {
        let (_, status) = json_at(&world, &moved, &["proxy", "status"]);
        status["proxy"]["health"]["stop"]["latched"].clone()
    };
    assert_eq!(gate(), Value::Null);
    write_pass(&moved.join("own.pass.toml"), true);
    wait_for("the pass stop", || gate().is_object());
    assert_eq!(gate()["reason"], "pass-revoked");
    assert_eq!(json_at(&world, &moved, &["proxy", "stop"]).0, 0);
    world.assert_no_leftovers();
}

/// bn-1922t: a pass inside the project that is gone stops the engine as
/// before, and the message has the path the operator knows.
#[test]
fn a_pass_inside_the_project_that_is_gone_stops_the_engine() {
    let (world, pass) = world_with_own_pass();
    world.start_detached(&["--no-enforce"]);
    fs::remove_file(&pass).expect("remove the pass");
    let latched = || world.health()["stop"]["latched"].clone();
    wait_for("the pass stop", || latched().is_object());
    let latched = latched();
    assert_eq!(latched["reason"], "pass-unreadable", "{latched:#}");
    let text = latched.to_string();
    assert!(text.contains(pass.to_str().expect("UTF-8")), "{text}");
    // skip-guard: text looked for in a message, not a probe of the host
    assert!(!text.contains("/proc/"), "{text}");
    assert_eq!(world.json(&["proxy", "stop"]).0, 0);
    world.assert_no_leftovers();
}

/// bn-1922t (review cr-39h0j6): a pass stop is not lifted by the pass of a
/// copy at the old path: `resume` is refused and the stop stays.
#[test]
fn a_moved_project_is_not_resumed_under_the_pass_of_a_copy() {
    let (world, pass) = world_with_own_pass();
    world.start_detached(&["--no-enforce"]);
    write_pass(&pass, true);
    wait_for("the pass stop", || {
        world.health()["stop"]["latched"].is_object()
    });

    let (copy, moved) = (world.root().join("copy"), world.root().join("moved"));
    copy_project(&world.project(), &copy);
    write_pass(&copy.join("own.pass.toml"), false);
    fs::rename(world.project(), &moved).expect("move the project");
    fs::rename(&copy, world.project()).expect("put the copy there");
    let (exit, error) = json_at(&world, &moved, &["resume"]);
    let reason = error["error"]["reason"].as_str();
    assert_eq!((exit, reason), (2, Some("project-moved")), "{error:#}");
    let (_, status) = json_at(&world, &moved, &["proxy", "status"]);
    let latched = &status["proxy"]["health"]["stop"]["latched"];
    assert_eq!(latched["reason"], "pass-revoked", "{latched:#}");
    assert_eq!(json_at(&world, &moved, &["proxy", "stop"]).0, 0);
    world.assert_no_leftovers();
}

/// bn-1922t (review cr-39h0j6): the fix names the directory the engine holds,
/// or there is none: a name that ends as the kernel marks a deleted directory
/// is one like any other, and one that is not UTF-8 cannot be printed.
#[test]
fn the_fix_for_a_moved_project_names_that_directory_or_nothing() {
    use std::os::unix::ffi::OsStrExt as _;
    let names: [&[u8]; 2] = [b"q (deleted)", b"q\xff"];
    for name in names {
        let world = World::new();
        world.start_detached(&[]);
        let moved = world.root().join(std::ffi::OsStr::from_bytes(name));
        fs::rename(world.project(), &moved).expect("move the project");
        let (exit, error) = json_at(&world, &moved, &["flows", "list"]);
        let error = &error["error"];
        assert_eq!(
            (exit, error["reason"].as_str()),
            (2, Some("project-moved")),
            "{error:#}"
        );
        if name.is_ascii() {
            assert!(
                error["fix"].to_string().contains("q (deleted)"),
                "{error:#}"
            );
        } else {
            assert_eq!(error["fix"], Value::Null, "{error:#}");
            assert!(error.to_string().contains("not UTF-8"), "{error:#}");
        }
        assert_eq!(json_at(&world, &moved, &["proxy", "stop"]).0, 0);
        world.assert_no_leftovers();
    }
}

/// Starts an engine under the pass `current/own.pass.toml`, where `current` is
/// a link to `a` in the project. `b` has the same pass, revoked.
fn world_with_a_linked_pass(target: impl FnOnce(&Path) -> PathBuf) -> World {
    let world = World::new();
    assert_eq!(world.json(&["projects", "init"]).0, 0);
    let project = world.project();
    for (dir, revoked) in [("a", false), ("b", true)] {
        fs::create_dir(project.join(dir)).expect("pass directory");
        write_pass(&project.join(dir).join("own.pass.toml"), revoked);
    }
    symlink(target(&project), project.join("current")).expect("link");
    let pass = project.join("current/own.pass.toml");
    let (exit, attached) = world.json(&["pass", "attach", pass.to_str().expect("UTF-8")]);
    assert_eq!(exit, 0, "{attached:#}");
    world.start_detached(&["--no-enforce"]);
    assert_eq!(latched_at(&world, &project), Value::Null);
    world
}

/// The latched stop of the engine of `project`.
fn latched_at(world: &World, project: &Path) -> Value {
    let (_, status) = json_at(world, project, &["proxy", "status"]);
    status["proxy"]["health"]["stop"]["latched"].clone()
}

/// Puts a link to `target` in the place of `link`, in one step.
fn relink(target: &Path, link: &Path) {
    let new = link.with_extension("new");
    symlink(target, &new).expect("new link");
    fs::rename(&new, link).expect("replace the link");
}

fn stops_with(world: &World, project: &Path, reason: &str) {
    wait_for("the pass stop", || latched_at(world, project).is_object());
    let latched = latched_at(world, project);
    assert_eq!(latched["reason"], reason, "{latched:#}");
    assert_eq!(json_at(world, project, &["proxy", "stop"]).0, 0);
    world.assert_no_leftovers();
}

/// bn-1922t (review cr-39h0j6, th-2p5zft): links on the way to the pass are
/// followed anew at every check.
#[test]
fn a_link_to_the_pass_directory_turned_to_a_revoked_pass_stops_the_engine() {
    let world = world_with_a_linked_pass(|_| "a".into());
    let project = world.project();
    relink(Path::new("b"), &project.join("current"));
    stops_with(&world, &project, "pass-revoked");
}

/// The same once the project moved, with an unchanged copy at the old path.
#[test]
fn a_link_to_the_pass_directory_is_followed_in_a_moved_project() {
    let world = world_with_a_linked_pass(|_| "a".into());
    let moved = move_and_copy(&world);
    relink(Path::new("b"), &moved.join("current"));
    stops_with(&world, &moved, "pass-revoked");
}

/// bn-1922t: after a move an absolute link leads to the copy, whose pass has
/// no say: the check cannot read the project's own, so the pass ends.
#[test]
fn an_absolute_link_to_the_old_path_of_a_moved_project_stops_the_engine() {
    let world = world_with_a_linked_pass(|project| project.join("a"));
    let moved = move_and_copy(&world);
    stops_with(&world, &moved, "pass-unreadable");
}

/// bn-1922t: a pass file that is a link is refused, as at the start, also when
/// one takes the file's place in one step and leads to a valid pass.
#[test]
fn a_link_put_in_the_place_of_the_pass_file_stops_the_engine() {
    let world = world_with_a_linked_pass(|_| "a".into());
    let project = world.project();
    fs::copy(
        project.join("a/own.pass.toml"),
        project.join("a/other.pass.toml"),
    )
    .expect("another valid pass");
    relink(
        Path::new("other.pass.toml"),
        &project.join("a/own.pass.toml"),
    );
    stops_with(&world, &project, "pass-unreadable");
}

/// Moves the project and leaves a copy, with its links and valid passes, at the
/// old path; returns where the project is.
fn move_and_copy(world: &World) -> PathBuf {
    let (old, moved) = (world.project(), world.root().join("moved"));
    let copy = world.root().join("copy");
    copy_project(&old, &copy);
    for dir in ["a", "b"] {
        fs::create_dir_all(copy.join(dir)).expect("pass directory");
        write_pass(&copy.join(dir).join("own.pass.toml"), false);
    }
    symlink("a", copy.join("current")).expect("link");
    fs::rename(&old, &moved).expect("move the project");
    fs::rename(&copy, &old).expect("put the copy there");
    moved
}

/// bn-1922t: the same for an engine started by a link to the project: what the
/// link leads to now is a copy.
#[test]
fn a_moved_project_reached_through_a_link_is_checked_where_it_is() {
    let (world, _) = world_with_own_pass();
    let (via, moved) = (world.root().join("via"), world.root().join("moved"));
    symlink(world.project(), &via).expect("link");
    let start = ["proxy", "start", "--detach", "--no-enforce", "--listen"];
    let (exit, started) = json_at(&world, &via, &[&start[..], &["127.0.0.1:0"]].concat());
    assert_eq!(exit, 0, "{started:#}");
    let copy = world.root().join("copy");
    copy_project(&world.project(), &copy);
    write_pass(&copy.join("own.pass.toml"), false);
    fs::rename(world.project(), &moved).expect("move the project");
    fs::rename(&copy, world.project()).expect("put the copy there");
    write_pass(&moved.join("own.pass.toml"), true);
    stops_with(&world, &moved, "pass-revoked");
}
