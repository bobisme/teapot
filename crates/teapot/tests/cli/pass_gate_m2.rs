//! CLI cases of the M2 pass-gate suite (bn-3e5): the pass watch as
//! `proxy status --json` shows it, and the exit of an originated send that
//! `teapot stop` cuts.
//!
//! The built binary, a real engine on loopback, a private HOME and XDG
//! directories, a pass that lists only this test's loopback origin, and an
//! origin in this process that reads each request and never answers. Every
//! wait has a hang guard of at least 30 s; nothing asserts a wall-clock
//! duration. Each test stops its engine through `Drop`.

use std::fs;
use std::io::Read as _;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

struct World {
    tmp: tempfile::TempDir,
    origin: TcpListener,
    port: u16,
    /// The approval window, fixed so that a rewrite changes only what the
    /// test edits.
    window: (OffsetDateTime, OffsetDateTime),
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let origin = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = origin.local_addr().expect("addr").port();
        let now = OffsetDateTime::now_utc();
        let window = (
            now - time::Duration::hours(1),
            now + time::Duration::days(1),
        );
        Self {
            tmp,
            origin,
            port,
            window,
        }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    /// Writes the pass as the owner would: the origin's port, `extra` ports
    /// beside it, and `note` as a comment line.
    fn write_pass(&self, extra: &[u16], note: &str) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let ports: Vec<String> = std::iter::once(self.port)
            .chain(extra.iter().copied())
            .map(|p| p.to_string())
            .collect();
        let text = format!(
            "# {note}\nformat = 1\nid = \"teapot-pass-gate-m2-cli\"\nname = \"teapot pass gate m2 cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-3e5\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n",
            stamp(self.window.0),
            stamp(self.window.1),
            ports.join(", "),
        );
        let path = self.pass_path();
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, text).expect("pass");
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::rename(&tmp, &path).expect("rename");
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.root().join("p"))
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
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        envelope(&self.run(&all))
    }

    /// Starts `args --json` without waiting.
    fn spawn(&self, args: &[&str]) -> Child {
        let mut all = args.to_vec();
        all.push("--json");
        self.command(&all)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn teapot")
    }

    fn start(&self) {
        let pass = self.pass_path().to_string_lossy().into_owned();
        let (exit, value) = self.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
        ]);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// `health` of `proxy status --json`.
    fn health(&self) -> Value {
        let (exit, value) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["health"].clone()
    }

    /// Polls `health` until `ok` holds (hang guard [`GUARD`]).
    fn health_until(&self, what: &str, ok: impl Fn(&Value) -> bool) -> Value {
        let began = Instant::now();
        loop {
            let health = self.health();
            if ok(&health) {
                return health;
            }
            assert!(
                began.elapsed() < GUARD,
                "timed out waiting for {what}: {:#}",
                health["pass_watch"]
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// True when no request reached the origin. A connection that carries
    /// no request (a stray loopback connect to a recycled ephemeral port, from
    /// another test's or worker's client) is drained and ignored: only bytes
    /// that look like an HTTP request count as "connected" (bn-3n0s).
    fn nothing_connected(&self) -> bool {
        self.origin.set_nonblocking(true).expect("nonblocking");
        let mut none = true;
        loop {
            match self.origin.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking");
                    // A real send writes its request as soon as it connects.
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("timeout");
                    let mut buf = [0_u8; 4096];
                    if let Ok(n) = stream.read(&mut buf) {
                        let head = &buf[..n];
                        if head.windows(8).any(|w| w == b" HTTP/1.") {
                            none = false;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
                Err(e) => panic!("accept: {e}"),
            }
        }
        self.origin.set_nonblocking(false).expect("blocking");
        none
    }

    /// Accepts the next connection (hang guard [`GUARD`]), reads its
    /// request head, answers `200` with no body and closes.
    fn answer_next(&self) -> JoinHandle<()> {
        let listener = self.origin.try_clone().expect("clone");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(GUARD)).expect("timeout");
            let mut head = Vec::new();
            let mut buf = [0_u8; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        })
    }

    /// Accepts the next connection (hang guard [`GUARD`]), reads its
    /// request head, says so on `heard`, and holds the connection without
    /// answering until the engine drops it.
    fn hold_next(&self, heard: mpsc::Sender<Vec<u8>>) -> JoinHandle<()> {
        let listener = self.origin.try_clone().expect("clone");
        std::thread::spawn(move || {
            listener.set_nonblocking(true).expect("nonblocking");
            let began = Instant::now();
            let mut stream: TcpStream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(began.elapsed() < GUARD, "nothing connected");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            stream.set_nonblocking(false).expect("blocking");
            stream.set_read_timeout(Some(GUARD)).expect("timeout");
            let mut request_head = Vec::new();
            let mut buf = [0_u8; 4096];
            while !request_head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request_head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = heard.send(request_head);
            // No answer; read until the engine goes away.
            while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        })
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// The exit code and the last JSON line (stdout on success, else stderr).
fn envelope(out: &Output) -> (i32, Value) {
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
    let value = serde_json::from_str(last).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}): stdout {} stderr {}",
            stdout(out),
            stderr(out)
        )
    });
    (code(out), value)
}

/// Waits for `child` (hang guard [`GUARD`]).
fn finish(mut child: Child) -> Output {
    let began = Instant::now();
    while child.try_wait().expect("try_wait").is_none() {
        if began.elapsed() > GUARD {
            let _ = child.kill();
            panic!("the command did not end after the stop");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("output")
}

#[test]
fn proxy_status_json_reports_the_pass_watch_checks_and_each_edit_judged() {
    let w = World::new();
    let spare = w.port.wrapping_add(1).max(1024);
    w.write_pass(&[spare], "as approved");
    w.start();
    let health = w.health_until("two checks", |h| {
        h["pass_watch"]["checks"].as_u64().is_some_and(|n| n >= 2)
    });
    let watch = &health["pass_watch"];
    assert_eq!(watch["period_ms"], 1000, "{watch:#}");
    assert!(watch["last_check_at"].is_string(), "{watch:#}");
    assert_eq!(
        watch["last_edit"],
        Value::Null,
        "nothing edited yet: {watch:#}"
    );

    // A comment changes nothing that matters: reported once, nothing stops.
    w.write_pass(&[spare], "a note from the owner");
    let health = w.health_until("the comment edit", |h| {
        h["pass_watch"]["last_edit"]["outcome"] == "comment-only"
    });
    let first = health["pass_watch"]["last_edit"].clone();
    assert!(first["digest"].is_string(), "{first:#}");
    assert!(first["at"].is_string(), "{first:#}");
    assert_eq!(health["stop"]["latched"], Value::Null, "{health:#}");

    // A port removed: narrowing, applied without a stop.
    w.write_pass(&[], "a note from the owner");
    let health = w.health_until("the narrowing edit", |h| {
        h["pass_watch"]["last_edit"]["outcome"] == "applied"
    });
    let edit = &health["pass_watch"]["last_edit"];
    assert_ne!(edit["digest"], first["digest"], "{edit:#}");
    let changes = edit["changes"].as_array().expect("changes");
    assert!(!changes.is_empty(), "{edit:#}");
    assert_eq!(health["stop"]["latched"], Value::Null, "{health:#}");
    let checks = health["pass_watch"]["checks"].as_u64().expect("checks");
    let later = w.health_until("more checks", |h| {
        h["pass_watch"]["checks"]
            .as_u64()
            .is_some_and(|n| n > checks)
    });
    // Judged once: later checks report the same edit.
    assert_eq!(later["pass_watch"]["last_edit"], *edit);
}

#[test]
fn a_requests_send_and_a_flows_replay_cut_by_teapot_stop_exit_4_with_the_stop_reason() {
    let w = World::new();
    w.write_pass(&[], "as approved");
    w.start();
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = format!("http://127.0.0.1:{}/order", w.port);

    // `requests send`, waiting on an origin that never answers.
    let (heard, heard_rx) = mpsc::channel();
    let origin = w.hold_next(heard.clone());
    let send = w.spawn(&["requests", "send", "GET", &url]);
    let request_head = heard_rx.recv_timeout(GUARD).expect("the request arrived");
    assert!(
        request_head.starts_with(b"GET /order HTTP/1.1\r\n"),
        "{request_head:?}"
    );
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["stop"]["cancelled"].as_array().map(Vec::len),
        Some(1),
        "{value:#}"
    );
    let (exit, value) = envelope(&finish(send));
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "operator", "{value:#}");
    origin.join().expect("origin");
    assert!(w.nothing_connected(), "the send was not retried");

    // Its flow is kept, interrupted; replay it three times: the stop cuts
    // the first and the rest are never sent.
    let (exit, value) = w.json(&["flows", "list"]);
    assert_eq!(exit, 0, "{value:#}");
    let flows = value["flows"].as_array().cloned().unwrap_or_default();
    assert_eq!(flows.len(), 1, "{value:#}");
    assert_eq!(flows[0]["state"], "interrupted", "{value:#}");
    let id = flows[0]["id"].to_string();
    let origin = w.hold_next(heard);
    let replay = w.spawn(&["flows", "replay", &id, "--times", "3"]);
    let request_head = heard_rx.recv_timeout(GUARD).expect("the replay arrived");
    assert!(
        request_head.starts_with(b"GET /order HTTP/1.1\r\n"),
        "{request_head:?}"
    );
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = envelope(&finish(replay));
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "operator", "{value:#}");
    assert!(
        value["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot flows show ")),
        "{value:#}"
    );
    origin.join().expect("origin");
    assert!(
        w.nothing_connected(),
        "no request of the batch was sent after the stop"
    );
    let (exit, value) = w.json(&["flows", "list"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["flows"].as_array().map(Vec::len),
        Some(2),
        "one flow for the cut replay, none for the rest: {value:#}"
    );
}

#[test]
fn a_times_5_replay_a_stop_ended_exits_4_with_the_reason_the_count_and_the_flows() {
    let w = World::new();
    w.write_pass(&[], "as approved");
    w.start();
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = format!("http://127.0.0.1:{}/order", w.port);
    // The first send, to have a flow to replay.
    let first = w.answer_next();
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    first.join().expect("origin");
    let (exit, value) = w.json(&["flows", "list"]);
    assert_eq!(exit, 0, "{value:#}");
    let id = value["flows"][0]["id"].to_string();

    // Replay five times: the first copy is answered, the second is cut, so
    // the batch ends after two requests and the rest are never sent. A stop
    // that falls between two requests takes the same exit (a lab test pins
    // that case: the gap is too narrow to hit from outside).
    let answered = w.answer_next();
    let (heard, heard_rx) = mpsc::channel();
    let replay = w.spawn(&["flows", "replay", &id, "--times", "5"]);
    answered.join().expect("origin");
    let origin = w.hold_next(heard);
    heard_rx
        .recv_timeout(GUARD)
        .expect("the second copy arrived");
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = envelope(&finish(replay));
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "operator", "{value:#}");
    let message = value["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("2 requests sent (flow "), "{value:#}");
    origin.join().expect("origin");
    assert!(w.nothing_connected(), "nothing more was sent");
}
