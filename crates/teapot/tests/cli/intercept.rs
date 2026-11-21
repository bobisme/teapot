//! CLI tests of `teapot intercept`: an agent intercepts, edits and resumes with
//! `--json` only.
//!
//! Owner: bn-2bn.
//!
//! The built binary over a project in a temporary directory: offline for the
//! rules and the switch (the handlers write `config.toml`), and against a real
//! engine started with `proxy start --detach` on loopback for the queue: a
//! client sends through the proxy to an origin on loopback, the rule pauses
//! the request, and the test plays the agent with `--json` calls alone. The
//! origin records the bytes it got, so the edit is checked on the wire.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a wall-clock
//! duration. Each engine test stops its engine and checks that no process it
//! started is left.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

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
        let w = Self { tmp };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    /// bn-20av: `command` as a result prints it here: the working directory
    /// does not lead to the project, so it carries `--project`.
    fn printed(&self, command: &str) -> String {
        format!("{command} --project {}", self.project().display())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.project())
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
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `args --json`, which must exit `want`: the envelope (stdout on
    /// success, stderr otherwise).
    fn json(&self, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        envelope(args, &out, want)
    }

    /// `args` as text, which must exit `want`: stdout on success, stderr
    /// otherwise.
    fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        let text = if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        // bn-20av: printed commands carry `--project <root>/p`.
        text.replace(self.root().to_string_lossy().as_ref(), "<root>")
    }

    /// `proxy start --detach` on a free loopback port: the listener.
    fn start(&self) -> String {
        let value = self.json(
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            0,
        );
        value["proxy"]["engine"]["listener"]
            .as_str()
            .expect("listener")
            .to_owned()
    }

    fn stop_engine(&self) {
        self.json(&["proxy", "stop"], 0);
    }

    fn config(&self) -> String {
        fs::read_to_string(self.project().join(".teapot/config.toml")).unwrap_or_default()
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

    fn assert_no_leftovers(&self) {
        let began = Instant::now();
        while !self.leftovers().is_empty() {
            assert!(began.elapsed() < GUARD, "left: {:?}", self.leftovers());
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// The `events` rows' commands, oldest first.
    fn audited(&self) -> Vec<String> {
        let dir = teapot_store::project::ProjectDir::new(self.project());
        let conn = teapot_store::open::open_read(&dir).expect("open");
        let mut rows: Vec<_> = teapot_store::audit::recent(&conn, 1000)
            .expect("rows")
            .into_iter()
            .map(|e| (e.at_ns, e.command))
            .collect();
        rows.sort();
        rows.into_iter().map(|(_, c)| c).collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: stop the engine this test
        // started, then kill only processes that name this test's directory.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

fn envelope(args: &[&str], out: &Output, want: i32) -> Value {
    assert_eq!(code(out), want, "{args:?}: {}{}", stdout(out), stderr(out));
    let text = if want == 0 { stdout(out) } else { stderr(out) };
    let last = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or("null");
    serde_json::from_str(last).unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"))
}

/// An HTTP origin on loopback: each request it reads whole (head and a
/// `Content-Length` body) goes to the channel, and it answers `200 ok`.
fn origin() -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(GUARD));
            let mut seen = Vec::new();
            let mut buf = [0_u8; 4096];
            loop {
                if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if seen.len() >= end + 4 + length {
                        break;
                    }
                }
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            if tx.send(seen).is_err() {
                return;
            }
        }
    });
    (addr, rx)
}

/// Sends `request` through the proxy on a thread; the reply arrives on the
/// channel once the paused request is decided.
fn send_via(proxy: &str, request: Vec<u8>) -> mpsc::Receiver<String> {
    let proxy = proxy.to_owned();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = TcpStream::connect(&proxy).expect("proxy");
        s.set_read_timeout(Some(GUARD)).expect("timeout");
        s.write_all(&request).expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let _ = tx.send(String::from_utf8_lossy(&out).into_owned());
    });
    rx
}

fn post(origin: SocketAddr, path: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "POST http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn get(origin: SocketAddr, path: &str) -> Vec<u8> {
    format!("GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// `queue list --wait`: the first paused flow.
fn wait_paused(w: &World) -> Value {
    let listed = w.json(
        &["intercept", "queue", "list", "--wait", "--timeout", "45"],
        0,
    );
    let first = listed["queue"][0].clone();
    assert!(first.is_object(), "nothing paused: {listed:#}");
    first
}

fn inert(what: &str, text: &str) {
    for (i, c) in text.char_indices() {
        assert!(
            !(c.is_control() && c != '\n'),
            "{what}: control {c:?} at {i} in {text:?}"
        );
    }
}

// ---------------------------------------------------------------- offline

#[test]
fn rules_and_the_switch_text_and_json_output_are_stable() {
    let w = World::new();
    insta::assert_snapshot!(
        "intercept-rules-list-empty-text",
        w.text(&["intercept", "rules", "list"], 0)
    );
    insta::assert_snapshot!(
        "intercept-rules-add-text",
        w.text(
            &[
                "intercept",
                "rules",
                "add",
                "host:app.example.test method:POST"
            ],
            0
        )
    );
    insta::assert_snapshot!(
        "intercept-rules-add-again-json",
        w.text(
            &[
                "intercept",
                "rules",
                "add",
                "host:app.example.test method:POST",
                "--json"
            ],
            0
        )
    );
    w.text(
        &[
            "intercept",
            "rules",
            "add",
            "status:5xx",
            "--direction",
            "response",
            "--name",
            "errors",
        ],
        0,
    );
    w.text(&["intercept", "rules", "add", "-"], 0);
    insta::assert_snapshot!(
        "intercept-rules-list-text",
        w.text(&["intercept", "rules", "list"], 0)
    );
    insta::assert_snapshot!(
        "intercept-rules-list-json",
        w.text(&["intercept", "rules", "list", "--json"], 0)
    );
    insta::assert_snapshot!("intercept-off-text", w.text(&["intercept", "off"], 0));
    insta::assert_snapshot!(
        "intercept-status-json",
        w.text(&["intercept", "status", "--json"], 0)
    );
    w.text(&["intercept", "on"], 0);
    insta::assert_snapshot!(
        "intercept-rules-remove-json",
        w.text(&["intercept", "rules", "remove", "errors", "--json"], 0)
    );
    insta::assert_snapshot!(
        "intercept-rules-remove-missing",
        w.text(&["intercept", "rules", "remove", "9"], 1)
    );
    insta::assert_snapshot!(
        "intercept-queue-list-offline-text",
        w.text(&["intercept", "queue", "list"], 0)
    );
    insta::assert_snapshot!(
        "intercept-queue-resume-offline",
        w.text(&["intercept", "queue", "resume", "1"], 2)
    );

    // The file holds what the commands said, and every change was audited.
    let config = w.config();
    assert!(config.contains("[[intercept.rules]]"), "{config}");
    assert!(
        config.contains("host:app.example.test method:POST"),
        "{config}"
    );
    assert!(!config.contains("errors"), "{config}");
    let audited = w.audited();
    for command in [
        "intercept.rules.add",
        "intercept.off",
        "intercept.on",
        "intercept.rules.remove",
    ] {
        assert!(
            audited.iter().any(|c| c == command),
            "{command}: {audited:?}"
        );
    }
}

#[test]
fn help_says_how_to_edit_and_how_to_wait() {
    let w = World::new();
    let help = w.text(&["intercept", "queue", "resume", "--help"], 0);
    for needle in [
        "--set",
        "--header",
        "--body",
        "--request",
        "--response",
        "--dry-run",
        "--json",
        "exit 4",
        "json:items[0].qty=-1",
    ] {
        assert!(help.contains(needle), "{needle}: {help}");
    }
    let help = w.text(&["intercept", "queue", "list", "--help"], 0);
    for needle in ["--wait", "--timeout", "--json"] {
        assert!(help.contains(needle), "{needle}: {help}");
    }
}

// ---------------------------------------------------------- with an engine

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one agent session, in the order the agent runs it"
)]
fn an_agent_intercepts_edits_and_resumes_a_request_with_json_only() {
    let w = World::new();
    let proxy = w.start();
    let (origin, received) = origin();
    let host = origin.ip().to_string();
    w.json(&["scope", "add", &host], 0);
    let added = w.json(
        &[
            "intercept",
            "rules",
            "add",
            &format!("host:{host} method:POST"),
        ],
        0,
    );
    assert_eq!(added["added"][0]["change"], "added", "{added:#}");
    let status = w.json(&["intercept", "status"], 0);
    assert_eq!(status["intercept"]["paused"], 0, "{status:#}");
    assert_eq!(status["intercept"]["active_rules"], 1, "{status:#}");

    // The wait starts before any traffic and returns when the flow pauses.
    let waiting = w
        .command(&[
            "intercept",
            "queue",
            "list",
            "--wait",
            "--timeout",
            "45",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the wait");
    // A GET does not match; it passes untouched.
    let unmatched = send_via(&proxy, get(origin, "/free"));
    assert!(
        unmatched
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 200"),
        "a request no rule matches is not paused"
    );
    received
        .recv_timeout(GUARD)
        .expect("the GET reached the origin");
    let reply = send_via(&proxy, post(origin, "/api/cart", "", r#"{"qty":1}"#));
    let out = waiting.wait_with_output().expect("the wait ends");
    let listed = envelope(&["queue list --wait"], &out, 0);
    let paused = &listed["queue"][0];
    assert_eq!(paused["direction"], "request", "{listed:#}");
    assert_eq!(paused["method"], "POST");
    assert_eq!(paused["target"], format!("http://{origin}/api/cart"));
    assert_eq!(paused["rule"], "intercept-1");
    let id = paused["id"].as_u64().expect("id").to_string();
    let flow = paused["flow"].as_u64().expect("captured");
    // Nothing reached the origin yet; the client is still waiting.
    assert!(received.try_recv().is_err(), "a paused request was sent");
    assert!(
        reply.try_recv().is_err(),
        "the client got a reply while paused"
    );

    // Read it whole.
    let shown = w.json(&["intercept", "queue", "show", &id], 0);
    assert_eq!(shown["held"]["request_body"], r#"{"qty":1}"#, "{shown:#}");
    assert!(
        shown["held"]["request_head"]
            .as_str()
            .expect("head")
            .starts_with("POST "),
        "{shown:#}"
    );

    // An edit aimed out of scope: exit 4 with the fix, and still paused.
    let refused = w.json(
        &[
            "intercept",
            "queue",
            "resume",
            &id,
            "--header",
            "Host: elsewhere.example.test",
        ],
        4,
    );
    assert_eq!(refused["error"]["reason"], "out-of-scope", "{refused:#}");
    assert_eq!(
        refused["error"]["fix"],
        w.printed("teapot scope add elsewhere.example.test"),
        "{refused:#}"
    );
    // A bad edit is a usage error, and still paused.
    let bad = w.json(
        &["intercept", "queue", "resume", &id, "--set", "json:nope=1"],
        1,
    );
    assert_eq!(bad["error"]["reason"], "edit-failed", "{bad:#}");

    // Check the edit first; the flow stays paused.
    let dry = w.json(
        &[
            "intercept",
            "queue",
            "resume",
            &id,
            "--set",
            "json:qty=-1",
            "--dry-run",
        ],
        0,
    );
    assert_eq!(dry["resumed"]["decision"], "would-send-edited", "{dry:#}");
    let would = dry["resumed"]["request"].as_str().expect("request");
    assert!(would.ends_with(r#"{"qty":-1}"#), "{would}");
    assert!(
        would.to_ascii_lowercase().contains("content-length: 10"),
        "{would}"
    );
    let still = w.json(&["intercept", "queue", "list"], 0);
    assert_eq!(
        still["queue"][0]["id"].as_u64(),
        Some(id.parse().expect("id")),
        "{still:#}"
    );

    // Send it edited: the origin gets the edit, the client the answer.
    let resumed = w.json(
        &["intercept", "queue", "resume", &id, "--set", "json:qty=-1"],
        0,
    );
    assert_eq!(resumed["resumed"]["decision"], "edited", "{resumed:#}");
    assert_eq!(resumed["resumed"]["flow"], flow);
    let got = received
        .recv_timeout(GUARD)
        .expect("the edited request reached the origin");
    let got = String::from_utf8_lossy(&got).into_owned();
    assert!(got.ends_with(r#"{"qty":-1}"#), "{got}");
    assert!(
        got.to_ascii_lowercase().contains("content-length: 10\r\n"),
        "{got}"
    );
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 200")
    );
    assert_eq!(
        w.json(&["intercept", "queue", "list"], 0)["queue"],
        Value::Array(Vec::new())
    );
    // It left the queue: a second decision is a usage error that says so.
    let gone = w.json(&["intercept", "queue", "resume", &id], 1);
    assert_eq!(gone["error"]["reason"], "not-held", "{gone:#}");

    // `--request -`: the whole request from standard input, as an editor
    // writes it.
    let reply = send_via(&proxy, post(origin, "/api/cart", "", r#"{"qty":2}"#));
    let id = wait_paused(&w)["id"].as_u64().expect("id").to_string();
    let shown = w.json(&["intercept", "queue", "show", &id], 0);
    let head = shown["held"]["request_head"].as_str().expect("head");
    let text = format!("{head}\r\n{{\"qty\":3}}");
    let mut child = w
        .command(&[
            "intercept",
            "queue",
            "resume",
            &id,
            "--request",
            "-",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(text.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("resume");
    let resumed = envelope(&["resume --request -"], &out, 0);
    assert_eq!(resumed["resumed"]["decision"], "edited", "{resumed:#}");
    let got = String::from_utf8_lossy(&received.recv_timeout(GUARD).expect("sent")).into_owned();
    assert!(got.ends_with(r#"{"qty":3}"#), "{got}");
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 200")
    );

    // Unchanged: forwarded as it was.
    let reply = send_via(&proxy, post(origin, "/api/cart", "", r#"{"qty":4}"#));
    let id = wait_paused(&w)["id"].as_u64().expect("id").to_string();
    let resumed = w.json(&["intercept", "queue", "resume", &id], 0);
    assert_eq!(resumed["resumed"]["decision"], "forwarded", "{resumed:#}");
    let got = String::from_utf8_lossy(&received.recv_timeout(GUARD).expect("sent")).into_owned();
    assert!(got.ends_with(r#"{"qty":4}"#), "{got}");
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 200")
    );

    // Dropped: the client gets the local 502 and the origin nothing.
    let reply = send_via(&proxy, post(origin, "/api/cart", "", r#"{"qty":5}"#));
    let id = wait_paused(&w)["id"].as_u64().expect("id").to_string();
    let dropped = w.json(&["intercept", "queue", "drop", &id], 0);
    assert_eq!(dropped["dropped"]["decision"], "dropped", "{dropped:#}");
    let answer = reply.recv_timeout(GUARD).expect("reply");
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(answer.contains("intercept-dropped"), "{answer}");

    // Off: the engine stops pausing at once; on again, it pauses.
    w.json(&["intercept", "off"], 0);
    let reply = send_via(&proxy, post(origin, "/api/cart", "", r#"{"qty":6}"#));
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 200")
    );
    let got = String::from_utf8_lossy(&received.recv_timeout(GUARD).expect("sent")).into_owned();
    assert!(
        got.ends_with(r#"{"qty":6}"#),
        "the dropped request never arrived: {got}"
    );
    w.json(&["intercept", "on"], 0);

    // Hostile bytes a client sent are escaped in text output.
    let reply = send_via(
        &proxy,
        post(
            origin,
            "/api/x%1b",
            "X-Evil: \x1b]0;pwned\x07\x1b[2J\r\n",
            "\x1b[31mred",
        ),
    );
    let id = wait_paused(&w)["id"].as_u64().expect("id").to_string();
    for args in [
        &["intercept", "queue", "list"][..],
        &["intercept", "queue", "show", &id][..],
        &[
            "intercept",
            "queue",
            "resume",
            &id,
            "--header",
            "X-Seen: 1",
            "--dry-run",
        ][..],
    ] {
        for format in ["text", "pretty"] {
            let mut all = args.to_vec();
            all.extend(["--format", format]);
            let out = w.run(&all);
            assert_eq!(code(&out), 0, "{all:?}: {}", stderr(&out));
            inert(&format!("{all:?}"), &stdout(&out));
            inert(&format!("{all:?} stderr"), &stderr(&out));
        }
    }
    insta::assert_snapshot!(
        "intercept-queue-list-engine-text",
        w.text(
            &[
                "intercept",
                "queue",
                "list",
                "--fields",
                "direction,rule,method,status"
            ],
            0
        )
    );
    let dropped = w.json(&["intercept", "queue", "drop", &id], 0);
    assert_eq!(dropped["dropped"]["decision"], "dropped", "{dropped:#}");
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 502")
    );

    // A wait with nothing to pause runs out and says so.
    let timed = w.json(
        &["intercept", "queue", "list", "--wait", "--timeout", "1"],
        0,
    );
    assert_eq!(timed["queue"], Value::Array(Vec::new()), "{timed:#}");
    assert!(
        timed["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "wait-timed-out"),
        "{timed:#}"
    );

    // The flows record what happened.
    let flows = w.json(
        &["flows", "list", "tag:intercept-edited", "--fields", "id"],
        0,
    );
    assert_eq!(
        flows["flows"].as_array().expect("flows").len(),
        2,
        "{flows:#}"
    );
    let flows = w.json(
        &["flows", "list", "tag:intercept-dropped", "--fields", "id"],
        0,
    );
    assert_eq!(
        flows["flows"].as_array().expect("flows").len(),
        2,
        "{flows:#}"
    );

    w.stop_engine();
    let audited = w.audited();
    for command in ["intercept.queue.resume", "intercept.queue.drop"] {
        assert!(
            audited.iter().any(|c| c == command),
            "{command}: {audited:?}"
        );
    }
    w.assert_no_leftovers();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one agent session, in the order the agent runs it"
)]
fn an_agent_edits_a_paused_response_and_the_client_gets_exactly_that() {
    let w = World::new();
    let proxy = w.start();
    let (origin, received) = origin();
    let host = origin.ip().to_string();
    w.json(&["scope", "add", &host], 0);
    w.json(
        &[
            "intercept",
            "rules",
            "add",
            &format!("host:{host}"),
            "--direction",
            "response",
        ],
        0,
    );

    let reply = send_via(&proxy, get(origin, "/thing"));
    let paused = wait_paused(&w);
    assert_eq!(paused["direction"], "response", "{paused:#}");
    assert_eq!(paused["status"], 200);
    let id = paused["id"].as_u64().expect("id").to_string();
    let flow = paused["flow"].as_u64().expect("captured").to_string();
    // The request went out; the response waits.
    received.recv_timeout(GUARD).expect("the request was sent");
    assert!(
        reply.try_recv().is_err(),
        "the client got a reply while paused"
    );
    let shown = w.json(&["intercept", "queue", "show", &id], 0);
    assert_eq!(shown["held"]["response_body"], "ok", "{shown:#}");

    // An edit of the wrong direction: exit 1 with a fix, still paused.
    for flag in [&["--set", "json:a=1"][..], &["--request", "-"][..]] {
        let mut args = vec!["intercept", "queue", "resume", &id];
        args.extend_from_slice(flag);
        let wrong = w.json(&args, 1);
        assert_eq!(wrong["error"]["reason"], "wrong-direction", "{wrong:#}");
        assert_eq!(
            wrong["error"]["fix"],
            w.printed("teapot intercept queue resume <id> --response FILE"),
            "{wrong:#}"
        );
    }

    // --dry-run shows the response and leaves it paused.
    let edited =
        "HTTP/1.1 418 I'm a teapot\r\nX-Edited: yes\r\nContent-Length: 999\r\n\r\nshort and stout";
    let dry = |text: &str| {
        let mut child = w
            .command(&[
                "intercept",
                "queue",
                "resume",
                &id,
                "--response",
                "-",
                "--dry-run",
                "--json",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(text.as_bytes())
            .expect("write");
        envelope(
            &["resume --response - --dry-run"],
            &child.wait_with_output().expect("resume"),
            0,
        )
    };
    let dry = dry(edited);
    assert_eq!(dry["resumed"]["decision"], "would-send-edited", "{dry:#}");
    let would = dry["resumed"]["response"].as_str().expect("response");
    assert!(would.starts_with("HTTP/1.1 418 "), "{would}");
    assert!(would.ends_with("short and stout"), "{would}");
    assert!(
        would
            .to_ascii_lowercase()
            .contains("content-length: 15\r\n"),
        "{would}"
    );
    assert!(reply.try_recv().is_err(), "a dry run answered the client");
    let still = w.json(&["intercept", "queue", "list"], 0);
    assert_eq!(
        still["queue"][0]["id"].as_u64(),
        Some(id.parse().expect("id"))
    );

    // Send it: the client gets exactly the edited response.
    let mut child = w
        .command(&[
            "intercept",
            "queue",
            "resume",
            &id,
            "--response",
            "-",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(edited.as_bytes())
        .expect("write");
    let resumed = envelope(
        &["resume --response -"],
        &child.wait_with_output().expect("resume"),
        0,
    );
    assert_eq!(resumed["resumed"]["decision"], "edited", "{resumed:#}");
    let got = reply.recv_timeout(GUARD).expect("reply");
    assert!(got.starts_with("HTTP/1.1 418 I'm a teapot\r\n"), "{got}");
    assert!(got.contains("X-Edited: yes\r\n"), "{got}");
    assert!(
        got.to_ascii_lowercase().contains("content-length: 15\r\n"),
        "{got}"
    );
    assert!(got.ends_with("\r\n\r\nshort and stout"), "{got}");

    // The stored flow keeps both forms.
    // Capture lands a moment after the client's reply: wait for the flow.
    let began = Instant::now();
    let detail = loop {
        let detail = w.json(&["flows", "show", &flow], 0);
        if detail["flow"]["state"] != "intercepted" {
            break detail;
        }
        assert!(
            began.elapsed() < GUARD,
            "the flow never finished: {detail:#}"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    let f = &detail["flow"];
    assert_eq!(f["status"], 200, "{detail:#}");
    assert_eq!(f["response_body"], "ok", "{detail:#}");
    assert!(
        f["response_sent_head"]
            .as_str()
            .expect("sent head")
            .starts_with("HTTP/1.1 418"),
        "{detail:#}"
    );
    assert_eq!(f["response_sent_body"], "short and stout", "{detail:#}");
    let tagged = w.json(
        &["flows", "list", "tag:intercept-edited", "--fields", "id"],
        0,
    );
    assert_eq!(tagged["flows"].as_array().expect("flows").len(), 1);

    // --header and --body edit the paused response without a whole text.
    let reply = send_via(&proxy, get(origin, "/again"));
    let id = wait_paused(&w)["id"].as_u64().expect("id").to_string();
    received.recv_timeout(GUARD).expect("sent");
    let resumed = w.json(
        &[
            "intercept",
            "queue",
            "resume",
            &id,
            "--header",
            "X-Mine: 1",
            "--body",
            "changed",
        ],
        0,
    );
    assert_eq!(resumed["resumed"]["decision"], "edited", "{resumed:#}");
    let got = reply.recv_timeout(GUARD).expect("reply");
    assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got}");
    assert!(got.contains("X-Mine: 1\r\n"), "{got}");
    assert!(
        got.to_ascii_lowercase().contains("content-length: 7\r\n"),
        "{got}"
    );
    assert!(got.ends_with("\r\n\r\nchanged"), "{got}");

    // A paused request refuses --response, with a fix.
    w.json(&["intercept", "rules", "remove", "intercept-1"], 0);
    w.json(
        &[
            "intercept",
            "rules",
            "add",
            &format!("host:{host}"),
            "--direction",
            "request",
        ],
        0,
    );
    let reply = send_via(&proxy, get(origin, "/req"));
    let paused = wait_paused(&w);
    assert_eq!(paused["direction"], "request", "{paused:#}");
    let id = paused["id"].as_u64().expect("id").to_string();
    let wrong = w.json(&["intercept", "queue", "resume", &id, "--response", "-"], 1);
    assert_eq!(wrong["error"]["reason"], "wrong-direction", "{wrong:#}");
    assert_eq!(
        wrong["error"]["fix"],
        w.printed("teapot intercept queue resume <id> --request FILE"),
        "{wrong:#}"
    );
    w.json(&["intercept", "queue", "drop", &id], 0);
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 502")
    );

    w.stop_engine();
    w.assert_no_leftovers();
}

// ------------------------------------------------- shutdown with paused flows

/// How the engine is told to stop.
#[derive(Clone, Copy)]
enum Stop {
    /// `teapot proxy stop`.
    Command,
    /// SIGTERM to the detached engine's process.
    Sigterm,
}

/// Starts a detached engine; its listener and process id.
fn start_with_pid(w: &World) -> (String, u32) {
    let value = w.json(
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        0,
    );
    let engine = &value["proxy"]["engine"];
    (
        engine["listener"].as_str().expect("listener").to_owned(),
        u32::try_from(engine["pid"].as_u64().expect("pid")).expect("pid fits"),
    )
}

/// Stops the engine as `how` says and waits until it is gone.
fn stop_engine_by(w: &World, how: Stop, pid: u32) {
    match how {
        Stop::Command => w.stop_engine(),
        Stop::Sigterm => {
            let status = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .expect("kill");
            assert!(status.success(), "kill -TERM {pid}");
        }
    }
    let began = Instant::now();
    while Path::new(&format!("/proc/{pid}")).exists() {
        assert!(began.elapsed() < GUARD, "engine {pid} did not stop");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The stored flow, read after the engine is gone.
fn stored_flow(w: &World, flow: &str) -> Value {
    w.json(&["flows", "show", flow], 0)["flow"].clone()
}

/// bn-1rux: a request paused when the engine stops gets `502 teapot stopped;
/// nothing was sent`, the origin sees nothing, the flow is stored with that
/// outcome and the project verifies.
fn a_paused_request_is_answered_when_the_engine_stops(how: Stop) {
    let w = World::new();
    let (proxy, pid) = start_with_pid(&w);
    let (origin, received) = origin();
    let host = origin.ip().to_string();
    w.json(&["scope", "add", &host], 0);
    w.json(&["intercept", "rules", "add", &format!("host:{host}")], 0);

    let reply = send_via(&proxy, get(origin, "/held"));
    let paused = wait_paused(&w);
    assert_eq!(paused["direction"], "request", "{paused:#}");
    let flow = paused["flow"].as_u64().expect("captured").to_string();
    assert!(reply.try_recv().is_err(), "answered while paused");

    stop_engine_by(&w, how, pid);

    let got = reply.recv_timeout(GUARD).expect("the client was answered");
    assert!(got.starts_with("HTTP/1.1 502 "), "{got:?}");
    assert!(got.contains("teapot stopped; nothing was sent"), "{got:?}");
    assert!(
        received.try_recv().is_err(),
        "the paused request reached the origin"
    );

    let f = stored_flow(&w, &flow);
    assert_eq!(f["state"], "error", "{f:#}");
    assert!(
        f["error"]
            .as_str()
            .is_some_and(|e| e.contains("teapot stopped; nothing was sent")),
        "{f:#}"
    );
    let tagged = w.json(
        &["flows", "list", "tag:intercept-stopped", "--fields", "id"],
        0,
    );
    assert_eq!(tagged["flows"].as_array().expect("flows").len(), 1);
    let verified = w.json(&["projects", "verify"], 0);
    assert_eq!(verified["verify"]["clean"], true, "{verified:#}");
    w.assert_no_leftovers();
}

#[test]
fn proxy_stop_answers_a_paused_request_with_502() {
    a_paused_request_is_answered_when_the_engine_stops(Stop::Command);
}

#[test]
fn sigterm_answers_a_paused_request_with_502() {
    a_paused_request_is_answered_when_the_engine_stops(Stop::Sigterm);
}

/// bn-1rux: a paused response (the origin already answered) is forwarded
/// unchanged when the engine stops.
fn a_paused_response_is_forwarded_when_the_engine_stops(how: Stop) {
    let w = World::new();
    let (proxy, pid) = start_with_pid(&w);
    let (origin, received) = origin();
    let host = origin.ip().to_string();
    w.json(&["scope", "add", &host], 0);
    w.json(
        &[
            "intercept",
            "rules",
            "add",
            &format!("host:{host}"),
            "--direction",
            "response",
        ],
        0,
    );
    let reply = send_via(&proxy, get(origin, "/held"));
    let paused = wait_paused(&w);
    assert_eq!(paused["direction"], "response", "{paused:#}");
    let flow = paused["flow"].as_u64().expect("captured").to_string();
    received.recv_timeout(GUARD).expect("the request was sent");
    assert!(reply.try_recv().is_err(), "answered while paused");

    stop_engine_by(&w, how, pid);

    let got = reply.recv_timeout(GUARD).expect("the client was answered");
    assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got:?}");
    assert!(got.ends_with("\r\n\r\nok"), "{got:?}");
    let f = stored_flow(&w, &flow);
    assert_eq!(f["status"], 200, "{f:#}");
    assert_ne!(f["state"], "intercepted", "{f:#}");
    assert_eq!(f["response_body"], "ok", "{f:#}");
    let verified = w.json(&["projects", "verify"], 0);
    assert_eq!(verified["verify"]["clean"], true, "{verified:#}");
    w.assert_no_leftovers();
}

#[test]
fn proxy_stop_forwards_a_paused_response_unchanged() {
    a_paused_response_is_forwarded_when_the_engine_stops(Stop::Command);
}

#[test]
fn sigterm_forwards_a_paused_response_unchanged() {
    a_paused_response_is_forwarded_when_the_engine_stops(Stop::Sigterm);
}
