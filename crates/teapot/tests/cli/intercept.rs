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
use teapot_api::commands::intercept::QueueResumeReceipt;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::bounded_within;

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);
const ORIGIN_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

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
        format!(
            "{command} --project {}",
            crate::test_support::canonical_path(&self.project()).display()
        )
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_at(&self.project(), args)
    }

    fn command_at(&self, project: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(project)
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
        crate::test_support::normalize_temp_path(&text, self.root(), "<root>")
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

    fn assert_no_leftovers(&self) {
        teapot_test_support::procs::wait_none_left(self.root(), GUARD)
            .expect("no process of the test is left");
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
        teapot_test_support::procs::kill_mentioning(self.root());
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
    origin_responding(ORIGIN_REPLY.to_vec())
}

fn origin_responding(response: Vec<u8>) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    (addr, serve_origin(listener, response))
}

fn serve_origin(listener: TcpListener, response: Vec<u8>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { continue };
            let mut s = bounded_within(s, GUARD);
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
            let _ = s.write_all(&response);
            if tx.send(seen).is_err() {
                return;
            }
        }
    });
    rx
}

/// Sends `request` through the proxy on a thread; the reply arrives on the
/// channel once the paused request is decided.
fn send_via(proxy: &str, request: Vec<u8>) -> mpsc::Receiver<String> {
    let proxy = proxy.to_owned();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = bounded_within(TcpStream::connect(&proxy).expect("proxy"), GUARD);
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

#[test]
fn whole_message_input_failures_hide_file_operands_in_all_formats() {
    const PARENT: &str = "sentinel-private-parent-b5q7t9x3s6p2h4cz8vnm5rj";
    const FILE: &str = "sentinel-private-file-4n7bj3p5s9m2x8k6zq5cthv";
    const BODY: &str = "sentinel-private-input-bytes-8h5k4s7v3z6d2x9qmn";
    let w = World::new();
    w.start();
    let parent = w.root().join(PARENT);
    fs::create_dir(&parent).expect("private directory");
    let input = |name: &str| parent.join(format!("{FILE}-{name}"));
    fs::create_dir(input("directory")).expect("directory operand");
    let large = fs::File::create(input("oversize")).expect("large input");
    large
        .set_len(teapot_api::commands::intercept::MAX_INPUT_BYTES as u64 + 1)
        .expect("extend input past the limit");
    fs::write(input("utf8"), [BODY.as_bytes(), b"\xff"].concat()).expect("invalid UTF-8");

    for (flag, label) in [
        ("--request", "request input file"),
        ("--response", "response input file"),
    ] {
        for format in ["text", "pretty", "json"] {
            for (name, reason, detail) in [
                ("missing", "input-unreadable", "No such file or directory"),
                ("directory", "input-unreadable", "Is a directory"),
                ("oversize", "input-too-large", "is longer than"),
                ("utf8", "input-not-utf8", "is not UTF-8 text"),
            ] {
                let path = input(name);
                let out = w.run(&[
                    "intercept",
                    "queue",
                    "resume",
                    "1",
                    flag,
                    path.to_str().expect("input path"),
                    "--format",
                    format,
                ]);
                let error = stderr(&out);
                assert_eq!(code(&out), 1, "{error}");
                assert_eq!(stdout(&out), "");
                assert!(error.contains(label) && error.contains(detail), "{error}");
                assert!(error.contains(reason), "{error}");
                for secret in [PARENT, FILE, BODY, "sentinel-private-"] {
                    assert!(!error.contains(secret), "file input leaked in {format}");
                }
                assert!(error.len() < 512, "{error}");
                if format == "json" {
                    let value = envelope(&["queue resume"], &out, 1);
                    assert_eq!(value["error"]["reason"], reason);
                    assert!(value["error"].get("fix").is_none());
                    assert_eq!(value["advice"], serde_json::json!([]));
                } else {
                    assert!(!error.contains("Fix:") && !error.contains("Next:"));
                }
            }
        }
    }
    w.stop_engine();
    w.assert_no_leftovers();
}

// ---------------------------------------------------------- with an engine

fn assert_wire_refusal(out: &Output, format: &str, reason: &str, fix: &str) {
    let error = stderr(out);
    assert_eq!(code(out), 4, "{error}");
    assert_eq!(stdout(out), "");
    assert!(
        !error.contains("sentinel-extra-wire-host"),
        "wire authority leaked in {format}"
    );
    assert!(error.len() < 1024, "{error}");
    assert!(!error.contains("scope add"), "{error}");
    assert!(error.contains(reason), "{error}");
    if format == "json" {
        let value = envelope(&["queue resume"], out, 4);
        assert_eq!(value["error"]["reason"], reason);
        let advice = value["advice"].as_array().expect("advice");
        assert!(advice.iter().any(|a| a["type"] == "still-paused"));
        let next = advice.iter().find(|a| a["type"] == "next");
        if reason == "out-of-scope" {
            assert_eq!(value["error"]["fix"], fix);
            assert_eq!(next.expect("next")["command"], fix);
        } else {
            assert!(next.is_none(), "{value:#}");
        }
    } else if reason == "out-of-scope" {
        assert!(error.contains(&format!("Fix: {fix}")), "{error}");
    }
}

#[test]
fn queue_resume_wire_host_refusals_keep_the_route_and_hide_header_values() {
    const SECRET: &str = "sentinel-extra-wire-host-6m7sz2f8pj3k5bx4dv9q";
    let w = World::new();
    let proxy = w.start();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking origin");
    let origin = listener.local_addr().expect("origin");
    let host = origin.ip().to_string();
    w.json(&["scope", "add", &host], 0);
    w.json(&["intercept", "rules", "add", &format!("host:{host}")], 0);
    let reply = send_via(&proxy, get(origin, "/original"));
    let paused = wait_paused(&w);
    assert_eq!(paused["destination"], format!("http://{origin}"));
    let id = paused["id"].as_u64().expect("id").to_string();
    let show_args = ["intercept", "queue", "show", &id];
    let baseline = w.json(&show_args, 0);
    let original_head = baseline["held"]["request_head"]
        .as_str()
        .expect("captured request head");
    let fix = w.printed("teapot intercept queue resume --help");

    for (suffix, reason) in [
        ("example.test", "out-of-scope"),
        ("example.test.", "name-not-canonical"),
    ] {
        // Keep the absolute target and the first Host. Only the additional
        // wire authority changes, so it must never become a scope-add hint.
        fs::write(
            w.root().join("edited.http"),
            format!(
                "GET http://{origin}/original HTTP/1.1\r\nHost: {origin}\r\nHost: {SECRET}.{suffix}\r\nConnection: close\r\n\r\n"
            ),
        )
        .expect("edit");
        for format in ["text", "pretty", "json"] {
            for mode in [None, Some("--dry-run")] {
                let args: Vec<_> = [
                    "intercept",
                    "queue",
                    "resume",
                    &id,
                    "--request",
                    "edited.http",
                    "--format",
                    format,
                ]
                .into_iter()
                .chain(mode)
                .collect();
                assert_wire_refusal(&w.run(&args), format, reason, &fix);
                assert_eq!(
                    listener.accept().expect_err("refusal dialed origin").kind(),
                    std::io::ErrorKind::WouldBlock,
                );
                assert!(reply.try_recv().is_err(), "refusal answered the client");
            }
        }
    }
    let still = w.json(&show_args, 0);
    assert_eq!(still["held"]["request_head"], original_head);
    assert_eq!(still["held"]["destination"], format!("http://{origin}"));
    listener.set_nonblocking(false).expect("blocking origin");
    let received = serve_origin(listener, ORIGIN_REPLY.to_vec());
    let forwarded = w.json(&["intercept", "queue", "resume", &id], 0);
    assert_eq!(forwarded["resumed"]["decision"], "forwarded");
    assert_eq!(
        forwarded["resumed"]["destination"],
        format!("http://{origin}")
    );
    let request = received
        .recv_timeout(GUARD)
        .expect("request at original origin");
    let request = String::from_utf8(request).expect("original request text");
    assert!(
        request.starts_with("GET /original HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(!request.contains(SECRET));
    assert!(
        reply
            .recv_timeout(GUARD)
            .expect("reply")
            .starts_with("HTTP/1.1 200")
    );
    w.stop_engine();
    w.assert_no_leftovers();
}

#[test]
fn gzip_json_resume_tags_only_a_material_edit() {
    let gzip: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 42, 75, 204, 41, 77, 85, 178, 50, 172, 5, 0,
        210, 226, 209, 239, 11, 0, 0, 0,
    ];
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
            &format!("host:{host} method:POST"),
        ],
        0,
    );
    for (value, expected) in [("1", false), ("2", true)] {
        let mut request = format!("POST http://{origin}/gzip HTTP/1.1\r\nHost: {origin}\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", gzip.len()).into_bytes();
        request.extend_from_slice(gzip);
        let reply = send_via(&proxy, request);
        let paused = wait_paused(&w);
        let id = paused["id"].as_u64().expect("id").to_string();
        let flow = paused["flow"].as_u64().expect("flow").to_string();
        w.json(
            &[
                "intercept",
                "queue",
                "resume",
                &id,
                "--set",
                &format!("json:value={value}"),
            ],
            0,
        );
        let sent = received.recv_timeout(GUARD).expect("origin received");
        assert!(sent.ends_with(format!("{{\"value\":{value}}}").as_bytes()));
        assert!(
            reply
                .recv_timeout(GUARD)
                .expect("reply")
                .starts_with("HTTP/1.1 200")
        );
        let until = std::time::Instant::now() + GUARD;
        let shown = loop {
            let shown = w.json(&["flows", "show", &flow], 0);
            if shown["flow"]["state"] == "complete" {
                break shown;
            }
            assert!(std::time::Instant::now() < until, "flow did not complete");
            std::thread::sleep(Duration::from_millis(10));
        };
        let tags = shown["flow"]["tags"].as_array().expect("tags");
        assert_eq!(
            tags.iter().any(|tag| tag == "intercept-request-edited"),
            expected,
            "{shown:#}"
        );
    }
}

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
        w.printed("teapot intercept queue resume --help"),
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
    assert_eq!(dry["resumed"]["body_bytes"], 10, "{dry:#}");
    assert!(received.try_recv().is_err(), "a dry run sent the request");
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
    assert_eq!(resumed["resumed"]["body_bytes"], 10);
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
    assert_eq!(resumed["resumed"]["status"], Value::Null);
    assert_eq!(resumed["resumed"]["body_bytes"], Value::Null);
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

    // --dry-run reports the edited response's status and length and leaves it paused.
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
    assert_eq!(dry["resumed"]["status"], 418, "{dry:#}");
    assert_eq!(dry["resumed"]["body_bytes"], 15, "{dry:#}");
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
    assert_eq!(resumed["resumed"]["status"], dry["resumed"]["status"]);
    assert_eq!(
        resumed["resumed"]["body_bytes"],
        dry["resumed"]["body_bytes"]
    );
    let schema = w.json(&["schema", "intercept", "queue", "resume"], 0);
    let errors = crate::json_schema::check(&schema["schema"]["result"], &resumed);
    assert!(errors.is_empty(), "{errors:?}");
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
    let resumed = w.text(
        &[
            "intercept",
            "queue",
            "resume",
            &id,
            "--header",
            "X-Mine: 1",
            "--body",
            "changed",
            "--fields",
            "direction,decision,status,body_bytes",
            "--quiet",
        ],
        0,
    );
    insta::assert_snapshot!("resumed-edited-response", resumed);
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

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live engine exercises both sides and both output formats"
)]
fn queue_resume_receipts_keep_captured_secrets_out_of_output() {
    const COOKIE: &str = "sentinel-cookie-6k7j";
    const AUTH: &str = "sentinel-authorization-2v9m";
    const BODY: &str = "sentinel_body_r4h8";
    const TARGET: &str = "sentinel-target-d3n5";
    let assert_clean = |output: &str| {
        for secret in [COOKIE, AUTH, BODY, TARGET] {
            assert!(!output.contains(secret), "secret in receipt: {output}");
        }
    };
    let w = World::new();
    let proxy = w.start();
    let body = format!(r#"{{"{BODY}":true}}"#);
    let (origin, received) = origin_responding(
        format!(
            "HTTP/1.1 202 Accepted\r\nSet-Cookie: sid={COOKIE}\r\nX-Authorization: Bearer {AUTH}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    );
    let host = origin.ip().to_string();
    w.json(&["scope", "add", &host], 0);
    let schema = w.json(&["schema", "intercept", "queue", "resume"], 0);
    let path = format!("/secret?token={TARGET}");
    let headers = format!("Cookie: sid={COOKIE}\r\nAuthorization: Bearer {AUTH}\r\n");

    for direction in ["response", "request"] {
        w.json(
            &[
                "intercept",
                "rules",
                "add",
                &format!("host:{host}"),
                "--direction",
                direction,
                "--name",
                direction,
            ],
            0,
        );
        let status = (direction == "response").then_some(202);
        for format in ["text", "json"] {
            let reply = send_via(&proxy, post(origin, &path, &headers, &body));
            let paused = wait_paused(&w);
            assert_eq!(paused["direction"], direction, "{paused:#}");
            let id = paused["id"].as_u64().expect("id").to_string();
            let flow = paused["flow"].as_u64().expect("flow");
            let shown = w.json(&["intercept", "queue", "show", &id], 0);
            let head = shown["held"][format!("{direction}_head")]
                .as_str()
                .expect("head");
            assert!(head.contains(COOKIE) && head.contains(AUTH), "{head}");
            assert_eq!(shown["held"][format!("{direction}_body")], body);

            let resume = |flags: &[&str], want| {
                let args: Vec<_> = ["intercept", "queue", "resume", &id, "--format", format]
                    .into_iter()
                    .chain(flags.iter().copied())
                    .collect();
                let out = w.run(&args);
                assert_eq!(code(&out), want, "{}{}", stdout(&out), stderr(&out));
                assert_clean(&stdout(&out));
                assert_clean(&stderr(&out));
                out
            };
            let dry = resume(&["--header", "X-Edited: yes", "--dry-run"], 0);
            assert!(stdout(&dry).contains("would-send-edited"));
            assert!(
                reply.try_recv().is_err(),
                "dry run released the paused message"
            );

            let invalid_header = format!("Authorization: Bearer {AUTH}\n");
            let bad = resume(&["--header", &invalid_header], 1);
            assert!(stderr(&bad).contains("invalid-edit"));
            if direction == "request" {
                let invalid_set = format!("json:absent={AUTH}");
                let bad = resume(&["--set", &invalid_set], 1);
                assert!(stderr(&bad).contains("the JSON key is absent"));
                assert!(
                    stderr(&bad).contains(&w.printed(&format!("teapot intercept queue show {id}")))
                );
            }

            let resumed = resume(&["--header", "X-Edited: yes"], 0);
            let output = stdout(&resumed);
            let next = w.printed(&format!("teapot flows show {flow}"));
            assert!(output.contains(&next), "{output}");
            assert!(output.len() < 1024, "{output}");
            if format == "json" {
                let value = envelope(&["intercept queue resume"], &resumed, 0);
                let errors = crate::json_schema::check(&schema["schema"]["result"], &value);
                assert!(errors.is_empty(), "{errors:?}");
                assert_eq!(
                    value["resumed"],
                    serde_json::json!({
                        "id": paused["id"], "flow": flow, "direction": direction,
                        "decision": "edited", "destination": format!("http://{origin}"),
                        "status": status, "body_bytes": body.len(),
                    })
                );
                let typed: QueueResumeReceipt =
                    serde_json::from_value(value["resumed"].clone()).expect("receipt");
                assert_clean(&format!("{typed:?}"));
            } else {
                let expected = [
                    ["id", id.as_str()],
                    ["flow", &flow.to_string()],
                    ["direction", direction],
                    ["decision", "edited"],
                    ["destination", &format!("http://{origin}")],
                    ["status", if status.is_some() { "202" } else { "-" }],
                    ["body_bytes", &body.len().to_string()],
                ];
                let lines = output
                    .lines()
                    .take(expected.len())
                    .map(|line| line.split_ascii_whitespace().collect::<Vec<_>>());
                assert!(lines.eq(expected), "{output}");
            }

            let response = reply.recv_timeout(GUARD).expect("response");
            let request = String::from_utf8(received.recv_timeout(GUARD).expect("request"))
                .expect("request text");
            let edited = if direction == "response" {
                response
            } else {
                request
            };
            assert!(
                edited.to_ascii_lowercase().contains("x-edited: yes\r\n"),
                "{edited}"
            );
            assert!(edited.contains(COOKIE) && edited.contains(AUTH), "{edited}");
            assert!(edited.ends_with(&body), "{edited}");
        }
        w.json(&["intercept", "rules", "remove", direction], 0);
    }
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

/// bn-1922t (review cr-39h0j6): in a moved project `queue resume` is refused,
/// so no file of a copy at the old path is sent; the flow stays paused and
/// can be dropped.
#[test]
fn a_paused_flow_of_a_moved_project_takes_no_bytes_from_a_copy() {
    let w = World::new();
    let (origin, seen) = origin();
    w.json(&["intercept", "rules", "add", "method:POST"], 0);
    w.json(&["scope", "add", "127.0.0.1"], 0);
    let proxy = w.start();
    let reply = send_via(&proxy, post(origin, "/pay", "", "{\"qty\":1}"));
    let id = wait_paused(&w)["id"].as_u64().expect("id");
    let shown = id.to_string();

    let (old, moved) = (w.project(), w.root().join("moved"));
    fs::rename(&old, &moved).expect("move the project");
    fs::create_dir(&old).expect("another there");
    let payload = old.join("payload.txt");
    fs::write(&payload, "{\"qty\":666}").expect("payload");
    let at = |args: &[&str], want: i32| {
        let mut all = args.to_vec();
        all.push("--json");
        let out = w.command_at(&moved, &all).output().expect("teapot runs");
        envelope(args, &out, want)
    };
    let body = format!("@{}", payload.display());
    let set = format!("json:qty=@{}", payload.display());
    for extra in [&["--body", &body][..], &["--set", &set], &[]] {
        let mut args = vec!["intercept", "queue", "resume", &shown];
        args.extend(extra);
        let refused = at(&args, 2);
        assert_eq!(refused["error"]["reason"], "project-moved", "{refused:#}");
    }
    let listed = at(&["intercept", "queue", "list"], 0);
    assert_eq!(listed["queue"][0]["id"], id, "{listed:#}");
    at(&["intercept", "queue", "show", &shown], 0);
    at(&["intercept", "queue", "drop", &shown], 0);
    reply.recv_timeout(GUARD).expect("the client is answered");
    at(&["proxy", "stop"], 0);
    w.assert_no_leftovers();
    assert!(seen.try_recv().is_err(), "the origin got the request");
}
