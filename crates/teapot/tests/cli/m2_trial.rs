//! The M2 agent trial, session B, as a test (bn-3akz): the commands a fresh
//! agent ran from `--help` alone, and the places where the CLI misled it.
//!
//! The built binary, a real engine on loopback (`proxy start --detach`), a
//! private HOME and XDG directories, a pass with a `requests` ceiling of 20
//! that lists this test's origin on 127.0.0.1 and a counter on 127.0.0.2
//! (as the trial's pass did), and a scope of 127.0.0.1 alone. The counter
//! accepts connections and counts them: an out-of-scope edit must never
//! reach it.
//!
//! What it holds the CLI to:
//!
//! - **The pass ledger** (finding 1): after one sent replay, a content edit
//!   of an intercepted request and several refused sends, `pass show` says
//!   `spent 1` and `left 19`; after the engine stops the unit it drew in its
//!   block and never used is `unused`, not `spent`, and the next engine
//!   starts with it in hand (bn-isq4). A refused request never costs a
//!   unit. Over start/stop cycles every unit of the ceiling is usable, and
//!   an engine killed after taking the note loses its units, never reuses
//!   them.
//! - The intercept-resume scope refusal is in `health.gate.refusals`.
//! - `flows show` text shows the body the server received (finding 2).
//! - `intercept queue resume --json` confirms the edit (finding 4)
//!   and `queue show`'s next step runs as printed (finding 6).
//! - Out-of-scope refusals say the fix widens the scope (finding 8; the
//!   wording of the rest is bn-19hu's).
//! - `flows show` suggests the redacted export (finding 7).
//! - A flow the client has its answer for is in `flows list` at once
//!   (finding 9), and the first complete flow can be picked (finding 11).
//! - `proxy status --json` has `health` on every call (finding 10).
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Loopback only. The engine stops through `Drop`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::guide::split_command_line;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

struct World {
    tmp: tempfile::TempDir,
    /// The origin the pass and the scope allow.
    origin: SocketAddr,
    /// The counter on 127.0.0.2, which the pass lists and the scope does
    /// not.
    other: SocketAddr,
    /// Connections the counter accepted.
    reached: Arc<AtomicU64>,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let reached = Arc::new(AtomicU64::new(0));
        let world = Self {
            tmp,
            origin: origin(),
            other: counter(Arc::clone(&reached)),
            reached,
        };
        world.write_pass();
        world.start();
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn pass(&self) -> std::path::PathBuf {
        self.root().join("engagement.pass.toml")
    }

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-m2-trial\"\nname = \"teapot m2 trial tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-3akz\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n\n\
             [[destination]]\nlabel = \"other\"\naddress = \"127.0.0.2\"\nprotocol = \"tcp\"\nports = {}\n\n\
             [ceilings]\nrequests = 20\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.origin.port(),
            self.other.port(),
        );
        fs::write(self.pass(), text).expect("pass");
        fs::set_permissions(self.pass(), fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn start(&self) {
        let pass = self.pass().to_string_lossy().into_owned();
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

    fn stop(&self) {
        let (exit, value) = self.json(&["proxy", "stop", "--timeout", "30"]);
        assert_eq!(exit, 0, "{value:#}");
        assert_eq!(value["proxy"]["stopped"], true, "{value:#}");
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

    /// `args --json`: the exit code and the envelope (stdout on success,
    /// stderr otherwise).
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
        let value = serde_json::from_str(last)
            .unwrap_or_else(|e| panic!("{all:?}: not JSON ({e}): {text}"));
        (code(&out), value)
    }

    /// `args` in text: the exit code, stdout and stderr.
    fn text(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.run(args);
        (code(&out), stdout(&out), stderr(&out))
    }

    fn proxy(&self) -> String {
        let (exit, status) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        status["proxy"]["engine"]["listener"]
            .as_str()
            .expect("listener")
            .to_owned()
    }

    /// The `requests` ceiling as `pass show --json` reports it.
    fn ceiling(&self) -> Value {
        let (exit, value) = self.json(&["pass", "show"]);
        assert_eq!(exit, 0, "{value:#}");
        value["pass"]["ceilings"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["counter"] == "requests"))
            .cloned()
            .unwrap_or_else(|| panic!("no requests ceiling: {value:#}"))
    }

    /// The ledger's `requests` tally, read from outside.
    fn ledger(&self) -> u64 {
        let text =
            fs::read_to_string(self.root().join("engagement.pass.toml.ledger")).unwrap_or_default();
        text.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|e| e["counter"] == "requests")
            .filter_map(|e| e["n"].as_u64())
            .sum()
    }

    /// The health snapshot; asserts it is there.
    fn health(&self) -> Value {
        let (exit, status) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        assert_eq!(status["proxy"]["running"], true, "{status:#}");
        let health = status["proxy"]["health"].clone();
        assert!(health.is_object(), "no health: {status:#}");
        health
    }

    /// The ID of the newest flow.
    fn newest(&self) -> Option<u64> {
        let (exit, listed) = self.json(&["flows", "list", "--limit", "1"]);
        assert_eq!(exit, 0, "{listed:#}");
        listed["flows"][0]["id"].as_u64()
    }

    /// `queue list --wait`: the first paused flow's queue ID and flow ID.
    fn wait_paused(&self) -> (String, u64) {
        let (exit, listed) =
            self.json(&["intercept", "queue", "list", "--wait", "--timeout", "45"]);
        assert_eq!(exit, 0, "{listed:#}");
        let row = &listed["queue"][0];
        (
            row["id"]
                .as_u64()
                .unwrap_or_else(|| panic!("nothing paused: {listed:#}"))
                .to_string(),
            row["flow"].as_u64().expect("a flow"),
        )
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// An HTTP origin on 127.0.0.1 that answers `200 {"ok":true}` to every
/// request it reads whole.
fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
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
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let body = br#"{"ok":true}"#;
                let mut reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                reply.extend_from_slice(body);
                let _ = s.write_all(&reply);
            });
        }
    });
    addr
}

/// A listener on 127.0.0.2 that counts the connections it accepts and
/// closes them.
fn counter(reached: Arc<AtomicU64>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.2:0").expect("bind 127.0.0.2");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stream.is_ok() {
                reached.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    addr
}

/// Sends `request` through the proxy on a thread; the reply arrives on the
/// channel.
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

fn post(origin: SocketAddr, body: &str) -> Vec<u8> {
    format!(
        "POST http://{origin}/v1/orders HTTP/1.1\r\nHost: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The argument vector of a `Next:` command line, without `teapot`.
fn next_args(value: &Value) -> Vec<String> {
    let next = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "next"))
        .and_then(|a| a["command"].as_str())
        .unwrap_or_else(|| panic!("no next step: {value:#}"));
    split_command_line(next).into_iter().skip(1).collect()
}

/// A printed command's arguments as [`World::json`] takes them: without the
/// `--project` it carries (bn-20av), which the world adds itself.
fn refs(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if word == "--project" {
            words.next();
        } else {
            out.push(word.as_str());
        }
    }
    out
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one session, in the order the trial ran it: the ledger depends on every step before it"
)]
fn the_trial_session_reads_true_and_a_refused_request_costs_no_unit() {
    let w = World::new();
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let proxy = w.proxy();
    let ceiling = w.ceiling();
    assert_eq!(
        (&ceiling["spent"], &ceiling["left"], &ceiling["unused"]),
        (&Value::from(0), &Value::from(20), &Value::from(0)),
        "{ceiling:#}"
    );

    // Task 3: a flow with no response first (the pass refuses a port it does
    // not list), then the order. The order is listed as soon as the client
    // has its answer (finding 9).
    let closed = TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead = closed.local_addr().expect("addr");
    drop(closed);
    let reply = send_via(&proxy, post(dead, "{}"))
        .recv_timeout(GUARD)
        .expect("reply");
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let reply = send_via(
        &proxy,
        post(w.origin, r#"{"items":[{"sku":"tea","qty":1}]}"#),
    )
    .recv_timeout(GUARD)
    .expect("reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let order = w.newest().expect("a flow");
    let (exit, listed) = w.json(&["flows", "list", "--limit", "5"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert_eq!(
        listed["flows"].as_array().map(Vec::len),
        Some(2),
        "both flows are listed at once: {listed:#}"
    );
    // The first complete flow, as `flows list --help` shows it (finding 11).
    let (exit, first) = w.json(&[
        "flows",
        "list",
        "state:complete",
        "--order",
        "oldest",
        "--limit",
        "1",
    ]);
    assert_eq!(exit, 0, "{first:#}");
    assert_eq!(first["flows"][0]["id"].as_u64(), Some(order), "{first:#}");
    let order = order.to_string();
    // `flows show` leads to the redacted export (finding 7).
    let (exit, shown) = w.json(&["flows", "show", &order]);
    assert_eq!(exit, 0, "{shown:#}");
    let next = next_args(&shown);
    // bn-20av: the working directory does not lead to the project, so the
    // printed command names it.
    let project = crate::test_support::canonical_path(&w.root().join("p"))
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        next,
        [
            "flows",
            "export",
            &order,
            "--as",
            "har",
            "--project",
            &project
        ],
        "{shown:#}"
    );
    let (exit, exported) = w.json(&refs(&next));
    assert_eq!(exit, 0, "{exported:#}");
    assert_eq!(exported["export"]["redacted"], true, "{exported:#}");

    // Task 4: intercept an order, edit its quantity, resume.
    let (exit, value) = w.json(&[
        "intercept",
        "rules",
        "add",
        &format!("host:127.0.0.1 port:{} method:POST", w.origin.port()),
        "--name",
        "orders",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["intercept", "on"]);
    assert_eq!(exit, 0, "{value:#}");
    let client = send_via(
        &proxy,
        post(w.origin, r#"{"items":[{"sku":"tea","qty":2}]}"#),
    );
    let (queued, paused_flow) = w.wait_paused();
    // bn-3o32: `queue show`'s next step repeats a value of the paused body
    // (finding 6), which a `--set` records as a reference: the line is shown
    // with the note and no command, and the dry run is typed by hand.
    let (exit, detail) = w.json(&["intercept", "queue", "show", &queued]);
    assert_eq!(exit, 0, "{detail:#}");
    let next = detail["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "next"))
        .unwrap_or_else(|| panic!("no next step: {detail:#}"));
    assert!(next["command"].is_null(), "{next:#}");
    let message = next["message"].as_str().expect("a message");
    assert!(
        message.contains("--dry-run")
            && message.contains("[REDACTED]")
            && message.contains("redacted in that command")
            && !message.contains("qty=2"),
        "{next:#}"
    );
    let (exit, tried) = w.json(&[
        "intercept",
        "queue",
        "resume",
        &queued,
        "--set",
        "json:items[0].qty=-1",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "the dry run: {tried:#}");
    assert_eq!(
        tried["resumed"]["decision"], "would-send-edited",
        "{tried:#}"
    );
    // The resume identifies the flow and confirms the edited body length (finding 4).
    let (exit, resumed) = w.json(&[
        "intercept",
        "queue",
        "resume",
        &queued,
        "--set",
        "json:items[0].qty=-1",
    ]);
    assert_eq!(exit, 0, "{resumed:#}");
    assert_eq!(resumed["resumed"]["decision"], "edited", "{resumed:#}");
    assert_eq!(resumed["resumed"]["flow"], paused_flow, "{resumed:#}");
    assert_eq!(
        resumed["resumed"]["body_bytes"],
        r#"{"items":[{"sku":"tea","qty":-1}]}"#.len(),
        "{resumed:#}"
    );
    let reply = client.recv_timeout(GUARD).expect("reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    // The text view shows the captured physical upstream body (finding 2).
    let paused_flow = paused_flow.to_string();
    let (exit, text, _) = w.text(&["flows", "show", &paused_flow, "--part", "request"]);
    assert_eq!(exit, 0, "{text}");
    let sent_at = text
        .find("request_sent_body")
        .unwrap_or_else(|| panic!("{text}"));
    assert!(text[sent_at..].contains(r#""qty":-1"#), "{text}");
    assert!(
        text.contains("request-changed") || text.contains("physical upstream"),
        "{text}"
    );
    let (exit, value) = w.json(&["intercept", "off"]);
    assert_eq!(exit, 0, "{value:#}");

    // A refused send before any unit is drawn: hallpass's ledger is not
    // touched (a refusal never reserves, so it cannot draw a block either).
    let url = format!("http://{}/v1/orders", w.other);
    let (exit, refused) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(w.ledger(), 0, "a refusal drew nothing");
    let requests = &w.health()["requests"];
    assert_eq!(
        (&requests["drawn"], &requests["spent"], &requests["left"]),
        (&Value::from(0), &Value::from(0), &Value::from(20)),
        "{requests:#}"
    );

    // Task 5: one replay with an edit: the one unit of the session.
    let (exit, replayed) = w.json(&["flows", "replay", &order, "--set", "json:items[0].qty=-1"]);
    assert_eq!(exit, 0, "{replayed:#}");

    // Task 6: out-of-scope edits, all refused (exit 4), none reaching the
    // counter.
    let other_host = format!("Host: {}", w.other);
    let (exit, refused) = w.json(&["flows", "replay", &order, "--header", &other_host]);
    assert_eq!(exit, 4, "{refused:#}");
    let whole = w.root().join("oos.http");
    fs::write(
        &whole,
        format!(
            "POST /v1/orders HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
            w.other
        ),
    )
    .expect("request file");
    let request_arg = whole.display().to_string();
    let (exit, refused) = w.json(&["flows", "replay", &order, "--request", &request_arg]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "out-of-scope", "{refused:#}");
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("right only if 127.0.0.2 belongs to the engagement"),
        "{message}"
    );
    let (exit, refused) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 4, "{refused:#}");
    let (exit, value) = w.json(&["intercept", "on"]);
    assert_eq!(exit, 0, "{value:#}");
    let client = send_via(
        &proxy,
        post(w.origin, r#"{"items":[{"sku":"tea","qty":3}]}"#),
    );
    let (queued, _) = w.wait_paused();
    let (exit, refused) = w.json(&[
        "intercept",
        "queue",
        "resume",
        &queued,
        "--header",
        &other_host,
    ]);
    assert_eq!(exit, 4, "{refused:#}");
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("request authority is outside scope or could not be checked"),
        "{message}"
    );
    let (exit, value) = w.json(&["intercept", "queue", "drop", &queued]);
    assert_eq!(exit, 0, "{value:#}");
    // bn-1upi: this wait timed out once (8 copies of the whole binary, the
    // machine at load 40 to 100) and never in 48 runs of this test alone at
    // 8 copies on one CPU. GUARD is a hang guard only (45 s for a local
    // 502). The client thread reads with a 45 s per-read timeout that
    // started when it sent, before this wait: had no byte ever come, it
    // would have handed over an empty reply before this wait ran out (and
    // the 502 check would fail instead). `Timeout` here therefore means the
    // client was still reading 45 s after the drop: bytes came after the
    // drop and the connection was then left open, or the client thread was
    // starved for most of a minute. `Disconnected` means the client thread
    // panicked (its message is above). A repeat names which.
    let reply = client.recv_timeout(GUARD).expect("reply");
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert_eq!(
        w.reached.load(Ordering::SeqCst),
        0,
        "nothing reached 127.0.0.2"
    );

    // Task 7: the ledger. One unit used (the replay); the content edit and
    // the five refusals cost none. The engine drew a block of 2 (a tenth of
    // 20), so one is in hand: left, not spent.
    let ceiling = w.ceiling();
    assert_eq!(ceiling["spent"], 1, "{ceiling:#}");
    assert_eq!(ceiling["ledger"], 2, "{ceiling:#}");
    assert_eq!(ceiling["in_hand"], 1, "{ceiling:#}");
    assert_eq!(ceiling["left"], 19, "{ceiling:#}");
    assert_eq!(ceiling["total"], 20, "{ceiling:#}");
    assert_eq!(ceiling["unused"], 0, "{ceiling:#}");
    let health = w.health();
    let requests = &health["requests"];
    for field in ["spent", "ledger", "in_hand", "left", "total", "unused"] {
        assert_eq!(requests[field], ceiling[field], "{field}: {requests:#}");
    }
    assert_eq!(requests["handed"], 1, "{requests:#}");
    assert_eq!(requests["drawn"], 2, "{requests:#}");
    assert_eq!(w.ledger(), 2, "one block of 2 was drawn");
    let (exit, show, err) = w.text(&["pass", "show"]);
    assert_eq!(exit, 0, "{err}");
    let line = show
        .lines()
        .find(|line| line.starts_with("ceilings "))
        .expect("ceilings in pass show text");
    for field in ["spent=1", "ledger=2", "in_hand=1", "left=19", "total=20"] {
        assert!(line.contains(field), "{field}: {line}");
    }
    // bn-2ru6: text is a summary; `--fields health` is every counter.
    let (exit, status, err) = w.text(&["proxy", "status", "--fields", "health"]);
    assert_eq!(exit, 0, "{err}");
    for (field, value) in [("spent", "1"), ("ledger", "2"), ("in_hand", "1")] {
        let key = format!("health.requests.{field}");
        assert!(
            status.lines().any(|line| {
                let mut parts = line.split_whitespace();
                parts.next() == Some(key.as_str()) && parts.next() == Some(value)
            }),
            "{field}: {status}"
        );
    }
    // Every refused send is counted, the resume's included.
    let refusals = &health["gate"]["refusals"];
    assert_eq!(refusals["out-of-scope"], 4, "{refusals:#}");
    assert_eq!(refusals["host-disagrees"], 1, "{refusals:#}");
    // `health` is there on every call (finding 10).
    for _ in 0..5 {
        let _ = w.health();
    }

    // Task 8: stop. The unit in hand stays spent in hallpass's ledger (no
    // refund), so `pass show` reports it as unused: not spent, and left,
    // because the next engine starts with it in hand (bn-isq4).
    w.stop();
    assert_eq!(w.ledger(), 2);
    // Offline, `pass show` reads the attached pass (the engine had `--pass`).
    let pass = w.pass().to_string_lossy().into_owned();
    let (exit, value) = w.json(&["pass", "attach", &pass]);
    assert_eq!(exit, 0, "{value:#}");
    let ceiling = w.ceiling();
    assert_eq!(ceiling["ledger"], 2, "{ceiling:#}");
    assert_eq!(ceiling["in_hand"], 0, "{ceiling:#}");
    assert_eq!(
        (&ceiling["spent"], &ceiling["unused"], &ceiling["left"]),
        (&Value::from(1), &Value::from(1), &Value::from(19)),
        "{ceiling:#}"
    );
    // The next engine starts with it in hand and uses it first.
    w.start();
    let ceiling = w.ceiling();
    assert_eq!(ceiling["ledger"], 2, "{ceiling:#}");
    assert_eq!(ceiling["in_hand"], 1, "{ceiling:#}");
    assert_eq!(
        (&ceiling["spent"], &ceiling["unused"], &ceiling["left"]),
        (&Value::from(1), &Value::from(0), &Value::from(19)),
        "{ceiling:#}"
    );
    let requests = &w.health()["requests"];
    assert_eq!(
        (
            &requests["carried"],
            &requests["in_hand"],
            &requests["unused"]
        ),
        (&Value::from(1), &Value::from(1), &Value::from(0)),
        "{requests:#}"
    );
    let ok = format!("http://{}/v1/orders", w.origin);
    let (exit, sent) = w.json(&["requests", "send", "GET", &ok]);
    assert_eq!(exit, 0, "{sent:#}");
    assert_eq!(w.ledger(), 2, "the carried unit, no new block");
    w.stop();
    let ceiling = w.ceiling();
    assert_eq!(
        (&ceiling["spent"], &ceiling["unused"], &ceiling["left"]),
        (&Value::from(2), &Value::from(0), &Value::from(18)),
        "{ceiling:#}"
    );
}

/// bn-isq4: a pass with a ceiling of 20. Send 1, stop, start, send 1:
/// `pass show` says spent 2, unused 0 and left 18. Over more start/stop
/// cycles every unit of the ceiling can be used, and the 21st request is
/// refused.
#[test]
fn every_unit_of_the_ceiling_is_usable_over_start_stop_cycles() {
    let w = World::new();
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = format!("http://{}/v1/orders", w.origin);
    let send_one = || w.json(&["requests", "send", "GET", &url]);
    let mut sent = 0;
    for cycle in 0..3 {
        if cycle > 0 {
            w.start();
        }
        let (exit, value) = send_one();
        assert_eq!(exit, 0, "{value:#}");
        sent += 1;
        w.stop();
        if cycle == 0 {
            // Offline, `pass show` reads the attached pass.
            let pass = w.pass().to_string_lossy().into_owned();
            let (exit, value) = w.json(&["pass", "attach", &pass]);
            assert_eq!(exit, 0, "{value:#}");
        }
        let ceiling = w.ceiling();
        assert_eq!(ceiling["spent"], sent, "{ceiling:#}");
        assert_eq!(ceiling["left"], 20 - sent, "{ceiling:#}");
        // The first block was 2 (a tenth of 20); then one at a time.
        let unused = u64::from(cycle == 0);
        assert_eq!(ceiling["unused"], unused, "{ceiling:#}");
        assert_eq!(w.ledger(), sent + unused, "{ceiling:#}");
    }
    // The last cycle sends until refused.
    w.start();
    loop {
        let (exit, value) = send_one();
        if exit != 0 {
            assert_eq!(exit, 4, "{value:#}");
            assert_eq!(value["error"]["reason"], "ceiling-reached", "{value:#}");
            break;
        }
        sent += 1;
        assert!(sent <= 20, "past the ceiling");
    }
    assert_eq!(sent, 20, "every unit of the ceiling was used");
    w.stop();
    let ceiling = w.ceiling();
    assert_eq!(
        (&ceiling["spent"], &ceiling["unused"], &ceiling["left"]),
        (&Value::from(20), &Value::from(0), &Value::from(0)),
        "{ceiling:#}"
    );
    assert_eq!(w.ledger(), 20);
}

/// `pass show` reports the running allocator's effective total after a
/// block draw observes a lower ceiling (bn-vqs4).
#[test]
fn pass_show_uses_the_lower_ceiling_observed_at_the_next_draw() {
    let w = World::new();
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = format!("http://{}/v1/orders", w.origin);
    let send_one = || {
        let (exit, value) = w.json(&["requests", "send", "GET", &url]);
        assert_eq!(exit, 0, "{value:#}");
    };
    send_one();
    send_one();
    assert_eq!(w.ledger(), 2, "the initial block is exhausted");

    let pass = w.pass();
    let updated = fs::read_to_string(&pass)
        .expect("read pass")
        .replace("requests = 20\n", "requests = 4\n");
    let mut next_pass = tempfile::NamedTempFile::new_in(w.root()).expect("updated pass file");
    next_pass.write_all(updated.as_bytes()).expect("write pass");
    next_pass.persist(&pass).expect("replace pass atomically");
    send_one();

    let health = w.health();
    let requests = &health["requests"];
    assert_eq!(requests["total_at_start"], 20, "{requests:#}");
    let ceiling = w.ceiling();
    for (field, expected) in [("total", 4), ("ledger", 3), ("spent", 3), ("left", 1)] {
        assert_eq!(ceiling[field], expected, "{field}: {ceiling:#}");
        assert_eq!(requests[field], ceiling[field], "{field}: {requests:#}");
    }
}

/// bn-isq4: an engine takes the noted units over at start, rewriting the
/// note before it can use them. Killed (SIGKILL) after that, it notes
/// nothing: the units are lost (shown as spent), and no later engine can
/// use them again.
#[test]
fn an_engine_killed_after_taking_the_note_loses_the_units_and_never_reuses_them() {
    let w = World::new();
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = format!("http://{}/v1/orders", w.origin);
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    w.stop();
    let note = w
        .root()
        .join("p")
        .join(".teapot")
        .join("requests-unused.json");
    assert!(
        fs::read_to_string(&note).is_ok_and(|t| t.contains("\"units\":1")),
        "one unit noted"
    );
    w.start();
    // Taken at start: the note no longer holds it, while the engine does.
    let text = fs::read_to_string(&note).unwrap_or_default();
    assert!(!text.contains("units"), "consumed before use: {text}");
    let health = w.health();
    assert_eq!(health["requests"]["in_hand"], 1, "{health:#}");
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let pid = status["proxy"]["engine"]["pid"]
        .as_u64()
        .unwrap_or_else(|| panic!("no pid: {status:#}"));
    let killed = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    wait_gone(pid);
    let pass = w.pass().to_string_lossy().into_owned();
    let (exit, value) = w.json(&["pass", "attach", &pass]);
    assert_eq!(exit, 0, "{value:#}");
    let ceiling = w.ceiling();
    assert_eq!(
        (&ceiling["spent"], &ceiling["unused"], &ceiling["left"]),
        (&Value::from(2), &Value::from(0), &Value::from(18)),
        "lost, shown as spent: {ceiling:#}"
    );
    // The next engine has nothing in hand: it draws a new block.
    w.start();
    let requests = &w.health()["requests"];
    assert_eq!(
        (&requests["carried"], &requests["in_hand"]),
        (&Value::from(0), &Value::from(0)),
        "{requests:#}"
    );
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(w.ledger(), 3, "a new unit drawn; the lost one never reused");
}

/// The three commands explain block debits, clean-stop carryover and the
/// effect of an abrupt stop (bn-isq4, bn-vqs4).
#[test]
fn the_help_explains_block_debits_and_unused_units() {
    let help = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--help")
            .env("NO_COLOR", "1")
            .output()
            .expect("teapot runs");
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        // bn-2ru6: help prose is wrapped; read it as one run of words.
        stdout(&out)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    for args in [["pass", "show"], ["proxy", "status"], ["flows", "replay"]] {
        let output = help(&args);
        for words in [
            "from hallpass in blocks",
            "A refused request costs no units",
            "A clean stop records",
            "the next engine of this project on the same pass",
            "A crash or kill -9 can lose unrecorded units",
        ] {
            assert!(output.contains(words), "{args:?}: {words}: {output}");
        }
    }
    let show = help(&["pass", "show"]);
    assert!(show.contains("last saw available to draw"), "{show}");
    assert!(show.contains("multi-unit reservation"), "{show}");
    let status = help(&["proxy", "status"]);
    assert!(status.contains("last seen by the engine"), "{status}");
    assert!(status.contains("before they count as `handed`"), "{status}");
}

/// Waits (hang guard) until process `pid` has exited (gone or a zombie).
fn wait_gone(pid: u64) {
    let deadline = std::time::Instant::now() + GUARD;
    // bn-35lx: gone means every thread is gone, not the leader alone. After
    // a SIGKILL the leader can read `Z` while other threads still tear down
    // and still hold the process's files, the engine lock among them; a
    // `pass attach` then can find the lock held and no socket (exit 2). The
    // lead saw `pass attach` fail here 2 runs in 48 under load; this is the
    // likely cause, not a proven one (the error value was not kept).
    let dead = |stat: &str| {
        stat.rsplit(") ")
            .next()
            .is_some_and(|r| r.starts_with('Z') || r.starts_with('X'))
    };
    loop {
        let gone = fs::read_dir(format!("/proc/{pid}/task")).map_or(true, |tasks| {
            tasks
                .flatten()
                .all(|task| fs::read_to_string(task.path().join("stat")).map_or(true, |s| dead(&s)))
        });
        if gone {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "engine {pid} did not exit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `proxy start --help` does not say it needs a running engine, and the
/// commands that start one for themselves say so (finding 3).
#[test]
fn the_effect_line_of_commands_that_start_an_engine_is_true() {
    let help = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--help")
            .env("NO_COLOR", "1")
            .output()
            .expect("teapot runs");
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        stdout(&out)
    };
    let start = help(&["proxy", "start"]);
    assert!(!start.contains("needs a running engine"), "{start}");
    assert!(start.contains("starts the engine"), "{start}");
    for command in [&["browser"][..], &["run"][..]] {
        let text = help(command);
        assert!(
            !text.contains("needs a running engine"),
            "{command:?}: {text}"
        );
        assert!(
            text.contains("starts one for this command"),
            "{command:?}: {text}"
        );
    }
    let replay = help(&["flows", "replay"]);
    assert!(
        replay.contains("Changes state; needs a running engine."),
        "{replay}"
    );
}
