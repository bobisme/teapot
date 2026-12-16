//! CLI tests of `--session` on `flows replay` and `requests send`, and of
//! `[sessions] default` (bn-2ife, M4, notes/m4-layout.md).
//!
//! The built binary against a real engine (`proxy start --detach`, a pass
//! that lists only the loopback origin of the test), private HOME and XDG
//! directories, and a peer in this process that records the head of every
//! request it gets. Every claim about what was sent is read at the peer;
//! the marker test checks that no credential value is in any output.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a
//! wall-clock duration. Sends go to `127.0.0.1` only.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::{Bounded, bounded_within};

/// Hang guard for one read.
const GUARD: Duration = Duration::from_secs(30);

const COOKIE_MARK: &str = "MARK-cookie-5e2a71";
const HEADER_MARK: &str = "MARK-header-b83c04";
const OLD_COOKIE: &str = "old=recorded-cookie";

// ---- the peer -------------------------------------------------------------------

/// A loopback HTTP server that keeps the head of every request and answers
/// `200 ok`.
struct Peer {
    addr: SocketAddr,
    heads: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Peer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let heads = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (kept, halt) = (Arc::clone(&heads), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if halt.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let mut stream = bounded_within(stream, GUARD);
                let head = read_head(&mut stream);
                if head.is_empty() {
                    continue;
                }
                kept.lock().expect("heads").push(head);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        Self {
            addr,
            heads,
            stop,
            thread: Some(thread),
        }
    }

    const fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The heads received so far.
    fn heads(&self) -> Vec<String> {
        self.heads.lock().expect("heads").clone()
    }

    /// The head of the last request.
    fn last(&self) -> String {
        self.heads().pop().expect("the peer got a request")
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_head(stream: &mut Bounded<TcpStream>) -> String {
    let mut got = Vec::new();
    let mut buf = [0_u8; 2048];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

fn has_header(head: &str, name: &str, value: &str) -> bool {
    head.lines().any(|l| {
        l.split_once(": ")
            .is_some_and(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
    })
}

fn has_name(head: &str, name: &str) -> bool {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    head.lines()
        .any(|l| l.to_ascii_lowercase().starts_with(&prefix))
}

// ---- the world ------------------------------------------------------------------

struct World {
    tmp: tempfile::TempDir,
    peer: Peer,
    /// Every output of every command, for the marker test.
    outputs: Mutex<String>,
}

impl World {
    /// A project and a peer, no engine yet: the caller prepares the
    /// project offline and calls [`World::start`].
    fn prepared() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self {
            tmp,
            peer: Peer::start(),
            outputs: Mutex::new(String::new()),
        };
        world.write_pass();
        fs::write(world.root().join("sid.txt"), format!("{COOKIE_MARK}\n")).expect("sid file");
        let out = world.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        world
    }

    /// Starts the engine over the prepared project.
    fn start(&self) {
        let (exit, value) = self.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &self.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = self.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn pass_path(&self) -> PathBuf {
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
            "format = 1\nid = \"teapot-session-flag-cli\"\nname = \"teapot session flag cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-2ife\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.peer.port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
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
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, None)
    }

    fn run_with(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut cmd = self.command(args);
        if stdin.is_some() {
            cmd.stdin(Stdio::piped());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("teapot runs");
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(text.as_bytes())
                .expect("stdin");
        }
        let out = child.wait_with_output().expect("teapot exits");
        let mut all = self.outputs.lock().expect("outputs");
        all.push_str(&stdout(&out));
        all.push_str(&stderr(&out));
        drop(all);
        out
    }

    /// Runs with `--json`: the exit code and the envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        self.json_with(args, None)
    }

    fn json_with(&self, args: &[&str], stdin: Option<&str>) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run_with(&all, stdin);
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

    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.peer.port())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }

    /// `sessions create alice`: the cookie `sid` from a file, an
    /// `Authorization` header from standard input, bound to an origin that is
    /// not the peer.
    fn create_alice(&self) {
        let (exit, value) = self.json_with(
            &[
                "sessions",
                "create",
                "alice",
                "--origin",
                "https://app.example.test",
                "--domain",
                "127.0.0.1",
                "--cookie",
                "sid=@sid.txt",
                "--header",
                "Authorization: -",
            ],
            Some(&format!("Bearer {HEADER_MARK}\n")),
        );
        assert_eq!(exit, 0, "{value:#}");
    }

    fn requests(&self, extra: &[&str]) -> (i32, Value) {
        let url = self.url("/account");
        let mut args = vec!["requests", "send", "GET", &url];
        args.extend_from_slice(extra);
        self.json(&args)
    }

    fn stop(&self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop();
    }
}

fn advice_of<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()?
        .iter()
        .find(|a| a["type"] == kind)
}

// ---- tests ----------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one story: flag, default, set, use, remove, in order"
)]
fn the_flag_the_default_and_every_change_reach_a_running_engine() {
    let w = World::prepared();
    w.start();
    let port = w.peer.port();
    w.create_alice();

    // No session: the request goes as built, and the result says so.
    let (exit, value) = w.requests(&[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["name"], Value::Null, "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "none", "{value:#}");
    assert!(!has_name(&w.peer.last(), "Cookie"), "{}", w.peer.last());

    // `--session alice`: its cookie goes; its Authorization header does not
    // (the peer is not one of its origins), and the result says why, by
    // name, with the command that fixes it.
    let (exit, value) = w.requests(&["--session", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    let head = w.peer.last();
    assert!(
        has_header(&head, "Cookie", &format!("sid={COOKIE_MARK}")),
        "{head}"
    );
    assert!(!has_name(&head, "Authorization"), "{head}");
    assert_eq!(value["sent"]["session"]["name"], "alice");
    assert_eq!(value["sent"]["session"]["source"], "flag");
    assert_eq!(
        value["sent"]["withheld"],
        serde_json::json!({"names": ["Authorization"], "reason": "session-origin"}),
        "{value:#}"
    );
    let advice = advice_of(&value, "session-origin").expect("withheld advice");
    assert!(
        advice["command"]
            .as_str()
            .is_some_and(|c| c.starts_with(&format!(
                "teapot sessions set alice --add-origin http://127.0.0.1:{port}"
            ))),
        "{advice:#}"
    );
    // Text output names the session too.
    let out = w.run(&[
        "requests",
        "send",
        "GET",
        &w.url("/account"),
        "--session",
        "alice",
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stdout(&out).contains("session  alice (flag)"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("Authorization"), "{}", stdout(&out));

    // `sessions set --add-origin` changes what the next send withholds, with
    // no restart.
    w.ok(&["sessions", "set", "alice", "--add-origin", &w.origin()]);
    let (exit, value) = w.requests(&["--session", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    let head = w.peer.last();
    assert!(
        has_header(&head, "Authorization", &format!("Bearer {HEADER_MARK}")),
        "{head}"
    );
    assert_eq!(value["sent"]["withheld"], Value::Null, "{value:#}");

    // An unknown name exits 1 and names the nearest; nothing is sent.
    let before = w.peer.heads().len();
    let (exit, value) = w.requests(&["--session", "alicf"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-such-session", "{value:#}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("alice")),
        "{value:#}"
    );
    assert_eq!(w.peer.heads().len(), before, "an unknown session sent");

    // `sessions use alice`: a send naming no session goes as alice, and the
    // result says it came from the default.
    w.ok(&["sessions", "use", "alice"]);
    let (exit, value) = w.requests(&[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["name"], "alice", "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "default", "{value:#}");
    assert!(
        has_header(&w.peer.last(), "Cookie", &format!("sid={COOKIE_MARK}")),
        "{}",
        w.peer.last()
    );

    // `--session none` overrides the default: no session at all, asked for.
    let (exit, value) = w.requests(&["--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["name"], Value::Null, "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "flag", "{value:#}");
    assert!(!has_name(&w.peer.last(), "Cookie"), "{}", w.peer.last());

    // `--session anon` is the anonymous identity: a request built with a
    // Cookie and an Authorization arrives with neither.
    let (exit, value) = w.requests(&[
        "--session",
        "anon",
        "--header",
        &format!("Cookie: {OLD_COOKIE}"),
        "--header",
        "Authorization: Bearer recorded",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["name"], "anon", "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "flag", "{value:#}");
    let head = w.peer.last();
    assert!(
        !has_name(&head, "Cookie") && !has_name(&head, "Authorization"),
        "{head}"
    );

    // A replay of a flow recorded WITH a Cookie and an Authorization.
    let (exit, made) = w.requests(&[
        "--session",
        "none",
        "--header",
        &format!("Cookie: {OLD_COOKIE}"),
        "--header",
        "Authorization: Bearer recorded",
    ]);
    assert_eq!(exit, 0, "{made:#}");
    let flow = made["sent"]["flow"].as_u64().expect("flow").to_string();
    let replayed = w.ok(&["flows", "replay", &flow]);
    assert_eq!(replayed["flow"]["session"]["name"], "alice", "{replayed:#}");
    assert_eq!(replayed["flow"]["session"]["source"], "default");
    let head = w.peer.last();
    assert!(
        has_header(&head, "Cookie", &format!("sid={COOKIE_MARK}")),
        "{head}"
    );
    assert!(!head.contains(OLD_COOKIE), "{head}");
    let advice = advice_of(&replayed, "session-default").expect("default advice");
    assert!(
        advice["command"]
            .as_str()
            .is_some_and(|c| c.starts_with(&format!("teapot flows replay {flow} --session none"))),
        "{advice:#}"
    );
    // `--session none`: both headers exactly as recorded, though a default
    // session is set.
    let replayed = w.ok(&["flows", "replay", &flow, "--session", "none"]);
    assert_eq!(
        replayed["flow"]["session"]["source"], "flag",
        "{replayed:#}"
    );
    assert_eq!(replayed["flow"]["session"]["name"], Value::Null);
    assert!(
        advice_of(&replayed, "session-default").is_none(),
        "{replayed:#}"
    );
    let head = w.peer.last();
    assert!(has_header(&head, "Cookie", OLD_COOKIE), "{head}");
    assert!(
        has_header(&head, "Authorization", "Bearer recorded"),
        "{head}"
    );
    // `--session anon`: neither arrives (not a false "reachable without
    // login").
    let replayed = w.ok(&["flows", "replay", &flow, "--session", "anon"]);
    assert_eq!(replayed["flow"]["session"]["name"], "anon", "{replayed:#}");
    let head = w.peer.last();
    assert!(
        !has_name(&head, "Cookie") && !has_name(&head, "Authorization"),
        "{head}"
    );

    // `--session alice` on a replay: its cookie and header (the origin was
    // added above).
    let replayed = w.ok(&["flows", "replay", &flow, "--session", "alice"]);
    assert_eq!(
        replayed["flow"]["session"]["source"], "flag",
        "{replayed:#}"
    );
    assert!(
        has_header(&w.peer.last(), "Cookie", &format!("sid={COOKIE_MARK}")),
        "{}",
        w.peer.last()
    );
    // The text of a replay names the session as well.
    let out = w.run(&["flows", "replay", &flow, "--session", "alice"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stdout(&out).contains("session  alice (flag)"),
        "{}",
        stdout(&out)
    );

    // A raw send takes no session: the default is skipped, an explicit one
    // is a usage error.
    fs::write(
        w.root().join("raw.http"),
        format!("GET /raw HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )
    .expect("raw");
    let url = w.url("/raw");
    let (exit, value) = w.json(&["requests", "send", &url, "--raw-file", "raw.http"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "none", "{value:#}");
    let (exit, value) = w.json(&[
        "requests",
        "send",
        &url,
        "--raw-file",
        "raw.http",
        "--session",
        "alice",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "session-raw", "{value:#}");

    // `sessions remove`: the next send naming it is refused (exit 1), and
    // the default it was is gone with it.
    w.ok(&["sessions", "remove", "alice", "--yes"]);
    let before = w.peer.heads().len();
    let (exit, value) = w.requests(&["--session", "alice"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-such-session", "{value:#}");
    let (exit, value) = w.requests(&[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "none", "{value:#}");
    assert_eq!(w.peer.heads().len(), before + 1);
    let (exit, value) = w.json(&["flows", "replay", &flow, "--session", "alice"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-such-session", "{value:#}");

    // The marker test: no credential value is in any output of either
    // command (nor of the sessions commands around them).
    let all = w.outputs.lock().expect("outputs").clone();
    for mark in [COOKIE_MARK, HEADER_MARK] {
        assert!(!all.contains(mark), "{mark} was printed");
    }
}

#[test]
fn a_fresh_engine_starts_with_the_default_and_a_paused_session_is_refused() {
    let w = World::prepared();
    // Offline, before any engine: a session, the default, and a paused one.
    w.create_alice();
    let out = w.run(&["sessions", "use", "alice"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    {
        let dir = teapot_store::project::ProjectDir::new(w.root().join("p"));
        let acquired = dir.acquire("test").expect("project");
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        let mut eve = teapot_core::session::Session::new(
            teapot_core::session::SessionName::new("eve").expect("name"),
            time::macros::datetime!(2026-11-19 10:00:00 UTC),
        );
        eve.state = teapot_core::session::SessionState::paused("logged out twice", Vec::new())
            .expect("paused");
        teapot_store::sessions::save(&mut conn, &eve).expect("save");
    }
    w.start();

    // The default is in force from the first send.
    let (exit, value) = w.requests(&[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["name"], "alice", "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "default", "{value:#}");
    assert!(
        has_header(&w.peer.last(), "Cookie", &format!("sid={COOKIE_MARK}")),
        "{}",
        w.peer.last()
    );

    // A paused session exits 4 `session-paused` with the fix; nothing goes.
    let before = w.peer.heads().len();
    let (exit, value) = w.requests(&["--session", "eve"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "session-paused", "{value:#}");
    assert!(
        value["error"]["fix"]
            .as_str()
            // bn-k64x: resume it once the reason is dealt with.
            .is_some_and(|c| c.starts_with("teapot sessions resume eve")),
        "{value:#}"
    );
    let (exit, made) = w.requests(&["--session", "anon"]);
    assert_eq!(exit, 0, "{made:#}");
    let flow = made["sent"]["flow"].as_u64().expect("flow").to_string();
    let (exit, value) = w.json(&["flows", "replay", &flow, "--session", "eve"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "session-paused", "{value:#}");
    assert_eq!(w.peer.heads().len(), before + 1, "a paused session sent");

    // `anon` can never be the default, and `none` is not a session's name.
    let (exit, value) = w.json(&["sessions", "use", "anon"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "default-anon", "{value:#}");
    let (exit, value) = w.json(&["sessions", "create", "none"]);
    assert_eq!(exit, 1, "{value:#}");
    let (exit, value) = w.json(&["sessions", "create", "anon"]);
    assert_eq!(exit, 1, "{value:#}");
    // `use none` clears the default: the next send names no session.
    w.ok(&["sessions", "use", "none"]);
    let (exit, value) = w.requests(&[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["session"]["source"], "none", "{value:#}");
}

#[test]
fn help_tells_agents_to_pass_the_session_explicitly() {
    let w = World::prepared();
    for command in [["requests", "send"], ["flows", "replay"]] {
        let out = w.run(&[command[0], command[1], "--help"]);
        let help = stdout(&out);
        assert!(help.contains("--session"), "{command:?}: {help}");
        assert!(
            help.contains("PASS --session EXPLICITLY"),
            "{command:?}: {help}"
        );
        assert!(
            help.contains("`--session anon`") && help.contains("`--session none`"),
            "{command:?}: {help}"
        );
    }
}
