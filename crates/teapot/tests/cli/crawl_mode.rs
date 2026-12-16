//! CLI tests of the crawl mode guess and `--mode`. Owner: bn-3572 (the pure
//! function, `teapot_core::crawl::shell`) and bn-2jcp (`crawl start` with
//! no `--mode`, M4, notes/m4-layout.md).
//!
//! The built binary, a real engine (`proxy start --detach`) on loopback,
//! private HOME and XDG directories under the workspace's `target/` (so
//! browser profiles never land in /tmp), a pass that lists only the ports
//! this test opened. The testbed runs in this process: the SPA shell is its
//! real page (`/app/spa`, behind alice's login), the login page its real
//! form; a small counting peer serves a static article.
//!
//! Fast tests use a fake `chromium` on the engine's PATH (a script that
//! speaks just enough `DevTools`; it has no renderers, so its sandbox can
//! never be verified, and the crawl that starts it ends
//! `browser-sandbox-off` before any page): that is the "a Chromium is
//! found" of the guess, and the same sandbox check as `--mode browser`.
//! They never launch a real Chromium.
//!
//! - The SPA shell seed with a Chromium found goes on in browser mode, in
//!   the same job; the seed was requested once (the testbed's own request
//!   count) and the budget was spent once.
//! - The same seed with no Chromium goes on in HTTP mode and says that
//!   browser mode was indicated and why it was not used (output snapshot).
//! - The login page and a static article pick HTTP, each seed requested once.
//! - `--mode` given skips the guess (no `mode_guess`) and spends no unit the
//!   guess-less crawl would not.
//! - `--dry-run` says "mode: decided at the first fetch" and (in its
//!   `mode_guess` block) whether a Chromium was found, and sends nothing.
//!
//! The ignored tests drive Playwright's real Chromium, headless (run with
//! `--ignored`): the SPA seed with no `--mode` ends up in browser mode and
//! reaches a browser-only endpoint, and a switched crawl with
//! `--max-requests 5` sends at most 5 requests in all (the testbed's count).
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a
//! wall-clock duration; everything is on `127.0.0.1`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::bounded_within;

/// Hang guard for one exchange.
const GUARD: Duration = Duration::from_secs(30);

/// The testbed's counters and the real-Chromium tests take turns.
static TESTBED: Mutex<()> = Mutex::new(());

/// A fake Chromium: logs its PID and arguments under `fake-log/`, and
/// answers `DevTools` on fds 3/4 until `Browser.close` (it has no
/// renderers, so its sandbox can never be verified).
const FAKE_CHROMIUM: &str = r#"#!/bin/bash
PATH=/usr/bin:/bin
log="@LOG@/$$"
mkdir -p "$log"
printf '%s\n' "$@" > "$log/argv"
while IFS= read -r -d '' msg <&3; do
  id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
  echo "$method" >> "$log/cdp"
  case "$method" in
    Browser.close) exit 0;;
    *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
  esac
done
exit 0
"#;

/// A loopback server that keeps each request head.
struct Peer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Peer {
    /// Answers every request with a static article; its thread ends with
    /// the test process.
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connections = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(Mutex::new(Vec::new()));
        {
            let (connections, heads) = (Arc::clone(&connections), Arc::clone(&heads));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let mut stream = bounded_within(stream, GUARD);
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while head.len() < 65_536 && !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let path = text.split(' ').nth(1).unwrap_or("/").to_owned();
                    heads.lock().expect("heads").push(text);
                    let _ = stream.write_all(article(&path).as_bytes());
                }
            });
        }
        Self {
            addr,
            connections,
            heads,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How many requests asked for exactly `path`.
    fn asked_for(&self, path: &str) -> usize {
        let line = format!("GET {path} HTTP/1.1");
        self.heads
            .lock()
            .expect("heads")
            .iter()
            .filter(|h| h.starts_with(&line))
            .count()
    }
}

/// A page of plain server-rendered text with one link (and no script).
fn article(path: &str) -> String {
    let body = if path == "/article" {
        "<html><head><title>News</title></head><body><article><h1>News</h1><p>A page of plain \
         server-rendered text, long enough that nobody could call it a shell, with <a \
         href=\"/article-2\">a link</a> and no script at all.</p></article></body></html>"
    } else {
        "<html><body><p>The second page of the plain article, also with plenty of text for any \
         reader to see, and nothing that a script has to draw.</p></body></html>"
    };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

struct World {
    tmp: tempfile::TempDir,
    _run: tempfile::TempDir,
    run_dir: PathBuf,
    ports: Vec<u16>,
    /// Playwright's browsers (the real HOME's), for the real tests.
    playwright: Option<PathBuf>,
}

impl World {
    /// `fake`: a fake Chromium on the engine's PATH.
    fn new(ports: &[u16], fake: bool, playwright: Option<PathBuf>) -> Self {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        for dir in ["bin", "p", "fake-log", "tmp"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        // The runtime directory holds only sockets, and a socket path under
        // `target/` is longer than a Unix socket allows.
        let (run, run_dir) = crate::test_support::short_tempdir();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::create_dir(run_dir.join("tmp")).expect("short browser tmp");
        if fake {
            let exe = tmp.path().join("bin").join("chromium");
            let log = tmp.path().join("fake-log");
            fs::write(&exe, FAKE_CHROMIUM.replace("@LOG@", &log.to_string_lossy())).expect("fake");
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let world = Self {
            tmp,
            _run: run,
            run_dir,
            ports: ports.to_vec(),
            playwright,
        };
        world.write_pass();
        let (exit, value) = world.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &world.root().join("engagement.pass.toml").to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = world.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
        let text = format!(
            "format = 1\nid = \"teapot-crawl-mode-cli\"\nname = \"teapot crawl mode cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-2jcp\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            ports.join(", "),
        );
        let path = self.root().join("engagement.pass.toml");
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(self.root().join("p"))
            .env("HOME", self.root())
            // Chromium's ProcessSingleton socket must fit in Unix sun_path.
            .env("TMPDIR", self.run_dir.join("tmp"))
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", &self.run_dir)
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("PLAYWRIGHT_BROWSERS_PATH")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        if let Some(path) = &self.playwright {
            command.env("PLAYWRIGHT_BROWSERS_PATH", path);
        }
        command.output().expect("teapot runs")
    }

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

    /// The text of a command, with `want` as the exit code.
    fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        }
    }

    /// The text with what changes between runs replaced: the paths, the
    /// ports and every RFC 3339 time.
    fn steady(&self, text: &str, ports: &[u16]) -> String {
        let mut text = crate::test_support::normalize_temp_path(text, self.root(), "<root>");
        for (i, port) in ports.iter().enumerate() {
            text = text.replace(&format!(":{port}"), &format!(":<port{i}>"));
        }
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < bytes.len() {
            let stamp = i + 19 <= bytes.len()
                && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
                && bytes[i + 4] == b'-'
                && bytes[i + 10] == b'T'
                && bytes[i + 13] == b':';
            if stamp {
                out.push_str("<time>");
                i += 19;
                while i < bytes.len() && !matches!(bytes[i], b' ' | b'"' | b',' | b'\n' | b')') {
                    i += 1;
                }
            } else {
                let c = text[i..].chars().next().expect("a char");
                out.push(c);
                i += c.len_utf8();
            }
        }
        out
    }

    /// The paths of the project's flows (every one a crawl's: the sessions
    /// are made from a cookie, not a login).
    fn flow_paths(&self) -> Vec<String> {
        let (exit, value) = self.json(&["flows", "list", "--limit", "1000"]);
        assert_eq!(exit, 0, "{value:#}");
        value["flows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f["path"].as_str().map(str::to_owned))
            .collect()
    }

    /// The browser profiles under the engine's cache directory.
    fn profiles(&self) -> Vec<PathBuf> {
        fs::read_dir(self.root().join(".cache/teapot/browser-profiles"))
            .map_or_else(|_| Vec::new(), |d| d.flatten().map(|e| e.path()).collect())
    }

    /// The detailed end reason, kept in the job result rather than `crawl status`.
    fn ended_because(&self, id: u64) -> Option<String> {
        let project = teapot_store::project::ProjectDir::new(self.root().join("p"));
        let conn = teapot_store::open::open_read(&project).ok()?;
        teapot_store::jobs::get(&conn, id)
            .ok()??
            .result?
            .get("ended_because")?
            .as_str()
            .map(str::to_owned)
    }

    /// The PIDs the fake browser logged.
    fn fake_pids(&self) -> Vec<u32> {
        fs::read_dir(self.root().join("fake-log")).map_or_else(
            |_| Vec::new(),
            |d| {
                d.flatten()
                    .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
                    .collect()
            },
        )
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
        || fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.contains(") Z "))
}

/// One request; the response as text.
fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs alice in at the testbed; her `sid` value.
fn log_in(at: SocketAddr) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let body =
        format!("username=alice&password=alice-pass-1&csrf_token={token}&next=%2Fapp%2Faccount");
    let posted = exchange(
        at,
        &format!(
            "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .expect("a session cookie");
    line["set-cookie: sid=".len()..]
        .split(';')
        .next()
        .expect("value")
        .trim()
        .to_owned()
}

/// A session `name` with `cookie` for 127.0.0.1.
fn session(w: &World, name: &str, cookie: &str) {
    fs::write(w.root().join(format!("{name}.txt")), format!("{cookie}\n")).expect("cookie file");
    let (exit, value) = w.json(&[
        "sessions",
        "create",
        name,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &format!("sid=@{name}.txt"),
    ]);
    assert_eq!(exit, 0, "{value:#}");
}

fn guess(value: &Value) -> &Value {
    &value["crawl"]["mode_guess"]
}

fn overrides(value: &Value) -> Vec<&str> {
    guess(value)["overrides"]
        .as_array()
        .expect("overrides")
        .iter()
        .filter_map(Value::as_str)
        .collect()
}

// ---- the SPA shell, with and without a Chromium ----------------------------------------

#[test]
fn the_testbed_spa_shell_goes_on_in_browser_mode_when_a_chromium_is_found() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], true, None);
    session(&w, "alice", &log_in(at));
    let url = format!("http://{at}/app/spa");
    let before = testbed.recorder().request_count();

    // The guess starts the browser through the same sandbox check as
    // `--mode browser`: the fake one has no renderers to show, so the crawl
    // ends before any page, and says why.
    let (exit, value) = w.json(&["crawl", "start", &url, "--session", "alice", "--wait"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "browser-sandbox-off", "{value:#}");
    let (exit, status) = w.json(&["crawl", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let crawl = &status["crawl"];
    assert_eq!(crawl["state"], "failed", "{status:#}");
    assert_eq!(crawl["reason"], "browser-sandbox-off");
    // The same job went on in browser mode, with the guess's reasons.
    assert_eq!(crawl["settings"]["mode"], "browser", "{status:#}");
    let g = guess(&status);
    assert_eq!(g["decided"], true, "{status:#}");
    assert_eq!(g["mode"], "browser");
    assert_eq!(g["indicated"], "browser");
    assert_eq!(g["reason"], "mount-element");
    assert_eq!(g["facts"]["mount"], "#root");
    assert_eq!(g["facts"]["scripts"], 1);
    assert_eq!(g["facts"]["visible_chars"], 0);
    assert_eq!(g["browser_available"], true);
    assert!(g["browser_unavailable"].is_null(), "{g:#}");
    // bn-1fva: the overrides hold `--session alice`, a session the project
    // has: the record keeps its name, so the job row stores both lines and
    // the status read from it gives them back, runnable.
    let lines = overrides(&status);
    assert_eq!(lines.len(), 2, "{status:#}");
    for (line, mode) in lines.iter().zip(["http", "browser"]) {
        assert!(
            line.contains(&format!("--mode {mode}")) && line.contains("--session alice"),
            "{line}"
        );
    }
    assert!(g.get("overrides_held").is_none(), "{g:#}");
    // The seed was requested once (the testbed's own count): the browser
    // never loaded a page. It was one unit and one page.
    assert_eq!(testbed.recorder().request_count() - before, 1);
    assert_eq!(crawl["pages"], 1, "{status:#}");
    assert_eq!(w.flow_paths(), ["/app/spa"]);
    // One launch, ended, its profile removed.
    let pids = w.fake_pids();
    assert_eq!(pids.len(), 1, "{pids:?}");
    assert!(gone(pids[0]), "browser {} left", pids[0]);
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    drop(testbed);
}

#[test]
fn the_same_seed_with_no_chromium_goes_on_in_http_and_says_so() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], false, None);
    session(&w, "alice", &log_in(at));
    let url = format!("http://{at}/app/spa");
    let before = testbed.recorder().request_count();

    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--session",
        "alice",
        "--max-requests",
        "3",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["crawl"]["settings"]["mode"], "http", "{value:#}");
    let g = guess(&value);
    assert_eq!(g["decided"], true, "{value:#}");
    assert_eq!(g["mode"], "http");
    assert_eq!(g["indicated"], "browser");
    assert_eq!(g["reason"], "mount-element");
    assert_eq!(g["facts"]["mount"], "#root");
    assert_eq!(g["browser_available"], false);
    let why = g["browser_unavailable"].as_str().expect("why not used");
    assert!(why.contains("no Chromium"), "{why}");
    // bn-2u5h: the advice is one sentence (mode, reason code, the other
    // mode's override); why browser was not used is the block's.
    let advice = value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "mode-guess")
        .and_then(|a| a["message"].as_str())
        .expect("the mode-guess advice");
    // bn-1fva: the override holds `--session alice`, a session the project
    // has, so the guess stores the line and the advice gives it.
    assert!(
        advice.starts_with(&format!(
            "mode: http (mount-element); to force browser: `teapot crawl start {url} \
             --max-requests 3 --mode browser --session alice --wait"
        )),
        "{advice}"
    );
    assert!(!advice.contains("not stored"), "{advice}");
    // The seed went once; the HTTP crawl went on within its three units.
    let paths = w.flow_paths();
    assert_eq!(
        paths.iter().filter(|p| *p == "/app/spa").count(),
        1,
        "{paths:?}"
    );
    // Three requests in all (the testbed's own count): the budget is the
    // crawl's, the guess is not an extra request.
    assert_eq!(testbed.recorder().request_count() - before, 3);
    assert!(w.fake_pids().is_empty() && w.profiles().is_empty());

    // The output says the mode, the reason and the override commands.
    let text = w.text(
        &[
            "crawl",
            "start",
            &url,
            "--session",
            "alice",
            "--max-requests",
            "3",
            "--wait",
        ],
        0,
    );
    insta::assert_snapshot!(
        "crawl_mode_http_fallback_text",
        w.steady(&text, &[at.port()])
    );
    // bn-1fva: the overrides hold `--session alice`, a session the project
    // has: both are stored and shown.
    assert!(text.contains("--mode http") && text.contains("--mode browser"));
    drop(testbed);
}

// ---- pages that are not shells -----------------------------------------------------------

#[test]
fn the_testbed_login_page_and_a_static_article_pick_http_each_seed_requested_once() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let peer = Peer::start();
    // A Chromium is found: only the page decides.
    let w = World::new(&[at.port(), peer.addr.port()], true, None);

    let login = format!("http://{at}/app/login");
    let before = testbed.recorder().request_count();
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &login,
        "--session",
        "none",
        "--max-requests",
        "5",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(guess(&value)["mode"], "http", "{value:#}");
    assert_eq!(guess(&value)["indicated"], "http");
    assert_eq!(guess(&value)["reason"], "not-a-shell");
    assert_eq!(guess(&value)["facts"]["scripts"], 0);
    assert_eq!(guess(&value)["browser_available"], true);
    assert!(guess(&value)["browser_unavailable"].is_null());
    let paths = w.flow_paths();
    assert_eq!(
        paths.iter().filter(|p| *p == "/app/login").count(),
        1,
        "{paths:?}"
    );
    assert!(testbed.recorder().request_count() > before);

    let article = format!("http://{}/article", peer.addr);
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &article,
        "--session",
        "none",
        "--max-requests",
        "10",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(guess(&value)["mode"], "http", "{value:#}");
    assert_eq!(guess(&value)["reason"], "not-a-shell");
    assert_eq!(peer.asked_for("/article"), 1);
    // No browser was ever started.
    assert!(w.fake_pids().is_empty() && w.profiles().is_empty());
    drop(testbed);
}

#[test]
fn a_given_mode_skips_the_guess_and_spends_no_extra_unit() {
    let peer = Peer::start();
    let w = World::new(&[peer.addr.port()], true, None);
    let article = format!("http://{}/article", peer.addr);
    let args = |mode: Option<&'static str>| {
        let mut a = vec!["crawl", "start", &article, "--session", "none", "--wait"];
        if let Some(mode) = mode {
            a.extend(["--mode", mode]);
        }
        a.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let run = |mode| {
        let owned = args(mode);
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let (exit, value) = w.json(&refs);
        assert_eq!(exit, 0, "{value:#}");
        value
    };
    let guessed = run(None);
    let after_guessed = peer.connections();
    let given = run(Some("http"));
    let after_given = peer.connections();
    assert_eq!(guess(&guessed)["reason"], "not-a-shell");
    // With a mode given there is no guess at all.
    assert!(guess(&given).is_null(), "{given:#}");
    assert_eq!(given["crawl"]["settings"]["mode"], "http");
    // The same crawl: the same pages and the same requests at the peer
    // (two crawls, so twice the first), and the guess's fetch of the seed
    // is the crawl's own first request, not an extra one.
    assert_eq!(guessed["crawl"]["pages"], given["crawl"]["pages"]);
    assert_eq!(after_given - after_guessed, after_guessed);
    assert_eq!(peer.asked_for("/article"), 2, "once a crawl");
    assert_eq!(w.fake_pids().len(), 0);
}

// ---- --dry-run --------------------------------------------------------------------------

#[test]
fn dry_run_says_the_mode_is_decided_at_the_first_fetch_and_whether_a_chromium_was_found() {
    let peer = Peer::start();
    let url = format!("http://{}/article", peer.addr);
    let with = World::new(&[peer.addr.port()], true, None);
    let (exit, value) = with.json(&["crawl", "start", &url, "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["crawl"]["state"], "planned");
    assert_eq!(value["crawl"]["settings"]["mode"], "auto", "{value:#}");
    assert_eq!(guess(&value)["decided"], false, "{value:#}");
    assert_eq!(guess(&value)["browser_available"], true);
    assert!(guess(&value)["mode"].is_null());
    assert_eq!(overrides(&value).len(), 2);
    let text = with.text(&["crawl", "start", &url, "--dry-run"], 0);
    assert!(text.contains("mode: decided at the first fetch"), "{text}");
    // bn-2u5h: whether a Chromium was found is the block's, not the note's.
    assert!(text.contains("browser_available=true"), "{text}");
    assert_eq!(peer.connections(), 0, "a dry run sends nothing");
    assert!(with.fake_pids().is_empty(), "and launches nothing");
    drop(with);

    let without = World::new(&[peer.addr.port()], false, None);
    let text = without.text(&["crawl", "start", &url, "--dry-run"], 0);
    assert!(text.contains("mode: decided at the first fetch"), "{text}");
    assert!(text.contains("browser_available=false"), "{text}");
    insta::assert_snapshot!(
        "crawl_mode_dry_run_text",
        without.steady(&text, &[peer.addr.port()])
    );
    let (exit, value) = without.json(&["crawl", "start", &url, "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(guess(&value)["browser_available"], false);
    assert_eq!(peer.connections(), 0);
}

#[test]
fn a_bad_max_actions_is_refused_whatever_the_mode_guess() {
    let peer = Peer::start();
    let w = World::new(&[peer.addr.port()], false, None);
    let url = format!("http://{}/article", peer.addr);
    let (exit, value) = w.json(&["crawl", "start", &url, "--max-actions", "0", "--dry-run"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-option");
    // With --mode http the flag is still an error, as before.
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "http",
        "--max-actions",
        "5",
        "--dry-run",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "actions-without-browser");
    assert_eq!(peer.connections(), 0);
}

// ---- real Chromium, headless ---------------------------------------------------------------

/// Playwright's browsers of the real HOME.
fn playwright() -> PathBuf {
    std::env::var_os("PLAYWRIGHT_BROWSERS_PATH").map_or_else(
        || {
            PathBuf::from(std::env::var_os("HOME").expect("HOME"))
                .join(".cache")
                .join("ms-playwright")
        },
        PathBuf::from,
    )
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_the_spa_seed_with_no_mode_ends_in_browser_mode_and_reaches_a_browser_only_endpoint()
 {
    use teapot_testbed::endpoints::app::{spa, state};
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let before = state::counter("spa_api_items");
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], false, Some(playwright()));
    let sid = log_in(at);
    session(&w, "alice", &sid);
    let url = format!("http://{at}/app/spa");
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--session",
        "alice",
        "--max-time",
        "600",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let crawl = &value["crawl"];
    eprintln!("{}", serde_json::to_string_pretty(crawl).expect("json"));
    assert_eq!(
        crawl["state"],
        "completed",
        "{crawl:#}\njob ended because: {:?}",
        w.ended_because(crawl["job"].as_u64().unwrap_or(0))
    );
    assert_eq!(crawl["settings"]["mode"], "browser");
    assert_eq!(guess(&value)["mode"], "browser");
    assert_eq!(guess(&value)["reason"], "mount-element");
    assert_eq!(crawl["browser"]["sandbox"]["verified"], true, "{crawl:#}");
    // A browser-only endpoint: only the script, running, asks for it.
    assert!(state::counter("spa_api_items") > before, "not reached");
    assert!(
        spa::browser_only_api_paths().count() > 0,
        "the oracle is not empty"
    );
    // The seed's HTTP fetch is counted as a page, and nothing is left.
    assert!(crawl["pages"].as_u64().unwrap_or(0) >= 2, "{crawl:#}");
    assert_eq!(crawl["browser"]["cleaned_up"], true);
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    assert!(!value.to_string().contains(&sid));
    drop(testbed);
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_a_switched_crawl_with_max_requests_5_sends_at_most_5_in_all() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], false, Some(playwright()));
    session(&w, "alice", &log_in(at));
    let url = format!("http://{at}/app/spa");
    let before = testbed.recorder().request_count();
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--session",
        "alice",
        "--max-requests",
        "5",
        "--max-time",
        "600",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(guess(&value)["mode"], "browser", "{value:#}");
    let sent = testbed.recorder().request_count() - before;
    assert!(sent <= 5, "{sent} requests reached the peer");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    drop(testbed);
}

// ---- bn-3o32: a credential in the target never reaches an override line ---------------------

/// The seed with the three kinds of credential a target can hold: the user
/// information's password, a sensitive query name and a secret format under
/// a neutral name.
fn marked(base: &str) -> String {
    use crate::markers::{AKIA, TOKEN, USERINFO};
    let (scheme, rest) = base.split_once("://").expect("a url");
    format!("{scheme}://bob:{USERINFO}@{rest}?token={TOKEN}&ref={AKIA}")
}

/// Every override slot is null and the block says so (and carries the note).
fn assert_overrides_withheld(value: &Value, what: &str) {
    let g = guess(value);
    let slots = g["overrides"]
        .as_array()
        .unwrap_or_else(|| panic!("{what}: {value:#}"));
    assert_eq!(slots.len(), 2, "{what}: {value:#}");
    assert!(slots.iter().all(Value::is_null), "{what}: {value:#}");
    assert_eq!(g["overrides_redacted"], true, "{what}: {value:#}");
}

/// No marker anywhere in `value` but in `seeds` (the plan's echo of the
/// target as typed, which is not a command and is not this test's subject).
fn assert_no_marker_outside_seeds(value: &Value, what: &str) {
    fn walk(value: &Value, at: &str, what: &str) {
        match value {
            Value::String(text) => {
                for m in crate::markers::MARKERS {
                    assert!(!text.contains(m), "{what}: `{m}` at {at}: {text}");
                }
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, at, what)),
            Value::Object(map) => map
                .iter()
                .filter(|(k, _)| k.as_str() != "seeds")
                .for_each(|(k, v)| walk(v, &format!("{at}.{k}"), what)),
            _ => {}
        }
    }
    walk(value, "$", what);
}

#[test]
fn a_credential_in_the_target_leaves_every_mode_override_null_in_every_surface() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], true, None);
    session(&w, "alice", &log_in(at));
    let url = marked(&format!("http://{at}/app/spa"));
    let note = "redacted in that command";

    // Pending: a dry run (the mode is decided at the first fetch), as JSON
    // and as text.
    let (exit, dry) = w.json(&["crawl", "start", &url, "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_overrides_withheld(&dry, "dry run");
    assert_no_marker_outside_seeds(&dry, "dry run");
    let advice = dry["advice"].to_string();
    assert!(advice.contains(note), "{advice}");
    let text = w.text(&["crawl", "start", &url, "--dry-run"], 0);
    assert!(text.contains(note), "{text}");

    // Decided: the crawl goes on in browser mode in the same job, and its
    // result and its persisted status carry the same withheld slots.
    let (_, started) = w.json(&["crawl", "start", &url, "--session", "alice", "--wait"]);
    assert_no_marker_outside_seeds(&started, "crawl start");
    let (exit, status) = w.json(&["crawl", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(guess(&status)["decided"], true, "{status:#}");
    assert_overrides_withheld(&status, "persisted job");
    assert_no_marker_outside_seeds(&status, "crawl status");
    drop(w);

    // Decided in HTTP with no browser found: the advice says the browser was
    // indicated and what forces it; that line is withheld with the note.
    let w = World::new(&[at.port()], false, None);
    session(&w, "alice", &log_in(at));
    let (exit, done) = w.json(&["crawl", "start", &url, "--session", "alice", "--wait"]);
    assert_eq!(exit, 0, "{done:#}");
    assert_no_marker_outside_seeds(&done, "decided in http");
    let advice = done["advice"].to_string();
    assert!(advice.contains(note), "{advice}");
    let (_, status) = w.json(&["crawl", "status"]);
    assert_overrides_withheld(&status, "persisted http job");
    assert_no_marker_outside_seeds(&status, "http crawl status");
    let text = w.text(&["crawl", "start", &url, "--session", "alice", "--wait"], 0);
    assert!(text.contains(note), "{text}");
    for m in crate::markers::MARKERS {
        assert!(!advice.contains(m) && !text.contains(m), "{m}");
    }
    drop(testbed);
}

/// A credential as an older teapot wrote it into a crawl job row's override
/// slots (plain strings).
const LEGACY_TOKEN: &str = "L8legacy-token-3c1d97";

/// bn-3o32: a value read from storage is untrusted until the current rules
/// have classed it. A crawl job row in the shape an older teapot wrote (the
/// mode overrides as plain strings, no `overrides_redacted`) holds a token in
/// a query and a username alone in a second URL. `crawl status` (JSON and
/// text) never shows it; the slots are null and the flag is set.
#[test]
fn an_older_crawl_row_with_plain_string_overrides_never_shows_a_credential_again() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], false, None);
    session(&w, "alice", &log_in(at));
    let url = format!("http://{at}/app/spa");
    let (exit, done) = w.json(&["crawl", "start", &url, "--session", "alice", "--wait"]);
    assert_eq!(exit, 0, "{done:#}");
    let job = i64::try_from(done["crawl"]["job"].as_u64().expect("a job")).expect("small");
    let (exit, stopped) = w.json(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(exit, 0, "{stopped:#}");
    {
        let dir = teapot_store::project::ProjectDir::new(w.root().join("p"));
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        let text: String = conn
            .query_row("SELECT result FROM jobs WHERE id = ?1", [job], |r| r.get(0))
            .expect("a result");
        let mut result: Value = serde_json::from_str(&text).expect("json");
        let guess = result["mode_guess"].as_object_mut().expect("a mode guess");
        guess.insert(
            "overrides".to_owned(),
            serde_json::json!([
                format!("teapot crawl start {url}?token={LEGACY_TOKEN} --mode http"),
                "teapot crawl start 'url:http://a.test/* or url:http://L8legacy-user-1f2e@b.test/*' --mode browser",
            ]),
        );
        guess.remove("overrides_redacted");
        conn.execute(
            "UPDATE jobs SET result = ?1 WHERE id = ?2",
            (result.to_string(), job),
        )
        .expect("rewrite");
    }
    let id = job.to_string();
    let (exit, status) = w.json(&["crawl", "status", &id]);
    assert_eq!(exit, 0, "{status:#}");
    assert_overrides_withheld(&status, "an older row");
    let text = w.text(&["crawl", "status", &id], 0);
    for shown in [status.to_string(), text] {
        assert!(
            !shown.contains(LEGACY_TOKEN) && !shown.contains("L8legacy-user-1f2e"),
            "{shown}"
        );
    }
    drop(testbed);
}
