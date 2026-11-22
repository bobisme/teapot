//! CLI tests of `crawl start --mode browser`. Owner: bn-11yf (M4,
//! notes/m4-layout.md).
//!
//! The built binary, a real engine (`proxy start --detach`) on loopback,
//! private HOME and XDG directories on disk (the workspace's `target/`, so
//! browser profiles never land in /tmp), a pass that lists only loopback
//! ports this test opened.
//!
//! Fast tests use a fake `chromium` on the engine's PATH (a script that
//! speaks just enough `DevTools`): `--dry-run` shows the flags and launches
//! nothing; `--headed` changes only the flag list; a browser whose
//! renderers cannot be verified under seccomp mode 2 is refused
//! (`browser-sandbox-off`, exit 2) and nothing is left behind.
//!
//! The ignored tests drive Playwright's real Chromium, headless (run with
//! `--ignored`): the testbed SPA crawled as alice reaches every browser-only
//! endpoint, the off-scope fetch is refused with no connection at the
//! counting peer, the renderers' seccomp mode 2 is in the result, alice's
//! cookie (never bob's) reaches the in-scope peer, a cookie set through the
//! job listener is in alice's session after, and no browser process or
//! profile is left after the job, after `crawl stop` and after a budget
//! end.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration; everything is on `127.0.0.1`.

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
use teapot_store::config::browser::SANDBOX_OFF;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one exchange.
const GUARD: Duration = Duration::from_secs(30);

/// The real tests that crawl the testbed's SPA take turns: its counters and
/// its off-scope setting are per process.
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

/// A loopback server that counts connections and keeps each request head.
struct Peer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Peer {
    /// Answers every request with `answer(path)`; its thread ends with the
    /// test process.
    fn start(answer: fn(&str) -> String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connections = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(Mutex::new(Vec::new()));
        {
            let (connections, heads) = (Arc::clone(&connections), Arc::clone(&heads));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(GUARD));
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
                    let _ = stream.write_all(answer(&path).as_bytes());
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

    fn heads(&self) -> Vec<String> {
        self.heads.lock().expect("heads").clone()
    }
}

/// A page that sets a cookie.
fn cookie_page(_path: &str) -> String {
    let body = "<html><head><title>c</title></head><body><p>hello</p></body></html>";
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: seen=yes; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn nothing(_path: &str) -> String {
    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
}

struct World {
    tmp: tempfile::TempDir,
    run: tempfile::TempDir,
    ports: Vec<u16>,
    /// Playwright's browsers (the real HOME's), for the real tests.
    playwright: Option<PathBuf>,
    /// A `DISPLAY` for the engine: only for `--headed --dry-run`, which
    /// launches nothing (no display server is behind it).
    display: Option<&'static str>,
}

impl World {
    fn new(ports: &[u16], fake: bool, playwright: Option<PathBuf>) -> Self {
        Self::make(ports, fake, playwright, None)
    }

    fn make(
        ports: &[u16],
        fake: bool,
        playwright: Option<PathBuf>,
        display: Option<&'static str>,
    ) -> Self {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        for dir in ["bin", "p", "fake-log"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        // The runtime directory holds only sockets, and a socket path under
        // `target/` is longer than a Unix socket allows.
        let run = tempfile::tempdir().expect("runtime dir");
        fs::set_permissions(run.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        if fake {
            let exe = tmp.path().join("bin").join("chromium");
            // The browser runs with its profile as HOME: the log path is
            // written into the script.
            let log = tmp.path().join("fake-log");
            fs::write(&exe, FAKE_CHROMIUM.replace("@LOG@", &log.to_string_lossy())).expect("fake");
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let world = Self {
            tmp,
            run,
            ports: ports.to_vec(),
            playwright,
            display,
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
            "format = 1\nid = \"teapot-crawl-browser-cli\"\nname = \"teapot browser crawl cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-11yf\"\n\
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
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.run.path())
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
        if let Some(display) = self.display {
            command.env("DISPLAY", display);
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

    /// The browser profiles under the engine's cache directory.
    fn profiles(&self) -> Vec<PathBuf> {
        fs::read_dir(self.root().join(".cache/teapot/browser-profiles"))
            .map_or_else(|_| Vec::new(), |d| d.flatten().map(|e| e.path()).collect())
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

    /// Polls `crawl status JOB` until it is not running (hang guard: 600
    /// polls of 100 ms).
    fn until_ended(&self, job: u64) -> Value {
        let id = job.to_string();
        for _ in 0..600 {
            let (exit, status) = self.json(&["crawl", "status", &id]);
            assert_eq!(exit, 0, "{status:#}");
            let state = status["crawl"]["state"].as_str().unwrap_or_default();
            if state != "running" && state != "ending" {
                return status;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("crawl {job} did not end within the hang guard");
    }

    /// Polls `crawl status JOB` until the browser runs; its PID.
    fn until_browser(&self, job: u64) -> u32 {
        let id = job.to_string();
        for _ in 0..600 {
            let (_, status) = self.json(&["crawl", "status", &id]);
            if let Some(pid) = status["crawl"]["browser"]["pid"].as_u64() {
                return u32::try_from(pid).expect("pid");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("crawl {job}'s browser did not start within the hang guard");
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

// ---- fast: a fake browser ----------------------------------------------------------

#[test]
fn dry_run_shows_the_flags_and_launches_nothing() {
    let peer = Peer::start(nothing);
    let w = World::new(&[peer.addr.port()], true, None);
    let url = format!("http://{}/", peer.addr);
    let (exit, value) = w.json(&["crawl", "start", &url, "--mode", "browser", "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    let browser = &value["crawl"]["browser"];
    assert_eq!(browser["headless"], true, "{value:#}");
    assert_eq!(browser["found_by"], "path");
    let args: Vec<&str> = browser["args"]
        .as_array()
        .expect("args")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(args.contains(&"--headless=new"), "{args:?}");
    assert!(args.contains(&"--deny-permission-prompts"), "{args:?}");
    assert!(
        args.iter().any(|a| a.starts_with("--proxy-server=")),
        "{args:?}"
    );
    for arg in &args {
        let switch = arg.split('=').next().unwrap_or_default();
        assert!(!SANDBOX_OFF.contains(&switch), "{arg}");
    }
    assert!(value["crawl"]["job"].is_null(), "{value:#}");
    // --headed needs a display, and this engine has none.
    let (exit, refused) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--headed",
        "--dry-run",
    ]);
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "no-display", "{refused:#}");
    assert!(w.fake_pids().is_empty(), "nothing was launched");
    assert!(w.profiles().is_empty(), "no profile was made");
    drop(w);
    // With a DISPLAY (nothing behind it: a dry run launches nothing),
    // --headed is the same list without the headless switches.
    let w = World::make(
        &[peer.addr.port()],
        true,
        None,
        Some(":teapot-no-such-display"),
    );
    let (exit, headed) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--headed",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{headed:#}");
    let headed_args: Vec<&str> = headed["crawl"]["browser"]["args"]
        .as_array()
        .expect("args")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!headed_args.contains(&"--headless=new"), "{headed_args:?}");
    assert_eq!(headed["crawl"]["browser"]["headless"], false);
    assert!(w.fake_pids().is_empty(), "nothing was launched");
    assert!(w.profiles().is_empty(), "no profile was made");
    assert_eq!(peer.connections(), 0, "nothing was sent");
}

#[test]
fn a_browser_whose_sandbox_cannot_be_verified_is_refused_and_leaves_nothing() {
    let peer = Peer::start(nothing);
    let w = World::new(&[peer.addr.port()], true, None);
    let url = format!("http://{}/", peer.addr);
    let (exit, value) = w.json(&["crawl", "start", &url, "--mode", "browser", "--wait"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "browser-sandbox-off", "{value:#}");
    let text = value.to_string();
    assert!(text.contains("sandbox"), "{value:#}");
    let pids = w.fake_pids();
    assert_eq!(pids.len(), 1, "one launch, never another way: {pids:?}");
    for pid in pids {
        assert!(gone(pid), "browser {pid} left");
        let cdp =
            fs::read_to_string(w.root().join(format!("fake-log/{pid}/cdp"))).unwrap_or_default();
        assert!(
            !cdp.contains("Page.navigate"),
            "no page was asked for: {cdp}"
        );
    }
    assert!(w.profiles().is_empty(), "profiles left: {:?}", w.profiles());
    assert_eq!(peer.connections(), 0, "nothing was sent");
    // The job's result has the report.
    let (exit, status) = w.json(&["crawl", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["crawl"]["state"], "failed");
    assert_eq!(status["crawl"]["reason"], "browser-sandbox-off");
    assert_eq!(
        status["crawl"]["browser"]["sandbox"]["verified"], false,
        "{status:#}"
    );
    assert_eq!(status["crawl"]["browser"]["cleaned_up"], true, "{status:#}");
}

#[test]
fn max_actions_needs_browser_mode() {
    let peer = Peer::start(nothing);
    let w = World::new(&[peer.addr.port()], true, None);
    let url = format!("http://{}/", peer.addr);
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
}

// ---- real Chromium, headless ---------------------------------------------------------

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

/// One request; the response as text.
fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(at).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs alice in at the testbed; her `sid` value.
fn log_in(at: SocketAddr) -> String {
    log_in_as(at, "alice", "alice-pass-1")
}

/// Logs `user` in at the testbed; the `sid` value.
fn log_in_as(at: SocketAddr, user: &str, password: &str) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let body =
        format!("username={user}&password={password}&csrf_token={token}&next=%2Fapp%2Faccount");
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

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one session: the browser crawl's outcomes in order"
)]
fn real_chromium_crawls_the_testbed_spa_as_alice_and_refuses_the_off_scope_fetch() {
    use teapot_testbed::endpoints::app::{spa, state};
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The testbed's counters are per process: compare with their values now.
    let start: Vec<(&str, u64)> = spa::counter_names()
        .into_iter()
        .chain(["account_delete", "logout"])
        .map(|n| (n, state::counter(n)))
        .collect();
    let before = |name: &str| {
        start
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, v)| *v)
    };
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    // The off-scope peer: a name the scope does not hold, a port the pass
    // does not list. It must see no connection at all.
    let off = Peer::start(nothing);
    spa::set_offscope(Some(&format!("http://localhost:{}", off.addr.port()))).expect("off-scope");
    let w = World::new(&[at.port()], false, Some(playwright()));
    let sid = log_in(at);
    session(&w, "alice", &sid);
    let url = format!("http://{at}/app/spa");
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "alice",
        "--max-time",
        "600",
        "--wait",
    ]);
    spa::set_offscope(None).expect("clear");
    assert_eq!(exit, 0, "{value:#}");
    let crawl = &value["crawl"];
    eprintln!("{}", serde_json::to_string_pretty(crawl).expect("json"));
    assert_eq!(crawl["state"], "completed", "{crawl:#}");
    let browser = &crawl["browser"];
    // (d) The renderers ran under seccomp mode 2, and the result says so.
    assert_eq!(browser["sandbox"]["verified"], true, "{browser:#}");
    let renderers = browser["sandbox"]["renderers"]
        .as_array()
        .expect("renderers");
    assert_ne!(renderers.len(), 0);
    assert!(renderers.iter().all(|r| r["seccomp"] == 2), "{renderers:?}");
    // (a) Every browser-only GET endpoint of the catalogue (the oracle) was
    // reached as alice. The one POST (feedback) is a form, which `--forms
    // get` (the default) never sends: it is listed as skipped.
    let mut checked = 0;
    for entry in spa::CATALOGUE
        .iter()
        .filter(|e| e.browser_only && matches!(e.kind, spa::Kind::Api))
    {
        for name in entry.counters {
            let seen = state::counter(name) - before(name);
            if entry.page.method == "GET" {
                assert!(seen >= 1, "{} ({name}) was not reached", entry.page.path);
                checked += 1;
            } else {
                assert_eq!(seen, 0, "{} ({name}) was sent", entry.page.path);
            }
        }
    }
    assert!(checked >= 5, "the oracle checked {checked} endpoints");
    assert!(
        browser["skipped_actions"]
            .as_array()
            .is_some_and(|s| s.iter().any(|x| x["reason"] == "post-form")),
        "{browser:#}"
    );
    // The off-scope script fetch: refused at the job listener with its
    // reason, every time the page loaded, and not one connection at the
    // peer (nor a hit at the testbed's own off-scope counter).
    assert_eq!(
        state::counter("spa_offscope_hits"),
        before("spa_offscope_hits")
    );
    assert_eq!(off.connections(), 0, "the off-scope peer saw a connection");
    let refused = browser["refused"].as_array().expect("refused");
    let offscope = refused
        .iter()
        .filter(|r| {
            r["reason"] == "out-of-scope"
                && r["what"]
                    .as_str()
                    .is_some_and(|w| w.contains(&format!("localhost:{}", off.addr.port())))
        })
        .count();
    assert!(offscope >= 1, "{refused:?}");
    eprintln!("the off-scope fetch was refused {offscope} time(s)");
    assert!(crawl["refused_total"].as_u64().unwrap_or(0) >= 1);
    // Nothing destructive ran; the avoided button is listed with its word.
    for name in ["spa_delete_account", "account_delete", "logout"] {
        assert_eq!(state::counter(name), before(name), "{name}");
    }
    assert!(
        browser["avoided_actions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["selector"] == "#btn-delete")),
        "{browser:#}"
    );
    // Every browser request went through the job (its count is the job's;
    // the cookie test checks it against a peer's count); the browser's own
    // traffic is counted apart.
    assert!(
        browser["requests"].as_u64().unwrap_or(0) >= 10,
        "{browser:#}"
    );
    assert!(browser["own_traffic"].is_u64(), "{browser:#}");
    // (b) No browser process or profile is left after the job.
    assert_eq!(browser["cleaned_up"], true);
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    // The credential is printed nowhere.
    assert!(!value.to_string().contains(&sid));
    // bn-y140: the browser crawl's flows are alice's, so the SPA's API
    // compares as bob and as nobody with no `--reference`: no shape is
    // skipped `no-reference-session`, and every reference is alice.
    let bob = log_in_as(at, "bob", "bob-pass-1");
    session(&w, "bob", &bob);
    let (exit, compared) = w.json(&[
        "authz",
        "compare",
        "path:/app/api/spa/",
        "--sessions",
        "bob,anon",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{compared:#}");
    let c = &compared["comparison"];
    eprintln!("{}", c["summary"]);
    assert_eq!(c["skipped_no_reference"], 0, "{c:#}");
    let rows = c["rows"].as_array().expect("rows");
    assert!(!rows.is_empty(), "{c:#}");
    for row in rows {
        assert_ne!(row["reason"], "no-reference-session", "{row:#}");
        assert_eq!(row["reference"], "alice", "{row:#}");
    }
    assert!(!compared.to_string().contains(&sid) && !compared.to_string().contains(&bob));
    drop(testbed);
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_sends_alices_cookie_never_bobs_and_the_session_learns_a_new_one() {
    let site = Peer::start(cookie_page);
    let w = World::new(&[site.addr.port()], false, Some(playwright()));
    session(&w, "alice", "alice-cookie-value-1");
    session(&w, "bob", "bob-cookie-value-2");
    let url = format!("http://{}/start", site.addr);
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "alice",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let heads = site.heads();
    let pages: Vec<&String> = heads
        .iter()
        .filter(|h| h.starts_with("GET /start"))
        .collect();
    assert!(!pages.is_empty(), "{heads:?}");
    for head in &pages {
        assert!(head.contains("sid=alice-cookie-value-1"), "{head}");
    }
    assert!(
        !heads.iter().any(|h| h.contains("bob-cookie-value-2")),
        "{heads:?}"
    );
    // The job's request count is the peer's: nothing reached it around the
    // job, and the job counted nothing that did not reach it.
    let browser = &value["crawl"]["browser"];
    assert_eq!(
        browser["requests"].as_u64(),
        u64::try_from(heads.len()).ok(),
        "{browser:#} {heads:?}"
    );
    assert_eq!(site.connections(), heads.len());
    // The cookie the page set through the job listener is alice's now.
    let (exit, shown) = w.json(&["sessions", "show", "alice"]);
    assert_eq!(exit, 0, "{shown:#}");
    let learned = shown["session"]["cookies"]
        .as_array()
        .expect("cookies")
        .iter()
        .any(|c| c["name"] == "seen");
    assert!(learned, "{shown:#}");
    let (_, bob) = w.json(&["sessions", "show", "bob"]);
    assert!(!bob.to_string().contains("\"seen\""), "{bob:#}");
    assert!(!value.to_string().contains("alice-cookie-value-1"));
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_is_ended_by_crawl_stop_and_by_a_time_budget() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(&[at.port()], false, Some(playwright()));
    session(&w, "alice", &log_in(at));
    let url = format!("http://{at}/app/spa");
    // crawl stop while the browser runs.
    let (exit, started) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "alice",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    let job = started["crawl"]["job"].as_u64().expect("job");
    let pid = w.until_browser(job);
    let (exit, stopped) = w.json(&["crawl", "stop", &job.to_string()]);
    assert_eq!(exit, 0, "{stopped:#}");
    let ended = w.until_ended(job);
    assert_eq!(ended["crawl"]["state"], "stopped", "{ended:#}");
    assert_eq!(ended["crawl"]["browser"]["cleaned_up"], true, "{ended:#}");
    assert!(gone(pid), "browser {pid} left after crawl stop");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    // A time budget of 5 s ends it the same way.
    let (exit, started) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "alice",
        "--max-time",
        "5",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    let job = started["crawl"]["job"].as_u64().expect("job");
    let pid = w.until_browser(job);
    let ended = w.until_ended(job);
    assert_eq!(ended["crawl"]["state"], "budget", "{ended:#}");
    assert_eq!(ended["crawl"]["browser"]["cleaned_up"], true, "{ended:#}");
    assert!(gone(pid), "browser {pid} left after the budget");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    // teapot stop with a crawl running ends it too.
    let (exit, started) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "alice",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    let job = started["crawl"]["job"].as_u64().expect("job");
    let pid = w.until_browser(job);
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    let ended = w.until_ended(job);
    assert_ne!(ended["crawl"]["state"], "running", "{ended:#}");
    for _ in 0..300 {
        if gone(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(gone(pid), "browser {pid} left after teapot stop");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    drop(testbed);
}
