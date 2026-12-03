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
//! bn-3pp4, a session that authenticates with a header: `--dry-run` says
//! how the session authenticates in each mode and a browser crawl as a
//! session with nothing for the seeds is refused (fast, fake browser); the
//! ignored tests crawl the testbed's bearer area as a header session (the
//! token reaches the area and no other listener, is in no process argument
//! or environment of the browser, no output, no job row and no file but the
//! store) and stop at the first `401` to the header.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration; everything is on `127.0.0.1`.

use std::fmt::Write as _;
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
    _run: tempfile::TempDir,
    run_dir: PathBuf,
    ports: Vec<u16>,
    /// Playwright's browsers (the real HOME's), for the real tests.
    playwright: Option<PathBuf>,
    /// A `DISPLAY` for the engine: only for `--headed --dry-run`, which
    /// launches nothing (no display server is behind it).
    display: Option<&'static str>,
}

impl World {
    fn new(ports: &[u16], fake: bool, playwright: Option<PathBuf>) -> Self {
        Self::make_with(ports, fake, playwright, None, false)
    }

    fn make(
        ports: &[u16],
        fake: bool,
        playwright: Option<PathBuf>,
        display: Option<&'static str>,
    ) -> Self {
        Self::make_with(ports, fake, playwright, display, false)
    }

    fn challenge(ports: &[u16], playwright: PathBuf) -> Self {
        Self::make_with(ports, false, Some(playwright), None, true)
    }

    fn make_with(
        ports: &[u16],
        fake: bool,
        playwright: Option<PathBuf>,
        display: Option<&'static str>,
        challenge_fixture: bool,
    ) -> Self {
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
            // The browser runs with its profile as HOME: the log path is
            // written into the script.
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
            display,
        };
        world.write_pass(challenge_fixture);
        if challenge_fixture {
            let store = world.root().join("p/.teapot");
            fs::create_dir_all(&store).expect("project metadata");
            fs::write(
                store.join("config.toml"),
                "[challenge]\nclearance-cookies = { cloudflare = [\"teapot_clearance\"] }\n",
            )
            .expect("challenge config");
        }
        let pass = world.root().join("engagement.pass.toml");
        let mut start = vec![
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            pass.to_str().expect("pass path"),
        ];
        if challenge_fixture {
            start.push("--insecure");
        }
        let (exit, value) = world.json(&start);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = world.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        if challenge_fixture {
            let (exit, value) = world.json(&["scope", "add", "localhost"]);
            assert_eq!(exit, 0, "{value:#}");
        }
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn write_pass(&self, challenge_fixture: bool) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
        let names = if challenge_fixture {
            "names = [\"localhost\"]\n"
        } else {
            ""
        };
        let text = format!(
            "format = 1\nid = \"teapot-crawl-browser-cli\"\nname = \"teapot browser crawl cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-11yf\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\n{names}protocol = \"tcp\"\nports = [{}]\n",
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
            // Chromium's ProcessSingleton appends a socket name to TMPDIR;
            // the target-backed test root is too deep for Linux sun_path.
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
        if let Some(display) = self.display {
            command.env("DISPLAY", display);
        }
        command.output().expect("teapot runs")
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        if code(&out) != 0 {
            eprintln!(
                "teapot {:?} exited {}\nstdout:\n{}\nstderr:\n{}",
                args,
                code(&out),
                stdout(&out),
                stderr(&out)
            );
        }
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

    fn engine_logs(&self) -> String {
        let root = self.root().join("state/teapot/logs");
        let mut out = String::new();
        let Ok(entries) = fs::read_dir(root) else {
            return out;
        };
        for entry in entries.flatten() {
            if let Ok(text) = fs::read_to_string(entry.path()) {
                let _ = write!(out, "\n--- {} ---\n{text}", entry.path().display());
            }
        }
        out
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

    /// Browser processes whose command line still names this world's
    /// throwaway profile directory.
    fn live_profile_pids(&self) -> Vec<u32> {
        let marker = self
            .root()
            .join(".cache/teapot/browser-profiles")
            .to_string_lossy()
            .as_bytes()
            .to_vec();
        fs::read_dir("/proc").map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .flatten()
                    .filter_map(|entry| {
                        let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
                        let cmdline = fs::read(entry.path().join("cmdline")).ok()?;
                        cmdline
                            .windows(marker.len())
                            .any(|window| window == marker)
                            .then_some(pid)
                    })
                    .collect()
            },
        )
    }

    /// bn-d200: what the world's browser looks like to the test, for a
    /// failure message: the pids that name the profile directory and the
    /// start of each one's command line.
    fn browser_diagnosis(&self) -> String {
        let mut out = format!(
            "live_profile_pids {:?}, live_browser_proxy {:?}\n",
            self.live_profile_pids(),
            self.live_browser_proxy()
        );
        for pid in self.live_profile_pids() {
            if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) {
                let text = String::from_utf8_lossy(&cmdline).replace('\0', " ");
                let _ = writeln!(
                    out,
                    "pid {pid}: {}",
                    text.chars().take(300).collect::<String>()
                );
            }
        }
        out
    }

    /// bn-1nnn: the browser process of this world's profile and the port of
    /// its private solve listener. Of the processes [`World::live_profile_pids`]
    /// finds, only the browser process itself carries `--proxy-server`; its
    /// helpers (zygote, GPU, renderers, `--type=...`) name the profile too, and
    /// the first PID in `/proc` order is often one of them.
    ///
    /// bn-d200: Chromium rewrites its own argument area a moment after it
    /// starts, so `/proc/PID/cmdline` of the browser process then holds one
    /// string with spaces and no NUL bytes. A split on NUL alone saw the
    /// flags only in that first moment: alone the test read it in time, in a
    /// batch of browsers the read came late and never saw the proxy flag. The
    /// split is on NUL and on space (the two flags the test looks for hold no space).
    fn live_browser_proxy(&self) -> Option<(u32, u16)> {
        self.live_profile_pids().into_iter().find_map(|pid| {
            let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            Some((pid, browser_proxy_port(&cmdline)?))
        })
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

/// bn-d200: the solve-listener port in a browser process's
/// `/proc/PID/cmdline`, or `None` for a helper process (`--type=...`) or a
/// command line without the flag. Chromium rewrites its argument area soon
/// after it starts, so the bytes are either NUL-separated or one string with
/// spaces: split on both.
fn browser_proxy_port(cmdline: &[u8]) -> Option<u16> {
    let args: Vec<&[u8]> = cmdline.split(|byte| *byte == 0 || *byte == b' ').collect();
    if args.iter().any(|arg| arg.starts_with(b"--type=")) {
        return None;
    }
    args.iter().find_map(|arg| {
        std::str::from_utf8(arg)
            .ok()?
            .strip_prefix("--proxy-server=http://127.0.0.1:")?
            .parse()
            .ok()
    })
}

#[test]
fn the_browser_proxy_port_is_read_from_a_nul_split_or_a_space_rewritten_command_line() {
    let nul = b"/x/chrome\0--remote-debugging-pipe\0--proxy-server=http://127.0.0.1:4242\0--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\0about:blank\0";
    assert_eq!(browser_proxy_port(nul), Some(4242));
    // What Chromium leaves after it rewrites its argument area.
    let rewritten = b"/x/chrome --remote-debugging-pipe --proxy-server=http://127.0.0.1:4242 --host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 about:blank";
    assert_eq!(browser_proxy_port(rewritten), Some(4242));
    let helper = b"/x/chrome --type=zygote --proxy-server=http://127.0.0.1:4242";
    assert_eq!(browser_proxy_port(helper), None);
    assert_eq!(
        browser_proxy_port(b"/x/chrome_crashpad_handler --database=/p"),
        None
    );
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
fn real_chromium_scan_captures_testbed_clearance_retries_once_and_cleans_up() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.https_addr();
    let w = World::challenge(&[at.port()], playwright());
    let url = format!(
        "https://localhost:{}/app/challenge/clearance?q=seed",
        at.port()
    );

    // Seed history with the challenged flow; ordinary requests do not own a
    // job and therefore cannot solve it themselves.
    let (exit, seeded) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{seeded:#}");
    let flow = seeded["sent"]["flow"]
        .as_u64()
        .expect("challenged flow")
        .to_string();
    assert_eq!(seeded["sent"]["status"], 403, "{seeded:#}");
    assert!(
        seeded["sent"]["hops"][0]["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|tag| tag == "challenge")),
        "the seed flow must be classified as blocked by a challenge: {seeded:#}"
    );

    let (exit, scan) = w.json(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "xss.reflected",
        "--max-requests",
        "12",
        "--max-time",
        "120",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{scan:#}\n{}", w.engine_logs());
    assert_eq!(scan["scan"]["state"], "completed", "{scan:#}");
    let job = scan["scan"]["job"].as_u64().expect("scan job").to_string();
    let (exit, findings) = w.json(&["findings", "list", "--job", &job, "--ungrouped"]);
    assert_eq!(exit, 0, "{findings:#}");
    assert_eq!(
        findings["findings"]["total"], 0,
        "clearance acquisition is not a finding: {findings:#}"
    );

    // This fixture accepts only the cookie paired with the exact captured
    // browser User-Agent and TLS fingerprint. A completed 200 retry is thus
    // an end-to-end witness of real Chromium capture and application.
    let (exit, retries) = w.json(&["flows", "list", "tag:retry:clearance"]);
    assert_eq!(exit, 0, "{retries:#}");
    let retry_rows = retries["flows"].as_array().expect("retry flows");
    assert_eq!(retry_rows.len(), 1, "one bounded retry: {retries:#}");
    assert_eq!(retry_rows[0]["status"], 200, "{retries:#}");
    let blocked = retry_rows[0]["parent"]
        .as_u64()
        .expect("retry links to the blocked job flow");
    let (exit, blocked_flow) = w.json(&["flows", "show", &blocked.to_string()]);
    assert_eq!(exit, 0, "{blocked_flow:#}");
    assert_eq!(blocked_flow["flow"]["status"], 403, "{blocked_flow:#}");
    assert_eq!(blocked_flow["flow"]["origin"], "scan", "{blocked_flow:#}");
    assert!(
        blocked_flow["flow"]["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|tag| tag == "challenge")),
        "the retry parent is the blocked challenged job flow: {blocked_flow:#}"
    );

    let (exit, solve) = w.json(&["flows", "list", "tag:clearance-solve"]);
    assert_eq!(exit, 0, "{solve:#}");
    let solve_rows = solve["flows"].as_array().expect("solve flows");
    assert!(
        solve_rows.len() >= 2,
        "challenge and cookie reload: {solve:#}"
    );
    assert!(
        solve_rows
            .iter()
            .all(|row| row["origin"] == "clearance-solve"),
        "{solve:#}"
    );
    assert!(
        solve_rows.iter().all(|row| row["parent"] == blocked),
        "every solve flow links to the blocked job flow: {solve:#}"
    );

    let (exit, dropped) = w.json(&["clearances", "drop", "localhost"]);
    assert_eq!(exit, 0, "{dropped:#}");
    assert_eq!(dropped["clearance"]["dropped"], true, "{dropped:#}");

    assert!(w.profiles().is_empty(), "profiles left: {:?}", w.profiles());
    assert!(
        w.live_profile_pids().is_empty(),
        "browser processes left: {:?}",
        w.live_profile_pids()
    );
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(
        status["proxy"]["health"]["pending"]["active_jobs"], 0,
        "{status:#}"
    );
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_teapot_stop_during_clearance_solve_reaps_browser_and_closes_private_listener() {
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.https_addr();
    let w = World::challenge(&[at.port()], playwright());
    let url = format!(
        "https://localhost:{}/app/challenge/clearance?hold=1",
        at.port()
    );
    let (exit, seeded) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{seeded:#}");
    let flow = seeded["sent"]["flow"]
        .as_u64()
        .expect("challenged flow")
        .to_string();
    let (exit, started) = w.json(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "xss.reflected",
        "--max-requests",
        "12",
        "--max-time",
        "120",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{started:#}\n{}", w.engine_logs());
    let job = started["scan"]["job"].as_u64().expect("scan job");
    let mut browser = None;
    for _ in 0..300 {
        browser = w.live_browser_proxy();
        if browser.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let (pid, port) = browser.unwrap_or_else(|| {
        panic!(
            "clearance browser did not start: {}\n{}",
            w.browser_diagnosis(),
            w.engine_logs()
        )
    });
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(1),
    )
    .expect("private solve listener is live before stop");

    let (exit, stopped) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    for _ in 0..300 {
        if gone(pid)
            && TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(50),
            )
            .is_err()
            && w.profiles().is_empty()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        gone(pid),
        "clearance browser {pid} survived teapot stop: {}",
        w.engine_logs()
    );
    assert!(
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(100),
        )
        .is_err(),
        "private solve listener {port} survived teapot stop for job {job}: {}",
        w.engine_logs()
    );
    let profiles = w.profiles();
    assert!(
        profiles.is_empty(),
        "profiles left: {profiles:?}: {}",
        w.engine_logs()
    );
    let (exit, jobs) = w.json(&["jobs", "list"]);
    assert_eq!(exit, 0, "{jobs:#}");
    let row = jobs["jobs"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == job))
        .unwrap_or_else(|| panic!("stopped scan job {job} is not listed: {jobs:#}"));
    assert_eq!(row["state"], "stopped", "{row:#}");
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

// ---- bn-3pp4: a session that authenticates with a header ------------------------------

/// The planted bearer token: every assertion below says where it must not
/// be.
const BEARER_MARKER: &str = "MARKER-3pp4-bearer-6d0b";

/// Creates session `name` with `Authorization: VALUE` (from a file) and
/// `origins`.
fn header_session(w: &World, name: &str, value: &str, origins: &[String]) {
    let file = format!("{name}.header");
    fs::write(w.root().join(&file), format!("{value}\n")).expect("header file");
    let header = format!("Authorization: @{file}");
    let mut args = vec!["sessions", "create", name, "--header", header.as_str()];
    for origin in origins {
        args.extend(["--origin", origin.as_str()]);
    }
    let (exit, value) = w.json(&args);
    assert_eq!(exit, 0, "{value:#}");
}

/// Every file under `root` (any depth) whose bytes hold `marker`, except
/// those `skip` names.
fn files_holding(root: &Path, marker: &str, skip: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file()
                && !skip(&path)
                && fs::read(&path)
                    .is_ok_and(|b| b.windows(marker.len()).any(|w| w == marker.as_bytes()))
            {
                found.push(path);
            }
        }
    }
    found
}

/// The store (it holds the session's value and the flows as written, plan
/// 6.6) and the test's own input files.
fn store_or_input(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    name.starts_with("project.db") || name.ends_with(".header")
}

/// The processes of `pid`'s process group (the browser and its children).
fn process_group(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(n) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{n}/stat")) else {
            continue;
        };
        // Fields after the command's closing parenthesis: state, ppid, pgrp.
        let pgrp = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(2))
            .and_then(|p| p.parse::<u32>().ok());
        if n == pid || pgrp == Some(pid) {
            out.push(n);
        }
    }
    out
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine: the dry run in both modes, then the refusals, then where the token is not"
)]
fn dry_run_says_how_a_header_session_authenticates_and_one_that_cannot_is_refused() {
    let peer = Peer::start(nothing);
    let w = World::new(&[peer.addr.port()], true, None);
    let origin = format!("http://{}", peer.addr);
    let value = format!("Bearer {BEARER_MARKER}");
    header_session(&w, "bearer", &value, std::slice::from_ref(&origin));
    let url = format!("{origin}/app/bearer");
    let browser = [
        "crawl",
        "start",
        url.as_str(),
        "--mode",
        "browser",
        "--session",
        "bearer",
        "--dry-run",
    ];
    let (exit, planned) = w.json(&browser);
    assert_eq!(exit, 0, "{planned:#}");
    let auth = &planned["crawl"]["auth"];
    assert_eq!(auth["using"], "header", "{auth:#}");
    assert_eq!(auth["headers"], serde_json::json!(["Authorization"]));
    assert_eq!(auth["origins"], serde_json::json!([origin]));
    assert_eq!(auth["header_seeds"], 1);
    assert_eq!(auth["cookies"], 0);
    let how = auth["how"].as_str().expect("how");
    assert!(how.contains("proxy listener adds Authorization"), "{how}");
    assert!(how.contains("never holds the value"), "{how}");
    assert!(
        planned["advice"].as_array().is_some_and(|a| a
            .iter()
            .any(|x| x["type"] == "session-auth" && x["message"] == how)),
        "{planned:#}"
    );
    // The text says it too.
    let text = w.run(&browser);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    assert!(
        stdout(&text).contains("proxy listener adds Authorization"),
        "{}",
        stdout(&text)
    );
    // In HTTP mode the session sender applies it.
    let (exit, http) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "http",
        "--session",
        "bearer",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{http:#}");
    let how_http = http["crawl"]["auth"]["how"].as_str().expect("how");
    assert!(how_http.contains("session sender"), "{how_http}");
    // A session whose header goes only to the seed's host over https has
    // nothing for an http seed: refused before anything, dry run or not.
    header_session(&w, "tls-only", &value, &[format!("https://{}", peer.addr)]);
    for dry in [true, false] {
        let mut args = vec![
            "crawl",
            "start",
            url.as_str(),
            "--mode",
            "browser",
            "--session",
            "tls-only",
        ];
        if dry {
            args.push("--dry-run");
        }
        let (exit, refused) = w.json(&args);
        assert_eq!(exit, 1, "{refused:#}");
        assert_eq!(
            refused["error"]["reason"], "session-no-credential",
            "{refused:#}"
        );
        assert!(
            refused["error"]["fix"]
                .as_str()
                .is_some_and(|f| f.starts_with("teapot sessions show tls-only")),
            "{refused:#}"
        );
        assert!(
            refused["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("would not be authenticated")),
            "{refused:#}"
        );
        assert!(!refused.to_string().contains(BEARER_MARKER));
    }
    // An unknown session says so, as before.
    let (exit, unknown) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "nobody",
        "--dry-run",
    ]);
    assert_eq!(exit, 1, "{unknown:#}");
    assert_eq!(unknown["error"]["reason"], "no-such-session");
    assert!(w.fake_pids().is_empty(), "nothing was launched");
    assert!(w.profiles().is_empty(), "no profile was made");
    assert_eq!(peer.connections(), 0, "nothing was sent");
    for out in [&planned, &http] {
        assert!(!out.to_string().contains(BEARER_MARKER), "{out:#}");
    }
    assert!(!stdout(&text).contains(BEARER_MARKER) && !stderr(&text).contains(BEARER_MARKER));
    let leaked = files_holding(w.root(), BEARER_MARKER, &store_or_input);
    assert!(leaked.is_empty(), "the token is in {leaked:?}");
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
#[allow(
    clippy::too_many_lines,
    reason = "one crawl as a header session: every place the token may and may not be, in order"
)]
fn real_chromium_crawls_the_bearer_area_as_a_header_session_and_no_other_origin_gets_the_token() {
    use teapot_testbed::endpoints::app::{bearer, state};
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let before: Vec<(&str, u64)> = ["bearer_ok", "bearer_refused"]
        .into_iter()
        .map(|n| (n, state::counter(n)))
        .collect();
    let moved = |name: &str| {
        state::counter(name)
            - before
                .iter()
                .find(|(n, _)| *n == name)
                .map_or(0, |(_, v)| *v)
    };
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    // Three other listeners the page loads from: a third party in scope and
    // on the pass (another origin: another port); the same address the
    // session names only over https (the page asks it over http); and a
    // name the scope does not hold, on no pass port.
    let third = Peer::start(nothing);
    let downgraded = Peer::start(nothing);
    let off = Peer::start(nothing);
    let off_base = format!("http://localhost:{}", off.addr.port());
    bearer::set_token(Some(BEARER_MARKER)).expect("token");
    bearer::set_others(&[
        &format!("http://{}", third.addr),
        &format!("http://{}", downgraded.addr),
        &off_base,
    ])
    .expect("others");
    let w = World::new(
        &[at.port(), third.addr.port(), downgraded.addr.port()],
        false,
        Some(playwright()),
    );
    header_session(
        &w,
        "bearer",
        &format!("Bearer {BEARER_MARKER}"),
        &[
            format!("http://{at}"),
            format!("https://{}", downgraded.addr),
        ],
    );
    let url = format!("http://{at}/app/bearer");
    let (exit, started) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "bearer",
        "--max-time",
        "600",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    assert_eq!(started["crawl"]["auth"]["using"], "header", "{started:#}");
    let job = started["crawl"]["job"].as_u64().expect("job");
    // The browser never holds the token: not in any argument or the
    // environment of any process of its group.
    let pid = w.until_browser(job);
    let mut read = 0;
    for p in process_group(pid) {
        for what in ["cmdline", "environ"] {
            if let Ok(bytes) = fs::read(format!("/proc/{p}/{what}")) {
                read += 1;
                assert!(
                    !bytes
                        .windows(BEARER_MARKER.len())
                        .any(|w| w == BEARER_MARKER.as_bytes()),
                    "the token is in process {p}'s {what}"
                );
            }
        }
    }
    assert!(read >= 2, "the browser's own process was read");
    let status = w.until_ended(job);
    bearer::set_token(None).expect("default");
    bearer::set_others(&[]).expect("clear");
    let crawl = &status["crawl"];
    eprintln!("{}", serde_json::to_string_pretty(crawl).expect("json"));
    assert_eq!(crawl["state"], "completed", "{crawl:#}");
    // (1) The area that takes only the bearer token was crawled with it:
    // the page, both API calls (the page's own header replaced), both
    // linked pages; not one request reached it without the token.
    let ok = moved("bearer_ok");
    assert!(ok >= 5, "bearer_ok moved {ok}");
    assert_eq!(
        moved("bearer_refused"),
        0,
        "a request reached the area without the token"
    );
    let headers = &crawl["browser"]["session_headers"];
    assert_eq!(
        headers["names"],
        serde_json::json!(["Authorization"]),
        "{headers:#}"
    );
    assert!(
        headers["applied"].as_u64().unwrap_or(0) >= ok,
        "{headers:#}"
    );
    assert!(
        headers["replaced"].as_u64().unwrap_or(0) >= 1,
        "{headers:#}"
    );
    assert!(
        headers["withheld"].as_u64().unwrap_or(0) >= 2,
        "{headers:#}"
    );
    assert!(headers["rejected_at"].is_null(), "{headers:#}");
    // (2) At the peers: the third party and the downgraded scheme were
    // asked (the pixel and the beacon) and got no credential; the
    // out-of-scope name got no connection at all.
    for (what, peer) in [("third party", &third), ("downgraded scheme", &downgraded)] {
        let heads = peer.heads();
        assert!(!heads.is_empty(), "the page did not load the {what}");
        for head in &heads {
            assert!(
                !head.contains(BEARER_MARKER),
                "the token reached the {what}: {head}"
            );
            assert!(
                !head.to_ascii_lowercase().contains("\nauthorization:"),
                "an Authorization reached the {what}: {head}"
            );
        }
        eprintln!(
            "the {what} saw {} request(s), none with the token",
            heads.len()
        );
    }
    assert_eq!(
        off.connections(),
        0,
        "the off-scope listener saw a connection"
    );
    let refused = crawl["browser"]["refused"].as_array().expect("refused");
    assert!(
        refused.iter().any(|r| r["reason"] == "out-of-scope"
            && r["what"]
                .as_str()
                .is_some_and(|w| w.contains(&off_base[7..]))),
        "{refused:?}"
    );
    // The page's own header is reported on its flow.
    let (exit, flows) = w.json(&["flows", "list", "tag:session-header-replaced"]);
    assert_eq!(exit, 0, "{flows:#}");
    assert!(
        flows["flows"].as_array().is_some_and(|f| !f.is_empty()),
        "{flows:#}"
    );
    // (3) The token is in no output, no job row and no file but the store.
    let (_, jobs) = w.json(&["jobs", "list"]);
    for out in [&started, &status, &flows, &jobs] {
        assert!(!out.to_string().contains(BEARER_MARKER), "{out:#}");
    }
    let dir = teapot_store::project::ProjectDir::new(w.root().join("p"));
    let conn = teapot_store::open::open_read(&dir).expect("read the store");
    let row: String = conn
        .query_row(
            "SELECT settings || COALESCE(result, '') || COALESCE(end_reason, '') FROM jobs WHERE id = ?1",
            [i64::try_from(job).expect("id")],
            |r| r.get(0),
        )
        .expect("the job row");
    assert!(
        row.contains("Authorization") && !row.contains(BEARER_MARKER),
        "{row}"
    );
    let leaked = files_holding(w.root(), BEARER_MARKER, &store_or_input);
    assert!(leaked.is_empty(), "the token is in {leaked:?}");
    assert_eq!(crawl["browser"]["cleaned_up"], true);
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    drop(testbed);
}

#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_stops_at_the_first_401_to_the_header_and_sends_nothing_more() {
    use teapot_testbed::endpoints::app::{bearer, state};
    let _serial = TESTBED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let start: Vec<u64> = ["bearer_ok", "bearer_refused", "app_requests"]
        .iter()
        .map(|n| state::counter(n))
        .collect();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    bearer::set_token(Some(BEARER_MARKER)).expect("token");
    let w = World::new(&[at.port()], false, Some(playwright()));
    let stale = format!("Bearer {BEARER_MARKER}-stale");
    header_session(&w, "stale", &stale, &[format!("http://{at}")]);
    let url = format!("http://{at}/app/bearer");
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "browser",
        "--session",
        "stale",
        "--wait",
    ]);
    bearer::set_token(None).expect("default");
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "session-header-rejected",
        "{value:#}"
    );
    let message = value["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("401") && message.contains("/app/bearer"),
        "{message}"
    );
    assert!(
        value["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot sessions show stale")),
        "{value:#}"
    );
    let now: Vec<u64> = ["bearer_ok", "bearer_refused", "app_requests"]
        .iter()
        .map(|n| state::counter(n))
        .collect();
    // One request with the header reached the testbed, was refused, and
    // nothing followed it.
    assert_eq!(now[0] - start[0], 0, "bearer_ok");
    assert_eq!(now[1] - start[1], 1, "bearer_refused");
    assert_eq!(now[2] - start[2], 1, "app_requests");
    let (exit, status) = w.json(&["crawl", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["crawl"]["state"], "failed");
    assert_eq!(status["crawl"]["reason"], "session-header-rejected");
    let headers = &status["crawl"]["browser"]["session_headers"];
    assert_eq!(headers["applied"], 1, "{headers:#}");
    assert!(
        headers["rejected_at"]
            .as_str()
            .is_some_and(|u| u.contains("/app/bearer"))
    );
    assert_eq!(status["crawl"]["browser"]["cleaned_up"], true);
    for out in [&value, &status] {
        assert!(!out.to_string().contains(BEARER_MARKER), "{out:#}");
    }
    let leaked = files_holding(w.root(), BEARER_MARKER, &store_or_input);
    assert!(leaked.is_empty(), "the token is in {leaked:?}");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
    drop(testbed);
}
