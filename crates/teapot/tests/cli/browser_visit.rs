//! CLI tests of `teapot browser visit` (bn-32o40, bn-34q2l, bn-xvwu9): the
//! victim browser of Scourge's stored-script oracle.
//!
//! The built binary, a real engine (`proxy start --detach`) on loopback,
//! private HOME and XDG directories under the workspace's `target/`, a pass
//! that lists only the loopback ports this test opened.
//!
//! Fast tests (in `just check`) check the command line before any job and
//! use a fake `chromium` (no renderers, so its sandbox can never be
//! verified): the visit fails `browser-sandbox-off` before any page and
//! leaves nothing.
//!
//! The ignored tests drive Playwright's real Chromium, headless, sandbox on
//! (`just browser-tests`, name rule `real_chromium_`), against lab pages
//! this test serves on two loopback ports: the target origin and another
//! origin that must never be reached. One test per acceptance line of the
//! three bones:
//!
//! - a visit with a session, actions and a sentinel returns per-action
//!   results, the flow IDs and the calls with their context;
//! - a cross-origin sub-resource is refused and recorded, and a dialog is
//!   dismissed and recorded;
//! - the verifier's call reports world `verifier`, a page script's `page`,
//!   and a same-origin frame's call is not top with the frame's URL;
//! - the caps on calls and argument bytes hold and the excess is counted;
//! - another project cannot read the visit's flows or calls;
//! - the result has every field Scourge's `browser-oracle.v1.json` reads.
//!
//! Every wait has a hang guard; everything is on `127.0.0.1`.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use teapot_test_support::facility::{Facility, needs};
use teapot_test_support::shadow::tcp_v4_shadowed;
use teapot_test_support::sock::bounded_within;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one exchange with the lab server.
const GUARD: Duration = Duration::from_secs(30);

/// A fake Chromium (as in `crawl_browser.rs`): answers `DevTools` on fds
/// 3/4 until `Browser.close`; it has no renderers.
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

type Route = dyn Fn(&str) -> String + Send + Sync;

/// A loopback HTTP server: counts connections and keeps each request head.
struct Site {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Site {
    fn start(route: Arc<Route>) -> Self {
        let listener = tcp_v4_shadowed();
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
                    heads.lock().expect("heads").push(text.clone());
                    // Review th-1nowxa round 2: a WebSocket handshake is
                    // answered with a valid `101` that sets a cookie, and
                    // the socket is held open a while.
                    if let Some(answer) = websocket_answer(&text) {
                        let _ = stream.write_all(answer.as_bytes());
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_secs(3));
                            drop(stream);
                        });
                        continue;
                    }
                    let _ = stream.write_all(route(&path).as_bytes());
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

fn html(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// The `101` to a WebSocket handshake `head`, setting `sid=ws-secret`;
/// `None` for any other request.
fn websocket_answer(head: &str) -> Option<String> {
    let lower = head.to_ascii_lowercase();
    if !lower.contains("upgrade: websocket") {
        return None;
    }
    let key = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("sec-websocket-key")
            .then(|| value.trim().to_owned())
    })?;
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let accept = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, digest);
    Some(format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\nSet-Cookie: sid=ws-secret; Path=/; SameSite=Lax\r\n\r\n"
    ))
}

/// An answer that sets cookie `pair` (`Path=/; SameSite=Lax`).
fn with_cookie(status: &str, pair: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nSet-Cookie: {pair}; Path=/; SameSite=Lax\r\n{headers}\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn not_found() -> String {
    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
}

/// The other origin: answers anything, and must never be reached.
fn other_site() -> Site {
    Site::start(Arc::new(|_| html("<p>other</p>")))
}

/// The target's pages. `other` is the other origin's port.
fn target_site(other: u16) -> Site {
    Site::start(Arc::new(move |path: &str| match path {
        // A page script's call on load, its cookies as the page sees them,
        // a cross-origin image, a same-origin frame, and a button that
        // opens an alert and calls again.
        "/board" => html(&format!(
            "<!doctype html><html><head><title>board</title></head><body>\
             <img src=\"http://127.0.0.1:{other}/pixel.png\">\
             <button id=\"show\" onclick=\"alert('hello from the page'); s1('clicked')\">show</button>\
             <iframe src=\"/frame\"></iframe>\
             <script>s1('page-load'); s1('cookies=' + document.cookie);</script>\
             </body></html>"
        )),
        "/frame" => html("<!doctype html><script>s1('from-frame');</script>"),
        // Many calls, each longer than the test's argument cap.
        "/flood" => html(
            "<!doctype html><script>for (let i = 0; i < 300; i++) { s1('x'.repeat(5000)); }</script>",
        ),
        // A page that opens a confirm at once.
        "/dialog" => html("<!doctype html><script>confirm('sure?'); s1('after-dialog');</script>"),
        "/plain" => html("<!doctype html><p>plain</p>"),
        // Review th-1nowxa: every answer sets a cookie (a rotated session
        // cookie on the page itself); the page reports what it can read.
        "/start-redirect" => with_cookie(
            "302 Found",
            "redir=redir-secret",
            "Location: /rotate\r\n",
            "",
        ),
        "/rotate" => with_cookie(
            "200 OK",
            "sid=rotated-secret",
            "Content-Type: text/html\r\n",
            "<!doctype html><script>s1('load=' + document.cookie);\
             fetch('/cookie-xhr').then(() => s1('after-fetch=' + document.cookie));</script>\
             <iframe src=\"/cookie-frame\"></iframe><img src=\"/after.png\">",
        ),
        "/cookie-xhr" => with_cookie("200 OK", "xhr=xhr-secret", "", "ok"),
        // Review th-1nowxa round 2: a same-origin WebSocket whose handshake
        // sets `sid`; the page reports what it can read once it is open.
        "/wspage" => html(
            "<!doctype html><script>\
             const ws = new WebSocket('ws://' + location.host + '/ws');\
             ws.onopen = () => setTimeout(() => s1('ws-open=' + document.cookie), 200);\
             ws.onerror = () => s1('ws-error');</script>",
        ),
        "/cookie-frame" => with_cookie(
            "200 OK",
            "frame=frame-secret",
            "Content-Type: text/html\r\n",
            "<!doctype html><script>s1('frame=' + document.cookie);</script>",
        ),
        "/after.png" => with_cookie("200 OK", "img=img-secret", "", ""),
        // A call and an alert whose text holds terminal control bytes.
        "/hostile" => html(
            "<!doctype html><script>alert('a\\x1b]0;pwned\\x07\\x1b[2Jb'); \
             s1('c\\x1b[31mred\\x00\\rd');</script>",
        ),
        _ => not_found(),
    }))
}

struct World {
    tmp: tempfile::TempDir,
    _run: tempfile::TempDir,
    run_dir: PathBuf,
    playwright: Option<PathBuf>,
}

impl World {
    fn new(ports: &[u16], fake: bool, playwright: Option<PathBuf>) -> Self {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        for dir in ["bin", "p", "q", "fake-log"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        let (run, run_dir) = crate::test_support::short_tempdir();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::create_dir(run_dir.join("tmp")).expect("browser tmp");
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
            playwright,
        };
        world.write_pass(ports);
        let pass = world.root().join("engagement.pass.toml");
        let (exit, value) = world.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            pass.to_str().expect("pass path"),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = world.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn write_pass(&self, ports: &[u16]) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
        let text = format!(
            "format = 1\nid = \"teapot-browser-visit-cli\"\nname = \"teapot browser visit cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-32o40\"\n\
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

    /// Runs teapot on project `project` (`p` is the visit's).
    fn run_in(&self, project: &str, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(self.root().join(project))
            .env("HOME", self.root())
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

    fn json_in(&self, project: &str, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run_in(project, &all);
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

    fn json(&self, args: &[&str]) -> (i32, Value) {
        self.json_in("p", args)
    }

    fn profiles(&self) -> Vec<PathBuf> {
        fs::read_dir(self.root().join(".cache/teapot/browser-profiles"))
            .map_or_else(|_| Vec::new(), |d| d.flatten().map(|e| e.path()).collect())
    }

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

    fn engine_logs(&self) -> String {
        let mut out = String::new();
        if let Ok(entries) = fs::read_dir(self.root().join("state/teapot/logs")) {
            for entry in entries.flatten() {
                if let Ok(text) = fs::read_to_string(entry.path()) {
                    let _ = write!(out, "\n--- {} ---\n{text}", entry.path().display());
                }
            }
        }
        out
    }

    fn session(&self, name: &str, cookie: &str) {
        fs::write(
            self.root().join(format!("{name}.txt")),
            format!("{cookie}\n"),
        )
        .expect("cookie file");
        let (exit, value) = self.json(&[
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
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run_in("p", &["proxy", "stop", "--timeout", "10"]);
    }
}

fn gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
        || fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.contains(") Z "))
}

// ---- fast ----------------------------------------------------------------------------

#[test]
fn the_command_line_is_checked_before_any_job_or_browser() {
    let site = target_site(1);
    let w = World::new(&[site.addr.port()], true, None);
    let url = format!("http://{}/board", site.addr);
    let other = format!("navigate=http://127.0.0.1:{}/x", site.addr.port() ^ 1);
    let nine: Vec<String> = (0..9).map(|_| "wait=1".to_owned()).collect();
    let mut too_many = vec!["browser", "visit", url.as_str()];
    for a in &nine {
        too_many.extend(["--action", a.as_str()]);
    }
    let long = format!("click={}", "a".repeat(257));
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (too_many, "too-many-actions"),
        (
            vec!["browser", "visit", &url, "--action", "wait=0"],
            "bad-action",
        ),
        (
            vec!["browser", "visit", &url, "--action", "wait=5001"],
            "bad-action",
        ),
        (
            vec!["browser", "visit", &url, "--action", "type=x"],
            "bad-action",
        ),
        (
            vec!["browser", "visit", &url, "--action", &long],
            "bad-action",
        ),
        (
            vec!["browser", "visit", &url, "--action", &other],
            "action-off-origin",
        ),
        (
            vec!["browser", "visit", &url, "--call", "x"],
            "call-without-binding",
        ),
        (
            vec!["browser", "visit", &url, "--binding", "a-b"],
            "bad-binding",
        ),
        (
            vec!["browser", "visit", &url, "--max-calls", "0"],
            "bad-option",
        ),
        (
            vec!["browser", "visit", &url, "--max-arg-bytes", "8193"],
            "bad-option",
        ),
        (
            vec!["browser", "visit", &url, "--timeout", "121"],
            "bad-option",
        ),
        (vec!["browser", "visit", "ftp://127.0.0.1/"], "bad-url"),
    ];
    for (args, reason) in cases {
        let (exit, value) = w.json(&args);
        assert_eq!(exit, 1, "{args:?}: {value:#}");
        assert_eq!(value["error"]["reason"], reason, "{args:?}: {value:#}");
    }
    let (exit, value) = w.json(&["browser", "visit", "http://10.9.9.9/"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    assert!(w.fake_pids().is_empty(), "nothing was launched");
    assert_eq!(site.connections(), 0, "nothing was sent");
}

#[test]
fn a_browser_whose_sandbox_cannot_be_verified_visits_nothing_and_leaves_nothing() {
    let site = target_site(1);
    let w = World::new(&[site.addr.port()], true, None);
    let url = format!("http://{}/board", site.addr);
    let (exit, value) = w.json(&[
        "browser",
        "visit",
        &url,
        "--session",
        "none",
        "--action",
        "wait=10",
        "--binding",
        "s1",
        "--call",
        "tk",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let visit = &value["visit"];
    assert_eq!(visit["state"], "failed", "{value:#}");
    assert_eq!(visit["reason"], "browser-sandbox-off", "{value:#}");
    for action in visit["actions"].as_array().expect("actions") {
        assert_eq!(action["status"], "not-run", "{value:#}");
    }
    assert_eq!(visit["verifier_call"]["status"], "not-run", "{value:#}");
    let pids = w.fake_pids();
    assert_eq!(pids.len(), 1, "one launch: {pids:?}");
    for pid in pids {
        assert!(gone(pid), "browser {pid} left");
        let cdp =
            fs::read_to_string(w.root().join(format!("fake-log/{pid}/cdp"))).unwrap_or_default();
        assert!(
            !cdp.contains("Page.navigate"),
            "no page was asked for: {cdp}"
        );
        let argv =
            fs::read_to_string(w.root().join(format!("fake-log/{pid}/argv"))).unwrap_or_default();
        assert!(!argv.contains("--no-sandbox"), "{argv}");
    }
    assert!(w.profiles().is_empty(), "profiles left: {:?}", w.profiles());
    assert_eq!(site.connections(), 0, "nothing was sent");
    // The job is listed, failed, with the report as its result.
    let job = visit["job"].as_u64().expect("job").to_string();
    let (exit, shown) = w.json(&["jobs", "show", &job]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(shown.to_string().contains("browser-visit"), "{shown:#}");
}

// ---- real Chromium, headless ---------------------------------------------------------

/// Playwright's browsers of the real HOME, when teapot's discovery finds a
/// Chromium there; else the test skips (or fails under
/// `TEAPOT_REQUIRE_ALL_TESTS=1` and `just browser-tests`).
fn chromium_for_visit() -> Option<PathBuf> {
    let dir = std::env::var_os("PLAYWRIGHT_BROWSERS_PATH").map_or_else(
        || {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                .join(".cache")
                .join("ms-playwright")
        },
        PathBuf::from,
    );
    let env = teapot_core::dirs::Env::new()
        .with("PLAYWRIGHT_BROWSERS_PATH", &dir)
        .with("PATH", std::env::var_os("PATH").unwrap_or_default());
    let found = teapot_engine::browser::discover::discover(&env)
        .map(|_| dir)
        .ok_or_else(|| "no Chromium found (PATH or Playwright's)".to_owned());
    needs(Facility::Chromium, found)
}

/// A real visit's world: the target, the other origin, alice's session.
struct Lab {
    target: Site,
    other: Site,
    w: World,
}

fn visit_lab() -> Option<Lab> {
    let playwright = chromium_for_visit()?;
    let other = other_site();
    let target = target_site(other.addr.port());
    let w = World::new(
        &[target.addr.port(), other.addr.port()],
        false,
        Some(playwright),
    );
    w.session("alice", "alice-cookie-value-1");
    Some(Lab { target, other, w })
}

fn visit(w: &World, args: &[&str]) -> Value {
    let mut all = vec!["browser", "visit"];
    all.extend_from_slice(args);
    let (exit, value) = w.json(&all);
    assert_eq!(exit, 0, "{value:#}\n{}", w.engine_logs());
    value["visit"].clone()
}

fn calls_with<'a>(visit: &'a Value, arg: &str) -> Vec<&'a Value> {
    visit["calls"]
        .as_array()
        .expect("calls")
        .iter()
        .filter(|c| c["arg"] == arg)
        .collect()
}

/// bn-32o40 acceptance 1 and 2, bn-34q2l acceptance 1: one visit with a
/// session, an action list and a sentinel.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
#[allow(
    clippy::too_many_lines,
    reason = "one visit, then each thing its report must hold"
)]
fn real_chromium_visit_reports_actions_flows_calls_and_refuses_another_origin() {
    let Some(lab) = visit_lab() else { return };
    let (target, w) = (&lab.target, &lab.w);
    let url = format!("http://{}/board", target.addr);
    let origin = format!("http://{}", target.addr);
    let v = visit(
        w,
        &[
            &url,
            "--session",
            "alice",
            "--action",
            "click=#show",
            "--action",
            "wait=300",
            "--binding",
            "s1",
            "--call",
            "tk-verifier-1",
        ],
    );
    assert_eq!(v["state"], "completed", "{v:#}");
    // The visit's origin is serialized as the browser's call origins are.
    assert_eq!(v["origin"], origin.as_str(), "{v:#}");
    // Each action, performed.
    let actions = v["actions"].as_array().expect("actions");
    let words: Vec<&str> = actions
        .iter()
        .filter_map(|a| a["action"].as_str())
        .collect();
    assert_eq!(words, ["navigate", "click", "wait"], "{v:#}");
    for a in actions {
        assert_eq!(a["status"], "performed", "{v:#}");
    }
    assert_eq!(actions[0]["loaded"], true, "{v:#}");
    // The verifier's call, from teapot's own world, in the top frame.
    assert_eq!(v["verifier_call"]["status"], "performed", "{v:#}");
    assert_eq!(v["verifier_call"]["arrived"], true, "{v:#}");
    let tk = calls_with(&v, "tk-verifier-1");
    assert_eq!(tk.len(), 1, "{v:#}");
    assert_eq!(tk[0]["world"], "verifier", "{v:#}");
    assert_eq!(tk[0]["origin"], origin.as_str(), "{v:#}");
    assert_eq!(tk[0]["top"], true, "{v:#}");
    assert_eq!(tk[0]["frame_url"], url.as_str(), "{v:#}");
    // The page's own calls: on load, and from the click's handler.
    for arg in ["page-load", "clicked"] {
        let calls = calls_with(&v, arg);
        assert_eq!(calls.len(), 1, "{arg}: {v:#}");
        assert_eq!(calls[0]["world"], "page", "{v:#}");
        assert_eq!(calls[0]["origin"], origin.as_str(), "{v:#}");
        assert_eq!(calls[0]["top"], true, "{v:#}");
        assert_eq!(calls[0]["frame_url"], url.as_str(), "{v:#}");
    }
    // The same-origin frame's call: page world, not the top frame.
    let frame = calls_with(&v, "from-frame");
    assert_eq!(frame.len(), 1, "{v:#}");
    assert_eq!(frame[0]["world"], "page", "{v:#}");
    assert_eq!(frame[0]["top"], false, "{v:#}");
    assert_eq!(
        frame[0]["frame_url"],
        format!("{origin}/frame").as_str(),
        "{v:#}"
    );
    // Calls are in the order received; the verifier's comes last.
    let seqs: Vec<u64> = v["calls"]
        .as_array()
        .expect("calls")
        .iter()
        .filter_map(|c| c["seq"].as_u64())
        .collect();
    assert!(seqs.windows(2).all(|p| p[0] < p[1]), "{seqs:?}");
    assert!(tk[0]["seq"].as_u64() > calls_with(&v, "clicked")[0]["seq"].as_u64());
    // The browser holds no credential: the page sees no cookie, while the
    // listener sent alice's on every request to the target.
    assert_eq!(calls_with(&v, "cookies=").len(), 1, "{v:#}");
    let heads = target.heads();
    let pages = heads.iter().filter(|h| h.starts_with("GET /board")).count();
    assert_eq!(pages, 1, "{heads:?}");
    for head in &heads {
        assert!(head.contains("sid=alice-cookie-value-1"), "{head}");
    }
    // The cross-origin image: refused at the listener, recorded, never sent.
    assert!(v["off_origin"].as_u64() >= Some(1), "{v:#}");
    assert!(
        v["refused"]
            .as_array()
            .expect("refused")
            .iter()
            .any(|r| r["reason"] == "visit-off-origin"
                && r["what"].as_str().is_some_and(|w| w.contains("/pixel.png"))),
        "{v:#}"
    );
    assert_eq!(lab.other.connections(), 0, "the other origin was reached");
    // The alert: dismissed (the click went on to call) and recorded.
    let dialogs = v["dialogs"].as_array().expect("dialogs");
    assert_eq!(dialogs.len(), 1, "{v:#}");
    assert_eq!(dialogs[0]["kind"], "alert", "{v:#}");
    assert_eq!(dialogs[0]["message"], "hello from the page", "{v:#}");
    // Every request is a retained flow of the project with the job's ID:
    // the page, the frame and the refused image among them.
    let flows: Vec<u64> = v["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    assert_eq!(v["flows_total"].as_u64(), Some(flows.len() as u64), "{v:#}");
    let mut paths = Vec::new();
    for id in &flows {
        let (exit, shown) = w.json(&["flows", "show", &id.to_string()]);
        assert_eq!(exit, 0, "{shown:#}");
        let text = shown.to_string();
        paths.push(text);
    }
    for path in ["/board", "/frame", "/pixel.png"] {
        assert!(
            paths.iter().any(|t| t.contains(path)),
            "no flow of {path}: {paths:?}"
        );
    }
    assert_eq!(v["caps"]["reached"], false, "{v:#}");
    assert_eq!(v["browser"]["cleaned_up"], true, "{v:#}");
    assert_eq!(v["browser"]["sandbox"]["verified"], true, "{v:#}");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
}

/// bn-32o40 acceptance 2: a dialog opened while the page loads never
/// blocks the visit.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_visit_dismisses_a_dialog_on_load_and_goes_on() {
    let Some(lab) = visit_lab() else { return };
    let url = format!("http://{}/dialog", lab.target.addr);
    let v = visit(
        &lab.w,
        &[
            &url,
            "--session",
            "alice",
            "--binding",
            "s1",
            "--call",
            "tk",
        ],
    );
    assert_eq!(v["state"], "completed", "{v:#}");
    assert_eq!(v["actions"][0]["status"], "performed", "{v:#}");
    assert_eq!(v["dialogs"][0]["kind"], "confirm", "{v:#}");
    assert_eq!(v["dialogs"][0]["message"], "sure?", "{v:#}");
    assert_eq!(calls_with(&v, "after-dialog").len(), 1, "{v:#}");
    assert_eq!(calls_with(&v, "tk")[0]["world"], "verifier", "{v:#}");
}

/// bn-34q2l acceptance 2: the caps on calls and argument bytes hold, and
/// the excess is counted.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_visit_caps_calls_and_argument_bytes_and_counts_the_excess() {
    let Some(lab) = visit_lab() else { return };
    let url = format!("http://{}/flood", lab.target.addr);
    let v = visit(
        &lab.w,
        &[
            &url,
            "--session",
            "alice",
            "--action",
            "wait=500",
            "--binding",
            "s1",
            "--max-calls",
            "10",
            "--max-arg-bytes",
            "64",
        ],
    );
    assert_eq!(v["state"], "completed", "{v:#}");
    let calls = v["calls"].as_array().expect("calls");
    assert_eq!(calls.len(), 10, "{v:#}");
    for c in calls {
        assert_eq!(c["arg"].as_str().map(str::len), Some(64), "{c:#}");
        assert_eq!(c["arg_bytes"], 5000, "{c:#}");
        assert_eq!(c["arg_cut"], true, "{c:#}");
        assert_eq!(c["world"], "page", "{c:#}");
    }
    assert_eq!(v["calls_total"], 300, "{v:#}");
    assert_eq!(v["caps"]["calls_dropped"], 290, "{v:#}");
    assert_eq!(v["caps"]["args_cut"], 10, "{v:#}");
    assert_eq!(v["caps"]["reached"], true, "{v:#}");
    assert_eq!(v["caps"]["max_calls"], 10, "{v:#}");
    assert_eq!(v["caps"]["max_arg_bytes"], 64, "{v:#}");
}

/// bn-xvwu9 acceptance: another project cannot read the visit's flows or
/// calls. Each project has its own store; the calls are in the visit's job
/// result, in the visit's project only.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_another_project_cannot_read_the_visits_flows_or_calls() {
    let Some(lab) = visit_lab() else { return };
    let w = &lab.w;
    let url = format!("http://{}/board", lab.target.addr);
    let v = visit(
        w,
        &[
            &url,
            "--session",
            "alice",
            "--binding",
            "s1",
            "--call",
            "tk-secret-7",
        ],
    );
    let job = v["job"].as_u64().expect("job").to_string();
    let first = v["flows"][0].as_u64().expect("a flow").to_string();
    // The visit's project reads both: the job, and the calls in its stored
    // result (in the project's store).
    let (exit, shown) = w.json(&["jobs", "show", &job]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["job"]["kind"], "browser-visit", "{shown:#}");
    assert_eq!(w.json(&["flows", "show", &first]).0, 0);
    assert!(
        holds(&w.root().join("p"), b"tk-secret-7"),
        "the visit's store"
    );
    // The worker's exploration project reads neither.
    let out = w.run_in("q", &["projects", "init"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let (_, listed) = w.json_in("q", &["flows", "list"]);
    assert_eq!(
        listed["flows"].as_array().map(Vec::len),
        Some(0),
        "{listed:#}"
    );
    let (exit, shown) = w.json_in("q", &["flows", "show", &first]);
    assert_ne!(exit, 0, "{shown:#}");
    let (exit, shown) = w.json_in("q", &["jobs", "show", &job]);
    assert_ne!(exit, 0, "{shown:#}");
    let (_, jobs) = w.json_in("q", &["jobs", "list"]);
    assert!(!jobs.to_string().contains("tk-secret-7"), "{jobs:#}");
    assert!(!jobs.to_string().contains("browser-visit"), "{jobs:#}");
    assert!(
        !holds(&w.root().join("q"), b"tk-secret-7"),
        "the other project's files"
    );
}

/// Some file under `dir` holds `needle`.
fn holds(dir: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            holds(&path, needle)
        } else {
            fs::read(&path).is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
        }
    })
}

/// bn-xvwu9: the result has every field Scourge's oracle reads
/// (`docs/contracts/browser-oracle.v1.json` in Scourge: `web.stored-script.v1`,
/// its predicate's `context_rule`, XSS-01 to XSS-10), with the types it
/// reads them as. A field renamed or dropped here breaks Scourge's binding
/// (its bn-2pm9).
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_visit_result_has_the_fields_of_the_scourge_contract() {
    let Some(lab) = visit_lab() else { return };
    let url = format!("http://{}/board", lab.target.addr);
    let v = visit(
        &lab.w,
        &[
            &url,
            "--session",
            "alice",
            "--action",
            "click=#show",
            "--action",
            "wait=100",
            "--binding",
            "s1",
            "--call",
            "tk",
        ],
    );
    // A visit report: the job (its retained report), its state, the
    // registered actions as performed (XSS-09), the flows (XSS-10), the
    // caps (truncation is EVIDENCE_INCOMPLETE).
    assert!(v["job"].is_u64(), "{v:#}");
    assert!(v["state"].is_string(), "{v:#}");
    assert!(v["started"].is_string() && v["ended"].is_string(), "{v:#}");
    for a in v["actions"].as_array().expect("actions") {
        assert!(a["index"].is_u64() && a["action"].is_string() && a["value"].is_string());
        assert!(["performed", "failed", "not-run"].contains(&a["status"].as_str().unwrap_or("")));
    }
    assert!(
        v["flows"]
            .as_array()
            .is_some_and(|f| f.iter().all(Value::is_u64))
    );
    assert!(
        v["flows_total"].is_u64() && v["caps"]["reached"].is_boolean(),
        "{v:#}"
    );
    assert!(v["caps"]["calls_dropped"].is_u64() && v["caps"]["args_cut"].is_u64());
    // The verifier's call arrived (XSS-01, OBSERVER_INVALID).
    assert!(v["verifier_call"]["arrived"].is_boolean(), "{v:#}");
    // Each call: the argument (XSS-02, XSS-03), the world (XSS-04), the
    // origin and the frame URL (XSS-05), the time (XSS-06), all from the
    // browser.
    let calls = v["calls"].as_array().expect("calls");
    assert!(!calls.is_empty(), "{v:#}");
    let started =
        OffsetDateTime::parse(v["started"].as_str().unwrap_or(""), &Rfc3339).expect("started");
    let ended = OffsetDateTime::parse(v["ended"].as_str().unwrap_or(""), &Rfc3339).expect("ended");
    for c in calls {
        assert!(c["arg"].is_string() && c["seq"].is_u64() && c["arg_cut"].is_boolean());
        assert!(
            ["page", "verifier"].contains(&c["world"].as_str().unwrap_or("")),
            "{c:#}"
        );
        assert!(
            c["origin"].is_string() && c["frame_url"].is_string(),
            "{c:#}"
        );
        assert!(c["top"].is_boolean(), "{c:#}");
        let at = OffsetDateTime::parse(c["at"].as_str().unwrap_or(""), &Rfc3339).expect("at");
        // The visit's start and end bound each call.
        assert!(at >= started && at <= ended, "{c:#} {v:#}");
        assert!(c["at_ms"].is_u64(), "{c:#}");
    }
    // The page's own page flow keeps its original (XSS-10).
    let page = v["flows"][0].as_u64().expect("flow").to_string();
    let (exit, shown) = lab.w.json(&["flows", "show", &page]);
    assert_eq!(exit, 0, "{shown:#}");
}

/// Scourge's shape (scourge-dev, 2026-12-17): the visit is a normal job,
/// so `jobs list` shows it running and `jobs stop` ends it; the blocking
/// call then answers with the job's end, the browser gone and its profile
/// removed.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_jobs_stop_ends_a_running_visit_and_leaves_nothing() {
    let Some(lab) = visit_lab() else { return };
    let w = &lab.w;
    let url = format!("http://{}/plain", lab.target.addr);
    let waits = ["wait=5000"; 8];
    let mut args = vec!["browser", "visit", url.as_str(), "--session", "alice"];
    for wait in &waits {
        args.extend(["--action", wait]);
    }
    let (exit, value, stopped) = std::thread::scope(|s| {
        let visiting = s.spawn(|| w.json(&args));
        let mut job = None;
        // Hang guard: 600 polls of 100 ms.
        for _ in 0..600 {
            let (_, jobs) = w.json(&["jobs", "list"]);
            job = jobs["jobs"].as_array().and_then(|all| {
                all.iter()
                    .find(|j| j["kind"] == "browser-visit" && j["state"] == "running")
                    .and_then(|j| j["id"].as_u64())
            });
            if job.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let job = job.expect("the visit's job runs").to_string();
        // Let the first page load before the stop.
        std::thread::sleep(Duration::from_secs(2));
        let (exit, stopped) = w.json(&["jobs", "stop", &job]);
        assert_eq!(exit, 0, "{stopped:#}");
        let (exit, value) = visiting.join().expect("the visit returns");
        (exit, value, stopped)
    });
    assert_eq!(exit, 0, "{value:#} {stopped:#}");
    let v = &value["visit"];
    assert_eq!(v["state"], "stopped", "{v:#}");
    let actions = v["actions"].as_array().expect("actions");
    assert_eq!(actions.len(), 9, "{v:#}");
    assert!(
        actions.iter().any(|a| a["status"] == "not-run"),
        "the stop came before the last wait: {v:#}"
    );
    assert_eq!(v["browser"]["cleaned_up"], true, "{v:#}");
    assert!(w.profiles().is_empty(), "{:?}", w.profiles());
}

/// Page bytes in the report (a call's argument, a dialog's message) are
/// escaped in text and pretty output and kept as sent in JSON.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_a_pages_control_bytes_are_escaped_in_text_and_intact_in_json() {
    let Some(lab) = visit_lab() else { return };
    let w = &lab.w;
    let url = format!("http://{}/hostile", lab.target.addr);
    let args = [
        "browser",
        "visit",
        url.as_str(),
        "--session",
        "alice",
        "--binding",
        "s1",
    ];
    let v = visit(w, &args[2..]);
    assert_eq!(calls_with(&v, "c\u{1b}[31mred\u{0}\rd").len(), 1, "{v:#}");
    assert_eq!(
        v["dialogs"][0]["message"], "a\u{1b}]0;pwned\u{7}\u{1b}[2Jb",
        "{v:#}"
    );
    for format in ["text", "pretty"] {
        let mut all = args.to_vec();
        all.extend(["--format", format]);
        let out = w.run_in("p", &all);
        assert_eq!(code(&out), 0, "{format}: {}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("red"), "{format}: {text}");
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "{format}: control {c:?} at {i} in {text:?}"
            );
        }
    }
}

/// Review th-1nowxa: the browser never holds a cookie a response set. The
/// reviewer's reproducer (a rotated `sid` on the page, read by page script
/// through `document.cookie` and passed to the binding), reached through a
/// redirect that sets one, with a fetch, a frame and an image that set
/// more. No call carries any of them; alice's session learned the rotated
/// one, so the requests after it carry it; the flow keeps the response as
/// the origin sent it.
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_no_response_cookie_reaches_the_page_and_the_session_applies_the_rotated_one() {
    let Some(lab) = visit_lab() else { return };
    let (target, w) = (&lab.target, &lab.w);
    let url = format!("http://{}/start-redirect", target.addr);
    let v = visit(
        w,
        &[
            &url,
            "--session",
            "alice",
            "--action",
            "wait=800",
            "--binding",
            "s1",
        ],
    );
    assert_eq!(v["state"], "completed", "{v:#}");
    let calls = v["calls"].as_array().expect("calls");
    let args: Vec<&str> = calls.iter().filter_map(|c| c["arg"].as_str()).collect();
    for want in ["load=", "after-fetch=", "frame="] {
        assert!(args.contains(&want), "{want}: {args:?}");
    }
    for secret in [
        "rotated-secret",
        "redir-secret",
        "xhr-secret",
        "frame-secret",
        "img-secret",
    ] {
        assert!(
            !v.to_string().contains(secret),
            "{secret} reached the page: {v:#}"
        );
    }
    assert!(v["cookies_withheld"].as_u64() >= Some(5), "{v:#}");
    // The session learned the rotated cookie: the image, asked for after
    // the page's answer, carries it; the browser never sent one.
    let heads = target.heads();
    let image = heads
        .iter()
        .find(|h| h.starts_with("GET /after.png"))
        .expect("the image was asked for");
    assert!(image.contains("sid=rotated-secret"), "{image}");
    // The flow of the page keeps the origin's Set-Cookie.
    let mut kept = false;
    for id in v["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter_map(Value::as_u64)
    {
        let (exit, shown) = w.json(&["flows", "show", &id.to_string()]);
        assert_eq!(exit, 0, "{shown:#}");
        let text = shown.to_string();
        if text.contains("/rotate") && text.contains("rotated-secret") {
            kept = true;
        }
    }
    assert!(kept, "no flow of /rotate kept its Set-Cookie");
}

/// Review th-1nowxa round 2: the reviewer's WebSocket reproducer. A
/// same-origin WebSocket's handshake answer (`101`) sets `sid=ws-secret`;
/// the page reports `document.cookie` once the socket is open. The `101`
/// reaches the browser with no `Set-Cookie`, so no call holds it. (Over
/// `ws://`: the `101` takes the same protocol-switch path for `wss://`.)
#[test]
#[ignore = "needs Playwright's Chromium; run with --ignored"]
fn real_chromium_a_websocket_handshake_cookie_never_reaches_the_page() {
    let Some(lab) = visit_lab() else { return };
    let (target, w) = (&lab.target, &lab.w);
    let url = format!("http://{}/wspage", target.addr);
    let v = visit(
        w,
        &[
            &url,
            "--session",
            "alice",
            "--action",
            "wait=1000",
            "--binding",
            "s1",
        ],
    );
    assert_eq!(v["state"], "completed", "{v:#}");
    assert!(
        target.heads().iter().any(|h| h.starts_with("GET /ws ")),
        "the handshake reached the origin: {:?}",
        target.heads()
    );
    let opened: Vec<&Value> = v["calls"]
        .as_array()
        .expect("calls")
        .iter()
        .filter(|c| c["arg"].as_str().is_some_and(|a| a.starts_with("ws-open=")))
        .collect();
    assert_eq!(opened.len(), 1, "the socket opened: {v:#}");
    assert_eq!(opened[0]["arg"], "ws-open=", "{v:#}");
    assert!(!v.to_string().contains("ws-secret"), "{v:#}");
    assert!(v["cookies_withheld"].as_u64() >= Some(1), "{v:#}");
}
