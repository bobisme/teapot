//! CLI tests of `crawl start|status|stop` in HTTP mode. Owner: bn-32p3 (M4,
//! notes/m4-layout.md).
//!
//! The built binary, a real engine (`proxy start --detach`) on loopback,
//! private HOME and XDG directories, a pass that lists only the testbed's
//! loopback port and a hostile origin's, and the testbed in this process
//! (its counters are read directly). alice's cookie is a real testbed login.
//!
//! - `--mode browser` with no browser found is refused (exit 2, bn-11yf:
//!   the advice says HTTP mode works); a seed out
//!   of scope is refused (exit 4) and sends nothing; `--dry-run` sends
//!   nothing.
//! - With no session the crawl stays on public pages and lists the login
//!   redirect.
//! - As alice, every HTTP-reachable endpoint of the testbed's catalogue is
//!   in `sitemap show --json` (the catalogue is the oracle), the
//!   browser-only API is not, and logout and delete were never requested
//!   (the testbed's counters).
//! - `--max-requests 20` stops at 20 sends; `crawl stop` and `teapot stop`
//!   end a running crawl; `crawl status --json` works while it runs and
//!   after. The job row carries the scope and the pass digest.
//! - Every JSON output matches the published schema; a hostile `Location`
//!   is escaped in text and intact in JSON; the cookie's value is printed
//!   nowhere; the `Next:` line runs as printed.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration. The engine is stopped through `Drop`; everything goes to
//! `127.0.0.1`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::registry::error_schema;
use teapot_testbed::endpoints::app::auth::{Access, CATALOGUE};
use teapot_testbed::endpoints::app::{spa, state};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use teapot_test_support::sock::bounded_within;

/// Hang guard for one exchange with the testbed.
const GUARD: Duration = Duration::from_secs(30);
/// The bidi override the hostile origin puts in its `Location`.
const HOSTILE_CHAR: char = '\u{202e}';

struct World {
    tmp: tempfile::TempDir,
    testbed: SocketAddr,
    hostile: SocketAddr,
    /// Everything the binary printed, for the "no value" check.
    seen: std::cell::RefCell<Vec<String>>,
    /// The pass's `requests` ceiling, if it has one (bn-32pm).
    ceiling: Option<u64>,
}

impl World {
    fn new(testbed: SocketAddr, hostile: SocketAddr) -> Self {
        Self::with_ceiling(testbed, hostile, None)
    }

    fn with_ceiling(testbed: SocketAddr, hostile: SocketAddr, ceiling: Option<u64>) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self {
            tmp,
            testbed,
            hostile,
            seen: std::cell::RefCell::new(Vec::new()),
            ceiling,
        };
        world.write_pass();
        let (exit, value) = world.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &world.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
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
        let ceilings = self
            .ceiling
            .map_or_else(String::new, |n| format!("\n[ceilings]\nrequests = {n}\n"));
        let text = format!(
            "format = 1\nid = \"teapot-crawl-cli\"\nname = \"teapot crawl cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-32p3\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n\n\
             [[destination]]\nlabel = \"hostile\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n{ceilings}",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.port(),
            self.hostile.port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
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
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        self.seen
            .borrow_mut()
            .push(format!("{}{}", stdout(&out), stderr(&out)));
        out
    }

    /// Runs with `--json`: the exit code and the envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if matches!(code(&out), 0 | 3) {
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

    /// A `crawl VERB` as JSON, with `want` as the exit code, checked against
    /// the published schema.
    fn crawl(&self, verb: &str, args: &[&str], want: i32) -> Value {
        let mut line = vec!["crawl", verb];
        line.extend_from_slice(args);
        let (exit, value) = self.json(&line);
        assert_eq!(exit, want, "{line:?}: {value:#}");
        let infos = all().expect("the declarations are valid");
        let name = format!("crawl.{verb}");
        let info = infos.iter().find(|i| i.name() == name).expect("registered");
        let schema = if exit == 0 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line:?}: {errors:#?}\n{value:#}");
        value
    }

    /// A `crawl VERB` as text, with `want` as the exit code.
    fn text(&self, verb: &str, args: &[&str], want: i32) -> String {
        let mut all = vec!["crawl", verb];
        all.extend_from_slice(args);
        let out = self.run(&all);
        assert_eq!(
            code(&out),
            want,
            "{all:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.testbed)
    }

    /// The text with what changes between runs replaced: the paths, the
    /// ports and every RFC 3339 time.
    fn steady(&self, text: &str) -> String {
        let text = crate::test_support::normalize_temp_path(text, self.root(), "<root>")
            .replace(&format!(":{}", self.testbed.port()), ":<port>")
            .replace(&format!(":{}", self.hostile.port()), ":<hostile>");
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

    fn pretty(&self, value: &Value) -> String {
        self.steady(&serde_json::to_string_pretty(value).expect("json"))
    }

    /// The flows of the project.
    fn flows(&self) -> usize {
        let (exit, value) = self.json(&["flows", "list", "--limit", "1000"]);
        assert_eq!(exit, 0, "{value:#}");
        value["flows"].as_array().map_or(0, Vec::len)
    }

    /// The paths `sitemap show --json` lists for the testbed's host.
    fn sitemap_paths(&self) -> BTreeSet<String> {
        let (exit, value) = self.json(&["sitemap", "show", "127.0.0.1", "--all"]);
        assert_eq!(exit, 0, "{value:#}");
        value["sitemap"]["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["kind"] == "node" && r["method"] == "GET")
            .filter(|r| {
                r["host"]
                    .as_str()
                    .is_some_and(|h| h.ends_with(&format!(":{}", self.testbed.port())))
            })
            .filter_map(|r| r["path"].as_str().map(str::to_owned))
            .collect()
    }

    /// Polls `crawl status JOB` until its state is not `running` (hang
    /// guard: 300 polls of 100 ms, 30 s).
    fn until_ended(&self, job: u64) -> Value {
        let id = job.to_string();
        for _ in 0..300 {
            let status = self.crawl("status", &[&id], 0);
            let state = status["crawl"]["state"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if state != "running" && state != "ending" {
                return status;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("crawl {job} did not end within the hang guard");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

// ---- the testbed and the hostile origin, spoken to directly ----------------------------

/// One request to the testbed; the response as text.
fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs alice in; her `sid` value.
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
    assert!(posted.starts_with("HTTP/1.1 302"), "{posted}");
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .expect("a session cookie");
    let value = &line["set-cookie: sid=".len()..];
    value.split(';').next().expect("value").trim().to_owned()
}

/// A path segment of letters only, different for each `i` (no shape folds
/// two of them).
fn word(i: usize) -> String {
    let letters = b"bcdfghjklm";
    format!(
        "page{}{}",
        char::from(letters[i / 10 % 10]),
        char::from(letters[i % 10])
    )
}

/// An origin on loopback whose `/` redirects to a sign-in page with a bidi
/// override in the `Location`; everything else is an empty 404. Its thread
/// ends with the test process.
fn hostile_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded_within(stream, GUARD);
            let mut head = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 65_536 {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&chunk[..n]),
                }
            }
            let text = String::from_utf8_lossy(&head);
            let target = text.split(' ').nth(1).unwrap_or("/");
            let answer = if target == "/" {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: /login?next={HOSTILE_CHAR}evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else if target == "/wide" {
                // 40 pages of 40 different shapes: more than 20 requests.
                let mut links = String::new();
                for i in 0..40 {
                    links.push_str("<a href=\"/");
                    links.push_str(&word(i));
                    links.push_str("\">.</a>");
                }
                let body = format!("<html><body>{links}</body></html>");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    at
}

/// The catalogue's HTTP-reachable `GET` endpoints for alice, and the rows
/// left out with why: the oracle of the authenticated crawl.
fn reachable_for_alice() -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    for page in CATALOGUE {
        let left_out = match (page.method, page.access, page.path) {
            // POST forms are sent only with --forms all.
            ("POST", _, _) => true,
            // Logout and delete are never requested (the avoid rule).
            _ if page.destructive => true,
            // alice is not an admin, and robots.txt's Disallow is listed,
            // not fetched; a control endpoint is no part of the app; and
            // `/app/api/csrf` is linked from no page, script or sitemap.
            (_, Access::Admin | Access::Control, _) | (_, _, "/app/api/csrf") => true,
            _ => false,
        };
        if !left_out {
            out.insert(page.path);
        }
    }
    // The single-page app's shell and script are linked from the account
    // page; its API is called by the script at run time only (browser).
    out.insert("/app/spa");
    out.insert("/app/spa/app.js");
    out
}

/// The paths a crawl's flows went to, from `flows list --json`.
fn crawled_paths(w: &World) -> Vec<String> {
    // Every flow of this project is a crawl's (alice logged in directly).
    let (exit, value) = w.json(&["flows", "list", "--limit", "1000"]);
    assert_eq!(exit, 0, "{value:#}");
    value["flows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["path"].as_str().map(str::to_owned))
        .collect()
}

fn job_of(value: &Value) -> u64 {
    value["crawl"]["job"].as_u64().expect("a job id")
}

// ---- the test ------------------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one session: the crawl's outcomes in the order a person meets them"
)]
fn the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(at, hostile_origin());
    let sid = log_in(at);
    fs::write(w.root().join("sid.txt"), format!("{sid}\n")).expect("sid file");
    let made = w.json(&[
        "sessions",
        "create",
        "alice",
        "--domain",
        "127.0.0.1",
        "--cookie",
        "sid=@sid.txt",
    ]);
    assert_eq!(made.0, 0, "{:#}", made.1);
    let account = w.url("/app/account");

    // bn-11yf: no browser on this PATH or HOME: exit 2 with the advice that
    // HTTP mode works; --headed needs browser mode.
    let browser = w.text("start", &[&account, "--mode", "browser"], 2);
    assert!(browser.contains("browser-not-found"), "{browser}");
    assert!(browser.contains("HTTP mode works"), "{browser}");
    assert!(!browser.contains("bn-"), "{browser}");
    insta::assert_snapshot!("crawl_browser_mode_text", w.steady(&browser));
    // Out of scope (it is empty): exit 4, nothing sent.
    let refused = w.crawl("start", &[&account, "--mode", "http"], 4);
    insta::assert_snapshot!("crawl_out_of_scope_json", w.pretty(&refused));
    assert_eq!(w.flows(), 0);
    // No crawl yet.
    let none = w.crawl("status", &[], 1);
    assert_eq!(none["error"]["reason"], "no-crawl", "{none:#}");

    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");

    // The dry run sends nothing and says what it may spend.
    let dry = w.text(
        "start",
        &[
            &account,
            "--mode",
            "http",
            "--session",
            "alice",
            "--dry-run",
        ],
        0,
    );
    insta::assert_snapshot!("crawl_dry_run_text", w.steady(&dry));
    let dry = w.crawl(
        "start",
        &[&account, "--mode", "http", "--forms", "all", "--dry-run"],
        0,
    );
    assert_eq!(dry["crawl"]["state"], "planned");
    assert!(dry["crawl"]["state_changing"].as_u64() > Some(0), "{dry:#}");
    assert_eq!(w.flows(), 0, "a dry run sends nothing");

    // ---- no session: public pages, and the login redirect
    let anon = w.crawl(
        "start",
        &[&account, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    let anon_job = job_of(&anon);
    assert_eq!(anon["crawl"]["state"], "completed", "{anon:#}");
    assert_eq!(anon["crawl"]["session"]["name"], Value::Null);
    let redirects = anon["crawl"]["login_redirects"].as_array().expect("a list");
    assert!(
        redirects.iter().any(|r| r["from"]
            .as_str()
            .is_some_and(|f| f.ends_with("/app/account"))
            && r["location"]
                .as_str()
                .is_some_and(|l| l.starts_with("/app/login"))),
        "{anon:#}"
    );
    let shown = ["/app/home", "/app/about", "/app/login"];
    let mut public = w.sitemap_paths();
    for _ in 0..300 {
        if shown.iter().all(|p| public.contains(*p)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        public = w.sitemap_paths();
    }
    for page in shown {
        assert!(public.contains(page), "{page}: {public:?}");
    }
    for private in [
        "/app/account/settings",
        "/app/api/me",
        "/app/spa",
        "/app/messages",
    ] {
        assert!(!public.contains(private), "{private}: {public:?}");
    }
    let status = w.text("status", &[&anon_job.to_string()], 0);
    insta::assert_snapshot!("crawl_status_anon_text", w.steady(&status));
    // The `Next:` line runs as printed.
    let next = status
        .lines()
        .find_map(|l| l.trim().strip_prefix("Next: "))
        .expect("a Next: line")
        .to_owned();
    // The CLI adds the `--project` it was given; `run` gives it again.
    let next = next
        .split(" --project ")
        .next()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(next, "teapot sitemap show 127.0.0.1");
    let words: Vec<&str> = next.split(' ').skip(1).collect();
    assert_eq!(code(&w.run(&words)), 0, "{next}");

    // ---- as alice: every HTTP-reachable endpoint, never logout or delete
    let before = (state::counter("logout"), state::counter("account_delete"));
    let alice = w.crawl(
        "start",
        &[&account, "--mode", "http", "--session", "alice", "--wait"],
        0,
    );
    let after = (state::counter("logout"), state::counter("account_delete"));
    assert_eq!(after, before, "logout or delete was requested");
    let alice_job = job_of(&alice);
    assert_eq!(alice["crawl"]["state"], "completed", "{alice:#}");
    assert_eq!(alice["crawl"]["session"]["name"], "alice");
    let avoided: Vec<(String, String)> = alice["crawl"]["avoided"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            (
                a["url"].as_str().unwrap_or_default().to_owned(),
                a["rule"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    assert!(
        avoided
            .iter()
            .any(|(u, r)| u.ends_with("/app/logout") && r == "logout"),
        "{avoided:?}"
    );
    assert!(
        avoided
            .iter()
            .any(|(u, r)| u.ends_with("/app/account/delete") && r == "delete"),
        "{avoided:?}"
    );
    let paths = crawled_paths(&w);
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("logout") || p.contains("delete")),
        "{paths:?}"
    );
    // The site map is folded from the flows by a follower: wait for it
    // (hang guard: 300 polls of 100 ms).
    let want = reachable_for_alice();
    let mut found = w.sitemap_paths();
    for _ in 0..300 {
        if want.iter().all(|p| found.contains(*p)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        found = w.sitemap_paths();
    }
    for page in want {
        assert!(
            found.contains(page),
            "{page} is not in the site map: {found:?}"
        );
    }
    for api in spa::browser_only_api_paths() {
        let stem = api.split('{').next().unwrap_or(api);
        assert!(
            !found.iter().any(|p| p.starts_with(stem)),
            "{api} is browser-only: {found:?}"
        );
    }
    let after_status = w.crawl("status", &[&alice_job.to_string()], 0);
    assert_eq!(after_status["crawl"]["pages"], alice["crawl"]["pages"]);
    assert!(after_status["crawl"]["ended"].is_string());

    // The job row: the scope in force and the pass, with its digest.
    let dir = teapot_store::project::ProjectDir::new(w.project());
    let conn = teapot_store::open::open_read(&dir).expect("store");
    let row = teapot_store::jobs::get(&conn, alice_job)
        .expect("read")
        .expect("the row");
    assert_eq!(row.kind, "crawl");
    assert_eq!(row.session.as_deref(), Some("alice"));
    assert!(row.scope.to_string().contains("127.0.0.1"), "{}", row.scope);
    let pass = row.pass.expect("the pass on the row");
    assert_eq!(pass.id, "teapot-crawl-cli");
    assert_ne!(pass.digest, "");
    drop(conn);

    // ---- --max-requests 20 stops at 20 sends (as alice the testbed is 12
    // requests in all, so a wider site of the hostile origin's)
    let wide = format!("http://{}/wide", w.hostile);
    let capped = w.crawl(
        "start",
        &[
            &wide,
            "--mode",
            "http",
            "--session",
            "none",
            "--max-requests",
            "20",
            "--wait",
        ],
        0,
    );
    let capped_job = job_of(&capped);
    let (exit, jobs) = w.json(&["jobs", "list", "--kind", "crawl"]);
    assert_eq!(exit, 0, "{jobs:#}");
    let row = jobs["jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|j| j["id"].as_u64() == Some(capped_job))
        .expect("the capped crawl")
        .clone();
    assert_eq!(row["sent"], 20, "{row:#}");
    assert_eq!(row["state"], "budget", "{row:#}");
    assert_eq!(capped["crawl"]["state"], "budget", "{capped:#}");

    // ---- bn-1lsm: an act-then-drop GET is sent once more; the status
    // counts it (JSON, checked against the schema) and shows it in text
    // (the anonymous crawl's status above, with no retry, has no line).
    // Counted by this test's own testbed (the global counter is shared with
    // the other tests of the binary).
    let drops = || {
        testbed
            .recorder()
            .connections()
            .iter()
            .flat_map(|c| c.targets.iter())
            .filter(|t| t.as_str() == "GET /app/api/act-drop")
            .count()
    };
    // It still moves the shared `act_drop_get` that other tests assert on
    // exactly: held while this crawl sends it.
    let act_drop_get = crate::macros_run::ACT_DROP_GET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let drop_get = drops();
    let act_drop = format!("http://{}/app/api/act-drop", w.testbed);
    let dropped = w.crawl(
        "start",
        &[&act_drop, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    let dropped_job = job_of(&dropped);
    assert_eq!(drops(), drop_get + 2, "sent exactly twice: {dropped:#}");
    drop(act_drop_get);
    let counted = w.crawl("status", &[&dropped_job.to_string()], 0);
    assert_eq!(counted["crawl"]["state"], "completed", "{counted:#}");
    assert_eq!(counted["crawl"]["failed"], 1, "{counted:#}");
    assert_eq!(
        counted["crawl"]["retries"]["unknown_retried"], 1,
        "{counted:#}"
    );
    assert_eq!(counted["crawl"]["retries"]["relogins"], 0, "{counted:#}");
    let text = w.text("status", &[&dropped_job.to_string()], 0);
    assert!(
        text.lines()
            .any(|l| l.starts_with("retries ") && l.contains("unknown_retried=1")),
        "{text}"
    );
    // bn-jo96: the first flow's error leaves the resend to the link, and
    // `flows show` prints the link both ways (text and JSON).
    let (exit, retries) = w.json(&["flows", "list", "tag:retry:outcome-unknown"]);
    assert_eq!(exit, 0, "{retries:#}");
    let retry = retries["flows"]
        .as_array()
        .and_then(|f| f.last())
        .expect("the retry's flow");
    let second = retry["id"].as_u64().expect("id");
    let first = retry["parent"].as_u64().expect("the retry's parent");
    let (exit, shown) = w.json(&["flows", "show", &first.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["flow"]["retried_as"], second, "{shown:#}");
    let error = shown["flow"]["error"].as_str().expect("an error");
    assert!(error.starts_with("the outcome is unknown: "), "{error}");
    assert!(
        error.ends_with("the server may have acted on the request"),
        "{error}"
    );
    assert!(!error.contains("not sent again"), "{error}");
    let out = w.run(&["flows", "show", &first.to_string()]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.contains(&format!(
            "sent again as flow {second} (retry:outcome-unknown)"
        )),
        "{text}"
    );
    let (exit, child) = w.json(&["flows", "show", &second.to_string()]);
    assert_eq!(exit, 0, "{child:#}");
    assert_eq!(child["flow"]["parent"], first, "{child:#}");
    assert_eq!(child["flow"]["retried_as"], Value::Null, "{child:#}");
    // The retry cannot be retried again: today's words.
    assert!(
        child["flow"]["error"]
            .as_str()
            .is_some_and(|e| e.ends_with("so it was not sent again")),
        "{child:#}"
    );
    let out = w.run(&["flows", "show", &second.to_string()]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.lines()
            .any(|l| l.starts_with("parent") && l.trim_end().ends_with(&first.to_string())),
        "{text}"
    );

    // ---- crawl stop, with status while it runs
    let slow = [
        account.as_str(),
        "--mode",
        "http",
        "--session",
        "alice",
        "--rate",
        "1",
    ];
    let running = w.crawl("start", &slow, 0);
    let running_job = job_of(&running);
    assert_eq!(running["crawl"]["state"], "running", "{running:#}");
    let live = w.crawl("status", &[], 0);
    assert_eq!(job_of(&live), running_job);
    assert_eq!(live["crawl"]["state"], "running", "{live:#}");
    assert_eq!(live["crawl"]["ended"], Value::Null);
    let stopped = w.crawl("stop", &[], 0);
    assert_eq!(job_of(&stopped), running_job);
    assert_eq!(stopped["crawl"]["state"], "stopped", "{stopped:#}");
    assert_eq!(stopped["crawl"]["reason"], "operator");
    let again = w.crawl("stop", &[&running_job.to_string()], 0);
    assert!(
        again["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["type"] == "already-ended"),
        "{again:#}"
    );
    // bn-3mwa: with no id and no crawl running, the latest crawl's no-op
    // (exit 0, how it ended), not `no-crawl`: a crawl that ends just before
    // the stop is not an error.
    let latest = w.crawl("stop", &[], 0);
    assert_eq!(job_of(&latest), running_job);
    assert_eq!(latest["crawl"]["state"], "stopped", "{latest:#}");
    assert!(
        latest["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["type"] == "already-ended"),
        "{latest:#}"
    );

    // ---- a hostile Location: escaped in text, intact in JSON
    let hostile = format!("http://{}/", w.hostile);
    let odd = w.crawl(
        "start",
        &[&hostile, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    let odd_job = odd["crawl"]["job"].to_string();
    let location = odd["crawl"]["login_redirects"][0]["location"]
        .as_str()
        .expect("the login redirect")
        .to_owned();
    assert!(location.contains(HOSTILE_CHAR), "{odd:#}");
    let text = w.text("status", &[&odd_job], 0);
    assert!(!text.contains(HOSTILE_CHAR), "{text}");
    assert!(text.contains("\\u{202e}"), "{text}");

    // ---- teapot stop ends a running crawl
    let running = w.crawl("start", &slow, 0);
    let running_job = job_of(&running);
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    let ended = w.until_ended(running_job);
    assert_ne!(ended["crawl"]["state"], "completed", "{ended:#}");
    assert!(ended["crawl"]["ended"].is_string(), "{ended:#}");

    // The cookie's value was printed nowhere.
    for printed in w.seen.borrow().iter() {
        assert!(!printed.contains(&sid), "{printed}");
    }
}

/// bn-32pm: a dry run's units are the most the crawl may spend, the
/// smaller of its budget and what the pass has left, and a budget over
/// what the pass has left says so with both numbers (`budget-over-pass`).
#[test]
fn a_dry_run_under_a_pass_ceiling_shows_what_the_pass_lets_it_spend() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::with_ceiling(testbed.http_addr(), hostile_origin(), Some(600));
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let seed = w.url("/app/account");
    let over = |value: &Value| {
        value["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["type"] == "budget-over-pass")
            .and_then(|a| a["message"].as_str())
            .map(str::to_owned)
    };
    // The budget (10000) is over what the pass has left (600).
    let dry = w.crawl("start", &[&seed, "--mode", "http", "--dry-run"], 0);
    assert_eq!(dry["crawl"]["units"], 600, "{dry:#}");
    assert_eq!(dry["crawl"]["units_left"], 600, "{dry:#}");
    let message = over(&dry).unwrap_or_else(|| panic!("no budget-over-pass: {dry:#}"));
    assert!(
        message.contains("10000") && message.contains("600"),
        "{message}"
    );
    // A budget under it: its own number, and no advice.
    let dry = w.crawl(
        "start",
        &[&seed, "--mode", "http", "--max-requests", "40", "--dry-run"],
        0,
    );
    assert_eq!(dry["crawl"]["units"], 40, "{dry:#}");
    assert!(over(&dry).is_none(), "{dry:#}");
    assert_eq!(w.flows(), 0, "a dry run sends nothing");
}

/// bn-1ee6v: a waited crawl that the pass's ceiling stopped is not a finished
/// one: exit 3, why, and the report. One that ends on its own budget is.
#[test]
fn a_waited_crawl_the_pass_stopped_exits_3_with_its_report() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::with_ceiling(testbed.http_addr(), hostile_origin(), Some(4));
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let seed = w.url("/app/account");
    let own = ["--mode", "http", "--max-requests", "1", "--wait"];
    let ended = w.crawl("start", &[&[seed.as_str()], &own[..]].concat(), 0);
    assert_eq!(ended["crawl"]["state"], "budget", "{ended:#}");

    let out = w.run(&[
        "crawl", "start", &seed, "--mode", "http", "--wait", "--json",
    ]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let value: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    let crawl = &value["crawl"];
    assert_eq!(crawl["state"], "pass-stop", "{value:#}");
    assert!(crawl["pages"].as_u64().is_some_and(|n| n > 0), "{value:#}");
    let gate = value.to_string();
    assert!(gate.contains("gate-failed"), "{value:#}");
    assert!(
        gate.contains("incomplete: crawl 2 is incomplete (pass-stop: ceiling-reached)"),
        "{value:#}"
    );
}

/// bn-2ixs: the crawl skips links that look state-changing (logout, delete,
/// a setting's `?phpids=on`, `?action=disable`, a GET form with a password
/// field), lists them with the rule, and reads the page's `<base href>`;
/// `--include-destructive` requests them anyway (the testbed's counter).
#[test]
fn the_crawl_skips_state_changing_links_and_honours_base_href_unless_told_to_include_them() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let traps = w.url("/app/traps");
    let hits = || state::counter("trap_state_changes");
    let before = hits();

    let safe = w.crawl(
        "start",
        &[&traps, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    assert_eq!(safe["crawl"]["state"], "completed", "{safe:#}");
    assert_eq!(hits(), before, "a state-changing route was requested");
    assert_eq!(safe["crawl"]["avoided_count"], 13, "{safe:#}");
    let avoided: Vec<(String, String)> = safe["crawl"]["avoided"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|a| {
            (
                a["url"].as_str().unwrap_or_default().to_owned(),
                a["rule"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    for (suffix, rule) in [
        ("/app/traps/logout", "logout"),
        ("/app/traps/delete?id=1", "delete"),
        ("/app/traps/security?phpids=on", "setting"),
        ("/app/traps/settings?action=disable", "disable"),
        ("/app/traps/level?security=high", "setting"),
        ("/app/traps/debug?mode=off", "flag-value"),
        ("/app/traps/pwchange", "password-form"),
    ] {
        assert!(
            avoided.iter().any(|(u, r)| u.contains(suffix) && r == rule),
            "{suffix} {rule}: {avoided:?}"
        );
    }
    let paths = crawled_paths(&w);
    assert!(
        paths.iter().any(|p| p == "/app/traps/base/target"),
        "{paths:?}"
    );
    for wrong in ["/app/traps/target", "/app/traps/ignored/target"] {
        assert!(!paths.iter().any(|p| p == wrong), "{wrong}: {paths:?}");
    }

    let all = w.crawl(
        "start",
        &[
            &traps,
            "--mode",
            "http",
            "--session",
            "none",
            "--include-destructive",
            "--yes",
            "--wait",
        ],
        0,
    );
    assert_eq!(all["crawl"]["avoided_count"], 0, "{all:#}");
    // The override is on the live result, the stored status and the dry run.
    assert_eq!(safe["crawl"]["settings"]["include_destructive"], false);
    assert_eq!(
        all["crawl"]["settings"]["include_destructive"], true,
        "{all:#}"
    );
    let job = job_of(&all).to_string();
    let status = w.crawl("status", &[&job], 0);
    assert_eq!(
        status["crawl"]["settings"]["include_destructive"], true,
        "{status:#}"
    );
    let dry = w.crawl(
        "start",
        &[
            &traps,
            "--mode",
            "http",
            "--include-destructive",
            "--dry-run",
        ],
        0,
    );
    assert_eq!(
        dry["crawl"]["settings"]["include_destructive"], true,
        "{dry:#}"
    );
    assert_eq!(hits() - before, 13, "{all:#}");
}

#[test]
fn waiting_crawl_ends_when_caller_disconnects() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let (_, status) = w.json(&["proxy", "status"]);
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = crate::scan::waiting_caller(
        &socket,
        "crawl.start",
        serde_json::json!({"url": w.url("/stall?phase=head"), "mode": "http", "session": "none", "rate": 1, "wait": true}),
    );
    let list = || w.json(&["jobs", "list", "--kind", "crawl"]).1;
    let id = crate::scan::wait_for_job(list, "crawl", "running");
    crate::scan::wait_for_first_request(|| testbed.recorder().request_count());
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    crate::scan::assert_waited_job_stop_survives_restart(
        &w.project(),
        &w.pass_path(),
        id,
        "crawl",
        |args| w.json(args),
    );
    assert_eq!(testbed.recorder().request_count(), 1, "no later send");
}

/// The testbed's logged-out answers to a page: a redirect to the sign-in
/// page (and `401` from its API).
const LOGGED_OUT_RULE: &str = "status:401 or (status:3xx and res.header:location=\"/app/login\")";

/// The advice entry of type `kind`, if there is one.
fn advice_of<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["type"] == kind)
}

/// bn-2ted: a session whose answers turn into a login redirect (its login
/// ended at the target, as after an app reset). With a logged-out rule the
/// crawl stops and says so, `sessions list` marks the session logged out
/// with the time and the flow, and both name the capture command. With no
/// rule nothing is marked, and the result says detection is not configured
/// instead of a bare null, and warns about the sign-in redirects.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "two sessions through one reset, in the order a person meets them"
)]
fn a_session_whose_answers_turn_into_a_login_redirect_is_reported_and_marked_logged_out() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(at, hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    // alice: logged in, with the rule. carol: logged in, no rule.
    let sid = log_in(at);
    fs::write(w.root().join("sid.txt"), format!("{sid}\n")).expect("sid file");
    let made = w.json(&[
        "sessions",
        "create",
        "alice",
        "--domain",
        "127.0.0.1",
        "--cookie",
        "sid=@sid.txt",
        "--logged-out",
        LOGGED_OUT_RULE,
    ]);
    assert_eq!(made.0, 0, "{:#}", made.1);
    let carol_sid = log_in(at);
    fs::write(w.root().join("carol.txt"), format!("{carol_sid}\n")).expect("sid file");
    let made = w.json(&[
        "sessions",
        "create",
        "carol",
        "--domain",
        "127.0.0.1",
        "--cookie",
        "sid=@carol.txt",
    ]);
    assert_eq!(made.0, 0, "{:#}", made.1);
    let account = w.url("/app/account");

    // Before the reset, the rule holds and alice reads her account.
    let fine = w.crawl(
        "start",
        &[
            &account,
            "--mode",
            "http",
            "--session",
            "alice",
            "--max-requests",
            "3",
            "--wait",
        ],
        0,
    );
    assert_eq!(fine["crawl"]["logged_out"], Value::Null, "{fine:#}");
    assert_eq!(fine["crawl"]["logged_out_detection"], "rule", "{fine:#}");
    assert!(
        advice_of(&fine, "logged-out-not-detected").is_none(),
        "{fine:#}"
    );

    // The target forgets every login.
    let expired = exchange(
        at,
        &format!(
            "POST /app/_expire?all=1 HTTP/1.1\r\nHost: {at}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(expired.starts_with("HTTP/1.1 200"), "{expired}");

    // alice: the first answer is a sign-in redirect, her rule matches, she
    // has no login macro: the crawl stops (exit 2) with the evidence and
    // the command that logs her in again.
    let out = w.crawl(
        "start",
        &[&account, "--mode", "http", "--session", "alice", "--wait"],
        2,
    );
    assert_eq!(out["error"]["reason"], "session-logged-out", "{out:#}");
    let note = advice_of(&out, "session-logged-out").unwrap_or_else(|| panic!("{out:#}"));
    assert!(
        note["command"]
            .as_str()
            .is_some_and(|c| c.starts_with("teapot sessions capture alice --wait --replace")),
        "{out:#}"
    );
    let job = w.json(&["jobs", "list", "--kind", "crawl"]).1["jobs"][0]["id"]
        .as_u64()
        .expect("a crawl job");
    let status = w.crawl("status", &[&job.to_string()], 0);
    let seen = &status["crawl"]["logged_out"];
    let flow = seen["flow"]
        .as_u64()
        .unwrap_or_else(|| panic!("{status:#}"));
    assert!(
        seen["url"]
            .as_str()
            .is_some_and(|u| u.ends_with("/app/account")),
        "{status:#}"
    );
    assert_eq!(
        status["crawl"]["reason"], "session-logged-out",
        "{status:#}"
    );
    assert!(
        advice_of(&status, "session-logged-out").is_some(),
        "{status:#}"
    );

    // sessions list: alice is marked logged out, with the time and the
    // flow; carol is not (no rule), and the note says she is unwatched.
    let (exit, list) = w.json(&["sessions", "list"]);
    assert_eq!(exit, 0, "{list:#}");
    let row = |name: &str| {
        list["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}: {list:#}"))
    };
    let alice = row("alice");
    assert_eq!(alice["state"], "paused", "{list:#}");
    assert_eq!(alice["evidence"], serde_json::json!([flow]), "{list:#}");
    let when = alice["logged_out_at"]
        .as_str()
        .unwrap_or_else(|| panic!("{list:#}"));
    assert!(OffsetDateTime::parse(when, &Rfc3339).is_ok(), "{when}");
    let carol = row("carol");
    assert_eq!(carol["state"], "active", "{list:#}");
    assert_eq!(carol["logged_out_at"], Value::Null, "{list:#}");
    let marked = advice_of(&list, "session-logged-out").unwrap_or_else(|| panic!("{list:#}"));
    assert!(
        marked["message"]
            .as_str()
            .is_some_and(|m| m.contains("alice")
                && m.contains(&format!("flow {flow}"))
                && m.contains(when)),
        "{list:#}"
    );
    assert!(
        marked["command"]
            .as_str()
            .is_some_and(|c| c.starts_with("teapot sessions capture alice --wait --replace")),
        "{list:#}"
    );
    let unwatched =
        advice_of(&list, "logged-out-not-detected").unwrap_or_else(|| panic!("{list:#}"));
    let message = unwatched["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("carol") && !message.contains("alice"),
        "{message}"
    );
    let text = stdout(&w.run(&["sessions", "list"]));
    assert!(text.contains("logged_out_at"), "{text}");
    assert!(text.contains(when), "{text}");

    // carol: no rule. The crawl reads the sign-in redirect as a page and
    // ends normally, says detection is not configured (not a bare null),
    // and warns about the redirects; nothing marks her logged out.
    let out = w.crawl(
        "start",
        &[&account, "--mode", "http", "--session", "carol", "--wait"],
        0,
    );
    assert_eq!(out["crawl"]["logged_out"], Value::Null, "{out:#}");
    assert_eq!(
        out["crawl"]["logged_out_detection"], "not-configured",
        "{out:#}"
    );
    let undetected =
        advice_of(&out, "logged-out-not-detected").unwrap_or_else(|| panic!("{out:#}"));
    assert!(
        undetected["command"]
            .as_str()
            .is_some_and(|c| c.starts_with("teapot sessions check carol --save")),
        "{out:#}"
    );
    let redirects =
        advice_of(&out, "login-redirects-unjudged").unwrap_or_else(|| panic!("{out:#}"));
    assert!(
        redirects["command"]
            .as_str()
            .is_some_and(|c| c.starts_with("teapot sessions capture carol --wait --replace")),
        "{out:#}"
    );
    let text = w.text("status", &[], 0);
    assert!(
        text.lines()
            .any(|l| l.starts_with("logged_out_detection") && l.ends_with("not-configured")),
        "{text}"
    );
    let (_, list) = w.json(&["sessions", "list"]);
    let carol = list["sessions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["name"] == "carol")
        .cloned()
        .unwrap_or_default();
    assert_eq!(carol["state"], "active", "{list:#}");
}

/// bn-2ixs: the HTTP frontier fails closed on a link whose query the matcher
/// would cut (`a1` 1,024 times, then `delete`, under the 4 KiB URL cap), and
/// judges the pairs of a `POST` form like a URL's query: hidden
/// `action=disable`, `mode=off` and `q=delete` are refused under `--forms
/// all` and sent under `--include-destructive`.
#[test]
fn the_http_crawl_refuses_a_cut_url_and_state_pairs_in_a_post_form_unless_told_to_include_them() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let hits = || state::counter("trap_state_changes");
    let before = hits();
    let rules = |v: &Value| -> Vec<(String, String)> {
        v["crawl"]["avoided"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|a| {
                (
                    a["url"].as_str().unwrap_or_default().to_owned(),
                    a["rule"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };

    let a1 = w.url("/app/traps/a1");
    let cut = w.crawl(
        "start",
        &[&a1, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    assert_eq!(cut["crawl"]["state"], "completed", "{cut:#}");
    assert_eq!(hits(), before, "the cut URL reached the peer: {cut:#}");
    assert!(
        rules(&cut)
            .iter()
            .any(|(u, r)| u.contains("/app/traps/a1hit") && r == "url-too-complex"),
        "{:?}",
        rules(&cut)
    );
    assert!(
        !crawled_paths(&w).iter().any(|p| p == "/app/traps/a1hit"),
        "the peer saw the link"
    );

    let pairs = w.url("/app/traps/postpairs");
    let safe = w.crawl(
        "start",
        &[
            &pairs,
            "--mode",
            "http",
            "--session",
            "none",
            "--forms",
            "all",
            "--yes",
            "--wait",
        ],
        0,
    );
    assert_eq!(safe["crawl"]["state"], "completed", "{safe:#}");
    assert_eq!(hits(), before, "a state pair was sent: {safe:#}");
    assert_eq!(safe["crawl"]["avoided_count"], 3, "{safe:#}");
    let mut seen: Vec<String> = rules(&safe).into_iter().map(|(_, r)| r).collect();
    seen.sort();
    assert_eq!(seen, ["delete", "disable", "flag-value"], "{safe:#}");

    let all = w.crawl(
        "start",
        &[
            &pairs,
            "--mode",
            "http",
            "--session",
            "none",
            "--forms",
            "all",
            "--include-destructive",
            "--yes",
            "--wait",
        ],
        0,
    );
    assert_eq!(all["crawl"]["avoided_count"], 0, "{all:#}");
    // The three forms were sent (the answer links back to the other traps,
    // which an include-destructive crawl follows too).
    let (exit, flows) = w.json(&["flows", "list", "--limit", "1000"]);
    assert_eq!(exit, 0, "{flows:#}");
    let sent = flows["flows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["path"] == "/app/traps/sink" && f["method"] == "POST")
        .count();
    assert_eq!(sent, 3, "{flows:#}");
}

/// bn-1tfk: `crawl start --from` reads the newest `MAX_FROM_SEEDS * 4`
/// matching flows. teapot's own scan flows match the same filter; when they
/// were dropped after that read, a history a large scan had filled gave no
/// seed (`no-seed`). Now they are left out before the limit: the crawl
/// still starts from the application's own flow.
#[test]
fn a_crawl_from_a_filter_still_finds_its_seed_after_a_large_scan() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let port = testbed.http_addr().port();
    let make = |path: &str, origin: teapot_core::flow::Origin| {
        let mut flow = crate::flows::flow(crate::flows::spec(path));
        flow.origin = origin;
        flow.destination = Some(teapot_core::flow::Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: "127.0.0.1".to_owned(),
            port,
        });
        flow
    };
    let mut flows = vec![make("/app/account", teapot_core::flow::Origin::Proxy)];
    let many = teapot_engine::commands::crawl::MAX_FROM_SEEDS * 4 + 1;
    flows.extend((0..many).map(|i| make(&format!("/app/g{i}"), teapot_core::flow::Origin::Scan)));
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    crate::flows::write_flows(&w.project(), &flows);
    let (exit, value) = w.json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &w.pass_path().to_string_lossy(),
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let dry = w.crawl(
        "start",
        &["--from", "host:127.0.0.1", "--mode", "http", "--dry-run"],
        0,
    );
    assert_eq!(
        dry["crawl"]["seeds"],
        serde_json::json!([format!("http://127.0.0.1:{port}/app/account")]),
        "{dry:#}"
    );
}

/// bn-2ixs: a link whose destructive word is past the 256 byte display cut
/// (in its text, its `title` or an image's `alt`) and whose address is
/// neutral is refused by the matcher, which reads all of the text; with
/// `--include-destructive` it is followed.
#[test]
fn the_http_crawl_reads_all_of_a_links_text_before_it_follows_it() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let hits = || state::counter("trap_state_changes");
    let before = hits();
    let page = w.url("/app/traps/lbl");
    let safe = w.crawl(
        "start",
        &[&page, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    assert_eq!(safe["crawl"]["state"], "completed", "{safe:#}");
    assert_eq!(
        hits(),
        before,
        "a link with a destructive word was followed"
    );
    assert_eq!(safe["crawl"]["avoided_count"], 3, "{safe:#}");
    let rules: Vec<&str> = safe["crawl"]["avoided"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|a| a["rule"].as_str())
        .collect();
    assert_eq!(rules, ["delete", "delete", "delete"], "{safe:#}");
    let all = w.crawl(
        "start",
        &[
            &page,
            "--mode",
            "http",
            "--session",
            "none",
            "--include-destructive",
            "--yes",
            "--wait",
        ],
        0,
    );
    assert_eq!(all["crawl"]["avoided_count"], 0, "{all:#}");
    assert_eq!(hits() - before, 3, "{all:#}");
}

/// bn-2ixs: a destination is refused if ANY occurrence of it is refused: a
/// neutral link repeated with a second one labelled `Delete account`, cut,
/// unresolved, an `<area>` repeat or a `#fragment` variant is never
/// requested, and neither is one a neutral link on one page and a `Delete`
/// link on another both name.
#[test]
fn the_http_crawl_refuses_a_destination_if_any_occurrence_of_it_is_refused() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let hits = || state::counter("trap_state_changes");
    let before = hits();
    let rules = |v: &Value| -> Vec<(String, String)> {
        v["crawl"]["avoided"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|a| {
                (
                    a["url"].as_str().unwrap_or_default().to_owned(),
                    a["rule"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };
    let dups = w.crawl(
        "start",
        &[
            &w.url("/app/traps/dups"),
            "--mode",
            "http",
            "--session",
            "none",
            "--wait",
        ],
        0,
    );
    assert_eq!(dups["crawl"]["state"], "completed", "{dups:#}");
    assert_eq!(
        hits(),
        before,
        "a refused destination was requested: {dups:#}"
    );
    let listed = rules(&dups);
    for (n, rule) in [
        (21, "delete"),
        (22, "label-too-long"),
        (23, "label-unresolved"),
        (24, "delete"),
        (25, "delete"),
    ] {
        let tail = format!("/namehit?n={n}");
        assert!(
            listed.iter().any(|(u, r)| u.ends_with(&tail) && r == rule),
            "{n} {rule}: {listed:?}"
        );
    }
    let cross = w.crawl(
        "start",
        &[
            &w.url("/app/traps/dupa"),
            "--mode",
            "http",
            "--session",
            "none",
            "--wait",
        ],
        0,
    );
    assert_eq!(cross["crawl"]["state"], "completed", "{cross:#}");
    assert_eq!(
        hits(),
        before,
        "a refused destination was requested: {cross:#}"
    );
    let listed = rules(&cross);
    // Once for the `Delete` link, once more for the neutral link that
    // names the same destination.
    let again = listed
        .iter()
        .filter(|(u, r)| u.ends_with("/namehit?n=17") && r == "delete")
        .count();
    assert_eq!(again, 2, "{listed:?}");
    let all = w.crawl(
        "start",
        &[
            &w.url("/app/traps/dups"),
            "--mode",
            "http",
            "--session",
            "none",
            "--include-destructive",
            "--yes",
            "--wait",
        ],
        0,
    );
    assert_eq!(all["crawl"]["avoided_count"], 0, "{all:#}");
    // (Same-shaped addresses are sampled, so not all five are sent.)
    assert!(hits() > before, "{all:#}");
}

/// bn-2ixs: a cap limits what the HTTP crawl keeps, never what it judges.
/// Page A queues page B and then a neutral destination; B has 10,000 links
/// and only then the link that refuses the destination (a `Delete account`
/// anchor, an `<area>`, a configured word). The destination is never
/// requested, though it was queued first.
#[test]
fn the_http_crawl_judges_the_links_past_the_cap_and_refuses_what_they_refuse() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let store = w.project().join(".teapot");
    std::fs::create_dir_all(&store).expect("project metadata");
    std::fs::write(
        store.join("config.toml"),
        "[crawl]\navoid = [\"frobnicate\"]\n",
    )
    .expect("config");
    let changes = || state::counter("trap_state_changes");
    let oks = || state::counter("trap_get_ok");
    let (before, oks_before) = (changes(), oks());
    for (kind, n, rule) in [
        ("del", 30, "delete"),
        ("area", 31, "delete"),
        ("word", 32, "frobnicate"),
        ("big", 33, "delete"),
        ("form", 35, "delete"),
        ("tail", 36, "delete"),
    ] {
        let count = if kind == "form" || kind == "tail" {
            0
        } else {
            10_000
        };
        let url = w.url(&format!("/app/traps/capa?k={kind}&c={count}"));
        let ended = w.crawl(
            "start",
            &[&url, "--mode", "http", "--session", "none", "--wait"],
            0,
        );
        assert_eq!(ended["crawl"]["state"], "completed", "{kind}: {ended:#}");
        assert_eq!(
            changes(),
            before,
            "{kind}: a refused destination was requested"
        );
        assert_eq!(
            oks(),
            oks_before,
            "{kind}: the word's destination was requested"
        );
        let tail = format!("/namehit?n={n}");
        let listed = ended["crawl"]["avoided"].as_array().expect("a list");
        assert!(
            listed.iter().any(|a| a["url"].as_str().is_some_and(|u| u.ends_with(&tail))
                && a["rule"] == rule),
            "{kind}: {listed:?}"
        );
        if !matches!(kind, "big" | "tail" | "form") {
            assert!(
                ended["crawl"]["cut"]["links_truncated"].as_u64() >= Some(1)
                    && ended["crawl"]["cut"]["link_refusals"].as_u64() >= Some(1),
                "{kind}: the cut and the refusals are counted: {ended:#}"
            );
        }
    }
}

/// bn-2ixs: a page past the hard bound of what the crawl can judge (here, past
/// what the sender captures) is not judged in full: the crawl stops.
#[test]
fn the_http_crawl_stops_on_a_page_it_cannot_judge_in_full() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let before = state::counter("trap_state_changes");
    // `huge`: past what the sender captures. `span`: one form longer than
    // the tail windows' overlap, across a window edge. `cutspan`: a form
    // that straddles the parse cut, its refusing button past it. `pc`,
    // `ps`: a long comment or script with a `<plaintext>` in it across the
    // parse cut and a tail step, the terminator after the cut and a
    // destructive link after it (a fresh parse after the edge would hide
    // it); `tc`: the same across a tail step only. `dp`, `nd`, `er`, `at`,
    // `nt`: a cap of the parser's own stops it far before 4 MiB with the
    // destructive link in the bytes it did not read.
    for kind in [
        "huge", "span", "cutspan", "cmt", "qa", "scr", "sx", "cm", "pt", "xm", "if", "es", "sv",
        "st", "mm", "pc", "ps", "tc", "dp", "nd", "er", "at", "nt", "lb", "bs", "ivd", "ivn",
        "lbn", "lbe",
    ] {
        let url = w.url(&format!("/app/traps/capa?k={kind}&c=0"));
        let (exit, ended) = w.json(&[
            "crawl",
            "start",
            &url,
            "--mode",
            "http",
            "--session",
            "none",
            "--wait",
        ]);
        assert_eq!(exit, if kind == "er" { 0 } else { 3 }, "{kind}: {ended:#}");
        if kind == "er" {
            // The tail from where the parser stopped is judged in full: the
            // link is refused, nothing to stop for.
            assert_eq!(ended["crawl"]["state"], "completed", "{kind}: {ended:#}");
            assert!(
                ended["crawl"]["cut"]["link_refusals"].as_u64() >= Some(1),
                "{kind}: {ended:#}"
            );
        } else {
            assert_eq!(ended["crawl"]["state"], "failed", "{kind}: {ended:#}");
            assert_eq!(
                ended["crawl"]["reason"], "link-evidence-incomplete",
                "{kind}: {ended:#}"
            );
        }
        assert_eq!(
            state::counter("trap_state_changes"),
            before,
            "{kind}: {ended:#}"
        );
    }
}

/// bn-2ixs: a destination refused by one `POST` form is refused for a benign
/// `POST` form that shares its action, with other fields: under `--forms all`
/// the HTTP crawl never sends either.
#[test]
fn the_http_crawl_refuses_a_benign_post_to_a_destination_a_form_refused() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let before = state::counter("trap_state_changes");
    let url = w.url("/app/traps/postshare");
    let ended = w.crawl(
        "start",
        &[
            &url,
            "--mode",
            "http",
            "--session",
            "none",
            "--forms",
            "all",
            "--yes",
            "--wait",
        ],
        0,
    );
    assert_eq!(ended["crawl"]["state"], "completed", "{ended:#}");
    assert_eq!(state::counter("trap_state_changes"), before, "{ended:#}");
}

/// bn-2ixs: the control for the unterminated-context cases: a page over the
/// parse cut with no context open at the cut or at any tail window's edge is
/// judged in full, so the crawl is not stopped and the neutral link past it
/// is followed.
#[test]
fn the_http_crawl_goes_on_when_no_edge_is_inside_a_context() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let (changes, oks) = (
        state::counter("trap_state_changes"),
        state::counter("trap_get_ok"),
    );
    let url = w.url("/app/traps/capa?k=ctl&c=0");
    let ended = w.crawl(
        "start",
        &[&url, "--mode", "http", "--session", "none", "--wait"],
        0,
    );
    assert_eq!(ended["crawl"]["state"], "completed", "{ended:#}");
    assert_eq!(state::counter("trap_state_changes"), changes, "{ended:#}");
    assert!(state::counter("trap_get_ok") > oks, "{ended:#}");
}

/// bn-2ixs: when the pass over the links past the cap is itself cut (more
/// refused destinations than it keeps), the page's link evidence is
/// incomplete: the crawl stops (`link-evidence-incomplete`) and nothing
/// queued before is sent.
#[test]
fn the_http_crawl_stops_when_the_judging_of_a_pages_links_is_cut() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr(), hostile_origin());
    assert_eq!(w.json(&["scope", "add", "127.0.0.1"]).0, 0);
    let changes = || state::counter("trap_state_changes");
    let before = changes();
    let url = w.url("/app/traps/capa?k=cut&c=10000");
    let (exit, ended) = w.json(&[
        "crawl",
        "start",
        &url,
        "--mode",
        "http",
        "--session",
        "none",
        "--wait",
    ]);
    assert_eq!(exit, 3, "{ended:#}");
    assert_eq!(ended["crawl"]["state"], "failed", "{ended:#}");
    assert_eq!(
        ended["crawl"]["reason"], "link-evidence-incomplete",
        "{ended:#}"
    );
    assert_eq!(
        ended["crawl"]["cut"]["link_evidence_incomplete"], true,
        "{ended:#}"
    );
    assert_eq!(
        changes(),
        before,
        "a queued destination was sent: {ended:#}"
    );
}
