//! The credential leakage suite for findings, leads, exports and
//! reproductions. Owner: bn-3srj (M5, notes/m5-layout.md); it extends
//! `leakage_m4.rs` (bn-pr9j) to the M5 surfaces (plan 13, 14).
//!
//! The rule under test: teapot reports names, shapes and categories, never a
//! value. A finding, a lead, an export and a log line say *where* a
//! credential is and *what kind* it is; the one place a value is printed is
//! `findings repro` (the lines exist to be run again: it says so on standard
//! error and `-o` writes 0600), and `--no-redact` / `--values` (level 2).
//!
//! One world per test (`macros_run::World`: a real engine at log level
//! `trace`, a project in a temporary directory, private HOME and XDG
//! directories, loopback only), over a small leaky app on the world's
//! listener `a` (`App`; it records every byte it receives). Seven markers
//! are planted, one for each way a credential reaches teapot:
//!
//! | marker | placement |
//! |---|---|
//! | [`BEARER`] | a header: the `Authorization` header of the session `mark` |
//! | [`COOKIE`] | a cookie: the session's `sid` cookie |
//! | [`URL_KEY`] | the URL: the `api_key` query parameter of a scanned endpoint |
//! | [`BODY_PASS`] | a body: the `password` field of a form POST |
//! | [`ARG_KEY`] | a command argument: `-H 'X-Api-Key: ...'` of `requests send` |
//! | [`SECRET`] | the session's secret (`--secret password=@file`) |
//! | [`SERVER_KEY`] | a captured secret: an AWS access key id in a response body |
//! | [`SET_COOKIE`] | a cookie the server sets (`Set-Cookie`) |
//!
//! A real scan (`scan start --passive --active --session mark`) over the
//! flows then makes findings (passive: a cookie without flags, a secret in a
//! page, a banner; active: a reflected `q`, confirmed and reproduced) and
//! leads. Every output is searched for each marker in the forms it could
//! leak in (`leakage_m4::forms`: as written, percent-encoded, base64 in the
//! three alignments, hex, JSON-escaped, and letters and digits only), as
//! text and as JSON, standard output and standard error:
//!
//! - `findings list|show`, `leads list|show`, `findings export` in `json`,
//!   `sarif` and `markdown` (with and without `--bodies`), `checks list`,
//!   `jobs list`, `scan status`, `flows export` (default HAR);
//! - what the commands wrote: every file but the database and its blobs (the
//!   engine log at `trace`, the config), the audit rows, the job rows, the
//!   finding and lead rows (the store keeps text the recorder redacted).
//!
//! Not vacuous: the app is shown to have received each client-side marker,
//! the store is shown to hold them (`flows show`), the scan is shown to have
//! made findings and leads, and the unredacted forms (`flows export
//! --no-redact`, `findings export --no-redact --bodies`, `findings repro`)
//! are shown to contain them, so the redacted outputs prove something.
//!
//! Modes: `findings repro -o` and `findings export -o` write 0600; every file
//! the engine created is 0600 and every directory 0700 (the CA's public
//! certificate is 0644 by design).

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;
use teapot_engine::ca::authority::CERT_MODE;

use crate::exit_codes::{code, stderr, stdout};
use crate::leakage_m4::{forms, squash};
use crate::macros_run::{GUARD, SECRET_MARK, World};
use teapot_test_support::sock::bounded_within;

/// The `Authorization` header of the session.
const BEARER: &str = "LK5bearer-3f9a1c7e5b2d8a64";
/// The session's cookie.
const COOKIE: &str = "LK5cookie-8e2d6a4c1b7f9035";
/// The `api_key` query parameter of a scanned URL.
const URL_KEY: &str = "LK5urlkey-6b1e9d3a7c2f4850";
/// The password of a form body.
const BODY_PASS: &str = "LK5body&pw/4a8c2e6b1d9f7350";
/// A header given as a command argument.
const ARG_KEY: &str = "LK5argkey-7d3b5f1a9e2c6048";
/// The session's secret.
const SECRET: &str = "LK5secret-1a3c5e7b9d2f4680";
/// An AWS access key id the page prints (the format the scanner knows).
const SERVER_KEY: &str = "AKIAQLEAKSRVMARK5XZ7";
/// The cookie the app sets.
const SET_COOKIE: &str = "LK5setcookie-2c6a8e4b0d1f7953";

/// Every marker and its role.
const MARKERS: [(&str, &str); 9] = [
    ("bearer", BEARER),
    ("cookie", COOKIE),
    ("url-key", URL_KEY),
    ("body-password", BODY_PASS),
    ("arg-key", ARG_KEY),
    ("session-secret", SECRET),
    ("server-key", SERVER_KEY),
    ("set-cookie", SET_COOKIE),
    ("alice-secret", SECRET_MARK),
];

/// What of the markers `text` holds, as `role (form)`; empty when clean.
fn leaks(text: &str) -> Vec<String> {
    let squashed = squash(text);
    let plain: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut found = Vec::new();
    for (role, marker) in MARKERS {
        for (form, needle) in forms(marker) {
            if text.contains(&needle) {
                found.push(format!("{role} ({form})"));
            }
        }
        let core = squash(marker);
        if squashed.contains(&core) || plain.contains(&core) {
            found.push(format!("{role} (letters and digits only)"));
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The roles `text` holds.
fn roles(text: &str) -> Vec<&'static str> {
    let found = leaks(text);
    MARKERS
        .iter()
        .map(|(role, _)| *role)
        .filter(|role| found.iter().any(|f| f.starts_with(role)))
        .collect()
}

#[test]
fn the_checker_finds_each_marker_in_the_forms_it_could_leak_in_and_nothing_else() {
    for (role, marker) in MARKERS {
        let mid = marker.len() / 2;
        let split = format!("{}\u{1b}[31m{}", &marker[..mid], &marker[mid..]);
        let samples = [
            format!("Cookie: sid={marker}"),
            format!("a=1&b={}", forms(marker)[1].1),
            format!("{{\"v\":{}}}", serde_json::to_string(marker).expect("json")),
            format!("x {split} y"),
            format!("0x{}", forms(marker)[3].1),
        ];
        for sample in &samples {
            assert!(
                leaks(sample).iter().any(|f| f.starts_with(role)),
                "{role}: not found in {sample:?}: {:?}",
                leaks(sample)
            );
        }
    }
    for clean in [
        "",
        "sid=LK5cookie-other",
        "AKIAQ******************",
        &"aGVsbG8gd29ybGQ=".repeat(40),
        &format!("{}{}", "a".repeat(200), "LK5"),
    ] {
        assert_eq!(leaks(clean), Vec::<String>::new(), "{clean:?}");
    }
}

// ----------------------------------------------------------------- the app

type Seen = Arc<Mutex<Vec<String>>>;

/// A loopback app that records every request it receives.
struct App {
    seen: Seen,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl App {
    fn start(listener: &TcpListener) -> Self {
        let listener = listener.try_clone().expect("clone");
        listener.set_nonblocking(true).expect("nonblocking");
        let (seen, stop) = (Seen::default(), Arc::new(AtomicBool::new(false)));
        let (s, st) = (seen.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let s = s.clone();
                        std::thread::spawn(move || serve_one(stream, &s));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Self {
            seen,
            stop,
            thread: Some(thread),
        }
    }

    /// The recorded requests that contain `needle`.
    fn count(&self, needle: &str) -> usize {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|r| r.contains(needle))
            .count()
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_one(stream: TcpStream, seen: &Seen) {
    stream.set_nonblocking(false).expect("blocking");
    let mut stream = bounded_within(stream, GUARD);
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&got).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if got.len() >= end + 4 + length || got.len() > 1 << 20 {
                break;
            }
        }
    }
    if got.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(&got).into_owned();
    seen.lock().expect("seen").push(text.clone());
    let _ = stream.write_all(answer(&text).as_bytes());
}

fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&text[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 2;
                }
                Err(_) => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_of(target: &str, name: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| unescape(v))
    })
}

/// The app: `/page` reflects `q` unescaped, prints an AWS key, sets a cookie
/// with no flags, names its server stack and links to a file and an order;
/// `/login` takes a form and sets a session cookie.
fn answer(request: &str) -> String {
    let line = request.lines().next().unwrap_or_default();
    let mut words = line.split(' ');
    let (method, target) = (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    let path = target.split('?').next().unwrap_or_default();
    let (head, kind, body) = match (method, path) {
        ("GET", "/page") => {
            let q = query_of(target, "q").unwrap_or_default();
            (
                format!(
                    "set-cookie: sid={SET_COOKIE}; Path=/\r\nx-powered-by: Express/4.17.1\r\nserver: Apache/2.4.41 (Ubuntu)\r\n"
                ),
                "text/html",
                format!(
                    "<html><body><h1>Report</h1><p>You searched: {q}</p>\n\
                     <script>var aws = \"{SERVER_KEY}\";</script>\n\
                     <a href=\"/file?path=reports/a.txt\">file</a> <a href=\"/order?id=1001\">order</a>\n\
                     <form method=\"post\" action=\"/login\"><input name=\"user\">\
                     <input type=\"password\" name=\"password\"></form></body></html>"
                ),
            )
        }
        ("POST", "/login") => (
            format!("set-cookie: session={SET_COOKIE}; Path=/\r\n"),
            "application/json",
            "{\"ok\":true}".to_owned(),
        ),
        _ => (String::new(), "text/plain", "ok".to_owned()),
    };
    format!(
        "HTTP/1.1 200 OK\r\n{head}content-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

// ----------------------------------------------------------------- the lab

struct Lab {
    w: World,
    app: App,
    /// Every output so far, as a label and the text.
    printed: Mutex<Vec<(String, String)>>,
}

/// Ids of the findings and the leads the scan made.
struct Scanned {
    findings: Vec<u64>,
    leads: Vec<u64>,
    /// The flow of the GET with the URL key and the argument key, and the
    /// POST with the password.
    get_flow: u64,
    post_flow: u64,
}

impl Lab {
    fn new() -> Self {
        // bn-2358: `jobs.rate` is set before the engine starts (after, it is
        // not seen); at the default 10 a second the scan took most of the
        // test. Nothing here is about pacing.
        let w = World::with_log_and_config(&[], Some("trace"), &[("jobs.rate", "1000")]);
        let app = App::start(&w.a);
        Self {
            w,
            app,
            printed: Mutex::new(Vec::new()),
        }
    }

    fn origin(&self) -> String {
        format!("http://{}", self.w.authority_a())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }

    fn file(&self, name: &str) -> String {
        self.w.root().join(name).to_string_lossy().into_owned()
    }

    /// Records `text` of `label`, and asserts it is clean.
    fn record(&self, label: &str, text: &str) {
        let found = leaks(text);
        assert!(found.is_empty(), "{label} prints {found:?}:\n{text}");
        self.printed
            .lock()
            .expect("printed")
            .push((label.to_owned(), text.to_owned()));
    }

    fn record_output(&self, args: &[&str], out: &Output) {
        let line = args.join(" ");
        self.record(&format!("`{line}` stdout"), &stdout(out));
        self.record(&format!("`{line}` stderr"), &stderr(out));
    }

    /// `args` as text: the exit code and what was printed, both streams
    /// searched.
    fn text(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.w.run(args);
        self.record_output(args, &out);
        (code(&out), stdout(&out), stderr(&out))
    }

    /// `args --json`: the exit code and the envelope, both streams
    /// searched.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.w.run(&all);
        self.record_output(&all, &out);
        parse(&out)
    }

    /// A read-only command as text and as JSON, both searched.
    fn read(&self, args: &[&str]) -> (i32, Value) {
        let (text_exit, _, _) = self.text(args);
        let (exit, value) = self.json(args);
        assert_eq!(text_exit, exit, "{args:?}: text and JSON disagree");
        (exit, value)
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    /// A command that PLANTS a marker (its own argument, a request it was
    /// told to send): its output is not searched, because `requests send`
    /// prints the request the person typed. Everything after it is.
    fn plant(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let (exit, value) = parse(&self.w.run(&all));
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    /// The session, the flows and the scan. Returns the ids.
    #[allow(
        clippy::too_many_lines,
        reason = "one scenario: session, flows, scan, ids"
    )]
    fn scanned(&self) -> Scanned {
        self.w.secret_file("mark-cookie", COOKIE);
        self.w.secret_file("mark-secret", SECRET);
        let cookie = format!("sid=@{}", self.file("mark-cookie"));
        let secret = format!("password=@{}", self.file("mark-secret"));
        let origin = self.origin();
        // The header comes through standard input, as it should.
        let mut cmd = self.w.command(&[
            "sessions",
            "create",
            "mark",
            "--origin",
            &origin,
            "--domain",
            "127.0.0.1",
            "--cookie",
            &cookie,
            "--header",
            "Authorization: -",
            "--secret",
            &secret,
        ]);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("teapot runs");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(format!("Bearer {BEARER}\n").as_bytes())
            .expect("stdin");
        let out = child.wait_with_output().expect("ends");
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));

        // The command argument: a header on the command line.
        let key = format!("X-Api-Key: {ARG_KEY}");
        let get = self.url(&format!("/page?q=hello&api_key={URL_KEY}"));
        let sent = self.plant(&[
            "requests",
            "send",
            "GET",
            &get,
            "--session",
            "mark",
            "--header",
            &key,
        ]);
        let get_flow = sent["sent"]["flow"].as_u64().expect("a flow");
        let body = format!("user=alice&password={}", percent(BODY_PASS));
        let sent = self.plant(&[
            "requests",
            "send",
            "POST",
            &self.url("/login"),
            "--session",
            "mark",
            "--body",
            &body,
            "--header",
            "Content-Type: application/x-www-form-urlencoded",
        ]);
        let post_flow = sent["sent"]["flow"].as_u64().expect("a flow");
        for (what, needle) in [
            ("the cookie", COOKIE),
            ("the bearer", BEARER),
            ("the argument key", ARG_KEY),
            ("the URL key", URL_KEY),
        ] {
            assert!(
                self.app.count(needle) > 0,
                "the app never received {what}: the checks prove nothing"
            );
        }
        assert!(
            self.app.count(&percent(BODY_PASS)) > 0,
            "the app never received the form password"
        );

        let scan = self.ok(&[
            "scan",
            "start",
            "--passive",
            "--active",
            "--session",
            "mark",
            "--wait",
            "--yes",
        ]);
        assert!(
            scan["scan"]["state"] == "completed" || scan["scan"]["state"] == "incomplete",
            "{scan:#}"
        );
        let (_, findings) = self.read(&["findings", "list", "--state", "all", "--limit", "500"]);
        let findings: Vec<u64> =
            findings["findings"]["rows"]
                .as_array()
                .map_or_else(Vec::new, |a| {
                    a.iter()
                        .flat_map(|f| f["ids"].as_array().cloned().unwrap_or_default())
                        .filter_map(|i| i.as_u64())
                        .collect()
                });
        // The lead is raised after its flow is stored: `--wait` answers once
        // the lead rules have run on every flow stored (bn-3li3).
        let (_, leads) = self.read(&[
            "leads", "list", "--state", "all", "--limit", "500", "--wait",
        ]);
        let behind: Vec<&Value> = leads["advice"].as_array().map_or_else(Vec::new, |a| {
            a.iter()
                .filter(|a| {
                    a["type"]
                        .as_str()
                        .is_some_and(|t| t.starts_with("lead-rules-"))
                })
                .collect()
        });
        assert!(
            behind.is_empty(),
            "the lead rules did not catch up: {leads:#}"
        );
        let leads: Vec<u64> = leads["leads"]["rows"]
            .as_array()
            .map_or_else(Vec::new, |a| {
                a.iter().filter_map(|f| f["id"].as_u64()).collect()
            });
        Scanned {
            findings,
            leads,
            get_flow,
            post_flow,
        }
    }
}

fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn parse(out: &Output) -> (i32, Value) {
    let text = if matches!(code(out), 0 | 3) {
        stdout(out)
    } else {
        stderr(out)
    };
    let last = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or("null");
    let value = serde_json::from_str(last)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {text} / {}", stderr(out)));
    (code(out), value)
}

// ------------------------------------------------------------------ the sweep

/// Every path under `dir`, depth first.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() {
            out.extend(walk(&path));
        }
        out.push(path);
    }
    out
}

/// The tables whose rows are what teapot REPORTS (findings, leads, jobs,
/// the audit log, the sitemap), as opposed to what it CAPTURED (flows,
/// messages, blobs and the session secrets, which hold the markers on
/// purpose). Every row of each, every column, as text.
const REPORT_TABLES: [&str; 14] = [
    "jobs",
    "events",
    "findings",
    "finding_evidence",
    "leads",
    "lead_flows",
    "lead_dismissals",
    "endpoint_tests",
    "authz_results",
    "fuzz_results",
    "passive_state",
    "passive_waiting",
    "sitemap_nodes",
    "params",
];

impl Lab {
    /// Checks every cell in the report tables of the project database.
    fn assert_clean_report_tables(conn: &teapot_store::annotate::Connection) {
        for table in REPORT_TABLES {
            let Ok(mut st) = conn.prepare(&format!("SELECT * FROM {table}")) else {
                panic!("no table {table}: the report tables changed, update REPORT_TABLES");
            };
            let columns = st.column_count();
            let mut rows = st.query([]).expect("query");
            let mut text = String::new();
            while let Some(row) = rows.next().expect("row") {
                for c in 0..columns {
                    let value = row.get_ref(c).expect("cell");
                    // SQLite's Debug output for text and blobs is a list of
                    // byte values. Search their contents as text.
                    if let Ok(b) = value.as_bytes() {
                        text.push_str(&String::from_utf8_lossy(b));
                    } else {
                        let _ = write!(text, "{value:?}");
                    }
                    text.push('|');
                }
                text.push('\n');
            }
            let found = leaks(&text);
            assert!(
                found.is_empty(),
                "the {table} table holds {found:?}:\n{text}"
            );
        }
    }

    /// Everything the commands and the engine wrote, searched; the modes
    /// checked; the rows read.
    fn sweep(&self) {
        let root = self.w.root().to_path_buf();
        let db = self.w.project().join(".teapot");
        crate::engine_log::settled(|| self.json(&["proxy", "status"]).1);
        let mut logs = 0;
        let mut created = Vec::new();
        for path in walk(&root) {
            let rel = path.strip_prefix(&root).expect("under root").to_owned();
            // The inputs of the commands (the markers' source files).
            let input = [
                "bin",
                "mark-cookie",
                "mark-secret",
                "alice-password",
                "alice-token",
                "bob-password",
                "out",
            ];
            if input.iter().any(|i| rel.starts_with(i)) {
                continue;
            }
            let meta = fs::symlink_metadata(&path).expect("meta");
            let mode = meta.permissions().mode() & 0o777;
            let ours = ["p/.teapot", "data/teapot", "state/teapot"]
                .iter()
                .any(|r| rel.starts_with(r));
            if ours && !meta.file_type().is_symlink() {
                if rel == Path::new("data/teapot/ca/teapot-ca.pem") {
                    assert_eq!(mode, CERT_MODE, "{}", rel.display());
                } else if meta.is_dir() {
                    assert_eq!(mode, 0o700, "directory {}", rel.display());
                } else if meta.is_file() {
                    assert_eq!(mode, 0o600, "file {}", rel.display());
                }
                created.push(rel.clone());
            }
            if !meta.is_file() {
                continue;
            }
            // The database and its blobs hold the markers on purpose.
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            if path.starts_with(db.join("blobs"))
                || name.as_deref().is_some_and(|n| n.starts_with("project.db"))
            {
                continue;
            }
            let text = String::from_utf8_lossy(&fs::read(&path).expect("read")).into_owned();
            if rel.starts_with("state/teapot/logs") {
                logs += text.lines().count();
            }
            let found = leaks(&text);
            assert!(found.is_empty(), "{} holds {found:?}", rel.display());
        }
        assert!(logs > 20, "the trace log is empty ({logs} lines)");
        assert!(
            created.iter().any(|p| p.ends_with("project.db")),
            "no database: {created:?}"
        );
        // The rows teapot reports from.
        let conn = self.w.store();
        Self::assert_clean_report_tables(&conn);
        // The audit log, through the store's own reader.
        let audit = teapot_store::audit::recent(&conn, 10_000).expect("audit");
        assert!(audit.len() > 5, "the audit log is nearly empty");
        for row in audit {
            let text = format!("{row:?}");
            assert!(leaks(&text).is_empty(), "an audit row: {text}");
        }
        for (label, text) in self.printed.lock().expect("printed").iter() {
            let found = leaks(text);
            assert!(found.is_empty(), "{label} prints {found:?}");
        }
        assert!(
            self.printed.lock().expect("printed").len() >= 20,
            "too few outputs searched"
        );
    }

    /// The captured flows hold every client-side marker: the proof that the
    /// outputs below being clean means something.
    fn assert_stored(&self, s: &Scanned) {
        let raw = |flow: u64| {
            let out = self.w.run(&[
                "flows",
                "export",
                &flow.to_string(),
                "--as",
                "raw",
                "--part",
                "request",
            ]);
            assert_eq!(code(&out), 0, "{}", stderr(&out));
            stdout(&out)
        };
        let get = raw(s.get_flow);
        for role in ["bearer", "cookie", "url-key", "arg-key"] {
            assert!(
                roles(&get).contains(&role),
                "flow {} lacks {role}",
                s.get_flow
            );
        }
        let post = raw(s.post_flow);
        for role in ["bearer", "body-password"] {
            assert!(
                roles(&post).contains(&role),
                "flow {} lacks {role}",
                s.post_flow
            );
        }
    }
}

/// What every read of a report prints, text and JSON: the lists, every
/// finding and lead, every export format, `checks list`, `jobs list`, `scan
/// status` and the default HAR.
fn read_everything(lab: &Lab, s: &Scanned) {
    for id in &s.findings {
        let id = id.to_string();
        lab.read(&["findings", "show", &id]);
    }
    for id in &s.leads {
        let id = id.to_string();
        lab.read(&["leads", "show", &id]);
    }
    lab.read(&["findings", "list", "--state", "all", "--ungrouped"]);
    lab.read(&["leads", "list", "--state", "all"]);
    for format in ["json", "sarif", "markdown"] {
        for bodies in [false, true] {
            let mut args = vec!["findings", "export", "--as", format, "--state", "all"];
            if bodies {
                args.push("--bodies");
            }
            let (exit, text, _) = lab.text(&args);
            assert_eq!(exit, 0, "{args:?}");
            assert!(text.len() > 200, "{args:?}: an empty export: {text}");
        }
    }
    lab.read(&["checks", "list"]);
    lab.read(&["jobs", "list"]);
    lab.read(&["scan", "status"]);
    lab.read(&["sessions", "list"]);
    lab.read(&["sessions", "show", "mark"]);
    let (exit, har, _) = lab.text(&["flows", "export", "--all", "--as", "har"]);
    assert_eq!(exit, 0);
    assert!(har.contains("entries"), "{har}");
}

#[test]
#[should_panic(expected = "the events table holds")]
fn the_report_table_check_catches_a_marker_in_queued_text() {
    let world = World::with_config(&[], &[("writer.batch-ms", "60000")]);
    let url = format!("{}/app/api/catalog", world.tb_origin());
    let (exit, sent) = world.json(&["requests", "send", "GET", &url, "--session", "none"]);
    assert_eq!(exit, 0, "{sent:#}");
    // A finding target is recorded as typed (`Kept`): the marker is in the
    // next audit record (bn-13yf round 10: a note has no class and is
    // recorded as its size, so it no longer carries one).
    let out = world.run(&["findings", "show", BEARER]);
    assert_ne!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    Lab::assert_clean_report_tables(&world.store());
}

#[test]
fn a_scan_with_marker_credentials_leaves_none_in_any_report_export_log_or_row() {
    let lab = Lab::new();
    let s = lab.scanned();
    assert!(s.findings.len() >= 5, "findings: {:?}", s.findings);
    assert!(!s.leads.is_empty(), "the scan raised no lead");
    lab.assert_stored(&s);
    read_everything(&lab, &s);
    lab.sweep();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one world: every repro, export and --values read"
)]
fn repro_prints_the_credentials_says_so_and_writes_0600_and_only_flags_show_them_elsewhere() {
    let lab = Lab::new();
    let s = lab.scanned();
    lab.assert_stored(&s);
    let out_dir = lab.w.root().join("out");
    fs::create_dir(&out_dir).expect("out dir");
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700)).expect("chmod");

    // `findings repro` is the one report that carries the values.
    let mut seen: Vec<&str> = Vec::new();
    for id in &s.findings {
        let id = id.to_string();
        let out = lab.w.run(&["findings", "repro", &id]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let printed = stdout(&out);
        let notice = stderr(&out);
        assert!(
            notice.contains("not redacted") && notice.contains("credentials"),
            "repro {id} does not say it holds credentials: {notice}"
        );
        assert!(
            leaks(&notice).is_empty(),
            "the notice of repro {id} holds a value: {notice}"
        );
        seen.extend(roles(&printed));
        // The same, as a file: 0600, and the file holds what was printed.
        let file = out_dir.join(format!("finding-{id}.sh"));
        let file_arg = file.to_string_lossy().into_owned();
        let out = lab.w.run(&["findings", "repro", &id, "-o", &file_arg]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert!(
            leaks(&stdout(&out)).is_empty(),
            "`-o` printed a value on standard output: {}",
            stdout(&out)
        );
        assert!(
            stderr(&out).contains("0600") && leaks(&stderr(&out)).is_empty(),
            "{}",
            stderr(&out)
        );
        let mode = fs::metadata(&file).expect("file").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", file.display());
        let text = fs::read_to_string(&file).expect("read");
        assert_eq!(roles(&text), roles(&printed), "repro {id} file vs print");
    }
    seen.sort_unstable();
    seen.dedup();
    for role in ["bearer", "cookie", "url-key", "arg-key", "body-password"] {
        assert!(
            seen.contains(&role),
            "no reproduction carries the {role} it was sent with: {seen:?}"
        );
    }
    // Its JSON, too: the request is complete there.
    let first = s.findings[0].to_string();
    let (exit, value) = lab.w.json(&["findings", "repro", &first]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        !roles(&value.to_string()).is_empty(),
        "the JSON of a reproduction holds no credential: {value:#}"
    );

    // `--no-redact` on an export is the other way, and it is a way: the
    // redacted forms in the first test prove something.
    let file = out_dir.join("export.json");
    let file_arg = file.to_string_lossy().into_owned();
    let out = lab.w.run(&[
        "findings",
        "export",
        "--state",
        "all",
        "--bodies",
        "--no-redact",
        "-o",
        &file_arg,
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let mode = fs::metadata(&file).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "an export file");
    let unredacted = fs::read_to_string(&file).expect("read");
    assert!(
        roles(&unredacted).len() >= 3,
        "--no-redact keeps no credential: {:?}",
        roles(&unredacted)
    );
    // The default export, to a file: 0600 and clean.
    let file = out_dir.join("export-redacted.json");
    let file_arg = file.to_string_lossy().into_owned();
    let out = lab.w.run(&[
        "findings", "export", "--state", "all", "--bodies", "-o", &file_arg,
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let mode = fs::metadata(&file).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "an export file");
    let text = fs::read_to_string(&file).expect("read");
    assert!(
        leaks(&text).is_empty(),
        "the redacted export file: {:?}",
        leaks(&text)
    );
    assert_eq!(code(&out), 0);

    // `--values` (level 2) prints the stored text unmasked. The store keeps
    // what the recorder redacted, so it shows no value either; both are
    // searched, and the audit row of the read holds no value.
    for id in &s.findings {
        let id = id.to_string();
        let (exit, text, err) = lab.text(&["findings", "show", &id, "--values", "--yes"]);
        assert_eq!(exit, 0, "{err}");
        assert_ne!(text, "");
    }
    for id in &s.leads {
        let id = id.to_string();
        let (exit, _, err) = lab.text(&["leads", "show", &id, "--values", "--yes"]);
        assert_eq!(exit, 0, "{err}");
    }
    // The reads above changed nothing about what the engine wrote.
    lab.sweep();
}
