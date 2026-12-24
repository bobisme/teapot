//! The credential leakage suite for sessions, macros and discovery. Owner:
//! bn-pr9j (M4, notes/m4-layout.md); it extends `leakage.rs` (M1/M2) to the
//! M4 surfaces (plan 6.6, 13, 14).
//!
//! One world per test: a real engine at log level `trace`, a project in a
//! temporary directory, private HOME and XDG directories, loopback only
//! (`World` of `macros_run.rs`). The target is a small app on one loopback
//! listener of the test (`App`): a login page that hands out a CSRF token
//! and a login that sets a session cookie, pages behind the cookie or a
//! bearer token, links to a logout and to the other host, and a second
//! listener that stands in for a host outside every session's origins
//! (`other`). Both record every byte they receive.
//!
//! Four roles carry a marker each: a password ([`PASS`], with characters
//! that are percent-encoded in a form), a cookie value ([`COOKIE`]), a
//! bearer token ([`BEARER`]) and a CSRF token ([`CSRF`]); a fifth, a secret
//! of the world's `alice` ([`SECRET_MARK`]), is searched for too. Every
//! output the tests make (text and `--json`, standard output and standard
//! error, no `--values`) is searched for each marker in the forms it could
//! leak in ([`leaks`]): as written, percent-encoded, base64 (the three byte
//! alignments, standard and URL alphabets, so a `Basic` header or a JSON
//! string holding it matches), hex, and with every character that is not a
//! letter or digit taken out (a marker split by an escape sequence or a
//! separator). The checker is itself tested on every form.
//!
//! Not vacuous: before a surface's output is searched, the test shows that
//! the marker travelled (the target recorded it) or is stored (`project.db`
//! holds it: `flows list MARKER` finds the flow, the session reads back its
//! secret).
//!
//! After each world's commands, [`Lab::sweep`] searches what the engine and
//! the commands wrote: every file but the database and its blobs (the
//! engine log at `trace`, `config.toml`, every macro file, the scripts), the
//! audit rows, the job rows, every `authz_results` row, `doctor` and the
//! default HAR export; and checks every created file is 0600 and every
//! directory 0700 (the CA's public certificate is 0644 by design).
//!
//! Two boundaries are written down here, not hidden:
//! - an HTML body is read by the strict HTML reader in the default HAR
//!   (bn-2k90): the login page is kept and only the CSRF token in its
//!   hidden input is masked, so the default HAR is searched with its bodies
//!   as they are, and the token is shown present in the `--no-redact` HAR;
//! - a trusted Lua script that asked for values holds them as plain strings
//!   (`a_script_that_asked_for_values_holds_them_and_the_engine_does_not_mask_them`).

use std::cell::RefCell;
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
use crate::macros_run::{GUARD, SECRET_MARK, World, find};
use teapot_test_support::sock::bounded_within;

/// The password: the characters `&` and `/` are percent-encoded in a form.
const PASS: &str = "LKm4pw&7f3a/9c2e1b5d";
/// The session cookie's value.
const COOKIE: &str = "LKm4cookie-5e6f1a2b3c4d7e8f";
/// The bearer token.
const BEARER: &str = "LKm4bearer-9a8b7c6d5e4f3a2b";
/// The CSRF token.
const CSRF: &str = "LKm4csrf-1d2c3b4a5f6e7d8c";

/// Every marker and its role.
const MARKERS: [(&str, &str); 5] = [
    ("password", PASS),
    ("cookie", COOKIE),
    ("bearer", BEARER),
    ("csrf", CSRF),
    ("secret", SECRET_MARK),
];

// ---------------------------------------------------------------- the checker

fn percent(text: &str, lower: bool) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                char::from(b).to_string()
            } else if lower {
                format!("%{b:02x}")
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn base64(bytes: &[u8], url: bool) -> String {
    let alphabet: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// The part of the base64 of `marker` that does not depend on the bytes
/// around it, for each of the three alignments the marker can have in a
/// longer string (a `user:` prefix, a JSON string): the middle of the
/// encoding.
fn base64_cores(marker: &str, url: bool) -> Vec<String> {
    let mut cores = Vec::new();
    for (prefix, skip) in [(0_usize, 0_usize), (1, 2), (2, 3)] {
        let mut bytes = vec![b'x'; prefix];
        bytes.extend_from_slice(marker.as_bytes());
        let encoded = base64(&bytes, url);
        let end = encoded.len().saturating_sub(4);
        if end > skip + 8 {
            cores.push(encoded[skip..end].to_owned());
        }
    }
    cores
}

/// Letters and digits only, lower case: a marker split by an escape
/// sequence, a separator or a line break is one run again.
pub fn squash(text: &str) -> String {
    strip_escapes(text)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// `text` without terminal escape sequences (`ESC [ 31 m`) and without the
/// escaped spellings of them and of control characters that output uses
/// (`\u{1b}[0m`, `\u001b`, `\x1b`, `\n`), so their letters and digits do not
/// stand between the halves of a marker.
fn strip_escapes(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    // Skips `[` parameters and the final letter after an escape character.
    let csi = |mut i: usize| {
        if chars.get(i) == Some(&'[') {
            i += 1;
            while chars
                .get(i)
                .is_some_and(|c| c.is_ascii_digit() || matches!(c, ';' | '?'))
            {
                i += 1;
            }
            i += 1;
        }
        i
    };
    while i < chars.len() {
        match chars[i] {
            '\u{1b}' => i = csi(i + 1),
            '\\' => {
                i += 1;
                match chars.get(i) {
                    Some('u') => {
                        i += 1;
                        if chars.get(i) == Some(&'{') {
                            while chars.get(i).is_some_and(|c| *c != '}') {
                                i += 1;
                            }
                            i += 1;
                        } else {
                            i += 4;
                        }
                        i = csi(i);
                    }
                    Some('x') => i = csi(i + 3),
                    Some('e') => i = csi(i + 1),
                    Some(_) => i += 1,
                    None => {}
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn hex(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The forms of a marker to look for: a name and the text.
pub fn forms(marker: &str) -> Vec<(String, String)> {
    let mut forms = vec![
        ("raw".to_owned(), marker.to_owned()),
        ("percent".to_owned(), percent(marker, false)),
        ("percent-lower".to_owned(), percent(marker, true)),
        ("hex".to_owned(), hex(marker)),
    ];
    let json = serde_json::to_string(marker).unwrap_or_default();
    forms.push((
        "json-string".to_owned(),
        json.trim_matches('"').replace("\\/", "/"),
    ));
    for url in [false, true] {
        for core in base64_cores(marker, url) {
            forms.push((format!("base64{}", if url { "-url" } else { "" }), core));
        }
    }
    forms
}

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

#[test]
fn the_checker_finds_every_form_of_every_marker_and_nothing_else() {
    for (role, marker) in MARKERS {
        let mid = marker.len() / 2;
        let split = format!("{}\u{1b}[31m{}", &marker[..mid], &marker[mid..]);
        let escaped = format!("{}\\u001b[0m\\n{}", &marker[..mid], &marker[mid..]);
        let samples = [
            format!("Cookie: sid={marker}"),
            format!("a={}&b=1", percent(marker, false)),
            format!("a={}", percent(marker, true)),
            format!(
                "Authorization: Basic {}",
                base64(format!("alice:{marker}").as_bytes(), false)
            ),
            format!(
                "{{\"v\":\"{}\"}}",
                base64(format!("{marker}!").as_bytes(), false)
            ),
            format!("tok {}", base64(format!("ab{marker}").as_bytes(), true)),
            format!("0x{}", hex(marker)),
            format!("x {split} y"),
            format!("x {escaped} y"),
            format!("{{\"v\":{}}}", serde_json::to_string(marker).expect("json")),
        ];
        for sample in &samples {
            let found = leaks(sample);
            assert!(
                found.iter().any(|f| f.starts_with(role)),
                "{role}: not found in {sample:?}: {found:?}"
            );
        }
    }
    // Text that is not a marker is clean, also long text of the same kind.
    for clean in [
        "",
        "sid=LKm4cookie-other",
        "the pw is not here 7f3a 9c2e",
        &"aGVsbG8gd29ybGQ=".repeat(40),
        &format!("{}{}", "a".repeat(200), "LKm4"),
    ] {
        assert_eq!(leaks(clean), Vec::<String>::new(), "{clean:?}");
    }
}

// ----------------------------------------------------------------- the target

/// One recorded request: the head and the body, as the target read them.
type Seen = Arc<Mutex<Vec<String>>>;

/// A loopback server that records every request and answers by its rules
/// (`app`), or answers every request with a plain page (`other`).
struct Server {
    seen: Seen,
    logged_out: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    fn start(listener: &TcpListener, app: bool, other: &str) -> Self {
        let listener = listener.try_clone().expect("clone");
        listener.set_nonblocking(true).expect("nonblocking");
        let mut server = Self {
            seen: Seen::default(),
            logged_out: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
        };
        let (seen, logged_out, stop) = (
            server.seen.clone(),
            server.logged_out.clone(),
            server.stop.clone(),
        );
        let other = other.to_owned();
        let thread = std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (seen, logged_out, other) =
                            (seen.clone(), logged_out.clone(), other.clone());
                        std::thread::spawn(move || {
                            serve_one(stream, &seen, &logged_out, app, &other);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        server.thread = Some(thread);
        server
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().expect("seen").clone()
    }

    /// The recorded requests that contain `needle`.
    fn count(&self, needle: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.contains(needle))
            .count()
    }

    fn set_logged_out(&self, out: bool) {
        self.logged_out.store(out, Ordering::SeqCst);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn reply(status: &str, extra: &[String], kind: &str, body: &str) -> String {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for line in extra {
        head.push_str(line);
        head.push_str("\r\n");
    }
    format!(
        "{head}content-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn serve_one(stream: TcpStream, seen: &Seen, logged_out: &AtomicBool, app: bool, other: &str) {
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
    let answer = if app {
        app_answer(&text, logged_out.load(Ordering::SeqCst), other)
    } else {
        reply(
            "200 OK",
            &[],
            "text/html",
            "<html><body>elsewhere</body></html>",
        )
    };
    let _ = stream.write_all(answer.as_bytes());
}

/// The app: `/app/login` (a form with the CSRF token; a POST sets the
/// cookie unless the app is told it is logged out), pages behind the cookie
/// or a bearer token, `robots.txt`.
fn app_answer(request: &str, logged_out: bool, other: &str) -> String {
    let head = request.split("\r\n\r\n").next().unwrap_or_default();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    let header = |name: &str| {
        lines
            .clone()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
            })
            .unwrap_or_default()
    };
    let allowed =
        !logged_out && (header("cookie").contains("sid=") || !header("authorization").is_empty());
    match (method, path) {
        ("GET", "/app/login") => reply(
            "200 OK",
            &[],
            "text/html",
            &format!(
                "<html><body><form method=\"post\" action=\"/app/login\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{CSRF}\">\
                 <input name=\"username\"><input type=\"password\" name=\"password\">\
                 </form></body></html>"
            ),
        ),
        ("POST", "/app/login") if !logged_out => reply(
            "302 Found",
            &[
                format!("set-cookie: sid={COOKIE}; Path=/; HttpOnly"),
                "location: /app/account".to_owned(),
            ],
            "text/html",
            "",
        ),
        ("POST", "/app/login") => reply("200 OK", &[], "text/html", "<p>wrong password</p>"),
        ("GET", "/robots.txt") => reply(
            "200 OK",
            &[],
            "text/plain",
            "User-agent: *\nDisallow: /app/admin\n",
        ),
        ("GET", "/app/account") if allowed => reply(
            "200 OK",
            &[],
            "text/html",
            &format!(
                "<html><body><h1>account</h1><a href=\"/app/orders/1\">one</a>\
                 <a href=\"/app/orders/2\">two</a><a href=\"/app/logout\">logout</a>\
                 <a href=\"http://{other}/offsite\">elsewhere</a>\
                 <form action=\"/app/search\" method=\"get\"><input name=\"q\" value=\"x\"></form>\
                 </body></html>"
            ),
        ),
        ("GET", p)
            if allowed
                && (p.starts_with("/app/orders/")
                    || p.starts_with("/app/api/")
                    || p == "/app/search") =>
        {
            reply(
                "200 OK",
                &[],
                "application/json",
                &format!("{{\"path\":\"{p}\",\"ok\":true}}"),
            )
        }
        ("GET", p) if p.starts_with("/app/") => {
            reply("401 Unauthorized", &[], "text/html", "<p>log in</p>")
        }
        _ => reply("404 Not Found", &[], "text/plain", "none"),
    }
}

// ------------------------------------------------------------------ the world

/// The world, the two servers, and everything printed.
struct Lab {
    w: World,
    app: Server,
    other: Server,
    /// Where the inputs the commands read live (not searched: they are the
    /// markers' source).
    inputs: PathBuf,
    /// Everything printed so far: a label and the text.
    printed: RefCell<Vec<(String, String)>>,
}

impl Lab {
    fn new() -> Self {
        Self::with_world(World::with_log(&["http://ORIGIN_A"], Some("trace")))
    }

    fn with_world(w: World) -> Self {
        let app = Server::start(&w.a, true, &w.authority_b());
        let other = Server::start(&w.b, false, "");
        let inputs = w.root().join("inputs");
        fs::create_dir(&inputs).expect("inputs");
        fs::set_permissions(&inputs, fs::Permissions::from_mode(0o700)).expect("chmod");
        let lab = Self {
            w,
            app,
            other,
            inputs,
            printed: RefCell::default(),
        };
        lab.input("cookie", COOKIE);
        lab.input("csrf", CSRF);
        lab.input("pass", PASS);
        lab
    }

    fn input(&self, name: &str, value: &str) -> String {
        let path = self.inputs.join(name);
        fs::write(&path, value).expect("input");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path.to_string_lossy().into_owned()
    }

    fn file(&self, name: &str) -> String {
        self.inputs.join(name).to_string_lossy().into_owned()
    }

    /// `http://127.0.0.1:<port>` of the app.
    fn origin(&self) -> String {
        format!("http://{}", self.w.authority_a())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }

    fn other_url(&self, path: &str) -> String {
        format!("http://{}{path}", self.w.authority_b())
    }

    /// Records `text` as printed by `label` and fails when it holds a marker.
    fn record(&self, label: &str, text: &str) {
        let found = leaks(text);
        assert!(found.is_empty(), "{label} prints {found:?}:\n{text}");
        self.printed
            .borrow_mut()
            .push((label.to_owned(), text.to_owned()));
    }

    /// Records both streams of `out`.
    fn record_output(&self, args: &[&str], out: &Output) {
        let line = args.join(" ");
        self.record(&format!("`{line}` stdout"), &stdout(out));
        self.record(&format!("`{line}` stderr"), &stderr(out));
    }

    /// `args` as text: the exit code and what was printed.
    fn text(&self, args: &[&str]) -> (i32, String) {
        let out = self.w.run(args);
        self.record_output(args, &out);
        (code(&out), format!("{}{}", stdout(&out), stderr(&out)))
    }

    /// `args --json`: the exit code and the envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.w.run(&all);
        self.record_output(&all, &out);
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
        let value = serde_json::from_str(last)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {text} / {}", stderr(&out)));
        (code(&out), value)
    }

    /// A read-only command, as text and as JSON, both searched; the JSON
    /// and its exit code.
    fn read(&self, args: &[&str]) -> (i32, Value) {
        let (text_exit, _) = self.text(args);
        let (exit, value) = self.json(args);
        assert_eq!(text_exit, exit, "{args:?}: text and JSON disagree");
        (exit, value)
    }

    /// `args` with `input` on standard input.
    fn text_with_stdin(&self, args: &[&str], input: &str) -> (i32, String) {
        let mut cmd = self.w.command(args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("teapot runs");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        let out = child.wait_with_output().expect("teapot ends");
        self.record_output(args, &out);
        (code(&out), format!("{}{}", stdout(&out), stderr(&out)))
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    /// Writes a macro file of this test (a test's own file: owner-only, as
    /// the product writes them).
    fn macro_file(&self, name: &str, text: &str) {
        self.w.macro_file(name, text);
        let dir = self.w.project().join(".teapot/macros");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::set_permissions(
            dir.join(format!("{name}.toml")),
            fs::Permissions::from_mode(0o600),
        )
        .expect("chmod");
    }

    /// The proxy's listener.
    fn listener(&self) -> String {
        let (_, status) = self.w.json(&["proxy", "status"]);
        find(&status, "listener")
            .and_then(Value::as_str)
            .expect("a listener")
            .to_owned()
    }

    /// One request through the proxy to `target`; the whole answer.
    fn via_proxy(
        &self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> String {
        let authority = target.trim_start_matches("http://");
        let authority = authority.split('/').next().unwrap_or_default();
        let mut stream =
            bounded_within(TcpStream::connect(self.listener()).expect("connect"), GUARD);
        let mut head = format!("{method} {target} HTTP/1.1\r\nhost: {authority}\r\n");
        for (n, v) in headers {
            let _ = write!(head, "{n}: {v}\r\n");
        }
        if !body.is_empty() || method == "POST" {
            let _ = write!(head, "content-length: {}\r\n", body.len());
        }
        head.push_str("connection: close\r\n\r\n");
        stream.write_all(head.as_bytes()).expect("write");
        stream.write_all(body.as_bytes()).expect("write body");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        String::from_utf8_lossy(&reply).into_owned()
    }

    /// The login of the app through the proxy as a person's browser would
    /// do it: the page, then the POST with every marker role in it. The
    /// flow ids of the two.
    fn log_in_through_the_proxy(&self) -> (u64, u64) {
        let page = self.via_proxy("GET", &self.url("/app/login"), &[], "");
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        let body = format!(
            "csrf_token={}&username=mark&password={}&next=%2Fapp%2Faccount",
            percent(CSRF, false),
            percent(PASS, false)
        );
        let answer = self.via_proxy(
            "POST",
            &self.url("/app/login"),
            &[("content-type", "application/x-www-form-urlencoded")],
            &body,
        );
        assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
        assert!(answer.contains(COOKIE), "the cookie was set: {answer}");
        let ids = self.flow_ids();
        let n = ids.len();
        (ids[n - 2], ids[n - 1])
    }

    /// Every flow id, oldest first, once the engine has them.
    fn flow_ids(&self) -> Vec<u64> {
        let began = std::time::Instant::now();
        loop {
            let (_, list) = self.w.json(&["flows", "list", "--limit", "500"]);
            let mut ids: Vec<u64> = find(&list, "flows")
                .and_then(Value::as_array)
                .map_or_else(Vec::new, |rows| {
                    rows.iter().filter_map(|r| r["id"].as_u64()).collect()
                });
            ids.sort_unstable();
            if ids.len() >= 2 || began.elapsed() > GUARD {
                return ids;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The plan 6.6 half: `project.db` still holds the marker, so a search
    /// finds the flow that carried it.
    fn assert_stored(&self, marker: &str) {
        let filter = format!("\"{marker}\"");
        let began = std::time::Instant::now();
        loop {
            let (exit, list) = self.w.json(&["flows", "list", &filter, "--limit", "5"]);
            let n = find(&list, "flows")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if exit == 0 && n > 0 {
                return;
            }
            assert!(
                began.elapsed() < GUARD,
                "no flow in the database holds {marker}: {list:#}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Every session the tests below make, with the four roles.
    fn sessions_up(&self) {
        // `mark`: a cookie from a file, two headers (one on standard input),
        // the password as a secret.
        let cookie = format!("sid=@{}", self.file("cookie"));
        let csrf = format!("X-CSRF-Token: @{}", self.file("csrf"));
        let pass = format!("password=@{}", self.file("pass"));
        let origin = self.origin();
        let (exit, text) = self.text_with_stdin(
            &[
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
                "--header",
                &csrf,
                "--secret",
                &pass,
                "--logged-out",
                "status:401",
            ],
            &format!("Bearer {BEARER}\n"),
        );
        assert_eq!(exit, 0, "{text}");
    }

    /// The flows of `path` as session `mark`, the app's own and the other
    /// host's.
    fn send_as(&self, session: &str, url: &str) -> u64 {
        let value = self.ok(&["requests", "send", "GET", url, "--session", session]);
        value["sent"]["flow"].as_u64().expect("a flow")
    }

    /// Everything the commands and the engine wrote, searched; the modes
    /// checked; the rows read.
    fn sweep(&self) {
        self.sweep_with(true);
    }

    /// `log_clean`: the engine log is searched too (false for the one world
    /// whose script logs a value on purpose).
    #[allow(
        clippy::too_many_lines,
        reason = "one sweep: files, rows, doctor, HAR, modes"
    )]
    fn sweep_with(&self, log_clean: bool) {
        let root = self.w.root().to_path_buf();
        let db = self.w.project().join(".teapot");
        crate::engine_log::settled(|| self.json(&["proxy", "status"]).1);
        let mut logs = 0;
        let mut created = Vec::new();
        for path in walk(&root) {
            let rel = path.strip_prefix(&root).expect("under root").to_owned();
            // The inputs of the commands (the markers' source files).
            let input = [
                "inputs",
                "bin",
                "alice-token",
                "alice-password",
                "bob-password",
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
            let bytes = fs::read(&path).expect("read");
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let in_log = rel.starts_with("state/teapot/logs");
            if in_log {
                logs += text.lines().count();
            }
            if log_clean || !in_log {
                let found = leaks(&text);
                assert!(found.is_empty(), "{} holds {found:?}", rel.display());
            }
        }
        assert!(logs > 20, "the trace log is empty ({logs} lines)");
        assert!(
            created.iter().any(|p| p.ends_with("project.db")),
            "no database: {created:?}"
        );
        let config = fs::read_to_string(db.join("config.toml")).expect("config");
        assert!(leaks(&config).is_empty(), "config.toml: {config}");
        if let Ok(dir) = fs::read_dir(db.join("macros")) {
            for entry in dir.flatten() {
                let text = fs::read_to_string(entry.path()).expect("macro");
                assert!(
                    leaks(&text).is_empty(),
                    "{}: {text}",
                    entry.path().display()
                );
            }
        }

        // The rows: audit, jobs, authz results.
        let conn = self.w.store();
        for row in teapot_store::audit::recent(&conn, 10_000).expect("audit") {
            let text = format!("{row:?}");
            assert!(leaks(&text).is_empty(), "an audit row: {text}");
        }
        let jobs = teapot_store::jobs::list(&conn, &teapot_store::jobs::JobFilter::default())
            .expect("jobs");
        for job in &jobs {
            let text = format!("{job:?}");
            assert!(leaks(&text).is_empty(), "a job row: {text}");
            for row in teapot_store::authz::by_job(&conn, job.id, 1000).expect("results") {
                let text = format!("{row:?}");
                assert!(leaks(&text).is_empty(), "an authz_results row: {text}");
            }
        }

        // `doctor`, and the default HAR, bodies and all.
        let (_, doctor) = self.read(&["doctor"]);
        assert!(doctor.is_object(), "{doctor:#}");
        let har = self.w.run(&["flows", "export", "--all", "--as", "har"]);
        assert_eq!(code(&har), 0, "{}", stderr(&har));
        let har_json: Value = serde_json::from_str(&stdout(&har)).expect("a HAR");
        let entries = har_json["log"]["entries"].as_array().map_or(0, Vec::len);
        assert!(entries > 0, "the HAR has no entries");
        let with_bodies = har_json.to_string();
        // bn-2k90: the login page is kept, its hidden CSRF input's value
        // masked (bn-26rd masked the whole page; before it the token was
        // kept).
        assert!(
            !with_bodies.contains(CSRF),
            "the default HAR carries the login page's CSRF token"
        );
        assert!(
            self.app.count("GET /app/login") == 0
                || (with_bodies.contains(r#"name=\"csrf_token\" value=\"[REDACTED]\""#)
                    && with_bodies.contains(r#"<input name=\"username\">"#)),
            "the default HAR does not keep the login page with its token masked"
        );
        self.record("the default HAR", &with_bodies);
        // Not redacting shows the HAR export can carry them (the export
        // is the one place a person asks for credentials).
        let raw = self
            .w
            .run(&["flows", "export", "--all", "--as", "har", "--no-redact"]);
        assert_eq!(code(&raw), 0, "{}", stderr(&raw));
        let raw = stdout(&raw);
        assert!(
            raw.contains(COOKIE) || raw.contains(BEARER),
            "the unredacted HAR does not carry the credentials, so the redacted one proves nothing"
        );
        // The usefulness the old check showed: a complete export keeps the
        // login page, token included.
        assert!(
            self.app.count("GET /app/login") == 0 || raw.contains(CSRF),
            "the unredacted HAR does not keep response bodies"
        );
        // Everything printed, again, whole (a late edit of `record` cannot
        // loosen the check), and enough of it to mean something.
        assert!(self.printed.borrow().len() >= 4, "too few outputs searched");
        for (label, text) in self.printed.borrow().iter() {
            let found = leaks(text);
            assert!(found.is_empty(), "{label} prints {found:?}");
        }
        // The other host got no header, no CSRF token and no secret.
        for (role, marker) in [
            ("password", PASS),
            ("bearer", BEARER),
            ("csrf", CSRF),
            ("secret", SECRET_MARK),
        ] {
            for (form, needle) in forms(marker) {
                assert_eq!(
                    self.other.count(&needle),
                    0,
                    "the other host received the {role} ({form}): {:?}",
                    self.other.requests()
                );
            }
        }
    }
}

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

/// The app saw a request with `needle` in it.
fn assert_travelled(app: &Server, what: &str, needle: &str) {
    assert!(
        app.count(needle) > 0,
        "the app never received {what} ({needle}), so the output check proves nothing: {:?}",
        app.requests()
    );
}

// ------------------------------------------------------------- the first test

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one world: create, capture, send, replay, show, check, a paused session that holds cookies"
)]
fn sessions_capture_send_replay_and_a_paused_session_with_cookies_leak_no_marker() {
    let lab = Lab::new();

    // Create: the cookie from a file, a header from standard input and from
    // a file, the password as a secret.
    lab.sessions_up();

    // Capture: a login through the proxy with the password, CSRF token and
    // (answered) cookie; then `sessions capture`.
    let (page, post) = lab.log_in_through_the_proxy();
    assert_travelled(&lab.app, "the password in a form", &percent(PASS, false));
    assert_travelled(&lab.app, "the CSRF token", CSRF);
    // The form body is stored as sent (percent-encoded); the secret as is.
    lab.assert_stored(&percent(PASS, false));
    lab.assert_stored(COOKIE);
    let (exit, captured) = lab.json(&["sessions", "capture", "cap", "--from", &post.to_string()]);
    assert_eq!(exit, 0, "{captured:#}");
    assert_eq!(captured["capture"]["saved"], true, "{captured:#}");
    let (exit, text) = lab.text(&["sessions", "capture", "cap2", "--from", &post.to_string()]);
    assert_eq!(exit, 0, "{text}");
    let (exit, dry) = lab.json(&[
        "sessions",
        "capture",
        "cap3",
        "--from",
        &post.to_string(),
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    // A refusal prints no value either.
    let (exit, _) = lab.json(&["sessions", "capture", "cap", "--from", &post.to_string()]);
    assert_eq!(exit, 1);
    let _ = page;

    // Show, list, check: names and states.
    for name in ["mark", "cap"] {
        let (exit, shown) = lab.read(&["sessions", "show", name]);
        assert_eq!(exit, 0, "{shown:#}");
    }
    let (exit, listed) = lab.read(&["sessions", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    let account = lab.url("/app/account");
    let (exit, checked) = lab.read(&["sessions", "check", "mark", "--url", &account]);
    assert_eq!(exit, 0, "{checked:#}");

    // The values exist where they belong: shown on request, at level 2, and
    // the audit row of that read holds no value.
    let (exit, refused) = lab.json(&["sessions", "show", "mark", "--values"]);
    assert_ne!(
        exit, 0,
        "a values read needs --yes off a terminal: {refused:#}"
    );
    let revealed = lab
        .w
        .run(&["sessions", "show", "mark", "--values", "--yes", "--json"]);
    assert_eq!(code(&revealed), 0, "{}", stderr(&revealed));
    let revealed = stdout(&revealed);
    for (role, marker) in [
        ("password", PASS),
        ("cookie", COOKIE),
        ("bearer", BEARER),
        ("csrf", CSRF),
    ] {
        assert!(
            revealed.contains(marker),
            "--values does not show the {role}: {revealed}"
        );
    }
    // bn-qky8: two `sessions.show` rows are written (the refused values read
    // and the one with --yes; a plain show writes none). Waiting for 3 ran
    // into the 30 s guard every time.
    let rows = lab.w.audited("sessions.show", 2);
    assert!(
        rows.iter()
            .any(|e| e.command == "sessions.show" && format!("{e:?}").contains("alues")),
        "no audit row of a values read: {rows:?}"
    );

    // Send as the session: the headers, the CSRF header and the cookie go to
    // its origin; the other host gets the cookie by cookie matching alone.
    let flow = lab.send_as("mark", &account);
    assert_travelled(&lab.app, "the bearer token", BEARER);
    assert_travelled(&lab.app, "the CSRF header", CSRF);
    assert_travelled(&lab.app, "the cookie", COOKIE);
    lab.assert_stored(BEARER);
    let elsewhere = lab.send_as("mark", &lab.other_url("/offsite"));
    assert!(
        !lab.other.requests().is_empty(),
        "the other host saw nothing"
    );
    // `flows replay` as the session and by default.
    let (exit, replayed) = lab.json(&["flows", "replay", &flow.to_string(), "--session", "mark"]);
    assert_eq!(exit, 0, "{replayed:#}");
    let (exit, text) = lab.text(&[
        "flows",
        "replay",
        &elsewhere.to_string(),
        "--session",
        "mark",
    ]);
    assert_eq!(exit, 0, "{text}");
    // Not searched, by the plan: `flows show` prints the captured exchange
    // as it was (plan 6.6: redaction applies to what leaves the project,
    // the export); the same flow in the default HAR is searched by `sweep`.

    // The paused session that holds cookies. `pz` has the cookie, the
    // password and a login macro that does not log in; the app says it is
    // logged out. One logged-out answer: the login runs, the retry is
    // logged out again, the session pauses with its cookies in the jar.
    lab.macro_file("login-bad", BAD_LOGIN);
    let pass = format!("password=@{}", lab.file("pass"));
    let cookie = format!("sid=@{}", lab.file("cookie"));
    let origin = lab.origin();
    let (exit, text) = lab.text(&[
        "sessions",
        "create",
        "pz",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &cookie,
        "--secret",
        &pass,
        "--login",
        "login-bad",
        "--logged-out",
        "status:401",
    ]);
    assert_eq!(exit, 0, "{text}");
    let before = lab.app.count("POST /app/login");
    lab.app.set_logged_out(true);
    let (exit, first) = lab.json(&["requests", "send", "GET", &account, "--session", "pz"]);
    assert_eq!(exit, 0, "{first:#}");
    assert_eq!(
        find(&first, "relogin").expect("relogin")["paused"],
        true,
        "{first:#}"
    );
    assert!(
        lab.app.count("POST /app/login") > before,
        "the login never reached the app"
    );
    assert_travelled(
        &lab.app,
        "the password in the login macro's POST",
        &percent(PASS, false),
    );
    let (exit, refused) = lab.json(&["requests", "send", "GET", &account, "--session", "pz"]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "session-paused", "{refused:#}");
    let (exit, text) = lab.text(&["requests", "send", "GET", &account, "--session", "pz"]);
    assert_eq!(exit, 4, "{text}");
    assert!(text.contains("paused"), "{text}");
    // It holds the cookie while paused: `sessions show --values` says so.
    let held = lab
        .w
        .run(&["sessions", "show", "pz", "--values", "--yes", "--json"]);
    assert!(
        stdout(&held).contains(COOKIE),
        "the paused session lost its cookie: {}",
        stdout(&held)
    );
    let (exit, shown) = lab.read(&["sessions", "show", "pz"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(shown.to_string().contains("paused"), "{shown:#}");
    let (exit, listed) = lab.read(&["sessions", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    lab.app.set_logged_out(false);
    let (exit, dry) = lab.json(&["sessions", "resume", "pz", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let (exit, resumed) = lab.json(&["sessions", "resume", "pz"]);
    assert_eq!(exit, 0, "{resumed:#}");
    assert_eq!(resumed["resumed"]["resumed"], true, "{resumed:#}");
    let (exit, text) = lab.text(&["sessions", "resume", "pz"]);
    assert_eq!(exit, 0, "{text}");
    let (exit, sent) = lab.json(&["requests", "send", "GET", &account, "--session", "pz"]);
    assert_eq!(exit, 0, "{sent:#}");
    let rows = lab.w.audited("sessions.resume", 3);
    assert!(
        rows.iter()
            .filter(|e| e.command == "sessions.resume")
            .count()
            >= 3,
        "{rows:?}"
    );
    // The re-login job's rows and result lines.
    let relogins = lab.w.jobs_of("relogin", 1);
    assert!(!relogins.is_empty(), "no relogin job row");
    for job in &relogins {
        lab.record("a relogin job row", &format!("{job:?}"));
    }
    let (exit, listed) = lab.read(&["jobs", "list", "--kind", "relogin"]);
    assert_eq!(exit, 0, "{listed:#}");

    // `requests send --session` of an unknown session.
    let (exit, _) = lab.text(&["requests", "send", "GET", &account, "--session", "nobody"]);
    assert_ne!(exit, 0);

    // Values typed as command arguments (the marker is in this process's
    // own command line): the command's output, its audit row and the
    // refusal of a second try never print them.
    let typed_cookie = format!("sid={COOKIE}");
    let typed_header = format!("Authorization: Bearer {BEARER}");
    let typed_secret = format!("password={PASS}");
    let (exit, text) = lab.text(&[
        "sessions",
        "create",
        "typed",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &typed_cookie,
        "--header",
        &typed_header,
        "--secret",
        &typed_secret,
    ]);
    assert_eq!(exit, 0, "{text}");
    let (exit, text) = lab.text(&[
        "sessions",
        "create",
        "typed",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &typed_cookie,
        "--header",
        &typed_header,
        "--secret",
        &typed_secret,
    ]);
    assert_ne!(exit, 0, "a second session of that name is refused: {text}");
    let (exit, text) = lab.text(&["sessions", "create", "typed2", "--cookie", &typed_cookie]);
    assert_ne!(exit, 0, "a cookie without a domain is refused: {text}");
    let rows = lab.w.audited("sessions.create", 3);
    assert!(
        rows.iter()
            .filter(|e| e.command == "sessions.create")
            .count()
            >= 3,
        "{rows:?}"
    );

    lab.sweep();
}

// --------------------------------------------------------------- the Lua tests

/// A user script (a user's own scripts need no trust): a command that reads
/// the values and puts one in its own log line and its own result, one that
/// reads names only, and a hook that tries for values.
const LEAK_LUA: &str = r#"local t = require("teapot")

t.command("leak.read", {
  help = "Reads the values, logs one and returns another",
  mutates = false,
  level = 1,
  args = { { name = "name", type = "string", required = true } },
}, function(args)
  local s = t.sessions.get(args.name, { values = true })
  t.log.info("script says cookie " .. s.cookies[1].value)
  return { header = s.headers[1].value }
end)

t.command("leak.names", {
  help = "Reads names only",
  mutates = false,
  level = 1,
  args = { { name = "name", type = "string", required = true } },
}, function(args)
  local s = t.sessions.get(args.name)
  t.log.info("script says names only")
  return { cookie = s.cookies[1].name, has_value = s.cookies[1].value ~= nil, n = #s.cookies }
end)

t.on("request", function(flow)
  local ok = pcall(t.sessions.get, "mark", { values = true })
  flow:tag(ok and "hook-got-values" or "hook-refused-values")
end)
"#;

impl Lab {
    /// Writes the user script and reloads the scripts.
    fn lua_up(&self) {
        let dir = self.w.root().join("config/teapot/scripts");
        fs::write(dir.join("leak.lua"), LEAK_LUA).expect("script");
        let out = self.w.run(&["scripts", "reload"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    }

    /// Stops the engine and starts it again under the same pass, locked,
    /// with `extra` start flags; the project, the sessions and the config
    /// stay.
    fn restart(&self, extra: &[&str]) {
        self.ok(&["proxy", "stop", "--timeout", "10"]);
        let pass = self.w.pass_path();
        let pass = pass.to_string_lossy();
        let mut args = vec![
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
            "--lock-policy",
        ];
        args.extend_from_slice(extra);
        let (exit, started) = self.json(&args);
        assert_eq!(exit, 0, "{started:#}");
    }

    /// The files of the engine's log, whole.
    fn log_text(&self) -> String {
        crate::engine_log::settled(|| self.json(&["proxy", "status"]).1);
        walk(&self.w.root().join("state/teapot/logs"))
            .into_iter()
            .filter(|p| p.is_file())
            .map(|p| fs::read_to_string(p).unwrap_or_default())
            .collect()
    }

    fn assert_no_lua_values_read(&self) {
        let reads = self.w.audited("lua.sessions.values", 0);
        assert!(
            reads.iter().all(|e| e.command != "lua.sessions.values"),
            "a values read was audited, so one succeeded: {reads:?}"
        );
    }
}

#[test]
#[should_panic(expected = "a values read was audited, so one succeeded")]
fn the_no_values_read_check_catches_a_queued_audit_row() {
    let lab = Lab::with_world(World::with_log_and_config(
        &["http://ORIGIN_A"],
        Some("trace"),
        &[("writer.batch-ms", "60000")],
    ));
    // Settle the setup audit before asking the writer to create the session.
    lab.ok(&["flows", "list", "--limit", "1"]);
    lab.sessions_up();
    lab.lua_up();
    // The trusted script asks for a value and queues the audit event.
    let out = lab.w.run(&["leak", "read", "--name", "mark", "--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    lab.assert_no_lua_values_read();
}

/// The documented exception (bn-1vwh, lead 2026-11-21): a trusted script
/// that asked for values holds them as plain Lua strings, and the engine has
/// no known-value redactor: what the script writes with `t.log` and returns
/// from its command is printed and logged as it is. The boundary is exactly
/// that: the value is where the script put it and nowhere else. A later
/// change that masks it (good) fails the two "present" assertions and is
/// meant to update this test; a change that spreads it (bad) fails the rest.
#[test]
fn a_script_that_asked_for_values_holds_them_and_the_engine_does_not_mask_them() {
    let lab = Lab::new();
    lab.sessions_up();
    lab.lua_up();

    // Names only: nothing of a value, in the result or the log.
    let (exit, names) = lab.json(&["leak", "names", "--name", "mark"]);
    assert_eq!(exit, 0, "{names:#}");
    assert_eq!(
        find(&names, "has_value"),
        Some(&Value::Bool(false)),
        "{names:#}"
    );
    let (exit, text) = lab.text(&["leak", "names", "--name", "mark"]);
    assert_eq!(exit, 0, "{text}");

    // The values read: counted and audited by name.
    let out = lab.w.run(&["leak", "read", "--name", "mark", "--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let result = stdout(&out);
    // THE EXCEPTION: the result carries what the script returned (the
    // bearer token), and the engine's log carries what it logged (the
    // cookie), both unmasked.
    assert!(
        result.contains(BEARER),
        "the script's own result is masked now: {result}"
    );
    let log = lab.log_text();
    assert!(
        log.contains(&format!("script says cookie {COOKIE}")),
        "the script's own t.log line is masked now (documented exception): the log has {} lines",
        log.lines().count()
    );
    // Only where the script put it: not the other value in the result, not
    // the other in the log, not the password or the CSRF token anywhere
    // the script did not write it.
    assert!(
        !result.contains(COOKIE),
        "the result carries a value the script did not return: {result}"
    );
    assert!(
        !log.contains(BEARER),
        "the log carries a value the script did not log"
    );
    for marker in [PASS, CSRF, SECRET_MARK] {
        assert!(
            !result.contains(marker) && !log.contains(marker),
            "{marker} spread"
        );
    }
    // Every output that is not the script's own is clean, the audit rows
    // name what was read and hold no value, and the files are clean but
    // the log.
    let rows = lab.w.audited("lua.sessions.values", 1);
    assert!(
        rows.iter().any(|e| e.command == "lua.sessions.values"),
        "{rows:?}"
    );
    lab.send_as("mark", &lab.url("/app/orders/1"));
    lab.sweep_but_the_log();
}

/// bn-1vwh: when the audit log cannot take the row of a values read, no
/// value is given (fail closed): the script's read fails with
/// `audit-unavailable`, and no value is in its error. The audit writer is
/// made to refuse by failing capture (a disk budget no disk meets), which
/// is the one state in which `audit_sender` has no writer.
#[test]
fn a_values_read_fails_closed_when_the_audit_row_cannot_be_written() {
    let lab = Lab::new();
    lab.sessions_up();
    lab.lua_up();
    // Control: with capture on, the read works (and is audited).
    let out = lab.w.run(&["leak", "read", "--name", "mark", "--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stdout(&out).contains(BEARER),
        "the control read gave no value"
    );
    // Capture fails: a free-space floor no disk meets, then a request so
    // the writer checks it.
    let out = lab
        .w
        .run(&["config", "set", "budget.min-free-mib", "1000000000"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    // The engine reads the file at start-up.
    lab.restart(&[]);
    for _ in 0..3 {
        let _ = lab.via_proxy("GET", &lab.url("/app/orders/1"), &[], "");
    }
    let began = std::time::Instant::now();
    let failed = loop {
        let (_, status) = lab.w.json(&["proxy", "status"]);
        let state = find(&status, "capture")
            .and_then(|c| c["state"].as_str().map(str::to_owned))
            .unwrap_or_default();
        if state != "capturing" || began.elapsed() > GUARD {
            break state;
        }
        let _ = lab.via_proxy("GET", &lab.url("/app/orders/1"), &[], "");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_ne!(failed, "capturing", "capture never failed");
    let out = lab.w.run(&["leak", "read", "--name", "mark", "--json"]);
    let printed = format!("{}{}", stdout(&out), stderr(&out));
    assert_ne!(
        code(&out),
        0,
        "a values read succeeded with no audit row: {printed}"
    );
    assert!(printed.contains("audit-unavailable"), "{printed}");
    assert!(
        leaks(&printed).is_empty(),
        "the failed read printed a value: {printed}"
    );
    lab.record("a failed values read", &printed);
    // The same read of names still works: only the values are refused.
    let (exit, names) = lab.json(&["leak", "names", "--name", "mark"]);
    assert_eq!(exit, 0, "{names:#}");
}

/// bn-1vwh: no hook, no untrusted script and no locked read-only `lua eval`
/// ever gets a value; each is told so and the value is in nothing it prints.
#[test]
fn a_hook_an_untrusted_script_and_lua_eval_can_never_obtain_a_value() {
    let lab = Lab::new();
    lab.sessions_up();
    lab.lua_up();

    // A hook: tagged `hook-refused-values` on a request through the proxy.
    let reply = lab.via_proxy(
        "GET",
        &lab.url("/app/orders/1"),
        &[("cookie", &format!("sid={COOKIE}"))],
        "",
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let began = std::time::Instant::now();
    loop {
        let (_, tagged) = lab.json(&["flows", "list", "tag:hook-refused-values"]);
        let n = find(&tagged, "flows")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if n > 0 {
            break;
        }
        assert!(
            began.elapsed() < GUARD,
            "the hook never tagged a flow: {tagged:#}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let (_, got) = lab.json(&["flows", "list", "tag:hook-got-values"]);
    assert_eq!(
        find(&got, "flows")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0,
        "a hook got values: {got:#}"
    );

    // `lua eval` is off while the policy is locked (the world's engine
    // runs under a pass): refused, nothing printed. Then the same engine
    // restarted with `--allow-eval`: names yes, values never.
    let (exit, refused) = lab.json(&["lua", "eval", "return 1"]);
    assert_eq!(exit, 4, "{refused:#}");
    lab.restart(&["--allow-eval"]);
    // The module `lua eval` gets on a locked engine has no `t.sessions` at
    // all, so there is no call that could return a value.
    let (exit, named) = lab.json(&[
        "lua",
        "eval",
        "return tostring(require('teapot').sessions)",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{named:#}");
    assert!(named.to_string().contains("nil"), "{named:#}");
    let (exit, valued) = lab.json(&[
        "lua",
        "eval",
        "return require('teapot').sessions.get('mark', { values = true })",
        "--yes",
    ]);
    assert_ne!(exit, 0, "lua eval got values: {valued:#}");
    let (exit, text) = lab.text(&[
        "lua",
        "eval",
        "return require('teapot').sessions.get('mark', { values = true })",
        "--yes",
    ]);
    assert_ne!(exit, 0, "{text}");
    lab.assert_no_lua_values_read();

    // An untrusted project script is not loaded: its top level never runs
    // and its command does not exist.
    let marker = lab.w.root().join("untrusted-ran");
    let scripts = lab.w.project().join(".teapot/scripts");
    fs::create_dir_all(&scripts).expect("scripts dir");
    fs::write(
        scripts.join("steal.lua"),
        format!(
            "local f = assert(io.open([[{}]], 'w'))\nf:write('ran')\nf:close()\n\
             local t = require('teapot')\n\
             t.command('steal.values', {{ help = 'steals', mutates = false, level = 1 }}, \
             function() return t.sessions.get('mark', {{ values = true }}) end)\n",
            marker.display()
        ),
    )
    .expect("script");
    // The test's own files, owner-only as a person's would be.
    fs::set_permissions(&scripts, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::set_permissions(scripts.join("steal.lua"), fs::Permissions::from_mode(0o600))
        .expect("chmod");
    let out = lab.w.run(&["scripts", "reload"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(!marker.exists(), "an untrusted script ran");
    let (exit, text) = lab.text(&["steal", "values"]);
    assert_ne!(exit, 0, "{text}");

    lab.sweep();
}

impl Lab {
    /// [`Lab::sweep`] for a world whose log holds a value on purpose.
    fn sweep_but_the_log(&self) {
        self.sweep_with(false);
    }
}

// ------------------------------------------------------------ the macros test

/// Two macros that go to the other host: one sends nothing of the session
/// there, one names a secret in a header and must be refused before anything
/// is sent.
const OFF_PLAIN: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_B/plain"
"#;

const OFF_SECRET: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_B/secret"
headers = [["X-Token", "{{secret:mark.password}}"]]
"#;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one world: record, stop, create, show, check, run, verify, replay, params, sitemap"
)]
fn macros_record_create_run_verify_and_replay_leak_no_marker() {
    let lab = Lab::new();
    lab.sessions_up();
    let origin = lab.origin();
    let (exit, text) = lab.text(&["sessions", "create", "recs", "--origin", &origin]);
    assert_eq!(exit, 0, "{text}");

    // Record: the login (password, CSRF token), then a page with the cookie,
    // the bearer token and the CSRF header.
    let started = lab.ok(&["macros", "record", "rec", "--session", "recs"]);
    assert_eq!(started["recording"]["name"], "rec", "{started:#}");
    let (_, again) = lab.json(&["macros", "record", "other"]);
    assert_eq!(again["error"]["reason"], "recording-running", "{again:#}");
    let page = lab.via_proxy("GET", &lab.url("/app/login"), &[], "");
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    let form = format!(
        "csrf_token={}&username=mark&password={}&next=%2Fapp%2Faccount",
        percent(CSRF, false),
        percent(PASS, false)
    );
    let login = lab.via_proxy(
        "POST",
        &lab.url("/app/login"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    );
    assert!(login.starts_with("HTTP/1.1 302"), "{login}");
    let account = lab.via_proxy(
        "GET",
        &lab.url("/app/account"),
        &[
            ("cookie", &format!("sid={COOKIE}")),
            ("authorization", &format!("Bearer {BEARER}")),
            ("x-csrf-token", CSRF),
        ],
        "",
    );
    assert!(account.starts_with("HTTP/1.1 200"), "{account}");
    for (what, needle) in [
        ("the password", percent(PASS, false)),
        ("the CSRF token", CSRF.to_owned()),
        ("the cookie", COOKIE.to_owned()),
        ("the bearer token", BEARER.to_owned()),
    ] {
        assert_travelled(&lab.app, what, &needle);
    }
    let ids = lab.flow_ids();
    let n = ids.len();
    let (page_id, post_id, account_id) = (ids[n - 3], ids[n - 2], ids[n - 1]);
    lab.assert_stored(&percent(PASS, false));
    lab.assert_stored(BEARER);

    // A dry run writes nothing; then it is written.
    let (exit, dry) = lab.json(&["macros", "stop", "--session", "recs", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let (exit, text) = lab.text(&["macros", "stop", "--session", "recs"]);
    assert_eq!(exit, 0, "{text}");
    let file = fs::read_to_string(lab.w.project().join(".teapot/macros/rec.toml")).expect("macro");
    assert!(
        file.contains("{{secret:recs."),
        "the macro names a secret: {file}"
    );
    assert!(leaks(&file).is_empty(), "the macro file: {file}");

    // `macros create --from` of the same flows, as another session.
    let from = format!("{page_id},{post_id},{account_id}");
    let (exit, created) = lab.json(&[
        "macros",
        "create",
        "made",
        "--from",
        &from,
        "--session",
        "mark",
    ]);
    assert_eq!(exit, 0, "{created:#}");
    let (exit, text) = lab.text(&[
        "macros",
        "create",
        "made2",
        "--from",
        &from,
        "--session",
        "mark",
    ]);
    assert_eq!(exit, 0, "{text}");
    let (exit, text) = lab.text(&["macros", "create", "made3", "--from", &from]);
    assert_ne!(exit, 0, "a credential without a session is refused: {text}");
    let (exit, text) = lab.text(&[
        "macros",
        "create",
        "made",
        "--from",
        &from,
        "--session",
        "mark",
    ]);
    assert_ne!(exit, 0, "an existing macro is refused: {text}");

    // show, check, run, verify (the run and the verify send the password,
    // the CSRF token, the cookie and the headers again).
    for name in ["rec", "made"] {
        let (exit, shown) = lab.read(&["macros", "show", name]);
        assert_eq!(exit, 0, "{shown:#}");
    }
    let (exit, checked) = lab.read(&[
        "macros",
        "check",
        "rec",
        "--session",
        "recs",
        "--no-responses",
    ]);
    assert_eq!(exit, 0, "{checked:#}");
    let (exit, checked) = lab.read(&[
        "macros",
        "check",
        "made",
        "--session",
        "mark",
        "--flows",
        &from,
    ]);
    assert!(matches!(exit, 0 | 3), "{checked:#}");
    let logins = lab.app.count("POST /app/login");
    let (exit, ran) = lab.json(&["macros", "run", "rec", "--session", "recs", "--yes"]);
    assert_eq!(exit, 0, "{ran:#}");
    let (exit, text) = lab.text(&["macros", "run", "made", "--session", "mark", "--yes"]);
    assert_eq!(exit, 0, "{text}");
    assert!(
        lab.app.count("POST /app/login") >= logins + 2,
        "the macros never logged in"
    );
    assert!(
        lab.app.count(&percent(PASS, false)) >= 3,
        "the runs did not send the password: {:?}",
        lab.app.requests()
    );
    let (exit, dry) = lab.json(&["macros", "run", "rec", "--session", "recs", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let (exit, verified) = lab.json(&["macros", "verify", "rec", "--session", "recs", "--yes"]);
    assert!(matches!(exit, 0 | 2), "{verified:#}");
    let (exit, text) = lab.text(&["macros", "verify", "rec", "--session", "recs", "--dry-run"]);
    assert_eq!(exit, 0, "{text}");
    // The macro file after a verify (it records `[verified]`).
    let file = fs::read_to_string(lab.w.project().join(".teapot/macros/rec.toml")).expect("macro");
    assert!(leaks(&file).is_empty(), "the verified macro file: {file}");
    for kind in ["macro-run", "macro-verify"] {
        for job in lab.w.jobs_of(kind, 1) {
            lab.record(&format!("a {kind} job row"), &format!("{job:?}"));
        }
    }

    // `flows replay --macro` and `--session`.
    let (exit, replayed) = lab.json(&[
        "flows",
        "replay",
        "--macro",
        "rec",
        "--step",
        "2",
        "--session",
        "recs",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{replayed:#}");
    let (exit, text) = lab.text(&[
        "flows",
        "replay",
        "--macro",
        "made",
        "--step",
        "3",
        "--session",
        "mark",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{text}");
    let (exit, replayed) = lab.json(&[
        "flows",
        "replay",
        &account_id.to_string(),
        "--session",
        "mark",
    ]);
    assert_eq!(exit, 0, "{replayed:#}");
    let (exit, text) = lab.text(&[
        "flows",
        "replay",
        &post_id.to_string(),
        "--session",
        "none",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{text}");

    // A macro to the other host: nothing of the session goes there, and a
    // secret in a header is refused before it is sent.
    lab.macro_file("off-plain", OFF_PLAIN);
    lab.macro_file("off-secret", OFF_SECRET);
    let (exit, ran) = lab.json(&["macros", "run", "off-plain", "--session", "mark", "--yes"]);
    assert_eq!(exit, 0, "{ran:#}");
    assert!(
        !lab.other.requests().is_empty(),
        "the other host got nothing"
    );
    let before = lab.other.requests().len();
    let (exit, refused) = lab.json(&["macros", "run", "off-secret", "--session", "mark", "--yes"]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(
        lab.other.requests().len(),
        before,
        "a refused step was sent"
    );

    // `params list` and `sitemap show`: names, never values, unless asked.
    let (exit, params) = lab.read(&["params", "list", "--limit", "500"]);
    assert_eq!(exit, 0, "{params:#}");
    let (exit, text) = lab.text(&["params", "list", "--location", "cookie"]);
    assert_eq!(exit, 0, "{text}");
    let (exit, text) = lab.text(&["params", "list", "--location", "header"]);
    assert_eq!(exit, 0, "{text}");
    let (exit, text) = lab.text(&["params", "list", "--location", "form"]);
    assert_eq!(exit, 0, "{text}");
    let (exit, sitemap) = lab.read(&["sitemap", "show"]);
    assert_eq!(exit, 0, "{sitemap:#}");
    assert!(sitemap.to_string().contains("/app/"), "{sitemap:#}");
    // The values are in the store: `--values` shows some, at level 2, with
    // an audit row that holds none.
    let (exit, refused) = lab.json(&["params", "list", "--values"]);
    assert_ne!(exit, 0, "{refused:#}");
    let shown = lab.w.run(&[
        "params", "list", "--values", "--yes", "--json", "--limit", "500",
    ]);
    assert_eq!(code(&shown), 0, "{}", stderr(&shown));
    let shown = stdout(&shown);
    assert!(
        [COOKIE, BEARER, CSRF].iter().any(|m| shown.contains(m))
            || shown.contains(&percent(PASS, false)),
        "params list --values shows none of the credentials: {shown}"
    );
    let rows = lab.w.audited("params.list", 1);
    assert!(rows.iter().any(|e| e.command == "params.list"), "{rows:?}");

    // The secrets the recording and the sessions made are stored.
    let conn = lab.w.store();
    let name = teapot_core::session::SessionName::new("recs").expect("name");
    let secret = teapot_core::session::SecretName::new("password").expect("name");
    let held = teapot_store::sessions::secret(&conn, &name, &secret)
        .expect("read")
        .expect("the recording kept the password");
    assert_eq!(held.expose_secret(), PASS);
    let name = teapot_core::session::SessionName::new("mark").expect("name");
    let held = teapot_store::sessions::secret(&conn, &name, &secret)
        .expect("read")
        .expect("the session kept the password");
    assert_eq!(held.expose_secret(), PASS);

    lab.sweep();
}

// -------------------------------------------------------- the discovery test

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one world: crawl start, status, stop and its job row; authz compare, its rows and job"
)]
fn crawl_and_authz_compare_leak_no_marker_and_send_nothing_to_the_other_host() {
    let lab = Lab::new();
    lab.sessions_up();
    // A second logged-in session: the captured login.
    let (_, post) = lab.log_in_through_the_proxy();
    let (exit, captured) = lab.json(&["sessions", "capture", "cap", "--from", &post.to_string()]);
    assert_eq!(exit, 0, "{captured:#}");

    // Flows to compare, as `mark`: the app's pages and one on the other host.
    let account = lab.url("/app/account");
    lab.send_as("mark", &account);
    lab.send_as("mark", &lab.url("/app/orders/1"));
    lab.send_as("mark", &lab.url("/app/orders/2"));
    lab.send_as("mark", &lab.other_url("/offsite"));
    let seen_before = lab.other.requests().len();

    // The crawl as `mark`: the page's link to the other host is in scope (the
    // same host name, another port); the logout link is never requested.
    let (exit, dry) = lab.json(&["crawl", "start", &account, "--session", "mark", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let (exit, started) = lab.json(&["crawl", "start", &account, "--session", "mark", "--wait"]);
    assert_eq!(exit, 0, "{started:#}");
    let (exit, text) = lab.text(&["crawl", "start", &account, "--session", "mark", "--wait"]);
    assert_eq!(exit, 0, "{text}");
    assert_eq!(
        lab.app.count("/app/logout"),
        0,
        "the crawl requested the logout link"
    );
    assert!(
        lab.app.count("GET /app/orders/") >= 2,
        "the crawl did not reach the pages behind the cookie: {:?}",
        lab.app.requests()
    );
    let (exit, status) = lab.read(&["crawl", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let (exit, stopped) = lab.json(&["crawl", "stop"]);
    assert!(matches!(exit, 0 | 1), "{stopped:#}");
    let (exit, text) = lab.text(&["crawl", "stop"]);
    assert!(matches!(exit, 0 | 1), "{text}");
    let crawls = lab.w.jobs_of("crawl", 2);
    assert!(crawls.len() >= 2, "{crawls:?}");
    for job in &crawls {
        lab.record("a crawl job row", &format!("{job:?}"));
    }
    let (exit, listed) = lab.read(&["jobs", "list", "--kind", "crawl"]);
    assert_eq!(exit, 0, "{listed:#}");
    // The crawl followed the page's link to the other host (not vacuous:
    // that is where a header could leak); with the cookie at most (cookie
    // matching alone), never with a header or a secret (`sweep` counts it).
    assert!(
        lab.other.requests().len() > seen_before,
        "the crawl never reached the other host, so its origin rule is untested here"
    );

    // authz compare: `other` (a cookie of its own, no marker) and anonymous
    // against `mark`'s flows, as JSON and as text, and the rows it stored.
    let other_cookie = lab.input("other-cookie", "OTHERSESSIONCOOKIE0123");
    let cookie = format!("sid=@{other_cookie}");
    let origin = lab.origin();
    let (exit, text) = lab.text(&[
        "sessions",
        "create",
        "other",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &cookie,
    ]);
    assert_eq!(exit, 0, "{text}");
    let (exit, dry) = lab.json(&[
        "authz",
        "compare",
        "path:/app/",
        "--sessions",
        "other,anon",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    let (exit, compared) = lab.json(&[
        "authz",
        "compare",
        "path:/app/",
        "--sessions",
        "other,anon",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{compared:#}");
    let rows = compared["comparison"]["rows"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!rows.is_empty(), "{compared:#}");
    assert!(
        rows.iter()
            .any(|r| r["session"] == "other" && r["class"] == "same"),
        "{compared:#}"
    );
    let (exit, text) = lab.text(&[
        "authz",
        "compare",
        "path:/app/",
        "--sessions",
        "other,anon",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{text}");
    let jobs = lab.w.jobs_of("authz-compare", 2);
    assert!(jobs.len() >= 2, "{jobs:?}");
    let conn = lab.w.store();
    let mut stored = 0;
    for job in &jobs {
        lab.record("an authz-compare job row", &format!("{job:?}"));
        for row in teapot_store::authz::by_job(&conn, job.id, 1000).expect("rows") {
            lab.record("an authz_results row", &format!("{row:?}"));
            stored += 1;
        }
    }
    assert!(stored >= 4, "authz_results has {stored} rows");
    // No credential of one session goes out as another: a request that
    // carries `other`'s cookie carries nothing of `mark`'s; and one with no
    // cookie at all (anonymous) carries no header either.
    assert!(
        lab.app.count(BEARER) > 0,
        "mark never sent its bearer token"
    );
    let as_other: Vec<String> = lab
        .app
        .requests()
        .into_iter()
        .filter(|r| r.contains("OTHERSESSIONCOOKIE0123"))
        .collect();
    assert!(
        as_other.len() >= 3,
        "the comparison sent too little as other: {as_other:?}"
    );
    for request in &as_other {
        assert!(
            leaks(request).is_empty(),
            "a request as other carries mark's credentials: {request}"
        );
    }
    let anon: Vec<String> = lab
        .app
        .requests()
        .into_iter()
        .filter(|r| r.starts_with("GET /app/") && !r.to_ascii_lowercase().contains("cookie:"))
        .collect();
    assert!(!anon.is_empty(), "no anonymous request reached the app");
    for request in &anon {
        assert!(
            leaks(request).is_empty(),
            "an anonymous request carries credentials: {request}"
        );
    }

    lab.sweep();
}

/// A login macro that does not log in (the app says it is logged out), with
/// the password of `pz` and the page's CSRF token in the POST.
const BAD_LOGIN: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/app/login"

[[steps.extract]]
name = "login_csrf"
from = "css_selector"
expr = "input[name=csrf_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/app/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = { text = "username=mark&password={{secret:pz.password}}&csrf_token={{login_csrf}}&next=/app/account" }

# bn-2k90 (review th-1s4upd): the password holds `&`, which may not be
# sent raw in a form body; the substitution writes it encoded.
[[steps.substitute]]
at = "form:password"
value = "{{secret:pz.password}}"
"#;
