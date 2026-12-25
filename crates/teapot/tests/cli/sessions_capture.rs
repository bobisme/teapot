//! CLI tests of `sessions capture`. Owner: bn-17hn (M4, notes/m4-layout.md).
//!
//! A real engine relays the testbed's two-step login (a page with a
//! single-use `csrf_token`, then the POST); `capture --from` turns it into
//! a session and a two-step login macro with no engine running, and
//! `capture --wait` takes the next login an engine sees. The marker test
//! looks for the password, the session cookie, the CSRF tokens and a user
//! name stored as a secret in every output and every file the command
//! writes. The replay criterion goes through the real engine: the session
//! captured offline, used as the project default, opens the account page
//! on a `flows replay` of the anonymous request.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_core::cookie::CookieRequest;
use teapot_core::session::SessionName;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::read_all;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::bounded_within;

/// A hang guard, not a performance bound.
const GUARD: Duration = Duration::from_secs(45);

const PASSWORD: &str = "alice-pass-1";

pub struct World {
    tmp: tempfile::TempDir,
}

impl World {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let store = tmp.path().join("p/.teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), "").expect("config");
        Self { tmp }
    }

    pub fn project(&self) -> PathBuf {
        self.tmp.path().join("p")
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let root = self.tmp.path();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", root)
            .env("PATH", root.join("bin"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("NO_COLOR", "1")
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `args --json` with exit `want`: the envelope (on stdout or stderr).
    pub fn json(&self, args: &[&str], want: i32) -> (Value, String) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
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
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or_else(|| panic!("no json: {text}"));
        let value: Value = serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {text}"));
        if args.first() == Some(&"sessions") && args.get(1) == Some(&"capture") {
            check_schema(want, &value);
        }
        (value, format!("{}{}", stdout(&out), stderr(&out)))
    }

    /// `args` as text with exit `want`: everything printed.
    pub fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        format!("{}{}", stdout(&out), stderr(&out))
    }

    pub fn start(&self) -> Value {
        let (v, _) = self.json(
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            0,
        );
        assert_eq!(v["proxy"]["state"], "running", "{v:#}");
        v["proxy"]["engine"].clone()
    }

    pub fn stop(&self, engine: &Value) {
        self.json(&["proxy", "stop"], 0);
        let pid = engine["pid"].as_u64().expect("pid");
        wait_for("the engine to exit", || {
            !Path::new(&format!("/proc/{pid}")).exists()
        });
    }

    pub fn flow_count(&self) -> usize {
        let (v, _) = self.json(&["flows", "list"], 0);
        let rows = v["flows"].as_array().expect("rows");
        if rows.iter().any(|r| r["state"] == "live") {
            0
        } else {
            rows.len()
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // After a failed assertion: do not leave an engine behind.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// The real output of `sessions capture` against its published schema (the
/// snapshot lab has no login flow: snapshots.rs lists it in
/// `STRUCTURAL_ONLY` and points here).
fn check_schema(exit: i32, value: &Value) {
    let infos = teapot_api::commands::all().expect("declarations");
    let info = infos
        .iter()
        .find(|i| i.name() == "sessions.capture")
        .expect("sessions.capture");
    let schema = if exit == 0 {
        info.schema().result.clone()
    } else {
        teapot_api::registry::error_schema()
    };
    let errors = crate::json_schema::check(&schema, value);
    assert!(errors.is_empty(), "{errors:#?}\n{value}");
}

/// A printed command without the `--project <dir>` the CLI adds to it.
pub fn bare(value: &Value) -> String {
    let text = value.as_str().unwrap_or_default();
    text.split(" --project ").next().unwrap_or(text).to_owned()
}

pub fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// One request to `to` (through the proxy when `proxy` is given); the
/// whole answer.
pub fn send(
    proxy: Option<&str>,
    to: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let (connect, target) = proxy.map_or_else(
        || (to.to_string(), path.to_owned()),
        |listener| (listener.to_owned(), format!("http://{to}{path}")),
    );
    let mut stream = bounded_within(TcpStream::connect(connect).expect("connect"), GUARD);
    let mut head = format!("{method} {target} HTTP/1.1\r\nhost: {to}\r\nconnection: close\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    if !body.is_empty() || method == "POST" {
        let _ = write!(head, "content-length: {}\r\n", body.len());
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("write");
    stream.write_all(body.as_bytes()).expect("write body");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    String::from_utf8_lossy(&reply).into_owned()
}

/// The text after `start` up to `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let at = text
        .find(start)
        .unwrap_or_else(|| panic!("{start} in {text}"))
        + start.len();
    let rest = &text[at..];
    &rest[..rest.find(end).unwrap_or(rest.len())]
}

/// The testbed's login through the proxy: the page, then the POST. The
/// CSRF token and the session cookie's value. bn-1yqm: with no `next` (a
/// redirect field is left out of a captured macro and its value is never
/// the probe page); the testbed goes to `/app/account` all the same.
pub fn log_in(listener: &str, testbed: SocketAddr, user: &str, password: &str) -> (String, String) {
    let page = send(Some(listener), testbed, "GET", "/app/login", &[], "");
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    let csrf = between(&page, "name=\"csrf_token\" value=\"", "\"").to_owned();
    let form = format!("csrf_token={csrf}&username={user}&password={password}");
    let answer = send(
        Some(listener),
        testbed,
        "POST",
        "/app/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    let sid = between(&answer.to_ascii_lowercase(), "set-cookie: sid=", ";").to_owned();
    (csrf, sid)
}

/// The session's `Cookie` header for `http://<to><path>`, from its stored
/// jar.
fn jar_cookie(root: &Path, session: &str, to: SocketAddr, path: &str) -> Option<String> {
    let conn = teapot_store::open::open_read(&ProjectDir::new(root)).expect("open");
    let name = SessionName::new(session).expect("name");
    let mut stored = teapot_store::sessions::load(&conn, &name)
        .expect("load")
        .expect("the session");
    let request =
        CookieRequest::new("http", to.to_string().as_bytes(), path.as_bytes()).expect("request");
    stored
        .jar
        .cookie_header_for(&request, time::OffsetDateTime::now_utc())
        .map(|s| s.expose_secret().to_owned())
}

/// Every file under `dir`, as text.
fn files(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files(&path));
        } else if let Ok(bytes) = fs::read(&path) {
            out.push((path, String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    out
}

fn assert_none_in(what: &str, text: &str, markers: &[&str]) {
    for m in markers {
        assert!(!text.contains(m), "{what} holds `{m}`:\n{text}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one login through a real engine, then every check of what the capture wrote"
)]
fn capture_from_the_testbed_login_makes_a_session_whose_jar_opens_the_account_page() {
    let world = World::new();
    let root = world.project();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();

    // Some unrelated traffic first, then the login.
    let other = send(Some(&listener), origin, "GET", "/hello", &[], "");
    assert!(other.starts_with("HTTP/1.1 200"), "{other}");
    let (csrf, sid) = log_in(&listener, origin, "alice", PASSWORD);
    wait_for("three flows in the store", || world.flow_count() == 3);

    // `flows show` says the login is one, by flow ID; the page is not.
    let (shown, _) = world.json(&["flows", "show", "3"], 0);
    let command = shown["flow"]["login"]
        .as_str()
        .expect("login seen")
        .to_owned();
    assert_eq!(command, "teapot sessions capture flow-3 --from 3 --dry-run");
    assert!(
        shown["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "login-seen" && bare(&a["command"]) == command),
        "{shown}"
    );
    let (page, _) = world.json(&["flows", "show", "2"], 0);
    assert!(page["flow"].get("login").is_none(), "{page}");

    // `--from` works with no engine.
    world.stop(&engine);
    // The command flows show offers runs as printed.
    let args: Vec<&str> = command.split(' ').skip(1).collect();
    let (dry, _) = world.json(&args, 0);
    assert_eq!(dry["capture"]["saved"], false, "{dry}");

    let mut printed = Vec::new();
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "@last"], 0);
    printed.push(all);
    let c = &made["capture"];
    assert_eq!(c["saved"], true, "{made}");
    assert_eq!(c["flow"], 3);
    assert_eq!(c["waited"], false);
    assert_eq!(c["origin"], format!("http://{origin}"));
    assert_eq!(c["origin_set"], true);
    assert_eq!(c["sends"], "headers-to-origins");
    assert_eq!(c["cookies"], serde_json::json!(["sid"]));
    assert_eq!(c["login"], "login-alice");
    assert_eq!(c["replays"], "likely", "{made}");
    assert_eq!(c["gaps"], serde_json::json!([]));
    assert_eq!(
        c["recognised"],
        serde_json::json!(["password-field", "user-and-password", "session-cookie"])
    );
    let secrets: Vec<&str> = c["secrets"]
        .as_array()
        .expect("secrets")
        .iter()
        .map(|s| s["name"].as_str().expect("name"))
        .collect();
    assert_eq!(secrets, ["password"]);
    // The page that handed out the token is an earlier step; /hello is not.
    let steps: Vec<(u64, &str, &str, bool)> = c["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|s| {
            (
                s["flow"].as_u64().expect("flow"),
                s["method"].as_str().expect("method"),
                s["path"].as_str().expect("path"),
                s["state_changing"].as_bool().expect("bool"),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            (2, "GET", "/app/login", false),
            (3, "POST", "/app/login", true)
        ]
    );
    // The output says the origin was set, in JSON and text.
    assert!(
        made["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "origin-set"),
        "{made}"
    );

    // The macro reads back through `macros show`, and the login is declared.
    let (mac, all) = world.json(&["macros", "show", "login-alice"], 0);
    printed.push(all);
    assert_eq!(mac["macro"]["step_count"], 2, "{mac}");
    let file = fs::read_to_string(root.join(".teapot/macros/login-alice.toml")).expect("macro");
    assert!(file.contains("{{secret:alice.password}}"), "{file}");
    assert!(file.contains("{{csrf_token}}"), "{file}");
    assert!(file.contains("css_selector"), "{file}");
    let config = fs::read_to_string(root.join(".teapot/config.toml")).expect("config");
    assert!(config.contains("login = \"login-alice\""), "{config}");

    // An existing session is refused with the fix; --replace updates it.
    let (refused, all) = world.json(&["sessions", "capture", "alice", "--from", "3"], 1);
    printed.push(all);
    assert_eq!(refused["error"]["reason"], "session-exists", "{refused}");
    assert_eq!(
        bare(&refused["error"]["fix"]),
        "teapot sessions capture alice --from 3 --replace"
    );
    let again = world.text(
        &["sessions", "capture", "alice", "--from", "3", "--replace"],
        0,
    );
    assert!(again.contains("replaced"), "{again}");
    // bn-ptz7: the login's response set the cookie the session already held;
    // replacing it is not "set no cookie", and no failed-login warning shows.
    assert!(!again.contains("set no cookie"), "{again}");
    assert!(!again.contains("may have failed"), "{again}");
    printed.push(again);

    // The user name, when named a secret, is kept out too.
    let (named, all) = world.json(
        &[
            "sessions",
            "capture",
            "named",
            "--from",
            "3",
            "--hide-field",
            "username",
        ],
        0,
    );
    printed.push(all);
    assert!(
        named["capture"]["secrets"]
            .as_array()
            .expect("secrets")
            .iter()
            .any(|s| s["name"] == "username" && s["why"] == "user"),
        "{named}"
    );
    let named_file =
        fs::read_to_string(root.join(".teapot/macros/login-named.toml")).expect("macro");
    assert!(!named_file.contains("username=alice"), "{named_file}");
    assert!(
        named_file.contains("{{secret:named.username}}"),
        "{named_file}"
    );

    // Text output of a dry run, and the refusals that sit next to values.
    printed.push(world.text(
        &["sessions", "capture", "zed", "--from", "3", "--dry-run"],
        0,
    ));
    printed.push(world.text(&["sessions", "capture", "zed", "--from", "2"], 1));
    printed.push(world.text(&["sessions", "show", "alice"], 0));
    printed.push(world.text(&["macros", "show", "login-alice"], 0));

    // No value in any output or any file the command writes (the database
    // holds them on purpose, outside .teapot's text files).
    let markers = [PASSWORD, sid.as_str(), csrf.as_str()];
    for (i, out) in printed.iter().enumerate() {
        assert_none_in(&format!("output {i}"), out, &markers);
    }
    for (path, text) in files(&root.join(".teapot")) {
        let name = path.to_string_lossy();
        if name.ends_with(".toml") {
            assert_none_in(&name, &text, &markers);
        }
    }
    assert_none_in("login-named", &named_file, &["alice"]);
    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("rows");
    let captures = rows
        .iter()
        .filter(|r| r.command == "sessions.capture")
        .count();
    assert!(captures >= 3, "audited: {rows:?}");
    for row in &rows {
        assert_none_in("an audit row", &format!("{row:?}"), &markers);
    }
    drop(conn);
    testbed.shutdown();
}

/// `flows replay <id> --json` through the running engine: the new flow's
/// status and response body, from `flows show`.
fn replayed(world: &World, flow: &str, extra: &[&str]) -> (u64, String) {
    let mut args = vec!["flows", "replay", flow];
    args.extend_from_slice(extra);
    let (sent, _) = world.json(&args, 0);
    let id = sent["flow"]["flows"][0]["id"]
        .as_u64()
        .unwrap_or_else(|| panic!("a replayed flow: {sent}"));
    let (shown, _) = world.json(&["flows", "show", &id.to_string()], 0);
    let status = shown["flow"]["status"]
        .as_u64()
        .unwrap_or_else(|| panic!("a status: {shown}"));
    let body = shown["flow"]["response_body"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (status, body)
}

/// Criterion (a) through the real sender: a session captured offline from
/// the testbed login, used as the project default, opens the account page
/// on a replay of the anonymous request; the same replay as `anon` is
/// logged out.
#[test]
fn a_captured_session_replayed_through_the_engine_opens_the_account_page() {
    let world = World::new();
    let root = world.project();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();

    // An anonymous visit to the account page, then the login.
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    let anonymous = send(Some(&listener), origin, "GET", "/app/account", &[], "");
    assert!(anonymous.starts_with("HTTP/1.1 302"), "{anonymous}");
    log_in(&listener, origin, "alice", PASSWORD);
    wait_for("three flows in the store", || world.flow_count() == 3);
    world.stop(&engine);

    // The capture runs offline; the engine starts after it, so it reads the
    // session fresh.
    let (made, _) = world.json(&["sessions", "capture", "alice", "--from", "3"], 0);
    assert_eq!(made["capture"]["saved"], true, "{made}");
    let cookie = jar_cookie(&root, "alice", origin, "/app/account").expect("a jar cookie");
    assert!(cookie.starts_with("sid="), "a session cookie");
    world.json(&["sessions", "use", "alice"], 0);
    world.json(&["scope", "add", "127.0.0.1"], 0);

    // The default (a fresh engine reads it): as alice.
    let engine = world.start();
    let (status, body) = replayed(&world, "1", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Signed in as alice"), "{body}");
    // bn-2ife: `--session anon` strips the credentials, whatever the default.
    let (status, body) = replayed(&world, "1", &["--session", "anon"]);
    assert_eq!(status, 302, "{body}");
    assert!(!body.contains("Signed in as alice"), "{body}");
    world.stop(&engine);

    // `anon` cannot be the default; `none` clears it and the replay goes as
    // recorded (a 302), while `--session alice` still opens the page.
    world.json(&["sessions", "use", "anon"], 1);
    world.json(&["sessions", "use", "none"], 0);
    let engine = world.start();
    let (status, body) = replayed(&world, "1", &[]);
    assert_eq!(status, 302, "{body}");
    let (status, body) = replayed(&world, "1", &["--session", "alice"]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Signed in as alice"), "{body}");
    world.stop(&engine);
    testbed.shutdown();
}

/// `sessions capture <name> --wait --json` started in the background.
fn spawn_wait(world: &World, name: &str, timeout: &str) -> Child {
    world
        .command(&[
            "sessions",
            "capture",
            name,
            "--wait",
            "--timeout",
            timeout,
            "--json",
        ])
        .spawn()
        .expect("teapot runs")
}

#[test]
fn wait_takes_the_first_login_after_it_started_and_times_out_with_a_reason() {
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();

    // A login before the command started is not taken.
    log_in(&listener, origin, "bob", "bob-pass-1");
    wait_for("two flows in the store", || world.flow_count() == 2);
    let mut child = spawn_wait(&world, "waited", "40");
    // Log in until the command has seen one (it cannot say when it is
    // watching, so each round is a new login).
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("child") {
            break status;
        }
        assert!(began.elapsed() < GUARD, "the wait did not end");
        log_in(&listener, origin, "alice", PASSWORD);
        std::thread::sleep(Duration::from_millis(100));
    };
    let out = read_all(child.stdout.take().expect("stdout"));
    assert!(status.success(), "{out}");
    let v: Value = serde_json::from_str(out.trim()).unwrap_or_else(|e| panic!("{e}: {out}"));
    check_schema(0, &v);
    let c = &v["capture"];
    assert_eq!(c["waited"], true, "{v}");
    assert!(c["flow"].as_u64().expect("flow") > 2, "{v}");
    assert!(
        v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "login-taken"),
        "{v}"
    );
    assert_none_in("the wait's output", &out, &[PASSWORD]);

    // No login in time: exit 2, with the reason and the fix.
    let (timed_out, _) = world.json(
        &["sessions", "capture", "nobody", "--wait", "--timeout", "1"],
        2,
    );
    assert_eq!(
        timed_out["error"]["reason"], "capture-timed-out",
        "{timed_out}"
    );
    assert_eq!(
        bare(&timed_out["error"]["fix"]),
        "teapot sessions capture nobody --wait --timeout 2"
    );
    world.stop(&engine);
    testbed.shutdown();

    // With no engine, --wait is a system error that says how to start one.
    let (offline, _) = world.json(&["sessions", "capture", "nobody", "--wait"], 2);
    assert_eq!(
        offline["error"]["reason"], "engine-not-running",
        "{offline}"
    );
}

/// A stored login whose field and cookie names hold terminal controls.
fn hostile_login() -> teapot_core::flow::Flow {
    use teapot_core::flow::{
        Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
        Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
    };
    let at = time::macros::datetime!(2026-11-21 10:00:00 UTC);
    let mut request_headers = Headers::new();
    request_headers.push(b"host".to_vec(), b"app.example.test".to_vec());
    request_headers.push(
        b"content-type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    );
    let mut response_headers = Headers::new();
    response_headers.push(
        b"set-cookie".to_vec(),
        b"sid=sess-hostile-1; Path=/".to_vec(),
    );
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 80,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            // In the query: the test store keeps no request body.
            line: Some(RequestLine {
                method: WireBytes(b"GET".to_vec()),
                target: WireBytes(
                    b"/login?user%1B%5D0%3Bpwned%07=alice&pass%1B%5B2Jword=pw-hostile-9".to_vec(),
                ),
                version: HttpVersion::Http11,
            }),
            headers: request_headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(at),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 302,
                reason: WireBytes(b"Found".to_vec()),
            }),
            headers: response_headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(at),
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// bn-1yqm (review th-2qegkn): a field name that holds a control character
/// (here a terminal escape) refuses the capture, since a reader may cut the
/// name there; the refusal names the part, prints no control character
/// and no value, in every format.
#[test]
fn a_field_name_with_terminal_controls_is_refused_and_not_echoed() {
    let (_tmp, root) = crate::flows::store_flows(&[hostile_login()]);
    let run = |args: &[&str], format: &str| {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&root)
            .args(["--format", format])
            .env("HOME", &root)
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    };
    let args = ["sessions", "capture", "h", "--from", "1", "--dry-run"];
    for format in ["text", "pretty", "json"] {
        let out = run(&args, format);
        assert_ne!(code(&out), 0, "{format}: {}{}", stdout(&out), stderr(&out));
        let text = format!("{}{}", stdout(&out), stderr(&out));
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "{format}: control {c:?} at {i} in {text:?}"
            );
        }
        assert!(text.contains("login-not-capturable"), "{format}: {text}");
        assert!(text.contains("control character"), "{format}: {text}");
        assert_none_in(format, &text, &["pw-hostile-9", "sess-hostile-1"]);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one recorded project, then each refusal and the unexplained-value result on it"
)]
fn refusals_name_the_fix_and_never_widen_an_origin() {
    let world = World::new();
    let root = world.project();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    log_in(&listener, origin, "alice", PASSWORD);
    // A login whose token no page handed out (the testbed refuses it).
    let stale = send(
        Some(&listener),
        origin,
        "POST",
        "/app/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        "csrf_token=csrf-9999-made-up&username=alice&password=alice-pass-1",
    );
    assert!(stale.starts_with("HTTP/1.1 403"), "{stale}");
    wait_for("three flows in the store", || world.flow_count() == 3);
    world.stop(&engine);
    testbed.shutdown();

    // A value nothing explains: the capture succeeds and says, by place,
    // that the macro will probably not replay, and how to check it.
    let (gap, all) = world.json(&["sessions", "capture", "gap", "--from", "3"], 0);
    assert_eq!(gap["capture"]["replays"], "unlikely", "{gap}");
    let g = &gap["capture"]["gaps"][0];
    assert_eq!(
        (&g["step"], &g["location"], &g["name"], &g["why"]),
        (
            &serde_json::json!(1),
            &serde_json::json!("form"),
            &serde_json::json!("csrf_token"),
            &serde_json::json!("not-found")
        ),
        "{gap}"
    );
    let warned = gap["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "will-not-replay")
        .unwrap_or_else(|| panic!("{gap}"));
    let check = bare(&warned["command"]);
    assert_eq!(check, "teapot macros check login-gap");
    let checked = world.run(&check.split(' ').skip(1).collect::<Vec<_>>());
    assert!(
        matches!(code(&checked), 0 | 3),
        "{}{}",
        stdout(&checked),
        stderr(&checked)
    );
    let text = world.text(&["sessions", "capture", "gap2", "--from", "3"], 0);
    assert!(text.contains("will probably not replay"), "{text}");
    let file = fs::read_to_string(root.join(".teapot/macros/login-gap.toml")).expect("macro");
    for out in [&all, &text, &file] {
        assert_none_in("the gap capture", out, &["csrf-9999-made-up", PASSWORD]);
    }

    // Neither --from nor --wait, both, and a flow that is not a login.
    let (neither, _) = world.json(&["sessions", "capture", "a"], 1);
    assert_eq!(neither["error"]["reason"], "invalid-arguments", "{neither}");
    let (both, _) = world.json(&["sessions", "capture", "a", "--from", "2", "--wait"], 1);
    assert_eq!(both["error"]["reason"], "invalid-arguments", "{both}");
    let (page, _) = world.json(&["sessions", "capture", "a", "--from", "1"], 1);
    assert_eq!(page["error"]["reason"], "not-a-login", "{page}");
    // bn-y9m6: the fix captures the login among the newest flows.
    assert_eq!(
        bare(&page["error"]["fix"]),
        "teapot sessions capture a --from 3"
    );

    // A session whose origins do not cover the login is not widened.
    world.text(
        &[
            "sessions",
            "create",
            "elsewhere",
            "--origin",
            "https://other.example.test",
        ],
        0,
    );
    let (mismatch, _) = world.json(
        &[
            "sessions",
            "capture",
            "elsewhere",
            "--from",
            "2",
            "--replace",
        ],
        1,
    );
    assert_eq!(
        mismatch["error"]["reason"], "session-origin-mismatch",
        "{mismatch}"
    );
    assert_eq!(
        bare(&mismatch["error"]["fix"]),
        format!("teapot sessions set elsewhere --add-origin http://{origin}")
    );
    assert!(!root.join(".teapot/macros/login-elsewhere.toml").exists());

    // A macro of that name already there is refused too.
    fs::create_dir_all(root.join(".teapot/macros")).expect("dir");
    fs::write(
        root.join(".teapot/macros/login-held.toml"),
        "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://127.0.0.1:1/\"\n",
    )
    .expect("macro");
    let (held, _) = world.json(&["sessions", "capture", "held", "--from", "2"], 1);
    assert_eq!(held["error"]["reason"], "macro-exists", "{held}");
    assert_eq!(
        bare(&held["error"]["fix"]),
        "teapot sessions capture held --from 2 --replace"
    );
}

/// The `type`s of an envelope's advice.
fn advice_types(value: &Value) -> Vec<String> {
    value["advice"].as_array().map_or_default(|a| {
        a.iter()
            .filter_map(|x| x["type"].as_str().map(str::to_owned))
            .collect()
    })
}

/// bn-y9m6: a login through the proxy, then `capture --from @last` at once,
/// 20 times, alice and bob in turn: every capture takes the login just made
/// (its flow and its cookie; no user name is shown, as each password holds
/// it, bn-oy72), never the one before.
#[test]
fn capture_from_at_last_right_after_a_login_takes_that_login_every_time() {
    let world = World::new();
    let root = world.project();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    let mut wrong = Vec::new();
    for round in 0..20_u64 {
        let (user, password) = if round % 2 == 0 {
            ("alice", PASSWORD)
        } else {
            ("bob", "bob-pass-1")
        };
        let (_, sid) = log_in(&listener, origin, user, password);
        let mut args = vec!["sessions", "capture", user, "--from", "@last"];
        if round >= 2 {
            args.push("--replace");
        }
        let all = {
            let mut a = args.clone();
            a.push("--json");
            world.run(&a)
        };
        let text = format!("{}{}", stdout(&all), stderr(&all));
        let value: Value = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .and_then(|l| serde_json::from_str(l).ok())
            .unwrap_or(Value::Null);
        let c = &value["capture"];
        // The login of this round is its second flow: the page, then the POST.
        let want = 2 * round + 2;
        let jar = (code(&all) == 0)
            .then(|| jar_cookie(&root, user, origin, "/app/account"))
            .flatten();
        // bn-oy72: no user name is shown (each testbed password holds it).
        if code(&all) != 0
            || c["flow"] != want
            || !c["login_identity"].is_null()
            || jar.as_deref().is_none_or(|j| !j.contains(&sid))
        {
            wrong.push(format!(
                "round {round} ({user}): exit {}, flow {} (want {want}), identity {}",
                code(&all),
                c["flow"],
                c["login_identity"]
            ));
            continue;
        }
        check_schema(0, &value);
        let types = advice_types(&value);
        assert!(!types.iter().any(|t| t == "login-identity"), "{value}");
        assert!(!types.iter().any(|t| t == "identity-differs"), "{value}");
        assert_none_in(&format!("round {round}"), &text, &[PASSWORD, "bob-pass-1"]);
    }
    assert!(
        wrong.is_empty(),
        "captures that took another login:\n{}",
        wrong.join("\n")
    );
    world.stop(&engine);
    testbed.shutdown();
}

/// bn-y9m6: the user name a login sent is in the result and the text, and a
/// session named for someone else gets an `identity-differs` note (not an
/// error). A flow that is not a login names the login among the newest
/// flows and the capture of it; with none, a `flows list` of the POSTs.
#[test]
fn capture_names_the_login_identity_and_points_a_wrong_flow_at_the_login() {
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();

    // No login yet: the fix lists the POST requests.
    let other = send(Some(&listener), origin, "GET", "/hello", &[], "");
    assert!(other.starts_with("HTTP/1.1 200"), "{other}");
    let (none, _) = world.json(
        &[
            "sessions",
            "capture",
            "carol",
            "--from",
            "@last",
            "--dry-run",
        ],
        1,
    );
    assert_eq!(none["error"]["reason"], "not-a-login", "{none}");
    let fix = bare(&none["error"]["fix"]);
    assert_eq!(fix, "teapot flows list method:POST --limit 20");
    let listed = world.run(&fix.split(' ').skip(1).collect::<Vec<_>>());
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));

    // alice logs in (flows 2 and 3), then an unrelated page (flow 4).
    log_in(&listener, origin, "alice", PASSWORD);
    let other = send(Some(&listener), origin, "GET", "/hello", &[], "");
    assert!(other.starts_with("HTTP/1.1 200"), "{other}");
    let (refused, all) = world.json(
        &[
            "sessions",
            "capture",
            "carol",
            "--from",
            "@last",
            "--dry-run",
        ],
        1,
    );
    assert_eq!(refused["error"]["reason"], "not-a-login", "{refused}");
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("flow 4 is not a login")
            // bn-1yqm: the login sends no `next` now (`log_in`), so no
            // value of it holds a segment of the path, and the path is shown.
            && message.contains("flow 3 looks like the login: POST /app/login"),
        "{message}"
    );
    let fix = bare(&refused["error"]["fix"]);
    assert_eq!(fix, "teapot sessions capture carol --from 3");
    assert_none_in("the refusal", &all, &[PASSWORD]);

    // The fix runs as printed. The user name is not named (bn-oy72): the
    // testbed's password `alice-pass-1` holds it, so naming it would show
    // part of the password (the unit tests show a name that overlaps no
    // value).
    let (made, all) = world.json(&fix.split(' ').skip(1).collect::<Vec<_>>(), 0);
    assert_eq!(made["capture"]["flow"], 3, "{made}");
    assert_eq!(made["capture"]["login_identity"], Value::Null, "{made}");
    let types = advice_types(&made);
    assert!(!types.iter().any(|t| t == "login-identity"), "{made}");
    assert!(!types.iter().any(|t| t == "identity-differs"), "{made}");
    assert_none_in("the capture", &all, &[PASSWORD]);

    let text = world.text(
        &["sessions", "capture", "alice", "--from", "3", "--dry-run"],
        0,
    );
    assert!(!text.contains("login sent username"), "{text}");
    assert!(!text.contains("this session is named"), "{text}");
    assert_none_in("the text", &text, &[PASSWORD]);
    world.stop(&engine);
    testbed.shutdown();
}

/// bn-f6h6: a capture whose caller hangs up while it waits (Ctrl-C, or Esc
/// on the TUI's note) ends at once on the engine and stores nothing. The
/// caller is a raw socket client whose own read timeout hangs it up after
/// the request is sent. The engine drops the command: its audit row says
/// `cancelled` and its log says the client went away; a login that comes
/// afterwards is not captured: no session, no login macro, `config.toml` as
/// it was.
#[test]
fn a_capture_whose_caller_hangs_up_ends_at_once_and_stores_nothing() {
    use teapot_api::registry::{ClientKind, Confirmation, NoItems};
    use teapot_api::socket::client::{ClientConfig, Connection};
    use teapot_api::socket::protocol::Hello;

    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    let socket = PathBuf::from(engine["control_socket"].as_str().expect("socket"));
    let store = world.project().join(".teapot");
    let config_before = fs::read_to_string(store.join("config.toml")).expect("config");

    let config = ClientConfig {
        request_timeout: Some(Duration::from_millis(500)),
        ..ClientConfig::default()
    };
    let mut conn = Connection::connect(&socket, &Hello::new(ClientKind::Cli, None), &config)
        .expect("the engine answers");
    let ended = conn.invoke(
        "sessions.capture",
        &serde_json::json!({"name": "ghost", "wait": true, "timeout": 300}),
        Confirmation::None,
        &mut NoItems,
    );
    assert!(ended.is_err(), "the caller hung up: {ended:?}");
    drop(conn);

    // The engine dropped the command: one audit row, `cancelled`.
    let cancelled = || {
        let dir = ProjectDir::new(world.project());
        let conn = teapot_store::open::open_read(&dir).expect("reader");
        conn.prepare("SELECT reason FROM events WHERE command = 'sessions.capture'")
            .expect("prepare")
            .query_map([], |r| r.get::<_, Option<String>>(0))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("rows")
    };
    wait_for("the capture's audit row", || !cancelled().is_empty());
    assert_eq!(cancelled(), [Some("cancelled".to_owned())]);
    let (status, _) = world.json(&["proxy", "status"], 0);
    let log = status["proxy"]["health"]["log"]["file"]["path"]
        .as_str()
        .unwrap_or_else(|| panic!("the log's path: {status:#}"))
        .to_owned();
    wait_for("the engine's log to say so", || {
        fs::read_to_string(&log).is_ok_and(|t| {
            t.contains("the client went away; its command was cancelled")
                && t.contains("sessions.capture")
        })
    });

    // A login now is not captured: nothing waits for it.
    log_in(&listener, origin, "alice", PASSWORD);
    wait_for("two flows in the store", || world.flow_count() == 2);
    let (sessions, _) = world.json(&["sessions", "list"], 0);
    assert!(!sessions.to_string().contains("ghost"), "{sessions}");
    assert_eq!(
        fs::read_to_string(store.join("config.toml")).expect("config"),
        config_before,
        "config.toml is as it was"
    );
    for (path, text) in files(&store) {
        let name = path.to_string_lossy();
        assert!(!name.contains("login-ghost"), "a login macro: {name}");
        if name.ends_with(".toml") {
            assert!(!text.contains("ghost"), "{name}:\n{text}");
        }
    }
    world.stop(&engine);
    testbed.shutdown();
}

/// bn-hke6: the stored login of [`hostile_login`] with a plain query, on the
/// listener `127.0.0.1:8080`.
fn plain_login() -> teapot_core::flow::Flow {
    let mut flow = hostile_login();
    flow.request.line.as_mut().expect("line").target =
        teapot_core::flow::WireBytes(b"/login?user=alice&password=pw-plain-7".to_vec());
    flow.connection.listener_addr = Some("127.0.0.1:8080".parse().expect("addr"));
    flow
}

/// bn-hke6: a GET to the login's destination with a response, of `origin`.
fn page_before(
    origin: teapot_core::flow::Origin,
    listener: Option<&str>,
) -> teapot_core::flow::Flow {
    let mut flow = plain_login();
    flow.origin = origin;
    flow.request.line.as_mut().expect("line").target =
        teapot_core::flow::WireBytes(b"/login-page".to_vec());
    flow.connection.listener_addr = listener.map(|l| l.parse().expect("addr"));
    flow
}

/// bn-hke6: with no flow the capture may take before the login, the advice
/// says which saved flows are eligible and how to name others; a `requests
/// send` flow is listed as skipped, never taken (the implicit boundary is
/// unchanged), and no value shows.
#[test]
fn capture_with_no_candidate_explains_eligibility_and_names_the_skipped_flow() {
    use teapot_core::flow::Origin;
    let run = |flows: &[teapot_core::flow::Flow]| {
        let (_tmp, root) = crate::flows::store_flows(flows);
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(["sessions", "capture", "h", "--from", "@last", "--dry-run"])
            .args(["--project"])
            .arg(&root)
            .args(["--format", "json"])
            .env("HOME", &root)
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        assert_none_in("out", &stdout(&out), &["pw-plain-7", "sess-hostile-1"]);
        serde_json::from_str::<Value>(stdout(&out).trim()).expect("json")
    };
    let advice_text = |v: &Value| -> Option<String> {
        v["advice"].as_array()?.iter().find_map(|a| {
            (a["type"] == "no-earlier-flows")
                .then(|| a["message"].as_str().unwrap_or("").to_owned())
        })
    };

    // A `requests send` flow (origin script) before the login: not taken,
    // named in the advice.
    let v = run(&[page_before(Origin::Script, None), plain_login()]);
    assert_eq!(
        v["capture"]["steps"].as_array().map(Vec::len),
        Some(1),
        "{v}"
    );
    let text = advice_text(&v).expect("no-earlier-flows advice");
    for want in [
        "same scheme, host and port",
        "completed response",
        "GET or HEAD",
        "Flows 1 ",
        "macros create login-h --from",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }

    // A proxy flow on the same listener is taken: a step, and no advice.
    let v = run(&[
        page_before(Origin::Proxy, Some("127.0.0.1:8080")),
        plain_login(),
    ]);
    assert!(advice_text(&v).is_none(), "{v}");

    // Nothing before the login and nothing skipped: no advice either.
    let v = run(&[plain_login()]);
    assert!(advice_text(&v).is_none(), "{v}");
}

/// bn-39fr: DVWA's admin password is `password`, also the name of the
/// field that carries it. The capture succeeds (it was refused as
/// `capture-leak`), the macro stores the value as a secret by field name and
/// writes it nowhere, and the output holds no value.
#[test]
fn a_password_that_is_also_a_field_name_is_captured_and_written_nowhere() {
    let mut flow = plain_login();
    flow.request.line.as_mut().expect("line").target = teapot_core::flow::WireBytes(
        b"/dvwa/login.php?username=admin&password=password&Login=Login".to_vec(),
    );
    let (_tmp, root) = crate::flows::store_flows(&[flow]);
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(["sessions", "capture", "dvwa", "--from", "1"])
            .args(args)
            .args(["--project"])
            .arg(&root)
            .args(["--format", "json"])
            .env("HOME", &root)
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        (code(&out), stdout(&out), stderr(&out))
    };
    let (exit, out, err) = run(&["--dry-run"]);
    assert_eq!(exit, 0, "{out}{err}");
    let v: Value = serde_json::from_str(out.trim()).expect("json");
    // The field's name is also the value: the output hides it (the gate).
    assert_eq!(
        v["capture"]["secrets"].as_array().map(Vec::len),
        Some(1),
        "{v}"
    );
    assert!(!out.contains("password=password"), "{out}");
    let (exit, out, err) = run(&[]);
    assert_eq!(exit, 0, "{out}{err}");
    let macro_text =
        fs::read_to_string(root.join(".teapot/macros/login-dvwa.toml")).expect("macro");
    assert!(!macro_text.contains("password=password"), "{macro_text}");
    assert!(!macro_text.contains("=password&"), "{macro_text}");
    // Nothing the capture wrote holds it as a sent value (the store keeps
    // the recorded flow itself, which is not new).
    for (path, text) in files(&root.join(".teapot")) {
        if path.to_string_lossy().contains("project.db") {
            continue;
        }
        assert!(!text.contains("password=password"), "{}", path.display());
    }
}

/// bn-1yqm (review th-3p9mvf): a removed redirect value the session would
/// keep outside the macro (a password, a learned cookie) refuses the
/// capture before anything is written: no session row, no secret, no jar,
/// no macro file, and no output holds the value.
#[test]
fn a_redirect_value_the_session_would_keep_refuses_and_writes_nothing() {
    let value = "/redeem/abc123x";
    let mut password = plain_login();
    password.request.line.as_mut().expect("line").target = teapot_core::flow::WireBytes(
        b"/login?user=alice&password=%2Fredeem%2Fabc123x&next=%2Fredeem%2Fabc123x".to_vec(),
    );
    let mut cookie = plain_login();
    cookie.request.line.as_mut().expect("line").target = teapot_core::flow::WireBytes(
        b"/login?user=alice&password=pw-plain-7&next=%2Fredeem%2Fabc123x".to_vec(),
    );
    cookie.response.as_mut().expect("response").headers.push(
        b"set-cookie".to_vec(),
        format!("back={value}; Path=/").into_bytes(),
    );
    for (case, flow, sink) in [
        ("password", password, "secret"),
        ("cookie", cookie, "cookie"),
    ] {
        let (_tmp, root) = crate::flows::store_flows(&[flow]);
        let run = |args: &[&str]| {
            let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
                .args(args)
                .args(["--project"])
                .arg(&root)
                .args(["--format", "json"])
                .env("HOME", &root)
                .env_remove("XDG_DATA_HOME")
                .env_remove("TEAPOT_FORMAT")
                .env("NO_COLOR", "1")
                .current_dir(&root)
                .stdin(Stdio::null())
                .output()
                .expect("teapot runs");
            (code(&out), stdout(&out), stderr(&out))
        };
        let (exit, out, err) = run(&["sessions", "capture", "kept", "--from", "1"]);
        assert_ne!(exit, 0, "{case}: {out}{err}");
        let json = if out.trim().is_empty() { &err } else { &out };
        let v: Value = serde_json::from_str(json.trim()).expect("json");
        assert_eq!(v["error"]["reason"], "login-not-capturable", "{case}: {v}");
        let message = v["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("redirect fields"), "{case}: {message}");
        assert!(
            message.contains(&format!("in a {sink}")),
            "{case}: {message}"
        );
        assert_none_in(case, &format!("{out}{err}"), &["abc123x"]);
        let (exit, list, _) = run(&["sessions", "list"]);
        assert_eq!(exit, 0, "{case}: {list}");
        assert!(!list.contains("kept"), "{case}: {list}");
        assert!(
            !root.join(".teapot/macros/login-kept.toml").exists(),
            "{case}: a macro was written"
        );
        let dir = ProjectDir::new(&root);
        let conn = teapot_store::open::open_read(&dir).expect("reader");
        for table in ["sessions", "session_secrets"] {
            let rows: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .expect("count");
            assert_eq!(rows, 0, "{case}: {table}");
        }
    }
}

/// bn-1yqm (review th-mfkfi6): `--replace` keeps state of the session it
/// replaces. A removed redirect value that the kept jar, an extra header,
/// a kept secret, the probe or the declared identity holds (as it is or
/// percent-encoded) refuses the capture, naming the kind, and nothing
/// changes: the session row, its secrets, `config.toml` and the macros. A
/// session holding unrelated state is replaced.
#[test]
#[allow(clippy::too_many_lines, reason = "one replaced session per sink")]
fn a_replace_keeping_a_removed_redirect_value_refuses_and_changes_nothing() {
    let login = || {
        let mut flow = plain_login();
        flow.request.line.as_mut().expect("line").target = teapot_core::flow::WireBytes(
            b"/login?user=alice&password=pw-plain-7&next=%2Fredeem%2Fabc123x".to_vec(),
        );
        flow
    };
    let copy = "/redeem/abc123x";
    let encoded = "%252Fredeem%252Fabc123x";
    let cases: [(&str, Vec<String>, Option<String>, &str); 7] = [
        (
            "cookie",
            vec!["--cookie".into(), format!("back={copy}")],
            None,
            "cookie",
        ),
        (
            "cookie encoded",
            vec!["--cookie".into(), format!("back={encoded}")],
            None,
            "cookie",
        ),
        (
            "header",
            vec!["--header".into(), format!("X-Back: {copy}")],
            None,
            "header",
        ),
        (
            "secret",
            vec!["--secret".into(), format!("old={copy}")],
            None,
            "secret",
        ),
        (
            "secret encoded",
            vec!["--secret".into(), format!("old={encoded}")],
            None,
            "secret",
        ),
        (
            "probe",
            vec![],
            Some(format!("probe = \"http://app.example.test{copy}\"")),
            "declaration",
        ),
        (
            "identity",
            vec![],
            Some(format!("identity = [\"{copy}\"]")),
            "declaration",
        ),
    ];
    for (case, extra, declared, kind) in cases {
        let (_tmp, root) = crate::flows::store_flows(&[login()]);
        let run = |args: &[&str]| {
            let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
                .args(args)
                .args(["--project"])
                .arg(&root)
                .args(["--format", "json"])
                .env("HOME", &root)
                .env_remove("XDG_DATA_HOME")
                .env_remove("TEAPOT_FORMAT")
                .env("NO_COLOR", "1")
                .current_dir(&root)
                .stdin(Stdio::null())
                .output()
                .expect("teapot runs");
            (code(&out), stdout(&out), stderr(&out))
        };
        let mut create = vec![
            "sessions",
            "create",
            "kept",
            "--origin",
            "http://app.example.test",
            "--domain",
            "app.example.test",
        ];
        create.extend(extra.iter().map(String::as_str));
        let (exit, out, err) = run(&create);
        assert_eq!(exit, 0, "{case}: {out}{err}");
        let config = root.join(".teapot/config.toml");
        if let Some(line) = &declared {
            let text = fs::read_to_string(&config).expect("config");
            let text = if text.contains("[sessions.kept]\n") {
                text.replacen(
                    "[sessions.kept]\n",
                    &format!("[sessions.kept]\n{line}\n"),
                    1,
                )
            } else {
                format!("{text}\n[sessions.kept]\n{line}\n")
            };
            assert!(text.contains(line.as_str()), "{case}: {text}");
            fs::write(&config, text).expect("config written");
        }
        let state = || {
            let dir = ProjectDir::new(&root);
            let conn = teapot_store::open::open_read(&dir).expect("reader");
            let rows = |sql: &str| -> Vec<String> {
                conn.prepare(sql)
                    .expect("prepare")
                    .query_map([], |r| r.get::<_, String>(0))
                    .expect("query")
                    .collect::<Result<Vec<_>, _>>()
                    .expect("rows")
            };
            (
                rows(
                    "SELECT name || state || jar || headers || csrf || origins || login_generation || updated_at FROM sessions",
                ),
                rows("SELECT name || '=' || quote(value) FROM session_secrets ORDER BY name"),
                fs::read_to_string(&config).expect("config"),
                root.join(".teapot/macros").exists(),
            )
        };
        let before = state();
        let (exit, out, err) = run(&["sessions", "capture", "kept", "--from", "1", "--replace"]);
        assert_ne!(exit, 0, "{case}: {out}{err}");
        let json = if out.trim().is_empty() { &err } else { &out };
        let v: Value = serde_json::from_str(json.trim()).expect("json");
        assert_eq!(v["error"]["reason"], "login-not-capturable", "{case}: {v}");
        let message = v["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(&format!("in a {kind}")),
            "{case}: {message}"
        );
        assert_none_in(case, &format!("{out}{err}"), &["abc123x"]);
        assert_eq!(state(), before, "{case}: something changed");
    }
    // Unrelated state: replaced.
    let (_tmp, root) = crate::flows::store_flows(&[login()]);
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .args(["--project"])
            .arg(&root)
            .args(["--format", "json"])
            .env("HOME", &root)
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        (code(&out), stdout(&out), stderr(&out))
    };
    let (exit, out, err) = run(&[
        "sessions",
        "create",
        "kept",
        "--origin",
        "http://app.example.test",
        "--domain",
        "app.example.test",
        "--cookie",
        "back=/other/zz99",
        "--header",
        "X-Back: /other/zz99",
        "--secret",
        "old=/other/zz99",
    ]);
    assert_eq!(exit, 0, "{out}{err}");
    let (exit, out, err) = run(&["sessions", "capture", "kept", "--from", "1", "--replace"]);
    assert_eq!(exit, 0, "{out}{err}");
    assert!(root.join(".teapot/macros/login-kept.toml").exists());
}

/// bn-34z43: a capture of a name that has a hand-written `[sessions.<name>]`
/// table and no row starts from that table: its probe, principal rule,
/// identity and logged-out rule stay (the capture does not replace a probe
/// or rule the person set), and its comments stay for the keys it does not
/// change. Header names the table lists, which the new session would not
/// hold, refuse the capture.
#[test]
fn a_capture_over_a_hand_written_table_keeps_its_probe_principal_and_rule() {
    let (_tmp, root) = crate::flows::store_flows(&[plain_login()]);
    let config = root.join(".teapot/config.toml");
    let table = "[sessions.kept]\nprobe = \"http://app.example.test/mine\" # mine\nprincipal = { from = \"json_pointer\", expr = \"/user\" }\nidentity = [\"alice\"]\nlogged-out = \"status:403\"\n";
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .args(["--project"])
            .arg(&root)
            .args(["--format", "json"])
            .env("HOME", &root)
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        (code(&out), stdout(&out), stderr(&out))
    };
    fs::write(&config, table).expect("config");
    let (exit, out, err) = run(&["sessions", "capture", "kept", "--from", "1"]);
    assert_eq!(exit, 0, "{out}{err}");
    // The keys, not the layout: a capture writes the section from what it
    // read, with the table it started from.
    let loaded = teapot_store::config::Config::load(&config).expect("load");
    let sessions: teapot_store::config::sessions::Sessions = loaded.section().expect("sessions");
    let kept = &sessions.named["kept"];
    assert_eq!(kept.probe.as_deref(), Some("http://app.example.test/mine"));
    assert_eq!(kept.logged_out.as_deref(), Some("status:403"));
    assert_eq!(kept.identity, ["alice"]);
    let principal = kept.principal.as_ref().expect("the principal rule");
    assert_eq!(
        format!("{principal:?}").matches("/user").count(),
        1,
        "{principal:?}"
    );
    assert_eq!(kept.login.as_deref(), Some("login-kept"));
}

/// bn-34z43: header names a hand-written table lists, which a capture of a
/// session with no row would not hold, refuse the capture: nothing is
/// written and no macro is made.
#[test]
fn a_capture_that_would_drop_listed_header_names_is_refused() {
    let (_tmp, root) = crate::flows::store_flows(&[plain_login()]);
    let config = root.join(".teapot/config.toml");
    let listed =
        "[sessions.kept]\nprobe = \"http://app.example.test/mine\"\nheaders = [\"X-Api-Key\"]\n";
    fs::write(&config, listed).expect("config");
    let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(["sessions", "capture", "kept", "--from", "1", "--project"])
        .arg(&root)
        .args(["--format", "json"])
        .env("HOME", &root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("NO_COLOR", "1")
        .current_dir(&root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs");
    let (exit, said) = (code(&out), format!("{}{}", stdout(&out), stderr(&out)));
    assert_eq!(exit, 1, "{said}");
    assert!(
        said.contains("headers") && said.contains("X-Api-Key"),
        "{said}"
    );
    assert_eq!(fs::read_to_string(&config).expect("config"), listed);
    assert!(!root.join(".teapot/macros/login-kept.toml").exists());
}

/// bn-1u63l: a login of which not all is there is refused with what to do,
/// and nothing is written.
#[test]
fn a_login_without_its_body_is_refused() {
    use teapot_core::flow::FlowState;
    let mut lost = plain_login();
    lost.state = FlowState::Interrupted;
    lost.request.body = None;
    lost.request.headers.push("content-length", "5");
    let mut unended = plain_login();
    unended.state = FlowState::Live;
    let answer = unended.response.as_mut().expect("response");
    answer.body = None;
    answer.timing.body_done = None;
    let (_tmp, root) = crate::flows::store_flows(&[lost, unended]);
    for (flow, said) in [("1", "log in again"), ("2", "when it has ended")] {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(["sessions", "capture", "alice", "--from", flow])
            .arg("--project")
            .arg(&root)
            .args(["--format", "json"])
            .env("HOME", &root)
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        let text = format!("{}{}", stdout(&out), stderr(&out));
        let at = text.find('{').unwrap_or_else(|| panic!("no JSON: {text}"));
        let value: Value = serde_json::from_str(text[at..].trim()).expect("json");
        assert_eq!(code(&out), 1, "{value:#}");
        assert_eq!(
            value["error"]["reason"], "login-not-capturable",
            "{value:#}"
        );
        let message = value["error"]["message"].as_str().expect("message");
        assert!(message.contains(said), "{message}");
        assert!(message.contains("nothing was written"), "{message}");
    }
    assert!(
        !root
            .join(".teapot/macros")
            .join("alice-login.toml")
            .exists()
    );
}
