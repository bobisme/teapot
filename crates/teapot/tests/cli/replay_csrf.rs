//! CLI tests of the CSRF refresh of `flows replay` without a named session
//! (bn-1vrq, plan 4).
//!
//! Against the bundled testbed on loopback. Its checkout page hands out a
//! fresh single-use `csrf_token` (a listed name) and `checkout_token` (not
//! a listed name) on every render, and its login page a fresh
//! `csrf_token` beside a constant `next`. A recorded POST carries tokens
//! that are used up, so a plain replay is refused (`403`); with the fix the
//! replay fetches the recorded page again, takes the values that changed
//! and succeeds. `--no-refresh` sends the tokens as recorded. Requests the
//! peer read are counted from this test's own testbed recorder. Each test
//! starts its own engine in a private project.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use serde_json::Value;
use teapot_core::flow::FlowId;
use teapot_store::project::ProjectDir;
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::bounded_within;

const GUARD: Duration = Duration::from_secs(30);
pub const FORM: &str = "Content-Type: application/x-www-form-urlencoded";

pub fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// alice's `sid`, logged in out of band.
fn log_in(at: SocketAddr) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let token = value_of(&form, "csrf_token");
    let body = format!("username=alice&password=alice-pass-1&csrf_token={token}&next=%2Fapp%2F");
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
    line["set-cookie: sid=".len()..]
        .split(';')
        .next()
        .expect("value")
        .trim()
        .to_owned()
}

/// The `value` of the hidden input `name` in `page`.
pub fn value_of(page: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = page.find(&marker).expect("the field") + marker.len();
    page[start..start + page[start..].find('"').expect("quote")].to_owned()
}

pub struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    ceiling: u64,
    /// Ports of 127.0.0.1 the pass lists beside the testbed's (bn-3nsj: a
    /// test's own peer).
    ports: Vec<u16>,
}

impl World {
    pub(crate) fn new() -> Self {
        Self::with_ceiling(1000)
    }

    /// A world whose pass allows `ceiling` requests in all.
    pub(crate) fn with_ceiling(ceiling: u64) -> Self {
        Self::with_ports(ceiling, &[])
    }

    /// [`Self::with_ceiling`], the pass listing `ports` of 127.0.0.1 too.
    pub(crate) fn with_ports(ceiling: u64, ports: &[u16]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let w = Self {
            tmp,
            testbed,
            ceiling,
            ports: ports.to_vec(),
        };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass();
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
        let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub(crate) fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.testbed.http_addr()
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr())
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
            "format = 1\nid = \"teapot-replay-csrf-cli\"\nname = \"teapot replay csrf cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1vrq\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = {}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            std::iter::once(self.addr().port())
                .chain(self.ports.iter().copied())
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            self.ceiling,
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs")
    }

    /// With `--json`: the exit code and the envelope.
    pub(crate) fn json(&self, args: &[&str]) -> (i32, Value) {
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

    /// `requests send` with no session and no refresh (bn-3nsj: the
    /// recording is exactly what the test wrote): the new flow's id and
    /// status.
    pub(crate) fn record(&self, method: &str, path: &str, extra: &[&str]) -> (u64, u64) {
        let url = self.url(path);
        let mut args = vec![
            "requests",
            "send",
            method,
            url.as_str(),
            "--session",
            "none",
            "--no-refresh",
        ];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        (
            value["sent"]["flow"].as_u64().expect("a flow"),
            value["sent"]["status"].as_u64().expect("a status"),
        )
    }

    pub(crate) fn reader(&self) -> FlowReader {
        FlowReader::open(&ProjectDir::new(self.project())).expect("reader")
    }

    /// A message body of a stored flow, as text.
    pub(crate) fn body(&self, id: u64, kind: MessageKind) -> String {
        let read = self
            .reader()
            .read_body(FlowId(id), kind, BodyRead::default())
            .expect("read")
            .expect("a body");
        String::from_utf8_lossy(&read.bytes).into_owned()
    }

    /// Requests the testbed read whose line starts with `prefix`.
    pub(crate) fn seen(&self, prefix: &str) -> usize {
        self.testbed
            .recorder()
            .connections()
            .iter()
            .flat_map(|c| c.targets.iter())
            .filter(|t| t.starts_with(prefix))
            .count()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// Records the checkout page and the basket POST built from it (both
/// tokens fresh, so the POST is accepted), as alice with her cookie.
/// `(page flow, post flow, cookie header)`.
fn record_checkout(w: &World) -> (u64, u64, String) {
    record_checkout_at(w, "/app/checkout")
}

/// [`record_checkout`] with the page fetched at `path` (a query allowed).
fn record_checkout_at(w: &World, path: &str) -> (u64, u64, String) {
    let cookie = format!("Cookie: sid={}", log_in(w.addr()));
    let (page, status) = w.record("GET", path, &["--header", &cookie]);
    assert_eq!(status, 200);
    let html = w.body(page, MessageKind::Response);
    let body = format!(
        "csrf_token={}&checkout_token={}&item=teapot&qty=1",
        value_of(&html, "csrf_token"),
        value_of(&html, "checkout_token")
    );
    let (post, status) = w.record(
        "POST",
        "/app/api/basket",
        &["--header", &cookie, "--header", FORM, "--body", &body],
    );
    assert_eq!(status, 200, "the recorded POST was accepted");
    (page, post, cookie)
}

/// Acceptance: a replay with no session refreshes both tokens from the
/// page the recorded response came from, says so, and is accepted. The
/// field `checkout_token` is on no name list: it is found by changing.
#[test]
fn a_replay_without_a_session_refreshes_the_tokens_of_its_history() {
    let w = World::new();
    let (page, post, _) = record_checkout(&w);
    let pages_before = w.seen("GET /app/checkout");
    let (exit, value) = w.json(&["flows", "replay", &post.to_string(), "--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    let value = value["flow"].clone();
    assert_eq!(value["status"], 200, "{value:#}");
    let csrf = &value["csrf"];
    let edits: Vec<(&str, &str, &str)> = csrf["refreshed"]
        .as_array()
        .expect("refreshed")
        .iter()
        .map(|e| {
            (
                e["name"].as_str().expect("name"),
                e["location"].as_str().expect("location"),
                e["recognised"].as_str().expect("recognised"),
            )
        })
        .collect();
    assert_eq!(
        edits,
        [
            ("csrf_token", "form", "name"),
            ("checkout_token", "form", "changed")
        ],
        "{value:#}"
    );
    assert_eq!(csrf["source_flow"], page, "{value:#}");
    assert_eq!(
        csrf["source_origin"],
        format!("http://{}", w.addr()),
        "{value:#}"
    );
    let text = value["text"].as_str().expect("text");
    assert!(
        text.contains("csrf  refreshed csrf_token (form), checkout_token (form) from http://"),
        "{text}"
    );
    assert!(!text.contains("csrf-00"), "never a value: {text}");
    // One more request, an originated send linked to the replay.
    assert_eq!(w.seen("GET /app/checkout") - pages_before, 1);
    let fetched = csrf["fetched"].as_u64().expect("the source flow");
    let reader = w.reader();
    let source = reader.get(FlowId(fetched)).expect("read").expect("flow");
    assert_eq!(source.parent, Some(FlowId(post)));
    assert!(
        source.annotations.tags.iter().any(|t| t == "csrf-source"),
        "{:?}",
        source.annotations.tags
    );
    let new = FlowId(value["id"].as_u64().expect("the new flow"));
    let replayed = reader.get(new).expect("read").expect("flow");
    assert_eq!(replayed.parent, Some(FlowId(post)));
    for tag in ["csrf:form:csrf_token", "csrf:form:checkout_token"] {
        assert!(
            replayed.annotations.tags.iter().any(|t| t == tag),
            "{tag}: {:?}",
            replayed.annotations.tags
        );
    }
    // The tokens changed, the other fields did not.
    let sent = w.body(new.0, MessageKind::Request);
    let before = w.body(post, MessageKind::Request);
    assert_ne!(sent, before);
    assert!(sent.ends_with("&item=teapot&qty=1"), "{sent}");
}

/// bn-1tfk: the refresh looks through the newest 200 recorded `GET` pages
/// of the destination. teapot's own scan and fuzz flows are `GET` pages of
/// the same destination; when they were dropped after that read, a history
/// a large scan had filled hid the page the tokens came from. Now they are
/// left out before the limit: the replay still refreshes from its page.
#[test]
fn a_refresh_still_finds_its_page_after_a_large_scan() {
    let w = World::new();
    let (source, post, _) = record_checkout(&w);
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let listener = w.addr().port();
    // More HTML pages from the same destination than the refresh reads,
    // all newer than the recorded page.
    let flows: Vec<_> = (0..201)
        .map(|i| {
            let mut s = crate::flows::spec(&format!("/app/g{i}"));
            s.host = "127.0.0.1";
            s.content_type = b"text/html";
            s.body = b"<html><body>no form</body></html>".to_vec();
            let mut flow = crate::flows::flow(s);
            flow.origin = teapot_core::flow::Origin::Scan;
            flow.destination = Some(teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "127.0.0.1".to_owned(),
                port: listener,
            });
            flow
        })
        .collect();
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
    let (exit, value) = w.json(&["flows", "replay", &post.to_string(), "--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["flow"]["status"], 200, "{value:#}");
    assert_eq!(value["flow"]["csrf"]["source_flow"], source, "{value:#}");
}

/// Acceptance: `--no-refresh` sends the recorded tokens, which the site
/// has used up, and fetches nothing.
#[test]
fn no_refresh_sends_the_recorded_tokens() {
    let w = World::new();
    let (_, post, _) = record_checkout(&w);
    let pages_before = w.seen("GET /app/checkout");
    let (exit, value) = w.json(&[
        "flows",
        "replay",
        &post.to_string(),
        "--session",
        "none",
        "--no-refresh",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let value = value["flow"].clone();
    assert_eq!(value["status"], 403, "the token is used up: {value:#}");
    assert!(value["csrf"].is_null(), "{value:#}");
    assert_eq!(w.seen("GET /app/checkout"), pages_before, "nothing fetched");
    let text = value["text"].as_str().expect("text");
    assert!(!text.contains("csrf  "), "{text}");
}

/// The login form has a constant hidden `next` beside the rotating
/// `csrf_token`; with no cookie at all the replay of the login POST is
/// refreshed, and only the token is replaced. (The control that looks like
/// a token but does not change is the testbed's `form_build`:
/// `m6_5_csrf_refresh`.)
#[test]
fn a_replay_with_no_cookie_replaces_only_the_token() {
    let w = World::new();
    let (page, status) = w.record("GET", "/app/login?next=%2Fapp%2Faccount", &[]);
    assert_eq!(status, 200);
    let html = w.body(page, MessageKind::Response);
    let body = format!(
        "username=alice&password=alice-pass-1&csrf_token={}&next=%2Fapp%2Faccount",
        value_of(&html, "csrf_token")
    );
    let (post, status) = w.record(
        "POST",
        "/app/login",
        &["--header", FORM, "--body", &body, "--follow", "0"],
    );
    assert_eq!(status, 302);
    let (exit, value) = w.json(&["flows", "replay", &post.to_string(), "--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    let value = value["flow"].clone();
    assert_eq!(value["status"], 302, "{value:#}");
    let names: Vec<&str> = value["csrf"]["refreshed"]
        .as_array()
        .expect("refreshed")
        .iter()
        .map(|e| e["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["csrf_token"], "{value:#}");
    let sent = w.body(value["id"].as_u64().expect("flow"), MessageKind::Request);
    assert!(sent.contains("&next=%2Fapp%2Faccount"), "{sent}");
}

/// A replay whose `Host` names another origin than the page it would be
/// refreshed from gets no refresh: no request is made to the page, and the
/// cookie of the replay is sent nowhere new. The result says
/// `origin-mismatch` with the history flow's number.
#[test]
fn a_differing_host_is_another_origin_and_nothing_is_fetched() {
    let w = World::new();
    let (page, post, cookie) = record_checkout(&w);
    // Scope names both origins, so the replay itself is allowed.
    let (exit, scoped) = w.json(&["scope", "add", "other.example"]);
    assert_eq!(exit, 0, "{scoped:#}");
    let pages_before = w.seen("GET /app/checkout");
    let (exit, value) = w.json(&[
        "flows",
        "replay",
        &post.to_string(),
        "--session",
        "none",
        "--header",
        "Host: other.example",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let value = value["flow"].clone();
    assert_eq!(w.seen("GET /app/checkout"), pages_before, "nothing fetched");
    assert_eq!(value["csrf"]["note"], "origin-mismatch", "{value:#}");
    assert_eq!(value["csrf"]["source_flow"], page);
    assert_eq!(value["csrf"]["refreshed"], serde_json::json!([]));
    assert!(value["csrf"]["fetched"].is_null(), "{value:#}");
    let text = value["text"].as_str().expect("text");
    assert!(text.contains("csrf  origin-mismatch"), "{text}");
    assert!(!text.contains(&cookie["Cookie: sid=".len()..]), "{text}");
    // The replay itself still went, with the tokens as recorded.
    assert_eq!(
        w.body(value["id"].as_u64().expect("flow"), MessageKind::Request),
        w.body(post, MessageKind::Request)
    );
}

/// A dry run says the refresh would happen (no request is made), and the
/// `Next` command it prints keeps the operator's `--no-refresh`.
#[test]
fn dry_run_says_it_would_refresh_and_next_keeps_no_refresh() {
    let w = World::new();
    let (page, post, _) = record_checkout(&w);
    let pages_before = w.seen("GET /app/checkout");
    let id = post.to_string();
    let (exit, value) = w.json(&["flows", "replay", &id, "--session", "none", "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    assert_eq!(flow["csrf"]["note"], "would-refresh", "{value:#}");
    assert_eq!(flow["csrf"]["source_flow"], page);
    let text = flow["text"].as_str().expect("text");
    assert!(
        text.contains("csrf  would refresh tokens from http://"),
        "{text}"
    );
    assert_eq!(
        w.seen("GET /app/checkout"),
        pages_before,
        "a dry run sends nothing"
    );
    let next = |value: &Value| {
        value["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["type"] == "next")
            .and_then(|a| a["command"].as_str())
            .expect("a next command")
            .to_owned()
    };
    assert!(!next(&value).contains("--no-refresh"), "{}", next(&value));
    let (exit, value) = w.json(&[
        "flows",
        "replay",
        &id,
        "--session",
        "none",
        "--dry-run",
        "--no-refresh",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(next(&value).contains("--no-refresh"), "{}", next(&value));
    assert!(value["flow"]["csrf"].is_null(), "opted out: {value:#}");
    assert_eq!(w.seen("GET /app/checkout"), pages_before);
}

/// The source page's query holds a secret: the result names the page
/// without it, in JSON and in text.
#[test]
fn a_secret_in_the_source_query_is_never_reported() {
    const SECRET: &str = "sk-live-9f8e7d6c5b4a";
    let w = World::new();
    // A generic name carrying a token-shaped value, besides the sensitive ones.
    let path = format!(
        "/app/checkout?access_token={SECRET}&csrf_token=csrf-q-12345678&state=chk-q-0001&view=1"
    );
    let (page, post, _) = record_checkout_at(&w, &path);
    let (exit, value) = w.json(&["flows", "replay", &post.to_string(), "--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    assert_eq!(flow["csrf"]["source_flow"], page, "{value:#}");
    assert_eq!(
        flow["csrf"]["source_origin"],
        format!("http://{}", w.addr()),
        "{value:#}"
    );
    let all = format!("{value}{}", flow["text"].as_str().expect("text"));
    assert!(!all.contains(SECRET), "{all}");
    assert!(!all.contains("csrf-q-12345678"), "{all}");
    assert!(!all.contains("chk-q-0001"), "{all}");
    // The dry run's line is redacted the same way.
    let (_, dry) = w.json(&[
        "flows",
        "replay",
        &post.to_string(),
        "--session",
        "none",
        "--dry-run",
    ]);
    assert!(!dry.to_string().contains(SECRET), "{dry:#}");
    assert!(!dry.to_string().contains("chk-q-0001"), "{dry:#}");
}

/// The refresh GET and the replay are reserved together: with one unit left
/// the replay needs two, so nothing is sent (no source request, no replay);
/// with two left, exactly two are spent.
#[test]
fn the_source_request_and_the_replay_are_reserved_together() {
    // Recording takes two units (the page, the POST).
    let w = World::with_ceiling(3);
    let (_, post, _) = record_checkout(&w);
    let id = post.to_string();
    let (exit, dry) = w.json(&["flows", "replay", &id, "--session", "none", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(dry["flow"]["plan"]["units_needed"], 2, "{dry:#}");
    let pages = w.seen("GET /app/checkout");
    let posts = w.seen("POST /app/api/basket");
    let (exit, value) = w.json(&["flows", "replay", &id, "--session", "none"]);
    assert_eq!(exit, 4, "refused for want of units: {value:#}");
    assert_eq!(w.seen("GET /app/checkout"), pages, "no source request");
    assert_eq!(w.seen("POST /app/api/basket"), posts, "no replay");
    // One unit is enough for the replay as it was recorded.
    let (exit, value) = w.json(&["flows", "replay", &id, "--session", "none", "--no-refresh"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(w.seen("POST /app/api/basket"), posts + 1);
}

#[test]
fn success_spends_exactly_the_replay_and_its_source_request() {
    let w = World::with_ceiling(4);
    let (_, post, _) = record_checkout(&w);
    let id = post.to_string();
    let (exit, value) = w.json(&["flows", "replay", &id, "--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["flow"]["status"], 200, "{value:#}");
    // Four units, four requests sent: nothing is left for a fifth.
    let pages = w.seen("GET /app/checkout");
    let (exit, value) = w.json(&["flows", "replay", &id, "--session", "none", "--no-refresh"]);
    assert_eq!(exit, 4, "the ceiling is spent: {value:#}");
    assert_eq!(w.seen("GET /app/checkout"), pages);
}

/// The source request never goes out for a replay that scope refuses: with
/// scope narrowed to the page's path, the replay's own path is out, and the
/// peer sees nothing at all.
#[test]
fn an_out_of_scope_replay_sends_no_source_request() {
    let w = World::new();
    let (_, post, _) = record_checkout(&w);
    let (exit, value) = w.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1", "--path", "/app/checkout"]);
    assert_eq!(exit, 0, "{value:#}");
    let (pages, posts) = (w.seen("GET /app/checkout"), w.seen("POST /app/api/basket"));
    let (exit, value) = w.json(&["flows", "replay", &post.to_string(), "--session", "none"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    assert_eq!(w.seen("GET /app/checkout"), pages, "no source request");
    assert_eq!(w.seen("POST /app/api/basket"), posts, "no replay");
}

/// The reservation covers the source request and the first send only; a
/// redirect hop draws its unit as it does without a refresh.
#[test]
fn a_refreshed_replay_can_follow_a_redirect() {
    // Recording takes two units; the replay needs the source, itself, and
    // one hop.
    let w = World::with_ceiling(5);
    let (page, status) = w.record("GET", "/app/login?next=%2Fapp%2Faccount", &[]);
    assert_eq!(status, 200);
    let html = w.body(page, MessageKind::Response);
    let body = format!(
        "username=alice&password=alice-pass-1&csrf_token={}&next=%2Fapp%2Faccount",
        value_of(&html, "csrf_token")
    );
    let (post, status) = w.record("POST", "/app/login", &["--header", FORM, "--body", &body]);
    assert_eq!(status, 302);
    let (exit, value) = w.json(&[
        "flows",
        "replay",
        &post.to_string(),
        "--session",
        "none",
        "--follow",
        "1",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let flows = value["flow"]["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 2, "the redirect was followed: {value:#}");
    assert_eq!(flows[1]["kind"], "redirect", "{value:#}");
    assert!(flows[1]["status"].is_u64(), "{value:#}");
    assert_eq!(value["flow"]["csrf"]["refreshed"][0]["name"], "csrf_token");
}
