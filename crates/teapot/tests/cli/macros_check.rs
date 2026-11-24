//! CLI tests of `macros check`. Owner: bn-211n (M4, notes/m4-layout.md).
//!
//! The built binary over a temporary project whose flows went in through the
//! real store writer (request bodies included) and whose sessions went in
//! through the store, with private HOME and XDG directories and loopback
//! only. Covered: a script-made value is reported by step and location with
//! exit 3 and the checkout sequence exits 0; a broken rule, a deleted flow,
//! a missing session or secret and a session that does not send to the
//! step's origin each fail the gate; `--flows` that do not fit the macro are
//! a usage error; nothing is sent (a listener at the macro's host is never
//! dialled, offline and through a running engine); no marker credential
//! reaches text, JSON or errors; the largest macro runs within the budgets
//! and a body past the read limit makes the check incomplete (exit 3).

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_core::session::{OriginPattern, Secret, SecretName, Session, SessionName};
use teapot_store::blob::BlobConfig;
use teapot_store::open::open_write;
use teapot_store::project::ProjectDir;
use teapot_store::queue::Sender;
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::sessions;
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};

const T0: OffsetDateTime = time::macros::datetime!(2026-11-21 10:00:00 UTC);

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// A credential value that must never be printed.
const MARKER: &str = "MARKER-credential-5c1e9a77d02b";
/// A script-made token that must never be printed either.
const MARKER_TOKEN: &str = "MARKER-nonce-3e8f0a61b9d4";

// ---- flows -------------------------------------------------------------------

/// One recorded exchange.
struct Rec {
    method: &'static str,
    target: String,
    request_headers: Vec<(&'static str, String)>,
    request_body: Vec<u8>,
    response_headers: Vec<(&'static str, String)>,
    response_body: Vec<u8>,
}

fn rec(method: &'static str, target: &str) -> Rec {
    Rec {
        method,
        target: target.to_owned(),
        request_headers: Vec::new(),
        request_body: Vec::new(),
        response_headers: Vec::new(),
        response_body: Vec::new(),
    }
}

impl Rec {
    fn req(mut self, headers: &[(&'static str, &str)], body: &str) -> Self {
        self.request_headers = headers.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
        self.request_body = body.as_bytes().to_vec();
        self
    }

    fn resp(mut self, headers: &[(&'static str, &str)], body: &[u8]) -> Self {
        self.response_headers = headers.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
        self.response_body = body.to_vec();
        self
    }
}

fn headers(pairs: &[(&'static str, String)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in pairs {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

fn flow(r: &Rec) -> Flow {
    let mut done = Timing::starting(T0);
    done.body_done = Some(T0 + time::Duration::milliseconds(40));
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
            host: "shop.test".to_owned(),
            port: 80,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(r.method.as_bytes().to_vec()),
                target: WireBytes(r.target.as_bytes().to_vec()),
                version: HttpVersion::Http11,
            }),
            headers: headers(&r.request_headers),
            body: Some(Body::complete_bytes(r.request_body.clone())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(T0),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: WireBytes(b"OK".to_vec()),
            }),
            headers: headers(&r.response_headers),
            body: Some(Body::complete_bytes(r.response_body.clone())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: done,
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn send(tx: &Sender, record: Record) {
    tx.send_blocking(record).expect("send");
}

fn put(tx: &Sender, flow: &Flow) {
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    send(
        tx,
        Record::Head(Box::new(MessageHead::from_request(
            id,
            MessageKind::Request,
            &flow.request,
        ))),
    );
    if let Some(body) = flow.request.body.as_ref() {
        let end = BodyEnd::from_body(id, MessageKind::Request, body, None, None).expect("body");
        send(tx, Record::Body(Box::new(end)));
    }
    if let Some(res) = flow.response.as_ref() {
        send(
            tx,
            Record::Head(Box::new(MessageHead::from_response(
                id,
                MessageKind::Response,
                res,
            ))),
        );
        if let Some(body) = res.body.as_ref() {
            let end =
                BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                    .expect("body");
            send(tx, Record::Body(Box::new(end)));
        }
    }
    send(
        tx,
        Record::FlowEnd(FlowEnd {
            flow: id,
            state: flow.state,
            ended_at: T0 + time::Duration::seconds(1),
            error: None,
            tunnel: None,
        }),
    );
}

/// A session to put in the project: name, origins, secrets.
struct Sess {
    name: &'static str,
    origins: &'static [&'static str],
    secrets: &'static [(&'static str, &'static str)],
}

/// The project at `<root>/p`: `flows` through the store writer, `sessions`
/// through the store, the engine lock released again.
fn build(root: &Path, recs: &[Rec], sess: &[Sess]) {
    let dir = ProjectDir::new(root.join("p"));
    let acquired = dir.acquire("test").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_millis(5),
            ..WriterConfig::default()
        },
        BlobConfig::default(),
    )
    .expect("writer");
    let tx = writer.sender();
    for r in recs {
        put(&tx, &flow(r));
    }
    drop(tx);
    let began = Instant::now();
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(began.elapsed() < GUARD, "the writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("shutdown");
    if !sess.is_empty() {
        let mut conn = open_write(&dir, &acquired.lock).expect("open");
        for s in sess {
            let name = SessionName::new(s.name).expect("name");
            let mut session = Session::new(name.clone(), T0);
            session
                .set_origins(
                    s.origins
                        .iter()
                        .map(|o| OriginPattern::parse(o).expect("origin"))
                        .collect(),
                )
                .expect("origins");
            sessions::create(&mut conn, &session).expect("create");
            for (secret, value) in s.secrets {
                sessions::set_secret(
                    &mut conn,
                    &name,
                    &SecretName::new(secret).expect("secret name"),
                    &Secret::new(*value),
                    T0,
                )
                .expect("secret");
            }
        }
    }
    drop(acquired);
}

// ---- the world ---------------------------------------------------------------

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new(recs: &[Rec], sess: &[Sess]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::create_dir(tmp.path().join("run")).expect("dir");
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        build(tmp.path(), recs, sess);
        Self { tmp }
    }

    fn project(&self) -> PathBuf {
        self.tmp.path().join("p")
    }

    fn macro_file(&self, name: &str, text: &str) {
        let dir = self.project().join(".teapot/macros");
        fs::create_dir_all(&dir).expect("macros dir");
        fs::write(dir.join(format!("{name}.toml")), text).expect("macro file");
    }

    fn run(&self, args: &[&str]) -> Output {
        let root = self.tmp.path();
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", root)
            .env("PATH", root.join("bin"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("NO_COLOR")
            .current_dir(root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// `--json`: the exit code and the envelope (stdout for exit 0 and 3,
    /// stderr otherwise), and every byte printed.
    fn json(&self, args: &[&str]) -> (i32, Value, String) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let printed = format!("{}{}", stdout(&out), stderr(&out));
        let text = if matches!(code(&out), 0 | 3) {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let line = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {text} / {}", stderr(&out)));
        (code(&out), value, printed)
    }

    fn leftovers(&self) -> Vec<String> {
        let needle = self.tmp.path().to_string_lossy().into_owned();
        let me = std::process::id().to_string();
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").expect("proc").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
                continue;
            }
            let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let line = String::from_utf8_lossy(&raw).replace('\0', " ");
            if line.contains(&needle) && !line.trim().is_empty() {
                out.push(format!("{name}: {line}"));
            }
        }
        out
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort: nothing outlives the test.
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

fn findings(value: &Value) -> &Vec<Value> {
    value["checked"]["findings"].as_array().expect("findings")
}

// ---- fixtures ------------------------------------------------------------------

const HTML: (&str, &str) = ("content-type", "text/html");
const JSON: (&str, &str) = ("content-type", "application/json");
const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

/// A page whose script makes the nonce the next request sends.
fn script_flows() -> Vec<Rec> {
    vec![
        rec("GET", "/app/order").resp(
            &[HTML],
            b"<html><script>var nonce = Math.random().toString(16)</script></html>",
        ),
        rec("POST", "/app/order")
            .req(&[FORM], "nonce=9f3a7c1e2b8d4a60&qty=1")
            .resp(&[JSON], b"{\"ok\":true}"),
    ]
}

/// The macro for [`script_flows`]: the nonce is written in the file.
const SCRIPT_MACRO: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/app/order"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://shop.test/app/order"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "nonce=9f3a7c1e2b8d4a60&qty=1" }
"#;

/// The testbed's checkout sequence (hidden CSRF and checkout token, JSON
/// basket id and next token, the CSRF rotating through a response header).
fn checkout_flows() -> Vec<Rec> {
    vec![
        rec("GET", "/app/checkout").resp(
            &[HTML, ("x-csrf-token", "c5rf-7f3a91c2d4")],
            b"<form><input type=\"hidden\" name=\"csrf_token\" value=\"c5rf-7f3a91c2d4\">\
              <input type=\"hidden\" name=\"checkout_token\" value=\"chk-A1b2C3d4e5\"></form>",
        ),
        rec("POST", "/app/api/basket")
            .req(
                &[JSON, ("x-csrf-token", "c5rf-7f3a91c2d4")],
                "{\"item\":\"teapot\",\"qty\":2,\"checkout_token\":\"chk-A1b2C3d4e5\"}",
            )
            .resp(
                &[JSON, ("x-csrf-token", "c5rf-0b9e8d7c6a")],
                b"{\"basket_id\":\"bsk-9f8e7d6c5b\",\"checkout_token\":\"chk-B9z8Y7x6w5\"}",
            ),
        rec("POST", "/app/checkout/confirm")
            .req(
                &[
                    JSON,
                    ("x-csrf-token", "c5rf-0b9e8d7c6a"),
                    ("x-checkout-token", "chk-B9z8Y7x6w5"),
                ],
                "{\"basket_id\":\"bsk-9f8e7d6c5b\"}",
            )
            .resp(&[JSON], b"{\"order_id\":2001}"),
    ]
}

/// The macro for [`checkout_flows`]: every carried value is a variable.
const CHECKOUT_MACRO: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/app/checkout"

[[steps.extract]]
name = "csrf"
from = "header"
expr = "X-CSRF-Token"

[[steps.extract]]
name = "checkout_token"
from = "css_selector"
expr = "input[name=checkout_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://shop.test/app/api/basket"
headers = [["Content-Type", "application/json"], ["X-CSRF-Token", "{{csrf}}"]]
body = { text = "{\"item\":\"teapot\",\"qty\":2,\"checkout_token\":\"{{checkout_token}}\"}" }

[[steps.extract]]
name = "basket_id"
from = "json_pointer"
expr = "/basket_id"

[[steps.extract]]
name = "checkout_token2"
from = "json_pointer"
expr = "/checkout_token"

[[steps.extract]]
name = "csrf2"
from = "header"
expr = "X-CSRF-Token"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://shop.test/app/checkout/confirm"
headers = [["Content-Type", "application/json"], ["X-CSRF-Token", "{{csrf2}}"], ["X-Checkout-Token", "{{checkout_token2}}"]]
body = { text = "{\"basket_id\":\"{{basket_id}}\"}" }
"#;

// ---- tests -----------------------------------------------------------------------

#[test]
fn a_script_made_value_is_reported_with_step_and_location_and_exits_3() {
    let world = World::new(&script_flows(), &[]);
    world.macro_file("order", SCRIPT_MACRO);
    let out = world.run(&["macros", "check", "order", "--flows", "1,2"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("unexplained"), "{text}");
    assert!(text.contains("not-found"), "{text}");
    assert!(text.contains("nonce"), "{text}");
    assert!(text.contains("<16 bytes>"), "{text}");
    assert!(!text.contains("9f3a7c1e2b8d4a60"), "{text}");
    let (exit, value, printed) = world.json(&["macros", "check", "order", "--flows", "1,2"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    assert_eq!(found.len(), 1, "{value:#}");
    assert_eq!(found[0]["step"], 2);
    assert_eq!(found[0]["kind"], "unexplained");
    assert_eq!(found[0]["location"], "form");
    assert_eq!(found[0]["name"], "nonce");
    assert_eq!(found[0]["why"], "not-found");
    assert_eq!(found[0]["size"], "<16 bytes>");
    assert_eq!(value["checked"]["ok"], false);
    assert_eq!(value["checked"]["responses_checked"], true);
    assert_eq!(value["checked"]["state_changing"][0]["step"], 2);
    assert!(!printed.contains("9f3a7c1e2b8d4a60"), "{printed}");
}

/// A value a response held only inside `Location`, sent back in a custom
/// request header the macro writes literally (bn-25pv).
const CUSTOM_HEADER_MACRO: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/app/start"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/app/next"
headers = [["X-Flow-Ticket", "tkt-4Rf8Hs2Lq9Zm6Wb1"]]
"#;

#[test]
fn a_custom_header_value_no_rule_reads_is_reported_as_a_header() {
    let flows = vec![
        rec("GET", "/app/start").resp(&[("location", "/app/next?t=tkt-4Rf8Hs2Lq9Zm6Wb1")], b""),
        rec("GET", "/app/next")
            .req(&[("X-Flow-Ticket", "tkt-4Rf8Hs2Lq9Zm6Wb1")], "")
            .resp(&[HTML], b"<p>ok</p>"),
    ];
    let world = World::new(&flows, &[]);
    world.macro_file("ticket", CUSTOM_HEADER_MACRO);
    let (exit, value, printed) = world.json(&["macros", "check", "ticket", "--flows", "1,2"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    assert_eq!(found.len(), 1, "{value:#}");
    assert_eq!(found[0]["step"], 2);
    assert_eq!(found[0]["kind"], "unexplained");
    assert_eq!(found[0]["location"], "header");
    assert_eq!(found[0]["name"], "x-flow-ticket");
    assert_eq!(found[0]["why"], "no-rule");
    assert!(!printed.contains("tkt-4Rf8Hs2Lq9Zm6Wb1"), "{printed}");
}

#[test]
fn the_checkout_sequence_exits_0() {
    let world = World::new(&checkout_flows(), &[]);
    world.macro_file("checkout", CHECKOUT_MACRO);
    let (exit, value, _) = world.json(&["macros", "check", "checkout", "--flows", "1,2,3"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["checked"]["ok"], true, "{value:#}");
    assert_eq!(value["checked"]["complete"], true);
    assert!(findings(&value).is_empty(), "{value:#}");
    // The two POSTs are listed as state-changing, and say so.
    let changing = value["checked"]["state_changing"]
        .as_array()
        .expect("array");
    assert_eq!(changing.len(), 2, "{value:#}");
    assert_eq!(changing[0]["method"], "POST");
    let out = world.run(&["macros", "check", "checkout", "--flows", "1,2,3"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("Next:"), "{}", stdout(&out));
}

#[test]
fn without_flows_the_check_fails_and_no_responses_checks_only_the_file() {
    let world = World::new(&[], &[]);
    world.macro_file("order", SCRIPT_MACRO);
    // No response looked at: not a green gate.
    let (exit, value, _) = world.json(&["macros", "check", "order"]);
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(value["checked"]["responses_checked"], false);
    assert_eq!(value["checked"]["complete"], false);
    let found = findings(&value);
    assert_eq!(found.len(), 1, "{value:#}");
    assert_eq!(found[0]["kind"], "incomplete");
    assert_eq!(found[0]["why"], "responses-not-checked");
    // bn-2u5h: what to do is in the line; `fix` is only ever a command.
    assert!(
        found[0]["detail"]
            .as_str()
            .expect("detail")
            .contains("--flows <ids>"),
        "{value:#}"
    );
    assert!(found[0]["fix"].is_null(), "{value:#}");
    // --no-responses: the file alone, exit 0 when clean.
    let (exit, value, _) = world.json(&["macros", "check", "order", "--no-responses"]);
    assert_eq!(exit, 0, "{value:#}");
    // --no-responses with --flows contradict.
    let (exit, value, _) = world.json(&[
        "macros",
        "check",
        "order",
        "--no-responses",
        "--flows",
        "1,2",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    let (_, value, _) = world.json(&["macros", "check", "order", "--no-responses"]);
    assert_eq!(value["checked"]["responses_checked"], false);
    let advice = value["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "responses-not-checked"),
        "{value:#}"
    );
    assert_eq!(
        value["checked"]["state_changing"]
            .as_array()
            .expect("a")
            .len(),
        1
    );
}

#[test]
fn a_rule_that_reads_nothing_any_more_is_broken() {
    let world = World::new(&checkout_flows(), &[]);
    let broken = CHECKOUT_MACRO.replace("/basket_id", "/gone/basket_id");
    world.macro_file("checkout", &broken);
    let (exit, value, _) = world.json(&["macros", "check", "checkout", "--flows", "1,2,3"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    assert!(
        found
            .iter()
            .any(|f| f["kind"] == "broken-rule" && f["step"] == 2 && f["name"] == "basket_id"),
        "{value:#}"
    );
}

#[test]
fn a_deleted_flow_is_reported_for_its_step_and_fails() {
    let world = World::new(&checkout_flows(), &[]);
    world.macro_file("checkout", CHECKOUT_MACRO);
    let (exit, value, _) = world.json(&["macros", "check", "checkout", "--flows", "1,2,99"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    assert!(
        found
            .iter()
            .any(|f| f["kind"] == "flow-gone" && f["step"] == 3),
        "{value:#}"
    );
    assert_eq!(value["checked"]["complete"], false);
}

#[test]
fn flows_that_do_not_fit_the_macro_are_a_usage_error() {
    let world = World::new(&checkout_flows(), &[]);
    world.macro_file("checkout", CHECKOUT_MACRO);
    // Too few.
    let (exit, value, _) = world.json(&["macros", "check", "checkout", "--flows", "1,2"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "flows-mismatch", "{value:#}");
    // Out of order: step 1 is a GET, flow 2 a POST.
    let (exit, value, _) = world.json(&["macros", "check", "checkout", "--flows", "2,1,3"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "flows-mismatch", "{value:#}");
    // Not an id.
    let (exit, value, _) = world.json(&["macros", "check", "checkout", "--flows", "1,x,3"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-flow-id", "{value:#}");
    // No such macro, a bad name.
    for name in ["nothing", "../x"] {
        let (exit, value, _) = world.json(&["macros", "check", name]);
        assert_eq!(exit, 1, "{value:#}");
    }
}

const SECRET_MACRO: &str = r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://shop.test/login"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "user=alice&password={{secret:alice.password}}" }
"#;

#[test]
fn secrets_and_session_origins_are_checked_by_name() {
    // No session at all.
    let world = World::new(&[], &[]);
    world.macro_file("login", SECRET_MACRO);
    let (exit, value, _) = world.json(&["macros", "check", "login", "--no-responses"]);
    assert_eq!(exit, 3, "{value:#}");
    assert!(
        findings(&value)
            .iter()
            .any(|f| f["kind"] == "no-such-session"),
        "{value:#}"
    );
    // The session has no such secret.
    let world = World::new(
        &[],
        &[Sess {
            name: "alice",
            origins: &["http://shop.test"],
            secrets: &[("other", MARKER)],
        }],
    );
    world.macro_file("login", SECRET_MACRO);
    let (exit, value, printed) = world.json(&["macros", "check", "login", "--no-responses"]);
    assert_eq!(exit, 3, "{value:#}");
    assert!(
        findings(&value)
            .iter()
            .any(|f| f["kind"] == "no-such-secret"),
        "{value:#}"
    );
    assert!(!printed.contains(MARKER), "{printed}");
    // The secret is there but the session sends credentials nowhere.
    let world = World::new(
        &[],
        &[Sess {
            name: "alice",
            origins: &[],
            secrets: &[("password", MARKER)],
        }],
    );
    world.macro_file("login", SECRET_MACRO);
    let (exit, value, printed) = world.json(&["macros", "check", "login", "--no-responses"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    let origin = found
        .iter()
        .find(|f| f["kind"] == "session-origin")
        .unwrap_or_else(|| panic!("{value:#}"));
    assert_eq!(origin["step"], 1);
    let fix = origin["fix"].as_str().expect("fix");
    assert!(
        fix.contains("teapot sessions set alice --add-origin http://shop.test"),
        "{fix}"
    );
    assert!(!printed.contains(MARKER), "{printed}");
    // The origin matches: nothing is wrong.
    let world = World::new(
        &[],
        &[Sess {
            name: "alice",
            origins: &["http://shop.test"],
            secrets: &[("password", MARKER)],
        }],
    );
    world.macro_file("login", SECRET_MACRO);
    let (exit, value, printed) = world.json(&["macros", "check", "login", "--no-responses"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(!printed.contains(MARKER), "{printed}");
}

#[test]
fn cookie_references_are_said_not_to_be_checked() {
    let text = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/me"
headers = [["Cookie", "sid={{session.cookie.sid}}"]]
"#;
    let world = World::new(&[], &[]);
    world.macro_file("me", text);
    let (exit, value, printed) = world.json(&["macros", "check", "me", "--no-responses"]);
    assert_eq!(exit, 0, "{value:#}");
    let advice = value["advice"].as_array().expect("advice");
    let note = advice
        .iter()
        .find(|a| a["type"] == "cookie-references-not-checked")
        .unwrap_or_else(|| panic!("{value:#}"));
    assert!(
        note["message"]
            .as_str()
            .expect("message")
            .contains("macros verify"),
        "{value:#}"
    );
    assert!(!printed.contains("sid=abc"), "{printed}");
}

#[test]
fn session_headers_are_checked_against_the_named_session() {
    let macro_text = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/me"
headers = [["Authorization", "{{session.header.Authorization}}"]]
"#;
    let world = World::new(
        &[],
        &[Sess {
            name: "alice",
            origins: &["http://other.test"],
            secrets: &[],
        }],
    );
    world.macro_file("me", macro_text);
    // Unnamed session: not checked, and said so.
    let (exit, value, _) = world.json(&["macros", "check", "me", "--no-responses"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "session-headers-unchecked"),
        "{value:#}"
    );
    // Named: the session has no such header, and does not send to the host.
    let (exit, value, _) = world.json(&[
        "macros",
        "check",
        "me",
        "--session",
        "alice",
        "--no-responses",
    ]);
    assert_eq!(exit, 3, "{value:#}");
    let kinds: Vec<&str> = findings(&value)
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"no-such-header"), "{kinds:?}");
    assert!(kinds.contains(&"session-origin"), "{kinds:?}");
}

/// A recording with a typed password (kept as a secret reference in the
/// file) and a script-made token (written in the file): neither value is
/// ever printed.
#[test]
fn no_credential_value_reaches_text_json_or_errors() {
    let recs = vec![
        rec("GET", "/login").resp(&[HTML], b"<form></form>"),
        rec("POST", "/login")
            .req(&[FORM], &format!("user=alice&password={MARKER}"))
            .resp(&[JSON], b"{}"),
        rec("POST", "/pay")
            .req(&[FORM], &format!("nonce={MARKER_TOKEN}&amount=5"))
            .resp(&[JSON], b"{}"),
    ];
    let world = World::new(
        &recs,
        &[Sess {
            name: "alice",
            origins: &["http://shop.test"],
            secrets: &[("password", MARKER)],
        }],
    );
    let file = format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/login"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://shop.test/login"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = {{ text = "user=alice&password={{{{secret:alice.password}}}}" }}

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://shop.test/pay"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = {{ text = "nonce={MARKER_TOKEN}&amount=5" }}
"#
    );
    world.macro_file("pay", &file);
    for args in [
        vec!["macros", "check", "pay", "--flows", "1,2,3"],
        vec!["macros", "check", "pay", "--flows", "1,2,3", "--json"],
        vec![
            "macros", "check", "pay", "--flows", "1,2,3", "--format", "pretty",
        ],
        // Errors: a mismatch and a flow that is gone.
        vec!["macros", "check", "pay", "--flows", "1,2"],
        vec!["macros", "check", "pay", "--flows", "1,2,77", "--json"],
    ] {
        let out = world.run(&args);
        let printed = format!("{}{}", stdout(&out), stderr(&out));
        assert!(!printed.contains(MARKER), "{args:?}: {printed}");
        assert!(!printed.contains(MARKER_TOKEN), "{args:?}: {printed}");
        assert!(!printed.contains("MARKER-"), "{args:?}: {printed}");
    }
    let (exit, value, _) = world.json(&["macros", "check", "pay", "--flows", "1,2,3"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    assert_eq!(found.len(), 1, "{value:#}");
    assert_eq!(found[0]["step"], 3);
    assert_eq!(found[0]["name"], "nonce");
}

/// Nothing is sent: a listener where the macro's host would be dialled sees
/// no connection, offline and through a running engine, and the engine
/// records no new flow.
#[test]
fn nothing_is_sent_offline_or_through_an_engine() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let recs = vec![
        rec("GET", "/app/order").resp(&[HTML], b"<html></html>"),
        rec("POST", "/app/order")
            .req(&[FORM], "nonce=9f3a7c1e2b8d4a60&qty=1")
            .resp(&[JSON], b"{}"),
    ];
    let world = World::new(&recs, &[]);
    let file = SCRIPT_MACRO.replace("shop.test", &format!("127.0.0.1:{port}"));
    world.macro_file("order", &file);
    let (exit, value, _) = world.json(&["macros", "check", "order", "--flows", "1,2"]);
    assert_eq!(exit, 3, "{value:#}");
    assert!(listener.accept().is_err(), "the check dialled the host");

    // Through a running engine.
    let (exit, started, _) = world.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(exit, 0, "{started:#}");
    let (exit, value, _) = world.json(&["macros", "check", "order", "--flows", "1,2"]);
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(findings(&value).len(), 1, "{value:#}");
    assert!(listener.accept().is_err(), "the engine dialled the host");
    let (exit, listed, _) = world.json(&["flows", "list", "--count"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert_eq!(listed["flows"]["matched"], 2, "{listed:#}");
    let (exit, stopped, _) = world.json(&["proxy", "stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    let began = Instant::now();
    while !world.leftovers().is_empty() {
        assert!(began.elapsed() < GUARD, "{:?}", world.leftovers());
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ---- bn-36pg: a value a response issued that the file writes literally ---------------

/// `recs` with every `from` replaced by its `to`, in targets, headers and
/// bodies: the same exchanges recorded another time.
fn swapped(recs: Vec<Rec>, pairs: &[(&str, &str)]) -> Vec<Rec> {
    let text = |s: &str| {
        pairs
            .iter()
            .fold(s.to_owned(), |acc, (from, to)| acc.replace(from, to))
    };
    let bytes = |b: &[u8]| text(&String::from_utf8_lossy(b)).into_bytes();
    recs.into_iter()
        .map(|r| Rec {
            method: r.method,
            target: text(&r.target),
            request_headers: r
                .request_headers
                .iter()
                .map(|(n, v)| (*n, text(v)))
                .collect(),
            request_body: bytes(&r.request_body),
            response_headers: r
                .response_headers
                .iter()
                .map(|(n, v)| (*n, text(v)))
                .collect(),
            response_body: bytes(&r.response_body),
        })
        .collect()
}

/// The checkout flows with the basket id the marker, recorded twice (flows
/// 1 to 3, then 4 to 6); the second recording's basket id is `second`.
fn two_checkouts(second: &str) -> Vec<Rec> {
    let mut recs = swapped(checkout_flows(), &[("bsk-9f8e7d6c5b", MARKER_TOKEN)]);
    recs.extend(swapped(checkout_flows(), &[("bsk-9f8e7d6c5b", second)]));
    recs
}

/// [`CHECKOUT_MACRO`] with the basket rule removed and the marker (the old
/// basket id) written literally in the confirm.
fn stale_checkout_macro() -> String {
    let rule = "[[steps.extract]]\nname = \"basket_id\"\nfrom = \"json_pointer\"\nexpr = \"/basket_id\"\n\n";
    assert!(CHECKOUT_MACRO.contains(rule));
    CHECKOUT_MACRO
        .replace(rule, "")
        .replace("{{basket_id}}", MARKER_TOKEN)
}

#[test]
fn a_value_a_response_issued_and_the_file_writes_literally_is_stale_and_exits_3() {
    let world = World::new(&two_checkouts("bsk-1a2b3c4d5e"), &[]);
    world.macro_file("stale", &stale_checkout_macro());
    let (exit, value, printed) = world.json(&["macros", "check", "stale", "--flows", "1,2,3"]);
    assert_eq!(exit, 3, "{value:#}");
    let found = findings(&value);
    assert_eq!(found.len(), 1, "{value:#}");
    let f = &found[0];
    assert_eq!(f["kind"], "stale-literal", "{value:#}");
    assert_eq!(f["step"], 3);
    assert_eq!(f["location"], "json");
    assert_eq!(f["name"], "$.basket_id");
    assert_eq!(f["size"], format!("<{} bytes>", MARKER_TOKEN.len()));
    // The rule that would read it: its kind and the step whose response.
    assert_eq!(f["rule_kind"], "json_pointer");
    assert_eq!(f["rule_step"], 2);
    assert_eq!(f["why"], Value::Null);
    let fix = "teapot macros create stale --from 1,2,3 --dry-run";
    // (The CLI adds `--project` to every printed command.)
    assert!(
        f["fix"].as_str().is_some_and(|c| c.starts_with(fix)),
        "{value:#}"
    );
    assert_eq!(value["checked"]["ok"], false);
    // The result's default action is the command that shows the rule.
    let next = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "next"))
        .and_then(|a| a["message"].as_str())
        .unwrap_or_default();
    assert!(next.starts_with(fix), "{value:#}");
    // The value is nowhere: not in the JSON, the text, or the errors.
    assert!(!printed.contains(MARKER_TOKEN), "{printed}");
    let out = world.run(&["macros", "check", "stale", "--flows", "1,2,3"]);
    assert_eq!(code(&out), 3);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("stale-literal"), "{text}");
    assert!(!text.contains(MARKER_TOKEN), "{text}");
    // The printed fix runs and shows the rule it would write; nothing is written.
    let created = world.run(&["macros", "create", "stale", "--from", "1,2,3", "--dry-run"]);
    assert_eq!(code(&created), 0, "{}", stderr(&created));
    assert!(
        stdout(&created).contains("basket_id"),
        "{}",
        stdout(&created)
    );
}

#[test]
fn the_recorded_checkout_with_a_second_recording_still_exits_0() {
    let mut recs = checkout_flows();
    recs.extend(checkout_flows());
    let world = World::new(&recs, &[]);
    world.macro_file("checkout", CHECKOUT_MACRO);
    let (exit, value, _) = world.json(&[
        "macros", "check", "checkout", "--flows", "1,2,3", "--again", "4,5,6",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(findings(&value).is_empty(), "{value:#}");
}

#[test]
fn a_value_that_is_the_same_in_two_recordings_is_a_constant_and_not_flagged() {
    // The same basket id in both recordings: the server sends it every time.
    let world = World::new(&two_checkouts(MARKER_TOKEN), &[]);
    world.macro_file("stale", &stale_checkout_macro());
    let (exit, value, printed) = world.json(&[
        "macros", "check", "stale", "--flows", "1,2,3", "--again", "4,5,6",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(findings(&value).is_empty(), "{value:#}");
    assert!(!printed.contains(MARKER_TOKEN), "{printed}");
    // With one recording alone nothing tells it from a stale value.
    let (exit, value, _) = world.json(&["macros", "check", "stale", "--flows", "1,2,3"]);
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(findings(&value)[0]["kind"], "stale-literal");
    // A value that changed between the recordings is stale.
    let world = World::new(&two_checkouts("bsk-1a2b3c4d5e"), &[]);
    world.macro_file("stale", &stale_checkout_macro());
    let (exit, value, _) = world.json(&[
        "macros", "check", "stale", "--flows", "1,2,3", "--again", "4,5,6",
    ]);
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(findings(&value)[0]["kind"], "stale-literal");
}

#[test]
fn again_needs_flows_and_one_flow_per_step() {
    let world = World::new(&two_checkouts("bsk-1a2b3c4d5e"), &[]);
    world.macro_file("stale", &stale_checkout_macro());
    for args in [
        &["macros", "check", "stale", "--again", "4,5,6"][..],
        &[
            "macros", "check", "stale", "--flows", "1,2,3", "--again", "4,5",
        ][..],
    ] {
        let out = world.run(args);
        assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
        assert!(stderr(&out).contains("flows-mismatch"), "{}", stderr(&out));
        assert!(stderr(&out).contains("--again"), "{}", stderr(&out));
    }
}

#[test]
fn a_value_the_file_takes_from_its_session_is_not_stale() {
    let recs = vec![
        rec("GET", "/start").resp(&[("set-cookie", "sid=sess-0001-aXbYcZ9q; Path=/")], b"ok"),
        rec("GET", "/me").req(&[("cookie", "sid=sess-0001-aXbYcZ9q")], ""),
    ];
    let text = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/start"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://shop.test/me"
headers = [["Cookie", "sid={{session.cookie.sid}}"]]
"#;
    let world = World::new(&recs, &[]);
    world.macro_file("me", text);
    let (exit, value, printed) = world.json(&["macros", "check", "me", "--flows", "1,2"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(findings(&value).is_empty(), "{value:#}");
    assert!(!printed.contains("sess-0001-aXbYcZ9q"), "{printed}");
}

/// A macro with the most steps and 1 MiB responses.
fn big_macro(steps: usize) -> String {
    let each = (0..steps).map(|i| {
        format!(
            "\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://shop.test/p{i}\"\n"
        )
    });
    format!("format = 1\n{}", each.collect::<String>())
}

#[test]
fn the_largest_macro_finishes_within_the_budgets_and_a_cut_body_is_incomplete() {
    // 32 steps of 1 MiB is exactly the call's body budget (bn-2pgl: 32 MiB
    // in all; `macros_verify.rs` tests what happens past it).
    let steps = teapot_api::commands::macros_check::BODY_BUDGET / teapot_core::correlate::MAX_BODY;
    let page = format!(
        "<html><body>{}</body></html>",
        "<p class=\"a1\">lorem ipsum dolor sit amet</p>".repeat(24_000)
    );
    let body = &page.as_bytes()[..teapot_core::correlate::MAX_BODY];
    let recs: Vec<Rec> = (0..steps)
        .map(|i| rec("GET", &format!("/p{i}")).resp(&[HTML], body))
        .collect();
    let world = World::new(&recs, &[]);
    world.macro_file("big", &big_macro(steps));
    let ids: Vec<String> = (1..=steps).map(|i| i.to_string()).collect();
    let flows = ids.join(",");
    let (exit, value, _) = world.json(&["macros", "check", "big", "--flows", &flows]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["checked"]["complete"], true);

    // One body past the read limit: the check is incomplete and fails.
    let mut over = body.to_vec();
    over.extend_from_slice(b"<p>past the limit</p>");
    let recs = vec![rec("GET", "/p0").resp(&[HTML], &over)];
    let world = World::new(&recs, &[]);
    world.macro_file("big", &big_macro(1));
    let (exit, value, _) = world.json(&["macros", "check", "big", "--flows", "1"]);
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(value["checked"]["complete"], false, "{value:#}");
    assert!(
        findings(&value).iter().any(|f| f["kind"] == "incomplete"),
        "{value:#}"
    );
}
