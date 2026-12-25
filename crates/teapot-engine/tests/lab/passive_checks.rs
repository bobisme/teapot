//! Lab tests of the passive runner (`teapot_engine::checks::passive`).
//!
//! No byte at any peer from a passive `t.http.send`, out-of-scope and scan
//! flows get no call, an untrusted project check never runs, an
//! instruction or time limit does not stop the next flow, capture's writer
//! steps are the same with five checks burning their budgets, and the
//! watermark survives a kill -9 with no flow skipped and none reported
//! twice. Owner: bn-hga0 (M5, notes/m5-layout.md).
//!
//! Each test runs a real engine (`engine::run`) on its own threads with
//! user scripts from a private XDG config directory (user scripts need no
//! trust), traffic through the proxy to the testbed on loopback, and
//! commands over the real control socket. A real-runtime test like
//! `lua_cmd.rs`: the only waits are hang guards (rule 11).

use std::io::{BufRead as _, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use std::sync::atomic::AtomicBool;
use teapot_api::registry::{ClientKind, CollectItems, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::{Destination, FlowId, Origin, Scheme};

use teapot_engine::checks::passive::{
    CheckCounters, PassiveStatus, ReplayReport, ReplayRequest, replay,
};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::replay::{Message, Send};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::{Line, LineReader};
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
pub const GUARD: Duration = Duration::from_secs(90);

pub struct Running {
    pub started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

/// Appended to the `[checks]` keys of a test whose checks fail on EVERY flow
/// on purpose (budgets, refused sends): it puts the health quarantine
/// (bn-gmw9, `[lua] disable-after-failures`, default 20) out of reach, so
/// each failing check is still called on every flow. The quarantine itself
/// is tested by `a_check_that_fails_every_flow_is_quarantined_...`.
const NO_QUARANTINE: &str = "\n[lua]\ndisable-after-failures = 1000000\n";

/// Writes the project, its config and the user scripts under `root`.
pub fn layout(root: &Path, checks: &str, scripts: &[(&str, &str)]) -> PathBuf {
    let project = root.join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(root.join("run")).expect("run dir");
    let dir = root.join("config/teapot/scripts");
    std::fs::create_dir_all(&dir).expect("scripts dir");
    for (name, text) in scripts {
        std::fs::write(dir.join(format!("{name}.lua")), text).expect("script");
    }
    std::fs::write(
        project.join(".teapot/config.toml"),
        format!("[proxy]\nport = 0\nworkers = 2\n\n[checks]\n{checks}"),
    )
    .expect("config");
    project
}

pub fn options(root: &Path, project: &Path) -> EngineOptions {
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", root.join("run"))
        .with("XDG_DATA_HOME", root.join("data"))
        .with("XDG_STATE_HOME", root.join("state"))
        .with("XDG_CONFIG_HOME", root.join("config"));
    let mut options = EngineOptions::new(ProjectDir::new(project), env);
    options.handle_signals = false;
    options.log = None;
    options
}

impl Running {
    pub fn start(root: &Path, project: &Path) -> Self {
        let opts = options(root, project);
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(opts, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        Self { started, thread }
    }

    pub fn ok(&self, command: &str, args: &Value) -> Value {
        ok(&self.started, command, args)
    }

    /// The codes of the advice `command` gives.
    pub fn advice(&self, command: &str, args: &Value) -> Vec<String> {
        reply(&self.started, command, args).1
    }

    pub fn passive(&self) -> PassiveStatus {
        self.started.engine.passive.status()
    }

    pub fn counters(&self, check: &str) -> CheckCounters {
        self.passive()
            .checks
            .get(check)
            .cloned()
            .unwrap_or_default()
    }

    /// Waits until `n` flows are stored and the runner has decided every
    /// one of them.
    pub fn settle(&self, n: u64) -> PassiveStatus {
        let deadline = Instant::now() + GUARD;
        loop {
            let s = self.passive();
            if s.newest >= n && s.decided >= s.newest && s.watermark >= s.newest {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "the runner never caught up: {s:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

pub fn ok(started: &Started, command: &str, args: &Value) -> Value {
    reply(started, command, args).0
}

/// The reply's value and the codes of its advice.
fn reply(started: &Started, command: &str, args: &Value) -> (Value, Vec<String>) {
    let mut conn = Connection::connect(
        &started.control_socket,
        &Hello::new(ClientKind::Cli, None),
        &ClientConfig::default(),
    )
    .expect("control socket");
    let reply = conn
        .call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
        .unwrap_or_else(|e| panic!("{command}: {e:?}"));
    let codes = reply.advice.iter().map(|a| a.kind.to_string()).collect();
    (reply.value, codes)
}

/// One GET through the proxy to `host` (an authority naming `origin`'s
/// port); the status code.
pub fn get(listener: SocketAddr, host: &str, path: &str) -> u16 {
    let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
    write!(
        stream,
        "GET http://{host}{path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let head = String::from_utf8_lossy(&reply);
    head.get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not a response: {head}"))
}

/// One request sent by teapot itself as origin `scan` (what a scan job's
/// sends record), through the engine's replay client.
fn send_as_scan(started: &Started, origin: SocketAddr, path: &str) {
    send_as_scan_from(started, origin, path, None);
}

/// [`send_as_scan`] with `parent` as the send's parent flow: what a scan
/// job's sends record (the base flow the payload was written into).
fn send_as_scan_from(started: &Started, origin: SocketAddr, path: &str, parent: Option<FlowId>) {
    send_as_scan_tagged(started, origin, path, parent, &[]);
}

/// [`send_as_scan_from`] with `tags` on the recorded flow: a job retry as
/// `sessions::sender` records it (`retry:challenge-backend`,
/// `retry:clearance`, `retry:outcome-unknown`), parented to the attempt it
/// repeats.
fn send_as_scan_tagged(
    started: &Started,
    origin: SocketAddr,
    path: &str,
    parent: Option<FlowId>,
    tags: &[&str],
) {
    let tags: Vec<String> = tags.iter().map(|t| (*t).to_owned()).collect();
    let engine = std::sync::Arc::clone(&started.engine);
    let path = path.to_owned();
    let (tx, rx) = mpsc::channel();
    started
        .engine
        .tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let raw = format!("GET {path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n");
            let mut send = Send::replay(
                Message::Raw(raw.into_bytes()),
                Destination {
                    scheme: Scheme::Http,
                    host: origin.ip().to_string(),
                    port: origin.port(),
                },
                parent,
            );
            send.origin = Origin::Scan;
            send.tags = tags;
            let _ = tx.send(engine.replay.send(&cx, &send).await.is_ok());
        })
        .expect("spawn");
    assert!(rx.recv_timeout(GUARD).expect("sent"), "the scan send");
}

/// The ids of the flows in the store, oldest first.
fn flow_ids(project: &Path) -> Vec<u64> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    let mut stmt = conn
        .prepare("SELECT id FROM flows ORDER BY id")
        .expect("prepare");
    stmt.query_map([], |r| r.get::<_, i64>(0))
        .expect("query")
        .map(|r| u64::try_from(r.expect("row")).expect("id"))
        .collect()
}

/// Flows in the store, with their origins.
fn origins(project: &Path) -> Vec<String> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    let mut stmt = conn
        .prepare("SELECT origin FROM flows ORDER BY id")
        .expect("prepare");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
}

fn wait_for_flows(project: &Path, n: usize) {
    let deadline = Instant::now() + GUARD;
    while origins(project).len() < n {
        assert!(Instant::now() < deadline, "{n} flows were never stored");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- (a), (b): no byte at any peer; out of scope, scan and untrusted get nothing ------

/// The checks of the first test: a send that is not caught, a send whose
/// error is caught and judged, and a counter.
fn senders(peer: SocketAddr) -> String {
    format!(
        r#"local t = require("teapot")
t.check.passive{{
  id = "lab.sends", title = "Sends", severity = "info",
  run = function(flow)
    t.http.send{{ method = "GET", url = "http://{peer}/from-a-passive-check" }}
  end,
}}
t.check.passive{{
  id = "lab.shape", title = "Judges the error", severity = "info",
  run = function(flow)
    local ok, e = pcall(t.http.send, {{ method = "GET", url = "http://{peer}/again" }})
    assert(not ok, "a passive send succeeded")
    assert(type(e) == "table", "the error is a table")
    assert(e.code == 1 and e.reason == "not-in-passive", "code and reason")
    assert(type(e.message) == "string" and e.message:find("t.http.send", 1, true), "message")
    assert(e.fix == nil, "no fix")
    assert(tostring(e) == e.message, "tostring is the message")
  end,
}}
t.check.passive{{
  id = "lab.count", title = "Counts", severity = "info",
  run = function(flow) return nil end,
}}
"#
    )
}

const UNTRUSTED: &str = r#"local t = require("teapot")
t.check.passive{
  id = "lab.untrusted", title = "Never runs", severity = "high",
  run = function(flow) return { detail = { ran = true } } end,
}
"#;

#[test]
fn two_hundred_passive_sends_reach_no_peer_and_only_in_scope_proxy_flows_are_checked() {
    const IN_SCOPE: u64 = 200;
    const OUT_OF_SCOPE: u64 = 5;
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    // A second peer that only the checks name: it must see nothing.
    let other = Testbed::start().expect("other testbed");
    let script = senders(other.http_addr());
    let project = layout(tmp.path(), NO_QUARANTINE, &[("senders", &script)]);
    // A project check, not trusted: never loaded, never called.
    let scripts = ProjectDir::new(&project).scripts_dir();
    std::fs::create_dir_all(&scripts).expect("project scripts");
    std::fs::write(scripts.join("untrusted.lua"), UNTRUSTED).expect("untrusted");
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));

    let listener = engine.started.listener;
    for i in 0..IN_SCOPE {
        assert_eq!(
            get(listener, &origin.to_string(), &format!("/hello?n={i}")),
            200
        );
    }
    // `localhost` is not in scope; the same testbed answers.
    let outside = format!("localhost:{}", origin.port());
    for i in 0..OUT_OF_SCOPE {
        assert_eq!(get(listener, &outside, &format!("/hello?out={i}")), 200);
    }
    send_as_scan(&engine.started, origin, "/hello?from=scan");
    let total = IN_SCOPE + OUT_OF_SCOPE + 1;
    wait_for_flows(&project, usize::try_from(total).expect("small"));
    let status = engine.settle(total);

    // The peers saw exactly the traffic sent above: one request per flow
    // at the testbed (over pooled connections), nothing at the other peer.
    let rec = testbed.recorder();
    assert_eq!(rec.request_count(), total, "{status:?}");
    assert!(u64::try_from(rec.connection_count()).expect("small") <= total);
    assert_eq!(other.recorder().connection_count(), 0);
    assert_eq!(other.recorder().bytes_in(), 0);
    // No flow for any refused send.
    let stored = origins(&project);
    assert_eq!(
        u64::try_from(stored.len()).expect("small"),
        total,
        "{stored:?}"
    );
    assert_eq!(stored.iter().filter(|o| *o == "scan").count(), 1);

    // 200 uncaught not-in-passive failures, counted for the check.
    let sends = engine.counters("lab.sends");
    assert_eq!(
        (sends.calls, sends.failures, sends.not_in_passive),
        (IN_SCOPE, IN_SCOPE, IN_SCOPE),
        "{sends:?}"
    );
    assert_eq!(sends.last_failure.as_deref(), Some("not-in-passive"));
    // The error is the documented table, every time.
    let shape = engine.counters("lab.shape");
    assert_eq!(
        (shape.calls, shape.ok, shape.failures),
        (IN_SCOPE, IN_SCOPE, 0),
        "{shape:?}"
    );
    // One call per in-scope proxy flow: none for localhost, none for the
    // scan flow, none from the untrusted project script.
    let count = engine.counters("lab.count");
    assert_eq!((count.calls, count.ok), (IN_SCOPE, IN_SCOPE), "{count:?}");
    assert_eq!(status.flows_checked, IN_SCOPE, "{status:?}");
    assert_eq!(status.skipped_out_of_scope, OUT_OF_SCOPE, "{status:?}");
    assert_eq!(status.skipped_origin, 1, "{status:?}");
    assert!(!status.checks.contains_key("lab.untrusted"), "{status:?}");
    let listed = engine.ok("checks.list", &json!({}));
    assert!(
        !listed.to_string().contains("\"lab.untrusted\""),
        "an untrusted project script registers nothing: {listed}"
    );
    // `proxy status` shows the backlog.
    let health = serde_json::to_value(engine.started.engine.health()).expect("json");
    assert_eq!(health["pending"]["passive_backlog"], 0, "{health}");
    engine.stop();
}

#[test]
fn passive_origins_checks_scan_flows_too() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let script = senders(testbed.http_addr());
    let project = layout(
        tmp.path(),
        "passive-origins = true\n",
        &[("senders", &script)],
    );
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    assert_eq!(
        get(engine.started.listener, &origin.to_string(), "/hello"),
        200
    );
    send_as_scan(&engine.started, origin, "/hello?from=scan");
    wait_for_flows(&project, 2);
    let status = engine.settle(2);
    assert_eq!(
        (status.flows_checked, status.skipped_origin),
        (2, 0),
        "{status:?}"
    );
    assert_eq!(engine.counters("lab.count").calls, 2);
    assert_eq!(
        testbed.recorder().request_count(),
        2,
        "the checks sent nothing"
    );
    engine.stop();
}

/// The stack trace the testbed plants (a `500` with a Java and a Python trace).
const TRACE_PAGE: &str = "/app/passive/disclosure/stack-trace";

#[test]
fn an_error_page_that_only_a_scan_payload_causes_is_reported_once_per_endpoint() {
    // bn-g3fx, gap G14: passive checks skipped scan answers, so a traceback
    // that a payload provokes was never reported. The disclosure checks for
    // error pages now run on scan answers with an error status; nothing
    // else does.
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let project = layout(tmp.path(), "", &[]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    // An ordinary answer to a scan send: no check runs on it.
    send_as_scan(&engine.started, origin, "/hello?from=scan");
    // Five payloads to the same endpoint, each answered with the trace.
    for i in 0..5 {
        send_as_scan(&engine.started, origin, &format!("{TRACE_PAGE}?q=%27{i}"));
    }
    wait_for_flows(&project, 6);
    let status = engine.settle(6);
    assert_eq!(status.skipped_origin, 6, "{status:?}");
    assert_eq!(status.flows_checked, 0, "{status:?}");
    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let mut stmt = conn
        .prepare("SELECT check_id, seen_count FROM findings ORDER BY id")
        .expect("prepare");
    let rows: Vec<(String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    // One finding per language of the page (Java and Python), however many
    // payloads the endpoint got; every other check stayed off the scan flows.
    assert_eq!(rows.len(), 2, "{rows:?}");
    for (check, _) in &rows {
        assert_eq!(check, "disclosure.stack-trace", "only the error-page check");
    }
    // The evidence is a scan flow, and the checks sent nothing.
    assert_eq!(testbed.recorder().request_count(), 6);
    engine.stop();
}

/// A Java stack trace, as an application's error page prints it.
pub const JAVA_TRACE: &str = "java.lang.NullPointerException: Cannot invoke \"Order.getTotal()\" because \"order\" is null\n\
\tat com.example.shop.OrderService.total(OrderService.java:88)\n\
\tat com.example.shop.OrderController.show(OrderController.java:41)\n\
\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)\n";

/// An origin on loopback that answers every path with a quote, a percent
/// sign or a dot-dot in it with a `500` and [`JAVA_TRACE`], and every other
/// path with a plain `200`: what an application does when a payload breaks
/// a route, whatever segment the payload went into.
fn trace_origin() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded_within(stream, GUARD);
            let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            loop {
                let mut header = String::new();
                match reader.read_line(&mut header) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if header == "\r\n" => break,
                    Ok(_) => {}
                }
            }
            let path = line.split(' ').nth(1).unwrap_or("/");
            let broken = path.contains('\'') || path.contains('%') || path.contains("..");
            let (status, body) = if broken {
                (
                    "500 Internal Server Error",
                    format!("<pre>{JAVA_TRACE}</pre>"),
                )
            } else {
                ("200 OK", "ok".to_owned())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

#[test]
fn scan_answers_with_a_trace_on_payload_mangled_paths_are_one_finding_per_base_endpoint() {
    // bn-35as: a scan that writes payloads into path segments sends each to a
    // path of its own shape. Keyed by the answered flow's own path, every
    // mangled path was an endpoint and a finding of its own (2,319 on Juice
    // Shop). A scan answer is keyed by its base flow's endpoint (the send's
    // parent); the mutated flows stay the evidence.
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = trace_origin();
    let host = origin.to_string();
    let project = layout(tmp.path(), "", &[]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    // The base flows, as a browser or a crawl captured them: no trace.
    assert_eq!(get(engine.started.listener, &host, "/api/Challenges"), 200);
    assert_eq!(get(engine.started.listener, &host, "/rest/products"), 200);
    wait_for_flows(&project, 2);
    let ids = flow_ids(&project);
    let (challenges, products) = (FlowId(ids[0]), FlowId(ids[1]));
    // Six payloads into the segments of the first, each answered with a trace.
    let mangled = [
        "/api%27))%20OR%20((%271%27=%271/Challenges",
        "/api/..%2F..%2F..%2Fetc%2Fpasswd",
        "/api/Challenges%27",
        "/api/Challenges%22%3E%3Cscript%3E",
        "/api%27--/Challenges",
        "/api/..%2F..%2Fwin.ini/Challenges",
    ];
    for path in mangled {
        send_as_scan_from(&engine.started, origin, path, Some(challenges));
    }
    // Two into a genuinely different endpoint: a finding of its own.
    for path in ["/rest/products%27", "/rest/..%2Fproducts"] {
        send_as_scan_from(&engine.started, origin, path, Some(products));
    }
    // A scan send with no base flow keeps its own path.
    send_as_scan(&engine.started, origin, "/other%27");
    wait_for_flows(&project, 11);
    engine.settle(11);
    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let mut stmt = conn
        .prepare(
            "SELECT f.check_id, f.template, f.seen_count, \
             (SELECT group_concat(e.origin || ':' || e.base, ',') FROM \
              (SELECT fl.origin, coalesce(json_extract(ev.note, '$.base_flow'), '-') AS base \
               FROM finding_evidence AS ev JOIN flows AS fl ON fl.id = ev.flow \
               WHERE ev.finding = f.id ORDER BY ev.flow) AS e) \
             FROM findings AS f WHERE f.check_id = 'disclosure.stack-trace' ORDER BY f.template",
        )
        .expect("prepare");
    // The base flows' plain answers have findings of their own (headers):
    // only the trace is counted here.
    let rows: Vec<(String, String, i64, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    let templates: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(rows.len(), 3, "one finding per base endpoint: {rows:#?}");
    assert!(templates.contains(&"/api/Challenges"), "{templates:?}");
    assert!(templates.contains(&"/rest/products"), "{templates:?}");
    let of = |t: &str| rows.iter().find(|r| r.1 == t).expect("row");
    // Every mangled answer is evidence of the base endpoint's finding, and
    // says which base flow it was a payload of.
    let api = of("/api/Challenges");
    assert_eq!(api.2, 6, "{api:?}");
    assert_eq!(api.3, vec![format!("scan:{}", challenges.0); 6].join(","));
    let rest = of("/rest/products");
    assert_eq!(rest.2, 2, "{rest:?}");
    assert_eq!(rest.3, vec![format!("scan:{}", products.0); 2].join(","));
    // The send with no base flow: its own endpoint, no base named.
    let other = rows
        .iter()
        .find(|r| r.1 != "/api/Challenges" && r.1 != "/rest/products")
        .expect("the unparented send");
    assert_eq!((other.2, other.3.as_str()), (1, "scan:-"), "{other:?}");
    engine.stop();
}

/// The newest flow's id once `n` flows are stored.
fn newest_flow(project: &Path, n: usize) -> FlowId {
    wait_for_flows(project, n);
    FlowId(*flow_ids(project).last().expect("a flow"))
}

/// The `disclosure.stack-trace` findings: (host port, template, seen count,
/// each evidence row's base flow or `-`, oldest evidence first).
fn trace_findings(project: &Path) -> Vec<(u16, String, i64, Vec<String>)> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    let mut stmt = conn
        .prepare(
            "SELECT f.port, f.template, f.seen_count, \
             (SELECT group_concat(e.base, ',') FROM \
              (SELECT coalesce(json_extract(ev.note, '$.base_flow'), '-') AS base \
               FROM finding_evidence AS ev WHERE ev.finding = f.id ORDER BY ev.flow) AS e) \
             FROM findings AS f WHERE f.check_id = 'disclosure.stack-trace' ORDER BY f.id",
        )
        .expect("prepare");
    stmt.query_map([], |r| {
        Ok((
            r.get::<_, u16>(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get::<_, String>(3)?
                .split(',')
                .map(str::to_owned)
                .collect(),
        ))
    })
    .expect("query")
    .collect::<Result<_, _>>()
    .expect("rows")
}

#[test]
fn a_job_retry_of_a_mangled_send_keys_by_the_original_base_and_an_unproven_base_keys_by_itself() {
    // bn-35as review cr-22l1v5: a job retry (backend switch, clearance,
    // unknown outcome) is parented to the first attempt, which already
    // carries the payload. The finding must still key by the original base,
    // not the first attempt's mangled path. A base that cannot be proven (a
    // missing or deleted link, another destination) leaves the flow keyed by
    // its own endpoint.
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = trace_origin();
    let elsewhere = trace_origin();
    let host = origin.to_string();
    let project = layout(tmp.path(), "", &[]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    let mut n = 0;
    let sent = |n: &mut usize| {
        *n += 1;
        newest_flow(&project, *n)
    };
    // Retries: each first attempt and its retry go to distinct mangled paths.
    assert_eq!(get(engine.started.listener, &host, "/api/Challenges"), 200);
    let base = sent(&mut n);
    let retries = [
        (
            "/api%27/Challenges",
            "/api%27%27/Challenges",
            "retry:challenge-backend",
        ),
        (
            "/api/Challenges%27",
            "/api/Challenges%27--",
            "retry:clearance",
        ),
        (
            "/api/..%2Fetc/Challenges",
            "/api/..%2F..%2Fetc/Challenges",
            "retry:outcome-unknown",
        ),
    ];
    let mut last = base;
    for (first, retry, tag) in retries {
        send_as_scan_from(&engine.started, origin, first, Some(base));
        let attempt = sent(&mut n);
        send_as_scan_tagged(&engine.started, origin, retry, Some(attempt), &[tag]);
        last = sent(&mut n);
    }
    // A retry of a retry: two active links above the base.
    send_as_scan_tagged(
        &engine.started,
        origin,
        "/api/Challenges%22",
        Some(last),
        &["retry:outcome-unknown"],
    );
    sent(&mut n);
    // A parent that was never stored.
    send_as_scan_from(&engine.started, origin, "/gone%27/x", Some(FlowId(999_999)));
    sent(&mut n);
    // A base deleted before the scan answer is checked.
    assert_eq!(get(engine.started.listener, &host, "/deleted/base"), 200);
    let deleted = sent(&mut n);
    engine.ok("flows.delete", &json!({"target": deleted.0.to_string()}));
    n -= 1;
    send_as_scan_from(&engine.started, origin, "/deleted%27/base", Some(deleted));
    sent(&mut n);
    // A retry that went to another destination than its first attempt.
    assert_eq!(get(engine.started.listener, &host, "/rest/products"), 200);
    let products = sent(&mut n);
    send_as_scan_from(&engine.started, origin, "/rest%27/products", Some(products));
    let attempt = sent(&mut n);
    send_as_scan_tagged(
        &engine.started,
        elsewhere,
        "/rest/products%27",
        Some(attempt),
        &["retry:clearance"],
    );
    let moved = sent(&mut n);
    engine.settle(moved.0);
    let rows = trace_findings(&project);
    let keyed = |base: FlowId| {
        rows.iter()
            .filter(|r| r.3.iter().any(|b| *b == base.0.to_string()))
            .collect::<Vec<_>>()
    };
    // Seven traces under the original base: one finding, every evidence
    // row naming the original base, never a first attempt.
    let api = keyed(base);
    assert_eq!(api.len(), 1, "{rows:#?}");
    assert_eq!(api[0].1, "/api/Challenges", "{rows:#?}");
    assert_eq!(api[0].2, 7, "{rows:#?}");
    assert_eq!(api[0].3, vec![base.0.to_string(); 7], "{rows:#?}");
    // The first attempt to /rest/products keys by its base; the retry to
    // another destination keys by itself, on that destination.
    let rest = keyed(products);
    assert_eq!(rest.len(), 1, "{rows:#?}");
    assert_eq!(
        (rest[0].0, rest[0].1.as_str(), rest[0].2),
        (origin.port(), "/rest/products", 1)
    );
    let unbased: Vec<_> = rows.iter().filter(|r| r.3 == ["-"]).collect();
    assert_eq!(unbased.len(), 3, "missing, deleted, moved: {rows:#?}");
    assert!(
        unbased.iter().any(|r| r.0 == elsewhere.port()),
        "the moved retry is on its own destination: {rows:#?}"
    );
    assert!(
        unbased
            .iter()
            .all(|r| r.1 != "/api/Challenges" && r.1 != "/rest/products"),
        "{rows:#?}"
    );
    assert_eq!(rows.len(), 5, "{rows:#?}");
    engine.stop();
}

#[test]
fn a_base_out_of_the_current_scope_is_not_used_as_the_key() {
    // bn-35as review cr-22l1v5: the base names the finding's endpoint, so it
    // must be in scope now, like the evidence flow. A child in scope whose
    // base the scope no longer covers keys by its own endpoint.
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = trace_origin();
    let host = origin.to_string();
    let project = layout(tmp.path(), "", &[]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    assert_eq!(get(engine.started.listener, &host, "/api/Users"), 200);
    let outside = newest_flow(&project, 1);
    // Narrow the scope: /api/Users itself is out, paths under it are in.
    engine.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    engine.ok(
        "scope.add",
        &json!({"target": "127.0.0.1", "path": "/api/Users/*"}),
    );
    assert_eq!(get(engine.started.listener, &host, "/api/Users/me"), 200);
    let inside = newest_flow(&project, 2);
    send_as_scan_from(
        &engine.started,
        origin,
        "/api/Users/%27%20OR%201=1--",
        Some(outside),
    );
    send_as_scan_from(&engine.started, origin, "/api/Users/me%27", Some(inside));
    wait_for_flows(&project, 4);
    engine.settle(4);
    let rows = trace_findings(&project);
    assert_eq!(rows.len(), 2, "{rows:#?}");
    // The base out of scope: the child's own endpoint, no base named.
    let own: Vec<_> = rows.iter().filter(|r| r.3 == ["-"]).collect();
    assert_eq!(own.len(), 1, "{rows:#?}");
    assert_ne!(own[0].1, "/api/Users", "{rows:#?}");
    // The base in scope: keyed by it.
    let based: Vec<_> = rows
        .iter()
        .filter(|r| r.3 == [inside.0.to_string()])
        .collect();
    assert_eq!(based.len(), 1, "{rows:#?}");
    assert_eq!(based[0].1, "/api/Users/me", "{rows:#?}");
    engine.stop();
}

/// Runs [`replay`] on the engine's runtime.
pub fn run_replay(started: &Started, filter: &str, limit: u64, cancel: bool) -> ReplayReport {
    let engine = std::sync::Arc::clone(&started.engine);
    let filter = teapot_core::filter::parse(filter).expect("filter");
    let (tx, rx) = mpsc::channel();
    started
        .engine
        .tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let stop = AtomicBool::new(cancel);
            let request = ReplayRequest {
                filter,
                limit,
                job: None,
            };
            let mut seen = 0u64;
            let out = replay(&cx, &engine, request, &stop, |r| seen = r.checked).await;
            let _ = tx.send(out.inspect(|r| {
                assert_eq!(seen, r.checked, "progress saw every flow");
            }));
        })
        .expect("spawn");
    rx.recv_timeout(GUARD)
        .expect("replayed")
        .expect("replay ran")
}

#[test]
fn a_stored_scan_error_page_replays_with_only_the_error_page_check() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let project = layout(tmp.path(), "", &[]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    send_as_scan(&engine.started, origin, "/hello?from=scan");
    send_as_scan(&engine.started, origin, &format!("{TRACE_PAGE}?q=%27"));
    wait_for_flows(&project, 2);
    engine.settle(2);
    let calls = |e: &Running| -> std::collections::BTreeMap<String, u64> {
        e.passive()
            .checks
            .into_iter()
            .map(|(id, c)| (id, c.calls))
            .collect()
    };
    let before = calls(&engine);
    let report = run_replay(&engine.started, "", 100, false);
    // The ordinary scan answer is skipped; the 500 is replayed.
    assert_eq!(report.checked, 1, "{report:?}");
    let after = calls(&engine);
    let ran: Vec<&String> = after
        .iter()
        .filter(|(id, n)| **n > before.get(*id).copied().unwrap_or(0))
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ran, ["disclosure.stack-trace"], "{after:?}");
    engine.stop();
}

#[test]
fn a_history_replay_is_bounded_cancellable_and_sends_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let script = senders(testbed.http_addr());
    let project = layout(tmp.path(), "", &[("senders", &script)]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    for i in 0..4 {
        assert_eq!(
            get(
                engine.started.listener,
                &origin.to_string(),
                &format!("/hello?n={i}")
            ),
            200
        );
    }
    send_as_scan(&engine.started, origin, "/hello?from=scan");
    wait_for_flows(&project, 5);
    engine.settle(5);
    let before = engine.counters("lab.count").calls;
    // Everything: the four proxy flows; the scan flow is skipped.
    let all = run_replay(&engine.started, "status:200", 100, false);
    assert_eq!(
        (all.checked, all.skipped, all.limited, all.cancelled),
        (4, 1, false, false),
        "{all:?}"
    );
    // Bounded.
    let two = run_replay(&engine.started, "status:200", 2, false);
    assert_eq!((two.checked, two.limited), (2, true), "{two:?}");
    // Cancelled before the first flow.
    let none = run_replay(&engine.started, "status:200", 100, true);
    assert_eq!((none.checked, none.cancelled), (0, true), "{none:?}");
    assert_eq!(engine.counters("lab.count").calls, before + 6);
    assert_eq!(engine.counters("lab.sends").not_in_passive, before + 6);
    assert_eq!(
        testbed.recorder().request_count(),
        5,
        "the replay sent nothing"
    );
    assert_eq!(
        engine.passive().watermark,
        5,
        "the watermark is the follower's"
    );
    engine.stop();
}

// ---- (c): budgets, and capture unchanged -------------------------------------------

/// Five checks that burn their budgets (or none, `methods = {"PUT"}` on GET
/// traffic), so both runs load the same files.
///
/// `lab.b-burn` spends its time in `string.rep`, which no instruction hook
/// interrupts: a cancelled call ends only at the next hook, up to
/// `INSTRUCTION_STEP` (1000) instructions, about 200 calls, later. At 128 KiB
/// a call that stretch is about 25 MiB of writes, milliseconds of CPU, so
/// the check state stops within its bound after the cancel (watchdog
/// `CHECK_BOUND`, 2 s of real time) even on one core shared with 30 busy
/// processes, while its 100 000 instructions take longer than
/// [`BURN_TIME_MS`] on a fast machine (all 30 calls end by time there): the
/// time budget ends it.
/// bn-3mwa: at 1 MiB that stretch was about 0.3 s of CPU in a debug build,
/// so a machine seven times slower crossed the 2 s bound: the state was
/// replaced as stuck, the script disabled, and the follower ran no lab
/// check on the remaining flows.
///
/// Keep [`BURN_TIME_MS`] generous under CPU contention. The execution budget
/// starts when the Lua thread admits the call; a separate queue deadline
/// covers the wait before admission. Even after admission, descheduling can
/// consume execution time. The earlier 50 ms budget caused unrelated checks
/// to time out on a heavily loaded single core (bn-3mwa).
fn burners(method: &str) -> String {
    format!(
        r#"local t = require("teapot")
t.check.passive{{
  id = "lab.a-spin", title = "Spins", severity = "info", methods = {{ "{method}" }},
  run = function(flow) local n = 0 while true do n = n + 1 end end,
}}
t.check.passive{{
  id = "lab.b-burn", title = "Burns time in native calls", severity = "info", methods = {{ "{method}" }},
  run = function(flow)
    for _ = 1, 1000000000 do local s = string.rep("a", 128 * 1024) end
  end,
}}
t.check.passive{{
  id = "lab.c-send", title = "Sends", severity = "info", methods = {{ "{method}" }},
  run = function(flow) t.http.send{{ method = "GET", url = "http://127.0.0.1:9/x" }} end,
}}
t.check.passive{{
  id = "lab.d-parse", title = "Parses the page again and again", severity = "info", methods = {{ "{method}" }},
  run = function(flow)
    local body = flow.response and flow.response.body or "<p>x</p>"
    while true do local doc = t.html.parse(body); doc:select("p") end
  end,
}}
t.check.passive{{
  id = "lab.e-count", title = "Counts", severity = "info", methods = {{ "{method}" }},
  run = function(flow) return nil end,
}}
"#
    )
}

/// The execution budget is longer than the lightweight checks need after
/// starting on the Lua thread and shorter than `lab.b-burn` needs to reach
/// its instruction limit on a fast machine.
const BURN_TIME_MS: u64 = 250;

/// Runs `n` flows through an engine with `scripts`; the writer's numbers.
fn capture_run(n: u64, method: &str, after: impl FnOnce(&Running)) -> (u64, u64, u64) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let script = burners(method);
    let checks =
        format!("passive-instructions = 100000\npassive-time-ms = {BURN_TIME_MS}\n{NO_QUARANTINE}");
    let project = layout(tmp.path(), &checks, &[("burners", &script)]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    for i in 0..n {
        assert_eq!(
            get(
                engine.started.listener,
                &origin.to_string(),
                &format!("/hello?n={i}")
            ),
            200
        );
    }
    wait_for_flows(&project, usize::try_from(n).expect("small"));
    engine.settle(n);
    after(&engine);
    let health = serde_json::to_value(engine.started.engine.health()).expect("json");
    let writer = &health["capture"]["writer"];
    let numbers = (
        writer["committed_records"].as_u64().expect("records"),
        writer["rejected_records"].as_u64().expect("rejected"),
        writer["full_events"].as_u64().expect("full"),
    );
    engine.stop();
    numbers
}

#[test]
fn checks_that_burn_their_budgets_fail_alone_and_capture_writes_the_same() {
    const N: u64 = 30;
    let quiet = capture_run(N, "PUT", |engine| {
        // The lab's own checks only: the bundled packs match every method.
        assert!(
            engine
                .passive()
                .checks
                .iter()
                .filter(|(id, _)| id.starts_with("lab."))
                .all(|(_, c)| c.calls == 0)
        );
    });
    let busy = capture_run(N, "GET", |engine| {
        // The budgets end every call without the watchdog: no state was
        // replaced and the script still runs (bn-3mwa: if it is disabled its
        // checks vanish and the counters below stop short).
        let health = serde_json::to_value(engine.started.engine.health()).expect("json");
        assert_eq!(health["scripts"]["disabled"], 0, "{:#}", health["scripts"]);
        let spin = engine.counters("lab.a-spin");
        assert_eq!((spin.calls, spin.instruction_limits), (N, N), "{spin:?}");
        let burn = engine.counters("lab.b-burn");
        assert_eq!(burn.calls, N, "{burn:?}");
        assert_eq!(burn.failures, N, "{burn:?}");
        assert!(
            burn.timeouts > 0,
            "native calls are bounded by time: {burn:?}"
        );
        let send = engine.counters("lab.c-send");
        assert_eq!((send.calls, send.not_in_passive), (N, N), "{send:?}");
        let parse = engine.counters("lab.d-parse");
        assert_eq!((parse.calls, parse.failures), (N, N), "{parse:?}");
        // The next check, and the next flow, still ran every time.
        let count = engine.counters("lab.e-count");
        assert_eq!((count.calls, count.ok), (N, N), "{count:?}");
    });
    // Capture's steps at the writer: the same records, none rejected,
    // never a full queue.
    assert_eq!(busy, quiet, "(committed, rejected, full events)");
    assert_eq!((busy.1, busy.2), (0, 0));
}

// ---- (bn-gmw9): a failing check is quarantined; the scan finishes ----------------------

/// Two checks in one file: one errors on every flow, one returns on every
/// flow. The passive runner quarantines the first after 20 failures in a
/// row (`[lua] disable-after-failures` default) and skips its queued calls;
/// the second is untouched.
const QUARANTINE: &str = r#"local t = require("teapot")
t.check.passive{
  id = "lab.err", title = "Errors every flow", severity = "info",
  run = function(flow) error("always") end,
}
t.check.passive{
  id = "lab.ok", title = "Returns every flow", severity = "info",
  run = function(flow) return nil end,
}
"#;

#[test]
fn a_check_that_fails_every_flow_is_quarantined_after_twenty_and_the_scan_finishes() {
    const FLOWS: u64 = 50;
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let project = layout(tmp.path(), "", &[("quarantine", QUARANTINE)]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    for i in 0..FLOWS {
        assert_eq!(
            get(
                engine.started.listener,
                &origin.to_string(),
                &format!("/hello?n={i}")
            ),
            200
        );
    }
    wait_for_flows(&project, usize::try_from(FLOWS).expect("small"));
    // The scan finishes: the runner decided every one of the 50 flows,
    // even though one check errors on each.
    let status = engine.settle(FLOWS);
    assert_eq!(status.flows_checked, FLOWS, "{status:?}");

    // The failing check: called 20 times (no 21st), then skipped for the
    // rest of the 50 queued flows.
    let err = engine.counters("lab.err");
    assert_eq!(
        (err.calls, err.failures, err.skipped),
        (20, 20, FLOWS - 20),
        "{err:?}"
    );
    // The healthy check in the same file kept running every flow.
    let ok = engine.counters("lab.ok");
    assert_eq!((ok.calls, ok.ok, ok.skipped), (FLOWS, FLOWS, 0), "{ok:?}");

    // `checks list --json`: the failing check is `disabled` with a reason
    // and the reload fix; its health says quarantined once.
    let listed = engine.ok("checks.list", &json!({}));
    let rows = listed.as_array().expect("rows");
    let find = |id: &str| {
        rows.iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("row {id}: {listed}"))
    };
    let errrow = find("lab.err");
    assert_eq!(errrow["state"], "disabled", "{errrow}");
    let reason = errrow["reason"].as_str().expect("reason");
    assert!(
        reason.contains("quarantined") && reason.contains("teapot scripts reload"),
        "{reason}"
    );
    assert_eq!(errrow["health"]["state"], "quarantined", "{errrow}");
    assert_eq!(errrow["health"]["calls"], 20, "{errrow}");
    assert_eq!(errrow["health"]["consecutive_failures"], 20, "{errrow}");
    assert_eq!(errrow["health"]["quarantines"], 1, "{errrow}");
    // A healthy check is untouched: still enabled, never quarantined.
    let okrow = find("lab.ok");
    assert_eq!(okrow["state"], "enabled", "{okrow}");
    assert_eq!(okrow["health"]["state"], "running", "{okrow}");
    assert_eq!(okrow["health"]["calls"], FLOWS, "{okrow}");

    // `proxy status` surfaces the quarantine.
    let health = serde_json::to_value(engine.started.engine.health()).expect("json");
    assert_eq!(health["checks"]["quarantine_after"], 20, "{health}");
    assert_eq!(health["checks"]["quarantined"], 1, "{health}");

    // `scripts reload` re-enables it and zeroes its counters.
    engine.ok("scripts.reload", &json!({}));
    let listed = engine.ok("checks.list", &json!({}));
    let rows = listed.as_array().expect("rows");
    let errrow = rows
        .iter()
        .find(|r| r["id"] == "lab.err")
        .unwrap_or_else(|| panic!("{listed}"));
    assert_eq!(errrow["state"], "enabled", "re-enabled: {errrow}");
    assert!(
        errrow.get("health").is_none() || errrow["health"].is_null(),
        "the counters are zeroed: {errrow}"
    );
    engine.stop();
}

// ---- (d): a kill between a finding and the watermark -----------------------------------

const KILL_CHILD_VAR: &str = "TEAPOT_PASSIVE_KILL_CHILD";

/// Reports on every flow; then, on `/hold`, a second check reads in a loop
/// (each read a yield, so only the passive budgets end it), so the first
/// check's finding of that flow is stored while the watermark is still
/// below it.
const REPORTER: &str = r#"local t = require("teapot")
t.check.passive{
  id = "lab.a-report", title = "Reports every flow", severity = "low",
  run = function(flow)
    return { detail = { kind = "seen" }, note = { path = flow.request.path } }
  end,
}
t.check.passive{
  id = "lab.b-hold", title = "Holds on /hold", severity = "info",
  run = function(flow)
    if flow.request.path == "/hold" then
      while true do t.flows.get(tostring(flow.id)) end
    end
  end,
}
"#;

const FLOWS_BEFORE_HOLD: u64 = 5;

fn db_numbers(project: &Path) -> (u64, u64, u64, u64) {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    let one = |sql: &str| -> u64 {
        conn.query_row(sql, [], |r| r.get::<_, i64>(0))
            .map_or(0, |v| u64::try_from(v).unwrap_or(0))
    };
    (
        one("SELECT count(*) FROM findings WHERE check_id = 'lab.a-report'"),
        one("SELECT count(*) FROM finding_evidence"),
        one("SELECT count(DISTINCT flow) FROM finding_evidence"),
        one("SELECT watermark FROM passive_state"),
    )
}

/// The child: an engine that captures the flows and is killed by the
/// parent while `lab.b-hold` spins on the last one.
#[test]
#[ignore = "run by the kill -9 test in a child process"]
fn passive_kill_child() {
    let Some(dir) = std::env::var_os(KILL_CHILD_VAR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let root = PathBuf::from(dir);
    let project = root.join("p");
    let origin: SocketAddr = std::env::var("TEAPOT_PASSIVE_KILL_ORIGIN")
        .expect("origin")
        .parse()
        .expect("addr");
    let _ = engine::run(options(&root, &project), move |started| {
        let started = started.clone();
        std::thread::spawn(move || {
            ok(&started, "scope.add", &json!({"target": "127.0.0.1"}));
            for i in 0..FLOWS_BEFORE_HOLD {
                get(
                    started.listener,
                    &origin.to_string(),
                    &format!("/hello?n={i}"),
                );
            }
            get(started.listener, &origin.to_string(), "/hold");
            let hold = FLOWS_BEFORE_HOLD + 1;
            let deadline = Instant::now() + GUARD;
            loop {
                let (_, evidence, _, watermark) = db_numbers(&project);
                if evidence == hold && watermark < hold {
                    break;
                }
                assert!(Instant::now() < deadline, "the hold never came");
                std::thread::sleep(Duration::from_millis(20));
            }
            println!("READY");
            std::io::stdout().flush().expect("flush");
        });
    });
}

#[test]
fn a_kill_between_a_finding_and_the_watermark_checks_again_without_a_second_report() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let project = layout(
        tmp.path(),
        "passive-instructions = 1000000000\npassive-time-ms = 60000\n",
        &[("reporter", REPORTER)],
    );
    let mut child = teapot_test_support::role_command("passive_checks::passive_kill_child")
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(KILL_CHILD_VAR, tmp.path())
        .env(
            "TEAPOT_PASSIVE_KILL_ORIGIN",
            testbed.http_addr().to_string(),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child");
    let stdout = child.stdout.take().expect("stdout");
    let lines = LineReader::spawn(stdout);
    let held_by = Instant::now() + GUARD;
    loop {
        let Line::Text(line) = lines.recv_until(held_by) else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child never held");
        };
        if line.contains("READY") {
            break;
        }
    }
    // kill -9, with every flow's finding stored and the watermark below
    // the last one.
    child.kill().expect("kill");
    let _ = child.wait();
    let hold = FLOWS_BEFORE_HOLD + 1;
    let (findings, evidence, flows, watermark) = db_numbers(&project);
    // Two endpoints (`/hello` and `/hold`): two findings.
    assert_eq!(
        (findings, evidence, flows),
        (2, hold, hold),
        "what the kill left"
    );
    assert!(watermark < hold, "{watermark}");

    // Restart with a short time limit, so `/hold` now fails fast.
    // The child's `scope.add` is in the file: keep it.
    let config = project.join(".teapot/config.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    let limits = "passive-instructions = 1000000000\npassive-time-ms = 60000\n";
    assert!(text.contains(limits), "{text}");
    std::fs::write(&config, text.replace(limits, "passive-time-ms = 200\n")).expect("config");
    let engine = Running::start(tmp.path(), &project);
    let status = engine.settle(hold);
    // The flows above the stored watermark were checked once each: none
    // skipped (the last one included), none twice.
    let again = hold - watermark;
    assert_eq!(status.flows_checked, again, "{status:?}");
    let report = engine.counters("lab.a-report");
    assert_eq!((report.calls, report.reports), (again, again), "{report:?}");
    let holder = engine.counters("lab.b-hold");
    assert_eq!((holder.calls, holder.timeouts), (again, 1), "{holder:?}");
    assert_eq!(status.watermark, hold);
    engine.stop();
    // The re-run merged: one finding, one evidence row per flow.
    let (findings, evidence, flows, watermark) = db_numbers(&project);
    assert_eq!(
        (findings, evidence, flows, watermark),
        (2, hold, hold, hold)
    );
    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let seen: i64 = conn
        .query_row("SELECT sum(seen_count) FROM findings", [], |r| r.get(0))
        .expect("seen");
    assert_eq!(
        u64::try_from(seen).expect("positive"),
        hold,
        "a flow checked again is no second sighting (bn-3k31k)"
    );
}

/// A measurement, not a check (bn-3k31k): how long the runner takes for 1,000
/// flows that had ended before it looked, with the bundled checks and rules.
/// `cargo nextest run -p teapot-engine --run-ignored only -E
/// 'test(time_for_a_thousand_ended_flows)' --no-capture`.
#[test]
#[ignore = "a measurement; run it by name"]
fn time_for_a_thousand_ended_flows() {
    const FLOWS: u64 = 1_000;
    let tmp = tempfile::tempdir().expect("tempdir");
    let project = layout(tmp.path(), "passive-time-ms = 60000\n", &[]);
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    let pages = [
        "/app/cookie-scope/form",
        "/app/cookie-scope/valid",
        "/app/passive/clean/csrf-samesite",
    ];
    for n in 0..FLOWS {
        let page = pages[usize::try_from(n).expect("small") % pages.len()];
        get(engine.started.listener, &origin.to_string(), page);
    }
    engine.settle(FLOWS);
    engine.stop();
    for round in 1..=3 {
        let conn = rusqlite::Connection::open(ProjectDir::new(&project).db_path()).expect("store");
        conn.execute("UPDATE passive_state SET watermark = 0", [])
            .expect("reset");
        drop(conn);
        let engine = Running::start(tmp.path(), &project);
        let begun = Instant::now();
        while engine.passive().decided < FLOWS {
            assert!(begun.elapsed() < GUARD, "{:?}", engine.passive());
            std::thread::sleep(Duration::from_millis(1));
        }
        println!(
            "round {round}: {FLOWS} ended flows in {:?}",
            begun.elapsed()
        );
        engine.stop();
    }
}
