//! CLI tests of `teapot flows replay` (plan 7.3 output, `--dry-run`, `--times`,
//! `--raw`, out-of-scope refusal).
//!
//! Owner: bn-21q.
//!
//! The built binary against a real engine started in this process on
//! loopback (as `scope.rs` does), over a project whose flow went in through
//! the real store writer, and a loopback HTTP server the test owns. Every
//! claim about what was sent is read at that server (connections accepted,
//! the bytes of each request); every claim about what was recorded is read
//! back from the store. No pass is attached, so the gate is unbound and the
//! scope decides; nothing leaves loopback.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowHttpVersion, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine,
    Timing, WireBytes,
};
use teapot_store::blob::BlobConfig;
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_store::queue::Sender;
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::{Bounded, bounded_within};

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

/// Hang guard for one wait: far above what any step takes.
const GUARD: Duration = Duration::from_secs(60);

/// The plan 7.3 order.
const ORDER: &[u8] = br#"{"id":7,"items":[{"sku":"a1","qty":2}],"note":"ok"}"#;

// ---- the server ---------------------------------------------------------------------

/// A loopback HTTP/1.1 server: reads one request per connection (head and a
/// `Content-Length` body), keeps its bytes, and answers with the request
/// body as JSON: `500` when it holds `"qty":-1`, else `200`.
struct Server {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    /// Read the next request and close without answering.
    drop_next: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start() -> Self {
        Self::start_on("127.0.0.1")
    }

    /// The server on a loopback address `ip` (`127.0.0.2`: another host).
    fn start_on(ip: &str) -> Self {
        let listener = TcpListener::bind((ip, 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let got = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let drop_next = Arc::new(AtomicBool::new(false));
        let thread = {
            let (got, stop, drop_next) =
                (Arc::clone(&got), Arc::clone(&stop), Arc::clone(&drop_next));
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(conn) = conn else { continue };
                    let mut conn = bounded_within(conn, GUARD);
                    let request = read_request(&mut conn);
                    let body = request
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map_or(&[][..], |at| &request[at + 4..])
                        .to_vec();
                    got.lock().expect("lock").push(request);
                    if drop_next.swap(false, Ordering::SeqCst) {
                        continue;
                    }
                    let status = if body.windows(8).any(|w| w == br#""qty":-1"#) {
                        "500 Internal Server Error"
                    } else {
                        "200 OK"
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = conn.write_all(head.as_bytes());
                    let _ = conn.write_all(&body);
                }
            })
        };
        Self {
            addr,
            got,
            stop,
            drop_next,
            thread: Some(thread),
        }
    }

    /// Requests read so far (one per connection).
    fn requests(&self) -> Vec<Vec<u8>> {
        self.got.lock().expect("lock").clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// One request: the head, then as many body bytes as `Content-Length` says.
fn read_request(conn: &mut Bounded<TcpStream>) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..at]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if got.len() >= at + 4 + len {
                return got;
            }
        }
        match conn.read(&mut buf) {
            Ok(0) | Err(_) => return got,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

// ---- the project --------------------------------------------------------------------

/// The head of a stored order with a body of `len` bytes, exactly as it was
/// sent.
fn order_head(port: u16, len: usize) -> String {
    format!(
        "POST /v1/orders HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\r\n"
    )
}

fn order_request(port: u16, body: &[u8]) -> Request {
    let mut headers = Headers::default();
    headers.push("host", format!("127.0.0.1:{port}"));
    headers.push("content-type", "application/json");
    headers.push("content-length", body.len().to_string());
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("POST"),
            target: WireBytes::from("/v1/orders"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: Some(Body::complete_bytes(body.to_vec())),
        trailers: None,
        raw_head: WireBytes(order_head(port, body.len()).into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(T0),
    }
}

/// The order a browser sent through the proxy to `127.0.0.1:port`, and its
/// `200` answer (the test server's answer to it).
fn order_flow(port: u16, body: &[u8]) -> Flow {
    let mut done = Timing::starting(T0);
    done.body_done = Some(T0 + time::Duration::milliseconds(83));
    let mut response_headers = Headers::default();
    // The headers the test server answers with, so an unedited replay is
    // identical to this flow.
    response_headers.push("content-type", "application/json");
    response_headers.push("content-length", ORDER.len().to_string());
    response_headers.push("connection", "close");
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "127.0.0.1".to_owned(),
            port,
        }),
        connection: ConnectionFacts::default(),
        request: order_request(port, body),
        request_sent: Some(order_request(port, body)),
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: WireBytes::from("OK"),
            }),
            headers: response_headers,
            body: Some(Body::complete_bytes(ORDER.to_vec())),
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

fn body_record(tx: &Sender, id: FlowId, kind: MessageKind, body: &Body) {
    let end = BodyEnd::from_body(id, kind, body, Some(T0), None).expect("body");
    send(tx, Record::Body(Box::new(end)));
}

/// A project at `<tmp>/p` holding the order flow (ID 1) with `body`,
/// committed, with the lock released again.
fn project(port: u16, body: &[u8]) -> (tempfile::TempDir, PathBuf) {
    project_with_request(port, &order_request(port, body))
}

fn project_with_request(port: u16, request: &Request) -> (tempfile::TempDir, PathBuf) {
    project_with_protocol(port, request, None)
}

fn project_with_versions(
    port: u16,
    body: &[u8],
    recorded: Option<FlowHttpVersion>,
    line_version: HttpVersion,
) -> (tempfile::TempDir, PathBuf) {
    let mut request = order_request(port, body);
    request.line.as_mut().expect("request line").version = line_version;
    project_with_protocol(port, &request, recorded)
}

fn project_with_protocol(
    port: u16,
    request: &Request,
    recorded: Option<FlowHttpVersion>,
) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let dir = ProjectDir::new(&root);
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
    let mut flow = order_flow(port, b"");
    flow.http_version = recorded;
    flow.request = request.clone();
    flow.request_sent = Some(request.clone());
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(&flow))
        .expect("start");
    for (kind, request) in [
        (MessageKind::Request, &flow.request),
        (MessageKind::RequestSent, request),
    ] {
        send(
            &tx,
            Record::Head(Box::new(MessageHead::from_request(id, kind, request))),
        );
        if let Some(body) = &request.body {
            body_record(&tx, id, kind, body);
        }
    }
    let response = flow.response.as_ref().expect("response");
    send(
        &tx,
        Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            response,
        ))),
    );
    body_record(
        &tx,
        id,
        MessageKind::Response,
        response.body.as_ref().expect("body"),
    );
    send(
        &tx,
        Record::FlowEnd(FlowEnd {
            flow: id,
            state: FlowState::Complete,
            ended_at: T0 + time::Duration::seconds(1),
            error: None,
            tunnel: None,
        }),
    );
    drop(tx);
    // A hang guard, not a performance bound.
    let deadline = std::time::Instant::now() + GUARD;
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(
            std::time::Instant::now() < deadline,
            "the writer did not commit"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("shutdown");
    drop(acquired);
    std::fs::write(root.join(".teapot/config.toml"), "[proxy]\nport = 0\n").expect("config");
    (tmp, root)
}

#[test]
fn protocol_dry_run_uses_the_recording_and_overrides_fail_closed() {
    let server = Server::start();
    let (tmp, root) = project_with_versions(
        server.addr.port(),
        ORDER,
        Some(FlowHttpVersion::Http2),
        HttpVersion::from_bytes(b"HTTP/2"),
    );
    let engine = Engine::start(tmp.path(), &root);
    engine.json(&["scope", "add", "127.0.0.1"], 0);

    let dry = engine.json(&["flows", "replay", "1", "--dry-run"], 0);
    assert_eq!(
        dry["flow"]["plan"]["version"], "HTTP/2 (HTTP/1.1 fallback)",
        "{dry}"
    );
    // bn-z8rh: a dry run records no flow: the shared list is empty.
    assert_eq!(dry["flow"]["flow_ids"], serde_json::json!([]), "{dry}");
    assert_eq!(dry["flow"]["flows"], serde_json::json!([]), "{dry}");
    assert!(
        dry["flow"]["plan"]["request"]
            .as_str()
            .is_some_and(|request| request.starts_with("POST /v1/orders HTTP/1.1\r\n")),
        "the fallback representation must be valid HTTP/1.1: {dry}"
    );
    let h1 = engine.json(&["flows", "replay", "1", "--http1", "--dry-run"], 0);
    assert_eq!(h1["flow"]["plan"]["version"], "HTTP/1.1", "{h1}");
    assert_replay_next(&h1, "teapot flows replay 1 --http1");

    for (flags, reason) in [
        (&["--http1", "--http2"][..], "http-version-conflict"),
        (&["--as-sent", "--http2"][..], "raw-http2-conflict"),
    ] {
        let mut args = vec!["flows", "replay", "1"];
        args.extend_from_slice(flags);
        let refused = engine.json(&args, 1);
        assert_eq!(refused["error"]["reason"], reason, "{refused}");
    }
    assert!(
        server.requests().is_empty(),
        "a dry run or refusal sent bytes"
    );
}

#[test]
fn legacy_null_http10_dry_run_reports_the_effective_request_version() {
    let server = Server::start();
    let (tmp, root) = project_with_versions(server.addr.port(), ORDER, None, HttpVersion::Http10);
    let engine = Engine::start(tmp.path(), &root);
    engine.json(&["scope", "add", "127.0.0.1"], 0);

    let dry = engine.json(&["flows", "replay", "1", "--dry-run"], 0);
    assert_eq!(dry["flow"]["plan"]["version"], "HTTP/1.0", "{dry}");
    assert!(
        dry["flow"]["plan"]["request"]
            .as_str()
            .is_some_and(|request| request.starts_with("POST /v1/orders HTTP/1.0\r\n")),
        "{dry}"
    );

    let forced = engine.json(&["flows", "replay", "1", "--http1", "--dry-run"], 0);
    assert_eq!(forced["flow"]["plan"]["version"], "HTTP/1.1", "{forced}");
    let forced_h2 = engine.json(&["flows", "replay", "1", "--http2", "--dry-run"], 0);
    assert_replay_next(&forced_h2, "teapot flows replay 1 --http2");

    let edited = order_text("/replaced", &server.addr.to_string());
    let dry = replay_text(&engine, &edited, &["--dry-run"], 0);
    assert_eq!(dry["flow"]["plan"]["version"], "HTTP/1.1", "{dry}");
    assert!(
        dry["flow"]["plan"]["request"]
            .as_str()
            .is_some_and(|request| request.starts_with("POST /replaced HTTP/1.1\r\n"))
    );
    assert!(
        dry["advice"]
            .as_array()
            .is_none_or(|advice| { advice.iter().all(|item| item["type"] != "next") })
    );
    assert!(
        server.requests().is_empty(),
        "preview connected to the peer"
    );
    replay_text(&engine, &edited, &[], 0);
    assert!(server.requests()[0].starts_with(b"POST /replaced HTTP/1.1\r\n"));

    let exact = b"POST /raw HTTP/1.0\r\n\r\n";
    std::fs::write(engine.root.join("preview.http"), exact).expect("raw fixture");
    let raw = engine.json(
        &[
            "flows",
            "replay",
            "1",
            "--raw-file",
            "preview.http",
            "--dry-run",
        ],
        0,
    );
    assert_eq!(
        raw["flow"]["plan"]["version"], "HTTP/1 (raw bytes)",
        "{raw}"
    );
    assert_eq!(
        raw["flow"]["plan"]["request"],
        String::from_utf8_lossy(exact).as_ref()
    );
}

fn assert_replay_next(value: &Value, command: &str) {
    assert!(
        value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|item| { item["type"] == "next" && item["message"] == command }),
        "{value}"
    );
}

#[test]
fn replay_http11_metadata_takes_precedence_over_the_original_http10_line() {
    let server = Server::start();
    let (tmp, root) = project_with_versions(
        server.addr.port(),
        ORDER,
        Some(FlowHttpVersion::Http1_1),
        HttpVersion::Http10,
    );
    let engine = Engine::start(tmp.path(), &root);
    engine.json(&["scope", "add", "127.0.0.1"], 0);

    let preview = engine.json(&["flows", "replay", "1", "--dry-run"], 0);
    assert_eq!(preview["flow"]["plan"]["version"], "HTTP/1.1");
    let line = preview["flow"]["plan"]["request"]
        .as_str()
        .expect("preview");
    assert!(line.starts_with("POST /v1/orders HTTP/1.1\r\n"), "{line}");
    assert!(server.requests().is_empty(), "preview must not connect");

    engine.json(&["flows", "replay", "1"], 0);
    assert!(server.requests()[0].starts_with(b"POST /v1/orders HTTP/1.1\r\n"));
    let stored = engine
        .reader()
        .get(FlowId(2))
        .expect("read flow")
        .expect("replayed flow");
    assert_eq!(
        stored.request_http_version(),
        Some(FlowHttpVersion::Http1_1)
    );
}

// ---- the engine ---------------------------------------------------------------------

/// An engine running in this process for the project, and the environment
/// the CLI needs to reach it.
struct Engine {
    root: PathBuf,
    vars: Vec<(&'static str, PathBuf)>,
    shutdown: Option<teapot_engine::engine::Started>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Engine {
    fn start(tmp: &Path, root: &Path) -> Self {
        let run_dir = tmp.join("run");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let vars = vec![
            ("XDG_RUNTIME_DIR", run_dir),
            ("XDG_DATA_HOME", tmp.join("data")),
            ("XDG_STATE_HOME", tmp.join("state")),
        ];
        let mut env = teapot_core::dirs::Env::new();
        for (k, v) in &vars {
            env = env.with(k, v.clone());
        }
        let mut options = teapot_engine::engine::EngineOptions::new(ProjectDir::new(root), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            teapot_engine::engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
            .expect("engine stopped cleanly");
        });
        // A hang guard, not a performance bound.
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        Self {
            root: root.to_owned(),
            vars,
            shutdown: Some(started),
            thread: Some(thread),
        }
    }

    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", &self.root)
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(&self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        for (k, v) in &self.vars {
            command.env(k, v);
        }
        let mut child = command.spawn().expect("teapot runs");
        if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(bytes).expect("stdin");
        }
        child.wait_with_output().expect("teapot runs")
    }

    fn json(&self, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all, None);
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
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    fn reader(&self) -> FlowReader {
        FlowReader::open(&ProjectDir::new(&self.root)).expect("reader")
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(started) = self.shutdown.take() {
            started.shutdown.request();
        }
        if let Some(t) = self.thread.take() {
            let joined = t.join();
            if !std::thread::panicking() {
                joined.expect("engine thread");
            }
        }
    }
}

/// Times vary run to run: zero them for the snapshots.
fn steady(mut value: Value) -> Value {
    fn walk(v: &mut Value) {
        match v {
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    if (k == "time_ms" || k == "sent_bytes") && v.is_number() {
                        *v = Value::from(0);
                    } else if k == "text" {
                        if let Value::String(s) = v {
                            *s = steady_text(s);
                        }
                    } else {
                        walk(v);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut value);
    value
}

/// `12ms` as `0ms`: a run of digits ending in `ms` before whitespace or the
/// end.
fn steady_text(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let after = &rest[digits..];
        let at_word = out.is_empty() || out.ends_with(char::is_whitespace);
        if digits > 0
            && at_word
            && after.starts_with("ms")
            && after[2..].chars().next().is_none_or(char::is_whitespace)
        {
            out.push_str("0ms");
            rest = &after[2..];
            continue;
        }
        let mut chars = rest.chars();
        if let Some(c) = chars.next() {
            out.push(c);
        }
        rest = chars.as_str();
    }
    out
}

fn ports_as_text(value: &Value, port: u16) -> Value {
    let text = crate::port_text::unport(&value.to_string(), port, "PORT");
    serde_json::from_str(&text).expect("json")
}

// ---- the tests ----------------------------------------------------------------------

/// Empty scope: exit 4 with the fix in stderr and in the JSON advice.
fn refused_while_scope_is_empty(engine: &Engine, server: &Server) {
    // Empty scope: exit 4, the `scope add` command in stderr and in the
    // JSON advice, and nothing reached the server.
    let out = engine.run(&["flows", "replay", "1"], None);
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stderr(&out).contains("teapot scope add 127.0.0.1"),
        "{}",
        stderr(&out)
    );
    let refused = engine.json(&["flows", "replay", "1"], 4);
    assert_eq!(refused["error"]["reason"], "out-of-scope", "{refused}");
    assert_eq!(refused["error"]["code"], 4, "{refused}");
    assert!(
        refused["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["command"] == "teapot scope add 127.0.0.1"),
        "{refused}"
    );
    // The dry run says the same, and still sends nothing.
    let dry = engine.json(&["flows", "replay", "1", "--dry-run"], 0);
    let would = &dry["flow"]["plan"]["would_refuse"];
    assert_eq!(would["reason"], "out-of-scope", "{dry}");
    assert_eq!(would["fix"], "teapot scope add 127.0.0.1", "{dry}");
    assert!(server.requests().is_empty(), "a refusal reached the server");
}

/// `--dry-run`: verdicts and units, and nothing reaches the server.
fn dry_run_sends_nothing(engine: &Engine, server: &Server, port: u16) {
    // --dry-run: the request, the verdicts and the units; the server sees
    // nothing.
    let dry = engine.json(
        &[
            "flows",
            "replay",
            "1",
            "--set",
            "json:items[0].qty=-1",
            "--times",
            "3",
            "--dry-run",
        ],
        0,
    );
    let plan = &dry["flow"]["plan"];
    assert_eq!(dry["flow"]["dry_run"], true);
    assert!(plan["would_refuse"].is_null(), "{dry}");
    assert!(
        plan["not_checked"]
            .as_str()
            .is_some_and(|t| t.contains("the pass")),
        "the dry run says the pass was not checked: {dry}"
    );
    assert_eq!(plan["units_needed"], 3);
    assert!(plan["units_left"].is_null(), "no pass: nothing metered");
    assert!(
        plan["request"]
            .as_str()
            .is_some_and(|r| r.contains(r#""qty":-1"#)),
        "{dry}"
    );
    let text = engine.run(&["flows", "replay", "1", "--times", "3", "--dry-run"], None);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    assert!(
        stdout(&text).contains("units        3 needed, unmetered"),
        "{}",
        stdout(&text)
    );
    insta::assert_snapshot!(
        "dry_run_text",
        crate::port_text::unport(&stdout(&text), port, "PORT")
    );
    assert!(server.requests().is_empty(), "a dry run reached the server");
}

/// The 7.3 replay in JSON and text, then `--times 3`.
fn plan_7_3_and_times(engine: &Engine, server: &Server, port: u16) {
    // Plan 7.3: one value changed, the diff summary and `Next: flows diff`.
    let replayed = engine.json(
        &["flows", "replay", "1", "--set", "json:items[0].qty=-1"],
        0,
    );
    let flow = &replayed["flow"];
    assert_eq!(flow["parent"], 1, "{replayed}");
    assert_eq!(flow["id"], 2, "{replayed}");
    assert_eq!(flow["status"], 500, "{replayed}");
    assert_eq!(flow["diff"]["status"], "changed", "{replayed}");
    assert_eq!(flow["diff"]["identical"], false, "{replayed}");
    let next = replayed["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "next")
        .expect("next");
    assert_eq!(next["message"], "teapot flows diff 1 2");
    insta::assert_json_snapshot!(
        "plan_7_3_json",
        ports_as_text(&steady(replayed.clone()), port)
    );
    let sent = server.requests();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].ends_with(br#"{"id":7,"items":[{"sku":"a1","qty":-1}],"note":"ok"}"#),
        "{}",
        String::from_utf8_lossy(&sent[0])
    );
    let lower = String::from_utf8_lossy(&sent[0]).to_ascii_lowercase();
    assert!(lower.contains("content-length: 52\r\n"), "{lower}");
    let reader = engine.reader();
    let stored = reader.get(FlowId(2)).expect("read").expect("flow 2");
    assert_eq!(stored.parent, Some(FlowId(1)));
    assert_eq!(stored.origin, Origin::Replay);
    drop(reader);
    // Committed before the command returned: `flows show` sees the whole
    // response at once.
    let shown = engine.json(&["flows", "show", "2"], 0);
    assert!(
        shown.to_string().contains(r#"\"qty\":-1"#),
        "flows show right after the replay: {shown}"
    );

    // The text form: `ID  status  length  time`, the diff, `Next:`.
    let out = engine.run(&["flows", "replay", "@-2"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with("3  200  51  "), "{text}");
    assert!(text.contains("Next: teapot flows diff 1 3"), "{text}");
    insta::assert_snapshot!("plan_7_3_text", steady_text(&text));
    // An unedited replay of a complete flow whose server answers the same
    // way is identical to its parent.
    assert!(
        text.contains("identical yes"),
        "{text}\n{}",
        engine.json(&["flows", "diff", "1", "3"], 0)
    );
    let diff = engine.json(&["flows", "diff", "1", "3"], 0);
    assert_eq!(diff["diff"]["summary"]["identical"], true, "{diff}");

    // --times 3: three flows, each with the same parent.
    let before = server.requests().len();
    let times = engine.json(&["flows", "replay", "1", "--times", "3"], 0);
    let ids: Vec<u64> = times["flow"]["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter_map(|f| f["id"].as_u64())
        .collect();
    assert_eq!(ids, [4, 5, 6], "{times}");
    // bn-z8rh: the same IDs, in order, where `requests send` has them.
    assert_eq!(
        times["flow"]["flow_ids"],
        serde_json::json!([4, 5, 6]),
        "{times}"
    );
    assert_eq!(server.requests().len(), before + 3);
    let reader = engine.reader();
    for id in &ids {
        let f = reader.get(FlowId(*id)).expect("read").expect("flow");
        assert_eq!(f.parent, Some(FlowId(1)), "flow {id}");
    }
    drop(reader);
}

/// `--raw`, `--raw-file` and `--request -`.
fn raw_bytes_and_files(engine: &Engine, server: &Server, port: u16) {
    // --raw: the server reads exactly the stored bytes.
    let raw = engine.json(&["flows", "replay", "1", "--as-sent"], 0);
    assert_eq!(raw["flow"]["parent"], 1, "{raw}");
    let last = server.requests().pop().expect("raw request");
    let mut want = order_head(port, ORDER.len()).into_bytes();
    want.extend_from_slice(ORDER);
    assert_eq!(
        String::from_utf8_lossy(&last),
        String::from_utf8_lossy(&want)
    );
    assert_eq!(last, want, "the raw bytes went exactly");

    // --raw-file and --request read files and standard input at the CLI.
    let file = engine.root.join("raw.http");
    std::fs::write(&file, &want).expect("raw file");
    engine.json(&["flows", "replay", "1", "--raw-file", "raw.http"], 0);
    assert_eq!(server.requests().pop().expect("raw file"), want);
    let edited = format!(
        "POST /v1/orders?edited=1 HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\n\r\n{{\"qty\":-1}}"
    );
    let out = engine.run(
        &["flows", "replay", "1", "--request", "-", "--json"],
        Some(edited.as_bytes()),
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let got = String::from_utf8_lossy(&server.requests().pop().expect("edited")).into_owned();
    assert!(
        got.starts_with("POST /v1/orders?edited=1 HTTP/1.1\r\n"),
        "{got}"
    );
    assert!(
        got.to_ascii_lowercase().contains("content-length: 10\r\n"),
        "Content-Length corrected: {got}"
    );
}

/// Usage errors: exit 1 with a fix, nothing sent.
fn usage_errors_send_nothing(engine: &Engine, server: &Server) {
    // Usage errors: exit 1 with a fix, nothing sent.
    let before = server.requests().len();
    for args in [
        &["flows", "replay", "1", "--times", "0"][..],
        &["flows", "replay", "1", "--as-sent", "--set", "query:a=1"],
        &["flows", "replay", "1", "--set", "nowhere:x=1"],
        &["flows", "replay", "1", "--set", "json:items[9].qty=1"],
        &["flows", "replay", "99"],
    ] {
        let out = engine.run(args, None);
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("Fix: teapot "),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    assert_eq!(server.requests().len(), before);
}

/// Bytes written and no answer: exit 2 `outcome-unknown`, the flow named,
/// and nothing sent again.
fn unknown_outcome_exits_2(engine: &Engine, server: &Server) {
    let before = server.requests().len();
    server.drop_next.store(true, Ordering::SeqCst);
    let error = engine.json(&["flows", "replay", "1"], 2);
    assert_eq!(error["error"]["reason"], "outcome-unknown", "{error}");
    let fix = error["error"]["fix"].as_str().expect("fix");
    assert!(fix.starts_with("teapot flows show "), "{error}");
    let message = error["error"]["message"].as_str().expect("message");
    assert!(message.contains("bytes written, state "), "{error}");
    assert!(
        error["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "next" && a["message"] == fix),
        "{error}"
    );
    assert_eq!(
        server.requests().len(),
        before + 1,
        "sent once, never again"
    );
    // The flow is recorded and readable, tagged outcome-unknown.
    let id: u64 = fix
        .rsplit(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .expect("id");
    let reader = engine.reader();
    let flow = reader.get(FlowId(id)).expect("read").expect("flow");
    assert!(
        flow.annotations.tags.iter().any(|t| t == "outcome-unknown"),
        "{:?}",
        flow.annotations.tags
    );
    // bn-32pm: the error and `flows show` of the flow carry one advice:
    // the server may have acted; look first; the command that sends it
    // again. The command is not run: it would send.
    let again = format!("teapot flows replay {id}");
    let said = |v: &Value| {
        v["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["type"] == "outcome-unknown")
            .cloned()
    };
    let in_error = said(&error).unwrap_or_else(|| panic!("no advice: {error}"));
    assert_eq!(in_error["command"], again, "{in_error}");
    let message = in_error["message"].as_str().expect("message");
    assert!(message.contains("the server may have acted"), "{message}");
    assert!(message.contains("look at the target before"), "{message}");
    let shown = engine.json(&["flows", "show", &id.to_string()], 0);
    assert_eq!(said(&shown), Some(in_error), "{shown}");
}

/// Every acceptance criterion against one engine: refused while scope is
/// empty, the 7.3 output, `--dry-run`, `--times 3`, `--as-sent`, and an
/// unknown outcome.
#[test]
fn replay_through_a_running_engine() {
    let server = Server::start();
    let port = server.addr.port();
    let (tmp, root) = project(port, ORDER);
    let engine = Engine::start(tmp.path(), &root);

    refused_while_scope_is_empty(&engine, &server);
    engine.json(&["scope", "add", "127.0.0.1"], 0);
    dry_run_sends_nothing(&engine, &server, port);
    plan_7_3_and_times(&engine, &server, port);
    raw_bytes_and_files(&engine, &server, port);
    usage_errors_send_nothing(&engine, &server);
    unknown_outcome_exits_2(&engine, &server);
    drop(engine);
}

#[test]
fn replay_edit_provenance_excludes_automatic_session_changes() {
    let server = Server::start();
    let port = server.addr.port();
    let (tmp, root) = project(port, ORDER);
    let engine = Engine::start(tmp.path(), &root);
    engine.json(&["scope", "add", "127.0.0.1"], 0);
    let origin = format!("http://127.0.0.1:{port}");
    engine.json(
        &[
            "sessions",
            "create",
            "tour",
            "--origin",
            &origin,
            "--header",
            "X-Tour: automatic",
        ],
        0,
    );
    engine.json(&["sessions", "use", "tour"], 0);

    engine.json(&["flows", "replay", "1"], 0);
    let reader = engine.reader();
    let automatic = reader.get(FlowId(2)).expect("read").expect("replay");
    assert!(!automatic.annotations.tags.contains("replay-edited"));
    drop(reader);
    assert!(
        String::from_utf8_lossy(&server.requests()[0])
            .to_ascii_lowercase()
            .contains("x-tour: automatic")
    );

    engine.json(&["flows", "replay", "1", "--set", "json:items[0].qty=2"], 0);
    let reader = engine.reader();
    let unchanged = reader.get(FlowId(3)).expect("read").expect("replay");
    assert!(!unchanged.annotations.tags.contains("replay-edited"));
    drop(reader);

    engine.json(
        &["flows", "replay", "1", "--set", "json:items[0].qty=-1"],
        0,
    );
    let reader = engine.reader();
    let explicit = reader.get(FlowId(4)).expect("read").expect("replay");
    assert!(explicit.annotations.tags.contains("replay-edited"));
}

#[test]
fn whole_request_editor_noop_and_change_provenance() {
    // The actual editor builds its starting text from flows.show, including
    // decoding gzip and representing an absent body as an empty text section.
    let gzip: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 42, 75, 204, 41, 77, 85, 178, 50, 172, 5, 0,
        210, 226, 209, 239, 11, 0, 0, 0,
    ];
    for coded in [false, true] {
        let server = Server::start();
        let port = server.addr.port();
        let mut request = order_request(port, if coded { gzip } else { b"" });
        if coded {
            request.headers.push("content-encoding", "gzip");
            request.raw_head = WireBytes(
                order_head(port, gzip.len())
                    .replace("\r\n\r\n", "\r\ncontent-encoding: gzip\r\n\r\n")
                    .into_bytes(),
            );
        } else {
            request.body = None;
        }
        let (tmp, root) = project_with_request(port, &request);
        let engine = Engine::start(tmp.path(), &root);
        engine.json(&["scope", "add", "127.0.0.1"], 0);
        let shown = engine.json(&["flows", "show", "1"], 0);
        let detail = serde_json::from_value(shown["flow"].clone()).expect("flow detail");
        let initial =
            teapot_tui::overlays::request_editor::request_text(&detail).expect("editor text");
        let path = root.join("editor.http");
        std::fs::write(&path, &initial).expect("editor file");
        engine.json(&["flows", "replay", "1", "--request", "editor.http"], 0);
        let unchanged = engine
            .reader()
            .get(FlowId(2))
            .expect("read")
            .expect("replay");
        assert!(
            !unchanged.annotations.tags.contains("replay-edited"),
            "coded={coded}"
        );
        let changed = initial.replacen("/v1/orders", "/changed", 1);
        std::fs::write(&path, changed).expect("editor file");
        engine.json(&["flows", "replay", "1", "--request", "editor.http"], 0);
        let changed = engine
            .reader()
            .get(FlowId(3))
            .expect("read")
            .expect("replay");
        assert!(
            changed.annotations.tags.contains("replay-edited"),
            "coded={coded}"
        );
        if coded {
            for (index, value, expected) in [(4, "1", false), (5, "2", true)] {
                let edit = format!("json:value={value}");
                engine.json(&["flows", "replay", "1", "--set", &edit], 0);
                let flow = engine
                    .reader()
                    .get(FlowId(index))
                    .expect("read")
                    .expect("replay");
                assert_eq!(
                    flow.annotations.tags.contains("replay-edited"),
                    expected,
                    "{edit}"
                );
            }
        }
    }
}

/// Captured bytes in what a dry run prints (the stored request) are escaped
/// in text and pretty output, raw only with `--raw`, and JSON-escaped in
/// `--json`.
#[test]
fn a_dry_run_escapes_captured_bytes() {
    let server = Server::start();
    let port = server.addr.port();
    let evil = b"{\"x\":\"\x1b]0;pwned\x07\x1b[2J\x1b]52;c;aGk=\x07\x00\xff\r\"}";
    let (tmp, root) = project(port, evil);
    let engine = Engine::start(tmp.path(), &root);
    engine.json(&["scope", "add", "127.0.0.1"], 0);
    for args in [
        &["flows", "replay", "1", "--dry-run"][..],
        &["flows", "replay", "1", "--dry-run", "--raw"],
    ] {
        for format in ["text", "pretty"] {
            let mut all = args.to_vec();
            all.extend(["--format", format]);
            let out = engine.run(&all, None);
            assert_eq!(code(&out), 0, "{all:?}: {}", stderr(&out));
            let text = stdout(&out);
            assert!(text.contains("pwned"), "{text}");
            let raw = all.contains(&"--raw");
            let has_control = text.chars().any(|c| c.is_control() && c != '\n');
            assert_eq!(has_control, raw, "{all:?}: {text:?}");
            assert!(!stderr(&out).chars().any(|c| c.is_control() && c != '\n'));
        }
    }
    let out = engine.run(&["flows", "replay", "1", "--dry-run", "--json"], None);
    assert!(!stdout(&out).contains('\u{1b}'), "{}", stdout(&out));
    assert!(server.requests().is_empty(), "a dry run reached the server");
    drop(engine);
}

// ---- bn-19hu: an edited target moves the replay ---------------------------------------

/// The order as `--request` text with request line `target` and `Host`
/// `host`.
fn order_text(target: &str, host: &str) -> String {
    format!(
        "POST {target} HTTP/1.1\r\nhost: {host}\r\ncontent-type: application/json\r\n\r\n{}",
        String::from_utf8_lossy(ORDER)
    )
}

/// `flows replay 1 --request <file holding text>`, with `--json`.
fn replay_text(engine: &Engine, text: &str, extra: &[&str], want: i32) -> Value {
    let file = engine.root.join("edited.http");
    std::fs::write(&file, text).expect("request file");
    let mut args = vec!["flows", "replay", "1", "--request", "edited.http"];
    args.extend_from_slice(extra);
    engine.json(&args, want)
}

/// Runs a refusal's fix exactly as printed (`teapot scope add ...`).
fn follow(engine: &Engine, fix: &str) {
    let words: Vec<&str> = fix.split_whitespace().collect();
    assert_eq!(words.first(), Some(&"teapot"), "{fix}");
    engine.json(&words[1..], 0);
}

fn heads(server: &Server) -> Vec<String> {
    server
        .requests()
        .iter()
        .map(|r| String::from_utf8_lossy(r).to_ascii_lowercase())
        .collect()
}

fn scope_entries(engine: &Engine) -> Vec<String> {
    let list = engine.json(&["scope", "list"], 0);
    list.to_string().split('"').map(str::to_owned).collect()
}

/// Lead decision 2026-11-20 (bn-19hu), counted at each peer: an
/// absolute-form target moves the replay to its origin; an out-of-scope one
/// reaches nobody and its fix, followed, makes the same send reach that
/// host; a `Host` alone keeps the destination; a dry run names the refusal
/// the send gives; the fix is never an entry already in scope.
#[test]
fn an_edited_target_moves_the_replay_and_every_fix_works() {
    let first = Server::start();
    let second = Server::start_on("127.0.0.2");
    let third = Server::start_on("127.0.0.3");
    let other_port = Server::start();
    let (tmp, root) = project(first.addr.port(), ORDER);
    let engine = Engine::start(tmp.path(), &root);
    engine.json(&["scope", "add", "127.0.0.1"], 0);
    engine.json(&["scope", "add", "127.0.0.2"], 0);
    let peers = Peers {
        first,
        second,
        third,
        other_port,
    };
    absolute_targets_move_it(&engine, &peers);
    a_host_alone_keeps_the_destination(&engine, &peers);
    the_fix_is_never_an_entry_in_scope(&engine, &peers);
    drop(engine);
}

/// The four peers of [`an_edited_target_moves_the_replay_and_every_fix_works`]:
/// the flow's destination, an in-scope second origin, an out-of-scope host,
/// and the first host on another port.
struct Peers {
    first: Server,
    second: Server,
    third: Server,
    other_port: Server,
}

/// Steps 1 and 2: an absolute-form target moves the send.
fn absolute_targets_move_it(engine: &Engine, peers: &Peers) {
    let Peers {
        first,
        second,
        third,
        ..
    } = peers;
    let pb = second.addr.port();
    let pc = third.addr.port();
    // 1. An absolute-form target to an in-scope second origin reaches it,
    //    not the flow's destination.
    let to_b = order_text(
        &format!("http://127.0.0.2:{pb}/v1/orders"),
        &format!("127.0.0.2:{pb}"),
    );
    let sent = replay_text(engine, &to_b, &[], 0);
    assert_eq!(
        sent["flow"]["destination"],
        format!("http://127.0.0.2:{pb}"),
        "{sent}"
    );
    assert_eq!(second.requests().len(), 1, "the second origin got it");
    assert!(first.requests().is_empty(), "the first origin got nothing");

    // 2. Out of scope: nobody is reached, the fix names that host, and
    //    following it makes the same send reach that host.
    let to_c = order_text(
        &format!("http://127.0.0.3:{pc}/v1/orders"),
        &format!("127.0.0.3:{pc}"),
    );
    let dry = replay_text(engine, &to_c, &["--dry-run"], 0);
    let refused = replay_text(engine, &to_c, &[], 4);
    assert_eq!(refused["error"]["reason"], "out-of-scope", "{refused}");
    let fix = refused["error"]["fix"].as_str().expect("fix").to_owned();
    assert_eq!(fix, "teapot scope add 127.0.0.3", "{refused}");
    assert_eq!(
        dry["flow"]["plan"]["would_refuse"]["fix"],
        fix.as_str(),
        "{dry}"
    );
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(&format!("http://127.0.0.3:{pc}")),
        "{refused}"
    );
    assert!(third.requests().is_empty() && first.requests().is_empty());
    assert_eq!(second.requests().len(), 1);
    follow(engine, &fix);
    replay_text(engine, &to_c, &[], 0);
    assert_eq!(
        third.requests().len(),
        1,
        "the fix made the send reach 127.0.0.3"
    );
    assert_eq!(first.requests().len(), 0);
}

/// Step 3: a Host alone keeps the destination; a dry run names the send's refusal.
fn a_host_alone_keeps_the_destination(engine: &Engine, peers: &Peers) {
    let Peers { first, second, .. } = peers;
    let pa = first.addr.port();
    let pb = second.addr.port();
    // 3. A Host alone keeps the destination and sends the edited Host.
    engine.json(
        &[
            "flows",
            "replay",
            "1",
            "--header",
            &format!("Host: 127.0.0.2:{pb}"),
        ],
        0,
    );
    let got = heads(first);
    assert_eq!(got.len(), 1, "the flow's destination got it");
    assert!(
        got[0].contains(&format!("host: 127.0.0.2:{pb}\r\n")),
        "{}",
        got[0]
    );
    assert_eq!(second.requests().len(), 1, "the Host did not move it");
    let host_only = order_text("/v1/orders", "127.0.0.2");
    replay_text(engine, &host_only, &[], 0);
    assert_eq!(heads(first).len(), 2);
    assert!(heads(first)[1].contains("host: 127.0.0.2\r\n"));

    // An out-of-scope Host: the refusal says where it would go, the dry run
    // says the same, and the fix lets that Host through to the same
    // destination, as it says.
    let header = ["--header", "Host: 127.0.0.9"];
    let mut args = vec!["flows", "replay", "1"];
    args.extend_from_slice(&header);
    let refused = engine.json(&args, 4);
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(&format!(
            "the request would go to http://127.0.0.1:{pa} with Host 127.0.0.9"
        )),
        "{refused}"
    );
    assert!(!message.contains("Host header 1"), "{refused}");
    let fix = refused["error"]["fix"].as_str().expect("fix").to_owned();
    assert_eq!(fix, "teapot scope add 127.0.0.9");
    args.push("--dry-run");
    let dry = engine.json(&args, 0);
    assert_eq!(
        dry["flow"]["plan"]["would_refuse"]["reason"],
        "out-of-scope"
    );
    assert_eq!(dry["flow"]["plan"]["would_refuse"]["fix"], fix.as_str());
    args.pop();
    assert_eq!(heads(first).len(), 2, "nothing was sent");
    follow(engine, &fix);
    engine.json(&args, 0);
    let got = heads(first);
    assert_eq!(
        got.len(),
        3,
        "the fix sent it to the destination, as it said"
    );
    assert!(got[2].contains("host: 127.0.0.9\r\n"), "{}", got[2]);

    // A dry run names the refusal the send gives: a Host that disagrees
    // with the absolute-form target is refused before scope.
    let disagree = order_text(
        &format!("http://127.0.0.2:{pb}/v1/orders"),
        &format!("127.0.0.1:{pa}"),
    );
    let dry = replay_text(engine, &disagree, &["--dry-run"], 0);
    let refused = replay_text(engine, &disagree, &[], 4);
    assert_eq!(
        dry["flow"]["plan"]["would_refuse"]["reason"], refused["error"]["reason"],
        "{dry} vs {refused}"
    );
    assert_eq!(
        dry["flow"]["plan"]["would_refuse"]["message"], refused["error"]["message"],
        "{dry} vs {refused}"
    );
    assert_eq!(second.requests().len(), 1, "nothing sent");
}

/// Step 4: with only the destination's origin in scope.
fn the_fix_is_never_an_entry_in_scope(engine: &Engine, peers: &Peers) {
    let Peers {
        first, other_port, ..
    } = peers;
    let pa = first.addr.port();
    let pd = other_port.addr.port();
    // 4. The scope covers the destination's origin only (the S key's entry):
    //    the fix is never that entry.
    engine.json(&["scope", "clear"], 0);
    engine.json(&["scope", "add", &format!("http://127.0.0.1:{pa}")], 0);
    // A Host naming another port: no one-port entry covers both ports.
    let other_host = order_text("/v1/orders", &format!("127.0.0.1:{pd}"));
    let refused = replay_text(engine, &other_host, &[], 4);
    let fix = refused["error"]["fix"].as_str().expect("fix").to_owned();
    assert_eq!(fix, "teapot scope add 127.0.0.1", "{refused}");
    assert!(
        !scope_entries(engine).contains(&"127.0.0.1".to_owned()),
        "the fix is not already in scope"
    );
    follow(engine, &fix);
    replay_text(engine, &other_host, &[], 0);
    assert_eq!(heads(first).len(), 4, "the fix sent it");
    // An absolute target on the other port: the narrow origin to add.
    engine.json(&["scope", "clear"], 0);
    engine.json(&["scope", "add", &format!("http://127.0.0.1:{pa}")], 0);
    let to_d = order_text(
        &format!("http://127.0.0.1:{pd}/v1/orders"),
        &format!("127.0.0.1:{pd}"),
    );
    let refused = replay_text(engine, &to_d, &[], 4);
    let fix = refused["error"]["fix"].as_str().expect("fix").to_owned();
    assert_eq!(
        fix,
        format!("teapot scope add http://127.0.0.1:{pd}"),
        "{refused}"
    );
    assert_eq!(other_port.requests().len(), 0);
    follow(engine, &fix);
    replay_text(engine, &to_d, &[], 0);
    assert_eq!(
        other_port.requests().len(),
        1,
        "the fix sent it to the other port"
    );
    assert_eq!(heads(first).len(), 4);
}
