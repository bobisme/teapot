//! Process tests of `flows list|show|tail|export` (bn-30v): the built binary
//! with no engine, over a project whose flows went in through the real store
//! writer. The CLI reaches no engine yet (bn-2rt), so these are the offline
//! handlers; the engine side is `teapot-engine/tests/flows_commands.rs`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_store::blob::BlobConfig;
use teapot_store::project::ProjectDir;
use teapot_store::queue::Sender;
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

/// One flow to store.
pub struct Spec {
    pub method: &'static [u8],
    pub host: &'static str,
    pub path: Vec<u8>,
    pub status: u16,
    pub request_headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub content_type: &'static [u8],
    pub body: Vec<u8>,
}

/// Shared with `snapshots.rs` (bn-2nv).
pub fn spec(path: &str) -> Spec {
    Spec {
        method: b"GET",
        host: "api.example.com",
        path: path.as_bytes().to_vec(),
        status: 200,
        request_headers: vec![(b"host".to_vec(), b"api.example.com".to_vec())],
        content_type: b"text/plain",
        body: b"ok\n".to_vec(),
    }
}

fn headers(pairs: &[(Vec<u8>, Vec<u8>)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in pairs {
        h.push(n.clone(), v.clone());
    }
    h
}

fn flow(s: Spec) -> Flow {
    let mut done = Timing::starting(T0);
    done.body_done = Some(T0 + time::Duration::milliseconds(83));
    Flow {
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: s.host.to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(s.method.to_vec()),
                target: WireBytes(s.path),
                version: HttpVersion::Http11,
            }),
            headers: headers(&s.request_headers),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(T0),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: s.status,
                reason: WireBytes(b"OK".to_vec()),
            }),
            headers: headers(&[(b"content-type".to_vec(), s.content_type.to_vec())]),
            body: Some(Body::complete_bytes(s.body)),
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
    let res = flow.response.as_ref().expect("response");
    send(
        tx,
        Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))),
    );
    let body = res.body.as_ref().expect("body");
    let end = BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
        .expect("body");
    send(tx, Record::Body(Box::new(end)));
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

/// A project at `<tmp>/p` holding `flows`, committed, with the engine lock
/// released again (as after `proxy stop`).
pub fn project(flows: Vec<Spec>) -> (tempfile::TempDir, std::path::PathBuf) {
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
    for s in flows {
        put(&tx, &flow(s));
    }
    drop(tx);
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(Instant::now() < deadline, "the writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("shutdown");
    drop(acquired);
    (tmp, root)
}

/// Runs the binary on `root` with text output (stdout is a pipe).
fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

/// No byte that a terminal acts on, other than line feed.
fn assert_inert(text: &str) {
    for (i, c) in text.char_indices() {
        let control = c.is_control() && c != '\n';
        assert!(!control, "control {c:?} at {i} in {text:?}");
    }
}

#[test]
fn list_prints_the_plan_example_row_and_the_next_command() {
    let (_tmp, root) = project(vec![Spec {
        method: b"POST",
        path: b"/v1/orders".to_vec(),
        status: 500,
        content_type: b"application/json",
        body: vec![b'x'; 1229],
        ..spec("/")
    }]);
    let out = run(&root, &["flows", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "1  POST  api.example.com  /v1/orders  500  1.2kb  json  83ms\nNext: teapot flows show 1\n"
    );
    // `--fields` picks columns; JSON carries every field.
    let out = run(&root, &["flows", "list", "--fields", "id,status"]);
    assert_eq!(stdout(&out), "1  500\nNext: teapot flows show 1\n");
    let out = run(&root, &["flows", "list", "--json"]);
    let v = json(&out);
    let row = &v["flows"][0];
    for key in [
        "id", "method", "host", "path", "status", "size", "type", "time", "length", "time_ms",
    ] {
        assert!(row.get(key).is_some(), "{key}: {row}");
    }
    let out = run(&root, &["flows", "list", "--count"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("matched   1"), "{}", stdout(&out));
}

#[test]
fn list_pages_with_a_cursor_and_says_how_to_continue() {
    let (_tmp, root) = project((0..5).map(|i| spec(&format!("/{i}"))).collect());
    let mut seen = Vec::new();
    let mut args = vec![
        "flows".to_owned(),
        "list".to_owned(),
        "--limit".to_owned(),
        "2".to_owned(),
    ];
    for _ in 0..10 {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let with_json = [refs.as_slice(), &["--json"]].concat();
        let out = run(&root, &with_json);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let v = json(&out);
        seen.extend(
            v["flows"]
                .as_array()
                .expect("rows")
                .iter()
                .map(|r| r["id"].as_u64().expect("id")),
        );
        let next = v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .find(|a| a["type"] == "next-page")
            .and_then(|a| a["command"].as_str())
            .map(str::to_owned);
        let Some(next) = next else { break };
        args = next.split(' ').skip(1).map(str::to_owned).collect();
    }
    assert_eq!(seen, [5, 4, 3, 2, 1]);
}

#[test]
fn a_filter_syntax_error_is_a_usage_error() {
    let (_tmp, root) = project(vec![spec("/")]);
    let out = run(&root, &["flows", "list", "stauts:500"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("invalid filter at column 1"), "{err}");
    assert!(err.contains("teapot flows list status:500"), "{err}");
    let out = run(&root, &["flows", "list", "stauts:500", "--json"]);
    assert_eq!(code(&out), 1);
    assert_eq!(stdout(&out), "");
    let v: Value = serde_json::from_str(stderr(&out).trim()).expect("json error");
    assert_eq!(v["error"]["reason"], "invalid-filter", "{v}");
}

#[test]
fn hostile_content_is_neutralised_in_text_output() {
    let evil = b"\x1b]0;pwned\x07\x1b[2J\x1b]52;c;aGk=\x07\x00\xff\xfe\r".to_vec();
    let (_tmp, root) = project(vec![Spec {
        path: b"/\x1b[31mred\x00".to_vec(),
        request_headers: vec![
            (b"x-evil".to_vec(), evil.clone()),
            (b"x-huge".to_vec(), vec![b'h'; 100_000]),
        ],
        body: [&b"body\x1b[2J\x1b]8;;http://x\x07\r\n"[..], &evil].concat(),
        ..spec("/")
    }]);
    for args in [
        &["flows", "list"][..],
        &["flows", "show", "1"],
        &["flows", "show", "1", "--stored"],
        &["flows", "show", "@last", "--binary"],
        &["flows", "export", "1", "--as", "curl"],
    ] {
        let out = run(&root, args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        let text = stdout(&out);
        if args[1] != "export" {
            assert_inert(&text);
        }
        assert_inert(&stderr(&out));
        assert!(
            text.len() < 80_000,
            "{args:?}: the huge header is cut ({} bytes)",
            text.len()
        );
    }
    let out = run(&root, &["flows", "show", "1"]);
    let text = stdout(&out);
    assert!(text.contains("x-evil: \\x1b]0;pwned\\x07"), "{text}");
    assert!(text.contains("[cut: 8192 of 100000 bytes shown]"), "{text}");
}

#[test]
fn show_says_a_cut_body_is_cut() {
    let (_tmp, root) = project(vec![Spec {
        body: vec![b'a'; 4096],
        ..spec("/")
    }]);
    let out = run(&root, &["flows", "show", "1", "--max-body", "10"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("Warn: flow 1: the response body is cut: 10 bytes shown of 4096"),
        "{text}"
    );
    assert!(
        text.contains("teapot flows show 1 --part response --max-body 1048576"),
        "{text}"
    );
    let v = json(&run(
        &root,
        &["flows", "show", "1", "--max-body", "10", "--json"],
    ));
    assert_eq!(v["flow"]["response_body_info"]["whole"], false);
}

#[test]
fn tail_without_an_engine_says_how_to_start_one() {
    let (_tmp, root) = project(vec![spec("/")]);
    let out = run(&root, &["flows", "tail"]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("teapot proxy start"),
        "{}",
        stderr(&out)
    );
    let out = run(&root, &["flows", "tail", "stauts:1"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}

#[test]
fn export_to_stdout_and_to_a_private_file() {
    let (_tmp, root) = project(vec![Spec {
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (b"authorization".to_vec(), b"Bearer sekrit".to_vec()),
        ],
        ..spec("/")
    }]);
    // curl is complete: the file's text on stdout, the notice on stderr.
    let out = run(&root, &["flows", "export", "1", "--as", "curl"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("\ncurl \\\n"), "{}", stdout(&out));
    assert!(stdout(&out).contains("Bearer sekrit"));
    assert!(!stdout(&out).contains("Warn:"), "{}", stdout(&out));
    assert!(stderr(&out).contains("Warn:"), "{}", stderr(&out));

    // A HAR is redacted unless --no-redact; the file is 0600.
    let file = root.join("out.har");
    let out = run(&root, &["flows", "export", "1", "--output", "out.har"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let mode = std::fs::metadata(&file).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        !std::fs::read_to_string(&file)
            .expect("har")
            .contains("sekrit")
    );
    assert!(!stderr(&out).contains("Warn:"), "{}", stderr(&out));

    let out = run(
        &root,
        &[
            "flows",
            "export",
            "1",
            "--no-redact",
            "--output",
            "full.har",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        std::fs::read_to_string(root.join("full.har"))
            .expect("har")
            .contains("sekrit")
    );
    assert!(stderr(&out).contains("Warn:"), "{}", stderr(&out));
    let mode = std::fs::metadata(root.join("full.har"))
        .expect("file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // JSON keeps the envelope.
    let v = json(&run(
        &root,
        &["flows", "export", "1", "--as", "httpie", "--json"],
    ));
    assert!(v["export"]["content"].as_str().is_some(), "{v}");
}

/// The same commands from the binary while an engine runs on the project:
/// the CLI finds it by its control socket and the engine answers.
#[test]
fn through_a_running_engine() {
    let (tmp, root) = project(vec![spec("/a"), spec("/b")]);
    std::fs::write(root.join(".teapot/config.toml"), "[proxy]\nport = 0\n").expect("config");
    let run_dir = tmp.path().join("run");
    std::fs::create_dir_all(&run_dir).expect("run dir");
    let vars = [
        ("XDG_RUNTIME_DIR", run_dir),
        ("XDG_DATA_HOME", tmp.path().join("data")),
        ("XDG_STATE_HOME", tmp.path().join("state")),
    ];
    let mut env = teapot_core::dirs::Env::new();
    for (k, v) in &vars {
        env = env.with(k, v.clone());
    }
    let mut options = teapot_engine::engine::EngineOptions::new(ProjectDir::new(&root), env);
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = std::sync::mpsc::channel();
    let engine = std::thread::spawn(move || {
        teapot_engine::engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // A hang guard, not a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("the engine started");
    let cli = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(&root)
            .env("HOME", &root)
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null());
        for (k, v) in &vars {
            command.env(k, v);
        }
        command.output().expect("teapot runs")
    };

    let out = cli(&["flows", "list", "--fields", "id,path"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out), "2  /b\n1  /a\nNext: teapot flows show 2\n");
    // A relative --output is the caller's directory, not the engine's.
    let out = cli(&["flows", "export", "1", "--output", "one.har"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let mode = std::fs::metadata(root.join("one.har"))
        .expect("har")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // tail works with an engine: the replay, then the end at --max.
    let out = cli(&["flows", "tail", "--since", "0", "--max", "2", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let lines: Vec<Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).expect("json line"))
        .collect();
    assert!(
        lines
            .iter()
            .any(|l| l.to_string().contains("\"max-reached\"")),
        "{lines:?}"
    );
    let out = cli(&["flows", "tail", "stauts:1"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));

    started.shutdown.request();
    engine
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}
