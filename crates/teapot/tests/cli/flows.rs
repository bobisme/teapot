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
    Origin, Provenance, Request, RequestLine, Response, ResponseRepresentation, Scheme, ServerTls,
    StatusLine, Timing, TlsFacts, Verification, WireBytes,
};
use teapot_store::blob::BlobConfig;
use teapot_store::project::ProjectDir;
use teapot_store::queue::Sender;
use teapot_store::record::{
    Annotation, AnnotationChange, BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record,
};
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
    /// A flow that ended in this error with no response (a refusal reads
    /// `refused (<code>): <message>`).
    pub error: Option<&'static str>,
    /// A response with no body.
    pub no_body: bool,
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
        error: None,
        no_body: false,
    }
}

fn headers(pairs: &[(Vec<u8>, Vec<u8>)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in pairs {
        h.push(n.clone(), v.clone());
    }
    h
}

pub fn flow(s: Spec) -> Flow {
    let (error, no_body) = (s.error, s.no_body);
    let mut flow = full_flow(s);
    if let Some(error) = error {
        flow.state = FlowState::Error;
        flow.response = None;
        flow.error = Some(error.to_owned());
    }
    if no_body && let Some(r) = flow.response.as_mut() {
        r.body = None;
    }
    flow
}

fn full_flow(s: Spec) -> Flow {
    let mut done = Timing::starting(T0);
    done.body_done = Some(T0 + time::Duration::milliseconds(83));
    Flow {
        http_version: None,
        h2_stream: None,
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
        connection: ConnectionFacts {
            upstream_response_representation: ResponseRepresentation::PhysicalUpstream,
            ..ConnectionFacts::default()
        },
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
    if let Some(body) = flow.request.body.as_ref() {
        let end = BodyEnd::from_body(
            id,
            MessageKind::Request,
            body,
            None,
            flow.request.trailers.clone(),
        )
        .expect("body");
        send(tx, Record::Body(Box::new(end)));
    } else if let Some(done_at) = flow.request.timing.body_done {
        // Its end, with no body recorded.
        send(
            tx,
            Record::MessageDone(teapot_store::record::MessageDone {
                flow: id,
                kind: MessageKind::Request,
                done_at,
            }),
        );
    }
    if let Some(sent) = flow.request_sent.as_ref() {
        send(
            tx,
            Record::Head(Box::new(MessageHead::from_request(
                id,
                MessageKind::RequestSent,
                sent,
            ))),
        );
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
    for tag in &flow.annotations.tags {
        send(
            tx,
            Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::AddTag(tag.clone()),
            }),
        );
    }
    // bn-2u1k: `api infer` attributes operations to sessions.
    if let Some(session) = &flow.annotations.session {
        send(
            tx,
            Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::Session(Some(session.clone())),
            }),
        );
    }
    send(
        tx,
        Record::FlowEnd(FlowEnd {
            flow: id,
            state: flow.state,
            ended_at: T0 + time::Duration::seconds(1),
            error: flow.error.clone(),
            tunnel: None,
        }),
    );
}

/// A project at `<tmp>/p` holding `flows`, committed, with the engine lock
/// released again (as after `proxy stop`).
pub fn project(flows: Vec<Spec>) -> (tempfile::TempDir, std::path::PathBuf) {
    store_flows(&flows.into_iter().map(flow).collect::<Vec<_>>())
}

/// [`project`] for flows built by the caller (for instance with a sent form).
pub fn store_flows(flows: &[Flow]) -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    write_flows(&root, flows);
    (tmp, root)
}

/// Writes `specs` into the project at `root` (no engine running on it).
pub fn add_flows(root: &Path, specs: Vec<Spec>) {
    write_flows(root, &specs.into_iter().map(flow).collect::<Vec<_>>());
}

/// Writes `flows` as built into the project at `root` (no engine running
/// on it; bn-3a33: a scan's own flows, as a large scan leaves them).
pub fn write_flows(root: &Path, flows: &[Flow]) {
    let dir = ProjectDir::new(root);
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
    for f in flows {
        put(&tx, f);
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
        "id  method  host             path        status  size   type  time  refused\n\
         1   POST    api.example.com  /v1/orders  500     1.2kb  json  83ms  -\n\
         Next: teapot flows show 1\n"
    );
    // bn-20av: without the header the row is the plan's example exactly.
    let out = run(&root, &["flows", "list", "--no-header"]);
    assert_eq!(
        stdout(&out),
        "1  POST  api.example.com  /v1/orders  500  1.2kb  json  83ms  -\nNext: teapot flows show 1\n"
    );
    // `--fields` picks columns; JSON carries every field.
    let out = run(&root, &["flows", "list", "--fields", "id,status"]);
    assert_eq!(
        stdout(&out),
        "id  status\n1   500\nNext: teapot flows show 1\n"
    );
    let out = run(&root, &["flows", "list", "--json"]);
    let v = json(&out);
    let row = &v["flows"][0];
    for key in [
        "id", "method", "host", "path", "status", "size", "type", "time", "length", "time_ms",
        "refused",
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

/// bn-32pm: one bare word that is an `is:` value or a filter key, and no
/// match: what was meant, with the command (run as printed). A bare word
/// still matches what it did; a match or another word gets no advice.
#[test]
fn a_bare_word_that_names_a_flag_says_what_was_meant() {
    let (_tmp, root) = project(vec![spec("/"), spec("/refused-page")]);
    let advice = |args: &[&str]| -> Option<Value> {
        let out = run(&root, &[args, &["--json"]].concat());
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        json(&out)["advice"]
            .as_array()
            .and_then(|a| a.iter().find(|a| a["type"] == "bare-word").cloned())
    };
    // `refused` is in a URL here: it matches, no advice.
    assert!(advice(&["flows", "list", "refused"]).is_none());
    let hint = advice(&["flows", "list", "intercepted"]).expect("the is: hint");
    assert_eq!(
        hint["command"], "teapot flows list is:intercepted",
        "{hint}"
    );
    assert!(
        hint["message"]
            .as_str()
            .is_some_and(|m| m.contains("did you mean is:intercepted")),
        "{hint}"
    );
    let out = run(&root, &["flows", "list", "is:intercepted"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // A filter key: the help, which runs.
    let key = advice(&["flows", "list", "status"]).expect("the key hint");
    assert_eq!(key["command"], "teapot flows list --help", "{key}");
    assert!(advice(&["flows", "list", "nothing-like-it"]).is_none());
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

/// A recorded request edit shows the sent head and an edit note.
#[test]
fn show_prints_the_head_as_sent_and_a_note_when_teapot_changed_it() {
    let mut changed = full_flow(spec("/changed"));
    let mut sent = changed.request.clone();
    sent.timing.headers_done = Some(T0);
    sent.headers
        .push(b"x-added".to_vec(), b"by-a-hook".to_vec());
    changed.request_sent = Some(sent);
    changed.annotations.tags.insert("edited-content".into());
    let mut same = full_flow(spec("/same"));
    same.request_sent = Some(same.request.clone());
    let (_tmp, root) = store_flows(&[changed, same]);

    let out = run(&root, &["flows", "show", "1", "--part", "headers"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let sent_at = text
        .find("request_sent_head")
        .unwrap_or_else(|| panic!("{text}"));
    assert!(text[sent_at..].contains("x-added: by-a-hook"), "{text}");
    assert!(!text[..sent_at].contains("x-added"), "{text}");
    assert!(text.contains("Teapot recorded a request edit"), "{text}");

    let out = run(&root, &["flows", "show", "2", "--part", "headers"]);
    let text = stdout(&out);
    assert!(!text.contains("request_sent_head"), "{text}");
    assert!(!text.contains("changed the request"), "{text}");

    let v = json(&run(&root, &["flows", "show", "1", "--json"]));
    assert!(
        v["flow"]["request_sent_head"]
            .as_str()
            .is_some_and(|h| h.contains("x-added")),
        "{v}"
    );
}

#[test]
fn show_warns_when_upstream_verification_was_overridden() {
    let mut flow = full_flow(spec("/hello"));
    flow.connection.server_tls = Some(ServerTls {
        facts: TlsFacts {
            version: "TLSv1_3".into(),
            cipher: "test cipher".into(),
            sni: None,
            alpn: None,
        },
        chain: Vec::new(),
        verification: Verification::Failed {
            reason: "UnknownIssuer".into(),
            overridden: true,
        },
    });
    let (_tmp, root) = store_flows(&[flow]);
    let shown = json(&run(&root, &["flows", "show", "1", "--json"]));
    assert!(
        shown["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|item| {
                item["type"] == "upstream-tls-verification-overridden" && item["level"] == "warn"
            })
    );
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

// bn-1ti: the TUI reads long bodies a window at a time, as bytes.
#[test]
fn show_reads_a_window_of_a_body_as_base64() {
    let body: Vec<u8> = (0..4096_u32).map(|i| b'a' + (i % 26) as u8).collect();
    let (_tmp, root) = project(vec![Spec {
        body: body.clone(),
        ..spec("/")
    }]);
    let args = [
        "flows",
        "show",
        "1",
        "--part",
        "response",
        "--offset",
        "100",
        "--max-body",
        "10",
        "--base64",
        "--json",
    ];
    let v = json(&run(&root, &args));
    let (got, _) = teapot_core::codec_text::b64::decode(
        v["flow"]["response_body_base64"].as_str().expect("base64"),
        1024,
    )
    .expect("decodes");
    assert_eq!(got, &body[100..110]);
    assert!(v["flow"]["response_body"].is_null(), "bytes only: {v}");
    let info = &v["flow"]["response_body_info"];
    assert_eq!(info["whole"], false, "{info}");
    assert_eq!(
        info["rest"],
        "teapot flows show 1 --part response --offset 110 --max-body 10"
    );
    let end = json(&run(
        &root,
        &[
            "flows", "show", "1", "--offset", "4090", "--base64", "--json",
        ],
    ));
    assert_eq!(end["flow"]["response_body_info"]["shown"], 6);
    assert!(end["flow"]["response_body_info"]["rest"].is_null());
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
    // bn-gg3q: flows tail is engine-only in the command table, so the
    // refusal comes before the filter is read.
    let out = run(&root, &["flows", "tail", "stauts:1"]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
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

#[test]
fn clearance_originated_received_and_sent_views_never_expose_identity() {
    const COOKIE: &str = "CLI-clearance-cookie-originated-91";
    const AGENT: &str = "CLI-clearance-agent-originated-91";
    const HINT: &str = "CLI-clearance-hint-originated-91";
    const ORDINARY: &str = "CLI-ordinary-agent-visible-91";

    let mut clearance = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"cookie".to_vec(),
                format!("cf_clearance={COOKIE}").into_bytes(),
            ),
            (b"user-agent".to_vec(), AGENT.as_bytes().to_vec()),
            (b"sec-ch-ua".to_vec(), HINT.as_bytes().to_vec()),
        ],
        ..spec("/originated-clearance")
    });
    let clearance_head = format!(
        "GET /originated-clearance HTTP/1.1\r\nHost: api.example.com\r\nCookie: cf_clearance={COOKIE}\r\nUser-Agent: {AGENT}\r\nSec-CH-UA: {HINT}\r\n\r\n"
    );
    clearance.request.raw_head = WireBytes(clearance_head.into_bytes());
    // ReplayClient capture shape: the post-hook request is kept as Request,
    // and the serialized request is also kept as RequestSent.
    clearance.request_sent = Some(clearance.request.clone());
    clearance.provenance = Provenance::Clearance;

    let mut ordinary = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (b"user-agent".to_vec(), ORDINARY.as_bytes().to_vec()),
        ],
        ..spec("/ordinary")
    });
    ordinary.request.raw_head = WireBytes(
        format!(
            "GET /ordinary HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: {ORDINARY}\r\n\r\n"
        )
        .into_bytes(),
    );
    let (_tmp, root) = store_flows(&[clearance, ordinary]);

    let remove = run(
        &root,
        &["flows", "tag", "1", "clearance:api.example.com", "--remove"],
    );
    assert_eq!(code(&remove), 1, "{}", stderr(&remove));
    assert!(stderr(&remove).contains("reserved"), "{}", stderr(&remove));
    let spoof = run(&root, &["flows", "tag", "2", "clearance:api.example.com"]);
    assert_eq!(code(&spoof), 1, "{}", stderr(&spoof));
    assert!(stderr(&spoof).contains("reserved"), "{}", stderr(&spoof));

    for args in [
        &["flows", "show", "1"][..],
        &["flows", "show", "1", "--json"],
        &[
            "flows",
            "export",
            "1",
            "--as",
            "raw",
            "--part",
            "request-received",
            "--no-redact",
        ],
        &[
            "flows",
            "export",
            "1",
            "--as",
            "raw",
            "--part",
            "request",
            "--no-redact",
        ],
    ] {
        let out = run(&root, args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        let shown = stdout(&out);
        for marker in [COOKIE, AGENT, HINT] {
            assert!(!shown.contains(marker), "{args:?} leaked {marker}: {shown}");
        }
        assert!(shown.contains("[REDACTED]"), "{args:?}: {shown}");
    }

    for args in [
        &["flows", "show", "2"][..],
        &[
            "flows",
            "export",
            "2",
            "--as",
            "raw",
            "--part",
            "request-received",
            "--no-redact",
        ],
    ] {
        let out = run(&root, args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        assert!(
            stdout(&out).contains(ORDINARY),
            "{args:?}: {}",
            stdout(&out)
        );
    }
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
    assert_eq!(
        stdout(&out),
        "id  path\n2   /b\n1   /a\nNext: teapot flows show 2\n"
    );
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

const REFUSAL: &str = "refused (browser-own-traffic): clients2.google.com is the browser's own service call; fix: expected";

#[test]
fn a_refused_flow_is_marked_filterable_and_explained() {
    let (_tmp, root) = project(vec![
        spec("/ok"),
        Spec {
            path: b"/time".to_vec(),
            error: Some(REFUSAL),
            ..spec("/")
        },
    ]);
    let v = json(&run(&root, &["flows", "list", "--json"]));
    let rows = v["flows"].as_array().expect("rows");
    assert_eq!(rows[0]["refused"], "browser-own-traffic", "{v}");
    assert!(rows[1]["refused"].is_null(), "{v}");
    let v = json(&run(&root, &["flows", "list", "is:refused", "--json"]));
    assert_eq!(v["flows"].as_array().expect("rows").len(), 1, "{v}");
    assert_eq!(v["flows"][0]["id"], 2);
    // A flow without an error is not refused (bn-2p5n: no NULL drops it).
    let v = json(&run(&root, &["flows", "list", "not is:refused", "--json"]));
    assert_eq!(v["flows"].as_array().expect("rows").len(), 1, "{v}");
    assert_eq!(v["flows"][0]["id"], 1);
    let text = stdout(&run(&root, &["flows", "list", "is:refused"]));
    assert!(text.contains("browser-own-traffic"), "{text}");
    // `is:error` still finds it; a plain flow is not refused.
    let v = json(&run(
        &root,
        &["flows", "list", "is:error", "--count", "--json"],
    ));
    assert_eq!(v["flows"]["matched"], 1, "{v}");
    let v = json(&run(&root, &["flows", "show", "2", "--json"]));
    assert_eq!(v["flow"]["refused"], "browser-own-traffic", "{v}");
    assert_eq!(v["flow"]["reason"], "browser-own-traffic", "{v}");
}

#[test]
fn state_is_a_filter_field_and_status_is_not_state() {
    let (_tmp, root) = project(vec![
        spec("/ok"),
        Spec {
            error: Some(REFUSAL),
            ..spec("/e")
        },
    ]);
    for (filter, ids) in [
        ("state:complete", vec![1]),
        ("state:error", vec![2]),
        ("state:live", vec![]),
        ("not state:error", vec![1]),
    ] {
        let v = json(&run(&root, &["flows", "list", filter, "--json"]));
        let got: Vec<u64> = v["flows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|r| r["id"].as_u64().expect("id"))
            .collect();
        assert_eq!(got, ids, "{filter}");
    }
    // bn-2nvu: `--filter` is the same filter as the words, as `sitemap show`
    // takes it; both forms add terms.
    for args in [
        vec!["flows", "list", "--filter", "state:error", "--json"],
        vec!["flows", "list", "--filter=state:error", "--json"],
        vec![
            "flows",
            "list",
            "not",
            "--filter",
            "state:complete",
            "--json",
        ],
    ] {
        let v = json(&run(&root, &args));
        let got: Vec<u64> = v["flows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|r| r["id"].as_u64().expect("id"))
            .collect();
        assert_eq!(got, [2], "{args:?}");
    }
    // `status:live` is an HTTP-status test and says so.
    let out = run(&root, &["flows", "list", "status:live"]);
    assert_eq!(code(&out), 1);
    let out = run(&root, &["flows", "list", "state:nope"]);
    assert!(stderr(&out).contains("one of live"), "{}", stderr(&out));
}

#[test]
fn show_states_a_missing_body_and_why() {
    let (_tmp, root) = project(vec![
        Spec {
            status: 204,
            no_body: true,
            ..spec("/")
        },
        Spec {
            error: Some(REFUSAL),
            ..spec("/e")
        },
    ]);
    let text = stdout(&run(&root, &["flows", "show", "1"]));
    assert!(
        text.contains("no response body captured (state complete: a 204 response has no body)"),
        "{text}"
    );
    let v = json(&run(&root, &["flows", "show", "1", "--json"]));
    let info = &v["flow"]["response_body_info"];
    assert_eq!(info["captured"], 0, "{v}");
    assert_eq!(info["whole"], false);
    assert!(info["omitted"].as_str().expect("omitted").contains("204"));
    let v = json(&run(&root, &["flows", "show", "2", "--json"]));
    assert_eq!(v["flow"]["response_body_info"]["captured"], 0, "{v}");
    let text = stdout(&run(&root, &["flows", "show", "2"]));
    assert!(
        text.contains("teapot refused to send this flow (browser-own-traffic)"),
        "{text}"
    );
    // Asking for headers only does not claim anything about bodies.
    let v = json(&run(
        &root,
        &["flows", "show", "1", "--part", "headers", "--json"],
    ));
    assert!(v["flow"].get("response_body_info").is_none(), "{v}");
}

/// bn-3ior: an ordinary bodyless GET says nothing about a request body; a
/// request that declares a body (a GET with `Content-Length`, a POST) whose
/// capture is missing keeps the note.
#[test]
fn show_notes_a_missing_request_body_only_when_one_was_expected() {
    let with_length = |n: &[u8]| vec![(b"content-length".to_vec(), n.to_vec())];
    let (_tmp, root) = project(vec![
        spec("/plain"),
        Spec {
            request_headers: with_length(b"5"),
            ..spec("/get-with-body")
        },
        Spec {
            method: b"POST",
            ..spec("/post-no-framing")
        },
        Spec {
            method: b"POST",
            request_headers: with_length(b"0"),
            ..spec("/post-empty")
        },
    ]);
    let note = |id: &str| {
        let v = json(&run(&root, &["flows", "show", id, "--json"]));
        let noted = v["advice"].as_array().is_some_and(|a| {
            a.iter().any(|x| {
                x["type"] == "no-body"
                    && x["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("no request body"))
            })
        });
        (noted, v["flow"]["request_body_info"]["omitted"].clone())
    };
    let (noted, omitted) = note("1");
    assert!(!noted, "bodyless GET: no note");
    assert_eq!(omitted, "the request has no body");
    assert!(!stdout(&run(&root, &["flows", "show", "1"])).contains("no request body"));
    let (noted, omitted) = note("2");
    assert!(noted, "GET declaring a body, none captured: note");
    assert!(
        omitted
            .as_str()
            .is_some_and(|o| o.contains("no body captured")),
        "{omitted}"
    );
    assert!(stdout(&run(&root, &["flows", "show", "2"])).contains("no request body captured"));
    assert!(note("3").0, "POST with no framing: note");
    assert!(!note("4").0, "POST with Content-Length 0: no note");
}

#[test]
fn export_all_and_the_redaction_count() {
    let (_tmp, root) = project(vec![
        Spec {
            request_headers: vec![
                (b"host".to_vec(), b"api.example.com".to_vec()),
                (b"authorization".to_vec(), b"Bearer sekrit".to_vec()),
            ],
            ..spec("/a")
        },
        spec("/b"),
    ]);
    let out = run(&root, &["flows", "export"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("--all"), "{}", stderr(&out));
    let out = run(&root, &["flows", "export", "--all", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v = json(&out);
    assert_eq!(
        v["export"]["flows"].as_array().expect("flows").len(),
        2,
        "{v}"
    );
    let note = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "redacted")
        .unwrap_or_else(|| panic!("no redacted advice: {v}"));
    let message = note["message"].as_str().expect("message");
    assert!(message.starts_with("redacted: "), "{message}");
    let masked: u64 = message["redacted: ".len()..]
        .split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(masked >= 1, "{message}");
    let out = run(&root, &["flows", "export", "--all", "1"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}

#[test]
fn flows_help_collapses_the_global_options() {
    let (_tmp, root) = project(vec![spec("/")]);
    let help = stdout(&run(&root, &["flows", "list", "--help"]));
    assert!(help.contains("Global options: --project"), "{help}");
    assert!(!help.contains("--lock-policy  "), "{help}");
    assert!(help.contains("state:"), "{help}");
    assert!(help.contains("tag:browser-own"), "{help}");
}

const RULE_REFUSAL: &str = "refused (out-of-scope): third.example.net is not in scope; fix: teapot scope add third.example.net";

/// bn-1vub: a flow a rule's edit took out of scope is stored in state
/// `error` with the refusal (as a gate refusal is), so `state:error` finds it.
#[test]
fn a_rule_refused_flow_is_in_state_error() {
    let (_tmp, root) = project(vec![
        spec("/ok"),
        Spec {
            host: "third.example.net",
            error: Some(RULE_REFUSAL),
            ..spec("/")
        },
    ]);
    let v = json(&run(&root, &["flows", "list", "state:error", "--json"]));
    let rows = v["flows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "{v}");
    assert_eq!(rows[0]["id"], 2, "{v}");
    assert_eq!(rows[0]["refused"], "out-of-scope", "{v}");
}

// ---- bn-drg4: GraphQL operations and header JWTs -------------------------------

/// `{"alg":"HS256","typ":"JWT"}.{"sub":"42","exp":1700000000}.<"signature">`:
/// expired long before `T0`.
const TOKEN: &str =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsImV4cCI6MTcwMDAwMDAwMH0.c2lnbmF0dXJl";
/// The token's signature segment, which no view may print as a result.
const SIGNATURE: &str = "c2lnbmF0dXJl";

fn post(path: &str, body: &[u8], extra: &[(&str, String)]) -> Flow {
    let mut f = flow(Spec {
        method: b"POST",
        content_type: b"application/json",
        ..spec(path)
    });
    f.request.body = Some(Body::complete_bytes(body.to_vec()));
    f.request
        .headers
        .push(b"content-type".to_vec(), b"application/json".to_vec());
    for (n, v) in extra {
        f.request
            .headers
            .push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    f
}

fn graphql_project() -> (tempfile::TempDir, std::path::PathBuf) {
    store_flows(&[
        post(
            "/graphql",
            br#"{"query":"mutation Login($u: String!) { login(user: $u) { token } }","operationName":"Login"}"#,
            &[],
        ),
        post("/graphql", br#"{"query":"query Feed { feed { id } }"}"#, &[]),
        post("/v1/orders", br#"{"item":3}"#, &[]),
        flow(spec("/plain")),
    ])
}

#[test]
fn list_shows_the_graphql_operation_in_its_own_column_and_field() {
    let (_tmp, root) = graphql_project();
    let out = run(&root, &["flows", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    insta::assert_snapshot!("list_graphql_text", stdout(&out));
    // JSON: its own field; null for a flow that is not GraphQL.
    let v = json(&run(
        &root,
        &[
            "flows", "list", "--json", "--sort", "id", "--order", "oldest",
        ],
    ));
    let ops: Vec<Value> = v["flows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["graphql"].clone())
        .collect();
    assert_eq!(
        ops,
        vec![
            Value::from("mutation Login"),
            Value::from("query Feed"),
            Value::Null,
            Value::Null
        ]
    );
    // `--fields` can name it.
    let out = run(&root, &["flows", "list", "--fields", "id,graphql"]);
    assert!(stdout(&out).contains("mutation Login"), "{}", stdout(&out));
}

#[test]
fn list_without_graphql_keeps_the_plan_columns() {
    let (_tmp, root) = store_flows(&[post("/v1/orders", br#"{"item":3}"#, &[])]);
    let out = run(&root, &["flows", "list"]);
    assert!(!stdout(&out).contains("graphql"), "{}", stdout(&out));
}

#[test]
fn the_graphql_filter_term_picks_flows_by_operation() {
    let (_tmp, root) = graphql_project();
    let ids = |filter: &str| -> Vec<u64> {
        let v = json(&run(
            &root,
            &["flows", "list", filter, "--json", "--order", "oldest"],
        ));
        v["flows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|r| r["id"].as_u64().expect("id"))
            .collect()
    };
    assert_eq!(ids("graphql:Login"), vec![1]);
    assert_eq!(ids("graphql:feed"), vec![2], "without case");
    assert_eq!(ids("graphql:mutation"), vec![1]);
    assert_eq!(ids("graphql:*"), vec![1, 2], "any GraphQL request");
    assert_eq!(ids("graphql:Nope"), Vec::<u64>::new());
}

#[test]
fn show_decodes_header_and_cookie_jwts_and_marks_them_unverified() {
    let (_tmp, root) = store_flows(&[post(
        "/graphql",
        br#"{"query":"query Me { me { id } }"}"#,
        &[
            ("authorization", format!("Bearer {TOKEN}")),
            ("cookie", format!("theme=dark; session={TOKEN}; other=1")),
        ],
    )]);
    let v = json(&run(&root, &["flows", "show", "1", "--json"]));
    let jwts = v["flow"]["jwts"].as_array().expect("jwts");
    let at: Vec<&str> = jwts.iter().map(|j| j["at"].as_str().expect("at")).collect();
    assert_eq!(
        at,
        vec!["request header authorization", "request cookie session"]
    );
    let first = &jwts[0];
    assert_eq!(first["header"]["alg"], "HS256");
    assert_eq!(first["claims"]["sub"], "42");
    assert_eq!(first["summary"]["verified"], false);
    assert_eq!(first["summary"]["expires_at"], "2023-11-14T22:13:20Z");
    assert_eq!(first["expired_when_sent"], true);
    assert_eq!(first["summary"]["signature_bytes"], 9);
    assert!(
        first["note"]
            .as_str()
            .is_some_and(|n| n.contains("not checked")),
        "{first}"
    );
    // The signature is measured, never printed, in the decoded view.
    assert!(!first.to_string().contains(SIGNATURE), "{first}");

    // Text: the advice says so, with the claims and the expiry.
    let text = stdout(&run(&root, &["flows", "show", "1"]));
    assert!(
        text.contains("request header authorization: JWT, decoded and not verified"),
        "{text}"
    );
    assert!(text.contains("request cookie session: JWT"), "{text}");
    assert!(text.contains(r#""sub":"42""#), "{text}");
    assert!(
        text.contains("expires 2023-11-14T22:13:20Z (expired when sent)"),
        "{text}"
    );
    // Only the head the stored bytes already show: a body-only view has none.
    let v = json(&run(
        &root,
        &["flows", "show", "1", "--part", "body", "--json"],
    ));
    assert!(v["flow"].get("jwts").is_none(), "{}", v["flow"]);
}

/// bn-1yzh: a header JWT with a key twice (in the claims or the header) is
/// listed as refused, with `token decode`'s reason and words and a warning
/// line, never decoded and never dropped. Before, the last key won.
#[test]
fn show_lists_a_jwt_with_a_duplicate_key_as_refused() {
    use base64::Engine as _;
    let e = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    let marker = "TESTMARKER1yzh";
    let dup_claims = format!(
        "{}.{}.c2ln",
        e(r#"{"alg":"HS256"}"#),
        e(&format!(
            r#"{{"m":"{marker}","sub":"alice","sub":"admin"}}"#
        ))
    );
    let dup_header = format!(
        "{}.{}.c2ln",
        e(r#"{"alg":"none","alg":"HS256"}"#),
        e(&format!(r#"{{"m":"{marker}"}}"#))
    );
    let (_tmp, root) = store_flows(&[post(
        "/graphql",
        b"{}",
        &[
            ("authorization", format!("Bearer {dup_claims}")),
            ("cookie", format!("session={dup_header}; ok={TOKEN}")),
        ],
    )]);
    let v = json(&run(&root, &["flows", "show", "1", "--json"]));
    let flow = &v["flow"];
    // The good token is decoded as before.
    let at: Vec<&str> = flow["jwts"]
        .as_array()
        .expect("jwts")
        .iter()
        .map(|j| j["at"].as_str().expect("at"))
        .collect();
    assert_eq!(at, vec!["request cookie ok"]);
    assert_eq!(
        flow["refused_jwts"],
        serde_json::json!([
            {
                "at": "request header authorization",
                "reason": "duplicate-key",
                "message": "the token's payload has a duplicate key in an object",
            },
            {
                "at": "request cookie session",
                "reason": "duplicate-key",
                "message": "the token's header has a duplicate key in an object",
            },
        ])
    );
    let refused: Vec<&Value> = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "jwt-refused")
        .collect();
    assert_eq!(refused.len(), 2, "{}", v["advice"]);
    assert_eq!(refused[0]["level"], "warn", "{}", refused[0]);
    // No value of a refused token is shown.
    assert!(!flow["refused_jwts"].to_string().contains(marker));
    assert!(!v["advice"].to_string().contains(marker), "{}", v["advice"]);
    let text = stdout(&run(&root, &["flows", "show", "1"]));
    assert!(
        text.contains(
            "request header authorization: JWT not decoded: the token's payload has a duplicate key in an object (jwt-refused-duplicate-key)"
        ),
        "{text}"
    );
}

/// bn-1u5ys (th-rlliq4): the header and cookie listing finds a token by the
/// token reader's one recognizer, not by an `eyJ` prefix. A header with
/// white space before its `{`, padded segments and a padded signature,
/// refused for a claim twice, are listed in `refused_jwts` in a Bearer
/// header, a cookie and a Set-Cookie; the same spellings read are decoded.
#[test]
fn show_lists_every_spelling_the_reader_refuses_as_refused() {
    use base64::Engine as _;
    let e = |t: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    let p = |t: &[u8]| base64::engine::general_purpose::URL_SAFE.encode(t);
    let marker = "TESTMARKER1u5ys";
    let spellings = |claims: &str| {
        let c = claims.as_bytes();
        [
            format!("{}.{}.", e(br#" {"alg":"none"}"#), e(c)),
            format!("{}.{}.", p(br#"{"alg":"none"}"#), p(c)),
            format!("{}.{}.{}", e(br#"{"alg":"HS256"}"#), e(c), p(b"sig!")),
        ]
    };
    let twice = format!(r#"{{"m":"{marker}","sub":"alice","sub":"admin"}}"#);
    for (refused, tok) in spellings(&twice).into_iter().map(|t| (true, t)).chain(
        spellings(r#"{"sub":"alice"}"#)
            .into_iter()
            .map(|t| (false, t)),
    ) {
        assert!(!tok.starts_with("eyJ") || tok.contains('='), "{tok}");
        let mut f = flow(spec("/login"));
        f.request.headers.push(
            b"authorization".to_vec(),
            format!("Bearer {tok}").into_bytes(),
        );
        f.request.headers.push(
            b"cookie".to_vec(),
            format!("a=1; session={tok}").into_bytes(),
        );
        f.response.as_mut().expect("response").headers.push(
            b"set-cookie".to_vec(),
            format!("sid={tok}; Path=/; HttpOnly").into_bytes(),
        );
        let (_tmp, root) = store_flows(&[f]);
        let v = json(&run(&root, &["flows", "show", "1", "--json"]));
        let flow = &v["flow"];
        let places = [
            "request header authorization",
            "request cookie session",
            "response set-cookie sid",
        ];
        let at = |key: &str| -> Vec<String> {
            flow.get(key)
                .and_then(Value::as_array)
                .map_or_else(Vec::new, |list| {
                    list.iter()
                        .map(|j| j["at"].as_str().expect("at").to_owned())
                        .collect()
                })
        };
        if refused {
            assert_eq!(at("refused_jwts"), places, "{tok}: {flow}");
            assert_eq!(at("jwts"), Vec::<String>::new(), "{tok}");
            for one in flow["refused_jwts"].as_array().expect("refused") {
                assert_eq!(one["reason"], "duplicate-key", "{one}");
            }
            assert!(!flow.to_string().contains(marker), "{tok}");
        } else {
            assert_eq!(at("jwts"), places, "{tok}: {flow}");
            assert_eq!(at("refused_jwts"), Vec::<String>::new(), "{tok}");
        }
    }
}

#[test]
fn show_decodes_a_jwt_set_by_the_response_and_ignores_look_alikes() {
    let mut f = flow(spec("/login"));
    f.response.as_mut().expect("response").headers.push(
        b"set-cookie".to_vec(),
        format!("sid={TOKEN}; Path=/; HttpOnly").into_bytes(),
    );
    f.request
        .headers
        .push(b"authorization".to_vec(), b"Bearer eyJnotatoken".to_vec());
    f.request
        .headers
        .push(b"x-trace".to_vec(), b"eyJhbGciOiJIUzI1NiJ9.e30".to_vec());
    let (_tmp, root) = store_flows(&[f]);
    let v = json(&run(&root, &["flows", "show", "1", "--json"]));
    let at: Vec<&str> = v["flow"]["jwts"]
        .as_array()
        .expect("jwts")
        .iter()
        .map(|j| j["at"].as_str().expect("at"))
        .collect();
    assert_eq!(at, vec!["response set-cookie sid"]);
}
