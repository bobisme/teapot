//! bn-3ds12: a secret straddling the end of a body that was not captured
//! whole leaves no piece in an export.
//!
//! An engine captures two responses from a loopback upstream: one past the
//! 20 MiB capture cap (a form body whose password straddles the cap) and one
//! that ends early (an HTML page that stops inside an AWS key). `flows show`
//! says each body is not whole; the HAR export (redacted by default) and
//! `findings export --bodies` keep no 4-byte piece of either secret, and
//! say the tail was withheld and why.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, Severity,
};
use teapot_core::flow::FlowId;
use teapot_engine::engine::{self, EngineOptions};
use teapot_engine::pipeline::headers_phase::DEFAULT_CAPTURE_CAP;
use teapot_store::findings::{self, Report};
use teapot_test_support::sock::{Bounded, bounded_within};

use crate::exit_codes::{code, stderr, stdout};
use crate::kill::Scratch;

/// The password in `user:password@host`: bytes no filler, host or export
/// field holds four of together.
const PASSWORD: &str = "QXZJVKqxzjvkQXZJVKqxzjvk";
/// An AWS access key ID.
const AWS_KEY: &str = "AKIAQXZJVKQXZJVKQXZJ";
/// Words around the secrets: no byte of either.
const FILLER: &str = "the old man sat on a bench. ";

/// The capture cap.
fn cap() -> usize {
    usize::try_from(DEFAULT_CAPTURE_CAP).expect("the cap fits")
}

/// The form body past the cap: the password's first 10 bytes are the last
/// ones captured.
fn big_body() -> Vec<u8> {
    let credential = format!("&next=https://admin:{PASSWORD}@db.internal/x&b=2");
    let start = cap() - "&next=https://admin:".len() - 10;
    let mut body = b"a=1&note=".to_vec();
    let words = FILLER.replace(' ', "+");
    while body.len() < start {
        body.extend_from_slice(words.as_bytes());
    }
    body.truncate(start);
    body.extend_from_slice(credential.as_bytes());
    while body.len() < cap() + 4096 {
        body.extend_from_slice(words.as_bytes());
    }
    body
}

/// The HTML page that ends early: what is sent of it stops 8 bytes into
/// the key; it declares 4096.
fn short_body() -> Vec<u8> {
    format!(
        "<html><body><p>{} key {}",
        FILLER.repeat(10),
        &AWS_KEY[..12]
    )
    .into_bytes()
}

fn read_head(stream: &mut Bounded<TcpStream>) -> String {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// The upstream: `/big` (form, past the cap) and `/short` (HTML, ended
/// early), one connection each.
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let Ok(stream) = stream else { return };
            let mut stream = bounded_within(stream, Duration::from_secs(60));
            let head = read_head(&mut stream);
            let (content_type, length, body) = if head.starts_with("GET /big ") {
                let body = big_body();
                ("application/x-www-form-urlencoded", body.len(), body)
            } else {
                ("text/html; charset=utf-8", 4096, short_body())
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    addr
}

/// A `GET` of `path` on `up` through the proxy; the bytes of the answer.
fn fetch(proxy: SocketAddr, up: SocketAddr, path: &str) -> usize {
    let stream = TcpStream::connect(proxy).expect("connect to the proxy");
    let mut stream = bounded_within(stream, Duration::from_secs(60));
    let request =
        format!("GET http://{up}{path} HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("send");
    let mut got = 0;
    let mut buf = vec![0_u8; 64 * 1024];
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        got += n;
    }
    got
}

/// The first 4-byte piece of a secret found in `text`.
fn piece_in(text: &[u8]) -> Option<String> {
    [PASSWORD, AWS_KEY]
        .iter()
        .flat_map(|s| s.as_bytes().windows(4))
        .find(|w| text.windows(4).any(|t| t == *w))
        .map(|w| String::from_utf8_lossy(w).into_owned())
}

fn json_of(out: &std::process::Output) -> Value {
    assert_eq!(code(out), 0, "{}{}", stdout(out), stderr(out));
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

/// A finding whose evidence is both flows.
fn record_finding(scratch: &Scratch) {
    let dir = scratch.project();
    let acquired = dir.acquire("test").expect("project");
    let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    let finding = Finding {
        check_id: "info.disclosure".to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::Firm,
        source: FindingSource::Passive,
        endpoint: Endpoint {
            shape_key: "s1-0123456789abcdef0123456789abcdef".to_owned(),
            scheme: "http".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 80,
            method: "GET".to_owned(),
            template: "/big".to_owned(),
        },
        point: None,
        title: "A credential in a response".to_owned(),
        description: "The responses carry credentials.".to_owned(),
        remediation: "Do not send them.".to_owned(),
        detail: json!({}),
        group_key: None,
        session: None,
        evidence: [1, 2]
            .into_iter()
            .map(|flow| Evidence {
                flow: Some(FlowId(flow)),
                role: EvidenceRole::Evidence,
                note: json!({}),
            })
            .collect(),
    };
    findings::record(
        &mut conn,
        &Report {
            finding: &finding,
            job: None,
            at: time::OffsetDateTime::now_utc(),
        },
        &[],
    )
    .expect("record");
}

#[test]
fn a_secret_cut_at_capture_leaves_no_piece_in_any_export() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[writer]\nbatch-ms = 5\n");
    let mut options = EngineOptions::new(scratch.project(), scratch.env());
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = std::sync::mpsc::channel();
    let engine = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // A hang guard, not a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("the engine started");
    let up = upstream();
    assert!(fetch(started.listener, up, "/big") > cap(), "relayed whole");
    fetch(started.listener, up, "/short");
    started.shutdown.request();
    engine
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
    record_finding(&scratch);

    // flows show says each body is not whole.
    for (id, capture) in [("1", "truncated"), ("2", "interrupted")] {
        let shown = json_of(&scratch.teapot(&["flows", "show", id, "--part", "response"]));
        let info = &shown["flow"]["response_body_info"];
        assert_eq!(info["capture"], capture, "{info}");
        assert_eq!(info["whole"], false, "{info}");
    }

    // The HAR export: redacted by default.
    let har_path = tmp.path().join("flows.har");
    let har = har_path.to_string_lossy().into_owned();
    json_of(&scratch.teapot(&["flows", "export", "1", "2", "--output", &har]));
    let har = std::fs::read(&har_path).expect("har");
    assert_eq!(piece_in(&har), None, "a piece of a secret is in the HAR");
    let doc: Value = serde_json::from_slice(&har).expect("HAR JSON");
    let entries = doc["log"]["entries"].as_array().expect("entries");
    let causes = [
        "it was cut at the capture cap",
        "it ended early when captured",
    ];
    for (entry, cause) in entries.iter().zip(causes) {
        let text = entry["response"]["content"]["text"].as_str().unwrap_or("");
        assert!(
            text.ends_with("[withheld: body not whole]"),
            "{}",
            &text[text.len().saturating_sub(200)..]
        );
        // The note says why the body is not whole (review cr-2teoo3).
        let notes = entry["_teapot"]["notes"].to_string();
        assert!(
            notes.contains(&format!("the response body is not whole: {cause};")),
            "{notes}"
        );
    }

    // The findings export with --bodies: its bodies are the first 64 KiB, so
    // the short body's cut is in it.
    let out_path = tmp.path().join("findings.json");
    let out = out_path.to_string_lossy().into_owned();
    json_of(&scratch.teapot(&[
        "findings", "export", "--bodies", "--state", "all", "--output", &out,
    ]));
    let exported = std::fs::read(&out_path).expect("findings export");
    assert_eq!(
        piece_in(&exported),
        None,
        "a piece of a secret is in the findings export"
    );
    let doc: Value = serde_json::from_slice(&exported).expect("JSON");
    let evidence = doc["findings"][0]["evidence"].as_array().expect("evidence");
    assert_eq!(evidence.len(), 2, "{doc}");
    for e in evidence {
        let body = &e["response"]["body"];
        assert_eq!(body["truncated"], true, "{body}");
    }
    let short = evidence
        .iter()
        .find(|e| e["flow"] == 2)
        .expect("the short flow");
    let text = short["response"]["body"]["text"].as_str().expect("text");
    assert!(text.ends_with("[withheld: body not whole]"), "{text}");
}
