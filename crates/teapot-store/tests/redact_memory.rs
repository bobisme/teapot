//! Memory of exporting a flow with a hostile 20 MiB body, redacted (bn-oex6,
//! th-yscks1): the raw export of the request runs the message redaction
//! (`body_bytes`, then the scanner). The heap is counted by dhat's global
//! allocator (this test binary only; it needs no `unsafe`): the most bytes
//! live at once during the export is at most the reader's memory budget
//! ([`scan::memory_budget`]) and [`COPIES_PER_BYTE`] bytes per byte of the
//! body for the copies of the message and the output; and no canary is in
//! the output.
//!
//! Each case runs once (no property test): one export of 20 MiB.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::time::Instant;

use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, ResponseRepresentation, Scheme, Timing,
    UpstreamBackend,
};
use teapot_core::redact::{Redactor, scan};
use teapot_store::export::{Bodies, ExportItem, ExportOptions, Format, RawPart, render};
use time::OffsetDateTime;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const MIB: usize = 1024 * 1024;

/// The size of every body.
///
/// 2 MiB by default, 20 MiB with `TEAPOT_FULL_TESTS=1` (bn-2v9p: the full size
/// takes about a minute in debug; the bound is per byte, so the 2 MiB run
/// asserts the same thing).
fn len() -> usize {
    if std::env::var_os("TEAPOT_FULL_TESTS").is_some_and(|v| v != "0" && !v.is_empty()) {
        20 * MIB
    } else {
        2 * MIB
    }
}

/// The secret written in every body, under a sensitive key.
const CANARY: &str = "CANARY0X7SECRET";

/// Bytes per byte of the body that are not the reader's: the message's
/// copy of the body, the scrub's copies of the text (its secret-format
/// passes), the redacted body and the rendered output.
const COPIES_PER_BYTE: usize = 6;

/// A request with `body` inline, its type `content_type`.
fn flow(content_type: &str, body: Vec<u8>) -> Flow {
    let length = body.len().to_string();
    let fields: [(&[u8], &[u8]); 3] = [
        (b"Host", b"api.test"),
        (b"Content-Type", content_type.as_bytes()),
        (b"Content-Length", length.as_bytes()),
    ];
    let mut raw_head = b"POST /x HTTP/1.1\r\n".to_vec();
    for (name, value) in fields {
        raw_head.extend_from_slice(name);
        raw_head.extend_from_slice(b": ");
        raw_head.extend_from_slice(value);
        raw_head.extend_from_slice(b"\r\n");
    }
    raw_head.extend_from_slice(b"\r\n");
    let request = Request {
        line: Some(RequestLine {
            method: "POST".into(),
            target: b"/x".as_slice().into(),
            version: HttpVersion::Http11,
        }),
        headers: fields.iter().map(|(n, v)| (*n, *v)).collect::<Headers>(),
        body: Some(Body::complete_bytes(body)),
        trailers: None,
        raw_head: raw_head.into(),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    };
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(1),
        state: FlowState::Error,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "api.test".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts {
            upstream_backend: Some(UpstreamBackend::Native),
            upstream_response_representation: ResponseRepresentation::PhysicalUpstream,
            ..ConnectionFacts::default()
        },
        request,
        request_sent: None,
        response: None,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// `piece` repeated to about [`len`] bytes.
fn fill(piece: &str) -> String {
    piece.repeat(len() / piece.len())
}

/// A text body: a canary at its start, the shape, a canary at its end.
fn text(shape: &str) -> Vec<u8> {
    format!("password={CANARY} {shape} token={CANARY}\n").into_bytes()
}

/// A valid multipart body at the size limit: one sensitive part, then as
/// many empty parts (seven bytes each) as fit, then a sensitive part and the
/// close delimiter. The reader frames at most `MAX_PARTS` parts and the
/// redactor masks from there on (bn-26rd, review th-3jf0c9), so the canary
/// in the last part is gone and the span list stays small.
fn dense_multipart(len: usize) -> Vec<u8> {
    let first =
        format!("--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n");
    let last = format!(
        "--B\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n{CANARY}\r\n--B--\r\n"
    );
    format!("{first}{}{last}", "--B\r\n\r\n".repeat(len / 7)).into_bytes()
}

#[test]
fn exporting_hostile_bodies_holds_the_budget_and_withholds_the_canaries() {
    let plain = "text/plain";
    let n = len() / 4;
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "a quote, many \\\\\\\" and its close (th-2vw1tg)",
            plain,
            text(&format!("\"{}\": x", r#"\\\""#.repeat(n))),
        ),
        ("dense quoted words", plain, text(&fill(r#""a" 'b' `c` "#))),
        (
            "dense keys that hide their names",
            plain,
            text(&fill(r#""\q":1 "\u12":2 "#)),
        ),
        ("nested brackets", plain, text(&fill("[[[[(((("))),
        // th-29jt70: one user-information secret per 8 bytes, and the same
        // mixed with keys and values.
        (
            "dense separated user information",
            plain,
            text(&fill("a:b@c.d ")),
        ),
        (
            "dense keys and user information",
            plain,
            text(&fill("a=1 u:p@h.x token=t ")),
        ),
        (
            "keys in brackets (th-2vw1tg)",
            plain,
            text(&format!(
                "{}{}",
                "[password=".repeat(len() / 20),
                "]x".repeat(len() / 20)
            )),
        ),
        (
            "multipart: dense valid parts (th-3jf0c9)",
            "multipart/form-data; boundary=B",
            dense_multipart(len()),
        ),
        (
            "JSON: deep arrays",
            "application/json",
            format!(r#"{{"password":"{CANARY}","x":{}"#, "[".repeat(len())).into_bytes(),
        ),
    ];
    let mut failures = Vec::new();
    for (name, content_type, body) in cases {
        let len = body.len();
        let flow = flow(content_type, body);
        let bodies = Bodies {
            request: None,
            request_sent: None,
            response: None,
            response_sent: None,
        };
        let mut options = ExportOptions::for_format(Format::Raw);
        options.redactor = Some(Redactor::standard());
        options.raw_part = RawPart::Request;
        let items = [ExportItem {
            flow: &flow,
            bodies: &bodies,
        }];
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let started = Instant::now();
        let out = render(Format::Raw, &items, &options).unwrap();
        let took = started.elapsed();
        let peak = dhat::HeapStats::get().max_bytes;
        drop(profiler);
        let bound = scan::memory_budget(len) + COPIES_PER_BYTE * len;
        println!(
            "MEMORY {name}: {len} bytes in, peak {peak} bytes ({}.{:02} per byte), bound {bound}, {took:?}",
            peak / len,
            peak * 100 / len % 100,
        );
        if peak > bound {
            failures.push(format!("{name}: peak {peak} > {bound}"));
        }
        // The body was read: the export copies it at least once.
        if peak < len {
            failures.push(format!("{name}: the body was not read"));
        }
        if out
            .bytes
            .windows(CANARY.len())
            .any(|w| w == CANARY.as_bytes())
        {
            failures.push(format!("{name}: a canary is in the output"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
