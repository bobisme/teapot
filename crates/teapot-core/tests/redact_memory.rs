//! Memory of redacting hostile 20 MiB bodies (bn-oex6, th-yscks1).
//!
//! [`Redactor::body_bytes`] on text and JSON bodies built to grow the
//! scanner's tables: dense quotes, keys that hide their names, brackets,
//! and the shapes of th-2vw1tg. The heap is counted by dhat's global
//! allocator (this test binary only; it needs no `unsafe`): the most bytes
//! live at once during the call, past what was live before it, is at most
//! the reader's memory budget ([`scan::memory_budget`]) and
//! [`COPIES_PER_BYTE`] bytes per byte of the body for the copies of the text
//! and the output; and no canary is in the output.
//!
//! Each case runs once (no property test): one pass over 20 MiB.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::time::Instant;

use teapot_core::flow::Headers;
use teapot_core::redact::{Redactor, scan};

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

/// Bytes per byte of the body that are not the reader's: the body's copy
/// for its content type, the scrub's two copies (its secret-format passes)
/// and the output.
const COPIES_PER_BYTE: usize = 4;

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

/// The cases: a name, a content type and a body.
fn cases() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let plain = "text/plain";
    let json = "application/json";
    let n = len() / 4;
    vec![
        (
            "a quote, many \\\\\\\" and its close (th-2vw1tg)",
            plain,
            text(&format!("\"{}\": x", r#"\\\""#.repeat(n))),
        ),
        (
            "escaped, sharing one close",
            plain,
            text(&format!(r#"\"{}\": x"#, r#"\\\""#.repeat(n))),
        ),
        ("only quotes", plain, text(&"\"".repeat(len()))),
        ("dense quoted words", plain, text(&fill(r#""a" 'b' `c` "#))),
        (
            "dense keys that hide their names",
            plain,
            text(&fill(r#""\q":1 "\u12":2 "#)),
        ),
        (
            "dense keys and values",
            plain,
            text(&fill("a=1 b=2 c=\"3\" ")),
        ),
        ("dense brackets", plain, text(&fill("x [ ( < { "))),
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
        ("nested brackets", plain, text(&fill("[[[[(((("))),
        (
            "closers it cannot prove (th-2vw1tg)",
            plain,
            text(&format!("[password={}{}", "a".repeat(n), "]x".repeat(n))),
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
            "parts glued to parts",
            plain,
            text(&format!("secret={}", fill(r#"a"b"[c]`d`\'e\'"#))),
        ),
        (
            "JSON: deep arrays",
            json,
            format!(r#"{{"password":"{CANARY}","x":{}"#, "[".repeat(len())).into_bytes(),
        ),
        (
            "multipart: dense valid parts (th-3jf0c9)",
            "multipart/form-data; boundary=B",
            dense_multipart(len()),
        ),
        (
            "JSON: dense strings",
            json,
            format!(
                r#"{{"password":"{CANARY}","x":["a"{}]}}"#,
                r#","a=\"1\" \"b\": [2]""#.repeat(len() / 22)
            )
            .into_bytes(),
        ),
    ]
}

#[test]
fn redacting_hostile_bodies_holds_the_budget_and_withholds_the_canaries() {
    let redactor = Redactor::standard();
    let mut failures = Vec::new();
    for (name, content_type, body) in cases() {
        let headers: Headers =
            std::iter::once((b"content-type".as_slice(), content_type.as_bytes())).collect();
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let before = dhat::HeapStats::get().curr_bytes;
        let started = Instant::now();
        let out = redactor.body_bytes(&headers, &body);
        let took = started.elapsed();
        let peak = dhat::HeapStats::get().max_bytes.saturating_sub(before);
        drop(profiler);
        let bound = scan::memory_budget(body.len()) + COPIES_PER_BYTE * body.len();
        println!(
            "MEMORY {name}: {} bytes in, peak {peak} bytes ({}.{:02} per byte), bound {bound}, {took:?}",
            body.len(),
            peak / body.len(),
            peak * 100 / body.len() % 100,
        );
        if peak > bound {
            failures.push(format!("{name}: peak {peak} > {bound}"));
        }
        if out.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()) {
            failures.push(format!("{name}: a canary is in the output"));
        }
        // Redacting what was redacted changes nothing (the fail-closed
        // output of a body past the part cap included).
        // Past the part cap the rest is masked, not kept.
        if name.starts_with("multipart") && !out.ends_with(b"[REDACTED]") {
            failures.push(format!("{name}: the parts past the cap were kept"));
        }
        if name.starts_with("multipart") && redactor.body_bytes(&headers, &out) != out {
            failures.push(format!("{name}: not idempotent"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
