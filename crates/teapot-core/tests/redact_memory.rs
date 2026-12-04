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
const LEN: usize = 20 * MIB;

/// The secret written in every body, under a sensitive key.
const CANARY: &str = "CANARY0X7SECRET";

/// Bytes per byte of the body that are not the reader's: the body's copy
/// for its content type, the scrub's two copies (its secret-format passes)
/// and the output.
const COPIES_PER_BYTE: usize = 4;

/// `piece` repeated to about [`LEN`] bytes.
fn fill(piece: &str) -> String {
    piece.repeat(LEN / piece.len())
}

/// A text body: a canary at its start, the shape, a canary at its end.
fn text(shape: &str) -> Vec<u8> {
    format!("password={CANARY} {shape} token={CANARY}\n").into_bytes()
}

/// The cases: a name, a content type and a body.
fn cases() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let plain = "text/plain";
    let json = "application/json";
    let n = LEN / 4;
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
        ("only quotes", plain, text(&"\"".repeat(LEN))),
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
                "[password=".repeat(LEN / 20),
                "]x".repeat(LEN / 20)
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
            format!(r#"{{"password":"{CANARY}","x":{}"#, "[".repeat(LEN)).into_bytes(),
        ),
        (
            "JSON: dense strings",
            json,
            format!(
                r#"{{"password":"{CANARY}","x":["a"{}]}}"#,
                r#","a=\"1\" \"b\": [2]""#.repeat(LEN / 22)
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
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
