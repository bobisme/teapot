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
use teapot_core::redact::markup::HOLD_SLACK;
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

/// Declared XML and HTML bodies built to make the markup readers' scrub
/// and URL grammar build large temporaries (bn-2k90, reviews th-3gewrw and
/// th-2dm4fr): a one-token query of `pin=&` pairs, the same under a
/// one-byte custom name (`z`), a run of `? `, a node of quotes with a secret,
/// and a name of dots; each in text and in an attribute. Whether the
/// redactor takes the custom name `p`.
fn markup_cases() -> Vec<(&'static str, &'static str, Vec<u8>, bool)> {
    let n = len() - 1024;
    let pins = format!("https://h.test/x?{}token={CANARY}", "pin=&".repeat(n / 5));
    // `&`-free, so neither a reference cap nor XML's `&` rule masks it
    // first: path parameters under the one-byte custom name `z`.
    let zs = format!("https://h.test/x{}?token={CANARY}", ";z=".repeat(n / 3));
    let marks = format!("{}token={CANARY}", "? ".repeat(n / 2));
    let quotes = format!("{} password={CANARY}", "\"".repeat(n));
    let small = format!(
        "https://h.test/x?{}token={CANARY}",
        "pin=&".repeat(16 << 10)
    );
    // Kept bodies, read through: URL tokens up to the call cap, and a node
    // of quotes with a secret, under the hold slack.
    let tokens =
        format!("https://u:{CANARY}@h.test/x;z=1;jsessionid={CANARY}?token={CANARY} ").repeat(1000);
    let some_quotes = format!("{} password={CANARY}", "\"".repeat(96 << 10));
    let mut cases = Vec::new();
    for (name, value, custom) in [
        ("kept: 1000 URL tokens", &tokens, true),
        ("kept: 96 KiB of quotes", &some_quotes, false),
        ("pin=& query", &pins, false),
        ("a ;z= path, custom name z", &zs, true),
        ("? run", &marks, false),
        ("quotes", &quotes, false),
        ("a 80 KiB pin=& query", &small, false),
    ] {
        let html_text = format!("<p>{value}</p>").into_bytes();
        let html_attr = format!("<p title='{value}'>x</p>").into_bytes();
        let xml_text = format!("<a>{value}</a>").into_bytes();
        let xml_attr = format!("<a v='{value}'/>").into_bytes();
        cases.push((name, "text/html", html_text, custom));
        cases.push((name, "text/html", html_attr, custom));
        cases.push((name, "text/xml", xml_text, custom));
        cases.push((name, "text/xml", xml_attr, custom));
    }
    let dots = "a.".repeat(n / 2 - 64);
    cases.push((
        "a name of dots",
        "text/html",
        format!("<input name=\"{dots}\" value=\"{CANARY}\">").into_bytes(),
        false,
    ));
    cases
}

/// The markup bound: the first read's writer and what it holds (twice the
/// body and 64 bytes, and [`HOLD_SLACK`]); its output (at most that) kept
/// during the second read, whose writer and holds are bounded by twice
/// the output; and the scrub's own memory ([`scan::memory_budget`] and
/// its copies) for the node it reads. The temporaries the scrub and the
/// URL grammar return are inside the holds.
fn markup_bound(body: usize, out: usize) -> usize {
    let first = 2 * body + 64 + HOLD_SLACK;
    let second = out + 2 * out + 64 + HOLD_SLACK;
    first.max(second) + scan::memory_budget(body) + COPIES_PER_BYTE * body
}

/// bn-2k90 (review th-chj60z): a declared markup body one byte past the
/// readers' cap is masked with no body-sized allocation: the heap grows by
/// less than 1 MiB past the body, which the caller owns.
#[test]
fn markup_past_the_cap_allocates_nothing_for_the_body() {
    let body = format!(
        "<a>{}</a>",
        "x".repeat(teapot_core::redact::markup::MAX_MARKUP - 6)
    )
    .into_bytes();
    let mut failures = Vec::new();
    for content_type in ["text/html", "text/xml", "application/atom+xml"] {
        let headers: Headers =
            std::iter::once((b"content-type".as_slice(), content_type.as_bytes())).collect();
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let before = dhat::HeapStats::get().curr_bytes;
        let out = Redactor::standard().body_bytes(&headers, &body);
        let peak = dhat::HeapStats::get().max_bytes.saturating_sub(before);
        drop(profiler);
        println!("MEMORY over the cap ({content_type}): peak {peak} bytes");
        if out != b"[REDACTED]" || peak > MIB {
            failures.push(format!(
                "{content_type}: {} bytes out, peak {peak}",
                out.len()
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-2k90 (review th-3d7k5e): a form, or an XML root, holding about a
/// million open elements is masked at the depth cap: the heap grows by less
/// than 1 MiB past the body and only a few thousand blocks are allocated.
#[test]
fn deep_markup_is_masked_at_the_depth_cap_with_bounded_state() {
    let many = "<a>".repeat(1_000_000);
    let mut failures = Vec::new();
    for (content_type, body) in [
        ("text/html", format!("<!DOCTYPE html><form>{many}</form>")),
        ("text/xml", format!("<r>{many}</r>")),
    ] {
        let body = body.into_bytes();
        let headers: Headers =
            std::iter::once((b"content-type".as_slice(), content_type.as_bytes())).collect();
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let before = dhat::HeapStats::get();
        let out = Redactor::standard().body_bytes(&headers, &body);
        let after = dhat::HeapStats::get();
        drop(profiler);
        let peak = after.max_bytes.saturating_sub(before.curr_bytes);
        let blocks = after.total_blocks - before.total_blocks;
        println!("MEMORY deep ({content_type}): peak {peak} bytes, {blocks} blocks");
        if out != b"[REDACTED]" || peak > MIB || blocks > 20_000 {
            failures.push(format!(
                "{content_type}: {} bytes out, peak {peak}, {blocks} blocks",
                out.len()
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-2k90 (review th-1ogd94): XML namespace state is held before it is
/// copied, and expanded names copy no URI. One 64 KiB URI used by 255
/// prefixed attributes stays under 1 MiB of heap; declarations repeated at
/// every depth stay within the body's bound.
#[test]
fn xml_namespaces_hold_before_they_copy() {
    let uri = format!("urn:{}", "u".repeat(64 * 1024));
    let attrs: Vec<String> = (0..255).map(|n| format!(" p:a{n}=\"v\"")).collect();
    let attrs = attrs.concat();
    let wide = format!("<r xmlns:p=\"{uri}\"{attrs}/>");
    let deep = format!(
        "{}{}",
        format!("<a xmlns:p=\"{uri}\">").repeat(64),
        "</a>".repeat(64)
    );
    let mut failures = Vec::new();
    for (case, body, bound) in [
        ("wide", wide.into_bytes(), MIB),
        ("deep", deep.into_bytes(), 0),
    ] {
        let headers: Headers =
            std::iter::once((b"content-type".as_slice(), b"text/xml".as_slice())).collect();
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let before = dhat::HeapStats::get().curr_bytes;
        let out = Redactor::standard().body_bytes(&headers, &body);
        let peak = dhat::HeapStats::get().max_bytes.saturating_sub(before);
        drop(profiler);
        let bound = if bound == 0 {
            markup_bound(body.len(), out.len())
        } else {
            bound
        };
        println!("MEMORY namespaces ({case}): peak {peak} bytes, bound {bound}");
        if peak > bound {
            failures.push(format!("{case}: peak {peak} over {bound}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-2k90 (reviews th-3gewrw, th-2dm4fr): the heap of the markup readers,
/// every temporary of the scrub and the URL grammar included.
#[test]
fn redacting_hostile_markup_holds_the_budget() {
    let mut failures = Vec::new();
    for (name, content_type, body, custom) in markup_cases() {
        let redactor = if custom {
            Redactor::standard().with_names(["z"])
        } else {
            Redactor::standard()
        };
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
        let bound = markup_bound(body.len(), out.len());
        println!(
            "MEMORY markup {name} ({content_type}): {} bytes in, {} out, peak {peak} bytes ({}.{:02} per byte), bound {bound}, {took:?}",
            body.len(),
            out.len(),
            peak / body.len(),
            peak * 100 / body.len() % 100,
        );
        if peak > bound {
            failures.push(format!("{name} {content_type}: peak {peak} > {bound}"));
        }
        if out.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()) {
            failures.push(format!("{name} {content_type}: a canary is in the output"));
        }
        if name.starts_with("kept") == (out == b"[REDACTED]") {
            failures.push(format!("{name} {content_type}: kept {}", out.len()));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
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

/// bn-2k90 (review th-196jzg): the structure check of a macro step keeps
/// no list of what it reads. A resolved value of about 4 MiB of `[],`
/// (two million containers) is refused with the heap bounded by what
/// redacting the rendered body once takes (its export), the rendered
/// body's own copies and 1 MiB, in a bounded number of blocks:
///
/// - as a whole JSON body (`{{x}}`): the inert renderings are no JSON, so
///   the real one is never read;
/// - inside a JSON string (`["{{x}}"]`): the inert renderings are read,
///   then the real one, whose string the redactor reads as a JSON
///   document of its own, so every container is noted.
#[test]
fn the_structure_check_of_a_huge_json_value_is_bounded() {
    use teapot_core::macros::{Body, Reference, Resolve, StepRequest, Template};
    struct One(Vec<u8>);
    impl Resolve for One {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }
    let n = (4 * MIB - 64) / 3;
    let value = format!("[{}[]]", "[],".repeat(n - 1)).into_bytes();
    let resolver = One(value);
    let mut failures = Vec::new();
    for body in ["{{x}}", r#"["{{x}}"]"#] {
        let request = StepRequest {
            http_version: None,
            method: "POST".into(),
            url: Template::parse("https://a.test/x").unwrap(),
            headers: vec![teapot_core::macros::HeaderLine(
                "Content-Type".into(),
                Template::parse("application/json").unwrap(),
            )],
            body: Some(Body::Text(Template::parse(body).unwrap())),
        };
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let before = dhat::HeapStats::get();
        let started = Instant::now();
        let result = request.render(0, &resolver);
        let elapsed = started.elapsed();
        let after = dhat::HeapStats::get();
        drop(profiler);
        let peak = after.max_bytes.saturating_sub(before.curr_bytes);
        let blocks = after.total_blocks - before.total_blocks;
        // What one export of the real body takes, past the body.
        let real = body
            .replace("{{x}}", &String::from_utf8_lossy(&resolver.0))
            .into_bytes();
        let headers: Headers =
            std::iter::once((b"content-type".as_slice(), b"application/json".as_slice())).collect();
        let profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(1))
            .build();
        let base = dhat::HeapStats::get().curr_bytes;
        drop(Redactor::standard().body_bytes(&headers, &real));
        let export = dhat::HeapStats::get().max_bytes.saturating_sub(base);
        drop(profiler);
        // That, the rendered body (grown by doubling, so up to twice its
        // length), the resolver's copy of the value, and 1 MiB.
        let bound = export + 3 * real.len() + MIB;
        println!(
            "MEMORY shape {body}: peak {peak} bytes (export {export}, bound {bound}), {blocks} blocks, {elapsed:?}"
        );
        match result {
            Err(e) if format!("{e}").contains("change its structure") => {}
            other => failures.push(format!("{body}: not refused: {:?}", other.map(|_| ()))),
        }
        if peak > bound {
            failures.push(format!("{body}: peak {peak} over {bound}"));
        }
        if blocks > 20_000 {
            failures.push(format!("{body}: {blocks} blocks"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-2k90 (review th-196jzg): a dense JSON body at the 512 KiB template
/// limit with one plain value reference still renders under the work
/// meter (each token noted and charged).
#[test]
fn a_dense_json_step_with_one_reference_still_renders() {
    use teapot_core::macros::{Body, Reference, Resolve, StepRequest, Template};
    struct One;
    impl Resolve for One {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            Some(b"bob".to_vec())
        }
    }
    let tail = r#"], "user": "{{x}}"}"#;
    let n = (512 * 1024 - 32 - tail.len()) / 3;
    let body = format!(r#"{{"a": [{}[]{tail}"#, "[],".repeat(n - 1));
    assert!(body.len() <= 512 * 1024);
    let request = StepRequest {
        http_version: None,
        method: "POST".into(),
        url: Template::parse("https://a.test/x").unwrap(),
        headers: vec![teapot_core::macros::HeaderLine(
            "Content-Type".into(),
            Template::parse("application/json").unwrap(),
        )],
        body: Some(Body::Text(Template::parse(&body).unwrap())),
    };
    let started = Instant::now();
    let rendered = request.render(0, &One).expect("renders");
    println!("dense JSON step rendered in {:?}", started.elapsed());
    assert!(rendered.body.ends_with(br#""user": "bob"}"#));
}
