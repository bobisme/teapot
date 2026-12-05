//! Size bounds of insertion-point extraction and writing (bn-2iui): hostile
//! bodies of 2 MiB and of just under the inventory's limit (deep JSON, a flat
//! array of a million scalars, XML nested past its limit, floods of form
//! fields and multipart parts, a base64 chain in every query value, one huge
//! value) give at most `MAX_POINTS` points whose ids and values are bounded,
//! and a write copies the body once.
//!
//! The bound is asserted on the sizes of what comes out, never on the clock
//! and never with a counting allocator: the workspace forbids `unsafe`, which
//! a `GlobalAlloc` needs. What is asserted is what allocation follows from:
//! every point is at most `MAX_POINT_VALUE` bytes of value and `MAX_ID_LEN`
//! of id, there are at most `MAX_POINTS`, and an edited request is the body
//! plus the payload (escaped at most three-fold), not a copy per point.

#![allow(clippy::unwrap_used, reason = "tests")]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind};
use teapot_core::codec::limits::Limits;
use teapot_core::flow::{Body, Request, Timing};
use teapot_core::points::write::{Options as WriteOptions, Source, write, write_selected};
use teapot_core::points::{
    MAX_ID_LEN, MAX_POINT_VALUE, MAX_POINTS, Note, Options, Parts, Point, extract,
};
use teapot_core::shape::MAX_BODY;
use time::OffsetDateTime;

const MIB: usize = 1024 * 1024;

fn request(content_type: &str, target: &str, body: Vec<u8>) -> (Request, Vec<u8>) {
    // The head parser limits the target; a captured request can hold more
    // (a proxy raises the limit), so the target is set after parsing.
    let raw = format!(
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let Feed::Done(done) = parser.feed(raw.as_bytes()) else {
        panic!("head");
    };
    let head = done.event.as_head().cloned().unwrap();
    let mut request = head.into_request(Timing::starting(OffsetDateTime::UNIX_EPOCH));
    if let Some(line) = request.line.as_mut() {
        line.target = teapot_core::flow::WireBytes::new(target.as_bytes().to_vec());
    }
    if !body.is_empty() {
        request.body = Some(Body::complete_bytes(body.clone()));
    }
    (request, body)
}

struct Case {
    name: &'static str,
    request: Request,
    body: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let two_mib = 2 * MIB;
    let json = "application/json";
    let mut cases = Vec::new();
    let mut add = |name: &'static str, ctype: &str, target: &str, body: Vec<u8>| {
        let (request, body) = request(ctype, target, body);
        cases.push(Case {
            name,
            request,
            body,
        });
    };
    // Depth: 2 MiB of nothing else, and the same just under the body limit
    // (so it is read, not refused for its size).
    for size in [two_mib, 256 * 1024] {
        add("deep arrays", json, "/", b"[".repeat(size));
        add("deep arrays closed", json, "/", {
            let mut b = b"[".repeat(size / 2);
            b.extend(b"]".repeat(size / 2));
            b
        });
        add("deep objects", json, "/", br#"{"a":"#.repeat(size / 5));
        add("deep objects closed", json, "/", {
            let mut b = br#"{"a":"#.repeat(size / 6);
            b.push(b'1');
            b.extend(b"}".repeat(size / 6));
            b
        });
        add("wide array", json, "/", {
            let mut b = b"[".to_vec();
            b.extend(b"1,".repeat(size / 2 - 1));
            b.extend(b"1]");
            b
        });
        add("wide object", json, "/", {
            let mut b = b"{".to_vec();
            for i in 0..size / 12 {
                b.extend(format!("\"k{i}\":1,").as_bytes());
            }
            b.extend(b"\"z\":1}");
            b
        });
        add("deep xml", "application/xml", "/", b"<a>".repeat(size / 3));
        add("wide xml", "application/xml", "/", {
            let mut b = b"<r>".to_vec();
            b.extend(b"<e>1</e>".repeat(size / 8));
            b.extend(b"</r>");
            b
        });
        add(
            "many form fields",
            "application/x-www-form-urlencoded",
            "/",
            b"a=1&".repeat(size / 4),
        );
        add(
            "many multipart parts",
            "multipart/form-data; boundary=B",
            "/",
            {
                let mut b = Vec::new();
                for _ in 0..size / 64 {
                    b.extend(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n");
                }
                b.extend(b"--B--\r\n");
                b
            },
        );
    }
    // A deep chain in values: base64 of base64 of base64 of deep JSON, in
    // forty query parameters.
    let mut inner = "[".repeat(24 * 1024);
    for _ in 0..3 {
        inner = STANDARD.encode(&inner);
    }
    let query: String = (0..40)
        .map(|i| format!("q{i}={inner}"))
        .collect::<Vec<_>>()
        .join("&");
    add(
        "nested chains",
        "text/plain",
        &format!("/?{query}"),
        Vec::new(),
    );
    // Percent-encoded JSON, a JSON string holding JSON holding JSON.
    let mut text = String::from("1");
    for _ in 0..3 {
        text = serde_json::to_string(&serde_json::json!({ "in": text })).unwrap();
    }
    add("json in json", json, "/", text.into_bytes());
    add(
        "one huge value",
        "text/plain",
        &format!("/?v={}", "a".repeat(two_mib)),
        Vec::new(),
    );
    cases
}

/// Sizes of what came out, against what went in.
fn check(case: &Case) {
    let Case {
        name,
        request,
        body,
    } = case;
    let found = extract(&Parts::of(request, body), &Options::default());
    assert!(
        found.points.len() <= MAX_POINTS,
        "{name}: {} points",
        found.points.len()
    );
    for point in &found.points {
        assert!(
            point.value.len() <= MAX_POINT_VALUE,
            "{name}: a value of {} bytes",
            point.value.len()
        );
        assert!(
            point.id.as_str().len() <= MAX_ID_LEN,
            "{name}: an id of {} bytes",
            point.id.as_str().len()
        );
        assert!(
            point.name.len() <= 4 * MAX_ID_LEN,
            "{name}: a name of {} bytes",
            point.name.len()
        );
    }
    // Every value is a piece of the input (entity decoding and unescaping
    // only shrink) except those decoded out of a nested value; so without
    // nested points the values sum to no more than the input.
    let plain: usize = found
        .points
        .iter()
        .filter(|p| p.location != teapot_core::points::Location::Nested)
        .map(|p| p.value.len())
        .sum();
    let target = request.line.as_ref().map_or(0, |l| l.target.0.len());
    let headers: usize = request.headers.iter().map(|h| h.value().len()).sum();
    assert!(
        plain <= body.len() + target + headers + MAX_POINTS * 64,
        "{name}: values of {plain} bytes from an input of {}",
        body.len() + target
    );
    // A body over the inventory's limit is read as no JSON or XML at all.
    if body.len() > MAX_BODY {
        let json_or_xml = found.points.iter().any(|p| {
            matches!(
                p.location,
                teapot_core::points::Location::Json | teapot_core::points::Location::Xml
            )
        });
        assert!(!json_or_xml, "{name}: points of a body over the limit");
        assert!(
            found.notes.contains(&Note::BodyTooLarge),
            "{name}: a body over the limit left no note: {:?}",
            found.notes
        );
    }

    // Writes copy the body once each, never more.
    let src = Source::new(request, body, &found.points);
    let options = WriteOptions {
        jwt: true,
        raw: false,
    };
    let payload = b"payload'\"<>&";
    let some: Vec<&Point> = found
        .points
        .iter()
        .step_by((found.points.len() / 4).max(1))
        .collect();
    let mut outcomes = write_selected(&src, &some, payload, &options, None);
    if let Some(last) = found.points.last() {
        outcomes.push(write(&src, last, b"x", &options, None));
    }
    for outcome in outcomes {
        if let Some(edited) = &outcome.edited {
            let size = edited.body().map_or(0, <[u8]>::len);
            assert!(
                size <= body.len() + 3 * payload.len() + 64,
                "{name}: an edited body of {size} bytes from {} and a {}-byte payload",
                body.len(),
                payload.len()
            );
        }
    }
}

#[test]
fn a_two_mib_hostile_body_gives_at_most_the_point_cap_with_bounded_points() {
    for case in cases() {
        check(&case);
    }
}

/// The cap itself: more distinct places than `MAX_POINTS` give exactly the
/// cap and say so.
#[test]
fn more_places_than_the_cap_give_the_cap_and_a_note() {
    let query: String = (0..2000)
        .map(|i| format!("p{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    let (request, body) = request("text/plain", &format!("/?{query}"), Vec::new());
    let found = extract(&Parts::of(&request, &body), &Options::default());
    assert!(found.points.len() <= MAX_POINTS);
    assert!(
        found.notes.contains(&Note::Cap) || found.notes.contains(&Note::InventoryCap),
        "no note said points were left out: {:?}",
        found.notes
    );
}
