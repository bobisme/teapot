//! Tests of the HAR reader: the round trip with teapot's own export, the
//! completeness marks, and hostile input (limits, depth, no panic).

use proptest::prelude::*;
use serde_json::{Value, json};
use teapot_core::flow::{
    Body, Completeness, Flow, FlowHttpVersion, FlowState, HttpVersion, Origin,
};
use time::macros::datetime;

use super::{HarError, ImportLimits, ParsedHar, parse_bytes};
use crate::export::msg::View;
use crate::export::{Bodies, ExportItem, ExportOptions, Format, render};
use crate::import::fixtures::cases;

const FALLBACK: time::OffsetDateTime = datetime!(2026-11-20 12:00:00 UTC);

fn import(text: &str) -> ParsedHar {
    parse_bytes(text.as_bytes(), &ImportLimits::default(), FALLBACK).expect("a HAR")
}

fn har_of(entries: &[Value]) -> String {
    json!({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": entries}})
        .to_string()
}

/// An entry that is valid in every field a flow needs.
fn entry(url: &str) -> Value {
    json!({
        "startedDateTime": "2026-11-19T10:00:00.000Z",
        "time": 10,
        "request": {
            "method": "GET", "url": url, "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Host", "value": "a.test"}],
            "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0
        },
        "response": {
            "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Content-Type", "value": "text/plain"}],
            "cookies": [], "redirectURL": "", "headersSize": -1, "bodySize": 2,
            "content": {"size": 2, "mimeType": "text/plain", "text": "ok"}
        },
        "cache": {},
        "timings": {"send": 1, "wait": 2, "receive": 3}
    })
}

fn export_har(flows: &[&Flow]) -> Vec<u8> {
    let empty = Bodies::default();
    let items: Vec<ExportItem<'_>> = flows
        .iter()
        .map(|flow| ExportItem {
            flow,
            bodies: &empty,
        })
        .collect();
    render(
        Format::Har,
        &items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("export")
    .bytes
}

fn bytes_of(body: Option<&Body>) -> Vec<u8> {
    match body.map(|b| &b.content) {
        Some(teapot_core::flow::BodyRef::Bytes(b)) => b.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

fn response_body(flow: &Flow) -> &Body {
    flow.response
        .as_ref()
        .and_then(|r| r.body.as_ref())
        .expect("a response body")
}

fn fixture(name: &str) -> Flow {
    cases()
        .into_iter()
        .find(|(n, _)| *n == name)
        .expect("fixture")
        .1
}

/// The flows that the exporter writes in full (the others are covered below).
const ROUND_TRIPS: &[&str] = &[
    "get_auth",
    "post_form",
    "post_json",
    "binary",
    "dup_headers",
    "http10",
];

// Equality below is exact because none of these fixtures declares a content or
// transfer coding. An import removes those two headers (and fixes
// Content-Length) from messages whose decoded body it stores, so a flow that
// had one round-trips equal modulo those headers; see `decoded_bodies_...`.
#[test]
fn an_unredacted_export_imports_back_equal() {
    let originals: Vec<Flow> = ROUND_TRIPS.iter().map(|n| fixture(n)).collect();
    let refs: Vec<&Flow> = originals.iter().collect();
    let parsed =
        parse_bytes(&export_har(&refs), &ImportLimits::default(), FALLBACK).expect("import");
    assert_eq!(parsed.flows.len(), originals.len());
    assert_eq!(parsed.skipped_total, 0, "{:?}", parsed.skipped);
    assert_eq!(parsed.incomplete, 0);
    for ((name, original), flow) in ROUND_TRIPS.iter().zip(&originals).zip(&parsed.flows) {
        let who = |what: &str| format!("{name}: {what}");
        assert_eq!(flow.origin, Origin::Import, "{}", who("origin"));
        assert_eq!(flow.state, FlowState::Complete, "{}", who("state"));
        assert_eq!(
            flow.destination,
            original.destination,
            "{}",
            who("destination")
        );
        let (a, b) = (&flow.request, &original.request);
        assert_eq!(a.line, b.line, "{}", who("request line"));
        assert_eq!(a.headers, b.headers, "{}", who("request headers, in order"));
        assert_eq!(
            bytes_of(a.body.as_ref()),
            bytes_of(b.body.as_ref()),
            "{}",
            who("request body")
        );
        assert_eq!(
            a.body.is_some(),
            b.body.is_some(),
            "{}",
            who("request body presence")
        );
        let (a, b) = (
            flow.response.as_ref().expect("response"),
            original.response.as_ref().expect("original response"),
        );
        assert_eq!(a.line, b.line, "{}", who("status line"));
        assert_eq!(
            a.headers,
            b.headers,
            "{}",
            who("response headers, in order")
        );
        assert_eq!(
            bytes_of(a.body.as_ref()),
            bytes_of(b.body.as_ref()),
            "{}",
            who("response body")
        );
        assert_eq!(
            a.body.is_some(),
            b.body.is_some(),
            "{}",
            who("response body presence")
        );
    }
}

#[test]
fn a_flow_that_does_not_fit_is_skipped_with_its_reason_not_the_file() {
    let (bad, good) = (fixture("malformed"), fixture("get_auth"));
    let parsed = parse_bytes(
        &export_har(&[&bad, &good]),
        &ImportLimits::default(),
        FALLBACK,
    )
    .expect("import");
    assert_eq!(parsed.flows.len(), 1);
    assert_eq!(parsed.skipped_total, 1);
    assert_eq!(parsed.skipped[0].index, 0);
    assert!(
        parsed.skipped[0].reason.contains("space"),
        "{:?}",
        parsed.skipped
    );
}

#[test]
fn an_exported_incomplete_body_imports_incomplete() {
    let mut flow = fixture("post_json");
    let body = flow
        .response
        .as_mut()
        .and_then(|r| r.body.as_mut())
        .expect("body");
    body.completeness = Completeness::Truncated;
    body.observed_len = Some(5_000);
    let request_body = flow.request.body.as_mut().expect("request body");
    request_body.completeness = Completeness::Interrupted;
    let parsed =
        parse_bytes(&export_har(&[&flow]), &ImportLimits::default(), FALLBACK).expect("import");
    assert_eq!(parsed.incomplete, 1);
    let imported = &parsed.flows[0];
    let got = response_body(imported);
    assert_eq!(got.completeness, Completeness::Truncated);
    assert!(got.require_complete().is_err());
    assert_eq!(
        imported.request.body.as_ref().map(|b| b.completeness),
        Some(Completeness::Interrupted)
    );
    // The bytes that were kept are still there.
    assert_eq!(bytes_of(Some(got)), br#"{"id":"o-9"}"#);
}

/// bn-2xer: an export of a flow still arriving says its body is `partial`;
/// imported, that prefix is stored interrupted, never complete.
#[test]
fn an_exported_live_body_imports_interrupted() {
    let mut flow = fixture("post_json");
    let body = flow
        .response
        .as_mut()
        .and_then(|r| r.body.as_mut())
        .expect("body");
    body.completeness = Completeness::Partial;
    let parsed =
        parse_bytes(&export_har(&[&flow]), &ImportLimits::default(), FALLBACK).expect("import");
    let got = response_body(&parsed.flows[0]);
    assert_eq!(got.completeness, Completeness::Interrupted);
    assert_eq!(bytes_of(Some(got)), br#"{"id":"o-9"}"#);
}

#[test]
fn entries_without_content_are_marked_incomplete() {
    let mut e = entry("http://a.test/x");
    // The HAR says 100 bytes came back and carries none of them.
    e["response"]["content"] = json!({"size": 100, "mimeType": "image/png"});
    e["response"]["bodySize"] = json!(100);
    // And 7 bytes were posted, with no text.
    e["request"]["method"] = json!("POST");
    e["request"]["postData"] = json!({"mimeType": "text/plain"});
    e["request"]["bodySize"] = json!(7);
    let parsed = import(&har_of(&[e]));
    assert_eq!(parsed.incomplete, 1);
    let flow = &parsed.flows[0];
    assert_eq!(flow.state, FlowState::Complete);
    let body = response_body(flow);
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!(body.captured_len, 0);
    assert_eq!(body.observed_len, Some(100));
    let sent = flow.request.body.as_ref().expect("request body");
    assert_eq!(sent.completeness, Completeness::Truncated);
    assert_eq!(sent.observed_len, Some(7));
}

#[test]
fn text_shorter_than_its_declared_size_is_truncated() {
    let mut e = entry("http://a.test/x");
    e["response"]["content"] = json!({"size": 10, "text": "abc"});
    let parsed = import(&har_of(&[e]));
    let body = response_body(&parsed.flows[0]);
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!((body.captured_len, body.observed_len), (3, Some(10)));
}

#[test]
fn no_content_and_size_zero_is_no_body() {
    let mut e = entry("http://a.test/x");
    e["response"]["content"] = json!({"size": 0, "mimeType": ""});
    let parsed = import(&har_of(&[e]));
    assert_eq!(parsed.incomplete, 0);
    assert!(
        parsed.flows[0]
            .response
            .as_ref()
            .expect("response")
            .body
            .is_none()
    );
}

#[test]
fn a_body_over_the_limit_is_cut_and_marked() {
    let mut e = entry("http://a.test/x");
    e["response"]["content"] = json!({"size": 8, "text": "abcdefgh"});
    let limits = ImportLimits {
        max_body_bytes: 4,
        ..ImportLimits::default()
    };
    let parsed = parse_bytes(har_of(&[e]).as_bytes(), &limits, FALLBACK).expect("import");
    let body = response_body(&parsed.flows[0]);
    assert_eq!(bytes_of(Some(body)), b"abcd");
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!(body.observed_len, Some(8));
    // The same through base64.
    let mut e = entry("http://a.test/x");
    e["response"]["content"] = json!({"size": 8, "text": "YWJjZGVmZ2g=", "encoding": "base64"});
    let parsed = parse_bytes(har_of(&[e]).as_bytes(), &limits, FALLBACK).expect("import");
    let body = response_body(&parsed.flows[0]);
    assert_eq!(bytes_of(Some(body)), b"abcd");
    assert_eq!(body.completeness, Completeness::Truncated);
}

#[test]
fn a_body_that_is_not_base64_is_a_missing_body_not_garbage() {
    let mut e = entry("http://a.test/x");
    e["response"]["content"] = json!({"size": 4, "text": "!!!not base64!!!", "encoding": "base64"});
    let parsed = import(&har_of(&[e]));
    let body = response_body(&parsed.flows[0]);
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!(body.captured_len, 0);
}

#[test]
fn a_request_with_only_params_is_the_form_again() {
    let mut e = entry("http://a.test/login");
    e["request"]["method"] = json!("POST");
    e["request"]["headers"] = json!([
        {"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
        {"name": "Content-Length", "value": "17"}
    ]);
    e["request"]["bodySize"] = json!(-1);
    e["request"]["postData"] = json!({
        "mimeType": "application/x-www-form-urlencoded",
        "params": [{"name": "a b", "value": "x&y"}, {"name": "c", "value": ""}]
    });
    let parsed = import(&har_of(&[e.clone()]));
    let body = parsed.flows[0].request.body.as_ref().expect("body");
    assert_eq!(bytes_of(Some(body)), b"a+b=x%26y&c=");
    // 12 bytes against a Content-Length of 17: not the body that was sent.
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!(body.observed_len, Some(17));
    e["request"]["headers"][1]["value"] = json!("12");
    let parsed = import(&har_of(&[e]));
    let body = parsed.flows[0].request.body.as_ref().expect("body");
    assert_eq!(body.completeness, Completeness::Complete);
}

#[test]
fn a_failed_request_is_an_error_flow_with_no_response() {
    let mut e = entry("https://a.test/x");
    e["response"] = json!({"status": 0, "statusText": "", "_error": "net::ERR_CONNECTION_REFUSED\r\n",
        "headers": [], "content": {"size": 0}});
    let parsed = import(&har_of(&[e]));
    let flow = &parsed.flows[0];
    assert_eq!(flow.state, FlowState::Error);
    assert!(flow.response.is_none());
    let why = flow.error.as_deref().expect("error text");
    assert!(why.contains("ERR_CONNECTION_REFUSED"), "{why}");
    assert!(!why.contains('\r'));
}

#[test]
fn urls_become_destinations_and_targets() {
    let cases = [
        ("http://a.test/x?q=1", "http", "a.test", 80, "/x?q=1"),
        ("https://A.Test:8443/p#frag", "https", "a.test", 8443, "/p"),
        ("https://u:pw@a.test", "https", "a.test", 443, "/"),
        ("http://a.test?x=1", "http", "a.test", 80, "/?x=1"),
        ("http://[::1]:8080/v6", "http", "::1", 8080, "/v6"),
        ("HTTPS://a.test:/", "https", "a.test", 443, "/"),
    ];
    for (url, scheme, host, port, target) in cases {
        let parsed = import(&har_of(&[entry(url)]));
        assert_eq!(parsed.skipped_total, 0, "{url}: {:?}", parsed.skipped);
        let flow = &parsed.flows[0];
        let d = flow.destination.as_ref().expect("destination");
        assert_eq!(d.scheme.as_str(), scheme, "{url}");
        assert_eq!((d.host.as_str(), d.port), (host, port), "{url}");
        let line = flow.request.line.as_ref().expect("line");
        assert_eq!(line.target.as_bytes(), target.as_bytes(), "{url}");
    }
}

#[test]
fn urls_that_cannot_be_requests_are_skipped() {
    let urls = [
        "ftp://a.test/x",
        "ws://a.test/socket",
        "data:text/plain,hi",
        "http:///nohost",
        "http://a.test:99999/",
        "http://a.test:ab/",
        "http://a b.test/",
        "http://a.test/x\r\nHost: evil",
        "http://a.test/\u{7f}",
        "",
        "/relative",
    ];
    let entries: Vec<Value> = urls.iter().map(|u| entry(u)).collect();
    let parsed = import(&har_of(&entries));
    assert_eq!(parsed.flows.len(), 0, "{:?}", parsed.skipped);
    assert_eq!(parsed.skipped_total, urls.len() as u64);
}

#[test]
fn headers_keep_their_order_and_lose_what_could_be_used_against_a_replay() {
    let mut e = entry("http://a.test/x");
    e["request"]["headers"] = json!([
        {"name": ":authority", "value": "a.test"},
        {"name": "Z-First", "value": "1"},
        {"name": "a-second", "value": "2"},
        {"name": "Z-First", "value": "3"},
        {"name": "Bad Name", "value": "x"},
        {"name": "", "value": "x"},
        {"name": "X-Inject", "value": "a\r\nEvil: yes\u{0}"},
        {"name": "No-Value"},
        7
    ]);
    let parsed = import(&har_of(&[e]));
    let headers = &parsed.flows[0].request.headers;
    let seen: Vec<(String, String)> = headers
        .iter()
        .map(|h| {
            (
                String::from_utf8_lossy(h.name()).into_owned(),
                String::from_utf8_lossy(h.value()).into_owned(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("Z-First", "1"),
            ("a-second", "2"),
            ("Z-First", "3"),
            ("X-Inject", "a  Evil: yes "),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
    );
    assert_eq!(parsed.dropped_headers, 5);
    assert_eq!(parsed.sanitized_headers, 1);
}

#[test]
fn http_two_aliases_round_trip_as_the_canonical_version() {
    let mut e = entry("https://a.test/x");
    e["request"]["httpVersion"] = json!("h2");
    e["response"]["httpVersion"] = json!("http/2.0");
    let parsed = import(&har_of(&[e]));
    let flow = &parsed.flows[0];
    assert_eq!(flow.http_version, Some(FlowHttpVersion::Http2));
    assert_eq!(flow.h2_stream, None);
    let line = &flow.request.line.as_ref().expect("request line").version;
    assert_eq!(line.as_bytes(), b"HTTP/2");
    let response = flow.response.as_ref().expect("response");
    let line = &response.line.as_ref().expect("status line").version;
    assert_eq!(line.as_bytes(), b"HTTP/2");

    let exported = export_har(&[flow]);
    let document: Value = serde_json::from_slice(&exported).expect("exported HAR");
    let e = &document["log"]["entries"][0];
    assert_eq!(e["request"]["httpVersion"], "HTTP/2");
    assert_eq!(e["response"]["httpVersion"], "HTTP/2");
    assert_eq!(
        parse_bytes(&exported, &ImportLimits::default(), FALLBACK)
            .expect("round trip")
            .flows[0]
            .http_version,
        Some(FlowHttpVersion::Http2),
    );
}

#[test]
fn har_does_not_relabel_either_leg_when_the_proxy_translated() {
    let mut flow = fixture("get_auth");
    flow.http_version = Some(FlowHttpVersion::Http2);
    flow.h2_stream = Some(3);
    // The recorded client's version lives in the flow metadata. The
    // upstream messages remained HTTP/1, with their original line versions.
    flow.request_sent = Some(flow.request.clone());
    let mut response_sent = flow.response.clone().expect("response");
    response_sent.line.as_mut().expect("status line").version = HttpVersion::from_bytes(b"HTTP/2");
    flow.response_sent = Some(response_sent);

    for (view, expected) in [(View::Client, "HTTP/2"), (View::Upstream, "HTTP/1.1")] {
        let mut options = ExportOptions::for_format(Format::Har);
        options.view = view;
        let archive = render(
            Format::Har,
            &[ExportItem {
                flow: &flow,
                bodies: &Bodies::default(),
            }],
            &options,
        )
        .expect("export");
        let document: Value = serde_json::from_slice(&archive.bytes).expect("exported HAR");
        let entry = &document["log"]["entries"][0];
        assert_eq!(entry["request"]["httpVersion"], expected);
        assert_eq!(entry["response"]["httpVersion"], expected);
        let imported =
            parse_bytes(&archive.bytes, &ImportLimits::default(), FALLBACK).expect("import");
        assert_eq!(imported.flows[0].http_version, expected.parse().ok());
        assert_eq!(imported.flows[0].h2_stream, None);
    }
}

#[test]
fn hostile_har_version_remains_unrecorded_and_cannot_enter_the_start_line() {
    let mut e = entry("https://a.test/x");
    let hostile = json!("HTTP/2\r\nX-Injected: hi\u{1b}");
    e["request"]["httpVersion"] = hostile.clone();
    e["response"]["httpVersion"] = hostile;
    let parsed = import(&har_of(&[e]));
    let flow = &parsed.flows[0];
    assert_eq!(flow.http_version, None);
    assert_eq!(
        flow.request.line.as_ref().expect("request line").version,
        HttpVersion::Http11,
    );
    assert_eq!(
        flow.response
            .as_ref()
            .expect("response")
            .line
            .as_ref()
            .expect("status line")
            .version,
        HttpVersion::Http11,
    );
}

#[test]
fn timings_and_odd_numbers_never_break_an_entry() {
    for timings in [
        json!({"send": -1, "wait": -1, "receive": -1}),
        json!({"send": 1e308, "wait": 1e308, "receive": 1e308}),
        json!({"send": "x", "wait": null}),
        json!([1, 2]),
        json!(null),
    ] {
        let mut e = entry("http://a.test/x");
        e["timings"] = timings;
        e["startedDateTime"] = json!("9999-12-31T23:59:59Z");
        let parsed = import(&har_of(&[e]));
        assert_eq!(parsed.flows.len(), 1);
    }
    let mut e = entry("http://a.test/x");
    e["startedDateTime"] = json!("yesterday");
    let parsed = import(&har_of(&[e]));
    assert_eq!(parsed.flows[0].request.timing.start, FALLBACK);
}

// ---- hostile files ---------------------------------------------------------

fn fails(bytes: &[u8], limits: &ImportLimits) -> HarError {
    parse_bytes(bytes, limits, FALLBACK).expect_err("must fail")
}

#[test]
fn what_is_not_a_har_is_refused() {
    let limits = ImportLimits::default();
    for text in [
        "",
        "null",
        "[]",
        "{}",
        r#"{"log":{}}"#,
        r#"{"log":{"entries":5}}"#,
        "not json",
    ] {
        let err = fails(text.as_bytes(), &limits);
        assert!(
            matches!(err, HarError::NotAHar | HarError::Json(_)),
            "{text:?}: {err}"
        );
    }
    let err = fails(br#"{"log":{"entries":[]}} trailing"#, &limits);
    assert!(matches!(err, HarError::Json(_)), "{err}");
    // An empty entries array is a HAR with nothing in it.
    let empty = parse_bytes(br#"{"log":{"entries":[]}}"#, &limits, FALLBACK).expect("empty");
    assert_eq!(empty.flows.len(), 0);
}

#[test]
fn a_byte_order_mark_is_allowed() {
    let mut bytes = b"\xef\xbb\xbf".to_vec();
    bytes.extend_from_slice(har_of(&[entry("http://a.test/")]).as_bytes());
    let parsed = parse_bytes(&bytes, &ImportLimits::default(), FALLBACK).expect("import");
    assert_eq!(parsed.flows.len(), 1);
}

#[test]
fn a_file_over_the_size_limit_is_refused_without_reading_it_all() {
    let limits = ImportLimits {
        max_file_bytes: 1000,
        ..ImportLimits::default()
    };
    let big = har_of(&vec![entry("http://a.test/"); 10]);
    assert!(big.len() > 1000);
    assert!(matches!(
        fails(big.as_bytes(), &limits),
        HarError::TooLarge { limit: 1000 }
    ));
    // A source that never ends is read up to the limit and no further.
    let err = super::parse(std::io::repeat(b' '), &limits, FALLBACK).expect_err("endless");
    assert!(matches!(err, HarError::TooLarge { .. }), "{err}");
    // Exactly at the limit is fine.
    let one = har_of(&[entry("http://a.test/")]);
    let exact = ImportLimits {
        max_file_bytes: one.len() as u64,
        ..ImportLimits::default()
    };
    parse_bytes(one.as_bytes(), &exact, FALLBACK).expect("exact");
}

#[test]
fn too_many_entries_stop_the_read() {
    let limits = ImportLimits {
        max_entries: 3,
        ..ImportLimits::default()
    };
    let four = har_of(&vec![entry("http://a.test/"); 4]);
    assert!(matches!(
        fails(four.as_bytes(), &limits),
        HarError::TooManyEntries { limit: 3 }
    ));
    let three = har_of(&vec![entry("http://a.test/"); 3]);
    let ok = parse_bytes(three.as_bytes(), &limits, FALLBACK).expect("three");
    assert_eq!(ok.flows.len(), 3);
    // Skipped entries count against the limit too.
    let junk = har_of(&vec![json!(5); 4]);
    assert!(matches!(
        fails(junk.as_bytes(), &limits),
        HarError::TooManyEntries { .. }
    ));
}

#[test]
fn deep_nesting_is_an_error_not_a_stack_overflow() {
    for depth in [200usize, 100_000] {
        let nest = "[".repeat(depth);
        for text in [
            format!(r#"{{"log":{{"entries":[{nest}"#),
            format!(r#"{{"log":{{"entries":[{{"request":{nest}"#),
            format!(r#"{{"other":{nest}"#),
        ] {
            assert!(
                matches!(
                    fails(text.as_bytes(), &ImportLimits::default()),
                    HarError::Json(_)
                ),
                "depth {depth}"
            );
        }
    }
}

#[test]
fn skipped_entries_are_counted_but_listed_only_up_to_a_bound() {
    let limits = ImportLimits {
        max_skipped_listed: 2,
        ..ImportLimits::default()
    };
    let entries = vec![json!({"request": 1}); 5];
    let parsed = parse_bytes(har_of(&entries).as_bytes(), &limits, FALLBACK).expect("import");
    assert_eq!((parsed.skipped_total, parsed.skipped.len()), (5, 2));
    assert_eq!(parsed.skipped[1].index, 1);
}

#[test]
fn oversized_parts_skip_the_entry() {
    let limits = ImportLimits {
        max_headers: 2,
        max_head_bytes: 50,
        max_url_bytes: 30,
        ..ImportLimits::default()
    };
    let mut many = entry("http://a.test/");
    many["request"]["headers"] = json!([
        {"name": "a", "value": "1"}, {"name": "b", "value": "1"}, {"name": "c", "value": "1"}
    ]);
    let mut large = entry("http://a.test/");
    large["request"]["headers"] = json!([{"name": "a", "value": "x".repeat(100)}]);
    let long_url = entry(&format!("http://a.test/{}", "p".repeat(100)));
    let ok = entry("http://a.test/");
    let parsed = parse_bytes(
        har_of(&[many, large, long_url, ok]).as_bytes(),
        &limits,
        FALLBACK,
    )
    .expect("import");
    assert_eq!(parsed.flows.len(), 1);
    assert_eq!(parsed.skipped_total, 3);
}

/// Any JSON value, a few levels deep, built from the keys a HAR uses.
fn json_strategy() -> impl Strategy<Value = Value> {
    let key = prop_oneof![
        Just("request".to_owned()),
        Just("response".to_owned()),
        Just("content".to_owned()),
        Just("headers".to_owned()),
        Just("postData".to_owned()),
        Just("timings".to_owned()),
        Just("url".to_owned()),
        Just("method".to_owned()),
        Just("status".to_owned()),
        Just("text".to_owned()),
        Just("size".to_owned()),
        Just("bodySize".to_owned()),
        Just("encoding".to_owned()),
        Just("params".to_owned()),
        Just("name".to_owned()),
        Just("value".to_owned()),
        "[a-zA-Z]{1,8}",
    ];
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<f64>().prop_map(|f| json!(f)),
        ".{0,20}".prop_map(Value::from),
        prop_oneof![
            Just("http://a.test/x"),
            Just("GET"),
            Just("2026-11-19T10:00:00Z"),
            Just("base64"),
            Just("h2"),
            Just("")
        ]
        .prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 64, 6, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec((key.clone(), inner), 0..6)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever the bytes, the reader returns: a result, never a panic.
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_bytes(&bytes, &ImportLimits::default(), FALLBACK);
    }

    /// Whatever JSON is in the entries, the reader returns, and the flows it
    /// makes obey the rules.
    #[test]
    fn arbitrary_entries_never_panic(entries in prop::collection::vec(json_strategy(), 0..8)) {
        let text = har_of(&entries);
        let parsed = parse_bytes(text.as_bytes(), &ImportLimits::default(), FALLBACK)
            .expect("an entries array is a HAR");
        prop_assert_eq!(parsed.flows.len() as u64 + parsed.skipped_total, entries.len() as u64);
        for flow in &parsed.flows {
            prop_assert_eq!(flow.origin, Origin::Import);
            prop_assert_eq!(flow.response.is_none(), flow.state == FlowState::Error);
            prop_assert!(flow.request.line.is_some());
            for h in &flow.request.headers {
                prop_assert!(!h.value().iter().any(|b| matches!(b, b'\r' | b'\n' | 0)));
            }
        }
    }

    /// A valid HAR with a few bytes changed is read or refused, never a panic.
    #[test]
    fn a_damaged_export_never_panics(
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12)
    ) {
        let all = cases();
        let flows: Vec<&Flow> = all.iter().map(|(_, f)| f).collect();
        let mut har = export_har(&flows);
        for (at, byte) in flips {
            let i = at.index(har.len());
            har[i] = byte;
        }
        let _ = parse_bytes(&har, &ImportLimits::default(), FALLBACK);
    }

    /// The size cap holds for any input: a file over the cap is refused.
    #[test]
    fn the_size_cap_holds(len in 0usize..4096, cap in 1u64..2048) {
        let bytes = vec![b' '; len];
        let limits = ImportLimits { max_file_bytes: cap, ..ImportLimits::default() };
        let result = parse_bytes(&bytes, &limits, FALLBACK);
        if len as u64 > cap {
            let refused = matches!(result, Err(HarError::TooLarge { .. }));
            prop_assert!(refused);
        }
    }
}

#[test]
fn decoded_bodies_lose_their_encoding_headers_and_the_flow_is_tagged() {
    let mut e = entry("http://a.test/x");
    e["request"]["method"] = json!("POST");
    e["request"]["headers"] = json!([
        {"name": "Content-Encoding", "value": "gzip"},
        {"name": "Content-Length", "value": "3"},
        {"name": "X-Keep", "value": "1"}
    ]);
    e["request"]["postData"] = json!({"mimeType": "text/plain", "text": "hello"});
    e["response"]["headers"] = json!([
        {"name": "Content-Type", "value": "text/plain"},
        {"name": "content-encoding", "value": "gzip"},
        {"name": "Transfer-Encoding", "value": "chunked"},
        {"name": "Content-Length", "value": "2"}
    ]);
    e["response"]["content"] = json!({"size": 5, "text": "hello"});
    // A second entry: coded, but the HAR has no body text. It keeps them.
    let mut missing = entry("http://a.test/y");
    missing["response"]["headers"] = json!([{"name": "Content-Encoding", "value": "br"}]);
    missing["response"]["content"] = json!({"size": 50, "mimeType": "image/png"});
    let parsed = import(&har_of(&[e, missing]));
    assert_eq!(parsed.encodings_removed, 2);
    let flow = &parsed.flows[0];
    assert!(flow.annotations.tags.contains("import-decoded"));
    let names = |h: &teapot_core::flow::Headers| {
        h.iter()
            .map(|h| String::from_utf8_lossy(h.name()).into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&flow.request.headers), ["Content-Length", "X-Keep"]);
    assert_eq!(flow.request.headers.get(b"content-length"), Some(&b"5"[..]));
    let response = flow.response.as_ref().expect("response");
    assert_eq!(names(&response.headers), ["Content-Type", "Content-Length"]);
    assert_eq!(response.headers.get(b"content-length"), Some(&b"5"[..]));
    let kept = &parsed.flows[1];
    assert!(kept.annotations.tags.is_empty());
    let kept_headers = &kept.response.as_ref().expect("response").headers;
    assert!(kept_headers.contains(b"content-encoding"));
}
