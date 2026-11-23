//! Behaviour tests for writing at points: bytes in, bytes out. The wire form
//! of the edited request is what is asserted, never internals.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use proptest::prelude::*;
use time::OffsetDateTime;

use super::*;
use crate::codec::head::{Feed, HeadParser, MessageKind};
use crate::codec::limits::Limits as CodecLimits;
use crate::codec::serialize::{NextHop, Persistence};
use crate::flow::{Body, Timing};
use crate::points::{Extraction, Note, Options as ExtractOptions, Parts, extract};

/// A captured request and its body, as the codec would hold them.
fn captured(raw: &[u8]) -> (Request, Vec<u8>) {
    let mut parser = HeadParser::new(MessageKind::Request, CodecLimits::default());
    let Feed::Done(done) = parser.feed(raw) else {
        panic!("incomplete head in the test");
    };
    let consumed = done.consumed;
    let Some(head) = done.event.as_head().cloned() else {
        panic!("no head in the test");
    };
    let mut request = head.into_request(Timing::starting(OffsetDateTime::UNIX_EPOCH));
    let body = raw[consumed..].to_vec();
    if !body.is_empty() {
        request.body = Some(Body::complete_bytes(body.clone()));
    }
    (request, body)
}

fn options() -> ExtractOptions {
    ExtractOptions {
        headers: vec!["User-Agent".into(), "X-Api".into()],
        session_cookies: Vec::new(),
    }
}

fn extraction(request: &Request, body: &[u8]) -> Extraction {
    extract(&Parts::of(request, body), &options())
}

fn find<'a>(extraction: &'a Extraction, id: &str) -> &'a Point {
    let Some(point) = extraction.points.iter().find(|p| p.id.as_str() == id) else {
        panic!(
            "no point {id}; have {:?}",
            extraction
                .points
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
        );
    };
    point
}

/// Writes `payload` at the point `id` of the raw request and returns the
/// outcome and, when written, the request bytes as sent.
fn put(raw: &[u8], id: &str, payload: &[u8]) -> (Outcome, Option<Vec<u8>>) {
    put_with(raw, id, payload, Options::default())
}

fn put_with(raw: &[u8], id: &str, payload: &[u8], options: Options) -> (Outcome, Option<Vec<u8>>) {
    let (request, body) = captured(raw);
    let found = extraction(&request, &body);
    let point = find(&found, id);
    let src = Source::new(&request, &body, &found.points);
    let outcome = write(&src, point, payload, &options, None);
    let wire = outcome.edited.as_ref().map(wire_of);
    (outcome, wire)
}

fn wire_of(edited: &Edited) -> Vec<u8> {
    match edited.to_wire(NextHop::Origin, Persistence::KeepAlive) {
        Ok(wire) => wire.bytes,
        Err(e) => panic!("did not serialise: {e}"),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn json_request(body: &str) -> Vec<u8> {
    format!(
        "POST /users/42/edit?id=7&tag=a&tag=b HTTP/1.1\r\nHost: t.example\r\nCookie: sid=abc; plain=x\r\nUser-Agent: ua\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const JSON: &str = r#"{"user":{"role":"u","age":30,"ok":true},"items":[{"qty":1}]}"#;

fn form_request(body: &str) -> Vec<u8> {
    format!(
        "POST /f HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const MULTIPART: &str = "--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--B\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--B--\r\n";

fn multipart_request() -> Vec<u8> {
    format!(
        "POST /m HTTP/1.1\r\nHost: t.example\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{MULTIPART}",
        MULTIPART.len()
    )
    .into_bytes()
}

fn xml_request(body: &str) -> Vec<u8> {
    format!(
        "POST /x HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const XML: &str = r#"<r lang="en"><id>1</id><id>2</id><e/></r>"#;

fn jwt() -> String {
    format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(r#"{"sub":"bob","admin":false}"#),
    )
}

fn nested_request() -> Vec<u8> {
    let data = STANDARD.encode(r#"{"role":"user","n":1}"#);
    format!(
        "GET /n?s={data} HTTP/1.1\r\nHost: t.example\r\nCookie: data={data}; jwt={}\r\n\r\n",
        jwt()
    )
    .into_bytes()
}

/// Every fixture the tests run over.
fn fixtures() -> Vec<Vec<u8>> {
    vec![
        json_request(JSON),
        form_request("a=1&b=two+words&a=3"),
        multipart_request(),
        xml_request(XML),
        nested_request(),
    ]
}

#[test]
fn writing_the_original_value_gives_the_original_bytes_for_every_point() {
    let mut count = 0;
    for raw in fixtures() {
        let (request, body) = captured(&raw);
        let found = extraction(&request, &body);
        for point in &found.points {
            let src = Source::new(&request, &body, &found.points);
            let jwt = Options { jwt: true };
            let outcome = write(&src, point, point.value.as_bytes(), &jwt, None);
            let Some(edited) = &outcome.edited else {
                // Only an absent header or an empty element may say no.
                assert!(
                    matches!(outcome.report.skip, Some(SkipReason::NoPlace)),
                    "{}: {:?}",
                    point.id,
                    outcome.report
                );
                continue;
            };
            assert_eq!(
                text(&wire_of(edited)),
                text(&raw),
                "writing the original at {} changed the request",
                point.id
            );
            count += 1;
        }
    }
    assert!(count > 30, "only {count} points were checked");
}

#[test]
fn each_location_is_written_exactly_and_the_rest_is_untouched() {
    let json = json_request(JSON);
    let cases: Vec<(&[u8], &str, &[u8], String)> = vec![
        (
            &json,
            "p1:query:id",
            b"1 or 1=1&x#",
            "POST /users/42/edit?id=1%20or%201=1%26x%23&tag=a&tag=b HTTP/1.1".into(),
        ),
        (
            &json,
            "p1:query:tag#1",
            b"zz",
            "POST /users/42/edit?id=7&tag=a&tag=zz HTTP/1.1".into(),
        ),
        (
            &json,
            "p1:path:2",
            b"../x y",
            "POST /users/../x%20y/edit?id=7&tag=a&tag=b HTTP/1.1".into(),
        ),
        (
            &json,
            "p1:cookie:sid",
            b"a;b",
            "Cookie: sid=a%3Bb; plain=x".into(),
        ),
        (
            &json,
            "p1:cookie:plain",
            b"'\"<",
            "Cookie: sid=abc; plain='\"<".into(),
        ),
        (
            &json,
            "p1:header:user-agent",
            b"evil/1",
            "User-Agent: evil/1".into(),
        ),
        (&json, "p1:header:x-api", b"k", "X-Api: k".into()),
        (
            &json,
            "p1:json:$.user.role",
            b"a\"b\\c\n",
            r#"{"user":{"role":"a\"b\\c\n","age":30,"ok":true},"items":[{"qty":1}]}"#.into(),
        ),
        (
            &json,
            "p1:json:$.user.age",
            b"31",
            r#"{"user":{"role":"u","age":31,"ok":true},"items":[{"qty":1}]}"#.into(),
        ),
        (
            &json,
            "p1:json:$.user.age",
            b"1 or 1",
            r#"{"user":{"role":"u","age":"1 or 1","ok":true},"items":[{"qty":1}]}"#.into(),
        ),
        (
            &json,
            "p1:json:$.user.ok",
            b"null",
            r#"{"user":{"role":"u","age":30,"ok":null},"items":[{"qty":1}]}"#.into(),
        ),
        (
            &json,
            "p1:json:$.items[0].qty",
            b"-1",
            r#"{"user":{"role":"u","age":30,"ok":true},"items":[{"qty":-1}]}"#.into(),
        ),
    ];
    for (raw, id, payload, expect) in cases {
        let (outcome, wire) = put(raw, id, payload);
        let wire = text(&wire.unwrap_or_else(|| panic!("{id}: {:?}", outcome.report)));
        assert!(wire.contains(&expect), "{id}: {expect:?} not in {wire:?}");
        // The head stays valid and Content-Length is the body's length.
        let (_, body) = captured(wire.as_bytes());
        let (head, _) = wire.split_once("\r\n\r\n").unwrap_or_default();
        if !body.is_empty() {
            assert!(
                head.contains(&format!("Content-Length: {}", body.len())),
                "{id}: {head}"
            );
        }
    }
}

#[test]
fn form_multipart_and_xml_values_are_spliced_in_place() {
    let form = form_request("a=1&b=two+words&a=3");
    let (_, wire) = put(&form, "p1:form:a#1", b"x&y z");
    assert!(text(&wire.unwrap_or_default()).ends_with("\r\n\r\na=1&b=two+words&a=x%26y%20z"));

    let multipart = multipart_request();
    let (_, wire) = put(&multipart, "p1:multipart:title", b"bye\r\nbye");
    let wire = text(&wire.unwrap_or_default());
    assert!(wire.contains("\r\n\r\nbye\r\nbye\r\n--B\r\n"), "{wire}");
    let (_, wire) = put(&multipart, "p1:multipart:avatar", b"a\"b\\c.php");
    let wire = text(&wire.unwrap_or_default());
    assert!(wire.contains(r#"filename="a\"b\\c.php""#), "{wire}");
    assert!(wire.contains("name=\"avatar\"; filename"), "{wire}");

    let xml = xml_request(XML);
    let (_, wire) = put(&xml, "p1:xml:/r/id[2]", b"<&'\">");
    assert!(
        text(&wire.unwrap_or_default())
            .ends_with(r#"<r lang="en"><id>1</id><id>&lt;&amp;&apos;&quot;&gt;</id><e/></r>"#)
    );
    let (_, wire) = put(&xml, "p1:xml:/r/@lang", b"\"x");
    assert!(text(&wire.unwrap_or_default()).contains(r#"<r lang="&quot;x">"#));
}

#[test]
fn a_payload_a_point_cannot_carry_is_skipped_with_its_reason() {
    let json = json_request(JSON);
    let cases: Vec<(&[u8], &str, &[u8], SkipReason)> = vec![
        (
            &json,
            "p1:header:user-agent",
            b"a\r\nX: y",
            SkipReason::UnwritableBytes,
        ),
        (&json, "p1:cookie:sid", b"a\nb", SkipReason::UnwritableBytes),
        (
            &json,
            "p1:json:$.user.role",
            b"\xff\xfe",
            SkipReason::PayloadNotUtf8,
        ),
    ];
    for (raw, id, payload, reason) in cases {
        let (outcome, wire) = put(raw, id, payload);
        assert!(wire.is_none(), "{id} was written");
        assert_eq!(outcome.report.status, Status::Skipped);
        assert_eq!(outcome.report.skip, Some(reason), "{id}");
        assert!(outcome.report.detail.is_some());
        assert!(outcome.edited.is_none());
    }
    let (outcome, _) = put(&multipart_request(), "p1:multipart:title", b"x\r\n--B--");
    assert_eq!(outcome.report.skip, Some(SkipReason::BreaksFraming));
    let (outcome, _) = put(&xml_request(XML), "p1:xml:/r/e", b"x");
    assert_eq!(outcome.report.skip, Some(SkipReason::NoPlace));
    let big = vec![b'a'; MAX_PAYLOAD + 1];
    let (outcome, _) = put(&json, "p1:query:id", &big);
    assert_eq!(outcome.report.skip, Some(SkipReason::PayloadTooLarge));
}

/// bn-21ea: a `Content-Type` whose `boundary` parameter cannot be parsed
/// (here its `b` is the byte 0x80) leaves the reader to take the boundary
/// from the body. The writer checks the payload against that same boundary,
/// so a payload holding it is refused, not written to end the body early.
#[test]
fn a_payload_holding_a_sniffed_boundary_is_refused_as_breaking_the_framing() {
    let parts = "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n\
                 --B\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nw\r\n--B--\r\n";
    let mut raw = format!(
        "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Length: {}\r\n\
         Content-Type: multipart/form-data; ",
        parts.len()
    )
    .into_bytes();
    raw.extend_from_slice(b"\x80oundary=B\r\n\r\n");
    raw.extend_from_slice(parts.as_bytes());

    // The boundary in the payload ends the part; a NUL makes the sniffed
    // body binary, so no part would be read at all.
    for payload in [&b"--B--"[..], b"x\r\n--B\r\n", b"a\0b"] {
        let (outcome, wire) = put(&raw, "p1:multipart:f", payload);
        assert!(wire.is_none(), "{payload:?} was written");
        assert_eq!(outcome.report.status, Status::Skipped);
        assert_eq!(outcome.report.skip, Some(SkipReason::BreaksFraming));
    }
    // A payload without the boundary is still written, and the next part stays.
    let (outcome, wire) = put(&raw, "p1:multipart:f", b"'\"><");
    assert_eq!(outcome.report.status, Status::Written);
    let wire = text(&wire.unwrap_or_default());
    assert!(
        wire.contains("name=\"f\"\r\n\r\n'\"><\r\n--B\r\n"),
        "{wire}"
    );
    assert!(wire.contains("name=\"g\"\r\n\r\nw\r\n--B--"), "{wire}");
    // Bytes that are not UTF-8 but leave the body reading as multipart go in.
    let (outcome, _) = put(&raw, "p1:multipart:f", b"\xd2\xba\xbe\xfc");
    assert_eq!(outcome.report.status, Status::Written);
}

#[test]
fn an_absent_configured_header_is_added() {
    let raw = b"GET / HTTP/1.1\r\nHost: t.example\r\n\r\n";
    let (outcome, wire) = put(raw, "p1:header:x-api", b"1");
    assert_eq!(
        text(&wire.unwrap_or_default()),
        "GET / HTTP/1.1\r\nHost: t.example\r\nX-Api: 1\r\n\r\n"
    );
    assert!(outcome.report.notes.contains(&WriteNote::HeaderAdded));
}

#[test]
fn nested_points_are_encoded_outwards_and_report_their_encodings() {
    let raw = nested_request();
    let (outcome, wire) = put(&raw, "p1:cookie:data>base64>json:$.role", b"admin\"");
    let wire = text(&wire.unwrap_or_default());
    let expect = STANDARD.encode(r#"{"role":"admin\"","n":1}"#);
    assert!(wire.contains(&format!("Cookie: data={expect};")), "{wire}");
    let original = STANDARD.encode(r#"{"role":"user","n":1}"#);
    assert!(
        wire.contains(&format!("GET /n?s={original} HTTP")),
        "the query is untouched: {wire}"
    );
    assert_eq!(outcome.report.encoding, ["base64"]);
    assert_eq!(outcome.report.location, Location::Nested);

    // The same value in a query is percent-encoded where it lands.
    let (_, wire) = put(&raw, "p1:query:s>base64>json:$.role", b"a");
    let wire = text(&wire.unwrap_or_default());
    let expect = STANDARD.encode(r#"{"role":"a","n":1}"#);
    assert!(
        wire.contains(&format!("GET /n?s={} HTTP", expect.replace('=', "%3D"))),
        "{wire}"
    );
}

#[test]
fn a_jwt_payload_is_read_only_until_the_check_asks() {
    let raw = nested_request();
    let id = "p1:cookie:jwt>jwt>json:$.sub";
    let (outcome, wire) = put(&raw, id, b"mallory");
    assert!(wire.is_none());
    assert_eq!(outcome.report.skip, Some(SkipReason::ReadOnly));
    assert_eq!(outcome.report.encoding, ["jwt"]);

    let (outcome, wire) = put_with(&raw, id, b"mallory", Options { jwt: true });
    let wire = text(&wire.unwrap_or_default());
    let token = jwt();
    let parts: Vec<&str> = token.split('.').collect();
    let new_payload = URL_SAFE_NO_PAD.encode(r#"{"sub":"mallory","admin":false}"#);
    assert!(
        wire.contains(&format!("jwt={}.{new_payload}.{}", parts[0], parts[2])),
        "only the payload segment changes: {wire}"
    );
    assert!(outcome.report.notes.contains(&WriteNote::JwtSignatureStale));
}

#[test]
fn markers_are_woven_recorded_and_found_again() {
    let raw = json_request(JSON);
    let (request, body) = captured(&raw);
    let found = extraction(&request, &body);
    let src = Source::new(&request, &body, &found.points);
    let mut markers = Markers::new(42, Weave::Surround);
    let point = find(&found, "p1:query:id");
    let outcome = write(
        &src,
        point,
        b"'\"<x>",
        &Options::default(),
        Some(&mut markers),
    );
    let Some(token) = outcome.report.marker.clone() else {
        panic!("no marker: {:?}", outcome.report);
    };
    let wire = text(&wire_of(
        &outcome.edited.unwrap_or_else(|| panic!("not written")),
    ));
    assert!(
        wire.starts_with(&format!(
            "POST /users/42/edit?id={token}'\"<x>{token}&tag=a"
        )) || wire.contains(&format!("id={token}'%22<x>{token}")),
        "{wire}"
    );
    // The server reflects it, upper-cased and inside HTML.
    let page = format!("<input value=\"{}\">", token.to_uppercase());
    let hits = markers.table().scan(page.as_bytes());
    assert_eq!(hits.len(), 1);
    assert!(hits[0].case_folded);
    assert_eq!(hits[0].record.point.as_str(), "p1:query:id");
    assert_eq!(hits[0].record.class, PointClass::Query);
    assert_eq!(hits[0].record.weave, Weave::Surround);
    assert_eq!(
        hits[0].record.payload.as_ref().map(WireBytes::as_bytes),
        Some(&b"'\"<x>"[..])
    );
    assert_eq!(hits[0].record.encoding.len(), 0);

    // A skipped write records nothing and the next token is a new one.
    let before = markers.table().len();
    let ua = find(&found, "p1:header:user-agent");
    let skipped = write(&src, ua, b"a\r\nb", &Options::default(), Some(&mut markers));
    assert!(!skipped.written() && skipped.report.marker.is_none());
    assert_eq!(markers.table().len(), before);
}

#[test]
fn a_marker_records_the_nested_encoding_chain_and_never_equals_the_payload() {
    let raw = nested_request();
    let (request, body) = captured(&raw);
    let found = extraction(&request, &body);
    let src = Source::new(&request, &body, &found.points);
    let mut markers = Markers::new(7, Weave::Prefix);
    // A payload that contains the token the set would issue first.
    let first = markers.token_of(0);
    let payload = format!("x{first}y");
    let point = find(&found, "p1:cookie:data>base64>json:$.role");
    let outcome = write(
        &src,
        point,
        payload.as_bytes(),
        &Options::default(),
        Some(&mut markers),
    );
    let Some(token) = outcome.report.marker else {
        panic!("no marker");
    };
    assert_ne!(token, first, "the token must not occur in the payload");
    let record = markers.table().get(&token).map(|r| r.encoding.clone());
    assert_eq!(record, Some(vec!["base64".to_owned()]));
}

#[test]
fn the_placeholder_weave_needs_a_placeholder() {
    let raw = json_request(JSON);
    let (request, body) = captured(&raw);
    let found = extraction(&request, &body);
    let src = Source::new(&request, &body, &found.points);
    let mut markers = Markers::new(1, Weave::Placeholder);
    let point = find(&found, "p1:query:id");
    let none = write(
        &src,
        point,
        b"nothing",
        &Options::default(),
        Some(&mut markers),
    );
    assert_eq!(none.report.skip, Some(SkipReason::NoMarker));
    let some = write(
        &src,
        point,
        b"a{{marker}}b",
        &Options::default(),
        Some(&mut markers),
    );
    assert!(some.written());
}

#[test]
fn selected_points_each_get_their_own_request_from_the_original() {
    let raw = json_request(JSON);
    let (request, body) = captured(&raw);
    let found = extraction(&request, &body);
    let src = Source::new(&request, &body, &found.points);
    let chosen: Vec<&Point> = found.points.iter().filter(|p| p.present).collect();
    let outcomes = write_selected(&src, &chosen, b"zz", &Options::default(), None);
    assert_eq!(outcomes.len(), chosen.len());
    for (point, outcome) in chosen.iter().zip(&outcomes) {
        assert_eq!(outcome.report.point, point.id);
        assert!(outcome.written(), "{:?}", outcome.report);
        // Re-extract the edited request: every other point is still there
        // with the same id (path points excepted: a payload there may move
        // later segments, which the module doc says).
        let wire = wire_of(
            &outcome
                .edited
                .clone()
                .unwrap_or_else(|| panic!("no request")),
        );
        let (r2, b2) = captured(&wire);
        let again = extraction(&r2, &b2);
        for other in found
            .points
            .iter()
            .filter(|o| o.id != point.id && o.present)
        {
            assert!(
                again.points.iter().any(|a| a.id == other.id),
                "writing {} lost the point {}",
                point.id,
                other.id
            );
        }
    }
}

#[test]
fn the_report_is_json_and_holds_no_value() {
    let (outcome, _) = put(
        &json_request(JSON),
        "p1:json:$.user.role",
        b"SECRET-PAYLOAD",
    );
    let json = serde_json::to_string(&outcome.report).unwrap_or_default();
    assert!(json.contains("\"status\":\"written\""), "{json}");
    assert!(json.contains("p1:json:$.user.role"), "{json}");
    assert!(!json.contains("SECRET-PAYLOAD"), "{json}");
    let back: Result<Report, _> = serde_json::from_str(&json);
    assert_eq!(back.ok(), Some(outcome.report));
}

#[test]
fn the_target_layout_agrees_with_the_inventory() {
    use crate::shape::Input;
    for target in [
        &b"/a/b?x=1&y=2"[..],
        b"/a?x=1#frag?no",
        b"http://h:8080/p/q?z=1",
        b"https://h",
        b"http://h?x=1",
        b"/a#f",
        b"/",
        b"*",
        b"/a?",
        b"HTTP://H/A?b",
    ] {
        let layout = direct::Layout::of(target);
        let input = Input::new(b"GET", "http", "h", 80, target);
        assert_eq!(
            &target[layout.path.0..layout.path.1],
            input.path,
            "{}",
            text(target)
        );
        assert_eq!(
            layout.query.map(|(a, b)| &target[a..b]),
            input.query,
            "{}",
            text(target)
        );
    }
}

#[test]
fn a_coded_body_that_changes_is_sent_uncompressed() {
    use std::io::Write as _;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let _ = gz.write_all(br#"{"a":"1"}"#);
    let coded = gz.finish().unwrap_or_default();
    let head = format!(
        "POST /c HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        coded.len()
    );
    let raw = [head.as_bytes(), &coded].concat();
    let (request, _) = captured(&raw);
    let body = br#"{"a":"1"}"#;
    let found = extraction(&request, body);
    let src = Source::new(&request, body, &found.points).with_raw_body(&coded);
    let point = find(&found, "p1:json:$.a");
    let outcome = write(&src, point, b"2", &Options::default(), None);
    assert!(
        outcome
            .report
            .notes
            .contains(&WriteNote::ContentEncodingRemoved)
    );
    let wire = text(&wire_of(
        &outcome.edited.unwrap_or_else(|| panic!("not written")),
    ));
    assert!(!wire.to_lowercase().contains("content-encoding"), "{wire}");
    assert!(wire.ends_with(r#"{"a":"2"}"#), "{wire}");
    assert!(wire.contains("Content-Length: 9"), "{wire}");
    // A write elsewhere keeps the coded body and its header as captured.
    let ua = find(&found, "p1:header:user-agent");
    let outcome = write(&src, ua, b"x", &Options::default(), None);
    let wire = wire_of(&outcome.edited.unwrap_or_else(|| panic!("not written")));
    assert!(wire.ends_with(&coded));
    assert!(text(&wire[..40]).contains("POST /c"));
}

#[test]
fn points_of_another_request_are_refused_not_written_somewhere_else() {
    let long = b"GET /a?alpha=1&beta=22&gamma=333 HTTP/1.1\r\nHost: t\r\n\r\n";
    let short = b"GET /a?x=1 HTTP/1.1\r\nHost: t\r\n\r\n";
    let (long_request, long_body) = captured(long);
    let found = extraction(&long_request, &long_body);
    let (short_request, short_body) = captured(short);
    let src = Source::new(&short_request, &short_body, &found.points);
    let point = find(&found, "p1:query:gamma");
    let outcome = write(&src, point, b"zz", &Options::default(), None);
    assert_eq!(outcome.report.skip, Some(SkipReason::StalePoint));
    // Same offsets, different bytes: the value check catches it.
    let other = b"GET /a?alpha=9&beta=88&gamma=777 HTTP/1.1\r\nHost: t\r\n\r\n";
    let (other_request, other_body) = captured(other);
    let src = Source::new(&other_request, &other_body, &found.points);
    let outcome = write(&src, point, b"zz", &Options::default(), None);
    assert_eq!(outcome.report.skip, Some(SkipReason::StalePoint));
}

#[test]
fn a_url_encoded_nested_value_keeps_every_id_after_a_write() {
    let value = "%7B%22a%22%3A1%2C%22b%22%3A%22x%22%7D";
    let raw = format!("GET /p HTTP/1.1\r\nHost: t\r\nCookie: d={value}\r\n\r\n").into_bytes();
    let (request, body) = captured(&raw);
    let before = extraction(&request, &body);
    let ids: Vec<String> = before
        .points
        .iter()
        .filter(|p| p.location == Location::Nested)
        .map(|p| p.id.to_string())
        .collect();
    assert_eq!(
        ids,
        ["p1:cookie:d>text>json:$.a", "p1:cookie:d>text>json:$.b"]
    );
    let (outcome, wire) = put(&raw, "p1:cookie:d>text>json:$.b", b"y z");
    assert_eq!(outcome.report.encoding, ["text"]);
    let wire = wire.unwrap_or_default();
    let (r2, b2) = captured(&wire);
    let after = extraction(&r2, &b2);
    for id in &ids {
        assert!(
            after.points.iter().any(|p| p.id.as_str() == id),
            "{id} lost"
        );
    }
    assert!(
        text(&wire).contains("d=%7B%22a%22%3A1%2C%22b%22%3A%22y%20z%22%7D"),
        "{}",
        text(&wire)
    );
}

/// Every point of every fixture, written with an arbitrary payload: never a
/// panic, the head parses, `Content-Length` is the body's, and the other
/// points keep their ids (path points excepted).
fn check_any_payload(payload: &[u8]) -> Result<(), TestCaseError> {
    for raw in fixtures() {
        let (request, body) = captured(&raw);
        let found = extraction(&request, &body);
        let src = Source::new(&request, &body, &found.points);
        let jwt = Options { jwt: true };
        for point in &found.points {
            let outcome = write(&src, point, payload, &jwt, None);
            prop_assert_eq!(outcome.written(), outcome.report.status == Status::Written);
            let Some(edited) = &outcome.edited else {
                prop_assert!(outcome.report.skip.is_some());
                continue;
            };
            let wire = wire_of(edited);
            let mut parser = HeadParser::new(MessageKind::Request, CodecLimits::default());
            let Feed::Done(done) = parser.feed(&wire) else {
                return Err(TestCaseError::fail(format!(
                    "the head did not parse after writing {}: {}",
                    point.id,
                    text(&wire)
                )));
            };
            let rest = &wire[done.consumed..];
            let head = text(&wire[..done.consumed]);
            if !rest.is_empty() {
                prop_assert!(
                    head.contains(&format!("Content-Length: {}\r\n", rest.len())),
                    "{}: {head}",
                    point.id
                );
            }
            if point.location != Location::Path {
                let (r2, b2) = captured(&wire);
                let again = extraction(&r2, &b2);
                for other in found
                    .points
                    .iter()
                    .filter(|o| o.id != point.id && o.present)
                {
                    // A nested point under the written one changes with it.
                    let inside = matches!(point.location, Location::Nested)
                        || other
                            .id
                            .as_str()
                            .starts_with(&format!("{}>", point.id.as_str()));
                    prop_assert!(
                        inside || again.points.iter().any(|a| a.id == other.id),
                        "writing {} lost {}",
                        point.id,
                        other.id
                    );
                }
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn any_payload_never_panics_and_gives_a_request_the_codec_parses(
        payload in proptest::collection::vec(any::<u8>(), 0..48)
    ) {
        check_any_payload(&payload)?;
    }

    #[test]
    fn printable_payloads_never_move_other_points(
        payload in "[ -~]{0,24}"
    ) {
        check_any_payload(payload.as_bytes())?;
    }
}

// ---- Host and absolute-form targets (bn-2j4o) ------------------------------

/// Writes at `id` with `Host` a configured point too; the outcome, the bytes
/// sent and the extraction's notes.
fn put_hosted(raw: &[u8], id: &str, payload: &[u8]) -> (Outcome, Option<Vec<u8>>, Vec<Note>) {
    let (request, body) = captured(raw);
    let opts = ExtractOptions {
        headers: vec!["User-Agent".into(), "Host".into()],
        session_cookies: Vec::new(),
    };
    let found = extract(&Parts::of(&request, &body), &opts);
    let point = find(&found, id);
    let src = Source::new(&request, &body, &found.points);
    let outcome = write(&src, point, payload, &Options::default(), None);
    let wire = outcome.edited.as_ref().map(wire_of);
    (outcome, wire, found.notes.clone())
}

/// An absolute-form request whose `Host` names another host, with a point
/// of every flat kind.
const DISAGREES: &[u8] = b"POST http://example.com/api?a=1 HTTP/1.1\r\n\
    Host: shop.example\r\nCookie: c=2\r\nUser-Agent: u\r\n\
    Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nb=3";

#[test]
fn a_request_whose_host_disagrees_with_its_absolute_target_is_written_at_no_point() {
    // The next-hop serializer takes Host from the target: any write would
    // also have sent `Host: example.com`.
    for id in [
        "p1:path:1",
        "p1:query:a",
        "p1:cookie:c",
        "p1:header:user-agent",
        "p1:form:b",
    ] {
        for payload in [&b"X"[..], b"1", b"2", b"3", b"u", b"api"] {
            let (outcome, wire, notes) = put_hosted(DISAGREES, id, payload);
            assert_eq!(outcome.report.status, Status::Skipped, "{id}");
            assert_eq!(
                outcome.report.skip,
                Some(SkipReason::HostFromTarget),
                "{id}"
            );
            assert!(wire.is_none());
            assert!(notes.contains(&Note::HostFromTarget));
            let detail = outcome.report.detail.unwrap_or_default();
            assert!(detail.contains("example.com"), "{detail}");
        }
    }
    // The same for https and a JSON body.
    let json = b"POST https://example.com/api HTTP/1.1\r\nHost: shop.example\r\n\
        Content-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"k\":\"v\"}";
    let (outcome, _, _) = put_hosted(json, "p1:json:$.k", b"w");
    assert_eq!(outcome.report.skip, Some(SkipReason::HostFromTarget));
}

#[test]
fn a_write_at_host_of_an_absolute_request_never_changes_the_request_line() {
    // Agrees: the write asks for another Host and is made in the request,
    // the request line as captured. Sending it is the gate's decision
    // (`host-disagrees` in the engine).
    let agrees = b"GET http://example.com/api HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let (outcome, _, notes) = put_hosted(agrees, "p1:header:host", b"evil.example");
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(outcome.report.status, Status::Written);
    let request = outcome.edited.map(|e| e.request);
    let line = request.as_ref().and_then(|r| r.line.as_ref());
    assert_eq!(
        line.map(|l| l.target.as_bytes()),
        Some(&b"http://example.com/api"[..])
    );
    let hosts: Vec<&[u8]> = request
        .iter()
        .flat_map(|r| r.headers.get_all(b"host"))
        .collect();
    assert_eq!(hosts, vec![&b"evil.example"[..]]);
    // Disagrees: refused at Host too, even with the target's authority.
    for payload in [&b"example.com"[..], b"shop.example", b"evil.example"] {
        let (outcome, wire, _) = put_hosted(DISAGREES, "p1:header:host", payload);
        assert_eq!(outcome.report.skip, Some(SkipReason::HostFromTarget));
        assert!(wire.is_none());
    }
}

#[test]
fn absolute_requests_whose_host_agrees_and_origin_form_requests_keep_host_as_it_was() {
    let cases: &[(&[u8], &str)] = &[
        // Agrees: written (as origin-form for the origin), Host as it was.
        (
            b"GET http://example.com/api?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "Host: example.com",
        ),
        (
            b"GET https://example.com/api?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "Host: example.com",
        ),
        // Userinfo is not part of the host.
        (
            b"GET http://u:p@example.com/api?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "Host: example.com",
        ),
        (
            b"GET http://example.com:8080/api?a=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
            "Host: example.com:8080",
        ),
        // Origin-form: Host is never the serializer's to change.
        (b"GET /api?a=1 HTTP/1.1\r\n\r\n", ""),
        (
            b"GET /api?a=1 HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "Host: a\r\nHost: b",
        ),
    ];
    for (raw, host) in cases {
        let (outcome, wire, notes) = put_hosted(raw, "p1:query:a", b"X");
        assert_eq!(outcome.report.status, Status::Written, "{}", text(raw));
        assert!(!notes.contains(&Note::HostFromTarget));
        let wire = text(&wire.unwrap_or_default());
        assert!(wire.contains("?a=X "), "{wire}");
        if host.is_empty() {
            assert!(!wire.to_ascii_lowercase().contains("\r\nhost:"), "{wire}");
        } else {
            assert!(wire.contains(&format!("\r\n{host}\r\n")), "{wire}");
        }
    }
}

#[test]
fn an_absolute_request_with_no_host_two_hosts_or_another_port_is_written_at_no_point() {
    for raw in [
        // The serializer would add `Host: example.com`.
        &b"GET http://example.com/api?a=1 HTTP/1.1\r\n\r\n"[..],
        // ... drop the second Host.
        b"GET http://a/api?a=1 HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        b"GET http://a/api?a=1 HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n",
        // ... write the port, or the case, of the target.
        b"GET http://example.com:8080/api?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://Example.com/api?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://u@example.com/api?a=1 HTTP/1.1\r\nHost: u@example.com\r\n\r\n",
    ] {
        let (outcome, wire, notes) = put_hosted(raw, "p1:query:a", b"X");
        assert_eq!(
            outcome.report.skip,
            Some(SkipReason::HostFromTarget),
            "{}",
            text(raw)
        );
        assert!(wire.is_none());
        assert!(notes.contains(&Note::HostFromTarget), "{}", text(raw));
    }
}
