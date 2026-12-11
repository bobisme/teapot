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
            let jwt = Options {
                jwt: true,
                raw: false,
            };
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
    // Before bn-26rd round 9 a quote or backslash in a file name was written
    // escaped (`a\"b\\c.php`); parsers read the escape differently, so the
    // writer refuses it (th-3ib4u6).
    let (outcome, wire) = put(&multipart, "p1:multipart:avatar", b"a\"b\\c.php");
    assert!(wire.is_none());
    assert_eq!(outcome.report.status, Status::Skipped);
    let (_, wire) = put(&multipart, "p1:multipart:avatar", b"abc.php");
    let wire = text(&wire.unwrap_or_default());
    assert!(wire.contains(r#"filename="abc.php""#), "{wire}");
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
/// bn-26rd (review th-kqe2hv): a present `Content-Type` that cannot be parsed
/// (here a name that is not UTF-8) is not sniffed: no boundary, no write
/// point, whatever the first line of the body says.
#[test]
fn an_unparseable_content_type_gives_no_multipart_point() {
    let parts = "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--B--\r\n";
    for ct in [
        &b"multipart/form-data; \x80oundary=B"[..],
        b"multipart/form-data; boundary=B\xff",
        b"mult\x80/form-data; boundary=B",
        b"no slash",
    ] {
        let mut raw = format!(
            "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Length: {}\r\nContent-Type: ",
            parts.len()
        )
        .into_bytes();
        raw.extend_from_slice(ct);
        raw.extend_from_slice(b"\r\n\r\n");
        raw.extend_from_slice(parts.as_bytes());
        let (request, bytes) = captured(&raw);
        let found = extraction(&request, &bytes);
        assert!(
            found
                .points
                .iter()
                .all(|p| !p.id.as_str().starts_with("p1:multipart:")),
            "{ct:?}"
        );
    }
    // A declared boundary that disagrees with the first line is no point either.
    let raw = format!(
        "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Length: {}\r\nContent-Type: multipart/form-data; boundary=Other\r\n\r\n{parts}",
        parts.len()
    );
    let (request, bytes) = captured(raw.as_bytes());
    let found = extraction(&request, &bytes);
    assert!(
        found
            .points
            .iter()
            .all(|p| !p.id.as_str().starts_with("p1:multipart:"))
    );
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

    let (outcome, wire) = put_with(
        &raw,
        id,
        b"mallory",
        Options {
            jwt: true,
            raw: false,
        },
    );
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
        let jwt = Options {
            jwt: true,
            raw: false,
        };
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

/// bn-26rd (review th-25vnei): the file name edit finds its part with the
/// reader the inventory used, so a boundary token and a forged header inside
/// an earlier value are content, and only the real file part changes.
#[test]
fn a_file_name_edit_hits_the_real_part_not_a_forged_header_in_a_value() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nx--B\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"fake\"\r\n\r\ny\r\n--B\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"real.png\"\r\n\r\nDATA\r\n--B--\r\n";
    let raw = format!(
        "POST /m HTTP/1.1\r\nHost: t.example\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (outcome, wire) = put(raw.as_bytes(), "p1:multipart:upload", b"evil.php");
    let wire = text(&wire.unwrap_or_default());
    assert!(outcome.edited.is_some(), "{wire}");
    assert!(wire.contains(r#"filename="evil.php""#), "{wire}");
    assert!(!wire.contains("real.png"), "{wire}");
    // The forged header is still the note's value, byte for byte.
    assert!(
        wire.contains("x--B\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"fake\"\r\n\r\ny\r\n--B\r\n"),
        "{wire}"
    );
    assert_eq!(wire.matches("evil.php").count(), 1, "{wire}");
}

/// A body the reader cannot frame (no close delimiter) is not guessed at.
#[test]
fn a_file_name_edit_is_refused_when_the_framing_is_not_proven() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.png\"\r\n\r\nDATA\r\n--B--junk\r\n";
    let raw = format!(
        "POST /m HTTP/1.1\r\nHost: t.example\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (request, bytes) = captured(raw.as_bytes());
    let found = extraction(&request, &bytes);
    if let Some(point) = found
        .points
        .iter()
        .find(|p| p.id.as_str() == "p1:multipart:upload")
    {
        let src = Source::new(&request, &bytes, &found.points);
        let outcome = write(&src, point, b"evil.php", &Options::default(), None);
        assert!(outcome.edited.is_none());
    }
}

/// bn-26rd (review th-r57qxj): a continued or look-alike boundary leaves no
/// multipart point to write at, so no file name or value is edited in a
/// reading another parser may not share.
#[test]
fn an_extended_boundary_gives_no_multipart_point() {
    let body = "--Real\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--Real--\r\n";
    for ct in [
        "multipart/form-data; boundary=Decoy; boundary*=utf-8''Real",
        "multipart/form-data; boundary=Real; boundary*0=\"x\"",
        "multipart/form-data; boundary=Real; x*=1",
    ] {
        let raw = format!(
            "POST /m HTTP/1.1\r\nHost: t.example\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (request, bytes) = captured(raw.as_bytes());
        let found = extraction(&request, &bytes);
        assert!(
            found
                .points
                .iter()
                .all(|p| !p.id.as_str().starts_with("p1:multipart:")),
            "{ct}"
        );
    }
}

// ---- review th-2wyel3: no points from a body the reader cannot prove --------

fn post(content_type: &[u8], body: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Length: {}\r\nContent-Type: ",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(content_type);
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend_from_slice(body);
    raw
}

fn body_points(raw: &[u8]) -> Vec<String> {
    let (request, body) = captured(raw);
    extraction(&request, &body)
        .points
        .iter()
        .map(|p| p.id.as_str().to_owned())
        .filter(|id| id.starts_with("p1:multipart:") || id.starts_with("p1:xml:"))
        .collect()
}

#[test]
fn a_body_the_reader_cannot_prove_lists_no_points() {
    let part =
        |n: &str| format!("--B\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\nv\r\n");
    let good = format!("{}{}--B--\r\n", part("a"), part("b"));
    let ct = b"multipart/form-data; boundary=B";
    assert_eq!(body_points(&post(ct, good.as_bytes())).len(), 2, "control");

    // A Content-Type cut at 256 bytes: the boundary may not be the real one.
    let mut long = ct.to_vec();
    long.extend_from_slice(b"; x=");
    long.extend(std::iter::repeat_n(b'y', 300));
    assert!(
        body_points(&post(&long, good.as_bytes())).is_empty(),
        "cut Content-Type"
    );

    // A second name hidden after the 16-field cap of a disposition.
    let fields = "; x=1".repeat(20);
    let hidden = format!(
        "--B\r\nContent-Disposition: form-data; name=\"a\"{fields}; name=\"b\"\r\n\r\nv\r\n--B--\r\n"
    );
    assert!(
        body_points(&post(ct, hidden.as_bytes())).is_empty(),
        "disposition cap"
    );

    // No close delimiter.
    let open = format!("{}{}", part("a"), part("b"));
    assert!(
        body_points(&post(ct, open.as_bytes())).is_empty(),
        "no close"
    );

    // More parts than the inventory reads.
    let many: String = (0..600).map(|i| part(&format!("n{i}"))).collect();
    let many = format!("{many}--B--\r\n");
    assert!(
        body_points(&post(ct, many.as_bytes())).is_empty(),
        "part cap"
    );

    // XML under a Content-Type that does not parse.
    let xml = b"<a><b>1</b></a>";
    assert!(!body_points(&post(b"text/xml", xml)).is_empty(), "control");
    assert!(
        body_points(&post(b"no slash", xml)).is_empty(),
        "xml, bad type"
    );
    assert!(
        body_points(&post(b"text/xml; charset=utf-16", xml)).is_empty(),
        "xml, charset"
    );
}

#[test]
fn the_writer_refuses_a_point_of_a_body_it_cannot_prove_or_that_moved() {
    let part = |n: &str, v: &str| {
        format!("--B\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\n{v}\r\n")
    };
    let ct = b"multipart/form-data; boundary=B";
    let good = format!("{}{}--B--\r\n", part("a", "1"), part("b", "2"));
    let raw = post(ct, good.as_bytes());
    let (request, body) = captured(&raw);
    let found = extraction(&request, &body);
    let point = find(&found, "p1:multipart:b");

    // The same request: written.
    let src = Source::new(&request, &body, &found.points);
    assert_eq!(
        write(&src, point, b"x", &Options::default(), None)
            .report
            .status,
        Status::Written
    );

    // The part at the span is another name now.
    let moved = format!("{}{}--B--\r\n", part("b", "1"), part("a", "2"));
    let raw2 = post(ct, moved.as_bytes());
    let (request2, body2) = captured(&raw2);
    let src = Source::new(&request2, &body2, &found.points);
    let out = write(&src, point, b"x", &Options::default(), None);
    assert_eq!(out.report.status, Status::Skipped);
    assert!(out.edited.is_none());

    // The body lost its close delimiter: not read whole.
    let open = format!("{}{}", part("a", "1"), part("b", "2"));
    let raw3 = post(ct, open.as_bytes());
    let (request3, body3) = captured(&raw3);
    let src = Source::new(&request3, &body3, &found.points);
    let out = write(&src, point, b"x", &Options::default(), None);
    assert_eq!(out.report.status, Status::Skipped);

    // An XML point against a request whose Content-Type no longer parses.
    let xml = post(b"text/xml", b"<a><b>1</b></a>");
    let (rx, bx) = captured(&xml);
    let fx = extraction(&rx, &bx);
    let xp = find(&fx, "p1:xml:/a/b");
    let bad = post(b"no slash", b"<a><b>1</b></a>");
    let (rb, bb) = captured(&bad);
    let src = Source::new(&rb, &bb, &fx.points);
    let out = write(&src, xp, b"x", &Options::default(), None);
    assert_eq!(out.report.status, Status::Skipped);
}

// ---- review th-2mfpw1: XML points only from a document read whole ----------

fn xml_points(content_type: &[u8], body: &[u8]) -> Vec<String> {
    let (request, body) = captured(&post(content_type, body));
    extraction(&request, &body)
        .points
        .iter()
        .map(|p| p.id.as_str().to_owned())
        .filter(|id| id.starts_with("p1:xml:"))
        .collect()
}

#[test]
fn an_xml_document_not_read_whole_lists_no_point() {
    let ct = b"application/xml";
    assert_eq!(
        xml_points(ct, b"<a><b>1</b></a>"),
        ["p1:xml:/a/b"],
        "control"
    );
    // A malformed suffix, and an unclosed element.
    assert_eq!(
        xml_points(ct, b"<a><b>1</b><c>2</d></a>"),
        Vec::<String>::new()
    );
    assert_eq!(xml_points(ct, b"<a><b>1</b>"), Vec::<String>::new());
    // Depth, element and leaf caps.
    let deep = format!("<r>{}x{}</r>", "<a>".repeat(40), "</a>".repeat(40));
    assert_eq!(
        xml_points(ct, deep.as_bytes()),
        Vec::<String>::new(),
        "depth"
    );
    let elements = format!(
        "<r>{}</r>",
        "<i/>".repeat(crate::points::MAX_XML_ELEMENTS + 5)
    );
    assert_eq!(
        xml_points(ct, elements.as_bytes()),
        Vec::<String>::new(),
        "elements"
    );
    let leaves = format!(
        "<r>{}</r>",
        "<i>1</i>".repeat(crate::points::MAX_POINTS + 5)
    );
    assert_eq!(
        xml_points(ct, leaves.as_bytes()),
        Vec::<String>::new(),
        "leaves"
    );
}

#[test]
fn the_writer_refuses_an_xml_point_whose_path_no_longer_owns_the_span() {
    let write_at = |from: &[u8], to_ct: &[u8], to: &[u8], id: &str, payload: &[u8]| {
        let (request, body) = captured(&post(b"application/xml", from));
        let found = extraction(&request, &body);
        let point = find(&found, id);
        let (request2, body2) = captured(&post(to_ct, to));
        let src = Source::new(&request2, &body2, &found.points);
        write(&src, point, payload, &Options::default(), None)
    };
    let xml = b"application/xml";
    let a = b"<a><b>1</b><c>2</c></a>";
    // Control: the same body.
    let out = write_at(a, xml, a, "p1:xml:/a/b", b"x");
    assert_eq!(out.report.status, Status::Written);
    // The path moved: the span at /a/b now belongs to /a/c.
    let moved = write_at(a, xml, b"<a><c>1</c><b>2</b></a>", "p1:xml:/a/b", b"x");
    assert_eq!(moved.report.status, Status::Skipped);
    // The same offsets, a different element.
    let other = write_at(a, xml, b"<a><x>1</x><c>2</c></a>", "p1:xml:/a/b", b"x");
    assert_eq!(other.report.status, Status::Skipped);
    // A malformed suffix, a body that is no longer XML, a changed format.
    for to in [&b"<a><b>1</b><c>2</d></a>"[..], b"{\"a\":1}"] {
        let out = write_at(a, xml, to, "p1:xml:/a/b", b"x");
        assert_eq!(out.report.status, Status::Skipped, "{to:?}");
    }
    let out = write_at(a, xml, a, "p1:xml:/a/b", b"x");
    assert_eq!(out.report.status, Status::Written);
    let out = write_at(a, b"application/json", a, "p1:xml:/a/b", b"x");
    assert_eq!(out.report.status, Status::Skipped);
    // A payload that would stop the result reading as the same XML.
    let out = write_at(a, xml, a, "p1:xml:/a/b", b"x\0y");
    assert_eq!(out.report.status, Status::Skipped);
}

/// bn-26rd (review th-3ib4u6): a backslash in a quoted boundary or
/// disposition parameter lists no multipart point.
#[test]
fn a_backslash_in_a_quoted_parameter_lists_no_point() {
    let nested = "--BC\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n--B\\C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx\r\n--B\\C--\r\n\r\n--BC--\r\n";
    for ct in [
        &br#"multipart/form-data; boundary="B\C""#[..],
        br#"multipart/form-data; boundary="B\"C""#,
        br"multipart/form-data; boundary=B\C",
    ] {
        assert_eq!(
            body_points(&post(ct, nested.as_bytes())),
            Vec::<String>::new(),
            "{ct:?}"
        );
    }
    assert_ne!(
        body_points(&post(
            br#"multipart/form-data; boundary="BC""#,
            nested.as_bytes()
        ))
        .len(),
        0
    );
    for d in [
        r#"form-data; name="pass\word""#,
        r#"form-data; name="a"; filename="a\b""#,
    ] {
        let body = format!("--B\r\nContent-Disposition: {d}\r\n\r\nv\r\n--B--\r\n");
        let ct = b"multipart/form-data; boundary=B";
        assert_eq!(
            body_points(&post(ct, body.as_bytes())),
            Vec::<String>::new(),
            "{d}"
        );
    }
}

/// bn-26rd (reviews th-pilve3, th-3gqlo0): no point from a body with bare LF
/// delimiters or part headers outside the allow list.
#[test]
fn bare_lf_delimiters_and_unlisted_part_headers_list_no_point() {
    let ct = b"multipart/form-data; boundary=B";
    let cases: [(&str, &str); 11] = [
        // th-pilve3: a delimiter after a bare LF (start, preamble, inside a part, after the close).
        (
            "lf frame first",
            "--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf in preamble",
            "pre\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf inside a part",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\r\n--B--\r\n",
        ),
        (
            "lf after the close",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\nepilogue\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n",
        ),
        // th-3gqlo0: part headers outside the allow list.
        (
            "quoted-printable",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nBearer=20SECRET\r\n--B--\r\n",
        ),
        (
            "base64 part",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU0VDUkVU\r\n--B--\r\n",
        ),
        (
            "utf-16 charset",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain;charset=utf-16le\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "extra header",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nX-Extra: 1\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "non-text field type",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: application/json\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "file with encoding",
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "file with utf-16",
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain; charset=utf-16\r\n\r\nSECRET\r\n--B--\r\n",
        ),
    ];
    for (what, body) in cases {
        assert_eq!(
            body_points(&post(ct, body.as_bytes())),
            Vec::<String>::new(),
            "{what}"
        );
    }
    for body in [
        "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nok\r\n--B--\r\n",
        "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNG\r\n--B--\r\n",
    ] {
        assert_ne!(body_points(&post(ct, body.as_bytes())).len(), 0, "{body}");
    }
}

/// bn-26rd (review th-pilve3, round 11): an LF- or CR-terminated delimiter
/// line lists no point; a strict CRLF body still does.
#[test]
fn lf_terminated_delimiter_lines_list_no_point() {
    let ct = b"multipart/form-data; boundary=B";
    let cases: [(&str, &str); 3] = [
        (
            "lf-terminated opening line after a preamble",
            "pre\r\n--B\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf-terminated close only",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B--\n",
        ),
        (
            "bare cr terminator",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B\rContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n",
        ),
    ];
    for (what, body) in cases {
        assert_eq!(
            body_points(&post(ct, body.as_bytes())),
            Vec::<String>::new(),
            "{what}"
        );
    }
    let strict = "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n";
    assert_eq!(body_points(&post(ct, strict.as_bytes())).len(), 2);
}

fn query_form_points(raw: &[u8]) -> Vec<String> {
    let (request, body) = captured(raw);
    extraction(&request, &body)
        .points
        .iter()
        .map(|p| p.id.as_str().to_owned())
        .filter(|id| id.starts_with("p1:query:") || id.starts_with("p1:form:"))
        .collect()
}

fn form_post(target: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// bn-26rd (review th-es91ee, round 11): query and form points.
#[test]
fn a_semicolon_in_a_query_or_form_lists_no_point_and_is_written_as_3b() {
    // An existing `;`: no point of that query or form.
    assert_eq!(query_form_points(&form_post("/f?a=1;b=2", "c=3")).len(), 1);
    assert!(
        query_form_points(&form_post("/f?a=1;b=2", "c=3"))
            .iter()
            .all(|id| id.starts_with("p1:form:"))
    );
    assert_eq!(query_form_points(&form_post("/f?a=1", "c=3;d=4")).len(), 1);
    assert!(
        query_form_points(&form_post("/f?a=1", "c=3;d=4"))
            .iter()
            .all(|id| id.starts_with("p1:query:"))
    );
    // `%3B` stays a value.
    assert_eq!(
        query_form_points(&form_post("/f?a=1%3Bb", "c=3%3Bd")).len(),
        2
    );

    // A newly supplied `;` is written as %3B, in query and form.
    let raw = form_post("/f?a=1", "c=3");
    let ids = query_form_points(&raw);
    let q = ids.iter().find(|i| i.starts_with("p1:query:"));
    let f = ids.iter().find(|i| i.starts_with("p1:form:"));
    assert!(q.is_some() && f.is_some());
    for id in q.into_iter().chain(f) {
        let (outcome, wire) = put(&raw, id, b"x;is_admin=true");
        assert!(outcome.edited.is_some(), "{id}");
        let wire = text(&wire.unwrap_or_default());
        assert!(wire.contains("x%3Bis_admin=true"), "{id}: {wire}");
        assert!(!wire.contains("x;"), "{id}: {wire}");
        // An escaped value stays as it is.
        let (_, wire) = put(&raw, id, b"y%3Bz");
        assert!(text(&wire.unwrap_or_default()).contains("y%3Bz"), "{id}");
    }
}

/// bn-26rd (review th-es91ee, round 11): a write that would leave the
/// query or form cut is refused, at the exact size caps.
#[test]
fn a_write_that_leaves_the_query_or_form_cut_is_refused() {
    use crate::shape::MAX_VALUE;
    // A query value at the value cap is written; one byte over is refused.
    let raw = form_post("/f?a=1", "c=3");
    let ids = query_form_points(&raw);
    let q = ids.iter().find(|i| i.starts_with("p1:query:"));
    let q = q.unwrap_or_else(|| panic!("no query point"));
    let (same, _) = put(&raw, q, &vec![b'v'; MAX_VALUE]);
    assert!(same.edited.is_some());
    let (over, _) = put(&raw, q, &vec![b'v'; MAX_VALUE + 1]);
    assert!(over.edited.is_none());
    assert_eq!(over.report.skip, Some(SkipReason::UnwritableBytes));
    // A form value exactly at the value cap is written; one byte over is
    // refused (the result would be read cut).
    let raw = form_post("/f", &format!("a={}&c=3", "v".repeat(MAX_VALUE)));
    let ids = query_form_points(&raw);
    if let Some(f) = ids.iter().rev().find(|i| i.starts_with("p1:form:")) {
        let (same, _) = put(&raw, f, &vec![b'v'; MAX_VALUE]);
        assert!(same.edited.is_some());
        let (over, _) = put(&raw, f, &vec![b'v'; MAX_VALUE + 1]);
        assert!(over.edited.is_none());
        assert_eq!(over.report.skip, Some(SkipReason::UnwritableBytes));
    } else {
        panic!("no form point at the cap");
    }
}

/// bn-26rd (reviews th-cvsov5, th-3hxv48, round 12): a comma, two fields,
/// and the exact caps through the writer's point list.
#[test]
fn comma_two_fields_and_exact_caps_list_no_point_over_the_boundary() {
    let mp = "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n";
    for ct in [
        "multipart/form-data; boundary=B; x=y, application/x-www-form-urlencoded",
        "multipart/form-data; boundary=B; note=\"a,b\"",
    ] {
        assert_eq!(
            body_points(&post(ct.as_bytes(), mp.as_bytes())).len(),
            0,
            "{ct}"
        );
    }
    // Two fields.
    let raw = format!(
        "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Length: {}\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{mp}",
        mp.len()
    );
    assert_eq!(body_points(raw.as_bytes()).len(), 0);
    // 32 parameters are read, 33 are not (a form type: a multipart type may
    // carry only a boundary and a charset).
    let ct = |n: usize| format!("application/x-www-form-urlencoded{}", "; p=1".repeat(n));
    let form_ids = |n: usize| {
        let raw = post(ct(n).as_bytes(), b"c=3");
        query_form_points(&raw).len()
    };
    assert_eq!(form_ids(32), 1);
    assert_eq!(form_ids(33), 0);
    let head = |len: usize| {
        let base = "Content-Disposition: form-data; name=\"password\"\r\nContent-Type: text/plain";
        format!(
            "--B\r\n{base}{}\r\n\r\nSECRET\r\n--B--\r\n",
            " ".repeat(len - base.len())
        )
    };
    let b = b"multipart/form-data; boundary=B";
    let max = crate::multipart::MAX_PART_HEAD;
    assert_eq!(body_points(&post(b, head(max).as_bytes())).len(), 1);
    assert_eq!(body_points(&post(b, head(max + 1).as_bytes())).len(), 0);
}

/// bn-26rd (review th-3mg7nc, round 12): the edited query is read alone
/// under a short path, so a long path neither hides nor causes a cut.
#[test]
fn the_edited_query_is_checked_under_a_short_path() {
    use crate::shape::MAX_VALUE;
    // One segment past the 32 the shape reads, and a path one byte past its
    // 8 KiB cap.
    let many = format!("/{}", vec!["s"; 33].join("/"));
    let long = format!("/{}", "p".repeat(8 * 1024));
    for path in ["/f".to_owned(), many, long] {
        let raw = form_post(&format!("{path}?a=1"), "c=3");
        let ids = query_form_points(&raw);
        let q = ids
            .iter()
            .find(|i| i.starts_with("p1:query:"))
            .unwrap_or_else(|| panic!("no query point on {}", path.len()));
        let (at, _) = put(&raw, q, &vec![b'v'; MAX_VALUE]);
        assert!(at.edited.is_some(), "{}", path.len());
        let (over, _) = put(&raw, q, &vec![b'v'; MAX_VALUE + 1]);
        assert!(over.edited.is_none(), "{}", path.len());
        assert_eq!(over.report.skip, Some(SkipReason::UnwritableBytes));
    }
}

// ---- round 13: one gate, one table (th-cvsov5) -------------------------------

mod gate_table {
    use super::*;
    include!("../../sniff/hostile_bodies.in");

    fn raw(types: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
        let mut raw = format!(
            "POST /u HTTP/1.1\r\nHost: t.example\r\nContent-Length: {}\r\n",
            body.len()
        )
        .into_bytes();
        for t in types {
            raw.extend_from_slice(b"Content-Type: ");
            raw.extend_from_slice(t);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(body);
        raw
    }

    fn body_ids(raw: &[u8]) -> Vec<String> {
        let (request, body) = captured(raw);
        extraction(&request, &body)
            .points
            .iter()
            .map(|p| p.id.as_str().to_owned())
            .filter(|id| {
                ["p1:form:", "p1:json:", "p1:multipart:", "p1:xml:"]
                    .iter()
                    .any(|p| id.starts_with(p))
            })
            .collect()
    }

    #[test]
    fn every_hostile_type_and_body_lists_no_point_and_every_clean_one_does() {
        for (what, types, body) in hostile_bodies() {
            assert_eq!(
                body_ids(&raw(&types, &body)),
                Vec::<String>::new(),
                "{what}"
            );
        }
        for (_, (what, types, body)) in clean_bodies() {
            assert!(!body_ids(&raw(&types, &body)).is_empty(), "{what}");
        }
    }
}

// ---- round 14: PHP rfc1867 differentials (th-1g2rmg, th-s9c2x4) -------------

mod php_cases {
    use super::*;
    include!("../../sniff/php_cases.in");

    fn ids(ct: &str, body: &str) -> usize {
        body_points(&post(ct.as_bytes(), body.as_bytes())).len()
    }

    #[test]
    fn only_the_canonical_multipart_shape_lists_points() {
        for (what, ct, body) in hostile_raw() {
            // A request line parse strips white space at either end of a
            // field value, so those cases never reach the writer.
            if ct.starts_with(' ') || ct.ends_with(' ') {
                continue;
            }
            assert_eq!(ids(&ct, &body), 0, "{what}");
        }
        for (what, ct, body, _) in real_clients() {
            assert_eq!(ids(&ct, &body), 1, "{what}");
        }
    }

    #[test]
    fn no_point_is_listed_from_an_ambiguous_boundary_or_disposition() {
        for (what, ct) in boundary_cases() {
            assert_eq!(ids(ct, NESTED_BODY), 0, "{what}");
        }
        assert_eq!(ids(PLAIN_TYPE, PLAIN_BODY), 1);
        for (what, spec) in disposition_cases() {
            assert_eq!(
                ids("multipart/form-data; boundary=B", &disposition_body(&spec)),
                0,
                "{what}"
            );
        }
        for spec in GOOD_DISPOSITIONS {
            assert!(
                ids("multipart/form-data; boundary=B", &disposition_body(spec)) > 0,
                "{spec}"
            );
        }
    }

    #[test]
    fn a_file_name_payload_the_reader_would_doubt_is_refused() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n";
        let raw = post(b"multipart/form-data; boundary=B", body.as_bytes());
        let (request, parsed) = captured(&raw);
        let found = extraction(&request, &parsed);
        let id = found
            .points
            .iter()
            .find(|p| p.file)
            .map_or_else(|| panic!("no file point"), |p| p.id.as_str().to_owned());
        for bad in [&b"o'tp"[..], b"a;b", b"a\tb", b"caf\xc3\xa9", b"a\x01"] {
            let (outcome, _) = put(&raw, &id, bad);
            assert!(outcome.edited.is_none(), "{bad:?}");
            assert_eq!(outcome.report.skip, Some(SkipReason::UnwritableBytes));
        }
        let (ok, _) = put(&raw, &id, b"fine-name.txt");
        assert!(ok.edited.is_some());
    }
}

// ---- bn-1iab: raw payload mode ------------------------------------------------

mod raw_payload {
    use super::*;
    use crate::shape::MAX_VALUE;

    const RAW: Options = Options {
        jwt: false,
        raw: true,
    };

    /// The edited body of a write, as the readers see it.
    fn body_of(outcome: &Outcome) -> Vec<u8> {
        outcome
            .edited
            .as_ref()
            .and_then(|e| e.body().map(<[u8]>::to_vec))
            .unwrap_or_default()
    }

    fn ids(raw: &[u8]) -> (String, String) {
        let found = query_form_points(raw);
        let q = found.iter().find(|i| i.starts_with("p1:query:")).cloned();
        let f = found.iter().find(|i| i.starts_with("p1:form:")).cloned();
        (
            q.unwrap_or_else(|| panic!("no query point")),
            f.unwrap_or_else(|| panic!("no form point")),
        )
    }

    /// The opt-in is explicit: the default options are not raw, so every
    /// caller that does not ask (`Options::default()`) keeps the guards.
    #[test]
    fn the_default_is_not_raw_and_still_refuses_and_encodes() {
        assert!(!Options::default().raw);
        // A `;` in a query or form payload is written %3B.
        let raw = form_post("/f?a=1", "c=3");
        let (q, f) = ids(&raw);
        for id in [&q, &f] {
            let (outcome, wire) = put(&raw, id, b"x;is_admin=true");
            let wire = text(&wire.unwrap_or_default());
            assert!(wire.contains("x%3Bis_admin=true"), "{id}: {wire}");
            assert!(!outcome.report.notes.contains(&WriteNote::RawPayload));
        }
        // A query or form left cut is refused.
        let (over, _) = put(&raw, &q, &vec![b'v'; MAX_VALUE + 1]);
        assert_eq!(over.report.skip, Some(SkipReason::UnwritableBytes));
        // A file name with a quote, backslash, `'`, `;` or a byte that is not
        // printable ASCII is refused.
        let multipart = multipart_request();
        for bad in [&b"a\".php"[..], b"..\\x", b"o'tp", b"a;b.php", b"a\x01"] {
            let (outcome, wire) = put(&multipart, "p1:multipart:avatar", bad);
            assert!(wire.is_none(), "{bad:?}");
            assert_eq!(outcome.report.skip, Some(SkipReason::UnwritableBytes));
        }
        // A multipart value the reader would read cut is refused.
        let (outcome, _) = put(&multipart, "p1:multipart:title", &vec![b'v'; MAX_VALUE + 1]);
        assert_eq!(outcome.report.skip, Some(SkipReason::BreaksFraming));
    }

    #[test]
    fn a_semicolon_in_a_query_or_form_is_written_as_it_is() {
        let raw = form_post("/f?a=1", "c=3");
        let (q, f) = ids(&raw);
        for id in [&q, &f] {
            let (outcome, wire) = put_with(&raw, id, b"x;is_admin=true", RAW);
            let wire = text(&wire.unwrap_or_default());
            assert!(wire.contains("x;is_admin=true"), "{id}: {wire}");
            assert!(!wire.contains("%3B"), "{id}: {wire}");
            assert!(outcome.report.notes.contains(&WriteNote::RawPayload));
        }
        let (_, wire) = put_with(&raw, &q, b"x;y", RAW);
        assert!(text(&wire.unwrap_or_default()).starts_with("POST /f?a=x;y HTTP/1.1\r\n"));
        // The readers are not loosened: the result reads ambiguous.
        assert!(crate::shape::query_cut(b"a=x;y"));
        let (outcome, wire) = put_with(&raw, &f, b"x;y", RAW);
        assert!(text(&wire.unwrap_or_default()).ends_with("\r\n\r\nc=x;y"));
        let body = body_of(&outcome);
        let read = crate::shape::body_analysis(
            &outcome
                .edited
                .as_ref()
                .map_or_else(Default::default, |e| e.request.headers.clone()),
            &body,
        );
        assert!(read.doubtful || read.analysis.truncated);
        // A query left over the cap is written too.
        let (over, _) = put_with(&raw, &q, &vec![b'v'; MAX_VALUE + 1], RAW);
        assert!(over.edited.is_some());
    }

    #[test]
    fn a_quote_backslash_or_semicolon_file_name_is_written_exactly() {
        let multipart = multipart_request();
        for name in [
            &b"a\".php"[..],
            b"..\\..\\x.php",
            b"a;b.php",
            b"o'tp",
            b"a\x01",
        ] {
            let (outcome, _) = put_with(&multipart, "p1:multipart:avatar", name, RAW);
            assert!(outcome.edited.is_some(), "{name:?}: {:?}", outcome.report);
            assert!(outcome.report.notes.contains(&WriteNote::RawPayload));
            let body = body_of(&outcome);
            let mut want = b"name=\"avatar\"; filename=\"".to_vec();
            want.extend_from_slice(name);
            want.extend_from_slice(b"\"\r\nContent-Type: image/png");
            assert!(
                memchr::memmem::find(&body, &want).is_some(),
                "{name:?}: {}",
                text(&body)
            );
        }
        // The reader still doubts such a body (it is not loosened).
        let (outcome, _) = put_with(&multipart, "p1:multipart:avatar", b"a\".php", RAW);
        let headers = outcome
            .edited
            .as_ref()
            .map_or_default(|e| e.request.headers.clone());
        let read = crate::shape::body_analysis(&headers, &body_of(&outcome));
        assert!(read.doubtful || read.analysis.truncated);
    }

    #[test]
    fn a_multipart_splice_may_leave_the_body_ambiguous() {
        let multipart = multipart_request();
        let long = vec![b'v'; MAX_VALUE + 1];
        let (outcome, _) = put_with(&multipart, "p1:multipart:title", &long, RAW);
        assert!(outcome.edited.is_some(), "{:?}", outcome.report);
        let body = body_of(&outcome);
        let mut want = b"name=\"title\"\r\n\r\n".to_vec();
        want.extend_from_slice(&long);
        want.extend_from_slice(b"\r\n--B\r\n");
        assert!(memchr::memmem::find(&body, &want).is_some());
        let headers = outcome
            .edited
            .as_ref()
            .map_or_default(|e| e.request.headers.clone());
        let read = crate::shape::body_analysis(&headers, &body);
        assert!(read.doubtful || read.analysis.truncated);
    }

    /// Raw payload mode drops only the ambiguity guards: what would break
    /// the request or its framing is still refused.
    #[test]
    fn framing_and_line_breaks_are_still_refused() {
        let multipart = multipart_request();
        let (outcome, _) = put_with(&multipart, "p1:multipart:avatar", b"a\r\nX: y", RAW);
        assert_eq!(outcome.report.skip, Some(SkipReason::UnwritableBytes));
        let (outcome, _) = put_with(&multipart, "p1:multipart:avatar", b"x--Bx", RAW);
        assert_eq!(outcome.report.skip, Some(SkipReason::BreaksFraming));
        let (outcome, _) = put_with(&multipart, "p1:multipart:title", b"x\r\n--B--", RAW);
        assert_eq!(outcome.report.skip, Some(SkipReason::BreaksFraming));
        let json = json_request(JSON);
        let (outcome, _) = put_with(&json, "p1:header:user-agent", b"a\r\nX: y", RAW);
        assert_eq!(outcome.report.skip, Some(SkipReason::UnwritableBytes));
        // A query keeps its line: a space or line break is still escaped.
        let raw = form_post("/f?a=1", "c=3");
        let (q, _) = ids(&raw);
        let (_, wire) = put_with(&raw, &q, b"a b\r\n", RAW);
        assert!(text(&wire.unwrap_or_default()).starts_with("POST /f?a=a%20b%0D%0A HTTP/1.1\r\n"));
    }
}

/// bn-10kc: a payload written after the captured value keeps that value as
/// it was read, at every location, whatever `/`, `+` or `%` it carries;
/// the payload's own bytes are written as [`write`] writes a payload.
mod appended {
    use super::*;

    /// Writes `tail` after the value of point `id` and returns the outcome
    /// and the request as sent.
    fn append(raw: &[u8], id: &str, tail: &[u8]) -> (Outcome, Option<Vec<u8>>) {
        let (request, body) = captured(raw);
        let found = extraction(&request, &body);
        let point = find(&found, id);
        let src = Source::new(&request, &body, &found.points);
        let outcome = write_appended(&src, point, tail, &Options::default(), None);
        let wire = outcome.edited.as_ref().map(wire_of);
        (outcome, wire)
    }

    /// The points of a request as sent: id to value.
    fn reread(wire: &[u8]) -> Vec<(String, String)> {
        let (request, body) = captured(wire);
        extraction(&request, &body)
            .points
            .iter()
            .map(|p| (p.id.as_str().to_owned(), p.value.clone()))
            .collect()
    }

    fn value_of(points: &[(String, String)], id: &str) -> Option<String> {
        points.iter().find(|(i, _)| i == id).map(|(_, v)| v.clone())
    }

    /// One request with a URL- or path-like value (`/`, `+`, `%`) at every
    /// location that reads one.
    fn url_values() -> Vec<Vec<u8>> {
        let body = "u=https%3A%2F%2Fh%2Fa%2Bb%25c&n=1";
        let json = r#"{"u":"https://h/a+b%c","n":1}"#;
        vec![
            format!(
                "POST /items/https%3A%2F%2Fh%2Fp%2Bq%25r/view?u=https%3A%2F%2Fh%2Fa%2Bb%25c&n=1 HTTP/1.1\r\nHost: t.example\r\nCookie: u=https://h/a+b%25c; n=1\r\nX-Api: https://h/a+b%c\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
            json_request(json),
            xml_request("<r><u>https://h/a+b%c</u><n>1</n></r>"),
        ]
    }

    /// Every point of every fixture: the value reads back as the captured
    /// value then the tail, and every other point is as it was.
    #[test]
    fn every_point_reads_back_as_its_value_then_the_tail() {
        let tail = "' AND '1'='1";
        let mut count = 0;
        for raw in fixtures().into_iter().chain(url_values()) {
            let before = reread(&raw);
            let (request, body) = captured(&raw);
            let found = extraction(&request, &body);
            for point in &found.points {
                if point.location == Location::Multipart && point.file {
                    continue; // a file name refuses a quote
                }
                let src = Source::new(&request, &body, &found.points);
                let outcome =
                    write_appended(&src, point, tail.as_bytes(), &Options::default(), None);
                let Some(edited) = &outcome.edited else {
                    assert!(
                        matches!(
                            outcome.report.skip,
                            Some(SkipReason::ReadOnly | SkipReason::NoPlace)
                        ) || !point.present,
                        "{}: {:?}",
                        point.id,
                        outcome.report
                    );
                    continue;
                };
                let after = reread(&wire_of(edited));
                let id = point.id.as_str();
                assert_eq!(
                    value_of(&after, id),
                    Some(format!("{}{tail}", point.value)),
                    "{id} in {}",
                    text(&raw)
                );
                for (other, value) in &before {
                    // A nested point's containers change with it.
                    let related = other == id
                        || other.starts_with(&format!("{id}>"))
                        || id.starts_with(&format!("{other}>"));
                    if !related {
                        assert_eq!(
                            value_of(&after, other).as_ref(),
                            Some(value),
                            "{other} changed by a write at {id}"
                        );
                    }
                }
                count += 1;
            }
        }
        assert!(count > 40, "only {count} points were checked");
    }

    /// An empty tail writes the request exactly as captured.
    #[test]
    fn an_empty_tail_is_the_original_request() {
        for raw in fixtures().into_iter().chain(url_values()) {
            let (request, body) = captured(&raw);
            let found = extraction(&request, &body);
            for point in found.points.iter().filter(|p| p.present) {
                let src = Source::new(&request, &body, &found.points);
                let outcome = write_appended(&src, point, b"", &Options::default(), None);
                if let Some(edited) = &outcome.edited {
                    assert_eq!(text(&wire_of(edited)), text(&raw), "{}", point.id);
                    assert!(
                        outcome.report.notes.contains(&WriteNote::UnchangedOriginal),
                        "{}",
                        point.id
                    );
                }
            }
        }
    }

    /// A query value's `/`, `+` and `%` stay as captured (`%2F`, `%2B`,
    /// `%25`); the tail's own `%27` is written as given. Joining the two
    /// into one payload would write the `+` raw (a space to a form
    /// decoder) and the `%` raw.
    #[test]
    fn a_query_value_keeps_its_escapes() {
        let raw = &url_values()[0];
        let (_, wire) = append(raw, "p1:query:u", b"%27 x");
        let wire = text(&wire.unwrap_or_default());
        assert!(
            wire.starts_with(
                "POST /items/https%3A%2F%2Fh%2Fp%2Bq%25r/view?u=https%3A%2F%2Fh%2Fa%2Bb%25c%27%20x&n=1 HTTP/1.1\r\n"
            ),
            "{wire}"
        );
        // The joined payload drifts: the `+` reads back as a space.
        let (_, joined) = put(raw, "p1:query:u", b"https://h/a+b%c'");
        let joined = reread(&joined.unwrap_or_default());
        assert_eq!(
            value_of(&joined, "p1:query:u").as_deref(),
            Some("https://h/a b%c'")
        );
    }

    /// A path segment's `%2F` stays `%2F`: the route keeps its segments.
    /// Joined, the `/` is written raw and splits the segment.
    #[test]
    fn a_path_segment_keeps_its_slash_escaped() {
        let raw = &url_values()[0];
        let (_, wire) = append(raw, "p1:path:2", b"'");
        let wire = text(&wire.unwrap_or_default());
        assert!(
            wire.starts_with("POST /items/https%3A%2F%2Fh%2Fp%2Bq%25r'/view?u="),
            "{wire}"
        );
        let after = reread(wire.as_bytes());
        assert_eq!(
            value_of(&after, "p1:path:2").as_deref(),
            Some("https://h/p+q%r'")
        );
        assert_eq!(value_of(&after, "p1:path:3").as_deref(), Some("view"));

        let (_, joined) = put(raw, "p1:path:2", b"https://h/p+q%r'");
        let joined = text(&joined.unwrap_or_default());
        assert!(
            joined.starts_with("POST /items/https://h/p+q%r'/view?"),
            "{joined}"
        );
    }

    /// A form value's `+` and `%` stay escaped; the tail's space is `%20`.
    #[test]
    fn a_form_value_keeps_its_escapes() {
        let raw = &url_values()[0];
        let (outcome, wire) = append(raw, "p1:form:u", b"' x");
        assert!(outcome.written(), "{:?}", outcome.report);
        let wire = text(&wire.unwrap_or_default());
        assert!(
            wire.ends_with("\r\n\r\nu=https%3A%2F%2Fh%2Fa%2Bb%25c'%20x&n=1"),
            "{wire}"
        );
    }

    /// Cookie and header values are not percent-decoded: the value goes as
    /// captured, `%25` and all.
    #[test]
    fn cookie_and_header_values_go_as_captured() {
        let raw = &url_values()[0];
        let (_, wire) = append(raw, "p1:cookie:u", b"'");
        assert!(text(&wire.unwrap_or_default()).contains("Cookie: u=https://h/a+b%25c'; n=1"));
        let (_, wire) = append(raw, "p1:header:x-api", b"'");
        assert!(text(&wire.unwrap_or_default()).contains("X-Api: https://h/a+b%c'\r\n"));
    }

    /// A captured `%` that is not an escape is closed when the tail would
    /// complete it: `50%` then `41` is `50%2541`, not `50%41` (`50A`).
    #[test]
    fn an_open_percent_is_not_completed_by_the_tail() {
        let raw = b"GET /s?q=50% HTTP/1.1\r\nHost: t.example\r\n\r\n";
        let (_, wire) = append(raw, "p1:query:q", b"41");
        let wire = wire.unwrap_or_default();
        assert!(text(&wire).starts_with("GET /s?q=50%2541 HTTP/1.1"));
        assert_eq!(
            value_of(&reread(&wire), "p1:query:q").as_deref(),
            Some("50%41")
        );
    }

    /// Review cr-wbzw8t: extraction reads `extract::MAX_PATH` bytes of the
    /// path, so a segment that crosses the cut is a point holding only its
    /// prefix. An appended write there is refused, not written at the cut:
    /// a cut in plain bytes and one inside a `%2F`, origin- and
    /// absolute-form targets.
    #[test]
    fn a_segment_cut_by_the_path_limit_is_refused() {
        use crate::points::extract::MAX_PATH;
        for prefix in ["", "http://t.example"] {
            // `/a/` then a long segment; the cut falls at MAX_PATH: among
            // the `x`s, after the `%`, after the `%2`.
            let lead = "/a/";
            for (filler, cut_in) in [
                (MAX_PATH, "plain bytes"),
                (MAX_PATH - lead.len() - 1, "an escape after %"),
                (MAX_PATH - lead.len() - 2, "an escape after %2"),
            ] {
                let filler = "x".repeat(filler);
                let segment = format!("{filler}%2F%2Fmore");
                let raw =
                    format!("GET {prefix}{lead}{segment}/end HTTP/1.1\r\nHost: t.example\r\n\r\n");
                let (request, body) = captured(raw.as_bytes());
                let found = extraction(&request, &body);
                let point = find(&found, "p1:path:2");
                assert!(
                    point.value.len() < segment.len(),
                    "{cut_in}: the point should hold a prefix"
                );
                let src = Source::new(&request, &body, &found.points);
                let outcome = write_appended(&src, point, b"'", &Options::default(), None);
                assert_eq!(
                    outcome.report.skip,
                    Some(SkipReason::StalePoint),
                    "{prefix} {cut_in}: {:?}",
                    outcome.report
                );
                assert!(outcome.edited.is_none());
            }
        }
        // The whole segment under the limit is written.
        let raw =
            b"GET http://t.example/a/b%2Fc;jsessionid=Z/end HTTP/1.1\r\nHost: t.example\r\n\r\n";
        let (outcome, wire) = append(raw, "p1:path:2", b"'");
        assert!(outcome.written(), "{:?}", outcome.report);
        assert!(text(&wire.unwrap_or_default()).starts_with("GET /a/b%2Fc';jsessionid=Z/end "));
    }

    /// bn-1ytd: a plain path write at a segment cut by the path limit is
    /// refused too (it would replace the prefix and send payload+suffix);
    /// a path under the limit is written.
    #[test]
    fn a_plain_write_at_a_segment_cut_by_the_path_limit_is_refused() {
        use crate::points::extract::MAX_PATH;
        for prefix in ["", "http://t.example"] {
            let filler = "x".repeat(MAX_PATH);
            let raw =
                format!("GET {prefix}/a/{filler}%2Fmore/end HTTP/1.1\r\nHost: t.example\r\n\r\n");
            let (outcome, wire) = put(raw.as_bytes(), "p1:path:2", b"PAYLOAD");
            assert_eq!(
                outcome.report.skip,
                Some(SkipReason::StalePoint),
                "{prefix}: {:?}",
                outcome.report
            );
            assert!(wire.is_none() && outcome.edited.is_none());
        }
        let raw = b"GET /a/b%2Fc;jsessionid=Z/end HTTP/1.1\r\nHost: t.example\r\n\r\n";
        let (outcome, wire) = put(raw, "p1:path:2", b"PAYLOAD");
        assert!(outcome.written(), "{:?}", outcome.report);
        assert!(text(&wire.unwrap_or_default()).starts_with("GET /a/PAYLOAD;jsessionid=Z/end "));
    }

    /// bn-1ytd: a query over the read limit holds its last pair cut: a
    /// plain write there is refused (the rest of the value would stay), in
    /// raw payload mode too.
    #[test]
    fn a_plain_write_at_a_query_pair_cut_by_the_limit_is_refused() {
        use crate::shape::MAX_QUERY;
        let head = "a=1&b=";
        let tail = "y".repeat(MAX_QUERY - head.len() + 50);
        let raw = b"GET /s?a=1&b=y HTTP/1.1\r\nHost: t.example\r\n\r\n";
        let (mut request, body) = captured(raw);
        // The target is long: the head parser would cap it, so it is set here.
        let Some(line) = request.line.as_mut() else {
            panic!("no request line");
        };
        line.target = WireBytes(format!("/s?{head}{tail}").into_bytes());
        let found = extraction(&request, &body);
        let point = find(&found, "p1:query:b");
        let src = Source::new(&request, &body, &found.points);
        for raw in [false, true] {
            let options = Options {
                raw,
                ..Options::default()
            };
            let outcome = write(&src, point, b"PAYLOAD", &options, None);
            assert_eq!(
                outcome.report.skip,
                Some(SkipReason::StalePoint),
                "raw {raw}: {:?}",
                outcome.report
            );
            assert!(outcome.edited.is_none());
        }
        // The first pair of the same query ends before the cut and is not
        // refused for it (the read-again check still sees the long query).
        let first = find(&found, "p1:query:a");
        let raw_mode = Options {
            raw: true,
            ..Options::default()
        };
        let outcome = write(&src, first, b"P", &raw_mode, None);
        assert!(outcome.written(), "{:?}", outcome.report);
    }

    /// bn-1ytd: a form body over the read limit holds its last pair cut: a
    /// plain write there is refused, with the cut as the reason. (Extraction
    /// lists no point of a form read cut, since one value or name over its
    /// cap is a cut already, so the point is built as a stale one would be:
    /// its span ends at the limit of a body that grew.)
    #[test]
    fn a_plain_write_at_a_form_pair_cut_by_the_limit_is_refused() {
        use crate::shape::MAX_BODY;
        let (request, body) = captured(form_request("a=1&b=2").as_slice());
        let found = extraction(&request, &body);
        let mut point = find(&found, "p1:form:b").clone();
        point.value = "y".repeat(crate::points::MAX_POINT_VALUE);
        point.span = Some(crate::shape::ValueRange {
            part: crate::shape::Part::Body,
            start: 0,
            end: MAX_BODY,
        });
        let grown = format!("b={}zzz", "y".repeat(MAX_BODY - 2));
        let (request, body) = captured(form_request(&grown).as_slice());
        let points = [point.clone()];
        let src = Source::new(&request, &body, &points);
        let outcome = write(&src, &point, b"PAYLOAD", &Options::default(), None);
        assert_eq!(
            outcome.report.skip,
            Some(SkipReason::StalePoint),
            "{:?}",
            outcome.report
        );
        assert!(
            outcome
                .report
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("start of its value")),
            "{:?}",
            outcome.report
        );
        assert!(outcome.edited.is_none());
    }

    /// Review cr-wbzw8t round 2: a multipart value, a cookie or a header
    /// whose captured bytes are not UTF-8 is held lossily (`0xFF` is
    /// U+FFFD), so an appended write there is refused, not sent with the
    /// replacement character; a plain write is not affected.
    #[test]
    fn a_value_that_is_not_utf8_is_refused_where_it_is_joined() {
        let body: &[u8] =
            b"--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\xFFthere\r\n--B--\r\n";
        let mut multipart = format!(
            "POST /m HTTP/1.1\r\nHost: t.example\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        multipart.extend_from_slice(body);
        let head: &[u8] =
            b"GET /h HTTP/1.1\r\nHost: t.example\r\nCookie: sid=a\xFFb; n=1\r\nX-Api: k\xFFey\r\n\r\n";
        for (raw, id) in [
            (&multipart[..], "p1:multipart:title"),
            (head, "p1:cookie:sid"),
            (head, "p1:header:x-api"),
        ] {
            let (request, body) = captured(raw);
            let found = extraction(&request, &body);
            let point = find(&found, id);
            assert!(point.value.contains('\u{FFFD}'), "{id}: {:?}", point.value);
            let (outcome, _) = append(raw, id, b"'");
            assert_eq!(
                outcome.report.skip,
                Some(SkipReason::StalePoint),
                "{id}: {:?}",
                outcome.report
            );
            assert!(outcome.edited.is_none(), "{id}");
            let (outcome, _) = put(raw, id, b"x");
            assert!(outcome.written(), "{id}: {:?}", outcome.report);
        }
        // The other cookie and nothing else of the same request is affected.
        let (outcome, _) = append(head, "p1:cookie:n", b"'");
        assert!(outcome.written(), "{:?}", outcome.report);
    }

    /// Review cr-wbzw8t round 3: nested points. Base64 of bytes that are
    /// not UTF-8 makes no nested point at all (the decoding is strict), so
    /// there is nothing to append to. A nested point inside a cookie read
    /// lossily (a `0xFF` beside it) is refused for an appended write; a
    /// plain write still goes through.
    #[test]
    fn a_nested_point_over_a_lossy_value_is_refused() {
        let binary = STANDARD.encode(b"{\"a\":\"\xFF\"}");
        let raw = format!("GET /n?s={binary} HTTP/1.1\r\nHost: t.example\r\n\r\n");
        let (request, body) = captured(raw.as_bytes());
        let found = extraction(&request, &body);
        assert!(
            !found.points.iter().any(|p| p.location == Location::Nested),
            "{:?}",
            found
                .points
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
        );

        let mut raw = b"GET /n HTTP/1.1\r\nHost: t.example\r\nCookie: d={\"a\":\"x\xFF\",\"n\":\"1\"}\r\n\r\n".to_vec();
        let (request, body) = captured(&raw);
        let found = extraction(&request, &body);
        let Some(point) = found
            .points
            .iter()
            .find(|p| p.location == Location::Nested && p.value == "1")
        else {
            panic!(
                "no nested point: {:?}",
                found
                    .points
                    .iter()
                    .map(|p| p.id.as_str())
                    .collect::<Vec<_>>()
            );
        };
        let src = Source::new(&request, &body, &found.points);
        let outcome = write_appended(&src, point, b"'", &Options::default(), None);
        assert_eq!(
            outcome.report.skip,
            Some(SkipReason::StalePoint),
            "{:?}",
            outcome.report
        );
        let outcome = write(&src, point, b"2", &Options::default(), None);
        assert!(outcome.written(), "{:?}", outcome.report);
        // Without the 0xFF the same point takes an appended write.
        raw.retain(|&b| b != 0xFF);
        let (request, body) = captured(&raw);
        let found = extraction(&request, &body);
        let src = Source::new(&request, &body, &found.points);
        let point = find(&found, point.id.as_str());
        let outcome = write_appended(&src, point, b"'", &Options::default(), None);
        assert!(outcome.written(), "{:?}", outcome.report);
    }

    /// Review cr-wbzw8t round 4: XML leaves and attributes are read lossily
    /// too, and so is an XML value a nested point sits in.
    #[test]
    fn an_xml_value_that_is_not_utf8_is_refused() {
        let body: &[u8] = b"<r a=\"v\xFFw\"><x>p\xFFq</x><d>{\"m\":\"y\xFF\",\"n\":\"1\"}</d></r>";
        let mut raw = format!(
            "POST /x HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        let (request, body) = captured(&raw);
        let found = extraction(&request, &body);
        let ids: Vec<&str> = found.points.iter().map(|p| p.id.as_str()).collect();
        let nested = found
            .points
            .iter()
            .find(|p| p.location == Location::Nested && p.value == "1")
            .unwrap_or_else(|| panic!("no nested point in {ids:?}"));
        let cases = [
            find(&found, "p1:xml:/r/x").clone(),
            find(&found, "p1:xml:/r/@a").clone(),
            nested.clone(),
        ];
        let src = Source::new(&request, &body, &found.points);
        for point in &cases {
            let outcome = write_appended(&src, point, b"'", &Options::default(), None);
            assert_eq!(
                outcome.report.skip,
                Some(SkipReason::StalePoint),
                "{}: {:?}",
                point.id,
                outcome.report
            );
            let outcome = write(&src, point, b"2", &Options::default(), None);
            assert!(outcome.written(), "{}: {:?}", point.id, outcome.report);
        }
    }

    /// Review cr-wbzw8t round 5: a query, form or path value read from bytes
    /// that are not UTF-8 (`%FF`, `%FE`, a raw `0xFF`) holds U+FFFD, and
    /// two such values read the same: an appended write there is refused.
    #[test]
    fn a_url_value_that_is_not_utf8_is_refused() {
        let body = "u=a%FEb";
        let mut raw = format!(
            "POST /p/c%FFd/e?q=x%FFy HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body.as_bytes());
        for id in ["p1:query:q", "p1:form:u", "p1:path:2"] {
            let (request, body) = captured(&raw);
            let found = extraction(&request, &body);
            assert!(find(&found, id).value.contains('\u{FFFD}'), "{id}");
            let (outcome, _) = append(&raw, id, b"'");
            assert_eq!(
                outcome.report.skip,
                Some(SkipReason::StalePoint),
                "{id}: {:?}",
                outcome.report
            );
            let (outcome, _) = put(&raw, id, b"x");
            assert!(outcome.written(), "{id}: {:?}", outcome.report);
        }
        // A raw 0xFF byte in the query reads the same way.
        let raw = b"GET /s?q=x\xFFy HTTP/1.1\r\nHost: t.example\r\n\r\n";
        let (outcome, _) = append(raw, "p1:query:q", b"'");
        assert_eq!(outcome.report.skip, Some(SkipReason::StalePoint));
    }

    /// A JSON number with a tail becomes a string, as a joined payload does.
    #[test]
    fn a_json_number_with_a_tail_is_a_string() {
        let (outcome, wire) = append(&json_request(JSON), "p1:json:$.user.age", b"'");
        assert!(outcome.report.notes.contains(&WriteNote::JsonString));
        assert!(text(&wire.unwrap_or_default()).contains(r#""age":"30'""#));
    }
}
