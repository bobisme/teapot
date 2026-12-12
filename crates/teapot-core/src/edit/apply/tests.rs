//! Behaviour tests for applying edits: bytes on the wire in, bytes on the
//! wire out.

use std::io::Write as _;

use proptest::prelude::*;
use time::OffsetDateTime;

use super::*;
use crate::codec::head::{Feed, HeadParser, MessageKind};
use crate::codec::limits::Limits as CodecLimits;
use crate::edit::parse::{EditArgs, NoSources, parse_edits, parse_request_text};
use crate::flow::{Completeness, Timing};

/// Parses `raw` (head and body) into a captured request the way the codec
/// would: the body is whatever follows the head.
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

fn edits(sets: &[&str], headers: &[&str], body: Option<&str>) -> EditList {
    let sets: Vec<String> = sets.iter().map(|s| (*s).to_owned()).collect();
    let headers: Vec<String> = headers.iter().map(|s| (*s).to_owned()).collect();
    match parse_edits(
        &EditArgs {
            sets: &sets,
            headers: &headers,
            body,
        },
        &mut NoSources,
    ) {
        Ok(list) => list,
        Err(e) => panic!("edits did not parse: {e}"),
    }
}

fn run(raw: &[u8], list: &EditList) -> Result<(Edited, String), ApplyError> {
    let (request, body) = captured(raw);
    let edited = list.apply(&request, Some(&body), &ApplyOptions::default())?;
    let wire = match edited.to_wire(NextHop::Origin, Persistence::KeepAlive) {
        Ok(wire) => String::from_utf8_lossy(&wire.bytes).into_owned(),
        Err(e) => panic!("did not serialise: {e}"),
    };
    Ok((edited, wire))
}

fn run_ok(raw: &[u8], list: &EditList) -> (Edited, String) {
    match run(raw, list) {
        Ok(done) => done,
        Err(e) => panic!("{e}"),
    }
}

const ORDER: &[u8] = b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{\"items\":[{\"sku\":\"a-1\",\"qty\":2}],\"note\":1}";

#[test]
fn plan_7_3_example_gives_the_body_and_a_corrected_content_length() {
    let (edited, wire) = run_ok(ORDER, &edits(&["json:items[0].qty=-1"], &[], None));
    let expected_body = "{\"items\":[{\"sku\":\"a-1\",\"qty\":-1}],\"note\":1}";
    assert_eq!(
        wire,
        format!(
            "POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{expected_body}",
            expected_body.len()
        )
    );
    assert_ne!(expected_body.len(), 42, "the length really changed");
    assert_eq!(edited.notes, []);
    assert_eq!(edited.body(), Some(expected_body.as_bytes()));
}

#[test]
fn untouched_headers_keep_order_casing_and_duplicates() {
    let raw = b"POST /p HTTP/1.1\r\nHost: h\r\nX-Dup: 1\r\nACCEPT: */*\r\nx-dup: 2\r\nAccept-Language: en\r\nCookie: a=1\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    let list = edits(&["json:a=22"], &["Accept-Language: de"], None);
    let (_, wire) = run_ok(raw, &list);
    assert_eq!(
        wire,
        "POST /p HTTP/1.1\r\nHost: h\r\nX-Dup: 1\r\nACCEPT: */*\r\nx-dup: 2\r\nAccept-Language: de\r\nCookie: a=1\r\nContent-Length: 8\r\n\r\n{\"a\":22}"
    );
}

#[test]
fn header_edit_replaces_all_of_a_name_and_removes_with_empty_value() {
    let raw = b"GET /p HTTP/1.1\r\nHost: h\r\nX-A: 1\r\nx-a: 2\r\nKeep: k\r\n\r\n";
    let (_, wire) = run_ok(raw, &edits(&[], &["X-a: new"], None));
    assert_eq!(
        wire,
        "GET /p HTTP/1.1\r\nHost: h\r\nX-a: new\r\nKeep: k\r\n\r\n"
    );
    let (_, wire) = run_ok(raw, &edits(&[], &["x-A:"], None));
    assert_eq!(wire, "GET /p HTTP/1.1\r\nHost: h\r\nKeep: k\r\n\r\n");
    let (_, wire) = run_ok(raw, &edits(&["header:New=v"], &[], None));
    assert!(wire.ends_with("Keep: k\r\nNew: v\r\n\r\n"), "{wire}");
}

#[test]
fn a_missing_json_path_fails_with_the_path_and_the_nearest_key() {
    let err = run(ORDER, &edits(&["json:items[0].qyt=1"], &[], None)).expect_err("should fail");
    assert_eq!(err.index, 0);
    assert_eq!(err.edit, "--set json:items[0].qyt=[REDACTED]");
    assert_eq!(
        err.to_string(),
        "edit 0 (--set json:items[0].qyt=[REDACTED]); no key `qyt` at items[0]; nearest key is `qty` (keys: sku, qty)"
    );
    let err =
        run(ORDER, &edits(&["method:=PUT", "json:itemz=1"], &[], None)).expect_err("should fail");
    assert_eq!(err.index, 1, "the failing edit is named by its index");
    assert!(err.to_string().contains("nearest key is `items`"), "{err}");
    let err = run(ORDER, &edits(&["json:items[5]=1"], &[], None)).expect_err("should fail");
    assert!(
        err.to_string()
            .contains("index 5 is out of range at items: the array has 1 elements")
    );
}

#[test]
fn no_edits_return_the_original_bytes() {
    for raw in [
        ORDER,
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET /odd HTTP/1.1\nHost : h\nX:  spaced  \n\n",
        b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
    ] {
        let (request, body) = captured(raw);
        let edited = EditList::new()
            .apply(&request, Some(&body), &ApplyOptions::default())
            .unwrap_or_else(|e| panic!("{e}"));
        let wire = edited
            .to_wire(NextHop::Origin, Persistence::KeepAlive)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(wire.bytes, raw);
        assert!(wire.exact && wire.head.is_none());
        assert_eq!(edited.request, request);
    }
}

#[test]
fn no_edits_on_a_chunked_capture_falls_back_to_a_serialised_message() {
    let raw = b"POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (mut request, _) = captured(raw);
    request.body = Some(Body::complete_bytes(b"abc".to_vec()));
    let edited = EditList::new()
        .apply(&request, None, &ApplyOptions::default())
        .unwrap_or_else(|e| panic!("{e}"));
    let wire = edited
        .to_wire(NextHop::Origin, Persistence::KeepAlive)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!wire.exact);
    assert_eq!(
        String::from_utf8_lossy(&wire.bytes),
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"
    );
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap_or_else(|e| panic!("{e}"));
    encoder.finish().unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_gzip_json_body_is_decoded_edited_and_sent_uncompressed() {
    let compressed = gzip(b"{\"user\":{\"id\":7},\"ok\":true}");
    let mut raw = format!(
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        compressed.len()
    )
    .into_bytes();
    raw.extend_from_slice(&compressed);
    let (edited, wire) = run_ok(&raw, &edits(&["json:user.id=8"], &[], None));
    let body = "{\"user\":{\"id\":8},\"ok\":true}";
    assert_eq!(
        wire,
        format!(
            "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert_eq!(
        edited.notes,
        [
            Note::DecodedBody {
                codings: vec!["gzip".into()]
            },
            Note::ContentEncodingRemoved
        ]
    );
    assert!(edited.notes[0].to_string().contains("gzip"));
}

#[test]
fn head_only_edits_leave_a_coded_body_alone() {
    let compressed = gzip(b"{\"a\":1}");
    let mut raw = format!(
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        compressed.len()
    )
    .into_bytes();
    raw.extend_from_slice(&compressed);
    let (edited, wire) = run_ok(&raw, &edits(&["method:=PUT"], &["X-T: 1"], None));
    assert_eq!(edited.notes, []);
    assert!(
        wire.starts_with("PUT /p HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\n"),
        "{wire}"
    );
    assert_eq!(edited.body(), Some(&compressed[..]));
}

#[test]
fn undecodable_and_unparseable_bodies_fail_plainly() {
    let raw =
        b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc";
    let err = run(raw, &edits(&["json:a=1"], &[], None)).expect_err("should fail");
    assert!(
        err.to_string().contains("did not decode completely"),
        "{err}"
    );
    let raw = b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Encoding: compress\r\nContent-Length: 3\r\n\r\nabc";
    let err = run(raw, &edits(&["json:a=1"], &[], None)).expect_err("should fail");
    assert!(
        err.to_string().contains("unsupported content coding"),
        "{err}"
    );
    let raw = b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc";
    let err = run(raw, &edits(&["json:a=1"], &[], None)).expect_err("should fail");
    assert!(err.to_string().contains("not valid JSON"), "{err}");
    let err = run(
        b"POST /p HTTP/1.1\r\nHost: h\r\n\r\n",
        &edits(&["json:a=1"], &[], None),
    )
    .expect_err("should fail");
    assert_eq!(err.kind, ApplyErrorKind::EmptyBody);
}

#[test]
fn a_new_body_replaces_the_old_and_drops_content_encoding() {
    let compressed = gzip(b"old");
    let mut raw = format!(
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        compressed.len()
    )
    .into_bytes();
    raw.extend_from_slice(&compressed);
    let (edited, wire) = run_ok(&raw, &edits(&[], &[], Some("brand new")));
    assert_eq!(
        wire,
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nbrand new"
    );
    assert_eq!(edited.notes, [Note::ContentEncodingRemoved]);
    // A header edit after the body can say gzip again.
    let (_, wire) = run_ok(&raw, &edits(&[], &["content-encoding: gzip"], Some("x")));
    assert!(wire.contains("content-encoding: gzip\r\n"), "{wire}");
    // A body on a request that had none.
    let (_, wire) = run_ok(
        b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n",
        &edits(&[], &[], Some("hi")),
    );
    assert_eq!(
        wire,
        "GET /p HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nhi"
    );
}

#[test]
fn form_query_cookie_path_and_method() {
    let raw = b"POST /a/b?x=1&y=2 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=1; t=2\r\nContent-Length: 7\r\n\r\nu=bob&p=";
    let list = edits(
        &[
            "form:p=s3 cret&",
            "form:extra=1",
            "query:y=9",
            "query:z=a b",
            "cookie:t=x",
            "cookie:new=1",
            "path:=/v2/b",
            "method:=put",
        ],
        &[],
        None,
    );
    let (edited, wire) = run_ok(raw, &list);
    let body = "u=bob&p=s3%20cret%26&extra=1";
    assert_eq!(
        wire,
        format!(
            "put /v2/b?x=1&y=9&z=a%20b HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=1; t=x; new=1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    let added: Vec<_> = edited
        .notes
        .iter()
        .filter_map(|n| match n {
            Note::FieldAdded { location, name, .. } => Some((*location, name.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        added,
        [
            (Location::Form, "extra"),
            (Location::Query, "z"),
            (Location::Cookie, "new")
        ]
    );
}

#[test]
fn an_nth_field_edit_writes_that_field_encoded_and_keeps_the_others() {
    // bn-3pn5: `form:p` keeps one `p`; `form#2:p` writes the second and
    // keeps the first, and `query#2:` does the same in the query.
    let raw = b"POST /a?k=1&k=2&z=0 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\np=one&u=bob&p=two&";
    let list = edits(&["form#2:p=a&b%c+d=e f", "query#2:k=x y+"], &[], None);
    let (_, wire) = run_ok(raw, &list);
    let body = "p=one&u=bob&p=a%26b%25c%2Bd%3De%20f&";
    assert_eq!(
        wire,
        format!(
            "POST /a?k=1&k=x%20y%2B&z=0 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    let (_, first) = run_ok(raw, &edits(&["form#1:p=1"], &[], None));
    assert!(first.ends_with("\r\n\r\np=1&u=bob&p=two&"), "{first}");
    let (_, all) = run_ok(raw, &edits(&["form:p=1"], &[], None));
    assert!(all.ends_with("\r\n\r\np=1&u=bob&"), "{all}");
    // There is no third `p`: refused, the count named, nothing added.
    let err = run(raw, &edits(&["form#3:p=1"], &[], None))
        .map(|_| ())
        .expect_err("no third");
    assert_eq!(
        err.kind,
        ApplyErrorKind::NoSuchOccurrence {
            what: "form field",
            name: "p".into(),
            nth: std::num::NonZeroU32::new(3).expect("3"),
            found: 2,
        }
    );
    assert!(err.to_string().contains("number 3: there are 2"), "{err}");
    let err = run(raw, &edits(&["query#1:q=1"], &[], None))
        .map(|_| ())
        .expect_err("no q");
    assert!(err.to_string().contains("there are 0"), "{err}");
}

#[test]
fn json_add_and_remove_with_exact_bytes() {
    let raw = b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 40\r\n\r\n{\"csrf\":\"t0k\",\"items\":[{\"qty\":2}],\"u\":1}";
    let list = edits(
        &[
            "json+:admin=true",
            "json+:items[1]={\"qty\":5}",
            "json+:items[0].note=\"x\"",
            "json-:csrf",
            "json-:u",
        ],
        &[],
        None,
    );
    let (edited, wire) = run_ok(raw, &list);
    let body = "{\"items\":[{\"qty\":2,\"note\":\"x\"},{\"qty\":5}],\"admin\":true}";
    assert_eq!(
        wire,
        format!(
            "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert_eq!(edited.notes, []);
    // json: stays strict; json+: needs the parent; json-: needs the key.
    let err = run(raw, &edits(&["json:admin=true"], &[], None)).expect_err("strict");
    assert!(err.to_string().contains("no key `admin`"), "{err}");
    let err = run(raw, &edits(&["json+:itemz[0].a=1"], &[], None)).expect_err("parent");
    assert!(err.to_string().contains("nearest key is `items`"), "{err}");
    let err = run(raw, &edits(&["json-:cstf"], &[], None)).expect_err("absent");
    assert!(err.to_string().contains("nearest key is `csrf`"), "{err}");
}

#[test]
fn form_query_and_cookie_removal() {
    let raw = b"POST /a?x=1&debug=1&y=2 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=1; track=2; t=3\r\nContent-Length: 17\r\n\r\nu=bob&csrf=a%20b&";
    let list = edits(&["form-:csrf", "query-:debug", "cookie-:track"], &[], None);
    let (_, wire) = run_ok(raw, &list);
    assert_eq!(
        wire,
        "POST /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=1; t=3\r\nContent-Length: 6\r\n\r\nu=bob&"
    );
    // The last parameter takes the `?` with it; an emptied Cookie header goes.
    let raw = b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\n\r\n";
    let (_, wire) = run_ok(raw, &edits(&["query-:x", "cookie-:s"], &[], None));
    assert_eq!(wire, "GET /a HTTP/1.1\r\nHost: h\r\n\r\n");
    // Removing what is absent names what is there.
    let err = run(raw, &edits(&["query-:y"], &[], None)).expect_err("absent");
    assert_eq!(
        err.to_string(),
        "edit 0 (--set query-:y); no query parameter `y` to remove; nearest is `x` (there: x)"
    );
    let err = run(raw, &edits(&["cookie-:z"], &[], None)).expect_err("absent");
    assert!(
        err.to_string()
            .contains("no cookie `z` to remove; nearest is `s`"),
        "{err}"
    );
    let err = run(raw, &edits(&["form-:z"], &[], None)).expect_err("absent");
    assert!(
        err.to_string().contains("no form field `z` to remove"),
        "{err}"
    );
}

#[test]
fn target_forms() {
    let raw = b"GET http://h:81/a?q=1#f HTTP/1.1\r\nHost: h:81\r\n\r\n";
    let (request, _) = captured(raw);
    let list = edits(&["path:=/b", "query:q=2"], &[], None);
    let edited = list
        .apply(&request, None, &ApplyOptions::default())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        edited
            .request
            .line
            .as_ref()
            .map(|l| l.target.as_bytes().to_vec()),
        Some(b"http://h:81/b?q=2#f".to_vec())
    );
    let (connect, _) = captured(b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n");
    let err = edits(&["path:=/x"], &[], None)
        .apply(&connect, None, &ApplyOptions::default())
        .expect_err("should fail");
    assert!(
        err.to_string()
            .contains("the request target `h:443` has no path to edit"),
        "{err}"
    );
    let (json, _) = captured(ORDER);
    let err = edits(&["form:a=1"], &[], None)
        .apply(
            &json,
            Some(&ORDER[ORDER.len() - 42..]),
            &ApplyOptions::default(),
        )
        .expect_err("should fail");
    assert!(
        err.to_string()
            .contains("Content-Type is `application/json`"),
        "{err}"
    );
}

#[test]
fn the_whole_request_form_corrects_content_length() {
    let text = b"PUT /v2/orders HTTP/1.1\nHost: api.example.com\nX-Extra: 1\nContent-Length: 999\n\n{\"items\":[]}";
    let Ok(edit) = parse_request_text(text) else {
        panic!("did not parse");
    };
    let mut list = EditList::new();
    list.push(edit).unwrap_or_else(|e| panic!("{e}"));
    let (_, wire) = run_ok(ORDER, &list);
    assert_eq!(
        wire,
        "PUT /v2/orders HTTP/1.1\r\nHost: api.example.com\r\nX-Extra: 1\r\nContent-Length: 12\r\n\r\n{\"items\":[]}"
    );
    // The editor shows decoded content: an unchanged Content-Encoding goes.
    let compressed = gzip(b"{}");
    let mut raw = format!(
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        compressed.len()
    )
    .into_bytes();
    raw.extend_from_slice(&compressed);
    let Ok(edit) =
        parse_request_text(b"POST /p HTTP/1.1\nHost: h\nContent-Encoding: gzip\n\n{\"a\":1}")
    else {
        panic!("did not parse");
    };
    let mut list = EditList::new();
    list.push(edit).unwrap_or_else(|e| panic!("{e}"));
    let (edited, wire) = run_ok(&raw, &list);
    assert_eq!(
        wire,
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
    );
    assert_eq!(edited.notes, [Note::ContentEncodingRemoved]);
}

#[test]
fn a_partly_captured_body_cannot_be_edited_or_sent() {
    let (mut request, body) = captured(ORDER);
    if let Some(b) = request.body.as_mut() {
        b.completeness = Completeness::Truncated;
    }
    let err = edits(&["json:note=2"], &[], None)
        .apply(&request, Some(&body), &ApplyOptions::default())
        .expect_err("should fail");
    assert!(err.to_string().contains("truncated"), "{err}");
    // A head-only edit applies, but writing it would send a wrong length.
    let edited = edits(&["method:=PUT"], &[], None)
        .apply(&request, Some(&body), &ApplyOptions::default())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        edited.to_wire(NextHop::Origin, Persistence::KeepAlive),
        Err(WireError::Incomplete(_))
    ));
    // A body stored by hash needs its bytes.
    let (mut request, _) = captured(ORDER);
    if let Some(b) = request.body.as_mut() {
        b.content = BodyRef::Hash(crate::flow::BodyHash([1; 32]));
    }
    let err = edits(&["json:note=2"], &[], None)
        .apply(&request, None, &ApplyOptions::default())
        .expect_err("should fail");
    assert_eq!(err.kind, ApplyErrorKind::BodyMissing);
}

#[test]
fn the_body_size_bound_holds() {
    let (request, body) = captured(ORDER);
    let options = ApplyOptions {
        max_body: 64,
        ..ApplyOptions::default()
    };
    let big = "x".repeat(100);
    let err = edits(&[&format!("json:note={big}")], &[], None)
        .apply(&request, Some(&body), &options)
        .expect_err("should fail");
    assert_eq!(err.kind, ApplyErrorKind::TooLarge { limit: 64 });
    // Many edits cannot grow past it either: each is checked on the result.
    let many: Vec<String> = (0..50)
        .map(|_| "form:k=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned())
        .collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let (request, body) = captured(b"POST /p HTTP/1.1\r\nHost: h\r\n\r\na=1");
    let ok = edits(&refs, &[], None).apply(&request, Some(&body), &options);
    assert!(ok.is_ok(), "a repeated set of one key does not grow");
    let wide: Vec<String> = (0..50)
        .map(|n| format!("form:k{n}=aaaaaaaaaaaaaaaaaaaaaaaa"))
        .collect();
    let refs: Vec<&str> = wide.iter().map(String::as_str).collect();
    assert!(
        edits(&refs, &[], None)
            .apply(&request, Some(&body), &options)
            .is_err()
    );
}

#[test]
fn invalid_edits_read_from_json_are_checked_when_applied() {
    let list: EditList =
        serde_json::from_str(r#"[{"op":"header","name":"X-A","value":"a\r\nInjected: 1"}]"#)
            .unwrap_or_default();
    let (request, _) = captured(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    let err = list
        .apply(&request, None, &ApplyOptions::default())
        .expect_err("should fail");
    assert!(
        matches!(
            err.kind,
            ApplyErrorKind::Invalid(FieldProblem::Byte { byte: 13, .. })
        ),
        "{err}"
    );
    let list: EditList =
        serde_json::from_str(r#"[{"op":"method","value":"G ET"}]"#).unwrap_or_default();
    assert!(
        list.apply(&request, None, &ApplyOptions::default())
            .is_err()
    );
}

#[test]
fn the_edit_list_has_a_json_form() {
    let list = edits(
        &["json:items[0].qty=-1", "method:=PUT"],
        &["X-A: 1", "X-B:"],
        Some("hi"),
    );
    let json = serde_json::to_string(&list).unwrap_or_default();
    assert_eq!(
        json,
        r#"[{"op":"body","content":"hi"},{"op":"json","path":"items[0].qty","value":-1},{"op":"method","value":"PUT"},{"op":"header","name":"X-A","value":"1"},{"op":"header","name":"X-B","value":null}]"#
    );
    assert_eq!(serde_json::from_str::<EditList>(&json).ok(), Some(list));
}

fn token() -> impl Strategy<Value = String> {
    "[A-Za-z][A-Za-z0-9-]{0,8}".prop_map(|s| format!("X-{s}"))
}

fn header_value() -> impl Strategy<Value = String> {
    "[ -~]{0,20}".prop_map(|s| s.trim().to_owned())
}

proptest! {
    /// Applying no edits returns the original bytes as sent.
    #[test]
    fn no_edits_return_the_original_bytes_for_any_message(
        method in prop_oneof![Just("GET"), Just("POST"), Just("PUT"), Just("DELETE")],
        target in "/[a-z0-9/]{0,12}(\\?[a-z0-9=&]{0,10})?",
        headers in proptest::collection::vec((token(), header_value()), 0..8),
        body in proptest::collection::vec(any::<u8>(), 0..64),
        crlf in any::<bool>(),
    ) {
        let eol = if crlf { "\r\n" } else { "\n" };
        let mut raw = format!("{method} {target} HTTP/1.1{eol}Host: h{eol}").into_bytes();
        for (name, value) in &headers {
            raw.extend_from_slice(format!("{name}: {value}{eol}").as_bytes());
        }
        if !body.is_empty() {
            raw.extend_from_slice(format!("Content-Length: {}{eol}", body.len()).as_bytes());
        }
        raw.extend_from_slice(eol.as_bytes());
        raw.extend_from_slice(&body);
        let (request, bytes) = captured(&raw);
        let edited = EditList::new().apply(&request, Some(&bytes), &ApplyOptions::default());
        let edited = edited.map_err(|e| TestCaseError::fail(e.to_string()))?;
        let wire = edited.to_wire(NextHop::Origin, Persistence::KeepAlive)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(wire.exact);
        prop_assert_eq!(wire.bytes, raw);
    }

    /// An edit to one header leaves every other header's order, casing,
    /// value and duplicates as they were.
    #[test]
    fn a_header_edit_leaves_the_others_alone(
        headers in proptest::collection::vec((token(), header_value()), 0..8),
        value in header_value(),
    ) {
        let mut raw = b"GET /p HTTP/1.1\r\nHost: h\r\n".to_vec();
        for (name, v) in &headers {
            raw.extend_from_slice(format!("{name}: {v}\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        let (request, _) = captured(&raw);
        let arg = format!("X-Edited: {value}");
        let list = edits(&[], &[arg.as_str()], None);
        let edited = list.apply(&request, None, &ApplyOptions::default());
        let edited = edited.map_err(|e| TestCaseError::fail(e.to_string()))?;
        let others = |h: &Headers| -> Vec<(Vec<u8>, Vec<u8>)> {
            h.iter()
                .filter(|x| !x.is(b"x-edited"))
                .map(|x| (x.name().to_vec(), x.value().to_vec()))
                .collect()
        };
        prop_assert_eq!(others(&edited.request.headers), others(&request.headers));
        let wanted = usize::from(!value.is_empty());
        prop_assert_eq!(edited.request.headers.count(b"x-edited"), wanted);
    }

    /// Hostile edits and bodies give typed results, never a panic, and the
    /// body stays under the bound.
    #[test]
    fn apply_never_panics(
        body in proptest::collection::vec(any::<u8>(), 0..120),
        set in "\\PC{0,30}",
        header in "\\PC{0,30}",
        text in proptest::collection::vec(any::<u8>(), 0..120),
    ) {
        let mut raw = b"POST /p?a=1 HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\n\r\n".to_vec();
        raw.extend_from_slice(&body);
        let (request, bytes) = captured(&raw);
        let sets = [set];
        let headers = [header];
        let args = EditArgs { sets: &sets, headers: &headers, body: None };
        if let Ok(mut list) = parse_edits(&args, &mut NoSources) {
            if let Ok(edit) = parse_request_text(&text) {
                let _ = list.push(edit);
            }
            if let Ok(edited) = list.apply(&request, Some(&bytes), &ApplyOptions::default()) {
                let _ = edited.to_wire(NextHop::Origin, Persistence::KeepAlive);
            }
        }
    }

    /// The add and remove forms on any bytes give typed results, not panics.
    #[test]
    fn add_and_remove_forms_never_panic(
        body in proptest::collection::vec(any::<u8>(), 0..160),
        json_body in "\\{(\"[a-c]\": ?[0-9\\[\\]{},\" ]{0,12}){0,3}\\}",
    ) {
        let list = edits(
            &["json+:a=1", "json+:b[0]=2", "json-:a", "json-:b[1]", "form-:a", "query-:a", "cookie-:a", "json+:a.b.c=1"],
            &[],
            None,
        );
        for bytes in [body, json_body.into_bytes()] {
            let mut raw = b"POST /p?a=1 HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\n\r\n".to_vec();
            raw.extend_from_slice(&bytes);
            let (request, supplied) = captured(&raw);
            for one in &list {
                let mut single = EditList::new();
                let _ = single.push(one.clone());
                if let Ok(edited) = single.apply(&request, Some(&supplied), &ApplyOptions::default()) {
                    let _ = edited.to_wire(NextHop::Origin, Persistence::KeepAlive);
                }
            }
        }
    }
}

/// TESTMARKER-13yf-edit-method: a valid opaque token typed as the method,
/// on a request with no parsed request line, fails to apply; the error names
/// the edit and never shows the token (bn-13yf).
#[test]
fn a_method_edit_that_fails_never_shows_the_method() {
    let token = "OPAQUE-M13-METHOD-token.v1";
    let (mut request, body) = captured(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n");
    request.line = None;
    let list = edits(&[&format!("method:={token}")], &[], None);
    let Err(e) = list.apply(&request, Some(&body), &ApplyOptions::default()) else {
        panic!("a request with no request line takes no method edit");
    };
    assert_eq!(e.kind, ApplyErrorKind::NoRequestLine);
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains("OPAQUE"), "{shown}");
    assert!(shown.contains("--set method:="), "{shown}");
}

// ---- round 13: one gate, one table (th-cvsov5, th-35gk5r) ---------------------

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

    #[test]
    fn a_form_edit_needs_a_type_the_gate_reads_as_a_form() {
        for edit in ["form:a=2", "form-:a"] {
            let list = edits(&[edit], &[], None);
            for (what, types, body) in hostile_bodies() {
                let err = run(&raw(&types, &body), &list).expect_err(&what);
                assert!(
                    matches!(err.kind, ApplyErrorKind::NotAForm { .. }),
                    "{what}: {err}"
                );
            }
            for (kind, (what, types, body)) in clean_bodies() {
                let done = run(&raw(&types, &body), &list);
                assert_eq!(done.is_ok(), kind == CleanKind::Form, "{what}");
            }
        }
    }
}
