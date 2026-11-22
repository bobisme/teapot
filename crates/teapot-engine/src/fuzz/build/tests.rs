//! Behaviour tests of the positions and the requests payloads make.

use teapot_core::codec::head::{Feed, HeadParser, MessageKind};
use teapot_core::codec::limits::Limits as CodecLimits;
use teapot_core::flow::{Body, Timing};
use teapot_core::points::spec::Spec;
use time::macros::datetime;

use super::*;

/// A captured request and its body.
fn captured(raw: &[u8]) -> (Request, Option<Vec<u8>>) {
    let mut parser = HeadParser::new(MessageKind::Request, CodecLimits::default());
    let Feed::Done(done) = parser.feed(raw) else {
        panic!("incomplete head in the test");
    };
    let consumed = done.consumed;
    let Some(head) = done.event.as_head().cloned() else {
        panic!("no head in the test");
    };
    let mut request = head.into_request(Timing::starting(datetime!(2026-11-22 10:00 UTC)));
    let body = raw[consumed..].to_vec();
    if body.is_empty() {
        return (request, None);
    }
    request.body = Some(Body::complete_bytes(body.clone()));
    (request, Some(body))
}

fn set(request: &Request, body: Option<&[u8]>, specs: &[&str]) -> PointSet {
    let texts: Vec<String> = specs.iter().map(|s| (*s).to_owned()).collect();
    let mut set = PointSet::of(request, body, point_options(&texts));
    let parsed = Spec::parse_all(&texts).expect("specs");
    set.choose(&parsed).expect("a selection");
    set
}

fn target_of(message: &Message) -> String {
    let Message::Request { request, .. } = message else {
        panic!("not a request");
    };
    request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    })
}

fn body_of(message: &Message) -> String {
    let Message::Request { body, .. } = message else {
        panic!("not a request");
    };
    body.as_ref()
        .map_or_else(String::new, |b| String::from_utf8_lossy(b).into_owned())
}

const GET: &[u8] = b"GET /item/7?id=1&name=a HTTP/1.1\r\nHost: t.test\r\n\r\n";
const POST: &[u8] = b"POST /api?x=1 HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/json\r\nContent-Length: 28\r\n\r\n{\"user\":\"bob\",\"role\":\"user\"}";

#[test]
fn a_payload_goes_into_one_point_and_only_that_one() {
    let (request, body) = captured(GET);
    let positions = Positions::Points(set(&request, body.as_deref(), &["query:id"]));
    assert_eq!(positions.len(), 1);
    let made = positions
        .build(&request, body.as_deref(), &[(0, b"42")])
        .expect("a request");
    assert_eq!(target_of(&made), "/item/7?id=42&name=a");
    // The writer escapes only what the location cannot carry.
    let made = positions
        .build(&request, body.as_deref(), &[(0, b"a b&c")])
        .expect("a request");
    assert_eq!(target_of(&made), "/item/7?id=a%20b%26c&name=a");
    // The original is the request as captured.
    assert_eq!(
        target_of(&positions.original(&request, body.as_deref())),
        "/item/7?id=1&name=a"
    );
}

#[test]
fn two_payloads_make_one_request_with_both() {
    let (request, body) = captured(POST);
    let positions = Positions::Points(set(&request, body.as_deref(), &["json:user", "json:role"]));
    assert_eq!(positions.len(), 2);
    let made = positions
        .build(&request, body.as_deref(), &[(0, b"alice"), (1, b"admin")])
        .expect("a request");
    assert_eq!(body_of(&made), "{\"user\":\"alice\",\"role\":\"admin\"}");
    // Positions are named by their ids, never by their values, in the order
    // of the `--at` specs (the request's own order is `role`, `user`).
    let described = positions.describe();
    assert_eq!(described[0].at, "p1:json:$.user");
    assert_eq!(described[1].at, "p1:json:$.role");
    // One spec, many points: the request's order within it, each point once.
    let all = Positions::Points(set(
        &request,
        body.as_deref(),
        &["json:role", "location:json"],
    ));
    let ids: Vec<String> = all.describe().into_iter().map(|p| p.at).collect();
    assert_eq!(ids, ["p1:json:$.role", "p1:json:$.user"]);
}

#[test]
fn a_payload_that_cannot_be_written_is_a_skip_with_the_writers_reason() {
    let (request, body) = captured(b"GET /x HTTP/1.1\r\nHost: t.test\r\nX-Api: one\r\n\r\n");
    let positions = Positions::Points(set(&request, body.as_deref(), &["header:X-Api"]));
    let skipped = positions
        .build(&request, body.as_deref(), &[(0, b"a\r\nInjected: 1")])
        .expect_err("a skip");
    assert_eq!(skipped.reason, "unwritable-bytes");
    let big = vec![b'a'; MAX_PAYLOAD + 1];
    assert_eq!(
        positions
            .build(&request, body.as_deref(), &[(0, &big)])
            .expect_err("a skip")
            .reason,
        "payload-too-large"
    );
    // A header the request does not carry is a position too: it is added.
    let added = Positions::Points(set(&request, body.as_deref(), &["header:X-Other"]));
    assert!(added.build(&request, body.as_deref(), &[(0, b"v")]).is_ok());
}

#[test]
fn a_template_is_written_exactly() {
    let template = Template::parse("GET /a?q=§one§&r=§two§ HTTP/1.1\r\nHost: t\r\n\r\n".as_bytes())
        .expect("a template");
    let positions = Positions::Template(template);
    assert_eq!(positions.len(), 2);
    assert_eq!(positions.source(), "raw");
    let (request, _) = captured(GET);
    let Message::Raw(bytes) = positions
        .build(&request, None, &[(1, b"x y\r\n")])
        .expect("raw bytes")
    else {
        panic!("not raw");
    };
    // No escaping: the bytes are the payload's own; the other position keeps
    // its default.
    assert_eq!(
        String::from_utf8_lossy(&bytes),
        "GET /a?q=one&r=x y\r\n HTTP/1.1\r\nHost: t\r\n\r\n"
    );
    let Message::Raw(all) = positions
        .build(&request, None, &[(0, b"1"), (1, b"2")])
        .expect("raw bytes")
    else {
        panic!("not raw");
    };
    assert_eq!(
        String::from_utf8_lossy(&all),
        "GET /a?q=1&r=2 HTTP/1.1\r\nHost: t\r\n\r\n"
    );
    let described = positions.describe();
    assert_eq!(described[0].at, "§1");
    assert_eq!(described[0].location, None);
    // A payload over the writer's bound is a skip here too.
    let big = vec![b'a'; MAX_PAYLOAD + 1];
    assert_eq!(
        positions
            .build(&request, None, &[(0, &big)])
            .expect_err("a skip")
            .reason,
        "payload-too-large"
    );
}

#[test]
fn a_payload_that_adds_a_path_segment_never_moves_a_point_still_to_write() {
    // The last point of the request is written first, so a `/` in an earlier
    // payload cannot shift a later position: each lands in its own segment.
    let (request, body) = captured(b"GET /a/b/c HTTP/1.1\r\nHost: t.test\r\n\r\n");
    let positions = Positions::Points(set(&request, body.as_deref(), &["path:1", "path:3"]));
    let made = positions
        .build(&request, body.as_deref(), &[(0, b"x"), (1, b"z")])
        .expect("a request");
    assert_eq!(target_of(&made), "/x/b/z");
    let traversal = positions
        .build(&request, body.as_deref(), &[(0, b"x/y"), (1, b"z/w")])
        .expect("a request");
    assert_eq!(target_of(&traversal), "/x/y/b/z/w");
    // The same positions given the other way round make the same request.
    let reversed = Positions::Points(set(&request, body.as_deref(), &["path:3", "path:1"]));
    let again = reversed
        .build(&request, body.as_deref(), &[(0, b"z/w"), (1, b"x/y")])
        .expect("a request");
    assert_eq!(target_of(&again), "/x/y/b/z/w");
}

#[test]
fn header_names_come_from_the_specs() {
    let specs = vec![
        "header:X-Api".to_owned(),
        "cookie:data>base64>json:$.role".to_owned(),
        "header:X-Two#1".to_owned(),
        "query:header:odd".to_owned(),
        "p1:header:x-three".to_owned(),
    ];
    assert_eq!(header_names(&specs), ["X-Api", "X-Two", "x-three"]);
    let options = point_options(&specs);
    assert!(options.headers.iter().any(|h| h == "X-Api"));
    assert!(
        options
            .headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("user-agent"))
    );
}
