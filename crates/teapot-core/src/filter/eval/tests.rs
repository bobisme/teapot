//! Tests for the in-memory filter evaluator.

use proptest::prelude::*;
use time::macros::datetime;

use super::*;
use crate::filter::parse;
use crate::flow::{
    Annotations, ConnectionFacts, Destination, HttpVersion, Provenance, RequestLine, StatusLine,
    Timing, WireBytes,
};

const T0: time::OffsetDateTime = datetime!(2026-11-19 10:00:00 UTC);

fn request(method: &str, target: &str, headers: &[(&str, &[u8])]) -> Request {
    Request {
        line: Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
        }),
        headers: headers.iter().copied().collect(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing::starting(T0),
    }
}

fn response(status: u16, headers: &[(&str, &[u8])]) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "x".into(),
        }),
        headers: headers.iter().copied().collect(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing {
            start: T0,
            headers_done: Some(T0),
            body_done: Some(T0 + time::Duration::milliseconds(2500)),
        },
    }
}

/// `POST https://api.example.com/admin/users?id=7`, answered 500 JSON after 2.5 s.
fn flow() -> Flow {
    let mut req = request(
        "POST",
        "/admin/users?id=7",
        &[
            ("Host", b"api.example.com"),
            ("Authorization", b"Bearer abc"),
            ("Cookie", b"sid=1"),
        ],
    );
    req.body = Some(Body::complete_bytes(b"user_id=42&name=Eve".to_vec()));
    let mut res = response(
        500,
        &[
            ("Content-Type", b"Application/JSON; charset=utf-8"),
            ("Set-Cookie", b"a=b"),
        ],
    );
    res.body = Some(Body::complete_bytes(
        b"Internal error: Stack Trace follows".to_vec(),
    ));
    Flow {
        http_version: None,
        h2_stream: None,
        id: crate::flow::FlowId(1),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "api.example.com".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts::default(),
        request: req,
        request_sent: None,
        response: Some(res),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn run(filter: &str, flow: &Flow) -> bool {
    match parse(filter) {
        Ok(f) => Matcher::new(&f).matches_default(flow),
        Err(e) => panic!("filter {filter:?} should parse: {e}"),
    }
}

#[track_caller]
fn yes(filter: &str) {
    assert!(run(filter, &flow()), "{filter:?} should match");
}

#[track_caller]
fn no(filter: &str) {
    assert!(!run(filter, &flow()), "{filter:?} should not match");
}

#[test]
fn empty_filter_matches_everything() {
    yes("");
    yes("   ");
}

#[test]
fn bare_words_search_url_headers_and_bodies_without_case() {
    yes("users"); // URL
    yes("USERS");
    yes("bearer"); // header value
    yes("authorization"); // header name
    yes("\"stack trace\""); // response body, quoted phrase
    yes("eve"); // request body
    no("nonexistent");
    no("\"stack  trace\"");
}

#[test]
fn bare_word_does_not_treat_wildcards_as_globs() {
    no("us*rs");
}

#[test]
fn host_field() {
    yes("host:api.example.com");
    yes("host:EXAMPLE.com"); // parent domain, no case
    yes("host:example.com.");
    no("host:ample.com");
    no("host:api");
    yes("host:*.example.com");
    yes("host:api.*");
    no("host:example.*"); // globs cover the whole value
    yes("host~/^api\\./");
    no("host~/^API/");
    yes("host~/^API/i");
}

#[test]
fn host_falls_back_to_target_then_host_header() {
    let mut f = flow();
    f.destination = None;
    assert!(run("host:api.example.com", &f)); // Host header
    assert!(!run("scheme:https", &f)); // nothing says which scheme
    f.request.line = Some(RequestLine {
        method: "GET".into(),
        target: "http://other.test:8080/x/y?q=1".into(),
        version: HttpVersion::Http11,
    });
    assert!(run("host:other.test", &f));
    assert!(run("port:8080", &f));
    assert!(run("scheme:http", &f));
    assert!(run("path:/x", &f));
    assert!(run("url:other.test:8080/x/y", &f));
}

#[test]
fn scheme_field() {
    yes("scheme:https");
    yes("scheme:HTTPS");
    no("scheme:http");
    yes("scheme:http*");
}

#[test]
fn path_field() {
    yes("path:/admin");
    yes("path:/admin/");
    yes("path:/admin/users");
    no("path:/adm");
    no("path:/users");
    yes("path:/admin/*");
    yes("path:*/users");
    no("path:/Admin"); // path is case-sensitive
    yes("path~/users$/"); // the query is not part of the path
    no("path:/admin/users?id=7");
}

#[test]
fn path_prefix_stops_at_segment_boundary() {
    let mut f = flow();
    f.request.line = Some(RequestLine {
        method: "GET".into(),
        target: "/administrator".into(),
        version: HttpVersion::Http11,
    });
    assert!(!run("path:/admin", &f));
}

#[test]
fn url_field() {
    yes("url:api.example.com"); // contains
    yes("url:https://api.example.com/admin/users?id=7");
    yes("url:id=7");
    no("url:ID=7"); // case-sensitive
    yes("url:https://*/admin/*");
    no("url:https://*/admin"); // glob covers the whole URL
    yes("url~/\\?id=\\d$/");
}

#[test]
fn url_with_a_query_string_is_typed_as_is() {
    yes("url:api.example.com/admin/users?id=7");
    yes("url:users?id=7");
    no("url:users?id=8");
    no("url:users?x=7"); // `?` is literal, not "any one character"
    yes("url:https://api.example.com/admin/users?id=*");
    no("url:https://api.example.com/admin/users?id=8*");
    yes("users?id=7"); // bare word
}

#[test]
fn url_leaves_default_port_out_and_keeps_others() {
    let mut f = flow();
    assert!(run("url:https://api.example.com/admin", &f));
    if let Some(d) = f.destination.as_mut() {
        d.port = 8443;
    }
    assert!(run("url:https://api.example.com:8443/admin", &f));
}

#[test]
fn type_field() {
    yes("type:json");
    yes("type:JSON");
    yes("type:application/json");
    no("type:charset"); // parameters are not part of the type
    yes("type:application/*");
    no("type:json*"); // glob covers the whole value
    yes("type~/^application\\/json$/i");
    no("type:html");
}

#[test]
fn method_field() {
    yes("method:post");
    yes("method:POST");
    no("method:get");
    let mut f = flow();
    f.request.line = Some(RequestLine {
        method: "post".into(), // a lower-case method on the wire is a different method
        target: "/".into(),
        version: HttpVersion::Http11,
    });
    assert!(!run("method:post", &f));
}

#[test]
fn port_field() {
    yes("port:443");
    no("port:80");
    yes("port:>400");
    yes("port:>=443");
    no("port:>443");
    yes("port:<1024");
    yes("port:<=443");
}

#[test]
fn status_field() {
    yes("status:500");
    no("status:404");
    yes("status:5xx");
    no("status:4xx");
    yes("status:>=400");
    yes("status:>499");
    no("status:<500");
    yes("status:<=500");
}

#[test]
fn size_fields_use_observed_length_when_known() {
    // response body is 35 bytes; request body is 19
    yes("size:35");
    yes("res.size:>34");
    no("size:>35");
    yes("req.size:19");
    yes("req.size:<20");
    no("req.size:>19");
    let mut f = flow();
    if let Some(b) = f.response.as_mut().and_then(|r| r.body.as_mut()) {
        b.captured_len = 10;
        b.observed_len = Some(5_000_000);
    }
    assert!(run("size:>1mb", &f));
    if let Some(b) = f.response.as_mut().and_then(|r| r.body.as_mut()) {
        b.observed_len = None;
    }
    assert!(run("size:10", &f));
}

#[test]
fn a_message_without_a_body_has_size_zero() {
    let mut f = flow();
    f.request.body = None;
    assert!(run("req.size:0", &f));
    assert!(!run("req.size:>0", &f));
}

#[test]
fn time_field() {
    yes("time:>2s");
    yes("time:>=2500ms");
    no("time:>3s");
    yes("time:<3s");
    yes("time:2500ms");
}

#[test]
fn time_is_clamped_when_the_clock_went_backwards() {
    let mut f = flow();
    if let Some(r) = f.response.as_mut() {
        r.timing.body_done = Some(T0 - time::Duration::seconds(5));
    }
    assert!(run("time:0us", &f));
}

#[test]
fn header_terms() {
    yes("req.header:authorization");
    yes("req.header:AUTHORIZATION");
    yes("header:authorization");
    no("res.header:authorization");
    yes("res.header:set-cookie");
    no("req.header:set-cookie");
    yes("header:set-cookie");
    yes("req.header:authorization=bearer");
    yes("req.header:authorization=ABC");
    no("req.header:authorization=basic");
    yes("res.header:content-type=json");
    yes("header:content-type=charset");
    no("req.header:content-type=json");
    no("header:x-missing");
}

#[test]
fn header_terms_see_non_utf8_bytes() {
    let mut f = flow();
    f.request
        .headers
        .push("X-Bin", b"\xff\xfeSECRET\x80".to_vec());
    assert!(run("req.header:x-bin", &f));
    assert!(run("req.header:x-bin=secret", &f));
    assert!(!run("req.header:x-bin=nothing", &f));
    assert!(run("secret", &f));
}

#[test]
fn body_terms() {
    yes("body:\"stack trace\"");
    yes("res.body:\"stack trace\"");
    no("req.body:\"stack trace\"");
    yes("req.body:name=eve");
    no("res.body:user_id");
    yes("body:user_id");
    yes("body~/user_id=\\d+/");
    yes("req.body~/user_id=\\d+/");
    no("res.body~/user_id=\\d+/");
    no("body~/STACK/");
    yes("body~/STACK/i");
}

#[test]
fn body_with_invalid_utf8_is_searched_lossily() {
    let mut f = flow();
    f.request.body = Some(Body::complete_bytes(b"caf\xe9 \xfe needle \xc3".to_vec()));
    assert!(run("req.body:needle", &f));
    // `\xff\xfe` is a UTF-16 byte order mark: as UTF-16 these bytes are
    // junk with a cut character, which sniffs as binary (bn-qui).
    f.request.body = Some(Body::complete_bytes(b"\xff\xfe needle \xc3".to_vec()));
    assert!(!run("req.body:needle", &f));
}

#[test]
fn binary_bodies_are_not_searched() {
    use std::io::Write as _;
    let mut f = flow();
    let set = |f: &mut Flow, bytes: Vec<u8>| {
        if let Some(r) = f.response.as_mut() {
            r.body = Some(Body::complete_bytes(bytes));
        }
    };
    // Text that would match, behind an image magic number, after a NUL, and
    // in a control-heavy body: none of it is searched.
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend_from_slice(b" needle Stack Trace");
    let mut nul = b"needle ".to_vec();
    nul.push(0);
    let control: Vec<u8> = b"needle\x01\x02\x03\x04\x05\x06".to_vec();
    for bytes in [png.clone(), nul, control] {
        assert!(is_binary_body(&bytes));
        set(&mut f, bytes);
        for q in [
            "res.body:needle",
            "body:needle",
            "needle",
            "res.body~/needle/",
        ] {
            assert!(!run(q, &f), "{q}");
        }
        assert!(run("not res.body:needle", &f));
        // The body is still there for the terms that do not read its text.
        assert!(run("has:body", &f));
        assert!(run("res.size:>5", &f));
        // URL and headers are still searched.
        assert!(run("users", &f));
    }
    // Binary behind a content coding: judged on the decoded bytes.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&png).ok();
    set(&mut f, gz.finish().unwrap_or_default());
    if let Some(r) = f.response.as_mut() {
        r.headers.push("Content-Encoding", "gzip");
    }
    assert!(!run("res.body:needle", &f));
    // The bytes decide, not the declared type: text labelled `image/png` is
    // searched, and the empty body is not binary.
    let mut f = flow();
    if let Some(r) = f.response.as_mut() {
        r.headers.set(b"content-type", "image/png");
    }
    assert!(run("res.body:\"stack trace\"", &f));
    assert!(!is_binary_body(b""));
    assert!(!is_binary_body(b"caf\xe9 au lait"));
}

#[test]
fn body_terms_with_no_body_or_no_text_are_false() {
    let mut f = flow();
    if let Some(r) = f.response.as_mut() {
        r.body = None;
    }
    assert!(!run("res.body:error", &f));
    assert!(!run("res.body~/^$/", &f));
    // a hash reference the default context cannot read
    f.request.body = Some(Body {
        content: BodyRef::Hash(crate::flow::BodyHash([0; 32])),
        captured_len: 5,
        observed_len: Some(5),
        completeness: crate::flow::Completeness::Complete,
        delivery: crate::flow::Delivery::Buffered,
    });
    assert!(!run("req.body:x", &f));
    assert!(run("not req.body:x", &f)); // two-valued: unknown is false
    // a coded body is not guessed at
    f.request.body = Some(Body::complete_bytes(b"needle".to_vec()));
    f.request.headers.push("Content-Encoding", "gzip");
    assert!(!run("req.body:needle", &f));
}

#[test]
fn coded_inline_bodies_are_decoded_for_body_terms() {
    // bn-3tf: the default context undoes the content coding.
    use std::io::Write as _;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(b"a hidden needle here").ok();
    let mut f = flow();
    f.request.body = Some(Body::complete_bytes(gz.finish().unwrap_or_default()));
    f.request.headers.push("Content-Encoding", "gzip");
    assert!(run("req.body:needle", &f));
    // An unknown coding is not guessed at.
    f.request.headers.set(b"content-encoding", "compress");
    assert!(!run("req.body:needle", &f));
}

#[test]
fn a_context_supplies_decoded_text_and_the_limit_is_enforced() {
    struct Big;
    impl FlowContext for Big {
        fn body_text<'a>(&'a self, _: &'a Flow, _: BodySide, max: usize) -> BodyText<'a> {
            assert_eq!(max, MAX_BODY_TEXT);
            // Ignores the limit on purpose: the evaluator must cut it.
            let mut s = "a".repeat(MAX_BODY_TEXT);
            s.push_str("beyond");
            BodyText::Text(Cow::Owned(s))
        }
    }
    let f = flow();
    let find = |q: &str| parse(q).is_ok_and(|p| Matcher::new(&p).matches(&f, &Big));
    assert!(find("body:aaaa"));
    assert!(!find("body:beyond"));
    assert!(!find("req.body~/beyond/"));
}

#[test]
fn is_flags() {
    no("is:intercepted");
    no("is:replay");
    no("is:websocket");
    no("is:error");
    no("is:noise");
    yes("is:tls");
    let mut f = flow();
    f.state = FlowState::Intercepted;
    f.origin = Origin::Replay;
    f.error = Some("boom".to_owned());
    f.websocket = Some(vec![]);
    assert!(run("is:intercepted is:replay is:error is:websocket", &f));
    for origin in [Origin::Scan, Origin::Fuzz, Origin::Script, Origin::Crawl] {
        f.origin = origin;
        assert!(!run("is:replay", &f));
    }
    f.destination = None;
    assert!(!run("is:tls", &f));
}

#[test]
fn websocket_by_upgrade_response() {
    let mut f = flow();
    f.response = Some(response(101, &[("Upgrade", b"WebSocket")]));
    assert!(run("is:websocket", &f));
    f.response = Some(response(101, &[("Upgrade", b"h2c")]));
    assert!(!run("is:websocket", &f));
}

#[test]
fn has_flags() {
    yes("has:response");
    yes("has:body");
    yes("has:cookie");
    no("has:finding");
    let mut f = flow();
    f.request.headers.remove_all(b"cookie");
    f.response = None;
    assert!(!run("has:response", &f));
    assert!(!run("has:cookie", &f));
    f.request.body = Some(Body::complete_bytes(Vec::new()));
    assert!(!run("has:body", &f));
}

/// bn-ybs6: `shape:` is the key `crate::shape` gives the request.
#[test]
fn shape_is_the_key_of_the_request() {
    let mut f = flow();
    let key = {
        let dest = f.destination.as_ref().expect("destination");
        let body = b"user_id=42&name=Eve";
        let input = crate::shape::Input::from_request(dest, &f.request, body).expect("input");
        crate::shape::analyze(&input)
            .shape
            .key()
            .as_str()
            .to_owned()
    };
    assert!(run(&format!("shape:{key}"), &f));
    assert!(!run(&format!("not shape:{key}"), &f));
    assert!(run(&format!("host:api.example.com shape:{key}"), &f));
    // Another path is another shape.
    let mut other = flow();
    other.request.line.as_mut().expect("line").target = "/admin/orders".into();
    assert!(!run(&format!("shape:{key}"), &other));
    // A JSON body's names are in the key.
    f.request
        .headers
        .set(b"Content-Type", b"application/json".to_vec());
    f.request.body = Some(Body::complete_bytes(br#"{"a":1}"#.to_vec()));
    assert!(!run(&format!("shape:{key}"), &f));
    // No destination, no shape.
    let mut f = flow();
    f.destination = None;
    assert!(!run(&format!("shape:{key}"), &f));
    // Only a key is a value.
    assert!(parse("shape:nonsense").is_err());
    assert!(parse("shape:S1-0123456789abcdef0123456789abcdef").is_err());
    assert!(parse("shape:s1-0123456789abcdef0123456789abcdef").is_ok());
}

#[test]
fn tag_and_session() {
    let mut f = flow();
    f.annotations.tags.insert("Todo".to_owned());
    f.annotations.tags.insert("idor-candidate".to_owned());
    f.annotations.session = Some("admin".to_owned());
    assert!(run("tag:todo", &f));
    assert!(run("tag:idor*", &f));
    assert!(!run("tag:tod", &f)); // whole value
    assert!(!run("tag:other", &f));
    assert!(run("session:admin", &f));
    assert!(run("session:ADM*", &f));
    assert!(!run("session:user", &f));
    f.annotations.session = None;
    assert!(!run("session:admin", &f));
    assert!(!run("session:*", &f));
    // bn-175c: `is:challenge` is the classify stage's tag, whole value.
    assert!(!run("is:challenge", &f));
    f.annotations.tags.insert("challenge:akamai".to_owned());
    assert!(!run("is:challenge", &f));
    f.annotations.tags.insert("challenge".to_owned());
    assert!(run("is:challenge", &f));
    assert!(!run("not is:challenge", &f));
}

#[test]
fn context_answers_the_later_milestone_terms() {
    struct Ctx;
    impl FlowContext for Ctx {
        fn in_scope(&self, _: &Flow) -> bool {
            true
        }
        fn session<'a>(&'a self, _: &'a Flow) -> Option<&'a str> {
            Some("viewer")
        }
        fn has_finding(&self, _: &Flow) -> bool {
            true
        }
        fn noise(&self, _: &Flow) -> crate::noise::NoiseClass {
            crate::noise::NoiseClass::Telemetry
        }
    }
    let f = flow();
    let ok = |q: &str| Matcher::new(&parse(q).unwrap_or_else(|e| panic!("{e}"))).matches(&f, &Ctx);
    assert!(ok("in:scope has:finding is:noise session:viewer"));
    assert!(!run("in:scope", &f));
    assert!(!run("has:finding", &f));
    assert!(!run("is:noise", &f));
}

#[test]
fn noise_terms_read_the_class_given_at_capture() {
    use crate::noise::NoiseClass;
    let mut f = flow();
    // An unclassified flow is `none`.
    assert!(run("noise:none", &f));
    assert!(!run("noise:any", &f));
    assert!(!run("noise:static", &f));
    for class in [
        NoiseClass::Static,
        NoiseClass::Telemetry,
        NoiseClass::Browser,
    ] {
        f.annotations.noise = class;
        assert!(run("is:noise", &f), "{class}");
        assert!(run("noise:any", &f), "{class}");
        assert!(!run("noise:none", &f), "{class}");
        assert!(run("-noise:none", &f), "{class}");
        for other in NoiseClass::ALL {
            assert_eq!(
                run(&format!("noise:{other}"), &f),
                *other == class,
                "noise:{other} on {class}"
            );
        }
    }
    assert!(run("noise:static or noise:browser", &f));
    assert!(!run("noise:static or noise:telemetry", &f));
}

#[test]
fn plan_examples() {
    yes("login or users");
    yes("host:api.example.com");
    yes("status:5xx");
    yes("status:>=400");
    yes("method:post path:/admin/*");
    yes("req.header:authorization");
    yes("req.header:authorization=bearer");
    yes("res.body:\"stack trace\"");
    yes("body~/user_id=\\d+/");
    yes("type:json size:<1mb time:>2s");
    no("is:intercepted");
    no("is:replay");
    yes("has:cookie");
    no("tag:todo");
    no("session:admin");
    no("in:scope");
    yes("host:example.com status:5xx method:post");
    yes("res.header:set-cookie -is:replay");
}

#[test]
fn boolean_structure() {
    yes("status:500 method:post");
    yes("status:500 and method:post");
    no("status:500 method:get");
    yes("status:404 or method:post");
    no("status:404 or method:get");
    yes("not status:404");
    yes("-status:404");
    no("not status:500");
    yes("not (status:404 or status:403)");
    no("not (status:404 or status:500)");
    yes("(status:404 or status:500) method:post");
    no("(status:404 or status:500) method:get");
    yes("status:404 or status:500 method:post"); // and binds tighter than or
    no("(status:404 or status:500) method:get or host:nope");
    yes("not not status:500");
    yes("not not not status:404");
}

#[test]
fn a_live_flow_has_no_response_terms() {
    let mut f = flow();
    f.state = FlowState::Live;
    f.response = None;
    for q in [
        "status:500",
        "status:>=0",
        "status:5xx",
        "type:json",
        "res.header:set-cookie",
        "res.body:error",
        "res.size:0",
        "size:0",
        "time:>0us",
        "time:0us",
        "has:response",
    ] {
        assert!(!run(q, &f), "{q}");
        assert!(run(&format!("not {q}"), &f), "not {q}");
    }
    assert!(run("method:post req.size:19 host:example.com", &f));
}

#[test]
fn a_flow_with_nothing_in_it_never_panics() {
    let mut f = flow();
    f.destination = None;
    f.request.line = None;
    f.request.headers = Headers::new();
    f.request.body = None;
    f.response = Some(Response {
        line: None,
        ..response(200, &[])
    });
    for q in CORPUS {
        let _ = run(q, &f);
    }
    assert!(!run("host:x", &f));
    assert!(!run("path:/", &f));
    assert!(!run("method:get", &f));
    assert!(!run("port:80", &f));
    assert!(!run("status:200", &f));
    assert!(!run("url:x", &f));
}

#[test]
fn non_utf8_target_and_host_are_absent_not_a_panic() {
    let mut f = flow();
    f.destination = None;
    f.request.line = Some(RequestLine {
        method: "GET".into(),
        target: WireBytes::from(&b"/\xff\xfe"[..]),
        version: HttpVersion::Http11,
    });
    f.request.headers = std::iter::once(("Host", &b"\xff"[..])).collect();
    assert!(!run("path:/", &f));
    assert!(!run("host:x", &f));
    assert!(!run("url:x", &f));
    assert!(run("method:get", &f));
}

#[test]
fn ipv6_destination_is_bracketed_in_the_url() {
    let mut f = flow();
    f.destination = Some(Destination {
        scheme: Scheme::Http,
        host: "::1".to_owned(),
        port: 8080,
    });
    assert!(run("url:http://[::1]:8080/admin", &f));
}

#[test]
fn scratch_is_reusable_and_gives_the_same_answers() {
    let m = Filter::parse("url:admin or users").map(|f| f.matcher());
    let m = m.unwrap_or_else(|e| panic!("{e}"));
    let mut scratch = Scratch::new();
    let a = flow();
    let mut b = flow();
    b.request.line = Some(RequestLine {
        method: "GET".into(),
        target: "/other".into(),
        version: HttpVersion::Http11,
    });
    b.request.headers = Headers::new();
    b.request.body = None;
    b.response = None;
    for _ in 0..3 {
        assert!(m.matches_with(&mut scratch, &a, &DefaultContext));
        assert!(!m.matches_with(&mut scratch, &b, &DefaultContext));
    }
}

#[test]
fn every_text_field_has_rules_in_the_table() {
    for field in [
        StrField::Url,
        StrField::Scheme,
        StrField::Host,
        StrField::Path,
        StrField::ContentType,
    ] {
        let kind = match field {
            StrField::Url => FieldKind::Url,
            StrField::Scheme => FieldKind::Scheme,
            StrField::Host => FieldKind::Host,
            StrField::Path => FieldKind::Path,
            StrField::ContentType => FieldKind::ContentType,
        };
        assert!(
            FIELDS.iter().any(|f| f.kind == kind && f.text.is_some()),
            "{field:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Property tests

/// One filter per field and operator form, for the generators to mix.
const CORPUS: &[&str] = &[
    "login",
    "\"stack trace\"",
    "host:example.com",
    "host:*.example.com",
    "host~/^api/i",
    "url:admin",
    "url:https://*",
    "scheme:https",
    "path:/admin",
    "path:/a*",
    "path~/users/",
    "type:json",
    "method:post",
    "method:get",
    "port:443",
    "port:>1024",
    "status:500",
    "status:4xx",
    "status:>=400",
    "size:>1mb",
    "req.size:0",
    "time:>2s",
    "req.header:authorization",
    "header:content-type=json",
    "res.header:set-cookie",
    "body:error",
    "req.body:id",
    "res.body~/user_id=\\d+/",
    "is:intercepted",
    "is:replay",
    "is:websocket",
    "is:error",
    "is:noise",
    "noise:static",
    "noise:any",
    "is:tls",
    "has:finding",
    "has:response",
    "has:body",
    "has:cookie",
    "tag:todo",
    "session:admin",
    "in:scope",
];

fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..24),
        "[ -~]{0,24}".prop_map(String::into_bytes),
        prop::sample::select(vec![
            "error",
            "user_id=42",
            "json",
            "Bearer x",
            "example.com"
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
    ]
}

fn arb_headers() -> impl Strategy<Value = Headers> {
    let name = prop_oneof![
        prop::sample::select(vec![
            "Host",
            "Authorization",
            "Content-Type",
            "Set-Cookie",
            "Cookie",
            "Content-Encoding",
            "Upgrade",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        proptest::collection::vec(any::<u8>(), 0..8),
    ];
    proptest::collection::vec((name, arb_bytes()), 0..6).prop_map(|pairs| {
        let mut h = Headers::new();
        for (n, v) in pairs {
            h.push(n, v);
        }
        h
    })
}

fn arb_body() -> impl Strategy<Value = Option<Body>> {
    proptest::option::of(
        (arb_bytes(), proptest::option::of(0u64..10_000_000)).prop_map(|(bytes, observed)| {
            let mut b = Body::complete_bytes(bytes);
            b.observed_len = observed.or(b.observed_len);
            b
        }),
    )
}

fn arb_flow() -> impl Strategy<Value = Flow> {
    let line = proptest::option::of(
        (
            prop::sample::select(vec!["GET", "POST", "post", "CONNECT"]),
            prop_oneof![
                "[ -~]{0,30}".prop_map(String::into_bytes),
                proptest::collection::vec(any::<u8>(), 0..12),
                prop::sample::select(vec![
                    "/admin/users?id=7",
                    "http://api.example.com:8080/a?b#c",
                    "example.com:443",
                    "*",
                ])
                .prop_map(|s| s.as_bytes().to_vec()),
            ],
        )
            .prop_map(|(m, t)| RequestLine {
                method: m.into(),
                target: WireBytes::from(t),
                version: HttpVersion::Http11,
            }),
    );
    let dest = proptest::option::of((any::<bool>(), "[ -~]{0,12}", any::<u16>()).prop_map(
        |(tls, host, port)| Destination {
            scheme: if tls { Scheme::Https } else { Scheme::Http },
            host,
            port,
        },
    ));
    let res = proptest::option::of(
        (
            proptest::option::of(0u16..1000),
            arb_headers(),
            arb_body(),
            proptest::option::of(-5_000_000i64..5_000_000),
        )
            .prop_map(|(status, headers, body, done)| {
                let mut r = response(status.unwrap_or(0), &[]);
                if status.is_none() {
                    r.line = None;
                }
                r.headers = headers;
                r.body = body;
                r.timing.body_done = done.map(|us| T0 + time::Duration::microseconds(us));
                r
            }),
    );
    (
        line,
        arb_headers(),
        arb_body(),
        dest,
        res,
        prop::sample::select(Origin::ALL.to_vec()),
        prop::sample::select(FlowState::ALL.to_vec()),
        (
            proptest::option::of("[a-z]{0,5}"),
            proptest::collection::btree_set("[a-z]{0,5}", 0..3),
        ),
    )
        .prop_map(
            |(line, headers, body, destination, response, origin, state, (session, tags))| {
                let mut req = request("GET", "/", &[]);
                req.line = line;
                req.headers = headers;
                req.body = body;
                let mut f = flow();
                f.request = req;
                f.destination = destination;
                f.response = response;
                f.origin = origin;
                f.state = state;
                f.annotations = Annotations {
                    tags,
                    note: None,
                    session,
                    ..Annotations::default()
                };
                f
            },
        )
}

fn arb_filter_text() -> impl Strategy<Value = String> {
    let leaf = prop::sample::select(CORPUS.to_vec()).prop_map(str::to_owned);
    leaf.prop_recursive(4, 24, 3, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a}) ({b})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a}) or ({b})")),
            inner.clone().prop_map(|a| format!("not ({a})")),
            inner.prop_map(|a| format!("-({a})")),
        ]
    })
}

fn matcher(text: &str) -> Matcher {
    match parse(text) {
        Ok(f) => Matcher::new(&f),
        Err(e) => panic!("{text:?}: {e}"),
    }
}

#[test]
fn corpus_parses() {
    for q in CORPUS {
        assert!(parse(q).is_ok(), "{q}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn double_negation_is_identity(f in arb_flow(), q in arb_filter_text()) {
        let plain = matcher(&q);
        let twice = matcher(&format!("not (not ({q}))"));
        prop_assert_eq!(plain.matches_default(&f), twice.matches_default(&f));
        let neg = matcher(&format!("not ({q})"));
        prop_assert_eq!(plain.matches_default(&f), !neg.matches_default(&f));
    }

    #[test]
    fn evaluation_never_panics_on_generated_flows(f in arb_flow()) {
        for q in CORPUS {
            let _ = matcher(q).matches_default(&f);
        }
    }

    #[test]
    fn and_or_follow_their_operands(
        f in arb_flow(),
        a in prop::sample::select(CORPUS.to_vec()),
        b in prop::sample::select(CORPUS.to_vec()),
    ) {
        let (ma, mb) = (matcher(a).matches_default(&f), matcher(b).matches_default(&f));
        prop_assert_eq!(matcher(&format!("({a}) and ({b})")).matches_default(&f), ma && mb);
        prop_assert_eq!(matcher(&format!("({a}) or ({b})")).matches_default(&f), ma || mb);
    }

    #[test]
    fn no_alloc_text_matching_agrees_with_the_field_table(
        pattern in "[a-cA-C./]{0,6}",
        value in "[a-cA-C./]{0,10}",
        ignore_case: bool,
    ) {
        for matching in [TextMatch::Whole, TextMatch::Contains, TextMatch::Subdomain, TextMatch::PathPrefix] {
            let lowered = if ignore_case { pattern.to_ascii_lowercase() } else { pattern.clone() };
            prop_assert_eq!(
                plain_matches(matching, &lowered, &value, ignore_case),
                matching.plain_matches(&pattern, &value, ignore_case),
                "{:?} {:?} {:?} {}", matching, pattern, value, ignore_case
            );
        }
    }

    #[test]
    fn contains_fold_agrees_with_lowercasing(
        hay in proptest::collection::vec(any::<u8>(), 0..40),
        needle in "[a-c]{0,3}",
    ) {
        let want = needle.is_empty()
            || hay.to_ascii_lowercase().windows(needle.len()).any(|w| w == needle.as_bytes());
        prop_assert_eq!(contains_fold(&hay, needle.as_bytes()), want);
    }
}

// ---- bn-2476: the answer from the request head ---------------------------------

/// Terms the head decides, and terms it does not (they read the context,
/// the body, the state, the tags or the connection).
const HEAD_TERMS: &[&str] = &[
    "host:app.test",
    "host:*.test",
    "host:nope.test",
    "host~/^x/",
    "method:get",
    "method:post",
    "path:/a",
    "path:/a*",
    "url:*x*",
    "scheme:https",
    "port:443",
    "port:>1000",
    "header:x-a",
    "req.header:x-a=1",
    "res.header:x-a",
    "type:json",
];
const OTHER_TERMS: &[&str] = &[
    "in:scope",
    "is:noise",
    "noise:static",
    "body:x",
    "req.body:x",
    "word",
    "tag:t",
    "is:tls",
    "is:intercepted",
    "is:error",
    "has:body",
    "has:finding",
    "has:response",
    "has:cookie",
    "size:>0",
    "state:live",
    "status:200",
    "session:s",
    "shape:s1-00000000000000000000000000000000",
];

fn filter_text() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        3 => proptest::sample::select(HEAD_TERMS).prop_map(str::to_owned),
        2 => proptest::sample::select(OTHER_TERMS).prop_map(str::to_owned),
    ];
    leaf.prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} {b})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} or {b})")),
            inner.prop_map(|a| format!("(not {a})")),
        ]
    })
}

/// A request in hand: method, target, headers, and the destination.
fn head() -> impl Strategy<Value = (Request, Option<Destination>)> {
    let target = proptest::sample::select(vec![
        "/a",
        "/a/b?x=1",
        "/xyz",
        "http://App.test/a",
        "https://x.test:8443/ax",
        "*",
    ]);
    let host = proptest::sample::select(vec![None, Some("app.test"), Some("x.test:8443")]);
    let xa = proptest::sample::select(vec![None, Some("1"), Some("0")]);
    let destination = proptest::sample::select(vec![
        None,
        Some((Scheme::Https, "app.test", 443)),
        Some((Scheme::Http, "x.test", 8080)),
    ]);
    (
        proptest::sample::select(vec!["GET", "POST"]),
        target,
        host,
        xa,
        destination,
    )
        .prop_map(|(method, target, host, xa, destination)| {
            let mut headers: Vec<(&str, &[u8])> = Vec::new();
            if let Some(h) = host {
                headers.push(("Host", h.as_bytes()));
            }
            if let Some(v) = xa {
                headers.push(("X-A", v.as_bytes()));
            }
            let request = request(method, target, &headers);
            let destination = destination.map(|(scheme, host, port)| Destination {
                scheme,
                host: host.to_owned(),
                port,
            });
            (request, destination)
        })
}

/// Everything else a flow and a context can say, chosen freely.
#[derive(Debug, Clone)]
struct Rest {
    state: FlowState,
    origin: Origin,
    tags: Vec<String>,
    body: Option<Vec<u8>>,
    tls: bool,
    error: Option<String>,
    in_scope: bool,
    noise: crate::noise::NoiseClass,
    finding: bool,
    session: Option<String>,
}

fn rest() -> impl Strategy<Value = Rest> {
    (
        proptest::sample::select(vec![
            FlowState::Live,
            FlowState::Intercepted,
            FlowState::Error,
        ]),
        proptest::sample::select(vec![Origin::Proxy, Origin::Replay]),
        proptest::collection::vec(proptest::sample::select(vec!["t", "u"]), 0..2),
        proptest::option::of(proptest::sample::select(vec![
            b"x".to_vec(),
            b"word".to_vec(),
            b"".to_vec(),
        ])),
        any::<(bool, bool, bool, bool)>(),
        proptest::sample::select(vec![
            crate::noise::NoiseClass::None,
            crate::noise::NoiseClass::Static,
        ]),
        proptest::option::of(proptest::sample::select(vec!["s", "other"])),
    )
        .prop_map(
            |(state, origin, tags, body, (tls, error, in_scope, finding), noise, session)| Rest {
                state,
                origin,
                tags: tags.into_iter().map(str::to_owned).collect(),
                body,
                tls,
                error: error.then(|| "refused (x)".to_owned()),
                in_scope,
                noise,
                finding,
                session: session.map(str::to_owned),
            },
        )
}

struct RestCtx<'r>(&'r Rest);

impl FlowContext for RestCtx<'_> {
    fn in_scope(&self, _: &Flow) -> bool {
        self.0.in_scope
    }
    fn session<'a>(&'a self, _: &'a Flow) -> Option<&'a str> {
        self.0.session.as_deref()
    }
    fn has_finding(&self, _: &Flow) -> bool {
        self.0.finding
    }
    fn noise(&self, _: &Flow) -> crate::noise::NoiseClass {
        self.0.noise
    }
}

/// The flow with `request` and `destination`, no response, and `rest`.
fn flow_of(request: &Request, destination: Option<&Destination>, rest: &Rest) -> Flow {
    let mut request = request.clone();
    request.body = rest.body.clone().map(Body::complete_bytes);
    let mut f = flow();
    f.state = rest.state;
    f.origin = rest.origin;
    f.destination = destination.cloned();
    f.request = request;
    f.response = None;
    f.error.clone_from(&rest.error);
    f.annotations.tags = rest.tags.iter().cloned().collect();
    if rest.tls {
        f.connection.client_tls = Some(crate::flow::TlsFacts {
            version: "TLSv1_3".to_owned(),
            cipher: "x".to_owned(),
            sni: None,
            alpn: None,
        });
    }
    f
}

fn head_answer(filter: &str, request: &Request, destination: Option<&Destination>) -> Option<bool> {
    matcher(filter).on_request_head(&mut Scratch::new(), request, destination)
}

#[test]
fn the_head_decides_head_terms_and_leaves_the_rest_unknown() {
    let req = request("GET", "/a", &[("Host", b"app.test")]);
    let dest = Destination {
        scheme: Scheme::Https,
        host: "app.test".to_owned(),
        port: 443,
    };
    let at = |f: &str| head_answer(f, &req, Some(&dest));
    assert_eq!(at(""), Some(true), "an empty filter matches");
    assert_eq!(at("host:nope.test"), Some(false));
    assert_eq!(at("host:app.test method:get path:/a port:443"), Some(true));
    assert_eq!(at("method:post"), Some(false));
    assert_eq!(at("type:json"), Some(false), "no response: no type");
    assert_eq!(at("res.header:x-a"), Some(false), "no response: no header");
    assert_eq!(at("in:scope"), None);
    assert_eq!(at("body:x"), None);
    assert_eq!(at("host:nope.test body:x"), Some(false), "and: one false");
    assert_eq!(at("host:nope.test or in:scope"), None, "or: one unknown");
    assert_eq!(at("host:app.test or in:scope"), Some(true), "or: one true");
    assert_eq!(at("not (host:nope.test body:x)"), Some(true));
    assert_eq!(at("not in:scope"), None);
    assert_eq!(at("tag:t"), None, "tags are not the head's");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// bn-2476: a definite answer from the head is the full evaluation's
    /// answer on every flow with that head and no response, whatever the
    /// rest of the flow and the context say.
    #[test]
    fn the_head_answer_is_the_full_answer(
        filter in filter_text(),
        (req, dest) in head(),
        rests in proptest::collection::vec(rest(), 4),
    ) {
        let m = matcher(&filter);
        let answer = m.on_request_head(&mut Scratch::new(), &req, dest.as_ref());
        for rest in &rests {
            let f = flow_of(&req, dest.as_ref(), rest);
            let full = m.matches(&f, &RestCtx(rest));
            if let Some(answer) = answer {
                prop_assert_eq!(answer, full, "{} on {:?} / {:?}", filter, req.line, rest);
            }
        }
        // A filter of head terms only is always decided.
        if !OTHER_TERMS.iter().any(|t| filter.contains(t)) {
            prop_assert!(answer.is_some(), "{}", filter);
        }
    }
}

/// bn-sqkk7: an absolute URL with nothing after the host has the path the
/// origin is sent.
#[test]
fn an_absolute_target_without_a_path_has_the_path_that_is_sent() {
    let on = |method: &str, target: &str, filter: &str| {
        let mut f = flow();
        f.request.line = Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
        });
        run(filter, &f)
    };
    for target in ["http://h", "https://h?x"] {
        for filter in ["path:/", "path:/*", "path~/^\\/$/"] {
            assert!(on("GET", target, filter), "{target} {filter}");
        }
    }
    assert!(on("OPTIONS", "http://h", "path~/^\\*$/"));
    assert!(!on("OPTIONS", "http://h", "path:/"));
    assert!(on("OPTIONS", "http://h?x", "path:/*"));
}
