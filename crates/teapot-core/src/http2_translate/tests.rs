use proptest::prelude::*;

use crate::codec::event::Event;
use crate::codec::limits::Limits;
use crate::codec::reader::{MessageReader, Step};
use crate::codec::serialize::{BodyWriter, OutFraming, Persistence};
use crate::flow::Timing;

use super::*;

fn decode(mut bytes: &[u8]) -> (Request, Vec<u8>, Headers) {
    let mut reader = MessageReader::requests(Limits::default());
    let mut head = None;
    let mut data = Vec::new();
    loop {
        let Step::Event {
            event, consumed, ..
        } = reader.feed(bytes)
        else {
            panic!("incomplete HTTP/1 test message");
        };
        bytes = &bytes[consumed..];
        match event {
            Event::Head(value) => {
                head = Some(value.into_request(Timing::starting(time::OffsetDateTime::UNIX_EPOCH)));
            }
            Event::BodyChunk(chunk) => data.extend(chunk),
            Event::Framing(_) => {}
            Event::End(end) => {
                assert_eq!(bytes, b"");
                return (
                    head.expect("request head"),
                    data,
                    end.trailers.expect("chunked trailers").headers,
                );
            }
            event => panic!("unexpected event {event:?}"),
        }
    }
}

const FORWARDING: Forwarding = Forwarding {
    next_hop: NextHop::Origin,
    persistence: Persistence::KeepAlive,
    framing: OutFraming::Chunked,
};

fn chunked_body(out: &mut Vec<u8>, body: &[u8], piece: usize, trailers: &Headers) {
    let mut writer = BodyWriter::new(OutFraming::Chunked);
    for data in body.chunks(piece) {
        writer.write(data, out).expect("chunk");
    }
    writer.finish(Some(trailers), out).expect("terminal chunk");
}

proptest! {
    #[test]
    fn http1_h2_http1_keeps_control_fields_order_and_body(
        method in prop_oneof![Just("PUT"), Just("POST"), Just("PATCH")],
        path in "/[a-z0-9/?&=%]{0,36}",
        values in prop::collection::vec(prop::collection::vec(prop_oneof![0x21_u8..=0x7e, 0x80_u8..=0xff], 0..20), 1..10),
        body in prop::collection::vec(any::<u8>(), 0..4096),
        trailer in prop::collection::vec(0x80_u8..=0xff, 0..25),
        piece in 1_usize..1536,
    ) {
        let mut incoming = format!("{method} {path} HTTP/1.1\r\nHost: example.test:8443\r\nConnection: x-remove\r\nTransfer-Encoding: chunked\r\n").into_bytes();
        let mut expected = Headers::new();
        for value in values {
            incoming.extend_from_slice(b"X-Repeat: ");
            incoming.extend_from_slice(&value);
            incoming.extend_from_slice(b"\r\nX-Remove: removed\r\n");
            expected.push("x-repeat", value);
        }
        incoming.extend_from_slice(b"\r\n");
        let mut trailers = Headers::new();
        trailers.push("x-end", trailer);
        chunked_body(&mut incoming, &body, piece, &trailers);

        let (h1, data, parsed_trailers) = decode(&incoming);
        let fields = prepare_request(&h1, FORWARDING).expect("HTTP/2 request fields");
        prop_assert_eq!(fields.method.as_str(), method);
        prop_assert_eq!(fields.path.as_str(), path.as_str());
        prop_assert_eq!(fields.authority.as_str(), "example.test:8443");
        prop_assert_eq!(&fields.regular, &expected);

        let h2_trailers = http1_trailers(&h1.headers, &parsed_trailers).expect("HTTP/2 trailers");
        let (line, headers) = request_to_http1(fields.method.as_bytes(), fields.path.as_bytes(), fields.authority.as_bytes(), &fields.regular).expect("translated HTTP/1 request");
        let message = Message { start: Start::Request(&line), headers: &headers, anomalies: &[] };
        let mut outgoing = Vec::new();
        write_head(&message, &FORWARDING, &mut outgoing).expect("translated HTTP/1 head");
        chunked_body(&mut outgoing, &data, 1024, &h2_trailers);

        let (h1_roundtrip, data, h1_trailers) = decode(&outgoing);
        let line = h1_roundtrip.line.expect("round-trip request line");
        prop_assert_eq!(line.method.as_bytes(), method.as_bytes());
        prop_assert_eq!(line.target.as_bytes(), path.as_bytes());
        let mut headers = h1_roundtrip.headers;
        prop_assert_eq!(headers.get(b"host"), Some(b"example.test:8443".as_slice()));
        headers.remove_all(b"host");
        headers.remove_all(b"transfer-encoding");
        prop_assert_eq!(headers, expected);
        prop_assert_eq!(data, body);
        prop_assert_eq!(h1_trailers, trailers);
    }
}

#[test]
fn projects_absolute_target_and_joins_h2_cookie_crumbs_in_place() {
    let raw = b"OPTIONS https://example.test HTTP/1.1\r\nHost: example.test\r\nX-Before: yes\r\nCookie: a=b\r\nX-After: yes\r\nCookie: c=\xe9\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let (request, _, _) = decode(raw);
    let fields = prepare_request(&request, FORWARDING).expect("HTTP/2 fields for OPTIONS");
    assert_eq!(fields.path, "*");
    let (_, translated) = request_to_http1(b"OPTIONS", b"*", b"example.test", &fields.regular)
        .expect("HTTP/1 OPTIONS");
    assert_eq!(translated.get(b"cookie"), Some(b"a=b; c=\xe9".as_slice()));
    assert_eq!(translated.position(b"cookie"), Some(2));
    assert_eq!(translated.position(b"x-after"), Some(3));
}

fn line(target: &str) -> RequestLine {
    RequestLine {
        method: WireBytes::from("GET"),
        target: WireBytes::from(target),
        version: HttpVersion::Http11,
    }
}

fn hosts(values: &[&str]) -> Headers {
    let mut headers = Headers::default();
    for value in values {
        headers.push("Host", *value);
    }
    headers.push("X-Other", "1");
    headers
}

/// bn-wgw2: the `:authority` HTTP/2 sends is the authority the scan's
/// endpoint check compares: one function (`wire_authority`) gives both, for
/// every request shape, so they cannot disagree.
#[test]
fn the_h2_authority_is_the_one_the_endpoint_check_reads() {
    for values in [
        &["shop.example"][..],
        &["  Shop.Example:80\t"],
        &["[::1]:8080"],
        &["tenant.example.test"],
        &[],
        &["a.test", "b.test"],
        &["bad host"],
        &[""],
    ] {
        let headers = hosts(values);
        let l = line("/item?qty=1");
        let h2 = prepared_request(&l, &headers).map(|f| f.authority);
        assert_eq!(h2, wire_authority(&l, &headers), "{values:?}");
    }
    // bn-wgw2: URL text in an origin-form target names no authority: Host
    // is the authority, whatever the path or query says.
    for target in [
        "/fetch?url=https://other.test/x",
        "/a://b",
        "/?u=http://shop.test/",
    ] {
        let headers = hosts(&["shop.test"]);
        let l = line(target);
        assert_eq!(
            wire_authority(&l, &headers),
            Ok("shop.test".to_owned()),
            "{target}"
        );
        let fields = prepared_request(&l, &headers).expect(target);
        assert_eq!(fields.authority, "shop.test", "{target}");
        assert_eq!(fields.path, target);
    }
    // Trimmed, and the value HTTP/2 puts on the wire.
    let fields = prepared_request(&line("/"), &hosts(&["  Shop.Example:80\t"])).expect("fields");
    assert_eq!(fields.authority, "Shop.Example:80");
    // No Host header: HTTP/2 needs one; an absolute-form target supplies it
    // to the comparison.
    assert!(prepared_request(&line("/"), &hosts(&[])).is_err());
    assert_eq!(
        wire_authority(&line("http://Shop.example/x"), &hosts(&[])),
        Ok("Shop.example".to_owned())
    );
    // A Host that names another authority than the target refuses.
    assert!(wire_authority(&line("http://shop.example/x"), &hosts(&["tenant.test"])).is_err());
    assert_eq!(
        wire_authority(&line("http://shop.example/x"), &hosts(&["SHOP.example:80"])),
        Ok("SHOP.example:80".to_owned())
    );
    assert!(
        wire_authority(
            &line("https://shop.example/x"),
            &hosts(&["shop.example:80"])
        )
        .is_err()
    );
}

/// bn-wgw2: case, the default port and an address's spelling are not
/// another authority; another name, port or scheme default is.
#[test]
fn authorities_are_one_up_to_case_and_the_default_port() {
    use crate::flow::Scheme::{Http, Https};
    let same = |a: &str, b: &str, scheme| same_authority(a.as_bytes(), b.as_bytes(), scheme);
    assert!(same("shop.example", "SHOP.Example:80", Http));
    assert!(same("shop.example:443", "shop.example", Https));
    assert!(same("[::1]:80", "[0:0:0:0:0:0:0:1]", Http));
    assert!(!same("shop.example", "shop.example:443", Http));
    assert!(!same("shop.example", "tenant.example", Http));
    assert!(!same("shop.example", "shop.example.evil", Http));
    assert!(!same("shop.example:8080", "shop.example", Http));
    // Neither a plain authority: the same bytes up to case.
    assert!(same("a b", "A B", Http));
    assert!(!same("a b", "shop.example", Http));
}

/// bn-347dj (review cr-1ag8l5): the one rule for a request's trailers.
#[test]
fn a_trailer_a_rule_for_the_head_could_be_about_is_refused() {
    let fields = |list: &[(&str, &str)]| -> Headers {
        list.iter().map(|(n, v)| (*n, v.as_bytes())).collect()
    };
    let received = fields(&[("Host", "a.test"), ("Connection", "X-Hop, cookie")]);
    let sent = fields(&[("Host", "a.test"), ("X-Set", "by a session or an edit")]);
    let session = ["x-tenant".to_owned()];
    let judged = |name: &str| {
        let trailers = fields(&[("X-Sum", "1"), (name, "v")]);
        request_trailers(&[&received, &sent], &trailers, &session)
    };
    for name in [
        "Content-Length",
        "transfer-encoding",
        "Host",
        "Connection",
        "Trailer",
        "TE",
        "Upgrade",
        // Named by `Connection` too, but never merely left out.
        "Cookie",
        "AUTHORIZATION",
        "Proxy-Authorization",
        "User-Agent",
        "Sec-CH-UA",
        "sec-ch-ua-platform",
        "X-Tenant",
        "x-set",
    ] {
        assert!(judged(name).is_err(), "{name}");
    }
    assert_eq!(judged("X-Hop"), Ok(fields(&[("X-Sum", "1")])));
    let both = fields(&[("X-Sum", "1"), ("X-Sum", "v")]);
    assert_eq!(judged("X-Sum"), Ok(both));
}
