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
