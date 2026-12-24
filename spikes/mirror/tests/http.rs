//! HTTP over mirrored connections: teapot's own HTTP/2, and HTTP/1.1, over TLS
//! 1.3 and 1.2, against the servers of another implementation.

mod common;

use std::io::{Read, Write};

use asupersync::bytes::Bytes;
use asupersync::http::h2::Header;
use common::{NAME, Stream, browsers, connect, http_server, pki};
use rustls::ProtocolVersion;
use teapot_engine::h2::driver::{Event, Limits};

const BODY: usize = 100_000;

fn over_http2(stream: Stream) -> Vec<u8> {
    let headers = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", NAME),
        (":path", "/"),
        ("content-length", "100000"),
    ];
    common::block_on(async move {
        let mut driver = common::driver(stream, Limits::default());
        let headers = headers.map(|(name, value)| Header::new(name, value));
        let id = driver
            .open_stream(headers.into(), false)
            .await
            .expect("stream");
        let mut left = BODY;
        while left > 0 {
            let size = left.min(16_000);
            left -= size;
            let chunk = Bytes::from(vec![b'x'; size]);
            driver.send_data(id, chunk, left == 0).await.expect("body");
        }
        let mut reply = Vec::new();
        loop {
            match driver.next_event().await.expect("event") {
                Some(Event::BodyChunk { bytes, .. }) => reply.extend_from_slice(&bytes),
                Some(Event::End { stream_id, .. }) if stream_id == id => return reply,
                Some(_) => {}
                None => panic!("the connection ended early"),
            }
        }
    })
}

fn over_http1(mut stream: Stream) -> Vec<u8> {
    let head = format!(
        "POST / HTTP/1.1\r\nHost: {NAME}\r\nContent-Length: {BODY}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).expect("head");
    stream.write_all(&vec![b'x'; BODY]).expect("body");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("reply");
    let end = reply.windows(4).position(|four| four == b"\r\n\r\n");
    reply.split_off(end.expect("end of the head") + 4)
}

#[test]
fn both_protocols_work_over_both_versions() {
    let pki = pki(NAME);
    let mut tried = 0;
    for (version, name) in [
        (ProtocolVersion::TLSv1_3, "TLSv1.3"),
        (ProtocolVersion::TLSv1_2, "TLSv1.2"),
    ] {
        for protocol in ["h2", "http/1.1"] {
            let server = http_server(&pki, name, protocol);
            for (label, template) in browsers() {
                // Chrome offers only HTTP/1.1 for a WebSocket.
                if protocol == "h2" && label.starts_with("Chrome") && label.ends_with("wss") {
                    continue;
                }
                let (stream, _) = connect(Some(&template), server.port, &pki.root)
                    .unwrap_or_else(|e| panic!("{label} {name} {protocol}: {e}"));
                assert_eq!(stream.conn.protocol_version(), Some(version));
                assert_eq!(stream.conn.alpn_protocol(), Some(protocol.as_bytes()));
                let (reply, wanted) = match protocol {
                    "h2" => (over_http2(stream), "2.0 POST 100000\n"),
                    _ => (over_http1(stream), "1.1 POST 100000\n"),
                };
                assert!(
                    reply.starts_with(wanted.as_bytes()),
                    "{label} {name} {protocol}"
                );
                assert_eq!(reply.len(), wanted.len() + 300_000);
                tried += 1;
            }
        }
    }
    assert!(tried >= 30, "{tried}");
}
