//! Native bidirectional HTTP translation through intercepted TLS.

use std::sync::atomic::Ordering;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::{sleep, timeout};
use teapot_core::codec::event::Event as CodecEvent;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::flow::{Completeness, Flow, FlowState};
use teapot_engine::h2::driver::{Event, StreamEnd};
use teapot_engine::tls::intercept::HTTP_1_1;

use super::h2_client::{Client, HOST, capture_store, h2, headers, run, run_with_versions, stored};

async fn read_head(client: &mut Client) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        client
            .read_exact(&mut byte)
            .await
            .expect("HTTP/1 response line or header");
        head.extend(byte);
    }
    head
}

#[test]
fn http1_to_h2_relays_continue_chunked_upload_and_grpc_trailers() {
    let (_dir, _lock, project, store) = capture_store();
    let origin = run_with_versions(
        true,
        Some(store.handle()),
        true,
        true,
        |mut client, _, origin| async move {
            assert_eq!(client.alpn_protocol(), Some(HTTP_1_1));
            client.write_all(format!(
            "PUT /rpc?arg=1 HTTP/1.1\r\nHost: {HOST}\r\nConnection: close, x-drop, te\r\nX-Drop: private\r\nTE: trailers\r\nExpect: 100-continue\r\nContent-Type: application/grpc\r\nTransfer-Encoding: chunked\r\nTrailer: x-client-trailer, x-drop\r\n\r\n"
        ).as_bytes()).await.expect("HTTP/1 request head");
            assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 103 "));
            assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 100 "));
            assert_eq!(origin.h2_body_octets.load(Ordering::Acquire), 0);
            client
                .write_all(b"5\r\n\x00\x00\x00\x00\x07\r\n")
                .await
                .expect("first chunk");
            let cx = Cx::current().expect("lab context");
            timeout(cx.now(), Duration::from_secs(5), async {
                while origin.h2_body_octets.load(Ordering::Acquire) < 5 {
                    sleep(cx.now(), Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("first chunk reached the origin during upload");
            client
                .write_all(
                    b"7\r\nHELLO!\x00\r\n0\r\nX-Client-Trailer: \xe9\r\nX-Drop: private\r\n\r\n",
                )
                .await
                .expect("HTTP/1 request body and trailers");
            let head = read_head(&mut client).await;
            assert!(head.starts_with(b"HTTP/1.1 200 "));
            assert!(
                head.windows(b"x-opaque: \xe9\r\n".len())
                    .any(|w| w == b"x-opaque: \xe9\r\n")
            );
            let mut body = Vec::new();
            client
                .read_to_end(&mut body)
                .await
                .expect("chunked response");
            assert_eq!(body, b"7\r\n\x00\x00\x00\x00\x02OK\r\n0\r\nx-upload-size: 12\r\nx-opaque-trailer: \xe9\r\ngrpc-status: 0\r\n\r\n");
        },
    );
    assert_eq!(
        *origin.requests.lock().expect("requests"),
        [b"/rpc?arg=1".to_vec()]
    );
    assert_eq!(
        *origin.uploads.lock().expect("uploads"),
        [b"\x00\x00\x00\x00\x07HELLO!\x00".to_vec()]
    );
    let wire_head = origin.h2_fields.lock().expect("request head");
    assert_eq!(wire_head.get(b":authority"), Some(HOST.as_bytes()));
    assert_eq!(wire_head.get(b"te"), Some(b"trailers".as_slice()));
    for name in [
        b"connection".as_slice(),
        b"transfer-encoding",
        b"x-drop",
        b"host",
    ] {
        assert!(!wire_head.contains(name), "{wire_head:?}");
    }
    drop(wire_head);
    let wire_trailers = origin.h2_trailers.lock().expect("request trailers").clone();
    assert_eq!(wire_trailers.len(), 1);
    assert_eq!(
        wire_trailers.get(b"x-client-trailer"),
        Some(b"\xe9".as_slice())
    );
    store.shutdown().expect("commit capture");
    let [flow]: [Flow; 1] = stored(&project, false).try_into().expect("one flow");
    assert_eq!(flow.state, FlowState::Complete);
    let sent = flow.request_sent.expect("sent HTTP/2 request");
    assert_eq!(
        sent.line.expect("request line").version.as_bytes(),
        b"HTTP/2"
    );
    assert_eq!(sent.trailers.as_ref(), Some(&wire_trailers));
    assert_eq!(
        flow.response
            .as_ref()
            .and_then(|response| response.trailers.as_ref())
            .and_then(|trailers| trailers.get(b"proxy-authentication-info")),
        Some(b"hop-local".as_slice())
    );
    for response in [flow.response, flow.response_sent] {
        assert_eq!(
            response
                .expect("saved response")
                .trailers
                .expect("saved trailers")
                .get(b"grpc-status"),
            Some(b"0".as_slice())
        );
    }
}

#[test]
fn http2_to_http1_relays_continue_and_promotes_no_connection_fields() {
    let origin = run(true, None, |client, _, _| async move {
        let mut client = h2(client);
        client.handshake().await.expect("client SETTINGS");
        let mut fields = headers("PUT", "/upload-continue");
        fields.push(Header::new("expect", "100-continue"));
        let id = client
            .open_stream(fields, false)
            .await
            .expect("HTTP/2 request");
        loop {
            if let Event::Head {
                stream_id,
                informational,
                headers,
                ..
            } = client
                .next_event()
                .await
                .expect("event")
                .expect("connection")
            {
                assert_eq!(stream_id, id);
                assert!(informational, "{headers:?}");
                assert!(
                    headers
                        .iter()
                        .any(|h| h.name == ":status" && h.value == "100")
                );
                break;
            }
        }
        client
            .send_data(id, Bytes::from_static(b"HELLO"), false)
            .await
            .expect("request body");
        client
            .send_trailers(id, vec![Header::new("x-finish", "sent")])
            .await
            .expect("request trailers");
        let mut body = Vec::new();
        let mut trailers = None;
        while let Some(event) = client.next_event().await.expect("response") {
            match event {
                Event::BodyChunk { bytes, .. } => body.extend_from_slice(&bytes),
                Event::Trailers { headers, .. } => trailers = Some(headers),
                Event::End { outcome, .. } => {
                    assert_eq!(outcome, StreamEnd::Complete);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(body, b"OK");
        let fields = trailers.expect("HTTP/2 response trailers");
        assert_eq!(fields.len(), 1, "{fields:?}");
        assert_eq!(fields[0].name, "grpc-status");
        assert_eq!(fields[0].value, "0");
    });
    let uploads = origin.uploads.lock().expect("uploads");
    assert_eq!(
        uploads.as_slice(),
        &[b"5\r\nHELLO\r\n0\r\nx-finish: sent\r\n\r\n".to_vec()]
    );
}

#[test]
fn http1_to_h2_keeps_buffered_request_trailers() {
    let origin = run_with_versions(true, None, true, true, |mut client, _, _| async move {
        client.write_all(format!(
            "PUT /buffered HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\nX-Client-Trailer: yes\r\n\r\n"
        ).as_bytes()).await.expect("buffered upload");
        assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 200 "));
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.expect("response");
        assert!(wire.ends_with(b"grpc-status: 0\r\n\r\n"));
    });
    assert_eq!(*origin.uploads.lock().expect("uploads"), [b"OK".to_vec()]);
    assert_eq!(
        origin
            .h2_trailers
            .lock()
            .expect("trailers")
            .get(b"x-client-trailer"),
        Some(b"yes".as_slice())
    );
}

#[test]
fn http1_to_h2_keeps_head_metadata_and_bodyless_status() {
    for (method, path, status, length) in
        [("HEAD", "/head", 200, true), ("GET", "/empty", 204, false)]
    {
        run_with_versions(true, None, true, true, move |mut client, _, _| async move {
            client
                .write_all(
                    format!(
                        "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("bodyless exchange");
            let response = read_head(&mut client).await;
            assert!(response.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
            assert_eq!(
                response
                    .windows(b"Content-Length: 42\r\n".len())
                    .any(|window| window.eq_ignore_ascii_case(b"Content-Length: 42\r\n")),
                length
            );
            let mut body = Vec::new();
            client
                .read_to_end(&mut body)
                .await
                .expect("HTTP/1 response end");
            assert_eq!(body.as_slice(), b"");
        });
    }
}

#[test]
fn http1_client_falls_back_to_http1_origin() {
    let origin = run_with_versions(true, None, false, true, |mut client, _, _| async move {
        client
            .write_all(
                format!("GET /fallback HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .expect("HTTP/1 request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("HTTP/1 response");
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert!(response.ends_with(b"\r\n\r\nOK"));
    });
    let requests = origin.requests.lock().expect("requests");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(b"GET /fallback HTTP/1.1\r\n"));
    drop(requests);
}

fn response_ended(reader: &mut MessageReader, mut data: &[u8]) -> bool {
    loop {
        match reader.feed(data) {
            Step::Event {
                event: CodecEvent::End(_),
                ..
            } => return true,
            Step::Event { consumed, .. } => data = &data[consumed..],
            Step::NeedMore => return false,
            step => panic!("unexpected downstream framing step: {step:?}"),
        }
    }
}

fn check_http10_completion(case: &'static str, clean: bool, fixed: bool) -> Flow {
    let (_dir, _lock, project, store) = capture_store();
    run_with_versions(
        true,
        Some(store.handle()),
        true,
        true,
        move |mut client, _, origin| async move {
            client
                .write_all(
                    format!(
                        "GET /http10/{case} HTTP/1.0\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("HTTP/1.0 request");
            let cx = Cx::current().expect("lab context");
            timeout(cx.now(), Duration::from_secs(5), async {
                while !origin.h2_response_ready.load(Ordering::Acquire) {
                    sleep(cx.now(), Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("upstream sent without ending the stream");
            let mut reader = MessageReader::responses(b"GET", Limits::default());
            if fixed {
                let head = read_head(&mut client).await;
                assert!(head.starts_with(b"HTTP/1.1 200 "));
                assert!(!response_ended(&mut reader, &head));
                let mut prefix = [0; 5];
                client
                    .read_exact(&mut prefix)
                    .await
                    .expect("streamed prefix");
                assert_eq!(&prefix, b"abcde");
                assert!(!response_ended(&mut reader, &prefix));
            }
            // The over-limit reply must be decided while the upstream is still open.
            if case != "unknown-over-limit" {
                origin.h2_release_response.store(true, Ordering::Release);
            }
            let mut remainder = Vec::new();
            if let Err(error) = client.read_to_end(&mut remainder).await {
                // The relay can close TLS without close_notify. Decide HTTP
                // completeness from the observed framing in either case.
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof,
                    "{case}: {error}"
                );
            }
            origin.h2_release_response.store(true, Ordering::Release);
            if fixed {
                assert_eq!(
                    remainder.as_slice(),
                    if clean { b"f".as_slice() } else { b"" }
                );
                assert_eq!(response_ended(&mut reader, &remainder), clean);
                if !clean {
                    assert!(matches!(reader.close(), Some(CodecEvent::Interrupted(_))));
                }
            } else {
                let status = if clean { b"200" } else { b"502" };
                assert_eq!(remainder.get(9..12), Some(status.as_slice()), "{case}");
                assert!(response_ended(&mut reader, &remainder));
                if clean {
                    let body = if case == "zero-end" {
                        b"".as_slice()
                    } else {
                        b"abc"
                    };
                    let head_end = remainder
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .expect("complete downstream head");
                    assert_eq!(&remainder[head_end + 4..], body);
                }
            }
        },
    );
    store.shutdown().expect("commit capture");
    let [flow]: [Flow; 1] = stored(&project, false).try_into().expect("one flow");
    assert_eq!(
        flow.state,
        if clean {
            FlowState::Complete
        } else {
            FlowState::Interrupted
        }
    );
    flow
}

#[test]
fn http10_known_length_holds_the_last_octet_through_upstream_end() {
    let clean = check_http10_completion("fixed-end", true, true);
    let received = clean.response.expect("received response");
    let sent = clean.response_sent.expect("sent response");
    assert_eq!(
        received
            .trailers
            .expect("received trailers")
            .get(b"x-complete"),
        Some(b"yes".as_slice())
    );
    assert!(sent.trailers.is_none());
    assert_eq!(sent.body.expect("sent body").observed_len, Some(6));

    let cut = check_http10_completion("fixed-cut", false, true);
    let received = cut
        .response
        .expect("received response")
        .body
        .expect("received body");
    let sent = cut
        .response_sent
        .expect("sent response")
        .body
        .expect("sent body");
    assert_eq!(received.completeness, Completeness::Interrupted);
    assert_eq!(received.observed_len, Some(6));
    assert_eq!(sent.completeness, Completeness::Interrupted);
    assert_eq!(sent.observed_len, Some(5));
}

#[test]
fn http10_zero_and_unknown_lengths_wait_for_a_valid_end_within_the_buffer_limit() {
    for (end, cut) in [("zero-end", "zero-cut"), ("unknown-end", "unknown-cut")] {
        let clean = check_http10_completion(end, true, false);
        assert_eq!(
            clean
                .response
                .expect("received response")
                .trailers
                .expect("received trailers")
                .get(b"x-complete"),
            Some(b"yes".as_slice())
        );
        assert!(
            clean
                .response_sent
                .expect("sent response")
                .trailers
                .is_none()
        );

        let interrupted = check_http10_completion(cut, false, false);
        assert_eq!(
            interrupted.response_sent.expect("local reply").status(),
            Some(502)
        );
    }
    let oversized = check_http10_completion("unknown-over-limit", false, false);
    assert_eq!(
        oversized
            .response_sent
            .expect("buffer limit reply")
            .status(),
        Some(502)
    );
    assert_eq!(
        oversized
            .response
            .expect("received response")
            .body
            .expect("received body")
            .observed_len,
        Some(6)
    );
}

/// bn-347dj (review cr-1ag8l5): a credential in a trailer is refused on its way
/// from HTTP/1 to HTTP/2, streamed or held whole: the origin never gets the
/// request's end.
#[test]
fn http1_to_h2_refuses_a_credential_in_a_trailer() {
    for (field, body) in [
        ("Cookie: cf_clearance=old", "2\r\nOK\r\n"),
        ("Authorization: Bearer x", ""),
        ("User-Agent: cleared", "2\r\nOK\r\n"),
        ("Content-Length: 2", "2\r\nOK\r\n"),
    ] {
        let origin = run_with_versions(
            true,
            None,
            true,
            true,
            move |mut client, _, _| async move {
                client.write_all(format!(
                "PUT /refused HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{body}0\r\nX-Sum: 1\r\n{field}\r\n\r\n"
            ).as_bytes()).await.expect("upload");
                let mut answer = Vec::new();
                let _ = client.read_to_end(&mut answer).await;
                assert!(!answer.starts_with(b"HTTP/1.1 200 "), "{field}");
            },
        );
        assert!(
            origin.uploads.lock().expect("uploads").is_empty(),
            "{field}"
        );
        assert!(
            origin.h2_trailers.lock().expect("trailers").is_empty(),
            "{field}"
        );
    }
}

/// bn-347dj (review cr-1ag8l5): the same from an HTTP/2 client.
#[test]
fn http2_to_http1_refuses_a_credential_in_a_trailer() {
    for field in [
        "cookie",
        "authorization",
        "proxy-authorization",
        "user-agent",
    ] {
        let origin = run(true, None, move |client, _, _| async move {
            let mut client = h2(client);
            client.handshake().await.expect("client SETTINGS");
            let id = client
                .open_stream(headers("PUT", "/refused"), false)
                .await
                .expect("HTTP/2 request");
            client
                .send_data(id, Bytes::from_static(b"HELLO"), false)
                .await
                .expect("request body");
            let trailers = vec![Header::new("x-finish", "sent"), Header::new(field, "x")];
            client.send_trailers(id, trailers).await.expect("trailers");
            while let Ok(Some(event)) = client.next_event().await {
                match event {
                    Event::Head { headers, .. } => assert!(
                        !headers
                            .iter()
                            .any(|h| h.name == ":status" && h.value == "200"),
                        "{field}: {headers:?}"
                    ),
                    Event::End { .. } => break,
                    _ => {}
                }
            }
        });
        assert!(
            origin.uploads.lock().expect("uploads").is_empty(),
            "{field}"
        );
    }
}
