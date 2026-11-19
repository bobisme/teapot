//! Message reader: event order, pipelining, bytes past a message (pipelined
//! requests, CONNECT with TLS bytes, 101), refusals, interruptions, the
//! read-ahead bound, and the split-point property.

use proptest::prelude::*;

use super::*;
use crate::codec::body::End;
use crate::codec::chunked;
use crate::codec::head::StartLine;
use crate::flow::AnomalyKind as K;

/// What a run saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// Events, adjacent body chunks merged.
    events: Vec<Event>,
    /// Bytes handed back after the reader stopped: read-ahead, then
    /// leftover, then input never fed.
    rest: Vec<u8>,
    stopped: Option<Stop>,
}

/// Feeds `input` cut at `cuts`. When paused it resumes at once (responses
/// to `methods` in turn, then `GET`); at the end of input it closes.
fn drive(mut reader: MessageReader, input: &[u8], cuts: &[usize], methods: &[&[u8]]) -> Run {
    let limits = reader.limits;
    let bound = limits.max_head_bytes
        + limits.max_read_ahead
        + limits.max_head_bytes
        + chunked::MAX_CHUNK_SIZE_DIGITS
        + limits.max_chunk_extension_bytes
        + 3;
    let mut points: Vec<usize> = cuts.iter().map(|&c| c.min(input.len())).collect();
    points.extend([0, input.len()]);
    points.sort_unstable();
    points.dedup();
    let mut events: Vec<Event> = Vec::new();
    let mut methods = methods.iter().copied();
    let push = |events: &mut Vec<Event>, event: Event| {
        if let (Some(Event::BodyChunk(last)), Event::BodyChunk(more)) = (events.last_mut(), &event)
        {
            last.extend_from_slice(more);
        } else {
            events.push(event);
        }
    };
    for pair in points.windows(2) {
        let mut buf = &input[pair[0]..pair[1]];
        loop {
            let step = reader.feed(buf);
            assert!(
                reader.buffered_len() <= bound,
                "buffered {}",
                reader.buffered_len()
            );
            match step {
                Step::NeedMore => break,
                Step::Event {
                    event,
                    consumed,
                    leftover,
                } => {
                    assert_eq!(leftover, &buf[consumed..]);
                    if let Event::BodyChunk(data) = &event {
                        assert!(
                            !data.is_empty() && data.len() <= buf.len().max(limits.max_read_ahead)
                        );
                    }
                    push(&mut events, event);
                    buf = leftover;
                }
                Step::Paused { consumed, leftover } => {
                    assert_eq!(leftover, &buf[consumed..]);
                    let resumed = match reader.kind() {
                        MessageKind::Request => reader.resume(),
                        MessageKind::Response => {
                            reader.next_response(methods.next().unwrap_or(b"GET"))
                        }
                    };
                    assert!(resumed);
                    buf = leftover;
                }
                Step::Stopped { stop, leftover } => {
                    let mut rest = reader.take_read_ahead();
                    rest.extend_from_slice(leftover);
                    rest.extend_from_slice(&input[pair[1]..]);
                    return Run {
                        events,
                        rest,
                        stopped: Some(stop),
                    };
                }
            }
        }
    }
    loop {
        if let Some(event) = reader.close() {
            push(&mut events, event);
        } else if reader.is_paused() {
            let _ = match reader.kind() {
                MessageKind::Request => reader.resume(),
                MessageKind::Response => reader.next_response(methods.next().unwrap_or(b"GET")),
            };
        } else {
            break;
        }
    }
    let rest = reader.take_read_ahead();
    Run {
        events,
        rest,
        stopped: reader.stopped(),
    }
}

fn requests() -> MessageReader {
    MessageReader::requests(Limits::default())
}

/// A short description of each event, for readable assertions.
fn shape(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .map(|event| match event {
            Event::Head(head) => match &head.start {
                StartLine::Request { line, .. } => {
                    format!("head {}", line.target.as_bytes().escape_ascii())
                }
                StartLine::Response { line } => format!("head {}", line.status),
                StartLine::Unparsed => "head ?".to_owned(),
            },
            Event::HeadOverLimit(_) => "over limit".to_owned(),
            Event::Framing(framing) => match framing {
                Framing::Empty => "empty".to_owned(),
                Framing::FixedLength(n) => format!("length {n}"),
                Framing::Chunked => "chunked".to_owned(),
                Framing::UntilClose => "until close".to_owned(),
                Framing::Tunnel => "tunnel".to_owned(),
                Framing::Ambiguous(a) => format!("ambiguous {}", a.kind),
            },
            Event::BodyChunk(data) => format!("body {}", data.escape_ascii()),
            Event::End(end) => format!("end {}", end.body_len),
            Event::Malformed(m) => format!("malformed {}", m.anomaly.kind),
            Event::Interrupted(i) => format!("interrupted {i:?}"),
        })
        .collect()
}

/// Feeds the whole input once, without resuming; returns the events and the
/// last step's leftover.
fn feed_until_paused(reader: &mut MessageReader, input: &[u8]) -> (Vec<Event>, Vec<u8>) {
    let mut events = Vec::new();
    let mut buf = input;
    loop {
        match reader.feed(buf) {
            Step::Event {
                event, leftover, ..
            } => {
                events.push(event);
                buf = leftover;
            }
            Step::NeedMore => return (events, Vec::new()),
            Step::Paused { leftover, .. } | Step::Stopped { leftover, .. } => {
                return (events, leftover.to_vec());
            }
        }
    }
}

#[test]
fn pipelined_requests_are_read_in_order_one_at_a_time() {
    let input = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcPOST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nxy\r\n0\r\nT: 1\r\n\r\nGET /d HT";
    let mut reader = requests();
    let (events, leftover) = feed_until_paused(&mut reader, input);
    assert_eq!(shape(&events), ["head /a", "empty", "end 0"]);
    assert_eq!(leftover, b"");
    // Everything after the first request is held, untouched.
    assert_eq!(reader.read_ahead_len(), input.len() - 28);
    assert!(reader.is_paused());
    assert_eq!(
        reader.feed(b""),
        Step::Paused {
            consumed: 0,
            leftover: b""
        },
        "nothing until resumed"
    );

    let run = drive(requests(), input, &[], &[]);
    assert_eq!(
        shape(&run.events),
        [
            "head /a",
            "empty",
            "end 0",
            "head /b",
            "length 3",
            "body abc",
            "end 3",
            "head /c",
            "chunked",
            "body xy",
            "end 2",
            "interrupted Head { raw: [71, 69, 84, 32, 47, 100, 32, 72, 84] }",
        ]
    );
    let Some(Event::End(end)) = run.events.get(10) else {
        panic!("no end");
    };
    let trailers = end
        .trailers
        .as_ref()
        .map(|t| t.headers.get(b"t").map(<[u8]>::to_vec));
    assert_eq!(trailers, Some(Some(b"1".to_vec())));
    assert_eq!(run.stopped, Some(Stop::Interrupted));
}

#[test]
fn bytes_after_a_body_are_returned_in_the_same_buffer() {
    let mut reader = requests();
    let input = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nokNEXT";
    let mut buf = &input[..];
    let mut seen = Vec::new();
    while let Step::Event {
        event, leftover, ..
    } = reader.feed(buf)
    {
        seen.push(event);
        buf = leftover;
    }
    assert_eq!(shape(&seen), ["head /", "length 2", "body ok", "end 2"]);
    assert_eq!(reader.take_read_ahead(), b"NEXT");
}

/// The start of a TLS `ClientHello`, with CRLFs inside so that an HTTP
/// reader that kept going would misread it.
fn client_hello() -> Vec<u8> {
    let mut hello = vec![
        0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
    ];
    hello.extend((0u8..32).map(|i| i.wrapping_mul(37)));
    hello.extend_from_slice(b"\x20\r\n\r\nGET / HTTP/1.1\r\n\r\n\x00\x00\x0bexample.com");
    hello
}

#[test]
fn connect_followed_by_tls_bytes_hands_back_every_byte() {
    let connect = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    let hello = client_hello();
    for cut in [0, 10, connect.len(), connect.len() + 1, connect.len() + 20] {
        let mut input = connect.to_vec();
        input.extend_from_slice(&hello);
        let mut reader = requests();
        let (first, second) = input.split_at(cut);
        let (mut events, mut left) = feed_until_paused(&mut reader, first);
        if reader.is_paused() {
            // The response is not here yet: every later byte is held.
            let step = reader.feed(second);
            assert!(
                matches!(step, Step::Paused { leftover: [], .. }),
                "{step:?}"
            );
        } else {
            let (more, rest) = feed_until_paused(&mut reader, second);
            events.extend(more);
            left = rest;
        }
        assert_eq!(left, b"");
        assert_eq!(
            shape(&events),
            ["head example.com:443", "empty", "end 0"],
            "cut {cut}"
        );
        // The server said 200: the held bytes are the tunnel's first bytes.
        assert_eq!(reader.take_read_ahead(), hello, "cut {cut}");
    }

    // The response side: a 200 to CONNECT stops the reader, and the bytes
    // after it (the server's TLS bytes) come back untouched.
    let mut input = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
    input.extend_from_slice(&hello);
    let run = drive(
        MessageReader::responses(b"CONNECT", Limits::default()),
        &input,
        &[],
        &[],
    );
    assert_eq!(shape(&run.events), ["head 200", "tunnel", "end 0"]);
    assert_eq!((run.stopped, run.rest), (Some(Stop::Tunnel), hello));
}

#[test]
fn switching_protocols_stops_the_reader_with_the_new_protocol_bytes() {
    let mut input =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            .to_vec();
    let frame = b"\x81\x05hello";
    input.extend_from_slice(frame);
    let run = drive(
        MessageReader::responses(b"GET", Limits::default()),
        &input,
        &[40, 90],
        &[],
    );
    assert_eq!(shape(&run.events), ["head 101", "tunnel", "end 0"]);
    assert_eq!(
        (run.stopped, run.rest.as_slice()),
        (Some(Stop::Tunnel), &frame[..])
    );
}

#[test]
fn ambiguous_framing_yields_malformed_and_never_a_body() {
    let smuggles: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, identity\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: 6\r\nContent-Length: 5\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: +6\r\n\r\n",
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nX: a\r\n Transfer-Encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\rX: y\r\n\r\n",
        b"CONNECT h:443 HTTP/1.1\r\nContent-Length: 6\r\n\r\n",
    ];
    let body = b"0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n";
    for head in smuggles {
        let mut input = head.to_vec();
        input.extend_from_slice(body);
        for cuts in [&[][..], &[head.len()], &[5, head.len() + 3]] {
            let run = drive(requests(), &input, cuts, &[]);
            let shapes = shape(&run.events);
            assert_eq!(shapes.len(), 3, "{}: {shapes:?}", head.escape_ascii());
            assert!(shapes[1].starts_with("ambiguous"), "{shapes:?}");
            assert!(shapes[2].starts_with("malformed"), "{shapes:?}");
            assert!(
                !run.events
                    .iter()
                    .any(|e| matches!(e, Event::BodyChunk(_) | Event::End(_)))
            );
            assert_eq!(run.stopped, Some(Stop::Malformed));
            assert_eq!(
                run.rest, body,
                "the bytes after the head are handed back, unread"
            );
        }
    }
    // A response too.
    let input = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc";
    let run = drive(
        MessageReader::responses(b"GET", Limits::default()),
        input,
        &[],
        &[],
    );
    assert_eq!(
        shape(&run.events),
        [
            "head 200",
            "ambiguous conflicting_content_length",
            "malformed conflicting_content_length"
        ]
    );
    assert_eq!(run.rest, b"abc");
}

#[test]
fn the_framing_decision_s_anomalies_are_on_the_head() {
    let input = b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok";
    let run = drive(requests(), input, &[], &[]);
    let Some(Event::Head(head)) = run.events.first() else {
        panic!("no head");
    };
    let kinds: Vec<(K, Option<u64>)> = head.anomalies.iter().map(|a| (a.kind, a.offset)).collect();
    assert_eq!(kinds, [(K::RepeatedContentLength, Some(17))]);
    assert_eq!(shape(&run.events)[1..], ["length 2", "body ok", "end 2"]);
}

#[test]
fn a_body_cut_short_is_interrupted() {
    let fixed = drive(
        requests(),
        b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc",
        &[],
        &[],
    );
    assert_eq!(
        fixed.events.last(),
        Some(&Event::Interrupted(Box::new(Interrupted::Body {
            body_len: 3,
            wire_len: 3,
            expected: Some(10)
        })))
    );
    let chunked = drive(
        requests(),
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
        &[],
        &[],
    );
    assert_eq!(
        chunked.events.last(),
        Some(&Event::Interrupted(Box::new(Interrupted::Body {
            body_len: 3,
            wire_len: 8,
            expected: None
        })))
    );
    // Mid chunk-size line, and mid trailers.
    for input in [
        &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3"[..],
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nA: b\r\n",
    ] {
        let run = drive(requests(), input, &[], &[]);
        assert!(
            matches!(run.events.last(), Some(Event::Interrupted(_))),
            "{:?}",
            run.events
        );
        assert_eq!(run.stopped, Some(Stop::Interrupted));
    }
    let head = drive(requests(), b"GET / HTTP/1.1\r\nHo", &[], &[]);
    assert_eq!(
        head.events,
        [Event::Interrupted(Box::new(Interrupted::Head {
            raw: b"GET / HTTP/1.1\r\nHo".to_vec()
        }))]
    );
    // A close between messages is not an interruption.
    let clean = drive(requests(), b"", &[], &[]);
    assert_eq!(
        (clean.events, clean.stopped),
        (Vec::new(), Some(Stop::Closed))
    );
}

#[test]
fn an_until_close_body_ends_at_close() {
    let run = drive(
        MessageReader::responses(b"GET", Limits::default()),
        b"HTTP/1.0 200 OK\r\n\r\nall of it",
        &[22],
        &[],
    );
    assert_eq!(
        shape(&run.events),
        ["head 200", "until close", "body all of it", "end 9"]
    );
    assert_eq!(run.stopped, Some(Stop::Closed));
}

#[test]
fn interim_responses_are_followed_by_the_final_one_without_a_pause() {
    let input = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </s>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiHTTP/1.1 204 No Content\r\n\r\n";
    let mut reader = MessageReader::responses(b"POST", Limits::default());
    let (events, _) = feed_until_paused(&mut reader, input);
    assert_eq!(
        shape(&events),
        [
            "head 100", "empty", "end 0", "head 103", "empty", "end 0", "head 200", "length 2",
            "body hi", "end 2"
        ]
    );
    assert!(reader.is_paused());
    assert!(reader.next_response(b"DELETE"));
    let (events, _) = feed_until_paused(&mut reader, b"");
    assert_eq!(shape(&events), ["head 204", "empty", "end 0"]);
}

#[test]
fn a_response_to_head_has_no_body_and_the_next_response_follows() {
    let input = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let run = drive(
        MessageReader::responses(b"HEAD", Limits::default()),
        input,
        &[],
        &[b"GET"],
    );
    assert_eq!(
        shape(&run.events),
        [
            "head 200",
            "empty",
            "end 0",
            "head 200",
            "length 5",
            "body hello",
            "end 5"
        ]
    );
}

#[test]
fn the_head_and_framing_arrive_before_any_body_byte() {
    // Expect: 100-continue: the client waits, so the body is not there yet.
    let mut reader = requests();
    let (events, _) = feed_until_paused(
        &mut reader,
        b"PUT /f HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
    );
    assert_eq!(shape(&events), ["head /f", "length 4"]);
    let (events, _) = feed_until_paused(&mut reader, b"data");
    assert_eq!(shape(&events), ["body data", "end 4"]);
}

#[test]
fn read_ahead_is_bounded_and_keeps_the_rest_with_the_caller() {
    let mut reader = MessageReader::requests(Limits::default().with_max_read_ahead(8));
    let (events, _) = feed_until_paused(&mut reader, b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(events.len(), 3);
    let next = b"GET /next HTTP/1.1\r\n\r\n";
    assert_eq!(
        reader.feed(next),
        Step::Paused {
            consumed: 8,
            leftover: &next[8..]
        }
    );
    assert_eq!(
        reader.feed(&next[8..]),
        Step::Paused {
            consumed: 0,
            leftover: &next[8..]
        }
    );
    assert_eq!(reader.read_ahead_len(), 8);
    assert!(reader.resume());
    assert!(!reader.resume());
    let (events, _) = feed_until_paused(&mut reader, &next[8..]);
    assert_eq!(shape(&events), ["head /next", "empty", "end 0"]);
}

#[test]
fn a_broken_chunk_stops_the_reader_where_it_broke() {
    let input = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n-1\r\nGET / HTTP/1.1\r\n\r\n";
    let run = drive(requests(), input, &[], &[]);
    assert_eq!(
        shape(&run.events),
        [
            "head /",
            "chunked",
            "body ok",
            "malformed invalid_chunk_size"
        ]
    );
    let Some(Event::Malformed(malformed)) = run.events.last() else {
        panic!("not malformed");
    };
    assert_eq!(malformed.anomaly.offset, Some(7));
    assert_eq!(
        malformed.error,
        BodyError::Chunk(chunked::ChunkError::InvalidSize)
    );
    assert_eq!(run.rest, b"GET / HTTP/1.1\r\n\r\n");
}

#[test]
fn a_head_over_a_limit_stops_the_reader() {
    let limits = Limits::default().with_max_head_bytes(32);
    let input = b"GET / HTTP/1.1\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
    let run = drive(MessageReader::requests(limits), input, &[], &[]);
    assert_eq!(shape(&run.events), ["over limit"]);
    assert_eq!(run.stopped, Some(Stop::HeadOverLimit));
    assert_eq!(run.rest, &input[32..]);
}

#[test]
fn chunk_extensions_are_recorded_on_the_end() {
    let input = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2;x=y\r\nok\r\n0\r\n\r\n";
    let run = drive(requests(), input, &[], &[]);
    let Some(Event::End(end)) = run.events.last() else {
        panic!("no end");
    };
    assert_eq!(
        **end,
        End {
            body_len: 2,
            wire_len: 16,
            trailers: Some(chunked::Trailers {
                raw: b"\r\n".to_vec(),
                ..Default::default()
            }),
            anomalies: vec![crate::flow::Anomaly::new(K::ChunkExtension).at(0)],
        }
    );
}

// --- Properties -------------------------------------------------------------

fn chunked_body(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in body.chunks(size.max(1)) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// One request: well-formed or odd, with or without a body.
fn request_strategy() -> impl Strategy<Value = Vec<u8>> {
    let body = proptest::collection::vec(any::<u8>(), 0..64);
    prop_oneof![
        Just(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec()),
        body.clone().prop_map(|b| {
            let mut m = format!("POST /p HTTP/1.1\r\nContent-Length: {}\r\n\r\n", b.len()).into_bytes();
            m.extend_from_slice(&b);
            m
        }),
        (body, 1usize..20).prop_map(|(b, size)| {
            let mut m = b"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            m.extend_from_slice(&chunked_body(&b, size));
            m
        }),
        Just(b"CONNECT h:443 HTTP/1.1\r\n\r\n\x16\x03\x01".to_vec()),
        Just(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec()),
        Just(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2;e=\"x\"\r\nhi\r\n0\r\nT: v\r\n\r\n".to_vec()),
        Just(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..40),
    ]
}

fn response_strategy() -> impl Strategy<Value = Vec<u8>> {
    let body = proptest::collection::vec(any::<u8>(), 0..64);
    prop_oneof![
        Just(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()),
        Just(b"HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n".to_vec()),
        body.clone().prop_map(|b| {
            let mut m =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b.len()).into_bytes();
            m.extend_from_slice(&b);
            m
        }),
        (body.clone(), 1usize..20).prop_map(|(b, size)| {
            let mut m = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            m.extend_from_slice(&chunked_body(&b, size));
            m
        }),
        body.prop_map(|b| {
            let mut m = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
            m.extend_from_slice(&b);
            m
        }),
        Just(b"HTTP/1.1 101 Switching Protocols\r\n\r\n\x81\x00".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..40),
    ]
}

fn limits_strategy() -> impl Strategy<Value = Limits> {
    prop_oneof![
        Just(Limits::default()),
        Just(
            Limits::default()
                .with_max_head_bytes(80)
                .with_max_header_lines(3)
                .with_max_start_line_bytes(40)
                .with_max_read_ahead(16)
                .with_max_chunk_extension_bytes(4)
        ),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Split points in the input do not change the events (body chunks
    /// merged), what is handed back, or how the reader stops.
    #[test]
    fn split_points_do_not_change_the_events(
        messages in proptest::collection::vec(request_strategy(), 1..5),
        cuts in proptest::collection::vec(0usize..1024, 0..16),
        limits in limits_strategy(),
    ) {
        let input = messages.concat();
        let whole = drive(MessageReader::requests(limits), &input, &[], &[]);
        prop_assert_eq!(&whole, &drive(MessageReader::requests(limits), &input, &cuts, &[]));
        let every_byte: Vec<usize> = (1..input.len()).collect();
        prop_assert_eq!(&whole, &drive(MessageReader::requests(limits), &input, &every_byte, &[]));
        // Every Framing follows a Head, and an ambiguous one is followed by
        // Malformed, never a body.
        for (i, event) in whole.events.iter().enumerate() {
            if let Event::Framing(framing) = event {
                prop_assert!(matches!(whole.events.get(i.wrapping_sub(1)), Some(Event::Head(_))));
                if !framing.is_forwardable() {
                    prop_assert!(matches!(whole.events.get(i + 1), Some(Event::Malformed(_))));
                    prop_assert_eq!(i + 2, whole.events.len());
                }
            }
        }
    }

    #[test]
    fn split_points_do_not_change_response_events(
        messages in proptest::collection::vec(response_strategy(), 1..5),
        methods in proptest::collection::vec(prop_oneof![Just(&b"GET"[..]), Just(&b"HEAD"[..]), Just(&b"CONNECT"[..])], 0..5),
        cuts in proptest::collection::vec(0usize..1024, 0..16),
        limits in limits_strategy(),
    ) {
        let input = messages.concat();
        let first = methods.first().copied().unwrap_or(b"GET");
        let rest = methods.get(1..).unwrap_or_default();
        let whole = drive(MessageReader::responses(first, limits), &input, &[], rest);
        prop_assert_eq!(&whole, &drive(MessageReader::responses(first, limits), &input, &cuts, rest));
        let every_byte: Vec<usize> = (1..input.len()).collect();
        prop_assert_eq!(&whole, &drive(MessageReader::responses(first, limits), &input, &every_byte, rest));
    }

    /// Arbitrary bytes never panic and never make the reader hold more than
    /// its limits (checked on every step inside `drive`).
    #[test]
    fn arbitrary_bytes_never_panic_and_stay_bounded(
        input in proptest::collection::vec(any::<u8>(), 0..2048),
        cuts in proptest::collection::vec(0usize..2048, 0..16),
        limits in limits_strategy(),
        response in any::<bool>(),
    ) {
        let reader = if response {
            MessageReader::responses(b"GET", limits)
        } else {
            MessageReader::requests(limits)
        };
        let whole = drive(reader.clone(), &input, &[], &[]);
        prop_assert_eq!(whole, drive(reader, &input, &cuts, &[]));
    }
}
