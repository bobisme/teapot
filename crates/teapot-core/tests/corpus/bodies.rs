//! Corpus of whole messages with bodies (bn-3gj).
//!
//! Each case is a file under `bodies/` holding the bytes one side of a
//! connection sent (the files double as fuzz seeds for the `framing`
//! target), and a row with what the message reader must report: the events
//! in order, where it ends up, and the bytes it hands back. Every case is
//! checked fed whole and fed one byte at a time.

use teapot_core::codec::body::Interrupted;
use teapot_core::codec::event::Event;
use teapot_core::codec::framing::Framing;
use teapot_core::codec::head::StartLine;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step, Stop};

use Final::{Paused, Stopped};

/// Where the reader ends up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Final {
    /// Paused after a message, no more resumes left in the row.
    Paused,
    Stopped(Stop),
}

struct Case {
    name: &'static str,
    bytes: &'static [u8],
    /// `None` for requests; for responses, the method of each request
    /// answered, in order.
    methods: Option<&'static [&'static [u8]]>,
    /// For requests: how many times to resume after a message.
    resumes: usize,
    events: &'static [&'static str],
    end: Final,
    rest: &'static [u8],
}

macro_rules! file {
    ($name:literal) => {
        ($name, include_bytes!(concat!("bodies/", $name, ".http")))
    };
}

fn shape(event: &Event) -> String {
    match event {
        Event::Head(head) => match &head.start {
            StartLine::Request { line, .. } => {
                format!("head {}", line.target.as_bytes().escape_ascii())
            }
            StartLine::Response { line } => format!("head {}", line.status),
            StartLine::Unparsed => "head ?".to_owned(),
        },
        Event::Framing(framing) => match framing {
            Framing::Empty => "empty".to_owned(),
            Framing::FixedLength(n) => format!("length {n}"),
            Framing::Chunked => "chunked".to_owned(),
            Framing::UntilClose => "until close".to_owned(),
            Framing::Tunnel => "tunnel".to_owned(),
            Framing::Ambiguous(a) => format!("ambiguous {}", a.kind),
        },
        Event::BodyChunk(data) => format!("body {}", data.escape_ascii()),
        Event::End(end) => {
            let trailers = end
                .trailers
                .iter()
                .flat_map(|t| t.headers.iter())
                .map(|h| format!(" +{}={}", h.name().escape_ascii(), h.value().escape_ascii()));
            let anomalies = end.anomalies.iter().map(|a| format!(" [{}]", a.kind));
            let mut text = format!("end {}", end.body_len);
            text.extend(trailers.chain(anomalies));
            text
        }
        Event::Malformed(m) => format!("malformed {}", m.anomaly.kind),
        Event::Interrupted(i) => match &**i {
            Interrupted::Head { .. } => "interrupted head".to_owned(),
            Interrupted::Body {
                body_len, expected, ..
            } => format!("interrupted body {body_len} of {expected:?}"),
        },
        Event::HeadOverLimit(_) => "over limit".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Feeds `input` in pieces of `piece` bytes; returns the event shapes (body
/// chunks merged), where the reader ended and the bytes handed back.
fn run(case: &Case, piece: usize) -> (Vec<String>, Final, Vec<u8>) {
    let mut methods = case.methods.unwrap_or_default().iter();
    let mut reader = if case.methods.is_some() {
        let first = methods.next().copied().unwrap_or(b"GET");
        MessageReader::responses(first, Limits::default())
    } else {
        MessageReader::requests(Limits::default())
    };
    let mut resumes = case.resumes;
    let mut events: Vec<Event> = Vec::new();
    let mut chunks = case.bytes.chunks(piece.max(1));
    let mut push = |event: Event| {
        if let (Some(Event::BodyChunk(last)), Event::BodyChunk(more)) = (events.last_mut(), &event)
        {
            last.extend_from_slice(more);
        } else {
            events.push(event);
        }
    };
    let mut resume = |reader: &mut MessageReader| match case.methods {
        None if resumes > 0 => {
            resumes -= 1;
            reader.resume()
        }
        Some(_) => methods.next().is_some_and(|m| reader.next_response(m)),
        None => false,
    };
    let finish = |reader: &mut MessageReader, leftover: &[u8], unfed: Vec<u8>, end: Final| {
        let mut rest = reader.take_read_ahead();
        rest.extend_from_slice(leftover);
        rest.extend(unfed);
        (end, rest)
    };
    let (end, rest) = 'outer: loop {
        let Some(mut buf) = chunks.next() else {
            loop {
                if let Some(event) = reader.close() {
                    push(event);
                } else if !(reader.is_paused() && resume(&mut reader)) {
                    break;
                }
            }
            let end = reader.stopped().map_or(Final::Paused, Final::Stopped);
            break finish(&mut reader, &[], Vec::new(), end);
        };
        loop {
            match reader.feed(buf) {
                Step::NeedMore => break,
                Step::Event {
                    event, leftover, ..
                } => {
                    push(event);
                    buf = leftover;
                }
                Step::Paused { leftover, .. } => {
                    if resume(&mut reader) {
                        buf = leftover;
                    } else {
                        // Hand back everything held and unread.
                        let unfed: Vec<u8> = chunks.flatten().copied().collect();
                        break 'outer finish(&mut reader, leftover, unfed, Final::Paused);
                    }
                }
                Step::Stopped { stop, leftover } => {
                    let unfed: Vec<u8> = chunks.flatten().copied().collect();
                    break 'outer finish(&mut reader, leftover, unfed, Final::Stopped(stop));
                }
            }
        }
    };
    (events.iter().map(shape).collect(), end, rest)
}

const CLIENT_HELLO_START: &[u8] = &[
    0x16, 0x03, 0x01, 0x00, 0x30, 0x01, 0x00, 0x00, 0x2c, 0x03, 0x03,
];

type File = (&'static str, &'static [u8]);

const fn req(
    (name, bytes): File,
    resumes: usize,
    events: &'static [&'static str],
    end: Final,
    rest: &'static [u8],
) -> Case {
    Case {
        name,
        bytes,
        methods: None,
        resumes,
        events,
        end,
        rest,
    }
}

const fn resp(
    (name, bytes): File,
    methods: &'static [&'static [u8]],
    events: &'static [&'static str],
    end: Final,
    rest: &'static [u8],
) -> Case {
    Case {
        name,
        bytes,
        methods: Some(methods),
        resumes: 0,
        events,
        end,
        rest,
    }
}

const CASES: &[Case] = &[
    req(
        file!("req_content_length_pipelined"),
        1,
        &[
            "head /a",
            "length 11",
            "body hello world",
            "end 11",
            "head /b",
            "empty",
            "end 0",
        ],
        Paused,
        b"",
    ),
    req(
        file!("req_chunked_trailers"),
        0,
        &[
            "head /up",
            "chunked",
            "body Wikipedia in \\r\\n\\r\\nchunks.",
            "end 24 +Digest=sha-256=abc",
        ],
        Paused,
        b"",
    ),
    req(
        file!("req_chunked_extensions"),
        0,
        &["head /", "chunked", "body abcde", "end 5 [chunk_extension]"],
        Paused,
        b"",
    ),
    // Smuggling attempts: refused before any body byte is read, and the
    // bytes after the head are handed back unread.
    req(
        file!("req_cl_te"),
        0,
        &[
            "head /",
            "ambiguous content_length_with_transfer_encoding",
            "malformed content_length_with_transfer_encoding",
        ],
        Stopped(Stop::Malformed),
        b"0\r\n\r\nSMUGGLED",
    ),
    req(
        file!("req_te_cl"),
        0,
        &[
            "head /",
            "ambiguous content_length_with_transfer_encoding",
            "malformed content_length_with_transfer_encoding",
        ],
        Stopped(Stop::Malformed),
        b"8\r\nSMUGGLED\r\n0\r\n\r\n",
    ),
    req(
        file!("req_te_space_before_colon"),
        0,
        &[
            "head /",
            "ambiguous whitespace_before_colon",
            "malformed whitespace_before_colon",
        ],
        Stopped(Stop::Malformed),
        b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n",
    ),
    req(
        file!("req_te_xchunked"),
        0,
        &[
            "head /",
            "ambiguous unsupported_transfer_encoding",
            "malformed unsupported_transfer_encoding",
        ],
        Stopped(Stop::Malformed),
        b"0\r\n\r\n",
    ),
    req(
        file!("req_te_double"),
        0,
        &[
            "head /",
            "ambiguous unsupported_transfer_encoding",
            "malformed unsupported_transfer_encoding",
        ],
        Stopped(Stop::Malformed),
        b"0\r\n\r\n",
    ),
    // Broken chunk framing: the body stops where it broke.
    req(
        file!("req_chunk_size_negative"),
        0,
        &["head /", "chunked", "malformed invalid_chunk_size"],
        Stopped(Stop::Malformed),
        b"x\r\n0\r\n\r\n",
    ),
    req(
        file!("req_chunk_size_17_digits"),
        0,
        &["head /", "chunked", "malformed invalid_chunk_size"],
        Stopped(Stop::Malformed),
        b"x\r\n0\r\n\r\n",
    ),
    req(
        file!("req_chunk_bare_lf"),
        0,
        &[
            "head /",
            "chunked",
            "body x",
            "malformed missing_chunk_crlf",
        ],
        Stopped(Stop::Malformed),
        b"\n0\r\n\r\n",
    ),
    // Cut short.
    req(
        file!("req_chunked_cut_short"),
        0,
        &[
            "head /",
            "chunked",
            "body hello",
            "interrupted body 5 of None",
        ],
        Stopped(Stop::Interrupted),
        b"",
    ),
    req(
        file!("req_content_length_cut_short"),
        0,
        &[
            "head /",
            "length 100",
            "body only this",
            "interrupted body 9 of Some(100)",
        ],
        Stopped(Stop::Interrupted),
        b"",
    ),
    // CONNECT: the TLS bytes after the head are handed back whole.
    req(
        file!("req_connect_tls"),
        0,
        &["head example.com:443", "empty", "end 0"],
        Paused,
        include_bytes!("bodies/req_connect_tls.http").split_at(59).1,
    ),
    resp(
        file!("resp_chunked"),
        &[b"GET"],
        &["head 200", "chunked", "body hello", "end 5"],
        Paused,
        b"",
    ),
    resp(
        file!("resp_until_close"),
        &[b"GET"],
        &[
            "head 200",
            "until close",
            "body read until the server closes\\r\\n\\r\\n",
            "end 32",
        ],
        Stopped(Stop::Closed),
        b"",
    ),
    resp(
        file!("resp_head_with_length"),
        &[b"HEAD", b"GET"],
        &[
            "head 200", "empty", "end 0", "head 404", "length 0", "end 0",
        ],
        Paused,
        b"",
    ),
    resp(
        file!("resp_continue_then_ok"),
        &[b"POST"],
        &[
            "head 100", "empty", "end 0", "head 201", "length 2", "body ok", "end 2",
        ],
        Paused,
        b"",
    ),
    resp(
        file!("resp_switching_protocols"),
        &[b"GET"],
        &["head 101", "tunnel", "end 0"],
        Stopped(Stop::Tunnel),
        b"\x81\x02hi",
    ),
    resp(
        file!("resp_204_with_length"),
        &[b"GET", b"GET"],
        &[
            "head 204",
            "empty",
            "end 0",
            "head 200",
            "length 5",
            "body hello",
            "end 5",
        ],
        Paused,
        b"",
    ),
    resp(
        file!("resp_connect_established"),
        &[b"CONNECT"],
        &["head 200", "tunnel", "end 0"],
        Stopped(Stop::Tunnel),
        b"\x16\x03\x03\x00\x7a\x02",
    ),
];

#[test]
fn corpus_bodies_read_as_expected() {
    let cases = CASES;
    let on_disk = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/bodies"))
        .map_or(0, Iterator::count);
    assert_eq!(on_disk, cases.len(), "every corpus file has a row");
    assert!(include_bytes!("bodies/req_connect_tls.http")[59..].starts_with(CLIENT_HELLO_START));

    for case in cases {
        let name = case.name;
        let (events, end, rest) = run(case, case.bytes.len());
        assert_eq!(events, case.events, "{name}: events");
        assert_eq!(end, case.end, "{name}: end state");
        assert_eq!(rest, case.rest, "{name}: bytes handed back");
        assert_eq!(
            run(case, 1),
            (events, end, rest),
            "{name}: split at every byte"
        );
    }
}
