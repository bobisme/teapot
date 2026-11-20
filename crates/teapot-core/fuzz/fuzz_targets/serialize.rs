//! Fuzz target: the next-hop serializer on hostile messages (bn-24k).
//!
//! The input is read as a structure (a request or a response with any start
//! line, any header names and values, any hop and persistence, any
//! framing, a body in pieces and trailers). It is never assumed to be valid:
//! the serializer must refuse with a typed error and write nothing, or write a
//! message that the codec reads back as the same message. Checked on a
//! successful write:
//!
//! - the head is CRLF-terminated lines with no other CR, LF or NUL;
//! - it parses again as one head with no byte left over and no anomaly that
//!   breaks framing, the same start line, and the headers the writer reports;
//! - exactly the framing header the `OutFraming` asked for, never both;
//! - no `Proxy-Authorization` and at most one `Connection`;
//! - head and body together are read back by `MessageReader` with the framing
//!   asked for, the body that was written, and every byte consumed.
//!
//! This is the check "the serializer never writes an ambiguous message" on
//! arbitrary input, where `roundtrip` checks it on whatever the parser accepts.
//!
//! Build: `cargo fuzz build -s none serialize` in `crates/teapot-core`.
//! A crash is replayed by hand: copy the case into a unit test in
//! `src/codec/serialize/tests.rs` (the input is structured, not wire bytes).

#![no_main]

use libfuzzer_sys::arbitrary::{Result, Unstructured};
use teapot_core::codec::event::Event;
use teapot_core::codec::framing::Framing;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind, StartLine};
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::{
    BodyWriter, Forwarding, Message, NextHop, OutFraming, Persistence, Start, write_head,
};
use teapot_core::flow::{
    Anomaly, AnomalyKind, Headers, HttpVersion, RequestLine, StatusLine, WireBytes,
};

const NAMES: [&[u8]; 14] = [
    b"Content-Length",
    b"content-length",
    b"Transfer-Encoding",
    b"Connection",
    b"Host",
    b"Upgrade",
    b"Keep-Alive",
    b"TE",
    b"Proxy-Authorization",
    b"Proxy-Connection",
    b"X-A",
    b"X-B",
    b"Trailer",
    b"Via",
];
const VALUES: [&[u8]; 12] = [
    b"chunked",
    b"close",
    b"5",
    b"0",
    b"x-a, Host",
    b"upgrade",
    b"a\r\n b",
    b"a\r\nX: y",
    b"",
    b"trailers",
    b"h.test:81",
    b"a\0b",
];
const METHODS: [&[u8]; 6] = [b"GET", b"POST", b"HEAD", b"CONNECT", b"OPTIONS", b"G T"];
const TARGETS: [&[u8]; 8] = [
    b"/",
    b"/a?b",
    b"http://h.test/p",
    b"http://h.test",
    b"http://u@h.test:81/x",
    b"h.test:443",
    b"*",
    b"/a b",
];

fn pool(u: &mut Unstructured<'_>, items: &[&[u8]]) -> Result<Vec<u8>> {
    if u.ratio(3, 4)? {
        Ok((*u.choose(items)?).to_vec())
    } else {
        short(u)
    }
}

fn short(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    let len = u.int_in_range(0..=16usize)?.min(u.len());
    Ok(u.bytes(len)?.to_vec())
}

fn headers(u: &mut Unstructured<'_>, max: usize) -> Result<Headers> {
    let mut out = Headers::default();
    for _ in 0..u.int_in_range(0..=max)? {
        out.push(pool(u, &NAMES)?, pool(u, &VALUES)?);
    }
    Ok(out)
}

fn version(u: &mut Unstructured<'_>) -> Result<HttpVersion> {
    Ok(match u.int_in_range(0..=4u8)? {
        0 => HttpVersion::Http10,
        1..=3 => HttpVersion::Http11,
        // The writer takes any version without a control byte or space, so a
        // start line the next hop cannot read as one is possible for a flow
        // edited by hand (see the bn-24k report). Versions here are ones
        // the parser reads, so the read-back checks are about framing, not start-line syntax.
        _ => HttpVersion::Other(WireBytes(
            (*u.choose(&[&b"HTTP/1.2"[..], b"HTTP/1.9"])?).to_vec(),
        )),
    })
}

/// Every line ends CRLF and holds no other CR, LF or NUL.
fn crlf_only(out: &[u8]) {
    assert!(out.ends_with(b"\r\n\r\n"));
    for line in out[..out.len() - 4].split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        assert!(
            !line.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)),
            "{}",
            out.escape_ascii()
        );
    }
}

fn run(u: &mut Unstructured<'_>) -> Result<()> {
    let response = u.arbitrary::<bool>()?;
    let (request_line, status_line) = if response {
        let status = if u.ratio(3, 4)? {
            *u.choose(&[200u16, 204, 304, 100, 101, 404, 301])?
        } else {
            u.arbitrary()?
        };
        (
            None,
            Some(StatusLine {
                version: version(u)?,
                status,
                reason: WireBytes(short(u)?),
            }),
        )
    } else {
        (
            Some(RequestLine {
                method: WireBytes(pool(u, &METHODS)?),
                target: WireBytes(pool(u, &TARGETS)?),
                version: version(u)?,
            }),
            None,
        )
    };
    let list = headers(u, 8)?;
    let mut anomalies = Vec::new();
    for _ in 0..u.int_in_range(0..=2u8)? {
        let index = u.int_in_range(0..=9u32)?;
        anomalies.push(Anomaly::new(AnomalyKind::MissingColon).on_header(index));
    }
    let forwarding = Forwarding {
        next_hop: if u.arbitrary()? {
            NextHop::Origin
        } else {
            NextHop::Proxy
        },
        persistence: *u.choose(&[
            Persistence::KeepAlive,
            Persistence::Close,
            Persistence::Upgrade,
        ])?,
        framing: match u.int_in_range(0..=5u8)? {
            0 => OutFraming::NoBody {
                advertised_length: None,
            },
            1 => OutFraming::NoBody {
                advertised_length: Some(u.int_in_range(0..=9u64)?),
            },
            2 | 3 => OutFraming::Length(u.int_in_range(0..=40u64)?),
            4 => OutFraming::Chunked,
            _ => OutFraming::UntilClose,
        },
    };
    let pieces: Vec<Vec<u8>> = (0..u.int_in_range(0..=4u8)?)
        .map(|_| short(u))
        .collect::<Result<_>>()?;
    let trailers = if u.arbitrary()? {
        Some(headers(u, 3)?)
    } else {
        None
    };

    let start = match (&request_line, &status_line) {
        (Some(line), _) => Start::Request(line),
        (_, Some(line)) => Start::Response(line),
        _ => return Ok(()),
    };
    let message = Message {
        start,
        headers: &list,
        anomalies: &anomalies,
    };
    let mut out = b"prefix".to_vec();
    let Ok(written) = write_head(&message, &forwarding, &mut out) else {
        assert_eq!(out, b"prefix", "a refused head changed the output");
        return Ok(());
    };
    let head_bytes = out[6..].to_vec();
    assert_eq!(written.bytes, head_bytes.len());
    crlf_only(&head_bytes);

    // The head parses again, as the message written.
    let kind = if response {
        MessageKind::Response
    } else {
        MessageKind::Request
    };
    let mut parser = HeadParser::new(kind, Limits::default());
    let Feed::Done(done) = parser.feed(&head_bytes) else {
        panic!("a written head does not end: {}", head_bytes.escape_ascii());
    };
    assert!(done.leftover.is_empty());
    let Event::Head(head) = done.event else {
        panic!(
            "a written head is not a head: {}",
            head_bytes.escape_ascii()
        );
    };
    assert!(
        !head.breaks_framing(),
        "{:?}: {}",
        head.anomalies,
        head_bytes.escape_ascii()
    );
    // Surrounding whitespace in a value is not part of it on the wire.
    let trimmed = |headers: &Headers| -> Vec<(Vec<u8>, Vec<u8>)> {
        headers
            .iter()
            .map(|h| (h.name().to_vec(), h.value().trim_ascii().to_vec()))
            .collect()
    };
    assert_eq!(
        trimmed(&head.headers),
        trimmed(&written.headers),
        "{}",
        head_bytes.escape_ascii()
    );
    match (&head.start, &request_line, &status_line) {
        (StartLine::Request { line, .. }, Some(sent), _) => {
            assert_eq!(line.method, sent.method);
            assert_eq!(line.version, sent.version);
            assert_eq!(Some(line.target.as_bytes()), written.target.as_deref());
        }
        (StartLine::Response { line }, _, Some(sent)) => {
            assert_eq!(line.version, sent.version);
            assert_eq!(line.status, sent.status);
            assert_eq!(
                line.reason.as_bytes().trim_ascii(),
                sent.reason.as_bytes().trim_ascii()
            );
        }
        other => panic!("start line lost: {other:?}: {}", head_bytes.escape_ascii()),
    }

    // Exactly the framing header asked for.
    let lengths = written.headers.count(b"content-length");
    let codings = written.headers.count(b"transfer-encoding");
    match forwarding.framing {
        OutFraming::Length(_) => assert!(lengths == 1 && codings == 0),
        OutFraming::Chunked => {
            assert!(lengths == 0 && codings == 1);
            assert_eq!(
                written.headers.get(b"transfer-encoding"),
                Some(&b"chunked"[..])
            );
        }
        OutFraming::NoBody { advertised_length } => {
            assert_eq!(codings, 0);
            assert_eq!(lengths, usize::from(advertised_length.is_some()));
        }
        OutFraming::UntilClose => assert_eq!(lengths + codings, 0),
    }
    assert!(!written.headers.contains(b"proxy-authorization"));
    assert!(written.headers.count(b"connection") <= 1);

    // The body, then the whole message read back.
    let mut writer = BodyWriter::new(forwarding.framing);
    let mut body = Vec::new();
    for piece in &pieces {
        let mark = out.len();
        if writer.write(piece, &mut out).is_ok() {
            body.extend_from_slice(piece);
        } else {
            assert_eq!(out.len(), mark, "a refused body piece wrote bytes");
        }
    }
    let mark = out.len();
    let trailers = trailers.filter(|t| !t.is_empty());
    let mut wrote_trailers = trailers.is_some();
    if writer.finish(trailers.as_ref(), &mut out).is_err() {
        assert_eq!(out.len(), mark, "a refused finish wrote bytes");
        wrote_trailers = false;
        if writer.finish(None, &mut out).is_err() {
            assert_eq!(out.len(), mark);
            return Ok(());
        }
    }
    let message_bytes = &out[6..];

    let (method, status) = match (&request_line, &status_line) {
        (Some(line), _) => (line.method.as_bytes().to_vec(), 0),
        (_, Some(line)) => (b"GET".to_vec(), line.status),
        _ => return Ok(()),
    };
    let expected = match forwarding.framing {
        OutFraming::Length(n) => Framing::FixedLength(n),
        OutFraming::Chunked => Framing::Chunked,
        OutFraming::UntilClose => Framing::UntilClose,
        OutFraming::NoBody { .. } => Framing::Empty,
    };
    let bodiless_status = response && (status < 200 || matches!(status, 204 | 304));
    // The framing decision refuses a status outside 100 to 599; the writer
    // writes any three digits (a bn-24k report note).
    let readable = !(response && !(100..=599).contains(&status))
        && forwarding.persistence != Persistence::Upgrade
        && method != b"CONNECT"
        && !(response && (status == 101 || bodiless_status))
        && !(response && expected == Framing::Empty);
    if !readable {
        return Ok(());
    }
    let mut reader = if response {
        MessageReader::responses(&method, Limits::default())
    } else {
        MessageReader::requests(Limits::default())
    };
    let mut buf = message_bytes;
    let mut events = Vec::new();
    let mut taken = 0;
    loop {
        match reader.feed(buf) {
            Step::Event {
                event,
                consumed,
                leftover,
            } => {
                taken += consumed;
                buf = leftover;
                events.push(event);
            }
            Step::NeedMore => {
                taken += buf.len();
                break;
            }
            Step::Paused { .. } | Step::Stopped { .. } => break,
        }
        if matches!(events.last(), Some(Event::End(_))) {
            break;
        }
    }
    while !matches!(events.last(), Some(Event::End(_))) {
        match reader.close() {
            Some(event) => events.push(event),
            None => break,
        }
    }
    let Some(Event::Head(_)) = events.first() else {
        panic!("no head read back: {}", message_bytes.escape_ascii());
    };
    assert_eq!(
        events.get(1),
        Some(&Event::Framing(expected)),
        "{}",
        message_bytes.escape_ascii()
    );
    let mut read = Vec::new();
    for event in &events {
        if let Event::BodyChunk(chunk) = event {
            read.extend_from_slice(chunk);
        }
    }
    assert_eq!(read, body, "{}", message_bytes.escape_ascii());
    assert!(
        matches!(events.last(), Some(Event::End(_))),
        "{}",
        message_bytes.escape_ascii()
    );
    assert_eq!(
        taken,
        message_bytes.len(),
        "{}",
        message_bytes.escape_ascii()
    );
    if let Some(Event::End(end)) = events.last() {
        // Trailers are read back only as written.
        let read_back = end.trailers.as_ref().is_some_and(|t| !t.headers.is_empty());
        assert!(!read_back || wrote_trailers);
    }
    Ok(())
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = run(&mut Unstructured::new(data));
});
