//! Cross-module codec properties (bn-24k): checks that no single codec module
//! can make alone. One source for two users: the property tests in
//! `tests/codec_props.rs` and the `roundtrip` and `raw` fuzz targets (they
//! include this file with `#[path]`), so a fuzz finding and a regression test
//! run the very same check.
//!
//! Only `teapot_core` and `time` are used. A violation is a panic whose message
//! names the property and prints the input; a typed refusal (the framing
//! decision refusing, the writer returning `ForwardError`) is not a violation,
//! except where the property says it is.
//!
//! # The properties
//!
//! [`check_roundtrip`], for any bytes read as the first message of a stream:
//!
//! 1. The framing event the reader gives equals `decide_request` /
//!    `decide_response` on the head.
//! 2. If the framing is forwardable and the message complete, the next-hop
//!    serializer writes it (a refusal of a request here is a violation: the
//!    decision runs first; a refusal of a response is counted, not failed).
//! 3. What was written has exactly one of `Content-Length` and
//!    `Transfer-Encoding: chunked` when the framing has a body (`Fixed`,
//!    `Chunked`), none when it has none, never both, and never a framing
//!    header the decision did not make.
//! 4. Reading the written bytes again gives the same start line (the target
//!    as the writer reports it), the same headers except the documented
//!    rewrites (hop-by-hop, `Connection`, `Host`, the framing headers, a
//!    response's folds), no anomaly that breaks framing, the same framing
//!    decision, and the same body and trailers.
//! 5. The read consumes every byte written and no byte past them: bytes
//!    appended after the message come back untouched as read-ahead; the
//!    message minus its last byte does not end.
//!
//! [`check_raw`]: for the same first message built as a flow `Request` or
//! `Response`, `exact_request`/`exact_response` return the bytes that arrived
//! or a typed `NotExact`, whatever body bytes or edits are tried; never other
//! bytes.

#![allow(dead_code, reason = "each user of this file calls part of it")]

use teapot_core::codec::body::End;
use teapot_core::codec::event::Event;
use teapot_core::codec::framing::{Framing, decide_request, decide_response};
use teapot_core::codec::head::{Feed, Head, HeadParser, MessageKind, TargetForm};
use teapot_core::codec::limits::Limits;
use teapot_core::codec::raw::{NotExact, exact_request, exact_response};
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::{
    BodyWriter, ForwardError, Forwarding, Message, NextHop, OutFraming, Persistence, write_head,
};
use teapot_core::flow::{Body, Headers, Timing};

/// Bytes appended after a written message; they must come back untouched.
const AFTER: &[u8] = b"NEXT";

/// How one check reads and writes.
#[derive(Debug, Clone)]
pub struct Setup {
    /// `None` reads requests; `Some(method)` reads the responses to it.
    pub response_to: Option<Vec<u8>>,
    /// Limits for the first read. The re-read uses the defaults: the written
    /// head can be longer than the captured one (it gains `Connection`).
    pub limits: Limits,
    /// Next hop for requests.
    pub next_hop: NextHop,
    /// `Persistence::Close` instead of `KeepAlive`.
    pub close: bool,
    /// Where to cut the body into pieces for the writer.
    pub cut: usize,
}

const METHODS: [&[u8]; 4] = [b"GET", b"HEAD", b"CONNECT", b"POST"];

impl Setup {
    /// A setup from one control byte (fuzz input and generated cases).
    #[must_use]
    pub fn from_control(control: u8, cut: usize) -> Self {
        let limits = if control & 2 == 0 {
            Limits::default()
        } else {
            Limits::default()
                .with_max_head_bytes(160)
                .with_max_header_lines(6)
                .with_max_start_line_bytes(60)
                .with_max_read_ahead(24)
                .with_max_chunk_extension_bytes(8)
        };
        Self {
            response_to: (control & 1 == 1)
                .then(|| METHODS[usize::from((control >> 2) & 3)].to_vec()),
            limits,
            next_hop: if control & 16 == 0 {
                NextHop::Origin
            } else {
                NextHop::Proxy
            },
            close: control & 32 != 0,
            cut,
        }
    }

    fn reader(&self, limits: Limits) -> MessageReader {
        self.response_to.as_ref().map_or_else(
            || MessageReader::requests(limits),
            |method| MessageReader::responses(method, limits),
        )
    }

    const fn kind(&self) -> MessageKind {
        if self.response_to.is_some() {
            MessageKind::Response
        } else {
            MessageKind::Request
        }
    }
}

/// What a check found, for tests that want to know the check was not vacuous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// No head, or the head went over a limit.
    NoHead,
    /// The framing decision refused: nothing to forward.
    NotForwardable,
    /// A tunnel, which the body writer has no framing for.
    Tunnel,
    /// Forwardable head, but the message did not end in the input.
    Incomplete,
    /// A response the serializer refused (typed).
    WriterRefused,
    /// Every property held on a message that was written and read again.
    Checked,
}

/// The first message of a stream, as the reader reports it.
#[derive(Debug, Clone)]
pub struct First {
    /// The head.
    pub head: Head,
    /// The framing event.
    pub framing: Framing,
    /// The decoded body.
    pub body: Vec<u8>,
    /// The `End` event, when the message ended.
    pub end: Option<End>,
    /// Input bytes the message took (head and body on the wire).
    pub wire: usize,
}

const fn is_final(event: &Event) -> bool {
    matches!(
        event,
        Event::End(_) | Event::Malformed(_) | Event::Interrupted(_) | Event::HeadOverLimit(_)
    )
}

/// Reads the first message of `input`, then the end of input (`close`).
/// `None` when there is no complete head.
#[must_use]
pub fn read_first(setup: &Setup, input: &[u8]) -> Option<First> {
    let mut reader = setup.reader(setup.limits);
    let mut events = Vec::new();
    let mut wire = 0;
    let mut buf = input;
    let mut done = false;
    loop {
        match reader.feed(buf) {
            Step::NeedMore => {
                wire += buf.len();
                break;
            }
            Step::Event {
                event,
                consumed,
                leftover,
            } => {
                wire += consumed;
                buf = leftover;
                done = is_final(&event);
                events.push(event);
                if done {
                    break;
                }
            }
            Step::Paused { .. } | Step::Stopped { .. } => break,
        }
    }
    while !done {
        let Some(event) = reader.close() else { break };
        done = is_final(&event);
        events.push(event);
    }
    let mut events = events.into_iter();
    let Some(Event::Head(head)) = events.next() else {
        return None;
    };
    let Some(Event::Framing(framing)) = events.next() else {
        panic!("a head is not followed by its framing");
    };
    let mut body = Vec::new();
    let mut end = None;
    for event in events {
        match event {
            Event::BodyChunk(chunk) => body.extend_from_slice(&chunk),
            Event::End(e) => end = Some(*e),
            _ => {}
        }
    }
    Some(First {
        head: *head,
        framing,
        body,
        end,
        wire,
    })
}

fn describe(setup: &Setup, input: &[u8]) -> String {
    format!(
        "{:?} {:?} input {}",
        setup.response_to,
        setup.next_hop,
        input.escape_ascii()
    )
}

/// Headers whose exact form the writer decides.
const REWRITTEN: [&[u8]; 4] = [
    b"content-length",
    b"transfer-encoding",
    b"host",
    b"connection",
];
const HOP_BY_HOP: [&[u8]; 7] = [
    b"connection",
    b"proxy-connection",
    b"keep-alive",
    b"te",
    b"proxy-authorization",
    b"proxy-authenticate",
    b"proxy-authentication-info",
];

/// A value with each obsolete fold (`OWS CRLF RWS`) as one SP.
fn unfold(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if matches!(value[i], b'\r' | b'\n') {
            while out.last().is_some_and(|b| matches!(b, b' ' | b'\t')) {
                out.pop();
            }
            while i < value.len() && matches!(value[i], b'\r' | b'\n') {
                i += 1;
            }
            while i < value.len() && matches!(value[i], b' ' | b'\t') {
                i += 1;
            }
            out.push(b' ');
        } else {
            out.push(value[i]);
            i += 1;
        }
    }
    out
}

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// The headers the writer must keep, in order: not hop-by-hop, not named by
/// `Connection`, not rewritten by the writer; values unfolded.
fn kept(original: &Headers) -> Pairs {
    let named: Vec<Vec<u8>> = original
        .get_all(b"connection")
        .flat_map(|v| v.split(|&b| b == b','))
        .map(|t| t.trim_ascii().to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t != b"host")
        .collect();
    original
        .iter()
        .filter(|h| {
            let name = h.name().to_ascii_lowercase();
            !REWRITTEN.contains(&name.as_slice())
                && !HOP_BY_HOP.contains(&name.as_slice())
                && name != b"upgrade"
                && !named.contains(&name)
        })
        .map(|h| (h.name().to_vec(), unfold(h.value())))
        .collect()
}

/// The headers of a written message without the ones the writer decides.
fn without_rewritten(written: &Headers) -> Pairs {
    written
        .iter()
        .filter(|h| !REWRITTEN.contains(&h.name().to_ascii_lowercase().as_slice()))
        .map(|h| (h.name().to_vec(), h.value().to_vec()))
        .collect()
}

fn single_length(headers: &Headers) -> Option<u64> {
    let mut all = headers.get_all(b"content-length");
    let one = all.next()?;
    if all.next().is_some() || one.is_empty() || !one.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(one).ok()?.parse().ok()
}

/// Checks the cross-module properties for the first message in `input`.
///
/// # Panics
///
/// On a violation, with the input in the message.
#[allow(
    clippy::too_many_lines,
    reason = "one pass: each step uses the last step's values"
)]
pub fn check_roundtrip(setup: &Setup, input: &[u8]) -> Outcome {
    let ctx = || describe(setup, input);
    let Some(first) = read_first(setup, input) else {
        return Outcome::NoHead;
    };
    let head = &first.head;

    // 1. The reader's framing is the decision.
    // The decision is made on the head as parsed: the head the reader reports
    // already carries the decision's own anomalies, and deciding again on it
    // would see them (a `1xx` with a bad `Content-Length` is `Empty` the
    // first time and refused the second).
    let mut parser = HeadParser::new(
        setup.kind(),
        Limits::default()
            .with_max_head_bytes(head.raw.len().max(1))
            .with_max_start_line_bytes(head.raw.len().max(1))
            .with_max_header_lines(head.raw.len()),
    );
    let fresh = match parser.feed(&head.raw) {
        Feed::Done(done) => match done.event {
            Event::Head(fresh) => *fresh,
            other => panic!("head parsed again as {other:?}: {}", ctx()),
        },
        Feed::NeedMore => panic!("a head parsed once does not parse again: {}", ctx()),
    };
    let decision = setup.response_to.as_ref().map_or_else(
        || decide_request(&fresh),
        |method| decide_response(&fresh, method),
    );
    assert_eq!(
        decision.framing,
        first.framing,
        "reader and decision disagree: {}",
        ctx()
    );
    let out_framing = match &first.framing {
        Framing::Ambiguous(_) => return Outcome::NotForwardable,
        Framing::Tunnel => return Outcome::Tunnel,
        Framing::Empty => OutFraming::NoBody {
            advertised_length: if setup.response_to.is_some() {
                single_length(&head.headers)
            } else {
                None
            },
        },
        Framing::FixedLength(n) => OutFraming::Length(*n),
        Framing::Chunked => OutFraming::Chunked,
        Framing::UntilClose => OutFraming::UntilClose,
    };
    if first.end.is_none() {
        return Outcome::Incomplete;
    }
    let until_close = out_framing == OutFraming::UntilClose;

    // 2. The serializer writes what the decision allowed.
    let message = match Message::of_head(head) {
        Ok(message) => message,
        Err(error) => panic!("a forwardable head has no start line ({error}): {}", ctx()),
    };
    let absolute = head.start.target_form() == Some(TargetForm::Absolute);
    let forwarding = Forwarding {
        next_hop: if absolute && setup.next_hop == NextHop::Proxy {
            NextHop::Proxy
        } else {
            NextHop::Origin
        },
        persistence: if setup.close || until_close {
            Persistence::Close
        } else {
            Persistence::KeepAlive
        },
        framing: out_framing,
    };
    let mut out = Vec::new();
    let written = match write_head(&message, &forwarding, &mut out) {
        Ok(written) => written,
        Err(error) => {
            assert!(out.is_empty(), "a refused head wrote bytes: {}", ctx());
            // A response may carry header bytes the writer will not write (the
            // decision tolerates them). A request may not: the decision runs
            // first and refuses those. What it does not look at, and the writer
            // refuses, is the target's form.
            assert!(
                setup.response_to.is_some()
                    || matches!(
                        error,
                        ForwardError::TargetWithoutHost | ForwardError::TargetNotRewritable
                    ),
                "a request the framing decision allowed was refused by the serializer \
                 ({error:?}): {}",
                ctx()
            );
            return Outcome::WriterRefused;
        }
    };
    assert_eq!(written.bytes, out.len(), "WrittenHead.bytes: {}", ctx());

    let mut writer = BodyWriter::new(out_framing);
    let cut = setup.cut.min(first.body.len());
    for piece in [&first.body[..cut], &first.body[cut..]] {
        if let Err(error) = writer.write(piece, &mut out) {
            panic!(
                "the body writer refused the body it was given ({error:?}): {}",
                ctx()
            );
        }
    }
    let trailers = first
        .end
        .as_ref()
        .and_then(|e| e.trailers.as_ref())
        .map(|t| &t.headers);
    let mark = out.len();
    if writer.finish(trailers, &mut out).is_err() {
        // A typed refusal of hostile trailers: the message is written without
        // them (the writer left `out` unchanged).
        assert_eq!(out.len(), mark, "a refused finish wrote bytes: {}", ctx());
        if let Err(error) = writer.finish(None, &mut out) {
            panic!("finish without trailers failed ({error:?}): {}", ctx());
        }
    }

    // 3. Exactly one framing header, as decided.
    let lengths = written.headers.count(b"content-length");
    let codings = written.headers.count(b"transfer-encoding");
    match out_framing {
        OutFraming::Length(n) => {
            assert!(
                lengths == 1 && codings == 0,
                "Length framing headers: {}",
                ctx()
            );
            assert_eq!(single_length(&written.headers), Some(n), "{}", ctx());
        }
        OutFraming::Chunked => {
            assert!(
                lengths == 0 && codings == 1,
                "Chunked framing headers: {}",
                ctx()
            );
            assert_eq!(
                written.headers.get(b"transfer-encoding"),
                Some(&b"chunked"[..]),
                "{}",
                ctx()
            );
        }
        OutFraming::NoBody { advertised_length } => {
            assert_eq!(codings, 0, "{}", ctx());
            assert_eq!(
                lengths,
                usize::from(advertised_length.is_some()),
                "{}",
                ctx()
            );
        }
        OutFraming::UntilClose => assert_eq!(lengths + codings, 0, "{}", ctx()),
    }
    // Documented: an absolute-form target replaces `Host` (one only). With an
    // origin-form target the writer keeps every `Host` the message had (the
    // framing decision does not refuse a repeated one: see the bn-24k report).
    let hosts = written.headers.count(b"host");
    // (Not every target the head parser calls absolute-form is one the writer
    // rewrites: `CONNECT` and non-http targets are kept.)
    let rewritten = absolute && setup.response_to.is_none() && hosts == 1;
    assert!(
        rewritten || hosts == head.headers.count(b"host"),
        "Host: {}",
        ctx()
    );
    let connection = written.headers.count(b"connection");
    assert!(connection <= 1, "Connection written twice: {}", ctx());
    if forwarding.persistence == Persistence::Close {
        assert_eq!(
            written.headers.get(b"connection"),
            Some(&b"close"[..]),
            "{}",
            ctx()
        );
    }

    // Written headers are the originals minus the documented rewrites.
    assert_eq!(
        without_rewritten(&written.headers),
        kept(&head.headers),
        "headers changed beyond the documented rewrites: {}",
        ctx()
    );

    // 4 and 5. Read it again.
    reread(
        setup,
        &first,
        &forwarding,
        &written.headers,
        written.target.as_deref(),
        &out,
        until_close,
    );
    Outcome::Checked
}

#[allow(clippy::too_many_lines, reason = "one pass over the second read")]
fn reread(
    setup: &Setup,
    first: &First,
    forwarding: &Forwarding,
    written_headers: &Headers,
    written_target: Option<&[u8]>,
    out: &[u8],
    until_close: bool,
) {
    let ctx = || {
        format!(
            "{:?} {:?} reading back {}",
            setup.response_to,
            forwarding,
            out.escape_ascii()
        )
    };
    let again = Setup {
        limits: Limits::default(),
        ..setup.clone()
    };
    let mut stream = out.to_vec();
    if !until_close {
        stream.extend_from_slice(AFTER);
    }
    let Some(second) = read_first(&again, &stream[..out.len()]) else {
        panic!("the written message has no head: {}", ctx());
    };
    let head = &second.head;
    assert_eq!(head.kind, setup.kind(), "{}", ctx());
    assert!(
        !head.breaks_framing(),
        "the written head has a framing-breaking anomaly {:?}: {}",
        head.anomalies,
        ctx()
    );
    assert!(
        second.framing.is_forwardable(),
        "the written message is ambiguous ({:?}): {}",
        second.framing,
        ctx()
    );
    assert_eq!(second.framing, first.framing, "framing changed: {}", ctx());
    assert_eq!(&head.headers, written_headers, "{}", ctx());
    match (&first.head.start, &head.start) {
        (a, b) if a.request_line().is_some() => {
            let (a, b) = (a.request_line(), b.request_line());
            let (Some(a), Some(b)) = (a, b) else {
                panic!("request line lost: {}", ctx());
            };
            assert_eq!(a.method, b.method, "{}", ctx());
            assert_eq!(a.version, b.version, "{}", ctx());
            assert_eq!(Some(b.target.as_bytes()), written_target, "{}", ctx());
        }
        (a, b) => assert_eq!(a.status_line(), b.status_line(), "status line: {}", ctx()),
    }
    assert_eq!(second.body, first.body, "body changed: {}", ctx());
    let trailers = |f: &First| {
        f.end
            .as_ref()
            .and_then(|e| e.trailers.as_ref())
            .map(|t| t.headers.clone())
    };
    if let (Some(a), Some(b)) = (trailers(first), trailers(&second)) {
        // Trailers are dropped only when the writer refused them.
        assert!(b.is_empty() || b == a, "trailers changed: {}", ctx());
    }
    assert!(
        second.end.is_some(),
        "the written message does not end: {}",
        ctx()
    );

    // The read took every byte written (for until-close: all of them, at
    // close), and not one more.
    assert_eq!(second.wire, out.len(), "bytes consumed: {}", ctx());
    if !until_close {
        // Bytes after the message come back untouched.
        let mut reader = again.reader(Limits::default());
        let mut buf = &stream[..];
        let mut ended = false;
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
                    if matches!(event, Event::End(_)) {
                        ended = true;
                    }
                }
                Step::Paused { consumed, leftover } => {
                    taken += consumed;
                    assert!(leftover.is_empty(), "{}", ctx());
                    break;
                }
                Step::NeedMore | Step::Stopped { .. } => break,
            }
        }
        if ended && reader.is_paused() {
            assert_eq!(
                reader.take_read_ahead(),
                AFTER,
                "bytes after the message were changed or lost: {}",
                ctx()
            );
            assert_eq!(taken, stream.len(), "{}", ctx());
        }
        // Not one byte short: without its last byte the message must not end.
        if let Some((_, short)) = out.split_last() {
            let mut reader = again.reader(Limits::default());
            let mut buf = short;
            while let Step::Event {
                event, leftover, ..
            } = reader.feed(buf)
            {
                assert!(
                    !matches!(event, Event::End(_)),
                    "the message ends one byte early: {}",
                    ctx()
                );
                buf = leftover;
            }
        }
    }
}

/// The raw writer property for the first message of `input`.
///
/// `exact_request`/`exact_response` must return exactly the bytes that
/// arrived or a `NotExact`; the body bytes and head are varied to try to
/// make them return something else.
///
/// # Panics
///
/// On a violation, with the input in the message.
pub fn check_raw(setup: &Setup, input: &[u8]) {
    let ctx = || describe(setup, input);
    let Some(first) = read_first(setup, input) else {
        return;
    };
    if first.end.is_none() && !matches!(first.framing, Framing::Empty | Framing::Tunnel) {
        return;
    }
    let truth: Vec<u8> = if matches!(first.framing, Framing::Empty | Framing::Tunnel) {
        first.head.raw.clone()
    } else {
        input[..first.wire.min(input.len())].to_vec()
    };
    let timing = Timing::starting(time::OffsetDateTime::UNIX_EPOCH);
    let body = (!matches!(
        first.framing,
        Framing::Empty | Framing::Tunnel | Framing::Ambiguous(_)
    ))
    .then(|| Body::complete_bytes(first.body.clone()));

    let mut variants: Vec<(Option<Vec<u8>>, bool, bool)> = vec![
        (None, false, false),
        (Some(first.body.clone()), false, false),
        (Some(Vec::new()), false, false),
        (Some([first.body.as_slice(), b"x"].concat()), false, false),
        (None, true, false),
    ];
    // Not tried, by design: other bytes of the same length (the writer sends
    // the bytes it is given; it cannot tell a different body of the same
    // length), and a body dropped from the flow (a `HEAD` response also has a
    // `Content-Length` and no body, so the flow alone cannot say it was lost).
    if let Some((_, short)) = first.body.split_last() {
        variants.push((Some(short.to_vec()), false, false));
    }
    for (supplied, edit_headers, drop_body) in variants {
        let supplied = supplied.as_deref();
        let result = if setup.response_to.is_none() {
            let mut request = head_to_request(&first.head, &timing);
            request.body = if drop_body { None } else { body.clone() };
            if edit_headers {
                request.headers.push("X-Edited", "1");
            }
            exact_request(&request, supplied)
        } else {
            let mut response = head_to_response(&first.head, &timing);
            response.body = if drop_body { None } else { body.clone() };
            if edit_headers {
                response.headers.push("X-Edited", "1");
            }
            exact_response(&response, supplied)
        };
        match result {
            Ok(bytes) => assert_eq!(
                bytes,
                truth,
                "the raw writer returned bytes that are not the original \
                 (supplied {:?}, edited {edit_headers}, body dropped {drop_body}): {}",
                supplied.map(<[u8]>::escape_ascii).map(|e| e.to_string()),
                ctx()
            ),
            Err(error) => {
                let _: NotExact = error;
            }
        }
    }
    // An unmodified capture of a message that is not chunked is exact.
    let chunked = first.head.headers.contains(b"transfer-encoding");
    if !chunked
        && matches!(first.framing, Framing::Empty | Framing::FixedLength(_))
        && !first.head.breaks_framing()
    {
        let result = if setup.response_to.is_none() {
            let mut request = head_to_request(&first.head, &timing);
            request.body = body;
            exact_request(&request, None)
        } else {
            let mut response = head_to_response(&first.head, &timing);
            response.body = body;
            exact_response(&response, None)
        };
        if let Ok(bytes) = result {
            assert_eq!(bytes, truth, "{}", ctx());
        }
    }
}

fn head_to_request(head: &Head, timing: &Timing) -> teapot_core::flow::Request {
    head.clone().into_request(timing.clone())
}

fn head_to_response(head: &Head, timing: &Timing) -> teapot_core::flow::Response {
    head.clone().into_response(timing.clone())
}
