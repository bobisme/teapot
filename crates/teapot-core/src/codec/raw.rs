//! Raw writer: the bytes it is given, exactly, with no correction (plan 6.2).
//!
//! Raw send (`flows replay --raw-file`, `requests send --raw-file`, the smuggling
//! toolkit) writes deliberately odd messages: a wrong `Content-Length`, both
//! `Content-Length` and `Transfer-Encoding`, folded or broken header lines.
//! This module never parses, checks or fixes them; where the bytes go and
//! whether TLS wraps them is decided elsewhere. It is not the next-hop
//! serializer (`serialize.rs`), which never writes anything ambiguous.
//!
//! [`exact_request`] and [`exact_response`] turn a captured message back into
//! the exact bytes that arrived, from its `raw_head` and its unmodified body,
//! and say (typed, [`NotExact`]) when that is not possible. The main limit:
//! the flow model keeps a chunked body de-chunked (see the note at
//! [`crate::flow::Body`]), so a chunked message cannot be rebuilt exactly.
//! bn-2at seam: an optional raw-body reference beside `Body::content` would
//! lift this; [`NotExact::ChunkBoundariesLost`] is where it would be used.
//!
//! The bytes appended are the record of what was sent.
//!
//! Owner: bn-2u3.

use super::event::Event;
use super::head::{Feed, HeadParser, MessageKind, StartLine};
use super::limits::Limits;
use crate::flow::{Body, Completeness, Headers, Request, Response};

/// Appends `bytes` to `out` unchanged; returns how many were written (all
/// of them).
pub fn write_raw(bytes: &[u8], out: &mut Vec<u8>) -> usize {
    out.extend_from_slice(bytes);
    bytes.len()
}

/// Why a captured message cannot be rebuilt byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotExact {
    /// `raw_head` is not one complete head (it was cut off by a limit, or
    /// has bytes after its end).
    #[error("the captured head is not complete")]
    HeadIncomplete,
    /// The start line or headers differ from what `raw_head` says: the
    /// message was edited after capture.
    #[error("the head was edited after capture")]
    HeadEdited,
    /// The body is not complete (truncated or interrupted).
    #[error("the body is {0}: not all of it was captured")]
    BodyIncomplete(Completeness),
    /// The message has a body but its bytes were not supplied.
    #[error("the body bytes were not supplied")]
    BodyMissing,
    /// The supplied body differs in length from the captured one, or a
    /// body was supplied for a message without one.
    #[error("the supplied body does not match the captured one")]
    BodyMismatch,
    /// The body was chunked, and the flow keeps bodies de-chunked, so the
    /// original chunk boundaries, extensions and trailers are lost.
    #[error("the body was chunked and its original chunk framing was not kept")]
    ChunkBoundariesLost,
    /// The `Content-Length` headers are not one valid length, so which
    /// bytes were the body is not known.
    #[error("the body length is ambiguous")]
    AmbiguousLength,
    /// The body length differs from the `Content-Length`.
    #[error("the body is {actual} bytes but Content-Length says {declared}")]
    LengthMismatch {
        /// From the header.
        declared: u64,
        /// The body's length.
        actual: u64,
    },
}

/// The exact bytes a captured request arrived as: `raw_head` then the body.
///
/// `body` is the captured body's bytes (loaded from the store when
/// `request.body` refers to a hash); pass `None` when the request has no
/// body. Nothing is corrected: an odd head comes back odd.
///
/// # Errors
///
/// [`NotExact`] when the bytes cannot be the original ones.
pub fn exact_request(request: &Request, body: Option<&[u8]>) -> Result<Vec<u8>, NotExact> {
    let head = reparse(MessageKind::Request, request.raw_head.as_bytes())?;
    let same_line = head.start.request_line() == request.line.as_ref();
    if !same_line || head.headers != request.headers {
        return Err(NotExact::HeadEdited);
    }
    exact(
        request.raw_head.as_bytes(),
        &request.headers,
        request.body.as_ref(),
        body,
    )
}

/// The exact bytes a captured response arrived as: `raw_head` then the
/// body. As [`exact_request`].
///
/// # Errors
///
/// [`NotExact`] when the bytes cannot be the original ones.
pub fn exact_response(response: &Response, body: Option<&[u8]>) -> Result<Vec<u8>, NotExact> {
    let head = reparse(MessageKind::Response, response.raw_head.as_bytes())?;
    let same_line = head.start.status_line() == response.line.as_ref();
    if !same_line || head.headers != response.headers {
        return Err(NotExact::HeadEdited);
    }
    exact(
        response.raw_head.as_bytes(),
        &response.headers,
        response.body.as_ref(),
        body,
    )
}

struct Reparsed {
    start: StartLine,
    headers: Headers,
}

/// Parses `raw` again; it must be exactly one complete head.
fn reparse(kind: MessageKind, raw: &[u8]) -> Result<Reparsed, NotExact> {
    let limits = Limits::default()
        .with_max_head_bytes(raw.len().max(1))
        .with_max_start_line_bytes(raw.len().max(1))
        .with_max_header_lines(raw.len());
    let mut parser = HeadParser::new(kind, limits);
    match parser.feed(raw) {
        Feed::Done(done) if done.leftover.is_empty() && done.consumed == raw.len() => {
            match done.event {
                Event::Head(head) => Ok(Reparsed {
                    start: head.start,
                    headers: head.headers,
                }),
                _ => Err(NotExact::HeadIncomplete),
            }
        }
        Feed::Done(_) | Feed::NeedMore => Err(NotExact::HeadIncomplete),
    }
}

fn exact(
    raw_head: &[u8],
    headers: &Headers,
    captured: Option<&Body>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, NotExact> {
    let body = match (captured, body) {
        (None, None | Some([])) => &[][..],
        (None, Some(_)) => return Err(NotExact::BodyMismatch),
        (Some(meta), bytes) => {
            if !meta.is_complete() {
                return Err(NotExact::BodyIncomplete(meta.completeness));
            }
            let bytes = match (bytes, &meta.content) {
                (Some(bytes), _) => bytes,
                (None, crate::flow::BodyRef::Bytes(held)) => held.as_bytes(),
                (None, _) => return Err(NotExact::BodyMissing),
            };
            if bytes.len() as u64 != meta.captured_len {
                return Err(NotExact::BodyMismatch);
            }
            if headers.contains(b"transfer-encoding") {
                return Err(NotExact::ChunkBoundariesLost);
            }
            if headers.contains(b"content-length") {
                let declared = single_length(headers).ok_or(NotExact::AmbiguousLength)?;
                let actual = bytes.len() as u64;
                if declared != actual {
                    return Err(NotExact::LengthMismatch { declared, actual });
                }
            }
            bytes
        }
    };
    let mut out = Vec::with_capacity(raw_head.len() + body.len());
    write_raw(raw_head, &mut out);
    write_raw(body, &mut out);
    Ok(out)
}

/// The one length all `Content-Length` values (and list members) agree on.
fn single_length(headers: &Headers) -> Option<u64> {
    let mut length = None;
    for value in headers.get_all(b"content-length") {
        for member in value.split(|&b| b == b',') {
            let member = member.trim_ascii();
            if member.is_empty() || !member.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let parsed = std::str::from_utf8(member).ok()?.parse::<u64>().ok()?;
            if length.is_some_and(|l| l != parsed) {
                return None;
            }
            length = Some(parsed);
        }
    }
    length
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::*;
    use crate::flow::{Delivery, Timing, WireBytes};

    fn captured(kind: MessageKind, raw: &[u8]) -> (Request, Response) {
        let mut parser = HeadParser::new(kind, Limits::default());
        let Feed::Done(done) = parser.feed(raw) else {
            panic!("head did not end");
        };
        let Event::Head(head) = done.event else {
            panic!("not a head");
        };
        let timing = Timing::starting(OffsetDateTime::UNIX_EPOCH);
        (
            (*head).clone().into_request(timing.clone()),
            head.into_response(timing),
        )
    }

    #[test]
    fn raw_writer_output_equals_its_input() {
        let hostile: &[u8] = b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\nX: a\r\n b\r\nnocolon\n\0\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n";
        let mut out = b"prefix".to_vec();
        assert_eq!(write_raw(hostile, &mut out), hostile.len());
        assert_eq!(&out[6..], hostile);
        let mut empty = Vec::new();
        assert_eq!(write_raw(b"", &mut empty), 0);
        assert_eq!(empty, b"");
    }

    #[test]
    fn exact_rebuild_of_an_odd_head_and_body() {
        // Bare LF, whitespace before the colon, a fold: all kept as they were.
        let raw = b"POST /x HTTP/1.1\nHost : h\r\nX: a\r\n b\r\nContent-Length: 3\r\n\r\n";
        let (mut request, _) = captured(MessageKind::Request, raw);
        request.body = Some(Body::complete_bytes(b"abc".to_vec()));
        let mut expected = raw.to_vec();
        expected.extend_from_slice(b"abc");
        assert_eq!(exact_request(&request, None), Ok(expected.clone()));
        assert_eq!(exact_request(&request, Some(b"abc")), Ok(expected));
        assert_eq!(
            exact_request(&request, Some(b"abd!")),
            Err(NotExact::BodyMismatch)
        );
    }

    #[test]
    fn exactness_refusals_are_typed() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        let (_, mut response) = captured(MessageKind::Response, raw);
        assert_eq!(exact_response(&response, None), Ok(raw.to_vec()));

        let mut body = Body::complete_bytes(b"abc".to_vec());
        response.body = Some(body.clone());
        assert_eq!(
            exact_response(&response, None),
            Err(NotExact::LengthMismatch {
                declared: 2,
                actual: 3
            })
        );

        body.completeness = Completeness::Truncated;
        response.body = Some(body.clone());
        assert_eq!(
            exact_response(&response, None),
            Err(NotExact::BodyIncomplete(Completeness::Truncated))
        );

        body.completeness = Completeness::Complete;
        body.content = crate::flow::BodyRef::Hash(crate::flow::BodyHash([0; 32]));
        body.delivery = Delivery::Streamed { from: 0 };
        response.body = Some(body);
        assert_eq!(exact_response(&response, None), Err(NotExact::BodyMissing));

        response.headers.push("X-Edited", "1");
        assert_eq!(exact_response(&response, None), Err(NotExact::HeadEdited));

        response.raw_head = WireBytes(b"HTTP/1.1 200 OK\r\nX: cut".to_vec());
        assert_eq!(
            exact_response(&response, None),
            Err(NotExact::HeadIncomplete)
        );
    }

    #[test]
    fn chunked_bodies_cannot_be_rebuilt_exactly() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (mut request, _) = captured(MessageKind::Request, raw);
        request.body = Some(Body::complete_bytes(b"hello".to_vec()));
        assert_eq!(
            exact_request(&request, None),
            Err(NotExact::ChunkBoundariesLost)
        );
    }

    #[test]
    fn conflicting_lengths_are_ambiguous() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
        let (mut request, _) = captured(MessageKind::Request, raw);
        assert_eq!(exact_request(&request, None), Ok(raw.to_vec()));
        request.body = Some(Body::complete_bytes(b"a".to_vec()));
        assert_eq!(
            exact_request(&request, None),
            Err(NotExact::AmbiguousLength)
        );
        assert_eq!(
            single_length(&std::iter::once(("content-length", "5, 5")).collect()),
            Some(5)
        );
    }
}
