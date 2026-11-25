//! Raw sends (plan 6.2): bytes written exactly as given, still under every gate;
//! the target comes from the command and every Host the bytes carry is checked.
//!
//! The bytes are never parsed to decide where they go, and never fixed:
//! the destination is the command's, and the gate's
//! [`Gate::permit_raw`](crate::gate::Gate::permit_raw) checks it and every
//! name the bytes carry (every `Host` line and every request line, body
//! included). A non-canonical `Host` spelling (a trailing dot, letter case,
//! Unicode) is allowed on a raw send (lead decision 2026-11-20: testing how
//! a server routes such spellings is a core use): scope judges the
//! canonical name, a pass destination that lists names still refuses it at
//! the address check, and the flow is tagged [`HOST_NONCANONICAL_TAG`].
//!
//! For the record only, the bytes are read as a request head and a body: up
//! to the first blank line when they parse as a head, otherwise up to the
//! head limit, the rest as the body. The flow's `request` and
//! `request_sent` both hold them; what was written is exactly the bytes.
//!
//! A raw send is never followed through redirects, and only its first
//! response is read: bytes past it (a pipelined second response) are not
//! recorded. `requests send --raw-file` and `flows replay --raw-file` reach
//! this through [`super::Message::Raw`].
//!
//! Owner: bn-2gv.

use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind};
use teapot_core::codec::limits::Limits;
use teapot_core::flow::{Headers, Request, Timing, WireBytes};
use time::OffsetDateTime;

/// The tag on a flow whose raw bytes write a host name other than in its
/// canonical form (module docs).
pub const HOST_NONCANONICAL_TAG: &str = "host-noncanonical";

/// Raw bytes read for the record: the request (head only) and where its
/// body starts in the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRecord {
    /// The bytes as a request head: parsed when they read as one, else a
    /// request with no line and the first bytes as its head.
    pub request: Request,
    /// The offset of the body in the bytes (the head's length).
    pub head_len: usize,
}

/// Reads `bytes` for the record (module docs). Never fails, never panics;
/// holds at most the head limit beyond `bytes` itself.
#[must_use]
pub fn record_of(bytes: &[u8], at: OffsetDateTime) -> RawRecord {
    let limits = Limits::default();
    let timing = Timing {
        start: at,
        headers_done: Some(at),
        body_done: None,
    };
    let mut parser = HeadParser::new(MessageKind::Request, limits);
    if let Feed::Done(done) = parser.feed(bytes)
        && let Event::Head(head) = done.event
    {
        let head_len = bytes.len() - done.leftover.len();
        return RawRecord {
            request: head.into_request(timing),
            head_len,
        };
    }
    let head_len = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(bytes.len(), |at| at + 4)
        .min(limits.max_head_bytes);
    RawRecord {
        request: Request {
            line: None,
            headers: Headers::default(),
            body: None,
            trailers: None,
            raw_head: WireBytes(bytes[..head_len].to_vec()),
            anomalies: Vec::new(),
            timing,
        },
        head_len,
    }
}

/// The method of the bytes' first request line, for reading the response
/// (`HEAD` has no response body); `GET` when there is none.
#[must_use]
pub fn method_of(record: &RawRecord) -> Vec<u8> {
    record
        .request
        .line
        .as_ref()
        .map_or_else(|| b"GET".to_vec(), |line| line.method.0.clone())
}
