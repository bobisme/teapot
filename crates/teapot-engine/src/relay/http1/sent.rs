//! The request as sent records exactly the bytes written upstream (bn-1mko,
//! bn-ude1).
//!
//! The driver records the request as sent (`request_sent`) beside the write
//! that carries it, before the loop has written it. Most writes go out
//! whole, but some do not: an early final answer drops the unwritten rest of
//! the piece being written (`Flight::unsent`), a failed write or a timeout
//! drops it, and a write behind a client that went away is never made. The
//! capture is evidence of what teapot sent to the target, so it must hold
//! what crossed, not what was meant to.
//!
//! # Written means handed to the socket
//!
//! Over plain TCP a byte the stream took is a byte the socket took. Over
//! TLS it is not: rustls takes plaintext into its own send buffer (up to
//! about 64 KiB) and the stream reports it written before its ciphertext
//! reached the socket. What reached the socket is known only when a flush
//! of the TLS stream completes: then every plaintext byte taken so far is
//! on the socket. Mapping ciphertext back to plaintext between two flushes
//! would need the TLS record boundaries, which asupersync's `TlsStream`
//! does not expose. So `upload::write_or_read` hands TLS one record's worth
//! (`upload::BUFFERED_STEP`, 16 KiB) at a time and waits for its flush
//! before the next: at most that one step is ever in doubt.
//!
//! So [`SentBody`] keeps two marks: the bytes the stream took (`wire`) and
//! the bytes known to be on the socket (`socket`, the stream's count at its
//! last completed flush). They are equal over plain TCP and after every
//! write that went out whole. The record follows `socket`: a lower bound,
//! never more than crossed. When the two differ where the record was cut,
//! some bytes past the record may also have crossed, and the flow is tagged
//! [`LOWER_BOUND_TAG`].
//!
//! # In the loop
//!
//! - Each upstream write is [`queued`](SentBody::queued) with where its body
//!   data sits (`Action::WriteUpstream::body`), and each socket write is
//!   [`wrote`](SentBody::wrote) as it happens, so the bytes written are
//!   known at every moment.
//! - A `request_sent` event goes through [`SentBody::settle`] when it is
//!   recorded: the head is cut to the bytes written (and marked cut:
//!   [`HEAD_CUT_TAG`], no `headers_done`, only the lines that went whole); a
//!   body piece is cut to the bytes written (and no later piece is
//!   recorded, so the record never has a hole), and the body's end says the
//!   length written and `interrupted` when that is less than the driver
//!   wrote.
//! - While the write in progress is unsettled (its rest waits in
//!   `Flight::unsent` for the answer to be looked at), or the head is not
//!   wholly on the socket yet (a failed write may still be retried on a
//!   fresh connection), the event is [`held`](SentBody::hold) until the
//!   write is settled or the flow ends. Little is held: no request event is
//!   read while a piece waits, and a write that failed ends the exchange
//!   (or is retried, only for a request with no body).
//!
//! The store appends chunks and cannot take one back, so the record is cut
//! before it is sent, never corrected after.

use std::collections::VecDeque;
use std::ops::Range;

use teapot_core::flow::{Completeness, Request};
use teapot_store::record::{BodyContent, MessageKind};

use crate::pipeline::capture::CaptureEvent;

/// Tag for a flow whose request as sent was cut while upstream TLS still
/// held some of it: the record is what surely reached the socket, and up
/// to one TLS record (`upload::BUFFERED_STEP`) more may have crossed
/// (module docs).
pub const LOWER_BOUND_TAG: &str = "request-sent-lower-bound";

/// Tag for a flow whose request head did not all go out: the request as
/// sent holds the head bytes that did.
pub const HEAD_CUT_TAG: &str = "request-head-cut";

/// Request bytes written upstream for one request, and the `request_sent`
/// events waiting for a write to settle (module docs).
#[derive(Debug, Default)]
pub struct SentBody {
    /// Request bytes handed to the loop to write, framing included: the
    /// offset of the next write.
    queued: u64,
    /// Request bytes the upstream stream took on the current connection.
    wire: u64,
    /// Of those, the bytes known to be on the socket (equal to `wire` but
    /// over TLS between flushes).
    socket: u64,
    /// Body data not wholly on the socket yet, as (offset, length), in
    /// order.
    spans: VecDeque<(u64, u64)>,
    /// Body bytes of spans wholly on the socket.
    whole: u64,
    /// The length of the request head as sent, once its event was seen.
    head: u64,
    /// Body offset of the next `request_sent` piece the driver records.
    offered: u64,
    /// A piece was cut: no later piece is recorded.
    cut: bool,
    /// Request bytes the stream took on earlier connections of this
    /// request, before a [`resend`](Self::resend) (bn-4ouw): the most any
    /// one attempt took. A retry starts the marks over, but what an earlier
    /// attempt took may still have reached the server.
    earlier: u64,
    /// Events waiting for the write in progress to settle.
    held: Vec<CaptureEvent>,
    /// Tags to record, each once.
    tags: Vec<&'static str>,
    /// Tags already given out.
    tagged: Vec<&'static str>,
}

impl SentBody {
    /// A write of `len` bytes is handed to the loop, with body data at
    /// `body` (relative to the write).
    pub fn queued(&mut self, len: usize, body: &Range<usize>) {
        if !body.is_empty() {
            self.spans
                .push_back((self.queued + body.start as u64, body.len() as u64));
        }
        self.queued += len as u64;
    }

    /// The upstream stream took `n` more bytes. `flushed`: after the first
    /// so many of them a flush completed, so everything the stream took up
    /// to there is on the socket (`n` over plain TCP; `None` when no flush
    /// completed during this write).
    pub fn wrote(&mut self, n: usize, flushed: Option<usize>) {
        let base = self.wire;
        self.wire += n as u64;
        if let Some(k) = flushed {
            self.socket = self.socket.max(base + k.min(n) as u64);
        }
        while let Some(&(at, len)) = self.spans.front() {
            if self.socket < at + len {
                break;
            }
            self.whole += len;
            self.spans.pop_front();
        }
    }

    /// The request goes out again from its first byte on a fresh connection
    /// (a retry; never with a body: `upstream::pool::may_retry_on_fresh`).
    pub const fn resend(&mut self) {
        if self.wire > self.earlier {
            self.earlier = self.wire;
        }
        self.wire = 0;
        self.socket = 0;
    }

    /// Body bytes before request offset `at`.
    fn body_before(&self, at: u64) -> u64 {
        self.whole
            + self
                .spans
                .iter()
                .map(|&(start, len)| at.saturating_sub(start).min(len))
                .sum::<u64>()
    }

    /// Body bytes surely on the socket.
    #[must_use]
    pub fn body_sent(&self) -> u64 {
        self.body_before(self.socket)
    }

    /// Body bytes the stream took: at most this many crossed.
    fn body_taken(&self) -> u64 {
        self.body_before(self.wire)
    }

    /// True for the events this module adjusts: the `request_sent` head, a
    /// piece or the body end.
    #[must_use]
    pub const fn applies(event: &CaptureEvent) -> bool {
        match event {
            CaptureEvent::RequestHead(kind, _) | CaptureEvent::Chunk(kind, _) => {
                matches!(kind, MessageKind::RequestSent)
            }
            CaptureEvent::Body(body) => matches!(body.kind, MessageKind::RequestSent),
            _ => false,
        }
    }

    /// True when `event` must wait even though no write is in progress:
    /// events are already held (order), or it is the head and the head is
    /// not wholly on the socket yet (the write may be retried).
    #[must_use]
    pub fn must_wait(&self, event: &CaptureEvent) -> bool {
        match event {
            _ if !Self::applies(event) => false,
            _ if self.holds() => true,
            CaptureEvent::RequestHead(_, head) => self.socket < head.raw_head.0.len() as u64,
            _ => false,
        }
    }

    /// Holds `event` until the write in progress settles.
    pub fn hold(&mut self, event: CaptureEvent) {
        if let CaptureEvent::RequestHead(_, head) = &event {
            self.head = head.raw_head.0.len() as u64;
        }
        self.held.push(event);
    }

    /// Request bytes the upstream stream took on the current connection:
    /// at most this many crossed, and over TLS some may have (module docs).
    #[must_use]
    pub const fn taken(&self) -> u64 {
        self.wire
    }

    /// Request bytes an earlier attempt of this request took before a
    /// retry (the most of any one): they may have reached the server too.
    #[must_use]
    pub const fn taken_before_retry(&self) -> u64 {
        self.earlier
    }

    /// True while events are held.
    #[must_use]
    pub const fn holds(&self) -> bool {
        !self.held.is_empty()
    }

    /// True when the held events may be recorded once no write is in
    /// progress: the head, if seen, is wholly on the socket.
    #[must_use]
    pub const fn ready(&self) -> bool {
        self.socket >= self.head
    }

    /// The complete request head is known to have crossed the transport's
    /// flush boundary.
    #[must_use]
    pub const fn head_complete(&self) -> bool {
        self.head != 0 && self.socket >= self.head
    }

    /// The held events, in order, to [`settle`](Self::settle) and record.
    pub fn take_held(&mut self) -> Vec<CaptureEvent> {
        std::mem::take(&mut self.held)
    }

    /// The tags [`settle`](Self::settle) found the flow needs, each once;
    /// record them with the event settled.
    pub fn take_tags(&mut self) -> Vec<CaptureEvent> {
        std::mem::take(&mut self.tags)
            .into_iter()
            .map(|tag| CaptureEvent::Tag(tag.to_owned()))
            .collect()
    }

    fn tag(&mut self, tag: &'static str) {
        if !self.tagged.contains(&tag) {
            self.tagged.push(tag);
            self.tags.push(tag);
        }
    }

    /// `event` as it may be recorded now: the `request_sent` head cut to
    /// the bytes written, a `request_sent` piece cut to the bytes written
    /// (`None`: nothing of it to record), a `request_sent` body end with
    /// the length written. Other events pass unchanged. Tags it calls for
    /// wait in [`take_tags`](Self::take_tags).
    pub fn settle(&mut self, event: CaptureEvent) -> Option<CaptureEvent> {
        match event {
            CaptureEvent::RequestHead(MessageKind::RequestSent, mut head) => {
                let len = head.raw_head.0.len() as u64;
                self.head = len;
                let sure = self.socket.min(len);
                if self.wire.min(len) > sure {
                    self.tag(LOWER_BOUND_TAG);
                }
                if sure < len {
                    cut_head(&mut head, usize::try_from(sure).unwrap_or(usize::MAX));
                    self.tag(HEAD_CUT_TAG);
                }
                Some(CaptureEvent::RequestHead(MessageKind::RequestSent, head))
            }
            CaptureEvent::Chunk(MessageKind::RequestSent, mut data) => {
                let start = self.offered;
                self.offered += data.len() as u64;
                if self.cut {
                    return None;
                }
                let room = self.body_sent().saturating_sub(start);
                let keep = usize::try_from(room).unwrap_or(usize::MAX).min(data.len());
                if keep < data.len() {
                    self.cut = true;
                    if self.body_taken() > start + keep as u64 {
                        self.tag(LOWER_BOUND_TAG);
                    }
                    data.truncate(keep);
                }
                (!data.is_empty()).then_some(CaptureEvent::Chunk(MessageKind::RequestSent, data))
            }
            CaptureEvent::Body(mut body) if body.kind == MessageKind::RequestSent => {
                let sent = self.body_sent();
                if self.socket < self.head || body.observed_len.is_some_and(|meant| sent < meant) {
                    if self.body_taken() > sent {
                        self.tag(LOWER_BOUND_TAG);
                    }
                    body.observed_len = Some(sent);
                    body.completeness = Completeness::Interrupted;
                    if let BodyContent::Bytes(bytes) = &mut body.content {
                        bytes.truncate(usize::try_from(sent).unwrap_or(usize::MAX));
                    }
                }
                Some(CaptureEvent::Body(body))
            }
            other => Some(other),
        }
    }
}

/// `head` as far as its first `sent` bytes went: the raw head cut there,
/// the request line and the header lines only when they went whole, and no
/// `headers_done` (the head never ended on the wire).
fn cut_head(head: &mut Request, sent: usize) {
    head.raw_head.0.truncate(sent);
    // teapot's serializer writes one line per header, CRLF-ended, after the
    // request line (values never hold a line break: `codec::serialize`).
    let lines = head
        .raw_head
        .0
        .windows(2)
        .filter(|pair| *pair == b"\r\n")
        .count();
    if lines == 0 {
        head.line = None;
    }
    let mut keep = lines.saturating_sub(1);
    head.headers.retain(|_| {
        let kept = keep > 0;
        keep = keep.saturating_sub(1);
        kept
    });
    head.timing.headers_done = None;
    head.timing.body_done = None;
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{Delivery, Headers, HttpVersion, RequestLine, Timing, WireBytes};
    use time::OffsetDateTime;

    use super::*;
    use crate::pipeline::capture::BodyRecord;

    /// bn-4ouw: a retry starts the marks over but keeps what the earlier
    /// attempt took.
    #[test]
    fn a_resend_keeps_what_the_earlier_attempt_took() {
        let mut sent = SentBody::default();
        sent.queued(40, &(0..0));
        sent.wrote(40, Some(40));
        assert_eq!((sent.taken(), sent.taken_before_retry()), (40, 0));
        sent.resend();
        assert_eq!((sent.taken(), sent.taken_before_retry()), (0, 40));
        sent.wrote(10, None);
        sent.resend();
        assert_eq!((sent.taken(), sent.taken_before_retry()), (0, 40));
    }

    fn end(content: BodyContent, observed: u64) -> CaptureEvent {
        CaptureEvent::Body(Box::new(BodyRecord {
            kind: MessageKind::RequestSent,
            content,
            observed_len: Some(observed),
            completeness: Completeness::Complete,
            delivery: Delivery::Buffered,
            done_at: None,
            trailers: None,
        }))
    }

    fn piece(bytes: &[u8]) -> CaptureEvent {
        CaptureEvent::Chunk(MessageKind::RequestSent, bytes.to_vec())
    }

    const RAW: &[u8] = b"POST /p HTTP/1.1\r\nhost: a\r\ncontent-length: 5\r\n\r\n";

    fn head() -> CaptureEvent {
        let mut headers = Headers::new();
        headers.push("host", "a");
        headers.push("content-length", "5");
        let now = OffsetDateTime::from_unix_timestamp(0).expect("a fixed time");
        CaptureEvent::RequestHead(
            MessageKind::RequestSent,
            Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from("POST"),
                    target: WireBytes::from("/p"),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::from(RAW),
                anomalies: Vec::new(),
                timing: Timing {
                    start: now,
                    headers_done: Some(now),
                    body_done: Some(now),
                },
            }),
        )
    }

    fn tags(s: &mut SentBody) -> Vec<String> {
        s.take_tags()
            .into_iter()
            .map(|t| match t {
                CaptureEvent::Tag(t) => t,
                other => panic!("not a tag: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_whole_write_records_everything_unchanged() {
        let mut s = SentBody::default();
        // A 10-byte head and a 5-byte body in one write.
        s.queued(15, &(10..15));
        s.wrote(15, Some(15));
        let e = end(BodyContent::Bytes(b"hello".to_vec()), 5);
        assert_eq!(s.settle(e.clone()), Some(e));
        assert_eq!(tags(&mut s), Vec::<String>::new());
    }

    #[test]
    fn a_cut_buffered_write_records_the_body_bytes_that_went() {
        let mut s = SentBody::default();
        s.queued(15, &(10..15));
        s.wrote(8, Some(8));
        assert_eq!(s.body_sent(), 0, "the head is not even all out");
        s.wrote(5, Some(5));
        assert_eq!(s.body_sent(), 3);
        let Some(CaptureEvent::Body(b)) = s.settle(end(BodyContent::Bytes(b"hello".to_vec()), 5))
        else {
            panic!("a body end");
        };
        assert_eq!(b.content, BodyContent::Bytes(b"hel".to_vec()));
        assert_eq!(b.observed_len, Some(3));
        assert_eq!(b.completeness, Completeness::Interrupted);
        assert_eq!(tags(&mut s), Vec::<String>::new(), "plain: exact, no bound");
    }

    #[test]
    fn chunked_pieces_count_only_their_data_and_a_cut_ends_the_record() {
        let mut s = SentBody::default();
        // A head, then "3\r\nabc\r\n" and "3\r\ndef\r\n".
        s.queued(4, &(0..0));
        s.queued(8, &(3..6));
        s.queued(8, &(3..6));
        s.wrote(4 + 8, Some(4 + 8));
        assert_eq!(s.settle(piece(b"abc")), Some(piece(b"abc")));
        // Of the second piece: its size line and one data byte.
        s.wrote(4, Some(4));
        assert_eq!(s.body_sent(), 4);
        assert_eq!(s.settle(piece(b"def")), Some(piece(b"d")));
        // The rest was dropped; a later piece would leave a hole: never
        // recorded.
        s.queued(8, &(3..6));
        assert_eq!(s.settle(piece(b"ghi")), None);
        let Some(CaptureEvent::Body(b)) = s.settle(end(BodyContent::Chunks, 9)) else {
            panic!("a body end");
        };
        assert_eq!(
            (b.observed_len, b.completeness),
            (Some(4), Completeness::Interrupted)
        );
    }

    #[test]
    fn over_tls_the_record_is_what_a_flush_saw_and_is_tagged_a_lower_bound() {
        let mut s = SentBody::default();
        s.queued(15, &(10..15));
        // The stream took 13 bytes; a flush completed after the first 11.
        s.wrote(13, Some(11));
        assert_eq!(s.body_sent(), 1);
        let Some(CaptureEvent::Body(b)) = s.settle(end(BodyContent::Bytes(b"hello".to_vec()), 5))
        else {
            panic!("a body end");
        };
        assert_eq!(b.content, BodyContent::Bytes(b"h".to_vec()));
        assert_eq!(b.observed_len, Some(1));
        assert_eq!(tags(&mut s), [LOWER_BOUND_TAG]);
        // Once.
        let _ = s.settle(end(BodyContent::Bytes(b"hello".to_vec()), 5));
        assert_eq!(tags(&mut s), Vec::<String>::new());
    }

    #[test]
    fn a_later_flush_covers_what_earlier_writes_left_in_tls() {
        let mut s = SentBody::default();
        s.queued(15, &(10..15));
        s.wrote(12, None);
        assert_eq!(s.body_sent(), 0);
        // The rest went, and the flush at its end covers all of it.
        s.wrote(3, Some(3));
        let e = end(BodyContent::Bytes(b"hello".to_vec()), 5);
        assert_eq!(s.settle(e.clone()), Some(e));
        assert_eq!(tags(&mut s), Vec::<String>::new());
    }

    #[test]
    fn a_head_cut_mid_write_keeps_only_the_lines_that_went_and_is_tagged() {
        let mut s = SentBody::default();
        s.queued(RAW.len() + 5, &(RAW.len()..RAW.len() + 5));
        // The request line, "host: a\r\n" and part of the next line.
        let sent = RAW.len() - 10;
        s.wrote(sent, Some(sent));
        assert!(s.must_wait(&head()), "may still be retried");
        let Some(CaptureEvent::RequestHead(_, h)) = s.settle(head()) else {
            panic!("a head");
        };
        assert_eq!(h.raw_head.0, &RAW[..sent]);
        assert!(h.line.is_some());
        assert_eq!(h.headers.len(), 1);
        assert_eq!(h.timing.headers_done, None);
        assert_eq!(tags(&mut s), [HEAD_CUT_TAG]);
        let Some(CaptureEvent::Body(b)) = s.settle(end(BodyContent::Bytes(b"hello".to_vec()), 5))
        else {
            panic!("a body end");
        };
        assert_eq!(
            (b.observed_len, b.completeness),
            (Some(0), Completeness::Interrupted)
        );
    }

    #[test]
    fn an_empty_sent_body_is_not_complete_if_the_head_was_cut() {
        let mut s = SentBody::default();
        s.queued(RAW.len(), &(RAW.len()..RAW.len()));
        s.wrote(RAW.len() - 1, Some(RAW.len() - 1));
        let _ = s.settle(head());
        let Some(CaptureEvent::Body(body)) = s.settle(end(BodyContent::Bytes(vec![]), 0)) else {
            panic!("body record");
        };
        assert_eq!(body.completeness, Completeness::Interrupted);
    }

    #[test]
    fn a_head_with_nothing_sent_has_no_line_and_a_whole_one_is_unchanged() {
        let mut s = SentBody::default();
        s.queued(RAW.len(), &(0..0));
        let Some(CaptureEvent::RequestHead(_, h)) = s.settle(head()) else {
            panic!("a head");
        };
        assert!(h.raw_head.0.is_empty() && h.line.is_none() && h.headers.is_empty());

        let mut s = SentBody::default();
        s.queued(RAW.len(), &(0..0));
        s.wrote(RAW.len(), Some(RAW.len()));
        assert!(!s.must_wait(&head()));
        assert_eq!(s.settle(head()), Some(head()));
        assert_eq!(tags(&mut s), Vec::<String>::new());
    }

    #[test]
    fn a_held_head_is_ready_once_wholly_on_the_socket() {
        let mut s = SentBody::default();
        s.queued(RAW.len(), &(0..0));
        s.wrote(4, Some(4));
        s.hold(head());
        assert!(!s.ready());
        assert!(s.must_wait(&piece(b"x")), "behind the held head");
        // A retry on a fresh connection sends it all.
        s.resend();
        s.wrote(RAW.len(), Some(RAW.len()));
        assert!(s.ready());
        let held = s.take_held();
        assert_eq!(s.settle(held[0].clone()), Some(head()));
    }

    #[test]
    fn other_events_pass_and_held_events_come_back_in_order() {
        let mut s = SentBody::default();
        let other = CaptureEvent::Chunk(MessageKind::Request, b"x".to_vec());
        assert!(!SentBody::applies(&other));
        assert!(!s.must_wait(&other));
        assert_eq!(s.settle(other.clone()), Some(other));
        assert!(SentBody::applies(&piece(b"a")));
        s.hold(piece(b"a"));
        s.hold(piece(b"b"));
        assert!(s.holds());
        assert_eq!(s.take_held(), vec![piece(b"a"), piece(b"b")]);
        assert!(!s.holds());
    }
}
