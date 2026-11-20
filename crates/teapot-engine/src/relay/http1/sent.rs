//! The request as sent records exactly the body bytes written upstream
//! (bn-1mko).
//!
//! The driver records the request body as sent (`request_sent`) beside the
//! write that carries it, before the loop has written it. Most writes go out
//! whole, but some do not: an early final answer drops the unwritten rest of
//! the piece being written (`Flight::unsent`), a failed write or a timeout
//! drops it, and a write behind a client that went away is never made. The
//! capture is evidence of what teapot sent to the target, so it must hold
//! what crossed, not what was meant to.
//!
//! [`SentBody`] keeps that straight in the loop:
//!
//! - Each upstream write is [`queued`](SentBody::queued) with where its body
//!   data sits (`Action::WriteUpstream::body`), and each socket write is
//!   [`wrote`](SentBody::wrote) as it happens, so the body bytes written are
//!   known at every moment.
//! - A `request_sent` body event goes through [`SentBody::settle`] when it
//!   is recorded: a piece is cut to the bytes written (and no later piece is
//!   recorded, so the record never has a hole), and the body's end says the
//!   length written and `interrupted` when that is less than the driver
//!   wrote.
//! - While the write in progress is unsettled (its rest waits in
//!   `Flight::unsent` for the answer to be looked at), the event is
//!   [`held`](SentBody::hold) until the rest is written or dropped. At most
//!   one piece's events are held: no request event is read meanwhile.
//!
//! The store appends chunks and cannot take one back, so the record is cut
//! before it is sent, never corrected after.
//!
//! Not covered: a request head that was itself cut (an answer or a failure
//! before the head was all written) is still recorded whole; its body is
//! recorded empty.

use std::collections::VecDeque;
use std::ops::Range;

use teapot_core::flow::Completeness;
use teapot_store::record::{BodyContent, MessageKind};

use crate::pipeline::capture::CaptureEvent;

/// Body bytes written upstream for one request, and the `request_sent`
/// events waiting for a write to settle (module docs).
#[derive(Debug, Default)]
pub struct SentBody {
    /// Request bytes handed to the loop to write, framing included: the
    /// offset of the next write.
    queued: u64,
    /// Request bytes written to the current upstream connection.
    wire: u64,
    /// Body data not wholly written yet, as (wire offset, length), in order.
    spans: VecDeque<(u64, u64)>,
    /// Body bytes of spans wholly written.
    whole: u64,
    /// Body offset of the next `request_sent` piece the driver records.
    offered: u64,
    /// A piece was cut: no later piece is recorded.
    cut: bool,
    /// Events waiting for the write in progress to settle.
    held: Vec<CaptureEvent>,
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

    /// `n` more bytes reached the upstream socket.
    pub fn wrote(&mut self, n: usize) {
        self.wire += n as u64;
        while let Some(&(at, len)) = self.spans.front() {
            if self.wire < at + len {
                break;
            }
            self.whole += len;
            self.spans.pop_front();
        }
    }

    /// The request goes out again from its first byte on a fresh connection
    /// (a retry; never with a body: `upstream::pool::may_retry_on_fresh`).
    pub const fn resend(&mut self) {
        self.wire = 0;
    }

    /// Body bytes written so far.
    #[must_use]
    pub fn body_sent(&self) -> u64 {
        self.whole
            + self
                .spans
                .front()
                .map_or(0, |&(at, len)| self.wire.saturating_sub(at).min(len))
    }

    /// True for the events this module adjusts: a `request_sent` piece or
    /// body end.
    #[must_use]
    pub const fn applies(event: &CaptureEvent) -> bool {
        match event {
            CaptureEvent::Chunk(kind, _) => matches!(kind, MessageKind::RequestSent),
            CaptureEvent::Body(body) => matches!(body.kind, MessageKind::RequestSent),
            _ => false,
        }
    }

    /// Holds `event` until the write in progress settles.
    pub fn hold(&mut self, event: CaptureEvent) {
        self.held.push(event);
    }

    /// True while events are held.
    #[must_use]
    pub const fn holds(&self) -> bool {
        !self.held.is_empty()
    }

    /// The held events, in order, to [`settle`](Self::settle) and record.
    pub fn take_held(&mut self) -> Vec<CaptureEvent> {
        std::mem::take(&mut self.held)
    }

    /// `event` as it may be recorded now: a `request_sent` piece cut to the
    /// bytes written (`None`: nothing of it to record), a `request_sent`
    /// body end with the length written. Other events pass unchanged.
    pub fn settle(&mut self, event: CaptureEvent) -> Option<CaptureEvent> {
        match event {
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
                    data.truncate(keep);
                }
                (!data.is_empty()).then_some(CaptureEvent::Chunk(MessageKind::RequestSent, data))
            }
            CaptureEvent::Body(mut body) if body.kind == MessageKind::RequestSent => {
                let sent = self.body_sent();
                if body.observed_len.is_some_and(|meant| sent < meant) {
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

#[cfg(test)]
mod tests {
    use teapot_core::flow::Delivery;

    use super::*;
    use crate::pipeline::capture::BodyRecord;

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

    #[test]
    fn a_whole_write_records_everything_unchanged() {
        let mut s = SentBody::default();
        // A 10-byte head and a 5-byte body in one write.
        s.queued(15, &(10..15));
        s.wrote(15);
        let e = end(BodyContent::Bytes(b"hello".to_vec()), 5);
        assert_eq!(s.settle(e.clone()), Some(e));
    }

    #[test]
    fn a_cut_buffered_write_records_the_body_bytes_that_went() {
        let mut s = SentBody::default();
        s.queued(15, &(10..15));
        s.wrote(8);
        assert_eq!(s.body_sent(), 0, "the head is not even all out");
        s.wrote(5);
        assert_eq!(s.body_sent(), 3);
        let Some(CaptureEvent::Body(b)) = s.settle(end(BodyContent::Bytes(b"hello".to_vec()), 5))
        else {
            panic!("a body end");
        };
        assert_eq!(b.content, BodyContent::Bytes(b"hel".to_vec()));
        assert_eq!(b.observed_len, Some(3));
        assert_eq!(b.completeness, Completeness::Interrupted);
    }

    #[test]
    fn chunked_pieces_count_only_their_data_and_a_cut_ends_the_record() {
        let mut s = SentBody::default();
        // A head, then "3\r\nabc\r\n" and "3\r\ndef\r\n".
        s.queued(4, &(0..0));
        s.queued(8, &(3..6));
        s.queued(8, &(3..6));
        s.wrote(4 + 8);
        assert_eq!(s.settle(piece(b"abc")), Some(piece(b"abc")));
        // Of the second piece: its size line and one data byte.
        s.wrote(4);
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
    fn other_events_pass_and_held_events_come_back_in_order() {
        let mut s = SentBody::default();
        let other = CaptureEvent::Chunk(MessageKind::Request, b"x".to_vec());
        assert!(!SentBody::applies(&other));
        assert_eq!(s.settle(other.clone()), Some(other));
        assert!(SentBody::applies(&piece(b"a")));
        s.hold(piece(b"a"));
        s.hold(piece(b"b"));
        assert!(s.holds());
        assert_eq!(s.take_held(), vec![piece(b"a"), piece(b"b")]);
        assert!(!s.holds());
    }
}
