//! Codec events: `Head`, `Framing`, `BodyChunk`, `End`, `Malformed`, `Interrupted`.
//!
//! One enum for everything the codec reports while reading a message, in the
//! order the bytes arrive. bn-136 ships the head events; bn-3gj adds the body
//! events as new variants. The enum is `#[non_exhaustive]` and each variant
//! carries one boxed or small payload, so adding variants does not change
//! the ones already here.
//!
//! A message reads as `Head`, `Framing`, any number of `BodyChunk`s, then
//! one of `End`, `Malformed` or `Interrupted` (`codec::reader`).
//!
//! Owner: bn-136 (head events). bn-3gj adds the body events.

use super::body::{End, Interrupted, Malformed};
use super::framing::Framing;
use super::head::{Head, HeadOverLimit};

/// Something the codec read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A complete head: start line, headers, the exact bytes and every
    /// oddity found. The body (if any) follows; bn-3gj decides its framing.
    Head(Box<Head>),
    /// The head went over a limit before it ended. Carries everything
    /// captured up to the limit. Nothing after it can be assigned to a
    /// message, so the connection must be closed (plan 6.2).
    HeadOverLimit(Box<HeadOverLimit>),
    /// The framing decided for the head just reported; always the event
    /// right after a [`Event::Head`] (bn-3gj). An ambiguous framing is
    /// followed by [`Event::Malformed`] and never by a body.
    Framing(Framing),
    /// Decoded body bytes, in order: chunk framing removed, content coding
    /// kept. Never more than the input fed in one call; a body arrives in
    /// as many pieces as the reads cut it into (bn-3gj).
    BodyChunk(Vec<u8>),
    /// The message ended: lengths, and the trailers of a chunked body
    /// (bn-3gj).
    End(Box<End>),
    /// The framing is ambiguous or the body's framing broke. Nothing after
    /// it belongs to a message: close the connection (bn-3gj).
    Malformed(Box<Malformed>),
    /// The peer closed before the message ended (bn-3gj).
    Interrupted(Box<Interrupted>),
}

impl Event {
    /// The head, when this is a complete head.
    #[must_use]
    pub fn as_head(&self) -> Option<&Head> {
        if let Self::Head(head) = self {
            Some(head)
        } else {
            None
        }
    }

    /// The limit error, when this is one.
    #[must_use]
    pub fn as_over_limit(&self) -> Option<&HeadOverLimit> {
        if let Self::HeadOverLimit(over) = self {
            Some(over)
        } else {
            None
        }
    }
}
