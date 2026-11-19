//! Codec events: `Head`, `BodyChunk`, `End`, `Malformed`, `Interrupted`.
//!
//! One enum for everything the codec reports while reading a message, in the
//! order the bytes arrive. bn-136 ships the head events; bn-3gj adds the body
//! events as new variants. The enum is `#[non_exhaustive]` and each variant
//! carries one boxed or small payload, so adding variants does not change
//! the ones already here.
//!
//! Owner: bn-136 (head events). bn-3gj adds the body events.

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
    // bn-3gj: BodyChunk, End, Malformed, Interrupted.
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
