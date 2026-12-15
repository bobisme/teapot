//! Buffered body phase; every edit recorded (client bytes and upstream bytes).
//!
//! A buffered body is held in a [`BodyBuffer`], never past the buffer limit.
//! When the message ends, the body stages run on the working copy of the
//! message and its body. What the stages changed is found by comparing the
//! working copy with the message as received ([`request_edit`],
//! [`response_edited`]), not by trusting the stages to say so: the result
//! drives the request's provenance (`provenance`), and the flow keeps the
//! message as received and as sent either way (`driver`).
//!
//! Owner: bn-3ad.

use teapot_core::flow::{ConnectionFacts, Destination, Request, Response};

use super::provenance::EditScope;
use super::stage::{RequestEdit, ResponseEdit, SentBody, StageOutcome, Stages};

/// A body held whole for the body stages, bounded by the buffer limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyBuffer {
    bytes: Vec<u8>,
    limit: u64,
}

/// The buffer limit would be passed; nothing was added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the body passed the buffer limit")]
pub struct OverLimit;

impl BodyBuffer {
    /// An empty buffer holding at most `limit` bytes.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    /// Appends `chunk`.
    ///
    /// # Errors
    ///
    /// [`OverLimit`] when the body would pass the limit; the buffer is
    /// unchanged.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), OverLimit> {
        let len = (self.bytes.len() as u64).saturating_add(chunk.len() as u64);
        if len > self.limit {
            return Err(OverLimit);
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// The bytes held.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes held, taken out.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// What the stages changed in a request: the destination, else the start
/// line, headers, trailers or body, else nothing.
#[must_use]
pub fn request_edit(
    received: &Request,
    received_body: Option<&[u8]>,
    working: &Request,
    working_body: Option<&[u8]>,
    original: &Destination,
    destination: &Destination,
) -> EditScope {
    if destination != original {
        EditScope::Destination
    } else if received.line != working.line
        || received.headers != working.headers
        || received.trailers != working.trailers
        || received_body != working_body
    {
        EditScope::Content
    } else {
        EditScope::None
    }
}

/// True when the stages changed the response.
#[must_use]
pub fn response_edited(
    received: &Response,
    received_body: Option<&[u8]>,
    working: &Response,
    working_body: Option<&[u8]>,
) -> bool {
    received.line != working.line
        || received.headers != working.headers
        || received.trailers != working.trailers
        || received_body != working_body
}

/// Runs the request body hooks in order on the working request and body,
/// from the stage at `from` (0 for all; after a hold, the one after the stage
/// that held). Returns the first outcome that is not `Continue` and the
/// position of the stage that gave it, or `Continue`.
pub(crate) fn run_request_body(
    stages: &Stages,
    from: usize,
    request: &mut Request,
    body: &mut Option<Vec<u8>>,
    (destination, original): (&mut Destination, &Destination),
    tags: &mut Vec<String>,
    facts: &ConnectionFacts,
) -> (StageOutcome, usize) {
    for (at, stage) in stages.request_order().enumerate().skip(from) {
        let mut edit = RequestEdit {
            request,
            body: Some(body),
            destination,
            original,
            tags,
            stream: None,
            facts,
            clearance: None,
        };
        let outcome = stage.request_body(&mut edit);
        if outcome != StageOutcome::Continue {
            return (outcome, at);
        }
    }
    (StageOutcome::Continue, 0)
}

/// Runs the response body hooks in order. As [`run_request_body`].
pub(crate) fn run_response_body(
    stages: &Stages,
    from: usize,
    request: &Request,
    response: &mut Response,
    body: &mut Option<Vec<u8>>,
    tags: &mut Vec<String>,
    (facts, destination, request_body, provenance): (
        &ConnectionFacts,
        Option<&Destination>,
        SentBody<'_>,
        teapot_core::flow::Provenance,
    ),
) -> (StageOutcome, usize) {
    for (at, stage) in stages.response_order().enumerate().skip(from) {
        let mut edit = ResponseEdit {
            request,
            request_body,
            response,
            body: Some(body),
            tags,
            stream: None,
            facts,
            destination,
            prefix: None,
            challenge: None,
            provenance,
        };
        let outcome = stage.response_body(&mut edit);
        if outcome != StageOutcome::Continue {
            return (outcome, at);
        }
    }
    (StageOutcome::Continue, 0)
}

/// The tags the stages give a request whose body is streamed although some
/// stage wanted it whole (`Stage::request_streamed`, bn-1he).
pub(crate) fn request_streamed_tags(
    stages: &Stages,
    request: &mut Request,
    (destination, original): (&mut Destination, &Destination),
    facts: &ConnectionFacts,
) -> Vec<String> {
    let mut tags = Vec::new();
    let mut scratch = Vec::new();
    for stage in stages.request_order() {
        let edit = RequestEdit {
            request,
            body: None,
            destination,
            original,
            tags: &mut scratch,
            stream: None,
            facts,
            clearance: None,
        };
        tags.extend(stage.request_streamed(&edit));
    }
    tags
}

/// As [`request_streamed_tags`], for a response.
pub(crate) fn response_streamed_tags(
    stages: &Stages,
    request: &Request,
    response: &mut Response,
    (facts, destination, provenance): (
        &ConnectionFacts,
        Option<&Destination>,
        teapot_core::flow::Provenance,
    ),
) -> Vec<String> {
    let mut tags = Vec::new();
    let mut scratch = Vec::new();
    for stage in stages.response_order() {
        let edit = ResponseEdit {
            request,
            request_body: SentBody::NotHeld,
            response,
            body: None,
            tags: &mut scratch,
            stream: None,
            facts,
            destination,
            prefix: None,
            challenge: None,
            provenance,
        };
        tags.extend(stage.response_streamed(&edit));
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_stops_at_the_limit_and_keeps_what_it_had() {
        let mut buffer = BodyBuffer::new(5);
        assert_eq!(buffer.push(b"abc"), Ok(()));
        assert_eq!(buffer.push(b"def"), Err(OverLimit));
        assert_eq!(buffer.as_bytes(), b"abc");
        assert_eq!(buffer.push(b"de"), Ok(()));
        assert_eq!(buffer.into_bytes(), b"abcde");
    }
}
