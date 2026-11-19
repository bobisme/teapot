//! Message reader.
//!
//! Joins head and body reading, reads pipelined messages in
//! order within the bounded read-ahead, and hands back bytes read past the end of
//! a message (next request, tunnel or TLS bytes) to the caller.
//!
//! # Events
//!
//! [`MessageReader::feed`] returns one [`Step`] per call. Each message reads
//! as [`Event::Head`] (with the framing decision's anomalies appended to its
//! list), [`Event::Framing`], any [`Event::BodyChunk`]s, then exactly one of
//! [`Event::End`], [`Event::Malformed`] or [`Event::Interrupted`]. A head
//! over a limit is [`Event::HeadOverLimit`] alone. Splitting the input
//! differently changes only where `BodyChunk`s are cut.
//!
//! # One message at a time
//!
//! After a message's `End` the reader pauses ([`Step::Paused`]): the bytes
//! after it may be a pipelined request, or a tunnel's first bytes after a
//! `CONNECT` or an `Upgrade`, and only the caller knows which once it has
//! the response. While paused, fed bytes are held as read-ahead, at most
//! [`Limits::max_read_ahead`] of them; the rest stay with the caller
//! (`leftover`), which should stop reading until there is room.
//!
//! - [`MessageReader::resume`] (requests) or
//!   [`MessageReader::next_response`] (responses, with the next request's
//!   method) reads the next message, the read-ahead first.
//! - [`MessageReader::take_read_ahead`] hands the held bytes back, for a
//!   tunnel: they are the first bytes of it, and with the caller's
//!   `leftover` they are every byte read past the message. Nothing is ever
//!   dropped.
//!
//! An interim `1xx` response (not `101`) does not pause: the final response
//! for the same request follows.
//!
//! # Stopping
//!
//! After `Malformed`, `HeadOverLimit`, `Interrupted`, a tunnel's `End`, or
//! the end of an until-close body, the reader stops ([`Step::Stopped`]):
//! the bytes after that point are not HTTP for this connection, and are
//! handed back untouched.
//!
//! # End of input
//!
//! When the peer closes, call [`MessageReader::close`] until it returns
//! `None`: it ends an until-close body, reports a cut-short head or body as
//! [`Event::Interrupted`], and returns nothing for a close between messages.
//!
//! Owner: bn-3gj.

use super::body::{BodyError, BodyReader, Interrupted, Malformed, Outcome};
use super::event::Event;
use super::framing::{Framing, decide_request, decide_response};
use super::head::{Feed, HeadParser, MessageKind};
use super::limits::Limits;

/// Why the reader stopped for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stop {
    /// The connection became a tunnel (`2xx` to `CONNECT`, `101`).
    Tunnel,
    /// The framing was ambiguous or broke.
    Malformed,
    /// A head went over a limit.
    HeadOverLimit,
    /// The peer closed mid-message.
    Interrupted,
    /// The peer closed: between messages, or ending an until-close body.
    Closed,
}

/// The result of one [`MessageReader::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "`leftover` holds bytes past the event, which must be fed again or handed on"]
pub enum Step<'a> {
    /// Every byte was taken; nothing to report yet.
    NeedMore,
    /// Something was read. `consumed` bytes of this input went into it (0
    /// when it came from bytes taken earlier); `leftover` is the rest of
    /// the input, to feed next.
    Event {
        /// What was read.
        event: Event,
        /// Bytes of this input taken.
        consumed: usize,
        /// `input[consumed..]`.
        leftover: &'a [u8],
    },
    /// The message ended and the reader waits for `resume` or
    /// `next_response`. `consumed` bytes went into the read-ahead; a
    /// non-empty `leftover` means the read-ahead is full.
    Paused {
        /// Bytes of this input added to the read-ahead.
        consumed: usize,
        /// The bytes that did not fit.
        leftover: &'a [u8],
    },
    /// The reader stopped. `leftover` is the whole input, untouched, and
    /// [`MessageReader::take_read_ahead`] has any bytes held before.
    Stopped {
        /// Why.
        stop: Stop,
        /// The input, untouched.
        leftover: &'a [u8],
    },
}

#[derive(Debug, Clone)]
enum State {
    Head,
    /// The head was reported; the framing event is next.
    Framing {
        framing: Framing,
        interim: bool,
    },
    Body(Box<BodyReader>),
    /// An event to report next, then the state after it.
    Emit(Box<Event>, After),
    Paused,
    Stopped(Stop),
}

/// What follows an emitted event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    /// The next head on the same exchange (after an interim `1xx`).
    Head,
    Paused,
    Stopped(Stop),
}

impl After {
    const fn state(self) -> State {
        match self {
            Self::Head => State::Head,
            Self::Paused => State::Paused,
            Self::Stopped(stop) => State::Stopped(stop),
        }
    }
}

/// Sans-io reader of the HTTP/1 messages on one side of a connection.
#[derive(Debug, Clone)]
pub struct MessageReader {
    kind: MessageKind,
    limits: Limits,
    head: HeadParser,
    /// The method of the request the next response answers (responses only).
    method: Vec<u8>,
    state: State,
    /// Bytes past the last message, held while paused.
    ahead: Vec<u8>,
}

impl MessageReader {
    /// A reader for the requests a client sends.
    #[must_use]
    pub const fn requests(limits: Limits) -> Self {
        Self::new(MessageKind::Request, Vec::new(), limits)
    }

    /// A reader for the responses a server sends; `method` is the method of
    /// the first request (exact case), which decides whether the response
    /// can have a body.
    #[must_use]
    pub fn responses(method: &[u8], limits: Limits) -> Self {
        Self::new(MessageKind::Response, method.to_vec(), limits)
    }

    const fn new(kind: MessageKind, method: Vec<u8>, limits: Limits) -> Self {
        Self {
            kind,
            limits,
            head: HeadParser::new(kind, limits),
            method,
            state: State::Head,
            ahead: Vec::new(),
        }
    }

    /// Requests or responses.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// True while waiting for `resume` or `next_response`.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        matches!(self.state, State::Paused)
    }

    /// Why the reader stopped, when it has.
    #[must_use]
    pub const fn stopped(&self) -> Option<Stop> {
        match self.state {
            State::Stopped(stop) => Some(stop),
            _ => None,
        }
    }

    /// Bytes held past the last message.
    #[must_use]
    pub const fn read_ahead_len(&self) -> usize {
        self.ahead.len()
    }

    /// Every byte the reader holds: the partial head, the read-ahead and
    /// the chunked decoder's line buffers. Bounded by the limits.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        let body = match &self.state {
            State::Body(reader) => reader.buffered_len(),
            _ => 0,
        };
        self.head.buffered().len() + self.ahead.len() + body
    }

    /// Reads the next request (request side). The read-ahead is read first.
    /// Returns false, and changes nothing, unless the reader was paused.
    pub fn resume(&mut self) -> bool {
        if self.is_paused() {
            self.state = State::Head;
            true
        } else {
            false
        }
    }

    /// Reads the response to the next request, whose method is `method`
    /// (response side). As [`resume`](Self::resume) otherwise.
    pub fn next_response(&mut self, method: &[u8]) -> bool {
        if self.is_paused() {
            method.clone_into(&mut self.method);
            self.state = State::Head;
            true
        } else {
            false
        }
    }

    /// Hands back the read-ahead: for a tunnel, its first bytes. Bytes held
    /// before the caller's own `leftover`.
    pub fn take_read_ahead(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.ahead)
    }

    /// Feeds the next bytes (see the module docs). Never panics; holds at
    /// most the limits' worth of bytes.
    pub fn feed<'a>(&mut self, input: &'a [u8]) -> Step<'a> {
        if let Some(event) = self.drain_ahead() {
            return Step::Event {
                event,
                consumed: 0,
                leftover: input,
            };
        }
        match self.state {
            State::Paused => {
                let room = self.limits.max_read_ahead.saturating_sub(self.ahead.len());
                let take = room.min(input.len());
                self.ahead.extend_from_slice(&input[..take]);
                return Step::Paused {
                    consumed: take,
                    leftover: &input[take..],
                };
            }
            State::Stopped(stop) => {
                return Step::Stopped {
                    stop,
                    leftover: input,
                };
            }
            _ => {}
        }
        match self.advance(input) {
            (Some(event), consumed) => Step::Event {
                event,
                consumed,
                leftover: &input[consumed..],
            },
            (None, consumed) => {
                debug_assert_eq!(consumed, input.len());
                Step::NeedMore
            }
        }
    }

    /// The peer closed (see the module docs). Call until it returns `None`.
    /// While paused it returns `None` and changes nothing: resume first.
    pub fn close(&mut self) -> Option<Event> {
        if let Some(event) = self.drain_ahead() {
            return Some(event);
        }
        match std::mem::replace(&mut self.state, State::Stopped(Stop::Closed)) {
            State::Head => {
                if self.head.is_idle() {
                    None
                } else {
                    self.state = State::Stopped(Stop::Interrupted);
                    Some(Event::Interrupted(Box::new(Interrupted::Head {
                        raw: self.head.take_buffered(),
                    })))
                }
            }
            state @ (State::Framing { .. } | State::Emit(..)) => {
                self.state = state;
                self.advance(&[]).0
            }
            State::Body(mut reader) => match reader.close() {
                Ok(end) => Some(Event::End(Box::new(end.unwrap_or_default()))),
                Err(interrupted) => {
                    self.state = State::Stopped(Stop::Interrupted);
                    Some(Event::Interrupted(Box::new(interrupted)))
                }
            },
            state @ (State::Paused | State::Stopped(_)) => {
                self.state = state;
                None
            }
        }
    }

    /// While running, reads the held read-ahead first; returns its first
    /// event. Keeps whatever it did not take.
    fn drain_ahead(&mut self) -> Option<Event> {
        if self.ahead.is_empty() || matches!(self.state, State::Paused | State::Stopped(_)) {
            return None;
        }
        let mut ahead = std::mem::take(&mut self.ahead);
        let (event, used) = self.advance(&ahead);
        ahead.drain(..used);
        // Anything fed while this ran (nothing can be) would go after it.
        ahead.append(&mut self.ahead);
        self.ahead = ahead;
        event
    }

    /// Reads at most one event from `input`: the event, if any, and the
    /// bytes taken. With no event every byte was taken.
    fn advance(&mut self, input: &[u8]) -> (Option<Event>, usize) {
        match std::mem::replace(&mut self.state, State::Stopped(Stop::Closed)) {
            State::Head => self.read_head(input),
            State::Framing { framing, interim } => {
                self.state = self.after_framing(&framing, interim);
                (Some(Event::Framing(framing)), 0)
            }
            State::Body(mut reader) => {
                let read = reader.read(input);
                let next = match read.outcome {
                    None => State::Body(reader),
                    Some(Outcome::End(end)) => {
                        State::Emit(Box::new(Event::End(end)), After::Paused)
                    }
                    Some(Outcome::Malformed(malformed)) => State::Emit(
                        Box::new(Event::Malformed(malformed)),
                        After::Stopped(Stop::Malformed),
                    ),
                };
                if !read.data.is_empty() {
                    self.state = next;
                    return (Some(Event::BodyChunk(read.data)), read.consumed);
                }
                match next {
                    State::Emit(event, after) => {
                        self.state = after.state();
                        (Some(*event), read.consumed)
                    }
                    other => {
                        self.state = other;
                        (None, read.consumed)
                    }
                }
            }
            State::Emit(event, after) => {
                self.state = after.state();
                (Some(*event), 0)
            }
            state @ (State::Paused | State::Stopped(_)) => {
                self.state = state;
                (None, 0)
            }
        }
    }

    fn read_head(&mut self, input: &[u8]) -> (Option<Event>, usize) {
        let done = match self.head.feed(input) {
            Feed::NeedMore => {
                self.state = State::Head;
                return (None, input.len());
            }
            Feed::Done(done) => done,
        };
        match done.event {
            Event::Head(mut head) => {
                let decision = match self.kind {
                    MessageKind::Request => decide_request(&head),
                    MessageKind::Response => decide_response(&head, &self.method),
                };
                head.anomalies.extend(decision.anomalies);
                head.anomalies.sort_by_key(|a| a.offset);
                let interim = self.kind == MessageKind::Response
                    && head
                        .start
                        .status_line()
                        .is_some_and(|l| (100..200).contains(&l.status) && l.status != 101);
                self.state = State::Framing {
                    framing: decision.framing,
                    interim,
                };
                (Some(Event::Head(head)), done.consumed)
            }
            other => {
                self.state = State::Stopped(Stop::HeadOverLimit);
                (Some(other), done.consumed)
            }
        }
    }

    /// The state after the framing event.
    fn after_framing(&self, framing: &Framing, interim: bool) -> State {
        let empty_end = || Box::new(Event::End(Box::default()));
        match framing {
            Framing::Ambiguous(anomaly) => State::Emit(
                Box::new(Event::Malformed(Box::new(Malformed {
                    error: BodyError::AmbiguousFraming(anomaly.kind),
                    anomaly: anomaly.clone(),
                    body_len: 0,
                    wire_len: 0,
                }))),
                After::Stopped(Stop::Malformed),
            ),
            Framing::Tunnel => State::Emit(empty_end(), After::Stopped(Stop::Tunnel)),
            Framing::Empty | Framing::FixedLength(0) => {
                let after = if interim { After::Head } else { After::Paused };
                State::Emit(empty_end(), after)
            }
            Framing::FixedLength(_) | Framing::Chunked | Framing::UntilClose => {
                BodyReader::for_framing(framing, self.limits).map_or_else(
                    || State::Emit(empty_end(), After::Paused),
                    |reader| State::Body(Box::new(reader)),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests;
