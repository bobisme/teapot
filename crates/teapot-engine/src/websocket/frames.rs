//! The sans-I/O frame observer: one per direction, fed the relayed bytes
//! exactly as they pass, yielding the messages they carry (RFC 6455 section
//! 5).
//!
//! It never changes what is relayed: the relay copies the bytes unchanged and
//! hands this observer a view of them. So it decodes for capture only:
//!
//! - **Messages, not frames.** Fragments are joined; a control frame (ping,
//!   pong, close) between fragments is its own message, in the order it
//!   completed.
//! - **Masking removed** from the captured copy of a client frame.
//! - **Bounded.** A message's captured payload stops at the capture cap; the
//!   rest is counted (`observed_len`) and the message is
//!   [`Completeness::Truncated`]. Frame lengths are counters, never
//!   allocations: a frame that declares 2^62 bytes costs nothing until bytes
//!   arrive, and then at most the cap.
//! - **Tolerant.** A protocol violation (wrong masking for the direction,
//!   reserved bits, an unknown opcode, a fragmented or long control frame, a
//!   continuation with nothing to continue, a new message inside a
//!   fragmented one, a frame after close, a 64-bit length with its top bit
//!   set) stops capture for this direction, once, with a [`Violation`]. The
//!   relay goes on; the bytes after it are not parsed.
//! - **Split-invariant.** Any split of the byte stream into `feed` calls
//!   yields the same messages (property-tested below).
//!
//! `permessage-deflate`: the relay strips the offer from the handshake (plan
//! 6.3), so compression is not negotiated. A server that answers with an
//! extension anyway gets an observer with `compressed_ok`: a data message
//! whose first frame has RSV1 set is captured as the compressed bytes on the
//! wire and flagged [`Captured::compressed`] (the flow is tagged). It is not
//! inflated: with context takeover (the default) each message depends on all
//! the ones before it, and teapot's decoders (`teapot_core::decode`) are
//! one-shot.
//!
//! Owner: bn-qap.

use teapot_core::flow::{Completeness, WsDirection, WsOpcode};

/// Longest frame header: 2 bytes, 8 of extended length, 4 of mask key.
const MAX_HEADER: usize = 14;
/// Longest control frame payload (RFC 6455 section 5.5).
const MAX_CONTROL: u64 = 125;
/// Most bytes reserved up front for a message, whatever its frame declares.
const RESERVE: u64 = 64 * 1024;

/// Why capture stopped for one direction. Each has a short `code` for the
/// flow's tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Violation {
    /// A client frame without a mask.
    #[error("a client frame is not masked")]
    UnmaskedClientFrame,
    /// A server frame with a mask.
    #[error("a server frame is masked")]
    MaskedServerFrame,
    /// RSV2 or RSV3 set, or RSV1 without a negotiated extension (or on a
    /// control or continuation frame).
    #[error("a reserved bit is set")]
    ReservedBits,
    /// Opcode 3 to 7 or 11 to 15.
    #[error("unknown opcode {0}")]
    UnknownOpcode(u8),
    /// A control frame without FIN.
    #[error("a control frame is fragmented")]
    FragmentedControl,
    /// A control frame over 125 bytes.
    #[error("a control frame is longer than 125 bytes")]
    LongControl,
    /// A continuation frame with no message to continue.
    #[error("a continuation frame with no message to continue")]
    StrayContinuation,
    /// A text or binary frame while a fragmented message is still open.
    #[error("a new message started inside a fragmented one")]
    InterleavedMessage,
    /// A frame after this direction's close frame.
    #[error("a frame after the close frame")]
    FrameAfterClose,
    /// A 64-bit length with the most significant bit set.
    #[error("a frame length with its top bit set")]
    BadLength,
}

impl Violation {
    /// Short kebab-case name for tags and logs.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnmaskedClientFrame => "unmasked-client-frame",
            Self::MaskedServerFrame => "masked-server-frame",
            Self::ReservedBits => "reserved-bits",
            Self::UnknownOpcode(_) => "unknown-opcode",
            Self::FragmentedControl => "fragmented-control",
            Self::LongControl => "long-control",
            Self::StrayContinuation => "stray-continuation",
            Self::InterleavedMessage => "interleaved-message",
            Self::FrameAfterClose => "frame-after-close",
            Self::BadLength => "bad-length",
        }
    }
}

/// One message as captured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    /// Its opcode (the first frame's, for a fragmented message).
    pub opcode: WsOpcode,
    /// The payload, unmasked, at most the capture cap.
    pub payload: Vec<u8>,
    /// Payload bytes seen, across every fragment.
    pub observed_len: u64,
    /// `Complete`; `Truncated` past the cap; `Interrupted` when the stream
    /// ended inside the message.
    pub completeness: Completeness,
    /// The first frame had RSV1 set with an extension negotiated: the
    /// payload is the compressed bytes as they went.
    pub compressed: bool,
}

impl Captured {
    /// A close message's status code and reason, when its payload has them
    /// (RFC 6455 section 5.5.1). The reason is lossy UTF-8.
    #[must_use]
    pub fn close_code_and_reason(&self) -> Option<(u16, String)> {
        close_code_and_reason(&self.payload).filter(|_| self.opcode == WsOpcode::Close)
    }
}

/// The status code and reason of a close payload: `None` when it has fewer
/// than two bytes.
#[must_use]
pub fn close_code_and_reason(payload: &[u8]) -> Option<(u16, String)> {
    let (code, reason) = payload.split_first_chunk::<2>()?;
    Some((
        u16::from_be_bytes(*code),
        String::from_utf8_lossy(reason).into_owned(),
    ))
}

/// Where one frame lies in the stream fed to an observer (bn-2nel: the
/// relay holds a message's frames while a `websocket_message` hook decides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSpan {
    /// Offset of the frame's first header byte, from the first byte fed.
    pub start: u64,
    /// Offset just past its last payload byte.
    pub end: u64,
    /// A control frame (close, ping, pong).
    pub control: bool,
    /// FIN was set.
    pub fin: bool,
}

/// What the observer found in the bytes it was fed, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    /// A whole (or truncated, or interrupted) message.
    Message(Captured),
    /// Capture stopped for this direction; nothing more comes from it.
    Stopped(Violation),
}

/// A message being put together.
#[derive(Debug)]
struct Assembly {
    opcode: WsOpcode,
    payload: Vec<u8>,
    observed: u64,
    compressed: bool,
}

impl Assembly {
    fn new(opcode: WsOpcode, compressed: bool, declared: u64, cap: u64) -> Self {
        let reserve = usize::try_from(declared.min(cap).min(RESERVE)).unwrap_or(0);
        Self {
            opcode,
            payload: Vec::with_capacity(reserve),
            observed: 0,
            compressed,
        }
    }

    /// Appends unmasked bytes, keeping at most `cap`.
    fn push(&mut self, bytes: &[u8], cap: u64) {
        self.observed = self.observed.saturating_add(bytes.len() as u64);
        let room =
            usize::try_from(cap.saturating_sub(self.payload.len() as u64)).unwrap_or(usize::MAX);
        let keep = bytes.len().min(room);
        self.payload.extend_from_slice(&bytes[..keep]);
    }

    fn finish(self, ended_early: bool) -> Captured {
        let completeness = if ended_early {
            Completeness::Interrupted
        } else if self.observed > self.payload.len() as u64 {
            Completeness::Truncated
        } else {
            Completeness::Complete
        };
        Captured {
            opcode: self.opcode,
            payload: self.payload,
            observed_len: self.observed,
            completeness,
            compressed: self.compressed,
        }
    }
}

/// Where the observer is in the stream.
#[derive(Debug)]
enum State {
    /// Reading a frame header: `have` bytes of it so far.
    Header { buf: [u8; MAX_HEADER], have: usize },
    /// Inside a frame's payload.
    Payload {
        remaining: u64,
        mask: Option<[u8; 4]>,
        /// Payload bytes of this frame already seen (for the mask phase).
        at: u64,
        control: bool,
        fin: bool,
    },
    /// A violation was found: nothing more is parsed.
    Stopped,
}

const fn fresh_header() -> State {
    State::Header {
        buf: [0; MAX_HEADER],
        have: 0,
    }
}

/// Frame header fields.
#[derive(Debug, Clone, Copy)]
struct FrameHead {
    fin: bool,
    rsv1: bool,
    rsv23: bool,
    opcode: u8,
    len: u64,
    mask: Option<[u8; 4]>,
}

/// The observer for one direction (module docs).
#[derive(Debug)]
pub struct Observer {
    direction: WsDirection,
    cap: u64,
    compressed_ok: bool,
    state: State,
    data: Option<Assembly>,
    control: Option<Assembly>,
    closed: bool,
    /// Bytes fed so far.
    pos: u64,
    /// Where the frame being read began.
    frame_start: u64,
    /// bn-2nel: the frames completed, when asked for ([`Observer::track`]).
    spans: Option<Vec<FrameSpan>>,
}

impl Observer {
    /// An observer for `direction`, keeping at most `cap` payload bytes per
    /// message. `compressed_ok`: an extension was negotiated, so RSV1 on a
    /// message's first frame is allowed (and marks it compressed).
    #[must_use]
    pub const fn new(direction: WsDirection, cap: u64, compressed_ok: bool) -> Self {
        Self {
            direction,
            cap,
            compressed_ok,
            state: fresh_header(),
            data: None,
            control: None,
            closed: false,
            pos: 0,
            frame_start: 0,
            spans: None,
        }
    }

    /// bn-2nel: from now on, record where each completed frame lies
    /// ([`Observer::take_spans`]), in the order they complete. Call before
    /// the first `feed`.
    #[must_use]
    pub fn track(mut self) -> Self {
        self.spans = Some(Vec::new());
        self
    }

    /// The frames completed since the last call (empty when not tracking).
    pub fn take_spans(&mut self) -> Vec<FrameSpan> {
        self.spans.as_mut().map_or_else(Vec::new, std::mem::take)
    }

    pub(crate) fn tracked_span_count(&self) -> usize {
        self.spans.as_ref().map_or(0, Vec::len)
    }

    pub(crate) fn clear_spans(&mut self) {
        if let Some(spans) = self.spans.as_mut() {
            spans.clear();
        }
    }

    /// Starts frame-span tracking at a verified protocol boundary. Existing
    /// tracked spans, if any, are preserved.
    pub(crate) fn start_tracking(&mut self) {
        self.spans.get_or_insert_with(Vec::new);
    }

    /// True only between frames and between data messages. A live operator
    /// rule may begin holding at this point without capturing a suffix of a
    /// frame or fragmented message whose prefix was already relayed.
    #[must_use]
    pub(crate) const fn at_message_boundary(&self) -> bool {
        matches!(self.state, State::Header { have: 0, .. })
            && self.data.is_none()
            && self.control.is_none()
            && !self.closed
    }

    /// Bytes already observed. A hold that starts at a protocol boundary
    /// uses this as its first retained stream offset.
    #[must_use]
    pub(crate) const fn position(&self) -> u64 {
        self.pos
    }

    /// True once a violation stopped capture.
    #[must_use]
    pub const fn is_stopped(&self) -> bool {
        matches!(self.state, State::Stopped)
    }

    /// Feeds the next relayed bytes; what they complete is pushed to `out`.
    pub fn feed(&mut self, mut bytes: &[u8], out: &mut Vec<Observed>) {
        while !bytes.is_empty() {
            match &mut self.state {
                State::Stopped => return,
                State::Header { buf, have } => {
                    if *have == 0 {
                        self.frame_start = self.pos;
                    }
                    let need = header_len(&buf[..*have]);
                    let take = (need - *have).min(bytes.len());
                    buf[*have..*have + take].copy_from_slice(&bytes[..take]);
                    *have += take;
                    bytes = &bytes[take..];
                    self.pos += take as u64;
                    // Two bytes tell the full length; take the rest next turn.
                    if *have == need && header_len(&buf[..*have]) == need {
                        let head = parse_head(&buf[..need]);
                        self.start_frame(head, out);
                    }
                }
                State::Payload {
                    remaining,
                    mask,
                    at,
                    control,
                    ..
                } => {
                    let take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(bytes.len());
                    let target = if *control {
                        self.control.as_mut()
                    } else {
                        self.data.as_mut()
                    };
                    if let Some(target) = target {
                        push_unmasked(target, &bytes[..take], *mask, *at, self.cap);
                    }
                    *remaining -= take as u64;
                    *at += take as u64;
                    bytes = &bytes[take..];
                    self.pos += take as u64;
                    if *remaining == 0 {
                        self.end_frame(out);
                    }
                }
            }
        }
    }

    /// The stream ended (closed or failed): a message left open is pushed as
    /// interrupted. Feeding after this is not meaningful.
    pub fn finish(&mut self, out: &mut Vec<Observed>) {
        if self.is_stopped() {
            return;
        }
        // A control frame cut short first: it began after the open data
        // message's last fragment.
        if let Some(control) = self.control.take() {
            out.push(Observed::Message(control.finish(true)));
        }
        if let Some(data) = self.data.take() {
            out.push(Observed::Message(data.finish(true)));
        }
        self.state = State::Stopped;
    }

    fn stop(&mut self, violation: Violation, out: &mut Vec<Observed>) {
        self.state = State::Stopped;
        self.data = None;
        self.control = None;
        out.push(Observed::Stopped(violation));
    }

    /// A whole header arrived: check it and enter the payload.
    fn start_frame(&mut self, head: FrameHead, out: &mut Vec<Observed>) {
        if let Err(violation) = self.check(&head) {
            return self.stop(violation, out);
        }
        let control = head.opcode >= 8;
        if control {
            let opcode = match head.opcode {
                8 => WsOpcode::Close,
                9 => WsOpcode::Ping,
                _ => WsOpcode::Pong,
            };
            self.control = Some(Assembly::new(opcode, false, head.len, self.cap));
        } else if head.opcode != 0 {
            let opcode = if head.opcode == 1 {
                WsOpcode::Text
            } else {
                WsOpcode::Binary
            };
            self.data = Some(Assembly::new(opcode, head.rsv1, head.len, self.cap));
        }
        self.state = State::Payload {
            remaining: head.len,
            mask: head.mask,
            at: 0,
            control,
            fin: head.fin,
        };
        if head.len == 0 {
            self.end_frame(out);
        }
    }

    const fn check(&self, head: &FrameHead) -> Result<(), Violation> {
        if self.closed {
            return Err(Violation::FrameAfterClose);
        }
        match (self.direction, head.mask.is_some()) {
            (WsDirection::ClientToServer, false) => return Err(Violation::UnmaskedClientFrame),
            (WsDirection::ServerToClient, true) => return Err(Violation::MaskedServerFrame),
            _ => {}
        }
        if head.len >> 63 != 0 {
            return Err(Violation::BadLength);
        }
        let starts_data = matches!(head.opcode, 1 | 2);
        if head.rsv23 || (head.rsv1 && !(self.compressed_ok && starts_data)) {
            return Err(Violation::ReservedBits);
        }
        match head.opcode {
            0 if self.data.is_none() => Err(Violation::StrayContinuation),
            1 | 2 if self.data.is_some() => Err(Violation::InterleavedMessage),
            8..=10 if !head.fin => Err(Violation::FragmentedControl),
            8..=10 if head.len > MAX_CONTROL => Err(Violation::LongControl),
            0..=2 | 8..=10 => Ok(()),
            other => Err(Violation::UnknownOpcode(other)),
        }
    }

    /// The current frame's payload is all in.
    fn end_frame(&mut self, out: &mut Vec<Observed>) {
        let State::Payload { control, fin, .. } = self.state else {
            return;
        };
        self.state = fresh_header();
        if let Some(spans) = self.spans.as_mut() {
            spans.push(FrameSpan {
                start: self.frame_start,
                end: self.pos,
                control,
                fin,
            });
        }
        if control {
            if let Some(message) = self.control.take() {
                if message.opcode == WsOpcode::Close {
                    self.closed = true;
                }
                out.push(Observed::Message(message.finish(false)));
            }
        } else if fin && let Some(message) = self.data.take() {
            out.push(Observed::Message(message.finish(false)));
        }
    }
}

/// The full header length implied by its first bytes (2 until the second
/// byte is known).
fn header_len(have: &[u8]) -> usize {
    let Some(&second) = have.get(1) else {
        return 2;
    };
    let ext = match second & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = if second & 0x80 == 0 { 0 } else { 4 };
    2 + ext + mask
}

/// Parses a whole header (`header_len` bytes).
fn parse_head(buf: &[u8]) -> FrameHead {
    let (first, second) = (buf[0], buf[1]);
    let (len, at) = match second & 0x7f {
        126 => (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
        127 => {
            let mut eight = [0_u8; 8];
            eight.copy_from_slice(&buf[2..10]);
            (u64::from_be_bytes(eight), 10)
        }
        n => (u64::from(n), 2),
    };
    let mask = (second & 0x80 != 0).then(|| [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
    FrameHead {
        fin: first & 0x80 != 0,
        rsv1: first & 0x40 != 0,
        rsv23: first & 0x30 != 0,
        opcode: first & 0x0f,
        len,
        mask,
    }
}

/// Unmasks `bytes` (payload offset `at` in its frame) into `target`, within
/// the cap. Only the kept bytes are copied.
fn push_unmasked(target: &mut Assembly, bytes: &[u8], mask: Option<[u8; 4]>, at: u64, cap: u64) {
    let Some(key) = mask else {
        return target.push(bytes, cap);
    };
    let room =
        usize::try_from(cap.saturating_sub(target.payload.len() as u64)).unwrap_or(usize::MAX);
    let kept = bytes.len().min(room);
    // The phase of the mask at `at`: only its low two bits matter.
    let phase = usize::from(u8::try_from(at % 4).unwrap_or(0));
    let start = target.payload.len();
    target.payload.extend_from_slice(&bytes[..kept]);
    for (i, byte) in target.payload[start..].iter_mut().enumerate() {
        *byte ^= key[(phase + i) % 4];
    }
    target.observed = target.observed.saturating_add(bytes.len() as u64);
}

#[cfg(test)]
mod tests;
