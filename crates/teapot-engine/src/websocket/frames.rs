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
//! `permessage-deflate` (bn-3s5la, [`super::deflate`]): with it negotiated a
//! data message whose first frame has RSV1 set is inflated as it passes, and
//! the payload captured is the readable one. That costs more than copying,
//! so [`Observer::feed_step`] does a bounded amount and says how far it got.
//! A message that cannot be read is reported when that is known
//! ([`Observed::Unreadable`]), and so is every later one the same stream
//! state makes unreadable, as its first frame arrives: what is captured is
//! then the bytes on the wire.
//!
//! Owner: bn-qap.

use teapot_core::flow::{Completeness, WsDirection, WsOpcode};

use super::deflate::{self, Inflater, Unreadable};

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
    /// Anything after this direction's close frame, from its first byte.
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
    /// The payload, unmasked and inflated, at most the capture cap. The
    /// bytes on the wire when `unreadable`, or what was read before it
    /// became that.
    pub payload: Vec<u8>,
    /// Payload bytes seen, across every fragment, inflated like `payload`.
    pub observed_len: u64,
    /// Payload bytes on the wire.
    pub wire_len: u64,
    /// `Complete`; `Truncated` past the cap; `Interrupted` when the stream
    /// ended inside the message.
    pub completeness: Completeness,
    /// The first frame had RSV1 set with an extension negotiated.
    pub compressed: bool,
    /// Why the message could not be read, when it could not.
    pub unreadable: Option<Unreadable>,
    /// `payload` is inflated (whole, or the part read before the message
    /// became unreadable).
    pub inflated: bool,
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
    /// A data message that has begun cannot be read (from its first frame,
    /// or from here on). Its [`Observed::Message`] follows when it ends.
    Unreadable(WsOpcode, Unreadable),
    /// Capture stopped for this direction; nothing more comes from it.
    Stopped(Violation),
}

/// How a direction's data messages are read.
#[derive(Debug, Clone, Copy)]
pub enum Reading {
    /// No extension: RSV1 is a violation.
    Plain,
    /// `permessage-deflate`, compressed as given.
    Deflate(deflate::Direction),
    /// An extension teapot cannot follow: every data message is unreadable.
    Unreadable(Unreadable),
}

/// [`Reading`], with its state.
#[derive(Debug)]
enum Reader {
    Plain,
    Deflate(Box<Inflater>),
    Unreadable(Unreadable),
}

/// A message being put together.
#[derive(Debug)]
struct Assembly {
    opcode: WsOpcode,
    payload: Vec<u8>,
    observed: u64,
    wire: u64,
    compressed: bool,
    unreadable: Option<Unreadable>,
    /// What `payload` holds came out of the inflater.
    inflated: bool,
}

impl Assembly {
    fn new(opcode: WsOpcode, declared: u64, cap: u64) -> Self {
        let reserve = usize::try_from(declared.min(cap).min(RESERVE)).unwrap_or(0);
        Self {
            opcode,
            payload: Vec::with_capacity(reserve),
            observed: 0,
            wire: 0,
            compressed: false,
            unreadable: None,
            inflated: false,
        }
    }

    /// Still being inflated.
    const fn inflating(&self) -> bool {
        self.inflated && self.unreadable.is_none()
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
        } else if self.observed > self.payload.len() as u64
            || (self.inflated && self.unreadable.is_some())
        {
            Completeness::Truncated
        } else {
            Completeness::Complete
        };
        Captured {
            opcode: self.opcode,
            payload: self.payload,
            observed_len: self.observed,
            wire_len: self.wire,
            completeness,
            compressed: self.compressed,
            unreadable: self.unreadable,
            inflated: self.inflated,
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
    /// bn-3s5la: the last frame of a message being inflated is in; `at`
    /// bytes of [`deflate::TAIL`] are done.
    Tail { at: usize },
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
    reader: Reader,
    /// Unmasked bytes on their way into the inflater.
    scratch: Vec<u8>,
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
    /// message.
    #[must_use]
    pub fn new(direction: WsDirection, cap: u64, reading: Reading) -> Self {
        Self {
            direction,
            cap,
            reader: match reading {
                Reading::Plain => Reader::Plain,
                Reading::Deflate(how) => Reader::Deflate(Box::new(Inflater::new(how))),
                Reading::Unreadable(why) => Reader::Unreadable(why),
            },
            scratch: Vec::new(),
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

    /// bn-3s5la: a compressed data message is open.
    pub(crate) fn compressed_open(&self) -> bool {
        self.data.as_ref().is_some_and(|data| data.compressed)
    }

    /// bn-3dgxq: the kind of the data message that is open.
    pub(crate) fn open_opcode(&self) -> Option<WsOpcode> {
        self.data.as_ref().map(|data| data.opcode)
    }

    /// Bytes already observed. A hold that starts at a protocol boundary
    /// uses this as its first retained stream offset.
    #[must_use]
    pub(crate) const fn position(&self) -> u64 {
        self.pos
    }

    /// Where the frame being read began; once stopped, the frame that broke
    /// the protocol.
    #[must_use]
    pub(crate) const fn frame_start(&self) -> u64 {
        self.frame_start
    }

    /// True once a violation stopped capture.
    #[must_use]
    pub const fn is_stopped(&self) -> bool {
        matches!(self.state, State::Stopped)
    }

    /// Feeds the next relayed bytes; what they complete is pushed to `out`.
    /// However much they inflate to: the relay uses [`Self::feed_step`].
    pub fn feed(&mut self, mut bytes: &[u8], out: &mut Vec<Observed>) {
        while !bytes.is_empty() || self.unfinished() {
            bytes = &bytes[self.feed_step(bytes, false, out)..];
        }
    }

    /// True while the bytes fed so far have more to give without another
    /// one: call [`Self::feed_step`] again, with no bytes if need be.
    #[must_use]
    pub const fn unfinished(&self) -> bool {
        matches!(self.state, State::Tail { .. })
    }

    /// Feeds from `bytes` until they are used up, or until about
    /// [`deflate::STEP`] bytes were inflated. Returns how many were used.
    ///
    /// bn-3flm1: with `to_boundary` it also stops at the first message
    /// boundary, before any byte when it is at one already.
    pub fn feed_step(
        &mut self,
        mut bytes: &[u8],
        to_boundary: bool,
        out: &mut Vec<Observed>,
    ) -> usize {
        let all = bytes.len();
        let mut inflated = 0;
        while (!bytes.is_empty() || self.unfinished())
            && inflated < deflate::STEP
            && !(to_boundary && self.at_message_boundary())
        {
            match &mut self.state {
                State::Stopped => return all,
                State::Header { buf, have } => {
                    if *have == 0 {
                        self.frame_start = self.pos;
                        // th-1tf78a: whatever it is. Waiting for the whole
                        // header would let its first bytes go on undecided.
                        if self.closed {
                            self.stop(Violation::FrameAfterClose, out);
                            continue;
                        }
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
                    let mut take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(bytes.len());
                    let (mask, offset) = (*mask, *at);
                    let target = if *control {
                        self.control.as_mut()
                    } else {
                        self.data.as_mut()
                    };
                    if let Some(target) = target {
                        if target.inflating()
                            && let Reader::Deflate(inflater) = &mut self.reader
                        {
                            take = take.min(deflate::STEP);
                            unmask(&mut self.scratch, &bytes[..take], mask, offset);
                            let (used, made) =
                                inflate(inflater, target, &self.scratch, self.cap, out);
                            take = used;
                            inflated += made;
                        } else {
                            push_unmasked(target, &bytes[..take], mask, offset, self.cap);
                        }
                        target.wire = target.wire.saturating_add(take as u64);
                    }
                    if let State::Payload { remaining, at, .. } = &mut self.state {
                        *remaining -= take as u64;
                        *at += take as u64;
                        bytes = &bytes[take..];
                        self.pos += take as u64;
                        if *remaining == 0 {
                            self.end_frame(out);
                        }
                    }
                }
                State::Tail { at } => {
                    let done = if let (Some(data), Reader::Deflate(inflater)) =
                        (&mut self.data, &mut self.reader)
                        && data.inflating()
                    {
                        let input = &deflate::TAIL[*at..];
                        let (used, made) = inflate(inflater, data, input, self.cap, out);
                        *at += used;
                        inflated += made;
                        *at == deflate::TAIL.len() && made < deflate::STEP
                    } else {
                        true
                    };
                    if done {
                        self.state = fresh_header();
                        self.end_message(out);
                    }
                }
            }
        }
        all - bytes.len()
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
            self.control = Some(Assembly::new(opcode, head.len, self.cap));
        } else if head.opcode != 0 {
            let opcode = if head.opcode == 1 {
                WsOpcode::Text
            } else {
                WsOpcode::Binary
            };
            let mut data = Assembly::new(opcode, head.len, self.cap);
            data.compressed = head.rsv1;
            match &mut self.reader {
                Reader::Unreadable(why) if head.rsv1 || *why == Unreadable::InvalidAnswer => {
                    data.unreadable = Some(*why);
                    out.push(Observed::Unreadable(opcode, *why));
                }
                Reader::Deflate(inflater) if head.rsv1 => {
                    inflater.begin();
                    data.inflated = true;
                }
                _ => {}
            }
            self.data = Some(data);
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
        match (self.direction, head.mask.is_some()) {
            (WsDirection::ClientToServer, false) => return Err(Violation::UnmaskedClientFrame),
            (WsDirection::ServerToClient, true) => return Err(Violation::MaskedServerFrame),
            _ => {}
        }
        if head.len >> 63 != 0 {
            return Err(Violation::BadLength);
        }
        let starts_data = matches!(head.opcode, 1 | 2);
        if head.rsv23 || (head.rsv1 && (!starts_data || matches!(self.reader, Reader::Plain))) {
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
        } else if fin {
            if self.data.as_ref().is_some_and(Assembly::inflating) {
                self.state = State::Tail { at: 0 };
            } else {
                self.end_message(out);
            }
        }
    }

    /// The open data message is whole.
    fn end_message(&mut self, out: &mut Vec<Observed>) {
        let Some(message) = self.data.take() else {
            return;
        };
        // The window has moved on in a way teapot did not follow.
        if let (Some(why), Reader::Deflate(inflater)) = (message.unreadable, &self.reader)
            && inflater.takeover()
        {
            self.reader = Reader::Unreadable(why);
        }
        out.push(Observed::Message(message.finish(false)));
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

/// One step of `message`'s inflating: the input used and the bytes made.
/// When it fails, all of the input counts as used: the rest of the message
/// is only counted.
fn inflate(
    inflater: &mut Inflater,
    message: &mut Assembly,
    input: &[u8],
    cap: u64,
    out: &mut Vec<Observed>,
) -> (usize, usize) {
    match inflater.step(input) {
        Ok((used, made)) => {
            message.push(made, cap);
            (used, made.len())
        }
        Err(why) => {
            message.unreadable = Some(why);
            out.push(Observed::Unreadable(message.opcode, why));
            (input.len(), 0)
        }
    }
}

/// `bytes` (payload offset `at` in their frame), unmasked, in `into`.
fn unmask(into: &mut Vec<u8>, bytes: &[u8], mask: Option<[u8; 4]>, at: u64) {
    into.clear();
    append_unmasked(into, bytes, mask, at);
}

fn append_unmasked(into: &mut Vec<u8>, bytes: &[u8], mask: Option<[u8; 4]>, at: u64) {
    let start = into.len();
    into.extend_from_slice(bytes);
    if let Some(key) = mask {
        // The phase of the mask at `at`: only its low two bits matter.
        let phase = usize::from(u8::try_from(at % 4).unwrap_or(0));
        for (i, byte) in into[start..].iter_mut().enumerate() {
            *byte ^= key[(phase + i) % 4];
        }
    }
}

/// Unmasks `bytes` (payload offset `at` in its frame) into `target`, within
/// the cap. Only the kept bytes are copied. An inflated message that became
/// unreadable takes no more: its payload stays the readable start.
fn push_unmasked(target: &mut Assembly, bytes: &[u8], mask: Option<[u8; 4]>, at: u64, cap: u64) {
    if target.inflated {
        return;
    }
    let room =
        usize::try_from(cap.saturating_sub(target.payload.len() as u64)).unwrap_or(usize::MAX);
    let kept = bytes.len().min(room);
    append_unmasked(&mut target.payload, &bytes[..kept], mask, at);
    target.observed = target.observed.saturating_add(bytes.len() as u64);
}

#[cfg(test)]
mod tests;
