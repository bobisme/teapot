//! The byte relay after a `101`, with the frame observers reading a copy
//! (module docs of `super`).
//!
//! Both directions run in the calling task, in one future, as
//! `crate::tunnel::relay` does: nothing is spawned. Each direction reads a
//! chunk and hands a view of it to its observer (if the switch was a valid
//! WebSocket handshake and capture has not stopped). Ordinarily it writes the
//! same bytes on. A Lua hook or operator decision may instead replace one
//! complete data message with a single frame or drop it; control frames never
//! enter the operator queue. When an observer completes messages, the relay
//! records them before it reads more from either side, so a slow store slows
//! the relay (the pipeline's rule) instead of growing memory: at most one
//! chunk per direction is read ahead of capture.
//!
//! The relay holds the upstream connection's gate lease (bn-2iq,
//! `gate::lease`): when the gate revokes it, the relay ends before another
//! byte moves, the flow is tagged with the reason, and the caller drops both
//! streams.
//!
//! An intercept rule may come while the connection is open. It applies to
//! every message that begins after it, wherever the reads end: with nothing
//! held yet, a read ends at its first message boundary, what is before it goes
//! on, and the hold starts there (bn-3flm1). A message already under way then
//! goes on whole, since its first bytes may have gone.
//! Where a hold was there already, for a hook or another rule, the new rule
//! judges that message too.
//!
//! Operator interception runs after Lua and before the write. A pause stops
//! only that direction, has its own configured deadline, and leaves the
//! opposite direction live. Shutdown forwards held post-Lua bytes unchanged.
//!
//! # `websocket_message` hooks (bn-2nel)
//!
//! While a loaded script has a `websocket_message` hook, each direction
//! holds what it read instead of writing it on at once. A hook that a reload
//! adds gets every message that begins after it, as an intercept rule does
//! (bn-3flm1), and one that is taken away gets none after it (bn-urw5j).
//! Bytes
//! are released in stream order up to the end of the last whole frame that
//! is not inside a data message, and a data message is held until its last
//! frame is in, together with the control frames that came between its
//! fragments. Then its hooks run ([`crate::lua::events::WsHooks`], at most
//! the hook deadline) and the relay writes, in the message's place: the
//! held bytes unchanged (forward), the control frames and one new frame
//! with the new payload and the same opcode (an edit: masked with a fresh
//! key toward the server), or the control frames alone (a drop). So frame
//! order is kept, and a message nobody changed goes on byte for byte. A
//! data message longer than the capture cap (plus [`HOLD_SLACK`]) is not
//! held whole, in one frame or in fragments: its bytes are released as they
//! come, its hooks do not run, no rule pauses it,
//! and the flow is tagged `script-ws-skipped` where a hook covers it and
//! `intercept-ws-skipped:byte-budget` where an intercept rule does (bn-3dgxq).
//! The store keeps each message as it was received; edits and drops are
//! tagged on the flow.
//!
//! # Compressed messages (bn-3s5la)
//!
//! With `permessage-deflate` negotiated the bytes are still relayed as they
//! came, and hooks, rules and the store see the inflated message
//! ([`super::deflate`]). Two things need more than a copy:
//!
//! - **A message that cannot be read** (over the inflate bound, corrupt, or
//!   after an answer to the offer that teapot cannot follow). With no hook
//!   and no intercept rule covering it, it passes and the flow is tagged
//!   ([`UNREAD_TAG_PREFIX`]). When one covers it, the connection is closed
//!   and tagged ([`CLOSED_UNREAD_TAG_PREFIX`]): it must not be a way past
//!   them. That is decided at each message, so a rule that starts to apply
//!   later counts from the next message on.
//!   Bytes that break the protocol are the same (th-1tf78a): nothing after
//!   them can be parsed, so a peer that reads them its own way would get a
//!   message no hook or rule saw. The direction is relayed raw while nothing
//!   covers text or binary messages on it, and asked again before each later
//!   write. RFC 6455 has an endpoint fail the connection there anyway. The
//!   one exception is what follows a Close frame, which a receiver discards:
//!   where it is covered teapot discards it too, and the closing handshake
//!   goes on.
//!   So is what a sender leaves unfinished when it ends its stream: a frame
//!   shorter than it declared, or a message without its last frame. No hook
//!   or rule could judge it, so where one covers it teapot drops it, tagged
//!   [`UNREAD_TAG_PREFIX`] with [`CUT_SHORT`], and the direction ends as it
//!   would have. Any other end of the relay writes nothing more at all.
//!   And so is a `101` that is not a valid WebSocket handshake (bn-3dgxq):
//!   nothing is parsed then, so where a hook or rule covers either direction
//!   the connection ends before a byte after the `101` goes on
//!   ([`CLOSED_HANDSHAKE_TAG_PREFIX`]). Where none does the bytes pass, and
//!   the question is asked again before each later write in either direction.
//! - **A message that does not go on as it came** (edited or dropped). With
//!   context takeover the ones after it may refer to it, and the receiver
//!   never saw it. From there on the direction is *rewritten*: every later
//!   compressed message is held whole and sent as teapot's own frame. One
//!   that cannot be (over the capture cap, unreadable, or a protocol
//!   violation) ends the connection ([`CLOSED_REWRITE_TAG_PREFIX`]), since
//!   its bytes would mean something else to the receiver.
//!
//! An operator's edit and an injected message go uncompressed, which is
//! always valid and leaves the window alone; for an edit it also keeps the
//! evidence of a partial write exact.
//!
//! Owner: bn-qap; the hook hold: bn-2nel; compression: bn-3s5la.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::ops::Range;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::flow::{
    Body, BodyRef, Completeness, Delivery, TunnelSummary, WireBytes, WsCompression, WsDirection,
    WsMessage, WsOpcode, WsProvenance,
};
use teapot_core::scope::Scope;

use super::WsLimits;
use super::deflate::{self, Answer, Deflater};
use super::frames::{Captured, FrameSpan, Observed, Observer, Reading, Violation};
use super::handshake::{COMPRESSED_TAG, HANDSHAKE_TAG_PREFIX, Invalid, RAW_UPGRADE_TAG, Switch};
use super::intercept::{BYTE_BUDGET_TAG, WebSocketIntercept};
use crate::capture::flow::{FlowCapture, Marks};
use crate::clock::SharedClock;
use crate::gate::scope::ScopeSnapshot;
use crate::gate::{Lease, RevokeReason};
use crate::lua::events::{WS_SKIPPED_TAG, WsAction, WsHooks};
use crate::pipeline::capture::{CaptureEvent, FlowChange, MAX_WEBSOCKET_BATCH_RECORDS, RecordSink};
use crate::stream::is_cancelled;

/// Bytes moved per read.
const CHUNK: usize = 16 * 1024;
/// bn-2nel: bytes a held data message may take beyond the capture cap (its
/// frame headers and the control frames between its fragments) before it is
/// let through unheld.
pub const HOLD_SLACK: u64 = 64 * 1024;
/// Prefix of the tag naming why capture stopped for one direction
/// (`websocket-capture-stopped:<direction>:<code>`).
pub const STOPPED_TAG_PREFIX: &str = "websocket-capture-stopped:";
/// bn-3s5la: prefix of the tag for a direction with a compressed message
/// that could not be read (`websocket-unread:<direction>:<reason>`).
pub const UNREAD_TAG_PREFIX: &str = "websocket-unread:";
/// th-1tf78a: the [`UNREAD_TAG_PREFIX`] reason of a message its sender never
/// finished, dropped because a hook or an intercept rule covers it.
pub const CUT_SHORT: &str = "cut-short";
/// bn-3s5la: prefix of the tag for a connection closed because a hook or an
/// intercept rule covers a message that could not be read.
pub const CLOSED_UNREAD_TAG_PREFIX: &str = "websocket-closed-unread:";
/// bn-3s5la: prefix of the tag for a connection closed because a message
/// could not be sent on after an edit or a drop before it.
pub const CLOSED_REWRITE_TAG_PREFIX: &str = "websocket-closed-rewrite:";
/// bn-3dgxq: prefix of the tag for a connection closed because a hook or an
/// intercept rule covers it and its `101` is not a valid WebSocket handshake
/// (`websocket-closed-handshake:<reason>`).
pub const CLOSED_HANDSHAKE_TAG_PREFIX: &str = "websocket-closed-handshake:";

/// Bytes each side sent past the `101` exchange that the HTTP readers had
/// already read: they are relayed (and observed) first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Early {
    /// From the client, for the server.
    pub to_server: Vec<u8>,
    /// From the server, for the client.
    pub to_client: Vec<u8>,
}

/// Where captured messages go: the flow's capture (its store ID and the
/// bus), the clock for message times, and the give-up time of one record.
#[derive(Debug)]
pub struct WsCapture<'a, S> {
    /// The flow's capture, already started (the `101` is recorded).
    pub recorder: &'a mut FlowCapture<S>,
    /// For each message's time.
    pub clock: SharedClock,
    /// How long one record may wait for room before capture is dropped for
    /// the rest of the flow (`RelayTimeouts::capture_give_up`).
    pub give_up: Duration,
    /// bn-urw5j: the scope each message is judged with, by its hooks and
    /// by the intercept rules alike.
    pub scope: ScopeSnapshot,
    /// bn-2nel: the flow's `websocket_message` hooks. They count while a
    /// loaded script has one ([`WsHooks::wanted`]).
    pub hooks: Option<WsHooks<'a>>,
    /// bn-2f58: live operator interception, after Lua. Connections that
    /// enter the whole-message hold path read this handle's current rules
    /// for every message rather than keeping a compiled snapshot.
    pub intercept: Option<WebSocketIntercept>,
    /// bn-cad7: relay-owned injection lane registration. `None` when the
    /// flow has no stored id/destination or this is not a valid WebSocket.
    pub injection: Option<super::inject::Registered>,
}

/// How a WebSocket relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsEnd {
    /// Both sides closed their write side; everything was delivered.
    Closed,
    /// Reading from or writing to the client failed.
    ClientFailed(io::ErrorKind),
    /// Reading from or writing to the server failed.
    ServerFailed(io::ErrorKind),
    /// Nothing moved either way for the idle timeout.
    IdleTimeout,
    /// The task was cancelled.
    Cancelled,
    /// The pass gate revoked the connection's lease (bn-2iq).
    Revoked(RevokeReason),
    /// bn-23vf: the browser's sandbox gate closed the connection's
    /// generation; the flow is tagged `browser-sandbox-unverified`.
    SandboxGate,
    /// An engine/job stop cut a partially written injected frame; the
    /// connection closes because continuing would leave invalid framing.
    OriginatedStopped(crate::stop::StopReason),
    /// bn-3s5la: teapot closed it: a message could not be read or rewritten
    /// where it had to be, or (bn-3dgxq) the handshake was not valid (tagged
    /// with the reason).
    Unreadable,
}

/// What a relay moved and recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsReport {
    /// Bytes each way, delivered to the other side.
    pub summary: TunnelSummary,
    /// Messages handed to capture.
    pub messages: u64,
    /// How it ended.
    pub end: WsEnd,
}

/// Which side an I/O error came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    From,
    To,
}

/// bn-2nel: what a direction holds while its hooks may change a message
/// (module docs).
#[derive(Debug)]
struct Hold {
    /// Bytes read and not yet released, from stream offset `from`.
    held: Vec<u8>,
    from: u64,
    /// A data message has begun (a first fragment without FIN).
    open: bool,
    /// The control frames inside the open message, in order.
    controls: Vec<FrameSpan>,
    /// The open message is too long to hold: it goes through as it comes.
    passing: bool,
    /// The most held before the message passes, a partial frame included.
    limit: u64,
}

/// Post-Lua data message offered to operator interception.
#[derive(Debug)]
struct PostHook {
    payload: Vec<u8>,
    edited: bool,
    /// The script that edited it.
    by: Option<String>,
}

/// bn-urw5j: a script's edit in `out`: its bytes, counted as `out_done` is.
#[derive(Debug)]
struct ScriptEdit {
    start: u64,
    end: u64,
    by: String,
}

#[derive(Debug)]
struct HeldMessage {
    original: WsMessage,
    post_hook: PostHook,
    span: FrameSpan,
    controls: Vec<FrameSpan>,
    controls_released: bool,
    /// An operator rule actually queued this message. Hook-only decisions
    /// retain their pre-M6 capture semantics.
    intercepted: bool,
}

/// A direction-local operator pause. Its waiter is polled inside `Pump::poll`
/// so the other pump stays live in the same relay task.
#[derive(Debug)]
struct PendingMessage {
    held: HeldMessage,
    pause: super::intercept::Pause,
    timer: asupersync::time::Sleep,
}

/// A pause whose operator or timeout decision is ready for the recorder to
/// apply without awaiting.
#[derive(Debug)]
struct DecidedMessage {
    held: HeldMessage,
    decision: crate::intercept::queue::WebSocketDecision,
    timed_out: bool,
    delivery: Option<crate::intercept::queue::FlowGuard>,
}

#[derive(Debug)]
struct ActiveInjection {
    queued: super::inject::Queued,
    written: usize,
}

#[derive(Debug)]
struct FailedInjection {
    queued: super::inject::Queued,
    written: usize,
    /// Why it stopped: a stop's interruption, (bn-23vf) the relay's end, or
    /// (bn-168tn) a refusal at its first write.
    error: super::inject::InjectError,
}

/// bn-23vf: a message whose bytes the hold released into `out`, recorded
/// once they are written (stream offsets of `out`, [`Pump::out_appended`]).
/// `end` is unknown while a control frame waits inside an open message.
#[derive(Debug)]
struct Unsent {
    message: WsMessage,
    start: u64,
    end: Option<u64>,
}

/// bn-23vf: a message whose bytes are in the read buffer, recorded once the
/// buffer is written. `range` is its place in the buffer, when known (a
/// rule-miss batch); `batch` records it with the read's other misses.
#[derive(Debug)]
struct UnsentRead {
    message: WsMessage,
    range: Option<(usize, usize)>,
    batch: bool,
}

#[derive(Debug, Clone, Copy)]
struct ReplacementRange {
    payload_start: usize,
    payload_end: usize,
}

#[derive(Debug)]
struct ActiveEdit {
    message: WsMessage,
    admitted: Option<Box<super::intercept::AdmittedEdit>>,
    payload_start: usize,
    payload_end: usize,
    payload_written: usize,
}

impl ActiveEdit {
    const fn new(
        message: WsMessage,
        range: ReplacementRange,
        admitted: Option<Box<super::intercept::AdmittedEdit>>,
    ) -> Self {
        Self {
            message,
            admitted,
            payload_start: range.payload_start,
            payload_end: range.payload_end,
            payload_written: 0,
        }
    }

    fn wrote(&mut self, from: usize, to: usize) {
        let start = from.max(self.payload_start);
        let end = to.min(self.payload_end);
        self.payload_written += end.saturating_sub(start);
    }

    fn interrupted(mut self) -> WsMessage {
        let payload = message_payload(&self.message).unwrap_or_default();
        let sent = self.payload_written.min(payload.len());
        self.message.payload = Body {
            captured_len: sent as u64,
            content: BodyRef::Bytes(WireBytes(payload[..sent].to_vec())),
            observed_len: Some(sent as u64),
            completeness: Completeness::Interrupted,
            delivery: Delivery::Streamed { from: 0 },
        };
        self.message
    }
}

#[derive(Clone, Copy)]
struct HoldPolicy<'a> {
    limit: Option<u64>,
    miss_check: Option<&'a WebSocketIntercept>,
}

/// What a pump asks the recorder, each time with the rules of that moment.
struct Asks<'a, 'p> {
    policy: &'a dyn Fn() -> HoldPolicy<'p>,
    /// th-1zo9xx: [`Recorder::unparsed_covered`].
    covered: &'a dyn Fn(WsDirection, NotParsed) -> bool,
    /// bn-urw5j: [`Recorder::write_in_scope`].
    in_scope: &'a dyn Fn(&mut PollWrite<'_>) -> Option<Poll<io::Result<usize>>>,
}

/// One nonblocking write or flush (which counts no bytes).
type PollWrite<'a> = dyn FnMut() -> Poll<io::Result<usize>> + 'a;

/// Why a direction's bytes are not parsed.
#[derive(Debug, Clone, Copy)]
enum NotParsed {
    /// They broke the protocol.
    Broken(Violation),
    /// bn-3dgxq: there was no valid WebSocket handshake.
    NoHandshake(Invalid),
}

#[derive(Default)]
enum ReadCapture {
    #[default]
    Ordinary,
    BeforeWrite,
    /// th-1tf78a: the buffer holds bytes nobody could parse, not written yet.
    Stopped,
}

impl Hold {
    /// The held bytes of `span` (empty when they were released already).
    fn bytes(&self, span: &FrameSpan) -> &[u8] {
        let at = |offset: u64| {
            usize::try_from(offset.saturating_sub(self.from))
                .unwrap_or(usize::MAX)
                .min(self.held.len())
        };
        &self.held[at(span.start)..at(span.end)]
    }

    /// Moves the held bytes before stream offset `end` to `out`.
    fn release_to(&mut self, end: u64, out: &mut Vec<u8>) {
        let n = usize::try_from(end.saturating_sub(self.from))
            .unwrap_or(usize::MAX)
            .min(self.held.len());
        out.extend(self.held.drain(..n));
        self.from += n as u64;
    }

    /// Drops the held bytes before stream offset `end`.
    fn discard_to(&mut self, end: u64) {
        let n = usize::try_from(end.saturating_sub(self.from))
            .unwrap_or(usize::MAX)
            .min(self.held.len());
        self.held.drain(..n);
        self.from += n as u64;
    }

    fn release_all(&mut self, out: &mut Vec<u8>) {
        self.from += self.held.len() as u64;
        out.append(&mut self.held);
    }
}

/// One direction: read from one side, observe, write to the other.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one direction, each set and read on its own"
)]
struct Pump {
    direction: WsDirection,
    buf: Vec<u8>,
    /// bn-3s5la: bytes in `buf` the observer is still working through, how
    /// far it got, and what it found so far. They are not written, and
    /// nothing is drained, before it is done with them.
    read: usize,
    fed: usize,
    finding: Vec<Observed>,
    /// bn-3s5la: how the direction is compressed, when it is; what teapot
    /// compresses its own messages with; and whether later messages must be
    /// rewritten (module docs).
    how: Option<deflate::Direction>,
    deflater: Option<Deflater>,
    rewriting: bool,
    /// A message could not be rewritten: the connection must end.
    unsendable: bool,
    /// th-1tf78a: why nothing is parsed (any more). Every byte after that is
    /// judged before it is written.
    stopped: Option<NotParsed>,
    /// th-1zo9xx: where in `buf` the bytes nobody could parse begin
    /// (`usize::MAX`: none), and the same for `out`, counted as `out_done`
    /// is. What is before them was parsed and is not asked about again.
    unparsed_read: usize,
    unparsed_out: Option<u64>,
    /// The stream offset of the first byte of `buf`.
    read_base: u64,
    /// bn-3flm1: the part of `buf` behind the message boundary where a hold
    /// must start. The observer has not seen it. What is before it is written
    /// and recorded first; then the hold starts, and this is the next read.
    rest: Range<usize>,
    filled: usize,
    written: usize,
    flush: bool,
    eof: bool,
    done: bool,
    moved: u64,
    observer: Option<Observer>,
    found: Vec<Observed>,
    /// Complete rule misses in the read buffer await capture before writing.
    read_capture: ReadCapture,
    /// bn-2nel: holding for hooks; `None` relays as read.
    hold: Option<Hold>,
    /// bn-2nel: bytes released by the hold, to write next.
    out: Vec<u8>,
    out_at: usize,
    /// bn-2nel: frames completed and not yet looked at.
    spans: Vec<FrameSpan>,
    /// bn-2f58: one message can pause this direction; later bytes are not
    /// read, while the other pump continues.
    pending: Option<PendingMessage>,
    decided: Option<DecidedMessage>,
    deliveries: Vec<crate::intercept::queue::FlowGuard>,
    /// An operator edit is evidence only after its replacement write and
    /// flush settle. Until then this tracks the payload prefix that actually
    /// crossed the writer.
    active_edit: Option<ActiveEdit>,
    /// bn-urw5j: the scripts' edits in `out`, in order; the script whose
    /// edit was written and not flushed; and the one whose edit the scope no
    /// longer allowed, which ends the connection.
    script_edits: VecDeque<ScriptEdit>,
    unflushed_edit: Option<String>,
    refused_edit: Option<String>,
    completed_edits: Vec<WsMessage>,
    failed_edits: Vec<WsMessage>,
    /// bn-cad7: one whole operator-created message, written only at a
    /// direction-local message boundary.
    injection: Option<ActiveInjection>,
    injected: Vec<super::inject::Queued>,
    failed_injections: Vec<FailedInjection>,
    injection_end: Option<crate::stop::StopReason>,
    /// bn-23vf: bytes of `out` written so far, from the first.
    out_done: u64,
    /// bn-23vf: what was released and is recorded once written; at the
    /// relay's end, what was not is recorded as not sent.
    unsent: VecDeque<Unsent>,
    unsent_read: Vec<UnsentRead>,
    /// Written, to record ([`Self::needs_drain`]).
    sent: Vec<WsMessage>,
    sent_batch: Vec<WsMessage>,
    /// The frames of a rule-miss read, and the stream offset of its first
    /// byte.
    miss_spans: Vec<FrameSpan>,
    miss_base: u64,
}

impl Pump {
    fn new(
        direction: WsDirection,
        early: Vec<u8>,
        observer: Option<Observer>,
        how: Option<deflate::Direction>,
        hold: Option<u64>,
    ) -> Self {
        // bn-2nel: a hold needs the frames' places.
        let hold = hold.filter(|_| observer.is_some()).map(|limit| Hold {
            held: Vec::new(),
            from: 0,
            open: false,
            controls: Vec::new(),
            passing: false,
            limit,
        });
        let observer = observer.map(|o| if hold.is_some() { o.track() } else { o });
        let mut pump = Self {
            direction,
            read: early.len(),
            fed: 0,
            finding: Vec::new(),
            how,
            deflater: None,
            rewriting: false,
            unsendable: false,
            stopped: None,
            unparsed_read: usize::MAX,
            unparsed_out: None,
            read_base: 0,
            rest: 0..0,
            filled: 0,
            flush: false,
            buf: early,
            written: 0,
            eof: false,
            done: false,
            moved: 0,
            observer,
            found: Vec::new(),
            read_capture: ReadCapture::Ordinary,
            hold,
            out: Vec::new(),
            out_at: 0,
            spans: Vec::new(),
            pending: None,
            decided: None,
            deliveries: Vec::new(),
            active_edit: None,
            script_edits: VecDeque::new(),
            unflushed_edit: None,
            refused_edit: None,
            completed_edits: Vec::new(),
            failed_edits: Vec::new(),
            injection: None,
            injected: Vec::new(),
            failed_injections: Vec::new(),
            injection_end: None,
            out_done: 0,
            unsent: VecDeque::new(),
            unsent_read: Vec::new(),
            sent: Vec::new(),
            sent_batch: Vec::new(),
            miss_spans: Vec::new(),
            miss_base: 0,
        };
        if pump.buf.len() < CHUNK {
            pump.buf.resize(CHUNK, 0);
        }
        pump
    }

    /// bn-3s5la: the observer has not seen all that was read.
    fn feeding(&self) -> bool {
        self.read > 0 || self.observer.as_ref().is_some_and(Observer::unfinished)
    }

    /// Shows the observer more of what was read: a bounded amount of work.
    /// Once it has seen it all, the bytes go on to be written or held. True
    /// when a message must be captured before its write.
    ///
    /// bn-3flm1: where something may cover a message and nothing is held yet,
    /// the read ends at its first message boundary ([`Self::rest`]). `policy`
    /// is asked for with the bytes already here (th-2v69kp): a rule that was
    /// in place before they came must count.
    fn feed(&mut self, policy: HoldPolicy<'_>) -> bool {
        // Rules are live. A connection upgraded while interception was
        // inactive may enter whole-message holding later, but only at a
        // boundary where no prefix has already gone on unheld.
        if self.hold.is_none()
            && self.fed == 0
            && let Some(limit) = policy.limit
            && let Some(observer) = &mut self.observer
            && observer.at_message_boundary()
        {
            let from = observer.position();
            observer.start_tracking();
            self.hold = Some(Hold {
                held: Vec::new(),
                from,
                open: false,
                controls: Vec::new(),
                passing: false,
                limit,
            });
        }
        // bn-urw5j: what counts now may need more held than what counted when
        // the hold began (a hook more than a rule). It never needs less: the
        // message under way was promised the old limit.
        if let (Some(hold), Some(limit)) = (&mut self.hold, policy.limit) {
            hold.limit = hold.limit.max(limit);
        }
        let split = self.hold.is_none() && policy.limit.is_some();
        if let Some(observer) = &mut self.observer {
            if self.fed == 0 {
                self.read_base = observer.position();
            }
            self.fed +=
                observer.feed_step(&self.buf[self.fed..self.read], split, &mut self.finding);
            if split && self.fed < self.read && observer.at_message_boundary() {
                self.rest = self.fed..self.read;
                self.read = self.fed;
            } else if self.fed < self.read || observer.unfinished() {
                return false;
            }
        }
        self.found.append(&mut self.finding);
        self.filled = std::mem::take(&mut self.read);
        self.fed = 0;
        self.written = 0;
        self.flush = self.filled > 0;
        // Capture must precede a write that can cancel the relay. The raw
        // bytes stay here until the drain.
        if self.prepare_rule_misses(policy.miss_check) {
            return true;
        }
        self.take_read();
        // th-1tf78a: with no hold these would be written next.
        let parsed = match &self.observer {
            Some(observer) => !observer.is_stopped(),
            // A protocol that is not WebSocket passes unasked.
            None => self.stopped.is_none(),
        };
        self.unparsed_read = if parsed {
            usize::MAX
        } else {
            self.before_violation(self.read_base)
        };
        if self.filled > 0 && !parsed {
            self.read_capture = ReadCapture::Stopped;
            return true;
        }
        false
    }

    /// th-1tf78a: drops what is held, but for the control frames that wait
    /// inside the open message, and holds nothing more.
    fn discard_held(&mut self) {
        if let Some(hold) = self.hold.take() {
            for control in &hold.controls {
                self.out.extend_from_slice(hold.bytes(control));
            }
        }
    }

    /// How many bytes from stream offset `base` on come before the frame
    /// that broke the protocol: none where nothing was ever parsed.
    fn before_violation(&self, base: u64) -> usize {
        let before = self
            .observer
            .as_ref()
            .map_or(0, |observer| observer.frame_start().saturating_sub(base));
        usize::try_from(before).unwrap_or(usize::MAX)
    }

    /// bn-2nel: nothing more is parsed and nothing covers it: what is held
    /// goes on as it is.
    fn release_unparsed(&mut self) {
        if let Some(mut hold) = self.hold.take() {
            let parsed = self.before_violation(hold.from).min(hold.held.len());
            self.unparsed_out = Some(self.out_appended() + parsed as u64);
            hold.release_all(&mut self.out);
        }
    }

    /// th-1tf78a: drops what came after the Close frame and keeps what came
    /// before it, with a Close that waits inside an open message.
    fn discard_after_close(&mut self) {
        self.discard_held();
        self.filled = self.filled.min(self.unparsed_read);
        self.flush |= self.filled > 0;
        if let Some(from) = self.unparsed_out.take() {
            let keep = usize::try_from(from.saturating_sub(self.out_done)).unwrap_or(usize::MAX);
            self.out.truncate(self.out_at.saturating_add(keep));
        }
    }

    /// th-1zo9xx: a hook or rule covers the unparsed bytes that would be
    /// written next. The drain then decides what becomes of them.
    ///
    /// Asked directly before each write, since a rule can come after the
    /// drain let them pass: before the first write, between two partial
    /// ones, or from the other direction's. That is the bound: a rule that
    /// comes between this answer and the write itself is too late for that
    /// one write.
    fn unparsed_stops(&mut self, asks: &Asks<'_, '_>) -> bool {
        let covered = self
            .stopped
            .is_some_and(|why| (asks.covered)(self.direction, why));
        if covered {
            self.read_capture = ReadCapture::Stopped;
        }
        covered
    }

    /// What was read, once observed, goes to the hold when there is one.
    fn take_read(&mut self) {
        if let Some(observer) = &mut self.observer {
            self.spans.extend(observer.take_spans());
        }
        if let Some(hold) = &mut self.hold {
            hold.held.extend_from_slice(&self.buf[..self.filled]);
            self.filled = 0;
            self.flush = false;
        }
    }

    /// bn-3s5la: from now on every compressed message is rewritten. It must
    /// be held whole for that, up to `cap`.
    fn begin_rewriting(&mut self, cap: u64) {
        self.rewriting = true;
        if let Some(hold) = &mut self.hold {
            hold.limit = hold.limit.max(cap.saturating_add(HOLD_SLACK));
        }
    }

    /// The frame that carries `payload` in `message`'s place, compressed
    /// when `message` was, unless `plain`; and how many payload bytes it has
    /// on the wire. `None` when it cannot be built.
    async fn frame(
        &mut self,
        message: &WsMessage,
        payload: &[u8],
        plain: bool,
    ) -> Option<(Vec<u8>, usize)> {
        if !plain
            && !payload.is_empty()
            && message.compression == Some(WsCompression::Inflated)
            && let Some(how) = self.how
        {
            if self.deflater.is_none() {
                self.deflater = Deflater::new(how);
            }
            if let Some(deflater) = &mut self.deflater {
                let Some(small) = deflater.message(payload).await else {
                    // Its state is unknown: uncompressed from here on.
                    self.deflater = None;
                    self.how = None;
                    let bytes = frame_bytes(message.direction, message.opcode, payload)?;
                    return Some((bytes, payload.len()));
                };
                let mut bytes = frame_bytes(message.direction, message.opcode, &small)?;
                bytes[0] |= 0x40;
                return Some((bytes, small.len()));
            }
        }
        let bytes = frame_bytes(message.direction, message.opcode, payload)?;
        Some((bytes, payload.len()))
    }

    /// bn-2nel: true when the recorder must look at this direction before it
    /// reads more: messages found, frames to place, or held bytes to let go.
    fn needs_drain(&self) -> bool {
        if self.injection_end.is_some()
            || !self.injected.is_empty()
            || !self.failed_injections.is_empty()
            || !self.completed_edits.is_empty()
            || !self.failed_edits.is_empty()
            || !self.sent.is_empty()
            || !self.sent_batch.is_empty()
        {
            return true;
        }
        if self.decided.is_some() {
            return true;
        }
        if self.pending.is_some() {
            return false;
        }
        if matches!(self.read_capture, ReadCapture::Stopped) {
            return true;
        }
        if !self.found.is_empty() || self.unsendable {
            return true;
        }
        self.hold.as_ref().is_some_and(|h| {
            !self.spans.is_empty()
                || (!h.held.is_empty() && (self.eof || h.passing || h.held.len() as u64 > h.limit))
        })
    }

    const fn paused(&self) -> bool {
        self.pending.is_some()
    }

    /// Bytes ever put in `out` (bn-23vf).
    const fn out_appended(&self) -> u64 {
        self.out_done + (self.out.len() - self.out_at) as u64
    }

    /// Moves what `out` has written whole to `sent`.
    fn confirm_out(&mut self) {
        while self
            .unsent
            .front()
            .is_some_and(|u| u.end.is_some_and(|end| end <= self.out_done))
        {
            if let Some(unsent) = self.unsent.pop_front() {
                self.sent.push(unsent.message);
            }
        }
    }

    /// Moves the read buffer's messages to `sent` once it is written, or the
    /// part of it that was parsed.
    fn confirm_read(&mut self) {
        if self.written < self.filled.min(self.unparsed_read) {
            return;
        }
        for unsent in self.unsent_read.drain(..) {
            if unsent.batch {
                self.sent_batch.push(unsent.message);
            } else {
                self.sent.push(unsent.message);
            }
        }
    }

    /// `message`, whose bytes the hold released (from stream offset
    /// `before` of `out`) or are in the read buffer, waits for its write;
    /// what to record now otherwise (bn-23vf).
    fn defer(&mut self, before: u64, message: WsMessage) -> Option<WsMessage> {
        if message.provenance == WsProvenance::Dropped {
            return Some(message);
        }
        if self.hold.is_some() {
            let after = self.out_appended();
            if after > before {
                self.unsent.push_back(Unsent {
                    message,
                    start: before,
                    end: Some(after),
                });
                self.confirm_out();
                return None;
            }
            return Some(message);
        }
        if self.written < self.filled {
            self.unsent_read.push(UnsentRead {
                message,
                range: None,
                batch: false,
            });
            return None;
        }
        Some(message)
    }

    /// Control frames that waited inside an open message have gone into
    /// `out` once no control waits any more.
    fn resolve_unsent(&mut self) {
        if self.hold.as_ref().is_some_and(|h| !h.controls.is_empty()) {
            return;
        }
        let end = self.out_appended();
        let end = self.unparsed_out.map_or(end, |from| end.min(from));
        for unsent in &mut self.unsent {
            if unsent.end.is_none() {
                unsent.end = Some(end.max(unsent.start));
            }
        }
        self.confirm_out();
    }

    /// The injection being written, if any, stops with `error`, settled with
    /// the prefix it wrote: the relay ended (bn-23vf), or it was refused at
    /// its first write (bn-168tn).
    fn end_injection(&mut self, error: impl FnOnce() -> super::inject::InjectError) {
        if let Some(active) = self.injection.take() {
            self.failed_injections.push(FailedInjection {
                queued: active.queued,
                written: active.written,
                error: error(),
            });
        }
    }

    /// True only where a new data frame cannot split anything already read,
    /// held, queued for output, or fragmented on this direction.
    fn injection_boundary(&self) -> bool {
        self.injection.is_none()
            && self.out_at == self.out.len()
            && self.written == self.filled
            && !self.feeding()
            && self.rest.is_empty()
            && !self.flush
            && !self.eof
            && !self.done
            && self.pending.is_none()
            && self.decided.is_none()
            && self.found.is_empty()
            && self.spans.is_empty()
            && self
                .observer
                .as_ref()
                .is_some_and(Observer::at_message_boundary)
    }

    fn start_injection(&mut self, queued: super::inject::Queued) {
        debug_assert_eq!(queued.direction, self.direction);
        debug_assert!(self.injection_boundary());
        self.injection = Some(ActiveInjection { queued, written: 0 });
    }

    fn fail_active_edit(&mut self) {
        if let Some(edit) = self.active_edit.take() {
            self.failed_edits.push(edit.interrupted());
        }
    }

    fn admitted_edit(&self) -> Option<&super::intercept::AdmittedEdit> {
        self.active_edit.as_ref()?.admitted.as_deref()
    }

    fn poll_edit_io<T>(&self, poll: impl FnOnce() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let Some(edit) = self.admitted_edit() else {
            return poll();
        };
        edit.poll_if_allowed(poll).unwrap_or_else(|refusal| {
            tracing::debug!(%refusal, "WebSocket edit delivery refused");
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                refusal,
            )))
        })
    }

    /// bn-urw5j: the script whose edit is next in `out`, and how many bytes
    /// of `out` go in the next write: up to where an edit begins or ends.
    fn next_script_edit(&mut self) -> (Option<String>, usize) {
        while self
            .script_edits
            .front()
            .is_some_and(|edit| edit.end <= self.out_done)
        {
            self.script_edits.pop_front();
        }
        let (by, upto) = match self.script_edits.front() {
            Some(edit) if self.out_done < edit.start => (None, edit.start),
            Some(edit) => (Some(edit.by.clone()), edit.end),
            None => return (None, usize::MAX),
        };
        let len = usize::try_from(upto - self.out_done).unwrap_or(usize::MAX);
        (by, len)
    }

    /// Writes or flushes bytes of `out`. Those of the script `by`'s edit go
    /// only while the scope covers the flow, asked under the scope's guard
    /// as for an operator's edit ([`Self::poll_edit_io`]). That one is asked
    /// for all of `out`, with the same scope, so it is not asked twice.
    fn poll_out(
        &self,
        by: Option<&str>,
        asks: &Asks<'_, '_>,
        poll: &mut PollWrite<'_>,
    ) -> Result<Poll<io::Result<usize>>, String> {
        match by {
            Some(by) if self.admitted_edit().is_none() => {
                (asks.in_scope)(poll).ok_or_else(|| by.to_owned())
            }
            _ => Ok(self.poll_edit_io(poll)),
        }
    }

    /// The scope no longer covers a script's edit, or the rest of one: the
    /// connection ends.
    fn refuse_edit(&mut self, by: String) -> (Side, io::Error) {
        self.fail_active_edit();
        self.refused_edit = Some(by);
        (Side::To, io::ErrorKind::PermissionDenied.into())
    }

    /// The stream ended or failed: an open message is captured as
    /// interrupted, and the observer is done.
    fn finish_observer(&mut self) {
        // bn-3flm1: between messages, and [`Recorder::record_rest`] has the
        // observer look at what is left.
        if !self.rest.is_empty() {
            return;
        }
        if self.feeding() {
            // Read and not looked at to the end: none of it was written.
            self.found.append(&mut self.finding);
            self.filled = std::mem::take(&mut self.read);
            self.written = 0;
            self.take_read();
        }
        if let Some(mut observer) = self.observer.take() {
            observer.finish(&mut self.found);
        }
    }

    /// Keeps a read of complete rule misses in the read buffer so it can
    /// be written unchanged once the recorder has drained its messages.
    fn prepare_rule_misses(&mut self, intercept: Option<&WebSocketIntercept>) -> bool {
        let (Some(hold), Some(observer), Some(intercept)) =
            (&mut self.hold, &mut self.observer, intercept)
        else {
            return false;
        };
        if self.rewriting
            || hold.open
            || hold.passing
            || !hold.held.is_empty()
            || self.found.is_empty()
            || observer.tracked_span_count() != self.found.len()
            || self.found.len() > MAX_WEBSOCKET_BATCH_RECORDS
            || !observer.at_message_boundary()
            || !intercept.batch_misses(self.direction, &self.found)
        {
            return false;
        }
        hold.from = observer.position();
        self.miss_spans = observer.take_spans();
        self.miss_base = hold.from.saturating_sub(self.filled as u64);
        self.read_capture = ReadCapture::BeforeWrite;
        true
    }

    /// Polls only this direction's operator decision. A timeout is a queue
    /// release, not the connection idle timeout. Cancellation leaves the
    /// waiter for relay teardown, where dropping it removes the queue row.
    fn poll_pause(&mut self, cx: &Cx, task: &mut Context<'_>) {
        let Some(pending) = &mut self.pending else {
            return;
        };
        if let Poll::Ready(decision) = pending.pause.waiter.poll_wait(task) {
            if let Some(mut pending) = self.pending.take() {
                let delivery = pending.pause.waiter.take_delivery();
                self.decided = Some(DecidedMessage {
                    held: pending.held,
                    decision,
                    timed_out: false,
                    delivery,
                });
                // The outer relay records a decided message before polling
                // this pump again. The queue wake that exposed the decision
                // is already being consumed by this poll, so schedule that
                // drain explicitly even when neither peer has more I/O.
                task.waker().wake_by_ref();
            }
            return;
        }
        if Pin::new(&mut pending.timer).poll(task).is_ready()
            && !cx.is_cancel_requested()
            && let Some(mut pending) = self.pending.take()
        {
            let on_timeout = pending.pause.on_timeout;
            let delivery = pending.pause.waiter.take_delivery();
            let decision = pending
                .pause
                .waiter
                .give_up()
                .unwrap_or_else(|| super::intercept::timeout_decision(on_timeout));
            self.decided = Some(DecidedMessage {
                held: pending.held,
                decision,
                timed_out: true,
                delivery,
            });
            task.waker().wake_by_ref();
        }
    }

    /// Moves what it can. `Ready(Ok)` when this direction has ended and the
    /// far side's write side is shut down. Reads nothing new while found
    /// messages wait for capture (the caller records them, then polls
    /// again).
    #[allow(
        clippy::too_many_lines,
        reason = "the ordered write, pause, drain, shutdown and read state machine is one atomic poll transition"
    )]
    fn poll<R, W>(
        &mut self,
        cx: &Cx,
        task: &mut Context<'_>,
        from: &mut R,
        to: &mut W,
        progressed: &mut bool,
        asks: &Asks<'_, '_>,
    ) -> Poll<Result<(), (Side, io::Error)>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            if self.done {
                return Poll::Ready(Ok(()));
            }
            if let Some(edit) = self.admitted_edit() {
                let mut interrupted = edit.ticket.interrupted(cx);
                if let Poll::Ready(interruption) = Pin::new(&mut interrupted).poll(task) {
                    self.fail_active_edit();
                    self.injection_end = Some(interruption.reason);
                    return Poll::Pending;
                }
            }
            // bn-cad7: injected bytes are a distinct write so their ticket
            // is checked and counted on every partial write. Nothing else on
            // this direction can interleave with the frame.
            if let Some(active) = &mut self.injection {
                if let Some(interruption) = active.queued.poll_interruption(cx, task) {
                    let active = self.injection.take().expect("active injection");
                    if active.written != 0 {
                        self.injection_end = Some(interruption.reason);
                    }
                    self.failed_injections.push(FailedInjection {
                        queued: active.queued,
                        written: active.written,
                        error: super::inject::InjectError::Interrupted(Box::new(interruption)),
                    });
                    return Poll::Pending;
                }
                if active.written == active.queued.wire.len() {
                    match Pin::new(&mut *to).poll_flush(task) {
                        Poll::Ready(Ok(())) => {
                            self.flush = false;
                            let active = self.injection.take().expect("active injection");
                            self.injected.push(active.queued);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                let polled = if active.written == 0 {
                    // bn-168tn: its start, judged with the write.
                    let write = |wire: &[u8]| Pin::new(&mut *to).poll_write(task, wire);
                    match active.queued.poll_first_write(write) {
                        Ok(polled) => polled,
                        Err(error) => {
                            self.end_injection(|| error);
                            return Poll::Pending;
                        }
                    }
                } else {
                    Pin::new(&mut *to).poll_write(task, &active.queued.wire[active.written..])
                };
                match polled {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err((Side::To, io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(n)) => {
                        active.written += n;
                        active.queued.sent(n as u64);
                        self.moved += n as u64;
                        self.flush = true;
                        *progressed = true;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            // bn-2nel: what the hold released goes first.
            if self.out_at < self.out.len() {
                let mut end = self.out.len();
                if let Some(from) = self.unparsed_out {
                    let parsed = from.saturating_sub(self.out_done);
                    if parsed > 0 {
                        let parsed = usize::try_from(parsed).unwrap_or(usize::MAX);
                        end = end.min(self.out_at.saturating_add(parsed));
                    } else if self.unparsed_stops(asks) {
                        return Poll::Pending;
                    }
                }
                let (by, len) = self.next_script_edit();
                end = end.min(self.out_at.saturating_add(len));
                let mut write = || Pin::new(&mut *to).poll_write(task, &self.out[self.out_at..end]);
                let polled = match self.poll_out(by.as_deref(), asks, &mut write) {
                    Ok(polled) => polled,
                    Err(by) => return Poll::Ready(Err(self.refuse_edit(by))),
                };
                match polled {
                    Poll::Ready(Ok(0)) => {
                        self.fail_active_edit();
                        return Poll::Ready(Err((Side::To, io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(n)) => {
                        if let Some(edit) = &mut self.active_edit {
                            if let Some(admitted) = &edit.admitted {
                                admitted.ticket.sent(n as u64);
                            }
                            edit.wrote(self.out_at, self.out_at + n);
                        }
                        if by.is_some() {
                            self.unflushed_edit = by;
                        }
                        self.out_at += n;
                        self.out_done += n as u64;
                        self.confirm_out();
                        self.moved += n as u64;
                        self.flush = true;
                        *progressed = true;
                        if self.out_at == self.out.len() {
                            self.out.clear();
                            self.out_at = 0;
                            self.unparsed_out = None;
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        self.fail_active_edit();
                        return Poll::Ready(Err((Side::To, e)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.written < self.filled {
                let end = if self.written < self.unparsed_read {
                    self.filled.min(self.unparsed_read)
                } else if self.unparsed_stops(asks) {
                    return Poll::Pending;
                } else {
                    self.filled
                };
                match Pin::new(&mut *to).poll_write(task, &self.buf[self.written..end]) {
                    Poll::Ready(Ok(0)) => {
                        self.fail_active_edit();
                        return Poll::Ready(Err((Side::To, io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.written += n;
                        self.confirm_read();
                        self.moved += n as u64;
                        *progressed = true;
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        self.fail_active_edit();
                        return Poll::Ready(Err((Side::To, e)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.flush {
                let by = self.unflushed_edit.clone();
                let mut flush = || Pin::new(&mut *to).poll_flush(task).map_ok(|()| 0);
                let polled = match self.poll_out(by.as_deref(), asks, &mut flush) {
                    Ok(polled) => polled,
                    Err(by) => return Poll::Ready(Err(self.refuse_edit(by))),
                };
                match polled {
                    Poll::Ready(Ok(_)) => {
                        self.flush = false;
                        self.unflushed_edit = None;
                        self.deliveries.clear();
                        if let Some(edit) = self.active_edit.take() {
                            self.completed_edits.push(edit.message);
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        self.fail_active_edit();
                        return Poll::Ready(Err((Side::To, e)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.poll_pause(cx, task);
            if self.pending.is_some() || self.decided.is_some() {
                return Poll::Pending;
            }
            if self.feeding() {
                *progressed = true;
                if self.feed((asks.policy)()) {
                    return Poll::Pending;
                }
                if self.feeding() {
                    // More to inflate: let the runtime's other tasks run.
                    task.waker().wake_by_ref();
                    return Poll::Pending;
                }
                continue;
            }
            if self.needs_drain() {
                // The caller records them before anything more is read; it
                // returns `Ready` itself, so no wake-up is needed here.
                return Poll::Pending;
            }
            if self.eof {
                return match Pin::new(&mut *to).poll_shutdown(task) {
                    // A side already gone cannot be shut down; the direction
                    // has ended either way.
                    Poll::Ready(Err(e)) if is_cancelled(&e) => Poll::Ready(Err((Side::To, e))),
                    Poll::Ready(_) => {
                        self.done = true;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
            self.filled = 0;
            self.written = 0;
            if !self.rest.is_empty() {
                let rest = std::mem::take(&mut self.rest);
                self.read = rest.len();
                self.fed = 0;
                self.buf.copy_within(rest, 0);
                *progressed = true;
                continue;
            }
            let mut rb = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *from).poll_read(task, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.eof = true;
                        self.finish_observer();
                    } else {
                        self.read = n;
                        self.fed = 0;
                        *progressed = true;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::From, e))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Relays between `client` and `server` after a `101` until both directions
/// end, observing frames when `switch` is a valid WebSocket handshake and
/// recording each message, until `lease` is revoked (module docs).
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the two sides, what each already sent, and four independent settings"
)]
pub async fn relay<C, U, S>(
    cx: &Cx,
    client: &mut C,
    server: &mut U,
    early: Early,
    switch: Switch,
    limits: WsLimits,
    mut capture: WsCapture<'_, S>,
    lease: &Lease,
) -> WsReport
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    S: RecordSink + Marks + Clone,
{
    let scope = capture.scope.clone();
    let hooks = capture.hooks.take();
    let intercept = capture.intercept.take();
    let injection = capture.injection.take();
    let mut rec = Recorder {
        cx,
        capture,
        seq: 0,
        scope,
        hooks,
        intercept,
        tagged: std::collections::BTreeSet::new(),
        message_cap: limits.message_cap,
        cut: false,
        ending: false,
        gate_cut: false,
        finalize: None,
    };
    let observers = match switch {
        Switch::WebSocket { extensions } => {
            // A WebSocket flow even with no message (bn-1jv), before any
            // message record.
            rec.record(CaptureEvent::Update(Box::new(FlowChange {
                websocket: true,
                ..FlowChange::default()
            })))
            .await;
            let (reading, how): ([Reading; 2], _) = match extensions {
                Answer::None => ([Reading::Plain, Reading::Plain], None),
                Answer::Deflate(params) => (
                    [
                        Reading::Deflate(params.client),
                        Reading::Deflate(params.server),
                    ],
                    Some(params),
                ),
                Answer::Invalid => {
                    rec.tag(COMPRESSED_TAG.to_owned()).await;
                    let why = deflate::Unreadable::InvalidAnswer;
                    ([Reading::Unreadable(why), Reading::Unreadable(why)], None)
                }
            };
            let [up, down] = reading;
            let cap = limits.message_cap;
            Some((
                (
                    Observer::new(WsDirection::ClientToServer, cap, up),
                    how.map(|params| params.client),
                ),
                (
                    Observer::new(WsDirection::ServerToClient, cap, down),
                    how.map(|params| params.server),
                ),
            ))
        }
        Switch::OtherProtocol => {
            rec.tag(RAW_UPGRADE_TAG.to_owned()).await;
            None
        }
        Switch::Invalid(invalid) => {
            tracing::debug!(%invalid, "101 without a valid WebSocket handshake");
            rec.tag(format!("{HANDSHAKE_TAG_PREFIX}{}", invalid.code()))
                .await;
            if !rec.no_handshake(invalid).await {
                rec.tag(RAW_UPGRADE_TAG.to_owned()).await;
            }
            None
        }
    };
    let initial_hold = rec.hold_policy(&limits).limit;
    let (mut up, mut down) = pumps(observers, early, initial_hold);
    if let Switch::Invalid(invalid) = switch {
        up.stopped = Some(NotParsed::NoHandshake(invalid));
        down.stopped = Some(NotParsed::NoHandshake(invalid));
    }
    let idle = limits.idle;
    let mut timer = pin!(asupersync::time::sleep(cx.now(), idle));
    let mut revoked = pin!(lease.revoked(cx));
    // bn-23vf: a close of the browser's sandbox gate ends the relay even
    // when nothing reads (both directions paused for the operator).
    let mut gate_revoked = pin!(crate::browser::gate::revoked());
    let end = loop {
        rec.drain(&mut up).await;
        rec.drain(&mut down).await;
        if rec.gate_cut {
            break WsEnd::SandboxGate;
        }
        if rec.cut {
            break WsEnd::Unreadable;
        }
        if let Some(reason) = up.injection_end.or(down.injection_end) {
            break WsEnd::OriginatedStopped(reason);
        }
        timer.set(asupersync::time::sleep(cx.now(), idle));
        let step = poll_fn(|task| {
            // First, so that nothing moves once the lease is revoked.
            if let Poll::Ready(r) = revoked.as_mut().poll(task) {
                return Poll::Ready(Some(WsEnd::Revoked(r.reason)));
            }
            if gate_revoked.as_mut().poll(task).is_ready() {
                return Poll::Ready(Some(WsEnd::SandboxGate));
            }
            // A pending pause's sleep and the stream I/O are cancellation
            // checkpoints. Check before either pump so cancellation cannot
            // move another byte or leave a queue row parked behind a pause.
            if cx.is_cancel_requested() {
                return Poll::Ready(Some(WsEnd::Cancelled));
            }
            let mut progressed = if let Some(injection) = &injection
                && let Poll::Ready(queued) = injection.poll_next(
                    task.waker(),
                    up.injection_boundary(),
                    down.injection_boundary(),
                ) {
                match queued.direction {
                    WsDirection::ClientToServer => up.start_injection(queued),
                    WsDirection::ServerToClient => down.start_injection(queued),
                }
                true
            } else {
                false
            };
            // Asked by the pumps once they have the bytes, never before.
            let asks = Asks {
                policy: &|| rec.hold_policy(&limits),
                covered: &|direction, why| rec.unparsed_covered(direction, why),
                in_scope: &|poll| rec.write_in_scope(poll),
            };
            let up_state = up.poll(cx, task, client, server, &mut progressed, &asks);
            if let Poll::Ready(Err((side, e))) = up_state {
                return Poll::Ready(Some(failed(side, &e, true)));
            }
            let down_state = down.poll(cx, task, server, client, &mut progressed, &asks);
            if let Poll::Ready(Err((side, e))) = down_state {
                return Poll::Ready(Some(failed(side, &e, false)));
            }
            // A pump may have cleared a local write/flush and reached a
            // boundary without any peer event left to wake it. Check the
            // lane again in this same poll; a newly started frame gets one
            // explicit wake for its first write.
            if let Some(injection) = &injection
                && let Poll::Ready(queued) = injection.poll_next(
                    task.waker(),
                    up.injection_boundary(),
                    down.injection_boundary(),
                )
            {
                match queued.direction {
                    WsDirection::ClientToServer => up.start_injection(queued),
                    WsDirection::ServerToClient => down.start_injection(queued),
                }
                progressed = true;
                task.waker().wake_by_ref();
            }
            if up.needs_drain() || down.needs_drain() {
                return Poll::Ready(None);
            }
            if up_state.is_ready() && down_state.is_ready() {
                return Poll::Ready(Some(WsEnd::Closed));
            }
            if progressed {
                timer.set(asupersync::time::sleep(cx.now(), idle));
            }
            // An operator pause is a bounded, configured exception to the
            // connection idle timeout. Its own timer wakes this task; the
            // opposite direction remains fully polled above.
            if up.paused() || down.paused() {
                return Poll::Pending;
            }
            match timer.as_mut().poll(task) {
                Poll::Ready(()) if cx.is_cancel_requested() => Poll::Ready(Some(WsEnd::Cancelled)),
                Poll::Ready(()) => Poll::Ready(Some(WsEnd::IdleTimeout)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        if let Some(end) = step {
            break end;
        }
    };
    // Every relay exit settles operator-edit evidence. A terminal event can
    // arrive before either pump is polled again (revocation/cancellation), or
    // from the opposite pump, after this direction already moved a prefix.
    // Preserve that exact prefix even on cancellation; otherwise a visible
    // replacement could disappear from durable history altogether.
    for pump in [&mut up, &mut down] {
        if let Some(by) = pump.refused_edit.take()
            && let Some(hooks) = &rec.hooks
        {
            let tag = hooks.refused(&by);
            rec.tag_once(tag).await;
        }
    }
    if end == WsEnd::SandboxGate {
        // No hook runs for what is left; the cut's tag goes first, with the
        // cut's own budget (bn-23vf).
        rec.gate_cut = true;
        rec.gate_cut().await;
    }
    up.fail_active_edit();
    down.fail_active_edit();
    rec.record_edits(&mut up).await;
    rec.record_edits(&mut down).await;
    // bn-23vf: an injection being written stops with the relay, and is
    // settled with the prefix it wrote.
    let ended = || {
        if end == WsEnd::SandboxGate {
            super::inject::InjectError::SandboxGate
        } else {
            super::inject::InjectError::ConnectionEnded
        }
    };
    up.end_injection(ended);
    down.end_injection(ended);
    // bn-23vf: the lane takes no injection any more; one queued and not
    // started (behind a message still open on its direction) is settled
    // with the end's error below, never left to an unknown answer.
    let queued = injection
        .as_ref()
        .map_or_else(Vec::new, |lane| lane.close(end == WsEnd::SandboxGate));
    rec.ending = true;
    // Whatever was open when the relay ended is captured as interrupted.
    up.finish_observer();
    down.finish_observer();
    if end != WsEnd::Cancelled {
        // The connection is ending: do not create a fresh operator pause from
        // an EOF-completed message. Existing pauses leave the queue and are
        // recorded as received-but-not-sent.
        rec.intercept = None;
        rec.abort_pending(&mut up).await;
        rec.abort_pending(&mut down).await;
        rec.drain(&mut up).await;
        rec.drain(&mut down).await;
        for queued in queued {
            rec.record_failed_injection(FailedInjection {
                queued,
                written: 0,
                error: ended(),
            })
            .await;
        }
    }
    // bn-23vf: nothing is written from here: each message recorded as far
    // as its bytes went.
    rec.settle_unsent(&mut up).await;
    rec.settle_unsent(&mut down).await;
    if end != WsEnd::Cancelled {
        rec.record_rest(&mut up).await;
        rec.record_rest(&mut down).await;
    }
    if let WsEnd::Revoked(reason) = end {
        rec.tag(reason.tag().to_owned()).await;
    }
    WsReport {
        summary: TunnelSummary {
            client_to_server: up.moved,
            server_to_client: down.moved,
        },
        messages: rec.seq,
        end,
    }
}

/// What becomes of bytes that broke the protocol ([`Recorder::unparsed`]).
enum Unparsed {
    /// They go on as they came.
    Pass,
    /// They came after a Close frame, and are dropped.
    Discard,
    /// The connection ends before they go on.
    Closed,
}

/// Records found messages in order, numbering them.
struct Recorder<'a, S> {
    cx: &'a Cx,
    capture: WsCapture<'a, S>,
    seq: u64,
    scope: ScopeSnapshot,
    /// bn-2nel: the flow's hooks, and the tags they already put on it.
    hooks: Option<WsHooks<'a>>,
    /// bn-2f58: operator interception after `hooks`.
    intercept: Option<WebSocketIntercept>,
    tagged: std::collections::BTreeSet<String>,
    /// bn-23vf: the browser's sandbox gate closed during a hook: the relay
    /// ends, and no hook runs again.
    gate_cut: bool,
    /// The most kept of one message.
    message_cap: u64,
    /// bn-3s5la: the connection must end (tagged with the reason).
    cut: bool,
    /// The relay has ended: nothing more is decided.
    ending: bool,
    /// bn-23vf: after the gate's cut, the one budget of the cut's records.
    finalize: Option<crate::relay::streaming::Finalize>,
}

impl<S: RecordSink + Marks + Clone> Recorder<'_, S> {
    /// Lua has the historical capture cap; operator-only connections use the
    /// stricter live per-message byte budget.
    fn hold_policy(&self, limits: &WsLimits) -> HoldPolicy<'_> {
        if self.hooks.as_ref().is_some_and(WsHooks::wanted) {
            return HoldPolicy {
                limit: Some(limits.message_cap.saturating_add(HOLD_SLACK)),
                miss_check: None,
            };
        }
        let miss_check = self.intercept.as_ref();
        HoldPolicy {
            limit: miss_check
                .and_then(|intercept| intercept.payload_hold_cap(limits.message_cap))
                .map(|cap| cap.saturating_add(HOLD_SLACK)),
            miss_check,
        }
    }

    /// bn-23vf: before the gate's cut, a wait gives up at the deadline or
    /// when the gate closes; after it, within the cut's budget
    /// ([`crate::relay::streaming::capture_give_up`]).
    async fn record(&mut self, event: CaptureEvent) {
        let wait = self.wait();
        let give_up =
            crate::relay::streaming::capture_give_up(self.cx, wait, self.finalize.as_ref());
        let _ = self.capture.recorder.record_with(event, give_up).await;
    }

    fn wait(&self) -> Duration {
        self.finalize
            .as_ref()
            .map_or(self.capture.give_up, |finalize| {
                finalize.evidence_wait(self.cx, self.capture.give_up)
            })
    }

    /// bn-23vf: the gate's cut: its tag first, with the cut's whole budget,
    /// whatever the relay still records after it.
    async fn gate_cut(&mut self) {
        let finalize = crate::relay::streaming::Finalize::start(self.cx, self.capture.give_up);
        self.finalize = Some(finalize);
        let give_up = asupersync::time::sleep(self.cx.now(), finalize.final_wait(self.cx));
        let tag = CaptureEvent::Tag(crate::browser::gate::SANDBOX_UNVERIFIED.to_owned());
        let _ = self.capture.recorder.record(tag, give_up).await;
    }

    /// What `pump` wrote whole since the last drain (bn-23vf).
    async fn record_sent(&mut self, pump: &mut Pump) {
        for message in std::mem::take(&mut pump.sent) {
            self.record(CaptureEvent::WebSocket(Box::new(message)))
                .await;
        }
        let batch = std::mem::take(&mut pump.sent_batch);
        if !batch.is_empty() {
            let (cx, finalize) = (self.cx, self.finalize);
            let wait = self.wait();
            self.capture
                .recorder
                .record_websocket_batch(batch.into_iter(), || {
                    crate::relay::streaming::capture_give_up(cx, wait, finalize.as_ref())
                })
                .await;
        }
    }

    /// bn-23vf: the relay ended. What `pump` wrote whole is recorded as
    /// sent; what it did not write at all as received and not sent
    /// (`dropped`); a message cut part-way as interrupted.
    async fn settle_unsent(&mut self, pump: &mut Pump) {
        pump.confirm_out();
        pump.confirm_read();
        self.record_sent(pump).await;
        let out_done = pump.out_done;
        for unsent in std::mem::take(&mut pump.unsent) {
            let message = match unsent.end {
                Some(_) if out_done > unsent.start => interrupted_message(unsent.message),
                _ => unsent_message(unsent.message),
            };
            self.record(CaptureEvent::WebSocket(Box::new(message)))
                .await;
        }
        let written = pump.written;
        for unsent in std::mem::take(&mut pump.unsent_read) {
            let message = match unsent.range {
                Some((_, end)) if written >= end => unsent.message,
                Some((start, _)) if written <= start => unsent_message(unsent.message),
                _ => interrupted_message(unsent.message),
            };
            self.record(CaptureEvent::WebSocket(Box::new(message)))
                .await;
        }
    }

    /// bn-3flm1: the relay ended while part of a read waited for the part
    /// before it to be written. Its messages were received and not sent.
    async fn record_rest(&mut self, pump: &mut Pump) {
        let mut rest = std::mem::take(&mut pump.rest);
        if rest.is_empty() {
            return;
        }
        let Some(mut observer) = pump.observer.take() else {
            return;
        };
        let mut found = Vec::new();
        while !rest.is_empty() || observer.unfinished() {
            rest.start += observer.feed_step(&pump.buf[rest.clone()], false, &mut found);
            asupersync::runtime::yield_now().await;
        }
        observer.finish(&mut found);
        let direction = pump.direction;
        for observed in found {
            match observed {
                Observed::Message(captured) => {
                    let at = self.capture.clock.now_utc();
                    let message = Self::message(direction, captured, self.seq, at);
                    self.seq += 1;
                    self.record(CaptureEvent::WebSocket(Box::new(unsent_message(message))))
                        .await;
                }
                Observed::Unreadable(_, why) => self.tag_unread(direction, why).await,
                Observed::Stopped(violation) => self.tag_stopped(direction, violation).await,
            }
        }
    }

    async fn tag(&mut self, tag: String) {
        self.record(CaptureEvent::Tag(tag)).await;
    }

    async fn tag_unread(&mut self, direction: WsDirection, why: deflate::Unreadable) {
        self.tag_once(format!(
            "{UNREAD_TAG_PREFIX}{}:{}",
            direction.as_str(),
            why.code()
        ))
        .await;
    }

    async fn tag_stopped(&mut self, direction: WsDirection, violation: Violation) {
        self.tag(format!(
            "{STOPPED_TAG_PREFIX}{}:{}",
            direction.as_str(),
            violation.code()
        ))
        .await;
    }

    /// bn-2nel: a tag a hook asked for, once per flow.
    async fn tag_once(&mut self, tag: String) {
        if self.tagged.insert(tag.clone()) {
            self.tag(tag).await;
        }
    }

    /// bn-3s5la: ends the connection, with the tag that says why. No hook
    /// and no rule sees anything more.
    async fn cut(&mut self, prefix: &str, direction: WsDirection, reason: &str) {
        self.cut_with(format!("{prefix}{}:{reason}", direction.as_str()))
            .await;
    }

    /// [`Self::cut`] with the whole tag.
    async fn cut_with(&mut self, tag: String) {
        self.cut = true;
        self.hooks = None;
        self.intercept = None;
        self.tag_once(tag).await;
    }

    /// bn-urw5j: one write or flush of a script's edit, under a guard on the
    /// scope; `None`, and nothing is written, where it does not cover the
    /// flow (any more).
    fn write_in_scope(&self, poll: &mut PollWrite<'_>) -> Option<Poll<io::Result<usize>>> {
        let hooks = self.hooks.as_ref()?;
        // The flow was copied for the hook that made the edit: nothing asks
        // for the scope under its own guard.
        self.scope
            .poll_allowed(|scope| hooks.in_scope(scope).then_some(()).ok_or(()), poll)
            .ok()
    }

    /// bn-urw5j: a script's edit that waited for the operator is sent only if
    /// the scope still covers the flow; else the message goes as it came.
    async fn still_in_scope(&mut self, held: &mut HeldMessage) {
        if let Some(tag) = self.withdraw_edit(held, &self.scope.current()) {
            self.tag_once(tag).await;
        }
    }

    /// Takes a script's edit out of `held` where `scope` does not cover the
    /// flow; the tag that says so.
    fn withdraw_edit(&self, held: &mut HeldMessage, scope: &Scope) -> Option<String> {
        let by = held.post_hook.by.as_deref()?;
        let hooks = self.hooks.as_ref()?;
        if hooks.in_scope(scope) {
            return None;
        }
        let tag = hooks.refused(by);
        held.post_hook = PostHook {
            payload: message_payload(&held.original).unwrap_or_default().to_vec(),
            edited: false,
            by: None,
        };
        Some(tag)
    }

    /// Whether a hook or an intercept rule covers a message of which only
    /// `direction` and `opcode` are known.
    fn covered(&self, direction: WsDirection, opcode: WsOpcode, scope: &Scope) -> bool {
        let (hook, rule) = self.covered_by(direction, opcode, scope);
        hook || rule
    }

    /// [`Self::covered`], apart: by a hook, and by an intercept rule.
    fn covered_by(&self, direction: WsDirection, opcode: WsOpcode, scope: &Scope) -> (bool, bool) {
        let unread = Captured {
            opcode,
            payload: Vec::new(),
            observed_len: 0,
            wire_len: 0,
            completeness: Completeness::Truncated,
            compressed: true,
            unreadable: Some(deflate::Unreadable::Corrupt),
            inflated: false,
        };
        let message = Self::message(direction, unread, self.seq, self.capture.clock.now_utc());
        (
            self.hooks
                .as_ref()
                .is_some_and(|h| h.applies(&message, scope)),
            self.intercept
                .as_ref()
                .is_some_and(|i| i.applies(&message, scope)),
        )
    }

    /// bn-3dgxq: a message goes on without a hook or a rule having seen it
    /// whole: the tag of each that covers it.
    async fn passed_unseen(&mut self, (hook, rule): (bool, bool)) {
        if hook {
            self.tag_once(WS_SKIPPED_TAG.to_owned()).await;
        }
        if rule {
            self.tag_once(BYTE_BUDGET_TAG.to_owned()).await;
        }
    }

    /// Whether a hook or rule covers bytes of `direction` that are not
    /// parsed. Their opcode is unknown, so one for either kind of data
    /// message counts; without a valid handshake, one for either direction.
    ///
    /// th-1zo9xx: the pumps and [`Self::unparsed`] ask this same question. A
    /// pump that stops where `unparsed` lets the bytes pass would be sent
    /// back to them without end.
    fn unparsed_covered(&self, direction: WsDirection, why: NotParsed) -> bool {
        let scope = self.scope.current();
        let data = |direction| {
            self.covered(direction, WsOpcode::Text, &scope)
                || self.covered(direction, WsOpcode::Binary, &scope)
        };
        !self.ending
            && match why {
                NotParsed::Broken(_) => data(direction),
                NotParsed::NoHandshake(_) => {
                    data(WsDirection::ClientToServer) || data(WsDirection::ServerToClient)
                }
            }
    }

    /// bn-3dgxq: whether the connection ends because its handshake was not
    /// valid and a hook or rule covers it. Nothing of it was parsed, so one
    /// for either direction and either kind of data message counts.
    async fn no_handshake(&mut self, invalid: Invalid) -> bool {
        // Which direction asks makes no difference.
        let covered =
            self.unparsed_covered(WsDirection::ClientToServer, NotParsed::NoHandshake(invalid));
        if covered {
            self.cut_with(format!("{CLOSED_HANDSHAKE_TAG_PREFIX}{}", invalid.code()))
                .await;
        }
        covered
    }

    /// bn-3s5la: a data message that cannot be read has begun, or became
    /// that. True when the connection ends over it.
    async fn unread(&mut self, pump: &Pump, opcode: WsOpcode, why: deflate::Unreadable) -> bool {
        if self.ending {
            return false;
        }
        let direction = pump.direction;
        self.tag_unread(direction, why).await;
        let prefix = if self.covered(direction, opcode, &self.scope.current()) {
            CLOSED_UNREAD_TAG_PREFIX
        } else if pump.rewriting {
            CLOSED_REWRITE_TAG_PREFIX
        } else {
            return false;
        };
        self.cut(prefix, direction, why.code()).await;
        true
    }

    /// th-1tf78a: what becomes of a direction's bytes that broke the protocol
    /// with `violation`, or came after such bytes. Without a valid handshake
    /// see [`Self::no_handshake`].
    async fn unparsed(&mut self, pump: &Pump, why: NotParsed) -> Unparsed {
        if self.ending {
            return Unparsed::Pass;
        }
        if self.cut {
            return Unparsed::Closed;
        }
        let violation = match why {
            NotParsed::Broken(violation) => violation,
            NotParsed::NoHandshake(invalid) => {
                return if self.no_handshake(invalid).await {
                    Unparsed::Closed
                } else {
                    Unparsed::Pass
                };
            }
        };
        let direction = pump.direction;
        let covered = self.unparsed_covered(direction, why);
        let prefix = if covered && violation == Violation::FrameAfterClose {
            return Unparsed::Discard;
        } else if covered {
            CLOSED_UNREAD_TAG_PREFIX
        } else if pump.rewriting {
            CLOSED_REWRITE_TAG_PREFIX
        } else {
            return Unparsed::Pass;
        };
        self.cut(prefix, direction, violation.code()).await;
        Unparsed::Closed
    }

    /// th-1tf78a: the sender ended its stream inside a frame or a message, and
    /// what is held of it must not go on: a hook or rule covers it, or it is
    /// compressed for a receiver whose window is no longer the sender's. Tags
    /// the flow when a data message is lost with it.
    async fn cut_short(&mut self, pump: &Pump) -> bool {
        let held = pump
            .hold
            .as_ref()
            .is_some_and(|hold| !hold.passing && !hold.held.is_empty());
        if !pump.eof || !held || self.ending || self.cut {
            return false;
        }
        let direction = pump.direction;
        // The message left open comes last. Without one the bytes are a
        // control frame or a header, whose kind may not even be known.
        let open = pump.found.last().and_then(|observed| match observed {
            Observed::Message(m) if matches!(m.opcode, WsOpcode::Text | WsOpcode::Binary) => {
                Some((m.opcode, m.compressed))
            }
            _ => None,
        });
        let scope = self.scope.current();
        let Some((opcode, compressed)) = open else {
            return self.covered(direction, WsOpcode::Text, &scope)
                || self.covered(direction, WsOpcode::Binary, &scope);
        };
        let drop = self.covered(direction, opcode, &scope) || (pump.rewriting && compressed);
        if drop {
            self.tag_once(format!(
                "{UNREAD_TAG_PREFIX}{}:{CUT_SHORT}",
                direction.as_str()
            ))
            .await;
        }
        drop
    }

    async fn abort_pending(&mut self, pump: &mut Pump) {
        let Some(pending) = pump.pending.take() else {
            return;
        };
        let _ = pending.pause.waiter.give_up();
        self.record(CaptureEvent::WebSocket(Box::new(dropped_message(
            pending.held.original,
        ))))
        .await;
    }

    /// bn-23vf: a read of complete rule misses is recorded as one batch
    /// once it is written ([`Pump::confirm_read`]), each message as far as
    /// it was at the relay's end.
    fn capture_misses(&mut self, pump: &mut Pump) {
        let direction = pump.direction;
        let at = self.capture.clock.now_utc();
        let base = pump.miss_base;
        let spans = std::mem::take(&mut pump.miss_spans);
        let place =
            |offset: u64| usize::try_from(offset.saturating_sub(base)).unwrap_or(usize::MAX);
        let mut spans = spans.into_iter();
        for observed in std::mem::take(&mut pump.found) {
            let Observed::Message(captured) = observed else {
                unreachable!("complete rule-miss batch contains only messages");
            };
            let message = Self::message(direction, captured, self.seq, at);
            self.seq += 1;
            let range = spans
                .next()
                .map(|span| (place(span.start), place(span.end)));
            pump.unsent_read.push(UnsentRead {
                message,
                range,
                batch: true,
            });
        }
        pump.confirm_read();
    }

    async fn record_edits(&mut self, pump: &mut Pump) {
        for message in std::mem::take(&mut pump.failed_edits) {
            self.record(CaptureEvent::WebSocket(Box::new(message)))
                .await;
        }
        for message in std::mem::take(&mut pump.completed_edits) {
            self.record(CaptureEvent::WebSocket(Box::new(message)))
                .await;
        }
    }

    /// Records everything `pump` found, in order; with a hold, runs the
    /// hooks of each whole data message and releases what goes on (module
    /// docs).
    #[allow(
        clippy::too_many_lines,
        reason = "the recorder's one ordered pass over a direction's evidence"
    )]
    async fn drain(&mut self, pump: &mut Pump) {
        self.record_edits(pump).await;
        self.record_sent(pump).await;
        for failed in std::mem::take(&mut pump.failed_injections) {
            self.record_failed_injection(failed).await;
        }
        for queued in std::mem::take(&mut pump.injected) {
            self.record_injection(queued).await;
        }
        if let Some(mut decided) = pump.decided.take() {
            if matches!(
                decided.decision,
                crate::intercept::queue::WebSocketDecision::Forward
            ) {
                self.still_in_scope(&mut decided.held).await;
            }
            if decided.timed_out {
                self.tag_once(super::intercept::TIMED_OUT_TAG.to_owned())
                    .await;
            }
            let before = pump.out_appended();
            let message =
                Self::apply_decision(pump, decided.held, decided.decision, self.message_cap).await;
            if let Some(delivery) = decided.delivery
                && (!pump.out.is_empty() || pump.flush)
            {
                pump.deliveries.push(delivery);
            }
            if let Some(message) = message.and_then(|m| pump.defer(before, m)) {
                self.record(CaptureEvent::WebSocket(Box::new(message)))
                    .await;
            }
        }
        if pump.pending.is_some() {
            return;
        }
        let read_capture = std::mem::take(&mut pump.read_capture);
        if matches!(read_capture, ReadCapture::BeforeWrite) {
            self.capture_misses(pump);
            return;
        }
        let direction = pump.direction;
        let cut_short = self.cut_short(pump).await;
        let mut spans = std::mem::take(&mut pump.spans).into_iter();
        let mut found = std::mem::take(&mut pump.found).into_iter();
        while let Some(observed) = found.next() {
            match observed {
                Observed::Unreadable(opcode, why) => {
                    if self.unread(pump, opcode, why).await {
                        pump.found.extend(found);
                        pump.spans.extend(spans);
                        return;
                    }
                }
                Observed::Message(captured) => {
                    // The frames up to the one that completed this message.
                    let completing = loop {
                        match spans.next() {
                            Some(span) if !span.control && !span.fin => fragment(pump, span),
                            other => break other,
                        }
                    };
                    let holdable = captured.completeness == Completeness::Complete
                        && captured.unreadable.is_none()
                        && matches!(captured.opcode, WsOpcode::Text | WsOpcode::Binary);
                    let unreadable = captured.unreadable.is_some();
                    if pump.rewriting
                        && captured.compressed
                        && !holdable
                        && !self.ending
                        && !cut_short
                    {
                        self.cut(CLOSED_REWRITE_TAG_PREFIX, direction, "too-large")
                            .await;
                    }
                    let message =
                        Self::message(direction, captured, self.seq, self.capture.clock.now_utc());
                    self.seq += 1;
                    let before = pump.out_appended();
                    let final_message = if let Some(span) = completing {
                        self.place(pump, span, message, (holdable, unreadable))
                            .await
                    } else if cut_short
                        || ((self.cut || self.ending)
                            && pump.hold.as_ref().is_some_and(|h| !h.passing))
                    {
                        // Open when its stream or the relay ended: held.
                        Some(unsent_message(message))
                    } else {
                        Some(message)
                    };
                    if let Some(message) = final_message.and_then(|m| pump.defer(before, m)) {
                        self.record(CaptureEvent::WebSocket(Box::new(message)))
                            .await;
                    }
                }
                Observed::Stopped(violation) => {
                    tracing::debug!(?direction, %violation, "WebSocket capture stopped for one direction");
                    self.tag_stopped(direction, violation).await;
                    let why = NotParsed::Broken(violation);
                    pump.stopped = Some(why);
                    match self.unparsed(pump, why).await {
                        Unparsed::Closed => return,
                        Unparsed::Discard => pump.discard_after_close(),
                        // bn-2nel: nothing more is parsed: relay raw from here.
                        Unparsed::Pass => pump.release_unparsed(),
                    }
                }
            }
            if pump.pending.is_some() {
                // A single read may complete multiple messages and controls.
                // Once one message pauses, retain the exact event/span suffix
                // for this direction; otherwise another match could replace
                // its waiter or a later control could release held bytes.
                pump.found.extend(found);
                pump.spans.extend(spans);
                return;
            }
        }
        for span in spans {
            fragment(pump, span);
        }
        // th-1tf78a: what covers the direction may have changed since.
        if matches!(read_capture, ReadCapture::Stopped)
            && let Some(why) = pump.stopped
        {
            match self.unparsed(pump, why).await {
                Unparsed::Closed => return,
                Unparsed::Discard => pump.discard_after_close(),
                Unparsed::Pass => {}
            }
        }
        if cut_short {
            pump.discard_held();
        }
        // bn-2nel: a message too long to hold, and the end of the stream,
        // let the held bytes go as they are.
        let mut unseen = None;
        if !self.ending && !self.cut {
            let stuck = pump.rewriting
                && pump
                    .observer
                    .as_ref()
                    .is_some_and(Observer::compressed_open)
                && pump
                    .hold
                    .as_ref()
                    .is_some_and(|h| h.held.len() as u64 > h.limit);
            if stuck || pump.unsendable {
                self.cut(CLOSED_REWRITE_TAG_PREFIX, direction, "too-large")
                    .await;
            }
        }
        if self.cut && !self.ending {
            return;
        }
        if let Some(hold) = &mut pump.hold {
            // What is held now is one data message, begun or whole: control
            // frames are short, and whole messages have been decided.
            let over = hold.held.len() as u64 > hold.limit;
            if over && !hold.passing && !self.ending && !self.gate_cut {
                hold.passing = true;
                hold.controls.clear();
                unseen = pump.observer.as_ref().and_then(Observer::open_opcode);
            }
            if hold.passing || pump.eof {
                hold.release_all(&mut pump.out);
            }
        }
        pump.resolve_unsent();
        if let Some(opcode) = unseen {
            let by = self.covered_by(direction, opcode, &self.scope.current());
            self.passed_unseen(by).await;
        }
    }

    /// bn-2nel: what goes on for the message (or control frame) that `span`
    /// completed: held with an open message, released, or replaced by what
    /// its hooks decided.
    #[allow(
        clippy::too_many_lines,
        reason = "Lua, queue admission and fail-open decisions share one ordered message path"
    )]
    async fn place(
        &mut self,
        pump: &mut Pump,
        span: FrameSpan,
        message: WsMessage,
        (holdable, unreadable): (bool, bool),
    ) -> Option<WsMessage> {
        let Some(buffer) = pump.hold.as_mut() else {
            return Some(message);
        };
        if span.control {
            // Inside an open message it waits for the message; else it goes.
            if buffer.open && !buffer.passing {
                buffer.controls.push(span);
                // bn-23vf: recorded once it goes, with the message.
                let start = pump.out_appended();
                pump.unsent.push_back(Unsent {
                    message,
                    start,
                    end: None,
                });
                return None;
            } else if !buffer.open {
                buffer.release_to(span.end, &mut pump.out);
            }
            return Some(message);
        }
        let passing = std::mem::replace(&mut buffer.passing, false);
        buffer.open = false;
        let controls = std::mem::take(&mut buffer.controls);
        // bn-urw5j: the scope is taken anew for each question, with nothing
        // awaited between taking it and using it (th-tugh7t): the hook's
        // call and every tag can wait long enough for it to change.
        let verdict = match &self.hooks {
            Some(hooks) if holdable && !passing && !self.gate_cut => {
                // bn-23vf: a close of the browser's sandbox gate ends the
                // wait (no I/O would). The message stays held, unsent, and
                // is recorded as received and not sent (`dropped`); the
                // relay ends as the gate's cut.
                let scope = self.scope.current();
                let hook = hooks.message(self.cx, &message, &scope);
                let Ok(mut verdict) = crate::browser::gate::unless_revoked(hook).await else {
                    self.gate_cut = true;
                    return Some(unsent_message(message));
                };
                hooks.settle(&mut verdict, &self.scope.current());
                Some(verdict)
            }
            _ => None,
        };
        // Over the cap: no hook runs, and a rule sees only what was kept of
        // it. An unreadable one has its own tag.
        let unseen = !holdable && !passing && !unreadable;
        if unseen {
            let scope = self.scope.current();
            let (hook, _) = self.covered_by(message.direction, message.opcode, &scope);
            self.passed_unseen((hook, false)).await;
        }
        let (action, tags) =
            verdict.map_or((WsAction::Forward, Vec::new()), |v| (v.action, v.tags));
        for tag in tags {
            self.tag_once(tag).await;
        }
        let post_hook = match action {
            WsAction::Forward => PostHook {
                payload: message_payload(&message).unwrap_or_default().to_vec(),
                edited: false,
                by: None,
            },
            WsAction::Replace { payload, by } => PostHook {
                payload,
                edited: true,
                by: Some(by),
            },
            WsAction::Drop => {
                let held = HeldMessage {
                    original: message,
                    post_hook: PostHook {
                        payload: Vec::new(),
                        edited: false,
                        by: None,
                    },
                    span,
                    controls,
                    controls_released: false,
                    intercepted: false,
                };
                return Self::apply_decision(
                    pump,
                    held,
                    crate::intercept::queue::WebSocketDecision::Drop,
                    self.message_cap,
                )
                .await;
            }
        };
        // The start of a passing message has gone, so it cannot be paused:
        // over every byte budget.
        let held_wire_bytes = if passing {
            usize::MAX
        } else {
            pump.hold.as_ref().map_or(0, |hold| hold.held.len())
        };
        let mut held = HeldMessage {
            original: message,
            post_hook,
            span,
            controls,
            controls_released: false,
            intercepted: false,
        };
        // One step, with the scope of this moment and no await in it: what
        // the operator is shown is no edit that scope refuses, and only what
        // a rule selects now is queued.
        let scope = self.scope.current();
        let withdrawn = self.withdraw_edit(&mut held, &scope);
        let post_hook = &held.post_hook;
        let candidate = sent_message(&held.original, &post_hook.payload, post_hook.edited);
        let (_, rule) = if unseen {
            self.covered_by(candidate.direction, candidate.opcode, &scope)
        } else {
            (false, false)
        };
        let admitted = self
            .intercept
            .as_ref()
            .and_then(|intercept| intercept.hold(&candidate, held_wire_bytes, &scope));
        drop(scope);
        if let Some(tag) = withdrawn {
            self.tag_once(tag).await;
        }
        match admitted {
            Some(Ok(pause)) => {
                self.tag_once(pause.tag.clone()).await;
                held.intercepted = true;
                if let Some(buffer) = pump.hold.as_ref() {
                    for control in &held.controls {
                        pump.out.extend_from_slice(buffer.bytes(control));
                    }
                    held.controls_released = !held.controls.is_empty();
                }
                let timer = asupersync::time::sleep(self.cx.now(), pause.timeout);
                pump.pending = Some(PendingMessage { held, pause, timer });
                None
            }
            Some(Err(crate::intercept::queue::WebSocketHoldError::Full)) => {
                self.tag_once(super::intercept::QUEUE_FULL_TAG.to_owned())
                    .await;
                Self::apply_decision(
                    pump,
                    held,
                    crate::intercept::queue::WebSocketDecision::Forward,
                    self.message_cap,
                )
                .await
            }
            Some(Err(
                crate::intercept::queue::WebSocketHoldError::MessageBytes
                | crate::intercept::queue::WebSocketHoldError::ConnectionBytes
                | crate::intercept::queue::WebSocketHoldError::QueueBytes,
            )) => {
                self.tag_once(super::intercept::BYTE_BUDGET_TAG.to_owned())
                    .await;
                Self::apply_decision(
                    pump,
                    held,
                    crate::intercept::queue::WebSocketDecision::Forward,
                    self.message_cap,
                )
                .await
            }
            Some(Err(crate::intercept::queue::WebSocketHoldError::Stopping)) => {
                self.tag_once(super::intercept::STOPPING_TAG.to_owned())
                    .await;
                Self::apply_decision(
                    pump,
                    held,
                    crate::intercept::queue::WebSocketDecision::Forward,
                    self.message_cap,
                )
                .await
            }
            None => {
                self.passed_unseen((false, rule)).await;
                Self::apply_decision(
                    pump,
                    held,
                    crate::intercept::queue::WebSocketDecision::Forward,
                    self.message_cap,
                )
                .await
            }
        }
    }

    /// Writes the decided message into the held stream position and returns
    /// the exact evidence row to capture.
    #[allow(
        clippy::too_many_lines,
        reason = "each decision's bytes and evidence, side by side"
    )]
    async fn apply_decision(
        pump: &mut Pump,
        held_message: HeldMessage,
        decision: crate::intercept::queue::WebSocketDecision,
        message_cap: u64,
    ) -> Option<WsMessage> {
        let HeldMessage {
            original,
            post_hook,
            span,
            controls,
            controls_released,
            intercepted,
        } = held_message;
        if pump.hold.is_none() {
            return Some(original);
        }
        let before = pump.out_appended();
        let compressed = original.compression == Some(WsCompression::Inflated);
        let forward = matches!(
            decision,
            crate::intercept::queue::WebSocketDecision::Forward
        );
        let rewritten = compressed && pump.rewriting;
        let as_it_came = forward && !post_hook.edited && !controls_released && !rewritten;
        // bn-3s5la: the receiver never sees these compressed bytes, so its
        // window will miss them.
        if !as_it_came && compressed && pump.how.is_some_and(|how| how.takeover) {
            pump.begin_rewriting(message_cap);
        }
        // Built first: it waits, and the hold must not be borrowed then.
        let bytes = match &decision {
            crate::intercept::queue::WebSocketDecision::Forward if !as_it_came => {
                pump.frame(&original, &post_hook.payload, false).await
            }
            crate::intercept::queue::WebSocketDecision::Edit(payload, _) => {
                pump.frame(&original, payload, true).await
            }
            _ => None,
        };
        let rewriting = pump.rewriting && compressed;
        let Some(hold) = pump.hold.as_mut() else {
            return Some(original);
        };
        if rewriting
            && bytes.is_none()
            && !matches!(decision, crate::intercept::queue::WebSocketDecision::Drop)
        {
            // Its own bytes would mean something else to the receiver.
            pump.unsendable = true;
            hold.discard_to(span.end);
            return Some(dropped_message(original));
        }
        match decision {
            crate::intercept::queue::WebSocketDecision::Forward if as_it_came => {
                hold.release_to(span.end, &mut pump.out);
                Some(original)
            }
            crate::intercept::queue::WebSocketDecision::Forward => {
                let retained = if controls_released {
                    &[][..]
                } else {
                    &controls
                };
                if replace_held(hold, &mut pump.out, retained, span, bytes).is_some() {
                    if let Some(by) = post_hook.by {
                        let end = pump.out_appended();
                        pump.script_edits.push_back(ScriptEdit {
                            start: before,
                            end,
                            by,
                        });
                    }
                    if intercepted && post_hook.edited {
                        Some(sent_message(&original, &post_hook.payload, true))
                    } else {
                        Some(original)
                    }
                } else {
                    Some(original)
                }
            }
            crate::intercept::queue::WebSocketDecision::Edit(payload, admitted) => {
                let retained = if controls_released {
                    &[][..]
                } else {
                    &controls
                };
                if let Some(range) = replace_held(hold, &mut pump.out, retained, span, bytes) {
                    debug_assert!(pump.active_edit.is_none());
                    pump.active_edit = Some(ActiveEdit::new(
                        sent_message(&original, &payload, true),
                        range,
                        admitted,
                    ));
                    None
                } else {
                    Some(original)
                }
            }
            crate::intercept::queue::WebSocketDecision::Drop => {
                if !controls_released {
                    for control in &controls {
                        pump.out.extend_from_slice(hold.bytes(control));
                    }
                }
                hold.discard_to(span.end);
                if intercepted {
                    Some(dropped_message(original))
                } else {
                    Some(original)
                }
            }
        }
    }

    fn message(
        direction: WsDirection,
        captured: Captured,
        seq: u64,
        at: time::OffsetDateTime,
    ) -> WsMessage {
        WsMessage {
            provenance: WsProvenance::Relayed,
            received_payload: None,
            compression: Some(match (captured.compressed, captured.inflated) {
                (false, _) => WsCompression::None,
                (true, true) => WsCompression::Inflated,
                (true, false) => WsCompression::Compressed,
            }),
            wire_len: Some(captured.wire_len),
            seq,
            direction,
            opcode: captured.opcode,
            payload: Body {
                captured_len: captured.payload.len() as u64,
                content: BodyRef::Bytes(WireBytes(captured.payload)),
                // How long the rest of an unreadable message is, is unknown.
                observed_len: (!captured.inflated || captured.unreadable.is_none())
                    .then_some(captured.observed_len),
                completeness: captured.completeness,
                delivery: Delivery::Streamed { from: 0 },
            },
            at,
        }
    }

    async fn record_injection(&mut self, mut queued: super::inject::Queued) {
        let seq = self.seq;
        self.seq += 1;
        let payload_bytes = queued.payload.len() as u64;
        let message = injected_message(
            seq,
            queued.direction,
            queued.opcode,
            std::mem::take(&mut queued.payload),
            Completeness::Complete,
            payload_bytes,
            self.capture.clock.now_utc(),
        );
        // bn-23vf: after the gate's cut, within the cut's budget.
        let wait = self.wait();
        let give_up = asupersync::time::sleep(self.cx.now(), wait);
        let recorded = asupersync::time::timeout(
            self.cx.now(),
            wait,
            self.capture.recorder.record_committed(
                CaptureEvent::WebSocket(Box::new(message)),
                give_up,
                queued.intent.simulated_scheduler,
            ),
        )
        .await
        .unwrap_or(false);
        queued.settle_job();
        let readable = recorded
            && self
                .bounded(queued.intent.message_exists(
                    self.cx,
                    queued.flow,
                    seq,
                    queued.direction,
                    queued.opcode,
                    payload_bytes,
                ))
                .await
                .unwrap_or(false);
        if !readable {
            let _ = self
                .bounded(
                    queued
                        .intent
                        .settle(self.cx, "sent-evidence-unavailable".to_owned(), 2),
                )
                .await;
            queued.answer(
                self.cx,
                Err(super::inject::InjectError::EvidenceUnavailable),
            );
            return;
        }
        if !self
            .bounded(queued.intent.settle(self.cx, format!("sent:{seq}"), 0))
            .await
            .unwrap_or(false)
        {
            queued.answer(
                self.cx,
                Err(super::inject::InjectError::EvidenceUnavailable),
            );
            return;
        }
        queued.answer(
            self.cx,
            Ok(super::inject::Receipt {
                flow: queued.flow,
                seq,
                direction: queued.direction,
                payload_bytes,
            }),
        );
    }

    async fn record_failed_injection(&mut self, mut failed: FailedInjection) {
        let code = failed.error.reason();
        if failed.written == 0 {
            let reason = format!("interrupted:{code}");
            self.settle_intent(&failed.queued, reason).await;
            failed.queued.answer(self.cx, Err(failed.error));
            return;
        }
        // bn-23vf: the frame bytes that went, exactly: a write cut inside
        // the frame's header sent no payload byte, and the stored message
        // alone would not tell that it began.
        let reason = format!(
            "interrupted:{code}:wire-bytes={}/{}",
            failed.written,
            failed.queued.wire.len()
        );
        let header = failed
            .queued
            .wire
            .len()
            .saturating_sub(failed.queued.payload.len());
        let sent = failed
            .written
            .saturating_sub(header)
            .min(failed.queued.payload.len());
        let payload = failed.queued.payload[..sent].to_vec();
        let seq = self.seq;
        self.seq += 1;
        let message = injected_message(
            seq,
            failed.queued.direction,
            failed.queued.opcode,
            payload,
            Completeness::Interrupted,
            sent as u64,
            self.capture.clock.now_utc(),
        );
        self.record(CaptureEvent::WebSocket(Box::new(message)))
            .await;
        self.settle_intent(&failed.queued, reason).await;
        failed.queued.answer(self.cx, Err(failed.error));
    }

    /// Settles a failed injection's intent; after the gate's cut, within
    /// the cut's budget (bn-23vf).
    async fn settle_intent(&self, queued: &super::inject::Queued, reason: String) {
        let _ = self.bounded(queued.intent.settle(self.cx, reason, 4)).await;
    }

    /// `work`, a write of the store's; after the gate's cut, `None` when
    /// it does not finish within the cut's budget (bn-23vf).
    async fn bounded<F: Future>(&self, work: F) -> Option<F::Output> {
        if self.finalize.is_some() {
            asupersync::time::timeout(self.cx.now(), self.wait(), work)
                .await
                .ok()
        } else {
            Some(work.await)
        }
    }
}

const fn injected_message(
    seq: u64,
    direction: WsDirection,
    opcode: WsOpcode,
    payload: Vec<u8>,
    completeness: Completeness,
    observed_len: u64,
    at: time::OffsetDateTime,
) -> WsMessage {
    WsMessage {
        provenance: WsProvenance::Injected,
        received_payload: None,
        compression: Some(WsCompression::None),
        wire_len: Some(payload.len() as u64),
        seq,
        direction,
        opcode,
        payload: Body {
            captured_len: payload.len() as u64,
            content: BodyRef::Bytes(WireBytes(payload)),
            observed_len: Some(observed_len),
            completeness,
            delivery: Delivery::Streamed { from: 0 },
        },
        at,
    }
}

fn message_payload(message: &WsMessage) -> Option<&[u8]> {
    match &message.payload.content {
        BodyRef::Bytes(bytes) => Some(&bytes.0),
        _ => None,
    }
}

fn sent_message(original: &WsMessage, payload: &[u8], edited: bool) -> WsMessage {
    if !edited {
        return original.clone();
    }
    let mut message = original.clone();
    message.received_payload = Some(original.payload.clone());
    message.payload = Body {
        captured_len: payload.len() as u64,
        content: BodyRef::Bytes(WireBytes(payload.to_vec())),
        observed_len: Some(payload.len() as u64),
        completeness: Completeness::Complete,
        delivery: Delivery::Streamed { from: 0 },
    };
    message.provenance = WsProvenance::Edited;
    message
}

/// bn-23vf: a message no byte of which was written: received, not sent.
fn unsent_message(mut message: WsMessage) -> WsMessage {
    if let Some(received) = message.received_payload.take() {
        message.payload = received;
    }
    message.provenance = WsProvenance::Dropped;
    message
}

/// bn-23vf: a message the relay's end cut part-way through its write.
const fn interrupted_message(mut message: WsMessage) -> WsMessage {
    message.payload.completeness = Completeness::Interrupted;
    message
}

fn dropped_message(mut original: WsMessage) -> WsMessage {
    original.provenance = WsProvenance::Dropped;
    original.received_payload = None;
    original
}

/// Replaces all data fragments with one FIN frame, retaining control frames
/// that arrived between fragments. No `bytes` means that no frame could be
/// built (no mask key);
/// the original is released byte-for-byte instead.
fn replace_held(
    hold: &mut Hold,
    out: &mut Vec<u8>,
    controls: &[FrameSpan],
    span: FrameSpan,
    bytes: Option<(Vec<u8>, usize)>,
) -> Option<ReplacementRange> {
    let Some((bytes, payload)) = bytes else {
        hold.release_to(span.end, out);
        return None;
    };
    for control in controls {
        out.extend_from_slice(hold.bytes(control));
    }
    let frame_start = out.len();
    let payload_start = frame_start + bytes.len().saturating_sub(payload);
    out.extend_from_slice(&bytes);
    hold.discard_to(span.end);
    Some(ReplacementRange {
        payload_start,
        payload_end: payload_start + payload,
    })
}

/// The end for an error in the client-to-server direction (`upward`) or the
/// other one.
fn failed(side: Side, error: &io::Error, upward: bool) -> WsEnd {
    if is_cancelled(error) {
        return WsEnd::Cancelled;
    }
    // bn-23vf: a write the browser's sandbox gate refused (a census that
    // closed it at the write) is the gate's cut, not a side failing.
    if crate::browser::gate::take_refusal() {
        return WsEnd::SandboxGate;
    }
    let client_side = matches!((side, upward), (Side::From, true) | (Side::To, false));
    if client_side {
        WsEnd::ClientFailed(error.kind())
    } else {
        WsEnd::ServerFailed(error.kind())
    }
}

/// How one direction is read, and how it is compressed.
type Observing = (Observer, Option<deflate::Direction>);

/// The two directions' pumps; bn-2nel: holding for hooks when there are any.
fn pumps(
    observers: Option<(Observing, Observing)>,
    early: Early,
    hold: Option<u64>,
) -> (Pump, Pump) {
    let ((up_observer, up_how), (down_observer, down_how)) = observers
        .map_or(((None, None), (None, None)), |(up, down)| {
            ((Some(up.0), up.1), (Some(down.0), down.1))
        });
    (
        Pump::new(
            WsDirection::ClientToServer,
            early.to_server,
            up_observer,
            up_how,
            hold,
        ),
        Pump::new(
            WsDirection::ServerToClient,
            early.to_client,
            down_observer,
            down_how,
            hold,
        ),
    )
}

/// bn-2nel: a data frame without FIN opens a message the hold keeps whole.
const fn fragment(pump: &mut Pump, span: FrameSpan) {
    if let Some(hold) = &mut pump.hold
        && !span.control
        && !span.fin
    {
        hold.open = true;
    }
}

/// One whole data frame for an edit or injection. Server-bound frames use a
/// fresh mask; client-bound frames are unmasked (RFC 6455 section 5.3).
pub(crate) fn frame_bytes(
    direction: WsDirection,
    opcode: WsOpcode,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let opcode: u8 = match opcode {
        WsOpcode::Text => 1,
        WsOpcode::Binary => 2,
        _ => return None,
    };
    let masked = direction == WsDirection::ClientToServer;
    let mask_bit = if masked { 0x80 } else { 0 };
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    match (u8::try_from(payload.len()), u16::try_from(payload.len())) {
        (Ok(short), _) if short < 0x7e => out.push(mask_bit | short),
        (_, Ok(medium)) => {
            out.push(mask_bit | 0x7e);
            out.extend_from_slice(&medium.to_be_bytes());
        }
        _ => {
            out.push(mask_bit | 0x7f);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    if masked {
        let mut key = [0_u8; 4];
        if let Err(e) = getrandom::fill(&mut key) {
            tracing::warn!(error = %e, "no random mask key: the edited WebSocket message goes on unedited");
            return None;
        }
        out.extend_from_slice(&key);
        out.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
    } else {
        out.extend_from_slice(payload);
    }
    Some(out)
}

#[cfg(test)]
mod hold_tests {
    use super::*;

    /// The frame the relay writes for an edit parses back to the payload,
    /// masked toward the server and plain toward the client, at each
    /// length form.
    #[test]
    fn an_edited_frame_parses_back_to_its_payload() {
        for len in [0_usize, 5, 125, 126, 65_535, 65_536] {
            let payload: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i % 251).expect("small"))
                .collect();
            for direction in [WsDirection::ClientToServer, WsDirection::ServerToClient] {
                let bytes = frame_bytes(direction, WsOpcode::Binary, &payload).expect("frame");
                let mut observer = Observer::new(direction, u64::MAX, Reading::Plain).track();
                let mut found = Vec::new();
                observer.feed(&bytes, &mut found);
                let spans = observer.take_spans();
                assert_eq!(spans.len(), 1, "{len}");
                assert_eq!(spans[0].end, bytes.len() as u64);
                match found.as_slice() {
                    [Observed::Message(m)] => {
                        assert_eq!(m.opcode, WsOpcode::Binary);
                        assert_eq!(m.payload, payload, "{len} {direction:?}");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        assert!(frame_bytes(WsDirection::ClientToServer, WsOpcode::Ping, b"x").is_none());
    }

    /// bn-3flm1: a rule that comes while a read is still being inflated holds
    /// from the next message in that read. No injection may go in between.
    #[test]
    fn a_rule_that_comes_while_a_read_is_inflated_holds_from_the_next_message() {
        let mut zip = flate2::Compress::new(flate2::Compression::best(), false);
        let mut zeros = Vec::with_capacity(1 << 16);
        let long = vec![b' '; 4 * deflate::STEP];
        zip.compress_vec(&long, &mut zeros, flate2::FlushCompress::Sync)
            .expect("compress");
        zeros.truncate(zeros.len() - 4);
        let mut first =
            frame_bytes(WsDirection::ServerToClient, WsOpcode::Text, &zeros).expect("frame");
        first[0] |= 0x40;
        let next =
            frame_bytes(WsDirection::ServerToClient, WsOpcode::Text, b"next").expect("frame");
        let how = deflate::Direction {
            takeover: true,
            window_bits: 15,
        };
        let observer = Observer::new(WsDirection::ServerToClient, 1 << 20, Reading::Deflate(how));
        let read = [&first[..], &next, &next].concat();
        let mut pump = Pump::new(
            WsDirection::ServerToClient,
            read.clone(),
            Some(observer),
            Some(how),
            None,
        );
        let policy = |limit| HoldPolicy {
            limit,
            miss_check: None,
        };
        assert!(!pump.feed(policy(None)));
        assert!(pump.feeding(), "it takes more than one step");
        while pump.feeding() {
            assert!(!pump.feed(policy(Some(1 << 20))));
        }
        assert_eq!(pump.filled, first.len());
        assert_eq!(pump.rest, first.len()..read.len());
        assert_eq!(pump.found.len(), 1, "only the message under way");
        // As it is once that one is written and recorded.
        pump.found.clear();
        pump.written = pump.filled;
        pump.flush = false;
        assert!(!pump.injection_boundary());
        pump.rest = 0..0;
        assert!(pump.injection_boundary());
    }

    #[test]
    fn the_hold_releases_and_discards_by_stream_offset() {
        let mut hold = Hold {
            held: b"abcdef".to_vec(),
            from: 10,
            open: false,
            controls: Vec::new(),
            passing: false,
            limit: 100,
        };
        let span = FrameSpan {
            start: 11,
            end: 13,
            control: true,
            fin: true,
        };
        assert_eq!(hold.bytes(&span), b"bc");
        let mut out = Vec::new();
        hold.release_to(12, &mut out);
        assert_eq!(out, b"ab");
        hold.discard_to(14);
        assert_eq!(hold.held, b"ef");
        assert_eq!(hold.from, 14);
        // Released already: nothing, and no panic.
        hold.release_to(5, &mut out);
        assert_eq!(hold.bytes(&span), b"");
    }
}
