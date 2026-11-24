//! The byte relay after a `101`, with the frame observers reading a copy
//! (module docs of `super`).
//!
//! Both directions run in the calling task, in one future, as
//! `crate::tunnel::relay` does: nothing is spawned. Each direction reads a
//! chunk, hands a view of it to its observer (if the switch was a valid
//! WebSocket handshake and capture has not stopped), and writes the same
//! bytes on. When an observer completes messages, the relay records them
//! before it reads more from either side, so a slow store slows the relay
//! (the pipeline's rule) instead of growing memory: at most one chunk per
//! direction is read ahead of capture.
//!
//! The relay holds the upstream connection's gate lease (bn-2iq,
//! `gate::lease`): when the gate revokes it, the relay ends before another
//! byte moves, the flow is tagged with the reason, and the caller drops both
//! streams.
//!
//! M6: intercept and edit of messages go here, between the
//! observer and the write; M1 never changes a byte.
//!
//! # `websocket_message` hooks (bn-2nel)
//!
//! When a script has a `websocket_message` hook as the relay starts (and
//! the switch is a WebSocket without a negotiated extension), each
//! direction holds what it read instead of writing it on at once: bytes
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
//! held whole: its bytes are released as they come, its hooks do not run,
//! and the flow is tagged `script-ws-skipped`; so is a direction whose
//! parsing stopped at a protocol violation (it is relayed raw from there),
//! and a connection whose server named an extension (no hook runs on it).
//! The store keeps each message as it was received; edits and drops are
//! tagged on the flow.
//!
//! Owner: bn-qap; the hook hold: bn-2nel.

use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::flow::{
    Body, BodyRef, Completeness, Delivery, TunnelSummary, WireBytes, WsDirection, WsMessage,
    WsOpcode, WsProvenance,
};

use super::WsLimits;
use super::frames::{Captured, FrameSpan, Observed, Observer};
use super::handshake::{COMPRESSED_TAG, HANDSHAKE_TAG_PREFIX, RAW_UPGRADE_TAG, Switch};
use crate::capture::flow::{FlowCapture, Marks};
use crate::clock::SharedClock;
use crate::gate::{Lease, RevokeReason};
use crate::lua::events::{WS_SKIPPED_TAG, WsAction, WsHooks};
use crate::pipeline::capture::{CaptureEvent, FlowChange, RecordSink};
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
    /// bn-2nel: the flow's `websocket_message` hooks; `None` relays every
    /// byte as it comes.
    pub hooks: Option<WsHooks>,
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
    /// The most an open message may hold before it passes.
    limit: u64,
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
struct Pump {
    direction: WsDirection,
    buf: Vec<u8>,
    filled: usize,
    written: usize,
    flush: bool,
    eof: bool,
    done: bool,
    moved: u64,
    observer: Option<Observer>,
    found: Vec<Observed>,
    /// bn-2nel: holding for hooks; `None` relays as read.
    hold: Option<Hold>,
    /// bn-2nel: bytes released by the hold, to write next.
    out: Vec<u8>,
    out_at: usize,
    /// bn-2nel: frames completed and not yet looked at.
    spans: Vec<FrameSpan>,
}

impl Pump {
    fn new(
        direction: WsDirection,
        early: Vec<u8>,
        observer: Option<Observer>,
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
            filled: early.len(),
            flush: !early.is_empty(),
            buf: early,
            written: 0,
            eof: false,
            done: false,
            moved: 0,
            observer,
            found: Vec::new(),
            hold,
            out: Vec::new(),
            out_at: 0,
            spans: Vec::new(),
        };
        if let Some(observer) = &mut pump.observer {
            observer.feed(&pump.buf, &mut pump.found);
            pump.spans.extend(observer.take_spans());
        }
        if let Some(hold) = &mut pump.hold {
            hold.held.extend_from_slice(&pump.buf);
            pump.filled = 0;
            pump.flush = false;
        }
        if pump.buf.len() < CHUNK {
            pump.buf.resize(CHUNK, 0);
        }
        pump
    }

    /// bn-2nel: true when the recorder must look at this direction before it
    /// reads more: messages found, frames to place, or held bytes to let go.
    fn needs_drain(&self) -> bool {
        if !self.found.is_empty() {
            return true;
        }
        self.hold.as_ref().is_some_and(|h| {
            !self.spans.is_empty()
                || (!h.held.is_empty()
                    && (self.eof || h.passing || (h.open && h.held.len() as u64 > h.limit)))
        })
    }

    /// The stream ended or failed: an open message is captured as
    /// interrupted, and the observer is done.
    fn finish_observer(&mut self) {
        if let Some(mut observer) = self.observer.take() {
            observer.finish(&mut self.found);
        }
    }

    /// Moves what it can. `Ready(Ok)` when this direction has ended and the
    /// far side's write side is shut down. Reads nothing new while found
    /// messages wait for capture (the caller records them, then polls
    /// again).
    fn poll<R, W>(
        &mut self,
        task: &mut Context<'_>,
        from: &mut R,
        to: &mut W,
        progressed: &mut bool,
    ) -> Poll<Result<(), (Side, io::Error)>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            if self.done {
                return Poll::Ready(Ok(()));
            }
            // bn-2nel: what the hold released goes first.
            if self.out_at < self.out.len() {
                match Pin::new(&mut *to).poll_write(task, &self.out[self.out_at..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err((Side::To, io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.out_at += n;
                        self.moved += n as u64;
                        self.flush = true;
                        *progressed = true;
                        if self.out_at == self.out.len() {
                            self.out.clear();
                            self.out_at = 0;
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.written < self.filled {
                match Pin::new(&mut *to).poll_write(task, &self.buf[self.written..self.filled]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err((Side::To, io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.written += n;
                        self.moved += n as u64;
                        *progressed = true;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.flush {
                match Pin::new(&mut *to).poll_flush(task) {
                    Poll::Ready(Ok(())) => self.flush = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                    Poll::Pending => return Poll::Pending,
                }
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
            let mut rb = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *from).poll_read(task, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.eof = true;
                        self.finish_observer();
                    } else {
                        self.filled = n;
                        self.flush = true;
                        *progressed = true;
                        if let Some(observer) = &mut self.observer {
                            observer.feed(&self.buf[..n], &mut self.found);
                            self.spans.extend(observer.take_spans());
                        }
                        // bn-2nel: held, not written; the recorder releases it.
                        if let Some(hold) = &mut self.hold {
                            hold.held.extend_from_slice(&self.buf[..n]);
                            self.filled = 0;
                            self.flush = false;
                        }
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
    let hooks = capture.hooks.take();
    let mut rec = Recorder {
        cx,
        capture,
        seq: 0,
        hooks,
        tagged: std::collections::BTreeSet::new(),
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
            if extensions {
                rec.tag(COMPRESSED_TAG.to_owned()).await;
                // bn-a8jf: the frames cannot be read, so the hooks of this
                // relay never run (no hold, `pumps`): say so on the flow.
                if rec.hooks.is_some() {
                    rec.tag_once(WS_SKIPPED_TAG.to_owned()).await;
                }
            }
            Some((
                Observer::new(WsDirection::ClientToServer, limits.message_cap, extensions),
                Observer::new(WsDirection::ServerToClient, limits.message_cap, extensions),
            ))
        }
        Switch::OtherProtocol => {
            rec.tag(RAW_UPGRADE_TAG.to_owned()).await;
            None
        }
        Switch::Invalid(invalid) => {
            tracing::debug!(%invalid, "101 without a valid WebSocket handshake: relayed raw");
            rec.tag(RAW_UPGRADE_TAG.to_owned()).await;
            rec.tag(format!("{HANDSHAKE_TAG_PREFIX}{}", invalid.code()))
                .await;
            None
        }
    };
    let (mut up, mut down) = pumps(observers, early, switch, &limits, rec.hooks.is_some());
    let idle = limits.idle;
    let mut timer = pin!(asupersync::time::sleep(cx.now(), idle));
    let mut revoked = pin!(lease.revoked(cx));
    let end = loop {
        rec.drain(&mut up).await;
        rec.drain(&mut down).await;
        timer.set(asupersync::time::sleep(cx.now(), idle));
        let step = poll_fn(|task| {
            // First, so that nothing moves once the lease is revoked.
            if let Poll::Ready(r) = revoked.as_mut().poll(task) {
                return Poll::Ready(Some(WsEnd::Revoked(r.reason)));
            }
            let mut progressed = false;
            let up_state = up.poll(task, client, server, &mut progressed);
            if let Poll::Ready(Err((side, e))) = up_state {
                return Poll::Ready(Some(failed(side, &e, true)));
            }
            let down_state = down.poll(task, server, client, &mut progressed);
            if let Poll::Ready(Err((side, e))) = down_state {
                return Poll::Ready(Some(failed(side, &e, false)));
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
    // Whatever was open when the relay ended is captured as interrupted.
    up.finish_observer();
    down.finish_observer();
    if end != WsEnd::Cancelled {
        rec.drain(&mut up).await;
        rec.drain(&mut down).await;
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

/// Records found messages in order, numbering them.
struct Recorder<'a, S> {
    cx: &'a Cx,
    capture: WsCapture<'a, S>,
    seq: u64,
    /// bn-2nel: the flow's hooks, and the tags they already put on it.
    hooks: Option<WsHooks>,
    tagged: std::collections::BTreeSet<String>,
}

impl<S: RecordSink + Marks + Clone> Recorder<'_, S> {
    async fn record(&mut self, event: CaptureEvent) {
        let give_up = asupersync::time::sleep(self.cx.now(), self.capture.give_up);
        let _ = self.capture.recorder.record(event, give_up).await;
    }

    async fn tag(&mut self, tag: String) {
        self.record(CaptureEvent::Tag(tag)).await;
    }

    /// bn-2nel: a tag a hook asked for, once per flow.
    async fn tag_once(&mut self, tag: String) {
        if self.tagged.insert(tag.clone()) {
            self.tag(tag).await;
        }
    }

    /// Records everything `pump` found, in order; with a hold, runs the
    /// hooks of each whole data message and releases what goes on (module
    /// docs).
    async fn drain(&mut self, pump: &mut Pump) {
        let direction = pump.direction;
        let mut spans = std::mem::take(&mut pump.spans).into_iter();
        for observed in std::mem::take(&mut pump.found) {
            match observed {
                Observed::Message(captured) => {
                    // The frames up to the one that completed this message.
                    let completing = loop {
                        match spans.next() {
                            Some(span) if !span.control && !span.fin => fragment(pump, span),
                            other => break other,
                        }
                    };
                    let holdable = captured.completeness == Completeness::Complete
                        && !captured.compressed
                        && matches!(captured.opcode, WsOpcode::Text | WsOpcode::Binary);
                    let message = self.message(direction, captured);
                    self.seq += 1;
                    if let Some(span) = completing {
                        self.place(pump, span, &message, holdable).await;
                    }
                    self.record(CaptureEvent::WebSocket(Box::new(message)))
                        .await;
                }
                Observed::Stopped(violation) => {
                    tracing::debug!(?direction, %violation, "WebSocket capture stopped for one direction");
                    self.tag(format!(
                        "{STOPPED_TAG_PREFIX}{}:{}",
                        direction.as_str(),
                        violation.code()
                    ))
                    .await;
                    // bn-2nel: nothing more is parsed: relay raw from here.
                    if let Some(mut hold) = pump.hold.take() {
                        hold.release_all(&mut pump.out);
                        self.tag_once(WS_SKIPPED_TAG.to_owned()).await;
                    }
                }
            }
        }
        for span in spans {
            fragment(pump, span);
        }
        // bn-2nel: a message too long to hold, and the end of the stream,
        // let the held bytes go as they are.
        let mut skipped = false;
        if let Some(hold) = &mut pump.hold {
            if hold.open && !hold.passing && hold.held.len() as u64 > hold.limit {
                hold.passing = true;
                hold.controls.clear();
                skipped = true;
            }
            if hold.passing || pump.eof {
                hold.release_all(&mut pump.out);
            }
        }
        if skipped {
            self.tag_once(WS_SKIPPED_TAG.to_owned()).await;
        }
    }

    /// bn-2nel: what goes on for the message (or control frame) that `span`
    /// completed: held with an open message, released, or replaced by what
    /// its hooks decided.
    async fn place(
        &mut self,
        pump: &mut Pump,
        span: FrameSpan,
        message: &WsMessage,
        holdable: bool,
    ) {
        let Some(hold) = pump.hold.as_mut() else {
            return;
        };
        if span.control {
            // Inside an open message it waits for the message; else it goes.
            if hold.open && !hold.passing {
                hold.controls.push(span);
            } else if !hold.open {
                hold.release_to(span.end, &mut pump.out);
            }
            return;
        }
        let passing = std::mem::replace(&mut hold.passing, false);
        hold.open = false;
        let controls = std::mem::take(&mut hold.controls);
        let verdict = match &self.hooks {
            Some(hooks) if holdable && !passing => Some(hooks.message(self.cx, message).await),
            _ => None,
        };
        if !holdable && !passing {
            self.tag_once(WS_SKIPPED_TAG.to_owned()).await;
        }
        let (action, tags) =
            verdict.map_or((WsAction::Forward, Vec::new()), |v| (v.action, v.tags));
        let Some(hold) = pump.hold.as_mut() else {
            return;
        };
        match action {
            WsAction::Forward => hold.release_to(span.end, &mut pump.out),
            WsAction::Replace(payload) => match frame(message, &payload) {
                Some(bytes) => {
                    for c in &controls {
                        pump.out.extend_from_slice(hold.bytes(c));
                    }
                    pump.out.extend_from_slice(&bytes);
                    hold.discard_to(span.end);
                }
                None => hold.release_to(span.end, &mut pump.out),
            },
            WsAction::Drop => {
                for c in &controls {
                    pump.out.extend_from_slice(hold.bytes(c));
                }
                hold.discard_to(span.end);
            }
        }
        for tag in tags {
            self.tag_once(tag).await;
        }
    }

    fn message(&self, direction: WsDirection, captured: Captured) -> WsMessage {
        WsMessage {
            provenance: WsProvenance::Relayed,
            received_payload: None,
            seq: self.seq,
            direction,
            opcode: captured.opcode,
            payload: Body {
                captured_len: captured.payload.len() as u64,
                content: BodyRef::Bytes(WireBytes(captured.payload)),
                observed_len: Some(captured.observed_len),
                completeness: captured.completeness,
                delivery: Delivery::Streamed { from: 0 },
            },
            at: self.capture.clock.now_utc(),
        }
    }
}

/// The end for an error in the client-to-server direction (`upward`) or the
/// other one.
fn failed(side: Side, error: &io::Error, upward: bool) -> WsEnd {
    if is_cancelled(error) {
        return WsEnd::Cancelled;
    }
    let client_side = matches!((side, upward), (Side::From, true) | (Side::To, false));
    if client_side {
        WsEnd::ClientFailed(error.kind())
    } else {
        WsEnd::ServerFailed(error.kind())
    }
}

/// The two directions' pumps; bn-2nel: holding for hooks only on a plain
/// (uncompressed) WebSocket with hooks.
fn pumps(
    observers: Option<(Observer, Observer)>,
    early: Early,
    switch: Switch,
    limits: &WsLimits,
    hooks: bool,
) -> (Pump, Pump) {
    let (up_observer, down_observer) = observers.map_or((None, None), |(a, b)| (Some(a), Some(b)));
    let plain = matches!(switch, Switch::WebSocket { extensions: false });
    let hold = (plain && hooks).then(|| limits.message_cap.saturating_add(HOLD_SLACK));
    (
        Pump::new(
            WsDirection::ClientToServer,
            early.to_server,
            up_observer,
            hold,
        ),
        Pump::new(
            WsDirection::ServerToClient,
            early.to_client,
            down_observer,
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

/// bn-2nel: one whole frame carrying `payload` in `message`'s place: its
/// opcode, FIN, and toward the server masked with a fresh key (RFC 6455
/// section 5.3). `None` when no key could be drawn (the message then goes
/// on as it came).
fn frame(message: &WsMessage, payload: &[u8]) -> Option<Vec<u8>> {
    let opcode: u8 = match message.opcode {
        WsOpcode::Text => 1,
        WsOpcode::Binary => 2,
        _ => return None,
    };
    let masked = message.direction == WsDirection::ClientToServer;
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

    fn message(direction: WsDirection, opcode: WsOpcode) -> WsMessage {
        WsMessage {
            provenance: WsProvenance::Relayed,
            received_payload: None,
            seq: 0,
            direction,
            opcode,
            payload: Body {
                captured_len: 0,
                content: BodyRef::Bytes(WireBytes(Vec::new())),
                observed_len: Some(0),
                completeness: Completeness::Complete,
                delivery: Delivery::Streamed { from: 0 },
            },
            at: time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a time"),
        }
    }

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
                let bytes = frame(&message(direction, WsOpcode::Binary), &payload).expect("frame");
                let mut observer = Observer::new(direction, u64::MAX, false).track();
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
        assert!(frame(&message(WsDirection::ClientToServer, WsOpcode::Ping), b"x").is_none());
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
