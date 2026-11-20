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
//! Owner: bn-qap.

use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::flow::{
    Body, BodyRef, Delivery, TunnelSummary, WireBytes, WsDirection, WsMessage,
};

use super::WsLimits;
use super::frames::{Captured, Observed, Observer};
use super::handshake::{COMPRESSED_TAG, HANDSHAKE_TAG_PREFIX, RAW_UPGRADE_TAG, Switch};
use crate::capture::flow::{FlowCapture, Marks};
use crate::clock::SharedClock;
use crate::gate::{Lease, RevokeReason};
use crate::pipeline::capture::{CaptureEvent, FlowChange, RecordSink};
use crate::stream::is_cancelled;

/// Bytes moved per read.
const CHUNK: usize = 16 * 1024;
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
}

impl Pump {
    fn new(direction: WsDirection, early: Vec<u8>, observer: Option<Observer>) -> Self {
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
        };
        if let Some(observer) = &mut pump.observer {
            observer.feed(&pump.buf, &mut pump.found);
        }
        if pump.buf.len() < CHUNK {
            pump.buf.resize(CHUNK, 0);
        }
        pump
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
            if !self.found.is_empty() {
                // The caller records them before anything more is read; it
                // returns `Ready` itself, so no wake-up is needed here.
                return Poll::Pending;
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
    capture: WsCapture<'_, S>,
    lease: &Lease,
) -> WsReport
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    S: RecordSink + Marks + Clone,
{
    let mut rec = Recorder {
        cx,
        capture,
        seq: 0,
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
    let (up_observer, down_observer) = observers.map_or((None, None), |(a, b)| (Some(a), Some(b)));
    let mut up = Pump::new(WsDirection::ClientToServer, early.to_server, up_observer);
    let mut down = Pump::new(WsDirection::ServerToClient, early.to_client, down_observer);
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
            if !up.found.is_empty() || !down.found.is_empty() {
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
}

impl<S: RecordSink + Marks + Clone> Recorder<'_, S> {
    async fn record(&mut self, event: CaptureEvent) {
        let give_up = asupersync::time::sleep(self.cx.now(), self.capture.give_up);
        let _ = self.capture.recorder.record(event, give_up).await;
    }

    async fn tag(&mut self, tag: String) {
        self.record(CaptureEvent::Tag(tag)).await;
    }

    /// Records everything `pump` found, in order.
    async fn drain(&mut self, pump: &mut Pump) {
        let direction = pump.direction;
        for observed in std::mem::take(&mut pump.found) {
            match observed {
                Observed::Message(captured) => {
                    let message = self.message(direction, captured);
                    self.seq += 1;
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
                }
            }
        }
    }

    fn message(&self, direction: WsDirection, captured: Captured) -> WsMessage {
        WsMessage {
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
