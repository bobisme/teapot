//! The last-byte hold: a rendezvous that keeps every request of a race one
//! byte short until all of them are ready (plan 9.9, bn-ubh3).
//!
//! A race is [`ReplayClient::exchange`](super::ReplayClient) run N times at
//! once, with one [`Rendezvous`] between the runs. Each run holds a
//! [`HoldSlot`] and passes two points, in this order:
//!
//! 1. **connected**: the connection is open (the connector asked the gate
//!    about every address and name) and nothing is written yet. The run
//!    waits until all N have reached it, so a refusal on any connection
//!    (scope, address, name) aborts the race before any byte of any request
//!    is written.
//! 2. **staged**: everything but the held last byte is written (the last
//!    byte of the head, `send::stage_point`). The run waits
//!    until all N have reached it, watching its own connection meanwhile: a
//!    peer that closes, resets or answers before the release ends the whole
//!    race (a request whose connection died is reported as withheld, never
//!    as sent). Every exact clearance is revalidated after staging, and each
//!    slot carries its expiry deadline into the rendezvous. When the last run
//!    arrives, one locked decision checks every deadline against the shared
//!    clock before flipping to released. An expired member aborts the whole
//!    group; otherwise each run writes its last byte.
//!
//! The expiry check and release are one flip of one flag; the runs are polled together by one
//! task ([`crate::race`]), so every last byte is written in one poll, with
//! no other task between them. HTTP/2 uses the adjacent [`HeldFrames`]
//! seam: one connection carries N streams and releases every encoded
//! terminal frame through one write.
//!
//! Any end other than the release aborts it: a stop reaching a ticket, a
//! timeout ([`CONNECT_WAIT`], [`STAGE_WAIT`]), a failed connect, a dropped
//! slot. Once aborted no run writes its last byte, and every waiting run
//! returns at once. All waits run on the engine's clock.
//!
//! Owner: bn-ubh3 (M5, notes/m5-layout.md).

use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::BytesMut;
use asupersync::sync::Notify;
use asupersync::time::timeout;
use time::OffsetDateTime;

use crate::clock::SharedClock;
use crate::h2::raw::RawFrame;
use crate::stop::{Interruption, Ticket};
use crate::stream::{ConnStream, read_some};

/// How long a run waits for the other connections to open.
pub const CONNECT_WAIT: Duration = Duration::from_secs(30);

/// How long a staged run waits for the others to stage and for the release.
pub const STAGE_WAIT: Duration = Duration::from_secs(30);

/// Encoded terminal HTTP/2 frames retained behind the connection's sole
/// writer until every stream of a race is staged.
///
/// The owner appends frames in stream order. [`Self::bytes`] is the one
/// contiguous buffer handed to the supplied stream in one `write` call;
/// [`Self::end_streams`] is the result count reported to the operator. A
/// trailer block may add `CONTINUATION` frames, but exactly one `HEADERS` or
/// `DATA` frame per raced stream carries `END_STREAM`.
#[derive(Debug, Default)]
pub(crate) struct HeldFrames {
    frames: Vec<RawFrame>,
    bytes: usize,
    end_streams: usize,
}

impl HeldFrames {
    /// Retain one encoded frame. The frame has not reached the transport and
    /// must not be reported as sent yet.
    pub(crate) fn push(&mut self, frame: RawFrame) {
        self.bytes = self.bytes.saturating_add(frame.bytes().len());
        if matches!(frame.frame_type(), 0 | 1) && frame.flags() & 1 != 0 {
            self.end_streams = self.end_streams.saturating_add(1);
        }
        self.frames.push(frame);
    }

    /// Exact frames in their release order.
    pub(crate) fn frames(&self) -> &[RawFrame] {
        &self.frames
    }

    /// Number of terminal frames in the release.
    pub(crate) const fn end_streams(&self) -> usize {
        self.end_streams
    }

    /// Total encoded bytes retained for the release.
    pub(crate) const fn byte_len(&self) -> usize {
        self.bytes
    }

    /// Exact terminal-frame and completed-stream counts in a confirmed
    /// transport prefix. A trailer stream is complete only after every one
    /// of its HEADERS/CONTINUATION frames is in the prefix, even though the
    /// `END_STREAM` flag is carried by its first HEADERS frame.
    #[must_use]
    pub(crate) fn accepted_prefix(&self, written: usize) -> AcceptedPrefix {
        let mut offset = 0_usize;
        let mut terminal_frames = 0_usize;
        let mut complete_streams = 0_usize;
        let mut current_stream = None;
        let mut current_complete = true;

        for frame in &self.frames {
            let end = offset.saturating_add(frame.bytes().len());
            if current_stream != Some(frame.stream_id()) {
                if current_stream.is_some() && current_complete {
                    complete_streams = complete_streams.saturating_add(1);
                }
                current_stream = Some(frame.stream_id());
                current_complete = true;
            }
            let accepted = end <= written;
            current_complete &= accepted;
            if accepted && matches!(frame.frame_type(), 0 | 1) && frame.flags() & 1 != 0 {
                terminal_frames = terminal_frames.saturating_add(1);
            }
            offset = end;
        }
        if current_stream.is_some() && current_complete {
            complete_streams = complete_streams.saturating_add(1);
        }
        AcceptedPrefix {
            terminal_frames,
            complete_streams,
        }
    }

    /// Exact bytes for the single release write.
    pub(crate) fn bytes(&self) -> BytesMut {
        let mut out = BytesMut::with_capacity(self.bytes);
        for frame in &self.frames {
            out.extend_from_slice(frame.bytes());
        }
        out
    }
}

/// What a successful short transport write definitely accepted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AcceptedPrefix {
    pub(crate) terminal_frames: usize,
    pub(crate) complete_streams: usize,
}

#[cfg(test)]
mod held_frame_tests {
    use asupersync::bytes::Bytes;
    use asupersync::http::h2::Frame;
    use asupersync::http::h2::frame::{ContinuationFrame, DataFrame, HeadersFrame};

    use super::HeldFrames;
    use crate::h2::raw;

    #[test]
    fn trailer_stream_is_not_complete_until_its_continuation_tail_is_accepted() {
        let mut held = HeldFrames::default();
        held.push(
            raw::encode(&Frame::Data(DataFrame::new(1, Bytes::new(), true)))
                .expect("terminal DATA"),
        );
        let first_len = held.byte_len();
        held.push(
            raw::encode(&Frame::Headers(HeadersFrame::new(
                3,
                Bytes::from_static(b"head"),
                true,
                false,
            )))
            .expect("terminal HEADERS"),
        );
        let headers_len = held.byte_len();
        held.push(
            raw::encode(&Frame::Continuation(ContinuationFrame {
                stream_id: 3,
                header_block: Bytes::from_static(b"tail"),
                end_headers: true,
            }))
            .expect("CONTINUATION"),
        );

        assert_eq!(held.accepted_prefix(first_len).complete_streams, 1);
        let through_headers = held.accepted_prefix(headers_len);
        assert_eq!(through_headers.terminal_frames, 2);
        assert_eq!(through_headers.complete_streams, 1);
        let all = held.accepted_prefix(held.byte_len());
        assert_eq!(all.terminal_frames, 2);
        assert_eq!(all.complete_streams, 2);
    }
}

/// Where the rendezvous stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for every connection to open.
    Connecting,
    /// Every connection is open; waiting for every request to be staged.
    Staging,
    /// The last bytes may be written.
    Released,
    /// No last byte will be written.
    Aborted,
}

/// Why a run did not get through a point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A stop reached this run's ticket.
    Stopped(Box<Interruption>),
    /// The race was aborted (by this run or another): why, in words.
    Aborted(String),
}

#[derive(Debug)]
struct State {
    expected: usize,
    connected: usize,
    staged: usize,
    staged_deadlines: Vec<Option<OffsetDateTime>>,
    release_holds: usize,
    phase: Phase,
    reason: Option<String>,
    released_at: Option<Duration>,
    /// Counts every phase change, for a caller that polls the runs together
    /// and must poll again after one ([`Rendezvous::epoch`]).
    epoch: u64,
    /// How many times the task that polls the runs has polled them
    /// ([`Rendezvous::next_step`]).
    step: u64,
}

#[derive(Debug)]
struct Inner {
    state: Mutex<State>,
    notify: Notify,
    clock: SharedClock,
}

/// The rendezvous of one race (module docs). Clones share it.
#[derive(Debug, Clone)]
pub struct Rendezvous {
    inner: Arc<Inner>,
}

impl Rendezvous {
    /// A rendezvous for `expected` runs, timed on `clock`.
    #[must_use]
    pub fn new(expected: usize, clock: SharedClock) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    expected: expected.max(1),
                    connected: 0,
                    staged: 0,
                    staged_deadlines: Vec::with_capacity(expected.max(1)),
                    release_holds: 0,
                    phase: Phase::Connecting,
                    reason: None,
                    released_at: None,
                    epoch: 0,
                    step: 0,
                }),
                notify: Notify::new(),
                clock,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for one run.
    #[must_use]
    pub fn slot(&self) -> HoldSlot {
        HoldSlot {
            rendezvous: self.clone(),
            finished: AtomicBool::new(false),
        }
    }

    /// Where it stands.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.state().phase
    }

    /// Why it was aborted, once it was.
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        self.state().reason.clone()
    }

    /// The engine's monotonic time at the release, once released.
    #[must_use]
    pub fn released_at(&self) -> Option<Duration> {
        self.state().released_at
    }

    /// A number that changes with every phase change. A caller that polls
    /// all the runs in one task polls them again when it moved.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.state().epoch
    }

    /// The caller that polls every run in one task calls this once per
    /// poll of that task: a step. A request notes the step at which its
    /// last byte was written ([`Self::step`]); equal steps mean the last
    /// bytes were written in one poll, with no other task between them.
    pub fn next_step(&self) {
        self.state().step += 1;
    }

    /// The step the polling task is at ([`Self::next_step`]).
    #[must_use]
    pub fn step(&self) -> u64 {
        self.state().step
    }

    /// Number of members that have staged all but their held tail. This is a
    /// synchronization witness for deterministic real-wire tests only.
    #[doc(hidden)]
    #[must_use]
    pub fn staged_for_test(&self) -> usize {
        self.state().staged
    }

    /// Keep an otherwise-ready group at the atomic release decision. Dropping
    /// the guard performs the same expiry check and release used in production.
    #[doc(hidden)]
    #[must_use]
    pub fn hold_release_for_test(&self) -> ReleaseGuard {
        self.state().release_holds += 1;
        ReleaseGuard {
            rendezvous: self.clone(),
        }
    }

    /// Aborts the race: no last byte is written. The first reason wins; a
    /// released race stays released.
    pub fn abort(&self, reason: impl Into<String>) {
        {
            let mut state = self.state();
            if matches!(state.phase, Phase::Released | Phase::Aborted) {
                return;
            }
            state.phase = Phase::Aborted;
            state.reason = Some(reason.into());
            state.epoch += 1;
        }
        self.inner.notify.notify_waiters();
    }

    fn arrive(&self, point: Phase, expires_at: Option<OffsetDateTime>) {
        {
            let mut state = self.state();
            if state.phase != point {
                return;
            }
            match point {
                Phase::Connecting => {
                    state.connected += 1;
                    if state.connected >= state.expected {
                        state.phase = Phase::Staging;
                        state.epoch += 1;
                    }
                }
                Phase::Staging => {
                    state.staged += 1;
                    state.staged_deadlines.push(expires_at);
                    Self::release_if_ready(&self.inner, &mut state);
                }
                Phase::Released | Phase::Aborted => return,
            }
            drop(state);
        }
        self.inner.notify.notify_waiters();
    }

    fn release_if_ready(inner: &Inner, state: &mut State) {
        if state.phase != Phase::Staging
            || state.staged < state.expected
            || state.release_holds != 0
        {
            return;
        }
        let now = inner.clock.now_utc();
        if state
            .staged_deadlines
            .iter()
            .flatten()
            .any(|expires| *expires <= now)
        {
            state.phase = Phase::Aborted;
            state.reason = Some("a clearance expired before the race release".to_owned());
        } else {
            state.phase = Phase::Released;
            state.released_at = Some(inner.clock.monotonic());
        }
        state.epoch += 1;
    }
}

/// Test synchronization guard returned by [`Rendezvous::hold_release_for_test`].
#[doc(hidden)]
pub struct ReleaseGuard {
    rendezvous: Rendezvous,
}

impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        {
            let mut state = self.rendezvous.state();
            state.release_holds = state.release_holds.saturating_sub(1);
            Rendezvous::release_if_ready(&self.rendezvous.inner, &mut state);
            drop(state);
        }
        self.rendezvous.inner.notify.notify_waiters();
    }
}

/// One run's place in a [`Rendezvous`]. Dropping it before the run got
/// through the staged point aborts the race.
#[derive(Debug)]
pub struct HoldSlot {
    rendezvous: Rendezvous,
    finished: AtomicBool,
}

/// What woke a staged run.
enum Woke {
    Changed,
    /// Its own connection did something: closed, failed or answered.
    Connection(String),
}

impl HoldSlot {
    /// The rendezvous.
    #[must_use]
    pub const fn rendezvous(&self) -> &Rendezvous {
        &self.rendezvous
    }

    /// Resolves when the race is aborted, with the reason; never when it is
    /// released. A run that waits on its peer (a write the peer does not
    /// take) races this, so an abort does not wait for it.
    pub async fn aborted(&self) -> String {
        let rendezvous = &self.rendezvous;
        loop {
            let mut notified = pin!(rendezvous.inner.notify.notified());
            notified.as_mut().enable();
            match rendezvous.phase() {
                Phase::Aborted => {
                    return rendezvous
                        .reason()
                        .unwrap_or_else(|| "the race was aborted".to_owned());
                }
                Phase::Released => std::future::pending::<()>().await,
                Phase::Connecting | Phase::Staging => {}
            }
            notified.await;
        }
    }

    /// This run cannot go on (its connect failed, a stop cut it): the race
    /// is aborted with `reason`.
    pub fn fail(&self, reason: impl Into<String>) {
        self.finished.store(true, Ordering::Release);
        self.rendezvous.abort(reason);
    }

    /// The first point: this run's connection is open, nothing written.
    /// Waits for every other connection, at most [`CONNECT_WAIT`].
    ///
    /// # Errors
    ///
    /// [`Held`] when a stop reached `ticket` or the race was aborted; the
    /// race is aborted for everyone then.
    pub async fn connected<S: ConnStream>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        stream: &mut S,
    ) -> Result<(), Held> {
        self.rendezvous.arrive(Phase::Connecting, None);
        let out = self
            .wait(cx, ticket, Phase::Connecting, CONNECT_WAIT, stream)
            .await;
        if out.is_err() {
            self.finished.store(true, Ordering::Release);
        }
        out
    }

    /// The second point: all but the last byte is written. `expires_at` is
    /// the exact clearance deadline revalidated after staging. The final
    /// member checks every supplied deadline in the same locked decision
    /// that releases the group. Waits for every
    /// other request to be staged, at most [`STAGE_WAIT`], while reading
    /// `stream`: a byte or an end of stream from the server before the
    /// release aborts the race.
    ///
    /// # Errors
    ///
    /// [`Held`] when a stop reached `ticket` or the race was aborted; no
    /// last byte may be written.
    pub async fn staged<S: ConnStream>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        stream: &mut S,
        expires_at: Option<OffsetDateTime>,
    ) -> Result<(), Held> {
        self.rendezvous.arrive(Phase::Staging, expires_at);
        let out = self
            .wait(cx, ticket, Phase::Staging, STAGE_WAIT, stream)
            .await;
        // Past this point the race is decided for this run.
        self.finished.store(true, Ordering::Release);
        out
    }

    async fn wait<S: ConnStream>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        point: Phase,
        limit: Duration,
        watch: &mut S,
    ) -> Result<(), Held> {
        let rendezvous = &self.rendezvous;
        let looking = async {
            loop {
                let mut notified = pin!(rendezvous.inner.notify.notified());
                notified.as_mut().enable();
                match rendezvous.phase() {
                    Phase::Aborted => {
                        return Err(Held::Aborted(
                            rendezvous
                                .reason()
                                .unwrap_or_else(|| "the race was aborted".to_owned()),
                        ));
                    }
                    phase if phase != point => return Ok(()),
                    _ => {}
                }
                let mut byte = [0_u8; 1];
                let mut read = pin!(read_some(&mut *watch, &mut byte));
                let woke = poll_fn(|task| {
                    if notified.as_mut().poll(task).is_ready() {
                        return Poll::Ready(Woke::Changed);
                    }
                    match read.as_mut().poll(task) {
                        Poll::Ready(Ok(0)) => Poll::Ready(Woke::Connection(
                            "the server closed the connection before the release".to_owned(),
                        )),
                        Poll::Ready(Ok(_)) => Poll::Ready(Woke::Connection(
                            "the server answered before the release".to_owned(),
                        )),
                        Poll::Ready(Err(error)) => Poll::Ready(Woke::Connection(format!(
                            "the connection failed before the release: {error}"
                        ))),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await;
                if let Woke::Connection(reason) = woke {
                    rendezvous.abort(reason.clone());
                    return Err(Held::Aborted(reason));
                }
            }
        };
        match ticket.cut(cx, timeout(cx.now(), limit, looking)).await {
            Err(interruption) => {
                rendezvous.abort(format!("stopped ({})", interruption.reason));
                Err(Held::Stopped(Box::new(interruption)))
            }
            Ok(Err(_elapsed)) => {
                let reason = format!(
                    "the other requests of the race were not ready within {} s",
                    limit.as_secs()
                );
                rendezvous.abort(reason.clone());
                Err(Held::Aborted(reason))
            }
            Ok(Ok(result)) => result,
        }
    }
}

impl Drop for HoldSlot {
    fn drop(&mut self) {
        if !self.finished.load(Ordering::Acquire) {
            self.rendezvous
                .abort("a request of the race was dropped before the release");
        }
    }
}
