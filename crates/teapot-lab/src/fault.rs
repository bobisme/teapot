//! Scripted faults on any connection end, deterministic and in virtual time.
//!
//! asupersync's lab chaos does not reach `VirtualTcpStream` (spike 4), so
//! teapot builds the fault layer itself. [`Faulty`] wraps a stream and
//! implements the same traits (`AsyncRead`, `AsyncWrite`, `TcpStreamApi`). A
//! [`FaultPlan`] says what it does to each direction:
//!
//! - **short I/O**: at most n bytes per call, a list of limits, or limits drawn
//!   from a seeded generator ([`Split`]); one byte at a time is `Split::Every(1)`;
//! - **cuts**: no call straddles a chosen byte offset, so a head or a
//!   chunk-size line is cut exactly where the test wants;
//! - **stalls**: after byte k the direction pauses for a virtual duration
//!   (and a cancelled task still wakes: the stalled call fails `Interrupted`,
//!   as asupersync's own streams do); `pace` pauses after every call, which
//!   makes the pieces of a split write arrive as separate events;
//! - **reset**: after k bytes the end fails with the test's error kind and the
//!   *other* end fails `ConnectionReset`, discarding unread bytes, as an RST
//!   does (a plain drop gives the other end a clean EOF instead);
//! - **clean close**: after k bytes a read returns EOF, or a write side shuts
//!   down (the peer reads EOF; the end can still read: half-close);
//! - **write then drop**: [`DropMode::Reset`] turns the end's drop into an RST.
//!
//! The two ends of one connection share a [`Link`], which carries resets and
//! wakes a parked end. [`Faulty::new`] makes a private link;
//! [`crate::vnet::VirtualNet`] links both ends of each connection and attaches
//! plans per peer and per connection.
//!
//! [`crate::counting::Counted`] sits *above* the fault layer, so its counters
//! are the bytes that really crossed: "the origin received exactly the first
//! 17 bytes, then the reset" is an assertion on the origin end's counters.
//!
//! Plans are plain data. [`FaultPlan::random`] draws one from a seed (never the
//! clock or the OS), and [`std::fmt::Display`] prints it in full, so a failing
//! fuzz-style scenario is replayed by its seed and [`RandomSpec`].
//!
//! Owner: bn-23b.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Shutdown, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::net::tcp::TcpStreamApi;
use asupersync::time::{Sleep, sleep};
use asupersync::types::Time;

use crate::counting::virtual_now;
use crate::split::{Split, SplitMix64, SplitState};

/// How a direction ends early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// A clean close. On a read direction: end of stream. On a write
    /// direction: the write side shuts down, so the peer reads end of stream
    /// (without a TLS `close_notify`, if the bytes were TLS), and later writes
    /// fail `BrokenPipe`. The other direction keeps working (half-close).
    Close,
    /// A reset (an RST) with this error kind for this end; the other end
    /// fails `ConnectionReset` at once and loses the bytes it had not read.
    /// Both directions of this end fail from then on.
    Reset(io::ErrorKind),
    /// Like [`Ending::Reset`], but the other end can still read what was sent
    /// before the reset, and then fails `ConnectionReset`. Use it to assert
    /// "the origin received exactly the first 17 bytes, then the reset" when
    /// the fault is on the sending end.
    OrderedReset(io::ErrorKind),
}

impl Ending {
    /// The error kind of a reset ending.
    const fn reset_kind(self) -> Option<io::ErrorKind> {
        match self {
            Self::Reset(kind) | Self::OrderedReset(kind) => Some(kind),
            Self::Close => None,
        }
    }
}

/// A pause before the byte at `at` moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stall {
    /// The stream offset the pause comes before: bytes `0..at` pass first.
    pub at: u64,
    /// How long, in virtual time.
    pub duration: Duration,
}

/// What happens to one direction of one connection end.
///
/// Offsets count bytes of this direction at this end (what `Faulty` let
/// through), from 0.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirPlan {
    /// Per-call byte limits.
    pub split: Split,
    /// Offsets no single call may straddle.
    pub cuts: Vec<u64>,
    /// Pauses, applied in offset order.
    pub stalls: Vec<Stall>,
    /// A pause after every call that moved bytes.
    pub pace: Duration,
    /// How and after how many bytes the direction ends early.
    pub end: Option<(u64, Ending)>,
}

impl DirPlan {
    /// No faults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Short I/O by this schedule.
    #[must_use]
    pub fn split(mut self, split: Split) -> Self {
        self.split = split;
        self
    }

    /// One byte per call.
    #[must_use]
    pub fn one_byte_at_a_time(self) -> Self {
        self.split(Split::Every(1))
    }

    /// No call straddles `offset`: bytes before it move in earlier calls.
    #[must_use]
    pub fn cut_at(mut self, offset: u64) -> Self {
        self.cuts.push(offset);
        self.cuts.sort_unstable();
        self.cuts.dedup();
        self
    }

    /// Pause `duration` of virtual time once `offset` bytes have moved.
    #[must_use]
    pub fn stall_at(mut self, offset: u64, duration: Duration) -> Self {
        self.stalls.push(Stall {
            at: offset,
            duration,
        });
        self.stalls.sort_by_key(|s| s.at);
        self
    }

    /// Pause after every call that moved bytes.
    #[must_use]
    pub const fn pace(mut self, pause: Duration) -> Self {
        self.pace = pause;
        self
    }

    /// Reset after `offset` bytes, failing this end with `ConnectionReset`.
    /// `reset_after(0)` fails the very next operation.
    #[must_use]
    pub const fn reset_after(self, offset: u64) -> Self {
        self.reset_after_with(offset, io::ErrorKind::ConnectionReset)
    }

    /// Reset after `offset` bytes, failing this end with `kind`.
    #[must_use]
    pub const fn reset_after_with(mut self, offset: u64, kind: io::ErrorKind) -> Self {
        self.end = Some((offset, Ending::Reset(kind)));
        self
    }

    /// [`Ending::OrderedReset`] after `offset` bytes, failing this end with
    /// `ConnectionReset`.
    #[must_use]
    pub const fn ordered_reset_after(mut self, offset: u64) -> Self {
        self.end = Some((offset, Ending::OrderedReset(io::ErrorKind::ConnectionReset)));
        self
    }

    /// Clean close after `offset` bytes (see [`Ending::Close`]).
    #[must_use]
    pub const fn close_after(mut self, offset: u64) -> Self {
        self.end = Some((offset, Ending::Close));
        self
    }

    /// True when this plan can lose bytes (a reset or a close ends it).
    #[must_use]
    pub const fn ends_early(&self) -> bool {
        self.end.is_some()
    }
}

impl fmt::Display for DirPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "split={}", self.split)?;
        if !self.cuts.is_empty() {
            write!(f, " cuts={:?}", self.cuts)?;
        }
        for s in &self.stalls {
            write!(f, " stall(at={}, {:?})", s.at, s.duration)?;
        }
        if !self.pace.is_zero() {
            write!(f, " pace={:?}", self.pace)?;
        }
        match self.end {
            Some((at, Ending::Close)) => write!(f, " close_after={at}"),
            Some((at, Ending::Reset(kind))) => write!(f, " reset_after={at} ({kind})"),
            Some((at, Ending::OrderedReset(kind))) => {
                write!(f, " ordered_reset_after={at} ({kind})")
            }
            None => Ok(()),
        }
    }
}

/// What dropping the end does to the other end.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DropMode {
    /// A clean close: the other end reads end of stream.
    #[default]
    Clean,
    /// A reset: the other end fails `ConnectionReset` and loses unread bytes.
    /// With a write that completed first, this is "write then drop".
    Reset,
}

/// The faults for one connection end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultPlan {
    /// Bytes this end reads.
    pub read: DirPlan,
    /// Bytes this end writes.
    pub write: DirPlan,
    /// What dropping this end does.
    pub on_drop: DropMode,
}

impl FaultPlan {
    /// No faults: a pass-through.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// One byte per call in both directions.
    #[must_use]
    pub fn one_byte_at_a_time() -> Self {
        Self::new()
            .read(DirPlan::new().one_byte_at_a_time())
            .write(DirPlan::new().one_byte_at_a_time())
    }

    /// Sets the read direction.
    #[must_use]
    pub fn read(mut self, read: DirPlan) -> Self {
        self.read = read;
        self
    }

    /// Sets the write direction.
    #[must_use]
    pub fn write(mut self, write: DirPlan) -> Self {
        self.write = write;
        self
    }

    /// Sets what dropping the end does.
    #[must_use]
    pub const fn on_drop(mut self, mode: DropMode) -> Self {
        self.on_drop = mode;
        self
    }

    /// True when the plan changes nothing.
    #[must_use]
    pub fn is_passthrough(&self) -> bool {
        self == &Self::default()
    }

    /// True when no direction ends early and a drop is clean: such a plan
    /// changes timing and splitting, never content.
    #[must_use]
    pub const fn keeps_content(&self) -> bool {
        !self.read.ends_early()
            && !self.write.ends_early()
            && matches!(self.on_drop, DropMode::Clean)
    }

    /// A plan drawn from `seed` by `spec`. The same seed and spec always give
    /// the same plan; different seeds give different plans.
    #[must_use]
    pub fn random(seed: u64, spec: &RandomSpec) -> Self {
        let mut rng = SplitMix64::new(seed);
        let read = random_dir(&mut rng, spec);
        let write = random_dir(&mut rng, spec);
        let on_drop = if rng.chance(spec.terminal_percent / 2) {
            DropMode::Reset
        } else {
            DropMode::Clean
        };
        Self {
            read,
            write,
            on_drop,
        }
    }
}

impl fmt::Display for FaultPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "read[{}] write[{}]", self.read, self.write)?;
        if self.on_drop == DropMode::Reset {
            write!(f, " drop=reset")?;
        }
        Ok(())
    }
}

/// What [`FaultPlan::random`] may put in a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RandomSpec {
    /// Largest per-call limit of a seeded split (0: never split).
    pub max_chunk: usize,
    /// Offsets are drawn in `1..=span`.
    pub span: u64,
    /// At most this many cuts per direction.
    pub max_cuts: usize,
    /// At most this many stalls per direction.
    pub max_stalls: usize,
    /// Longest stall or pace, in virtual milliseconds.
    pub max_stall_ms: u64,
    /// Chance in 100, per direction, of a reset or clean close at a random
    /// offset; half of it is also the chance that a drop is a reset. 0 (the
    /// default) keeps content intact.
    pub terminal_percent: u64,
}

impl Default for RandomSpec {
    fn default() -> Self {
        Self {
            max_chunk: 16,
            span: 256,
            max_cuts: 3,
            max_stalls: 2,
            max_stall_ms: 50,
            terminal_percent: 0,
        }
    }
}

fn random_dir(rng: &mut SplitMix64, spec: &RandomSpec) -> DirPlan {
    let mut dir = DirPlan::new();
    if spec.max_chunk > 0 {
        dir.split = match rng.below(4) {
            0 => Split::Whole,
            1 => Split::Every(usize::try_from(rng.between(1, spec.max_chunk as u64)).unwrap_or(1)),
            _ => Split::seeded(rng.next_u64(), spec.max_chunk),
        };
    }
    for _ in 0..rng.below(spec.max_cuts as u64 + 1) {
        dir = dir.cut_at(rng.between(1, spec.span));
    }
    for _ in 0..rng.below(spec.max_stalls as u64 + 1) {
        let ms = rng.between(1, spec.max_stall_ms.max(1));
        dir = dir.stall_at(rng.between(0, spec.span), Duration::from_millis(ms));
    }
    if rng.chance(25) {
        dir.pace = Duration::from_millis(rng.between(1, spec.max_stall_ms.max(1)));
    }
    if rng.chance(spec.terminal_percent) {
        let at = rng.between(0, spec.span);
        dir.end = Some(if rng.chance(50) {
            (at, Ending::Close)
        } else {
            let kind = [
                io::ErrorKind::ConnectionReset,
                io::ErrorKind::ConnectionAborted,
                io::ErrorKind::BrokenPipe,
            ][usize::try_from(rng.below(3)).unwrap_or(0)];
            (at, Ending::Reset(kind))
        });
    }
    dir
}

// ---------------------------------------------------------------------------
// The link between the two ends of a connection.
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct LinkState {
    /// The error each side fails with once the connection is reset.
    resets: [Option<io::ErrorKind>; 2],
    /// Which side reset the connection, and whether the other side loses its
    /// unread bytes.
    origin: usize,
    discard: bool,
    /// The task parked on each side, woken by a reset.
    wakers: [Option<Waker>; 2],
}

/// What the two ends of one connection share: a reset on either end fails the
/// other (`ConnectionReset`) and wakes it if it is parked.
#[derive(Debug, Default)]
pub struct Link {
    state: Mutex<LinkState>,
}

impl Link {
    /// A fresh link.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    fn lock(&self) -> MutexGuard<'_, LinkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resets the connection from `side` (0 or 1): that side fails with
    /// `kind`, the other with `ConnectionReset`. The first reset wins.
    fn reset_from(&self, side: usize, kind: io::ErrorKind, discard: bool) {
        let wake: Vec<Waker> = {
            let mut s = self.lock();
            if s.resets.iter().any(Option::is_some) {
                return;
            }
            s.origin = side;
            s.discard = discard;
            s.resets[side] = Some(kind);
            s.resets[1 - side] = Some(io::ErrorKind::ConnectionReset);
            s.wakers.iter_mut().filter_map(Option::take).collect()
        };
        for waker in wake {
            waker.wake();
        }
    }

    fn reset_of(&self, side: usize) -> Option<io::ErrorKind> {
        self.lock().resets[side]
    }

    /// True when `side` may still read what was sent before the reset.
    fn drains(&self, side: usize) -> bool {
        let s = self.lock();
        !s.discard && s.origin != side
    }

    fn register(&self, side: usize, waker: &Waker) {
        let mut s = self.lock();
        if !s.wakers[side].as_ref().is_some_and(|w| w.will_wake(waker)) {
            s.wakers[side] = Some(waker.clone());
        }
    }
}

/// A test's control over one end after the connection exists: reset it now.
#[derive(Debug, Clone)]
pub struct FaultHandle {
    link: Arc<Link>,
    side: usize,
}

impl FaultHandle {
    pub(crate) const fn new(link: Arc<Link>, side: usize) -> Self {
        Self { link, side }
    }

    /// Resets the connection now from this end: this end fails with `kind` on
    /// its next operation, the other with `ConnectionReset`, and a parked
    /// task on either is woken.
    pub fn reset_now(&self, kind: io::ErrorKind) {
        self.link.reset_from(self.side, kind, true);
    }

    /// Like [`Self::reset_now`], but the other end can still read the bytes
    /// already sent before it fails.
    pub fn ordered_reset_now(&self, kind: io::ErrorKind) {
        self.link.reset_from(self.side, kind, false);
    }

    /// True once the connection has been reset by anyone.
    #[must_use]
    pub fn is_reset(&self) -> bool {
        self.link.reset_of(self.side).is_some()
    }
}

// ---------------------------------------------------------------------------
// The stream wrapper.
// ---------------------------------------------------------------------------

fn fault_error(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "injected fault")
}

fn cancelled() -> bool {
    Cx::current().is_some_and(|cx| cx.checkpoint().is_err())
}

/// One direction being played.
struct DirState {
    plan: DirPlan,
    pos: u64,
    split: SplitState,
    stalls: VecDeque<Stall>,
    sleep: Option<Pin<Box<Sleep>>>,
    pace_due: bool,
    /// The direction's clean end has happened.
    closed: bool,
}

impl DirState {
    fn new(plan: &DirPlan) -> Self {
        Self {
            split: SplitState::new(&plan.split),
            stalls: plan.stalls.iter().copied().collect(),
            plan: plan.clone(),
            pos: 0,
            sleep: None,
            pace_due: false,
            closed: false,
        }
    }

    /// Waits out any pause that is due. `Ready(Ok)` means go ahead.
    fn poll_pause(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(sleeping) = self.sleep.as_mut() {
                if sleeping.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
                // A cancelled task ends the pause early; it must not go on.
                if cancelled() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "cancelled",
                    )));
                }
            }
            let pause = if self.pace_due {
                self.pace_due = false;
                self.plan.pace
            } else if self.stalls.front().is_some_and(|s| s.at <= self.pos) {
                self.stalls
                    .pop_front()
                    .map_or(Duration::ZERO, |s| s.duration)
            } else {
                return Poll::Ready(Ok(()));
            };
            if !pause.is_zero() {
                let now = virtual_now().unwrap_or(Time::ZERO);
                self.sleep = Some(Box::pin(sleep(now, pause)));
            }
        }
    }

    /// The ending that is due now, if any.
    fn ending_due(&self) -> Option<Ending> {
        self.plan
            .end
            .filter(|(at, _)| self.pos >= *at)
            .map(|(_, e)| e)
    }

    /// How many bytes the next call may move, at most `want`.
    fn limit(&mut self, want: usize) -> usize {
        let mut limit = want.min(self.split.peek());
        let to_usize = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        let stop = self
            .plan
            .cuts
            .iter()
            .copied()
            .find(|c| *c > self.pos)
            .into_iter()
            .chain(self.stalls.front().map(|s| s.at).filter(|a| *a > self.pos))
            .chain(self.plan.end.map(|(a, _)| a).filter(|a| *a > self.pos))
            .min();
        if let Some(stop) = stop {
            limit = limit.min(to_usize(stop - self.pos));
        }
        limit.max(1)
    }

    /// A call moved `n` bytes.
    const fn moved(&mut self, n: usize) {
        self.pos += n as u64;
        self.split.commit();
        self.pace_due = !self.plan.pace.is_zero();
    }
}

/// A stream with a [`FaultPlan`] played over it. See the module docs.
pub struct Faulty<S> {
    inner: S,
    read: DirState,
    write: DirState,
    on_drop: DropMode,
    link: Arc<Link>,
    side: usize,
}

impl<S> fmt::Debug for Faulty<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Faulty")
            .field("read_pos", &self.read.pos)
            .field("write_pos", &self.write.pos)
            .field("side", &self.side)
            .finish_non_exhaustive()
    }
}

impl<S> Faulty<S> {
    /// Wraps `inner` with `plan` and a private link (a reset reaches the
    /// other end only through the stream itself: it reads end of stream).
    pub fn new(inner: S, plan: &FaultPlan) -> Self {
        Self::linked(inner, plan, Link::new(), 0)
    }

    /// Wraps `inner` as `side` (0 or 1) of the connection `link` joins.
    pub fn linked(inner: S, plan: &FaultPlan, link: Arc<Link>, side: usize) -> Self {
        Self {
            inner,
            read: DirState::new(&plan.read),
            write: DirState::new(&plan.write),
            on_drop: plan.on_drop,
            link,
            side: side.min(1),
        }
    }

    /// A control handle for this end.
    #[must_use]
    pub fn handle(&self) -> FaultHandle {
        FaultHandle::new(Arc::clone(&self.link), self.side)
    }

    /// The wrapped stream.
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Bytes this end has read and written so far through the fault layer.
    #[must_use]
    pub const fn positions(&self) -> (u64, u64) {
        (self.read.pos, self.write.pos)
    }
}

impl<S> Drop for Faulty<S> {
    fn drop(&mut self) {
        if self.on_drop == DropMode::Reset {
            self.link
                .reset_from(self.side, io::ErrorKind::ConnectionReset, true);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Faulty<S> {
    fn reset_error(&self) -> Option<io::Error> {
        self.link.reset_of(self.side).map(fault_error)
    }

    /// Resets the connection from this end: the other end fails, and the
    /// inner write side shuts down so an unlinked peer wakes up.
    fn trip(&mut self, ending: Ending, cx: &mut Context<'_>) {
        let (kind, discard) = match ending {
            Ending::Reset(kind) => (kind, true),
            Ending::OrderedReset(kind) => (kind, false),
            Ending::Close => return,
        };
        self.link.reset_from(self.side, kind, discard);
        let _ = Pin::new(&mut self.inner).poll_shutdown(cx);
    }

    /// Shuts the write side down for a clean early close.
    fn close_write(&mut self, cx: &mut Context<'_>) {
        self.write.closed = true;
        let _ = Pin::new(&mut self.inner).poll_shutdown(cx);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Faulty<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = this.link.reset_of(this.side) {
            if !this.link.drains(this.side) {
                return Poll::Ready(Err(fault_error(kind)));
            }
            // An ordered reset: what was sent before it can still be read.
            let before = buf.filled().len();
            return match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) if buf.filled().len() > before => {
                    this.read.pos += (buf.filled().len() - before) as u64;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Ready(Err(fault_error(kind))),
            };
        }
        if this.read.closed {
            return Poll::Ready(Ok(()));
        }
        match this.read.poll_pause(cx) {
            Poll::Pending => {
                this.link.register(this.side, cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match this.read.ending_due() {
            Some(Ending::Close) => {
                this.read.closed = true;
                return Poll::Ready(Ok(()));
            }
            Some(e) => {
                this.trip(e, cx);
                return Poll::Ready(Err(fault_error(
                    e.reset_kind().unwrap_or(io::ErrorKind::Other),
                )));
            }
            None => {}
        }
        let limit = this.read.limit(buf.remaining());
        let (polled, n) = {
            let mut window = ReadBuf::new(&mut buf.unfilled()[..limit]);
            let polled = Pin::new(&mut this.inner).poll_read(cx, &mut window);
            (polled, window.filled().len())
        };
        match polled {
            Poll::Ready(Ok(())) => {
                buf.advance(n);
                if n > 0 {
                    this.read.moved(n);
                    // The reset happens as soon as the bytes before it have
                    // passed, so the peer feels it even if this end never
                    // reads again.
                    if let Some(e) = this.read.ending_due() {
                        this.trip(e, cx);
                    }
                } else if let Some(e) = this.reset_error() {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                this.link.register(this.side, cx.waker());
                Poll::Pending
            }
            other @ Poll::Ready(Err(_)) => other,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Faulty<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.reset_error() {
            return Poll::Ready(Err(e));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected clean close",
            )));
        }
        match this.write.poll_pause(cx) {
            Poll::Pending => {
                this.link.register(this.side, cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match this.write.ending_due() {
            Some(Ending::Close) => {
                this.close_write(cx);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected clean close",
                )));
            }
            Some(e) => {
                this.trip(e, cx);
                return Poll::Ready(Err(fault_error(
                    e.reset_kind().unwrap_or(io::ErrorKind::Other),
                )));
            }
            None => {}
        }
        let limit = this.write.limit(buf.len());
        match Pin::new(&mut this.inner).poll_write(cx, &buf[..limit]) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.write.moved(n);
                    match this.write.ending_due() {
                        Some(Ending::Close) => this.close_write(cx),
                        Some(e) => this.trip(e, cx),
                        None => {}
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Pending => {
                this.link.register(this.side, cx.waker());
                Poll::Pending
            }
            other @ Poll::Ready(Err(_)) => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.reset_error() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.reset_error() {
            return Poll::Ready(Err(e));
        }
        if this.write.closed {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: TcpStreamApi> TcpStreamApi for Faulty<S> {
    fn connect<A: ToSocketAddrs + Send + 'static>(
        _addr: A,
    ) -> impl Future<Output = io::Result<Self>> + Send {
        std::future::ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a faulty lab stream comes from VirtualNet, not from connect",
        )))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
    }

    fn nodelay(&self) -> io::Result<bool> {
        self.inner.nodelay()
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.inner.set_ttl(ttl)
    }

    fn ttl(&self) -> io::Result<u32> {
        self.inner.ttl()
    }
}

#[cfg(test)]
mod tests;
