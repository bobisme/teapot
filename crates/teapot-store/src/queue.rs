//! The writer's input queue: bounded in records AND bytes, FIFO, with a
//! sending side that never blocks an async worker.
//!
//! # When the queue is full (plan 5.4)
//!
//! Capture to the store applies backpressure: a record that does not fit is
//! handed back ([`TrySendError::Full`]), and the connection task waits for
//! room before reading more from its peer. Nothing is dropped. The ways to
//! wait, none of which needs this crate to know the async runtime:
//!
//! - [`Sender::send`] and [`Sender::start_flow`] are `std` futures. They
//!   register the task's [`std::task::Waker`] under the queue lock when the
//!   queue is full, and the writer wakes every waiting task each time it takes
//!   records out. They work on asupersync's executor (or any other); dropping
//!   one before it completes drops its record, which is what cancelling a
//!   connection means.
//! - [`Sender::send_blocking`] and [`Sender::start_flow_blocking`] park a
//!   plain thread the same way (its waker unparks it). Never call them on an
//!   async worker.
//!
//! A record larger than the whole byte bound is admitted only into an empty
//! queue, so it is delayed, never refused for its size.
//!
//! Backpressure never becomes an indefinite block of the proxy: when the
//! writer stops or fails, every waiting sender is woken at once and gets its
//! record back with [`TrySendError::Stopped`] or [`TrySendError::Failed`], and
//! every later send is refused the same way without waiting. The engine then
//! relays without capture and shows the failure in status (the persistent
//! capture-failed state: `crate::budget`). A writer that is alive but cannot
//! commit (the database locked by someone else) fails after the configured
//! stall limit (`crate::writer`), which releases the senders the same way.
//!
//! # Stop travels on its own path
//!
//! Stopping is a flag beside the queue, not a message in it, so it is acted on
//! while the queue is full: [`crate::writer::Writer::stop`] refuses new
//! records and wakes the waiting senders at once, then the writer drains what
//! was already accepted and exits.
//!
//! Owner: bn-2m6.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::{Duration, Instant};

use teapot_core::flow::FlowId;

use crate::record::{FlowStart, Record};
use crate::writer::{Control, WriteError};

/// A send that was not accepted; the value comes back to the caller.
#[derive(Debug, thiserror::Error)]
pub enum TrySendError<T> {
    /// The queue is at its record or byte bound. Wait for room
    /// ([`Sender::send`]) and stop reading from the peer meanwhile.
    #[error("the store writer's queue is full")]
    Full(T),
    /// The writer is stopping or stopped; it accepts nothing more.
    #[error("the store writer is stopped")]
    Stopped(T),
    /// The writer failed and capture has stopped. Relay without capture.
    #[error("capture failed: {1}")]
    Failed(T, Arc<WriteError>),
}

impl<T> TrySendError<T> {
    /// The value that was not sent.
    pub fn into_inner(self) -> T {
        match self {
            Self::Full(value) | Self::Stopped(value) | Self::Failed(value, _) => value,
        }
    }

    /// True for [`TrySendError::Full`].
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }
}

/// A send that can no longer succeed (the writer stopped or failed); the
/// value comes back.
#[derive(Debug, thiserror::Error)]
pub enum SendError<T> {
    /// The writer is stopping or stopped.
    #[error("the store writer is stopped")]
    Stopped(T),
    /// The writer failed.
    #[error("capture failed: {1}")]
    Failed(T, Arc<WriteError>),
}

impl<T> SendError<T> {
    /// The value that was not sent.
    pub fn into_inner(self) -> T {
        match self {
            Self::Stopped(value) | Self::Failed(value, _) => value,
        }
    }
}

/// What the writer takes off the queue.
#[derive(Debug)]
pub(crate) enum Item {
    Start(FlowId, Box<FlowStart>),
    Record(Record),
}

#[derive(Debug)]
pub(crate) struct Queued {
    pub(crate) item: Item,
    pub(crate) cost: usize,
    pub(crate) at: Instant,
}

/// Whether the queue accepts records.
#[derive(Debug, Clone)]
pub(crate) enum Intake {
    Open,
    Stopping,
    Failed(Arc<WriteError>),
}

#[derive(Debug)]
struct State {
    items: VecDeque<Queued>,
    bytes: usize,
    next_flow: u64,
    intake: Intake,
    room_waiters: Vec<Waker>,
    /// Enqueue time of the oldest record taken by the writer and not yet
    /// committed.
    in_flight_since: Option<Instant>,
    /// A control call waiting to run between batches (bn-ndu: garbage
    /// collection). At most one.
    control: Option<Control>,
}

/// Counters the writer updates; read by [`crate::writer::WriterStats`].
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) full: AtomicU64,
    pub(crate) committed_records: AtomicU64,
    pub(crate) committed_batches: AtomicU64,
    pub(crate) rejected_records: AtomicU64,
    pub(crate) discarded_records: AtomicU64,
    pub(crate) busy_retries: AtomicU64,
    pub(crate) checkpoints: AtomicU64,
    pub(crate) last_commit_us: AtomicU64,
    pub(crate) max_commit_us: AtomicU64,
}

/// The queue shared by the senders and the writer thread.
#[derive(Debug)]
pub(crate) struct Shared {
    state: Mutex<State>,
    work: Condvar,
    pub(crate) max_records: usize,
    pub(crate) max_bytes: usize,
    pub(crate) counters: Counters,
    pub(crate) last_rejection: Mutex<Option<String>>,
    /// Set when the writer thread has finished (cleanly or not).
    pub(crate) finished: AtomicBool,
}

/// A snapshot of the queue for status.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Depth {
    pub(crate) records: usize,
    pub(crate) bytes: usize,
    pub(crate) oldest: Option<Duration>,
}

/// What [`Shared::wait_for_work`] saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    /// There are records.
    Work,
    /// The deadline passed with no records.
    Timeout,
    /// Stop was asked and the queue is empty.
    Stopped,
    /// A control call is waiting ([`Shared::take_control`]). Reported only
    /// between batches (no deadline), before records, so it waits for at
    /// most the batch being written.
    Control,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // No code panics while holding these locks; if one ever did, the state is
    // still consistent (every update is a single assignment), so go on.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub(crate) fn new(max_records: usize, max_bytes: usize, last_flow: u64) -> Self {
        Self {
            state: Mutex::new(State {
                items: VecDeque::with_capacity(max_records.min(4096)),
                bytes: 0,
                next_flow: last_flow.saturating_add(1),
                intake: Intake::Open,
                room_waiters: Vec::new(),
                in_flight_since: None,
                control: None,
            }),
            work: Condvar::new(),
            max_records,
            max_bytes,
            counters: Counters::default(),
            last_rejection: Mutex::new(None),
            finished: AtomicBool::new(false),
        }
    }

    /// Enqueues `value` if it fits. On full, registers `waker` (when given)
    /// under the same lock, so a wake cannot be missed.
    fn push<T>(
        &self,
        value: T,
        cost: usize,
        waker: Option<&Waker>,
        make: impl FnOnce(T, FlowId) -> Item,
    ) -> Result<FlowId, TrySendError<T>> {
        let mut state = lock(&self.state);
        match &state.intake {
            Intake::Open => {}
            Intake::Stopping => return Err(TrySendError::Stopped(value)),
            Intake::Failed(err) => return Err(TrySendError::Failed(value, Arc::clone(err))),
        }
        let fits = state.items.len() < self.max_records
            && (state.bytes == 0 || state.bytes.saturating_add(cost) <= self.max_bytes);
        if !fits {
            self.counters.full.fetch_add(1, Ordering::Relaxed);
            if let Some(waker) = waker
                && !state.room_waiters.iter().any(|w| w.will_wake(waker))
            {
                state.room_waiters.push(waker.clone());
            }
            return Err(TrySendError::Full(value));
        }
        let id = FlowId(state.next_flow);
        let item = make(value, id);
        if matches!(item, Item::Start(..)) {
            state.next_flow = state.next_flow.saturating_add(1);
        }
        state.items.push_back(Queued {
            item,
            cost,
            at: Instant::now(),
        });
        state.bytes = state.bytes.saturating_add(cost);
        let first = state.items.len() == 1;
        drop(state);
        if first {
            self.work.notify_one();
        }
        Ok(id)
    }

    /// Moves up to `max` records into `out` and wakes the senders waiting for
    /// room. Returns how many were moved.
    pub(crate) fn take(&self, max: usize, out: &mut Vec<Queued>) -> usize {
        let mut guard = lock(&self.state);
        let state = &mut *guard;
        let n = max.min(state.items.len());
        if n == 0 {
            return 0;
        }
        if state.in_flight_since.is_none() {
            state.in_flight_since = state.items.front().map(|q| q.at);
        }
        for queued in state.items.drain(..n) {
            state.bytes = state.bytes.saturating_sub(queued.cost);
            out.push(queued);
        }
        let waiters = std::mem::take(&mut state.room_waiters);
        drop(guard);
        for waker in waiters {
            waker.wake();
        }
        n
    }

    /// Blocks the writer until there are records, `deadline` passes, or stop
    /// is asked with the queue empty. Records still queued when stop is asked
    /// are reported as work, so they are drained.
    pub(crate) fn wait_for_work(&self, deadline: Option<Instant>) -> Wait {
        let mut state = lock(&self.state);
        loop {
            if deadline.is_none() && state.control.is_some() {
                return Wait::Control;
            }
            if !state.items.is_empty() {
                return Wait::Work;
            }
            if !matches!(state.intake, Intake::Open) {
                return Wait::Stopped;
            }
            match deadline {
                None => {
                    state = self
                        .work
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Wait::Timeout;
                    }
                    state = self
                        .work
                        .wait_timeout(state, deadline - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            }
        }
    }

    /// Leaves `control` for the writer to run between batches. Refused (and
    /// handed back) when the writer is not accepting records or another
    /// control call is still waiting.
    pub(crate) fn request(&self, control: Control) -> Result<(), Control> {
        let mut state = lock(&self.state);
        if !matches!(state.intake, Intake::Open) || state.control.is_some() {
            return Err(control);
        }
        state.control = Some(control);
        drop(state);
        self.work.notify_all();
        Ok(())
    }

    /// The waiting control call, if any.
    pub(crate) fn take_control(&self) -> Option<Control> {
        lock(&self.state).control.take()
    }

    /// The writer committed everything it had taken.
    pub(crate) fn committed(&self) {
        lock(&self.state).in_flight_since = None;
    }

    /// Refuses new records and wakes everyone. Already queued records stay
    /// to be drained. No effect once failed.
    pub(crate) fn stop(&self) {
        let mut state = lock(&self.state);
        if matches!(state.intake, Intake::Open) {
            state.intake = Intake::Stopping;
        }
        let waiters = std::mem::take(&mut state.room_waiters);
        // Dropping a control call tells its caller the writer is gone.
        let control = state.control.take();
        drop(state);
        drop(control);
        self.work.notify_all();
        for waker in waiters {
            waker.wake();
        }
    }

    /// The writer failed: refuse everything from now on, discard what is
    /// queued (counted), and wake everyone. Returns how many were discarded.
    pub(crate) fn fail(&self, err: Arc<WriteError>) -> usize {
        let mut state = lock(&self.state);
        state.intake = Intake::Failed(err);
        let discarded = state.items.len();
        state.items.clear();
        state.bytes = 0;
        state.in_flight_since = None;
        let waiters = std::mem::take(&mut state.room_waiters);
        let control = state.control.take();
        drop(state);
        drop(control);
        self.counters
            .discarded_records
            .fetch_add(discarded as u64, Ordering::Relaxed);
        self.work.notify_all();
        for waker in waiters {
            waker.wake();
        }
        discarded
    }

    pub(crate) fn intake(&self) -> Intake {
        lock(&self.state).intake.clone()
    }

    pub(crate) fn depth(&self) -> Depth {
        let state = lock(&self.state);
        let oldest = match (state.in_flight_since, state.items.front()) {
            (Some(a), Some(q)) => Some(a.min(q.at)),
            (a, q) => a.or_else(|| q.map(|q| q.at)),
        };
        Depth {
            records: state.items.len(),
            bytes: state.bytes,
            oldest: oldest.map(|at| at.elapsed()),
        }
    }

    pub(crate) fn last_flow(&self) -> u64 {
        lock(&self.state).next_flow.saturating_sub(1)
    }
}

/// The sending side of the writer's queue. Cheap to clone; one per
/// connection task is fine.
#[derive(Debug, Clone)]
pub struct Sender {
    pub(crate) shared: Arc<Shared>,
}

impl Sender {
    /// Queues `record` if it fits, without blocking.
    ///
    /// # Errors
    ///
    /// The record comes back with [`TrySendError::Full`] (wait and retry),
    /// [`TrySendError::Stopped`] or [`TrySendError::Failed`].
    pub fn try_send(&self, record: Record) -> Result<(), TrySendError<Record>> {
        let cost = record.cost();
        self.shared
            .push(record, cost, None, |r, _| Item::Record(r))
            .map(drop)
    }

    /// Queues a new flow if it fits, without blocking, and returns its ID.
    /// IDs are allocated in queue order (see `crate::record`, "Flow IDs").
    ///
    /// # Errors
    ///
    /// As [`Sender::try_send`]; a refused start takes no ID.
    pub fn try_start_flow(&self, start: FlowStart) -> Result<FlowId, TrySendError<FlowStart>> {
        let cost = start.cost();
        self.shared.push(start, cost, None, |start, id| {
            Item::Start(id, Box::new(start))
        })
    }

    /// Queues `record`, waiting for room when the queue is full. A `std`
    /// future: no runtime needed.
    pub const fn send(&self, record: Record) -> Send<'_, Record> {
        Send {
            sender: self,
            value: Some(record),
        }
    }

    /// Queues a new flow, waiting for room, and returns its ID.
    pub const fn start_flow(&self, start: FlowStart) -> Send<'_, FlowStart> {
        Send {
            sender: self,
            value: Some(start),
        }
    }

    /// Queues `record` from a plain thread, parking it while the queue is
    /// full. Never call this on an async worker.
    ///
    /// # Errors
    ///
    /// [`SendError`] when the writer stopped or failed.
    pub fn send_blocking(&self, record: Record) -> Result<(), SendError<Record>> {
        block_on(self.send(record)).map(drop)
    }

    /// Queues a new flow from a plain thread, parking it while the queue is
    /// full, and returns its ID.
    ///
    /// # Errors
    ///
    /// [`SendError`] when the writer stopped or failed.
    pub fn start_flow_blocking(&self, start: FlowStart) -> Result<FlowId, SendError<FlowStart>> {
        block_on(self.start_flow(start))
    }
}

/// Something the queue carries: a record, or a flow start (which gets an ID).
pub trait Sendable: Sized + Unpin {
    /// Byte cost against the bound.
    #[doc(hidden)]
    fn queue_cost(&self) -> usize;
    /// The queue item.
    #[doc(hidden)]
    fn into_item(self, id: FlowId) -> ItemToken;
}

/// Opaque queue item (keeps [`Sendable`] implementable only here).
#[doc(hidden)]
#[derive(Debug)]
pub struct ItemToken(Item);

impl Sendable for Record {
    fn queue_cost(&self) -> usize {
        self.cost()
    }
    fn into_item(self, _: FlowId) -> ItemToken {
        ItemToken(Item::Record(self))
    }
}

impl Sendable for FlowStart {
    fn queue_cost(&self) -> usize {
        self.cost()
    }
    fn into_item(self, id: FlowId) -> ItemToken {
        ItemToken(Item::Start(id, Box::new(self)))
    }
}

/// The future of [`Sender::send`] and [`Sender::start_flow`]. Resolves to the
/// flow ID for a start (and to the next unallocated ID, which means nothing,
/// for a record). Dropping it drops the value.
#[derive(Debug)]
#[must_use = "a send does nothing unless awaited"]
pub struct Send<'a, T> {
    sender: &'a Sender,
    value: Option<T>,
}

impl<T: Sendable> Future for Send<'_, T> {
    type Output = Result<FlowId, SendError<T>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(value) = self.value.take() else {
            // Polled after completion: a caller bug, but not worth a panic.
            return Poll::Pending;
        };
        let cost = value.queue_cost();
        match self
            .sender
            .shared
            .push(value, cost, Some(cx.waker()), |v, id| v.into_item(id).0)
        {
            Ok(id) => Poll::Ready(Ok(id)),
            Err(TrySendError::Full(value)) => {
                self.value = Some(value);
                Poll::Pending
            }
            Err(TrySendError::Stopped(value)) => Poll::Ready(Err(SendError::Stopped(value))),
            Err(TrySendError::Failed(value, err)) => {
                Poll::Ready(Err(SendError::Failed(value, err)))
            }
        }
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs a [`Send`] on the current thread, parking between polls.
fn block_on<T: Sendable>(mut future: Send<'_, T>) -> Result<FlowId, SendError<T>> {
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(out) = Pin::new(&mut future).poll(&mut cx) {
            return out;
        }
        // A spurious unpark only costs another poll.
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{FlowState, Origin, Provenance};
    use time::OffsetDateTime;

    use super::*;
    use crate::record::{Annotation, AnnotationChange, FlowEnd};

    fn sender(records: usize, bytes: usize) -> Sender {
        Sender {
            shared: Arc::new(Shared::new(records, bytes, 41)),
        }
    }

    fn note(flow: u64, len: usize) -> Record {
        Record::Annotate(Annotation {
            flow: FlowId(flow),
            change: AnnotationChange::Note(Some("x".repeat(len))),
        })
    }

    fn start() -> FlowStart {
        FlowStart {
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: OffsetDateTime::UNIX_EPOCH,
            destination: None,
            connection: Box::default(),
        }
    }

    #[test]
    fn bounded_in_records() {
        let tx = sender(3, usize::MAX);
        for _ in 0..3 {
            tx.try_send(note(1, 0)).expect("fits");
        }
        let err = tx.try_send(note(1, 0)).expect_err("full");
        assert!(err.is_full());
        assert_eq!(tx.shared.depth().records, 3);
    }

    #[test]
    fn bounded_in_bytes_and_big_records_go_into_an_empty_queue() {
        let small = note(1, 100).cost();
        let tx = sender(1000, small * 2);
        tx.try_send(note(1, 100)).expect("fits");
        tx.try_send(note(1, 100)).expect("fits");
        assert!(tx.try_send(note(1, 0)).expect_err("bytes").is_full());
        let mut out = Vec::new();
        assert_eq!(tx.shared.take(10, &mut out), 2);
        // Larger than the whole bound: only into an empty queue.
        tx.try_send(note(1, small * 10))
            .expect("empty queue takes it");
        assert!(tx.try_send(note(1, 0)).expect_err("full").is_full());
    }

    #[test]
    fn ids_follow_queue_order_and_a_refused_start_takes_none() {
        let tx = sender(2, usize::MAX);
        assert_eq!(tx.try_start_flow(start()).expect("a"), FlowId(42));
        tx.try_send(note(42, 0)).expect("record");
        assert!(tx.try_start_flow(start()).expect_err("full").is_full());
        let mut out = Vec::new();
        tx.shared.take(10, &mut out);
        assert_eq!(tx.try_start_flow(start()).expect("b"), FlowId(43));
        assert_eq!(tx.shared.last_flow(), 43);
    }

    #[test]
    fn a_waiting_sender_is_woken_by_room_and_by_stop() {
        let tx = sender(1, usize::MAX);
        tx.try_send(note(1, 0)).expect("fits");
        let waiter = {
            let tx = tx.clone();
            std::thread::spawn(move || tx.send_blocking(note(1, 1)))
        };
        std::thread::sleep(Duration::from_millis(20));
        let mut out = Vec::new();
        tx.shared.take(1, &mut out);
        waiter.join().expect("join").expect("sent after room");

        let waiter = {
            let tx = tx.clone();
            std::thread::spawn(move || tx.send_blocking(note(1, 2)))
        };
        std::thread::sleep(Duration::from_millis(20));
        tx.shared.stop();
        let err = waiter.join().expect("join").expect_err("stopped");
        assert!(matches!(err, SendError::Stopped(_)));
        assert!(matches!(
            tx.try_send(Record::FlowEnd(FlowEnd {
                flow: FlowId(1),
                state: FlowState::Complete,
                ended_at: OffsetDateTime::UNIX_EPOCH,
                error: None,
                tunnel: None,
            })),
            Err(TrySendError::Stopped(_))
        ));
    }
}
