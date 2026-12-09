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
//! # Commit marks (bn-32s)
//!
//! The event bus publishes a flow's event only once the record behind it is
//! committed, so a client that sees "flow N" can read flow N. The queue
//! numbers every record it accepts (1, 2, 3, ...) and the writer publishes
//! the number of the last record it has committed. [`Sender::mark`] taken
//! right after a send covers that send (it may also cover a few records other
//! tasks queued meanwhile, which commit in the same or the next batch);
//! [`CommitMark::state`] says whether it is committed, still pending, or
//! never will be (the writer failed or finished first). A [`CommitWatch`]
//! added with [`Sender::watch_commits`] is called on the writer thread after
//! every commit, when the writer fails, and when it finishes. A record
//! rejected on its own inside a committed batch counts as committed: that is
//! a sender bug, logged and counted by the writer.
//!
//! Owner: bn-2m6. Commit marks added by bn-32s.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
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
    /// Control calls waiting to run between batches (bn-ndu: garbage
    /// collection; bn-2r0: an index batch). Jobs are FIFO, except job-row
    /// writes are served before ordinary jobs. Other kinds have one slot.
    control: VecDeque<QueuedControl>,
    next_control: u64,
    job_waiters: VecDeque<(u64, Waker)>,
    priority_waiters: VecDeque<(u64, Waker)>,
    /// Give queued capture a batch after an ordinary control trip.
    last_was_control: bool,
    priority_streak: usize,
    /// Number of the last item the writer has taken (items are numbered
    /// from 1 in acceptance order; bn-32s).
    taken: u64,
    /// bn-2ybe: the highest mark someone waits on ([`CommitMark::hurry`]).
    /// Once the writer has applied it, the open batch commits at once.
    hurried: u64,
}

#[derive(Debug)]
struct QueuedControl {
    id: u64,
    control: Control,
}

/// Counters the writer updates; read by [`crate::writer::WriterStats`].
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) full: AtomicU64,
    pub(crate) committed_records: AtomicU64,
    pub(crate) committed_batches: AtomicU64,
    pub(crate) rejected_records: AtomicU64,
    pub(crate) refused_late_records: AtomicU64,
    pub(crate) discarded_records: AtomicU64,
    pub(crate) busy_retries: AtomicU64,
    pub(crate) checkpoints: AtomicU64,
    pub(crate) wal_restarts: AtomicU64,
    pub(crate) wal_restart_busy: AtomicU64,
    pub(crate) wal_restart_expired: AtomicU64,
    pub(crate) wal_bytes: AtomicU64,
    pub(crate) wal_cap: AtomicU64,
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
    /// Items accepted so far; the number of the last one (bn-32s).
    accepted: AtomicU64,
    /// Number of the last item committed (bn-32s).
    committed_seq: AtomicU64,
    /// Called after a commit, a failure and the end (bn-32s).
    watchers: Mutex<Vec<Weak<dyn CommitWatch>>>,
}

/// Bound queued closures independently of capture records. Priority has its
/// own reservation so a full ordinary queue cannot delay job-row admission.
pub(crate) const MAX_CONTROL_JOBS: usize = 1024;
const MAX_PRIORITY_JOBS: usize = 32;

/// A snapshot of the queue for status.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Depth {
    pub(crate) records: usize,
    pub(crate) bytes: usize,
    pub(crate) oldest: Option<Duration>,
    pub(crate) control_jobs: usize,
    pub(crate) priority_jobs: usize,
    pub(crate) waiting_jobs: usize,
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
    /// bn-2ybe: inside a batch (a deadline), a hurried mark
    /// ([`CommitMark::hurry`]) is applied and not yet committed: the batch
    /// commits now instead of at its deadline. Reported before records, so
    /// a steady stream of records cannot hold the waiter to the window.
    Hurried,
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
                control: VecDeque::new(),
                next_control: 0,
                job_waiters: VecDeque::new(),
                priority_waiters: VecDeque::new(),
                last_was_control: false,
                priority_streak: 0,
                taken: 0,
                hurried: 0,
            }),
            work: Condvar::new(),
            max_records,
            max_bytes,
            counters: Counters::default(),
            last_rejection: Mutex::new(None),
            finished: AtomicBool::new(false),
            accepted: AtomicU64::new(0),
            committed_seq: AtomicU64::new(0),
            watchers: Mutex::new(Vec::new()),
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
        // Under the lock, so numbers follow queue order.
        self.accepted.fetch_add(1, Ordering::Release);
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
        state.last_was_control = false;
        if state.in_flight_since.is_none() {
            state.in_flight_since = state.items.front().map(|q| q.at);
        }
        for queued in state.items.drain(..n) {
            state.bytes = state.bytes.saturating_sub(queued.cost);
            out.push(queued);
        }
        state.taken = state.taken.saturating_add(n as u64);
        let waiters = std::mem::take(&mut state.room_waiters);
        drop(guard);
        for waker in waiters {
            waker.wake();
        }
        n
    }

    /// Blocks the writer until there are records, `deadline` passes, or stop
    /// is asked with the queue empty. Records still queued when stop is asked
    /// are reported as work, so they are drained. With a deadline (a batch is
    /// open), a hurried mark the writer has taken ends the wait first
    /// ([`Wait::Hurried`]): everything taken is applied when the writer
    /// waits, so committing now settles it.
    pub(crate) fn wait_for_work(&self, deadline: Option<Instant>) -> Wait {
        let mut state = lock(&self.state);
        loop {
            if deadline.is_none()
                && !state.control.is_empty()
                && (state.items.is_empty() || !state.last_was_control)
            {
                return Wait::Control;
            }
            if deadline.is_some()
                && state.hurried <= state.taken
                && state.hurried > self.committed_seq.load(Ordering::Acquire)
            {
                return Wait::Hurried;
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
    /// handed back) when the writer is not accepting records or a non-job
    /// control call of the same kind is still waiting.
    pub(crate) fn request(&self, control: Control) -> Result<(), Control> {
        self.request_identified(control).map(|_| ())
    }

    pub(crate) fn request_identified(&self, control: Control) -> Result<u64, Control> {
        let mut state = lock(&self.state);
        let kind = std::mem::discriminant(&control);
        let job_limit = match &control {
            Control::Job(_) => Some((MAX_CONTROL_JOBS, false)),
            Control::PriorityJob(_) => Some((MAX_PRIORITY_JOBS, true)),
            _ => None,
        };
        if !matches!(state.intake, Intake::Open)
            || (matches!(control, Control::Job(_)) && !state.job_waiters.is_empty())
            || (matches!(control, Control::PriorityJob(_)) && !state.priority_waiters.is_empty())
            || job_limit.is_some_and(|(limit, priority)| {
                state
                    .control
                    .iter()
                    .filter(|c| {
                        if priority {
                            matches!(c.control, Control::PriorityJob(_))
                        } else {
                            matches!(c.control, Control::Job(_))
                        }
                    })
                    .count()
                    >= limit
            })
            || (!matches!(control, Control::Job(_) | Control::PriorityJob(_))
                && state
                    .control
                    .iter()
                    .any(|c| std::mem::discriminant(&c.control) == kind))
        {
            return Err(control);
        }
        let priority = matches!(control, Control::PriorityJob(_));
        let id = state.next_control;
        let Some(next) = id.checked_add(1) else {
            return Err(control);
        };
        state.next_control = next;
        let queued = QueuedControl { id, control };
        if priority {
            let after_priority = state
                .control
                .iter()
                .take_while(|c| matches!(c.control, Control::PriorityJob(_)))
                .count();
            state.control.insert(after_priority, queued);
        } else {
            state.control.push_back(queued);
        }
        drop(state);
        self.work.notify_all();
        Ok(id)
    }

    /// FIFO admission within each class. `ticket` is retained
    /// across polls, and must be cancelled if the future is dropped.
    pub(crate) fn poll_job_admission(
        &self,
        ticket: &mut Option<u64>,
        job: &mut Option<Control>,
        waker: &Waker,
    ) -> Poll<Result<u64, Control>> {
        let mut state = lock(&self.state);
        if !matches!(state.intake, Intake::Open) {
            return Poll::Ready(Err(job.take().expect("job awaiting admission")));
        }
        let priority = matches!(job, Some(Control::PriorityJob(_)));
        let id = if let Some(id) = *ticket {
            id
        } else {
            let id = state.next_control;
            let Some(next) = id.checked_add(1) else {
                return Poll::Ready(Err(job.take().expect("job awaiting admission")));
            };
            state.next_control = next;
            if priority {
                &mut state.priority_waiters
            } else {
                &mut state.job_waiters
            }
            .push_back((id, waker.clone()));
            *ticket = Some(id);
            id
        };
        let waiters = if priority {
            &mut state.priority_waiters
        } else {
            &mut state.job_waiters
        };
        let position = waiters
            .iter()
            .position(|(waiting, _)| *waiting == id)
            .expect("admission ticket");
        waiters[position].1.clone_from(waker);
        let jobs = state
            .control
            .iter()
            .filter(|item| {
                if priority {
                    matches!(item.control, Control::PriorityJob(_))
                } else {
                    matches!(item.control, Control::Job(_))
                }
            })
            .count();
        let limit = if priority {
            MAX_PRIORITY_JOBS
        } else {
            MAX_CONTROL_JOBS
        };
        if position != 0 || jobs >= limit {
            return Poll::Pending;
        }
        if priority {
            &mut state.priority_waiters
        } else {
            &mut state.job_waiters
        }
        .pop_front();
        *ticket = None;
        let queued = QueuedControl {
            id,
            control: job.take().expect("job awaiting admission"),
        };
        if priority {
            let position = state
                .control
                .iter()
                .take_while(|q| matches!(q.control, Control::PriorityJob(_)))
                .count();
            state.control.insert(position, queued);
        } else {
            state.control.push_back(queued);
        }
        let waiters = if priority {
            &state.priority_waiters
        } else {
            &state.job_waiters
        };
        let next = (jobs + 1 < limit)
            .then(|| waiters.front().map(|(_, w)| w.clone()))
            .flatten();
        drop(state);
        self.work.notify_one();
        if let Some(waker) = next {
            waker.wake();
        }
        Poll::Ready(Ok(id))
    }

    pub(crate) fn cancel_job_waiter(&self, id: u64, priority: bool) {
        let wake = {
            let mut state = lock(&self.state);
            let waiters = if priority {
                &mut state.priority_waiters
            } else {
                &mut state.job_waiters
            };
            if let Some(position) = waiters.iter().position(|(waiting, _)| *waiting == id) {
                waiters.remove(position);
            }
            waiters.front().map(|(_, w)| w.clone())
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }

    /// Remove a still-queued call; an already-taken call continues.
    pub(crate) fn cancel_control(&self, id: u64) -> bool {
        let (removed, wake, priority_wake) = {
            let mut state = lock(&self.state);
            let removed = state
                .control
                .iter()
                .position(|item| item.id == id)
                .and_then(|index| state.control.remove(index));
            (
                removed,
                state.job_waiters.front().map(|(_, w)| w.clone()),
                state.priority_waiters.front().map(|(_, w)| w.clone()),
            )
        };
        let withdrawn = removed.is_some();
        drop(removed);
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Some(waker) = priority_wake {
            waker.wake();
        }
        withdrawn
    }

    /// The waiting control call, if any.
    pub(crate) fn take_control(&self) -> Option<Control> {
        let mut state = lock(&self.state);
        // Bound consecutive row trips when ordinary controls are waiting.
        let next = if state.priority_streak >= 4 {
            state
                .control
                .iter()
                .position(|c| !matches!(c.control, Control::PriorityJob(_)))
                .unwrap_or(0)
        } else {
            0
        };
        let control = state.control.remove(next);
        if let Some(queued) = &control {
            state.last_was_control = true;
            if matches!(queued.control, Control::PriorityJob(_)) {
                state.priority_streak = state.priority_streak.saturating_add(1);
            } else {
                state.priority_streak = 0;
            }
        }
        let wake = state.job_waiters.front().map(|(_, w)| w.clone());
        let priority_wake = state.priority_waiters.front().map(|(_, w)| w.clone());
        drop(state);
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Some(waker) = priority_wake {
            waker.wake();
        }
        control.map(|queued| queued.control)
    }

    /// bn-2ybe: someone waits for the records up to `seq` to commit; wakes
    /// the writer so an open batch commits as soon as they are applied.
    fn hurry(&self, seq: u64) {
        let mut state = lock(&self.state);
        if seq <= state.hurried {
            return;
        }
        state.hurried = seq;
        drop(state);
        self.work.notify_one();
    }

    /// The writer committed everything it had taken.
    pub(crate) fn committed(&self) {
        let taken = {
            let mut state = lock(&self.state);
            state.in_flight_since = None;
            state.taken
        };
        self.committed_seq.store(taken, Ordering::Release);
        self.notify_watchers();
    }

    /// Calls every live [`CommitWatch`], outside every queue lock.
    pub(crate) fn notify_watchers(&self) {
        let live: Vec<Arc<dyn CommitWatch>> = {
            let mut watchers = lock(&self.watchers);
            watchers.retain(|w| w.strong_count() > 0);
            watchers.iter().filter_map(Weak::upgrade).collect()
        };
        for watch in live {
            watch.commits_changed();
        }
    }

    pub(crate) fn notify_flow_changes(&self, flows: &[FlowId]) {
        if flows.is_empty() {
            return;
        }
        let live: Vec<Arc<dyn CommitWatch>> = {
            let mut watchers = lock(&self.watchers);
            watchers.retain(|w| w.strong_count() > 0);
            watchers.iter().filter_map(Weak::upgrade).collect()
        };
        for watch in live {
            watch.flows_changed(flows);
        }
    }

    pub(crate) fn notify_flow_reset(&self) {
        let live: Vec<Arc<dyn CommitWatch>> = {
            let mut watchers = lock(&self.watchers);
            watchers.retain(|w| w.strong_count() > 0);
            watchers.iter().filter_map(Weak::upgrade).collect()
        };
        for watch in live {
            watch.reset_required();
        }
    }

    /// Refuses new records and wakes everyone. Already queued records stay
    /// to be drained. No effect once failed.
    pub(crate) fn stop(&self) {
        let mut state = lock(&self.state);
        if matches!(state.intake, Intake::Open) {
            state.intake = Intake::Stopping;
        }
        let mut waiters = std::mem::take(&mut state.room_waiters);
        waiters.extend(state.job_waiters.iter().map(|(_, w)| w.clone()));
        waiters.extend(state.priority_waiters.iter().map(|(_, w)| w.clone()));
        // Dropping a control call tells its caller the writer is gone.
        let control = std::mem::take(&mut state.control);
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
        let mut waiters = std::mem::take(&mut state.room_waiters);
        waiters.extend(state.job_waiters.iter().map(|(_, w)| w.clone()));
        waiters.extend(state.priority_waiters.iter().map(|(_, w)| w.clone()));
        let control = std::mem::take(&mut state.control);
        drop(state);
        drop(control);
        self.counters
            .discarded_records
            .fetch_add(discarded as u64, Ordering::Relaxed);
        self.work.notify_all();
        for waker in waiters {
            waker.wake();
        }
        self.notify_watchers();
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
            control_jobs: state.control.len(),
            priority_jobs: state
                .control
                .iter()
                .filter(|q| matches!(q.control, Control::PriorityJob(_)))
                .count(),
            waiting_jobs: state.job_waiters.len(),
        }
    }

    pub(crate) fn last_flow(&self) -> u64 {
        lock(&self.state).next_flow.saturating_sub(1)
    }
}

/// bn-23vf: the most records, the flow's start included, one
/// [`Sender::try_start_flow_with`] group may hold: a gate cut's flow (start,
/// request, up to five tags, end).
pub const MAX_START_GROUP: usize = 8;

/// Why [`Sender::try_start_flow_with`] queued nothing.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StartWithError {
    /// No room now; retry when woken.
    #[error("the store writer's queue is full")]
    Full,
    /// The group could never fit the queue's bounds, even without what its
    /// caller can spare.
    #[error("the records are too large for the store writer's queue")]
    TooLarge,
    /// The writer is stopping or stopped.
    #[error("the store writer is stopped")]
    Stopped,
    /// The writer failed and capture has stopped.
    #[error("capture failed: {0}")]
    Failed(Arc<WriteError>),
}

/// The sending side of the writer's queue. Cheap to clone; one per
/// connection task is fine.
#[derive(Debug, Clone)]
pub struct Sender {
    pub(crate) shared: Arc<Shared>,
}

impl Sender {
    /// A mark covering every record this queue has accepted so far: taken
    /// right after a send, it covers that send (module docs, "Commit
    /// marks"). Lock-free.
    #[must_use]
    pub fn mark(&self) -> CommitMark {
        CommitMark {
            shared: Arc::clone(&self.shared),
            seq: self.shared.accepted.load(Ordering::Acquire),
        }
    }

    /// Calls `watch` after every commit of this writer, when it fails and
    /// when it finishes, on the writer thread. Held weakly; adding the same
    /// watch twice adds it once.
    pub fn watch_commits(&self, watch: &Arc<dyn CommitWatch>) {
        let mut watchers = lock(&self.shared.watchers);
        watchers.retain(|w| w.strong_count() > 0);
        let new = Arc::downgrade(watch);
        if !watchers.iter().any(|w| Weak::ptr_eq(w, &new)) {
            watchers.push(new);
        }
    }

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

    /// Queues a batch of records in order if the whole batch fits. A failed
    /// attempt leaves the records and writer queue untouched so the caller
    /// can send each record normally with backpressure.
    #[must_use]
    pub fn try_send_batch(&self, records: &mut Vec<Record>) -> bool {
        let count = records.len();
        if count == 0 {
            return true;
        }
        let cost = records
            .iter()
            .map(Record::cost)
            .fold(0_usize, usize::saturating_add);
        let mut state = lock(&self.shared.state);
        let bytes = state.bytes.saturating_add(cost);
        if !matches!(state.intake, Intake::Open)
            || state.items.len().saturating_add(count) > self.shared.max_records
            || (bytes > self.shared.max_bytes && !(count == 1 && state.bytes == 0))
        {
            return false;
        }
        let first = state.items.is_empty();
        let at = Instant::now();
        state.items.extend(records.drain(..).map(|record| Queued {
            cost: record.cost(),
            item: Item::Record(record),
            at,
        }));
        state.bytes = bytes;
        self.shared
            .accepted
            .fetch_add(count as u64, Ordering::Release);
        drop(state);
        if first {
            self.shared.work.notify_one();
        }
        true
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

    /// bn-23vf: queues a new flow and the records `records(id, whole)`
    /// builds for its ID right after it, all or nothing, without blocking:
    /// a flow whose start and end are queued together is never left started
    /// alone. When they do not fit, nothing is queued and `waker` (if any)
    /// is woken when room frees.
    ///
    /// The bounds hold as for [`Sender::try_send_batch`]:
    ///
    /// - bytes: the group fits within `queue-bytes` with what is queued; it
    ///   is never let in over the bound, an empty queue included (only a
    ///   single record may be, [`Sender::try_send`]). A group that could
    ///   never fit is built again with `whole` false (its caller leaves out
    ///   what it can spare, a request head); if that could never fit
    ///   either, [`StartWithError::TooLarge`] at once.
    /// - records: the group fits within `queue-records` with what is
    ///   queued, or the queue is empty: a group of at most
    ///   [`MAX_START_GROUP`] records then goes in as one unit, as an
    ///   oversize record does, so a small `queue-records` never refuses it
    ///   for good. A larger group is [`StartWithError::TooLarge`].
    ///
    /// # Errors
    ///
    /// [`StartWithError`]; a refused group takes no ID.
    pub fn try_start_flow_with(
        &self,
        start: FlowStart,
        build: impl Fn(FlowId, bool) -> Vec<Record>,
        waker: Option<&Waker>,
    ) -> Result<FlowId, StartWithError> {
        let shared = &self.shared;
        let mut state = lock(&shared.state);
        match &state.intake {
            Intake::Open => {}
            Intake::Stopping => return Err(StartWithError::Stopped),
            Intake::Failed(err) => return Err(StartWithError::Failed(Arc::clone(err))),
        }
        let id = FlowId(state.next_flow);
        let start_cost = start.cost();
        let cost_of = |records: &[Record]| {
            records
                .iter()
                .map(Record::cost)
                .fold(start_cost, usize::saturating_add)
        };
        let mut records = build(id, true);
        let mut cost = cost_of(&records);
        if cost > shared.max_bytes {
            records = build(id, false);
            cost = cost_of(&records);
        }
        let count = records.len().saturating_add(1);
        if cost > shared.max_bytes || count > MAX_START_GROUP {
            return Err(StartWithError::TooLarge);
        }
        let fits = (state.items.is_empty()
            || state.items.len().saturating_add(count) <= shared.max_records)
            && state.bytes.saturating_add(cost) <= shared.max_bytes;
        if !fits {
            shared.counters.full.fetch_add(1, Ordering::Relaxed);
            if let Some(waker) = waker
                && !state.room_waiters.iter().any(|w| w.will_wake(waker))
            {
                state.room_waiters.push(waker.clone());
            }
            return Err(StartWithError::Full);
        }
        state.next_flow = state.next_flow.saturating_add(1);
        let at = Instant::now();
        state.items.push_back(Queued {
            item: Item::Start(id, Box::new(start)),
            cost: start_cost,
            at,
        });
        state.items.extend(records.into_iter().map(|record| Queued {
            cost: record.cost(),
            item: Item::Record(record),
            at,
        }));
        state.bytes = state.bytes.saturating_add(cost);
        shared.accepted.fetch_add(count as u64, Ordering::Release);
        let first = state.items.len() == count;
        drop(state);
        if first {
            shared.work.notify_one();
        }
        Ok(id)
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

/// Told when a writer's commits move (bn-32s). Called on the writer
/// thread: it must return quickly and must not block.
pub trait CommitWatch: std::marker::Send + Sync {
    /// A commit landed, or the writer failed or finished: check the marks.
    fn commits_changed(&self);
    /// Flow rows changed in a committed writer batch.
    fn flows_changed(&self, _flows: &[FlowId]) {}
    /// Flow state may have changed outside the running writer; reload it.
    fn reset_required(&self) {}
}

/// Where a [`CommitMark`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkState {
    /// Everything the mark covers is committed (readable by other
    /// connections).
    Committed,
    /// Not yet; a [`CommitWatch`] call follows when it is, or when it never
    /// will be.
    Pending,
    /// It never will be: the writer failed or finished first.
    Lost,
}

/// A point in one writer's queue ([`Sender::mark`]). Cheap to clone.
#[derive(Clone)]
pub struct CommitMark {
    shared: Arc<Shared>,
    seq: u64,
}

impl std::fmt::Debug for CommitMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitMark")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl CommitMark {
    /// Whether the records it covers are committed.
    #[must_use]
    pub fn state(&self) -> MarkState {
        let committed = || self.shared.committed_seq.load(Ordering::Acquire) >= self.seq;
        if committed() {
            return MarkState::Committed;
        }
        let over = matches!(self.shared.intake(), Intake::Failed(_))
            || self.shared.finished.load(Ordering::Acquire);
        // A commit may have landed between the two reads.
        match (over, committed()) {
            (_, true) => MarkState::Committed,
            (true, false) => MarkState::Lost,
            (false, false) => MarkState::Pending,
        }
    }
}

impl CommitMark {
    /// Whether waiting is over for a reader that needs what the mark covers
    /// to be in the database or gone for good: it is committed, or the
    /// writer thread has ended. A writer that failed ([`MarkState::Lost`])
    /// may still be committing the batch it was writing, and the thread ends
    /// only after that, so `Lost` alone is not enough. A [`CommitWatch`]
    /// call follows when this turns true (bn-hg6e).
    #[must_use]
    pub fn settled(&self) -> bool {
        match self.state() {
            MarkState::Committed => true,
            MarkState::Pending => false,
            MarkState::Lost => self.shared.finished.load(Ordering::Acquire),
        }
    }

    /// bn-2ybe: asks the writer to commit what this mark covers as soon as
    /// it is applied, instead of when the batch window (`batch-ms`) ends: a
    /// caller that waits for its own records calls it, so its wait is one
    /// commit, not a window. The window stays the upper bound; with nobody
    /// hurrying (proxy capture), batches are as before. A mark already
    /// committed (or with nothing to cover) asks nothing.
    pub fn hurry(&self) {
        if self.state() == MarkState::Pending {
            self.shared.hurry(self.seq);
        }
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
            http_version: None,
            h2_stream: None,
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: OffsetDateTime::UNIX_EPOCH,
            destination: None,
            connection: Box::default(),
        }
    }

    #[test]
    fn batch_admission_is_atomic_and_keeps_queue_order() {
        let cost = note(1, 16).cost();
        for tx in [sender(2, usize::MAX), sender(3, 2 * cost)] {
            let first = note(1, 16);
            let second = note(2, 16);
            let third = note(3, 16);
            tx.try_send(first.clone()).expect("one record fits");
            let mut batch = vec![second.clone(), third.clone()];
            assert!(!tx.try_send_batch(&mut batch), "only one would fit");
            assert_eq!(batch, [second.clone(), third.clone()]);
            assert_eq!(tx.mark().seq, 1);
            {
                let state = lock(&tx.shared.state);
                assert_eq!(state.items.len(), 1);
                assert_eq!(state.bytes, cost);
            }

            let mut queued = Vec::new();
            assert_eq!(tx.shared.take(1, &mut queued), 1);
            assert!(tx.try_send_batch(&mut batch));
            assert_eq!(batch, []);
            assert_eq!(tx.mark().seq, 3);
            assert_eq!(tx.shared.take(3, &mut queued), 2);
            for (queued, expected) in queued.iter().zip([first, second, third]) {
                assert!(matches!(&queued.item, Item::Record(record) if *record == expected));
                assert_eq!(queued.cost, cost);
            }
        }
    }

    /// bn-23vf: a flow started with its records goes in whole, after its
    /// ID is allocated, or not at all (no ID taken, the waker kept).
    #[test]
    fn a_start_with_its_records_is_admitted_whole_or_not_at_all() {
        let tx = sender(4, usize::MAX);
        tx.try_send(note(9, 4)).expect("one record fits");
        tx.try_send(note(9, 4)).expect("two records fit");
        let built = std::cell::Cell::new(None);
        let records = |flow: FlowId, _whole: bool| {
            built.set(Some(flow));
            vec![note(flow.0, 4), note(flow.0, 8)]
        };
        let next = FlowId(lock(&tx.shared.state).next_flow);
        let waker = Waker::noop();
        let refused = tx.try_start_flow_with(start(), records, Some(waker));
        assert!(matches!(refused, Err(StartWithError::Full)), "{refused:?}");
        assert_eq!(tx.mark().seq, 2);
        assert_eq!(lock(&tx.shared.state).room_waiters.len(), 1);
        let mut queued = Vec::new();
        assert_eq!(tx.shared.take(1, &mut queued), 1);
        let id = tx
            .try_start_flow_with(start(), records, None)
            .expect("the whole batch fits");
        assert_eq!(built.get(), Some(id));
        assert_eq!(id, next, "a refused start took no ID");
        assert_eq!(tx.mark().seq, 5);
        queued.clear();
        assert_eq!(tx.shared.take(4, &mut queued), 4);
        assert!(matches!(&queued[1].item, Item::Start(flow, _) if *flow == id));
        assert!(matches!(&queued[2].item, Item::Record(r) if *r == note(id.0, 4)));
        assert!(matches!(&queued[3].item, Item::Record(r) if *r == note(id.0, 8)));
    }

    /// bn-23vf (review cr-1btk0z): an empty queue takes a group of up to
    /// [`MAX_START_GROUP`] records as one unit whatever `queue-records`
    /// is, as a gate cut's flow must get in; a queue holding anything takes
    /// it only within the bound; a larger group is refused at once.
    #[test]
    fn an_empty_queue_takes_a_start_group_as_one_unit_at_any_record_bound() {
        let group = |n: usize| move |flow: FlowId, _: bool| vec![note(flow.0, 4); n - 1];
        for bound in 1..=MAX_START_GROUP {
            for size in 2..=MAX_START_GROUP {
                let tx = sender(bound, usize::MAX);
                tx.try_start_flow_with(start(), group(size), None)
                    .unwrap_or_else(|e| panic!("bound {bound}, group {size}: {e}"));
                assert_eq!(tx.mark().seq, size as u64, "bound {bound}, group {size}");
                let again = tx.try_start_flow_with(start(), group(size), None);
                assert!(
                    matches!(again, Err(StartWithError::Full)) == (bound < 2 * size),
                    "bound {bound}, group {size}: {again:?}"
                );
            }
        }
        let tx = sender(64, usize::MAX);
        let too_many = tx.try_start_flow_with(start(), group(MAX_START_GROUP + 1), None);
        assert!(
            matches!(too_many, Err(StartWithError::TooLarge)),
            "{too_many:?}"
        );
        assert_eq!(tx.mark().seq, 0);
    }

    /// bn-23vf (review cr-1btk0z): a group is never let over `queue-bytes`,
    /// an empty queue included. One that could never fit is built without
    /// what its caller can spare (a large request head) and admitted when
    /// that fits; refused at once when even that could never fit.
    #[test]
    fn a_start_group_never_passes_the_byte_bound_and_sheds_its_head_first() {
        let small = note(1, 16).cost();
        let bound = start().cost() + 3 * small;
        let head = |flow: FlowId, whole: bool| {
            let mut records = vec![note(flow.0, 16), note(flow.0, 16)];
            if whole {
                records.insert(0, note(flow.0, 4 * bound));
            }
            records
        };
        let tx = sender(64, bound);
        let id = tx
            .try_start_flow_with(start(), head, None)
            .expect("fits without the head");
        assert_eq!(tx.mark().seq, 3, "the start and the two small records");
        assert!(lock(&tx.shared.state).bytes <= bound);
        let mut queued = Vec::new();
        assert_eq!(tx.shared.take(3, &mut queued), 3);
        assert!(matches!(&queued[0].item, Item::Start(flow, _) if *flow == id));
        assert!(matches!(&queued[1].item, Item::Record(r) if *r == note(id.0, 16)));

        let huge = |flow: FlowId, _: bool| vec![note(flow.0, 4 * bound)];
        let refused = tx.try_start_flow_with(start(), huge, None);
        assert!(
            matches!(refused, Err(StartWithError::TooLarge)),
            "{refused:?}"
        );
        assert_eq!(tx.mark().seq, 3);
        assert_eq!(lock(&tx.shared.state).bytes, 0);

        // Room for the group only once the queue drains.
        tx.try_send(note(9, 16)).expect("one record");
        tx.try_send(note(9, 16)).expect("two records");
        let full = tx.try_start_flow_with(start(), head, None);
        assert!(matches!(full, Err(StartWithError::Full)), "{full:?}");
        assert!(lock(&tx.shared.state).bytes <= bound);
    }

    #[test]
    fn batch_admission_respects_full_queues_and_the_single_oversize_rule() {
        let tx = sender(1, 1);
        let first = note(1, 16);
        let second = note(2, 16);
        let mut batch = vec![first.clone(), second.clone()];
        assert!(!tx.try_send_batch(&mut batch));
        assert_eq!(batch, [first, second.clone()]);
        batch.truncate(1);
        assert!(tx.try_send_batch(&mut batch), "one oversize record fits");
        batch.push(second.clone());
        assert!(!tx.try_send_batch(&mut batch), "queue full");
        assert_eq!(batch, [second]);
        assert_eq!(tx.mark().seq, 1);
    }

    #[test]
    fn controls_are_bounded_and_capture_gets_a_batch() {
        let tx = sender(8, usize::MAX);
        let job = || crate::writer::WriterJob::no_flow_change(|_, _| {});
        for _ in 0..MAX_CONTROL_JOBS {
            tx.shared.request(Control::Job(job())).expect("room");
        }
        assert!(tx.shared.request(Control::Job(job())).is_err());
        tx.try_send(note(1, 0)).expect("capture");
        assert_eq!(tx.shared.wait_for_work(None), Wait::Control);
        tx.shared.take_control().expect("first job");
        assert_eq!(tx.shared.wait_for_work(None), Wait::Work);
        tx.shared
            .request(Control::PriorityJob(job()))
            .expect("row reservation");
        assert_eq!(tx.shared.wait_for_work(None), Wait::Work);
        let mut batch = Vec::new();
        tx.shared.take(1, &mut batch);
        assert_eq!(tx.shared.wait_for_work(None), Wait::Control);
        assert!(matches!(
            tx.shared.take_control(),
            Some(Control::PriorityJob(_))
        ));
    }

    #[test]
    fn cancellation_removes_only_a_pending_control() {
        let tx = sender(8, usize::MAX);
        let job = || crate::writer::WriterJob::no_flow_change(|_, _| {});
        let first = tx
            .shared
            .request_identified(Control::Job(job()))
            .expect("first");
        let second = tx
            .shared
            .request_identified(Control::Job(job()))
            .expect("second");
        tx.shared.cancel_control(first);
        assert!(matches!(tx.shared.take_control(), Some(Control::Job(_))));
        tx.shared.cancel_control(second); // already taken
        assert!(tx.shared.take_control().is_none());
    }

    #[test]
    fn full_queue_admits_waiters_in_order_and_removes_cancelled_tickets() {
        #[derive(Default)]
        struct WakeCount(std::sync::atomic::AtomicUsize);
        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let tx = sender(8, usize::MAX);
        let job = || Control::Job(crate::writer::WriterJob::no_flow_change(|_, _| {}));
        for _ in 0..MAX_CONTROL_JOBS {
            tx.shared.request(job()).expect("room");
        }
        let mut first_ticket = None;
        let mut second_ticket = None;
        let mut first = Some(job());
        let mut second = Some(job());
        let count = Arc::new(WakeCount::default());
        let wake = Waker::from(Arc::clone(&count));
        assert!(
            tx.shared
                .poll_job_admission(&mut first_ticket, &mut first, &wake)
                .is_pending()
        );
        assert!(
            tx.shared
                .poll_job_admission(&mut second_ticket, &mut second, &wake)
                .is_pending()
        );
        tx.shared.take_control().expect("one slot");
        assert!(
            count.0.load(Ordering::Relaxed) > 0,
            "freeing a slot wakes the waiter"
        );
        assert!(
            tx.shared
                .poll_job_admission(&mut second_ticket, &mut second, &wake)
                .is_pending()
        );
        assert!(matches!(
            tx.shared
                .poll_job_admission(&mut first_ticket, &mut first, &wake),
            Poll::Ready(Ok(_))
        ));
        tx.shared
            .cancel_job_waiter(second_ticket.expect("still waiting"), false);
        assert!(lock(&tx.shared.state).job_waiters.is_empty());
    }

    #[test]
    fn a_priority_flood_cannot_starve_an_ordinary_call() {
        let tx = sender(8, usize::MAX);
        let job = || crate::writer::WriterJob::no_flow_change(|_, _| {});
        for _ in 0..8 {
            tx.shared
                .request(Control::PriorityJob(job()))
                .expect("priority");
        }
        tx.shared.request(Control::Job(job())).expect("ordinary");
        for _ in 0..4 {
            assert!(matches!(
                tx.shared.take_control(),
                Some(Control::PriorityJob(_))
            ));
        }
        assert!(matches!(tx.shared.take_control(), Some(Control::Job(_))));
    }

    #[test]
    fn priority_waiters_also_enter_in_fifo_order() {
        let tx = sender(8, usize::MAX);
        let job = || Control::PriorityJob(crate::writer::WriterJob::no_flow_change(|_, _| {}));
        for _ in 0..MAX_PRIORITY_JOBS {
            tx.shared.request(job()).expect("fill priority");
        }
        let mut first = Some(job());
        let mut second = Some(job());
        let mut first_ticket = None;
        let mut second_ticket = None;
        let wake = Waker::noop();
        assert!(
            tx.shared
                .poll_job_admission(&mut first_ticket, &mut first, wake)
                .is_pending()
        );
        assert!(
            tx.shared
                .poll_job_admission(&mut second_ticket, &mut second, wake)
                .is_pending()
        );
        tx.shared.take_control().expect("free slot");
        assert!(
            tx.shared
                .poll_job_admission(&mut second_ticket, &mut second, wake)
                .is_pending()
        );
        assert!(matches!(
            tx.shared
                .poll_job_admission(&mut first_ticket, &mut first, wake),
            Poll::Ready(Ok(_))
        ));
        tx.shared
            .cancel_job_waiter(second_ticket.expect("waiting"), true);
        assert!(lock(&tx.shared.state).priority_waiters.is_empty());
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

    #[derive(Default)]
    struct CountWatch(AtomicU64);

    impl CommitWatch for CountWatch {
        fn commits_changed(&self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// bn-hg6e: a failed writer may still be committing the batch it was
    /// writing, so a lost mark is settled only once the writer has finished.
    #[test]
    fn a_lost_mark_is_settled_only_when_the_writer_has_finished() {
        let tx = sender(10, usize::MAX);
        tx.try_send(note(1, 0)).expect("a");
        let mark = tx.mark();
        assert!(!mark.settled(), "pending");
        tx.shared.fail(Arc::new(WriteError::Panicked));
        assert_eq!(mark.state(), MarkState::Lost);
        assert!(!mark.settled(), "failed, the writer thread still runs");
        tx.shared.finished.store(true, Ordering::Release);
        assert!(mark.settled());
        let done = tx.mark();
        assert_eq!(done.state(), MarkState::Lost);
        assert!(done.settled());
    }

    /// bn-2ybe: a hurried mark ends an open batch's wait once the writer has
    /// taken it, and not before; a committed mark asks nothing; between
    /// batches (no deadline) it is never reported.
    #[test]
    fn a_hurried_mark_ends_the_batch_wait_once_taken_and_only_then() {
        let tx = sender(10, usize::MAX);
        // A hang guard: a hurried wait returns at once, a broken one at this.
        let far = || Some(Instant::now() + Duration::from_secs(20));
        tx.try_send(note(1, 0)).expect("a");
        let a = tx.mark();
        a.hurry();
        assert_eq!(
            tx.shared.wait_for_work(far()),
            Wait::Work,
            "queued, not taken: the records come first"
        );
        let mut out = Vec::new();
        tx.shared.take(10, &mut out);
        assert_eq!(tx.shared.wait_for_work(far()), Wait::Hurried);
        // Another sender's record queued meanwhile does not hold the commit.
        tx.try_send(note(1, 0)).expect("b");
        assert_eq!(tx.shared.wait_for_work(far()), Wait::Hurried);
        tx.shared.take(10, &mut out);
        tx.shared.committed();
        assert_eq!(a.state(), MarkState::Committed);
        // Committed: the next batch waits for its window again.
        let soon = Instant::now() + Duration::from_millis(5);
        assert_eq!(tx.shared.wait_for_work(Some(soon)), Wait::Timeout);
        a.hurry();
        assert_eq!(
            tx.shared
                .wait_for_work(Some(Instant::now() + Duration::from_millis(5))),
            Wait::Timeout,
            "hurrying a committed mark asks nothing"
        );
        // An unhurried record waits for the window (proxy capture).
        tx.try_send(note(1, 0)).expect("c");
        tx.shared.take(10, &mut out);
        assert_eq!(
            tx.shared
                .wait_for_work(Some(Instant::now() + Duration::from_millis(5))),
            Wait::Timeout
        );
    }

    #[test]
    fn marks_follow_commits_and_are_lost_on_failure() {
        let tx = sender(10, usize::MAX);
        let watch = Arc::new(CountWatch::default());
        let dyn_watch: Arc<dyn CommitWatch> = watch.clone();
        tx.watch_commits(&dyn_watch);
        tx.watch_commits(&dyn_watch);

        let empty = tx.mark();
        assert_eq!(empty.state(), MarkState::Committed, "nothing to wait for");
        tx.try_send(note(1, 0)).expect("a");
        let a = tx.mark();
        tx.try_send(note(1, 0)).expect("b");
        let b = tx.mark();
        assert_eq!(a.state(), MarkState::Pending);

        // The writer takes only the first, then commits it.
        let mut out = Vec::new();
        tx.shared.take(1, &mut out);
        assert_eq!(a.state(), MarkState::Pending, "taken is not committed");
        tx.shared.committed();
        assert_eq!(a.state(), MarkState::Committed);
        assert_eq!(b.state(), MarkState::Pending);
        assert_eq!(
            watch.0.load(Ordering::Relaxed),
            1,
            "added once, called once"
        );

        tx.shared.fail(Arc::new(WriteError::Panicked));
        assert_eq!(b.state(), MarkState::Lost);
        assert_eq!(a.state(), MarkState::Committed);
        assert_eq!(watch.0.load(Ordering::Relaxed), 2, "told of the failure");

        // A dropped watch is not called.
        drop(dyn_watch);
        drop(watch);
        tx.shared.committed();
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
