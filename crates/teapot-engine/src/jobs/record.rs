//! A job's row.
//!
//! Through the store writer: start, counters as it runs, end
//! state and result; at engine start-up (under the engine lock) rows left
//! `running` become `interrupted` and the job counter is raised above the
//! largest stored id.
//!
//! # Writes never wait
//!
//! A job writes from async tasks, so [`JobRecords::write`] only queues.
//! The engine's [`WriterRecords`] has one thread (`teapot-jobs`) that
//! applies the queued writes in order on the store writer's own connection
//! (`CaptureHandle::run_on_writer`, between capture batches), so the one
//! writer stays the only writer and a job's start, counters and end land
//! in the order they were made. [`JobRecords::flush`] waits, bounded, for
//! what is queued: engine teardown calls it after it ended every job.
//! [`MemoryRecords`] keeps rows in memory with the same rules, for tests.
//!
//! bn-2mxs: the thread applies every write queued at the time (at most
//! [`OPS_PER_TRIP`]) in ONE trip to the store writer, in order, each write
//! on its own as before. A trip waits for the writer's one slot and for the
//! batch in front of it; with a trip per write, a burst of starts (a scan of
//! several hosts) waited one trip per row ahead of it, and on a 2-vCPU CI
//! runner a start row passed [`crate::jobs::START_ROW_WAIT`] in that queue.
//! Now a row waits for at most the trip being made and its own.
//!
//! # A row that must be readable: its acknowledgement
//!
//! [`JobRecords::write_acked`] queues like `write` and gives a [`RowAck`]
//! for that one row: the records thread settles it once the row is applied
//! or failed. It is awaited, never blocked on ([`RowAck::wait`]), so a
//! runtime thread is not held, and `Jobs` bounds the wait (bn-2tqj: a job
//! id is not handed out before its start row is readable, and a command
//! that waited for its job does not answer before the end row is).
//! [`MemoryRecords`] settles it at once, so virtual time never waits.
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::time::Duration;

// The store's re-export of SQLite's connection: this crate has no SQLite
// dependency of its own.
use teapot_store::annotate::Connection;
use teapot_store::budget::{CaptureHandle, CaptureState};
use teapot_store::jobs::{self as rows, JobCharge, JobCounters, JobEnd, NewJob};
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;

/// One write of a job row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordOp {
    /// The new row (`running`).
    Start(Box<NewJob>),
    /// The counters of a running job.
    Counters {
        /// The job.
        id: u64,
        /// Its counters now.
        counters: JobCounters,
    },
    /// One referenced job debit, durable before its request may dial.
    Charge {
        /// The job.
        id: u64,
        /// What Hallpass recorded.
        charge: JobCharge,
    },
    /// Advances the exclusive ordinal high-water before a debit starts.
    ChargeAttempt {
        /// The job.
        id: u64,
        /// The first ordinal not yet attempted.
        next: u64,
    },
    /// The end: state, reason, result, final counters. Written once.
    Finish {
        /// The job.
        id: u64,
        /// How it ended.
        end: Box<JobEnd>,
    },
}

/// Where job rows go (module docs).
pub trait JobRecords: Send + Sync + fmt::Debug {
    /// Whether a job may start: its row can be written now.
    ///
    /// # Errors
    ///
    /// Why not (capture is not running), with the fix in the words.
    fn ready(&self) -> Result<(), String>;

    /// Queues one write. Never blocks.
    fn write(&self, op: RecordOp);

    /// Queues one write like [`JobRecords::write`] and gives its
    /// acknowledgement: settled once that row is applied (or failed).
    /// Never blocks.
    fn write_acked(&self, op: RecordOp) -> RowAck;

    /// Waits at most `within` until every write queued before the call is
    /// applied (or failed). True when it was.
    fn flush(&self, within: Duration) -> bool;

    /// Writes that failed (logged as they happen).
    fn failures(&self) -> u64;
}

/// The acknowledgement of one row write ([`JobRecords::write_acked`]):
/// settled once, when the row was applied (`Ok`) or failed (`Err`, why).
/// Clones share it; any number of tasks may await it.
#[derive(Clone, Default)]
pub struct RowAck(Arc<Mutex<AckState>>);

#[derive(Default)]
struct AckState {
    result: Option<Result<(), String>>,
    wakers: Vec<Waker>,
}

impl fmt::Debug for RowAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RowAck").field(&self.result()).finish()
    }
}

impl RowAck {
    /// Not settled yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Settled with `result` already.
    #[must_use]
    pub fn settled(result: Result<(), String>) -> Self {
        let ack = Self::new();
        ack.settle(result);
        ack
    }

    fn state(&self) -> MutexGuard<'_, AckState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Settles it (the first settle wins) and wakes every waiter.
    pub fn settle(&self, result: Result<(), String>) {
        let wakers = {
            let mut state = self.state();
            if state.result.is_some() {
                return;
            }
            state.result = Some(result);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// How it settled, once it did.
    #[must_use]
    pub fn result(&self) -> Option<Result<(), String>> {
        self.state().result.clone()
    }

    /// Waits until it is settled. Cancel-safe; bound it with a timeout.
    ///
    /// # Errors
    ///
    /// Why the row was not written.
    pub async fn wait(&self) -> Result<(), String> {
        std::future::poll_fn(|cx| {
            let mut state = self.state();
            if let Some(result) = &state.result {
                return Poll::Ready(result.clone());
            }
            if !state.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                state.wakers.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

/// Most row writes the `teapot-jobs` thread applies in one trip to the
/// store writer (bn-2mxs, module docs).
pub const OPS_PER_TRIP: usize = 256;

enum Msg {
    Op(RecordOp, Option<RowAck>),
    Flush(SyncSender<()>),
}

/// The engine's job rows: through the store writer (module docs).
pub struct WriterRecords {
    tx: Mutex<Sender<Msg>>,
    capture: CaptureHandle,
    failures: Arc<AtomicU64>,
    trips: Arc<AtomicU64>,
}

impl fmt::Debug for WriterRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterRecords")
            .field("failures", &self.failures.load(Ordering::Relaxed))
            .field("trips", &self.trips.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WriterRecords {
    /// Starts the `teapot-jobs` thread over `capture`. It ends when this is
    /// dropped and its queue is empty.
    ///
    /// # Errors
    ///
    /// The thread could not be spawned.
    pub fn start(capture: CaptureHandle) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let failures = Arc::new(AtomicU64::new(0));
        let trips = Arc::new(AtomicU64::new(0));
        let thread_capture = capture.clone();
        let thread_failures = Arc::clone(&failures);
        let thread_trips = Arc::clone(&trips);
        std::thread::Builder::new()
            .name("teapot-jobs".to_owned())
            .spawn(move || apply_loop(&rx, &thread_capture, &thread_failures, &thread_trips))?;
        Ok(Self {
            tx: Mutex::new(tx),
            capture,
            failures,
            trips,
        })
    }

    /// Trips made to the store writer so far: one for each run of queued
    /// row writes, not one for each write (module docs).
    #[must_use]
    pub fn trips(&self) -> u64 {
        self.trips.load(Ordering::Relaxed)
    }

    fn send(&self, msg: Msg) -> bool {
        self.tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(msg)
            .is_ok()
    }
}

fn apply_loop(
    rx: &Receiver<Msg>,
    capture: &CaptureHandle,
    failures: &AtomicU64,
    trips: &AtomicU64,
) {
    let mut next = None;
    loop {
        let msg = match next.take() {
            Some(msg) => msg,
            None => match rx.recv() {
                Ok(msg) => msg,
                Err(_) => return,
            },
        };
        match msg {
            Msg::Flush(done) => {
                let _ = done.try_send(());
            }
            Msg::Op(op, ack) => {
                // bn-2mxs: every write queued behind this one goes in the
                // same trip, in order, up to a flush or OPS_PER_TRIP.
                let mut ops = vec![(op, ack)];
                while ops.len() < OPS_PER_TRIP {
                    match rx.try_recv() {
                        Ok(Msg::Op(op, ack)) => ops.push((op, ack)),
                        Ok(flush) => {
                            next = Some(flush);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                apply_trip(ops, capture, failures);
                trips.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Applies `ops` in order in one trip to the store writer, each on its own
/// (one failing does not stop the next), and settles their acknowledgements.
fn apply_trip(ops: Vec<(RecordOp, Option<RowAck>)>, capture: &CaptureHandle, failures: &AtomicU64) {
    let (ops, acks): (Vec<RecordOp>, Vec<Option<RowAck>>) = ops.into_iter().unzip();
    let whats: Vec<&'static str> = ops
        .iter()
        .map(|op| match op {
            RecordOp::Start(_) => "start",
            RecordOp::Counters { .. } => "counters",
            RecordOp::Charge { .. } => "charge",
            RecordOp::ChargeAttempt { .. } => "charge-attempt",
            RecordOp::Finish { .. } => "end",
        })
        .collect();
    let applied = capture.run_priority_on_writer(move |conn, _, _, _| {
        teapot_store::writer::WriterJobOutcome::no_flow_change(
            ops.iter()
                .map(|op| apply(conn, op).map_err(|e| e.to_string()))
                .collect::<Vec<_>>(),
        )
    });
    let results = match applied {
        Ok(results) => results,
        Err(e) => vec![Err(e.to_string()); whats.len()],
    };
    for ((what, result), ack) in whats.into_iter().zip(results).zip(acks) {
        if let Err(error) = &result {
            failures.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%error, what, "a job row was not written");
        }
        if let Some(ack) = ack {
            ack.settle(result);
        }
    }
}

/// Applies `op` on a write connection.
///
/// # Errors
///
/// The store's error.
pub fn apply(conn: &Connection, op: &RecordOp) -> Result<(), rows::JobsError> {
    match op {
        RecordOp::Start(job) => rows::insert(conn, job),
        RecordOp::Counters { id, counters } => rows::record_counters(conn, *id, counters).map(drop),
        RecordOp::Charge { id, charge } => rows::charge(conn, *id, charge),
        RecordOp::ChargeAttempt { id, next } => rows::charge_attempt(conn, *id, *next),
        RecordOp::Finish { id, end } => rows::finish(conn, *id, end).map(drop),
    }
}

impl JobRecords for WriterRecords {
    fn ready(&self) -> Result<(), String> {
        match self.capture.state() {
            CaptureState::Capturing => Ok(()),
            _ => Err(
                "capture is not running, so the job's row cannot be written; resume it with `teapot proxy capture resume`"
                    .to_owned(),
            ),
        }
    }

    fn write(&self, op: RecordOp) {
        if !self.send(Msg::Op(op, None)) {
            self.failures.fetch_add(1, Ordering::Relaxed);
            tracing::warn!("the job row thread has ended; a job row was not written");
        }
    }

    fn write_acked(&self, op: RecordOp) -> RowAck {
        let ack = RowAck::new();
        if !self.send(Msg::Op(op, Some(ack.clone()))) {
            self.failures.fetch_add(1, Ordering::Relaxed);
            tracing::warn!("the job row thread has ended; a job row was not written");
            ack.settle(Err("the job row thread has ended".to_owned()));
        }
        ack
    }

    fn flush(&self, within: Duration) -> bool {
        let (done, wait) = mpsc::sync_channel(1);
        self.send(Msg::Flush(done)) && wait.recv_timeout(within).is_ok()
    }

    fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// One row as [`MemoryRecords`] keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRow {
    /// The row as started.
    pub job: NewJob,
    /// The counters last written.
    pub counters: JobCounters,
    /// The end, once written.
    pub end: Option<JobEnd>,
    /// Dedicated debits, in write order.
    pub charges: Vec<JobCharge>,
    /// Exclusive high-water of debit ordinals attempted.
    pub charge_next: u64,
}

impl MemoryRow {
    /// The state as stored (`running` until the end is written).
    #[must_use]
    pub fn state(&self) -> rows::JobState {
        self.end
            .as_ref()
            .map_or(rows::JobState::Running, |e| e.state)
    }
}

/// Job rows in memory, with the store's rules (an end is written once, and
/// counters only while running): for lab tests and the next bones' tests.
#[derive(Debug, Default)]
pub struct MemoryRecords {
    rows: Mutex<BTreeMap<u64, MemoryRow>>,
    not_ready: Mutex<Option<String>>,
    failures: AtomicU64,
}

impl MemoryRecords {
    /// An empty store.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn rows(&self) -> MutexGuard<'_, BTreeMap<u64, MemoryRow>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The row of job `id`.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<MemoryRow> {
        self.rows().get(&id).cloned()
    }

    /// Every row, by id.
    #[must_use]
    pub fn all(&self) -> Vec<MemoryRow> {
        self.rows().values().cloned().collect()
    }

    /// Makes [`JobRecords::ready`] refuse with `why` (`None`: ready again).
    pub fn set_not_ready(&self, why: Option<&str>) {
        *self
            .not_ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = why.map(str::to_owned);
    }
}

impl JobRecords for MemoryRecords {
    fn ready(&self) -> Result<(), String> {
        self.not_ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .map_or(Ok(()), Err)
    }

    fn write(&self, op: RecordOp) {
        let _ = self.write_acked(op);
    }

    fn write_acked(&self, op: RecordOp) -> RowAck {
        let mut rows = self.rows();
        let ok = match op {
            RecordOp::Start(job) => {
                let id = job.id;
                rows.insert(
                    id,
                    MemoryRow {
                        job: *job,
                        counters: JobCounters::default(),
                        end: None,
                        charges: Vec::new(),
                        charge_next: 0,
                    },
                )
                .is_none()
            }
            RecordOp::Counters { id, counters } => match rows.get_mut(&id) {
                Some(row) if row.end.is_none() => {
                    row.counters = counters;
                    true
                }
                _ => false,
            },
            RecordOp::Charge { id, charge } => match rows.get_mut(&id) {
                Some(row) if row.job.reference.is_some() => {
                    row.charges.push(charge);
                    true
                }
                _ => false,
            },
            RecordOp::ChargeAttempt { id, next } => match rows.get_mut(&id) {
                Some(row) if row.job.reference.is_some() => {
                    row.charge_next = row.charge_next.max(next);
                    true
                }
                _ => false,
            },
            RecordOp::Finish { id, end } => match rows.get_mut(&id) {
                Some(row) if row.end.is_none() => {
                    row.counters = end.counters;
                    row.end = Some(*end);
                    true
                }
                _ => false,
            },
        };
        drop(rows);
        if ok {
            RowAck::settled(Ok(()))
        } else {
            self.failures.fetch_add(1, Ordering::Relaxed);
            RowAck::settled(Err(
                "the store's rules refused the job row (a second start or end)".to_owned(),
            ))
        }
    }

    fn flush(&self, _within: Duration) -> bool {
        true
    }

    fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// What the start-up step did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AtStart {
    /// Rows left `running` by an engine that died, now `interrupted`.
    pub interrupted: u64,
    /// The largest stored job id; new ids are above it.
    pub max_id: u64,
}

/// The engine's start-up step for jobs.
///
/// Under the engine lock, before any job can
/// start: rows left `running` become `interrupted` (on the store writer's
/// connection), and the one job counter (`crate::lua::next_job_id`) is
/// raised above the largest stored id. When the writer is not running
/// (capture failed at start) the rows stay for the next start, and the
/// largest id is read on a read-only connection.
#[must_use]
pub fn at_start(capture: &CaptureHandle, project: &ProjectDir, now: OffsetDateTime) -> AtStart {
    let done = match capture.run_on_writer(move |conn, _, _, _| {
        teapot_store::writer::WriterJobOutcome::no_flow_change(rows::interrupt_running(conn, now))
    }) {
        Ok(Ok(done)) => Some(AtStart {
            interrupted: done.rows,
            max_id: done.max_id,
        }),
        Ok(Err(error)) => {
            tracing::warn!(%error, "jobs left running were not marked interrupted");
            None
        }
        Err(error) => {
            tracing::warn!(%error, "jobs left running were not marked interrupted: the store writer is not running");
            None
        }
    };
    let report = done.unwrap_or_else(|| AtStart {
        interrupted: 0,
        max_id: teapot_store::open::open_read(project)
            .ok()
            .and_then(|conn| rows::max_id(&conn).ok())
            .unwrap_or(0),
    });
    if report.interrupted > 0 {
        tracing::warn!(
            jobs = report.interrupted,
            "jobs the last engine left running are marked interrupted"
        );
    }
    crate::lua::raise_job_ids_above(report.max_id);
    report
}
