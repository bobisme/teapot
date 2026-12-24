//! Disk budget over database, WAL, index, temporary files and blobs, and the
//! persistent capture-failed state (plan 5.4, 6.6).
//!
//! # What the plan decides
//!
//! "When it or the disk is exhausted, capture stops, the proxy keeps
//! relaying, and the failure stays visible in status until dealt with." So a
//! full budget never stops traffic: connection tasks that cannot hand a
//! record to the store relay without capture ([`crate::queue`]), and the
//! failure is a state the engine shows in `proxy status` until someone frees
//! space and resumes.
//!
//! # The supervisor
//!
//! [`CaptureSupervisor`] is what the engine holds instead of a bare
//! [`Writer`]. It owns the writer, gives out its senders
//! ([`CaptureHandle::sender`]), watches the disk, and holds the capture state:
//!
//! | State | Meaning | Left by |
//! |---|---|---|
//! | `capturing` | A writer is running and accepting records | the writer failing, or the budget reached: `capture-failed` |
//! | `capture-failed` | No capture. `reason` and `since` say why and from when; it stays until resumed | [`CaptureSupervisor::resume`]: `resuming` |
//! | `resuming` | The old writer is joined, recovery and a collection run, space is measured, a new writer starts | success: `capturing`; failure: back to `capture-failed`, same reason and time |
//! | `stopped` | The supervisor was shut down | nothing |
//!
//! Transitions go through one function ([`CaptureState::next`]) and an event
//! that does not apply is an error ([`BadTransition`]), never ignored. Every
//! entry into `capture-failed` is logged at error level, and every flow
//! started while capture is off is counted
//! ([`CaptureStatus::flows_not_captured`]): nothing drops capture silently.
//!
//! # The budget
//!
//! Two limits ([`crate::config::budget`]): the store may use at most
//! `max-store-mib` (the database, its WAL and shared-memory file, which hold
//! the full-text index too, and everything under `blobs/`, temporary files
//! included), and the store's filesystem must keep `min-free-mib` free. The
//! second is what stops capture before SQLite meets a full disk: the writer
//! never gets close to `SQLITE_FULL` while the minimum is larger than what
//! one batch writes.
//!
//! They are checked in two places:
//!
//! - **On a timer** (`check-ms`): the supervisor's monitor thread measures
//!   the store and the free space ([`Probes`]). Reaching a limit fails the
//!   writer at once ([`WriteError::Budget`]): senders waiting for room are
//!   released and later sends refused, idle or not. Reaching
//!   `warn-percent` of the store limit, or twice the free minimum, is a
//!   warning in status (and in the log, once) and asks for a collection.
//! - **Before every commit**: the writer asks the shared [`BudgetGuard`]
//!   whether the batch fits, with the batch's bytes. The guard holds the last
//!   measurement plus what was committed since, each byte counted twice (once
//!   in the WAL, once in the database it is checkpointed into), plus what the
//!   WAL file grew by as the writer sees it before each batch (bn-1rq: a
//!   commit writes several times its queue cost into the WAL, for the pages
//!   of every index it touches), so a burst of large bodies between two
//!   measurements is refused before it is written, not after. The refused batch is rolled back whole; the project stays
//!   consistent.
//!
//! A real `SQLITE_FULL` or `ENOSPC` (another program filled the disk faster
//! than the timer) still fails the writer as before ([`WriteError::DiskFull`]);
//! the supervisor sees it on its next tick or status read and moves to
//! `capture-failed` the same way.
//!
//! # Resume
//!
//! [`CaptureSupervisor::resume`] is the plan's "dealt with". From
//! `capture-failed` only, under the same engine lock:
//!
//! 1. join the failed writer (its queue is already discarded);
//! 2. run start-up recovery ([`recovery::recover`]): flows the failed writer
//!    left `live` become `interrupted`, temporary and orphan blob files go;
//!    a recovery that fails while the disk still measures over a limit is
//!    [`ResumeError::StillExhausted`] (its write had no room), not an I/O
//!    error;
//! 3. collect unreferenced blobs (through the backup gate);
//! 4. measure again; still over a limit is [`ResumeError::StillExhausted`]
//!    and the state goes back to `capture-failed`, unchanged;
//! 5. start a new writer whose flow IDs continue after the last one the old
//!    writer gave out, so no ID is ever handed out twice.
//!
//! Connection tasks holding a sender of the old writer keep getting
//! `Failed` and relay their flow to the end uncaptured; new flows take a
//! sender from [`CaptureHandle::sender`] and are captured again. Take a
//! sender per flow, not per engine.
//!
//! # Garbage collection
//!
//! Unreferenced blobs (a flow deleted, a body nobody refers to) are removed
//! by the writer thread between batches ([`Writer::request_gc`]), through the
//! shared [`GcGate`], so never while a backup copies files. The supervisor
//! asks for one when [`CaptureSupervisor::note_deletions`] says something was
//! deleted, when the budget warns, when the last run hit its row limit (there
//! is more), and at least every `gc-interval-secs`. One run deletes at most
//! `gc-rows` rows, which bounds how long a commit can wait behind it.
//!
//! # Time
//!
//! Nothing here reads the wall clock: `since` comes from the [`WallClock`]
//! the engine passes in (its `SharedClock`). Intervals use `Instant`.
//!
//! Owner: bn-ndu.

#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::backup::GcGate;
use crate::blob::{BlobConfig, BlobError, BlobStore, GcReport};
use crate::config::budget::{BadBudgetConfig, BudgetConfig};
use crate::lock::EngineLock;
use crate::open;
use crate::project::{ProjectDir, StoreLoss};
use crate::queue::Sender;
use crate::recovery::{self, RecoveryError, RecoveryReport};
use crate::writer::noise::NoiseSlot;
use crate::writer::{
    ControlGuard, ShutdownReport, StartError, Supervision, WriteError, Writer, WriterConfig,
    WriterState, WriterStats,
};

/// Each committed byte is counted this many times by the guard: once in the
/// WAL, once in the database it is checkpointed into.
pub const WRITE_AMPLIFICATION: u64 = 2;

/// How long [`CaptureSupervisor::collect_garbage_now`] waits for the writer.
const GC_WAIT: Duration = Duration::from_secs(30);
const JOB_SLOT_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
enum JobDeadline {
    Return,
    CompleteClaimed,
}

fn claimed_reply<R>(rx: &Receiver<R>, mut guard: ControlGuard) -> Result<R, GcError> {
    if guard.withdraw() {
        return Err(GcError::Timeout);
    }
    // A claimed writer job can still commit. A compound caller must know
    // the result before it can complete or compensate for the write.
    rx.recv().map_err(|_| GcError::WriterGone)
}

// Dropping an unrun writer job wakes its waiter, including on shutdown.
struct AsyncReply<R> {
    state: Arc<Mutex<AsyncReplyState<R>>>,
}

struct AsyncReplyState<R> {
    result: Option<Result<R, GcError>>,
    waker: Option<Waker>,
}

struct AsyncWaiter<R>(Arc<Mutex<AsyncReplyState<R>>>);

impl<R> Drop for AsyncWaiter<R> {
    fn drop(&mut self) {
        let waker = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waker
            .take();
        drop(waker);
    }
}

impl<R> AsyncReply<R> {
    fn send(&self, result: Result<R, GcError>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.result.is_none() {
            state.result = Some(result);
            if let Some(waker) = state.waker.take() {
                drop(state);
                waker.wake();
            }
        }
    }
}

impl<R> Drop for AsyncReply<R> {
    fn drop(&mut self) {
        self.send(Err(GcError::WriterGone));
    }
}

/// How often the monitor polls for a collection's answer between ticks.
const GC_POLL: Duration = Duration::from_millis(20);
/// How often the monitor looks whether the store is still in place.
const STORE_LOOK: Duration = Duration::from_secs(1);
/// How many looks in a row must find it lost.
const STORE_MISSES: u32 = 2;

/// How long a stop waits for the monitor (bn-1bpsq).
///
/// One measurement or look on a slow disk is far below it; past it the
/// project's file system does not answer, and the thread is left behind.
pub const MONITOR_STOP: Duration = Duration::from_secs(10);

/// The engine's wall clock (its `SharedClock::now_utc`), for `since`.
pub type WallClock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// A budget limit, reached or approached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetLimit {
    /// The store uses `used` bytes against a maximum of `max`.
    Store {
        /// Bytes used (measured, plus what was committed since).
        used: u64,
        /// `budget.max-store-mib`, in bytes.
        max: u64,
    },
    /// `free` bytes are free on the store's filesystem against a minimum of
    /// `min`.
    Free {
        /// Bytes free.
        free: u64,
        /// `budget.min-free-mib`, in bytes.
        min: u64,
    },
}

impl BudgetLimit {
    /// `store` or `free`, for status output.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Store { .. } => "store",
            Self::Free { .. } => "free",
        }
    }
}

impl fmt::Display for BudgetLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store { used, max } => write!(
                f,
                "the project store uses {used} bytes of its {max}-byte budget (budget.max-store-mib)"
            ),
            Self::Free { free, min } => write!(
                f,
                "{free} bytes are free on the project's filesystem; the minimum is {min} \
                 (budget.min-free-mib)"
            ),
        }
    }
}

/// One measurement of the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Bytes the project store uses.
    pub store_bytes: u64,
    /// Bytes free (to an unprivileged user) on the store's filesystem.
    pub free_bytes: u64,
}

/// Measures the disk. The engine uses [`SystemProbes`]; tests inject values.
pub trait Probes: Send + Sync + 'static {
    /// Bytes the project store uses: `project.db`, its `-wal` and `-shm`
    /// files, and everything under `blobs/`.
    ///
    /// # Errors
    ///
    /// I/O errors examining the store.
    fn store_bytes(&self, dir: &ProjectDir) -> io::Result<u64>;

    /// Bytes free to an unprivileged user on the store's filesystem.
    ///
    /// # Errors
    ///
    /// I/O errors from `statvfs`.
    fn free_bytes(&self, dir: &ProjectDir) -> io::Result<u64>;
}

/// The real disk: file sizes and `statvfs`.
///
/// `store_bytes` lists `blobs/` and its fan-out directories (one `lstat` per
/// blob file, links never followed), so its cost grows with the number of
/// file-backed blobs; `budget.check-ms` sets how often it runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProbes;

impl Probes for SystemProbes {
    fn store_bytes(&self, dir: &ProjectDir) -> io::Result<u64> {
        let db = dir.db_path();
        let mut total = file_len(&db)?;
        for side in open::side_files(&db) {
            total = total.saturating_add(file_len(&side)?);
        }
        Ok(total.saturating_add(tree_bytes(&dir.blobs_dir(), 1)?))
    }

    fn free_bytes(&self, dir: &ProjectDir) -> io::Result<u64> {
        let stat = rustix::fs::statvfs(dir.store())?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
}

/// The length of a regular file, 0 when absent. Links are not followed.
fn file_len(path: &Path) -> io::Result<u64> {
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_file() => Ok(meta.len()),
        Ok(_) => Ok(0),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// The bytes of the regular files under `dir`, `depth` directory levels
/// down. Links are not followed; an entry that vanishes meanwhile (a
/// collection, a rename) is skipped.
fn tree_bytes(dir: &Path, depth: u32) -> io::Result<u64> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut total = 0_u64;
    for entry in entries {
        let entry = entry?;
        crate::progress::step();
        let meta = match entry.path().symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.file_type().is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.file_type().is_dir() && depth > 0 {
            total = total.saturating_add(tree_bytes(&entry.path(), depth - 1)?);
        }
    }
    Ok(total)
}

impl BudgetConfig {
    /// The limit `usage` has reached, if any.
    #[must_use]
    pub const fn exhausted(&self, usage: Usage) -> Option<BudgetLimit> {
        if usage.store_bytes >= self.max_store {
            Some(BudgetLimit::Store {
                used: usage.store_bytes,
                max: self.max_store,
            })
        } else if usage.free_bytes <= self.min_free {
            Some(BudgetLimit::Free {
                free: usage.free_bytes,
                min: self.min_free,
            })
        } else {
            None
        }
    }

    /// The limit `usage` is approaching, if any (see
    /// [`BudgetConfig::warn_store`] and [`BudgetConfig::warn_free`]).
    #[must_use]
    pub const fn approaching(&self, usage: Usage) -> Option<BudgetLimit> {
        if usage.store_bytes >= self.warn_store() {
            Some(BudgetLimit::Store {
                used: usage.store_bytes,
                max: self.max_store,
            })
        } else if usage.free_bytes <= self.warn_free() {
            Some(BudgetLimit::Free {
                free: usage.free_bytes,
                min: self.min_free,
            })
        } else {
            None
        }
    }
}

/// The writer's pre-commit check.
///
/// It holds the last measurement plus what was committed since (see "The
/// budget" in the module docs). Shared by the supervisor, which resets it on
/// every measurement, and the writer thread.
#[derive(Debug)]
pub struct BudgetGuard {
    config: BudgetConfig,
    store: AtomicU64,
    free: AtomicU64,
}

impl BudgetGuard {
    /// A guard that admits everything until the first measurement.
    #[must_use]
    pub const fn new(config: BudgetConfig) -> Self {
        Self {
            config,
            store: AtomicU64::new(0),
            free: AtomicU64::new(u64::MAX),
        }
    }

    /// Resets the estimate to a measurement.
    pub fn measured(&self, usage: Usage) {
        self.store.store(usage.store_bytes, Ordering::Relaxed);
        self.free.store(usage.free_bytes, Ordering::Relaxed);
    }

    /// The current estimate.
    #[must_use]
    pub fn estimate(&self) -> Usage {
        Usage {
            store_bytes: self.store.load(Ordering::Relaxed),
            free_bytes: self.free.load(Ordering::Relaxed),
        }
    }

    /// Adds `bytes` the WAL file grew by, as the writer measured it before
    /// a batch (bn-1rq). A commit writes several times its queue cost into
    /// the WAL (every index page it touches), so counting the queue cost
    /// alone under-counts the WAL. Counted on top of what [`Self::admit`]
    /// added, which over-counts a little; the next measurement corrects
    /// the estimate either way.
    pub fn wal_grew(&self, bytes: u64) {
        self.store.fetch_add(bytes, Ordering::Relaxed);
        let free = self.free.load(Ordering::Relaxed);
        self.free
            .store(free.saturating_sub(bytes), Ordering::Relaxed);
    }

    /// Admits a batch of `bytes` (queue cost) about to be committed, and adds
    /// it to the estimate. A batch of nothing is always admitted.
    ///
    /// # Errors
    ///
    /// The limit the batch would reach; nothing is added then.
    pub fn admit(&self, bytes: u64) -> Result<(), BudgetLimit> {
        if bytes == 0 {
            return Ok(());
        }
        let cost = bytes.saturating_mul(WRITE_AMPLIFICATION);
        let now = self.estimate();
        let after = Usage {
            store_bytes: now.store_bytes.saturating_add(cost),
            free_bytes: now.free_bytes.saturating_sub(cost),
        };
        if let Some(limit) = self.config.exhausted(after) {
            return Err(limit);
        }
        self.store.fetch_add(cost, Ordering::Relaxed);
        self.free.store(after.free_bytes, Ordering::Relaxed);
        Ok(())
    }
}

/// Why capture failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailReason {
    /// A budget limit was reached; the disk was not filled.
    Budget(BudgetLimit),
    /// The disk (or the database's page limit) filled before the budget
    /// noticed: `SQLITE_FULL` or `ENOSPC`.
    DiskFull(String),
    /// The database was locked by another connection past the stall limit.
    Stalled(Duration),
    /// An I/O error writing the project.
    Io(String),
    /// Any other database failure (corruption, a read-only file, a broken
    /// constraint at commit).
    Database(String),
    /// The writer thread panicked.
    Panicked,
    /// The store was removed or replaced (bn-2025i); not resumable.
    StoreGone(StoreLoss),
}

impl FailReason {
    /// A stable code for status output: `budget-store`, `budget-free`,
    /// `disk-full`, `stalled`, `io`, `database`, `panicked` or `store-gone`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Budget(BudgetLimit::Store { .. }) => "budget-store",
            Self::Budget(BudgetLimit::Free { .. }) => "budget-free",
            Self::DiskFull(_) => "disk-full",
            Self::Stalled(_) => "stalled",
            Self::Io(_) => "io",
            Self::Database(_) => "database",
            Self::Panicked => "panicked",
            Self::StoreGone(_) => "store-gone",
        }
    }
}

impl From<&WriteError> for FailReason {
    fn from(err: &WriteError) -> Self {
        match err {
            WriteError::Budget(limit) => Self::Budget(*limit),
            WriteError::DiskFull(text) => Self::DiskFull(text.clone()),
            WriteError::Stalled(waited) => Self::Stalled(*waited),
            WriteError::Io(text) => Self::Io(text.clone()),
            WriteError::Sqlite(err) => Self::Database(err.to_string()),
            WriteError::Constraint(text) => Self::Database(text.clone()),
            WriteError::Panicked => Self::Panicked,
            WriteError::StoreGone(loss) => Self::StoreGone(*loss),
        }
    }
}

impl fmt::Display for FailReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Budget(limit) => write!(f, "{limit}"),
            Self::DiskFull(text) => write!(f, "the disk is full: {text}"),
            Self::Stalled(waited) => write!(
                f,
                "the project database was locked by another connection for {}s",
                waited.as_secs()
            ),
            Self::Io(text) => write!(f, "I/O error writing the project: {text}"),
            Self::Database(text) => write!(f, "project database: {text}"),
            Self::Panicked => f.write_str("the store writer thread panicked"),
            Self::StoreGone(loss) => write!(f, "{loss}"),
        }
    }
}

/// A capture failure as status shows it until it is dealt with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureFailure {
    /// Why.
    pub reason: FailReason,
    /// When the supervisor saw it (the engine's clock).
    pub since: OffsetDateTime,
}

/// The capture state (see the table in the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureState {
    /// A writer is running and accepting records.
    Capturing,
    /// Capture has stopped and stays stopped until resumed; the proxy relays
    /// without capture.
    CaptureFailed(CaptureFailure),
    /// [`CaptureSupervisor::resume`] is running; still no capture.
    Resuming(CaptureFailure),
    /// Shut down.
    Stopped,
}

/// What happens to the capture state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureEvent {
    /// The writer failed, or the budget was reached.
    Failed(CaptureFailure),
    /// A resume begins.
    ResumeBegin,
    /// The resume started a new writer.
    ResumeDone,
    /// The resume could not start one.
    ResumeAborted,
    /// The supervisor shuts down.
    Stop,
}

/// An event that does not apply to the state it was given to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("capture cannot go from {from} on {event}")]
pub struct BadTransition {
    /// The state's name.
    pub from: &'static str,
    /// The event's name.
    pub event: &'static str,
}

impl CaptureEvent {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Failed(_) => "failed",
            Self::ResumeBegin => "resume-begin",
            Self::ResumeDone => "resume-done",
            Self::ResumeAborted => "resume-aborted",
            Self::Stop => "stop",
        }
    }
}

impl CaptureState {
    /// `capturing`, `capture-failed`, `resuming` or `stopped`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Capturing => "capturing",
            Self::CaptureFailed(_) => "capture-failed",
            Self::Resuming(_) => "resuming",
            Self::Stopped => "stopped",
        }
    }

    /// The failure in force, while capture is off.
    #[must_use]
    pub const fn failure(&self) -> Option<&CaptureFailure> {
        match self {
            Self::CaptureFailed(f) | Self::Resuming(f) => Some(f),
            Self::Capturing | Self::Stopped => None,
        }
    }

    /// The state after `event`. A second failure while already failed keeps
    /// the first (its reason and time are what status shows).
    ///
    /// # Errors
    ///
    /// [`BadTransition`] for an event that does not apply.
    pub fn next(&self, event: CaptureEvent) -> Result<Self, BadTransition> {
        let bad = BadTransition {
            from: self.as_str(),
            event: event.as_str(),
        };
        match (self, event) {
            (Self::Stopped, _) => Err(bad),
            (_, CaptureEvent::Stop) => Ok(Self::Stopped),
            (Self::Capturing, CaptureEvent::Failed(failure)) => Ok(Self::CaptureFailed(failure)),
            (Self::CaptureFailed(first), CaptureEvent::Failed(_)) => {
                Ok(Self::CaptureFailed(first.clone()))
            }
            (Self::CaptureFailed(failure), CaptureEvent::ResumeBegin) => {
                Ok(Self::Resuming(failure.clone()))
            }
            (Self::Resuming(_), CaptureEvent::ResumeDone) => Ok(Self::Capturing),
            (Self::Resuming(failure), CaptureEvent::ResumeAborted) => {
                Ok(Self::CaptureFailed(failure.clone()))
            }
            _ => Err(bad),
        }
    }
}

/// What a collection through the writer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcOutcome {
    /// It ran.
    Collected(GcReport),
    /// A backup holds the gate; nothing was touched.
    Paused,
    /// The writer's blob sink has no blob store (a test sink).
    Unsupported,
}

/// The writer thread's answer to [`Writer::request_gc`].
#[derive(Debug)]
pub struct GcReply {
    /// What happened.
    pub result: Result<GcOutcome, BlobError>,
    /// How long the writer thread spent on it (the time it held the commit
    /// path).
    pub took: Duration,
}

/// A collection could not be asked for or did not finish.
#[derive(Debug, thiserror::Error)]
pub enum GcError {
    /// One is already waiting for the writer.
    #[error("a garbage collection is already waiting")]
    Busy,
    /// There is no running writer (capture is off, or it stopped).
    #[error("the store writer is not running")]
    WriterGone,
    /// The writer did not answer in time.
    #[error("the store writer did not run the collection in time")]
    Timeout,
    /// The collection failed.
    #[error(transparent)]
    Blob(#[from] BlobError),
}

/// Collection counters for status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcStats {
    /// Collections run.
    pub runs: u64,
    /// Collections skipped because a backup held the gate.
    pub paused: u64,
    /// Rows deleted, files removed and bytes freed, in total.
    pub total: GcReport,
    /// The longest a collection held the writer thread.
    pub max_took: Duration,
    /// Collections that failed.
    pub errors: u64,
    /// The last failure.
    pub last_error: Option<String>,
}

impl GcStats {
    fn record(&mut self, reply: GcReply) -> Result<GcOutcome, BlobError> {
        self.max_took = self.max_took.max(reply.took);
        match &reply.result {
            Ok(GcOutcome::Collected(report)) => {
                self.runs += 1;
                self.total.rows_deleted += report.rows_deleted;
                self.total.files_removed += report.files_removed;
                self.total.bytes_freed += report.bytes_freed;
            }
            Ok(GcOutcome::Paused) => self.paused += 1,
            Ok(GcOutcome::Unsupported) => {}
            Err(err) => {
                self.errors += 1;
                self.last_error = Some(err.to_string());
                tracing::warn!(error = %err, "blob garbage collection failed");
            }
        }
        reply.result
    }
}

/// Everything `proxy status` shows about capture (bn-6vy, bn-1du).
#[derive(Debug, Clone)]
pub struct CaptureStatus {
    /// The state, with the failure in force.
    pub state: CaptureState,
    /// The last measurement, if one succeeded.
    pub usage: Option<Usage>,
    /// The guard's estimate: the last measurement plus what was committed
    /// since.
    pub estimate: Usage,
    /// The settings in force.
    pub budget: BudgetConfig,
    /// The limit being approached, while capturing.
    pub warning: Option<BudgetLimit>,
    /// The last measurement failure, while measurements fail.
    pub probe_error: Option<String>,
    /// The running writer's numbers, or the failed one's.
    pub writer: Option<WriterStats>,
    /// Flows that asked for a sender while capture was off.
    pub flows_not_captured: u64,
    /// Collections.
    pub gc: GcStats,
    /// Successful resumes.
    pub resumes: u64,
}

/// The supervisor could not start.
#[derive(Debug, thiserror::Error)]
pub enum SuperviseError {
    /// Section `budget` is unusable.
    #[error(transparent)]
    Config(#[from] BadBudgetConfig),
    /// The writer could not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// The monitor thread could not be spawned.
    #[error("cannot start the disk budget monitor: {0}")]
    Spawn(#[source] io::Error),
}

/// A resume did not restart capture. The state is back to `capture-failed`
/// with its original reason, except for [`ResumeError::NotFailed`] and
/// [`ResumeError::Busy`], which change nothing.
#[derive(Debug, thiserror::Error)]
pub enum ResumeError {
    /// Capture is not failed (or the supervisor is stopped).
    #[error("capture is {0}, not failed; there is nothing to resume")]
    NotFailed(&'static str),
    /// Another resume is running.
    #[error("a resume is already running")]
    Busy,
    /// Recovery failed (the lock is not this project's, or the database
    /// could not be written).
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    /// The disk is still over a limit.
    #[error("capture cannot resume: {0}")]
    StillExhausted(BudgetLimit),
    /// The disk could not be measured.
    #[error("capture cannot resume: measuring the disk failed: {0}")]
    Probe(#[source] io::Error),
    /// The new writer could not start.
    #[error(transparent)]
    Start(#[from] StartError),
}

/// What a successful resume did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReport {
    /// The failure that was cleared.
    pub cleared: CaptureFailure,
    /// What recovery found.
    pub recovery: RecoveryReport,
    /// What the collection freed.
    pub collected: GcReport,
    /// The measurement that allowed the resume.
    pub usage: Usage,
    /// The last flow ID the old writer gave out; new IDs follow it.
    pub last_flow_id: u64,
}

/// Starts a writer for the supervisor (tests substitute one).
pub(crate) type StartWriter =
    Box<dyn Fn(&ProjectDir, &EngineLock, Supervision) -> Result<Writer, StartError> + Send + Sync>;

/// The pieces a supervisor needs from the engine.
pub struct SupervisorParts {
    /// The project.
    pub dir: ProjectDir,
    /// Section `writer`, resolved.
    pub writer: WriterConfig,
    /// The blob store's settings.
    pub blobs: BlobConfig,
    /// Section `budget`, resolved.
    pub budget: BudgetConfig,
    /// How to measure the disk ([`SystemProbes`] in the engine).
    pub probes: Arc<dyn Probes>,
    /// The engine's wall clock.
    pub clock: WallClock,
    /// The gate the engine shares with `projects backup`.
    pub gate: GcGate,
}

impl fmt::Debug for SupervisorParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisorParts")
            .field("dir", &self.dir)
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

struct Inner {
    dir: ProjectDir,
    budget: BudgetConfig,
    probes: Arc<dyn Probes>,
    clock: WallClock,
    gate: GcGate,
    guard: Arc<BudgetGuard>,
    start_writer: StartWriter,
    /// The classifier every writer it starts uses (bn-272e).
    noise: NoiseSlot,
    core: Mutex<Core>,
    /// Wakes the monitor early (stop, deletions).
    wake: Condvar,
    flows_not_captured: AtomicU64,
}

struct Core {
    state: CaptureState,
    writer: Option<Writer>,
    commit_watches: Vec<std::sync::Weak<dyn crate::queue::CommitWatch>>,
    /// The failed writer's numbers, kept for status after it is joined.
    last_stats: Option<WriterStats>,
    /// The writer a resume took out and is shutting down: its last batch may
    /// still be committing ([`CaptureHandle::commit_senders`]).
    draining: Option<Sender>,
    usage: Option<Usage>,
    warning: Option<BudgetLimit>,
    probe_error: Option<String>,
    gc: GcStats,
    gc_inflight: Option<Receiver<GcReply>>,
    gc_wanted: bool,
    /// Wakes the monitor before its timeout (deletions noted).
    nudged: bool,
    last_gc: Instant,
    resumes: u64,
    stop: bool,
    store: Option<StoreGuard>,
    /// Set for good once the store is lost.
    store_lost: Option<StoreLoss>,
}

/// What [`CaptureHandle::watch_store`] was given, and what the looks found.
struct StoreGuard {
    look: Box<dyn FnMut() -> io::Result<Option<StoreLoss>> + Send>,
    lost: Box<dyn FnOnce(StoreLoss) + Send>,
    misses: u32,
    warned: bool,
}

impl Inner {
    /// One look at the store. The state is not locked while the file system
    /// is asked: on a dead mount only this thread waits.
    fn look_at_store(&self) {
        let Some(mut guard) = self.core().store.take() else {
            return;
        };
        let seen = (guard.look)();
        if self.core().stop {
            // Maybe long after the stop gave up on this thread.
            return;
        }
        match seen {
            Ok(None) => guard.misses = 0,
            Ok(Some(loss)) => {
                guard.misses += 1;
                if guard.misses >= STORE_MISSES {
                    let mut core = self.core();
                    core.store_lost = Some(loss);
                    // Nothing more is written: another store may be there.
                    let stopped = core
                        .writer
                        .as_ref()
                        .map(|writer| writer.fail_capture_unsaid(WriteError::StoreGone(loss)));
                    let failed = self.fail_unsaid(&mut core, FailReason::StoreGone(loss));
                    drop(core);
                    // Before the log, which may be on a disk that does not
                    // answer (bn-1bpsq).
                    (guard.lost)(loss);
                    if let Some(stopped) = stopped {
                        stopped();
                    }
                    failed();
                    return;
                }
            }
            Err(error) => {
                guard.misses = 0;
                if !guard.warned {
                    tracing::warn!(%error, "cannot tell whether the project's store is still in place");
                }
                guard.warned = true;
            }
        }
        self.core().store = Some(guard);
    }

    fn notify_flow_reset(&self) {
        let watches: Vec<_> = {
            let mut core = self.core();
            core.commit_watches.retain(|watch| watch.strong_count() > 0);
            core.commit_watches
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .collect()
        };
        for watch in watches {
            watch.reset_required();
        }
    }
    fn core(&self) -> MutexGuard<'_, Core> {
        // Nothing panics while holding it; every update leaves it whole.
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn apply(core: &mut Core, event: CaptureEvent) -> Result<(), BadTransition> {
        Self::apply_unsaid(core, event).map(|said| said())
    }

    /// [`Self::apply`]; the caller logs the change, by calling what this
    /// gives.
    fn apply_unsaid(
        core: &mut Core,
        event: CaptureEvent,
    ) -> Result<impl FnOnce() + use<>, BadTransition> {
        let next = core.state.next(event)?;
        let changed =
            (next != core.state).then(|| (std::mem::replace(&mut core.state, next.clone()), next));
        Ok(move || {
            let Some((before, next)) = changed else {
                return;
            };
            if let CaptureState::CaptureFailed(f) = &next
                && !matches!(before, CaptureState::Resuming(_))
            {
                tracing::error!(
                    reason = %f.reason,
                    code = f.reason.code(),
                    "capture failed; the proxy relays without capture until capture is resumed"
                );
            }
            tracing::info!(from = before.as_str(), to = next.as_str(), "capture state");
        })
    }

    /// Moves to `capture-failed` with `reason`, now. While already failed
    /// this keeps the first failure.
    fn fail(&self, core: &mut Core, reason: FailReason) {
        self.fail_unsaid(core, reason)();
    }

    /// [`Self::fail`]; the caller logs it, by calling what this gives.
    fn fail_unsaid(&self, core: &mut Core, reason: FailReason) -> impl FnOnce() + use<> {
        let failure = CaptureFailure {
            reason,
            since: (self.clock)(),
        };
        let applied = Self::apply_unsaid(core, CaptureEvent::Failed(failure));
        move || match applied {
            Ok(said) => said(),
            // Only a stopped or resuming supervisor refuses; neither has a
            // writer to have failed.
            Err(err) => tracing::debug!(error = %err, "capture failure ignored"),
        }
    }

    /// If capturing and the writer has failed, records the failure.
    fn observe_writer(&self, core: &mut Core) {
        if !matches!(core.state, CaptureState::Capturing) {
            return;
        }
        let Some(writer) = &core.writer else {
            return;
        };
        if let WriterState::Failed(err) = writer.stats().state {
            self.fail(core, FailReason::from(&*err));
        }
    }

    fn probe(&self) -> io::Result<Usage> {
        let store_bytes = self.probes.store_bytes(&self.dir)?;
        if self.core().stop {
            return Err(io::Error::other("the engine is stopping"));
        }
        Ok(Usage {
            store_bytes,
            free_bytes: self.probes.free_bytes(&self.dir)?,
        })
    }

    /// One monitor tick: measure, act on the budget, schedule collections.
    fn tick(&self) {
        let usage = self.probe();
        let mut core = self.core();
        if core.stop {
            // As in `look_at_store`.
            return;
        }
        self.observe_writer(&mut core);
        match usage {
            Ok(usage) => {
                core.usage = Some(usage);
                core.probe_error = None;
                self.guard.measured(usage);
                if matches!(core.state, CaptureState::Capturing) {
                    self.judge(&mut core, usage);
                }
            }
            Err(err) => {
                if core.probe_error.is_none() {
                    tracing::warn!(error = %err, "cannot measure the project's disk use");
                }
                core.probe_error = Some(err.to_string());
            }
        }
        self.poll_gc(&mut core);
        self.schedule_gc(&mut core);
        drop(core);
    }

    /// Acts on a measurement while capturing.
    fn judge(&self, core: &mut Core, usage: Usage) {
        if let Some(limit) = self.budget.exhausted(usage) {
            if let Some(writer) = &core.writer {
                writer.fail_capture(WriteError::Budget(limit));
            }
            self.fail(core, FailReason::Budget(limit));
            core.warning = None;
            return;
        }
        let warning = self.budget.approaching(usage);
        if let Some(limit) = warning {
            if core.warning.is_none() {
                tracing::warn!(%limit, "the project is approaching its disk budget");
            }
            core.gc_wanted = true;
        }
        core.warning = warning;
    }

    fn poll_gc(&self, core: &mut Core) {
        let Some(rx) = &core.gc_inflight else {
            return;
        };
        match rx.try_recv() {
            Ok(reply) => {
                core.gc_inflight = None;
                let more = matches!(
                    core.gc.record(reply),
                    Ok(GcOutcome::Collected(r)) if r.rows_deleted >= u64::from(self.budget.gc_rows)
                );
                core.gc_wanted |= more;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => core.gc_inflight = None,
        }
    }

    fn schedule_gc(&self, core: &mut Core) {
        if core.gc_inflight.is_some() || !matches!(core.state, CaptureState::Capturing) {
            return;
        }
        if !core.gc_wanted && core.last_gc.elapsed() < self.budget.gc_interval {
            return;
        }
        let Some(writer) = &core.writer else {
            return;
        };
        if let Ok(rx) = writer.request_gc(self.gate.clone(), self.budget.gc_rows) {
            core.gc_inflight = Some(rx);
            core.gc_wanted = false;
            core.last_gc = Instant::now();
        }
    }

    fn status(&self) -> CaptureStatus {
        let mut core = self.core();
        self.observe_writer(&mut core);
        CaptureStatus {
            state: core.state.clone(),
            usage: core.usage,
            estimate: self.guard.estimate(),
            budget: self.budget,
            warning: core.warning,
            probe_error: core.probe_error.clone(),
            writer: core
                .writer
                .as_ref()
                .map(Writer::stats)
                .or_else(|| core.last_stats.clone()),
            flows_not_captured: self.flows_not_captured.load(Ordering::Relaxed),
            gc: core.gc.clone(),
            resumes: core.resumes,
        }
    }
}

/// The monitor thread: a full tick (measure, judge, collections) every
/// `check-ms`; between ticks, while a collection is waiting or wanted, it
/// polls for the writer's answer every [`GC_POLL`] so a long backlog is
/// collected run after run without measuring the disk each time.
fn monitor(inner: &Inner) {
    let mut next_tick = Instant::now() + inner.budget.check_interval;
    let mut next_look = Instant::now() + STORE_LOOK;
    loop {
        let mut core = inner.wait(next_tick.min(next_look));
        if core.stop {
            return;
        }
        if Instant::now() >= next_look {
            // A nudge stays set for the next turn.
            drop(core);
            inner.look_at_store();
            next_look = Instant::now() + STORE_LOOK;
            continue;
        }
        core.nudged = false;
        if Instant::now() >= next_tick {
            drop(core);
            inner.tick();
            next_tick = Instant::now() + inner.budget.check_interval;
        } else {
            inner.observe_writer(&mut core);
            inner.poll_gc(&mut core);
            inner.schedule_gc(&mut core);
            drop(core);
        }
    }
}

impl Inner {
    /// Waits until `next_tick`, a stop or a nudge, or [`GC_POLL`] while a
    /// collection is waiting or wanted. The flags are read under the lock, so
    /// a nudge is never missed.
    fn wait(&self, next_tick: Instant) -> MutexGuard<'_, Core> {
        let core = self.core();
        let collecting = core.gc_inflight.is_some()
            || (core.gc_wanted && matches!(core.state, CaptureState::Capturing));
        let until_tick = next_tick.saturating_duration_since(Instant::now());
        let timeout = if collecting {
            until_tick.min(GC_POLL)
        } else {
            until_tick
        };
        self.wake
            .wait_timeout_while(core, timeout, |c| !c.stop && !c.nudged)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }
}

/// A cheap, cloneable view of the supervisor for connection tasks and
/// status: senders and the state.
#[derive(Clone)]
pub struct CaptureHandle {
    inner: Arc<Inner>,
}

impl fmt::Debug for CaptureHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureHandle").finish_non_exhaustive()
    }
}

impl CaptureHandle {
    /// bn-2025i: has the monitor `look` at the store about once a second.
    /// When it is lost twice in a row, capture fails for good and `lost` is
    /// called, once, on the monitor's thread.
    pub fn watch_store(
        &self,
        look: impl FnMut() -> io::Result<Option<StoreLoss>> + Send + 'static,
        lost: impl FnOnce(StoreLoss) + Send + 'static,
    ) {
        self.inner.core().store = Some(StoreGuard {
            look: Box::new(look),
            lost: Box::new(lost),
            misses: 0,
            warned: false,
        });
    }

    /// Watch the current and every subsequently resumed writer.
    pub fn watch_commits(&self, watch: &Arc<dyn crate::queue::CommitWatch>) {
        let mut core = self.inner.core();
        core.commit_watches.retain(|w| w.strong_count() > 0);
        let weak = Arc::downgrade(watch);
        if !core
            .commit_watches
            .iter()
            .any(|w| std::sync::Weak::ptr_eq(w, &weak))
        {
            core.commit_watches.push(weak);
        }
        if let Some(writer) = &core.writer {
            writer.sender().watch_commits(watch);
        }
        if let Some(sender) = &core.draining {
            sender.watch_commits(watch);
        }
    }

    /// A sender to the running writer, for one new flow. `None` while
    /// capture is off: relay the flow without capture (it is counted in
    /// [`CaptureStatus::flows_not_captured`]).
    #[must_use]
    pub fn sender(&self) -> Option<Sender> {
        let mut core = self.inner.core();
        self.inner.observe_writer(&mut core);
        let sender = match (&core.state, &core.writer) {
            (CaptureState::Capturing, Some(writer)) => Some(writer.sender()),
            _ => None,
        };
        drop(core);
        if sender.is_none() {
            self.inner
                .flows_not_captured
                .fetch_add(1, Ordering::Relaxed);
        }
        sender
    }

    /// A sender for an audit row (bn-lxs). As `CaptureHandle::sender`, but
    /// not a flow: a refusal is not counted in `flows_not_captured`.
    #[must_use]
    pub fn audit_sender(&self) -> Option<Sender> {
        let mut core = self.inner.core();
        self.inner.observe_writer(&mut core);
        match (&core.state, &core.writer) {
            (CaptureState::Capturing, Some(writer)) => Some(writer.sender()),
            _ => None,
        }
    }

    /// Senders to every writer that may still commit a batch, whatever the
    /// capture state (bn-hg6e): the running writer, a writer that failed or
    /// hit the budget (a batch it was writing still commits; new records are
    /// refused), and one a resume is shutting down. Not for sending: a reader
    /// that must see everything accepted so far waits on their marks.
    #[must_use]
    pub fn commit_senders(&self) -> Vec<Sender> {
        let core = self.inner.core();
        core.writer
            .iter()
            .map(Writer::sender)
            .chain(core.draining.clone())
            .collect()
    }

    /// Publish a fence while capture is failed and every old writer mark is
    /// settled. Holding the state lock prevents resume from beginning between
    /// the check and the publication; recovery subsequently emits a reset.
    pub fn fence_if_failed(&self, publish: impl FnOnce()) -> bool {
        let mut core = self.inner.core();
        self.inner.observe_writer(&mut core);
        if !matches!(core.state, CaptureState::CaptureFailed(_)) {
            return false;
        }
        let settled = core
            .writer
            .iter()
            .map(Writer::sender)
            .chain(core.draining.clone())
            .all(|sender| !matches!(sender.mark().state(), crate::queue::MarkState::Pending));
        if settled {
            publish();
        }
        drop(core);
        settled
    }

    /// The capture state.
    #[must_use]
    pub fn state(&self) -> CaptureState {
        let mut core = self.inner.core();
        self.inner.observe_writer(&mut core);
        core.state.clone()
    }

    /// Something was deleted (flows): ask for a collection soon, as
    /// [`CaptureSupervisor::note_deletions`] does.
    pub fn note_deletions(&self) {
        let mut core = self.inner.core();
        core.gc_wanted = true;
        core.nudged = true;
        drop(core);
        self.inner.wake.notify_all();
    }

    /// Runs `job` on the store writer's own connection, between batches, and
    /// returns what it returns (bn-pfv: deleting and annotating flows go
    /// through the one writer). The job gets the writer's blob store, the
    /// engine's backup gate and the collection batch size. Waits at most 30 s
    /// for the writer to get to it. This blocks the calling thread; async
    /// callers should use [`Self::run_on_writer_async`].
    ///
    /// # Errors
    ///
    /// [`GcError::WriterGone`] when capture is not running (resume it first),
    /// [`GcError::Busy`] if admission takes over 5 seconds, or
    /// [`GcError::Timeout`] when the writer does not answer in time.
    pub fn run_on_writer<R: Send + 'static>(
        &self,
        job: impl FnOnce(
            &mut rusqlite::Connection,
            Option<&mut BlobStore>,
            &GcGate,
            u32,
        ) -> crate::writer::WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> Result<R, GcError> {
        self.run_on_writer_inner(job, false, JobDeadline::Return)
    }

    /// Runs a compound operation's writer step on a dedicated OS thread.
    /// A queued job can time out. Once the writer claims it, the caller
    /// waits for its result so it can finish the remaining operation.
    ///
    /// # Errors
    ///
    /// As [`Self::run_on_writer`]. A claimed job waits for a reply or writer
    /// disconnect instead of producing a timeout.
    pub fn run_on_writer_to_completion<R: Send + 'static>(
        &self,
        job: impl FnOnce(
            &mut rusqlite::Connection,
            Option<&mut BlobStore>,
            &GcGate,
            u32,
        ) -> crate::writer::WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> Result<R, GcError> {
        self.run_on_writer_inner(job, false, JobDeadline::CompleteClaimed)
    }

    /// Runs a job-row write ahead of queued ordinary writer calls.
    ///
    /// # Errors
    ///
    /// Returns a writer error if the writer is unavailable or times out.
    pub fn run_priority_on_writer<R: Send + 'static>(
        &self,
        job: impl FnOnce(
            &mut rusqlite::Connection,
            Option<&mut BlobStore>,
            &GcGate,
            u32,
        ) -> crate::writer::WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> Result<R, GcError> {
        self.run_on_writer_inner(job, true, JobDeadline::Return)
    }

    fn run_on_writer_inner<R: Send + 'static>(
        &self,
        job: impl FnOnce(
            &mut rusqlite::Connection,
            Option<&mut BlobStore>,
            &GcGate,
            u32,
        ) -> crate::writer::WriterJobOutcome<R>
        + Send
        + 'static,
        priority: bool,
        deadline: JobDeadline,
    ) -> Result<R, GcError> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let gate = self.inner.gate.clone();
        let rows = self.inner.budget.gc_rows;
        let job = crate::writer::WriterJob::new(
            move |conn: &mut rusqlite::Connection, store: Option<&mut BlobStore>| {
                let outcome = job(conn, store, &gate, rows);
                let _ = tx.try_send(outcome.value);
                crate::writer::WriterJobOutcome {
                    value: (),
                    changes: outcome.changes,
                    invalidate: outcome.invalidate,
                }
            },
        );
        let admission = {
            let mut core = self.inner.core();
            self.inner.observe_writer(&mut core);
            match (&core.state, &core.writer) {
                (CaptureState::Capturing, Some(writer)) => writer.job_admission(job, priority),
                _ => return Err(GcError::WriterGone),
            }
        };
        let guard = admission.wait(JOB_SLOT_WAIT)?;
        match rx.recv_timeout(GC_WAIT) {
            Ok(out) => Ok(out),
            Err(RecvTimeoutError::Timeout) if matches!(deadline, JobDeadline::CompleteClaimed) => {
                claimed_reply(&rx, guard)
            }
            Err(RecvTimeoutError::Timeout) => Err(GcError::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(GcError::WriterGone),
        }
    }

    /// Queues a job and waits without blocking the calling thread. Callers
    /// must bound the wait with their runtime's clock.
    ///
    /// # Errors
    ///
    /// Returns [`GcError::WriterGone`] when the writer is unavailable.
    pub async fn run_on_writer_async<R: Send + 'static>(
        &self,
        job: impl FnOnce(
            &mut rusqlite::Connection,
            Option<&mut BlobStore>,
            &GcGate,
            u32,
        ) -> crate::writer::WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> Result<R, GcError> {
        let state = Arc::new(Mutex::new(AsyncReplyState {
            result: None,
            waker: None,
        }));
        let reply = AsyncReply {
            state: Arc::clone(&state),
        };
        let gate = self.inner.gate.clone();
        let rows = self.inner.budget.gc_rows;
        let job = crate::writer::WriterJob::new(move |conn, store| {
            let outcome = job(conn, store, &gate, rows);
            reply.send(Ok(outcome.value));
            crate::writer::WriterJobOutcome {
                value: (),
                changes: outcome.changes,
                invalidate: outcome.invalidate,
            }
        });
        let admission = {
            let mut core = self.inner.core();
            self.inner.observe_writer(&mut core);
            match (&core.state, &core.writer) {
                (CaptureState::Capturing, Some(writer)) => writer.job_admission(job, false),
                _ => return Err(GcError::WriterGone),
            }
        };
        let _guard = admission.await?;
        let _waiter = AsyncWaiter(Arc::clone(&state));
        std::future::poll_fn(|cx| {
            let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
            state.result.take().map_or_else(
                || {
                    state.waker = Some(cx.waker().clone());
                    Poll::Pending
                },
                Poll::Ready,
            )
        })
        .await
    }

    /// Everything status shows.
    #[must_use]
    pub fn status(&self) -> CaptureStatus {
        self.inner.status()
    }
}

/// Owns the writer and the capture state (see the module docs). Dropping it
/// shuts it down.
pub struct CaptureSupervisor {
    inner: Arc<Inner>,
    /// The monitor, and a channel that closes when it ends.
    monitor: Option<(JoinHandle<()>, Mutex<Receiver<()>>)>,
    monitor_stop: Duration,
}

impl fmt::Debug for CaptureSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureSupervisor")
            .field("state", &self.inner.core().state)
            .finish_non_exhaustive()
    }
}

impl CaptureSupervisor {
    /// Measures the disk, starts the writer (unless a limit is already
    /// reached: then it starts in `capture-failed`, and the engine relays
    /// without capture) and the monitor thread. Call after
    /// [`recovery::recover`], under the engine lock.
    ///
    /// # Errors
    ///
    /// [`SuperviseError`] for bad settings, a writer that cannot start, or a
    /// failed spawn.
    pub fn start(parts: SupervisorParts, lock: &EngineLock) -> Result<Self, SuperviseError> {
        let (writer, blobs) = (parts.writer, parts.blobs);
        let start_writer: StartWriter = Box::new(move |dir, lock, supervision| {
            Writer::start_supervised(dir, lock, writer, blobs, supervision)
        });
        Self::start_with(parts, lock, start_writer)
    }

    /// As [`CaptureSupervisor::start`], with another way to start writers.
    pub(crate) fn start_with(
        parts: SupervisorParts,
        lock: &EngineLock,
        start_writer: StartWriter,
    ) -> Result<Self, SuperviseError> {
        parts.writer.validate().map_err(StartError::Config)?;
        parts.budget.validate()?;
        let guard = Arc::new(BudgetGuard::new(parts.budget));
        let noise = NoiseSlot::default();
        let inner = Arc::new(Inner {
            dir: parts.dir,
            budget: parts.budget,
            probes: parts.probes,
            clock: parts.clock,
            gate: parts.gate,
            guard: Arc::clone(&guard),
            start_writer,
            noise,
            core: Mutex::new(Core {
                state: CaptureState::Capturing,
                writer: None,
                commit_watches: Vec::new(),
                last_stats: None,
                draining: None,
                usage: None,
                warning: None,
                probe_error: None,
                gc: GcStats::default(),
                gc_inflight: None,
                gc_wanted: false,
                nudged: false,
                last_gc: Instant::now(),
                resumes: 0,
                stop: false,
                store: None,
                store_lost: None,
            }),
            wake: Condvar::new(),
            flows_not_captured: AtomicU64::new(0),
        });
        let usage = inner.probe();
        let exhausted = usage.as_ref().ok().and_then(|usage| {
            guard.measured(*usage);
            inner.budget.exhausted(*usage)
        });
        {
            let mut core = inner.core();
            match usage {
                Ok(usage) => core.usage = Some(usage),
                Err(err) => core.probe_error = Some(err.to_string()),
            }
            if let Some(limit) = exhausted {
                inner.fail(&mut core, FailReason::Budget(limit));
            } else {
                let supervision = Supervision {
                    flow_floor: 0,
                    guard: Some(guard),
                    noise: inner.noise.clone(),
                };
                core.writer = Some((inner.start_writer)(&inner.dir, lock, supervision)?);
            }
        }
        let monitor_inner = Arc::clone(&inner);
        let (ended_tx, ended) = std::sync::mpsc::channel();
        let monitor = std::thread::Builder::new()
            .name("teapot-budget".to_owned())
            .spawn(move || {
                let _ended: std::sync::mpsc::Sender<()> = ended_tx;
                monitor(&monitor_inner);
            })
            .map_err(SuperviseError::Spawn)?;
        Ok(Self {
            inner,
            monitor: Some((monitor, Mutex::new(ended))),
            monitor_stop: MONITOR_STOP,
        })
    }

    /// For tests: another bound than [`MONITOR_STOP`].
    #[doc(hidden)]
    pub const fn set_monitor_stop(&mut self, bound: Duration) {
        self.monitor_stop = bound;
    }

    /// Where to put the noise classifier the writer uses (bn-272e). Set it
    /// before connections are accepted; flows recorded before are classified
    /// with the bundled list and no scope.
    #[must_use]
    pub fn noise_slot(&self) -> NoiseSlot {
        self.inner.noise.clone()
    }

    /// A handle for connection tasks and status.
    #[must_use]
    pub fn handle(&self) -> CaptureHandle {
        CaptureHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Measures now and acts on it, as the timer does; returns the state.
    #[must_use]
    pub fn check_now(&self) -> CaptureState {
        self.inner.tick();
        self.inner.core().state.clone()
    }

    /// Something was deleted (flows, a project trim): ask for a collection
    /// soon.
    pub fn note_deletions(&self) {
        let mut core = self.inner.core();
        core.gc_wanted = true;
        core.nudged = true;
        drop(core);
        self.inner.wake.notify_all();
    }

    /// Runs one collection through the writer and waits for it (at most
    /// 30 s). The monitor's own scheduled collection, if one is waiting, is
    /// collected first.
    ///
    /// # Errors
    ///
    /// [`GcError`]: no running writer, one already waiting, a timeout, or
    /// the collection's own failure.
    pub fn collect_garbage_now(&self) -> Result<GcOutcome, GcError> {
        let rx = {
            let core = self.inner.core();
            let requested = match (&core.state, &core.writer) {
                (CaptureState::Capturing, Some(writer)) => {
                    writer.request_gc(self.inner.gate.clone(), self.inner.budget.gc_rows)
                }
                _ => Err(GcError::WriterGone),
            };
            drop(core);
            requested?
        };
        let reply = rx.recv_timeout(GC_WAIT).map_err(|e| match e {
            std::sync::mpsc::RecvTimeoutError::Timeout => GcError::Timeout,
            std::sync::mpsc::RecvTimeoutError::Disconnected => GcError::WriterGone,
        })?;
        let mut core = self.inner.core();
        core.last_gc = Instant::now();
        Ok(core.gc.record(reply)?)
    }

    /// Clears a capture failure and captures again (see "Resume" in the
    /// module docs). `lock` is the engine lock the supervisor started under.
    ///
    /// # Errors
    ///
    /// [`ResumeError`]; capture stays failed.
    pub fn resume(&self, lock: &EngineLock) -> Result<ResumeReport, ResumeError> {
        let (cleared, old) = {
            let mut core = self.inner.core();
            self.inner.observe_writer(&mut core);
            if core.store_lost.is_some() {
                return Err(ResumeError::NotFailed("ended (the store is gone)"));
            }
            let cleared = match &core.state {
                CaptureState::CaptureFailed(f) => f.clone(),
                CaptureState::Resuming(_) => return Err(ResumeError::Busy),
                other => return Err(ResumeError::NotFailed(other.as_str())),
            };
            Inner::apply(&mut core, CaptureEvent::ResumeBegin).map_err(|_| ResumeError::Busy)?;
            core.gc_inflight = None;
            let old = core.writer.take();
            core.draining = old.as_ref().map(Writer::sender);
            drop(core);
            (cleared, old)
        };
        let mut last_flow = 0;
        if let Some(old) = old {
            let stats = old.stats();
            last_flow = stats.last_flow_id;
            // The failed writer's error is already the state's reason.
            let _ = old.shutdown();
            self.inner.core().last_stats = Some(stats);
        } else if let Some(stats) = &self.inner.core().last_stats {
            last_flow = stats.last_flow_id;
        }
        let out = self.restart(lock, cleared, last_flow);
        let mut core = self.inner.core();
        let (event, out) = match out {
            Ok((report, writer)) => {
                core.commit_watches.retain(|w| w.strong_count() > 0);
                for watch in core
                    .commit_watches
                    .iter()
                    .filter_map(std::sync::Weak::upgrade)
                {
                    writer.sender().watch_commits(&watch);
                }
                core.writer = Some(writer);
                core.warning = None;
                core.resumes += 1;
                (CaptureEvent::ResumeDone, Ok(report))
            }
            Err(err) => (CaptureEvent::ResumeAborted, Err(err)),
        };
        if let Err(err) = Inner::apply(&mut core, event) {
            tracing::error!(error = %err, "capture state after resume");
        }
        drop(core);
        out
    }

    /// Steps 2 to 5 of a resume, with no lock held.
    fn restart(
        &self,
        lock: &EngineLock,
        cleared: CaptureFailure,
        last_flow: u64,
    ) -> Result<(ResumeReport, Writer), ResumeError> {
        let inner = &self.inner;
        let recovered = recovery::recover(&inner.dir, lock);
        // Recovery may commit row changes even when a later step fails.
        inner.notify_flow_reset();
        let recovery = match recovered {
            Ok(report) => report,
            Err(err) => {
                // A full disk can refuse recovery's own write: say the disk
                // is full, which names the fix, rather than "disk I/O error".
                if let Ok(usage) = inner.probe()
                    && let Some(limit) = inner.budget.exhausted(usage)
                {
                    tracing::warn!(error = %err, "recovery failed on a full disk");
                    return Err(ResumeError::StillExhausted(limit));
                }
                return Err(err.into());
            }
        };
        let collected = self.sweep(lock);
        let usage = inner.probe().map_err(ResumeError::Probe)?;
        inner.guard.measured(usage);
        {
            let mut core = inner.core();
            core.usage = Some(usage);
            core.probe_error = None;
        }
        if let Some(limit) = inner.budget.exhausted(usage) {
            return Err(ResumeError::StillExhausted(limit));
        }
        let supervision = Supervision {
            flow_floor: last_flow,
            guard: Some(Arc::clone(&inner.guard)),
            noise: inner.noise.clone(),
        };
        let writer = (inner.start_writer)(&inner.dir, lock, supervision)?;
        tracing::info!(last_flow, "capture resumed");
        Ok((
            ResumeReport {
                cleared,
                recovery,
                collected,
                usage,
                last_flow_id: last_flow,
            },
            writer,
        ))
    }

    /// Collects every unreferenced blob while no writer runs (a resume),
    /// `gc-rows` at a time. A failure is logged and ends the sweep: it only
    /// means less space was freed.
    fn sweep(&self, lock: &EngineLock) -> GcReport {
        let inner = &self.inner;
        let mut total = GcReport::default();
        let opened = BlobStore::open(&inner.dir, BlobConfig::default())
            .map_err(|e| e.to_string())
            .and_then(|store| {
                open::open_write(&inner.dir, lock)
                    .map(|conn| (store, conn))
                    .map_err(|e| e.to_string())
            });
        let (mut store, mut conn) = match opened {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "no garbage collection before resuming");
                return total;
            }
        };
        loop {
            let started = Instant::now();
            let result = inner
                .gate
                .collect_garbage(&mut store, &mut conn, inner.budget.gc_rows);
            let reply = GcReply {
                result: result.map(|r| r.map_or(GcOutcome::Paused, GcOutcome::Collected)),
                took: started.elapsed(),
            };
            let outcome = inner.core().gc.record(reply);
            match outcome {
                Ok(GcOutcome::Collected(report)) => {
                    total.rows_deleted += report.rows_deleted;
                    total.files_removed += report.files_removed;
                    total.bytes_freed += report.bytes_freed;
                    if report.rows_deleted < u64::from(inner.budget.gc_rows) {
                        return total;
                    }
                }
                Ok(GcOutcome::Paused | GcOutcome::Unsupported) | Err(_) => return total,
            }
        }
    }

    /// Stops the monitor, waiting for it at most [`MONITOR_STOP`], and the
    /// writer (drain, final commit, WAL truncated).
    ///
    /// # Errors
    ///
    /// The writer's error when it failed; `Ok(None)` when no writer was
    /// running.
    pub fn shutdown(mut self) -> Result<Option<ShutdownReport>, Arc<WriteError>> {
        self.stop()
    }

    fn stop(&mut self) -> Result<Option<ShutdownReport>, Arc<WriteError>> {
        let writer = {
            let mut core = self.inner.core();
            core.stop = true;
            let _ = Inner::apply(&mut core, CaptureEvent::Stop);
            core.gc_inflight = None;
            // It holds the project's directory open.
            core.store = None;
            core.writer.take()
        };
        self.inner.wake.notify_all();
        if let Some((monitor, ended)) = self.monitor.take() {
            let ended = ended.into_inner().unwrap_or_else(PoisonError::into_inner);
            if ended.recv_timeout(self.monitor_stop) == Err(RecvTimeoutError::Timeout) {
                // Left behind (bn-1bpsq): it is in one measurement or look,
                // which only read, and ends when that returns.
                tracing::error!(
                    waited = ?self.monitor_stop,
                    "the project's file system does not answer; the engine goes on with its end"
                );
            } else {
                let _ = monitor.join();
            }
        }
        writer.map(Writer::shutdown).transpose()
    }
}

impl Drop for CaptureSupervisor {
    fn drop(&mut self) {
        if self.monitor.is_some()
            && let Err(err) = self.stop()
        {
            tracing::error!(error = %err, "store writer ended with an error");
        }
    }
}
