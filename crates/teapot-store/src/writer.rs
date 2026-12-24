//! The writer thread: the one owner of the write connection (plan 5.4, 6.6).
//!
//! Connection tasks hand records to it through the bounded queue
//! ([`crate::queue`]); it applies them in group commits and publishes counters
//! for `proxy status`. It is a plain thread: nothing here touches the async
//! runtime.
//!
//! # Group commit
//!
//! A batch begins when a record is waiting: `BEGIN IMMEDIATE`, then records
//! are applied as they arrive until the batch holds
//! [`WriterConfig::batch_records`] (500) or [`WriterConfig::batch_window`]
//! (50 ms) has passed since the oldest record in it was queued, then
//! `COMMIT`. Under load every commit carries hundreds of records; when idle a
//! record waits at most the window. Records taken off the queue free room at
//! once, so senders resume while the batch is still being written.
//!
//! bn-2ybe: a caller that waits for its own records to commit (a command
//! that returns a flow id, an active check's `ctx:send`) hurries its mark
//! ([`crate::queue::CommitMark::hurry`]): the open batch commits as soon as
//! that mark is applied, so the wait is one commit, not a window. The window
//! is then the upper bound of a record's wait, not a fixed one. Nobody
//! hurries proxy capture, so its batches are unchanged.
//!
//! Each record is applied inside its own savepoint. A record that does not
//! fit (an unknown flow, a constraint) is rolled back alone, counted
//! ([`WriterStats::rejected_records`], [`WriterStats::last_rejection`]) and
//! logged; the rest of the batch commits. That is a bug in the sender, not
//! lost capture, and it is never silent.
//!
//! # Final flows (bn-1y28)
//!
//! A flow is final once its end record has been applied (any state but `live`
//! and `intercepted`). Paging by time, size or status (`crate::query`) rests on
//! a final flow's sort key never changing, so whatever a caller sends, the
//! writer refuses a record that would change a final flow's status, sizes,
//! time or state: a request or response head, a request or response body (or
//! its chunks, or its end time), a state update, a second end. The record is
//! rolled back alone, counted ([`WriterStats::refused_late_records`]) and
//! logged at warn with the flow ID, once for each kind of record; the rest of
//! the batch is applied.
//!
//! Records that still work after the end, because none of them touches those
//! four: tags and notes and the session name ([`crate::record::Annotation`]),
//! WebSocket messages and the WebSocket mark of an upgraded flow, the heads and
//! bodies of the `request_sent` and `response_sent` messages, and the audit
//! log. A flow a replay derived from another one is linked by its start, not
//! by a later record.
//!
//! # Live bodies (bn-2xer)
//!
//! A streamed body becomes a blob only when it ends: its hash is not known
//! before. So that a body still arriving can be read, and is not lost when
//! the engine is killed, the writer also keeps it in `body_pieces`
//! (`sql/v3_live_bodies.sql`). Once a body has been open for
//! [`WriterConfig::live_body_after`] (1 s), each batch ends by appending, per
//! open body, the bytes captured since its last piece, at most
//! [`LIVE_BYTES_PER_COMMIT`] (4 MiB) over all bodies, and setting
//! `messages.body_observed` (and the flow's size column) to the length so
//! far. The pieces commit with the records that carried the bytes: a reader
//! sees the body up to the last commit, and a kill leaves exactly that
//! prefix, which start-up recovery stores as an `interrupted` body
//! (`crate::recovery`). When the body ends, its pieces are deleted in the
//! same savepoint that stores its blob. The first piece may be empty: it
//! says the body began, so a body that got no byte is still a body.
//!
//! What it costs: nothing for a body that ends within the delay (most do).
//! A longer one has each captured byte written twice, once as a piece and
//! once in its blob, plus one row insert and two updates per body per
//! commit; at most the capture limit per body, and at most 4 MiB per commit,
//! so a batch's own work stays bounded (a body that is behind catches up
//! over the next commits). The pieces are deleted when the body ends; their
//! pages are reused. Reading back what was captured costs a copy of the new
//! bytes (from memory, or from the body's temporary file).
//!
//! # Checkpoints
//!
//! The write connection runs with `wal_autocheckpoint = 0`, so a `COMMIT`
//! never runs a checkpoint. Two kinds of checkpoint run instead:
//!
//! - **Passive, on a timer.** A second thread (`teapot-checkpoint`) with its
//!   own connection runs `wal_checkpoint(PASSIVE)` every
//!   [`WriterConfig::checkpoint_interval`] when something was committed since
//!   the last one. A passive checkpoint takes no lock that a writer needs and
//!   does not wait for readers, so the commit path never waits on it. It
//!   copies committed pages into the database and syncs it, which bounds what
//!   a power loss can take (see "Durability"), and does most of the copying
//!   for the restart below.
//! - **Restart, on the writer thread (bn-1rq).** Copying is not enough: the
//!   WAL only starts again from its beginning when a write transaction
//!   *begins* on a fully checkpointed log with no reader using it (SQLite
//!   `walRestartLog`: the writer's read snapshot must be on read mark 0).
//!   Under sustained capture the next `BEGIN` follows a `COMMIT` by
//!   microseconds, so a checkpoint on another thread never finishes in the
//!   gap and the WAL grew without bound (25 to 65 KB a flow;
//!   `notes/m1-storage-benchmark.md`, finding 1). So before every batch (and
//!   every control call), when the `-wal` file has reached
//!   [`WriterConfig::wal_checkpoint_bytes`] (16 MiB), the writer runs
//!   `wal_checkpoint(RESTART)` on its own connection with no transaction
//!   open. There is no other writer to wait for, and from the threshold on
//!   no other checkpoint either: SQLite runs one checkpoint at a time, and a
//!   checkpoint that finds another one running is busy at once, without
//!   asking its busy handler, so the passive thread starts none while the
//!   WAL is at or past the threshold (bn-1ppn: on a slow disk its syncs held
//!   the checkpoint lock most of the time, and the WAL passed its cap with no
//!   reader in the way). Readers still on the WAL make it busy: under twice
//!   the threshold the writer waits for nobody (a restart is tried again
//!   before every batch, and readers come and go); past twice the threshold
//!   it waits for a passive checkpoint already running to end (one copy and
//!   sync, once) and for the readers, at most [`CHECKPOINT_WAIT`] (100 ms;
//!   readers keep their transactions short, plan 5.4). Waiting costs the
//!   queued records that long, so it is kept for a WAL that the readers have
//!   kept from restarting. When it completes, the `BEGIN IMMEDIATE` that
//!   follows starts on read mark 0 and the transaction's frames go to the
//!   start of the WAL. When it is busy, nothing is lost: the writer tries
//!   again before its next batch. `journal_size_limit` is half the
//!   threshold, so the file shrinks back on the first commit after a
//!   restart. Sizes are counted from the file, which is what the disk budget
//!   sees.
//!
//!   **What is promised.** The cap is four times the threshold (64 MiB;
//!   [`WriterStats::wal_cap`]), and it is not a hard bound: SQLite cannot
//!   restart a WAL that a reader's snapshot still needs, and a writer that
//!   waited for readers without bound would stall capture (plan 5.4). So:
//!   past twice the threshold the WAL grows only by batches whose restart
//!   waited the whole [`CHECKPOINT_WAIT`] for a reader
//!   ([`WriterStats::wal_restart_expired`]); with readers that come and go
//!   it stays under the cap; a reader that holds one snapshot keeps it
//!   growing for as long as it holds it; and the first batch after no
//!   reader holds a snapshot in the WAL any more restarts it, and that
//!   batch's commit brings the file back under the threshold. `proxy status` shows the size, the cap and a warning
//!   past it.
//!
//! On a clean shutdown the writer runs `wal_checkpoint(TRUNCATE)` after its
//! last commit. The indexer's connection (bn-2r0) also sets
//! `wal_autocheckpoint = 0`.
//!
//! # Durability
//!
//! `synchronous = NORMAL` in WAL mode: a `COMMIT` appends to the WAL without
//! an fsync, and the WAL is synced at each checkpoint.
//!
//! - A process crash (kill, abort, panic) loses nothing committed: the WAL is
//!   in the OS page cache and is replayed on the next open. The batch being
//!   written is lost whole, never half: it has no commit frame.
//! - A power loss or kernel crash may lose the transactions committed since
//!   the last checkpoint (at most about one checkpoint interval), and never
//!   corrupts the database. A restart checkpoint syncs the WAL and the
//!   database before the WAL is reused, like any checkpoint.
//! - A process crash during a checkpoint loses nothing: the checkpoint only
//!   copies committed pages, and the WAL is replayed again on the next open.
//! - What was queued but not yet taken into a batch is lost in either case.
//!   The queue bounds how much that can be.
//!
//! # Failure
//!
//! | Error | What happens |
//! |---|---|
//! | `SQLITE_BUSY` / `SQLITE_LOCKED` at `BEGIN` or `COMMIT` (another connection holds the write lock) | Retried with backoff. Nothing has been applied, so retrying is safe. After [`WriterConfig::stall_limit`] without success: [`WriteError::Stalled`], below |
//! | A record that does not fit (constraint, unknown flow, bad state) | That record is rejected (see above); the batch goes on |
//! | Disk full (`SQLITE_FULL`, `ENOSPC`), I/O error, corruption, anything else | The batch is rolled back and the writer fails |
//! | The budget guard refuses the batch before `COMMIT` (bn-ndu) | The batch is rolled back and the writer fails with [`WriteError::Budget`] |
//!
//! A failed writer is a state, not a dead thread nobody noticed: the error is
//! kept in [`WriterState::Failed`], every queued record is discarded and
//! counted ([`WriterStats::discarded_records`]), every waiting sender is woken
//! and gets its record back with the error, every later send is refused at
//! once, and [`Writer::shutdown`] returns the error. The proxy keeps relaying
//! without capture. A failed writer does not resume: the persistent
//! capture-failed state, the disk budget and resuming with a new [`Writer`]
//! are `crate::budget::CaptureSupervisor`'s (bn-ndu).
//!
//! A panic on the writer thread is turned into the same failure.
//!
//! # Supervision (bn-ndu)
//!
//! `crate::budget::CaptureSupervisor` owns the writer in the engine. It gives
//! the writer a budget guard, checked before every `COMMIT` with the batch's
//! bytes: a batch that would take the project past its disk budget is rolled
//! back and the writer fails with [`WriteError::Budget`], before SQLite meets
//! a full disk. The supervisor can also fail the writer from outside
//! (its timer saw the budget reached), which refuses and discards like any
//! other failure. A new writer it starts continues the flow IDs of the old
//! one.
//!
//! # Control calls (bn-ndu)
//!
//! [`Writer::request_gc`] leaves a blob garbage collection for the writer
//! thread, which owns the blob store and the write connection. It runs
//! between batches, never inside one: a waiting call is taken before the next
//! batch begins, so it waits for at most the batch being written, and a
//! record waits for at most one collection (bounded by its row limit) on top
//! of the batch window. It goes through `crate::backup::GcGate`, so it does
//! nothing while a backup holds the gate.
//!
//! The indexer (bn-2r0, `crate::index`) hands its full-text index batches to
//! the writer the same way (`Control::Index`), so index rows are written
//! between capture batches by the one writing connection; the indexer keeps
//! each batch small and paces them by the writer's load.
//!
//! # Shutdown
//!
//! [`Writer::stop`] refuses new records and wakes waiting senders at once
//! (stop is acted on while the queue is full). The writer then drains what
//! was accepted, closes bodies still open as `interrupted`, commits, stops the
//! checkpoint thread and truncates the WAL. [`Writer::shutdown`] stops and
//! joins; dropping a [`Writer`] does the same. Neither can hang: the drain is
//! bounded by the queue bounds, and a writer that cannot commit fails after
//! the stall limit.
//!
//! Time: the batch window and the counters use the monotonic clock
//! (`Instant`). The engine's lab clock does not reach this thread; record
//! timestamps come from the engine in the records.
//!
//! Owner: bn-2m6.

mod apply;
pub mod blob_store;
mod live;
mod mask;
// bn-272e: noise classes in the writer.
pub mod noise;
pub mod sink;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode};

pub use self::blob_store::StoreBlobs;
pub use self::sink::{BlobSink, BodyKey, OpenBody, SinkError, StoredBlob};
use crate::backup::GcGate;
use crate::blob::{BlobConfig, BlobStore};
use crate::budget::{BudgetGuard, BudgetLimit, GcError, GcOutcome, GcReply};
use crate::config::writer::BadWriterConfig;
pub use crate::config::writer::WriterConfig;
use crate::lock::EngineLock;
use crate::open::{self, OpenError};
use crate::progress::step;
use crate::project::ProjectDir;
use crate::project::StoreLoss;
use crate::queue::{Intake, Queued, Sender, Shared, Wait};

/// Busy timeout of the writer's own connection. Short, so the writer's retry
/// loop (which watches the stall limit) is in control rather than SQLite's.
const WRITER_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// Longest pause between retries of a busy `BEGIN` or `COMMIT`.
const MAX_BACKOFF: Duration = Duration::from_millis(50);

/// The longest the writer's restart checkpoint waits for readers (bn-1rq).
///
/// It waits only once the WAL has reached twice
/// [`WriterConfig::wal_checkpoint_bytes`], and gives up until the next batch
/// after this long; below that it does not wait at all. Records wait at most
/// this long on top of the batch window for it.
pub const CHECKPOINT_WAIT: Duration = Duration::from_millis(100);

/// The most bytes of live bodies the writer keeps as pieces in one commit
/// (see "Live bodies" in the module docs). A body further behind catches up
/// over the next commits.
pub const LIVE_BYTES_PER_COMMIT: usize = 4 * 1024 * 1024;

/// The busy handler's sleep while the restart checkpoint waits.
const CHECKPOINT_POLL: Duration = Duration::from_millis(1);

/// Set in a test child process: abort while the restart checkpoint waits
/// for a reader (after it has copied the WAL into the database).
#[cfg(test)]
pub(crate) const ABORT_IN_CHECKPOINT: &str = "TEAPOT_WRITER_ABORT_IN_CHECKPOINT";

/// Why the writer failed. Capture has stopped.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The disk (or the database's page limit) is full.
    #[error("the disk is full: {0}")]
    DiskFull(String),
    /// The writer could not begin or commit a transaction for this long,
    /// because another connection held the database's write lock.
    #[error("the project database has been locked by another connection for {}s", .0.as_secs())]
    Stalled(Duration),
    /// An I/O error from SQLite or the blob store.
    #[error("I/O error writing the project: {0}")]
    Io(String),
    /// Any other SQLite failure (corruption, read-only file, ...).
    #[error("project database: {0}")]
    Sqlite(#[source] rusqlite::Error),
    /// A constraint failed at `COMMIT` (a deferred foreign key), so the
    /// batch as a whole could not be committed.
    #[error("the batch broke a database constraint: {0}")]
    Constraint(String),
    /// The writer thread panicked.
    #[error("the store writer thread panicked")]
    Panicked,
    /// The project reached its disk budget (bn-ndu): capture stopped before
    /// the disk filled.
    #[error("the disk budget is exhausted: {0}")]
    Budget(BudgetLimit),
    /// The store was removed or replaced under the engine (bn-2025i).
    #[error("{0}")]
    StoreGone(StoreLoss),
}

/// The writer could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The settings are unusable.
    #[error(transparent)]
    Config(#[from] BadWriterConfig),
    /// A connection could not be opened.
    #[error(transparent)]
    Open(#[from] OpenError),
    /// A pragma or the flow ID seed query failed.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The blob directory is unusable.
    #[error(transparent)]
    Blob(crate::blob::BlobError),
    /// The thread could not be spawned.
    #[error("cannot start the store writer thread: {0}")]
    Spawn(#[source] io::Error),
}

/// Where the writer is in its life.
#[derive(Debug, Clone)]
pub enum WriterState {
    /// Accepting records.
    Running,
    /// Stop was asked; draining what was accepted.
    Stopping,
    /// Done after a clean stop.
    Stopped,
    /// Failed; capture has stopped.
    Failed(Arc<WriteError>),
}

impl WriterState {
    /// `running`, `stopping`, `stopped` or `failed`, for status output.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Failed(_) => "failed",
        }
    }
}

/// The writer's numbers for `proxy status` (plan 5.4; bn-1du shows them).
#[derive(Debug, Clone)]
pub struct WriterStats {
    /// State.
    pub state: WriterState,
    /// Records queued and not yet taken by the writer.
    pub queued_records: usize,
    /// Control calls queued for the writer between batches.
    pub queued_control_jobs: usize,
    /// Reserved job-row calls awaiting the writer.
    pub queued_priority_jobs: usize,
    /// Ordinary calls waiting for bounded queue admission.
    pub waiting_control_jobs: usize,
    /// Their bytes ([`crate::record::Record::cost`]).
    pub queued_bytes: usize,
    /// The record bound.
    pub queue_records_limit: usize,
    /// The byte bound.
    pub queue_bytes_limit: usize,
    /// How long the oldest record not yet committed (queued, or in the batch
    /// being written) has waited. `None` when everything is committed.
    pub oldest_uncommitted: Option<Duration>,
    /// Records committed since start.
    pub committed_records: u64,
    /// Transactions committed since start.
    pub committed_batches: u64,
    /// Records rejected on their own (a sender bug; see the module docs).
    pub rejected_records: u64,
    /// Why the last one was rejected.
    pub last_rejection: Option<String>,
    /// Records refused because they would have changed the status, size, time
    /// or state of a flow that had already ended (bn-1y28; module docs,
    /// "Final flows"). A sender bug, counted apart from
    /// [`WriterStats::rejected_records`].
    pub refused_late_records: u64,
    /// Records discarded because the writer failed.
    pub discarded_records: u64,
    /// Sends refused because the queue was full (backpressure events).
    pub full_events: u64,
    /// Busy retries of `BEGIN` or `COMMIT`.
    pub busy_retries: u64,
    /// Passive checkpoints run.
    pub checkpoints: u64,
    /// Restart checkpoints the writer thread completed (bn-1rq).
    pub wal_restarts: u64,
    /// Restart checkpoints that were busy and are retried at a later batch.
    pub wal_restart_busy: u64,
    /// Of those, the ones that waited the whole [`CHECKPOINT_WAIT`] for
    /// readers (bn-1ppn): a reader held a snapshot that long. Past twice the
    /// threshold the WAL grows only by these (module docs, "Checkpoints").
    pub wal_restart_expired: u64,
    /// The `-wal` file's size when the writer last looked (before each
    /// batch), in bytes.
    pub wal_bytes: u64,
    /// The stated WAL cap: four times [`WriterConfig::wal_checkpoint_bytes`].
    /// Only a reader that holds a snapshot keeps the WAL past it, and a
    /// health view warns then.
    pub wal_cap: u64,
    /// Duration of the last commit (blob durability and rows, and `COMMIT`).
    pub last_commit: Duration,
    /// The longest commit so far.
    pub max_commit: Duration,
    /// The last flow ID given out.
    pub last_flow_id: u64,
}

/// What a clean shutdown did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Records committed over the writer's life.
    pub committed_records: u64,
    /// True when the final `wal_checkpoint(TRUNCATE)` emptied the WAL (false
    /// when a reader still held a snapshot).
    pub wal_truncated: bool,
}

impl Shared {
    pub(crate) fn stats(&self) -> WriterStats {
        let depth = self.depth();
        let c = &self.counters;
        let get = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        let state = match self.intake() {
            Intake::Failed(err) => WriterState::Failed(err),
            Intake::Open => WriterState::Running,
            Intake::Stopping if self.finished.load(Ordering::Acquire) => WriterState::Stopped,
            Intake::Stopping => WriterState::Stopping,
        };
        WriterStats {
            state,
            queued_records: depth.records,
            queued_control_jobs: depth.control_jobs,
            queued_priority_jobs: depth.priority_jobs,
            waiting_control_jobs: depth.waiting_jobs,
            queued_bytes: depth.bytes,
            queue_records_limit: self.max_records,
            queue_bytes_limit: self.max_bytes,
            oldest_uncommitted: depth.oldest,
            committed_records: get(&c.committed_records),
            committed_batches: get(&c.committed_batches),
            rejected_records: get(&c.rejected_records),
            last_rejection: self
                .last_rejection
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            refused_late_records: get(&c.refused_late_records),
            discarded_records: get(&c.discarded_records),
            full_events: get(&c.full),
            busy_retries: get(&c.busy_retries),
            checkpoints: get(&c.checkpoints),
            wal_restarts: get(&c.wal_restarts),
            wal_restart_busy: get(&c.wal_restart_busy),
            wal_restart_expired: get(&c.wal_restart_expired),
            wal_bytes: get(&c.wal_bytes),
            wal_cap: get(&c.wal_cap),
            last_commit: Duration::from_micros(get(&c.last_commit_us)),
            max_commit: Duration::from_micros(get(&c.max_commit_us)),
            last_flow_id: self.last_flow(),
        }
    }
}

impl Sender {
    /// The writer's counters (the same as [`Writer::stats`]).
    #[must_use]
    pub fn stats(&self) -> WriterStats {
        self.shared.stats()
    }
}

/// The running writer. Dropping it stops the writer and waits for it (see
/// "Shutdown" in the module docs).
#[derive(Debug)]
pub struct Writer {
    noise: noise::NoiseSlot,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<Result<ShutdownReport, Arc<WriteError>>>>,
}

impl Writer {
    /// Opens the write connections (proof of being the engine: the held
    /// lock) and the project's blob store, and starts the writer and
    /// checkpoint threads. Bodies go to the blob store ([`StoreBlobs`]).
    ///
    /// # Errors
    ///
    /// [`StartError`] for bad settings, an open failure, an unusable blob
    /// directory or a failed spawn.
    pub fn start(
        dir: &ProjectDir,
        lock: &EngineLock,
        config: WriterConfig,
        blobs: BlobConfig,
    ) -> Result<Self, StartError> {
        Self::start_supervised(dir, lock, config, blobs, Supervision::default())
    }

    /// As [`Writer::start`], under a supervisor (bn-ndu).
    pub(crate) fn start_supervised(
        dir: &ProjectDir,
        lock: &EngineLock,
        config: WriterConfig,
        blobs: BlobConfig,
        supervision: Supervision,
    ) -> Result<Self, StartError> {
        let mut store = BlobStore::open(dir, blobs).map_err(StartError::Blob)?;
        store.hold_dir().map_err(StartError::Blob)?;
        config.validate()?;
        let conn = open::open_write(dir, lock)?;
        let checkpoint = open::open_write(dir, lock)?;
        Self::spawn_supervised(
            conn,
            checkpoint,
            config,
            StoreBlobs::new(store),
            supervision,
        )
    }

    /// As [`Writer::start`], with another [`BlobSink`] (tests inject faults
    /// with one).
    ///
    /// # Errors
    ///
    /// As [`Writer::start`].
    pub fn start_with<S: BlobSink>(
        dir: &ProjectDir,
        lock: &EngineLock,
        config: WriterConfig,
        sink: S,
    ) -> Result<Self, StartError> {
        config.validate()?;
        let conn = open::open_write(dir, lock)?;
        let checkpoint = open::open_write(dir, lock)?;
        Self::spawn(conn, checkpoint, config, sink)
    }

    /// Starts on connections already opened (tests set limits on them).
    pub(crate) fn spawn<S: BlobSink>(
        conn: Connection,
        checkpoint: Connection,
        config: WriterConfig,
        sink: S,
    ) -> Result<Self, StartError> {
        Self::spawn_supervised(conn, checkpoint, config, sink, Supervision::default())
    }

    /// As [`Writer::spawn`], under a supervisor (bn-ndu).
    pub(crate) fn spawn_supervised<S: BlobSink>(
        conn: Connection,
        checkpoint: Connection,
        config: WriterConfig,
        sink: S,
        supervision: Supervision,
    ) -> Result<Self, StartError> {
        config.validate()?;
        conn.busy_timeout(WRITER_BUSY_TIMEOUT)?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        let limit = i64::try_from(config.wal_checkpoint_bytes / 2).unwrap_or(i64::MAX);
        conn.pragma_update(None, "journal_size_limit", limit)?;
        conn.set_prepared_statement_cache_capacity(64);
        checkpoint.pragma_update(None, "wal_autocheckpoint", 0)?;
        let last_flow = last_flow_id(&conn)?.max(supervision.flow_floor);
        let shared = Arc::new(Shared::new(
            config.queue_records,
            config.queue_bytes,
            last_flow,
        ));
        shared.counters.wal_cap.store(
            config.wal_checkpoint_bytes.saturating_mul(4),
            Ordering::Relaxed,
        );
        let turn = Arc::new(CheckpointTurn::default());
        let checkpointer =
            Checkpointer::start(checkpoint, Arc::clone(&shared), Arc::clone(&turn), &config)?;
        let wal = conn
            .path()
            .map(|db| open::side_files(std::path::Path::new(db))[0].clone());
        let noise_slot = supervision.noise.clone();
        let run = Run {
            conn,
            wal,
            wal_seen: 0,
            turn,
            sink,
            shared: Arc::clone(&shared),
            config,
            pending: BTreeMap::new(),
            uncommitted: 0,
            uncommitted_bytes: 0,
            changed_flows: std::collections::BTreeSet::new(),
            guard: supervision.guard,
            noise: supervision.noise,
            late_logged: std::collections::BTreeSet::new(),
        };
        let guard_shared = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("teapot-writer".to_owned())
            .spawn(move || {
                let guard = PanicGuard(Some(guard_shared));
                let out = run.run(checkpointer);
                guard.disarm();
                out
            })
            .map_err(StartError::Spawn)?;
        Ok(Self {
            noise: noise_slot,
            shared,
            thread: Some(thread),
        })
    }

    /// Where the noise classifier this writer uses is set (bn-272e). A
    /// supervised writer shares its supervisor's slot.
    #[must_use]
    pub fn noise_slot(&self) -> noise::NoiseSlot {
        self.noise.clone()
    }

    /// A sender for connection tasks.
    #[must_use]
    pub fn sender(&self) -> Sender {
        Sender {
            shared: Arc::clone(&self.shared),
        }
    }

    /// The counters for `proxy status`.
    #[must_use]
    pub fn stats(&self) -> WriterStats {
        self.shared.stats()
    }

    /// Asks the writer to stop, without waiting: new records are refused and
    /// waiting senders woken at once; what was accepted is still written.
    pub fn stop(&self) {
        self.shared.stop();
    }

    /// Asks the writer thread to collect up to `max` unreferenced blobs
    /// through `gate`, between batches (see "Control calls" in the module
    /// docs). The reply arrives on the returned receiver; it is dropped
    /// without a reply when the writer stops or fails first.
    ///
    /// # Errors
    ///
    /// [`GcError::Busy`] when a collection is already waiting, and
    /// [`GcError::WriterGone`] when the writer is not accepting records.
    pub fn request_gc(
        &self,
        gate: GcGate,
        max: u32,
    ) -> Result<std::sync::mpsc::Receiver<GcReply>, GcError> {
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        match self.shared.request(Control::Gc { gate, max, reply }) {
            Ok(()) => Ok(rx),
            Err(_) if matches!(self.shared.intake(), Intake::Open) => Err(GcError::Busy),
            Err(_) => Err(GcError::WriterGone),
        }
    }

    /// Leaves `job` for the writer thread to run between batches, on its
    /// own connection (bn-pfv: deleting and annotating flows, so the one
    /// writer stays the only writer).
    ///
    /// # Errors
    ///
    /// [`GcError::WriterGone`] when the writer is not accepting records, or
    /// [`GcError::Busy`] when its bounded queue is full. The job is handed back.
    pub fn request_job(&self, job: WriterJob) -> Result<(), (GcError, WriterJob)> {
        self.request_job_with_priority(job, false)
    }

    pub(crate) fn job_admission(&self, job: WriterJob, priority: bool) -> JobAdmission {
        JobAdmission {
            shared: std::sync::Arc::clone(&self.shared),
            ticket: None,
            job: Some(if priority {
                Control::PriorityJob(job)
            } else {
                Control::Job(job)
            }),
            priority,
        }
    }

    /// Enqueues a job-row write ahead of ordinary control calls.
    ///
    /// # Errors
    ///
    /// Returns the job if the writer is unavailable or its priority queue is full.
    pub fn request_priority_job(&self, job: WriterJob) -> Result<(), (GcError, WriterJob)> {
        self.request_job_with_priority(job, true)
    }

    fn request_job_with_priority(
        &self,
        job: WriterJob,
        priority: bool,
    ) -> Result<(), (GcError, WriterJob)> {
        let control = if priority {
            Control::PriorityJob(job)
        } else {
            Control::Job(job)
        };
        match self.shared.request(control) {
            Ok(()) => Ok(()),
            Err(control) => {
                let (Control::Job(job) | Control::PriorityJob(job)) = control else {
                    unreachable!("request hands back the control call it was given");
                };
                if matches!(self.shared.intake(), Intake::Open) {
                    Err((GcError::Busy, job))
                } else {
                    Err((GcError::WriterGone, job))
                }
            }
        }
    }

    /// Fails the writer from outside (bn-ndu: the budget was reached on the
    /// supervisor's timer): new records are refused, queued ones discarded
    /// and counted, waiting senders released, as for any failure. A batch
    /// being written still commits. No effect on a writer already failed.
    pub(crate) fn fail_capture(&self, err: WriteError) {
        self.fail_capture_unsaid(err)();
    }

    /// [`Self::fail_capture`]; the caller logs it, by calling what this
    /// gives.
    pub(crate) fn fail_capture_unsaid(&self, err: WriteError) -> impl FnOnce() + use<> {
        let failed = (!matches!(self.shared.intake(), Intake::Failed(_))).then(|| {
            let err = Arc::new(err);
            (self.shared.fail(Arc::clone(&err)), err)
        });
        move || {
            if let Some((discarded, err)) = failed {
                tracing::error!(error = %err, discarded, "capture stopped");
            }
        }
    }

    /// Stops the writer and waits for it: drain, final commit, checkpoint
    /// thread joined, WAL truncated.
    ///
    /// # Errors
    ///
    /// The [`WriteError`] the writer failed with, before or during the drain.
    pub fn shutdown(mut self) -> Result<ShutdownReport, Arc<WriteError>> {
        self.join()
    }

    fn join(&mut self) -> Result<ShutdownReport, Arc<WriteError>> {
        self.shared.stop();
        let Some(thread) = self.thread.take() else {
            return Err(Arc::new(WriteError::Panicked));
        };
        thread
            .join()
            .unwrap_or_else(|_| Err(Arc::new(WriteError::Panicked)))
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.thread.is_some()
            && let Err(err) = self.join()
        {
            tracing::error!(error = %err, "store writer ended with an error");
        }
    }
}

/// Fails the queue if the writer thread unwinds, so no sender waits forever.
struct PanicGuard(Option<Arc<Shared>>);

impl PanicGuard {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for PanicGuard {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            shared.fail(Arc::new(WriteError::Panicked));
            shared.finished.store(true, Ordering::Release);
            shared.notify_watchers();
        }
    }
}

/// The highest flow ID ever used: AUTOINCREMENT's sequence, or the largest
/// row, whichever is higher.
fn last_flow_id(conn: &Connection) -> rusqlite::Result<u64> {
    let last: i64 = conn.query_row(
        "SELECT max(coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'flows'), 0), \
                    coalesce((SELECT max(id) FROM flows), 0))",
        [],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(last).unwrap_or(0))
}

/// What a supervisor (`crate::budget`) gives a writer it starts.
#[derive(Debug, Default)]
pub(crate) struct Supervision {
    /// Flow IDs start after this one (the last ID a previous writer gave
    /// out), so a resumed capture never reuses an ID.
    pub(crate) flow_floor: u64,
    /// Checked before every `COMMIT`.
    pub(crate) guard: Option<Arc<BudgetGuard>>,
    /// The noise classifier the engine fills in (bn-272e).
    pub(crate) noise: noise::NoiseSlot,
}

/// A function the writer thread runs between batches, on its own connection
/// and blob store (`None` for a sink with no store). It reports its result
/// itself, through a channel it captured.
pub struct WriterJob(Box<JobFn>);

/// Cancels a queued call when its waiter goes away. Taking the call and
/// cancelling it are serialized by the queue lock.
pub(crate) struct ControlGuard {
    shared: std::sync::Weak<crate::queue::Shared>,
    id: Option<u64>,
}

pub(crate) struct JobAdmission {
    shared: std::sync::Arc<crate::queue::Shared>,
    ticket: Option<u64>,
    job: Option<Control>,
    priority: bool,
}

struct AdmissionWake(std::thread::Thread);

impl std::task::Wake for AdmissionWake {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.0.unpark();
    }
}

impl JobAdmission {
    /// Waits on a plain thread, retaining the same FIFO ticket as async callers.
    pub(crate) fn wait(mut self, timeout: Duration) -> Result<ControlGuard, GcError> {
        let waker =
            std::task::Waker::from(std::sync::Arc::new(AdmissionWake(std::thread::current())));
        let mut cx = std::task::Context::from_waker(&waker);
        let started = Instant::now();
        loop {
            if started.elapsed() >= timeout {
                return Err(GcError::Busy);
            }
            if let std::task::Poll::Ready(result) =
                std::future::Future::poll(std::pin::Pin::new(&mut self), &mut cx)
            {
                return result;
            }
            let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
                return Err(GcError::Busy);
            };
            if remaining.is_zero() {
                return Err(GcError::Busy);
            }
            std::thread::park_timeout(remaining);
        }
    }
}

impl std::future::Future for JobAdmission {
    type Output = Result<ControlGuard, GcError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = &mut *self;
        match this
            .shared
            .poll_job_admission(&mut this.ticket, &mut this.job, cx.waker())
        {
            std::task::Poll::Ready(Ok(id)) => std::task::Poll::Ready(Ok(ControlGuard {
                shared: std::sync::Arc::downgrade(&this.shared),
                id: Some(id),
            })),
            std::task::Poll::Ready(Err(_)) => std::task::Poll::Ready(Err(GcError::WriterGone)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl Drop for JobAdmission {
    fn drop(&mut self) {
        if let Some(id) = self.ticket.take() {
            self.shared.cancel_job_waiter(id, self.priority);
        }
    }
}

impl ControlGuard {
    /// Returns true when the job was still pending and was removed.
    pub(crate) fn withdraw(&mut self) -> bool {
        let Some(id) = self.id.take() else {
            return false;
        };
        self.shared
            .upgrade()
            .is_some_and(|shared| shared.cancel_control(id))
    }
}

impl Drop for ControlGuard {
    fn drop(&mut self) {
        self.withdraw();
    }
}

/// A writer job's value and the flow IDs changed by its committed work.
pub struct WriterJobOutcome<T> {
    /// The value returned to the caller.
    pub value: T,
    /// IDs to re-read; a missing row represents a deletion.
    pub changes: Vec<teapot_core::flow::FlowId>,
    /// A committed change cannot be represented by an exact bounded key set.
    pub invalidate: bool,
}

impl<T> WriterJobOutcome<T> {
    /// A job that cannot affect flows or their filter membership.
    pub const fn no_flow_change(value: T) -> Self {
        Self {
            value,
            changes: Vec::new(),
            invalidate: false,
        }
    }

    /// A job with the exact affected flow IDs.
    pub const fn changed(value: T, changes: Vec<teapot_core::flow::FlowId>) -> Self {
        Self {
            value,
            changes,
            invalidate: false,
        }
    }

    /// Force subscribers to reload when the affected keys cannot be known.
    pub const fn invalidated(value: T) -> Self {
        Self {
            value,
            changes: Vec::new(),
            invalidate: true,
        }
    }
}

type JobFn = dyn FnOnce(&mut Connection, Option<&mut BlobStore>) -> WriterJobOutcome<()> + Send;

impl WriterJob {
    /// Wraps a job that explicitly reports its committed flow changes.
    /// An old unannotated closure is rejected at compile time:
    ///
    /// ```compile_fail
    /// use teapot_store::writer::WriterJob;
    /// let _ = WriterJob::new(|_, _| {});
    /// ```
    #[must_use]
    pub fn new(
        job: impl FnOnce(&mut Connection, Option<&mut BlobStore>) -> WriterJobOutcome<()>
        + Send
        + 'static,
    ) -> Self {
        Self(Box::new(job))
    }

    /// Construct a job explicitly known not to affect flow rows or filters.
    pub fn no_flow_change(
        job: impl FnOnce(&mut Connection, Option<&mut BlobStore>) + Send + 'static,
    ) -> Self {
        Self::new(move |conn, blobs| {
            job(conn, blobs);
            WriterJobOutcome::no_flow_change(())
        })
    }
}

impl std::fmt::Debug for WriterJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WriterJob")
    }
}

/// A call the writer thread runs between batches.
#[derive(Debug)]
pub(crate) enum Control {
    /// Collect up to `max` unreferenced blobs through `gate`.
    Gc {
        gate: GcGate,
        max: u32,
        reply: std::sync::mpsc::SyncSender<GcReply>,
    },
    /// Run a caller's function on the writer's connection and blob store (a
    /// delete or an annotation of existing flows: bn-pfv).
    Job(WriterJob),
    /// A job-row write, served before ordinary queued control calls.
    PriorityJob(WriterJob),
    /// Write one batch of full-text index rows (bn-2r0, `crate::index`).
    Index {
        batch: Box<crate::index::IndexBatch>,
        reply: std::sync::mpsc::SyncSender<crate::index::IndexReply>,
    },
}

/// How a failure is handled.
#[derive(Debug)]
pub(crate) enum Fault {
    /// The database is locked by another connection: retry (only at `BEGIN`
    /// and `COMMIT`).
    Busy(rusqlite::Error),
    /// This record does not fit: roll it back alone.
    Reject(String),
    /// This record would change a flow that has ended (bn-1y28): roll it back
    /// alone, count it and log it once per kind.
    Late {
        /// What kind of record it was.
        kind: &'static str,
        /// The flow.
        flow: teapot_core::flow::FlowId,
    },
    /// The writer fails.
    Fatal(WriteError),
}

impl From<rusqlite::Error> for Fault {
    fn from(err: rusqlite::Error) -> Self {
        match err.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy(err),
            Some(ErrorCode::ConstraintViolation | ErrorCode::TypeMismatch | ErrorCode::TooBig) => {
                Self::Reject(err.to_string())
            }
            Some(ErrorCode::DiskFull) => Self::Fatal(WriteError::DiskFull(err.to_string())),
            Some(ErrorCode::SystemIoFailure) => Self::Fatal(WriteError::Io(err.to_string())),
            Some(_) => Self::Fatal(WriteError::Sqlite(err)),
            // Not from SQLite: a value that could not be converted.
            None => match err {
                rusqlite::Error::ToSqlConversionFailure(_)
                | rusqlite::Error::IntegralValueOutOfRange(..) => Self::Reject(err.to_string()),
                err => Self::Fatal(WriteError::Sqlite(err)),
            },
        }
    }
}

impl From<SinkError> for Fault {
    fn from(err: SinkError) -> Self {
        match err {
            SinkError::Sqlite(err) => err.into(),
            SinkError::Io(err) if err.kind() == io::ErrorKind::StorageFull => {
                Self::Fatal(WriteError::DiskFull(err.to_string()))
            }
            SinkError::Io(err) => Self::Fatal(WriteError::Io(err.to_string())),
        }
    }
}

impl Fault {
    /// A busy error outside `BEGIN`/`COMMIT` cannot be retried safely.
    fn fatal(self) -> WriteError {
        match self {
            Self::Fatal(err) => err,
            Self::Busy(err) => WriteError::Sqlite(err),
            Self::Reject(text) => WriteError::Constraint(text),
            Self::Late { kind, flow } => {
                WriteError::Constraint(format!("a late {kind} record for flow {flow}"))
            }
        }
    }
}

/// The writer thread's state.
struct Run<S> {
    conn: Connection,
    /// The `-wal` file (`None` for an in-memory database).
    wal: Option<std::path::PathBuf>,
    /// Its size when last looked at.
    wal_seen: u64,
    /// Who may checkpoint: the passive thread, or (past the threshold) only
    /// this thread.
    turn: Arc<CheckpointTurn>,
    sink: S,
    shared: Arc<Shared>,
    config: WriterConfig,
    /// Streamed bodies with chunks in the sink and no end yet, and what of
    /// each is kept as pieces (`live`).
    pending: BTreeMap<BodyKey, live::Streaming>,
    /// Records applied in the open transaction.
    uncommitted: u64,
    /// Their queue cost in bytes, for the budget guard.
    uncommitted_bytes: u64,
    /// Flow IDs changed by accepted records in the current transaction.
    changed_flows: std::collections::BTreeSet<teapot_core::flow::FlowId>,
    /// The budget guard (bn-ndu), when supervised.
    guard: Option<Arc<BudgetGuard>>,
    /// Where noise classes come from (bn-272e).
    noise: noise::NoiseSlot,
    /// Kinds of late record already logged (bn-1y28).
    late_logged: std::collections::BTreeSet<&'static str>,
}

impl<S: BlobSink> Run<S> {
    fn run(mut self, checkpointer: Checkpointer) -> Result<ShutdownReport, Arc<WriteError>> {
        let out = self.serve();
        checkpointer.stop();
        let out = out.and_then(|()| self.finish());
        let out = out.map_err(|err| {
            let err = Arc::new(err);
            let discarded = self.shared.fail(Arc::clone(&err));
            tracing::error!(error = %err, discarded, "store writer failed; capture stopped");
            err
        });
        self.shared.finished.store(true, Ordering::Release);
        // bn-32s: marks still pending are now lost; tell the watchers.
        self.shared.notify_watchers();
        out
    }

    /// Batches until stopped and drained.
    fn serve(&mut self) -> Result<(), WriteError> {
        loop {
            match self.shared.wait_for_work(None) {
                Wait::Work => {
                    self.restart_wal_if_due();
                    self.batch()?;
                }
                Wait::Control => {
                    self.restart_wal_if_due();
                    self.control();
                    step();
                }
                Wait::Stopped => return Ok(()),
                // `Hurried` is reported only inside a batch.
                Wait::Timeout | Wait::Hurried => {}
            }
        }
    }

    /// Runs the waiting control call, between batches. A failed collection
    /// is reported to its caller and does not fail the writer: nothing it
    /// did is half-done (its rows are deleted in their own transaction).
    fn control(&mut self) {
        let Some(control) = self.shared.take_control() else {
            return;
        };
        match control {
            Control::Gc { gate, max, reply } => {
                let started = Instant::now();
                let result = match self.sink.blob_store() {
                    None => Ok(GcOutcome::Unsupported),
                    Some(store) => gate
                        .collect_garbage(store, &mut self.conn, max)
                        .map(|report| report.map_or(GcOutcome::Paused, GcOutcome::Collected)),
                };
                // The caller may have given up waiting; that is fine.
                let _ = reply.try_send(GcReply {
                    result,
                    took: started.elapsed(),
                });
            }
            Control::Job(job) | Control::PriorityJob(job) => {
                let outcome = (job.0)(&mut self.conn, self.sink.blob_store());
                self.shared.notify_flow_changes(&outcome.changes);
                if outcome.invalidate {
                    self.shared.notify_flow_reset();
                }
            }
            Control::Index { batch, reply } => {
                let started = Instant::now();
                // Capture can arrive while this control is queued. Refuse
                // larger index batches at dispatch, before opening a write
                // transaction. The next writer turn goes to queued capture.
                let result = if batch.is_backlog_sized() && self.shared.depth().records > 0 {
                    Err(crate::index::ApplyError::CapturePressure)
                } else {
                    crate::index::apply_batch(&mut self.conn, &batch)
                };
                let _ = reply.try_send(crate::index::IndexReply {
                    result,
                    took: started.elapsed(),
                });
            }
        }
    }

    /// Before a transaction, with none open: when the WAL file has reached
    /// the threshold, a bounded `wal_checkpoint(RESTART)`, so the transaction
    /// that follows restarts the log (see "Checkpoints" in the module docs).
    /// From the threshold on it owns checkpoints ([`CheckpointTurn`]) and
    /// hands them back once the WAL is under it again.
    /// Busy is not an error: the next batch tries again. Any other error is
    /// logged and retried the same way; it leaves nothing half-done (a
    /// checkpoint only copies committed pages) and a database that cannot
    /// be written fails the batch that follows anyway.
    fn restart_wal_if_due(&mut self) {
        let Some(wal) = &self.wal else {
            return;
        };
        let len = std::fs::symlink_metadata(wal).map_or(0, |m| m.len());
        self.note_wal(len);
        if len < self.config.wal_checkpoint_bytes {
            self.turn.release();
            return;
        }
        let c = &self.shared.counters;
        // Under twice the threshold, only a restart that needs no waiting;
        // past it, wait for the passive checkpoint already running (if one
        // is) and for the readers, boundedly.
        let past_twice = len >= self.config.wal_checkpoint_bytes.saturating_mul(2);
        if !self.turn.take(past_twice) {
            c.wal_restart_busy.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let wait = if past_twice {
            CHECKPOINT_WAIT
        } else {
            Duration::ZERO
        };
        let expired = Arc::new(AtomicBool::new(false));
        let gave_up = Arc::clone(&expired);
        let busy_handler = move |tries: i32| {
            #[cfg(test)]
            if std::env::var_os(ABORT_IN_CHECKPOINT).is_some() {
                std::process::abort();
            }
            let waited = CHECKPOINT_POLL.saturating_mul(u32::try_from(tries).unwrap_or(u32::MAX));
            if waited >= wait {
                gave_up.store(!wait.is_zero(), Ordering::Relaxed);
                return false;
            }
            std::thread::sleep(CHECKPOINT_POLL);
            true
        };
        let result = self.conn.busy_handler(Some(busy_handler)).and_then(|()| {
            self.conn
                .query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| r.get::<_, i64>(0))
        });
        if let Err(err) = self.conn.busy_timeout(WRITER_BUSY_TIMEOUT) {
            tracing::warn!(error = %err, "store writer: cannot reset its busy timeout");
        }
        let busy = || {
            c.wal_restart_busy.fetch_add(1, Ordering::Relaxed);
            if expired.load(Ordering::Relaxed) {
                c.wal_restart_expired.fetch_add(1, Ordering::Relaxed);
            }
        };
        match result {
            Ok(0) => {
                c.wal_restarts.fetch_add(1, Ordering::Relaxed);
                step();
            }
            Ok(_) => busy(),
            Err(err) => match Fault::from(err) {
                Fault::Busy(_) => busy(),
                fault => {
                    c.wal_restart_busy.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %fault.fatal(), "store writer: WAL restart checkpoint failed");
                }
            },
        }
    }

    /// Publishes the WAL file's size and tells the budget guard how much it
    /// grew since the writer last looked (bn-1rq: the guard counts WAL
    /// bytes, not only the queue cost of what was committed).
    fn note_wal(&mut self, len: u64) {
        self.shared.counters.wal_bytes.store(len, Ordering::Relaxed);
        if let Some(guard) = &self.guard
            && len > self.wal_seen
        {
            guard.wal_grew(len - self.wal_seen);
        }
        self.wal_seen = len;
    }

    /// Closes open bodies, commits, truncates the WAL.
    fn finish(&mut self) -> Result<ShutdownReport, WriteError> {
        if !self.pending.is_empty() {
            self.transaction(|run| {
                let keys: Vec<BodyKey> = run.pending.keys().copied().collect();
                for key in keys {
                    if run.savepoint(|run| run.close_interrupted(key, None))? {
                        run.changed_flows.insert(key.0);
                    }
                }
                Ok(())
            })?;
        }
        let truncated = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|e| Fault::from(e).fatal())?;
        Ok(ShutdownReport {
            committed_records: self
                .shared
                .counters
                .committed_records
                .load(Ordering::Relaxed),
            wal_truncated: truncated == 0,
        })
    }

    /// One group commit.
    fn batch(&mut self) -> Result<(), WriteError> {
        let max = self.config.batch_records;
        let window = self.config.batch_window;
        self.transaction(|run| {
            let mut applied = 0;
            let mut deadline: Option<Instant> = None;
            loop {
                let mut buf = Vec::with_capacity(max - applied);
                applied += run.shared.take(max - applied, &mut buf);
                if deadline.is_none() {
                    deadline = buf.first().map(|q| (q.at + window).max(Instant::now()));
                }
                for queued in buf {
                    run.apply_queued(queued)?;
                }
                if applied >= max {
                    break;
                }
                match run.shared.wait_for_work(deadline) {
                    Wait::Work => {}
                    // Control is reported only without a deadline.
                    // bn-2ybe: a hurried mark is applied: commit now.
                    Wait::Timeout | Wait::Stopped | Wait::Control | Wait::Hurried => break,
                }
            }
            run.keep_live_bodies()?;
            Ok(applied)
        })
        .map(drop)
    }

    /// `BEGIN IMMEDIATE`, `body`, `commit_rows`, `COMMIT`; busy `BEGIN` and
    /// `COMMIT` retried up to the stall limit; anything fatal rolls back.
    fn transaction<T>(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<T, WriteError>,
    ) -> Result<T, WriteError> {
        self.retry_busy("BEGIN IMMEDIATE")?;
        let out = body(self).and_then(|out| {
            let bytes = std::mem::take(&mut self.uncommitted_bytes);
            if let Some(guard) = &self.guard {
                guard.admit(bytes).map_err(WriteError::Budget)?;
            }
            let started = Instant::now();
            self.sink
                .commit_rows(&self.conn, apply::wall_now())
                .map_err(|e| Fault::from(e).fatal())?;
            self.retry_busy("COMMIT")?;
            self.committed(started);
            Ok(out)
        });
        if out.is_err() {
            self.uncommitted = 0;
            self.uncommitted_bytes = 0;
            self.changed_flows.clear();
            self.sink.unstage(0);
        }
        if out.is_err() && !self.conn.is_autocommit() {
            // Best effort: on some errors SQLite has already rolled back.
            let _ = self.conn.execute_batch("ROLLBACK");
        }
        out
    }

    fn committed(&mut self, started: Instant) {
        let c = &self.shared.counters;
        c.committed_records
            .fetch_add(std::mem::take(&mut self.uncommitted), Ordering::Relaxed);
        let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        c.last_commit_us.store(micros, Ordering::Relaxed);
        c.max_commit_us.fetch_max(micros, Ordering::Relaxed);
        c.committed_batches.fetch_add(1, Ordering::Relaxed);
        step();
        self.shared.committed();
        let changes: Vec<_> = std::mem::take(&mut self.changed_flows)
            .into_iter()
            .collect();
        self.shared.notify_flow_changes(&changes);
    }

    fn retry_busy(&self, sql: &str) -> Result<(), WriteError> {
        let started = Instant::now();
        let mut backoff = Duration::from_millis(1);
        loop {
            match self.conn.execute_batch(sql) {
                Ok(()) => return Ok(()),
                Err(err) => match Fault::from(err) {
                    Fault::Busy(_) => {
                        self.shared
                            .counters
                            .busy_retries
                            .fetch_add(1, Ordering::Relaxed);
                        let waited = started.elapsed();
                        if waited >= self.config.stall_limit {
                            return Err(WriteError::Stalled(waited));
                        }
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                    fault => return Err(fault.fatal()),
                },
            }
        }
    }

    /// Runs `apply` in a savepoint: a rejection rolls back that record only.
    /// True when applied, false when rejected. A fatal fault is returned as
    /// is; the caller rolls back the batch.
    fn savepoint(
        &mut self,
        apply: impl FnOnce(&mut Self) -> Result<(), Fault>,
    ) -> Result<bool, WriteError> {
        self.exec_cached("SAVEPOINT rec")?;
        let staged = self.sink.staged();
        let applied = apply(self);
        step();
        match applied {
            Ok(()) => self.exec_cached("RELEASE rec").map(|()| true),
            Err(Fault::Reject(reason)) => {
                self.sink.unstage(staged);
                self.exec_cached("ROLLBACK TO rec")?;
                self.exec_cached("RELEASE rec")?;
                self.reject(&reason);
                Ok(false)
            }
            Err(Fault::Late { kind, flow }) => {
                self.sink.unstage(staged);
                self.exec_cached("ROLLBACK TO rec")?;
                self.exec_cached("RELEASE rec")?;
                self.refuse_late(kind, flow);
                Ok(false)
            }
            Err(fault) => Err(fault.fatal()),
        }
    }

    fn exec_cached(&self, sql: &str) -> Result<(), WriteError> {
        self.conn
            .prepare_cached(sql)
            .and_then(|mut stmt| stmt.execute([]))
            .map(drop)
            .map_err(|e| Fault::from(e).fatal())
    }

    fn reject(&self, reason: &str) {
        self.shared
            .counters
            .rejected_records
            .fetch_add(1, Ordering::Relaxed);
        tracing::warn!(reason, "store writer rejected a record");
        *self
            .shared
            .last_rejection
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(reason.to_owned());
    }

    /// Counts a record refused for a flow that had ended; logs the first of
    /// each kind (with its flow ID), so a flood of them is one line.
    fn refuse_late(&mut self, kind: &'static str, flow: teapot_core::flow::FlowId) {
        self.shared
            .counters
            .refused_late_records
            .fetch_add(1, Ordering::Relaxed);
        if self.late_logged.insert(kind) {
            tracing::warn!(
                %flow,
                kind,
                "store writer refused a record that would change a flow that has ended \
                 (later ones of this kind are only counted)"
            );
        }
    }

    fn apply_queued(&mut self, queued: Queued) -> Result<(), WriteError> {
        self.uncommitted_bytes = self.uncommitted_bytes.saturating_add(queued.cost as u64);
        let item = queued.item;
        let flow = match &item {
            crate::queue::Item::Start(id, _) => Some(*id),
            crate::queue::Item::Record(record) => record.flow(),
        };
        if self.savepoint(|run| run.apply(item))? {
            self.uncommitted += 1;
            if let Some(flow) = flow {
                self.changed_flows.insert(flow);
            }
        }
        Ok(())
    }
}

/// The passive-checkpoint thread.
/// Keeps the passive checkpoint thread and the writer's restart checkpoint
/// apart (bn-1ppn). SQLite lets one connection checkpoint at a time, and a
/// checkpoint that finds another running returns busy at once without asking
/// its busy handler, so the restart's wait for readers did not cover the
/// passive thread: on a machine with slow syncs the passive thread held the
/// checkpoint lock most of the time and the WAL grew past its cap with no
/// reader in the way. Now, once the WAL has reached the threshold, the writer
/// takes the turn: the passive thread starts no checkpoint until the writer
/// gives it back (a WAL under the threshold again).
#[derive(Debug, Default)]
struct CheckpointTurn {
    state: Mutex<TurnState>,
    /// Signalled when a passive checkpoint ends.
    ended: Condvar,
}

#[derive(Debug, Default, Clone, Copy)]
struct TurnState {
    /// A passive checkpoint is running.
    passive: bool,
    /// The writer owns checkpoints (the WAL is at or past the threshold).
    writer: bool,
}

impl CheckpointTurn {
    fn lock(&self) -> std::sync::MutexGuard<'_, TurnState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Passive thread: starts a checkpoint unless the writer owns them.
    fn begin_passive(&self) -> bool {
        let mut s = self.lock();
        if s.writer {
            return false;
        }
        s.passive = true;
        true
    }

    fn end_passive(&self) {
        self.lock().passive = false;
        self.ended.notify_all();
    }

    /// Writer: gives checkpoints back to the passive thread.
    fn release(&self) {
        self.lock().writer = false;
    }

    /// Writer: takes checkpoints over. With `wait`, waits for a passive
    /// checkpoint already running to end (one checkpoint: it copies and
    /// syncs, and waits for nobody); without, says whether one is running.
    /// No passive checkpoint starts after this.
    fn take(&self, wait: bool) -> bool {
        let mut s = self.lock();
        s.writer = true;
        while wait && s.passive {
            s = self.ended.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        !s.passive
    }
}

struct Checkpointer {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Checkpointer {
    fn start(
        conn: Connection,
        shared: Arc<Shared>,
        turn: Arc<CheckpointTurn>,
        config: &WriterConfig,
    ) -> Result<Self, StartError> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let interval = config.checkpoint_interval;
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("teapot-checkpoint".to_owned())
            .spawn(move || checkpoint_loop(&conn, &shared, &turn, &flag, interval))
            .map_err(StartError::Spawn)?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn stop(mut self) {
        let (lock, cvar) = &*self.stop;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cvar.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Checkpointer {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.stop;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cvar.notify_all();
    }
}

fn checkpoint_loop(
    conn: &Connection,
    shared: &Shared,
    turn: &CheckpointTurn,
    stop: &(Mutex<bool>, Condvar),
    interval: Duration,
) {
    let (lock, cvar) = stop;
    let mut seen = 0;
    let mut stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        stopped = cvar
            .wait_timeout_while(stopped, interval, |s| !*s)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        if *stopped {
            return;
        }
        let batches = shared.counters.committed_batches.load(Ordering::Relaxed);
        if batches == seen {
            continue;
        }
        drop(stopped);
        // Past the threshold the writer's restart does the copying.
        if turn.begin_passive() {
            seen = batches;
            let result = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                Ok((r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
            });
            turn.end_passive();
            match result {
                Ok(_) => {
                    shared.counters.checkpoints.fetch_add(1, Ordering::Relaxed);
                    step();
                }
                Err(err) => tracing::warn!(error = %err, "passive WAL checkpoint failed"),
            }
        }
        stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
    }
}
