//! The engine bridge (plan 10.3): engine changes reach the UI promptly, with
//! bounded memory whatever stalls.
//!
//! ```text
//! source (flows tail over the socket, or in process) ──▶ Feed ──▶ ViewStore (bounded Vec) + rev
//! bridge subscription thread ──(at most ONE Dirty outstanding)──▶ App::update
//! App::update(Dirty): Bridge::ack, then Bridge::sync (the Cursor looks at the store)
//! App::view: Bridge::with_store draws from the store's slice
//! ```
//!
//! - A [`Feed`] is the writing end. It is an [`ItemSink`] for `flows tail`
//!   items ([`TailItem`]), so the same code takes the engine's stream over
//!   the control socket ([`Feed::follow`]) or in process (the registry's
//!   streaming call with the feed as its sink). Each commit appends to the
//!   shared [`ViewStore`] and bumps a revision; it never waits for the UI,
//!   only (for the length of one draw at most) for the store's lock.
//! - The bridge subscription ([`Bridge::subscription`]) sends one
//!   [`Event::Dirty`] when the revision has moved past the one it last sent
//!   **and** no Dirty is outstanding. frankentui 0.7.0's channel is
//!   unbounded, so this rule is what keeps a stalled UI at one message
//!   (spike 2, run C: one message per event grew 236 KiB/s).
//! - [`Bridge::on_dirty`] acknowledges **first**, then reads. A commit that
//!   races the read moves the revision past the one sent, so the thread
//!   sends a further Dirty; nothing is lost, at worst the next read finds
//!   nothing new.
//! - A UI more than a store's length behind counts a gap and rebuilds from
//!   the store's rows, which are then the snapshot ([`store::Cursor::sync`]).
//!   A gap in the engine's own stream (a `gap` item: flows the engine could
//!   not re-send) reloads the store through a [`Snapshot`] (bn-1nb gives one
//!   over `flows list`, the store query API).
//! - The store is the only copy of the rows: the UI draws from it under its
//!   lock ([`Bridge::with_store`], one draw, never across frames), so a
//!   stalled UI costs nothing beyond the store's own bound.
//! - An attached client that loses its stream resumes with
//!   `flows tail --since` [`Feed::resume_since`].
//! - Flow details and bodies are not here: views fetch them with `Cmd::task`.
//!
//! - With `flows tail --intercept` (bn-s1oc) the stream also carries
//!   `intercept` notices ([`TailIntercept`]): a held flow's row (state
//!   `intercepted`) goes into the store as a provisional row, a released
//!   flow's row turns `live` at once, and every notice bumps
//!   [`BridgeStats::intercept_notices`] and raises a Dirty, on which the UI
//!   re-reads the queue (`overlays::intercept`). The Dirty rule above makes
//!   the notice lossy as plan 5.4 asks: however many arrive during a stall,
//!   the UI sees one Dirty and reads the queue once.
//!
//! Each Dirty is also the "flows are arriving" signal for the adaptive tick
//! (bn-381): [`Bridge::dirties`] counts them and [`Bridge::last_synced`]
//! says what the last one brought.
//!
//! Owner: bn-3tu.

pub mod certified;
pub mod certified_filter;
pub mod store;

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::flows::{FlowRow, FlowsTailArgs, TailGap, TailIntercept, TailItem};
use teapot_api::registry::{CommandError, Confirmation, Envelope, ItemSink, StreamClosed};
use teapot_api::socket::client::{ClientError, Connection};

use crate::app::App;
use crate::render_backend::Event;
use crate::render_backend::subscription::{Sender, Stop, SubId, Subscription};

use self::store::{Cursor, DEFAULT_CAPACITY, LIVE, Row, Synced, ViewStore, is_final};

/// How long the bridge thread waits for a change before it looks at its stop
/// signal again (the runtime gives a stopping subscription about 250 ms).
const POLL: Duration = Duration::from_millis(50);

/// Ids for bridges: each new bridge is a new subscription to the runtime.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Base of the bridge's [`SubId`]s.
const SUB_ID_BASE: SubId = 0x7EA9_B21D_0000_0000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reloads the store when the engine's stream had a gap it could not fill.
///
/// Gives the newest `limit` rows of the current filter, **oldest first**
/// (bn-1nb implements it with `flows list --limit`). Runs on the feed's
/// thread, never the UI's.
pub trait Snapshot: Send + Sync {
    /// The newest `limit` rows, oldest first.
    ///
    /// # Errors
    ///
    /// The query's error; the store is then left as it is.
    fn newest(&self, limit: usize) -> Result<Vec<FlowRow>, CommandError>;
}

#[derive(Debug, Default)]
struct Signal {
    /// Bumped by every commit.
    rev: u64,
    /// A Dirty is sent and not yet acknowledged.
    outstanding: bool,
}

#[derive(Debug, Default)]
struct Counters {
    committed: AtomicU64,
    dirty_sent: AtomicU64,
    dirty_acked: AtomicU64,
    source_gaps: AtomicU64,
    snapshots: AtomicU64,
    snapshot_failures: AtomicU64,
    malformed: AtomicU64,
    last_flow_id: AtomicU64,
    intercept_notices: AtomicU64,
    snapshot_pages: AtomicU64,
    max_snapshot_frame: AtomicU64,
    change_batches: AtomicU64,
}

/// What the UI side and the feeds share.
struct Shared {
    store: Mutex<ViewStore>,
    signal: Mutex<Signal>,
    raised: Condvar,
    snapshot: Mutex<Option<Box<dyn Snapshot>>>,
    closed: AtomicBool,
    /// Zero when idle; otherwise the number loaded so far plus one.
    loading: AtomicUsize,
    counters: Counters,
}

impl Shared {
    fn bump(&self) {
        lock(&self.signal).rev += 1;
        self.raised.notify_all();
    }

    /// Bridge thread: waits up to `timeout` for a revision past `last_sent`
    /// with no Dirty outstanding; true (and the Dirty marked outstanding)
    /// when one should be sent.
    fn wait_for_dirty(&self, last_sent: &mut u64, timeout: Duration) -> bool {
        let sent = *last_sent;
        let due = |s: &Signal| s.rev != sent && !s.outstanding;
        let (mut s, _) = self
            .raised
            .wait_timeout_while(lock(&self.signal), timeout, |s| !due(s))
            .unwrap_or_else(PoisonError::into_inner);
        if !due(&s) {
            return false;
        }
        s.outstanding = true;
        *last_sent = s.rev;
        drop(s);
        self.counters.dirty_sent.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Counters of a bridge, for tests, the stall harness and the log view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeStats {
    /// Rows committed by feeds.
    pub committed: u64,
    /// Dirty messages the bridge thread sent.
    pub dirty_sent: u64,
    /// Dirty messages the UI acknowledged. `dirty_sent - dirty_acked` is
    /// never more than one.
    pub dirty_acked: u64,
    /// `gap` items in the engine's stream (flows it could not re-send).
    pub source_gaps: u64,
    /// Store reloads through the [`Snapshot`].
    pub snapshots: u64,
    /// Snapshot reloads that failed.
    pub snapshot_failures: u64,
    /// Stream items that were not `flows tail` items (left out).
    pub malformed: u64,
    /// Highest finished flow id committed (0: none).
    pub last_flow_id: u64,
    /// Intercept notices taken in (and gaps, which may have hidden some):
    /// when it moves, the UI reads the intercept queue again.
    pub intercept_notices: u64,
    /// Snapshot pages received since this bridge started.
    pub snapshot_pages: u64,
    /// Largest snapshot server-frame payload, in bytes.
    pub max_snapshot_frame: u64,
    /// Bounded batches of changed IDs re-read from the engine.
    pub change_batches: u64,
}

/// The UI's end of the bridge: owns the [`FlowView`] the flow table draws.
/// See the module docs.
pub struct Bridge {
    shared: Arc<Shared>,
    cursor: Cursor,
    id: SubId,
    dirties: u64,
    last: Synced,
}

impl fmt::Debug for Bridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bridge")
            .field("id", &self.id)
            .field("cursor", &self.cursor)
            .field("dirties", &self.dirties)
            .finish_non_exhaustive()
    }
}

impl Bridge {
    /// Number of snapshot rows loaded so far, or None when loading is idle.
    #[must_use]
    pub fn loading(&self) -> Option<usize> {
        self.shared.loading.load(Ordering::Relaxed).checked_sub(1)
    }

    /// A bridge whose store keeps `capacity` rows, and the feed that writes
    /// into it.
    #[must_use]
    pub fn new(capacity: usize) -> (Self, Feed) {
        let shared = Arc::new(Shared {
            store: Mutex::new(ViewStore::new(capacity)),
            signal: Mutex::new(Signal::default()),
            raised: Condvar::new(),
            snapshot: Mutex::new(None),
            closed: AtomicBool::new(false),
            loading: AtomicUsize::new(0),
            counters: Counters::default(),
        });
        let id = SUB_ID_BASE | NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let feed = Feed {
            shared: Arc::clone(&shared),
        };
        let bridge = Self {
            shared,
            cursor: Cursor::default(),
            id,
            dirties: 0,
            last: Synced::default(),
        };
        (bridge, feed)
    }

    /// A bridge with no feed yet ([`Self::feed`] makes one), of the default
    /// capacity: what [`App::new`] starts with.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(DEFAULT_CAPACITY).0
    }

    /// Another feed into this bridge.
    #[must_use]
    pub fn feed(&self) -> Feed {
        Feed {
            shared: Arc::clone(&self.shared),
        }
    }

    /// The subscription that sends this bridge's Dirty messages. The same
    /// [`SubId`] every call, so returning it from `subscriptions()` each time
    /// keeps one thread.
    #[must_use]
    pub fn subscription<M: From<Event> + Send + 'static>(&self) -> Box<dyn Subscription<M>> {
        Box::new(DirtySubscription {
            shared: Arc::clone(&self.shared),
            id: self.id,
        })
    }

    /// Handles a Dirty: [`Self::ack`], then [`Self::sync`].
    pub fn on_dirty(&mut self) -> Synced {
        self.ack();
        self.sync()
    }

    /// Acknowledges the outstanding Dirty. Call it **before** reading the
    /// store, so a commit that races the read raises a further Dirty.
    pub fn ack(&mut self) {
        let was = std::mem::replace(&mut lock(&self.shared.signal).outstanding, false);
        if was {
            self.shared
                .counters
                .dirty_acked
                .fetch_add(1, Ordering::Relaxed);
        }
        self.dirties += 1;
        self.shared.raised.notify_all();
    }

    /// Records what changed in the store since the last look (the lock is
    /// held for a few comparisons).
    pub fn sync(&mut self) -> Synced {
        let store = lock(&self.shared.store);
        self.last = self.cursor.sync(&store);
        drop(store);
        self.last
    }

    /// Runs `f` on the store, under its lock: in `view`, for one draw
    /// (`with_store(|s| table.draw(surface, area, s.rows()))`). Never keep
    /// the lock longer: feeds wait for it.
    pub fn with_store<R>(&self, f: impl FnOnce(&ViewStore) -> R) -> R {
        f(&lock(&self.shared.store))
    }

    /// A copy of the rows (pointer copies), for tests and one-off reads.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        self.with_store(|s| s.rows().to_vec())
    }

    /// The UI's record of what it has seen, with its gap and reload counts.
    #[must_use]
    pub const fn cursor(&self) -> &Cursor {
        &self.cursor
    }

    /// Dirty messages handled so far: each is "flows arrived" to the
    /// adaptive tick (bn-381).
    #[must_use]
    pub const fn dirties(&self) -> u64 {
        self.dirties
    }

    /// What the last Dirty brought.
    #[must_use]
    pub const fn last_synced(&self) -> Synced {
        self.last
    }

    /// The bridge's counters.
    #[must_use]
    pub fn stats(&self) -> BridgeStats {
        self.shared.stats()
    }

    /// Bytes of row pointers the store has allocated; fixed at construction
    /// (the stall tests check it does not move).
    #[must_use]
    pub fn allocated(&self) -> usize {
        lock(&self.shared.store).allocated()
    }
}

impl Shared {
    fn stats(&self) -> BridgeStats {
        let c = &self.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        BridgeStats {
            committed: get(&c.committed),
            dirty_sent: get(&c.dirty_sent),
            dirty_acked: get(&c.dirty_acked),
            source_gaps: get(&c.source_gaps),
            snapshots: get(&c.snapshots),
            snapshot_failures: get(&c.snapshot_failures),
            malformed: get(&c.malformed),
            last_flow_id: get(&c.last_flow_id),
            intercept_notices: get(&c.intercept_notices),
            snapshot_pages: get(&c.snapshot_pages),
            max_snapshot_frame: get(&c.max_snapshot_frame),
            change_batches: get(&c.change_batches),
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Relaxed);
    }
}

/// The bridge thread: one Dirty outstanding at most.
struct DirtySubscription {
    shared: Arc<Shared>,
    id: SubId,
}

impl<M: From<Event> + Send + 'static> Subscription<M> for DirtySubscription {
    fn id(&self) -> SubId {
        self.id
    }

    fn run(&self, sender: Sender<M>, stop: Stop) {
        let mut last_sent = 0;
        while !stop.is_stopped() {
            if self.shared.wait_for_dirty(&mut last_sent, POLL)
                && sender.send(M::from(Event::Dirty)).is_err()
            {
                return;
            }
        }
    }
}

/// The writing end of a bridge: commits rows to the store. Cheap to clone;
/// never waits for the UI. See the module docs.
#[derive(Clone)]
pub struct Feed {
    shared: Arc<Shared>,
}

impl fmt::Debug for Feed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Feed")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Feed {
    /// Record one completed snapshot page and its largest frame payload.
    pub fn snapshot_page(&self, frame_bytes: usize) {
        self.shared
            .counters
            .snapshot_pages
            .fetch_add(1, Ordering::Relaxed);
        self.shared.counters.max_snapshot_frame.fetch_max(
            u64::try_from(frame_bytes).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Count a stream gap which causes the attach protocol to restart.
    pub fn source_gap(&self) {
        self.shared
            .counters
            .source_gaps
            .fetch_add(1, Ordering::Relaxed);
        self.shared
            .counters
            .intercept_notices
            .fetch_add(1, Ordering::Relaxed);
        self.shared.bump();
    }
    /// Reconcile one bounded lookup batch under a single store lock.
    pub fn apply_changes(&self, ids: &[u64], rows: Vec<FlowRow>) {
        self.apply_change_rows(ids, rows.into_iter().map(Arc::new).collect(), false);
    }

    /// Apply rows shared with a certified source.
    /// The opt-in PTY witness collects IDs that newly reached a final state.
    pub(crate) fn apply_change_rows(&self, ids: &[u64], rows: Vec<Row>, trace: bool) -> Vec<u64> {
        let mut remaining: std::collections::HashSet<_> = ids.iter().copied().collect();
        let mut store = lock(&self.shared.store);
        let mut final_ids = Vec::new();
        let rows = rows
            .into_iter()
            .inspect(|row| {
                remaining.remove(&row.id);
                if trace
                    && store::is_final(&row.state)
                    && store
                        .row_by_id(row.id)
                        .is_none_or(|old| !store::is_final(&old.state))
                {
                    final_ids.push(row.id);
                }
            })
            .collect();
        store.remove_many(&remaining);
        store.upsert_many(rows);
        final_ids.retain(|id| store.row_by_id(*id).is_some());
        drop(store);
        self.shared
            .counters
            .change_batches
            .fetch_add(1, Ordering::Relaxed);
        self.shared.bump();
        final_ids
    }
    /// Publish the current snapshot loading progress.
    pub fn set_loading(&self, loaded: Option<usize>) {
        self.shared
            .loading
            .store(loaded.map_or(0, |n| n.saturating_add(1)), Ordering::Relaxed);
        self.shared.bump();
    }

    /// Apply the current row of a changed flow, including final rows.
    pub fn upsert(&self, row: FlowRow) {
        lock(&self.shared.store).upsert(Arc::new(row));
        self.shared.bump();
    }

    /// Remove a flow that was deleted or no longer matches the filter.
    pub fn remove(&self, id: u64) {
        if lock(&self.shared.store).remove(id) {
            self.shared.bump();
        }
    }

    /// Appends `rows` (oldest first) to the store and raises a Dirty.
    pub fn commit(&self, rows: Vec<FlowRow>) {
        self.commit_rows(rows.into_iter().map(Arc::new).collect());
    }

    /// As [`Self::commit`], for rows already shared.
    pub fn commit_rows(&self, rows: Vec<Row>) {
        if rows.is_empty() {
            return;
        }
        let n = rows.len() as u64;
        // A paused flow's row is not finished: `--since` must not skip
        // flows below it that finish later.
        if let Some(max) = rows
            .iter()
            .filter(|r| is_final(&r.state))
            .map(|r| r.id)
            .max()
        {
            self.shared
                .counters
                .last_flow_id
                .fetch_max(max, Ordering::Relaxed);
        }
        lock(&self.shared.store).append(rows);
        self.shared
            .counters
            .committed
            .fetch_add(n, Ordering::Relaxed);
        self.shared.bump();
    }

    /// Replaces the store's rows (a new filter: start a new tail and replace
    /// with its first page). The UI rebuilds without counting a gap.
    pub fn replace(&self, rows: Vec<FlowRow>) {
        let rows: Vec<Row> = rows.into_iter().map(Arc::new).collect();
        self.replace_rows(rows);
    }

    /// Replace from rows already shared with a certified source.
    pub(crate) fn replace_rows(&self, rows: Vec<Row>) {
        if let Some(max) = rows
            .iter()
            .filter(|r| is_final(&r.state))
            .map(|r| r.id)
            .max()
        {
            self.shared
                .counters
                .last_flow_id
                .fetch_max(max, Ordering::Relaxed);
        }
        lock(&self.shared.store).replace(rows);
        self.shared.bump();
    }

    /// Sets the [`Snapshot`] that fills a gap in the engine's stream.
    pub fn set_snapshot(&self, snapshot: impl Snapshot + 'static) {
        *lock(&self.shared.snapshot) = Some(Box::new(snapshot));
    }

    /// The engine's stream left flows out: count it, and reload the store
    /// through the [`Snapshot`] if there is one.
    pub fn gap(&self, gap: &TailGap) {
        let c = &self.shared.counters;
        c.source_gaps.fetch_add(1, Ordering::Relaxed);
        // Intercept notices may have been dropped with the flows.
        c.intercept_notices.fetch_add(1, Ordering::Relaxed);
        let limit = lock(&self.shared.store).capacity();
        let loaded = lock(&self.shared.snapshot)
            .as_ref()
            .map(|s| s.newest(limit));
        match loaded {
            None => tracing::warn!(
                missed = gap.missed,
                "flow stream gap, no snapshot to reload"
            ),
            Some(Ok(rows)) => {
                c.snapshots.fetch_add(1, Ordering::Relaxed);
                self.replace(rows);
            }
            Some(Err(e)) => {
                c.snapshot_failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "flow stream gap, snapshot reload failed");
            }
        }
    }

    /// An intercept notice (bn-s1oc): a held flow's row goes in as a
    /// provisional row, a released flow's row turns `live`, and the UI is
    /// told to read the queue (module docs).
    pub fn intercept(&self, notice: TailIntercept) {
        let mut store = lock(&self.shared.store);
        match (notice.change.as_str(), notice.row, notice.flow) {
            ("held", Some(row), _) => store.append(vec![Arc::new(*row)]),
            ("released", _, Some(flow)) => {
                store.set_state(flow, LIVE);
            }
            _ => {}
        }
        drop(store);
        self.shared
            .counters
            .intercept_notices
            .fetch_add(1, Ordering::Relaxed);
        self.shared.bump();
    }

    /// Signal an intercept queue change when rows are maintained separately.
    pub fn notice_intercept(&self) {
        self.shared
            .counters
            .intercept_notices
            .fetch_add(1, Ordering::Relaxed);
        self.shared.bump();
    }

    /// bn-2nmj: a `lead` item: flow `flow`'s row, if the store holds it, now
    /// says `has_lead`. Raises a Dirty only when a row changed.
    pub fn lead(&self, flow: u64, has_lead: bool) {
        if lock(&self.shared.store).set_has_lead(flow, has_lead) {
            self.shared.bump();
        }
    }

    /// Makes the provisional rows agree with the intercept queue as just
    /// read: the flows in `paused` show `intercepted`, the others `live`
    /// (the UI thread calls it; one short lock).
    pub fn settle_paused(&self, paused: &std::collections::BTreeSet<u64>) {
        if lock(&self.shared.store).settle(paused) {
            self.shared.bump();
        }
    }

    /// The `--since` for a `flows tail` that resumes this stream: the
    /// highest flow id committed, if any.
    #[must_use]
    pub fn resume_since(&self) -> Option<u64> {
        match self.shared.counters.last_flow_id.load(Ordering::Relaxed) {
            0 => None,
            id => Some(id),
        }
    }

    /// Stops the feed: as an [`ItemSink`] it now refuses items, which ends a
    /// `flows tail` at its next item. Dropping the [`Bridge`] does the same.
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Relaxed);
    }

    /// Whether the feed or its bridge has been closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Relaxed)
    }

    /// The bridge's counters.
    #[must_use]
    pub fn stats(&self) -> BridgeStats {
        self.shared.stats()
    }

    /// Runs `flows tail` on an attached engine with this feed as the sink,
    /// until the stream ends or the feed is closed. Blocks: call it on its
    /// own thread (bn-1nb), and on return reconnect with
    /// `since: resume_since()`.
    ///
    /// # Errors
    ///
    /// The connection's error ([`ClientError::StreamClosed`] once the feed
    /// is closed); the inner result is the command's own.
    pub fn follow(
        &self,
        conn: &mut Connection,
        args: &FlowsTailArgs,
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        let args = serde_json::to_value(args).map_err(|e| ClientError::Protocol(e.to_string()))?;
        let mut sink = self.clone();
        conn.invoke("flows.tail", &args, Confirmation::None, &mut sink)
    }
}

impl ItemSink for Feed {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        if self.is_closed() {
            return Err(StreamClosed);
        }
        match teapot_api::registry::from_wire::<TailItem>(item) {
            Ok(TailItem::Flow(row)) => self.commit(vec![*row]),
            Ok(TailItem::Gap(gap)) => self.gap(&gap),
            Ok(TailItem::Intercept(notice)) => self.intercept(notice),
            // bn-2nmj: a row's lead mark changed after it was sent.
            Ok(TailItem::Lead(lead)) => self.lead(lead.flow, lead.has_lead),
            // The attach follower owns these protocol frames. bn-oy72:
            // advice is for a reader of the stream; the TUI reads session
            // offers on its own (`shell::session_offer`).
            Ok(
                TailItem::Advice(_)
                | TailItem::Ready { .. }
                | TailItem::Change { .. }
                | TailItem::Changes { .. }
                | TailItem::Fence { .. },
            ) => {}
            Err(e) => {
                self.shared
                    .counters
                    .malformed
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "not a flows tail item; left out");
            }
        }
        Ok(())
    }
}

impl App {
    /// The app with `bridge` as its engine bridge (bn-1nb: in process or
    /// attached).
    #[must_use]
    pub fn with_bridge(mut self, bridge: Bridge) -> Self {
        self.bridge = bridge;
        self
    }

    /// The engine bridge and its view store.
    #[must_use]
    pub const fn bridge(&self) -> &Bridge {
        &self.bridge
    }
}
