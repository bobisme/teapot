//! The view store (plan 10.3): the current filter's flow summaries in one
//! bounded, contiguous `Vec`, shared with the bridge thread.
//!
//! - [`ViewStore`] sits behind the bridge's `Arc<Mutex<..>>`. Feeds append
//!   to it; the flow table draws straight from its slice (`VirtualizedList`
//!   needs a contiguous `&[T]`: no ring, no `VecDeque`). Each row has a
//!   sequence number (`first_seq` + index), and an epoch changes when the
//!   whole store is replaced (a new filter, a snapshot after a gap in the
//!   engine's stream).
//! - [`Cursor`] is the UI's own record of what it has seen: the next
//!   sequence number, the first one at its last look, the epoch. On each
//!   Dirty it says what changed ([`Synced`]): rows appended, rows dropped
//!   from the front (a selection by index moves up by that many), and
//!   whether the UI must rebuild what it derives from the rows (a new epoch,
//!   or a gap: more than a store's length arrived between two looks, so
//!   rows came and went unseen; the store's rows are then the snapshot).
//!
//! There is one copy of each row. A stalled UI holds nothing of its own, so
//! memory through a stall is the store's, whatever the stall's length.
//!
//! **Unfinished rows are updated in place** (bn-s1oc). A flow paused in the
//! intercept queue arrives as a row in state `intercepted` before it ends
//! (the tail's `intercept` notice). Such a row is provisional: the store
//! remembers where it is, and a later row for the same flow (its state
//! after the queue let it go, then its finished row) replaces it at the same
//! sequence number instead of being appended, so a flow is one row. A
//! finished row is never replaced. Each in-place change bumps
//! [`ViewStore::changes`], so a sorted table re-sorts ([`Synced::changed`]).
//!
//! The store is trimmed from the front **before** appending, to a high-water
//! mark of `capacity + capacity / 4` reserved up front, so a burst after a
//! stall never grows the allocation (spike 2 saw a one-time +2 MiB from
//! trimming after `extend`).
//!
//! Owner: bn-3tu.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use teapot_api::commands::flows::FlowRow;

/// One row. Shared so a view can keep a row (the selected flow) after the
/// lock is released.
pub type Row = Arc<FlowRow>;

/// Rows kept by default (plan 10.2: the table holds 100,000 flows).
pub const DEFAULT_CAPACITY: usize = 100_000;

/// Whether a row's `state` is final: not `live` and not `intercepted`.
#[must_use]
pub fn is_final(state: &str) -> bool {
    !matches!(state, "live" | "intercepted")
}

/// The state a provisional row shows while its flow is paused.
pub const INTERCEPTED: &str = "intercepted";
/// The state a provisional row shows once the queue let its flow go.
pub const LIVE: &str = "live";

/// The most a store of `capacity` rows ever holds: trimming waits for this
/// slack so it is not a `memmove` per row.
#[must_use]
pub const fn high_water(capacity: usize) -> usize {
    capacity.saturating_add(capacity / 4)
}

/// The shared rows. See the module docs.
#[derive(Debug)]
pub struct ViewStore {
    rows: Vec<Row>,
    cap: usize,
    /// Sequence number of `rows[0]`.
    first_seq: u64,
    epoch: u64,
    /// Unfinished rows: flow id to sequence number (module docs).
    provisional: HashMap<u64, u64>,
    /// All rows, for idempotent live updates of both final and provisional flows.
    by_id: HashMap<u64, u64>,
    /// Bumped by each in-place change.
    changes: u64,
}

impl ViewStore {
    /// An empty store keeping `capacity` rows (at least one).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            rows: Vec::with_capacity(high_water(cap)),
            cap,
            first_seq: 0,
            epoch: 0,
            provisional: HashMap::new(),
            by_id: HashMap::new(),
            changes: 0,
        }
    }

    /// Rows it keeps (it may hold up to [`high_water`] of it).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// The rows, oldest first: the slice the flow table draws.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Sequence number of `rows()[0]`; row `i` has `first_seq() + i`, which
    /// stays the same as the front is trimmed.
    #[must_use]
    pub const fn first_seq(&self) -> u64 {
        self.first_seq
    }

    /// Sequence number the next row will get.
    #[must_use]
    pub const fn end_seq(&self) -> u64 {
        self.first_seq.saturating_add(self.rows.len() as u64)
    }

    /// Changes each time the store is replaced whole.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The row with sequence number `seq`, if still held.
    #[must_use]
    pub fn get(&self, seq: u64) -> Option<&Row> {
        self.rows.get(self.index(seq)?)
    }

    pub(super) fn row_by_id(&self, id: u64) -> Option<&Row> {
        self.get(*self.by_id.get(&id)?)
    }

    fn index(&self, seq: u64) -> Option<usize> {
        let i = usize::try_from(seq.checked_sub(self.first_seq)?).ok()?;
        (i < self.rows.len()).then_some(i)
    }

    /// Bumped each time a row is replaced in place (module docs).
    #[must_use]
    pub const fn changes(&self) -> u64 {
        self.changes
    }

    /// Replaces the provisional row of `row`'s flow, if the store holds one;
    /// false when there is none to replace.
    fn update_in_place(&mut self, row: &Row) -> bool {
        let Some(&seq) = self.provisional.get(&row.id) else {
            return false;
        };
        let Some(i) = self.index(seq) else {
            self.provisional.remove(&row.id);
            return false;
        };
        self.rows[i] = Arc::clone(row);
        if is_final(&row.state) {
            self.provisional.remove(&row.id);
        }
        self.changes = self.changes.wrapping_add(1);
        true
    }

    /// The rows of `batch` that are not an update of a provisional row
    /// (those are applied in place); of two rows of one flow in the batch,
    /// the later one.
    fn take_updates(&mut self, batch: Vec<Row>) -> Vec<Row> {
        let mut fresh: Vec<Row> = Vec::with_capacity(batch.len());
        let mut pending: HashMap<u64, usize> = HashMap::new();
        for row in batch {
            if self.update_in_place(&row) {
                continue;
            }
            if let Some(&at) = pending.get(&row.id) {
                fresh[at] = row;
                continue;
            }
            if !is_final(&row.state) {
                pending.insert(row.id, fresh.len());
            }
            fresh.push(row);
        }
        fresh
    }

    /// Sets the state of flow `id`'s provisional row to `state`; true when
    /// it changed. A finished row is left alone.
    pub fn set_state(&mut self, id: u64, state: &str) -> bool {
        let Some(i) = self.provisional.get(&id).and_then(|&seq| self.index(seq)) else {
            return false;
        };
        if self.rows[i].state == state {
            return false;
        }
        let mut row = FlowRow::clone(&self.rows[i]);
        state.clone_into(&mut row.state);
        self.rows[i] = Arc::new(row);
        self.changes = self.changes.wrapping_add(1);
        true
    }

    /// bn-2nmj: sets `has_lead` on flow `id`'s row, whatever its state; true
    /// when a held row changed. A flow the store does not hold is a no-op.
    /// Newest rows are looked at first (a lead is mostly raised on a flow
    /// just seen).
    pub fn set_has_lead(&mut self, id: u64, has_lead: bool) -> bool {
        let Some(i) = self.rows.iter().rposition(|r| r.id == id) else {
            return false;
        };
        if self.rows[i].has_lead == has_lead {
            return false;
        }
        let mut row = FlowRow::clone(&self.rows[i]);
        row.has_lead = has_lead;
        self.rows[i] = Arc::new(row);
        self.changes = self.changes.wrapping_add(1);
        true
    }

    /// Makes the provisional rows agree with the intercept queue: a flow in
    /// `paused` shows `intercepted`, one that is not shows `live`. True when
    /// a row changed.
    pub fn settle(&mut self, paused: &BTreeSet<u64>) -> bool {
        let ids: Vec<u64> = self.provisional.keys().copied().collect();
        let mut changed = false;
        for id in ids {
            let state = if paused.contains(&id) {
                INTERCEPTED
            } else {
                LIVE
            };
            changed |= self.set_state(id, state);
        }
        changed
    }

    /// Remembers the provisional rows among the last `appended` rows.
    fn track(&mut self, appended: usize) {
        let start = self.rows.len().saturating_sub(appended);
        for (i, row) in self.rows.iter().enumerate().skip(start) {
            self.by_id
                .insert(row.id, self.first_seq.saturating_add(i as u64));
            if !is_final(&row.state) {
                self.provisional
                    .insert(row.id, self.first_seq.saturating_add(i as u64));
            }
        }
    }

    /// Forget only the rows being trimmed, without scanning either index.
    fn forget_front(&mut self, count: usize) {
        for (i, row) in self.rows.iter().take(count).enumerate() {
            let seq = self.first_seq.saturating_add(i as u64);
            if self.by_id.get(&row.id) == Some(&seq) {
                self.by_id.remove(&row.id);
            }
            if self.provisional.get(&row.id) == Some(&seq) {
                self.provisional.remove(&row.id);
            }
        }
    }

    /// Bytes of row pointers allocated: fixed at construction (the stall
    /// tests check it).
    #[must_use]
    pub const fn allocated(&self) -> usize {
        self.rows.capacity() * size_of::<Row>()
    }

    /// Appends `batch` (oldest first), trimming the front first. Of a batch
    /// longer than the capacity only the newest `capacity` rows are kept;
    /// the others still take sequence numbers.
    pub fn append(&mut self, batch: Vec<Row>) {
        let batch = if self.provisional.is_empty() && batch.iter().all(|r| is_final(&r.state)) {
            batch
        } else {
            self.take_updates(batch)
        };
        let skipped = batch.len().saturating_sub(self.cap);
        let incoming = batch.len() - skipped;
        let mut dropped = 0;
        if skipped > 0 || self.rows.len().saturating_add(incoming) > high_water(self.cap) {
            dropped = self.rows.len().saturating_sub(self.cap - incoming);
            self.forget_front(dropped);
            self.rows.drain(..dropped);
        }
        self.rows.extend(batch.into_iter().skip(skipped));
        self.first_seq = self
            .first_seq
            .saturating_add(dropped as u64)
            .saturating_add(skipped as u64);
        self.track(incoming);
    }

    /// Applies a current row from a change stream, replacing any older row
    /// for the same flow, including an already final row.
    pub fn upsert(&mut self, row: Row) {
        self.upsert_many(vec![row]);
    }

    /// Apply a bounded batch in flow-ID order and retain the newest `cap`
    /// IDs. Trimming after each batch gives the same selected IDs regardless
    /// of how the change stream divided or coalesced those updates.
    pub fn upsert_many(&mut self, rows: Vec<Row>) {
        let mut fresh = Vec::new();
        for row in rows {
            if let Some(i) = self.by_id.get(&row.id).and_then(|&seq| self.index(seq)) {
                let seq = self.first_seq.saturating_add(i as u64);
                if is_final(&row.state) {
                    self.provisional.remove(&row.id);
                } else {
                    self.provisional.insert(row.id, seq);
                }
                if self.rows[i] != row {
                    self.rows[i] = row;
                    self.changes = self.changes.wrapping_add(1);
                }
            } else {
                fresh.push(row);
            }
        }
        if fresh.is_empty() {
            return;
        }
        fresh.sort_by_key(|row| row.id);
        fresh.dedup_by_key(|row| row.id);
        if self.rows.last().is_none_or(|last| last.id < fresh[0].id) && fresh.len() <= self.cap {
            let dropped = self
                .rows
                .len()
                .saturating_add(fresh.len())
                .saturating_sub(self.cap);
            if dropped > 0 {
                self.forget_front(dropped);
                self.rows.drain(..dropped);
                self.first_seq = self.first_seq.saturating_add(dropped as u64);
            }
            self.append(fresh);
            return;
        }
        let old = std::mem::take(&mut self.rows);
        let mut old = old.into_iter().peekable();
        let mut fresh = fresh.into_iter().peekable();
        let mut merged = Vec::new();
        while old.peek().is_some() || fresh.peek().is_some() {
            let take_old = match (old.peek(), fresh.peek()) {
                (Some(a), Some(b)) => a.id < b.id,
                (Some(_), None) => true,
                _ => false,
            };
            if let Some(row) = if take_old { old.next() } else { fresh.next() } {
                merged.push(row);
            }
        }
        let dropped = merged.len().saturating_sub(self.cap);
        self.rows = merged.into_iter().skip(dropped).collect();
        self.first_seq = self.first_seq.saturating_add(dropped as u64);
        self.epoch = self.epoch.wrapping_add(1);
        self.by_id.clear();
        self.provisional.clear();
        self.track(self.rows.len());
    }

    /// Removes a flow no longer present or no longer matching the filter.
    /// Removing from the middle changes sequence positions, so readers rebuild.
    pub fn remove(&mut self, id: u64) -> bool {
        let Some(i) = self.by_id.get(&id).and_then(|&seq| self.index(seq)) else {
            return false;
        };
        self.rows.remove(i);
        self.epoch = self.epoch.wrapping_add(1);
        self.by_id.clear();
        self.provisional.clear();
        self.track(self.rows.len());
        true
    }

    /// Remove many missing rows with a single compaction and index rebuild.
    pub fn remove_many(&mut self, ids: &std::collections::HashSet<u64>) -> bool {
        if !ids.iter().any(|id| self.by_id.contains_key(id)) {
            return false;
        }
        let before = self.rows.len();
        self.rows.retain(|row| !ids.contains(&row.id));
        if self.rows.len() == before {
            return false;
        }
        self.epoch = self.epoch.wrapping_add(1);
        self.by_id.clear();
        self.provisional.clear();
        self.track(self.rows.len());
        true
    }

    /// Replaces every row (a new filter, or a snapshot after the engine's
    /// stream had a gap), keeping the newest `capacity`. Readers see a new
    /// epoch; the new rows' sequence numbers follow the old ones.
    pub fn replace(&mut self, rows: Vec<Row>) {
        let start = self.end_seq();
        self.rows.clear();
        self.provisional.clear();
        self.by_id.clear();
        self.first_seq = start;
        self.epoch = self.epoch.wrapping_add(1);
        self.append(rows);
    }
}

/// What changed in the store since the UI's last look.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Synced {
    /// Rows appended since the last look (after a rebuild: every row).
    pub added: usize,
    /// Rows dropped from the front since the last look: a selection or
    /// scroll offset by index moves up by this many (bn-3gx).
    pub dropped: u64,
    /// Rebuild what is derived from the rows (a sort order, counts): the
    /// store was replaced, or there was a gap.
    pub reloaded: bool,
    /// More than a store's length arrived between two looks: rows came and
    /// went unseen.
    pub gap: bool,
    /// Rows were replaced in place (a paused flow's state changed, or it
    /// finished): what is derived from row contents is stale.
    pub changed: bool,
}

/// The UI's record of what it has seen. See the module docs.
#[derive(Debug, Default)]
pub struct Cursor {
    next_seq: u64,
    first_seq: u64,
    epoch: u64,
    changes: u64,
    gaps: u64,
    reloads: u64,
}

impl Cursor {
    /// Times the UI fell more than a store's length behind.
    #[must_use]
    pub const fn gaps(&self) -> u64 {
        self.gaps
    }

    /// Times the UI rebuilt (gaps and replaced stores).
    #[must_use]
    pub const fn reloads(&self) -> u64 {
        self.reloads
    }

    /// Looks at `store` and records it as seen. Call it while holding the
    /// store's lock, after acknowledging the Dirty.
    pub fn sync(&mut self, store: &ViewStore) -> Synced {
        let replaced = store.epoch() != self.epoch;
        let gap = !replaced && self.next_seq < store.first_seq();
        let synced = if replaced || gap {
            self.reloads += 1;
            if gap {
                self.gaps += 1;
            }
            Synced {
                added: store.rows().len(),
                dropped: 0,
                reloaded: true,
                gap,
                changed: store.changes() != self.changes,
            }
        } else {
            let added = store.end_seq().saturating_sub(self.next_seq);
            Synced {
                added: usize::try_from(added).unwrap_or(usize::MAX),
                dropped: store.first_seq().saturating_sub(self.first_seq),
                reloaded: false,
                gap: false,
                changed: store.changes() != self.changes,
            }
        };
        self.changes = store.changes();
        self.next_seq = store.end_seq();
        self.first_seq = store.first_seq();
        self.epoch = store.epoch();
        synced
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u64) -> Row {
        // From JSON, so a new optional column does not break the test.
        Arc::new(
            teapot_api::registry::from_wire(serde_json::json!({
                "id": id, "state": "complete", "started_at": "", "websocket": false,
            }))
            .expect("a minimal flow row"),
        )
    }

    fn ids(rows: &[Row]) -> Vec<u64> {
        rows.iter().map(|r| r.id).collect()
    }

    fn in_state(id: u64, state: &str) -> Row {
        let mut r = FlowRow::clone(&row(id));
        state.clone_into(&mut r.state);
        Arc::new(r)
    }

    fn states(s: &ViewStore) -> Vec<(u64, String)> {
        s.rows().iter().map(|r| (r.id, r.state.clone())).collect()
    }

    #[test]
    fn live_insert_order_is_independent_of_coalescing_and_trimming() {
        let mut early = ViewStore::new(4);
        let mut coalesced = ViewStore::new(4);
        for store in [&mut early, &mut coalesced] {
            store.replace(vec![row(1), row(2), row(3), row(4)]);
            store.remove(2);
        }
        early.upsert(row(5));
        early.upsert(row(6));
        early.upsert(row(5));
        coalesced.upsert(row(6));
        coalesced.upsert(row(5));
        assert_eq!(ids(early.rows()), ids(coalesced.rows()));
        assert_eq!(ids(early.rows()), [3, 4, 5, 6]);
        early.upsert(row(7));
        coalesced.upsert(row(7));
        assert_eq!(ids(early.rows()), [4, 5, 6, 7]);
        assert_eq!(ids(early.rows()), ids(coalesced.rows()));
    }

    #[test]
    fn old_and_new_matches_at_capacity_select_the_same_ids_in_any_batch_order() {
        let mut early = ViewStore::new(4);
        let mut coalesced = ViewStore::new(4);
        for store in [&mut early, &mut coalesced] {
            store.replace(vec![row(3), row(4), row(5), row(6)]);
        }
        early.upsert(row(1));
        early.upsert(row(7));
        coalesced.upsert(row(7));
        coalesced.upsert(row(1));
        assert_eq!(ids(early.rows()), [4, 5, 6, 7]);
        assert_eq!(ids(early.rows()), ids(coalesced.rows()));
    }

    #[test]
    fn change_stream_upserts_final_rows_and_deletes_without_stale_indexes() {
        let mut s = ViewStore::new(4);
        let mut c = Cursor::default();
        s.append(vec![row(1), row(2), row(3)]);
        c.sync(&s);
        let mut updated = FlowRow::clone(&row(2));
        updated.path = Some("/updated".to_owned());
        s.upsert(Arc::new(updated.clone()));
        assert_eq!(ids(s.rows()), [1, 2, 3]);
        assert_eq!(s.rows()[1].path.as_deref(), Some("/updated"));
        assert!(c.sync(&s).changed);
        s.upsert(Arc::new(updated));
        assert_eq!(c.sync(&s), Synced::default());
        assert!(s.remove(1));
        assert!(!s.remove(1));
        assert!(c.sync(&s).reloaded);
        s.upsert(in_state(2, INTERCEPTED));
        assert!(s.set_state(2, LIVE));
        s.upsert(row(2));
        assert!(!s.set_state(2, INTERCEPTED));
        assert_eq!(ids(s.rows()), [2, 3]);
        s.append((4..8).map(row).collect());
        s.upsert(row(2));
        assert_eq!(s.rows().iter().filter(|r| r.id == 2).count(), 0);
    }

    #[test]
    fn trim_forgets_only_removed_index_entries_and_missing_removals_are_noops() {
        let mut s = ViewStore::new(4);
        s.replace(vec![in_state(1, LIVE), row(2), row(3), row(4)]);
        let mut c = Cursor::default();
        c.sync(&s);
        assert!(!s.remove_many(&std::collections::HashSet::new()));
        assert!(!s.remove_many(&std::collections::HashSet::from([99])));
        assert_eq!(c.sync(&s), Synced::default());

        // Monotone live batches trim at capacity, not at high-water.
        s.upsert_many(vec![row(5), row(6)]);
        assert_eq!(ids(s.rows()), [3, 4, 5, 6]);
        assert!(!s.set_state(1, INTERCEPTED));
        assert!(!s.remove(2));
        let changes = c.sync(&s);
        assert_eq!(
            (changes.added, changes.dropped, changes.reloaded),
            (2, 2, false)
        );
        assert!(s.remove_many(&std::collections::HashSet::from([4, 99])));
        assert_eq!(ids(s.rows()), [3, 5, 6]);
        assert!(c.sync(&s).reloaded);
    }

    #[test]
    fn trimming_an_older_duplicate_preserves_the_newer_index_entry() {
        let mut s = ViewStore::new(4);
        s.append(vec![row(1), row(2), row(1), row(3)]);
        s.append(vec![row(4), row(5)]);
        assert_eq!(ids(s.rows()), [1, 3, 4, 5]);
        assert!(s.remove(1));
        assert_eq!(ids(s.rows()), [3, 4, 5]);
    }

    #[test]
    fn oversized_batch_removes_old_rows_and_preserves_sequence_and_indexes() {
        let mut s = ViewStore::new(8);
        s.append(vec![in_state(1, LIVE)]);
        s.append((2..12).map(row).collect());
        assert_eq!(ids(s.rows()), [4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(s.first_seq(), 3);
        assert_eq!(s.end_seq(), 11);
        assert!(!s.set_state(1, INTERCEPTED));
        assert!(!s.remove(1));
        assert!(s.remove(4));
        assert_eq!(ids(s.rows()), [5, 6, 7, 8, 9, 10, 11]);
    }

    #[test]
    #[ignore = "release-mode store apply measurement"]
    fn measure_monotone_apply_at_100k() {
        let mut s = ViewStore::new(100_000);
        s.replace((0..100_000).map(row).collect());
        let batches: Vec<Vec<Row>> = (0..1_500)
            .map(|batch| {
                let first = 100_000 + batch * 100;
                (first..first + 100).map(row).collect()
            })
            .collect();
        let epoch = s.epoch();
        let start = std::time::Instant::now();
        for batch in batches {
            assert!(!s.remove_many(&std::collections::HashSet::new()));
            s.upsert_many(batch);
        }
        let elapsed = start.elapsed();
        assert_eq!(s.epoch(), epoch);
        assert_eq!(s.rows().len(), 100_000);
        assert_eq!(s.by_id.len(), 100_000);
        assert!(s.provisional.is_empty());
        assert_eq!(s.first_seq(), 150_000);
        assert!(
            s.rows()
                .iter()
                .enumerate()
                .all(|(i, r)| r.id == 150_000 + i as u64)
        );
        assert!(!s.remove(149_999));
        assert!(s.remove(150_000));
        if let Some(path) = std::env::var_os("TEAPOT_STORE_BENCH_LOG") {
            use std::io::Write as _;

            let mut log = std::fs::File::create_new(path).expect("create benchmark log");
            writeln!(
                log,
                "100k store: 150000 rows in {elapsed:?}, {:.0} rows/s",
                150_000.0 / elapsed.as_secs_f64()
            )
            .expect("write benchmark log");
        }
    }

    #[test]
    fn a_paused_row_is_updated_in_place_until_its_flow_finishes() {
        let mut s = ViewStore::new(8);
        let mut c = Cursor::default();
        s.append(vec![row(1), in_state(2, INTERCEPTED), row(3)]);
        assert_eq!(c.sync(&s).added, 3);
        // Let go: the same row, now live; no row is added.
        assert!(s.set_state(2, LIVE));
        assert!(!s.set_state(2, LIVE), "no change, no bump");
        let d = c.sync(&s);
        assert_eq!((d.added, d.changed), (0, true));
        // Finished: replaces it in place; from then on it is final.
        s.append(vec![row(2), row(4)]);
        assert_eq!(ids(s.rows()), [1, 2, 3, 4]);
        assert_eq!(s.rows()[1].state, "complete");
        let d = c.sync(&s);
        assert_eq!((d.added, d.changed), (1, true));
        assert!(
            !s.set_state(2, INTERCEPTED),
            "a finished row is never replaced"
        );
        assert_eq!(c.sync(&s), Synced::default());
    }

    #[test]
    fn settle_follows_the_queue_and_trimmed_or_replaced_rows_are_forgotten() {
        let mut s = ViewStore::new(4);
        s.append(vec![in_state(1, INTERCEPTED), in_state(2, LIVE)]);
        assert!(s.settle(&BTreeSet::from([2])));
        assert_eq!(
            states(&s),
            [(1, "live".to_owned()), (2, "intercepted".to_owned())]
        );
        assert!(!s.settle(&BTreeSet::from([2])));
        // Two rows of one flow in a batch are one row.
        s.append(vec![in_state(3, INTERCEPTED), row(3)]);
        assert_eq!(ids(s.rows()), [1, 2, 3]);
        // Trimmed from the front: a later row of flow 1 is appended.
        s.append((10..14).map(row).collect());
        assert!(!s.set_state(1, INTERCEPTED));
        s.replace(vec![in_state(5, INTERCEPTED)]);
        assert!(!s.set_state(2, LIVE), "forgotten by the replace");
        assert!(s.set_state(5, LIVE));
    }

    #[test]
    fn the_store_trims_before_appending_and_never_reallocates() {
        let mut s = ViewStore::new(8);
        let before = s.allocated();
        for id in 0..1_000 {
            s.append(vec![row(id), row(id + 10_000)]);
            assert!(s.rows().len() <= high_water(8));
            assert_eq!(s.allocated(), before);
        }
        assert_eq!(s.end_seq(), 2_000);
        assert_eq!(s.get(1_999).map(|r| r.id), Some(10_999));
        assert!(s.get(s.first_seq() - 1).is_none());
        // A batch larger than the store keeps its newest rows.
        s.append((0..20).map(row).collect());
        assert_eq!(ids(s.rows()), (12..20).collect::<Vec<_>>());
        assert_eq!(s.end_seq(), 2_020);
        assert_eq!(s.allocated(), before);
    }

    #[test]
    fn the_cursor_reports_appends_drops_and_gaps() {
        let mut s = ViewStore::new(4);
        let mut c = Cursor::default();
        s.append(vec![row(1), row(2)]);
        assert_eq!(
            c.sync(&s),
            Synced {
                added: 2,
                ..Synced::default()
            }
        );
        assert_eq!(c.sync(&s), Synced::default(), "nothing new");
        // Up to the high-water mark nothing is dropped; then the front goes.
        s.append(vec![row(3), row(4), row(5)]);
        assert_eq!(c.sync(&s).dropped, 0);
        s.append(vec![row(6)]);
        let d = c.sync(&s);
        assert_eq!((d.added, d.dropped), (1, 2));
        assert_eq!(ids(s.rows()), [3, 4, 5, 6]);

        // More than a store's length arrives between two looks.
        s.append((7..17).map(row).collect());
        let g = c.sync(&s);
        assert!(g.gap && g.reloaded);
        assert_eq!(c.gaps(), 1);
        assert_eq!(g.added, s.rows().len());
    }

    #[test]
    fn a_replaced_store_rebuilds_without_counting_a_gap() {
        let mut s = ViewStore::new(4);
        let mut c = Cursor::default();
        s.append(vec![row(1)]);
        c.sync(&s);
        s.replace(vec![row(7), row(8)]);
        let r = c.sync(&s);
        assert!(r.reloaded && !r.gap);
        assert_eq!((c.gaps(), c.reloads()), (0, 1));
        assert_eq!(ids(s.rows()), [7, 8]);
        s.append(vec![row(9)]);
        assert_eq!(c.sync(&s).added, 1);
    }
}
