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
//! The store is trimmed from the front **before** appending, to a high-water
//! mark of `capacity + capacity / 4` reserved up front, so a burst after a
//! stall never grows the allocation (spike 2 saw a one-time +2 MiB from
//! trimming after `extend`).
//!
//! Owner: bn-3tu.

use std::sync::Arc;

use teapot_api::commands::flows::FlowRow;

/// One row. Shared so a view can keep a row (the selected flow) after the
/// lock is released.
pub type Row = Arc<FlowRow>;

/// Rows kept by default (plan 10.2: the table holds 100,000 flows).
pub const DEFAULT_CAPACITY: usize = 100_000;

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
        let i = usize::try_from(seq.checked_sub(self.first_seq)?).ok()?;
        self.rows.get(i)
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
        let skipped = batch.len().saturating_sub(self.cap);
        let incoming = batch.len() - skipped;
        let mut dropped = 0;
        if self.rows.len().saturating_add(incoming) > high_water(self.cap) {
            dropped = self.rows.len().saturating_sub(self.cap - incoming);
            self.rows.drain(..dropped);
        }
        self.rows.extend(batch.into_iter().skip(skipped));
        self.first_seq = self
            .first_seq
            .saturating_add(dropped as u64)
            .saturating_add(skipped as u64);
    }

    /// Replaces every row (a new filter, or a snapshot after the engine's
    /// stream had a gap), keeping the newest `capacity`. Readers see a new
    /// epoch; the new rows' sequence numbers follow the old ones.
    pub fn replace(&mut self, rows: Vec<Row>) {
        let start = self.end_seq();
        self.rows.clear();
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
}

/// The UI's record of what it has seen. See the module docs.
#[derive(Debug, Default)]
pub struct Cursor {
    next_seq: u64,
    first_seq: u64,
    epoch: u64,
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
            }
        } else {
            let added = store.end_seq().saturating_sub(self.next_seq);
            Synced {
                added: usize::try_from(added).unwrap_or(usize::MAX),
                dropped: store.first_seq().saturating_sub(self.first_seq),
                reloaded: false,
                gap: false,
            }
        };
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
            serde_json::from_value(serde_json::json!({
                "id": id, "state": "complete", "started_at": "", "websocket": false,
            }))
            .expect("a minimal flow row"),
        )
    }

    fn ids(rows: &[Row]) -> Vec<u64> {
        rows.iter().map(|r| r.id).collect()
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
