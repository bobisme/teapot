//! A bounded, versioned source for a future local refilter.
//!
//! A snapshot is available only after the caller proves that pagination was
//! complete and the writer fence has been reconciled. Changes invalidate
//! outstanding tickets before their rows are fetched. The caller may settle
//! a batch only after all earlier changes have been applied.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teapot_api::commands::flows::FlowRow;

/// A snapshot ticket. A consumer must validate it immediately before publishing.
#[derive(Debug, Clone)]
pub struct Ticket {
    source: u64,
    revision: u64,
    /// Rows ordered by flow ID, oldest first.
    pub rows: Vec<Arc<FlowRow>>,
}

/// An independently bounded collection; never silently evicts source rows.
#[derive(Debug)]
pub struct CertifiedRows {
    source: u64,
    capacity: usize,
    enabled: bool,
    revision: u64,
    complete: bool,
    settled: bool,
    rows: BTreeMap<u64, Arc<FlowRow>>,
}

static NEXT_SOURCE: AtomicU64 = AtomicU64::new(1);

impl CertifiedRows {
    /// Start without a certificate.
    #[must_use]
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            source: NEXT_SOURCE.fetch_add(1, Ordering::Relaxed),
            capacity,
            enabled: false,
            revision: 0,
            complete: false,
            settled: false,
            rows: BTreeMap::new(),
        }
    }

    /// Enable a future cache consumer. Disabled by default so callers that
    /// do not use the cache do not pay for a second copy of the snapshot.
    pub(crate) fn enable(&mut self) {
        self.invalidate();
        self.enabled = true;
    }

    /// Discard the certificate on a gap, reconnect, filter or scope change.
    pub(crate) fn invalidate(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.complete = false;
        self.settled = false;
        self.rows.clear();
    }

    /// Begin a fresh snapshot. `complete` must include pagination and advice checks.
    pub(crate) fn begin(&mut self, rows: &[Arc<FlowRow>], complete: bool) {
        self.invalidate();
        if !self.enabled || !complete || rows.len() > self.capacity {
            return;
        }
        for row in rows {
            if self.rows.insert(row.id, Arc::clone(row)).is_some() {
                self.invalidate();
                return;
            }
        }
        self.complete = true;
    }

    /// A stream change has arrived. Invalidate every outstanding ticket first.
    pub(crate) const fn changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.settled = false;
    }

    /// Apply a lookup for all `ids`, including missing IDs (deletions).
    pub(crate) fn apply(&mut self, ids: &[u64], rows: &[Arc<FlowRow>]) {
        if !self.complete {
            return;
        }
        self.changed();
        let requested: HashSet<_> = ids.iter().copied().collect();
        let mut seen = HashSet::new();
        if rows
            .iter()
            .any(|r| !requested.contains(&r.id) || !seen.insert(r.id))
        {
            self.invalidate();
            return;
        }
        for id in ids {
            self.rows.remove(id);
        }
        for row in rows {
            self.rows.insert(row.id, Arc::clone(row));
        }
        if self.rows.len() > self.capacity {
            self.invalidate();
        }
    }

    /// Mark the source settled only after the caller has reconciled its fence
    /// and all changes currently queued ahead of publication.
    pub(crate) const fn settle(&mut self) {
        self.settled = self.complete;
    }

    pub(crate) const fn is_ready(&self) -> bool {
        self.complete && self.settled
    }

    /// Capture a ticket without keeping the cache lock during evaluation.
    #[must_use]
    pub fn ticket(&self) -> Option<Ticket> {
        (self.complete && self.settled).then(|| Ticket {
            source: self.source,
            revision: self.revision,
            rows: self.rows.values().cloned().collect(),
        })
    }

    /// Check under the same lock used to publish the computed view.
    #[must_use]
    pub const fn valid(&self, ticket: &Ticket) -> bool {
        self.complete
            && self.settled
            && self.source == ticket.source
            && self.revision == ticket.revision
    }
}
