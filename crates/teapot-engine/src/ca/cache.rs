//! Bounded LRU leaf cache with one mint per name.
//!
//! Keyed by [`LeafName`] (canonical, so spellings of one host share an entry)
//! and bounded at a fixed number of entries ([`DEFAULT_CAPACITY`], plan 6.3),
//! so a client that invents names evicts old leaves instead of growing memory.
//! Each key is at most 253 bytes and each entry one leaf, so the bound is on
//! bytes too.
//!
//! Each entry is a once-cell. The first request for a name puts an empty cell
//! in the cache and mints into it outside the cache lock; requests that arrive
//! meanwhile wait on that cell (`OnceLock::get_or_init`) and get the same leaf,
//! so concurrent handshakes for one name mint once. The wait is one mint (about
//! 0.1 ms) and happens inside rustls' synchronous certificate callback; no lock
//! is held across an await because there is none. A failed mint is shared with
//! its waiters and then dropped from the cache, so the next request tries
//! again.
//!
//! A leaf is served only while it is fresh by the engine's clock: from its
//! `not_before` to [`REFRESH_MARGIN`] before its `not_after`. A stale entry is
//! replaced by a new mint. In the root's last [`REFRESH_MARGIN`] no leaf is
//! fresh, so each handshake mints one.
//!
//! Owner: bn-2t4.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use lru::LruCache;
use time::{Duration, OffsetDateTime};

use super::mint::{LeafName, MintError, MintedLeaf};

/// Default number of cached leaves (plan 6.3: about 2,000).
pub const DEFAULT_CAPACITY: NonZeroUsize = match NonZeroUsize::new(2_000) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};

/// A leaf is replaced this long before its `not_after`. So a client whose clock
/// is ahead by less than this accepts every leaf, however long the engine runs.
pub const REFRESH_MARGIN: Duration = Duration::days(3);

type Cell = Arc<OnceLock<Result<Arc<MintedLeaf>, MintError>>>;

/// The cache.
pub struct LeafCache {
    entries: Mutex<LruCache<LeafName, Cell>>,
}

impl LeafCache {
    /// An empty cache holding at most `capacity` leaves.
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            entries: Mutex::new(LruCache::new(capacity)),
        }
    }

    /// The fresh leaf for `name`, minting it with `mint` if there is none.
    /// `mint` runs at most once per name at a time, however many callers ask.
    ///
    /// # Errors
    ///
    /// The [`MintError`] from `mint` (shared by every caller that waited on it).
    pub fn get_or_mint(
        &self,
        name: &LeafName,
        now: OffsetDateTime,
        mint: impl FnOnce() -> Result<MintedLeaf, MintError>,
    ) -> Result<Arc<MintedLeaf>, MintError> {
        let cell = self.cell_for(name, now);
        let result = cell.get_or_init(|| mint().map(Arc::new)).clone();
        if result.is_err() {
            self.forget(name, &cell);
        }
        result
    }

    /// Number of entries (minted or being minted).
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True when nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// The bound.
    #[must_use]
    pub fn capacity(&self) -> NonZeroUsize {
        self.lock().cap()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LruCache<LeafName, Cell>> {
        // The lock guards plain map operations that cannot leave the map
        // inconsistent, so a poisoned lock is still usable.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cell to use for `name`: the cached one if it is being minted or
    /// holds a fresh leaf, else a new empty one put in its place.
    fn cell_for(&self, name: &LeafName, now: OffsetDateTime) -> Cell {
        let mut entries = self.lock();
        if let Some(cell) = entries.get(name) {
            let usable = match cell.get() {
                None => true,
                Some(Ok(leaf)) => is_fresh(leaf, now),
                Some(Err(_)) => false,
            };
            if usable {
                return Arc::clone(cell);
            }
        }
        let cell = Cell::default();
        entries.put(name.clone(), Arc::clone(&cell));
        cell
    }

    /// Drop `cell` from the cache if it is still the entry for `name`.
    fn forget(&self, name: &LeafName, cell: &Cell) {
        let mut entries = self.lock();
        if entries.peek(name).is_some_and(|c| Arc::ptr_eq(c, cell)) {
            entries.pop(name);
        }
    }
}

impl fmt::Debug for LeafCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries = self.lock();
        f.debug_struct("LeafCache")
            .field("len", &entries.len())
            .field("capacity", &entries.cap())
            .finish()
    }
}

/// Whether `leaf` may be served at `now`.
#[must_use]
pub fn is_fresh(leaf: &MintedLeaf, now: OffsetDateTime) -> bool {
    now >= leaf.not_before() && now + REFRESH_MARGIN < leaf.not_after()
}
