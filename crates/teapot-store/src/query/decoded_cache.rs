//! Decoded inspection bodies retained by a running engine (bn-2oa9).

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use teapot_core::decode::{Coding, DEFAULT_MAX_OUTPUT, Decoded, Status, TruncationReason};
use teapot_core::flow::{BodyHash, Completeness};

use super::{BodyBytes, BodyRead, Decoding};
use crate::blob::{BlobError, Corruption};

const MAX_BYTES: usize = 2 * DEFAULT_MAX_OUTPUT;
const MAX_ENTRIES: usize = 32;

#[derive(PartialEq, Eq)]
pub(super) struct CacheKey {
    pub(super) hash: BodyHash,
    // A blob can appear with different Content-Encoding headers.
    pub(super) codings: Vec<Coding>,
}

impl CacheKey {
    /// Check the actual decode input, including on hits. Opening a file
    /// and comparing its length cannot establish a content-addressed key.
    pub(super) fn verify(&self, raw: &[u8]) -> Result<(), BlobError> {
        let found = BodyHash(*blake3::hash(raw).as_bytes());
        if found != self.hash {
            return Err(BlobError::Corrupt {
                hash: self.hash,
                corruption: Corruption::Hash { found },
            });
        }
        Ok(())
    }
}

pub(super) struct CachedBody {
    pub(super) decoded: Decoded,
    pub(super) raw_len: u64,
}

impl CachedBody {
    pub(super) fn window(
        &self,
        read: BodyRead,
        offset: u64,
        stored_len: u64,
        completeness: Completeness,
    ) -> BodyBytes {
        let full = &self.decoded.data;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(full.len());
        let end = start.saturating_add(read.max_bytes).min(full.len());
        let more = end < full.len();
        // Keep the window's status as it would be if decoding had stopped
        // here. A later stream fault is reported at the end of the prefix.
        let status = if more {
            Status::Truncated {
                reason: TruncationReason::OutputLimit,
            }
        } else {
            self.decoded.status
        };
        BodyBytes {
            bytes: full[start..end].to_vec(),
            stored_len,
            completeness,
            cut: more || !self.decoded.is_complete() || self.raw_len < stored_len,
            decoding: Decoding::Decoded {
                status,
                codings: self.decoded.codings.clone(),
            },
        }
    }
}

#[derive(Default)]
struct Entries {
    lru: VecDeque<(CacheKey, CachedBody)>,
    bytes: usize,
}

/// An in-memory cache for decoded windows of immutable stored bodies.
///
/// Its owner controls its lifetime. The LRU retains up to 40 MiB of decoded
/// data capacity and at most 32 entries, including partial or empty results.
#[derive(Default)]
pub struct DecodedBodyCache(Mutex<Entries>);

impl fmt::Debug for DecodedBodyCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedBodyCache").finish_non_exhaustive()
    }
}

impl DecodedBodyCache {
    pub(super) fn window(
        &self,
        key: &CacheKey,
        read: BodyRead,
        offset: u64,
        stored_len: u64,
        completeness: Completeness,
    ) -> Option<BodyBytes> {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let index = entries.lru.iter().position(|(k, _)| k == key)?;
        let entry = entries.lru.remove(index)?;
        let body = entry.1.window(read, offset, stored_len, completeness);
        entries.lru.push_back(entry);
        drop(entries);
        Some(body)
    }

    pub(super) fn insert(&self, key: CacheKey, body: CachedBody) {
        let bytes = body.decoded.data.capacity();
        if bytes > MAX_BYTES {
            return;
        }
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // A concurrent miss may already have filled this key while this
        // call was decoding. Mark it most recent without duplicating it.
        if let Some(index) = entries.lru.iter().position(|(k, _)| *k == key)
            && let Some(entry) = entries.lru.remove(index)
        {
            entries.lru.push_back(entry);
            return;
        }
        while entries.bytes + bytes > MAX_BYTES || entries.lru.len() >= MAX_ENTRIES {
            let Some((_, oldest)) = entries.lru.pop_front() else {
                break;
            };
            entries.bytes -= oldest.decoded.data.capacity();
        }
        entries.bytes += bytes;
        entries.lru.push_back((key, body));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> CacheKey {
        CacheKey {
            hash: BodyHash([byte; 32]),
            codings: vec![Coding::Gzip],
        }
    }

    fn body(capacity: usize) -> CachedBody {
        CachedBody {
            decoded: Decoded {
                data: Vec::with_capacity(capacity),
                status: Status::Complete,
                codings: vec![Coding::Gzip],
            },
            raw_len: 0,
        }
    }

    #[test]
    fn storage_is_bounded_by_capacity_and_promotes_hits() {
        let cache = DecodedBodyCache::default();
        let has = |byte| {
            cache
                .window(
                    &key(byte),
                    BodyRead::default(),
                    0,
                    0,
                    Completeness::Complete,
                )
                .is_some()
        };
        cache.insert(key(1), body(DEFAULT_MAX_OUTPUT));
        cache.insert(key(2), body(DEFAULT_MAX_OUTPUT));
        assert!(has(1));
        cache.insert(key(3), body(DEFAULT_MAX_OUTPUT));
        assert!(!has(2));
        assert!(has(1) && has(3));
        cache.insert(key(1), body(DEFAULT_MAX_OUTPUT));
        let entries = cache.0.into_inner().expect("cache");
        assert_eq!(entries.lru.len(), 2);
        assert_eq!(entries.bytes, MAX_BYTES);
    }

    #[test]
    fn empty_results_cannot_unbound_metadata() {
        let cache = DecodedBodyCache::default();
        for byte in 0..=u8::try_from(MAX_ENTRIES).expect("fits") {
            cache.insert(key(byte), body(0));
        }
        let entries = cache.0.into_inner().expect("cache");
        assert_eq!(entries.lru.len(), MAX_ENTRIES);
        assert!(!entries.lru.iter().any(|(entry, _)| *entry == key(0)));
    }
}
