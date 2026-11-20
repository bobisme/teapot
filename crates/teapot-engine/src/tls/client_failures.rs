//! Count of client TLS failures per host, read by the pass-through switch.
//!
//! Some clients pin certificates and never accept teapot's leaf; others do not
//! trust the teapot CA yet. Both show up here as handshakes the client broke
//! off by rejecting the certificate. bn-1v0 reads
//! [`HostFailures::rejected_in_a_row`] to decide when to switch a host to
//! pass-through (never for a name-restricted pass destination).
//!
//! Keyed by the name the leaf was minted for (the SNI, else the `CONNECT`
//! authority), in canonical form, and bounded (an LRU of
//! [`DEFAULT_CAPACITY`] hosts), so a client that invents names cannot grow it.
//! A successful handshake for a host clears its run of rejections; the
//! totals stay.
//!
//! Owner: bn-3cn. Read by bn-1v0.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};

use lru::LruCache;

use super::intercept::FailureKind;
use crate::ca::mint::LeafName;

/// Hosts remembered.
pub const DEFAULT_CAPACITY: NonZeroUsize = match NonZeroUsize::new(4_096) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};

/// What is known about one host's client handshakes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostFailures {
    /// Handshakes the client broke off by rejecting teapot's certificate,
    /// since the last successful one.
    pub rejected_in_a_row: u32,
    /// Every failed handshake for the host.
    pub failures: u64,
    /// Successful handshakes.
    pub successes: u64,
    /// The kind of the latest failure.
    pub last: Option<FailureKind>,
}

/// The per-host counts (module docs).
pub struct ClientFailures {
    hosts: Mutex<LruCache<LeafName, HostFailures>>,
}

impl Default for ClientFailures {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl ClientFailures {
    /// Empty, remembering at most `capacity` hosts.
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            hosts: Mutex::new(LruCache::new(capacity)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LruCache<LeafName, HostFailures>> {
        // Plain map updates: a poisoned lock leaves nothing inconsistent.
        self.hosts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes a failed handshake for `host`.
    pub fn record_failure(&self, host: &LeafName, kind: FailureKind) {
        let mut hosts = self.lock();
        let entry = hosts.get_or_insert_mut(host.clone(), HostFailures::default);
        entry.failures = entry.failures.saturating_add(1);
        entry.last = Some(kind);
        if kind == FailureKind::CertificateRejected {
            entry.rejected_in_a_row = entry.rejected_in_a_row.saturating_add(1);
        }
        drop(hosts);
    }

    /// Notes a successful handshake for `host`: its run of rejections ends.
    pub fn record_success(&self, host: &LeafName) {
        let mut hosts = self.lock();
        let entry = hosts.get_or_insert_mut(host.clone(), HostFailures::default);
        entry.successes = entry.successes.saturating_add(1);
        entry.rejected_in_a_row = 0;
        drop(hosts);
    }

    /// The counts for `host`; `None` when nothing is remembered about it.
    #[must_use]
    pub fn get(&self, host: &LeafName) -> Option<HostFailures> {
        self.lock().peek(host).copied()
    }

    /// Hosts remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True when nothing is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

impl fmt::Debug for ClientFailures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hosts = self.lock();
        f.debug_struct("ClientFailures")
            .field("hosts", &hosts.len())
            .field("capacity", &hosts.cap())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> LeafName {
        LeafName::from_server_name(s.as_bytes()).expect("name")
    }

    #[test]
    fn rejections_run_until_a_success() {
        let f = ClientFailures::default();
        let a = name("a.example.test");
        assert_eq!(f.get(&a), None);
        f.record_failure(&a, FailureKind::CertificateRejected);
        f.record_failure(&a, FailureKind::CertificateRejected);
        f.record_failure(&a, FailureKind::TimedOut);
        let got = f.get(&a).expect("a");
        assert_eq!(got.rejected_in_a_row, 2);
        assert_eq!(got.failures, 3);
        assert_eq!(got.last, Some(FailureKind::TimedOut));
        f.record_success(&a);
        let got = f.get(&a).expect("a");
        assert_eq!(got.rejected_in_a_row, 0);
        assert_eq!((got.failures, got.successes), (3, 1));
    }

    #[test]
    fn spellings_of_one_host_share_an_entry_and_the_map_is_bounded() {
        let f = ClientFailures::new(NonZeroUsize::new(2).expect("2"));
        f.record_failure(&name("A.Example.TEST."), FailureKind::Protocol);
        assert_eq!(f.get(&name("a.example.test")).map(|h| h.failures), Some(1));
        for host in ["b.test", "c.test", "d.test"] {
            f.record_failure(&name(host), FailureKind::Protocol);
        }
        assert_eq!(f.len(), 2);
        assert_eq!(f.get(&name("a.example.test")), None);
    }
}
