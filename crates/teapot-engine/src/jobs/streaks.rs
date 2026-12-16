//! The bounded table of per-host streaks a job's trackers share (bn-3rvui):
//! connect failures in a row ([`super::unreachable::HostDowns`]) and
//! blocked responses in a row ([`crate::challenge::HostBlocks`]).
//!
//! A table holds runs (a streak still under its limit) and stops (a host
//! that reached it), together at most its cap. Nothing is ever evicted:
//!
//! - A run leaves the table only when its host answers; a stop never
//!   leaves it. A host keeps its count whatever other hosts do.
//! - A host the table does not hold cannot be recorded when the table is
//!   full or the host's key is longer than [`MAX_KEY_BYTES`]
//!   ([`Streaks::untrackable`]). Admission skips it, and the job's result
//!   says the tracker was full. A host that cannot be counted is never
//!   sent to, so it never gets past its limit.
//!
//! A key holds at most [`MAX_KEY_BYTES`], so the cap bounds the memory too.

use std::collections::HashMap;

/// The longest key a table records.
///
/// A host name of 253 bytes (the most DNS allows), `:` and a port of 5
/// digits, with room for the brackets of an IPv6 literal. No target a
/// resolver can reach has a longer key.
pub const MAX_KEY_BYTES: usize = 264;

/// The runs and stops of one tracker, at most `cap` together.
#[derive(Debug, Clone)]
pub struct Streaks<V, S> {
    cap: usize,
    runs: HashMap<String, V>,
    /// The stops, in the order they were made.
    stops: Vec<S>,
    /// The index in `stops` of each stopped key.
    stopped: HashMap<String, usize>,
}

impl<V, S> Streaks<V, S> {
    /// A table of at most `cap` (at least 1) entries, runs and stops
    /// together.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            runs: HashMap::new(),
            stops: Vec::new(),
            stopped: HashMap::new(),
        }
    }

    /// The run of `key`, when it has one.
    #[must_use]
    pub fn run(&self, key: &str) -> Option<&V> {
        self.runs.get(key)
    }

    /// The stop of `key`, when it has one.
    #[must_use]
    pub fn stop(&self, key: &str) -> Option<&S> {
        self.stopped.get(key).and_then(|&at| self.stops.get(at))
    }

    /// The stop of `key`, to change it.
    pub fn stop_mut(&mut self, key: &str) -> Option<&mut S> {
        self.stopped.get(key).and_then(|&at| self.stops.get_mut(at))
    }

    /// The stops, in the order they were made.
    #[must_use]
    pub fn stops(&self) -> &[S] {
        &self.stops
    }

    /// Entries held, runs and stops: at most the cap.
    #[must_use]
    pub fn len(&self) -> usize {
        self.runs.len() + self.stops.len()
    }

    /// No entry is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the table holds `key`, as a run or a stop.
    #[must_use]
    pub fn holds(&self, key: &str) -> bool {
        self.runs.contains_key(key) || self.stopped.contains_key(key)
    }

    /// Whether `key` cannot be recorded: the table does not hold it, and it
    /// is full or the key is longer than [`MAX_KEY_BYTES`]. Admission
    /// skips such a key.
    #[must_use]
    pub fn untrackable(&self, key: &str) -> bool {
        !self.holds(key) && (key.len() > MAX_KEY_BYTES || self.len() >= self.cap)
    }

    /// The run of `key`, made with `new` when absent. `None` when `key` is
    /// stopped or cannot be recorded ([`Self::untrackable`]).
    pub fn touch(&mut self, key: &str, new: impl FnOnce() -> V) -> Option<&mut V> {
        if self.stopped.contains_key(key) || self.untrackable(key) {
            return None;
        }
        Some(self.runs.entry(key.to_owned()).or_insert_with(new))
    }

    /// Ends the run of `key` (its host answered), and gives it back.
    pub fn end_run(&mut self, key: &str) -> Option<V> {
        self.runs.remove(key)
    }

    /// Stops `key` with `stop`, in place of its run. False, and nothing
    /// changes, when `key` is already stopped or cannot be recorded.
    pub fn add_stop(&mut self, key: &str, stop: S) -> bool {
        if self.stopped.contains_key(key) || self.untrackable(key) {
            return false;
        }
        self.runs.remove(key);
        self.stopped.insert(key.to_owned(), self.stops.len());
        self.stops.push(stop);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_table_records_no_new_key_and_never_drops_an_entry() {
        let mut s: Streaks<u32, &str> = Streaks::new(3);
        *s.touch("a", || 0).expect("a") += 1;
        *s.touch("b", || 0).expect("b") += 1;
        assert!(s.add_stop("c", "stop c"));
        assert_eq!(s.len(), 3);
        // Full: a new key is not recorded, and neither run goes.
        assert!(s.untrackable("d"));
        assert!(s.touch("d", || 0).is_none());
        assert!(!s.add_stop("d", "stop d"));
        assert_eq!((s.run("a"), s.run("b")), (Some(&1), Some(&1)));
        // A key held still counts, and stops in place of its run.
        *s.touch("a", || 0).expect("a") += 1;
        assert_eq!(s.run("a"), Some(&2));
        assert!(!s.untrackable("a") && !s.untrackable("c"));
        assert!(s.add_stop("a", "stop a"));
        assert_eq!(s.stops(), &["stop c", "stop a"]);
        assert!(s.touch("a", || 0).is_none(), "a stop has no run");
        assert!(!s.add_stop("a", "again"), "a stop is made once");
        // An answer frees its run's room; a stop never leaves.
        assert_eq!(s.end_run("b"), Some(1));
        assert!(!s.untrackable("d"));
        assert!(s.touch("d", || 0).is_some());
        assert_eq!(s.len(), 3);
        assert_eq!(s.stop("c"), Some(&"stop c"));
    }

    #[test]
    fn a_key_longer_than_a_host_name_is_never_recorded() {
        let mut s: Streaks<u32, ()> = Streaks::new(8);
        let long = "a".repeat(MAX_KEY_BYTES + 1);
        assert!(s.untrackable(&long));
        assert!(s.touch(&long, || 0).is_none());
        assert!(!s.add_stop(&long, ()));
        assert!(s.is_empty());
        let longest = "a".repeat(MAX_KEY_BYTES);
        assert!(s.touch(&longest, || 0).is_some());
        assert_eq!(s.len(), 1);
    }
}
