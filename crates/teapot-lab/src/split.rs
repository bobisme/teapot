//! Short reads and partial writes: how many bytes one poll may move.
//!
//! A [`Split`] is the schedule of per-call byte limits for one direction of
//! one connection end: unlimited, a fixed limit (1 is "one byte at a time"),
//! an explicit list, or sizes drawn from a seeded [`SplitMix64`]. It is plain
//! data: it compares, clones and prints, so a failing scenario can be replayed
//! from what the test log shows. [`SplitState`] walks it during a run.
//!
//! Nothing here reads the wall clock or the OS: the same [`Split`] gives the
//! same limits, always.
//!
//! Owner: bn-23b.

use std::fmt;

/// The `SplitMix64` generator: tiny, fast, and fully determined by its seed.
/// The lab uses it wherever a test needs reproducible "random" numbers
/// outside asupersync's own seeded scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// A generator that starts from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next 64 bits.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..bound` (0 when `bound` is 0). The modulo bias is
    /// irrelevant for test plans.
    pub const fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    /// A number in `low..=high` (`low` when `high <= low`).
    pub const fn between(&mut self, low: u64, high: u64) -> u64 {
        if high <= low {
            low
        } else {
            low + self.below(high - low + 1)
        }
    }

    /// True with probability `percent` in 100.
    pub const fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// A schedule of per-call byte limits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Split {
    /// No limit: each call moves whatever the buffer and the wire allow.
    #[default]
    Whole,
    /// Each call moves at most this many bytes (at least 1). `Every(1)` is
    /// one byte at a time.
    Every(usize),
    /// These limits in order, one per call that moved bytes; after the last,
    /// no limit.
    List(Vec<usize>),
    /// These limits in order, over and over.
    Cycle(Vec<usize>),
    /// Limits drawn from `SplitMix64::new(seed)`, each in `1..=max`.
    Seeded {
        /// The generator seed.
        seed: u64,
        /// The largest limit (at least 1).
        max: usize,
    },
}

impl Split {
    /// One byte per call.
    #[must_use]
    pub const fn one_byte() -> Self {
        Self::Every(1)
    }

    /// Seeded limits in `1..=max`.
    #[must_use]
    pub const fn seeded(seed: u64, max: usize) -> Self {
        Self::Seeded { seed, max }
    }

    /// True when this split never limits a call.
    #[must_use]
    pub const fn is_whole(&self) -> bool {
        match self {
            Self::Whole => true,
            Self::List(v) | Self::Cycle(v) => v.is_empty(),
            Self::Every(_) | Self::Seeded { .. } => false,
        }
    }

    /// The first `n` limits this split gives, for printing and for tests that
    /// assert "the same seed gives the same splits". `usize::MAX` stands for
    /// "no limit".
    #[must_use]
    pub fn first(&self, n: usize) -> Vec<usize> {
        let mut state = SplitState::new(self);
        (0..n)
            .map(|_| {
                let limit = state.peek();
                state.commit();
                limit
            })
            .collect()
    }
}

impl fmt::Display for Split {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Whole => write!(f, "whole"),
            Self::Every(n) => write!(f, "every({n})"),
            Self::List(v) => write!(f, "list({v:?})"),
            Self::Cycle(v) => write!(f, "cycle({v:?})"),
            Self::Seeded { seed, max } => write!(f, "seeded(seed={seed}, max={max})"),
        }
    }
}

/// A [`Split`] being walked.
///
/// `peek` gives the limit for the next call without using it up; `commit`
/// uses it up once the call really moved bytes, so a call that returned
/// `Pending` does not skip a limit.
#[derive(Debug, Clone)]
pub struct SplitState {
    split: Split,
    index: usize,
    rng: SplitMix64,
    /// The seeded limit already drawn but not committed.
    drawn: Option<usize>,
}

impl SplitState {
    /// Starts walking `split`.
    #[must_use]
    pub fn new(split: &Split) -> Self {
        let seed = match split {
            Split::Seeded { seed, .. } => *seed,
            _ => 0,
        };
        Self {
            split: split.clone(),
            index: 0,
            rng: SplitMix64::new(seed),
            drawn: None,
        }
    }

    /// The limit for the next call (`usize::MAX` for none, never 0).
    pub fn peek(&mut self) -> usize {
        let limit = match &self.split {
            Split::Whole => usize::MAX,
            Split::Every(n) => *n,
            Split::List(v) => v.get(self.index).copied().unwrap_or(usize::MAX),
            Split::Cycle(v) if v.is_empty() => usize::MAX,
            Split::Cycle(v) => v[self.index % v.len()],
            Split::Seeded { max, .. } => {
                let max = (*max).max(1);
                if let Some(d) = self.drawn {
                    d
                } else {
                    let d = usize::try_from(self.rng.between(1, max as u64)).unwrap_or(1);
                    self.drawn = Some(d);
                    d
                }
            }
        };
        limit.max(1)
    }

    /// The call that used the peeked limit moved bytes: move on.
    pub const fn commit(&mut self) {
        self.index += 1;
        self.drawn = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_matches_the_reference_sequence() {
        // The published SplitMix64 test vector for seed 1234567.
        let mut rng = SplitMix64::new(1_234_567);
        assert_eq!(
            [rng.next_u64(), rng.next_u64(), rng.next_u64()],
            [
                6_457_827_717_110_365_317,
                3_203_168_211_198_807_973,
                9_817_491_932_198_370_423
            ]
        );
    }

    #[test]
    fn a_seeded_split_repeats_for_a_seed_and_differs_across_seeds() {
        let a = Split::seeded(7, 5);
        assert_eq!(a.first(64), Split::seeded(7, 5).first(64));
        assert!(a.first(64).iter().all(|n| (1..=5).contains(n)));
        let mut distinct = std::collections::BTreeSet::new();
        for seed in 0..20 {
            distinct.insert(Split::seeded(seed, 5).first(16));
        }
        assert_eq!(distinct.len(), 20, "every seed gives its own splits");
    }

    #[test]
    fn peek_does_not_use_up_a_limit_until_commit() {
        let mut state = SplitState::new(&Split::seeded(3, 9));
        let first = state.peek();
        assert_eq!(state.peek(), first);
        state.commit();
        let mut again = SplitState::new(&Split::seeded(3, 9));
        assert_eq!(again.peek(), first);
        again.commit();
        assert_eq!(state.peek(), again.peek());
    }

    #[test]
    fn list_runs_out_and_cycle_repeats() {
        assert_eq!(
            Split::List(vec![2, 3]).first(4),
            [2, 3, usize::MAX, usize::MAX]
        );
        assert_eq!(Split::Cycle(vec![2, 3]).first(5), [2, 3, 2, 3, 2]);
        assert_eq!(Split::Every(0).first(2), [1, 1], "a zero limit means 1");
        assert!(Split::Whole.is_whole() && Split::List(vec![]).is_whole());
    }
}
