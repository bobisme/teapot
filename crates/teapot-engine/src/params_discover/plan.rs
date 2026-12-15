//! The sans-io half of `params discover` (bn-2bvs).
//!
//! The marker, the batches, the worst-case estimate and the halving driver.
//! Nothing here sends; [`super::run`] sends what [`Driver::propose`]
//! proposes and gives the verdict back.
//!
//! # Batches
//!
//! [`batches`] cuts one class's candidates, in their order, into batches of
//! at most `max_count` candidates and `max_bytes` added bytes (the cost of
//! each candidate is the bytes it adds to the request). A candidate that
//! alone is over `max_bytes` is in no batch (the caller drops it before).
//!
//! # The search
//!
//! The driver keeps a stack of nodes, the top batches of every class first
//! (class order, then candidate order). A node is a run of consecutive
//! candidates of one class and a depth (a top batch is depth 0). It is sent
//! once:
//!
//! - **same**: none of its names changes the response here; done.
//! - **different**, one name: a **confirmation** of that name alone is sent
//!   once more. Different again: [`Outcome::Found`]. Same:
//!   [`Reason::Unconfirmed`]. A name is never found from one answer.
//! - **different**, more names, at `max_depth`: [`Reason::MaxDepth`] (the
//!   names could not be isolated).
//! - **different**, more names: its two halves (the first `ceil(n/2)`
//!   candidates, then the rest) are sent next, first half first. When both
//!   halves are the same, the node is [`Reason::Interaction`]: the change
//!   needs names from both halves, or was noise, and no name is claimed.
//!
//! So only a changed node is split, and the order of sends depends on the
//! verdicts alone: the same verdicts give the same trace.
//!
//! # The estimate
//!
//! [`worst`] is the most sends one batch can take: every node different, so
//! the whole tree down to single names (or `max_depth`) and a confirmation
//! of each single name. [`estimate`] is the controls plus the sum over the
//! batches. The driver never sends a node the estimate did not count, so
//! the sends of any run, stopped or not, are at most the estimate; with
//! every answer different they are exactly it (tested below).

use std::fmt;

/// Answers to the unmodified reference sent before any batch.
pub const CONTROLS: u64 = 3;

/// `--batch-size` when not given.
pub const DEFAULT_BATCH: u32 = 32;

/// Largest `--batch-size`: half the edit language's 256 edits per list.
pub const MAX_BATCH: u32 = 128;

/// `--max-depth` when not given: `2^7 = 128`, so halving reaches single
/// names in a batch of any allowed size.
pub const DEFAULT_MAX_DEPTH: u32 = 7;

/// Largest `--max-depth`.
pub const MAX_DEPTH: u32 = 16;

/// Most bytes one batch adds to the request.
pub const MAX_BATCH_BYTES: usize = 4096;

/// Length of the marker value.
pub const MARKER_LEN: usize = 12;

/// One step of `SplitMix64`.
const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The run's marker for `seed`: `tp` and ten lower-case letters and digits.
///
/// Every candidate of the run carries it as its value: harmless (no markup,
/// quote, separator or space) and, being random, unlike any real value.
#[must_use]
pub fn marker(seed: u64) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = seed;
    let mut out = String::with_capacity(MARKER_LEN);
    out.push_str("tp");
    while out.len() < MARKER_LEN {
        let draw = splitmix64(&mut state);
        let i = usize::try_from(draw % 36).unwrap_or(0);
        out.push(char::from(ALPHABET[i]));
    }
    out
}

/// A run of consecutive candidates of one class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Batch {
    /// The first candidate's index in the class.
    pub start: usize,
    /// How many.
    pub len: usize,
}

/// The candidates cut into batches, in order (module doc). `costs[i]` is
/// what candidate `i` adds; each must be at most `max_bytes`.
#[must_use]
pub fn batches(costs: &[usize], max_count: usize, max_bytes: usize) -> Vec<Batch> {
    let max_count = max_count.max(1);
    let mut out = Vec::new();
    let mut start = 0;
    let mut len = 0;
    let mut bytes = 0usize;
    for (i, &cost) in costs.iter().enumerate() {
        if len > 0 && (len >= max_count || bytes.saturating_add(cost) > max_bytes) {
            out.push(Batch { start, len });
            len = 0;
            bytes = 0;
        }
        if len == 0 {
            start = i;
        }
        len += 1;
        bytes = bytes.saturating_add(cost);
    }
    if len > 0 {
        out.push(Batch { start, len });
    }
    out
}

/// The most sends a node of `len` names at `depth` can take, itself
/// included (module doc, "The estimate").
#[must_use]
pub fn worst(len: usize, depth: u32, max_depth: u32) -> u64 {
    1 + below(len, depth, max_depth)
}

fn below(len: usize, depth: u32, max_depth: u32) -> u64 {
    if len <= 1 {
        // The confirmation.
        return u64::from(len == 1);
    }
    if depth >= max_depth {
        return 0;
    }
    let first = len.div_ceil(2);
    worst(first, depth + 1, max_depth).saturating_add(worst(len - first, depth + 1, max_depth))
}

/// The worst case of a whole run: the controls, then every batch of every
/// class.
#[must_use]
pub fn estimate<'a>(classes: impl IntoIterator<Item = &'a [Batch]>, max_depth: u32) -> u64 {
    classes.into_iter().flatten().fold(CONTROLS, |sum, b| {
        sum.saturating_add(worst(b.len, 0, max_depth))
    })
}

/// Why names were not judged, or not claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// The controls did not agree: nothing can be told from noise.
    UnstableBaseline,
    /// A changed batch whose halves were both the same.
    Interaction,
    /// A changed batch at `--max-depth`, not split further.
    MaxDepth,
    /// A name that changed the answer alone once, and not on its
    /// confirmation.
    Unconfirmed,
    /// An answer was a challenge, or the job stopped work on the host.
    Challenged,
    /// The run ended before the names were sent (a stop, the pass, the
    /// job's budget, a refused send, an answer that did not come whole).
    Ended(&'static str),
}

impl Reason {
    /// The reason word, kebab-case.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnstableBaseline => "unstable-baseline",
            Self::Interaction => "interaction",
            Self::MaxDepth => "max-depth",
            Self::Unconfirmed => "unconfirmed",
            Self::Challenged => "challenged",
            Self::Ended(word) => word,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one send is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A top batch.
    Batch,
    /// A half of a changed node.
    Half,
    /// A single name sent alone again.
    Confirm,
}

impl Kind {
    /// The trace word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Batch => "batch",
            Self::Half => "half",
            Self::Confirm => "confirm",
        }
    }
}

/// One send the driver proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// The class's index in the run.
    pub class: usize,
    /// The first candidate.
    pub start: usize,
    /// How many candidates.
    pub len: usize,
    /// Halvings below the top batch.
    pub depth: u32,
    /// What it is.
    pub kind: Kind,
}

/// A conclusion about some names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The name changes the response alone, twice.
    Found {
        /// The class.
        class: usize,
        /// The candidate.
        index: usize,
    },
    /// These names were not judged, or not claimed.
    Inconclusive {
        /// The class.
        class: usize,
        /// The first candidate.
        start: usize,
        /// How many.
        len: usize,
        /// Why.
        reason: Reason,
    },
}

#[derive(Debug, Clone, Copy)]
struct Node {
    probe: Probe,
    parent: Option<usize>,
    /// Halves not yet answered.
    pending: u8,
    /// Whether a half was different.
    split_changed: bool,
}

/// The halving search over every class's batches (module doc).
#[derive(Debug)]
pub struct Driver {
    max_depth: u32,
    nodes: Vec<Node>,
    stack: Vec<usize>,
    current: Option<usize>,
    outcomes: Vec<Outcome>,
    sent: u64,
}

impl Driver {
    /// A driver over `classes[c]`'s batches, in class order.
    #[must_use]
    pub fn new(classes: &[Vec<Batch>], max_depth: u32) -> Self {
        let mut nodes = Vec::new();
        for (class, batches) in classes.iter().enumerate() {
            for b in batches {
                nodes.push(Node {
                    probe: Probe {
                        class,
                        start: b.start,
                        len: b.len,
                        depth: 0,
                        kind: Kind::Batch,
                    },
                    parent: None,
                    pending: 0,
                    split_changed: false,
                });
            }
        }
        let stack = (0..nodes.len()).rev().collect();
        Self {
            max_depth,
            nodes,
            stack,
            current: None,
            outcomes: Vec::new(),
            sent: 0,
        }
    }

    /// The next send, or `None` when the search is over. Each proposed
    /// probe must be answered ([`Self::answer`]) or the run ended
    /// ([`Self::end`]) before the next.
    pub fn propose(&mut self) -> Option<Probe> {
        debug_assert!(self.current.is_none(), "answer the last probe first");
        let at = self.stack.pop()?;
        self.current = Some(at);
        self.sent += 1;
        Some(self.nodes[at].probe)
    }

    /// The verdict on the last probe: `true` when its answer differed from
    /// the baseline.
    pub fn answer(&mut self, different: bool) {
        let Some(at) = self.current.take() else {
            return;
        };
        let node = self.nodes[at];
        let probe = node.probe;
        if probe.kind == Kind::Confirm {
            self.outcomes.push(if different {
                Outcome::Found {
                    class: probe.class,
                    index: probe.start,
                }
            } else {
                Outcome::Inconclusive {
                    class: probe.class,
                    start: probe.start,
                    len: 1,
                    reason: Reason::Unconfirmed,
                }
            });
            return;
        }
        if let Some(parent) = node.parent {
            let p = &mut self.nodes[parent];
            p.pending = p.pending.saturating_sub(1);
            p.split_changed |= different;
            if p.pending == 0 && !p.split_changed {
                let pp = p.probe;
                self.outcomes.push(Outcome::Inconclusive {
                    class: pp.class,
                    start: pp.start,
                    len: pp.len,
                    reason: Reason::Interaction,
                });
            }
        }
        if !different {
            return;
        }
        if probe.len == 1 {
            self.push(
                Probe {
                    kind: Kind::Confirm,
                    ..probe
                },
                None,
            );
            return;
        }
        if probe.depth >= self.max_depth {
            self.outcomes.push(Outcome::Inconclusive {
                class: probe.class,
                start: probe.start,
                len: probe.len,
                reason: Reason::MaxDepth,
            });
            return;
        }
        let first = probe.len.div_ceil(2);
        let half = |start, len| Probe {
            class: probe.class,
            start,
            len,
            depth: probe.depth + 1,
            kind: Kind::Half,
        };
        self.nodes[at].pending = 2;
        // The second half under the first: the first is sent first.
        self.push(half(probe.start + first, probe.len - first), Some(at));
        self.push(half(probe.start, first), Some(at));
    }

    fn push(&mut self, probe: Probe, parent: Option<usize>) {
        self.nodes.push(Node {
            probe,
            parent,
            pending: 0,
            split_changed: false,
        });
        self.stack.push(self.nodes.len() - 1);
    }

    /// The run ended: the probe in hand (if it was not answered) and every
    /// node not yet sent are inconclusive for `reason`.
    pub fn end(&mut self, reason: Reason) {
        let mut left: Vec<usize> = self.current.take().into_iter().collect();
        left.extend(self.stack.drain(..).rev());
        for at in left {
            let p = self.nodes[at].probe;
            self.outcomes.push(Outcome::Inconclusive {
                class: p.class,
                start: p.start,
                len: p.len,
                reason,
            });
        }
    }

    /// Probes proposed so far.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.sent
    }

    /// The conclusions, in the order they were reached.
    #[must_use]
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the driver with `different` as the oracle; the probes and the
    /// outcomes.
    fn search(
        classes: &[Vec<Batch>],
        max_depth: u32,
        mut different: impl FnMut(&Probe) -> bool,
    ) -> (Vec<Probe>, Vec<Outcome>) {
        let mut d = Driver::new(classes, max_depth);
        let mut probes = Vec::new();
        while let Some(p) = d.propose() {
            probes.push(p);
            let v = different(&p);
            d.answer(v);
        }
        assert_eq!(d.sent(), probes.len() as u64);
        (probes, d.outcomes().to_vec())
    }

    fn holds(p: &Probe, class: usize, index: usize) -> bool {
        p.class == class && (p.start..p.start + p.len).contains(&index)
    }

    #[test]
    fn the_marker_is_fixed_by_the_seed_and_harmless() {
        assert_eq!(marker(7), marker(7));
        assert_ne!(marker(7), marker(8));
        for seed in [0, 1, u64::MAX, 0xdead_beef] {
            let m = marker(seed);
            assert_eq!(m.len(), MARKER_LEN);
            assert!(m.starts_with("tp"));
            assert!(
                m.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            );
        }
    }

    #[test]
    fn batches_keep_order_and_both_caps() {
        let costs = [10, 10, 10, 10, 10];
        assert_eq!(
            batches(&costs, 2, 1000),
            [
                Batch { start: 0, len: 2 },
                Batch { start: 2, len: 2 },
                Batch { start: 4, len: 1 }
            ]
        );
        assert_eq!(
            batches(&costs, 10, 25),
            [
                Batch { start: 0, len: 2 },
                Batch { start: 2, len: 2 },
                Batch { start: 4, len: 1 }
            ]
        );
        assert_eq!(batches(&[], 4, 100), []);
    }

    #[test]
    fn the_estimate_is_the_formula() {
        // A single name: itself and its confirmation.
        assert_eq!(worst(1, 0, 7), 2);
        // Two names: the pair, two halves, two confirmations.
        assert_eq!(worst(2, 0, 7), 5);
        // n names down to singles: 2n - 1 nodes and n confirmations.
        for n in 1..=128usize {
            assert_eq!(worst(n, 0, 7), (3 * n - 1) as u64, "{n}");
        }
        // At max depth 0 a batch is one send.
        assert_eq!(worst(32, 0, 0), 1);
        let b = [Batch { start: 0, len: 4 }, Batch { start: 4, len: 1 }];
        assert_eq!(estimate([&b[..]], 7), CONTROLS + 11 + 2);
    }

    #[test]
    fn with_every_answer_different_the_sends_are_the_estimate() {
        for (n, batch, depth) in [(1, 1, 7), (5, 2, 7), (37, 8, 7), (100, 32, 2), (64, 64, 0)] {
            let costs = vec![8; n];
            let classes = vec![
                batches(&costs, batch, MAX_BATCH_BYTES),
                batches(&costs[..n.min(3)], batch, 64),
            ];
            let (probes, _) = search(&classes, depth, |_| true);
            let want = estimate(classes.iter().map(Vec::as_slice), depth) - CONTROLS;
            assert_eq!(probes.len() as u64, want, "{n} {batch} {depth}");
        }
    }

    #[test]
    fn any_answers_and_any_stop_stay_within_the_estimate() {
        let costs = vec![8; 50];
        let classes = vec![batches(&costs, 16, MAX_BATCH_BYTES)];
        let bound = estimate(classes.iter().map(Vec::as_slice), DEFAULT_MAX_DEPTH) - CONTROLS;
        let mut state = 42u64;
        for round in 0..200_u64 {
            let stop_after = round % 40;
            let mut d = Driver::new(&classes, DEFAULT_MAX_DEPTH);
            let mut sent = 0;
            while let Some(_p) = d.propose() {
                sent += 1;
                if round % 2 == 1 && sent > stop_after {
                    d.end(Reason::Ended("stopped"));
                    break;
                }
                d.answer(splitmix64(&mut state).is_multiple_of(3));
            }
            assert!(sent <= bound, "{sent} > {bound}");
            assert_eq!(d.sent(), sent);
        }
    }

    #[test]
    fn a_planted_name_is_isolated_and_confirmed() {
        let costs = vec![8; 40];
        let classes = vec![batches(&costs, 16, MAX_BATCH_BYTES)];
        let (probes, outcomes) = search(&classes, DEFAULT_MAX_DEPTH, |p| holds(p, 0, 21));
        assert_eq!(
            outcomes,
            [Outcome::Found {
                class: 0,
                index: 21
            }]
        );
        // 3 batches, then 4 levels of halves (16 -> 8 -> 4 -> 2 -> 1, two
        // each) and one confirmation.
        assert_eq!(probes.len(), 3 + 8 + 1);
        let confirms: Vec<_> = probes.iter().filter(|p| p.kind == Kind::Confirm).collect();
        assert_eq!(confirms.len(), 1);
        assert_eq!((confirms[0].start, confirms[0].len), (21, 1));
    }

    #[test]
    fn two_planted_names_in_one_batch_are_both_found() {
        let costs = vec![8; 16];
        let classes = vec![batches(&costs, 16, MAX_BATCH_BYTES)];
        let (_, outcomes) = search(&classes, DEFAULT_MAX_DEPTH, |p| {
            holds(p, 0, 2) || holds(p, 0, 13)
        });
        assert_eq!(
            outcomes,
            [
                Outcome::Found { class: 0, index: 2 },
                Outcome::Found {
                    class: 0,
                    index: 13
                }
            ]
        );
    }

    #[test]
    fn a_change_that_needs_two_names_is_an_interaction_never_a_name() {
        let costs = vec![8; 8];
        let classes = vec![batches(&costs, 8, MAX_BATCH_BYTES)];
        // Only both names together change it: 1 and 6 fall in different
        // halves.
        let (probes, outcomes) = search(&classes, DEFAULT_MAX_DEPTH, |p| {
            holds(p, 0, 1) && holds(p, 0, 6)
        });
        assert_eq!(
            outcomes,
            [Outcome::Inconclusive {
                class: 0,
                start: 0,
                len: 8,
                reason: Reason::Interaction
            }]
        );
        assert_eq!(probes.len(), 3);
    }

    #[test]
    fn noise_is_never_a_name() {
        // Every batch and half differs once, nothing differs on its
        // confirmation: noise that the controls did not show.
        let costs = vec![8; 4];
        let classes = vec![batches(&costs, 4, MAX_BATCH_BYTES)];
        let (_, outcomes) = search(&classes, DEFAULT_MAX_DEPTH, |p| {
            p.kind != Kind::Confirm && holds(p, 0, 3)
        });
        assert_eq!(
            outcomes,
            [Outcome::Inconclusive {
                class: 0,
                start: 3,
                len: 1,
                reason: Reason::Unconfirmed
            }]
        );
    }

    #[test]
    fn at_max_depth_a_changed_batch_is_not_split() {
        let costs = vec![8; 8];
        let classes = vec![batches(&costs, 8, MAX_BATCH_BYTES)];
        let (probes, outcomes) = search(&classes, 1, |p| holds(p, 0, 5));
        assert_eq!(probes.len(), 3);
        assert_eq!(
            outcomes,
            [Outcome::Inconclusive {
                class: 0,
                start: 4,
                len: 4,
                reason: Reason::MaxDepth
            }]
        );
    }

    #[test]
    fn an_end_leaves_every_name_not_judged_inconclusive() {
        let costs = vec![8; 10];
        let classes = vec![batches(&costs, 4, MAX_BATCH_BYTES)];
        let mut d = Driver::new(&classes, DEFAULT_MAX_DEPTH);
        let first = d.propose().expect("a batch");
        assert_eq!((first.start, first.len), (0, 4));
        d.answer(false);
        let second = d.propose().expect("a batch");
        assert_eq!((second.start, second.len), (4, 4));
        d.end(Reason::Ended("stopped"));
        assert_eq!(
            d.outcomes(),
            [
                Outcome::Inconclusive {
                    class: 0,
                    start: 4,
                    len: 4,
                    reason: Reason::Ended("stopped")
                },
                Outcome::Inconclusive {
                    class: 0,
                    start: 8,
                    len: 2,
                    reason: Reason::Ended("stopped")
                }
            ]
        );
        assert!(d.propose().is_none());
    }

    #[test]
    fn the_same_verdicts_give_the_same_probes() {
        let costs = vec![8; 30];
        let classes = vec![
            batches(&costs, 8, MAX_BATCH_BYTES),
            batches(&costs[..9], 8, MAX_BATCH_BYTES),
        ];
        let oracle = |p: &Probe| holds(p, 0, 17) || holds(p, 1, 4);
        let a = search(&classes, DEFAULT_MAX_DEPTH, oracle);
        let b = search(&classes, DEFAULT_MAX_DEPTH, oracle);
        assert_eq!(a, b);
        assert_eq!(
            a.1,
            [
                Outcome::Found {
                    class: 0,
                    index: 17
                },
                Outcome::Found { class: 1, index: 4 }
            ]
        );
    }
}
