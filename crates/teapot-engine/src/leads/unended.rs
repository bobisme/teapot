//! The flows a cross-flow rule set walked past before they had all it reads
//! (bn-3k31k): held at intercept with no response, or a script whose body was
//! still arriving. The cursor does not come back to them, so they are kept
//! here and looked up again until they can be read.
//!
//! Only the scope at a flow's end rules it out, as for the passive runner
//! (`crate::checks::passive::waiting`): one out of scope before that is kept
//! too, is the first to be given up, and never takes the place of one in
//! scope. No flow is loaded again before there is something new to know of it
//! ([`Seen::due`]).
//!
//! In memory, like the cursor: a restart walks every flow again.

use std::collections::{BTreeMap, BTreeSet};

/// Most flows kept. Past it the oldest is given up; the passive checks, which
/// wait for the same flows with the same bound, say so in `proxy status`.
const MAX_KEPT: usize = crate::checks::passive::waiting::MAX_WAITING;

/// Flows looked up in one run, in turn.
const PER_RUN: usize = 64;

/// What was made of a kept flow so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// Nothing: its response head was not in.
    Nothing,
    /// Nothing: its head was in, and it was out of scope.
    OutOfScope,
    /// What its head says was read; the rest is in its body.
    Head,
}

impl Seen {
    /// Whether there is something new to know of the flow: its head came, or
    /// it ended.
    pub(super) fn due(self, ended: bool, head_in: bool) -> bool {
        ended || head_in && self == Self::Nothing
    }
}

/// The flows kept.
#[derive(Debug, Default)]
pub(super) struct Unended {
    flows: BTreeMap<u64, Seen>,
    /// Those of them out of scope when they were asked last.
    unplaced: BTreeSet<u64>,
    /// The last id looked up.
    turn: u64,
}

impl Unended {
    /// Keeps `id`, in scope; `head_read`: what its head says was read.
    pub(super) fn keep(&mut self, id: u64, head_read: bool) {
        if self.room_for(id, true) {
            let seen = if head_read { Seen::Head } else { Seen::Nothing };
            self.flows.insert(id, seen);
            self.unplaced.remove(&id);
        }
    }

    /// Keeps `id`, out of scope; `head_in`: its head was in when it was asked.
    pub(super) fn keep_unplaced(&mut self, id: u64, head_in: bool) {
        if self.room_for(id, false) {
            let seen = if head_in {
                Seen::OutOfScope
            } else {
                Seen::Nothing
            };
            self.flows.insert(id, seen);
            self.unplaced.insert(id);
        }
    }

    fn room_for(&mut self, id: u64, in_scope: bool) -> bool {
        if self.flows.len() < MAX_KEPT || self.flows.contains_key(&id) {
            return true;
        }
        let first = self
            .unplaced
            .first()
            .or_else(|| self.flows.keys().next().filter(|_| in_scope))
            .copied();
        if let Some(first) = first {
            self.remove(first);
        }
        first.is_some()
    }

    /// `id` was read whole, or is gone, or ended out of scope.
    pub(super) fn remove(&mut self, id: u64) {
        self.flows.remove(&id);
        self.unplaced.remove(&id);
    }

    /// The next [`PER_RUN`] flows to look up, in turn: the runs after this
    /// one go on behind them, whatever becomes of them.
    pub(super) fn next_turn(&mut self) -> Vec<(u64, Seen)> {
        let turn: Vec<(u64, Seen)> = self
            .flows
            .range(self.turn.saturating_add(1)..)
            .chain(self.flows.range(..=self.turn))
            .take(PER_RUN)
            .map(|(id, seen)| (*id, *seen))
            .collect();
        if let Some((last, _)) = turn.last() {
            self.turn = *last;
        }
        turn
    }
}

/// SQL over flow `f`: it has ended.
pub(super) const ENDED: &str = "f.state NOT IN ('live', 'intercepted')";

/// SQL over flow `f`: its response head is in and its request has ended: its
/// body is recorded, or that it ended without one. None seen so far may still
/// come (`Flow::request_body_presence`).
pub(super) const HEAD_IN: &str = "(f.status IS NOT NULL AND EXISTS (SELECT 1 FROM messages AS rq \
     WHERE rq.flow_id = f.id AND rq.kind = 'request' \
       AND (rq.body_hash IS NOT NULL OR rq.body_done_at IS NOT NULL)))";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flows_are_looked_up_in_turn_and_the_oldest_is_given_up() {
        let mut kept = Unended::default();
        assert_eq!(kept.next_turn(), []);
        let n = PER_RUN as u64 + 2;
        for id in 1..=n {
            kept.keep(id, false);
        }
        let first = kept.next_turn();
        assert_eq!((first[0], first.len()), ((1, Seen::Nothing), PER_RUN));
        // The last two, then from the start again.
        let ids: Vec<u64> = kept.next_turn().iter().map(|(id, _)| *id).collect();
        assert_eq!(ids[..3], [n - 1, n, 1]);
        kept.keep(2, true);
        kept.remove(1);
        kept.turn = 0;
        assert_eq!(kept.next_turn()[0], (2, Seen::Head));
        for id in 0..MAX_KEPT as u64 {
            kept.keep(1_000 + id, false);
        }
        assert_eq!(kept.flows.len(), MAX_KEPT);
        assert_eq!(kept.flows.first_key_value(), Some((&1_000, &Seen::Nothing)));
    }

    #[test]
    fn a_flow_is_due_when_its_head_comes_and_when_it_has_ended() {
        for (seen, with_head) in [
            (Seen::Nothing, true),
            (Seen::OutOfScope, false),
            (Seen::Head, false),
        ] {
            assert!(!seen.due(false, false));
            assert_eq!(seen.due(false, true), with_head, "{seen:?}");
            assert!(seen.due(true, true) && seen.due(true, false));
        }
    }

    #[test]
    fn a_flow_out_of_scope_goes_first_and_never_takes_the_place_of_one_in_scope() {
        let mut kept = Unended::default();
        for id in 1..MAX_KEPT as u64 {
            kept.keep(id, false);
        }
        kept.keep_unplaced(9_001, true);
        kept.keep_unplaced(9_002, false);
        assert!(!kept.flows.contains_key(&9_001) && kept.unplaced.contains(&9_002));
        kept.keep(9_003, false);
        assert!(!kept.flows.contains_key(&9_002));
        // All in scope now.
        kept.keep_unplaced(9_004, false);
        assert!(!kept.flows.contains_key(&9_004) && kept.unplaced.is_empty());
        assert_eq!(kept.flows.keys().next(), Some(&1));
        kept.keep(9_005, false);
        assert_eq!(kept.flows.len(), MAX_KEPT);
        assert_eq!(kept.flows.keys().next(), Some(&2));
        // One that went into scope.
        kept.remove(9_005);
        kept.keep_unplaced(9_006, false);
        kept.keep(9_006, true);
        assert!(kept.unplaced.is_empty() && kept.flows.contains_key(&9_006));
    }
}
