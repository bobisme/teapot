//! The flows the passive runner has passed but not judged to the end
//! (bn-3k31k).
//!
//! A flow is looked at when its response head is in, in id order, but most
//! of what a check wants to know is in a body that may still be arriving. So
//! a flow in progress stays here until it ends:
//!
//! 1. **First look**, at once. Every check and lead rule runs. One that asks
//!    for something that may still change ([`teapot_lua::handoff::Asked`]) is
//!    stopped at the ask, its result dropped, and is run again later. The
//!    others (a header check) are done with the flow.
//! 2. **Verdict**, when the flow ends: the calls left run on the whole flow.
//!
//! So nothing is ever reported from a part of a body: what follows could
//! refute it (a key that goes on, a number with more digits). A stream gives
//! what its body holds when it ends, and until then is shown as waiting.
//!
//! A flow with no response has no look: a hook or a person may still change
//! where it goes. One held at intercept comes here at once, one whose
//! response head takes longer than [`PATIENCE`] comes then, so neither holds
//! up the flows after it.
//!
//! # Who may wait
//!
//! At most [`MAX_WAITING`] flows wait, and only flows the checks would judge:
//! origin and exclusion never change, and are asked before a flow comes here.
//!
//! The scope does change: a hook or a person may send a held request
//! elsewhere, and a host may leave the scope and come back. So only the scope
//! at a flow's end rules it out. One out of scope before that (or whose
//! request line has not come) waits too, and nothing is made of it meanwhile.
//! It is asked when its response head comes, so that one that went into scope
//! has its first look, and then only when it has ended: no flow is loaded
//! again just because it is still open. Other traffic does no harm here: it
//! is the first to go when room is needed, never takes the place of a flow in
//! scope, and is not shown as waiting.
//!
//! The ids are stored (`passive_waiting`, `sql/v27_passive_waiting.sql`) in
//! the transaction that moves the watermark past them, so a restart judges
//! these again and no other flow. What a flow had been through is not
//! stored: after a restart every check runs on it again, and the store
//! counts a finding or lead that already names the flow once.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use asupersync::types::Time;
use teapot_store::passive::Changes;

/// How long a missing response head holds up the flows after it.
///
/// Also how long a flow in progress keeps those who wait for the checks
/// (`leads list --wait`): most flows end within it, and a stream does not end.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// Most flows that wait at a time. Past it one is given up before its end
/// ([`Waiting::to_give_up`]).
pub const MAX_WAITING: usize = 4_096;

/// Waiting flows looked up in one pass of the runner, in turn.
pub(super) const PER_PASS: usize = 64;

/// What a look makes of a call that asked for something that may still
/// change. Its result is dropped either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// It is made again when the flow has ended.
    First,
    /// There is no later look (the flow ended, was given up, or belongs to a
    /// replay): the call is counted as incomplete, `body-open`.
    Verdict,
}

/// How far a flow has come, as its row says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Progress {
    /// Live with no response.
    Headless,
    /// Held at intercept with no response.
    Held,
    /// Live or held, with a response head; its request may not have ended.
    Open,
    /// It ended.
    Ended,
}

/// The ids of the checks and lead rules left to run; every one when `None`:
/// the flow had no look yet.
pub(super) type Left = Option<Vec<String>>;

/// The waiting flows, and which of them the store holds.
#[derive(Debug, Default)]
pub(super) struct Waiting {
    flows: BTreeMap<u64, Left>,
    /// Those of them out of scope when they were asked last, and whether their
    /// response head was in then.
    unplaced: BTreeMap<u64, bool>,
    /// Those whose end is still waited for, and since when.
    expected: BTreeMap<u64, Time>,
    /// The ids in the table.
    stored: BTreeSet<u64>,
    /// The last id looked up.
    turn: u64,
}

impl Waiting {
    /// The flows the table held at start, none of them seen in this run.
    pub(super) fn stored(ids: Vec<u64>, now: Time) -> Self {
        let mut out = Self::default();
        for id in ids {
            out.stored.insert(id);
            out.unseen(id);
            out.expected.insert(id, now);
        }
        out
    }

    pub(super) fn len(&self) -> usize {
        self.flows.len()
    }

    pub(super) fn contains(&self, id: u64) -> bool {
        self.flows.contains_key(&id)
    }

    /// Those in scope.
    pub(super) fn in_scope(&self) -> usize {
        self.flows.len() - self.unplaced.len()
    }

    /// The runner is past every flow up to `done`; how far it has judged
    /// them, but for those that take longer than `patience` to end.
    pub(super) fn reached(&mut self, done: u64, now: Time, patience: Duration) -> u64 {
        self.expected.retain(|_, since| now < *since + patience);
        self.expected
            .first_key_value()
            .map_or(done, |(id, _)| done.min(id.saturating_sub(1)))
    }

    /// `id`, in scope, waits without a look: it has no response.
    pub(super) fn unseen(&mut self, id: u64) {
        self.flows.insert(id, None);
        self.unplaced.remove(&id);
    }

    /// `id` waits without a look: it is out of scope. `head_in`: its response
    /// head was in when it was asked.
    pub(super) fn out_of_scope(&mut self, id: u64, head_in: bool) {
        self.flows.insert(id, None);
        self.unplaced.insert(id, head_in);
        self.expected.remove(&id);
    }

    /// `id`, in scope, had its first look at `now`, with `left` still to run.
    pub(super) fn looked(&mut self, id: u64, now: Time, left: Vec<String>) {
        self.expected.insert(id, now);
        self.flows.insert(id, Some(left));
        self.unplaced.remove(&id);
    }

    /// `id` was judged, or is gone.
    pub(super) fn remove(&mut self, id: u64) {
        self.flows.remove(&id);
        self.unplaced.remove(&id);
        self.expected.remove(&id);
    }

    /// The next [`PER_PASS`] flows to look up, in turn.
    pub(super) fn next_turn(&self) -> Vec<u64> {
        let after = self.flows.range(self.turn.saturating_add(1)..);
        let from_the_start = self.flows.range(..=self.turn);
        after
            .chain(from_the_start)
            .take(PER_PASS)
            .map(|(id, _)| *id)
            .collect()
    }

    /// `id` had its turn.
    pub(super) const fn turned(&mut self, id: u64) {
        self.turn = id;
    }

    /// The look `id` is due, having come as far as `progress`, and what it is
    /// to run. `None`: nothing yet.
    pub(super) fn due(&self, id: u64, progress: Progress) -> Option<(Kind, Left)> {
        let left = self.flows.get(&id)?;
        let kind = match progress {
            Progress::Ended => Kind::Verdict,
            Progress::Open if left.is_none() && self.unplaced.get(&id) != Some(&true) => {
                Kind::First
            }
            _ => return None,
        };
        Some((kind, left.clone()))
    }

    /// The flow to give up to make room, with what it is to run: the oldest
    /// not in scope, else, for one in scope, the oldest. `None`: there is no
    /// room for one that is not.
    pub(super) fn to_give_up(&self, in_scope: bool) -> Option<(u64, Left)> {
        let id = *self
            .unplaced
            .keys()
            .next()
            .or_else(|| self.flows.keys().next().filter(|_| in_scope))?;
        Some((id, self.flows.get(&id)?.clone()))
    }

    /// What the table lacks and what it holds too much.
    pub(super) fn changes(&self) -> Changes {
        Changes {
            add: self
                .flows
                .keys()
                .filter(|id| !self.stored.contains(id))
                .copied()
                .collect(),
            remove: self
                .stored
                .iter()
                .filter(|id| !self.flows.contains_key(id))
                .copied()
                .collect(),
        }
    }

    /// The table holds `changes` now.
    pub(super) fn saved(&mut self, changes: &Changes) {
        self.stored.extend(&changes.add);
        for id in &changes.remove {
            self.stored.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> Time {
        Time::ZERO + Duration::from_secs(secs)
    }

    fn left(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|&id| id.to_owned()).collect()
    }

    #[test]
    fn a_flow_in_progress_has_a_first_look_and_a_verdict() {
        let mut w = Waiting::default();
        w.looked(7, at(1), left(&["a"]));
        // It holds up who waits for the checks, but not for long.
        assert_eq!((w.len(), w.reached(9, at(5), PATIENCE)), (1, 6));
        assert_eq!(w.due(7, Progress::Open), None);
        assert_eq!((w.len(), w.reached(9, at(6), PATIENCE)), (1, 9));
        assert_eq!(w.due(7, Progress::Open), None, "nothing before its end");
        assert_eq!(
            w.due(7, Progress::Ended),
            Some((Kind::Verdict, Some(left(&["a"]))))
        );
        w.remove(7);
        assert_eq!((w.len(), w.due(7, Progress::Ended)), (0, None));
        // Ended in time: nothing is waited for.
        w.looked(8, at(6), left(&["a"]));
        w.remove(8);
        assert_eq!(w.reached(9, at(6), PATIENCE), 9);
    }

    #[test]
    fn a_flow_with_no_response_has_no_look_and_holds_nobody_up() {
        let mut w = Waiting::default();
        w.unseen(3);
        assert_eq!(w.reached(9, at(0), PATIENCE), 9);
        for progress in [Progress::Headless, Progress::Held] {
            assert_eq!(w.due(3, progress), None);
        }
        assert_eq!(w.due(3, Progress::Open), Some((Kind::First, None)));
        assert_eq!(w.due(3, Progress::Ended), Some((Kind::Verdict, None)));
    }

    #[test]
    fn a_flow_out_of_scope_is_asked_with_its_head_and_then_only_at_its_end() {
        let mut w = Waiting::default();
        w.out_of_scope(3, false);
        for progress in [Progress::Headless, Progress::Held] {
            assert_eq!(w.due(3, progress), None);
        }
        assert_eq!(w.due(3, Progress::Open), Some((Kind::First, None)));
        w.out_of_scope(3, true);
        assert_eq!(w.due(3, Progress::Open), None, "not loaded in each pass");
        assert_eq!(w.due(3, Progress::Ended), Some((Kind::Verdict, None)));
        // Nobody waits for it, also when the store held it.
        let mut w = Waiting::stored(vec![3], at(0));
        assert_eq!(w.reached(9, at(1), PATIENCE), 2);
        w.out_of_scope(3, true);
        assert_eq!((w.reached(9, at(1), PATIENCE), w.in_scope()), (9, 0));
    }

    #[test]
    fn lookups_go_round() {
        let mut w = Waiting::default();
        let n = 3 * PER_PASS as u64 / 2;
        for id in 1..=n {
            w.looked(id, at(id), left(&["a"]));
        }
        let mut seen = BTreeSet::new();
        for _ in 0..2 {
            let turn = w.next_turn();
            assert_eq!(turn.len(), PER_PASS);
            for id in turn {
                seen.insert(id);
                w.turned(id);
            }
        }
        assert_eq!(seen.len() as u64, n, "every flow had a turn");
    }

    #[test]
    fn a_flow_out_of_scope_goes_first_and_never_takes_the_place_of_one_in_scope() {
        let mut w = Waiting::default();
        w.looked(1, at(1), left(&["a"]));
        w.unseen(2);
        assert_eq!(w.to_give_up(false), None);
        assert_eq!(w.to_give_up(true), Some((1, Some(left(&["a"])))));
        w.out_of_scope(5, false);
        w.out_of_scope(6, true);
        for in_scope in [true, false] {
            assert_eq!(w.to_give_up(in_scope), Some((5, None)));
        }
        assert_eq!((w.len(), w.in_scope()), (4, 2), "nor is it shown");
        // It was sent into scope.
        w.looked(5, at(2), left(&["a"]));
        assert_eq!(w.to_give_up(false), Some((6, None)));
        w.remove(6);
        assert_eq!((w.len(), w.in_scope()), (3, 3));
        assert_eq!(w.to_give_up(false), None);
    }

    #[test]
    fn the_table_is_written_as_the_difference() {
        let mut w = Waiting::stored(vec![1, 2], at(0));
        assert!(w.changes().is_empty());
        // Who waits for the checks waits for these too.
        assert_eq!(w.reached(4, at(1), PATIENCE), 0);
        assert_eq!(w.due(1, Progress::Ended), Some((Kind::Verdict, None)));
        w.remove(1);
        w.looked(8, at(1), left(&["a"]));
        w.unseen(9);
        w.remove(9);
        let changes = w.changes();
        assert_eq!(
            (changes.add.as_slice(), changes.remove.as_slice()),
            (&[8][..], &[1][..])
        );
        w.saved(&changes);
        assert!(w.changes().is_empty());
    }
}
