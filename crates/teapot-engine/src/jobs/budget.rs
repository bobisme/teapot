//! A job's budgets and `admit()`.
//!
//! Plan 7.2, 9.5: the request budget counts
//! requests the job sent; the time budget runs on the engine clock
//! (`SharedClock`, virtual in lab tests); each send draws one unit through
//! the allocator (`Draw::in_job`); refusals are counted apart, cost nothing,
//! and end the job at `[jobs] max-refused` (`refused-limit`).
//!
//! This file is the pure part: the numbers and the decisions, no I/O, so
//! every rule is a unit test. [`Account::admit`] lets a request in only
//! while `sent + in_flight < max_requests` and the time budget is not spent,
//! so concurrent requests never pass the budget: a job with budget N sends
//! at most N. A refusal releases its slot and spends nothing. A budget full
//! of reservations is not yet spent ([`Account::requests_spent`]): the job
//! waits for them to settle (bn-9zzik), so a job with budget N and more
//! work sends exactly N.
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;
use teapot_store::config::jobs::JobLimits;
use teapot_store::jobs::JobCounters;

use crate::allocator::Allocator;

/// Refused requests listed by URL in a job's result; the rest are counted.
pub const REFUSED_LISTED: usize = 100;
/// The longest refused URL kept in a job's result, in bytes.
pub const REFUSED_WHAT_MAX: usize = 512;

/// One job's budgets, after the command's flags and `[jobs]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Budget {
    /// Requests it may send.
    pub max_requests: u64,
    /// How long it may run.
    #[serde(serialize_with = "secs")]
    pub max_time: Duration,
    /// Refusals that end it.
    pub max_refused: u64,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's serialize_with passes a reference"
)]
fn secs<S: serde::Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u64(d.as_secs())
}

impl Budget {
    /// The budget of a job whose command asked for `max_requests` and
    /// `max_time` (`None`: the `[jobs]` default). A 0 asked for is 1: a
    /// job may always try one request.
    #[must_use]
    pub fn of(limits: &JobLimits, max_requests: Option<u64>, max_time: Option<Duration>) -> Self {
        Self {
            max_requests: max_requests.unwrap_or(limits.max_requests).max(1),
            max_time: max_time
                .unwrap_or(limits.max_time)
                .max(Duration::from_millis(1)),
            max_refused: limits.max_refused.max(1),
        }
    }
}

/// Why a job's budget ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exhausted {
    /// It sent `max_requests` requests.
    Requests,
    /// It ran `max_time`.
    Time,
    /// It reached `max_refused` refusals.
    Refused,
}

impl Exhausted {
    /// The stable `end_reason`.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Requests => "budget-requests",
            Self::Time => "budget-time",
            Self::Refused => "refused-limit",
        }
    }
}

/// The `--dry-run` estimate (plan 7.2): what a job would send, beside what
/// is left of the pass ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct JobPlan {
    /// The command's own estimate of the requests it needs.
    pub estimated_requests: u64,
    /// The job's request budget.
    pub max_requests: u64,
    /// What it would send: the estimate, capped by the budget.
    pub would_send: u64,
    /// Units the pass's `requests` ceiling has left; `None` when requests
    /// are not metered (no pass, or no ceiling) or the ledger is unread.
    pub ceiling_left: Option<u64>,
    /// Whether `would_send` fits in `ceiling_left` (`None` when not metered).
    pub within_ceiling: Option<bool>,
}

impl JobPlan {
    /// The estimate for `estimated_requests` under `budget`, beside what
    /// `allocator` has left.
    #[must_use]
    pub fn new(estimated_requests: u64, budget: &Budget, allocator: &Allocator) -> Self {
        let would_send = estimated_requests.min(budget.max_requests);
        let ceiling_left = allocator.left();
        Self {
            estimated_requests,
            max_requests: budget.max_requests,
            would_send,
            ceiling_left,
            within_ceiling: ceiling_left.map(|left| would_send <= left),
        }
    }
}

/// One refused request, as a job's result lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedRequest {
    /// The refusal's reason (`out-of-scope`, `not-on-pass`, ...).
    pub reason: String,
    /// What was refused (a URL), recorded whole, then cut at
    /// [`REFUSED_WHAT_MAX`] bytes (bn-2sga: a `RecordedText`).
    pub what: teapot_core::redact::RecordedText,
}

/// One job's live numbers (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    budget: Budget,
    /// The engine clock's monotonic reading at the start.
    started: Duration,
    counters: JobCounters,
    in_flight: u64,
    /// bn-3gsw1: requests admitted so far, whatever became of them.
    admitted: u64,
    refused_listed: Vec<RefusedRequest>,
    /// Refusals by reason (bn-11yf), at most [`REFUSED_REASONS`] reasons.
    refused_by_reason: BTreeMap<String, u64>,
    /// bn-29t8: the monotonic reading when a request of the job was last
    /// counted sent (the start until one is): how long it has sent nothing.
    last_sent: Duration,
}

/// Most distinct refusal reasons an account counts by name; later ones
/// count under `other`. Reasons are fixed codes, so this is never reached
/// in practice.
pub const REFUSED_REASONS: usize = 64;

impl Account {
    /// A fresh account, started at `started` (`Clock::monotonic`).
    #[must_use]
    pub const fn new(budget: Budget, started: Duration) -> Self {
        Self {
            budget,
            started,
            counters: JobCounters {
                sent: 0,
                refused: 0,
                blocked: 0,
                errors: 0,
                units: 0,
                own_traffic_refused: 0,
            },
            in_flight: 0,
            admitted: 0,
            refused_listed: Vec::new(),
            refused_by_reason: BTreeMap::new(),
            last_sent: started,
        }
    }

    /// bn-29t8: a request of the job was counted sent at `now`
    /// (monotonic).
    pub fn note_sent(&mut self, now: Duration) {
        self.last_sent = self.last_sent.max(now);
    }

    /// bn-29t8: when a request of the job was last counted sent, on the
    /// monotonic clock; the start until one was.
    #[must_use]
    pub const fn last_sent(&self) -> Duration {
        self.last_sent
    }

    /// Every refusal so far, counted by reason (bn-11yf).
    #[must_use]
    pub const fn refused_by_reason(&self) -> &BTreeMap<String, u64> {
        &self.refused_by_reason
    }

    /// The budget.
    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// The counters.
    #[must_use]
    pub const fn counters(&self) -> JobCounters {
        self.counters
    }

    /// Requests admitted and not yet sent, refused or dropped.
    #[must_use]
    pub const fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// bn-3gsw1: requests admitted so far, whatever became of them: a
    /// reading that has not moved means the job admitted nothing between
    /// (`crate::oob_identity`, a shared probe).
    #[must_use]
    pub const fn admitted(&self) -> u64 {
        self.admitted
    }

    /// bn-ubh3: requests the budget still has room for (sent and in-flight
    /// ones counted): a race of N is refused whole when it is below N.
    #[must_use]
    pub const fn requests_left(&self) -> u64 {
        self.budget
            .max_requests
            .saturating_sub(self.counters.sent.saturating_add(self.in_flight))
    }

    /// bn-9zzik: whether the requests sent alone fill the budget. When
    /// [`Account::admit`] says [`Exhausted::Requests`] and this is false,
    /// the budget is full of reservations, and one of them may still be
    /// released instead of sent.
    #[must_use]
    pub const fn requests_spent(&self) -> bool {
        self.counters.sent >= self.budget.max_requests
    }

    /// The refused requests listed so far (at most [`REFUSED_LISTED`]).
    #[must_use]
    pub fn refused_listed(&self) -> &[RefusedRequest] {
        &self.refused_listed
    }

    /// When the time budget runs out, on the monotonic clock.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.started.saturating_add(self.budget.max_time)
    }

    /// Lets one request in at `now` (monotonic), or says which budget is
    /// spent.
    ///
    /// # Errors
    ///
    /// [`Exhausted::Time`] from the deadline on; [`Exhausted::Requests`]
    /// when the sent and in-flight requests already fill the budget.
    pub fn admit(&mut self, now: Duration) -> Result<(), Exhausted> {
        if now >= self.deadline() {
            return Err(Exhausted::Time);
        }
        if self.counters.sent.saturating_add(self.in_flight) >= self.budget.max_requests {
            return Err(Exhausted::Requests);
        }
        self.in_flight += 1;
        self.admitted = self.admitted.saturating_add(1);
        Ok(())
    }

    /// An admitted request was written: it counts against the request
    /// budget, with the units it counts against a pass ceiling (ceiling or
    /// not).
    pub const fn sent(&mut self, units: u64) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.counters.sent = self.counters.sent.saturating_add(1);
        self.counters.units = self.counters.units.saturating_add(units);
    }

    /// An admitted request was not sent (nothing written): its slot is free
    /// again; nothing is counted.
    pub const fn released(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// An admitted request was refused (scope, pass): its slot is free
    /// again, no unit and no request budget are spent, the refusal is
    /// counted and listed. True when this refusal reaches `max_refused`.
    pub fn refused(&mut self, reason: &str, what: &str) -> bool {
        self.released();
        self.refused_unadmitted(reason, what)
    }

    /// A request refused before it was admitted (bn-32mb: the job
    /// listener's gate refusals): counted and listed like
    /// [`Account::refused`], with no slot to free. True when this refusal
    /// reaches `max_refused`.
    pub fn refused_unadmitted(&mut self, reason: &str, what: &str) -> bool {
        self.counters.refused = self.counters.refused.saturating_add(1);
        let key = if self.refused_by_reason.len() < REFUSED_REASONS
            || self.refused_by_reason.contains_key(reason)
        {
            reason
        } else {
            "other"
        };
        let count = self.refused_by_reason.entry(key.to_owned()).or_insert(0);
        *count = count.saturating_add(1);
        if self.refused_listed.len() < REFUSED_LISTED {
            // bn-13yf round 11: the request's URL as the record keeps it,
            // then cut to its bytes: a cut never hides user information.
            self.refused_listed.push(RefusedRequest {
                reason: reason.to_owned(),
                what: teapot_core::redact::RecordedText::record_cut(what, REFUSED_WHAT_MAX),
            });
        }
        self.counters.refused >= self.budget.max_refused
    }

    /// A response classed as blocked (a challenge).
    pub const fn blocked(&mut self) {
        self.counters.blocked = self.counters.blocked.saturating_add(1);
    }

    /// A request that failed (no connection, an unknown outcome).
    pub const fn error(&mut self) {
        self.counters.errors = self.counters.errors.saturating_add(1);
    }

    /// The browser's own request, refused before `admit()` (bn-241n): no
    /// budget, no unit, not a refusal of the job's work.
    pub const fn own_traffic_refused(&mut self) {
        self.counters.own_traffic_refused = self.counters.own_traffic_refused.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(max_requests: u64, secs: u64, max_refused: u64) -> Budget {
        Budget {
            max_requests,
            max_time: Duration::from_secs(secs),
            max_refused,
        }
    }

    #[test]
    fn the_request_budget_counts_sends_and_in_flight_never_passes_it() {
        let mut a = Account::new(budget(3, 60, 10), Duration::ZERO);
        let t = Duration::from_secs(1);
        // Three in flight at once fill the budget.
        for _ in 0..3 {
            a.admit(t).expect("admit");
        }
        assert_eq!(a.admit(t), Err(Exhausted::Requests));
        assert!(!a.requests_spent(), "full of reservations, none sent");
        // One is not sent after all: its slot comes back.
        a.released();
        a.sent(1);
        a.sent(1);
        a.admit(t).expect("the freed slot");
        a.sent(0);
        assert_eq!(a.admit(t), Err(Exhausted::Requests));
        assert!(a.requests_spent(), "three sent");
        assert_eq!(a.counters().sent, 3);
        assert_eq!(a.counters().units, 2);
        assert_eq!(a.in_flight(), 0);
    }

    #[test]
    fn refusals_spend_no_request_budget_and_end_the_job_at_the_cap() {
        let mut a = Account::new(budget(2, 60, 3), Duration::ZERO);
        let t = Duration::ZERO;
        for i in 0..2 {
            a.admit(t).expect("admit");
            assert!(!a.refused("out-of-scope", &format!("https://cdn.example/{i}")));
        }
        // Two refusals and still the whole request budget.
        a.admit(t).expect("admit");
        a.sent(1);
        a.admit(t).expect("admit");
        assert!(
            a.refused("not-on-pass", "https://x.example/"),
            "the third ends it"
        );
        assert_eq!(a.counters().refused, 3);
        assert_eq!(a.counters().sent, 1);
        assert_eq!(a.counters().units, 1);
        assert_eq!(a.refused_listed().len(), 3);
    }

    #[test]
    fn the_time_budget_ends_at_the_deadline() {
        let mut a = Account::new(budget(100, 5, 10), Duration::from_secs(10));
        a.admit(Duration::from_millis(14_999)).expect("before");
        assert_eq!(a.admit(Duration::from_secs(15)), Err(Exhausted::Time));
        assert_eq!(a.deadline(), Duration::from_secs(15));
    }

    #[test]
    fn the_refused_list_is_bounded() {
        let mut a = Account::new(budget(1, 60, 1_000_000), Duration::ZERO);
        let long = "é".repeat(REFUSED_WHAT_MAX);
        for _ in 0..(REFUSED_LISTED + 50) {
            a.admit(Duration::ZERO).expect("admit");
            a.refused("out-of-scope", &long);
        }
        assert_eq!(a.refused_listed().len(), REFUSED_LISTED);
        assert!(a.refused_listed()[0].what.len() <= REFUSED_WHAT_MAX);
        assert_eq!(a.counters().refused, REFUSED_LISTED as u64 + 50);
    }

    #[test]
    fn flags_override_the_defaults_and_zero_is_one() {
        let limits = JobLimits::default();
        let b = Budget::of(&limits, Some(0), Some(Duration::from_secs(9)));
        assert_eq!(b.max_requests, 1);
        assert_eq!(b.max_time, Duration::from_secs(9));
        assert_eq!(b.max_refused, 1_000);
        let d = Budget::of(&limits, None, None);
        assert_eq!(d.max_requests, limits.max_requests);
    }

    #[test]
    fn the_plan_caps_by_the_budget_and_compares_with_the_ceiling() {
        let b = budget(50, 60, 10);
        let plan = JobPlan::new(80, &b, &Allocator::off());
        assert_eq!(plan.would_send, 50);
        assert_eq!(plan.ceiling_left, None, "not metered");
        assert_eq!(plan.within_ceiling, None);
    }
}
