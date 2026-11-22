//! The lead model and ranking (plan 9.6), sans-io.
//!
//! A lead: rule id, endpoint, optional point, title, detail, weight 1 to
//! 10, follow-up command, source (`lua` or `cross`). The merge key is rule,
//! shape key and point id (`leads.merge_key`, `sql/v8_m5.sql`). `rank(lead,
//! rarity, tests) -> f64`: weight x rarity x untested factor, deterministic
//! (an endpoint in `endpoint_tests` ranks lower). Dismiss scopes: `lead`,
//! `endpoint`, `rule`.
//!
//! # The model
//!
//! The stored names ([`LeadState`], [`LeadSource`], [`DismissScope`]), the
//! merge key ([`LeadKey`], [`lead_key`]) and the test kinds that lower a
//! rank ([`TestKind`]) are defined once in [`crate::findings`] (the store,
//! the API types and the engine share them) and re-exported here, so a
//! reader of the lead model finds them together. The lead row itself lives
//! in `teapot_store::leads` (`NewLead`, `LeadRow`): the store owns its
//! columns, this crate owns the rank.
//!
//! # The rank
//!
//! [`rank`] is `weight * rarity * tested`, a product of three positive
//! factors (plan 9.6), with no clock, no randomness and no transcendental
//! function, so two runs on the same inputs give the same `f64` on every
//! machine:
//!
//! - **weight** (1 to 10): the rule's own worth-a-look score, as a lead
//!   carries it.
//! - **rarity** ([`rarity_factor`]): a rule that fires on few endpoints is
//!   worth more than one that fires everywhere. It is 1.0 for a rule on one
//!   endpoint and falls toward [`RARITY_FLOOR`] as the count grows, so two
//!   leads of the same weight rank by rarity: the rarer first.
//! - **tested** ([`tested_factor`]): an endpoint already fuzzed, scanned,
//!   raced, minimised or replayed-with-edits is worth a second look less
//!   than an untouched one, so a tested endpoint's leads are multiplied by
//!   [`TESTED_PENALTY`]. The engine passes `true` once any
//!   [`TestKind`] test of the endpoint is on record, so "scanning an
//!   endpoint lowers its leads".
//!
//! Ties (the same rank) are broken by the store's `ORDER BY rank DESC, id`:
//! the older lead (the smaller id) first.
//!
//! Owner: bn-2l53 (M5, notes/m5-layout.md).

pub use crate::findings::{DismissScope, LeadKey, LeadSource, LeadState, TestKind, lead_key};

/// The floor [`rarity_factor`] falls to as a rule spreads everywhere.
///
/// A rule seen on every endpoint keeps half its weight in the rank, never
/// less, so a high-weight common lead still outranks a low-weight one.
pub const RARITY_FLOOR: f64 = 0.5;

/// The factor applied to a lead whose endpoint has already been tested (its
/// rank is halved): a fresh endpoint's leads come first.
pub const TESTED_PENALTY: f64 = 0.5;

/// How much rarer-than-common weighs on the rank: 1.0 for a rule on one
/// endpoint, falling toward [`RARITY_FLOOR`] as `rule_endpoints` grows.
///
/// `rule_endpoints` is how many distinct endpoints the rule has a lead on
/// (the engine counts the open leads of the rule); 0 is read as 1.
#[must_use]
pub fn rarity_factor(rule_endpoints: u64) -> f64 {
    // f64::from(u32) is exact and lints clean, unlike `n as f64`; a count
    // past u32::MAX is already far past where rarity has stopped moving.
    let n = f64::from(u32::try_from(rule_endpoints.max(1)).unwrap_or(u32::MAX));
    RARITY_FLOOR + (1.0 - RARITY_FLOOR) / n
}

/// [`TESTED_PENALTY`] when the endpoint has been tested, 1.0 otherwise.
#[must_use]
pub const fn tested_factor(tested: bool) -> f64 {
    if tested { TESTED_PENALTY } else { 1.0 }
}

/// The rank of a lead of `weight` (1 to 10) whose rule has leads on
/// `rule_endpoints` distinct endpoints, on an endpoint that has (`tested`)
/// or has not been tested: `weight * rarity * tested`, deterministic.
#[must_use]
pub fn rank(weight: u8, rule_endpoints: u64, tested: bool) -> f64 {
    f64::from(weight) * rarity_factor(rule_endpoints) * tested_factor(tested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rare_pattern_outranks_a_common_one_of_the_same_weight() {
        // Same weight, same tested state: fewer endpoints ranks higher.
        let rare = rank(5, 1, false);
        let common = rank(5, 20, false);
        assert!(rare > common, "{rare} !> {common}");
        // Monotone in the endpoint count.
        let mut last = f64::INFINITY;
        for n in 1..=50 {
            let r = rank(5, n, false);
            assert!(r <= last, "rank rose at {n}");
            last = r;
        }
    }

    #[test]
    fn testing_an_endpoint_lowers_its_leads() {
        for weight in 1..=10 {
            for n in [1, 3, 20] {
                let untested = rank(weight, n, false);
                let tested = rank(weight, n, true);
                assert!(tested < untested, "weight {weight}, n {n}");
                assert!(tested.mul_add(2.0, -untested).abs() < 1e-9);
            }
        }
    }

    #[test]
    fn weight_leads_the_rank() {
        // A heavier lead never falls below a lighter one of the same rarity
        // and tested state (every factor but weight is shared).
        for n in [1, 2, 10] {
            for tested in [false, true] {
                for w in 1..10u8 {
                    assert!(rank(w + 1, n, tested) > rank(w, n, tested));
                }
            }
        }
    }

    #[test]
    fn the_factors_stay_in_their_range_and_are_deterministic() {
        assert!((rarity_factor(1) - 1.0).abs() < 1e-12);
        assert!(rarity_factor(u64::MAX) >= RARITY_FLOOR);
        assert!(rarity_factor(u64::MAX) < RARITY_FLOOR + 1e-6);
        assert!((tested_factor(false) - 1.0).abs() < 1e-12);
        assert!((tested_factor(true) - TESTED_PENALTY).abs() < 1e-12);
        // 0 endpoints is read as 1.
        assert!((rarity_factor(0) - rarity_factor(1)).abs() < 1e-12);
        // The same inputs give the same bits twice.
        assert_eq!(rank(7, 4, true).to_bits(), rank(7, 4, true).to_bits());
    }
}
