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
//! # Lead kinds raised outside the rules
//!
//! [`api`] holds the kinds `teapot api diff` raises (bn-3907): their stable
//! rule ids, weights and the endpoint key they merge by.
//!
//! [`params`] holds the kind `teapot params discover` raises (bn-1m2s): one
//! lead for each name a run isolated and confirmed.
//!
//! Owner: bn-2l53 (M5, notes/m5-layout.md); [`api`] bn-3907 and [`params`]
//! bn-1m2s (M6.5, notes/m6-5-layout.md).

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

/// bn-3907: the lead kinds `teapot api diff` raises (plan 9.11, "Diff").
///
/// An operation that captured flows show and no imported description
/// documents is a lead of [`UNDOCUMENTED_ENDPOINT`]; a query or body
/// parameter that flows of a documented operation carry and its
/// descriptions do not name is a lead of [`UNDOCUMENTED_PARAMETER`], its
/// point `<location>:<name>`. The ids are stored in `leads.rule` and never
/// change.
///
/// Such an operation is not one site-map shape (it folds the flows of
/// several shapes, `core::api_infer`), so its leads merge by
/// [`endpoint_key`]: the same method, origin and joined path give the same
/// key, and a repeated comparison merges into the same rows.
pub mod api {
    use std::fmt::Write as _;

    use sha2::{Digest, Sha256};

    /// The rule id of an operation observed but not documented.
    pub const UNDOCUMENTED_ENDPOINT: &str = "api.undocumented-endpoint";

    /// The rule id of a parameter observed but not documented.
    pub const UNDOCUMENTED_PARAMETER: &str = "api.undocumented-parameter";

    /// Every kind, in the order they are raised.
    pub const KINDS: [&str; 2] = [UNDOCUMENTED_ENDPOINT, UNDOCUMENTED_PARAMETER];

    /// Weight of [`UNDOCUMENTED_ENDPOINT`] (1 to 10): a shadow endpoint.
    pub const ENDPOINT_WEIGHT: u8 = 5;

    /// Weight of [`UNDOCUMENTED_PARAMETER`] (1 to 10).
    pub const PARAMETER_WEIGHT: u8 = 4;

    /// The prefix of an [`endpoint_key`]: not a site-map shape key (`s1-`).
    pub const ENDPOINT_KEY_PREFIX: &str = "api1-";

    /// The endpoint key of an operation.
    ///
    /// [`ENDPOINT_KEY_PREFIX`] and the first 128 bits of the SHA-256 of
    /// `method`, `scheme`, `host`, `port` and the joined `path`, each
    /// written after its length so no text can pass for another split, in
    /// lower-case hex.
    #[must_use]
    pub fn endpoint_key(method: &str, scheme: &str, host: &str, port: u16, path: &str) -> String {
        let mut text = String::from("teapot-api-endpoint 1");
        for part in [method, scheme, host, &port.to_string(), path] {
            let _ = write!(text, "\n{}:{part}", part.len());
        }
        let digest = Sha256::digest(text.as_bytes());
        let mut key = String::from(ENDPOINT_KEY_PREFIX);
        for byte in digest.iter().take(16) {
            let _ = write!(key, "{byte:02x}");
        }
        key
    }
}

/// bn-1m2s: the lead kind `teapot params discover` raises (plan 9.13).
///
/// A name that a run isolated alone and confirmed again is one lead of
/// [`DISCOVERED`]. It merges by the endpoint shape key of the request that
/// carried the name (so traffic that later carries it, which the site map
/// folds under the same key, is the same endpoint), and the point id of
/// the name (`core::points::PointId`). A name that was only inconclusive,
/// blocked or not judged raises nothing.
pub mod params {
    /// The rule id of a discovered parameter. Stored in `leads.rule`; it
    /// never changes.
    pub const DISCOVERED: &str = "params.discovered";

    /// Every kind.
    pub const KINDS: [&str; 1] = [DISCOVERED];

    /// Its weight (1 to 10): a hidden input the application reads, isolated
    /// and confirmed.
    pub const WEIGHT: u8 = 6;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_api_endpoint_key_is_stable_and_tells_its_parts_apart() {
        let key = api::endpoint_key("GET", "https", "api.example.test", 443, "/v1/orders/{*}");
        // Pinned: a change to the key splits every stored API lead.
        assert_eq!(key, "api1-8cf0f864a30f9c6fae48d6460eb6ccf5");
        assert!(key.starts_with(api::ENDPOINT_KEY_PREFIX));
        assert_eq!(key.len(), api::ENDPOINT_KEY_PREFIX.len() + 32);
        let others = [
            api::endpoint_key("POST", "https", "api.example.test", 443, "/v1/orders/{*}"),
            api::endpoint_key("GET", "http", "api.example.test", 443, "/v1/orders/{*}"),
            api::endpoint_key("GET", "https", "api2.example.test", 443, "/v1/orders/{*}"),
            api::endpoint_key("GET", "https", "api.example.test", 8443, "/v1/orders/{*}"),
            api::endpoint_key("GET", "https", "api.example.test", 443, "/v1/orders"),
            // No text can move one part into the next.
            api::endpoint_key(
                "GET",
                "https\n16:api.example.test",
                "",
                443,
                "/v1/orders/{*}",
            ),
            api::endpoint_key(
                "GET",
                "https",
                "api.example.test\n3:443",
                443,
                "/v1/orders/{*}",
            ),
        ];
        for other in others {
            assert_ne!(key, other);
        }
    }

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
