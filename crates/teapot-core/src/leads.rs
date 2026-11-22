//! The lead model and ranking (plan 9.6), sans-io.
//!
//! A lead: rule id, endpoint, optional point, title, detail, weight 1 to
//! 10, follow-up command, source (`lua` or `cross`). The merge key is rule,
//! shape key and point id (`leads.merge_key`, `sql/v8_m5.sql`). `rank(lead,
//! rarity, tests) -> f64`: weight x rarity x untested factor, deterministic
//! (an endpoint in `endpoint_tests` recently ranks lower). Dismiss scopes:
//! `lead`, `endpoint`, `rule`.
//!
//! Owner: bn-2l53 (M5, notes/m5-layout.md).
