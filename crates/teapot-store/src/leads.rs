//! Leads in `project.db` (plan 6.6, 9.6; tables `leads`, `lead_flows`,
//! `lead_dismissals` of `sql/v8_m5.sql`).
//!
//! Insert or merge by `merge_key` (rule, shape key, point id), link the
//! flows a lead was raised on (bounded), list ranked (by rule, host,
//! tested), get, dismiss in one of three scopes (`lead`, `endpoint`,
//! `rule`: a dismissal outlives the lead row, so a lead raised again stays
//! hidden), promote (sets `promoted_finding`), and write the rank.
//!
//! Owner: bn-2xvu (M5, notes/m5-layout.md).
