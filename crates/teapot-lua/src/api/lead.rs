//! `t.lead{...}`: lead rules (plan 9.6).
//!
//! `t.lead{ id, title, weight = 1..10, follow_up?, run = function(flow) }`:
//! registration like a passive check, collected as a
//! `crate::registrations::LeadReg`; `run(flow)` returns nothing, one lead or
//! a list of leads `{ title?, detail, point?, follow_up? }`, which go to
//! the leads engine. Runs from the passive follower, beside passive checks.
//!
//! Owner: bn-3jf5 (M5, notes/m5-layout.md).
