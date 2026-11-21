//! The `[jobs]` config section.
//!
//! Plan 7.2, 9.1: the defaults of every job's budgets,
//! `max-requests` and `max-time`, and `max-refused` (default 1,000): a job
//! ends with `refused-limit` after that many refusals, which cost no unit
//! and no request budget (lead decision, notes/m4-plan-fixes.md).
//!
//! Owner: bn-1woy. Registered in `super::SECTIONS` under its slot. M4,
//! notes/m4-layout.md.
