//! Findings and endpoint tests in `project.db` (plan 6.6, 9.15; tables
//! `findings`, `finding_evidence`, `endpoint_tests` of `sql/v8_m5.sql`).
//!
//! Insert or merge a finding by fingerprint (`teapot_core::findings`): a
//! re-found finding adds evidence and moves `last_seen_at` and
//! `seen_count`; a dismissed one stays dismissed. List with filters
//! (severity, check, state, host, job; grouped by `group_key` or not), get,
//! dismiss with a reason, set the reproduction and the verify state.
//! `endpoint_tests` rows: shape key, point, kind (`scanned`, `fuzzed`,
//! `replayed-edited`, `raced`, `minimised`), job, flow, at. `has:finding`
//! (teapot-core filter) answers from `finding_evidence`. Writes go through
//! the writer like every row; a finding and its evidence are one
//! transaction.
//!
//! Owner: bn-2xvu (M5, notes/m5-layout.md).
