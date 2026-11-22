//! Reproductions at scan end (plan 9.7).
//!
//! After the active phase, up to
//! `[scan] repro-max` (32) new findings have their evidence request
//! minimised (`crate::minimise`, with the check's confirmation as the
//! keep condition) inside the scan's budget; the result is the finding's
//! `repro_flow`, or `repro_state = 'not-minimised'` with the reason.
//!
//! Owner: bn-zjj3 (M5, notes/m5-layout.md).
