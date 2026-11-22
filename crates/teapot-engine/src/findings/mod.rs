//! The findings recorder (plan 9.15): the one place a finding is written.
//!
//! It takes reports from active checks (`ctx:report`), passive checks,
//! `leads promote` and `flows race --once`; fills title, severity,
//! description and remediation from the check registry
//! (`crate::checks`); computes the fingerprint
//! (`teapot_core::findings::fingerprint`); merges through
//! `teapot_store::findings`; records `endpoint_tests`; and publishes an
//! engine event for the TUI header count. Group key: check id and point
//! name. Redacts detail and notes before they reach the writer.
//!
//! Owner: bn-89xq (M5, notes/m5-layout.md).
