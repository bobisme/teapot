//! The credential leakage suite for findings, leads, exports and repros.
//!
//! Plan 13: a scan with a session holding marker
//! credentials; the marker appears in no `findings list|show`, `leads
//! list|show`, `findings export` (any format), log line, audit row, `checks
//! list` or `jobs list` output; `findings repro` contains it, says so on
//! stderr and writes 0600; `--no-redact` and `--values` are the only other
//! ways it appears. Owner: bn-3srj (M5, notes/m5-layout.md).
