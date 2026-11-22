//! `t.findings.list{...}` and `t.findings.get(n)` (plan 8.2).
//!
//! Read only,
//! in the check state (the hook state raises `not-in-hook`), values masked
//! unless `values = true` in a command run. Yields `OpRequest::Findings`.
//!
//! Owner: bn-3jf5 (M5, notes/m5-layout.md).
