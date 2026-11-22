//! `t.check.passive{...}` and `t.check.active{...}` (plan 8, 8.3).
//!
//! Registration only, collected at load as a
//! `crate::registrations::CheckReg` (id, kind, title, severity, confidence
//! default, description, remediation, point classes it wants, methods,
//! profile, `timing` declared, the line). An invalid field fails the load
//! with the script and line. The functions run later: a passive `run(flow)`
//! in the check state from the passive follower (bn-hga0), an active
//! `run(ctx)` once per endpoint and point from the scan job (bn-8gw9) with
//! the ctx of `super::check_ctx`. Both states register; only the check
//! state runs.
//!
//! Contract (bn-2324 and bn-3jf5): a check id and a lead rule id are
//! `<family>.<name>`, ASCII lower case, digits and `-`, at most 64 bytes,
//! unique across checks and lead rules after overrides (`authz.idor` is
//! built in).
//!
//! Owner: bn-2324 (M5, notes/m5-layout.md).
