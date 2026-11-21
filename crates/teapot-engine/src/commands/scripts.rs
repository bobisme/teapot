//! Handlers of `scripts list`, `scripts reload` and `scripts run` (bn-3j1u).
//!
//! `list` runs offline too (files and the approval store; no counters);
//! `reload` calls `crate::lua::loader`; `run` starts a
//! `teapot_lua::ops::JobKind::RunFile` job (a project file must be trusted;
//! a file outside the script directories is allowed for user-owned files
//! and refused while the policy is locked). Audit rows for reload and run.
//!
//! Owner: bn-3j1u. Types: `teapot_api::commands::scripts`.
