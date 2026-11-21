//! The session pipeline stage.
//!
//! `StageSlot::Session` (plan 6.5): session application
//! first on requests (before rules, Lua and intercept; the pass and scope
//! checks run after it, on the final request), session learning last on
//! responses (after the challenge tag, so a challenged response is never
//! learned as logged-out). Installed in `crate::pipeline::installed` under
//! its slot. Only originated and job-listener flows are touched.
//!
//! Owner: bn-wef0 (M4, notes/m4-layout.md).
