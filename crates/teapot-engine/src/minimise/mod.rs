//! The minimiser (plan 9.7).
//!
//! A job of kind `minimise` (`JOB_KIND =
//! "minimise"`, flows of origin `minimise`) that drives
//! `teapot_core::minimise` with a judge sending through `JobRef::admit`
//! and `ctx.sessions`, `--max-requests` (default 64). Output: "needed:
//! cookie sid, header X-Tenant; not needed: 14 others"; the minimised
//! request is saved as a new flow. The scan's reproductions (bn-zjj3) call
//! the same driver inside the scan job.
//!
//! Owner: bn-ouj1 (M5, notes/m5-layout.md).
