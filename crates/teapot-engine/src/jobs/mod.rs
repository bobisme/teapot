//! Jobs (plan 5.4, 6.6, 7.2, 9.5): the one API every job uses: the crawl,
//! `authz compare`, `macros run` and `macros verify` in M4; scan and fuzz in
//! M5.
//!
//! `Jobs::start(kind, settings) -> JobHandle` checks the window and the stop
//! latch, takes a `JobId` from `crate::lua::next_job_id` (the one counter;
//! Lua jobs share it, so job-scoped stops never collide: lead, bn-2ci),
//! opens a child region, records the job row (`teapot_store::jobs`) and
//! gives the job `admit()` for each request (request budget, time budget,
//! stop, window) plus counters. Refusals cost no unit and no request budget
//! and end the job at `[jobs] max-refused`. `JobHandle::finish(result)`
//! writes the end state. Job I/O runs in the job's region; `stop_job`
//! cancels it; completions of a cancelled job are dropped by id. A `JobPlan`
//! gives the `--dry-run` estimate beside the pass ceiling left.
//!
//! Owner: bn-1woy (this file, `record.rs`, `region.rs`, `budget.rs`).
//! `listener.rs` (the per-job proxy listener) is bn-241n's. M4,
//! notes/m4-layout.md.

pub mod budget;
pub mod listener;
pub mod record;
pub mod region;
