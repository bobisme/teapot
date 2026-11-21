//! A job's budgets and `admit()`.
//!
//! Plan 7.2, 9.5: the request budget counts
//! requests the job sent; the time budget runs on the engine clock
//! (`SharedClock`, virtual in lab tests); each send draws one unit through
//! the allocator (`Draw::in_job`); refusals are counted apart, cost nothing,
//! and end the job at `[jobs] max-refused` (`refused-limit`).
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).
