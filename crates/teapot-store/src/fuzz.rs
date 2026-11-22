//! Fuzz results in `project.db` (plan 9.8).
//!
//! Table `fuzz_results` of `sql/v8_m5.sql`: one row per request of a fuzz job in order (`seq`),
//! written in batches through the writer; read back sorted by any column
//! (`status`, `length`, `time_ns`, `similarity`; each has an index on
//! `(job, column, seq)`), `--matched` only, paged.
//!
//! Owner: bn-1hcj (M5, notes/m5-layout.md).
