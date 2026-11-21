//! A job's region.
//!
//! Plan 5.4: every task of the job is spawned in it, so
//! `StopController::stop_job` and `jobs stop` cancel its sockets at once;
//! completions that arrive after the cancel are dropped by operation id.
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).
