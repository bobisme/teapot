//! Whether this process's work on a disk moves (bn-1bpsq).
//!
//! One counter for the process: a record the writer applied, a commit, a
//! checkpoint, a body file synced or removed, a piece of a body read or
//! copied, a directory entry looked at, [`SQL_OPS`] operations of any SQL
//! statement. An engine that ends reads it to tell a slow disk, whose steps
//! still come, from one that does not answer. Counting does no I/O.

use std::sync::atomic::{AtomicU64, Ordering};

/// SQLite operations of one statement that make a step.
pub(crate) const SQL_OPS: std::ffi::c_int = 1000;

static STEPS: AtomicU64 = AtomicU64::new(0);

/// One step is done.
pub(crate) fn step() {
    STEPS.fetch_add(1, Ordering::Relaxed);
}

/// The steps so far. Never waits.
#[must_use]
pub fn steps() -> u64 {
    STEPS.load(Ordering::Relaxed)
}
