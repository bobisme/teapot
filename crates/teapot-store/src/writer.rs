//! The writer thread.
//!
//! Owns the write connection, commits every 50 ms or 500 events, passive WAL
//! checkpoints, truncate on clean shutdown, exposes queue depth in bytes and the
//! age of the oldest uncommitted flow.
//!
//! Owner: bn-2m6.
