//! Storage crash, disk-full and leakage tests at the store level (bn-3g8).
//! Process-level kills of the engine are in `crates/teapot/tests/cli/kill.rs`.
//!
//! Every test that crashes or limits a process does it to a child process:
//! this binary run again with `--exact <name> --ignored` (see `support`).

mod backup_restore;
mod crash;
mod disk_full;
mod live_body;
mod support;
mod writer_stall;
