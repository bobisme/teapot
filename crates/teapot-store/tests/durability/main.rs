//! Storage crash, disk-full and leakage tests at the store level (bn-3g8).
//! Process-level kills of the engine are in `crates/teapot/tests/cli/kill.rs`.

mod backup_restore;
mod crash;
mod disk_full;
mod writer_stall;
