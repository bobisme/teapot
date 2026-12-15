//! The command registry, argument and result types, JSON schemas, and the
//! control-socket protocol (server and client). The CLI, the TUI and Lua all
//! call the same commands through this crate. It must not contain UI code or
//! proxy logic of its own.
//!
//! Command handlers live in `teapot-engine::commands`; this crate holds the
//! registry machinery and each command's argument and result types. Module owners
//! for M1 are listed in `notes/m1-layout.md`.

pub mod commands;
pub mod registry;
// bn-1n7m: the shell quoting of printed remote commands.
pub mod shell;
pub mod socket;
