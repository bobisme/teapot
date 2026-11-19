//! The command registry, argument and result types, JSON schemas, and the
//! control-socket protocol (server and client). The CLI, the TUI and Lua all
//! call the same commands through this crate. It must not contain UI code or
//! proxy logic of its own.
