//! The hook state (plan 5.4, 8; spike 3; bn-2zkj).
//!
//! `HookHost::start(limits, ...)` spawns a std thread that creates one
//! `mlua::Lua` and never moves it; the handle the engine keeps holds no
//! `Lua` (compile-time: it is `Send + Sync`). Calls arrive as
//! [`crate::handoff::HookCall`]s on a bounded `std::sync::mpsc::sync_channel`
//! ([`crate::Limits::hook_queue`]); `try_send` on a full queue gives
//! [`crate::handoff::HookOutcome::Busy`] at once. A Lua error in a call is
//! caught and answered as [`crate::handoff::HookOutcome::Failed`] with the
//! script, line and message; the thread survives. A stop message on the
//! control path ends the thread; the engine joins it with a bound (1 s).
//!
//! The deadline is the engine's (`engine/lua/call.rs`): it awaits the
//! oneshot with [`crate::Limits::hook_deadline`], and a late reply goes
//! nowhere.
//!
//! Owner: bn-2zkj. `limits` (instruction and memory limits) is bn-2zqg's.

pub mod limits;
