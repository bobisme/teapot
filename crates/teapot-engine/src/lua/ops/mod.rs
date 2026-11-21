//! What each yielded operation does in the engine (plan 8.2).
//!
//! The runner (`super::runner`) hands each `teapot_lua::ops::OpRequest` to
//! one function here; one match arm per variant, each owned by the bone of
//! its file:
//!
//! - `HttpSend`: `http.rs` (bn-33ca), through `ctx.replay` only, origin
//!   `script`.
//! - `Cmd`: `cmd.rs` (bn-125r), through the registry and its middleware as
//!   client `script:<name>` (`ClientKind::Lua`), no terminal.
//! - `FlowsList`, `FlowsGet`: `flows.rs` (bn-2ps4), store reads.
//! - `Sleep`: the scheduler's own fake op (bn-1qnr), on the engine's clock.
//!
//! Owner: bn-1qnr (this file and the dispatch). The arms' files: their bones.

pub mod cmd;
pub mod flows;
pub mod http;
