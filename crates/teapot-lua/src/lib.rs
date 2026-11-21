//! Embedded Lua (plan 8): the hook state and the check state, the `teapot`
//! Lua module (`t`), script loading and the bundled scripts.
//!
//! # Threads (plan 5.4, spike 3)
//!
//! Two `mlua::Lua` states, each created on its own std thread and never moved
//! (mlua 0.12 without the `send` feature: `Lua` is `!Send`). Only owned data
//! crosses a thread: the messages in [`handoff`] and [`ops`]. No handle type
//! of this crate holds a `Lua`.
//!
//! - [`hook`]: the hook state, on the hot path of live traffic. The engine
//!   sends a [`handoff::HookCall`] with `try_send` (a full queue is
//!   [`handoff::HookOutcome::Busy`] at once, never a wait) and awaits the
//!   reply with a deadline. Hooks may not wait: `t.http.send`, `t.cmd` and
//!   `t.flows` raise [`error::NOT_IN_HOOK`].
//! - [`watchdog`]: one thread that reports a state whose thread no longer
//!   makes progress (bn-240q); the engine replaces it.
//! - [`check`]: the check state. Commands (M3), checks and leads (M5) run
//!   as jobs, one coroutine each, driven with `Thread::resume`. A call that
//!   waits yields an [`ops::OpRequest`]; the engine runs it on asupersync
//!   through [`ops::OpRunner`] and the result resumes the coroutine.
//!
//! # What this crate may depend on
//!
//! mlua, teapot-core, serde, `serde_json`, thiserror, tracing, and the
//! utility crates of `api::util`. Not asupersync, teapot-api, teapot-store or
//! teapot-engine: the engine implements the traits in [`ops`] and
//! [`access`], so this crate builds in seconds and its tests need no runtime.
//!
//! # Owners (notes/m3-layout.md)
//!
//! Each module's doc names its bone. The shared types ([`error`],
//! [`script`], [`limits`], [`handoff`], [`ops`], [`access`],
//! [`registrations`]) were written by bn-3pqx; their consumers add a
//! variant or a defaulted field and say so in their report.

pub mod access;
pub mod api;
pub mod check;
pub mod error;
pub mod flow;
pub mod handoff;
pub mod hook;
pub mod limits;
pub mod lint;
pub mod loader;
pub mod ops;
pub mod registrations;
pub mod script;
pub mod templates;
pub mod watchdog;

pub use error::{ErrorKind, ScriptError};
pub use limits::Limits;
pub use script::{Digest, Generation, ScriptId, Source};
