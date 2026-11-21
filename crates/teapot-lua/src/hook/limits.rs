//! Instruction and memory limits in the hook state (plan 8; bn-2zqg).
//!
//! The instruction hook is the shared [`crate::limits::Limiter`]: every
//! [`INSTRUCTION_STEP`](crate::limits::INSTRUCTION_STEP) instructions, with
//! a per-call budget of [`crate::Limits::hook_instructions`], reset at each
//! call (and at each script's top level during a load). The memory limit is
//! `Lua::set_memory_limit` with [`crate::Limits::memory`]. Exceeding either
//! ends the call with [`crate::error::ErrorKind::InstructionLimit`] or
//! [`crate::error::ErrorKind::MemoryLimit`] naming the script; the state
//! stays usable. It cannot interrupt a blocking native call.
//!
//! Not counted: native calls. The instruction hook sees only Lua VM
//! instructions, so one long call into Rust (`t.util` regular expressions,
//! encoders, hashes, JSON) costs a single instruction however long it runs;
//! those are bounded by their own input limits and the memory limit and,
//! from outside, by the hook deadline. Counting is in steps of
//! [`crate::limits::INSTRUCTION_STEP`], so the budget is enforced to within
//! one step.
//!
//! A script cannot catch its way past the limit or a stop (bn-16am): after
//! a hit the hook raises at every instruction, so the error climbs through
//! every `pcall` and `xpcall` to the host (see "The instruction limiter" in
//! `limits.rs`). A call that caught the error and still returned fails all
//! the same.
//!
//! Owner: bn-2zqg; the shared limiter: bn-16am.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use mlua::Lua;

use crate::Limits;
pub use crate::limits::Budget;
use crate::limits::{Limiter, Raise};

/// The error the instruction hook raises when a call runs out of budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("ran more than {limit} Lua instructions in one hook call (limit lua.hook-instructions)")]
pub struct InstructionLimitHit {
    /// The limit that was exceeded.
    pub limit: u64,
}

/// Text of a memory-limit failure (Lua's own message is "not enough memory").
pub const MEMORY_MESSAGE: &str =
    "the Lua state ran out of memory (limit lua.memory-mb); the call was stopped";

/// Applies the memory limit to a new state.
///
/// # Errors
///
/// mlua's error if the allocator refuses the limit.
pub fn set_memory_limit(lua: &Lua, limits: &Limits) -> mlua::Result<()> {
    lua.set_memory_limit(limits.memory).map(drop)
}

/// Installs the hook state's instruction hook with a per-call budget of
/// [`Limits::hook_instructions`]; `stop` is the error it raises once
/// `stopping` is set.
///
/// # Errors
///
/// mlua's error if the hook cannot be set.
pub fn install(
    lua: &Lua,
    limits: &Limits,
    stopping: Arc<AtomicBool>,
    stop: fn() -> mlua::Error,
) -> mlua::Result<Limiter> {
    Limiter::install(
        lua,
        Budget::new(limits.hook_instructions),
        stopping,
        Raise {
            limit: |limit| mlua::Error::external(InstructionLimitHit { limit }),
            stop,
            top_level: |limit| {
                format!(
                    "the top level ran more than {limit} Lua instructions (limit lua.hook-instructions)"
                )
            },
        },
    )
}
