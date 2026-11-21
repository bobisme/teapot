//! Instruction and memory limits in the hook state (plan 8; bn-2zqg).
//!
//! `Lua::set_hook(HookTriggers::new().every_nth_instruction(INSTRUCTION_STEP), ...)`
//! with a per-call budget of [`crate::Limits::hook_instructions`], reset at
//! each call, and `Lua::set_memory_limit` with [`crate::Limits::memory`].
//! Exceeding either ends the call with
//! [`crate::error::ErrorKind::InstructionLimit`] or
//! [`crate::error::ErrorKind::MemoryLimit`] naming the script; the state
//! stays usable. It cannot interrupt a blocking native call.
//!
//! Owner: bn-2zqg.
