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
//! Not counted: native calls. The instruction hook sees only Lua VM
//! instructions, so one long call into Rust (`t.util` regular expressions,
//! encoders, hashes, JSON) costs a single instruction however long it runs;
//! those are bounded by their own input limits and, from outside, by the
//! hook deadline. Counting is in steps of [`crate::limits::INSTRUCTION_STEP`],
//! so the budget is enforced to within one step.
//!
//! A script that catches the limit error with `pcall` is stopped again at
//! its next step (the budget stays spent), and the call ends as a failure
//! even if the script returns normally afterwards.
//!
//! Owner: bn-2zqg.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mlua::Lua;

use crate::Limits;
use crate::limits::INSTRUCTION_STEP;

/// The per-call instruction budget, shared by the instruction hook (which
/// spends it) and the call loop (which resets it).
#[derive(Debug, Clone)]
pub struct Budget {
    inner: Arc<BudgetInner>,
}

#[derive(Debug)]
struct BudgetInner {
    /// The limit per call.
    limit: u64,
    /// Instructions run in the current call, in steps.
    used: AtomicU64,
}

impl Budget {
    /// A budget of `limit` instructions per call.
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self {
            inner: Arc::new(BudgetInner {
                limit,
                used: AtomicU64::new(0),
            }),
        }
    }

    /// Starts a new call: the spent count goes back to zero.
    pub fn reset(&self) {
        self.inner.used.store(0, Ordering::Relaxed);
    }

    /// True when the current call has spent more than the limit.
    #[must_use]
    pub fn exceeded(&self) -> bool {
        self.inner.used.load(Ordering::Relaxed) > self.inner.limit
    }

    /// Spends one hook step; the error when that passes the limit (and on
    /// every step after it, until [`Budget::reset`]).
    ///
    /// # Errors
    ///
    /// [`InstructionLimitHit`] when the call is over its budget.
    pub fn step(&self) -> Result<(), InstructionLimitHit> {
        let before = self.inner.used.load(Ordering::Relaxed);
        let used = before.saturating_add(u64::from(INSTRUCTION_STEP));
        self.inner.used.store(used, Ordering::Relaxed);
        if used > self.inner.limit {
            Err(InstructionLimitHit {
                limit: self.inner.limit,
            })
        } else {
            Ok(())
        }
    }

    /// The error for the current call's overrun.
    #[must_use]
    pub fn hit(&self) -> InstructionLimitHit {
        InstructionLimitHit {
            limit: self.inner.limit,
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_runs_out_after_limit_over_step_hooks_and_resets() {
        let b = Budget::new(u64::from(INSTRUCTION_STEP) * 3);
        assert!(b.step().is_ok());
        assert!(b.step().is_ok());
        assert!(b.step().is_ok());
        assert!(!b.exceeded());
        assert!(b.step().is_err());
        assert!(b.exceeded());
        assert!(b.step().is_err(), "stays spent");
        b.reset();
        assert!(!b.exceeded());
        assert!(b.step().is_ok());
    }

    #[test]
    fn an_unlimited_budget_never_runs_out() {
        let b = Budget::new(u64::MAX);
        for _ in 0..1000 {
            assert!(b.step().is_ok());
        }
    }
}
