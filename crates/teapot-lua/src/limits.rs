//! The limits both Lua states run under.
//!
//! The engine builds [`Limits`] from the `[lua]` section of `config.toml`
//! (`teapot_store::config::lua::Lua`, which holds the keys, their defaults
//! and their bounds; this crate does not depend on teapot-store). The
//! defaults here equal the section's; `engine/lua/mod.rs` checks that they
//! agree (`limits_match_the_config_defaults`).
//!
//! | Field | Key | Default | Who |
//! |---|---|---|---|
//! | `hook_deadline` | `lua.hook_deadline_ms` | 100 ms (50 ms and up) | bn-2zkj |
//! | `hook_queue` | (none) | 1,024 calls | bn-2zkj |
//! | `hook_instructions` | `lua.hook_instructions` | 10,000,000 per call | bn-2zqg |
//! | `memory` | `lua.memory_mb` | 256 MiB per state | bn-2zqg |
//! | `check_instructions` | `lua.check_instructions` | 10,000,000 per resume | bn-3tp9 |
//! | `check_queue` | (none) | 1,024 jobs | bn-1qnr |
//!
//! The instruction hook runs every [`INSTRUCTION_STEP`] instructions (spike 3
//! measured that with a 10 M budget and left it on).
//!
//! Owner: bn-3pqx. bn-2zkj, bn-2zqg, bn-1qnr and bn-3tp9 read it; a new
//! limit is a field here and a key in the config section.

use std::time::Duration;

/// How often the instruction hook runs (`HookTriggers::every_nth_instruction`).
pub const INSTRUCTION_STEP: u32 = 1_000;

/// The shortest hook deadline accepted: lower ones time out falsely on a
/// desktop (spike 3: scheduling tails of a few milliseconds).
pub const MIN_HOOK_DEADLINE: Duration = Duration::from_millis(50);

/// Limits of the two Lua states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How long the engine waits for a hook before the flow goes on
    /// unedited.
    pub hook_deadline: Duration,
    /// Calls queued for the hook thread before a call is `Busy`.
    pub hook_queue: usize,
    /// Instructions one hook call may run.
    pub hook_instructions: u64,
    /// Bytes each Lua state may allocate (`Lua::set_memory_limit`).
    pub memory: usize,
    /// Instructions a check-state coroutine may run between two yields.
    pub check_instructions: u64,
    /// Jobs queued for the check thread before a new one is refused.
    pub check_queue: usize,
}

impl Limits {
    /// The defaults of the table above.
    pub const DEFAULT: Self = Self {
        hook_deadline: Duration::from_millis(100),
        hook_queue: 1_024,
        hook_instructions: 10_000_000,
        memory: 256 * 1024 * 1024,
        check_instructions: 10_000_000,
        check_queue: 1_024,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_deadline_is_above_the_minimum() {
        assert!(Limits::default().hook_deadline >= MIN_HOOK_DEADLINE);
    }
}
