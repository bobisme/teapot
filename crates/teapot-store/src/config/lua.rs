//! Section `lua`: the limits of the two Lua states (plan 8).
//!
//! ```toml
//! [lua]
//! hook-deadline-ms = 100          # wait for a hook at most this long (50 and up)
//! hook-instructions = 10000000    # instructions one hook call may run
//! memory-mb = 256                 # memory each Lua state may use
//! check-instructions = 10000000   # instructions a job may run between yields
//! disable-after-failures = 20     # consecutive failed hook calls that disable a script
//! check-stuck-after-ms = 10000    # a check-state resume or compile running longer is stuck
//! ```
//!
//! `check-stuck-after-ms` (bn-240q): a resume of a check-state job runs at
//! most `check-instructions` Lua instructions plus the native calls it
//! makes, so one that runs longer than this is stuck (a long native call
//! or a `__close` handler no limit reaches): the job ends with an error
//! naming the bound and the state is replaced. 1 s to 1 hour.
//!
//! The engine turns [`LuaConfig`] into `teapot_lua::Limits`; the defaults
//! here are the same as there (the engine test
//! `limits_match_the_config_defaults` checks it). The deadline has a floor
//! of 50 ms: spike 3 measured scheduling tails of a few milliseconds on a
//! desktop, so a lower one would time out falsely.
//!
//! Owner: bn-3pqx (the keys and defaults). Read by bn-2zkj (deadline),
//! bn-2zqg (hook instructions, memory) and bn-3tp9 (check instructions).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Section `lua` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Lua {
    /// How long the engine waits for a hook, in milliseconds.
    pub hook_deadline_ms: Option<u64>,
    /// Instructions one hook call may run.
    pub hook_instructions: Option<u64>,
    /// Memory each Lua state may use, in MiB.
    pub memory_mb: Option<u64>,
    /// Instructions a check-state job may run between two yields.
    pub check_instructions: Option<u64>,
    /// Hook calls of one script that may fail in a row (an error, a limit, a
    /// timeout or a full queue; a success resets the count) before it is
    /// disabled until `scripts reload` (plan 8, bn-30oe).
    pub disable_after_failures: Option<u64>,
    /// How long one check-state resume (or a job's compile) may run before
    /// the state counts as stuck and is replaced, in milliseconds (bn-240q).
    pub check_stuck_after_ms: Option<u64>,
}

impl Section for Lua {
    const NAME: &'static str = "lua";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "lua.hook-deadline-ms",
            "integer",
            Some("100"),
            AtStart,
            "Milliseconds the engine waits for a hook before it relays the message unchanged",
        )
        .range(DEADLINE_MS.0, DEADLINE_MS.1),
        KeyInfo::new(
            "lua.hook-instructions",
            "integer",
            Some("10000000"),
            AtStart,
            "Lua instructions one hook call may run; always on, no per-script opt-out",
        )
        .range(INSTRUCTIONS.0, INSTRUCTIONS.1),
        KeyInfo::new(
            "lua.memory-mb",
            "integer",
            Some("256"),
            AtStart,
            "MiB of memory each Lua state may use",
        )
        .range(MEMORY_MB.0, MEMORY_MB.1),
        KeyInfo::new(
            "lua.check-instructions",
            "integer",
            Some("10000000"),
            AtStart,
            "Lua instructions a check-state job may run between two yields",
        )
        .range(INSTRUCTIONS.0, INSTRUCTIONS.1),
        KeyInfo::new(
            "lua.disable-after-failures",
            "integer",
            Some("20"),
            AtStart,
            "Failed hook calls of one script in a row that disable it until `scripts reload`",
        )
        .range(DISABLE_AFTER.0, DISABLE_AFTER.1),
        KeyInfo::new(
            "lua.check-stuck-after-ms",
            "integer",
            Some("10000"),
            AtStart,
            "Milliseconds one check-state resume or compile may run before the state counts as stuck and is replaced",
        )
        .range(STUCK_AFTER_MS.0, STUCK_AFTER_MS.1),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

/// A value in section `lua` out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("lua.{key} must be between {min} and {max}")]
pub struct BadLuaConfig {
    /// The key.
    pub key: &'static str,
    /// The least allowed value.
    pub min: u64,
    /// The largest allowed value.
    pub max: u64,
}

/// The Lua limits with defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LuaConfig {
    /// How long the engine waits for a hook.
    pub hook_deadline: Duration,
    /// Instructions one hook call may run.
    pub hook_instructions: u64,
    /// Memory each state may use, in bytes.
    pub memory_bytes: u64,
    /// Instructions a job may run between two yields.
    pub check_instructions: u64,
    /// Consecutive failed hook calls that disable a script.
    pub disable_after: u32,
    /// How long one check-state resume may run before it counts as stuck.
    pub check_stuck_after: Duration,
}

impl Default for LuaConfig {
    fn default() -> Self {
        Self {
            hook_deadline: Duration::from_millis(100),
            hook_instructions: 10_000_000,
            memory_bytes: 256 * 1024 * 1024,
            check_instructions: 10_000_000,
            disable_after: 20,
            check_stuck_after: Duration::from_secs(10),
        }
    }
}

const DEADLINE_MS: (u64, u64) = (50, 60_000);
const INSTRUCTIONS: (u64, u64) = (10_000, 10_000_000_000);
const MEMORY_MB: (u64, u64) = (16, 16 * 1024);
const DISABLE_AFTER: (u64, u64) = (1, 1_000_000);
const STUCK_AFTER_MS: (u64, u64) = (1_000, 3_600_000);

impl Lua {
    /// The settings, with defaults for absent keys.
    ///
    /// # Errors
    ///
    /// [`BadLuaConfig`] for a value out of its range.
    pub fn resolve(&self) -> Result<LuaConfig, BadLuaConfig> {
        let d = LuaConfig::default();
        let check = |key, value: Option<u64>, default: u64, (min, max): (u64, u64)| {
            let value = value.unwrap_or(default);
            if (min..=max).contains(&value) {
                Ok(value)
            } else {
                Err(BadLuaConfig { key, min, max })
            }
        };
        let deadline_ms = u64::try_from(d.hook_deadline.as_millis()).unwrap_or(u64::MAX);
        Ok(LuaConfig {
            hook_deadline: Duration::from_millis(check(
                "hook-deadline-ms",
                self.hook_deadline_ms,
                deadline_ms,
                DEADLINE_MS,
            )?),
            hook_instructions: check(
                "hook-instructions",
                self.hook_instructions,
                d.hook_instructions,
                INSTRUCTIONS,
            )?,
            memory_bytes: check(
                "memory-mb",
                self.memory_mb,
                d.memory_bytes / (1024 * 1024),
                MEMORY_MB,
            )? * 1024
                * 1024,
            check_instructions: check(
                "check-instructions",
                self.check_instructions,
                d.check_instructions,
                INSTRUCTIONS,
            )?,
            disable_after: u32::try_from(check(
                "disable-after-failures",
                self.disable_after_failures,
                u64::from(d.disable_after),
                DISABLE_AFTER,
            )?)
            .unwrap_or(u32::MAX),
            check_stuck_after: Duration::from_millis(check(
                "check-stuck-after-ms",
                self.check_stuck_after_ms,
                u64::try_from(d.check_stuck_after.as_millis()).unwrap_or(u64::MAX),
                STUCK_AFTER_MS,
            )?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Lua>()];

    #[test]
    fn defaults_overrides_and_refusals() {
        assert_eq!(Lua::default().resolve(), Ok(LuaConfig::default()));
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "[lua]\nhook-deadline-ms = 250\nmemory-mb = 64\n").expect("write");
        let config = Config::load_with(&path, REGISTRY).expect("load");
        let resolved = config
            .section::<Lua>()
            .expect("section")
            .resolve()
            .expect("ok");
        assert_eq!(resolved.hook_deadline, Duration::from_millis(250));
        assert_eq!(resolved.memory_bytes, 64 * 1024 * 1024);
        assert_eq!(resolved.hook_instructions, 10_000_000);
        assert_eq!(resolved.disable_after, 20);
        std::fs::write(&path, "[lua]\ndisable-after-failures = 5\n").expect("write");
        let five = Config::load_with(&path, REGISTRY).expect("load");
        let five = five.section::<Lua>().expect("section").resolve();
        assert_eq!(five.expect("ok").disable_after, 5);
        std::fs::write(&path, "[lua]\ndisable-after-failures = 0\n").expect("write");
        assert!(Config::load_with(&path, REGISTRY).is_err());
        std::fs::write(&path, "[lua]\nhook-deadline-ms = 250\n").expect("write");
        // bn-240q: the check-state stuck bound, range-checked.
        assert_eq!(resolved.check_stuck_after, Duration::from_secs(10));
        std::fs::write(&path, "[lua]\ncheck-stuck-after-ms = 2500\n").expect("write");
        let stuck = Config::load_with(&path, REGISTRY).expect("load");
        let stuck = stuck.section::<Lua>().expect("section").resolve();
        assert_eq!(
            stuck.expect("ok").check_stuck_after,
            Duration::from_millis(2500)
        );
        std::fs::write(&path, "[lua]\ncheck-stuck-after-ms = 10\n").expect("write");
        let error = Config::load_with(&path, REGISTRY).expect_err("refused");
        assert!(
            error.to_string().contains("lua.check-stuck-after-ms"),
            "{error}"
        );

        // Below the floor: refused with the key and the range.
        std::fs::write(&path, "[lua]\nhook-deadline-ms = 5\n").expect("write");
        let error = Config::load_with(&path, REGISTRY).expect_err("refused");
        assert!(
            error.to_string().contains("lua.hook-deadline-ms"),
            "{error}"
        );
        // A misspelt key is refused.
        std::fs::write(&path, "[lua]\nhook-deadline = 100\n").expect("write");
        assert!(Config::load_with(&path, REGISTRY).is_err());
    }
}
