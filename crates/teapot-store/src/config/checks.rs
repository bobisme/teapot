//! The `[checks]` config section (plan 8, 3.3).
//!
//! ```toml
//! [checks]
//! passive-instructions = 1000000   # Lua instructions per passive call
//! passive-body = 1048576           # bytes of decoded body a passive check sees
//! passive-time-ms = 1000           # engine-clock time per started passive call
//! passive-origins = false          # also check scan, fuzz, race and minimise flows
//! ```
//!
//! Defaults from notes/m5-plan-fixes.md questions 2 and 5.
//! `passive-time-ms` (bn-hga0) bounds what the instruction count cannot
//! see: native calls (`t.html.parse`, `t.re`, `t.util`) cost one
//! instruction each however long they run, so a check that parses the same
//! body in a loop is ended by time, at the first instruction after the
//! deadline. The execution clock starts when the Lua thread takes the call.
//! A disabled check is a `scripts` matter (`Health::disabled`,
//! bn-gmw9), not a key.
//!
//! Owner: bn-hga0 (M5, notes/m5-layout.md). Registered in
//! `super::SECTIONS` under its slot.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Default Lua instructions per passive call.
pub const DEFAULT_PASSIVE_INSTRUCTIONS: u64 = 1_000_000;
/// The least `passive-instructions`.
pub const MIN_PASSIVE_INSTRUCTIONS: u64 = 1_000;
/// The largest `passive-instructions`.
pub const MAX_PASSIVE_INSTRUCTIONS: u64 = 1_000_000_000;
/// Default bytes of decoded body a passive check sees (1 MiB).
pub const DEFAULT_PASSIVE_BODY: u64 = 1024 * 1024;
/// The least `passive-body`.
pub const MIN_PASSIVE_BODY: u64 = 1024;
/// The largest `passive-body` (16 MiB).
pub const MAX_PASSIVE_BODY: u64 = 16 * 1024 * 1024;
/// Default engine-clock milliseconds per started passive call.
pub const DEFAULT_PASSIVE_TIME_MS: u64 = 1_000;
/// The least `passive-time-ms`.
pub const MIN_PASSIVE_TIME_MS: u64 = 10;
/// The largest `passive-time-ms`.
pub const MAX_PASSIVE_TIME_MS: u64 = 60_000;

/// Section `checks` as written in `config.toml`; an absent key takes its
/// default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Checks {
    /// Lua instructions per passive call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive_instructions: Option<u64>,
    /// Bytes of decoded body a passive check sees.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive_body: Option<u64>,
    /// Engine-clock milliseconds per started passive call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive_time_ms: Option<u64>,
    /// Also check flows of origin scan, fuzz, race and minimise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive_origins: Option<bool>,
}

/// The `[checks]` values with defaults applied and ranges checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassiveLimits {
    /// Lua instructions per passive call.
    pub instructions: u64,
    /// Bytes of decoded body per message a check sees.
    pub body: usize,
    /// Engine-clock time per started passive call.
    pub time: Duration,
    /// Also check scan, fuzz, race and minimise flows.
    pub all_origins: bool,
}

impl Default for PassiveLimits {
    fn default() -> Self {
        Self {
            instructions: DEFAULT_PASSIVE_INSTRUCTIONS,
            body: usize::try_from(DEFAULT_PASSIVE_BODY).unwrap_or(usize::MAX),
            time: Duration::from_millis(DEFAULT_PASSIVE_TIME_MS),
            all_origins: false,
        }
    }
}

fn ranged(key: &str, value: Option<u64>, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let v = value.unwrap_or(default);
    if (min..=max).contains(&v) {
        Ok(v)
    } else {
        Err(format!(
            "checks.{key} must be between {min} and {max}, not {v}"
        ))
    }
}

impl Checks {
    /// The limits, defaults applied.
    ///
    /// # Errors
    ///
    /// A value out of range, naming the key and the range.
    pub fn resolve(&self) -> Result<PassiveLimits, String> {
        let body = ranged(
            "passive-body",
            self.passive_body,
            DEFAULT_PASSIVE_BODY,
            MIN_PASSIVE_BODY,
            MAX_PASSIVE_BODY,
        )?;
        Ok(PassiveLimits {
            instructions: ranged(
                "passive-instructions",
                self.passive_instructions,
                DEFAULT_PASSIVE_INSTRUCTIONS,
                MIN_PASSIVE_INSTRUCTIONS,
                MAX_PASSIVE_INSTRUCTIONS,
            )?,
            body: usize::try_from(body).unwrap_or(usize::MAX),
            time: Duration::from_millis(ranged(
                "passive-time-ms",
                self.passive_time_ms,
                DEFAULT_PASSIVE_TIME_MS,
                MIN_PASSIVE_TIME_MS,
                MAX_PASSIVE_TIME_MS,
            )?),
            all_origins: self.passive_origins.unwrap_or(false),
        })
    }
}

impl Section for Checks {
    const NAME: &'static str = "checks";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "checks.passive-instructions",
            "integer",
            Some("1000000"),
            AtStart,
            "Lua instructions one passive check may run on one flow; past it the call fails and the next flow is still checked",
        )
        .range(MIN_PASSIVE_INSTRUCTIONS, MAX_PASSIVE_INSTRUCTIONS),
        KeyInfo::new(
            "checks.passive-body",
            "integer",
            Some("1048576"),
            AtStart,
            "Bytes of decoded request and response body a passive check sees; a longer body is cut there and body_complete is false",
        )
        .range(MIN_PASSIVE_BODY, MAX_PASSIVE_BODY),
        KeyInfo::new(
            "checks.passive-time-ms",
            "integer",
            Some("1000"),
            AtStart,
            "Milliseconds a passive check may take after starting on the Lua thread, native calls included. A call waiting five seconds to start is skipped separately",
        )
        .range(MIN_PASSIVE_TIME_MS, MAX_PASSIVE_TIME_MS),
        KeyInfo::new(
            "checks.passive-origins",
            "boolean",
            Some("false"),
            AtStart,
            "Also run passive checks on flows teapot's scan, fuzz, race and minimise jobs sent",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Checks>()];

    fn load(text: &str) -> Result<Config, crate::config::ConfigError> {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, text).expect("write");
        Config::load_with(&path, REGISTRY)
    }

    fn limits(text: &str) -> PassiveLimits {
        load(text)
            .expect("load")
            .section::<Checks>()
            .expect("section")
            .resolve()
            .expect("resolve")
    }

    #[test]
    fn checks_absent_section_takes_the_documented_defaults() {
        let l = limits("");
        assert_eq!(l, PassiveLimits::default());
        assert_eq!(l.instructions, 1_000_000);
        assert_eq!(l.body, 1024 * 1024);
        assert_eq!(l.time, Duration::from_millis(1_000));
        assert!(!l.all_origins);
        // Each documented default is the constant.
        let text = Checks::KEYS
            .iter()
            .map(|k| {
                let key = k.key.strip_prefix("checks.").expect("prefix");
                format!("{key} = {}", k.default.expect("default"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            limits(&format!("[checks]\n{text}")),
            PassiveLimits::default()
        );
    }

    #[test]
    fn checks_keys_set_the_limits() {
        let l = limits(
            "[checks]\npassive-instructions = 5000\npassive-body = 2048\npassive-time-ms = 50\npassive-origins = true\n",
        );
        assert_eq!(
            l,
            PassiveLimits {
                instructions: 5_000,
                body: 2_048,
                time: Duration::from_millis(50),
                all_origins: true,
            }
        );
    }

    #[test]
    fn checks_bad_values_and_unknown_keys_are_refused() {
        for bad in [
            "[checks]\npassive-instructions = 0\n",
            "[checks]\npassive-instructions = 1000000001\n",
            "[checks]\npassive-body = 1\n",
            "[checks]\npassive-body = 16777217\n",
            "[checks]\npassive-time-ms = 0\n",
            "[checks]\npassive-time-ms = 60001\n",
            "[checks]\npassive-origins = 1\n",
            "[checks]\npassive-instruction = 5000\n",
            "[checks]\ndisabled = [\"headers.csp\"]\n",
        ] {
            assert!(load(bad).is_err(), "accepted: {bad}");
        }
    }
}
