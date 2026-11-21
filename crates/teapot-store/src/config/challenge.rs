//! The `[challenge]` config section.
//!
//! Plan 9.4: `host-limit` (consecutive blocked responses
//! after which a job stops work on a host, default 3; bn-175c) and
//! `signatures` (extra or replacing signatures as data, the shape of
//! `teapot_core::challenge::Signature`; bn-1jao).
//!
//! ```toml
//! [challenge]
//! # A job stops work on a host after this many blocked responses in a row
//! # (a challenge or an egress-blocked connect).
//! host-limit = 3
//! # The longest a response that may be a challenge is held back while its
//! # first body bytes arrive, in milliseconds.
//! prefix-wait-ms = 200
//! ```
//!
//! `prefix-wait-ms` bounds the prefix phase of the classify stage
//! (`teapot_engine::challenge`): only a response whose status a loaded
//! signature could match, and that status and headers alone do not decide,
//! is held, and never longer than this, nor past the first 16 KiB of its
//! body.
//!
//! Owner: bn-175c; bn-1jao adds `signatures`. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Section `challenge` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Challenge {
    /// Consecutive blocked responses from one host after which a job stops
    /// work on that host.
    pub host_limit: Option<u64>,
    /// The longest a possible challenge is held for its body prefix, in
    /// milliseconds.
    pub prefix_wait_ms: Option<u64>,
    // bn-1jao: `signatures` (a list of `teapot_core::challenge::Signature`).
}

impl Section for Challenge {
    const NAME: &'static str = "challenge";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "challenge.host-limit",
            "integer",
            Some("3"),
            AtStart,
            "Blocked responses in a row (a challenge or an egress-blocked connect) after which a job stops work on that host",
        )
        .range(HOST_LIMIT.0, HOST_LIMIT.1),
        KeyInfo::new(
            "challenge.prefix-wait-ms",
            "integer",
            Some("200"),
            AtStart,
            "Milliseconds a response that may be a challenge is held while the first 16 KiB of its body arrive",
        )
        .range(PREFIX_WAIT_MS.0, PREFIX_WAIT_MS.1),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

/// A value in section `challenge` out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("challenge.{key} must be between {min} and {max}")]
pub struct BadChallengeConfig {
    /// The key.
    pub key: &'static str,
    /// The least allowed value.
    pub min: u64,
    /// The largest allowed value.
    pub max: u64,
}

/// The settings with defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeConfig {
    /// Consecutive blocked responses that stop a job's work on a host.
    pub host_limit: u32,
    /// The longest a possible challenge is held for its body prefix.
    pub prefix_wait: Duration,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            host_limit: 3,
            prefix_wait: Duration::from_millis(200),
        }
    }
}

const HOST_LIMIT: (u64, u64) = (1, 1_000);
const PREFIX_WAIT_MS: (u64, u64) = (1, 5_000);

impl Challenge {
    /// The settings, with defaults for absent keys.
    ///
    /// # Errors
    ///
    /// [`BadChallengeConfig`] for a value out of its range.
    pub fn resolve(&self) -> Result<ChallengeConfig, BadChallengeConfig> {
        let check = |key, value: Option<u64>, default: u64, (min, max): (u64, u64)| {
            let value = value.unwrap_or(default);
            if (min..=max).contains(&value) {
                Ok(value)
            } else {
                Err(BadChallengeConfig { key, min, max })
            }
        };
        let host_limit = check("host-limit", self.host_limit, 3, HOST_LIMIT)?;
        let wait = check("prefix-wait-ms", self.prefix_wait_ms, 200, PREFIX_WAIT_MS)?;
        Ok(ChallengeConfig {
            host_limit: u32::try_from(host_limit).unwrap_or(u32::MAX),
            prefix_wait: Duration::from_millis(wait),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_keys_take_the_defaults_and_ranges_hold() {
        assert_eq!(
            Challenge::default().resolve(),
            Ok(ChallengeConfig::default())
        );
        let set = Challenge {
            host_limit: Some(5),
            prefix_wait_ms: Some(50),
        };
        assert_eq!(
            set.resolve(),
            Ok(ChallengeConfig {
                host_limit: 5,
                prefix_wait: Duration::from_millis(50),
            })
        );
        for bad in [
            Challenge {
                host_limit: Some(0),
                ..Challenge::default()
            },
            Challenge {
                prefix_wait_ms: Some(0),
                ..Challenge::default()
            },
            Challenge {
                prefix_wait_ms: Some(60_000),
                ..Challenge::default()
            },
        ] {
            assert!(bad.resolve().is_err(), "{bad:?}");
        }
        let parsed: Challenge =
            toml::from_str("host-limit = 4\nprefix-wait-ms = 100\n").expect("parse");
        assert_eq!(parsed.host_limit, Some(4));
        assert!(toml::from_str::<Challenge>("host-limt = 4\n").is_err());
    }
}
