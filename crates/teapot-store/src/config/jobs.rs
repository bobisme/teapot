//! The `[jobs]` config section.
//!
//! Plan 7.2, 9.1: the defaults of every job's budgets,
//! `max-requests` and `max-time`, and `max-refused` (default 1,000): a job
//! ends with `refused-limit` after that many refusals, which cost no unit
//! and no request budget (lead decision, notes/m4-plan-fixes.md).
//!
//! ```toml
//! [jobs]
//! max-requests = 10000     # requests one job may send, unless --max-requests says
//! max-time-secs = 3600     # seconds one job may run, unless --max-time says
//! max-refused = 1000       # refusals that end a job (refused-limit)
//! ```
//!
//! The time key has the `-secs` unit suffix every duration key of
//! `config.toml` has (`proxy.idle-timeout-secs`); the command flag stays
//! `--max-time`. The engine reads the section at start-up.
//!
//! Owner: bn-1woy. Registered in `super::SECTIONS` under its slot. M4,
//! notes/m4-layout.md.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// The default request budget of a job.
pub const DEFAULT_MAX_REQUESTS: u64 = 10_000;
/// The largest request budget.
pub const MAX_MAX_REQUESTS: u64 = 100_000_000;
/// The default time budget of a job, in seconds (one hour).
pub const DEFAULT_MAX_TIME_SECS: u64 = 3_600;
/// The largest time budget, in seconds (seven days).
pub const MAX_MAX_TIME_SECS: u64 = 604_800;
/// The default refusals that end a job.
pub const DEFAULT_MAX_REFUSED: u64 = 1_000;
/// The largest `max-refused`.
pub const MAX_MAX_REFUSED: u64 = 10_000_000;

/// Section `jobs` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Jobs {
    /// Requests one job may send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    /// Seconds one job may run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_time_secs: Option<u64>,
    /// Refusals that end a job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_refused: Option<u64>,
}

/// The `[jobs]` values with defaults applied and ranges checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLimits {
    /// The default request budget.
    pub max_requests: u64,
    /// The default time budget.
    pub max_time: Duration,
    /// Refusals that end a job.
    pub max_refused: u64,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            max_requests: DEFAULT_MAX_REQUESTS,
            max_time: Duration::from_secs(DEFAULT_MAX_TIME_SECS),
            max_refused: DEFAULT_MAX_REFUSED,
        }
    }
}

fn ranged(key: &str, value: Option<u64>, default: u64, max: u64) -> Result<u64, String> {
    let v = value.unwrap_or(default);
    if (1..=max).contains(&v) {
        Ok(v)
    } else {
        Err(format!("jobs.{key} must be between 1 and {max}, not {v}"))
    }
}

impl Jobs {
    /// The limits, defaults applied.
    ///
    /// # Errors
    ///
    /// A value out of range, naming the key and the range.
    pub fn resolve(&self) -> Result<JobLimits, String> {
        Ok(JobLimits {
            max_requests: ranged(
                "max-requests",
                self.max_requests,
                DEFAULT_MAX_REQUESTS,
                MAX_MAX_REQUESTS,
            )?,
            max_time: Duration::from_secs(ranged(
                "max-time-secs",
                self.max_time_secs,
                DEFAULT_MAX_TIME_SECS,
                MAX_MAX_TIME_SECS,
            )?),
            max_refused: ranged(
                "max-refused",
                self.max_refused,
                DEFAULT_MAX_REFUSED,
                MAX_MAX_REFUSED,
            )?,
        })
    }
}

impl Section for Jobs {
    const NAME: &'static str = "jobs";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "jobs.max-requests",
            "integer",
            Some("10000"),
            AtStart,
            "Requests one job (crawl, authz compare, macros run) may send unless --max-requests says; refused requests do not count",
        )
        .range(1, MAX_MAX_REQUESTS),
        KeyInfo::new(
            "jobs.max-time-secs",
            "integer",
            Some("3600"),
            AtStart,
            "Seconds one job may run unless --max-time says; its requests in flight are cut then",
        )
        .range(1, MAX_MAX_TIME_SECS),
        KeyInfo::new(
            "jobs.max-refused",
            "integer",
            Some("1000"),
            AtStart,
            "Refused requests (scope, pass) that end a job with refused-limit; a refusal costs no unit",
        )
        .range(1, MAX_MAX_REFUSED),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Jobs>()];

    fn load(text: &str) -> Result<Config, crate::config::ConfigError> {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, text).expect("write");
        Config::load_with(&path, REGISTRY)
    }

    #[test]
    fn absent_keys_take_the_defaults() {
        let limits = load("")
            .expect("load")
            .section::<Jobs>()
            .expect("section")
            .resolve()
            .expect("resolve");
        assert_eq!(limits, JobLimits::default());
        assert_eq!(limits.max_refused, 1_000);
    }

    #[test]
    fn set_keys_apply_and_out_of_range_ones_are_refused() {
        let limits = load("[jobs]\nmax-requests = 5\nmax-time-secs = 10\nmax-refused = 2\n")
            .expect("load")
            .section::<Jobs>()
            .expect("section")
            .resolve()
            .expect("resolve");
        assert_eq!(limits.max_requests, 5);
        assert_eq!(limits.max_time, Duration::from_secs(10));
        assert_eq!(limits.max_refused, 2);
        let error = load("[jobs]\nmax-refused = 0\n").expect_err("out of range");
        assert!(error.to_string().contains("jobs.max-refused"), "{error}");
        assert!(load("[jobs]\nmax-time = 3\n").is_err(), "unknown key");
    }
}
