//! The `[jobs]` config section.
//!
//! Plan 7.2, 9.1, 9.2: the defaults of every job's budgets,
//! `max-requests` and `max-time`, and `max-refused` (default 1,000): a job
//! ends with `refused-limit` after that many refusals, which cost no unit
//! and no request budget (lead decision, notes/m4-plan-fixes.md). The
//! per-host limits every job shares (bn-32mb, `teapot_engine::jobs::lanes`):
//! `rate` requests a second and `concurrency` requests at once to one host,
//! and `max-concurrency` requests at once in all.
//!
//! ```toml
//! [jobs]
//! max-requests = 10000     # requests one job may send, unless --max-requests says
//! max-time-secs = 3600     # seconds one job may run, unless --max-time says
//! max-refused = 1000       # refusals that end a job (refused-limit)
//! max-connect-failures = 10 # connect failures in a row that stop work on a host
//! rate = 10                # requests a second to one host, all jobs together
//! concurrency = 4          # requests at once to one host, all jobs together
//! max-concurrency = 32     # requests at once, all hosts and jobs together
//! ```
//!
//! `rate` is a ceiling, not a speed (bn-2ybe). A scan overlaps its
//! endpoints, up to `concurrency` at once (bn-1b46); within one endpoint it
//! sends one request at a time. Each send returns once its flow is
//! committed, so one endpoint goes at most one request per round trip: about
//! 800 a second on loopback with the default `[writer] batch-ms` (its commit
//! is prompt for a request someone waits on; batch-ms is only the upper
//! bound). Below that, `rate` decides; the default 10 is a polite pace for a
//! real host, so lift it for a lab or a test.
//!
//! The time key has the `-secs` unit suffix every duration key of
//! `config.toml` has (`proxy.idle-timeout-secs`); the command flag stays
//! `--max-time`. The engine reads the section at start-up.
//!
//! Owner: bn-1woy; the three limiter keys bn-32mb. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.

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
/// The default connect failures in a row that stop a job's work on a host.
pub const DEFAULT_MAX_CONNECT_FAILURES: u64 = 10;
/// The largest `max-connect-failures`.
pub const MAX_MAX_CONNECT_FAILURES: u64 = 10_000;
/// The default requests a second to one host.
pub const DEFAULT_RATE: u64 = 10;
/// The largest `rate`.
pub const MAX_RATE: u64 = 1_000;
/// The default requests at once to one host.
pub const DEFAULT_CONCURRENCY: u64 = 4;
/// The largest `concurrency`.
pub const MAX_CONCURRENCY: u64 = 256;
/// The default requests at once in all.
pub const DEFAULT_MAX_CONCURRENCY: u64 = 32;
/// The largest `max-concurrency`.
pub const MAX_MAX_CONCURRENCY: u64 = 4_096;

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
    /// Connect failures in a row that stop a job's work on a host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connect_failures: Option<u64>,
    /// Requests a second to one host, all jobs together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate: Option<u64>,
    /// Requests at once to one host, all jobs together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<u64>,
    /// Requests at once, all hosts together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u64>,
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
    /// Connect failures in a row that stop a job's work on a host.
    pub max_connect_failures: u64,
    /// Requests a second to one host.
    pub rate: u32,
    /// Requests at once to one host.
    pub concurrency: u32,
    /// Requests at once in all.
    pub max_concurrency: u32,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            max_requests: DEFAULT_MAX_REQUESTS,
            max_time: Duration::from_secs(DEFAULT_MAX_TIME_SECS),
            max_refused: DEFAULT_MAX_REFUSED,
            max_connect_failures: DEFAULT_MAX_CONNECT_FAILURES,
            rate: small(DEFAULT_RATE),
            concurrency: small(DEFAULT_CONCURRENCY),
            max_concurrency: small(DEFAULT_MAX_CONCURRENCY),
        }
    }
}

/// A checked value that fits (every limiter maximum is far below `u32::MAX`).
fn small(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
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
            max_connect_failures: ranged(
                "max-connect-failures",
                self.max_connect_failures,
                DEFAULT_MAX_CONNECT_FAILURES,
                MAX_MAX_CONNECT_FAILURES,
            )?,
            rate: small(ranged("rate", self.rate, DEFAULT_RATE, MAX_RATE)?),
            concurrency: small(ranged(
                "concurrency",
                self.concurrency,
                DEFAULT_CONCURRENCY,
                MAX_CONCURRENCY,
            )?),
            max_concurrency: small(ranged(
                "max-concurrency",
                self.max_concurrency,
                DEFAULT_MAX_CONCURRENCY,
                MAX_MAX_CONCURRENCY,
            )?),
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
        KeyInfo::new(
            "jobs.max-connect-failures",
            "integer",
            Some("10"),
            AtStart,
            "Connect failures in a row (nothing listens, the host is unreachable) after which a job stops work on that host; a scan then ends incomplete (target-unreachable) and counts the endpoints it did not test",
        )
        .range(1, MAX_MAX_CONNECT_FAILURES),
        KeyInfo::new(
            "jobs.rate",
            "integer",
            Some("10"),
            AtStart,
            "Requests a second to one host, every job together; a job may ask for less, never more. A ceiling: one endpoint of a scan sends one request at a time, so it also stops at one request per round trip",
        )
        .range(1, MAX_RATE),
        KeyInfo::new(
            "jobs.concurrency",
            "integer",
            Some("4"),
            AtStart,
            "Requests at once to one host, every job together; a job may ask for less, never more",
        )
        .range(1, MAX_CONCURRENCY),
        KeyInfo::new(
            "jobs.max-concurrency",
            "integer",
            Some("32"),
            AtStart,
            "Requests at once from every job to every host together",
        )
        .range(1, MAX_MAX_CONCURRENCY),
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
        assert_eq!(
            (limits.rate, limits.concurrency, limits.max_concurrency),
            (10, 4, 32)
        );
    }

    #[test]
    fn set_keys_apply_and_out_of_range_ones_are_refused() {
        let limits = load(
            "[jobs]\nmax-requests = 5\nmax-time-secs = 10\nmax-refused = 2\nrate = 3\nconcurrency = 2\nmax-concurrency = 8\n",
        )
        .expect("load")
        .section::<Jobs>()
        .expect("section")
        .resolve()
        .expect("resolve");
        assert_eq!(limits.max_requests, 5);
        assert_eq!(limits.max_time, Duration::from_secs(10));
        assert_eq!(limits.max_refused, 2);
        assert_eq!(
            (limits.rate, limits.concurrency, limits.max_concurrency),
            (3, 2, 8)
        );
        let error = load("[jobs]\nmax-refused = 0\n").expect_err("out of range");
        assert!(error.to_string().contains("jobs.max-refused"), "{error}");
        for bad in [
            "rate = 0",
            "rate = 1001",
            "concurrency = 0",
            "max-concurrency = 5000",
        ] {
            let error = load(&format!("[jobs]\n{bad}\n")).expect_err(bad);
            let key = bad.split(' ').next().unwrap_or_default();
            assert!(
                error.to_string().contains(&format!("jobs.{key}")),
                "{error}"
            );
        }
        assert!(load("[jobs]\nmax-time = 3\n").is_err(), "unknown key");
    }
}
