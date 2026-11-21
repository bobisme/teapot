//! Section `budget`: the per-project disk budget (plan 6.6) and blob garbage
//! collection.
//!
//! ```toml
//! [budget]
//! max-store-mib = 20480    # the project store at most: database, WAL, index, temporary files, blobs
//! min-free-mib = 1024      # stop capturing before the store's filesystem has less free than this
//! warn-percent = 90        # warn at this share of max-store-mib, or at twice min-free-mib free
//! check-ms = 5000          # how often disk use and free space are measured
//! gc-rows = 512            # unreferenced blobs removed by one collection at most
//! gc-interval-secs = 600   # collect at least this often while capturing
//! ```
//!
//! Every key is optional; [`Budget::resolve`] fills the defaults
//! ([`BudgetConfig::default`]) and refuses values that cannot work: zero, a
//! minimum free space too small to stop before SQLite meets a full disk, a
//! warning threshold that would never warn or always warn, an interval too
//! short to be anything but load, or a size that overflows in bytes.
//!
//! Owner: bn-ndu.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

const MIB: u64 = 1024 * 1024;

/// Section `budget` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Budget {
    /// The most the project store may use, in MiB.
    pub max_store_mib: Option<u64>,
    /// The least free space to leave on the store's filesystem, in MiB.
    pub min_free_mib: Option<u64>,
    /// Warn when the store reaches this percentage of its maximum.
    pub warn_percent: Option<u8>,
    /// Interval between measurements, in milliseconds.
    pub check_ms: Option<u64>,
    /// Unreferenced blobs removed by one collection at most.
    pub gc_rows: Option<u32>,
    /// Longest interval between collections while capturing, in seconds.
    pub gc_interval_secs: Option<u64>,
}

impl Section for Budget {
    const NAME: &'static str = "budget";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "budget.max-store-mib",
            "integer",
            Some("20480"),
            AtStart,
            "MiB the project store may use at most: database, WAL, index, temporary files and blobs",
        )
        .range(MIB_MIN, MIB_MAX),
        KeyInfo::new(
            "budget.min-free-mib",
            "integer",
            Some("1024"),
            AtStart,
            "MiB to leave free on the store's filesystem; capture stops before it has less",
        )
        .range(MIB_MIN, MIB_MAX),
        KeyInfo::new(
            "budget.warn-percent",
            "integer",
            Some("90"),
            AtStart,
            "Warn at this percentage of max-store-mib, or at twice min-free-mib free",
        )
        .range(50, 99),
        KeyInfo::new(
            "budget.check-ms",
            "integer",
            Some("5000"),
            AtStart,
            "Milliseconds between measurements of disk use and free space",
        )
        .range(100, 600_000),
        KeyInfo::new(
            "budget.gc-rows",
            "integer",
            Some("512"),
            AtStart,
            "Unreferenced blobs one collection removes at most",
        )
        .range(1, 100_000),
        KeyInfo::new(
            "budget.gc-interval-secs",
            "integer",
            Some("600"),
            AtStart,
            "Seconds between blob collections at most, while capturing",
        )
        .range(1, 7 * 86_400),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

/// A value in section `budget` that cannot work.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("budget.{key} must be between {min} and {max}")]
pub struct BadBudgetConfig {
    /// The key.
    pub key: &'static str,
    /// The least allowed value, in the key's unit.
    pub min: u64,
    /// The largest allowed value, in the key's unit.
    pub max: u64,
}

/// The budget's settings with defaults applied, in bytes and durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    /// The most the store may use, bytes.
    pub max_store: u64,
    /// The least free space to leave on its filesystem, bytes.
    pub min_free: u64,
    /// Warn at this percentage of `max_store` (50 to 99).
    pub warn_percent: u8,
    /// Interval between measurements.
    pub check_interval: Duration,
    /// Rows one collection deletes at most. This bounds how long a
    /// collection holds the writer thread between two batches.
    pub gc_rows: u32,
    /// Longest interval between collections while capturing.
    pub gc_interval: Duration,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_store: 20 * 1024 * MIB,
            min_free: 1024 * MIB,
            warn_percent: 90,
            check_interval: Duration::from_secs(5),
            gc_rows: 512,
            gc_interval: Duration::from_secs(600),
        }
    }
}

/// Bounds of each key, in the key's unit: (key, min, max).
const MIB_MIN: u64 = 16;
const MIB_MAX: u64 = 1 << 40;
const BOUNDS: [(&str, u64, u64); 6] = [
    ("max-store-mib", MIB_MIN, MIB_MAX),
    ("min-free-mib", MIB_MIN, MIB_MAX),
    ("warn-percent", 50, 99),
    ("check-ms", 100, 600_000),
    ("gc-rows", 1, 100_000),
    ("gc-interval-secs", 1, 7 * 86_400),
];

impl Budget {
    /// The settings, with defaults for absent keys.
    ///
    /// # Errors
    ///
    /// [`BadBudgetConfig`] naming the first value out of its bounds.
    pub fn resolve(&self) -> Result<BudgetConfig, BadBudgetConfig> {
        let d = BudgetConfig::default();
        let values = [
            self.max_store_mib.unwrap_or(d.max_store / MIB),
            self.min_free_mib.unwrap_or(d.min_free / MIB),
            self.warn_percent
                .map_or_else(|| u64::from(d.warn_percent), u64::from),
            self.check_ms.unwrap_or_else(|| millis(d.check_interval)),
            self.gc_rows.map_or_else(|| u64::from(d.gc_rows), u64::from),
            self.gc_interval_secs.unwrap_or(d.gc_interval.as_secs()),
        ];
        for ((key, min, max), value) in BOUNDS.into_iter().zip(values) {
            if !(min..=max).contains(&value) {
                return Err(BadBudgetConfig { key, min, max });
            }
        }
        let [max_store, min_free, warn, check, gc_rows, gc_interval] = values;
        let config = BudgetConfig {
            max_store: max_store * MIB,
            min_free: min_free * MIB,
            warn_percent: u8::try_from(warn).unwrap_or(d.warn_percent),
            check_interval: Duration::from_millis(check),
            gc_rows: u32::try_from(gc_rows).unwrap_or(d.gc_rows),
            gc_interval: Duration::from_secs(gc_interval),
        };
        config.validate()?;
        Ok(config)
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl BudgetConfig {
    /// Checks every value is inside the bounds `config.toml` allows.
    ///
    /// # Errors
    ///
    /// [`BadBudgetConfig`] naming the first bad key.
    pub fn validate(&self) -> Result<(), BadBudgetConfig> {
        let values = [
            self.max_store / MIB,
            self.min_free / MIB,
            u64::from(self.warn_percent),
            millis(self.check_interval),
            u64::from(self.gc_rows),
            self.gc_interval.as_secs(),
        ];
        for ((key, min, max), value) in BOUNDS.into_iter().zip(values) {
            if !(min..=max).contains(&value) {
                return Err(BadBudgetConfig { key, min, max });
            }
        }
        Ok(())
    }

    /// The store size at which a warning starts.
    #[must_use]
    pub const fn warn_store(&self) -> u64 {
        self.max_store / 100 * self.warn_percent as u64
    }

    /// The free space under which a warning starts: twice the minimum.
    #[must_use]
    pub const fn warn_free(&self) -> u64 {
        self.min_free.saturating_mul(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SECTIONS, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Budget>()];

    #[test]
    fn defaults_and_overrides_from_config_toml() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(
            &path,
            "[budget]\nmax-store-mib = 512\nmin-free-mib = 64\ngc-rows = 32\n",
        )
        .expect("write");
        let config = Config::load_with(&path, REGISTRY).expect("load");
        let resolved = config
            .section::<Budget>()
            .expect("section")
            .resolve()
            .expect("valid");
        assert_eq!(resolved.max_store, 512 * MIB);
        assert_eq!(resolved.min_free, 64 * MIB);
        assert_eq!(resolved.gc_rows, 32);
        assert_eq!(resolved.warn_percent, 90);
        assert_eq!(resolved.check_interval, Duration::from_secs(5));
        assert_eq!(resolved.warn_store(), 512 * MIB / 100 * 90);
        assert_eq!(resolved.warn_free(), 128 * MIB);
        assert_eq!(
            Budget::default().resolve().expect("defaults"),
            BudgetConfig::default()
        );

        std::fs::write(&path, "[budget]\nmax-store-gb = 7\n").expect("write");
        assert!(Config::load_with(&path, REGISTRY).is_err());
    }

    #[test]
    fn registered_in_the_real_registry() {
        let config = Config::parse_with(
            std::path::Path::new("config.toml"),
            "[budget]\nmin-free-mib = 128\n",
            SECTIONS,
        )
        .expect("budget is a known section");
        assert_eq!(
            config
                .section::<Budget>()
                .expect("section")
                .resolve()
                .expect("valid")
                .min_free,
            128 * MIB
        );
    }

    #[test]
    fn zero_and_nonsense_are_refused() {
        let cases = [
            (
                Budget {
                    max_store_mib: Some(0),
                    ..Budget::default()
                },
                "max-store-mib",
            ),
            (
                Budget {
                    min_free_mib: Some(0),
                    ..Budget::default()
                },
                "min-free-mib",
            ),
            (
                Budget {
                    max_store_mib: Some(u64::MAX),
                    ..Budget::default()
                },
                "max-store-mib",
            ),
            (
                Budget {
                    warn_percent: Some(100),
                    ..Budget::default()
                },
                "warn-percent",
            ),
            (
                Budget {
                    warn_percent: Some(0),
                    ..Budget::default()
                },
                "warn-percent",
            ),
            (
                Budget {
                    check_ms: Some(0),
                    ..Budget::default()
                },
                "check-ms",
            ),
            (
                Budget {
                    gc_rows: Some(0),
                    ..Budget::default()
                },
                "gc-rows",
            ),
            (
                Budget {
                    gc_interval_secs: Some(0),
                    ..Budget::default()
                },
                "gc-interval-secs",
            ),
        ];
        for (bad, key) in cases {
            let err = bad.resolve().expect_err(key);
            assert_eq!(err.key, key);
            assert!(
                err.to_string()
                    .starts_with(&format!("budget.{key} must be"))
            );
        }
        let direct = BudgetConfig {
            max_store: 0,
            ..BudgetConfig::default()
        };
        assert_eq!(direct.validate().expect_err("zero").key, "max-store-mib");
    }
}
