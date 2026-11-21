//! Section `log`: the engine's log level and the size of its log files.
//!
//! ```toml
//! [log]
//! level = "debug"        # error | warn | info (default) | debug | trace
//! max-file-kib = 10240   # one log file at most (default 10 MiB)
//! keep-files = 3         # rotated files kept besides the current one
//! ```
//!
//! The log file itself lives in the user's state directory, never in the
//! project (bn-1du, `teapot-engine` `obs::log`). A `--log-level` flag on
//! `teapot proxy start` overrides `level`.
//!
//! Owner: bn-1du.

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// A log level, least to most verbose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    /// Failures only.
    Error,
    /// Failures and things that need attention.
    Warn,
    /// Start-up, shutdown, state changes (the default).
    #[default]
    Info,
    /// Per-connection events; host names appear from this level.
    Debug,
    /// Per-request events; request paths (never queries) appear here.
    Trace,
}

impl LogLevel {
    /// The level's name as written in `config.toml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl std::str::FromStr for LogLevel {
    type Err = BadLogConfig;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(BadLogConfig::Level),
        }
    }
}

/// Section `log` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Log {
    /// The level.
    pub level: Option<LogLevel>,
    /// The largest one log file grows before it is rotated, in KiB.
    pub max_file_kib: Option<u64>,
    /// Rotated files kept besides the current one.
    pub keep_files: Option<u32>,
}

impl Section for Log {
    const NAME: &'static str = "log";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "log.level",
            "enum:error|warn|info|debug|trace",
            Some("\"info\""),
            AtStart,
            "The engine log level; `proxy start --log-level` overrides it for one run",
        ),
        KeyInfo::new(
            "log.max-file-kib",
            "integer",
            Some("10240"),
            AtStart,
            "KiB one log file grows to before it is rotated",
        )
        .range(KIB_BOUNDS.0, KIB_BOUNDS.1),
        KeyInfo::new(
            "log.keep-files",
            "integer",
            Some("3"),
            AtStart,
            "Rotated log files kept besides the current one",
        )
        .range(KEEP_BOUNDS.0, KEEP_BOUNDS.1),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

/// A value in section `log` that cannot work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadLogConfig {
    /// `level` is not a level.
    #[error("log.level must be one of error, warn, info, debug, trace")]
    Level,
    /// A number is out of range.
    #[error("log.{key} must be between {min} and {max}")]
    Range {
        /// The key.
        key: &'static str,
        /// The least allowed value.
        min: u64,
        /// The largest allowed value.
        max: u64,
    },
}

/// The log settings with defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogConfig {
    /// The level.
    pub level: LogLevel,
    /// One file at most, in bytes.
    pub max_file_bytes: u64,
    /// Rotated files kept. The most the log takes on disk is
    /// `max_file_bytes * (keep_files + 1)`.
    pub keep_files: u32,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            max_file_bytes: 10 * 1024 * 1024,
            keep_files: 3,
        }
    }
}

const KIB_BOUNDS: (u64, u64) = (16, 1024 * 1024);
const KEEP_BOUNDS: (u64, u64) = (1, 20);

impl Log {
    /// The settings, with defaults for absent keys.
    ///
    /// # Errors
    ///
    /// [`BadLogConfig::Range`] for a size or count out of range.
    pub fn resolve(&self) -> Result<LogConfig, BadLogConfig> {
        let d = LogConfig::default();
        let check = |key, value: u64, (min, max): (u64, u64)| {
            if (min..=max).contains(&value) {
                Ok(value)
            } else {
                Err(BadLogConfig::Range { key, min, max })
            }
        };
        let kib = check(
            "max-file-kib",
            self.max_file_kib.unwrap_or(d.max_file_bytes / 1024),
            KIB_BOUNDS,
        )?;
        let keep = check(
            "keep-files",
            u64::from(self.keep_files.unwrap_or(d.keep_files)),
            KEEP_BOUNDS,
        )?;
        Ok(LogConfig {
            level: self.level.unwrap_or(d.level),
            max_file_bytes: kib * 1024,
            keep_files: u32::try_from(keep).unwrap_or(d.keep_files),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Log>()];

    #[test]
    fn defaults_overrides_and_refusals() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "[log]\nlevel = \"debug\"\nmax-file-kib = 64\n").expect("write");
        let config = Config::load_with(&path, REGISTRY).expect("load");
        let resolved = config
            .section::<Log>()
            .expect("section")
            .resolve()
            .expect("ok");
        assert_eq!(resolved.level, LogLevel::Debug);
        assert_eq!(resolved.max_file_bytes, 64 * 1024);
        assert_eq!(resolved.keep_files, 3);
        assert_eq!(Log::default().resolve(), Ok(LogConfig::default()));

        std::fs::write(&path, "[log]\nlevel = \"loud\"\n").expect("write");
        assert!(Config::load_with(&path, REGISTRY).is_err());
        std::fs::write(&path, "[log]\nlevl = \"info\"\n").expect("write");
        assert!(Config::load_with(&path, REGISTRY).is_err());

        let tiny = Log {
            max_file_kib: Some(1),
            ..Log::default()
        };
        assert!(matches!(
            tiny.resolve(),
            Err(BadLogConfig::Range {
                key: "max-file-kib",
                ..
            })
        ));
        assert_eq!("WARN".parse::<LogLevel>(), Ok(LogLevel::Warn));
        assert_eq!("x".parse::<LogLevel>(), Err(BadLogConfig::Level));
    }
}
