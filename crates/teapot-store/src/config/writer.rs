//! Section `writer`: the store writer's queue bounds (records and bytes), the
//! group-commit bounds, the checkpoint interval, the WAL restart threshold and
//! the stall limit.
//!
//! ```toml
//! [writer]
//! queue-records = 10000       # records waiting for the writer
//! queue-bytes = 67108864      # their payload bytes (64 MiB)
//! batch-records = 500         # records per transaction at most
//! batch-ms = 50               # a record waits this long at most for its commit
//! checkpoint-ms = 1000        # passive WAL checkpoint interval
//! wal-checkpoint-kib = 16384  # the writer restarts the WAL past this (bn-1rq)
//! stall-secs = 30             # a writer unable to commit this long fails
//! ```
//!
//! `batch-ms` is an upper bound (bn-2ybe): a request someone waits on (a
//! scan's or a script's send, a command that prints the new flow's id) is
//! committed as soon as the writer has applied it, so raising or lowering
//! `batch-ms` no longer changes how fast a scan sends. It still sets how
//! long proxy capture is grouped into one commit.
//!
//! Both queue bounds hold for every record, with two exceptions that keep
//! capture moving: one record larger than `queue-bytes` gets into an empty
//! queue, and so does a flow recorded with its end in one group (a gate
//! cut's flow, at most `queue::MAX_START_GROUP` records) when it holds more
//! records than `queue-records` (bn-23vf). Such a group never passes
//! `queue-bytes`.
//!
//! Every key is optional; [`Writer::resolve`] fills the defaults
//! ([`WriterConfig::default`]) and checks the values.
//!
//! Owner: bn-2m6.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Section `writer` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Writer {
    /// Records the queue holds before senders wait.
    pub queue_records: Option<usize>,
    /// Bytes the queued records may hold before senders wait.
    pub queue_bytes: Option<usize>,
    /// Records per transaction at most.
    pub batch_records: Option<usize>,
    /// The longest a record waits for its commit, in milliseconds.
    pub batch_ms: Option<u64>,
    /// Interval between passive WAL checkpoints, in milliseconds.
    pub checkpoint_ms: Option<u64>,
    /// WAL size, in KiB, past which the writer thread checkpoints and
    /// restarts the WAL between two transactions (bn-1rq).
    pub wal_checkpoint_kib: Option<u64>,
    /// How long the writer may be unable to commit before it fails, seconds.
    pub stall_secs: Option<u64>,
}

impl Section for Writer {
    const NAME: &'static str = "writer";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "writer.queue-records",
            "integer",
            Some("10000"),
            AtStart,
            "Records the writer queue holds before senders wait",
        )
        .min(1),
        KeyInfo::new(
            "writer.queue-bytes",
            "integer",
            Some("67108864"),
            AtStart,
            "Payload bytes the queued records may hold before senders wait",
        )
        .min(1024),
        KeyInfo::new(
            "writer.batch-records",
            "integer",
            Some("500"),
            AtStart,
            "Records per transaction at most",
        )
        .min(1),
        KeyInfo::new(
            "writer.batch-ms",
            "integer",
            Some("50"),
            AtStart,
            "Milliseconds a record waits at most for its commit; a send someone waits on commits at once",
        )
        .min(1),
        KeyInfo::new(
            "writer.checkpoint-ms",
            "integer",
            Some("1000"),
            AtStart,
            "Milliseconds between passive WAL checkpoints",
        )
        .min(10),
        KeyInfo::new(
            "writer.wal-checkpoint-kib",
            "integer",
            Some("16384"),
            AtStart,
            "WAL size in KiB past which the writer restarts the WAL between two transactions",
        )
        .min(64),
        KeyInfo::new(
            "writer.stall-secs",
            "integer",
            Some("30"),
            AtStart,
            "Seconds the writer may be unable to commit before it fails",
        )
        .min(1),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())
    }
}

/// A value in section `writer` that cannot work.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("writer.{key} must be at least {min}")]
pub struct BadWriterConfig {
    /// The key.
    pub key: &'static str,
    /// The least allowed value.
    pub min: u64,
}

/// The writer's settings with defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriterConfig {
    /// Records the queue holds.
    pub queue_records: usize,
    /// Payload bytes the queue holds.
    pub queue_bytes: usize,
    /// Records per transaction at most (plan 5.4: 500).
    pub batch_records: usize,
    /// The longest a record waits for its commit (plan 5.4: 50 ms).
    pub batch_window: Duration,
    /// Interval between passive checkpoints.
    pub checkpoint_interval: Duration,
    /// WAL size in bytes past which the writer thread runs a `RESTART`
    /// checkpoint before its next transaction, so the WAL starts again from
    /// its beginning (bn-1rq; `crate::writer`, "Checkpoints"). Also the
    /// connection's `journal_size_limit` is half of it. Default 16 MiB.
    pub wal_checkpoint_bytes: u64,
    /// How long the writer may fail to begin a transaction (the database
    /// locked by another connection) before it fails with
    /// `WriteError::Stalled`.
    pub stall_limit: Duration,
    /// How long a streamed body stays open before the writer starts keeping
    /// its captured part in the database at each commit, so it can be read
    /// while it arrives and survives a crash (bn-2xer; `crate::writer`, "Live
    /// bodies"). Default 1 s: a body that ends sooner, which is most of them,
    /// is written once, as its blob. Not a `config.toml` key; tests set it.
    pub live_body_after: Duration,
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            queue_records: 10_000,
            queue_bytes: 64 * 1024 * 1024,
            batch_records: 500,
            batch_window: Duration::from_millis(50),
            checkpoint_interval: Duration::from_secs(1),
            wal_checkpoint_bytes: 16 * 1024 * 1024,
            stall_limit: Duration::from_secs(30),
            live_body_after: Duration::from_secs(1),
        }
    }
}

impl Writer {
    /// The settings, with defaults for absent keys.
    ///
    /// # Errors
    ///
    /// [`BadWriterConfig`] for a zero bound or interval.
    pub fn resolve(&self) -> Result<WriterConfig, BadWriterConfig> {
        let d = WriterConfig::default();
        let config = WriterConfig {
            queue_records: self.queue_records.unwrap_or(d.queue_records),
            queue_bytes: self.queue_bytes.unwrap_or(d.queue_bytes),
            batch_records: self.batch_records.unwrap_or(d.batch_records),
            batch_window: self.batch_ms.map_or(d.batch_window, Duration::from_millis),
            checkpoint_interval: self
                .checkpoint_ms
                .map_or(d.checkpoint_interval, Duration::from_millis),
            wal_checkpoint_bytes: self
                .wal_checkpoint_kib
                .map_or(d.wal_checkpoint_bytes, |kib| kib.saturating_mul(1024)),
            stall_limit: self.stall_secs.map_or(d.stall_limit, Duration::from_secs),
            live_body_after: d.live_body_after,
        };
        config.validate()?;
        Ok(config)
    }
}

impl WriterConfig {
    /// Checks every bound is usable.
    ///
    /// # Errors
    ///
    /// [`BadWriterConfig`] naming the first bad key.
    pub fn validate(&self) -> Result<(), BadWriterConfig> {
        let checks: [(&'static str, u128, u64); 7] = [
            ("queue-records", self.queue_records as u128, 1),
            ("queue-bytes", self.queue_bytes as u128, 1024),
            ("batch-records", self.batch_records as u128, 1),
            ("batch-ms", self.batch_window.as_millis(), 1),
            ("checkpoint-ms", self.checkpoint_interval.as_millis(), 10),
            (
                "wal-checkpoint-kib",
                u128::from(self.wal_checkpoint_bytes / 1024),
                64,
            ),
            ("stall-secs", self.stall_limit.as_millis(), 1),
        ];
        for (key, value, min) in checks {
            if value < u128::from(min) {
                return Err(BadWriterConfig { key, min });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};

    static REGISTRY: &[SectionEntry] = &[entry::<Writer>()];

    #[test]
    fn defaults_and_overrides_from_config_toml() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "[writer]\nqueue-records = 7\nbatch-ms = 5\n").expect("write");
        let config = Config::load_with(&path, REGISTRY).expect("load");
        let resolved = config
            .section::<Writer>()
            .expect("section")
            .resolve()
            .expect("valid");
        assert_eq!(resolved.queue_records, 7);
        assert_eq!(resolved.batch_window, Duration::from_millis(5));
        assert_eq!(resolved.batch_records, 500);

        std::fs::write(&path, "[writer]\nqueue-recods = 7\n").expect("write");
        assert!(Config::load_with(&path, REGISTRY).is_err());
    }

    #[test]
    fn zero_is_refused() {
        let bad = Writer {
            batch_records: Some(0),
            ..Writer::default()
        };
        assert_eq!(
            bad.resolve(),
            Err(BadWriterConfig {
                key: "batch-records",
                min: 1
            })
        );
    }
}
