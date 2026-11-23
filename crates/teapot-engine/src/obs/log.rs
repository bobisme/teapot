//! tracing set-up: structured logs to a size-capped file, and to stderr.
//!
//! The file is under the user's state directory; standard error is for
//! `teapot proxy start` in the foreground. Nothing else writes to the terminal (the TUI's one-writer rule:
//! the TUI passes `stderr: false`).
//!
//! - **Where.** `<state>/logs/<project-id>.log` ([`log_path`]):
//!   `$XDG_STATE_HOME/teapot/logs/`, else `~/.local/state/teapot/logs/`.
//!   Logs are output meant for other people (plan 13), so they live outside
//!   the project, which may be committed or handed over. One file per
//!   project: only the engine holding the project's lock writes it.
//! - **What.** One JSON object per line in the file (`timestamp`, `level`,
//!   `target`, the event's fields flattened); compact text on standard error.
//!   Timestamps come from the engine's [`SharedClock`], never the wall clock.
//!   What a line may carry, and how hostile bytes are escaped, is in
//!   [`super::mask`]; both writers sanitize every finished line again.
//! - **Levels.** `[log] level` in `config.toml` (`info` by default), unless
//!   [`LogOptions::level`] (the `--log-level` flag) overrides it. teapot's own
//!   crates log at that level; every other crate (asupersync, rustls) at
//!   `warn` at most, so a dependency's `debug` output cannot leak peer data.
//! - **Size.** `[log] max-file-kib` and `keep-files`; see
//!   [`super::log_file`].
//!
//! asupersync's `tracing-integration` feature is not enabled: its only event
//! that matters to teapot (`runtime_builder_platform_reactor_unavailable`)
//! reports the timer-fallback reactor, which `runtime::build` already refuses
//! with a typed error, and the feature would add per-poll trace points.
//!
//! [`install`] sets the process-wide subscriber, once per process; the engine
//! calls it at start-up when [`crate::engine::EngineOptions::log`] is set.
//! [`build`] makes the same subscriber without installing it, for tests.
//!
//! Owner: bn-1du.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use teapot_core::dirs::{self, DirsError, Env};
use teapot_store::config::log::{LogConfig, LogLevel};
use time::format_description::well_known::Rfc3339;
use tracing::Subscriber;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::layer::SubscriberExt as _;

use super::log_file::{FileSink, LogFile, LogFileConfig, LogFileError, LogFileStats, StderrSink};
use crate::clock::SharedClock;

/// How the engine logs, from the caller (`teapot proxy start` flags).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogOptions {
    /// Overrides `[log] level` (`--log-level`).
    pub level: Option<LogLevel>,
    /// Also write to standard error. True only for `proxy start` in the
    /// foreground; never with the TUI.
    pub stderr: bool,
}

/// A subscriber boxed so a caller can wrap it before it is installed.
pub type BoxedSubscriber = Box<dyn Subscriber + Send + Sync + 'static>;

/// How a caller takes over installing the engine's subscriber.
///
/// The TUI wraps it so each line also reaches the in-app log. The engine
/// builds the same file subscriber either way, so its log path and status do
/// not differ.
#[derive(Clone)]
pub struct Installer(Arc<dyn Fn(BoxedSubscriber) -> Result<(), LogError> + Send + Sync>);

impl Installer {
    /// An installer that calls `f` with the engine's subscriber.
    pub fn new(
        f: impl Fn(BoxedSubscriber) -> Result<(), LogError> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(f))
    }
}

impl std::fmt::Debug for Installer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Installer(..)")
    }
}

/// Logging could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// No state directory.
    #[error(transparent)]
    Dirs(#[from] DirsError),
    /// The file could not be opened.
    #[error(transparent)]
    File(#[from] LogFileError),
    /// A process-wide subscriber is already installed (a second engine in
    /// one process, or a test harness).
    #[error("logging is already set up in this process")]
    AlreadyInstalled,
}

/// The log file of project `project_id`: `<state>/logs/<project_id>.log`.
///
/// # Errors
///
/// [`DirsError`] when there is no state directory.
pub fn log_path(env: &Env, project_id: &str) -> Result<PathBuf, DirsError> {
    Ok(dirs::state_dir(env)?
        .join("logs")
        .join(format!("{project_id}.log")))
}

/// The tracing level of a configured level.
#[must_use]
pub const fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

/// The filter: teapot's crates at `level`, everything else at `warn` at
/// most.
#[must_use]
pub fn targets(level: LogLevel) -> Targets {
    let ours = level_filter(level);
    // `Targets` matches by prefix: `teapot` covers `teapot_engine`,
    // `teapot_store`, `teapot_api`, `teapot_core` and the binary.
    Targets::new()
        .with_target("teapot", ours)
        .with_default(ours.min(LevelFilter::WARN))
}

/// Log timestamps from the engine's clock (RFC 3339, UTC).
#[derive(Debug, Clone)]
pub struct ClockTimer(pub SharedClock);

impl FormatTime for ClockTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
        let now = self.0.now_utc();
        match now.format(&Rfc3339) {
            Ok(text) => w.write_str(&text),
            Err(_) => write!(w, "{}", now.unix_timestamp()),
        }
    }
}

/// What `proxy status` shows about logging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogStatus {
    /// The level in force.
    pub level: &'static str,
    /// Whether lines also go to standard error.
    pub stderr: bool,
    /// The file.
    pub file: LogFileStats,
}

/// A handle on the installed logging.
#[derive(Debug, Clone)]
pub struct LogHandle {
    file: Arc<LogFile>,
    level: LogLevel,
    stderr: bool,
}

impl LogHandle {
    /// Status numbers.
    #[must_use]
    pub fn status(&self) -> LogStatus {
        LogStatus {
            level: self.level.as_str(),
            stderr: self.stderr,
            file: self.file.stats(),
        }
    }

    /// The log file's settings.
    #[must_use]
    pub fn file(&self) -> &LogFileConfig {
        self.file.config()
    }
}

/// Builds the subscriber for a log at `path` without installing it.
///
/// # Errors
///
/// [`LogError::File`] when the file cannot be opened.
pub fn build(
    path: PathBuf,
    config: &LogConfig,
    options: LogOptions,
    clock: &SharedClock,
) -> Result<(impl Subscriber + Send + Sync + 'static, LogHandle), LogError> {
    let level = options.level.unwrap_or(config.level);
    let file = LogFile::open(LogFileConfig {
        path,
        max_bytes: config.max_file_bytes,
        keep: config.keep_files,
    })?;
    let file_layer = tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_ansi(false)
        .with_timer(ClockTimer(clock.clone()))
        .with_writer(FileSink(Arc::clone(&file)));
    let stderr_layer = options.stderr.then(|| {
        tracing_subscriber::fmt::layer()
            .compact()
            .with_ansi(false)
            .with_ansi_sanitization(true)
            .with_timer(ClockTimer(clock.clone()))
            .with_writer(StderrSink)
    });
    let subscriber = tracing_subscriber::registry()
        .with(targets(level))
        .with(file_layer)
        .with(stderr_layer);
    Ok((
        subscriber,
        LogHandle {
            file,
            level,
            stderr: options.stderr,
        },
    ))
}

/// Builds the subscriber for project `project_id` ([`log_path`]) and installs
/// it for the whole process.
///
/// # Errors
///
/// [`LogError`]: no state directory, the file cannot be opened, or a
/// subscriber is already installed.
pub fn install(
    env: &Env,
    project_id: &str,
    config: &LogConfig,
    options: LogOptions,
    clock: &SharedClock,
) -> Result<LogHandle, LogError> {
    install_with(env, project_id, config, options, clock, None)
}

/// [`install`], handing the subscriber to `installer` when there is one
/// instead of making it the process-wide default.
///
/// # Errors
///
/// As [`install`], and whatever `installer` returns.
pub fn install_with(
    env: &Env,
    project_id: &str,
    config: &LogConfig,
    options: LogOptions,
    clock: &SharedClock,
    installer: Option<&Installer>,
) -> Result<LogHandle, LogError> {
    let (subscriber, handle) = build(log_path(env, project_id)?, config, options, clock)?;
    match installer {
        Some(Installer(f)) => f(Box::new(subscriber))?,
        None => tracing::subscriber::set_global_default(subscriber)
            .map_err(|_| LogError::AlreadyInstalled)?,
    }
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use std::time::Duration;
    use time::OffsetDateTime;

    #[derive(Debug)]
    struct Fixed;

    impl Clock for Fixed {
        fn now_utc(&self) -> OffsetDateTime {
            time::macros::datetime!(2026-11-19 12:00:00 UTC)
        }
        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
    }

    #[test]
    fn invalid_replace_pattern_stays_out_of_the_trace_log() {
        use crate::approval::ApprovalStore;
        use crate::rules::{LoadContext, Rules};
        use teapot_store::config::Config;

        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        let name = "invalid-replace";
        let marker = "TEST-SECRET-INVALID-REPLACE";
        std::fs::write(
            &config_path,
            format!(
                r#"
[[rules]]
name = "{name}"
kind = "replace"
pattern = "({marker}"
regex = true
"#
            ),
        )
        .expect("write config");
        let rules = Config::read_rules_for_inspection(&config_path).expect("stored rules");
        let path = dir.path().join("logs/p.log");
        let clock: SharedClock = Arc::new(Fixed);
        let config = LogConfig {
            level: LogLevel::Trace,
            ..LogConfig::default()
        };
        let (subscriber, _) =
            build(path.clone(), &config, LogOptions::default(), &clock).expect("build");
        let approvals = ApprovalStore::new(dir.path().to_path_buf());
        let ctx = LoadContext {
            project_id: "p",
            project_root: dir.path(),
            approvals: &approvals,
        };

        tracing::subscriber::with_default(subscriber, || {
            assert!(Rules::load(&rules, &ctx).current().is_empty());
        });
        let log = std::fs::read_to_string(path).expect("trace log");
        assert!(
            log.contains(name) && log.contains("invalid regex syntax"),
            "{log}"
        );
        assert!(!log.contains(marker), "{log}");
    }

    #[test]
    fn lines_are_json_with_the_engines_time_and_levels_apply() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("logs/p.log");
        let clock: SharedClock = Arc::new(Fixed);
        let config = LogConfig {
            level: LogLevel::Info,
            ..LogConfig::default()
        };
        let (subscriber, handle) =
            build(path.clone(), &config, LogOptions::default(), &clock).expect("build");
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "teapot_engine::x", connection = 7_u64, "hello\nforged");
            tracing::debug!(target: "teapot_engine::x", "not at info");
            tracing::warn!(target: "rustls::x", "a dependency warning");
            tracing::info!(target: "rustls::x", "a dependency at info");
        });
        let text = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(lines[0]["timestamp"], "2026-11-19T12:00:00Z");
        assert_eq!(lines[0]["level"], "INFO");
        assert_eq!(lines[0]["connection"], 7);
        assert_eq!(lines[0]["message"], "hello\nforged");
        assert_eq!(lines[1]["target"], "rustls::x");
        assert_eq!(handle.status().level, "info");
        assert!(handle.status().file.bytes > 0);
    }

    #[test]
    fn the_flag_overrides_the_config_and_paths_are_under_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("p.log");
        let clock: SharedClock = Arc::new(Fixed);
        let options = LogOptions {
            level: Some(LogLevel::Trace),
            stderr: false,
        };
        let (subscriber, handle) =
            build(path.clone(), &LogConfig::default(), options, &clock).expect("build");
        tracing::subscriber::with_default(subscriber, || {
            tracing::trace!(target: "teapot_engine::x", "at trace");
        });
        assert_eq!(handle.status().level, "trace");
        assert!(
            std::fs::read_to_string(&path)
                .expect("read")
                .contains("at trace")
        );
        let env = Env::new().with("XDG_STATE_HOME", "/s");
        assert_eq!(
            log_path(&env, "abc").expect("path"),
            PathBuf::from("/s/teapot/logs/abc.log")
        );
    }
}
