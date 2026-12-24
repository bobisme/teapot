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
//! - **A detached engine** (bn-mnt4: `proxy start --detach`, `demo --detach`)
//!   writes its own file, `<state>/logs/engine-<pid>-<nonce>.log`, one per
//!   engine, and only [`super::log_file::LogFile::write_line`] writes it: its
//!   standard error is a separate, transient capture of the start-up (see
//!   [`super::engine_logs`]), which the engine points at `/dev/null` once it
//!   has started ([`silence_stderr`]). The process that starts it names the
//!   file in [`ENGINE_LOG_ENV`] and gives it a locked file as standard
//!   input; the engine keeps that lock for its life ([`claim_engine_lock`]),
//!   which is what tells [`super::engine_logs::prune_dead`] it is alive. A
//!   panic is sent through the log.
//!
//! asupersync's `tracing-integration` feature is not enabled: its only event
//! that matters to teapot (`runtime_builder_platform_reactor_unavailable`)
//! reports the timer-fallback reactor, which `runtime::build` already refuses
//! with a typed error, and the feature would add per-poll trace points.
//!
//! The file has a thread of its own that writes it (bn-2t1km), so who logs never
//! waits for it; who needs the lines in the file asks for a flush
//! ([`LogHandle::flush`], [`flush_current`]), which has a bound.
//!
//! [`install`] sets the process-wide subscriber, once per process; the engine
//! calls it at start-up when [`crate::engine::EngineOptions::log`] is set.
//! [`build`] makes the same subscriber without installing it, for tests.
//!
//! Owner: bn-1du.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use teapot_core::dirs::{self, DirsError, Env};
use teapot_store::config::log::{LogConfig, LogLevel};
use time::format_description::well_known::Rfc3339;
use tracing::Subscriber;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::layer::SubscriberExt as _;

use super::engine_logs;
use super::log_file::{
    FLUSH_BOUND, FileSink, LogFile, LogFileConfig, LogFileError, LogFileStats, StderrLine,
    StderrSink,
};
use crate::clock::SharedClock;

// The environment variable that names a detached engine's own log (defined in
// `teapot_store::child`, with the other markers a child must not inherit).
//
// Its value is the file name ([`engine_logs::log_name`]) in the state
// directory's `logs/`; the engine writes there instead of
// `<project-id>.log`. Only that exact shape is accepted: anything else stops
// the engine at start. With it, standard input is the engine's liveness lock
// ([`claim_engine_lock`]).
pub use teapot_core::child::ENGINE_LOG_ENV;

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
    /// [`ENGINE_LOG_ENV`] is not an engine log's file name.
    #[error("{ENGINE_LOG_ENV} is not the name of an engine log")]
    BadEngineLogName,
    /// The engine was not given its liveness lock, or it is not the lock of
    /// its log.
    #[error("the engine's liveness lock is not standard input: {0}")]
    BadEngineLock(String),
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

/// The directory the engine logs are in: `<state>/logs`.
///
/// # Errors
///
/// [`DirsError`] when there is no state directory.
pub fn logs_dir(env: &Env) -> Result<PathBuf, DirsError> {
    Ok(dirs::state_dir(env)?.join("logs"))
}

/// Where this engine logs, and, for a detached engine, its key
/// ([`engine_logs::key`]): the file [`ENGINE_LOG_ENV`] names when it is set,
/// else [`log_path`].
///
/// # Errors
///
/// [`LogError`]: no state directory, or a name that is not an engine log's.
pub fn engine_log_path(env: &Env, project_id: &str) -> Result<(PathBuf, Option<String>), LogError> {
    match env.get(ENGINE_LOG_ENV) {
        Some(name) => {
            let key = name
                .to_str()
                .and_then(engine_logs::log_key)
                .ok_or(LogError::BadEngineLogName)?;
            Ok((
                logs_dir(env)?.join(engine_logs::log_name(key)),
                Some(key.to_owned()),
            ))
        }
        None => Ok((log_path(env, project_id)?, None)),
    }
}

/// The liveness lock of this detached engine, held until the process ends.
static ENGINE_LOCK: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

/// Takes over the liveness lock the starting process gave this engine.
///
/// The lock is standard input (bn-mnt4): this checks that it is the
/// `engine-<key>.lock` of this engine, locks it again (the same open file description, so that
/// succeeds, and proves it is a lock file we can lock), keeps it on a
/// descriptor no child process inherits, and points standard input at
/// `/dev/null`. It fails closed.
///
/// # Errors
///
/// [`LogError::BadEngineLock`] when standard input is not that file.
pub fn claim_engine_lock(env: &Env, key: &str) -> Result<(), LogError> {
    let bad = |why: &dyn std::fmt::Display| LogError::BadEngineLock(why.to_string());
    let path = logs_dir(env)?.join(engine_logs::lock_name(key));
    let duplicate = rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 3).map_err(|e| bad(&e))?;
    let file = std::fs::File::from(duplicate);
    if !engine_logs::is_same_file(&file, &path).map_err(|e| bad(&e))? {
        return Err(bad(&"it is not the lock file of this engine"));
    }
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|e| bad(&e))?;
    let null = std::fs::File::open("/dev/null").map_err(|e| bad(&e))?;
    rustix::stdio::dup2_stdin(&null).map_err(|e| bad(&e))?;
    ENGINE_LOCK
        .set(file)
        .map_err(|_| bad(&"the engine already has its lock"))
}

/// Points standard error at `/dev/null`: after a detached engine has started,
/// no unmasked byte can land anywhere durable (bn-mnt4). Everything it says
/// from then on goes through the log.
///
/// # Errors
///
/// `/dev/null` cannot be opened or standard error cannot be replaced.
pub fn silence_stderr() -> std::io::Result<()> {
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    rustix::stdio::dup2_stderr(&null).map_err(std::io::Error::from)
}

/// Removes dead engines' files as a detached engine stops cleanly.
///
/// The sets past [`engine_logs::MAX_DEAD_ENGINE_SETS`] go, counting this
/// engine's own; nothing for an engine that is not detached. Never fails: a file it cannot remove stays.
pub fn prune_after_stop(env: &Env) {
    let Some(key) = env
        .get(ENGINE_LOG_ENV)
        .and_then(|name| name.to_str())
        .and_then(engine_logs::log_key)
    else {
        return;
    };
    if let Ok(dir) = logs_dir(env) {
        let _ = engine_logs::prune_dead(&dir, engine_logs::MAX_DEAD_ENGINE_SETS, Some(key));
    }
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

    /// Waits at most `bound` until everything logged so far is in the file.
    /// False when the time ran out.
    #[must_use]
    pub fn flush(&self, bound: Duration) -> bool {
        self.file.flush(bound)
    }

    /// The log file's settings.
    #[must_use]
    pub fn file(&self) -> &LogFileConfig {
        self.file.config()
    }
}

/// Finds the log file behind a subscriber; it logs nothing itself.
struct Flusher(Arc<LogFile>);

impl<S: Subscriber> tracing_subscriber::Layer<S> for Flusher {}

/// [`LogHandle::flush`] for the log this thread logs to. True without one.
#[must_use]
pub fn flush_current(bound: Duration) -> bool {
    tracing::dispatcher::get_default(|log| {
        log.downcast_ref::<Flusher>()
            .is_none_or(|flusher| flusher.0.flush(bound))
    })
}

/// The log at the engine's end: its last lines get [`FLUSH_BOUND`], once.
pub(crate) struct LogEnd {
    log: Option<LogHandle>,
    answers: bool,
}

impl LogEnd {
    pub(crate) const fn new(log: Option<LogHandle>) -> Self {
        Self { log, answers: true }
    }

    /// Whether what was logged is in the file. After the first time that it
    /// was not in time, this waits no more.
    pub(crate) fn flush(&mut self) -> bool {
        self.answers = self.answers && self.log.as_ref().is_none_or(|log| log.flush(FLUSH_BOUND));
        self.answers
    }
}

impl Drop for LogEnd {
    fn drop(&mut self) {
        self.flush();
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
    let file = LogFile::open(
        LogFileConfig {
            path,
            max_bytes: config.max_file_bytes,
            keep: config.keep_files,
        },
        clock.clone(),
    )?;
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
        .with(stderr_layer)
        .with(Flusher(Arc::clone(&file)));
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
    let (path, own) = engine_log_path(env, project_id)?;
    if let Some(key) = &own {
        // Inside playpen (a launcher runs this engine) the launcher holds
        // the lock and lives as long as the engine does.
        if env.get(crate::enforce::shutdown::ENFORCED_ENV).is_none() {
            claim_engine_lock(env, key)?;
        }
    }
    let (subscriber, handle) = build(path, config, options, clock)?;
    match installer {
        Some(Installer(f)) => f(Box::new(subscriber))?,
        None => tracing::subscriber::set_global_default(subscriber)
            .map_err(|_| LogError::AlreadyInstalled)?,
    }
    if own.is_some() {
        route_panics_to_log();
    }
    Ok(handle)
}

/// A panic of a detached engine goes to its log, through the same masking as
/// every line, and not raw to standard error (the same file). The process may
/// end right after it, so this waits a moment for the file; when that does not
/// answer, standard error gets the panic, masked.
fn route_panics_to_log() {
    std::panic::set_hook(Box::new(|info| {
        if !log_panic(info) {
            let _ = StderrLine.write(format!("teapot: {info}\n").as_bytes());
        }
    }));
}

/// True once the panic is in the log's file.
fn log_panic(info: &impl std::fmt::Display) -> bool {
    tracing::error!(target: "teapot_engine::panic", "{info}");
    flush_current(FLUSH_BOUND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use time::OffsetDateTime;

    /// Hang guard only.
    const GUARD: Duration = Duration::from_secs(60);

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
        let (subscriber, handle) =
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
        assert!(handle.flush(GUARD));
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
        assert!(handle.flush(GUARD));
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
            assert!(flush_current(GUARD));
            // A panic is in the file before the process may end.
            if log_panic(&"a panic") {
                let text = std::fs::read_to_string(&path).expect("read");
                assert!(text.contains("a panic"), "{text}");
            }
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

    #[test]
    fn a_detached_engine_names_its_own_file_and_a_bad_name_stops_it() {
        let key = engine_logs::key(77, 5);
        let name = engine_logs::log_name(&key);
        let env = Env::new()
            .with("XDG_STATE_HOME", "/s")
            .with(ENGINE_LOG_ENV, name.as_str());
        let (path, own) = engine_log_path(&env, "abc").expect("path");
        assert_eq!(own.as_deref(), Some(key.as_str()));
        assert_eq!(path, PathBuf::from("/s/teapot/logs").join(&name));
        let plain = Env::new().with("XDG_STATE_HOME", "/s");
        let (path, own) = engine_log_path(&plain, "abc").expect("path");
        assert_eq!(own, None);
        assert_eq!(path, PathBuf::from("/s/teapot/logs/abc.log"));
        // skip-guard: test data: a path given to the code under test, never looked up here
        for bad in ["../x.log", "abc.log", "/etc/passwd", ""] {
            // skip-guard: test data: a path given to the code under test, never looked up here
            let env = plain.clone().with(ENGINE_LOG_ENV, bad);
            assert!(
                matches!(
                    engine_log_path(&env, "abc"),
                    Err(LogError::BadEngineLogName)
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_registered_secret_stays_out_of_every_field_and_the_message() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("logs/p.log");
        let clock: SharedClock = Arc::new(Fixed);
        let secret = "mnt4-registered-secret-0123456789abcdef";
        teapot_core::redact::literal::register(secret.as_bytes()).expect("register");
        let (subscriber, handle) = build(
            path.clone(),
            &LogConfig::default(),
            LogOptions::default(),
            &clock,
        )
        .expect("build");
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "teapot_engine::x", header = secret, "saw {secret} in a message");
        });
        assert!(handle.flush(GUARD));
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("saw "), "{text}");
        assert!(!text.contains(secret), "{text}");
    }
}
