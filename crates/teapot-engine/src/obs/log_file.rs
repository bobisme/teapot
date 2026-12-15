//! The size-capped rotating log file, std only. `tracing-appender` rotates by
//! time only, so it is not used.
//!
//! - The file is `<dir>/<name>.log`, created mode 0600 in a directory created
//!   mode 0700; an existing file that is wider is narrowed to 0600 when
//!   opened, and a symbolic link in its place is refused.
//! - Before a line would take the file past `max_bytes`, the file is rotated:
//!   `<name>.log.(k-1)` is dropped, each `<name>.log.i` becomes `.i+1`, the
//!   current file becomes `.1`, and a new one is started. So the log never
//!   takes more than `max_bytes * (keep + 1)` on disk.
//! - A single line longer than `max_bytes` is cut to fit.
//! - Every line goes through [`super::mask::sanitize_line`] first.
//! - Writing never fails upwards: a line that cannot be written is counted
//!   ([`LogFileStats::dropped_lines`]) and the logger carries on. A rotation
//!   that fails (the directory went read-only) never lets the file grow past
//!   its cap: the lines are dropped and counted until a rotation works.
//! - This is the only writer of a durable engine log (bn-mnt4): nothing else
//!   holds the file open for writing, so no byte reaches it unmasked or past
//!   the cap. A detached engine's files are named and pruned by
//!   [`super::engine_logs`].
//!
//! [`LogFile`] is shared (`Arc`) by the tracing layer's [`MakeWriter`]. One
//! line is one `write` call from tracing-subscriber's formatter, made under a
//! mutex: lines from different threads never interleave.
//!
//! Owner: bn-1du.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use tracing_subscriber::fmt::MakeWriter;

use super::mask::sanitize_line;

/// Mode of a log file.
pub const FILE_MODE: u32 = 0o600;
/// Mode of the log directory.
pub const DIR_MODE: u32 = 0o700;
/// Smallest `max_bytes` accepted: room for a few lines.
pub const MIN_MAX_BYTES: u64 = 1024;

/// Where and how big.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFileConfig {
    /// The current file.
    pub path: PathBuf,
    /// One file at most, in bytes.
    pub max_bytes: u64,
    /// Rotated files kept besides the current one (at least 1).
    pub keep: u32,
}

impl LogFileConfig {
    /// The most every file of this log together can hold.
    #[must_use]
    pub const fn total_cap(&self) -> u64 {
        self.max_bytes.saturating_mul(self.keep as u64 + 1)
    }

    /// The `i`-th rotated file (`i >= 1`).
    #[must_use]
    pub fn rotated(&self, i: u32) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(format!(".{i}"));
        PathBuf::from(name)
    }
}

/// The log file could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum LogFileError {
    /// The path is a symbolic link.
    #[error("{0} is a symbolic link; teapot does not write its log through links")]
    Symlink(PathBuf),
    /// The settings are unusable.
    #[error(
        "the log file must be allowed at least {MIN_MAX_BYTES} bytes and keep one rotated file"
    )]
    TooSmall,
    /// A file system call failed.
    #[error("cannot open the log file {path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
}

/// Numbers for `proxy status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogFileStats {
    /// The current file.
    pub path: String,
    /// Bytes in the current file.
    pub bytes: u64,
    /// One file at most.
    pub max_bytes: u64,
    /// Everything together at most.
    pub total_cap: u64,
    /// Rotations so far.
    pub rotations: u64,
    /// Lines that could not be written.
    pub dropped_lines: u64,
}

struct State {
    file: Option<File>,
    size: u64,
}

/// A size-capped rotating log file; see the module docs.
pub struct LogFile {
    config: LogFileConfig,
    state: Mutex<State>,
    rotations: AtomicU64,
    dropped: AtomicU64,
}

impl std::fmt::Debug for LogFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogFile")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> LogFileError + '_ {
    move |source| LogFileError::Io {
        path: path.to_owned(),
        source,
    }
}

fn open_file(path: &Path) -> Result<(File, u64), LogFileError> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(LogFileError::Symlink(path.to_owned()));
    }
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(io_err(path))?;
    let meta = file.metadata().map_err(io_err(path))?;
    if meta.permissions().mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
            .map_err(io_err(path))?;
    }
    Ok((file, meta.len()))
}

impl LogFile {
    /// Opens (or creates) the log, appending to what is there.
    ///
    /// # Errors
    ///
    /// [`LogFileError`]: a link in place of the file, settings too small, or
    /// the directory or file cannot be made.
    pub fn open(config: LogFileConfig) -> Result<Arc<Self>, LogFileError> {
        if config.max_bytes < MIN_MAX_BYTES || config.keep == 0 {
            return Err(LogFileError::TooSmall);
        }
        if let Some(dir) = config.path.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(DIR_MODE)
                .create(dir)
                .map_err(io_err(dir))?;
        }
        let (file, size) = open_file(&config.path)?;
        Ok(Arc::new(Self {
            config,
            state: Mutex::new(State {
                file: Some(file),
                size,
            }),
            rotations: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }))
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> &LogFileConfig {
        &self.config
    }

    /// Writes one line (sanitized, cut to fit, rotated before if needed).
    pub fn write_line(&self, line: &[u8]) {
        let mut clean = sanitize_line(line);
        let max = usize::try_from(self.config.max_bytes).unwrap_or(usize::MAX);
        if clean.len() > max {
            clean.truncate(max - 1);
            clean.push(b'\n');
        }
        let len = clean.len() as u64;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.size + len > self.config.max_bytes || state.file.is_none() {
            self.rotate(&mut state);
        }
        // A rotation that failed leaves the full file in place: the line is
        // dropped (and counted), never added past the cap.
        let room = state.size + len <= self.config.max_bytes;
        let written = state
            .file
            .as_mut()
            .filter(|_| room)
            .map(|file| file.write_all(&clean));
        match written {
            Some(Ok(())) => state.size += len,
            _ => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Moves the current file to `.1` (and so on down) and starts a new one.
    /// On failure the current file is closed and the next line tries again.
    fn rotate(&self, state: &mut State) {
        state.file = None;
        let keep = self.config.keep;
        let _ = fs::remove_file(self.config.rotated(keep));
        for i in (1..keep).rev() {
            let _ = fs::rename(self.config.rotated(i), self.config.rotated(i + 1));
        }
        if state.size > 0 || self.config.path.exists() {
            let _ = fs::rename(&self.config.path, self.config.rotated(1));
        }
        if let Ok((file, size)) = open_file(&self.config.path) {
            state.file = Some(file);
            state.size = size;
            self.rotations.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The numbers.
    #[must_use]
    pub fn stats(&self) -> LogFileStats {
        let size = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .size;
        LogFileStats {
            path: self.config.path.display().to_string(),
            bytes: size,
            max_bytes: self.config.max_bytes,
            total_cap: self.config.total_cap(),
            rotations: self.rotations.load(Ordering::Relaxed),
            dropped_lines: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// tracing-subscriber's writer for a [`LogFile`].
#[derive(Debug, Clone)]
pub struct FileSink(pub Arc<LogFile>);

/// One event's writer: each `write` is one line.
#[derive(Debug)]
pub struct LineWriter<'a>(&'a LogFile);

impl Write for LineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_line(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for FileSink {
    type Writer = LineWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LineWriter(&self.0)
    }
}

/// tracing-subscriber's writer for standard error (`teapot proxy start` in the
/// foreground), with the same sanitizing as the file.
#[derive(Debug, Clone, Copy, Default)]
pub struct StderrSink;

/// One event's writer to standard error.
#[derive(Debug)]
pub struct StderrLine;

impl Write for StderrLine {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stderr().lock().write_all(&sanitize_line(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

impl MakeWriter<'_> for StderrSink {
    type Writer = StderrLine;

    fn make_writer(&self) -> Self::Writer {
        StderrLine
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn total(config: &LogFileConfig) -> u64 {
        let mut sum = fs::metadata(&config.path).map_or(0, |m| m.len());
        for i in 1..=config.keep + 1 {
            sum += fs::metadata(config.rotated(i)).map_or(0, |m| m.len());
        }
        sum
    }

    #[test]
    fn the_log_stays_under_its_cap_and_rotates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = LogFileConfig {
            path: dir.path().join("logs/p.log"),
            max_bytes: 4096,
            keep: 2,
        };
        let log = LogFile::open(config.clone()).expect("open");
        for i in 0..5_000 {
            log.write_line(format!("line {i} with some padding to fill the file\n").as_bytes());
            assert!(total(&config) <= config.total_cap());
            assert!(fs::metadata(&config.path).expect("current").len() <= config.max_bytes);
        }
        assert!(!config.rotated(3).exists(), "kept more than asked");
        assert!(config.rotated(2).exists());
        let last = fs::read_to_string(&config.path).expect("read");
        assert!(last.ends_with("line 4999 with some padding to fill the file\n"));
        let stats = log.stats();
        assert!(stats.rotations > 10, "{stats:?}");
        assert_eq!(stats.dropped_lines, 0);
        // One huge line is cut to the file size.
        log.write_line(&vec![b'x'; 10_000]);
        assert!(fs::metadata(&config.path).expect("current").len() <= config.max_bytes);
        assert!(total(&config) <= config.total_cap());
    }

    #[test]
    fn modes_are_owner_only_and_links_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("logs/p.log");
        let config = LogFileConfig {
            path: path.clone(),
            max_bytes: 4096,
            keep: 1,
        };
        drop(LogFile::open(config.clone()).expect("open"));
        let mode = |p: &Path| fs::metadata(p).expect("meta").mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("dir")), 0o700);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        drop(LogFile::open(config.clone()).expect("reopen"));
        assert_eq!(mode(&path), 0o600, "a wider file is narrowed");

        let target = dir.path().join("elsewhere");
        fs::write(&target, b"").expect("target");
        let link = dir.path().join("logs/link.log");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        let err = LogFile::open(LogFileConfig {
            path: link,
            ..config
        })
        .expect_err("link");
        assert!(matches!(err, LogFileError::Symlink(_)), "{err}");
    }

    fn config_of(path: PathBuf) -> LogFileConfig {
        LogFileConfig {
            path,
            max_bytes: 4096,
            keep: 2,
        }
    }

    #[test]
    fn a_failed_rotation_drops_lines_it_never_grows_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let logs = dir.path().join("logs");
        let config = config_of(logs.join("p.log"));
        let log = LogFile::open(config.clone()).expect("open");
        let line = format!("{}\n", "x".repeat(255));
        for _ in 0..16 {
            log.write_line(line.as_bytes());
        }
        // The directory goes read-only: the rename of the full file fails.
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o500)).expect("chmod");
        let before = fs::metadata(&config.path).expect("meta").len();
        for _ in 0..100 {
            log.write_line(line.as_bytes());
        }
        let after = fs::metadata(&config.path).expect("meta").len();
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).expect("chmod back");
        assert!(after <= config.max_bytes, "{before} -> {after}");
        assert!(log.stats().dropped_lines >= 90, "{:?}", log.stats());
        // The next line, once the directory is writable, rotates and goes.
        log.write_line(line.as_bytes());
        assert!(config.rotated(1).exists());
    }

    #[test]
    fn a_registered_secret_never_reaches_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = config_of(dir.path().join("logs/p.log"));
        let log = LogFile::open(config.clone()).expect("open");
        let secret = b"bn-mnt4-setup-secret-value-0123456789";
        teapot_core::redact::literal::register(secret).expect("register");
        log.write_line(b"{\"message\":\"setup bn-mnt4-setup-secret-value-0123456789 seen\"}\n");
        let text = fs::read_to_string(&config.path).expect("read");
        assert!(text.contains("setup "), "{text}");
        assert!(!text.contains("bn-mnt4-setup-secret"), "{text}");
    }
}
