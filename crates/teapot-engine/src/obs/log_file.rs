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
//! - In place of a single line longer than `max_bytes`, or than 1 MiB, goes a
//!   line that says so and has its start ([`too_long`]): each line stays valid
//!   JSON.
//! - Every line goes through [`super::mask::sanitize_line`] first.
//! - The file is written by one thread of its own (bn-2t1km). Who logs puts the
//!   cleaned line in a queue and goes on, so a file system that does not
//!   answer holds up nobody. The queue has a bound in lines ([`QUEUE_LINES`])
//!   and in bytes ([`QUEUE_BYTES`]); a gap between two lines is one small entry
//!   more.
//! - Logging never fails upwards: a line that finds the queue full, or that
//!   cannot be written, is counted ([`LogFileStats::dropped_lines`]) and the
//!   logger carries on. In its place the log says how many were lost and when,
//!   once it can be written again. A rotation that fails (the directory went
//!   read-only) never lets the file grow past its cap: the lines are dropped
//!   and counted until a rotation works.
//! - [`LogFile::flush`] waits, with a bound, until what was logged before it is
//!   in the file. The engine's end, a forced exit and a panic use it.
//! - This is the only writer of a durable engine log (bn-mnt4): nothing else
//!   holds the file open for writing, so no byte reaches it unmasked or past
//!   the cap. A detached engine's files are named and pruned by
//!   [`super::engine_logs`].
//!
//! [`LogFile`] is shared (`Arc`) by the tracing layer's [`MakeWriter`]. One
//! line is one `write` call from tracing-subscriber's formatter and one entry
//! of the queue: lines from different threads never interleave, and they are
//! written in the order they were logged.
//!
//! Owner: bn-1du.

use std::collections::VecDeque;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;
use tracing_subscriber::fmt::MakeWriter;

use super::mask::sanitize_line;
use crate::clock::SharedClock;
use crate::text::stamp;

/// Mode of a log file.
pub const FILE_MODE: u32 = 0o600;
/// Mode of the log directory.
pub const DIR_MODE: u32 = 0o700;
/// Smallest `max_bytes` accepted: room for a few lines.
pub const MIN_MAX_BYTES: u64 = 1024;
/// Lines that wait for the writer at most.
pub const QUEUE_LINES: usize = 8192;
/// Bytes of the lines that wait for the writer at most.
pub const QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// One line at most, so that a few long ones do not fill the queue.
const LINE_BYTES: u64 = 1024 * 1024;
/// What is kept of a longer one at most.
const START_BYTES: u64 = 8 * 1024;
/// A write that takes this long counts as stuck ([`LogFileState::Stuck`]).
pub const STUCK_AFTER: Duration = Duration::from_secs(5);
/// How long an end waits for the log's last lines.
pub const FLUSH_BOUND: Duration = Duration::from_secs(2);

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

/// How writing goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFileState {
    /// The last write worked.
    Ok,
    /// The last write failed.
    Failing,
    /// A write has not come back for [`STUCK_AFTER`].
    Stuck,
}

/// Numbers for `proxy status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogFileStats {
    /// The current file.
    pub path: String,
    /// How writing goes.
    pub state: LogFileState,
    /// For how long the write in progress has not come back, when stuck.
    pub stuck_secs: Option<u64>,
    /// Lines that wait to be written, the one in progress included. Gaps do
    /// not count.
    pub queued_lines: u64,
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

/// Lines lost in a row.
#[derive(Debug, Clone, Copy)]
struct Lost {
    lines: u64,
    first: OffsetDateTime,
    last: OffsetDateTime,
}

impl Lost {
    const fn one(at: OffsetDateTime) -> Self {
        Self {
            lines: 1,
            first: at,
            last: at,
        }
    }

    /// `later` follows these.
    const fn add(&mut self, later: Self) {
        self.lines += later.lines;
        self.last = later.last;
    }

    /// The line that stands in for them.
    fn line(&self, now: OffsetDateTime) -> Vec<u8> {
        let (first, last) = (stamp(self.first), stamp(self.last));
        let mut line = serde_json::json!({
            "timestamp": stamp(now),
            "level": "WARN",
            "message": format!(
                "{} lines of this log are missing here: they could not be written between {first} and {last}",
                self.lines
            ),
            "lost_lines": self.lines,
            "first_lost": first,
            "last_lost": last,
            "target": module_path!(),
        })
        .to_string()
        .into_bytes();
        line.push(b'\n');
        line
    }
}

/// The line that stands in for `line`, which is too long for a file of
/// `max_bytes`. `line` is sanitized, so it is UTF-8 with no control character
/// and its start grows to twice its size at most when it is quoted: a quarter
/// of the smallest file leaves room for the rest.
fn too_long(line: &[u8], max_bytes: u64, now: OffsetDateTime) -> Vec<u8> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let bytes = line.len();
    let max = usize::try_from(START_BYTES.min(max_bytes / 4)).unwrap_or(usize::MAX);
    let text = String::from_utf8_lossy(line);
    let start = &text[..text.floor_char_boundary(max)];
    let mut line = serde_json::json!({
        "timestamp": stamp(now),
        "level": "WARN",
        "message": format!("a line of {bytes} bytes was too long for this log"),
        "line_bytes": bytes,
        "start": start,
        "target": module_path!(),
    })
    .to_string()
    .into_bytes();
    line.push(b'\n');
    line
}

enum Entry {
    Line(Box<[u8]>),
    /// Lines that found the queue full, at their place among the others.
    Lost(Lost),
}

/// What waits for the writer. Its lock is held for a few steps in memory and
/// never while a file is touched.
#[derive(Default)]
struct Queue {
    entries: VecDeque<Entry>,
    /// Lines and their bytes, the one being written included.
    lines: usize,
    bytes: usize,
    /// Entries put in, and entries the writer is done with.
    pushed: u64,
    done: u64,
    /// Since when the writer is at one entry (the clock's monotonic time).
    busy_since: Option<Duration>,
    closed: bool,
}

struct Shared {
    config: LogFileConfig,
    clock: SharedClock,
    queue: Mutex<Queue>,
    /// An entry was put in, or the log was closed.
    more: Condvar,
    /// The writer is done with an entry.
    done: Condvar,
    size: AtomicU64,
    rotations: AtomicU64,
    dropped: AtomicU64,
    failing: AtomicBool,
}

/// A size-capped rotating log file; see the module docs.
pub struct LogFile {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for LogFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogFile")
            .field("config", &self.shared.config)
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
    /// Opens (or creates) the log, appending to what is there, and starts its
    /// writer.
    ///
    /// # Errors
    ///
    /// [`LogFileError`]: a link in place of the file, settings too small, or
    /// the directory, the file or the writer's thread cannot be made.
    pub fn open(config: LogFileConfig, clock: SharedClock) -> Result<Arc<Self>, LogFileError> {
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
        let path = config.path.clone();
        let shared = Arc::new(Shared {
            config,
            clock,
            queue: Mutex::default(),
            more: Condvar::new(),
            done: Condvar::new(),
            size: AtomicU64::new(size),
            rotations: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            failing: AtomicBool::new(false),
        });
        let writer = Writer {
            shared: Arc::clone(&shared),
            file: Some(file),
            size,
            lost: None,
        };
        // Never joined: on a file system that does not answer it cannot end.
        std::thread::Builder::new()
            .name("teapot-log".to_owned())
            .spawn(move || writer.run())
            .map_err(io_err(&path))?;
        Ok(Arc::new(Self { shared }))
    }

    /// The settings.
    #[must_use]
    pub fn config(&self) -> &LogFileConfig {
        &self.shared.config
    }

    /// Hands one line (sanitized, or what stands in for it when it is too long)
    /// to the writer. Never waits for the file: with the queue full the line is
    /// dropped and counted.
    pub fn write_line(&self, line: &[u8]) {
        let mut clean = sanitize_line(line);
        let max_bytes = self.shared.config.max_bytes;
        if clean.len() as u64 > max_bytes.min(LINE_BYTES) {
            clean = too_long(&clean, max_bytes, self.shared.clock.now_utc());
        }
        // Boxed: the queue counts what it holds, not spare room.
        self.shared.put(clean.into_boxed_slice());
    }

    /// Waits at most `bound` until everything logged so far is written, or
    /// dropped because it could not be. False when the time ran out.
    pub fn flush(&self, bound: Duration) -> bool {
        let mut until = None;
        let waited = self
            .shared
            .done
            .wait_timeout_while(self.shared.queue(), bound, |queue| {
                queue.done < *until.get_or_insert(queue.pushed)
            })
            .unwrap_or_else(PoisonError::into_inner)
            .1;
        !waited.timed_out()
    }

    /// The numbers. Never waits for the file.
    #[must_use]
    pub fn stats(&self) -> LogFileStats {
        let shared = &self.shared;
        let (queued, busy_since) = {
            let queue = shared.queue();
            (queue.lines as u64, queue.busy_since)
        };
        let stuck = busy_since
            .map(|since| shared.clock.monotonic().saturating_sub(since))
            .filter(|busy| *busy >= STUCK_AFTER);
        LogFileStats {
            path: shared.config.path.display().to_string(),
            state: if stuck.is_some() {
                LogFileState::Stuck
            } else if shared.failing.load(Ordering::Relaxed) {
                LogFileState::Failing
            } else {
                LogFileState::Ok
            },
            stuck_secs: stuck.map(|busy| busy.as_secs()),
            queued_lines: queued,
            bytes: shared.size.load(Ordering::Relaxed),
            max_bytes: shared.config.max_bytes,
            total_cap: shared.config.total_cap(),
            rotations: shared.rotations.load(Ordering::Relaxed),
            dropped_lines: shared.dropped.load(Ordering::Relaxed),
        }
    }
}

impl Drop for LogFile {
    fn drop(&mut self) {
        self.flush(FLUSH_BOUND);
        self.shared.queue().closed = true;
        self.shared.more.notify_all();
    }
}

impl Shared {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, line: Box<[u8]>) {
        let mut queue = self.queue();
        if queue.lines < QUEUE_LINES && queue.bytes + line.len() <= QUEUE_BYTES {
            queue.lines += 1;
            queue.bytes += line.len();
            queue.entries.push_back(Entry::Line(line));
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            let one = Lost::one(self.clock.now_utc());
            // One entry for a gap, so a full queue does not grow by them.
            if let Some(Entry::Lost(lost)) = queue.entries.back_mut() {
                lost.add(one);
                return;
            }
            queue.entries.push_back(Entry::Lost(one));
        }
        queue.pushed += 1;
        drop(queue);
        self.more.notify_one();
    }

    /// The next entry; `None` once the log is closed and all is written.
    fn take(&self) -> Option<Entry> {
        let mut queue = self
            .more
            .wait_while(self.queue(), |queue| {
                queue.entries.is_empty() && !queue.closed
            })
            .unwrap_or_else(PoisonError::into_inner);
        let entry = queue.entries.pop_front()?;
        queue.busy_since = Some(self.clock.monotonic());
        drop(queue);
        Some(entry)
    }

    /// The writer is done with an entry, a line of `bytes` or a gap.
    fn finish(&self, bytes: Option<usize>) {
        let mut queue = self.queue();
        if let Some(bytes) = bytes {
            queue.lines -= 1;
            queue.bytes -= bytes;
        }
        queue.done += 1;
        queue.busy_since = None;
        drop(queue);
        self.done.notify_all();
    }
}

/// The writer's thread: all that touches the files after [`LogFile::open`].
struct Writer {
    shared: Arc<Shared>,
    file: Option<File>,
    size: u64,
    /// Lost, and not told in the log yet.
    lost: Option<Lost>,
}

impl Writer {
    fn run(mut self) {
        while let Some(entry) = self.shared.take() {
            let bytes = match entry {
                Entry::Line(line) => {
                    self.tell_lost();
                    let written = self.write(&line);
                    self.shared.failing.store(!written, Ordering::Relaxed);
                    if !written {
                        self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                        self.lose(Lost::one(self.shared.clock.now_utc()));
                    }
                    Some(line.len())
                }
                Entry::Lost(lost) => {
                    self.lose(lost);
                    self.tell_lost();
                    None
                }
            };
            self.shared.finish(bytes);
        }
    }

    const fn lose(&mut self, later: Lost) {
        match &mut self.lost {
            Some(lost) => lost.add(later),
            None => self.lost = Some(later),
        }
    }

    /// Says in the log what is missing there, once that can be written.
    fn tell_lost(&mut self) {
        if let Some(lost) = self.lost
            && self.write(&lost.line(self.shared.clock.now_utc()))
        {
            self.lost = None;
        }
    }

    /// Writes one line, rotated before if needed. False when it is not in the
    /// file.
    fn write(&mut self, line: &[u8]) -> bool {
        let len = line.len() as u64;
        let max = self.shared.config.max_bytes;
        if self.size + len > max || self.file.is_none() {
            self.rotate();
        }
        // A rotation that failed leaves the full file in place: the line is
        // dropped (and counted), never added past the cap.
        if self.size + len > max {
            return false;
        }
        let Some(file) = &mut self.file else {
            return false;
        };
        if file.write_all(line).is_err() {
            // Not half a line, which the next one would be joined to.
            let _ = file.set_len(self.size);
            return false;
        }
        self.size += len;
        self.shared.size.store(self.size, Ordering::Relaxed);
        true
    }

    /// Moves the current file to `.1` (and so on down) and starts a new one.
    /// On failure the current file is closed and the next line tries again.
    fn rotate(&mut self) {
        let config = &self.shared.config;
        self.file = None;
        let _ = fs::remove_file(config.rotated(config.keep));
        for i in (1..config.keep).rev() {
            let _ = fs::rename(config.rotated(i), config.rotated(i + 1));
        }
        if self.size > 0 || config.path.exists() {
            let _ = fs::rename(&config.path, config.rotated(1));
        }
        if let Ok((file, size)) = open_file(&config.path) {
            self.file = Some(file);
            self.size = size;
            self.shared.size.store(size, Ordering::Relaxed);
            self.shared.rotations.fetch_add(1, Ordering::Relaxed);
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
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt;

    use crate::clock::{Clock, SystemClock};

    /// Hang guard only.
    const GUARD: Duration = Duration::from_secs(60);

    fn open(config: LogFileConfig) -> Result<Arc<LogFile>, LogFileError> {
        LogFile::open(config, SystemClock::shared())
    }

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
        let log = open(config.clone()).expect("open");
        for i in 0..5_000 {
            log.write_line(format!("line {i} with some padding to fill the file\n").as_bytes());
            assert!(log.flush(GUARD));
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
        // One huge line does not go past the file size.
        log.write_line(&vec![b'x'; 10_000]);
        assert!(log.flush(GUARD));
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
        drop(open(config.clone()).expect("open"));
        let mode = |p: &Path| fs::metadata(p).expect("meta").mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("dir")), 0o700);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        drop(open(config.clone()).expect("reopen"));
        assert_eq!(mode(&path), 0o600, "a wider file is narrowed");

        let target = dir.path().join("elsewhere");
        fs::write(&target, b"").expect("target");
        let link = dir.path().join("logs/link.log");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        let err = open(LogFileConfig {
            path: link,
            ..config
        })
        .expect_err("link");
        assert!(matches!(err, LogFileError::Symlink(_)), "{err}");
    }

    /// Every line of the log, the oldest first. Each must be a JSON object.
    fn objects(config: &LogFileConfig) -> Vec<serde_json::Value> {
        let rotated = (1..=config.keep).rev().map(|i| config.rotated(i));
        let mut all = Vec::new();
        for path in rotated.chain([config.path.clone()]) {
            let Ok(bytes) = fs::read(&path) else { continue };
            assert!(bytes.len() as u64 <= config.max_bytes, "{}", bytes.len());
            let text = String::from_utf8(bytes).expect("UTF-8");
            for line in text.lines() {
                let value: serde_json::Value = serde_json::from_str(line).expect(line);
                assert!(value.is_object(), "{line}");
                all.push(value);
            }
        }
        all
    }

    /// Review cr-3au31i (th-2agjzm): the reviewer's line, which a raw cut at 1
    /// MiB splits inside a character, and the longest line that stays whole.
    #[test]
    fn a_line_past_one_mebibyte_leaves_a_whole_line_that_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = LogFileConfig {
            path: dir.path().join("p.log"),
            max_bytes: 2 * 1024 * 1024,
            keep: 2,
        };
        let log = open(config.clone()).expect("open");
        let line = format!("{{\"message\":\"{}\u{20ac}\"}}\n", "A".repeat(1_048_562));
        log.write_line(line.as_bytes());
        let whole = format!("{{\"message\":\"{}\"}}\n", "B".repeat(1_048_561));
        assert_eq!(whole.len() as u64, LINE_BYTES);
        log.write_line(whole.as_bytes());
        assert!(log.flush(GUARD));

        let all = objects(&config);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["level"], "WARN");
        assert_eq!(all[0]["line_bytes"], line.len() - 1);
        assert_eq!(all[0]["start"], line[..8192]);
        assert_eq!(all[1]["message"].as_str().map(str::len), Some(1_048_561));
        assert_eq!(log.stats().dropped_lines, 0);
    }

    #[test]
    fn a_line_past_the_smallest_file_leaves_a_whole_line_that_fits() {
        for unit in [
            "\"",
            "\\",
            "\\\"",
            "\u{20ac}",
            "\u{1f980}",
            "a\u{e9}",
            "\x1b",
            "\n",
        ] {
            // Every place of a character at the cut.
            for shift in 0..4 {
                let dir = tempfile::tempdir().expect("tempdir");
                let config = LogFileConfig {
                    path: dir.path().join("p.log"),
                    max_bytes: MIN_MAX_BYTES,
                    keep: 1,
                };
                let log = open(config.clone()).expect("open");
                let line = format!("{}{}\n", "x".repeat(shift), unit.repeat(2000));
                log.write_line(line.as_bytes());
                assert!(log.flush(GUARD));
                let all = objects(&config);
                assert_eq!(all.len(), 1, "{unit:?}");
                let clean = String::from_utf8(sanitize_line(line.as_bytes())).expect("UTF-8");
                let start = all[0]["start"].as_str().expect("start");
                assert!(clean.starts_with(start), "{unit:?} {start}");
                assert!((253..=256).contains(&start.len()), "{}", start.len());
                assert_eq!(all[0]["line_bytes"], clean.len() - 1);
                assert_eq!(log.stats().dropped_lines, 0, "{unit:?}");
            }
        }
    }

    /// The line is masked whole before its start is taken.
    #[test]
    fn a_secret_across_the_cut_does_not_show_in_part() {
        let secret = "bn2t1kmQcutZsecretXvalueW9876543210";
        teapot_core::redact::literal::register(secret.as_bytes()).expect("register");
        for before in 256 - secret.len()..=256 {
            let dir = tempfile::tempdir().expect("tempdir");
            let config = LogFileConfig {
                path: dir.path().join("p.log"),
                max_bytes: MIN_MAX_BYTES,
                keep: 1,
            };
            let log = open(config.clone()).expect("open");
            let line = format!("{}{secret}{}\n", "-".repeat(before), "-".repeat(4000));
            log.write_line(line.as_bytes());
            assert!(log.flush(GUARD));
            let all = objects(&config);
            let start = all[0]["start"].as_str().expect("start");
            let kept = start.trim_start_matches('-');
            assert!(
                !kept.starts_with(&secret[..1]) && !start.contains(&secret[..4]),
                "{before}: {start}"
            );
        }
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
        let log = open(config.clone()).expect("open");
        let line = format!("{}\n", "x".repeat(255));
        for _ in 0..16 {
            log.write_line(line.as_bytes());
        }
        assert!(log.flush(GUARD));
        // The directory goes read-only: the rename of the full file fails.
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o500)).expect("chmod");
        let before = fs::metadata(&config.path).expect("meta").len();
        for _ in 0..100 {
            log.write_line(line.as_bytes());
        }
        assert!(log.flush(GUARD));
        assert_eq!(log.stats().state, LogFileState::Failing);
        let after = fs::metadata(&config.path).expect("meta").len();
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).expect("chmod back");
        assert!(after <= config.max_bytes, "{before} -> {after}");
        assert!(log.stats().dropped_lines >= 90, "{:?}", log.stats());
        // The next line, once the directory is writable, rotates and goes.
        log.write_line(line.as_bytes());
        assert!(log.flush(GUARD));
        assert!(config.rotated(1).exists());
        let stats = log.stats();
        assert_eq!(stats.state, LogFileState::Ok);
        // The log says how many are missing, before that line.
        let text = fs::read_to_string(&config.path).expect("read");
        let (told, rest) = text.split_once('\n').expect("two lines");
        assert_eq!(lost_lines(told), Some(stats.dropped_lines), "{text}");
        assert_eq!(rest, line);
    }

    /// The count of a line that says what is missing.
    fn lost_lines(line: &str) -> Option<u64> {
        let line: serde_json::Value = serde_json::from_str(line).ok()?;
        assert!(line["first_lost"].is_string() && line["last_lost"].is_string());
        line["lost_lines"].as_u64()
    }

    /// Goes on only when the test says so.
    #[derive(Debug, Default)]
    struct Hand(AtomicU64);

    impl Clock for Hand {
        fn now_utc(&self) -> OffsetDateTime {
            time::macros::datetime!(2030-01-01 00:00 UTC) + self.monotonic()
        }

        fn monotonic(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::Relaxed))
        }
    }

    /// A pipe in place of the file: nobody reads it, so a write to it does not
    /// come back once it is full.
    fn blocked(dir: &Path) -> (LogFileConfig, File) {
        let path = dir.join("p.log");
        let mode = rustix::fs::Mode::from_raw_mode(FILE_MODE);
        rustix::fs::mknodat(rustix::fs::CWD, &path, rustix::fs::FileType::Fifo, mode, 0)
            .expect("mkfifo");
        let reader = File::options().read(true).write(true).open(&path);
        let config = LogFileConfig {
            path,
            max_bytes: 1 << 30,
            keep: 1,
        };
        (config, reader.expect("pipe"))
    }

    #[test]
    fn a_file_that_does_not_answer_holds_up_nobody_and_the_gap_is_told_in_its_place() {
        for long in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let (config, mut reader) = blocked(dir.path());
            let clock = Arc::new(Hand::default());
            let log = LogFile::open(config, clock.clone()).expect("open");
            // Short lines meet the bound in lines, long ones that in bytes.
            let pad = "x".repeat(if long { 100_000 } else { 100 });
            let sent = if long { 200 } else { 2 * QUEUE_LINES as u64 };
            for i in 0..sent {
                log.write_line(format!("{i} {pad}\n").as_bytes());
            }
            let (lines, bytes, held) = {
                let queue = log.shared.queue();
                let held: usize = queue
                    .entries
                    .iter()
                    .map(|entry| match entry {
                        Entry::Line(line) => line.len(),
                        Entry::Lost(_) => 0,
                    })
                    .sum();
                (queue.lines, queue.bytes, held)
            };
            assert!(lines <= QUEUE_LINES && bytes <= QUEUE_BYTES);
            assert!(held <= bytes);
            let LogFileStats {
                dropped_lines: dropped,
                queued_lines: queued,
                ..
            } = log.stats();
            assert!(dropped > 0 && dropped < sent, "{dropped}");
            // The gap at the end is not a line (review cr-3au31i, th-1rd9ff).
            assert!(queued <= QUEUE_LINES as u64, "{queued}");
            assert!(!log.flush(Duration::from_millis(1)));

            // However slow the writer is, it is not stuck while the clock
            // stands. Once it stays at one entry, a step of the clock tells.
            assert_eq!(log.stats().state, LogFileState::Ok);
            let stuck = (0..3000).find_map(|_| {
                clock.0.fetch_add(STUCK_AFTER.as_secs(), Ordering::Relaxed);
                let stats = log.stats();
                if stats.state == LogFileState::Stuck {
                    return Some(stats);
                }
                std::thread::sleep(Duration::from_millis(20));
                None
            });
            let stuck = stuck.expect("the writer is stuck");
            assert!(stuck.stuck_secs >= Some(STUCK_AFTER.as_secs()));

            // It answers again.
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut text = Vec::new();
                let mut buffer = vec![0; 1 << 16];
                while !text.ends_with(b"the end\n") {
                    let n = reader.read(&mut buffer).expect("read");
                    text.extend_from_slice(&buffer[..n]);
                }
                let _ = tx.send(String::from_utf8(text).expect("UTF-8"));
            });
            assert!(log.flush(GUARD));
            log.write_line(b"the end\n");
            let text = rx.recv_timeout(GUARD).expect("the log");
            let mut next = 0;
            for line in text.lines().filter(|line| *line != "the end") {
                if let Some(lost) = lost_lines(line) {
                    next += lost;
                } else {
                    let (number, _) = line.split_once(' ').expect("a number");
                    assert_eq!(number.parse(), Ok(next), "out of order");
                    next += 1;
                }
            }
            assert_eq!(next, sent, "every line is there or told as missing");
            let stats = log.stats();
            assert_eq!(stats.dropped_lines, dropped);
            assert_eq!((stats.state, stats.stuck_secs), (LogFileState::Ok, None));
        }
    }

    #[test]
    fn a_registered_secret_never_reaches_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = config_of(dir.path().join("logs/p.log"));
        let log = open(config.clone()).expect("open");
        let secret = b"bn-mnt4-setup-secret-value-0123456789";
        teapot_core::redact::literal::register(secret).expect("register");
        log.write_line(b"{\"message\":\"setup bn-mnt4-setup-secret-value-0123456789 seen\"}\n");
        assert!(log.flush(GUARD));
        let text = fs::read_to_string(&config.path).expect("read");
        assert!(text.contains("setup "), "{text}");
        assert!(!text.contains("bn-mnt4-setup-secret"), "{text}");
    }
}
