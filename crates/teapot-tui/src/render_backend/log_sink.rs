//! The one-writer rule: the in-app log buffer; engine and TUI logs go to the
//! rotating file (bn-1du) and here, never to the terminal.
//!
//! While the TUI runs, the terminal belongs to the render loop. A log line
//! printed to standard error in the middle of a frame corrupts the screen,
//! and on a shared screen it may show a value meant only for the log file.
//! So, in a process that runs the TUI:
//!
//! - every `tracing` event (engine, store, TUI) goes to the subscriber that
//!   [`install`] sets: the engine's own subscriber from
//!   `teapot_engine::obs::log::build` (the size-capped file), built with
//!   `LogOptions { stderr: false, .. }`, wrapped with a [`LogLayer`] that
//!   copies each line into a [`LogBuffer`] for the in-app log view (bn-pcp);
//! - with no engine in the process (attached mode), [`install_buffer_only`]
//!   keeps the TUI's own lines in the buffer;
//! - ftui's `Cmd::Log` is not exposed by [`super::program::Cmd`], and nothing
//!   in `teapot-tui` uses `println!`, `eprintln!`, `dbg!` or `std::io::stdout`
//!   / `stderr` (a test in `tests/sim/backend.rs` checks the sources).
//!
//! The pty test in `tests/sim/backend.rs` runs a program on a real terminal
//! with the engine's subscriber routed through here, logs from another thread
//! while it runs, and checks that the line is in the file and the buffer and
//! not in the terminal output.
//!
//! Not covered: bytes written to file descriptor 2 by code outside Rust's
//! `tracing` (a C library, a panic message); redirecting the descriptor needs
//! `dup2`, which this crate does not do.
//!
//! What a line may carry is the engine's rule (`teapot_engine::obs::mask`);
//! the buffer additionally escapes every control character, so a line shown
//! in the log view cannot carry a terminal escape.
//!
//! Owner: bn-12r.

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, MutexGuard};

use tracing::field::{Field, Visit};
use tracing::{Event as TracingEvent, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// How many lines a buffer keeps by default.
pub const DEFAULT_CAPACITY: usize = 2_000;

/// Most bytes of one line's text; the rest is cut and marked with `…`.
pub const MAX_LINE_BYTES: usize = 1_024;

/// A log line's level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Something failed.
    Error,
    /// Something is wrong but work goes on.
    Warn,
    /// Normal operation.
    Info,
    /// Detail for debugging.
    Debug,
    /// Fine detail.
    Trace,
}

impl Level {
    /// The level's name in lower case.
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

    const fn from_tracing(level: tracing::Level) -> Self {
        match level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            tracing::Level::DEBUG => Self::Debug,
            tracing::Level::TRACE => Self::Trace,
        }
    }

    const fn to_tracing(self) -> tracing::Level {
        match self {
            Self::Error => tracing::Level::ERROR,
            Self::Warn => tracing::Level::WARN,
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
            Self::Trace => tracing::Level::TRACE,
        }
    }
}

/// One line in the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Position in the stream of lines, from 1; never reused.
    pub seq: u64,
    /// Level.
    pub level: Level,
    /// Where it came from (`teapot_engine::relay`).
    pub target: String,
    /// The message and its fields (`message k=v k=v`), escaped.
    pub text: String,
}

#[derive(Debug)]
struct Ring {
    lines: VecDeque<LogLine>,
    capacity: usize,
    next_seq: u64,
    dropped: u64,
}

/// The in-app log: the newest lines, bounded. Cheap to clone (shared).
#[derive(Debug, Clone)]
pub struct LogBuffer {
    ring: Arc<Mutex<Ring>>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl LogBuffer {
    /// A buffer that keeps the newest `capacity` lines (at least one).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            ring: Arc::new(Mutex::new(Ring {
                lines: VecDeque::with_capacity(capacity.min(DEFAULT_CAPACITY)),
                capacity,
                next_seq: 1,
                dropped: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Ring> {
        // A panic while holding the lock leaves the ring consistent (every
        // change is one push or pop), so a poisoned lock is still usable.
        self.ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds a line; the oldest goes when the buffer is full. `text` is
    /// escaped and cut to [`MAX_LINE_BYTES`].
    pub fn push(&self, level: Level, target: &str, text: &str) {
        let line_text = escape(text);
        let mut ring = self.lock();
        let seq = ring.next_seq;
        ring.next_seq += 1;
        if ring.lines.len() == ring.capacity {
            ring.lines.pop_front();
            ring.dropped += 1;
        }
        ring.lines.push_back(LogLine {
            seq,
            level,
            target: escape(target),
            text: line_text,
        });
    }

    /// Every line kept, oldest first.
    #[must_use]
    pub fn lines(&self) -> Vec<LogLine> {
        self.lock().lines.iter().cloned().collect()
    }

    /// The lines after `seq`, oldest first (all of them for 0). If lines
    /// after `seq` were already dropped, the result starts at the oldest kept.
    #[must_use]
    pub fn lines_after(&self, seq: u64) -> Vec<LogLine> {
        self.lock()
            .lines
            .iter()
            .filter(|l| l.seq > seq)
            .cloned()
            .collect()
    }

    /// The `seq` of the newest line (0 when none has been pushed).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.lock().next_seq - 1
    }

    /// How many lines were dropped to stay within capacity.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }
}

/// `text` with control, invisible and reordering characters as `\u{..}`
/// (newline as `\n`), cut to [`MAX_LINE_BYTES`].
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_LINE_BYTES));
    for c in text.chars() {
        if out.len() >= MAX_LINE_BYTES {
            out.push('…');
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push(' '),
            c if c.is_control() || super::surface::needs_escape(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Collects an event's message and fields as `message k=v k=v`.
#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.rest, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.rest, " {}={value:?}", field.name());
        }
    }
}

/// A `tracing` layer that copies each event it sees into a [`LogBuffer`].
///
/// It works over any subscriber (`LogLayer::with_subscriber(inner)`), so the
/// engine's subscriber can stay opaque. It filters nothing itself beyond
/// `max_level`: what the inner subscriber disables never reaches it.
#[derive(Debug, Clone)]
pub struct LogLayer {
    buffer: LogBuffer,
    max_level: Level,
}

impl LogLayer {
    /// A layer feeding `buffer` with events at `max_level` or more severe.
    #[must_use]
    pub const fn new(buffer: LogBuffer, max_level: Level) -> Self {
        Self { buffer, max_level }
    }
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _: Context<'_, S>) -> bool {
        *metadata.level() <= self.max_level.to_tracing()
    }

    fn on_event(&self, event: &TracingEvent<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() > self.max_level.to_tracing() {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        fields.message.push_str(&fields.rest);
        self.buffer.push(
            Level::from_tracing(*meta.level()),
            meta.target(),
            &fields.message,
        );
    }
}

/// Logging could not be routed.
#[derive(Debug, thiserror::Error)]
pub enum LogSinkError {
    /// A process-wide subscriber is already set (logging was set up twice,
    /// or by a test harness).
    #[error("logging is already set up in this process")]
    AlreadyInstalled,
}

/// `inner` with a [`LogLayer`] on top: what [`install`] installs, for tests
/// that use `tracing::subscriber::with_default`.
pub fn route<S>(inner: S, buffer: &LogBuffer) -> impl Subscriber + Send + Sync + 'static
where
    S: Subscriber + Send + Sync + 'static,
{
    LogLayer::new(buffer.clone(), Level::Trace).with_subscriber(inner)
}

/// Makes `inner` (the engine's file subscriber, built with
/// `stderr: false`) plus a copy into `buffer` the process-wide subscriber.
/// Call it before [`super::program::run`] takes the terminal.
///
/// # Errors
///
/// [`LogSinkError::AlreadyInstalled`] when a subscriber is already set.
pub fn install<S>(inner: S, buffer: &LogBuffer) -> Result<(), LogSinkError>
where
    S: Subscriber + Send + Sync + 'static,
{
    tracing::subscriber::set_global_default(route(inner, buffer))
        .map_err(|_| LogSinkError::AlreadyInstalled)
}

/// Sends every `tracing` event at `max_level` or more severe to `buffer`
/// only: for a TUI attached to an engine in another process, which writes
/// its own log file.
///
/// # Errors
///
/// [`LogSinkError::AlreadyInstalled`] when a subscriber is already set.
pub fn install_buffer_only(buffer: &LogBuffer, max_level: Level) -> Result<(), LogSinkError> {
    let subscriber =
        LogLayer::new(buffer.clone(), max_level).with_subscriber(tracing_subscriber::registry());
    tracing::subscriber::set_global_default(subscriber).map_err(|_| LogSinkError::AlreadyInstalled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buffer_is_bounded_and_counts_what_it_dropped() {
        let b = LogBuffer::new(3);
        for i in 0..5 {
            b.push(Level::Info, "t", &format!("line {i}"));
        }
        let lines = b.lines();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].text, "line 2");
        assert_eq!(lines[0].seq, 3);
        assert_eq!(b.last_seq(), 5);
        assert_eq!(b.dropped(), 2);
        assert_eq!(b.lines_after(4).len(), 1);
        assert_eq!(b.lines_after(0).len(), 3);
    }

    #[test]
    fn lines_are_escaped_and_cut() {
        let b = LogBuffer::new(4);
        b.push(Level::Warn, "t", "a\x1b[2Jb\nc\u{202e}d");
        assert_eq!(b.lines()[0].text, "a\\u{1b}[2Jb\\nc\\u{202e}d");
        b.push(Level::Warn, "t", &"x".repeat(5_000));
        let long = &b.lines()[1].text;
        assert!(long.len() <= MAX_LINE_BYTES + '…'.len_utf8());
        assert!(long.ends_with('…'));
    }

    #[test]
    fn the_layer_copies_events_with_their_fields() {
        let b = LogBuffer::new(10);
        let subscriber = route(tracing_subscriber::registry(), &b);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "teapot_engine::relay", connection = 7_u64, "closed");
            tracing::trace!(target: "teapot_engine::relay", "fine");
        });
        let lines = b.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].level, Level::Info);
        assert_eq!(lines[0].target, "teapot_engine::relay");
        assert_eq!(lines[0].text, "closed connection=7");
    }

    #[test]
    fn max_level_filters() {
        let b = LogBuffer::new(10);
        let subscriber =
            LogLayer::new(b.clone(), Level::Warn).with_subscriber(tracing_subscriber::registry());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("dropped");
            tracing::warn!("kept");
        });
        assert_eq!(b.lines().len(), 1);
        assert_eq!(b.lines()[0].text, "kept");
    }

    /// bn-y6tby: a log line is escaped with the shared set: a control
    /// character and a hidden one are named, never drawn.
    #[test]
    fn a_log_line_names_control_and_hidden_characters() {
        let b = LogBuffer::new(3);
        b.push(Level::Info, "t", "a\u{1b}[31mb\u{200b}c\u{202e}d\te");
        let text = &b.lines()[0].text;
        assert_eq!(text, "a\\u{1b}[31mb\\u{200b}c\\u{202e}d e");
    }
}
