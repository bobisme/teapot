//! What an engine does while it opens its project, for whoever waits
//! (bn-38jzk).
//!
//! An upgrade of a large project store takes minutes, and an engine answers
//! nobody before it is done. While it works, [`StartWatch`] writes a line that
//! says what is being done to standard error every [`EVERY`], and only when
//! the work moved since the last line. So a line is proof of progress: the
//! starter of a background engine waits as long as lines come
//! (`commands::proxy`, `wait_up`).
//!
//! That the work moves is seen without a word from it, so no migration can
//! forget to: the store counts its steps ([`teapot_store::progress`]: SQL
//! operations, bodies read, directory entries), and the process its bytes read
//! and written, which move in a checkpoint. A start with less to do than
//! [`EVERY`] says nothing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::clock::{Clock as _, SystemClock};

/// Time between two lines.
pub const EVERY: Duration = Duration::from_secs(2);

/// What every line starts with, for the one who reads them.
pub const PREFIX: &str = "teapot: starting: ";

/// Bytes read or written between two lines that are progress: more than the
/// watch's own.
const MOVED: u64 = 4096;

/// Lines written by this process.
static LINES: AtomicU64 = AtomicU64::new(0);

/// How many lines this process has written: it grows while an engine that
/// starts in this process gets on.
#[must_use]
pub fn lines() -> u64 {
    LINES.load(Ordering::Relaxed)
}

/// Whether the work moved since the last line.
#[derive(Debug, Default)]
struct Moves {
    doing: Option<String>,
    steps: u64,
    bytes: u64,
}

impl Moves {
    /// True, and remembered, when there is something to say again.
    fn moved(&mut self, doing: Option<&str>, steps: u64, bytes: u64) -> bool {
        let Some(doing) = doing else { return false };
        let moved = self.doing.as_deref() != Some(doing)
            || self.steps != steps
            || bytes.saturating_sub(self.bytes) >= MOVED;
        if moved {
            *self = Self {
                doing: Some(doing.to_owned()),
                steps,
                bytes,
            };
        }
        moved
    }
}

/// Bytes this process has read and written, in every system call; 0 when the
/// kernel does not say.
fn bytes() -> u64 {
    let text = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    text.lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(name, _)| matches!(*name, "rchar" | "wchar"))
        .filter_map(|(_, count)| count.parse::<u64>().ok())
        .sum()
}

#[derive(Debug, Default)]
struct Shared {
    /// What is being done, and whether the start is over.
    now: Mutex<(Option<String>, bool)>,
    ended: Condvar,
}

/// Says what the start does, from its making until it is dropped.
#[derive(Debug)]
pub struct StartWatch {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl StartWatch {
    /// Starts the watch. Without a thread for it nothing is said, and the
    /// start goes on.
    #[must_use]
    pub fn start() -> Self {
        let shared = Arc::new(Shared::default());
        let watched = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("teapot-start-watch".to_owned())
            .spawn(move || watch(&watched))
            .ok();
        Self { shared, thread }
    }

    /// What is done from here on.
    pub fn doing(&self, what: impl std::fmt::Display) {
        self.lock().0 = Some(what.to_string());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (Option<String>, bool)> {
        (self.shared.now.lock()).unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for StartWatch {
    /// After this no line comes, so an error said next is the last word.
    fn drop(&mut self) {
        self.lock().1 = true;
        self.shared.ended.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn watch(shared: &Shared) {
    let clock = SystemClock::shared();
    let began = clock.monotonic();
    let mut moves = Moves::default();
    let mut now = shared.now.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let (held, wait) = shared
            .ended
            .wait_timeout_while(now, EVERY, |(_, over)| !*over)
            .unwrap_or_else(PoisonError::into_inner);
        now = held;
        if !wait.timed_out() {
            return;
        }
        let steps = teapot_store::progress::steps();
        if let Some(doing) = &now.0
            && moves.moved(Some(doing), steps, bytes())
        {
            use std::io::Write as _;
            let line = format!(
                "{PREFIX}{doing} ({} s)\n",
                clock.monotonic().saturating_sub(began).as_secs()
            );
            // One write, so no other line comes between.
            let _ = std::io::stderr().write_all(line.as_bytes());
            LINES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_work_that_moved_is_said_again() {
        let mut moves = Moves::default();
        assert!(!moves.moved(None, 5, 0), "nothing to say");
        assert!(moves.moved(Some("a"), 5, 0), "the first word");
        assert!(!moves.moved(Some("a"), 5, 0), "it hangs");
        assert!(
            !moves.moved(Some("a"), 5, MOVED - 1),
            "the watch's own bytes"
        );
        assert!(moves.moved(Some("a"), 5, MOVED), "a checkpoint");
        assert!(moves.moved(Some("a"), 6, MOVED), "a step");
        assert!(moves.moved(Some("b"), 6, MOVED), "the next thing");
        assert!(!moves.moved(Some("b"), 6, MOVED));
    }

    #[test]
    fn the_kernel_counts_this_process_s_bytes() {
        let before = bytes();
        std::fs::read("/proc/self/exe").expect("this program"); // skip-guard: the test's own process
        assert!(bytes() - before >= MOVED);
    }
}
