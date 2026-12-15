//! A child's output, read on a thread, with its tail kept (bn-16vk).
//!
//! A test that starts a child with a piped stdout (often `script(1)` around
//! the TUI) reads the pipe on a thread, so the test can poll for text while
//! the child runs. The race: a test that sees the child exit and then reads
//! what the thread collected may read too early. The child is gone, but the
//! thread has not yet taken the last bytes from the pipe, and the test sees
//! an empty or a short output.
//!
//! The rule: after the child exits, wait for the reader to reach end of file
//! before reading the collected output. A pipe whose writers are all gone
//! always reaches it, so the wait is bounded only to turn a stuck reader (a
//! grandchild that kept the pipe open) into a failure instead of a hang.
//!
//! - [`PipeReader`]: the reader and its collected text. [`PipeReader::drain`]
//!   after the child exits.
//! - [`read_all`]: the whole of a pipe read once after the child exits (a
//!   child's stderr).
//! - [`join_within`]: the same bounded wait for a reader a test wrote itself
//!   (one that sends chunks down a channel): join it before draining the
//!   channel with `try_recv`, which does not wait for the thread.
//!
//! - [`ChunkReader`]: for a test that reacts to each chunk as it arrives (a
//!   marker-driven pty test: wait for a screen, send a key). A reader thread
//!   sends chunks down a channel and [`ChunkReader::recv_until`] waits for
//!   the next one against an overall deadline, so a child that stops writing
//!   without exiting fails the test with the output so far (bn-csp5). A
//!   blocking `read` loop on the test thread has no such bound. After the
//!   child is killed or gone, [`ChunkReader::drain`] takes the rest (bounded)
//!   in place of a `join_within` on a reader thread of the test's own.
//!
//! A reader that sends lines down a channel and is read until
//! `RecvTimeoutError::Disconnected` (or `rx.iter()`) needs neither: the
//! channel disconnects only when the thread has finished.

use std::io::Read;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a reader may take to reach end of file once the child is gone.
///
/// A reader that has the bytes needs microseconds; this is a hang guard for
/// a pipe something else still holds open, sized for a machine under a
/// parallel check.
pub const DRAIN_BOUND: Duration = Duration::from_secs(20);

/// The text a child's pipe delivered so far, read on a thread of its own.
///
/// Dropping it does not stop the thread: it ends when the pipe closes.
pub struct PipeReader {
    text: Arc<Mutex<String>>,
    thread: Option<JoinHandle<()>>,
}

impl PipeReader {
    /// Reads `pipe` until end of file, appending what it gets to the text.
    #[must_use]
    pub fn spawn(pipe: impl Read + Send + 'static) -> Self {
        Self::spawn_with(pipe, || {})
    }

    /// [`PipeReader::spawn`] with `before_store` run before each chunk is
    /// stored. For a test of a reader that is slow to take what a child
    /// wrote: sleep in it, or block it on a channel to hold the reader back
    /// for as long as the test needs.
    ///
    /// # Panics
    ///
    /// The reader thread panics when the text's lock is poisoned.
    #[must_use]
    pub fn spawn_with(
        mut pipe: impl Read + Send + 'static,
        mut before_store: impl FnMut() + Send + 'static,
    ) -> Self {
        let text = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&text);
        let thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                before_store();
                sink.lock()
                    .expect("lock")
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Self {
            text,
            thread: Some(thread),
        }
    }

    /// The text so far.
    ///
    /// # Panics
    ///
    /// When the text's lock is poisoned.
    #[must_use]
    pub fn text(&self) -> String {
        self.text.lock().expect("lock").clone()
    }

    /// Waits until the pipe has reached end of file and everything it
    /// delivered is in [`PipeReader::text`]: call it after the child exits,
    /// before reading the text for the last time. Waits at most
    /// [`DRAIN_BOUND`].
    ///
    /// # Panics
    ///
    /// When the pipe is still open after the bound.
    pub fn drain(&mut self) {
        self.drain_within(DRAIN_BOUND);
    }

    /// [`PipeReader::drain`] with a bound of the caller's choice. Does
    /// nothing when the reader was drained before.
    ///
    /// # Panics
    ///
    /// When the pipe is still open after `bound`.
    pub fn drain_within(&mut self, bound: Duration) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        let deadline = Instant::now() + bound;
        while !thread.is_finished() {
            assert!(
                Instant::now() < deadline,
                "the child's output did not reach end of file within {bound:?} \
                 (something still holds the pipe); collected so far: {:?}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        thread.join().expect("the pipe reader panicked");
    }
}

/// What [`ChunkReader::recv_until`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Chunk {
    /// The next bytes the pipe delivered.
    Data(Vec<u8>),
    /// The pipe reached end of file (or a read failed): no more bytes come.
    Eof,
    /// The deadline passed with the pipe open and nothing to read.
    TimedOut,
}

/// A child's pipe read on a thread that sends each chunk down a channel.
///
/// For a test that reacts to output as it arrives. The test thread never
/// blocks on the pipe: it waits on the channel until an overall deadline.
/// The thread ends at end of file, or when the reader is dropped and the
/// next chunk finds the channel closed.
pub struct ChunkReader {
    rx: Receiver<Vec<u8>>,
}

impl ChunkReader {
    /// Reads `pipe` on a new thread, one chunk (up to 4096 bytes) at a time.
    #[must_use]
    pub fn spawn(mut pipe: impl Read + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self { rx }
    }

    /// The next chunk, waiting no later than `deadline`.
    ///
    /// [`Chunk::Eof`] comes only after the thread has taken every byte, so
    /// no output is lost after a child exits.
    #[must_use]
    pub fn recv_until(&self, deadline: Instant) -> Chunk {
        match self
            .rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(bytes) => Chunk::Data(bytes),
            Err(RecvTimeoutError::Disconnected) => Chunk::Eof,
            Err(RecvTimeoutError::Timeout) => Chunk::TimedOut,
        }
    }

    /// Everything the pipe still delivers until end of file, in at most
    /// `bound`: call it after the child is killed or has exited, so the
    /// reader thread has ended and its last bytes are in hand (bn-16vk).
    /// Returns at once when end of file was already seen.
    ///
    /// # Panics
    ///
    /// When the pipe is still open after `bound` (something else holds it);
    /// the message has the bytes that did arrive.
    #[must_use]
    pub fn drain(&self, bound: Duration) -> Vec<u8> {
        let deadline = Instant::now() + bound;
        let mut rest = Vec::new();
        loop {
            match self.recv_until(deadline) {
                Chunk::Data(bytes) => rest.extend(bytes),
                Chunk::Eof => return rest,
                Chunk::TimedOut => panic!(
                    "the child's output did not reach end of file within {bound:?} \
                     (something still holds the pipe); collected so far: {:?}",
                    String::from_utf8_lossy(&rest)
                ),
            }
        }
    }
}

/// Everything `pipe` delivers until end of file, in at most [`DRAIN_BOUND`].
///
/// For a child's stderr (or any pipe) read once after the child exits.
/// `read_to_string` on the pipe would wait for as long as a grandchild
/// holds it.
///
/// # Panics
///
/// When the pipe is still open after the bound.
#[must_use]
pub fn read_all(pipe: impl Read + Send + 'static) -> String {
    let mut reader = PipeReader::spawn(pipe);
    reader.drain();
    reader.text()
}

/// Joins `thread`, waiting at most `bound`; its result.
///
/// # Panics
///
/// When the thread has not ended after `bound` (the message names `what`),
/// or when it panicked.
#[allow(clippy::must_use_candidate)] // most threads return `()`
pub fn join_within<T>(thread: JoinHandle<T>, bound: Duration, what: &str) -> T {
    let deadline = Instant::now() + bound;
    while !thread.is_finished() {
        assert!(
            Instant::now() < deadline,
            "{what} did not end within {bound:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    thread.join().unwrap_or_else(|_| panic!("{what} panicked"))
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    use super::*;

    /// A child that writes at once and exits.
    fn writes_and_exits() -> std::process::Child {
        Command::new("sh")
            .args(["-c", "printf 'hello'; printf ' world'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs")
    }

    /// The race, made certain: the reader is held back until the test lets
    /// it go. Read as the tests did before bn-16vk (the child is gone, read
    /// the text), the output is empty. After `drain`, it is whole.
    #[test]
    fn drain_waits_for_a_reader_that_is_behind_a_child_that_exited() {
        let mut child = writes_and_exits();
        let (release, held) = mpsc::channel::<()>();
        let mut reader = PipeReader::spawn_with(child.stdout.take().expect("stdout"), move || {
            let _ = held.recv();
        });
        child.wait().expect("the child exits");
        assert_eq!(reader.text(), "", "the reader is held: a read now loses it");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            // Held for the first chunk; a later chunk finds the channel
            // closed and goes on.
            let _ = release.send(());
        });
        reader.drain();
        releaser.join().expect("releaser");
        assert_eq!(reader.text(), "hello world");
        // A second drain is a no-op.
        reader.drain();
    }

    /// The same with a reader that sleeps over every chunk, repeated: no
    /// run may lose a byte.
    #[test]
    fn drain_keeps_every_byte_of_many_children_that_exit_at_once() {
        for _ in 0..50 {
            let mut child = writes_and_exits();
            let mut reader = PipeReader::spawn_with(child.stdout.take().expect("stdout"), || {
                std::thread::sleep(Duration::from_millis(2));
            });
            child.wait().expect("the child exits");
            reader.drain();
            assert_eq!(reader.text(), "hello world");
        }
    }

    /// A pipe that something still holds open is a failure, not a hang.
    #[test]
    fn drain_is_bounded_when_the_pipe_stays_open() {
        let mut child = Command::new("sh")
            .args(["-c", "printf partial; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let mut reader = PipeReader::spawn(child.stdout.take().expect("stdout"));
        let began = Instant::now();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reader.drain_within(Duration::from_millis(200));
        }));
        let _ = child.kill();
        let _ = child.wait();
        let message = failed
            .expect_err("a pipe still open must fail the drain")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(
            message.contains("did not reach end of file") && message.contains("partial"),
            "{message}"
        );
        assert!(began.elapsed() < Duration::from_secs(10), "bounded");
    }

    /// A child that writes, then stops writing without exiting. A blocking
    /// `read` loop would wait the 30 s of the sleep (or forever); the chunk
    /// reader reports the timeout at the deadline, and the text so far.
    #[test]
    fn chunk_reader_times_out_on_a_child_that_stops_writing() {
        let mut child = Command::new("sh")
            .args(["-c", "printf partial; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let reader = ChunkReader::spawn(child.stdout.take().expect("stdout"));
        let began = Instant::now();
        let deadline = began + Duration::from_millis(300);
        assert_eq!(
            reader.recv_until(deadline),
            Chunk::Data(b"partial".to_vec())
        );
        assert_eq!(reader.recv_until(deadline), Chunk::TimedOut);
        let _ = child.kill();
        let _ = child.wait();
        assert!(began.elapsed() < Duration::from_secs(10), "bounded");
    }

    /// `drain` takes what is left once the child is gone, and fails (with
    /// the bytes so far) a pipe that something still holds open.
    #[test]
    fn chunk_reader_drain_takes_the_rest_and_is_bounded() {
        let mut child = writes_and_exits();
        let reader = ChunkReader::spawn(child.stdout.take().expect("stdout"));
        child.wait().expect("the child exits");
        assert_eq!(reader.drain(Duration::from_secs(20)), b"hello world");
        // After end of file a second drain is empty and instant.
        assert_eq!(reader.drain(Duration::from_millis(1)), Vec::<u8>::new());

        let mut child = Command::new("sh")
            .args(["-c", "printf partial; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let reader = ChunkReader::spawn(child.stdout.take().expect("stdout"));
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = reader.drain(Duration::from_millis(200));
        }));
        let _ = child.kill();
        let _ = child.wait();
        let message = failed
            .expect_err("a pipe still open must fail the drain")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(
            message.contains("did not reach end of file") && message.contains("partial"),
            "{message}"
        );
    }

    /// Eof arrives after the last chunk, never before it.
    #[test]
    fn chunk_reader_delivers_everything_then_eof() {
        let mut child = writes_and_exits();
        let reader = ChunkReader::spawn(child.stdout.take().expect("stdout"));
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut got = Vec::new();
        loop {
            match reader.recv_until(deadline) {
                Chunk::Data(bytes) => got.extend(bytes),
                Chunk::Eof => break,
                Chunk::TimedOut => panic!("timed out: {got:?}"),
            }
        }
        child.wait().expect("the child exits");
        assert_eq!(got, b"hello world");
    }

    #[test]
    fn join_within_returns_the_result_and_fails_a_thread_that_does_not_end() {
        let quick = std::thread::spawn(|| 7);
        assert_eq!(join_within(quick, Duration::from_secs(5), "quick"), 7);

        let (end, wait) = mpsc::channel::<()>();
        let stuck = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            join_within(stuck, Duration::from_millis(100), "the stuck thread");
        }));
        drop(end);
        assert!(failed.is_err());
    }
}
