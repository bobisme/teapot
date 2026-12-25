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
//!   Past its deadline `recv_until` returns nothing, even a queued chunk. The
//!   chunks in all are held to the same budget as lines (below): each is
//!   charged its bytes plus [`CHUNK_COST`], and a pipe that never stops
//!   writing ends in [`Chunk::Overflow`] (bn-wy4s4).
//!
//! - [`LineReader`]: the same for a child that prints one line at a time (a
//!   `READY <port>` line, a JSON frame per line). A reader thread frames the
//!   pipe into lines and sends each down a channel; [`LineReader::recv_until`]
//!   waits for the next line against a deadline and [`LineReader::drain`]
//!   takes the rest (bounded). A wait returns nothing once its deadline has
//!   passed, even with lines queued, so a child that never stops writing
//!   cannot keep a loop going; a line is cut at a cap and the lines in all are
//!   held to a budget of their text plus a charge for each, so it cannot grow
//!   the test's memory either (bn-3m07e). Use it in place of a hand-written
//!   `BufReader::lines` thread, whose wait is `recv_timeout` on a channel
//!   with no `drain` after the child exits.
//!
//! One budget serves all three readers ([`MAX_TOTAL`]): what a reader holds
//! is charged item by item (the size it is stored at, after decoding, plus a
//! fixed cost for the item itself), and a pipe that would pass it is closed.
//! [`PipeReader`] (the collected text) and [`read_all`] (stderr) are held to
//! it too: past it, [`PipeReader::drain`] fails. [`PipeReader::text`] and a
//! reader's failure message copy what is held (a message shows only its last
//! 2000 bytes).
//!
//! Text is decoded lossily: a byte that is not UTF-8 becomes U+FFFD, and a
//! character split across two reads becomes two of them. So a test's
//! `contains` on a line or on the text can match output that was not valid
//! UTF-8 (`tui-1\xff` contains `tui-1`). A test that must reject malformed
//! output reads bytes with [`ChunkReader`] and checks them itself.
//!
//! A reader that sends lines down a channel and is read until
//! `RecvTimeoutError::Disconnected` (or `rx.iter()`) needs neither: the
//! channel disconnects only when the thread has finished. `try_recv` and
//! `try_iter` after the child exits do not wait: use [`LineReader`].

use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a reader may take to reach end of file once the child is gone.
///
/// A reader that has the bytes needs microseconds; this is a hang guard for
/// a pipe something else still holds open, sized for a machine under a
/// parallel check.
pub const DRAIN_BOUND: Duration = Duration::from_secs(20);

/// What a reader charges against its budget for each chunk, on top of its bytes.
///
/// The same fixed charge as a line ([`LINE_COST`], 64 bytes): a chunk is a
/// `Vec<u8>` (24 bytes) in the channel (a slot and its link) and the
/// allocator's header.
pub const CHUNK_COST: usize = LINE_COST;

/// How much of a reader's text a failure message shows.
const TAIL: usize = 2000;

/// The last [`TAIL`] bytes of `text` (from a character boundary), so that a
/// message about a flood is short.
fn tail(text: &str) -> &str {
    let mut from = text.len().saturating_sub(TAIL);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    &text[from..]
}

/// The budget of a reader: what it holds, each item charged the size it is
/// stored at and a fixed cost, against a total. The one mechanism of
/// [`LineReader`], [`ChunkReader`] and [`PipeReader`].
///
/// The size is that of the representation kept, after any decoding: the bytes
/// of a chunk, the text of a line or of the collected output. Charged before
/// decoding, a pipe of invalid UTF-8 would hold three times its budget.
struct Budget {
    total: usize,
    so_far: usize,
}

impl Budget {
    const fn new(total: usize) -> Self {
        Self { total, so_far: 0 }
    }

    /// Charges an item of `size` bytes and `cost` more. False, with nothing
    /// charged, when that would pass the total: the reader stops then.
    const fn charge(&mut self, size: usize, cost: usize) -> bool {
        let next = self.so_far.saturating_add(size).saturating_add(cost);
        if next > self.total {
            return false;
        }
        self.so_far = next;
        true
    }
}

/// The text a child's pipe delivered so far, read on a thread of its own.
///
/// Dropping it does not stop the thread: it ends when the pipe closes.
///
/// The text is held to the reader's budget ([`MAX_TOTAL`] unless set): each
/// chunk is charged its bytes plus [`CHUNK_COST`], and a pipe that would pass
/// it is closed and [`PipeReader::overflowed`] is true. The text so far stays.
pub struct PipeReader {
    text: Arc<Mutex<String>>,
    overflowed: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PipeReader {
    /// Reads `pipe` until end of file, appending what it gets to the text.
    #[must_use]
    pub fn spawn(pipe: impl Read + Send + 'static) -> Self {
        Self::spawn_with(pipe, || {})
    }

    /// [`PipeReader::spawn`] with a budget of the caller's choice (see
    /// [`CHUNK_COST`]).
    #[must_use]
    pub fn spawn_limited(pipe: impl Read + Send + 'static, total: usize) -> Self {
        Self::start(pipe, total, || {})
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
        pipe: impl Read + Send + 'static,
        before_store: impl FnMut() + Send + 'static,
    ) -> Self {
        Self::start(pipe, MAX_TOTAL, before_store)
    }

    fn start(
        mut pipe: impl Read + Send + 'static,
        total: usize,
        mut before_store: impl FnMut() + Send + 'static,
    ) -> Self {
        let text = Arc::new(Mutex::new(String::new()));
        let overflowed = Arc::new(AtomicBool::new(false));
        let sink = Arc::clone(&text);
        let over = Arc::clone(&overflowed);
        let thread = std::thread::spawn(move || {
            let mut budget = Budget::new(total);
            let mut buf = [0_u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                // What is held is the decoded text (a byte that is not UTF-8
                // becomes three), so that is what is charged, before it is
                // stored.
                let piece = String::from_utf8_lossy(&buf[..n]);
                if !budget.charge(piece.len(), CHUNK_COST) {
                    over.store(true, Ordering::SeqCst);
                    break;
                }
                before_store();
                sink.lock().expect("lock").push_str(&piece);
            }
        });
        Self {
            text,
            overflowed,
            thread: Some(thread),
        }
    }

    /// True when the pipe passed the reader's budget: the reader stopped and
    /// closed the pipe, and the text ends where the budget did.
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.overflowed.load(Ordering::SeqCst)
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
    /// When the pipe is still open after the bound, or passed the budget.
    pub fn drain(&mut self) {
        self.drain_within(DRAIN_BOUND);
    }

    /// [`PipeReader::drain`] with a bound of the caller's choice. Does
    /// nothing when the reader was drained before.
    ///
    /// # Panics
    ///
    /// When the pipe is still open after `bound`, or passed the budget.
    pub fn drain_within(&mut self, bound: Duration) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        let deadline = Instant::now() + bound;
        while !thread.is_finished() {
            assert!(
                Instant::now() < deadline,
                "the child's output did not reach end of file within {bound:?} \
                 (something still holds the pipe); the last of what was collected: {:?}",
                tail(&self.text())
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        thread.join().expect("the pipe reader panicked");
        let collected = self.text.lock().expect("lock").len();
        assert!(
            !self.overflowed(),
            "the child's output passed the reader's budget (total cap); \
             {collected} bytes collected"
        );
    }
}

/// What a bounded wait on a reader's channel found (shared by
/// [`ChunkReader`] and [`LineReader`]).
enum Next<T> {
    Item(T),
    /// The reader thread ended and everything it sent was taken.
    Closed,
    /// The deadline passed.
    Late,
}

/// The channel of a reader thread, read against an absolute deadline.
struct Queue<T> {
    rx: Receiver<T>,
    /// An item taken to learn whether the reader ended, after the deadline:
    /// it is not returned then, but the next wait gets it first.
    held: Mutex<Option<T>>,
}

impl<T> Queue<T> {
    const fn new(rx: Receiver<T>) -> Self {
        Self {
            rx,
            held: Mutex::new(None),
        }
    }

    /// The next item, waiting no later than `deadline`.
    ///
    /// The deadline is checked first: once it has passed, nothing is
    /// returned (not even an item already queued), so a pipe that never
    /// stops writing cannot keep a loop on this wait going past its
    /// deadline. Only an ended reader is still reported, as `Closed`.
    fn next_before(&self, deadline: Instant) -> Next<T> {
        let now = Instant::now();
        if now >= deadline {
            return self.past_deadline();
        }
        let held = self.held.lock().expect("lock").take();
        if let Some(item) = held {
            return Next::Item(item);
        }
        match self.rx.recv_timeout(deadline - now) {
            Ok(item) => Next::Item(item),
            Err(RecvTimeoutError::Disconnected) => Next::Closed,
            Err(RecvTimeoutError::Timeout) => Next::Late,
        }
    }

    /// The answer after the deadline: `Late`, or `Closed` for a reader that
    /// ended with nothing left. An item found while looking is held.
    fn past_deadline(&self) -> Next<T> {
        let mut held = self.held.lock().expect("lock");
        if held.is_none() {
            match self.rx.try_recv() {
                Ok(item) => *held = Some(item),
                Err(TryRecvError::Disconnected) => return Next::Closed,
                Err(TryRecvError::Empty) => {}
            }
        }
        Next::Late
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
    /// The chunks delivered, each charged its bytes and [`CHUNK_COST`], would
    /// pass the budget ([`MAX_TOTAL`]): the reader stopped and closed the
    /// pipe, and this chunk and every later one are lost. Then [`Chunk::Eof`].
    Overflow,
}

/// What the chunk reader thread sends: a chunk, or the end it makes of a flood.
enum SentChunk {
    Data(Vec<u8>),
    Overflow,
}

/// A child's pipe read on a thread that sends each chunk down a channel.
///
/// For a test that reacts to output as it arrives. The test thread never
/// blocks on the pipe: it waits on the channel until an overall deadline.
/// The thread ends at end of file, or when the reader is dropped and the
/// next chunk finds the channel closed.
pub struct ChunkReader {
    rx: Queue<SentChunk>,
}

impl ChunkReader {
    /// Reads `pipe` on a new thread, one chunk (up to 4096 bytes) at a time,
    /// [`MAX_TOTAL`] bytes in all (each chunk charged [`CHUNK_COST`] too).
    #[must_use]
    pub fn spawn(pipe: impl Read + Send + 'static) -> Self {
        Self::spawn_limited(pipe, MAX_TOTAL)
    }

    /// [`ChunkReader::spawn`] with a budget of the caller's choice: when the
    /// chunks sent (each charged its bytes and [`CHUNK_COST`]) would pass
    /// `total`, the reader sends [`Chunk::Overflow`] instead and stops.
    #[must_use]
    pub fn spawn_limited(mut pipe: impl Read + Send + 'static, total: usize) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut budget = Budget::new(total);
            let mut buf = [0_u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if !budget.charge(n, CHUNK_COST) {
                    let _ = tx.send(SentChunk::Overflow);
                    break;
                }
                if tx.send(SentChunk::Data(buf[..n].to_vec())).is_err() {
                    break;
                }
            }
        });
        Self { rx: Queue::new(rx) }
    }

    /// The next chunk, waiting no later than `deadline`.
    ///
    /// [`Chunk::Eof`] comes only after the thread has taken every byte, so
    /// no output is lost after a child exits.
    #[must_use]
    pub fn recv_until(&self, deadline: Instant) -> Chunk {
        match self.rx.next_before(deadline) {
            Next::Item(SentChunk::Data(bytes)) => Chunk::Data(bytes),
            Next::Item(SentChunk::Overflow) => Chunk::Overflow,
            Next::Closed => Chunk::Eof,
            Next::Late => Chunk::TimedOut,
        }
    }

    /// Everything the pipe still delivers until end of file, in at most
    /// `bound`: call it after the child is killed or has exited, so the
    /// reader thread has ended and its last bytes are in hand (bn-16vk).
    /// Returns at once when end of file was already seen.
    ///
    /// # Panics
    ///
    /// When the pipe is still open after `bound` (something else holds it)
    /// or the reader overflowed; the message has the bytes that did arrive.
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
                     (something still holds the pipe); the last of what was collected: {:?}",
                    tail(&String::from_utf8_lossy(&rest))
                ),
                Chunk::Overflow => panic!(
                    "the child's output passed the reader's budget (total cap); \
                     {} bytes so far",
                    rest.len()
                ),
            }
        }
    }
}

/// The longest line a [`LineReader`] keeps, unless the test asks for another
/// (see [`LineReader::spawn_capped`]). No test line comes near it.
pub const MAX_LINE: usize = 1 << 20;

/// What a [`LineReader`] charges against its budget for each line, on top of
/// the line's text: 64 bytes.
///
/// A line is a `String` (24 bytes) in the channel (a slot and its link, about
/// 32) and then in the test's `Vec`, plus the allocator's header for a
/// non-empty one, so an empty line holds about this much. The charge makes
/// the budget a bound on memory and not only on text: a pipe of nothing but
/// newlines costs 64 bytes a line, and ends at `Overflow` after
/// `MAX_TOTAL / LINE_COST` (about a million) lines, not after 64 M of them.
pub const LINE_COST: usize = 64;

/// The budget of a [`LineReader`]: 64 MiB, the text of every line it delivers
/// plus [`LINE_COST`] for each ([`LineReader::spawn_limited`] sets another).
///
/// It bounds the memory of the reader whatever the test does with the lines
/// (queued, collected by `drain`, kept by a loop). The worst case is the
/// budget itself, 64 MiB, and under 100 MiB at the moment a collecting `Vec`
/// grows. There is no separate cap on the number of lines: the charge on each
/// bounds it.
pub const MAX_TOTAL: usize = 64 << 20;

/// What a line over the cap ends in: the first `cap` bytes of it, then this.
pub const CUT_MARK: &str = " [line cut at the cap]";

/// What [`LineReader::recv_until`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// The next line, without its `\n` (and a `\r` before it). The last line
    /// of a pipe that ends without a newline comes too. A line over the cap
    /// is cut and ends in [`CUT_MARK`].
    Text(String),
    /// The lines delivered, each charged its text and [`LINE_COST`], would pass
    /// the budget ([`MAX_TOTAL`]): the reader stopped and closed the pipe, and
    /// this line and every later one are lost. Then [`Line::Eof`].
    Overflow,
    /// The pipe reached end of file (or a read failed) and every line was
    /// taken: no more come.
    Eof,
    /// The deadline passed. Once it has, no line is returned, even one
    /// already queued; give a later deadline to take it.
    TimedOut,
}

/// What the reader thread sends: a line, or the end it makes of a flood.
enum Sent {
    Line(String),
    Overflow,
}

/// A child's pipe framed into lines on a thread that sends each line down a
/// channel.
///
/// [`ChunkReader`] for a child that prints lines. The test thread never
/// blocks on the pipe: it waits on the channel until a deadline. The thread
/// ends at end of file, or when the reader is dropped and the next line finds
/// the channel closed.
///
/// A line is held whole until its newline arrives, so a child that writes
/// half a line and stops gives [`Line::TimedOut`], not the half. Three
/// bounds hold, so a child that never stops writing cannot hang the test or
/// grow its memory: the deadline of each wait (checked before a queued line
/// is returned), the cap on one line, and the budget for all the lines (text plus [`LINE_COST`] each).
pub struct LineReader {
    rx: Queue<Sent>,
}

impl LineReader {
    /// Reads `pipe` on a new thread, lines of at most [`MAX_LINE`] bytes and
    /// [`MAX_TOTAL`] bytes in all.
    #[must_use]
    pub fn spawn(pipe: impl Read + Send + 'static) -> Self {
        Self::spawn_limited(pipe, MAX_LINE, MAX_TOTAL)
    }

    /// [`LineReader::spawn`] with a line cap of the caller's choice: a line
    /// over `cap` bytes (not counting the newline) is cut there, the rest of
    /// it is read and dropped, and what is sent ends in [`CUT_MARK`].
    #[must_use]
    pub fn spawn_capped(pipe: impl Read + Send + 'static, cap: usize) -> Self {
        Self::spawn_limited(pipe, cap, MAX_TOTAL)
    }

    /// [`LineReader::spawn_capped`] with a budget of the caller's choice too:
    /// when the lines sent (each charged its text and [`LINE_COST`]) would
    /// pass `total`, the reader sends [`Line::Overflow`] instead and stops.
    #[must_use]
    pub fn spawn_limited(pipe: impl Read + Send + 'static, cap: usize, total: usize) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || send_lines(pipe, cap, total, &tx));
        Self { rx: Queue::new(rx) }
    }

    /// The next line, waiting no later than `deadline`.
    ///
    /// [`Line::Eof`] comes only after the thread has taken every byte, so no
    /// output is lost after a child exits. Once `deadline` has passed this
    /// returns [`Line::TimedOut`] whatever is queued (a loop on it ends at
    /// its deadline even when the child writes without a pause), so give a
    /// deadline in the future.
    #[must_use]
    pub fn recv_until(&self, deadline: Instant) -> Line {
        match self.rx.next_before(deadline) {
            Next::Item(Sent::Line(line)) => Line::Text(line),
            Next::Item(Sent::Overflow) => Line::Overflow,
            Next::Closed => Line::Eof,
            Next::Late => Line::TimedOut,
        }
    }

    /// [`LineReader::recv_until`] with a deadline `wait` from now, for a
    /// caller that holds no clock of its own (the engine's sources may not
    /// read one, even in their tests).
    #[must_use]
    pub fn recv_within(&self, wait: Duration) -> Line {
        self.recv_until(Instant::now() + wait)
    }

    /// Every line the pipe still delivers until end of file, in at most
    /// `bound`: call it after the child is killed or has exited, so the
    /// reader thread has ended and its last lines are in hand (bn-16vk).
    /// Returns at once, with nothing, when end of file was already seen.
    ///
    /// The bound is of time, so a pipe that never stops writing fails the
    /// drain at it, and what it collects is held to the reader's budget
    /// ([`MAX_TOTAL`] unless set).
    ///
    /// # Panics
    ///
    /// When the pipe is still open after `bound` (something else holds it)
    /// or the reader overflowed; the message has how many lines arrived and
    /// the last few.
    #[must_use]
    pub fn drain(&self, bound: Duration) -> Vec<String> {
        let deadline = Instant::now() + bound;
        let mut rest = Vec::new();
        loop {
            let why = match self.recv_until(deadline) {
                Line::Text(line) => {
                    rest.push(line);
                    continue;
                }
                Line::Eof => return rest,
                Line::TimedOut => format!(
                    "did not reach end of file within {bound:?} (something still holds the pipe)"
                ),
                Line::Overflow => "passed the reader's budget (total cap)".to_owned(),
            };
            let tail = &rest[rest.len().saturating_sub(5)..];
            panic!(
                "the child's output {why}; {} lines so far, the last of them: {tail:?}",
                rest.len()
            );
        }
    }
}

/// How long a test waits for a line of a child it started (its `READY` line,
/// the first line of its output), when it has no better bound: 30 s, a hang
/// guard sized for a machine under a parallel check.
pub const LINE_WAIT: Duration = Duration::from_secs(30);

impl LineReader {
    /// The next line, waiting at most [`LINE_WAIT`]: the first line of a
    /// child (`what` names it for the failure message).
    ///
    /// # Panics
    ///
    /// When the pipe ended, or the wait passed, or the reader overflowed,
    /// before a line came.
    #[must_use]
    pub fn expect_line(&self, what: &str) -> String {
        self.expect_line_before(Instant::now() + LINE_WAIT, what)
    }

    /// [`LineReader::expect_line`] against a deadline of the caller's choice,
    /// for a loop that takes one line after another under one deadline.
    ///
    /// # Panics
    ///
    /// As [`LineReader::expect_line`].
    #[must_use]
    pub fn expect_line_before(&self, deadline: Instant, what: &str) -> String {
        match self.recv_until(deadline) {
            Line::Text(line) => line,
            Line::Eof => panic!("the child's output ended before {what}"),
            Line::TimedOut => panic!("no line of the child's output for {what} in time"),
            Line::Overflow => panic!("the child's output passed the reader's budget for {what}"),
        }
    }

    /// The first line that contains `needle`, waiting at most [`LINE_WAIT`] in
    /// all. For a child that prints other lines first (libtest prints a test's
    /// name on the same line as a role's first output).
    ///
    /// # Panics
    ///
    /// As [`LineReader::expect_line`].
    #[must_use]
    pub fn expect_line_with(&self, needle: &str, what: &str) -> String {
        let deadline = Instant::now() + LINE_WAIT;
        loop {
            let line = self.expect_line_before(deadline, what);
            if line.contains(needle) {
                return line;
            }
        }
    }
}

/// One line of `pipe` read within `bound`, and the pipe, with nothing past the
/// line taken from it.
///
/// For a test that must not have a reader on a child's pipe: it reads the
/// first line (a welcome), then lets the pipe fill, or closes it, or hands it
/// to a reader later. A [`LineReader`] reads on as long as the child writes, so
/// it cannot do that. The read is on a thread, a byte at a time (the line is
/// short; a buffer could take bytes past it), and the wait for it is bounded,
/// so a child that never writes fails the test.
///
/// The line is framed as [`LineReader`] frames it: it has no `\n` (nor a `\r`
/// before it), a last line with no newline comes too, and a line over
/// [`MAX_LINE`] bytes is cut there and ends in [`CUT_MARK`]. The state the pipe
/// is left in is the same in every case: just past the line's newline, or at
/// end of file. A cut line is read to its newline, the rest dropped, so the
/// next read starts at the next line (a line of exactly [`MAX_LINE`] bytes is
/// not cut). Decoding is lossy; the text kept is at most [`MAX_LINE`] bytes.
///
/// # Panics
///
/// When the line did not come within `bound`, or the pipe ended before a
/// single byte (the message names `what`).
#[must_use]
pub fn first_line<R: Read + Send + 'static>(pipe: R, bound: Duration, what: &str) -> (String, R) {
    first_line_capped(pipe, bound, what, MAX_LINE)
}

/// [`first_line`] with a cap of the caller's choice.
///
/// # Panics
///
/// As [`first_line`].
#[must_use]
pub fn first_line_capped<R: Read + Send + 'static>(
    mut pipe: R,
    bound: Duration,
    what: &str,
    cap: usize,
) -> (String, R) {
    let thread = std::thread::spawn(move || {
        let mut line = Vec::new();
        let mut byte = [0_u8; 1];
        let mut any = false;
        let mut cut = false;
        while matches!(pipe.read(&mut byte), Ok(1)) {
            any = true;
            if byte[0] == b'\n' {
                break;
            }
            if line.len() < cap {
                line.push(byte[0]);
            } else {
                cut = true;
            }
        }
        if !cut && line.last() == Some(&b'\r') {
            line.pop();
        }
        let mut text = String::from_utf8_lossy(&line).into_owned();
        // Decoding can grow a line (a byte that is not UTF-8 becomes three).
        if text.len() > cap {
            let mut end = cap;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            cut = true;
        }
        if cut {
            text.push_str(CUT_MARK);
        }
        (any, text, pipe)
    });
    let (any, line, pipe) = join_within(thread, bound, what);
    assert!(any, "the child's output ended before {what}");
    (line, pipe)
}

/// The body of the reader thread: frames `pipe` into lines of at most `cap`
/// bytes and sends them until end of file, an error, a closed channel or
/// `total` bytes charged (then it sends [`Sent::Overflow`] and returns, which
/// closes the pipe).
fn send_lines(pipe: impl Read, cap: usize, total: usize, tx: &mpsc::Sender<Sent>) {
    let mut pipe = BufReader::new(pipe);
    let mut line: Vec<u8> = Vec::new();
    let mut cut = false;
    let mut budget = Budget::new(total);
    // Sends the line in `line`; false when the reader should stop.
    let mut send = |line: &mut Vec<u8>, cut: &mut bool, newline: bool| {
        let text = finish_line(line, cut, newline);
        if !budget.charge(text.len(), LINE_COST) {
            let _ = tx.send(Sent::Overflow);
            return false;
        }
        tx.send(Sent::Line(text)).is_ok()
    };
    loop {
        let buf = match pipe.fill_buf() {
            Ok([]) | Err(_) => break,
            Ok(buf) => buf,
        };
        let newline = buf.iter().position(|&b| b == b'\n');
        let piece = &buf[..newline.unwrap_or(buf.len())];
        let room = cap - line.len();
        line.extend_from_slice(&piece[..piece.len().min(room)]);
        cut |= piece.len() > room;
        let used = newline.map_or(buf.len(), |i| i + 1);
        pipe.consume(used);
        if newline.is_some() && !send(&mut line, &mut cut, true) {
            return;
        }
    }
    // A last line with no newline.
    if !line.is_empty() || cut {
        send(&mut line, &mut cut, false);
    }
}

/// The text of the line in `line`; leaves `line` empty and `cut` false. A
/// line that ended in a newline loses a `\r` before it, as `BufRead::lines`
/// does.
fn finish_line(line: &mut Vec<u8>, cut: &mut bool, newline: bool) -> String {
    if newline && !*cut && line.last() == Some(&b'\r') {
        line.pop();
    }
    let mut text = String::from_utf8_lossy(line).into_owned();
    if *cut {
        text.push_str(CUT_MARK);
    }
    line.clear();
    *cut = false;
    text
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
    read_all_within(pipe, DRAIN_BOUND)
}

/// [`read_all`] with a bound of the caller's choice: for a pipe whose child
/// is still running and ends it later (a client that exits when a file
/// appears), where [`DRAIN_BOUND`] is not the wait the test needs.
///
/// # Panics
///
/// When the pipe is still open after `bound`, or passed the budget.
#[must_use]
pub fn read_all_within(pipe: impl Read + Send + 'static, bound: Duration) -> String {
    let mut reader = PipeReader::spawn(pipe);
    reader.drain_within(bound);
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

    /// A pipe that says how many bytes were read of it whenever its reader asks
    /// for more. A reader has stored or sent on what it read by then.
    struct Asked<R> {
        pipe: R,
        taken: usize,
        asks: mpsc::Sender<usize>,
    }

    impl<R: Read> Read for Asked<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let _ = self.asks.send(self.taken);
            let n = self.pipe.read(buf)?;
            self.taken += n;
            Ok(n)
        }
    }

    /// A child that prints `text` and stays, its pipe, and a wait until the
    /// reader of that pipe holds the whole text.
    ///
    /// On a busy machine a new `sh` may take seconds to print (bn-1dlmq). So a
    /// test of a short deadline starts it after this wait.
    fn prints_and_stays(text: &'static str) -> (std::process::Child, impl Read + Send, impl Fn()) {
        let mut child = Command::new("sh")
            .args(["-c", "printf %s \"$1\"; exec sleep 60", "sh", text])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let (asks, asked) = mpsc::channel();
        let pipe = Asked {
            pipe: child.stdout.take().expect("stdout"),
            taken: 0,
            asks,
        };
        let held = move || {
            let deadline = Instant::now() + LINE_WAIT;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                let taken = asked.recv_timeout(left).expect("the child prints");
                if taken >= text.len() {
                    break;
                }
            }
        };
        (child, pipe, held)
    }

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
        let (mut child, pipe, held) = prints_and_stays("partial");
        let mut reader = PipeReader::spawn(pipe);
        held();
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
    /// `read` loop would wait as long as the sleep (or forever); the chunk
    /// reader reports the timeout at the deadline, and the text so far.
    #[test]
    fn chunk_reader_times_out_on_a_child_that_stops_writing() {
        let (mut child, pipe, held) = prints_and_stays("partial");
        let reader = ChunkReader::spawn(pipe);
        held();
        let began = Instant::now();
        assert_eq!(
            reader.recv_until(began + LINE_WAIT),
            Chunk::Data(b"partial".to_vec())
        );
        let deadline = Instant::now() + Duration::from_millis(300);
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

        let (mut child, pipe, held) = prints_and_stays("partial");
        let reader = ChunkReader::spawn(pipe);
        held();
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
                Chunk::Overflow => panic!("overflow: {got:?}"),
            }
        }
        child.wait().expect("the child exits");
        assert_eq!(got, b"hello world");
    }

    /// The message of the panic `run` ends in.
    fn panic_message(run: impl FnOnce()) -> String {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
            .expect_err("the call must fail")
            .downcast::<String>()
            .map(|message| *message)
            .expect("a formatted message")
    }

    /// The chunk budget is charged per chunk (bytes plus `CHUNK_COST`): a pipe
    /// read a byte at a time costs 65 a byte, and ends at `Overflow` after
    /// `total / 65` chunks, then `Eof`. Before (a deadline, no budget), every
    /// byte was queued at about that cost and nothing stopped them.
    #[test]
    fn chunk_reader_stops_at_the_total_cap() {
        const TOTAL: usize = 1000;
        let chunks = TOTAL / (1 + CHUNK_COST);
        let reader = ChunkReader::spawn_limited(steps(&b"x".repeat(5000), 1), TOTAL);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut held = 0;
        let ended = loop {
            match reader.recv_until(deadline) {
                Chunk::Data(bytes) => held += bytes.len() + CHUNK_COST,
                other => break other,
            }
        };
        assert_eq!(ended, Chunk::Overflow);
        assert_eq!(
            held,
            chunks * (1 + CHUNK_COST),
            "every chunk the budget holds"
        );
        assert!(held <= TOTAL);
        assert_eq!(reader.recv_until(deadline), Chunk::Eof, "then it ended");

        // A child that never stops writing: the reader closes the pipe and
        // the child dies of it.
        let mut child = floods();
        let reader = ChunkReader::spawn_limited(child.stdout.take().expect("stdout"), TOTAL);
        let ended = loop {
            match reader.recv_until(deadline) {
                Chunk::Data(_) => {}
                other => break other,
            }
        };
        assert_eq!(ended, Chunk::Overflow);
        let status = child.wait().expect("the child ended");
        assert!(!status.success(), "closed pipe, dead child: {status:?}");

        // `drain` fails an overflowed reader, with the bytes it holds.
        let reader = ChunkReader::spawn_limited(steps(&b"x".repeat(5000), 1), TOTAL);
        let message = panic_message(|| {
            let _ = reader.drain(Duration::from_secs(20));
        });
        assert!(message.contains("total cap"), "{message}");
        assert!(
            message.contains(&format!("{chunks} bytes so far")),
            "{message}"
        );
    }

    /// The default budget is the same 64 MiB for chunks as for lines.
    #[test]
    fn chunk_reader_default_budget_ends_a_flood() {
        let reader = ChunkReader::spawn(std::io::repeat(b'x'));
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut bytes = 0;
        let ended = loop {
            match reader.recv_until(deadline) {
                Chunk::Data(chunk) => bytes += chunk.len(),
                other => break other,
            }
        };
        assert_eq!(ended, Chunk::Overflow);
        assert!(bytes <= MAX_TOTAL, "{bytes} bytes held");
    }

    /// `PipeReader` keeps the text up to its budget, then stops and closes the
    /// pipe; `drain` fails an overflowed reader (a reader that dropped the
    /// rest silently would let a test pass on a short text).
    #[test]
    fn pipe_reader_stops_at_its_budget() {
        const TOTAL: usize = 1000;
        let mut reader = PipeReader::spawn_limited(steps(&b"x".repeat(5000), 1), TOTAL);
        let message = panic_message(|| reader.drain());
        assert!(message.contains("total cap"), "{message}");
        assert!(reader.overflowed());
        assert_eq!(reader.text().len(), TOTAL / (1 + CHUNK_COST));

        // Under the budget nothing is lost and nothing is flagged.
        let mut reader = PipeReader::spawn_limited(steps(b"hello", 2), TOTAL);
        reader.drain();
        assert!(!reader.overflowed());
        assert_eq!(reader.text(), "hello");
    }

    /// The budget is of what is held, after decoding: 4096 bytes that are not
    /// UTF-8 decode to 12288 bytes of text. Charged before decoding (the
    /// round-1 code), `PipeReader` took the chunk under a budget of 4200 and
    /// held three times that. Lines and chunks are charged what they hold too.
    #[test]
    fn readers_are_charged_what_they_hold_after_decoding() {
        const TOTAL: usize = 4200;
        let bytes = vec![0xff_u8; 4096];

        let mut reader = PipeReader::spawn_limited(std::io::Cursor::new(bytes.clone()), TOTAL);
        let message = panic_message(|| reader.drain());
        assert!(message.contains("total cap"), "{message}");
        assert!(reader.overflowed());
        assert!(
            reader.text().len() <= TOTAL,
            "{} bytes held",
            reader.text().len()
        );

        // The default budget: a flood of such bytes stops with what is held
        // under 64 MiB, not three times that.
        let mut reader = PipeReader::spawn(std::io::repeat(0xff));
        let message = panic_message(|| reader.drain());
        assert!(message.contains("total cap"), "{message}");
        assert!(
            reader.text().len() <= MAX_TOTAL,
            "{} bytes held",
            reader.text().len()
        );
        assert!(
            message.len() < 4000,
            "a short message: {} bytes",
            message.len()
        );

        // A line is charged its decoded text; a chunk its bytes (it is stored
        // as they are).
        let reader = LineReader::spawn_limited(
            std::io::Cursor::new([bytes.clone(), b"\n".to_vec()].concat()),
            8192,
            TOTAL,
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        assert_eq!(reader.recv_until(deadline), Line::Overflow);
        let reader = ChunkReader::spawn_limited(std::io::Cursor::new(bytes), TOTAL);
        assert_eq!(
            reader.recv_until(deadline),
            Chunk::Data(vec![0xff_u8; 4096]),
            "4096 bytes and the cost fit 4200"
        );
        assert_eq!(reader.recv_until(deadline), Chunk::Eof);
    }

    /// A line over the cap is cut and marked, as `LineReader` cuts it, and the
    /// pipe is left just past its newline: the next read is the next line.
    /// A line of exactly the cap is not cut. Before, the loop stopped at the
    /// cap without a mark and left the newline in the pipe.
    #[test]
    fn first_line_cuts_a_line_over_the_cap_and_consumes_its_newline() {
        let wait = Duration::from_secs(20);
        let mut data = b"abcdefgh".to_vec();
        data.extend_from_slice(b"\nnext\n");
        let (line, mut rest) = first_line_capped(std::io::Cursor::new(data), wait, "a line", 4);
        assert_eq!(line, format!("abcd{CUT_MARK}"));
        let mut tail = String::new();
        rest.read_to_string(&mut tail).expect("the rest");
        assert_eq!(tail, "next\n");

        // Exactly the cap: whole, newline consumed.
        let (line, mut rest) = first_line_capped(
            std::io::Cursor::new(b"abcd\nnext\n".to_vec()),
            wait,
            "a line",
            4,
        );
        assert_eq!(line, "abcd");
        let mut tail = String::new();
        rest.read_to_string(&mut tail).expect("the rest");
        assert_eq!(tail, "next\n");

        // A cut line at end of file (no newline) is cut too; and a line that
        // is long once decoded is cut on a character boundary.
        let (line, _) =
            first_line_capped(std::io::Cursor::new(b"abcdef".to_vec()), wait, "a line", 4);
        assert_eq!(line, format!("abcd{CUT_MARK}"));
        let (line, _) = first_line_capped(
            std::io::Cursor::new(vec![0xff, 0xff, b'\n']),
            wait,
            "a line",
            4,
        );
        assert_eq!(line, format!("\u{fffd}{CUT_MARK}"));

        // The real cap, with the same shape as the reviewer's reproducer.
        let mut data = b"\"welcome\"".to_vec();
        data.resize(MAX_LINE, b' ');
        data.extend_from_slice(b"\nnext\n");
        let (line, mut rest) = first_line(std::io::Cursor::new(data), wait, "the welcome");
        assert!(line.starts_with("\"welcome\"") && !line.ends_with(CUT_MARK));
        let mut tail = String::new();
        rest.read_to_string(&mut tail).expect("the rest");
        assert_eq!(tail, "next\n");
    }

    /// `read_all` is held to the default budget: a pipe that never ends
    /// (here an endless `repeat`) fails instead of filling memory.
    #[test]
    fn read_all_fails_a_pipe_that_passes_the_budget() {
        let message = panic_message(|| {
            let _ = read_all(std::io::repeat(b'x'));
        });
        assert!(message.contains("total cap"), "{message}");
    }

    /// A pipe that hands out at most `step` bytes per read, so a line (and a
    /// newline) arrives split across reads.
    struct Steps {
        data: std::io::Cursor<Vec<u8>>,
        step: usize,
    }

    impl Read for Steps {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.step);
            self.data.read(&mut buf[..n])
        }
    }

    fn steps(data: &[u8], step: usize) -> Steps {
        Steps {
            data: std::io::Cursor::new(data.to_vec()),
            step,
        }
    }

    /// Every line of `pipe` until end of file, with a cap of `cap`.
    fn lines_of(pipe: impl Read + Send + 'static, cap: usize) -> Vec<String> {
        LineReader::spawn_capped(pipe, cap).drain(Duration::from_secs(20))
    }

    /// Lines come whole and in order, whatever the reads split: the `\n` and
    /// the `\r\n` end go, an empty line stays, a `\r` inside stays.
    #[test]
    fn line_reader_frames_lines_whatever_the_reads_split() {
        let data = b"one\ntwo\r\n\nth\rree\nfour\n";
        let want = ["one", "two", "", "th\rree", "four"];
        for step in [1, 2, 3, 5, 4096] {
            assert_eq!(lines_of(steps(data, step), MAX_LINE), want, "step {step}");
        }
        assert_eq!(
            lines_of(std::io::Cursor::new(Vec::new()), MAX_LINE),
            Vec::<String>::new()
        );
        // Bytes that are not UTF-8 are replaced, not a reason to stop.
        assert_eq!(
            lines_of(std::io::Cursor::new(b"a\xffb\nnext\n".to_vec()), MAX_LINE),
            ["a\u{fffd}b", "next"]
        );
    }

    /// The last line of a pipe that ends without a newline still comes (the
    /// child died mid-line), then end of file; a `\r` there is not a line end.
    #[test]
    fn line_reader_delivers_a_partial_last_line_at_eof() {
        for step in [1, 3, 4096] {
            assert_eq!(
                lines_of(steps(b"whole\npartial", step), MAX_LINE),
                ["whole", "partial"],
                "step {step}"
            );
        }
        assert_eq!(lines_of(steps(b"x\r", 1), MAX_LINE), ["x\r"]);
        let reader = LineReader::spawn(steps(b"only", 2));
        let deadline = Instant::now() + Duration::from_secs(20);
        assert_eq!(reader.recv_until(deadline), Line::Text("only".to_owned()));
        assert_eq!(reader.recv_until(deadline), Line::Eof);
    }

    /// One long line cannot grow the memory: a line over the cap is cut
    /// there and marked, the rest of it is dropped, and the next line is
    /// whole. A line of exactly the cap is not cut.
    #[test]
    fn line_reader_cuts_a_line_over_the_cap() {
        let mut data = b"abcd\n".to_vec();
        data.extend(std::iter::repeat_n(b'x', 1 << 20));
        data.extend_from_slice(b"\nok\nabcdefgh");
        for step in [1, 7, 4096] {
            assert_eq!(
                lines_of(steps(&data, step), 4),
                [
                    "abcd".to_owned(),
                    format!("xxxx{CUT_MARK}"),
                    "ok".to_owned(),
                    format!("abcd{CUT_MARK}"),
                ],
                "step {step}"
            );
        }
        // A cap of zero keeps no text but still frames.
        assert_eq!(
            lines_of(steps(b"\nabc\n", 2), 0),
            [String::new(), CUT_MARK.to_owned()]
        );
    }

    /// A child that prints a line and half of another, then stops without
    /// exiting. The whole line comes; the half does not (a half line is no
    /// line), and the wait ends at the deadline, not at the sleep's end.
    #[test]
    fn line_reader_times_out_on_a_child_that_stops_mid_line() {
        let (mut child, pipe, held) = prints_and_stays("first\nhalf");
        let reader = LineReader::spawn(pipe);
        held();
        let began = Instant::now();
        assert_eq!(reader.expect_line("the whole line"), "first");
        let deadline = Instant::now() + Duration::from_millis(300);
        assert_eq!(reader.recv_until(deadline), Line::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(10), "bounded");

        // `drain` fails the same pipe at its bound, with the lines so far.
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = reader.drain(Duration::from_millis(200));
        }));
        let _ = child.kill();
        let _ = child.wait();
        let message = failed
            .expect_err("a pipe still open must fail the drain")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(message.contains("did not reach end of file"), "{message}");
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "bounded: {:?}",
            began.elapsed()
        );
    }

    /// A child that prints `x` lines as fast as it can and never stops.
    fn floods() -> std::process::Child {
        Command::new("sh")
            .args(["-c", "while :; do printf 'x\\n'; done"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs")
    }

    /// `lines` lines of `x`, as a pipe's bytes.
    fn many_lines(lines: usize) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(b"x\n".repeat(lines))
    }

    /// `lines` empty lines, as a pipe's bytes.
    fn many_newlines(lines: usize) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(b"\n".repeat(lines))
    }

    /// A loop on `recv_until` ends at its deadline while lines are queued
    /// faster than it takes them (a child that never stops writing; here the
    /// lines are queued before the loop starts, so it is certain). Before the
    /// deadline was checked first, a queued line was returned at any time, and
    /// the loop took them all.
    #[test]
    fn line_reader_deadline_holds_while_lines_are_queued() {
        const QUEUED: usize = 500_000;
        let reader = LineReader::spawn(many_lines(QUEUED));
        std::thread::sleep(Duration::from_millis(500));
        let deadline = Instant::now() + Duration::from_millis(5);
        let mut taken = 0;
        let ended = loop {
            match reader.recv_until(deadline) {
                Line::Text(_) => taken += 1,
                other => break other,
            }
        };
        assert_eq!(ended, Line::TimedOut, "took {taken} of {QUEUED} lines");
        assert!(taken < QUEUED, "took all {QUEUED} lines");
    }

    /// The same for a chunk reader, which shared the wait and the defect:
    /// past the deadline a queued chunk is not returned.
    #[test]
    fn chunk_reader_returns_nothing_past_the_deadline() {
        let reader = ChunkReader::spawn(many_lines(100_000));
        std::thread::sleep(Duration::from_millis(300));
        let past = Instant::now();
        assert_eq!(reader.recv_until(past), Chunk::TimedOut);
        // Nothing was lost: a later deadline takes the first chunk.
        let later = Instant::now() + Duration::from_secs(20);
        assert!(matches!(reader.recv_until(later), Chunk::Data(d) if d.starts_with(b"x\n")));
    }

    /// `drain` fails at its bound when lines are queued faster than it takes
    /// them, and when the pipe never stops writing (a grandchild that holds
    /// it and prints), and its message is short. Before, it checked time only
    /// when the queue was empty.
    #[test]
    fn line_reader_drain_stops_at_its_bound_while_lines_keep_coming() {
        let reader = LineReader::spawn(many_lines(500_000));
        std::thread::sleep(Duration::from_millis(500));
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = reader.drain(Duration::from_millis(5));
        }));
        let message = failed
            .expect_err("a drain past its bound must fail")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(message.contains("did not reach end of file"), "{message}");
        assert!(message.len() < 1000, "short: {} bytes", message.len());

        let mut child = floods();
        let reader = LineReader::spawn(child.stdout.take().expect("stdout"));
        let began = Instant::now();
        // On a thread, so that a drain that ignores its bound fails this
        // test at 5 s instead of hanging it.
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = reader.drain(Duration::from_millis(300));
            }));
            let _ = done.send(failed.map_err(|e| e.downcast::<String>().ok()));
        });
        let outcome = result.recv_timeout(Duration::from_secs(5));
        let _ = child.kill();
        let _ = child.wait();
        let message = outcome
            .expect("the drain ended within 5 s of a 300 ms bound")
            .expect_err("a pipe that keeps writing must fail the drain")
            .expect("a formatted message");
        assert!(message.contains("did not reach end of file"), "{message}");
        assert!(message.len() < 1000, "short: {} bytes", message.len());
        assert!(began.elapsed() < Duration::from_secs(5), "bounded");
    }

    /// The budget is charged per line (text plus `LINE_COST`), so a pipe of
    /// nothing but newlines ends at `Overflow` too, after `total / LINE_COST`
    /// lines, with what is held under `total`. Charged by text alone (the
    /// round-2 code), 5000 newlines stayed under a budget of 6400 and
    /// queued 5000 empty lines.
    #[test]
    fn line_reader_charges_an_empty_line_what_it_holds() {
        let total = 100 * LINE_COST;
        let reader = LineReader::spawn_limited(many_newlines(5000), 16, total);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut lines = 0;
        let ended = loop {
            match reader.recv_until(deadline) {
                Line::Text(line) => {
                    assert_eq!(line, "");
                    lines += 1;
                }
                other => break other,
            }
        };
        assert_eq!(ended, Line::Overflow, "after {lines} lines");
        assert_eq!(lines, 100);
        assert!(lines * LINE_COST <= total, "held under the budget");
        assert_eq!(reader.recv_until(deadline), Line::Eof, "then it ended");
    }

    /// The budget is of text and charges: past it the reader sends
    /// `Overflow`, stops, and closes the pipe (the child dies of the broken
    /// pipe), so a writer that never stops cannot grow the memory, and
    /// `drain` fails with the lines it holds, at most the budget's worth.
    #[test]
    fn line_reader_stops_at_the_total_cap() {
        const TOTAL: usize = 1000;
        // `x` and the charge per line.
        let lines = TOTAL / (1 + LINE_COST);
        let mut child = floods();
        let reader = LineReader::spawn_limited(child.stdout.take().expect("stdout"), 16, TOTAL);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut text = 0;
        let ended = loop {
            match reader.recv_until(deadline) {
                Line::Text(line) => text += line.len() + LINE_COST,
                other => break other,
            }
        };
        assert_eq!(ended, Line::Overflow);
        assert_eq!(text, lines * (1 + LINE_COST), "every line the budget holds");
        assert!(text <= TOTAL);
        assert_eq!(reader.recv_until(deadline), Line::Eof, "then it ended");
        let status = child.wait().expect("the child ended");
        assert!(!status.success(), "closed pipe, dead child: {status:?}");

        let mut child = floods();
        let reader = LineReader::spawn_limited(child.stdout.take().expect("stdout"), 16, TOTAL);
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = reader.drain(Duration::from_secs(20));
        }));
        let _ = child.kill();
        let _ = child.wait();
        let message = failed
            .expect_err("a flood must fail the drain")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(message.contains("total cap"), "{message}");
        assert!(
            message.contains(&format!("{lines} lines so far")),
            "{message}"
        );
    }

    /// Past its deadline a wait returns nothing, but loses nothing: the
    /// queued line comes with a later deadline, and an ended reader is still
    /// `Eof` past any deadline.
    #[test]
    fn line_reader_keeps_a_line_it_did_not_return_past_the_deadline() {
        let reader = LineReader::spawn(steps(b"a\nb\n", 4096));
        std::thread::sleep(Duration::from_millis(200));
        let past = Instant::now();
        assert_eq!(reader.recv_until(past), Line::TimedOut);
        assert_eq!(reader.recv_until(past), Line::TimedOut);
        let later = Instant::now() + Duration::from_secs(20);
        assert_eq!(reader.recv_until(later), Line::Text("a".to_owned()));
        assert_eq!(reader.recv_until(later), Line::Text("b".to_owned()));
        assert_eq!(reader.recv_until(past), Line::Eof);
    }

    /// `drain` after the child is gone takes every line it wrote, the partial
    /// one included, and a second drain is empty and instant.
    #[test]
    fn line_reader_drain_takes_the_rest_after_the_child_exits() {
        let mut child = Command::new("sh")
            .args(["-c", "printf 'a\\nb\\nc'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let reader = LineReader::spawn(child.stdout.take().expect("stdout"));
        child.wait().expect("the child exits");
        assert_eq!(reader.drain(Duration::from_secs(20)), ["a", "b", "c"]);
        assert_eq!(reader.drain(Duration::from_millis(1)), Vec::<String>::new());
    }

    /// The first line comes with nothing past it taken, and the pipe comes
    /// back to read on: a welcome read before a stall, or before a reader
    /// that starts later.
    #[test]
    fn first_line_leaves_the_rest_of_the_pipe_unread() {
        let (line, mut rest) = first_line(steps(b"one\r\ntwo\nthree", 4096), LINE_WAIT, "a line");
        assert_eq!(line, "one");
        let mut tail = String::new();
        rest.read_to_string(&mut tail).expect("the rest");
        assert_eq!(tail, "two\nthree");
        // A last line with no newline comes, and an empty line is a line.
        assert_eq!(first_line(steps(b"x", 1), LINE_WAIT, "a line").0, "x");
        assert_eq!(first_line(steps(b"\nx\n", 1), LINE_WAIT, "a line").0, "");
    }

    /// A child that never writes fails at the bound, naming what was waited
    /// for, and a pipe that ends with nothing is a failure too (a blank line
    /// is not the end).
    #[test]
    fn first_line_fails_a_child_that_never_writes_and_a_pipe_that_ends() {
        let mut child = Command::new("sh")
            .args(["-c", "exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let began = Instant::now();
        let pipe = child.stdout.take().expect("stdout");
        let message = panic_message(|| {
            let _ = first_line(pipe, Duration::from_millis(200), "the welcome");
        });
        let _ = child.kill();
        let _ = child.wait();
        assert!(message.contains("the welcome"), "{message}");
        assert!(began.elapsed() < Duration::from_secs(10), "bounded");

        let message = panic_message(|| {
            let _ = first_line(std::io::Cursor::new(Vec::new()), LINE_WAIT, "the welcome");
        });
        assert!(message.contains("ended before the welcome"), "{message}");
    }

    /// `expect_line` and its kin: the line, the first line with a needle
    /// (others before it are skipped), and a failure at the deadline or at
    /// the end of the pipe with what was waited for in the message.
    #[test]
    fn expect_line_returns_a_line_and_fails_with_what_it_waited_for() {
        let reader = LineReader::spawn(steps(b"noise\nTEST HOLDER 7\nlast\n", 5));
        assert_eq!(reader.expect_line("the first line"), "noise");
        assert_eq!(
            reader.expect_line_with("HOLDER ", "the holder line"),
            "TEST HOLDER 7"
        );
        assert_eq!(reader.expect_line("the last line"), "last");
        let ended = panic_message(|| {
            let _ = reader.expect_line("a line after the last");
        });
        assert!(
            ended.contains("ended before a line after the last"),
            "{ended}"
        );

        let mut child = Command::new("sh")
            .args(["-c", "exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let reader = LineReader::spawn(child.stdout.take().expect("stdout"));
        let late = panic_message(|| {
            let _ =
                reader.expect_line_before(Instant::now() + Duration::from_millis(200), "a line");
        });
        let _ = child.kill();
        let _ = child.wait();
        assert!(late.contains("for a line in time"), "{late}");
    }

    /// `read_all_within` takes the whole pipe of a child that ends it a
    /// little later, and fails one that does not at its bound.
    #[test]
    fn read_all_within_waits_for_its_bound_and_no_longer() {
        let mut child = Command::new("sh")
            .args(["-c", "printf done; sleep 0.3"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let text = read_all_within(
            child.stdout.take().expect("stdout"),
            Duration::from_secs(20),
        );
        child.wait().expect("the child exits");
        assert_eq!(text, "done");

        let mut child = Command::new("sh")
            .args(["-c", "printf partial; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let pipe = child.stdout.take().expect("stdout");
        let message = panic_message(|| {
            let _ = read_all_within(pipe, Duration::from_millis(200));
        });
        let _ = child.kill();
        let _ = child.wait();
        assert!(message.contains("did not reach end of file"), "{message}");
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
