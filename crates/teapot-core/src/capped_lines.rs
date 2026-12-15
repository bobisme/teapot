//! The one capped line reader: a fixed buffer, filled by plain `read` calls
//! that never go past a byte cap, and cut at newlines.
//!
//! Owner: bn-1ikr. `token crack` ([`crate::token::crack`], bn-1r3d) reads a
//! word list through it and `fuzz --payloads` ([`crate::fuzz::payloads`]) a
//! payload file. Each had its own copy of the cap check, and the copy in the
//! payload reader checked the cap before a read and then asked for the whole
//! buffer, so up to one buffer past the cap was read and used. One copy keeps
//! that from coming back.
//!
//! # The cap
//!
//! [`Capped::refill`] asks the reader for no more than the buffer holds and
//! no more than the cap leaves (`cap - bytes read so far`). The cap is
//! charged with what the read returned, never with what was asked. So no
//! byte past the cap crosses into the process, and a reader that answers
//! short is charged less. At the cap the refill says [`Refill::Cap`]: it does
//! not read on to learn whether the input ends there, so an input exactly
//! the cap long is reported as cut, not as ended.
//!
//! What the caller does with a line the cap cuts is the caller's: both
//! callers drop it (a cut line is not a word and not a payload).
//!
//! # Not here
//!
//! Line assembly. The callers differ in what a line may hold (a zeroed word
//! buffer, a payload `Vec`), so each joins the pieces [`Capped::next_piece`]
//! gives in its own way.

use std::io::{self, Read};

use memchr::memchr;
use zeroize::Zeroize;

/// What a [`Capped::refill`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refill {
    /// New bytes are in the buffer ([`Capped::next_piece`] gives them).
    Data,
    /// The reader has no more bytes.
    End,
    /// The cap is reached (and the reader was not asked for more).
    Cap,
}

/// A fixed buffer over a reader, bounded by a byte cap. See the module docs.
pub struct Capped {
    buf: Vec<u8>,
    /// The unread part of `buf` is `pos..end`.
    pos: usize,
    end: usize,
    cap: u64,
    read: u64,
}

impl Capped {
    /// A reader state with a buffer of `buffer` bytes (at least 1) and a cap
    /// of `cap` bytes.
    #[must_use]
    pub fn new(buffer: usize, cap: u64) -> Self {
        Self {
            buf: vec![0; buffer.max(1)],
            pos: 0,
            end: 0,
            cap,
            read: 0,
        }
    }

    /// Starts over on a new input: the cap is `cap`, nothing is read or
    /// buffered (so no byte of an earlier input can be taken). The buffer's
    /// bytes are left as they are. This is the only way to change the cap.
    pub const fn start(&mut self, cap: u64) {
        self.cap = cap;
        self.read = 0;
        self.pos = 0;
        self.end = 0;
    }

    /// The cap, in bytes. It is set when the reader is made or started and
    /// never changes while bytes are read: a cap lowered after a refill
    /// could not take back the bytes already buffered.
    #[must_use]
    pub const fn cap(&self) -> u64 {
        self.cap
    }

    /// Bytes the reads returned so far: at most the cap.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.read
    }

    /// Whether every byte the last refill gave has been taken.
    #[must_use]
    pub const fn is_drained(&self) -> bool {
        self.pos == self.end
    }

    /// The size of the buffer.
    #[must_use]
    pub const fn buffer_len(&self) -> usize {
        self.buf.len()
    }

    /// Every byte of the buffer (tests look for what a wipe left).
    #[cfg(test)]
    pub(crate) fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// Fills the buffer once from `reader`, asking for no more than the
    /// buffer holds and the cap leaves. Call it when [`Self::is_drained`].
    ///
    /// # Errors
    ///
    /// The kind of the reader's error (never a byte read). An interrupted
    /// read is retried.
    pub fn refill(&mut self, reader: &mut impl Read) -> Result<Refill, io::ErrorKind> {
        let room = self.cap.saturating_sub(self.read);
        if room == 0 {
            return Ok(Refill::Cap);
        }
        let want = self
            .buf
            .len()
            .min(usize::try_from(room).unwrap_or(usize::MAX));
        loop {
            match reader.read(&mut self.buf[..want]) {
                Ok(0) => return Ok(Refill::End),
                Ok(n) => {
                    // A reader that claims more than it was given is wrong;
                    // charge no more than the request.
                    let n = n.min(want);
                    self.pos = 0;
                    self.end = n;
                    self.read += n as u64;
                    return Ok(Refill::Data);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.kind()),
            }
        }
    }

    /// The next piece of the buffered bytes: up to the next newline, which
    /// is taken but not part of the piece, or to the buffer's end. `true`
    /// says a newline ended it. Empty with `false` when drained.
    pub fn next_piece(&mut self) -> (&[u8], bool) {
        let start = self.pos;
        let chunk = &self.buf[start..self.end];
        let (len, ended) = memchr(b'\n', chunk).map_or((chunk.len(), false), |i| (i, true));
        self.pos = start + len + usize::from(ended);
        (&self.buf[start..start + len], ended)
    }

    /// Sets every byte of the buffer to 0 (its size stays) and forgets what
    /// it held.
    pub fn wipe(&mut self) {
        self.buf.as_mut_slice().zeroize();
        self.pos = 0;
        self.end = 0;
    }
}

#[cfg(test)]
mod tests;
