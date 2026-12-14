//! Finding a token's HMAC secret in a word list (`token crack`, plan 9.14).
//!
//! Owner: bn-1r3d (notes/m6-5-layout.md). Offline and sans-io: the caller
//! opens the word list and gives a reader. Each word is checked with
//! [`sign::hmac_matches`] (ring's constant-time verify), the one HMAC check
//! of the token workbench.
//!
//! # Which tokens
//!
//! Only a token whose header's `alg` is `HS256`, `HS384` or `HS512`
//! ([`Target::new`]). `none` has no signature, RS*, PS* and ES* are signed
//! with a private key no word list holds, and any other `alg` is not one
//! this workbench knows: each is refused with its own [`CrackError`]. So is
//! a signature whose size is not the algorithm's (32, 48 or 64 bytes), which
//! no secret can match.
//!
//! # Words
//!
//! The list is read as bytes, as it comes, through one small buffer: it is
//! never loaded whole. A line ends at `\n`; that `\n` and one `\r` before it
//! are dropped, nothing else (no other white space is trimmed, so ` pass`
//! and `pass` are two words). A last line without `\n` is a word too. A
//! word need not be UTF-8: its bytes are the secret tried.
//!
//! - A blank line (nothing left after the line end is dropped) is skipped
//!   and counted ([`Report::blank_lines`]), as `fuzz start --payloads`
//!   skips one. It is not tried as the empty secret.
//! - A line longer than [`MAX_WORD`] bytes (its line end aside) is skipped
//!   and counted ([`Report::long_lines`], the first one's number in
//!   [`Report::first_long_line`]). It is never cut: a cut word is a secret
//!   nobody wrote.
//!
//! Lines are numbered from 1, blank and long ones included, so a line
//! number names the line in the file (`sed -n 'Np' FILE`).
//!
//! # Bounds
//!
//! [`Limits`]: at most `max_words` words are tried and at most `max_bytes`
//! bytes read. The byte cap bounds the reads themselves: each read asks the
//! reader for no more than the cap leaves, so no byte past it ever crosses
//! into the process, and [`Report::bytes_read`] is what the reads returned.
//! At the cap the run ends as stopped: it does not read on to learn whether
//! the list ended there, so a list exactly `max_bytes` long is reported
//! stopped, not read whole. A line the cap cuts is not tried (a cut word is
//! not a word). The caller's `stop` is asked before each word and each read
//! (a deadline, a cancel). Whichever bound comes first ends the run as
//! [`Outcome::Stopped`], with the line it stopped at: that line and the
//! rest were not tried. One thread, words in file order: the first match by
//! line number is the one reported, always.
//!
//! # A word is a secret
//!
//! No error, `Debug` or [`Report`] holds a word, except the secret found
//! ([`Outcome::Found`]), which the caller shows only when asked. A run holds
//! the list's bytes in two buffers it owns and nowhere else (no `BufReader`):
//! a read buffer of at most 64 KiB, filled by plain `read` calls, and the
//! line being read. Both are of fixed size and every byte is set to 0 when
//! the run ends, however it ends: a match, a bound, a read error or a panic
//! unwinding. The secret found is zeroed when the [`Outcome`] drops. What
//! the reader itself holds (a file's page cache, a caller's own buffer) is
//! the reader's.

use std::io::{self, Read};

use memchr::memchr;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use super::sign::{self, Alg, AlgError, Family};
use super::{Part, TokenError};
use crate::codec_text::jwt::Jwt;

/// The longest word tried, in bytes (its line end aside). A longer line is
/// skipped and counted.
pub const MAX_WORD: usize = 1024;
/// Words tried by default.
pub const DEFAULT_MAX_WORDS: u64 = 50_000_000;
/// The most `max_words` may be.
pub const MAX_MAX_WORDS: u64 = 1_000_000_000;
/// Bytes read by default: 1 GiB.
pub const DEFAULT_MAX_BYTES: u64 = 1 << 30;
/// The most `max_bytes` may be: 64 GiB.
pub const MAX_MAX_BYTES: u64 = 64 << 30;
/// The read buffer.
const BUFFER: usize = 64 * 1024;

/// Why a token cannot be cracked. Never holds a byte of it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CrackError {
    /// The header has no string `alg`.
    #[error(
        "the header has no alg, so nothing says how it is signed; only HS256, HS384 and HS512 tokens can be cracked"
    )]
    NoAlg,
    /// `alg` is `none`.
    #[error(
        "the token's alg is none: it has no signature, so there is no secret to find; a server that accepts it needs no secret (try `teapot token edit`)"
    )]
    None,
    /// An algorithm that is not HMAC: RS*, PS*, ES*, `EdDSA`, `ES256K`.
    #[error(
        "the token's alg is {alg}: it is signed with a private key, which no word list holds; only HS256, HS384 and HS512 use a shared secret that a word list can find"
    )]
    NotHmac {
        /// The JWS name.
        alg: &'static str,
    },
    /// Any other `alg` (never repeated: the header is the wire's).
    #[error(
        "the token's alg is not a JWS algorithm this workbench knows; only HS256, HS384 and HS512 tokens can be cracked"
    )]
    Unknown,
    /// A signature of the wrong size for the algorithm.
    #[error(
        "the signature is {len} bytes, and an {alg} signature is {want}: no secret can match it"
    )]
    SignatureSize {
        /// The algorithm.
        alg: &'static str,
        /// The signature's size.
        len: usize,
        /// The size of an `alg` signature.
        want: usize,
    },
    /// The text is not a signed JWT.
    #[error(transparent)]
    Token(#[from] TokenError),
}

/// One token's signing input and signature, checked to be crackable.
pub struct Target {
    alg: Alg,
    input: Vec<u8>,
    signature: Vec<u8>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Target({}, <redacted>)", self.alg.name())
    }
}

impl Target {
    /// The target of `text`, the token `token` was decoded from.
    ///
    /// # Errors
    ///
    /// [`CrackError`]: an `alg` that is not HS256, HS384 or HS512, a
    /// signature of the wrong size, or a text that is not three segments.
    pub fn new(text: &str, token: &Jwt) -> Result<Self, CrackError> {
        let alg = match token.alg().map(Alg::parse) {
            None => return Err(CrackError::NoAlg),
            Some(Ok(alg)) if alg.family() == Family::Hmac => alg,
            Some(Ok(alg)) => return Err(CrackError::NotHmac { alg: alg.name() }),
            Some(Err(AlgError::None)) => return Err(CrackError::None),
            Some(Err(AlgError::Unsupported { name })) => {
                return Err(CrackError::NotHmac { alg: name });
            }
            Some(Err(_)) => return Err(CrackError::Unknown),
        };
        let text = text.trim();
        let (input, signature) = text
            .rsplit_once('.')
            .ok_or(TokenError::Segments { found: 1 })?;
        let signature = super::segment(Part::Signature, signature)?;
        let want = signature_size(alg);
        if signature.len() != want {
            return Err(CrackError::SignatureSize {
                alg: alg.name(),
                len: signature.len(),
                want,
            });
        }
        Ok(Self {
            alg,
            input: input.as_bytes().to_vec(),
            signature,
        })
    }

    /// The algorithm.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// Whether `secret` signs this token.
    #[must_use]
    pub fn matches(&self, secret: &[u8]) -> bool {
        sign::hmac_matches(self.alg, secret, &self.input, &self.signature)
    }
}

/// The size of an HMAC signature.
const fn signature_size(alg: Alg) -> usize {
    match alg {
        Alg::Hs384 => 48,
        Alg::Hs512 => 64,
        _ => 32,
    }
}

/// How far a run may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most words tried.
    pub max_words: u64,
    /// The most bytes of the list read.
    pub max_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_words: DEFAULT_MAX_WORDS,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// What ended a run before the list did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// [`Limits::max_words`] words were tried and more remained.
    Words,
    /// [`Limits::max_bytes`] bytes were read and more remained.
    Bytes,
    /// The deadline passed.
    Time,
    /// The call was cancelled.
    Cancelled,
}

impl Stop {
    /// A stable kebab-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Words => "max-words",
            Self::Bytes => "max-bytes",
            Self::Time => "max-time",
            Self::Cancelled => "cancelled",
        }
    }
}

/// How a run ended.
pub enum Outcome {
    /// A word signs the token.
    Found {
        /// Its line, from 1.
        line: u64,
        /// The secret: shown only when asked, zeroed when dropped.
        secret: Zeroizing<Vec<u8>>,
    },
    /// The whole list was read and no word signs the token.
    NotFound,
    /// A bound ended the run first.
    Stopped {
        /// Which.
        by: Stop,
        /// The first line not tried, from 1.
        line: u64,
    },
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Found { line, secret } => {
                write!(f, "Found(line {line}, {} bytes, <redacted>)", secret.len())
            }
            Self::NotFound => f.write_str("NotFound"),
            Self::Stopped { by, line } => write!(f, "Stopped({by:?}, line {line})"),
        }
    }
}

/// A run: how it ended and what it read. No word but the one found.
#[derive(Debug)]
pub struct Report {
    /// How it ended.
    pub outcome: Outcome,
    /// Words tried (a found one included).
    pub words_tried: u64,
    /// Lines read to their end (blank and long ones included).
    pub lines: u64,
    /// Bytes the reads returned: what crossed into the process (at most
    /// one read past the line where the run ended).
    pub bytes_read: u64,
    /// Blank lines skipped.
    pub blank_lines: u64,
    /// Lines over [`MAX_WORD`] bytes skipped.
    pub long_lines: u64,
    /// The first of them.
    pub first_long_line: Option<u64>,
}

impl Report {
    const fn empty() -> Self {
        Self {
            outcome: Outcome::NotFound,
            words_tried: 0,
            lines: 0,
            bytes_read: 0,
            blank_lines: 0,
            long_lines: 0,
            first_long_line: None,
        }
    }
}

/// Tries each word of `words` as the secret of `target`, in order, until
/// one matches, the list ends, a [`Limits`] bound is reached or `stop`
/// answers (it is asked before each word and each read).
///
/// # Errors
///
/// The kind of a read error (never a byte read).
pub fn crack(
    target: &Target,
    words: impl Read,
    limits: Limits,
    stop: &mut dyn FnMut() -> Option<Stop>,
) -> Result<Report, io::ErrorKind> {
    scan(target, words, limits, stop, &mut Buffers::new())
}

/// The only bytes of the list a run holds: the read buffer and the line
/// being read, both of fixed size.
struct Buffers {
    /// What the last read returned; at most [`BUFFER`] bytes.
    read: Vec<u8>,
    /// The line read so far; room for [`MAX_WORD`] bytes and a `\r`.
    word: Vec<u8>,
}

impl Buffers {
    fn new() -> Self {
        Self {
            read: vec![0; BUFFER],
            word: vec![0; MAX_WORD + 1],
        }
    }

    /// Sets every byte of both to 0 (their sizes stay).
    fn wipe(&mut self) {
        self.read.as_mut_slice().zeroize();
        self.word.as_mut_slice().zeroize();
    }
}

/// Wipes the buffers when it drops: on every way out of [`scan`], a panic
/// unwinding through it included.
struct Wipe<'a>(&'a mut Buffers);

impl Drop for Wipe<'_> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

/// [`crack`] over the caller's buffers, which are wiped before it returns.
fn scan(
    target: &Target,
    words: impl Read,
    limits: Limits,
    stop: &mut dyn FnMut() -> Option<Stop>,
    buffers: &mut Buffers,
) -> Result<Report, io::ErrorKind> {
    let wipe = Wipe(buffers);
    Run {
        target,
        limits,
        buffers: &mut *wipe.0,
        pos: 0,
        end: 0,
        word_len: 0,
        long: false,
        report: Report::empty(),
    }
    .run(words, stop)
}

struct Run<'a> {
    target: &'a Target,
    limits: Limits,
    buffers: &'a mut Buffers,
    /// The unread part of `buffers.read` is `pos..end`.
    pos: usize,
    end: usize,
    /// The bytes of `buffers.word` in use.
    word_len: usize,
    /// Whether the line read so far is already too long.
    long: bool,
    report: Report,
}

impl Run<'_> {
    fn run(
        mut self,
        mut reader: impl Read,
        stop: &mut dyn FnMut() -> Option<Stop>,
    ) -> Result<Report, io::ErrorKind> {
        loop {
            if self.pos == self.end {
                if let Some(by) = stop() {
                    return Ok(self.take_stopped(by));
                }
                // The read asks for no more than the cap leaves, so no byte
                // past it crosses into the process. At the cap the run ends:
                // it never reads on to learn whether the list ends there.
                let room = self.limits.max_bytes - self.report.bytes_read;
                if room == 0 {
                    return Ok(self.take_stopped(Stop::Bytes));
                }
                let want = BUFFER.min(usize::try_from(room).unwrap_or(BUFFER));
                let n = loop {
                    match reader.read(&mut self.buffers.read[..want]) {
                        Ok(n) => break n.min(want),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e.kind()),
                    }
                };
                if n == 0 {
                    // A last line without a newline is a word too.
                    if (self.word_len > 0 || self.long)
                        && let Some(done) = self.end_line(stop)
                    {
                        return Ok(done);
                    }
                    return Ok(self.take_report());
                }
                self.report.bytes_read += n as u64;
                (self.pos, self.end) = (0, n);
            }
            let Buffers { read, word } = &mut *self.buffers;
            let chunk = &read[self.pos..self.end];
            let (part, ended) =
                memchr(b'\n', chunk).map_or((chunk, false), |i| (&chunk[..i], true));
            if !self.long {
                let len = self.word_len + part.len();
                if len > word.len() {
                    self.long = true;
                    word[..self.word_len].zeroize();
                    self.word_len = 0;
                } else {
                    word[self.word_len..len].copy_from_slice(part);
                    self.word_len = len;
                }
            }
            self.pos += part.len() + usize::from(ended);
            if ended && let Some(done) = self.end_line(stop) {
                return Ok(done);
            }
        }
    }

    /// Ends the line read: skips it, or tries it. `Some` ends the run.
    fn end_line(&mut self, stop: &mut dyn FnMut() -> Option<Stop>) -> Option<Report> {
        let line = self.report.lines + 1;
        let mut len = self.word_len;
        if !self.long && len > 0 && self.buffers.word[len - 1] == b'\r' {
            len -= 1;
        }
        let long = self.long || len > MAX_WORD;
        let blank = !long && len == 0;
        if !long && !blank {
            if self.report.words_tried >= self.limits.max_words {
                return Some(self.take_stopped(Stop::Words));
            }
            if let Some(by) = stop() {
                return Some(self.take_stopped(by));
            }
            self.report.words_tried += 1;
            let word = &self.buffers.word[..len];
            if self.target.matches(word) {
                self.report.lines = line;
                self.report.outcome = Outcome::Found {
                    line,
                    secret: Zeroizing::new(word.to_vec()),
                };
                return Some(self.take_report());
            }
        }
        self.report.lines = line;
        if long {
            self.report.long_lines += 1;
            self.report.first_long_line.get_or_insert(line);
        } else if blank {
            self.report.blank_lines += 1;
        }
        self.buffers.word[..self.word_len].zeroize();
        self.word_len = 0;
        self.long = false;
        None
    }

    /// The report of a run stopped `by` a bound: the line being read (or the
    /// next) and the rest were not tried.
    fn take_stopped(&mut self, by: Stop) -> Report {
        self.report.outcome = Outcome::Stopped {
            by,
            line: self.report.lines + 1,
        };
        self.take_report()
    }

    const fn take_report(&mut self) -> Report {
        std::mem::replace(&mut self.report, Report::empty())
    }
}

#[cfg(test)]
mod tests;
