//! Chunked body reader with trailers.
//!
//! A sans-io decoder for `Transfer-Encoding: chunked` (RFC 9112 section 7.1).
//! It is strict where a next hop could read the framing differently and
//! tolerant only where the grammar allows it:
//!
//! - A chunk size is 1 to [`MAX_CHUNK_SIZE_DIGITS`] hex digits, nothing
//!   else: no sign, no `0x`, no leading or trailing whitespace. The line
//!   ends in exactly CRLF (no bare LF, no lone CR).
//! - Chunk extensions follow the grammar (`BWS ";" BWS name [BWS "=" BWS
//!   (token / quoted-string)]`), are at most
//!   [`Limits::max_chunk_extension_bytes`] long, and are recorded once per
//!   body (`chunk_extension`), then ignored.
//! - Chunk data is followed by exactly CRLF.
//! - Trailer lines end in CRLF and the trailer section stays within the
//!   head limits ([`Limits::max_head_bytes`], [`Limits::max_header_lines`]).
//!   Its fields are read by the head scanner, so they are kept as sent and
//!   their oddities recorded.
//!
//! The decoder never buffers chunk data: [`ChunkedDecoder::step`] returns
//! ranges of its input. It buffers only the current chunk-size line and
//! the trailer section, both bounded.
//!
//! Owner: bn-3gj.

use std::ops::Range;

use memchr::memchr;

use super::head::MessageKind;
use super::limits::Limits;
use super::scan::{is_tchar, scan_head};
use crate::flow::{Anomaly, AnomalyKind, Headers};

/// Most hex digits a chunk size may have (a `u64`). Leading zeros count:
/// a longer run is refused rather than read in a way another parser might
/// truncate.
pub const MAX_CHUNK_SIZE_DIGITS: usize = 16;

/// Why a chunked body is malformed. Each has an anomaly kind that breaks
/// framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ChunkError {
    /// The chunk-size line is not 1 to 16 hex digits, optional extensions
    /// and CRLF.
    #[error("invalid chunk-size line")]
    InvalidSize,
    /// The chunk extensions do not follow the grammar.
    #[error("invalid chunk extension")]
    InvalidExtension,
    /// The chunk extensions are longer than the limit.
    #[error("chunk extensions longer than {limit} bytes")]
    ExtensionTooLong {
        /// The configured limit.
        limit: usize,
    },
    /// Chunk data was not followed by CRLF.
    #[error("chunk data not followed by CRLF")]
    MissingCrlf,
    /// A trailer line did not end in CRLF, or held a lone CR.
    #[error("trailer line not ending in CRLF")]
    TrailerLineEnding,
    /// The trailer section is over the head limits.
    #[error("trailer section over the head limits")]
    TrailersTooLarge,
}

impl ChunkError {
    /// The anomaly recorded on the flow.
    #[must_use]
    pub const fn anomaly_kind(self) -> AnomalyKind {
        match self {
            Self::InvalidSize => AnomalyKind::InvalidChunkSize,
            Self::InvalidExtension => AnomalyKind::InvalidChunkExtension,
            Self::ExtensionTooLong { .. } => AnomalyKind::ChunkExtensionTooLong,
            Self::MissingCrlf | Self::TrailerLineEnding => AnomalyKind::MissingChunkCrlf,
            Self::TrailersTooLarge => AnomalyKind::TrailersTooLarge,
        }
    }
}

/// The trailer section of a chunked body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trailers {
    /// Trailer fields in order, as the head scanner reads header lines.
    pub headers: Headers,
    /// The section exactly as received, its final CRLF included (just
    /// `\r\n` when there are no trailer fields).
    pub raw: Vec<u8>,
    /// Oddities in the trailer lines; offsets are from the start of the
    /// body on the wire.
    pub anomalies: Vec<Anomaly>,
}

/// What one [`ChunkedDecoder::step`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// Body bytes: this range of the input given to `step`.
    Data(Range<usize>),
    /// Every byte given was taken; more are needed.
    NeedMore,
    /// The last chunk and the trailer section ended. The body is complete;
    /// the bytes after it are the next message.
    Done(Box<Trailers>),
    /// The body is malformed at this body offset (from the start of the
    /// body on the wire). Nothing after it can be assigned to a message.
    Error(ChunkError, u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    SizeLine,
    Data { remaining: u64 },
    DataCr,
    DataLf,
    Trailers,
    Done,
    Failed(ChunkError, u64),
}

/// Sans-io chunked decoder. Feed it the bytes after the head with
/// [`step`](Self::step), repeatedly, until it reports `Done` or `Error`.
#[derive(Debug, Clone)]
pub struct ChunkedDecoder {
    limits: Limits,
    state: State,
    /// The current chunk-size line, bounded by the size and extension
    /// limits.
    line: Vec<u8>,
    /// The trailer section so far, bounded by the head limits.
    trailers: Vec<u8>,
    /// Where the current trailer line starts in `trailers`.
    trailer_line: usize,
    trailer_lines: usize,
    /// Body bytes taken on the wire so far.
    wire: u64,
    /// Body offset where the current line started.
    line_start: u64,
    /// Decoded body bytes so far.
    decoded: u64,
    anomalies: Vec<Anomaly>,
}

impl ChunkedDecoder {
    /// A decoder at the start of a chunked body.
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: State::SizeLine,
            line: Vec::new(),
            trailers: Vec::new(),
            trailer_line: 0,
            trailer_lines: 0,
            wire: 0,
            line_start: 0,
            decoded: 0,
            anomalies: Vec::new(),
        }
    }

    /// Body bytes taken on the wire so far (chunk framing included).
    #[must_use]
    pub const fn wire_len(&self) -> u64 {
        self.wire
    }

    /// Decoded body bytes returned so far.
    #[must_use]
    pub const fn decoded_len(&self) -> u64 {
        self.decoded
    }

    /// True once the last chunk and trailers have been read.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Anomalies found in the chunk framing so far (`chunk_extension`, at
    /// most once).
    #[must_use]
    pub fn anomalies(&self) -> &[Anomaly] {
        &self.anomalies
    }

    /// Bytes held: the partial size line and trailer section.
    #[must_use]
    pub const fn buffered_len(&self) -> usize {
        self.line.len() + self.trailers.len()
    }

    /// Most bytes a chunk-size line may have, CRLF included.
    const fn max_line(&self) -> usize {
        MAX_CHUNK_SIZE_DIGITS + self.limits.max_chunk_extension_bytes + 2
    }

    /// Takes bytes from `input` until there is something to report. Returns
    /// how many were taken and what was found; a `Data` range lies inside
    /// the bytes taken. Call again with the rest. After `Done` it takes
    /// nothing and reports `NeedMore`; after `Error` it reports the same
    /// error again.
    pub fn step(&mut self, input: &[u8]) -> (usize, Decoded) {
        let mut pos = 0;
        loop {
            let rest = &input[pos..];
            match self.state {
                State::Failed(error, offset) => return (pos, Decoded::Error(error, offset)),
                State::Done => return (pos, Decoded::NeedMore),
                _ if rest.is_empty() => return (pos, Decoded::NeedMore),
                State::SizeLine => {
                    if self.line.is_empty() {
                        self.line_start = self.wire;
                    }
                    let (part, complete) =
                        memchr(b'\n', rest).map_or((rest, false), |lf| (&rest[..=lf], true));
                    let room = self.max_line() + 1 - self.line.len();
                    let take = part.len().min(room);
                    self.line.extend_from_slice(&part[..take]);
                    self.take(&mut pos, take);
                    if self.line.len() > self.max_line() {
                        let error = if self.line.contains(&b';') {
                            ChunkError::ExtensionTooLong {
                                limit: self.limits.max_chunk_extension_bytes,
                            }
                        } else {
                            ChunkError::InvalidSize
                        };
                        return self.fail(pos, error, self.line_start);
                    }
                    if !complete {
                        continue;
                    }
                    let line = std::mem::take(&mut self.line);
                    match self.parse_size_line(&line) {
                        Ok((size, extensions)) => {
                            if extensions && self.anomalies.is_empty() {
                                self.anomalies.push(
                                    Anomaly::new(AnomalyKind::ChunkExtension).at(self.line_start),
                                );
                            }
                            self.state = if size == 0 {
                                self.line_start = self.wire;
                                State::Trailers
                            } else {
                                State::Data { remaining: size }
                            };
                        }
                        Err(error) => return self.fail(pos, error, self.line_start),
                    }
                    self.line = line;
                    self.line.clear();
                }
                State::Data { remaining } => {
                    let n = usize::try_from(remaining).map_or(rest.len(), |r| r.min(rest.len()));
                    let start = pos;
                    self.take(&mut pos, n);
                    self.decoded += n as u64;
                    let remaining = remaining - n as u64;
                    self.state = if remaining == 0 {
                        State::DataCr
                    } else {
                        State::Data { remaining }
                    };
                    return (pos, Decoded::Data(start..pos));
                }
                State::DataCr | State::DataLf => {
                    let (want, next) = if self.state == State::DataCr {
                        (b'\r', State::DataLf)
                    } else {
                        (b'\n', State::SizeLine)
                    };
                    if rest[0] != want {
                        return self.fail(pos, ChunkError::MissingCrlf, self.wire);
                    }
                    self.take(&mut pos, 1);
                    self.state = next;
                }
                State::Trailers => {
                    if let Some(done) = self.trailer_bytes(rest, &mut pos) {
                        return done;
                    }
                }
            }
        }
    }

    /// Takes trailer bytes from `rest` (which starts at `*pos`); returns
    /// a result when the section ended or failed.
    fn trailer_bytes(&mut self, rest: &[u8], pos: &mut usize) -> Option<(usize, Decoded)> {
        let current_start = self.trailer_line;
        let (part, complete) = memchr(b'\n', rest).map_or((rest, false), |lf| (&rest[..=lf], true));
        let room = self
            .limits
            .max_head_bytes
            .saturating_sub(self.trailers.len());
        if part.len() > room {
            self.take(pos, room);
            return Some(self.fail(*pos, ChunkError::TrailersTooLarge, self.wire));
        }
        self.trailers.extend_from_slice(part);
        self.take(pos, part.len());
        if !complete {
            return None;
        }
        let line = &self.trailers[current_start..];
        let Some(content) = line.strip_suffix(b"\r\n") else {
            let at = self.line_start + current_start as u64;
            return Some(self.fail(*pos, ChunkError::TrailerLineEnding, at));
        };
        if content.contains(&b'\r') {
            let at = self.line_start + current_start as u64;
            return Some(self.fail(*pos, ChunkError::TrailerLineEnding, at));
        }
        if !content.is_empty() {
            self.trailer_line = self.trailers.len();
            self.trailer_lines += 1;
            if self.trailer_lines > self.limits.max_header_lines {
                return Some(self.fail(*pos, ChunkError::TrailersTooLarge, self.wire));
            }
            return None;
        }
        // The empty line: the body is complete.
        self.state = State::Done;
        let raw = std::mem::take(&mut self.trailers);
        Some((
            *pos,
            Decoded::Done(Box::new(read_trailers(raw, self.line_start))),
        ))
    }

    const fn take(&mut self, pos: &mut usize, n: usize) {
        *pos += n;
        self.wire += n as u64;
    }

    fn fail(&mut self, pos: usize, error: ChunkError, offset: u64) -> (usize, Decoded) {
        self.state = State::Failed(error, offset);
        self.line = Vec::new();
        self.trailers = Vec::new();
        (pos, Decoded::Error(error, offset))
    }

    /// A complete chunk-size line, LF included: the size, and whether it
    /// had extensions.
    fn parse_size_line(&self, line: &[u8]) -> Result<(u64, bool), ChunkError> {
        let content = line.strip_suffix(b"\r\n").ok_or(ChunkError::InvalidSize)?;
        if content.contains(&b'\r') {
            return Err(ChunkError::InvalidSize);
        }
        let digits = content.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        if digits == 0 || digits > MAX_CHUNK_SIZE_DIGITS {
            return Err(ChunkError::InvalidSize);
        }
        let size = content[..digits].iter().fold(0u64, |acc, &b| {
            // At most 16 hex digits: never overflows.
            (acc << 4) | u64::from(hex_value(b))
        });
        let extensions = &content[digits..];
        if extensions.is_empty() {
            return Ok((size, false));
        }
        // Only BWS then ';' may follow the size.
        let first = extensions.iter().position(|&b| !is_ws(b));
        if first.map(|i| extensions[i]) != Some(b';') {
            return Err(ChunkError::InvalidSize);
        }
        if extensions.len() > self.limits.max_chunk_extension_bytes {
            return Err(ChunkError::ExtensionTooLong {
                limit: self.limits.max_chunk_extension_bytes,
            });
        }
        if !valid_extensions(extensions) {
            return Err(ChunkError::InvalidExtension);
        }
        Ok((size, true))
    }
}

const fn hex_value(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

const fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn skip_ws(text: &[u8], mut i: usize) -> usize {
    while i < text.len() && is_ws(text[i]) {
        i += 1;
    }
    i
}

const fn token_end(text: &[u8], mut i: usize) -> usize {
    while i < text.len() && is_tchar(text[i]) {
        i += 1;
    }
    i
}

/// End of a quoted-string starting at `text[i] == '"'`, after the closing
/// quote; `None` when it is not one.
fn quoted_end(text: &[u8], mut i: usize) -> Option<usize> {
    i += 1;
    while i < text.len() {
        match text[i] {
            b'"' => return Some(i + 1),
            b'\\' => {
                let escaped = *text.get(i + 1)?;
                if !(escaped == b'\t' || escaped == b' ' || escaped >= 0x21 && escaped != 0x7f) {
                    return None;
                }
                i += 2;
            }
            b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff => i += 1,
            _ => return None,
        }
    }
    None
}

/// `*( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`, the
/// whole input, nothing after the last extension.
fn valid_extensions(text: &[u8]) -> bool {
    let mut i = 0;
    while i < text.len() {
        i = skip_ws(text, i);
        if text.get(i) != Some(&b';') {
            return false;
        }
        i = skip_ws(text, i + 1);
        let name_end = token_end(text, i);
        if name_end == i {
            return false;
        }
        i = name_end;
        let eq = skip_ws(text, i);
        if text.get(eq) == Some(&b'=') {
            let value = skip_ws(text, eq + 1);
            i = if text.get(value) == Some(&b'"') {
                match quoted_end(text, value) {
                    Some(end) => end,
                    None => return false,
                }
            } else {
                let end = token_end(text, value);
                if end == value {
                    return false;
                }
                end
            };
        }
    }
    true
}

/// Reads a complete trailer section (lines ending CRLF, then CRLF) with the
/// head scanner, by giving it a status line to stand on. `body_offset` is
/// where the section starts in the body, for anomaly offsets.
fn read_trailers(raw: Vec<u8>, body_offset: u64) -> Trailers {
    const PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\n";
    let mut head = Vec::with_capacity(PREFIX.len() + raw.len());
    head.extend_from_slice(PREFIX);
    head.extend_from_slice(&raw);
    let scan = scan_head(MessageKind::Response, &head);
    let anomalies = scan
        .anomalies
        .into_iter()
        .map(|mut a| {
            a.offset = a
                .offset
                .map(|o| o.saturating_sub(PREFIX.len() as u64) + body_offset);
            a
        })
        .collect();
    Trailers {
        headers: scan.headers,
        raw,
        anomalies,
    }
}

#[cfg(test)]
mod tests;
