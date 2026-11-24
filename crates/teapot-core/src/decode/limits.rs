//! Decode limits and the typed result (plan 6.2): 20 MiB of output, chain
//! depth 3, an expansion-ratio guard, an input cap and the window caps that
//! bound decoder memory.
//!
//! The output cap is the real protection against bombs. The ratio guard
//! (default 1000, applied only above 1 MiB of output) is deliberately loose,
//! so repetitive but ordinary bodies (logs, repeated JSON records) decode
//! whole; it is configurable for callers that want a tighter allowance. The
//! plan's "expansion ratio of 100" is relaxed to this on the lead's decision.
//!
//! Every decoder in this module is streaming. [`drain`] pulls output in small
//! chunks and stops the moment the allowance is used up, so a bomb is never
//! inflated and then measured: output memory is bounded by the allowance plus
//! one chunk, whatever the input claims. Decoder state is bounded separately:
//! deflate's window is 32 KiB by format, brotli's 16 MiB (large-window streams
//! are refused) and zstd's is capped at 8 MiB.
//!
//! Owner: bn-3tf.

use std::io::{self, Read};

use serde::Serialize;

/// Size of the read chunk used while draining a decoder.
const CHUNK: usize = 16 * 1024;

/// The default output cap. It must equal `filter::eval::MAX_BODY_TEXT` (a test
/// checks it), so a filter never asks for more than a decode can give.
pub const DEFAULT_MAX_OUTPUT: usize = 20 * 1024 * 1024;

/// Limits applied to one decode call. A whole chain shares one set, measured
/// against the original input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Hard cap on output bytes. Default 20 MiB.
    pub max_output: usize,
    /// Most input bytes read. Default 20 MiB, the capture cap (plan 6.6), so a
    /// stored body is always read whole; a longer input is decoded up to the
    /// cap and reported as [`TruncationReason::InputLimit`]. It bounds the
    /// time one decode can take.
    pub max_input: usize,
    /// Output may not exceed this multiple of the *original* compressed input,
    /// however many codings are chained. Default 1000.
    pub max_ratio: usize,
    /// The ratio rule only applies above this many output bytes, so a small
    /// body that inflates a lot is not called a bomb. Default 1 MiB.
    pub ratio_floor: usize,
    /// Most non-identity codings in one `Content-Encoding` chain. Default 3.
    pub max_depth: usize,
    /// Largest zstd window, as a power of two. Default 23 (8 MiB), the limit
    /// RFC 9659 sets for the `zstd` HTTP content coding. A frame asking for
    /// more is refused before the library allocates, because the window is
    /// memory the decoder sets aside on the sender's say-so.
    pub zstd_window_log_max: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_output: DEFAULT_MAX_OUTPUT,
            max_input: DEFAULT_MAX_OUTPUT,
            max_ratio: 1000,
            ratio_floor: 1024 * 1024,
            max_depth: 3,
            zstd_window_log_max: 23,
        }
    }
}

impl Limits {
    /// The output allowance for an original input of `input_len` bytes, and
    /// which rule sets it.
    #[must_use]
    pub fn allowance(&self, input_len: usize) -> (usize, TruncationReason) {
        let by_ratio = input_len
            .saturating_mul(self.max_ratio)
            .max(self.ratio_floor);
        if by_ratio < self.max_output {
            (by_ratio, TruncationReason::RatioLimit)
        } else {
            (self.max_output, TruncationReason::OutputLimit)
        }
    }
}

/// A content coding teapot can decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coding {
    /// gzip (`gzip`, `x-gzip`), all members.
    Gzip,
    /// `deflate`: zlib-wrapped per RFC 9110, with raw deflate accepted as some
    /// servers send it.
    Deflate,
    /// Brotli (`br`).
    Brotli,
    /// Zstandard (`zstd`).
    Zstd,
}

impl Coding {
    /// Parse one `Content-Encoding` token (already trimmed), ignoring case.
    /// `identity` is not a coding; the chain parser skips it.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        const NAMES: [(&str, Coding); 5] = [
            ("gzip", Coding::Gzip),
            ("x-gzip", Coding::Gzip),
            ("deflate", Coding::Deflate),
            ("br", Coding::Brotli),
            ("zstd", Coding::Zstd),
        ];
        NAMES
            .iter()
            .find(|(name, _)| token.eq_ignore_ascii_case(name))
            .map(|&(_, coding)| coding)
    }
}

/// Why decoding stopped early on a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationReason {
    /// The absolute output cap was reached.
    OutputLimit,
    /// Output outgrew the expansion ratio against the original input.
    RatioLimit,
    /// The input was longer than the input cap; only its prefix was decoded.
    InputLimit,
}

/// How a stream was faulty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// The bytes are not valid for the coding (bad header, bad data, bad
    /// checksum, or trailing garbage after the end).
    Corrupt,
    /// The input ended before the stream did.
    UnexpectedEnd,
}

/// How a decode ended. Anything but `Complete` still carries the bytes
/// produced so far, which is what an inspector wants to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Status {
    /// The whole input decoded.
    Complete,
    /// Stopped at a limit; the output is a prefix of the full decode.
    Truncated {
        /// Which limit.
        reason: TruncationReason,
    },
    /// The input is not valid for the coding, or ends early. The output is
    /// what decoded before the fault.
    Malformed {
        /// The coding that failed.
        coding: Coding,
        /// What was wrong.
        fault: Fault,
    },
    /// The stream asked for a window larger than the limit, so it was refused
    /// before any output: honouring it would let the sender choose how much
    /// memory teapot allocates.
    WindowTooLarge {
        /// Brotli or zstd.
        coding: Coding,
        /// Window the stream asked for, in bytes.
        requested: u64,
        /// The largest window allowed, in bytes.
        max: u64,
    },
}

/// Output of a decode with its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Decoded bytes; a prefix of the full decode unless `status` is
    /// [`Status::Complete`].
    pub data: Vec<u8>,
    /// How decoding ended: the first stage that did not complete, in decode
    /// order.
    pub status: Status,
    /// The codings undone, in decode order (the header's order reversed).
    pub codings: Vec<Coding>,
}

impl Decoded {
    /// True when `data` is the whole decoded body.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.status, Status::Complete)
    }
}

/// How [`drain`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The reader reported a clean end.
    Eof,
    /// The decoder produced output past the allowance or requested prefix.
    Truncated,
    /// The reader failed.
    Error(Fault),
}

/// Read `reader` to the end or to `allowed` bytes, whichever is first. The
/// buffer grows to at most `allowed` bytes: never more than that is
/// allocated for output.
pub fn drain<R: Read>(reader: R, allowed: usize) -> (Vec<u8>, End) {
    drain_prefix(reader, allowed, allowed)
}

/// Read through the first successful call that crosses `prefix`. Keep its
/// output up to the hard allowance. The preview never changes the buffer
/// size supplied to `Read`, even after a short read. A decoder can report a
/// fault differently for different buffer sizes, so this must match `drain`.
pub(super) fn drain_prefix<R: Read>(
    mut reader: R,
    allowed: usize,
    prefix: usize,
) -> (Vec<u8>, End) {
    let mut data = Vec::new();
    let mut buf = [0u8; CHUNK];
    loop {
        let room = allowed - data.len();
        // Ask for one byte past the room, so "exactly at the cap" and "over it"
        // can be told apart without decoding further.
        let want = CHUNK.min(room.saturating_add(1));
        match reader.read(&mut buf[..want]) {
            Ok(0) => return (data, End::Eof),
            Ok(n) => {
                let take = n.min(room);
                grow(&mut data, take, allowed);
                data.extend_from_slice(&buf[..take]);
                if n > room || data.len() > prefix {
                    return (data, End::Truncated);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return (data, End::Error(fault_of(&e))),
        }
    }
}

/// Make room for `extra` more bytes, doubling but never past `cap`.
fn grow(data: &mut Vec<u8>, extra: usize, cap: usize) {
    let need = data.len() + extra;
    if need > data.capacity() {
        let target = need.max(data.capacity().saturating_mul(2)).min(cap);
        data.reserve_exact(target - data.len());
    }
}

/// An I/O error from a decoder as a [`Fault`].
#[must_use]
pub fn fault_of(error: &io::Error) -> Fault {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        Fault::UnexpectedEnd
    } else {
        Fault::Corrupt
    }
}

/// Turn a drain result into a [`Status`].
#[must_use]
pub const fn status_of(end: End, coding: Coding, reason: TruncationReason) -> Status {
    match end {
        End::Eof => Status::Complete,
        End::Truncated => Status::Truncated { reason },
        End::Error(fault) => Status::Malformed { coding, fault },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowance_picks_the_tighter_rule() {
        let limits = Limits::default();
        assert_eq!(
            limits.allowance(10),
            (1024 * 1024, TruncationReason::RatioLimit)
        );
        assert_eq!(
            limits.allowance(2000),
            (2_000_000, TruncationReason::RatioLimit)
        );
        assert_eq!(
            limits.allowance(1 << 15),
            (DEFAULT_MAX_OUTPUT, TruncationReason::OutputLimit)
        );
        assert_eq!(
            limits.allowance(usize::MAX),
            (DEFAULT_MAX_OUTPUT, TruncationReason::OutputLimit)
        );
    }

    #[test]
    fn default_output_cap_matches_the_filter_limit() {
        assert_eq!(DEFAULT_MAX_OUTPUT, crate::filter::eval::MAX_BODY_TEXT);
    }

    #[test]
    fn drain_stops_exactly_at_the_cap() {
        let input = vec![7u8; 100];
        assert_eq!(drain(&input[..], 100), (input.clone(), End::Eof));
        let (data, end) = drain(&input[..], 99);
        assert_eq!((data.len(), end), (99, End::Truncated));
        let (data, end) = drain(&input[..], 0);
        assert_eq!((data.len(), end), (0, End::Truncated));
        assert!(data.capacity() <= 99);
    }

    #[test]
    fn coding_tokens_ignore_case() {
        assert_eq!(Coding::from_token("GZip"), Some(Coding::Gzip));
        assert_eq!(Coding::from_token("X-GZIP"), Some(Coding::Gzip));
        assert_eq!(Coding::from_token("BR"), Some(Coding::Brotli));
        assert_eq!(Coding::from_token("compress"), None);
        assert_eq!(Coding::from_token("identity"), None);
    }
}
