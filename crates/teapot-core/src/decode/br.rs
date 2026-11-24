//! Brotli (`brotli` crate, pure Rust).
//!
//! The stream decoder is driven directly rather than through
//! `brotli::Decompressor`, because that reader reports a stream cut short as
//! a clean end of file; here the decoder's own verdict ("needs more input")
//! becomes [`Fault::UnexpectedEnd`].
//!
//! Memory: RFC 7932 caps the window at 16 MiB, and the decoder grows its ring
//! buffer toward the window only as output needs it. "Large window" brotli (an
//! extension allowing 1 GiB windows, which `brotli` accepts by default) is
//! refused with [`Status::WindowTooLarge`], and the decoder is built strict so
//! it refuses them too.
//!
//! Owner: bn-3tf.

use std::io::{self, Read};

use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, HeapAlloc, HuffmanCode};

use super::limits::{Coding, Status, TruncationReason, drain_prefix, status_of};

/// The largest window RFC 7932 allows: `WBITS` 24.
pub const MAX_WINDOW: u64 = 1 << 24;

/// Window a brotli stream asks for, in bytes (`1 << WBITS`), from its first
/// bytes. `None` when the input is too short to say or the header is invalid;
/// the decoder then judges it.
#[must_use]
pub fn requested_window(input: &[u8]) -> Option<u64> {
    let first = *input.first()?;
    if first & 1 == 0 {
        return Some(1 << 16);
    }
    let n = (first >> 1) & 7;
    if n != 0 {
        return Some(1 << (17 + n));
    }
    match (first >> 4) & 7 {
        // Large window: one zero bit, then six bits of WBITS.
        1 if first & 0x80 == 0 => {
            let bits = input.get(1)? & 0x3f;
            Some(1u64 << bits)
        }
        1 => None,
        0 => Some(1 << 17),
        m => Some(1 << (8 + m)),
    }
}

type State = BrotliState<HeapAlloc<u8>, HeapAlloc<u32>, HeapAlloc<HuffmanCode>>;

/// A `Read` over a brotli stream held in memory, reporting truncation and
/// trailing data as errors.
struct Reader<'a> {
    state: Box<State>,
    input: &'a [u8],
    offset: usize,
    /// The decoder's verdict, reported after any bytes from the same call.
    after: Verdict,
}

/// Where a [`Reader`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Still decoding.
    Running,
    /// The stream ended cleanly.
    Done,
    /// The stream failed; this error is reported.
    Failed(io::ErrorKind),
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.after {
                Verdict::Done => return Ok(0),
                Verdict::Failed(kind) => {
                    return Err(io::Error::new(kind, "brotli stream not decodable"));
                }
                Verdict::Running if buf.is_empty() => return Ok(0),
                Verdict::Running => {}
            }
            let mut available_in = self.input.len() - self.offset;
            let mut available_out = buf.len();
            let mut written = 0;
            let mut total_out = 0;
            let result = BrotliDecompressStream(
                &mut available_in,
                &mut self.offset,
                self.input,
                &mut available_out,
                &mut written,
                buf,
                &mut total_out,
                &mut self.state,
            );
            match result {
                // With room in `buf` this always writes something; if it did
                // not, the decoder cannot progress, which is a fault.
                BrotliResult::NeedsMoreOutput if written == 0 => {
                    self.after = Verdict::Failed(io::ErrorKind::InvalidData);
                }
                BrotliResult::NeedsMoreOutput => {}
                // Everything decoded; bytes after the stream's end are garbage.
                BrotliResult::ResultSuccess if self.offset < self.input.len() => {
                    self.after = Verdict::Failed(io::ErrorKind::InvalidData);
                }
                BrotliResult::ResultSuccess => self.after = Verdict::Done,
                // All the input was given, so "more input" means it was cut short.
                BrotliResult::NeedsMoreInput => {
                    self.after = Verdict::Failed(io::ErrorKind::UnexpectedEof);
                }
                BrotliResult::ResultFailure => {
                    self.after = Verdict::Failed(io::ErrorKind::InvalidData);
                }
            }
            // Bytes first; the verdict comes on the next call.
            if written > 0 {
                return Ok(written);
            }
        }
    }
}

fn strict_state() -> State {
    State::new_strict(
        HeapAlloc::new(0),
        HeapAlloc::new(0),
        HeapAlloc::new(HuffmanCode::default()),
    )
}

/// Decode a brotli stream into at most `allowed` bytes.
#[must_use]
pub fn decode_brotli(input: &[u8], allowed: usize, reason: TruncationReason) -> (Vec<u8>, Status) {
    decode_brotli_prefix(input, allowed, reason, allowed)
}

pub(super) fn decode_brotli_prefix(
    input: &[u8],
    allowed: usize,
    reason: TruncationReason,
    prefix: usize,
) -> (Vec<u8>, Status) {
    if let Some(requested) = requested_window(input)
        && requested > MAX_WINDOW
    {
        return (
            Vec::new(),
            Status::WindowTooLarge {
                coding: Coding::Brotli,
                requested,
                max: MAX_WINDOW,
            },
        );
    }
    let reader = Reader {
        state: Box::new(strict_state()),
        input,
        offset: 0,
        after: Verdict::Running,
    };
    let (data, end) = drain_prefix(reader, allowed, prefix);
    (data, status_of(end, Coding::Brotli, reason))
}
