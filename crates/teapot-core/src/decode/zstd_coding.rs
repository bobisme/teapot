//! zstd (`zstd` crate; C sources compiled by its build script, no system
//! library). Named so it does not shadow the `zstd` crate.
//!
//! The reference C decoder is kept (rather than a pure-Rust one) because it is
//! the most fuzzed zstd decoder there is and it enforces a window cap itself.
//! The window is capped twice: the first frame's header is read here and a
//! window above the cap is refused with [`Status::WindowTooLarge`] before the
//! library allocates anything, and the library is given the same cap for every
//! later frame (a later frame over it ends the decode as
//! [`Fault::Corrupt`](super::limits::Fault::Corrupt), after the earlier
//! frames' output).
//!
//! Owner: bn-3tf.

use zstd::stream::read::Decoder;

use super::limits::{Coding, Fault, Status, TruncationReason, drain_prefix, status_of};

const MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Skippable frames before the first real one that are looked past.
const MAX_SKIPPABLE: usize = 16;

/// Window a stream's first zstd frame asks for, in bytes.
///
/// That is the window descriptor, or the content size for a single-segment
/// frame. Leading
/// skippable frames are passed over. `None` when the header is not there to
/// read or is not zstd; the library then judges the input.
#[must_use]
pub fn requested_window(input: &[u8]) -> Option<u64> {
    let mut at = 0usize;
    for _ in 0..=MAX_SKIPPABLE {
        let magic = input.get(at..at.checked_add(4)?)?;
        if magic == MAGIC {
            return frame_window(input.get(at + 4..)?);
        }
        // Skippable frame: magic 0x184D2A5?, little-endian; a 4-byte size.
        if magic[1..] == [0x2A, 0x4D, 0x18] && magic[0] & 0xF0 == 0x50 {
            let size = input.get(at + 4..at + 8)?;
            let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]);
            at = at
                .checked_add(8)?
                .checked_add(usize::try_from(size).ok()?)?;
            continue;
        }
        return None;
    }
    None
}

/// The window of one frame, from the bytes after its magic number.
fn frame_window(header: &[u8]) -> Option<u64> {
    let descriptor = *header.first()?;
    let single_segment = descriptor & 0x20 != 0;
    if !single_segment {
        let w = *header.get(1)?;
        let base = 1u64 << (10 + u32::from(w >> 3));
        return Some(base + (base / 8) * u64::from(w & 7));
    }
    // Single segment: the window is the content size, which follows the
    // dictionary ID.
    let dict_len = [0usize, 1, 2, 4][usize::from(descriptor & 3)];
    let at = 1 + dict_len;
    let size = match descriptor >> 6 {
        0 => u64::from(*header.get(at)?),
        1 => {
            let b = header.get(at..at + 2)?;
            u64::from(u16::from_le_bytes([b[0], b[1]])) + 256
        }
        2 => {
            let b = header.get(at..at + 4)?;
            u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        _ => {
            let b = header.get(at..at + 8)?;
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    };
    Some(size)
}

/// Decode zstd (every frame) into at most `allowed` bytes, refusing windows
/// above `1 << window_log_max`.
#[must_use]
pub fn decode_zstd(
    input: &[u8],
    allowed: usize,
    reason: TruncationReason,
    window_log_max: u32,
) -> (Vec<u8>, Status) {
    decode_zstd_prefix(input, allowed, reason, window_log_max, allowed)
}

pub(super) fn decode_zstd_prefix(
    input: &[u8],
    allowed: usize,
    reason: TruncationReason,
    window_log_max: u32,
    prefix: usize,
) -> (Vec<u8>, Status) {
    let max = 1u64 << window_log_max.min(31);
    if let Some(requested) = requested_window(input)
        && requested > max
    {
        return (
            Vec::new(),
            Status::WindowTooLarge {
                coding: Coding::Zstd,
                requested,
                max,
            },
        );
    }
    let failed = || {
        (
            Vec::new(),
            Status::Malformed {
                coding: Coding::Zstd,
                fault: Fault::Corrupt,
            },
        )
    };
    let Ok(mut decoder) = Decoder::with_buffer(input) else {
        return failed();
    };
    if decoder.window_log_max(window_log_max).is_err() {
        return failed();
    }
    let (data, end) = drain_prefix(decoder, allowed, prefix);
    (data, status_of(end, Coding::Zstd, reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_from_descriptor() {
        // Not single segment, window descriptor 0x58: exponent 11, mantissa 0.
        assert_eq!(
            requested_window(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58]),
            Some(1 << 21)
        );
        // Exponent 13, mantissa 7: 8 MiB + 7/8 of it, over an 8 MiB cap.
        assert_eq!(
            requested_window(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x6F]),
            Some((1 << 23) + 7 * (1 << 20))
        );
        // Single segment, 4-byte size after a 1-byte dictionary ID.
        assert_eq!(
            requested_window(&[0x28, 0xB5, 0x2F, 0xFD, 0xA1, 0x07, 0, 0, 0, 0x40]),
            Some(1 << 30)
        );
        // Behind a skippable frame.
        assert_eq!(
            requested_window(&[
                0x5A, 0x2A, 0x4D, 0x18, 2, 0, 0, 0, 9, 9, 0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58
            ]),
            Some(1 << 21)
        );
        assert_eq!(requested_window(b"not zstd"), None);
        assert_eq!(requested_window(&[0x28, 0xB5, 0x2F]), None);
    }
}
