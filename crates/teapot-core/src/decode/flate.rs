//! gzip and deflate, zlib-wrapped and raw (`flate2`, `miniz_oxide` backend).
//!
//! Memory: the deflate window is 32 KiB by format, and output goes through
//! [`drain`]. One unbounded allocation remains in `flate2`: a gzip header's
//! file name and comment are read whole, but they come from the input, which
//! is already capped.
//!
//! Owner: bn-3tf.

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};

use super::limits::{Coding, Fault, Status, TruncationReason, drain, drain_prefix, status_of};

/// Decode gzip (every member, as `gzip` allows several) into at most
/// `allowed` bytes.
#[must_use]
pub fn decode_gzip(input: &[u8], allowed: usize, reason: TruncationReason) -> (Vec<u8>, Status) {
    decode_gzip_prefix(input, allowed, reason, allowed)
}

pub(super) fn decode_gzip_prefix(
    input: &[u8],
    allowed: usize,
    reason: TruncationReason,
    prefix: usize,
) -> (Vec<u8>, Status) {
    let (data, end) = drain_prefix(MultiGzDecoder::new(input), allowed, prefix);
    (data, status_of(end, Coding::Gzip, reason))
}

/// Decode a zlib-wrapped deflate stream into at most `allowed` bytes. Bytes
/// after the stream's end are ignored, as `flate2` does.
#[must_use]
pub fn decode_zlib(input: &[u8], allowed: usize, reason: TruncationReason) -> (Vec<u8>, Status) {
    let (data, end) = drain(ZlibDecoder::new(input), allowed);
    (data, status_of(end, Coding::Deflate, reason))
}

/// Decode a raw deflate stream (no zlib header) into at most `allowed` bytes.
#[must_use]
pub fn decode_raw_deflate(
    input: &[u8],
    allowed: usize,
    reason: TruncationReason,
) -> (Vec<u8>, Status) {
    let (data, end) = drain(DeflateDecoder::new(input), allowed);
    (data, status_of(end, Coding::Deflate, reason))
}

/// True if `input` starts with a valid zlib header without a preset
/// dictionary (RFC 1950: method 8, window at most 32 KiB, check bits).
fn has_zlib_header(input: &[u8]) -> bool {
    match input {
        [cmf, flg, ..] => {
            cmf & 0x0f == 8
                && cmf >> 4 <= 7
                && flg & 0x20 == 0
                && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0
        }
        _ => false,
    }
}

/// HTTP `deflate`: zlib-wrapped per RFC 9110, raw in practice for some
/// servers.
///
/// A valid zlib header means zlib. If that fails before producing
/// anything (a raw stream whose first bytes happen to look like a zlib header,
/// about one in 500), raw is tried too.
#[must_use]
pub fn decode_deflate(input: &[u8], allowed: usize, reason: TruncationReason) -> (Vec<u8>, Status) {
    if has_zlib_header(input) {
        let (data, status) = decode_zlib(input, allowed, reason);
        let failed_at_once = data.is_empty()
            && matches!(
                status,
                Status::Malformed {
                    fault: Fault::Corrupt,
                    ..
                }
            );
        if !failed_at_once {
            return (data, status);
        }
        let (raw, raw_status) = decode_raw_deflate(input, allowed, reason);
        if raw_status == Status::Complete {
            return (raw, raw_status);
        }
        return (data, status);
    }
    decode_raw_deflate(input, allowed, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zlib_header_check() {
        assert!(has_zlib_header(&[0x78, 0x9c]));
        assert!(has_zlib_header(&[0x78, 0x01]));
        assert!(has_zlib_header(&[0x78, 0xda]));
        assert!(!has_zlib_header(&[0x78, 0x9d]));
        assert!(!has_zlib_header(&[0x78]));
        // FDICT set: a preset dictionary teapot cannot know.
        assert!(!has_zlib_header(&[0x78, 0xbb]));
    }
}
