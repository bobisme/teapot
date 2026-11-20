//! Base64, standard and URL-safe, padded or not. (Named `b64`, not `base64`, so
//! it does not shadow the `base64` crate.)
//!
//! Owner: bn-3g0.
//!
//! Decoding is lenient where people are: either alphabet, padding present or
//! not, ASCII whitespace (line-wrapped MIME) ignored, trailing bits not
//! checked. It is strict where it matters: a character outside both alphabets,
//! both alphabets mixed, padding in the middle, or a length no base64 text has
//! is an error.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use super::{CodecError, Format, check};

/// Which alphabet the input used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alphabet {
    /// `+` or `/` appeared.
    Standard,
    /// `-` or `_` appeared.
    UrlSafe,
    /// Only characters both alphabets share.
    Either,
}

const fn invalid(reason: &'static str) -> CodecError {
    CodecError::Invalid {
        format: Format::Base64,
        reason,
    }
}

/// The 6-bit value of `byte` and which alphabet it belongs to.
const fn value(byte: u8) -> Option<(u8, Alphabet)> {
    Some(match byte {
        b'A'..=b'Z' => (byte - b'A', Alphabet::Either),
        b'a'..=b'z' => (byte - b'a' + 26, Alphabet::Either),
        b'0'..=b'9' => (byte - b'0' + 52, Alphabet::Either),
        b'+' => (62, Alphabet::Standard),
        b'/' => (63, Alphabet::Standard),
        b'-' => (62, Alphabet::UrlSafe),
        b'_' => (63, Alphabet::UrlSafe),
        _ => return None,
    })
}

/// Decodes base64 text of either alphabet, with or without padding.
///
/// Returns the bytes and the alphabet used. `max` bounds the output.
///
/// # Errors
///
/// [`CodecError::Invalid`] for text that is not base64;
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn decode(input: &str, max: usize) -> Result<(Vec<u8>, Alphabet), CodecError> {
    let bytes = input.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut pad = 0;
    while end > 0 && bytes[end - 1] == b'=' && pad < 3 {
        end -= 1;
        pad += 1;
        while end > 0 && bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
    }
    if pad > 2 {
        return Err(invalid("more than two padding characters"));
    }
    // Upper bound on the output before reading a byte of it.
    if end / 4 * 3 > max {
        return Err(CodecError::TooLarge { limit: max });
    }
    let mut out = Vec::with_capacity((end / 4 * 3 + 3).min(max));
    let (mut acc, mut bits, mut count) = (0u32, 0u32, 0usize);
    let mut alphabet = Alphabet::Either;
    for &b in &bytes[..end] {
        if b.is_ascii_whitespace() {
            continue;
        }
        let Some((v, a)) = value(b) else {
            return Err(invalid(if b == b'=' {
                "padding in the middle"
            } else {
                "a character outside the alphabet"
            }));
        };
        match (alphabet, a) {
            (Alphabet::Standard, Alphabet::UrlSafe) | (Alphabet::UrlSafe, Alphabet::Standard) => {
                return Err(invalid("the standard and URL-safe alphabets are mixed"));
            }
            (Alphabet::Either, other) => alphabet = other,
            _ => {}
        }
        count += 1;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if count % 4 == 1 {
        return Err(invalid("a length no base64 text has"));
    }
    if pad > 0 && (count + pad) % 4 != 0 {
        return Err(invalid("padding does not complete the last group"));
    }
    check(out.len(), max)?;
    Ok((out, alphabet))
}

/// Encodes bytes as base64: standard and padded, or URL-safe and unpadded.
///
/// # Errors
///
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn encode(input: &[u8], url_safe: bool, max: usize) -> Result<String, CodecError> {
    check(input.len().div_ceil(3).saturating_mul(4), max)?;
    Ok(if url_safe {
        URL_SAFE_NO_PAD.encode(input)
    } else {
        STANDARD.encode(input)
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const BIG: usize = 1 << 20;

    #[test]
    fn known_values() {
        assert_eq!(decode("aGVsbG8=", BIG).expect("ok").0, b"hello");
        assert_eq!(decode("aGVsbG8", BIG).expect("ok").0, b"hello");
        assert_eq!(decode("aGVs\nbG8=", BIG).expect("ok").0, b"hello");
        assert_eq!(
            decode("_-8", BIG).expect("ok"),
            (vec![0xff, 0xef], Alphabet::UrlSafe)
        );
        assert_eq!(
            decode("/+8=", BIG).expect("ok"),
            (vec![0xff, 0xef], Alphabet::Standard)
        );
        assert_eq!(decode("", BIG).expect("ok").0, b"");
    }

    #[test]
    fn rejects_what_is_not_base64() {
        for bad in [
            "a",
            "aGVsbG8==",
            "a=b=",
            "+_",
            "ab!d",
            "aGVsb===",
            "aGV=sbG8",
        ] {
            assert!(decode(bad, BIG).is_err(), "{bad}");
        }
    }

    #[test]
    fn output_is_bounded() {
        assert!(matches!(
            decode(&"A".repeat(400), 100),
            Err(CodecError::TooLarge { limit: 100 })
        ));
        assert!(matches!(
            encode(&[0; 100], false, 100),
            Err(CodecError::TooLarge { .. })
        ));
    }

    proptest! {
        #[test]
        fn round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            for url_safe in [false, true] {
                let text = encode(&bytes, url_safe, BIG).expect("small");
                prop_assert_eq!(decode(&text, BIG).expect("valid").0, bytes.clone());
            }
        }

        #[test]
        fn never_panics(text in ".{0,200}") {
            let _ = decode(&text, 64);
        }
    }
}
