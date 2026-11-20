//! Hex encoding.
//!
//! Owner: bn-3g0.
//!
//! Decoding ignores ASCII whitespace and one leading `0x`, and accepts either
//! case. Encoding is lowercase with no separators.

use std::fmt::Write as _;

use super::{CodecError, Format, check};

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn invalid(reason: &'static str) -> CodecError {
    CodecError::Invalid {
        format: Format::Hex,
        reason,
    }
}

/// Decodes hex text. `max` bounds the output.
///
/// # Errors
///
/// [`CodecError::Invalid`] for a non-hex character or an odd number of digits;
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn decode(input: &str, max: usize) -> Result<Vec<u8>, CodecError> {
    let text = input.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let mut out = Vec::new();
    let mut high: Option<u8> = None;
    for &b in text.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let n = nibble(b).ok_or_else(|| invalid("a character that is not a hex digit"))?;
        match high.take() {
            None => high = Some(n),
            Some(h) => {
                check(out.len() + 1, max)?;
                out.push(h << 4 | n);
            }
        }
    }
    if high.is_some() {
        return Err(invalid("an odd number of digits"));
    }
    Ok(out)
}

/// Encodes bytes as lowercase hex.
///
/// # Errors
///
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn encode(input: &[u8], max: usize) -> Result<String, CodecError> {
    check(input.len().saturating_mul(2), max)?;
    let mut out = String::with_capacity(input.len() * 2);
    for b in input {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(decode("68656C6c6f", 99).expect("ok"), b"hello");
        assert_eq!(decode("0x68 65", 99).expect("ok"), b"he");
        assert!(decode("6", 99).is_err());
        assert!(decode("zz", 99).is_err());
        assert!(matches!(
            decode("00000000", 3),
            Err(CodecError::TooLarge { .. })
        ));
    }

    proptest! {
        #[test]
        fn round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let text = encode(&bytes, 1 << 20).expect("small");
            prop_assert_eq!(decode(&text, 1 << 20).expect("valid"), bytes);
        }

        #[test]
        fn never_panics(text in ".{0,200}") {
            let _ = decode(&text, 64);
        }
    }
}
