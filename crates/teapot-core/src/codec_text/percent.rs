//! URL percent-encoding.
//!
//! Owner: bn-3g0.
//!
//! Decoding turns every `%XX` into its byte and leaves anything else as it is,
//! as a browser does; `+` stays a plus (it is a space only in form bodies, and
//! the caller who knows that can replace it). Encoding keeps the RFC 3986
//! unreserved characters and escapes every other byte.

use super::{CodecError, check};

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// How many valid `%XX` escapes `input` holds.
#[must_use]
pub fn escapes(input: &str) -> usize {
    let b = input.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && b.get(i + 1).copied().and_then(hex_val).is_some()
            && b.get(i + 2).copied().and_then(hex_val).is_some()
        {
            count += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    count
}

/// Decodes percent-escapes. `max` bounds the output.
///
/// # Errors
///
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn decode(input: &str, max: usize) -> Result<Vec<u8>, CodecError> {
    let b = input.as_bytes();
    check(b.len(), max)?;
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex_val),
                b.get(i + 2).copied().and_then(hex_val),
            )
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Percent-encodes every byte except `A-Z a-z 0-9 - . _ ~`.
///
/// # Errors
///
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn encode(input: &[u8], max: usize) -> Result<String, CodecError> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(DIGITS[usize::from(b >> 4)]));
            out.push(char::from(DIGITS[usize::from(b & 15)]));
        }
        check(out.len(), max)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(decode("a%20b%2Fc+d", 99).expect("ok"), b"a b/c+d");
        assert_eq!(decode("100%", 99).expect("ok"), b"100%");
        assert_eq!(decode("%zz%4", 99).expect("ok"), b"%zz%4");
        assert_eq!(encode(b"a b/c~", 99).expect("ok"), "a%20b%2Fc~");
        assert_eq!(escapes("%41%4%zz%42"), 2);
        assert!(matches!(
            encode(b"\0\0\0\0", 9),
            Err(CodecError::TooLarge { limit: 9 })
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
            let _ = escapes(&text);
        }
    }
}
