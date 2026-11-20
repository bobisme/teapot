//! HTML entities, named and numeric.
//!
//! Owner: bn-3g0.
//!
//! Decoding handles `&#65;`, `&#x41;` and the common named entities (a table
//! of the ones that turn up in web pages, not all 2,231 of HTML5); anything it
//! does not know stays as written. A numeric reference to NUL, a surrogate or a
//! value past U+10FFFF becomes U+FFFD, as browsers do. Encoding escapes the five
//! characters that matter in markup and attributes.

use super::{CodecError, Format, check};

/// Named entities this module knows.
const NAMED: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("nbsp", '\u{a0}'),
    ("iexcl", '¡'),
    ("cent", '¢'),
    ("pound", '£'),
    ("yen", '¥'),
    ("sect", '§'),
    ("copy", '©'),
    ("laquo", '«'),
    ("reg", '®'),
    ("deg", '°'),
    ("plusmn", '±'),
    ("para", '¶'),
    ("middot", '·'),
    ("raquo", '»'),
    ("iquest", '¿'),
    ("times", '×'),
    ("divide", '÷'),
    ("ndash", '–'),
    ("mdash", '—'),
    ("lsquo", '‘'),
    ("rsquo", '’'),
    ("ldquo", '“'),
    ("rdquo", '”'),
    ("bull", '•'),
    ("hellip", '…'),
    ("euro", '€'),
    ("trade", '™'),
    ("larr", '←'),
    ("rarr", '→'),
];

/// The longest reference this module reads: `&#x10FFFF;` is 10 characters.
const LONGEST: usize = 12;

/// Reads one reference at the start of `s` (which begins with `&`): the
/// character and the bytes it used.
fn reference(s: &str) -> Option<(char, usize)> {
    let window = &s.as_bytes()[..s.len().min(LONGEST + 1)];
    let semi = window.iter().position(|&b| b == b';')?;
    let body = &s[1..semi];
    let c = if let Some(num) = body.strip_prefix('#') {
        let (digits, radix) = num
            .strip_prefix(['x', 'X'])
            .map_or((num, 10), |hex| (hex, 16));
        if digits.is_empty() || !digits.bytes().all(|b| char::from(b).is_digit(radix)) {
            return None;
        }
        let value = u32::from_str_radix(digits, radix).ok()?;
        match char::from_u32(value) {
            Some('\0') | None => '\u{fffd}',
            Some(c) => c,
        }
    } else {
        NAMED.iter().find(|(name, _)| *name == body)?.1
    };
    Some((c, semi + 1))
}

/// Decodes entities; returns the text and how many references were replaced.
/// `max` bounds the output.
///
/// # Errors
///
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn decode(input: &str, max: usize) -> Result<(String, usize), CodecError> {
    let mut out = String::with_capacity(input.len().min(max));
    let mut replaced = 0;
    let mut rest = input;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some((c, used)) = reference(rest) {
            out.push(c);
            replaced += 1;
            rest = &rest[used..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
        check(out.len(), max)?;
    }
    out.push_str(rest);
    check(out.len(), max)?;
    Ok((out, replaced))
}

/// Escapes `&`, `<`, `>`, `"` and `'` (as `&#39;`).
///
/// # Errors
///
/// [`CodecError::Invalid`] when the bytes are not UTF-8;
/// [`CodecError::TooLarge`] when the output would pass `max`.
pub fn encode(input: &[u8], max: usize) -> Result<String, CodecError> {
    let text = std::str::from_utf8(input).map_err(|_| CodecError::Invalid {
        format: Format::Html,
        reason: "the input is not UTF-8 text",
    })?;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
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
        let (text, n) =
            decode("&lt;a href=&quot;x&quot;&gt; &#65;&#x42;&#X43; &copy;", 999).expect("ok");
        assert_eq!((text.as_str(), n), ("<a href=\"x\"> ABC ©", 8));
        // Unknown, unterminated and malformed references stay as written.
        let (text, n) = decode("&nosuch; &amp &#; &#xZ; &#99999999999; AT&T", 999).expect("ok");
        assert_eq!(n, 0, "{text}");
        assert_eq!(text, "&nosuch; &amp &#; &#xZ; &#99999999999; AT&T");
        assert_eq!(
            decode("&#0;&#xD800;", 99).expect("ok").0,
            "\u{fffd}\u{fffd}"
        );
        assert_eq!(
            encode(b"<a&'\">", 99).expect("ok"),
            "&lt;a&amp;&#39;&quot;&gt;"
        );
        assert!(encode(&[0xff], 99).is_err());
        assert!(matches!(
            encode(b"<<<<", 8),
            Err(CodecError::TooLarge { .. })
        ));
    }

    proptest! {
        #[test]
        fn round_trips(text in ".{0,200}") {
            let enc = encode(text.as_bytes(), 1 << 20).expect("small");
            prop_assert_eq!(decode(&enc, 1 << 20).expect("valid").0, text);
        }

        #[test]
        fn never_panics(text in "(&|#|x|;|[0-9a-z]){0,60}|.{0,200}") {
            let _ = decode(&text, 64);
        }
    }
}
