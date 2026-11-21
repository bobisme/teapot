//! Terminal safety: captured bytes escaped in text and pretty output; `--raw`
//! opts out.
//!
//! Owner: bn-1qi.
//!
//! Captured bytes are attacker-controlled. Printed as they are, a response could
//! move the cursor, rewrite the window title, clear the screen, hide text or
//! reorder it with bidirectional controls, and so spoof what teapot printed.
//! Every string that comes from data passes through [`escape_str`] or
//! [`escape_bytes`] before text or pretty output; JSON output relies on JSON
//! escaping (see `format::json`).
//!
//! What is escaped, and how:
//!
//! | Input | Shown as |
//! |---|---|
//! | C0 controls U+0000 to U+001F, except newline and tab in [`Mode::Block`] | `\x1b` |
//! | DEL U+007F | `\x7f` |
//! | A byte that is not part of valid UTF-8 | `\xff` |
//! | C1 controls U+0080 to U+009F | `\u{9b}` |
//! | Invisible and reordering characters ([`is_hidden`]): bidirectional controls, zero-width characters, format characters, line and paragraph separators, tag characters, Hangul fillers | `\u{202e}` |
//! | A backslash that would otherwise read as the start of one of the above | `\\` |
//!
//! In [`Mode::Line`] (table cells, error messages, `Next:` lines) newline and
//! tab are escaped too, so data cannot start a line of its own. Everything else
//! is printed unchanged, so ordinary text, including other non-ASCII text, reads
//! as it is.
//!
//! The escaping is reversible ([`unescape`]): the reader can always tell
//! exactly which bytes were there. A backslash is doubled only where it is
//! followed by `\`, `x`, `u` or a character that is escaped, so ordinary
//! backslashes (paths, JSON text) stay single.

#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "escape_bytes is for raw bodies (bn-30v) and unescape for reading escaped output; both are tested here"
    )
)]

use std::borrow::Cow;
use std::fmt::Write as _;

/// Where escaped text goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// One line: a table cell, a message. Newline and tab are escaped.
    Line,
    /// A block such as a body: newline and tab are kept.
    Block,
    /// bn-21o9: a line that also escapes every character that is not plain
    /// ASCII, so a look-alike name (`h\u{43e}\u{43e}k`) reads as what it is.
    Ascii,
}

/// Whether `c` is an invisible or reordering character that is escaped: the
/// Unicode format characters (category Cf: bidirectional controls, zero-width
/// characters, word joiner, invisible operators, byte order mark, interlinear
/// annotation, tag characters, and the rest of Cf), the line and paragraph
/// separators (Zl, Zp), the combining grapheme joiner, and the Hangul fillers,
/// which render as blank space.
#[must_use]
pub const fn is_hidden(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// Whether `c` is a control character: C0, DEL or C1.
#[must_use]
pub const fn is_control(c: char) -> bool {
    matches!(c as u32, 0x00..=0x1F | 0x7F..=0x9F)
}

/// Whether `c` is escaped in `mode`.
#[must_use]
pub const fn needs_escape(c: char, mode: Mode) -> bool {
    match c {
        '\n' | '\t' => matches!(mode, Mode::Line | Mode::Ascii),
        _ => is_control(c) || is_hidden(c) || (matches!(mode, Mode::Ascii) && !c.is_ascii()),
    }
}

/// One unit of input: a character, or a byte that is not valid UTF-8.
#[derive(Clone, Copy)]
enum Unit {
    Char(char),
    Byte(u8),
}

impl Unit {
    const fn escaped(self, mode: Mode) -> bool {
        match self {
            Self::Char(c) => needs_escape(c, mode),
            Self::Byte(_) => true,
        }
    }

    /// Whether a backslash right before this unit must be doubled.
    const fn after_backslash_needs_double(self, mode: Mode) -> bool {
        match self {
            Self::Char('\\' | 'x' | 'u') => true,
            other => other.escaped(mode),
        }
    }
}

/// Escapes a string for text output.
#[must_use]
pub fn escape_str(s: &str, mode: Mode) -> Cow<'_, str> {
    let clean = !s.chars().any(|c| needs_escape(c, mode) || c == '\\');
    if clean {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut units = s.chars().map(Unit::Char).peekable();
    while let Some(unit) = units.next() {
        push(&mut out, unit, units.peek().copied(), mode);
    }
    Cow::Owned(out)
}

/// Escapes bytes that may not be UTF-8 (a captured body) for text output.
#[must_use]
pub fn escape_bytes(bytes: &[u8], mode: Mode) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return escape_str(s, mode);
    }
    let mut units = Vec::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        units.extend(chunk.valid().chars().map(Unit::Char));
        units.extend(chunk.invalid().iter().copied().map(Unit::Byte));
    }
    let mut out = String::with_capacity(bytes.len() + 16);
    let mut iter = units.into_iter().peekable();
    while let Some(unit) = iter.next() {
        push(&mut out, unit, iter.peek().copied(), mode);
    }
    Cow::Owned(out)
}

fn push(out: &mut String, unit: Unit, next: Option<Unit>, mode: Mode) {
    match unit {
        Unit::Byte(b) => {
            let _ = write!(out, "\\x{b:02x}");
        }
        Unit::Char('\\') => {
            out.push('\\');
            if next.is_some_and(|n| n.after_backslash_needs_double(mode)) {
                out.push('\\');
            }
        }
        Unit::Char(c) if needs_escape(c, mode) => {
            let code = u32::from(c);
            if code < 0x80 {
                let _ = write!(out, "\\x{code:02x}");
            } else {
                let _ = write!(out, "\\u{{{code:x}}}");
            }
        }
        Unit::Char(c) => out.push(c),
    }
}

/// Reverses [`escape_str`] and [`escape_bytes`]: the bytes that were there.
///
/// Used by the tests to prove the escaping loses nothing, and documents how to
/// read escaped output.
#[must_use]
pub fn unescape(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let rest = &bytes[i + 1..];
        if rest.first() == Some(&b'\\') {
            out.push(b'\\');
            i += 2;
        } else if let Some(b) = hex_byte(rest) {
            out.push(b);
            i += 4;
        } else if let Some((c, used)) = unicode_escape(rest) {
            let mut buf = [0; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            i += 1 + used;
        } else {
            out.push(b'\\');
            i += 1;
        }
    }
    out
}

/// `x` and two lowercase hex digits.
fn hex_byte(rest: &[u8]) -> Option<u8> {
    match rest {
        [b'x', hi, lo, ..] => {
            let digit = |d: u8| match d {
                b'0'..=b'9' => Some(d - b'0'),
                b'a'..=b'f' => Some(d - b'a' + 10),
                _ => None,
            };
            Some((digit(*hi)? << 4) | digit(*lo)?)
        }
        _ => None,
    }
}

/// `u{` hex digits `}`: the character and the number of bytes used.
fn unicode_escape(rest: &[u8]) -> Option<(char, usize)> {
    let body = rest.strip_prefix(b"u{")?;
    let end = body.iter().take(7).position(|&b| b == b'}')?;
    let digits = std::str::from_utf8(&body[..end]).ok()?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let c = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
    Some((c, 2 + end + 1))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn terminal_attacks_are_neutralised() {
        // Window title, clear screen, cursor move, 8-bit CSI, right-to-left
        // override and a bare carriage return that would overwrite the line.
        let hostile = "\u{1b}]0;pwned\u{7}\u{1b}[2J\u{1b}[1;1Hok\u{9b}31m\u{202e}txt.exe\rfake";
        let shown = escape_str(hostile, Mode::Line);
        assert_eq!(
            shown,
            r"\x1b]0;pwned\x07\x1b[2J\x1b[1;1Hok\u{9b}31m\u{202e}txt.exe\x0dfake"
        );
        assert_eq!(unescape(&shown), hostile.as_bytes());
    }

    #[test]
    fn plain_text_is_unchanged() {
        for s in [
            "GET /a?b=c",
            r"C:\path\to",
            r#"{"a":"b\"c"}"#,
            "caf\u{e9} \u{65e5}\u{672c}",
        ] {
            assert_eq!(escape_str(s, Mode::Line), s);
        }
        assert_eq!(escape_str("a\n\tb", Mode::Block), "a\n\tb");
        assert_eq!(escape_str("a\n\tb", Mode::Line), r"a\x0a\x09b");
    }

    #[test]
    fn backslashes_before_escapes_are_doubled() {
        assert_eq!(escape_str(r"\x41", Mode::Line), r"\\x41");
        assert_eq!(escape_str("\\\u{1b}", Mode::Line), r"\\\x1b");
        assert_eq!(escape_str(r"\\", Mode::Line), r"\\\");
        assert_eq!(escape_bytes(b"\\\xff", Mode::Line), r"\\\xff");
        assert_eq!(unescape(r"\\\"), br"\\");
    }

    #[test]
    fn invalid_utf8_is_shown_as_bytes() {
        let shown = escape_bytes(b"ok\xff\xfe\xc2", Mode::Block);
        assert_eq!(shown, r"ok\xff\xfe\xc2");
        assert_eq!(unescape(&shown), b"ok\xff\xfe\xc2");
    }

    /// Checks the escaped output of anything is safe to print.
    fn assert_safe(out: &str, mode: Mode) {
        for c in out.chars() {
            let allowed_ws = mode == Mode::Block && matches!(c, '\n' | '\t');
            assert!(allowed_ws || !is_control(c), "control {c:?} in {out:?}");
            assert!(!is_hidden(c), "hidden {c:?} in {out:?}");
        }
        for &b in out.as_bytes() {
            let allowed_ws = mode == Mode::Block && matches!(b, b'\n' | b'\t');
            assert!(allowed_ws || b >= 0x20, "byte {b:#x} in {out:?}");
            assert_ne!(b, 0x7f);
        }
    }

    /// Characters an attacker would use, mixed with ordinary ones.
    fn hostile_char() -> impl Strategy<Value = char> {
        prop_oneof![
            any::<char>(),
            (0u32..0x20).prop_map(|c| char::from_u32(c).unwrap_or('\0')),
            (0x7fu32..0xa0).prop_map(|c| char::from_u32(c).unwrap_or('\0')),
            prop::sample::select(vec![
                '\\',
                'x',
                'u',
                '{',
                '}',
                '\u{202e}',
                '\u{2066}',
                '\u{200b}',
                '\u{feff}',
                '\u{2028}',
                '\u{e0041}',
                '\u{3164}',
                '1',
                'b',
            ]),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn any_string_escapes_safely_and_round_trips(
            chars in prop::collection::vec(hostile_char(), 0..64),
        ) {
            let s: String = chars.into_iter().collect();
            for mode in [Mode::Line, Mode::Block] {
                let out = escape_str(&s, mode);
                assert_safe(&out, mode);
                prop_assert_eq!(unescape(&out), s.as_bytes());
            }
        }

        #[test]
        fn any_bytes_escape_safely_and_round_trip(
            bytes in prop::collection::vec(any::<u8>(), 0..96),
        ) {
            for mode in [Mode::Line, Mode::Block] {
                let out = escape_bytes(&bytes, mode);
                assert_safe(&out, mode);
                prop_assert_eq!(unescape(&out), bytes.clone());
            }
        }
    }
}
