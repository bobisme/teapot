//! Text helpers teapot took over when hallpass 0.2.0 made its own private:
//! [`display_safe`] for untrusted text on one terminal line, and [`stamp`]
//! for an instant in the pass's spelling.
//!
//! Both are copied from hallpass 0.2.0 (`src/ledger/text.rs` and
//! `src/decision.rs`, `MIT OR Apache-2.0`, the same owner as teapot), so
//! teapot's text output is unchanged by the move. Keep them in step with
//! hallpass by hand: a pass that hallpass refuses for a character is refused
//! before teapot prints it, so a difference only changes how other text is
//! escaped.

use std::fmt::Write as _;

use time::{OffsetDateTime, UtcOffset};

/// The Unicode format characters (general category Cf in Unicode 16.0), as
/// inclusive ranges of code points: zero-width space, joiners, soft hyphen,
/// byte order mark, bidirectional controls, interlinear annotation controls
/// and tag characters.
const FORMAT_CHARACTERS: [(u32, u32); 21] = [
    (0x00ad, 0x00ad),
    (0x0600, 0x0605),
    (0x061c, 0x061c),
    (0x06dd, 0x06dd),
    (0x070f, 0x070f),
    (0x0890, 0x0891),
    (0x08e2, 0x08e2),
    (0x180e, 0x180e),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x2064),
    (0x2066, 0x206f),
    (0xfeff, 0xfeff),
    (0xfff9, 0xfffb),
    (0x110bd, 0x110bd),
    (0x110cd, 0x110cd),
    (0x13430, 0x1343f),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0001, 0xe0001),
    (0xe0020, 0xe007f),
];

/// The default-ignorable code points (Unicode 16.0), as inclusive ranges: a
/// viewer that does not support one shows nothing for it.
const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    (0x061c, 0x061c),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x206f),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0f),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff0, 0xfff8),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0000, 0xe0fff),
];

/// The space separators (general category Zs in Unicode 16.0) other than
/// the ASCII space: each looks like a plain space, or like nothing.
const SPACE_SEPARATORS: [(u32, u32); 6] = [
    (0x00a0, 0x00a0),
    (0x1680, 0x1680),
    (0x2000, 0x200a),
    (0x202f, 0x202f),
    (0x205f, 0x205f),
    (0x3000, 0x3000),
];

fn in_table(table: &[(u32, u32)], c: u32) -> bool {
    table
        .iter()
        .any(|&(first, last)| (first..=last).contains(&c))
}

/// Characters that make text display as something other than its
/// characters, beyond control characters: the line and paragraph
/// separators, format characters, default-ignorable code points and spaces
/// other than the ASCII space.
fn is_disguising(c: char) -> bool {
    let c = u32::from(c);
    c >= 0xa0
        && (c == 0x2028
            || c == 0x2029
            || in_table(&FORMAT_CHARACTERS, c)
            || in_table(&DEFAULT_IGNORABLE, c)
            || in_table(&SPACE_SEPARATORS, c))
}

fn needs_escape(c: char) -> bool {
    c.is_control() || is_disguising(c)
}

/// `text` made safe to print on a terminal as part of one line.
///
/// Control characters, line and paragraph separators, Unicode format
/// characters (bidirectional controls, zero-width and tag characters, the
/// soft hyphen), the other invisible characters and the spaces other than
/// the ASCII space are written as `\u{…}`, and a backslash as `\\`, so the
/// escaping cannot be forged either. Other text is unchanged.
#[must_use]
pub fn display_safe(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(|c| c == '\\' || needs_escape(c)) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if needs_escape(c) {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// `2026-11-20T08:00:00Z`: UTC, whole seconds.
///
/// An instant whose UTC form is outside the years 0001 to 9999 is written
/// with its own offset instead (a validated pass never holds one).
#[must_use]
pub fn stamp(instant: OffsetDateTime) -> String {
    let Some(utc) = instant
        .checked_to_offset(UtcOffset::UTC)
        .filter(|utc| (1..=9999).contains(&utc.year()))
    else {
        let (h, m, _) = instant.offset().as_hms();
        return format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
            instant.year(),
            u8::from(instant.month()),
            instant.day(),
            instant.hour(),
            instant.minute(),
            instant.second(),
            if instant.offset().is_negative() {
                '-'
            } else {
                '+'
            },
            h.unsigned_abs(),
            m.unsigned_abs()
        );
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn display_safe_escapes_controls_disguises_and_backslashes_once() {
        assert_eq!(display_safe("plain text"), "plain text");
        assert_eq!(
            display_safe("a\u{1b}[31m\\b\u{202e}c\u{00a0}d\u{200b}"),
            "a\\u{001b}[31m\\\\b\\u{202e}c\\u{00a0}d\\u{200b}"
        );
    }

    #[test]
    fn stamp_writes_utc_whole_seconds() {
        assert_eq!(
            stamp(datetime!(2026-11-20 09:00:00.75 +01:00)),
            "2026-11-20T08:00:00Z"
        );
        assert_eq!(
            stamp(datetime!(9999-12-31 23:59:59 -01:00)),
            "9999-12-31T23:59:59-01:00"
        );
    }
}
