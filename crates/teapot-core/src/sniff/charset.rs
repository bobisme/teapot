//! Character sets for text bodies: byte order marks, declared labels, and a
//! bounded conversion to UTF-8.
//!
//! Supported: UTF-8, UTF-16 (LE and BE) and windows-1252, under the labels
//! WHATWG Encoding gives them (so `iso-8859-1`, `latin1` and `us-ascii` mean
//! windows-1252, as browsers decode them). Any other label is kept as
//! [`Charset::Unsupported`] and its text is shown as lossy UTF-8, flagged
//! lossy; teapot does not carry legacy CJK tables.
//!
//! Owner: bn-3tf.

use std::fmt;

use serde::{Serialize, Serializer};

/// The longest label kept from a hostile `charset=` parameter.
const MAX_LABEL: usize = 40;

/// A text body's character set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Charset {
    /// UTF-8.
    Utf8,
    /// UTF-16, little-endian.
    Utf16Le,
    /// UTF-16, big-endian.
    Utf16Be,
    /// windows-1252 (also `iso-8859-1`, `latin1`, `us-ascii`).
    Windows1252,
    /// A declared label teapot does not decode, lower case, at most 40 bytes.
    Unsupported(String),
}

impl Charset {
    /// The charset a label names, ignoring case and surrounding whitespace
    /// and quotes.
    #[must_use]
    pub fn from_label(label: &str) -> Self {
        let label = label.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        let lower = label.to_ascii_lowercase();
        match lower.as_str() {
            "utf-8" | "utf8" | "unicode-1-1-utf-8" | "unicode11utf8" | "unicode20utf8"
            | "x-unicode20utf8" => Self::Utf8,
            "utf-16" | "utf-16le" | "unicode" | "ucs-2" | "csunicode" | "iso-10646-ucs-2"
            | "unicodefeff" => Self::Utf16Le,
            "utf-16be" | "unicodefffe" => Self::Utf16Be,
            "windows-1252" | "cp1252" | "x-cp1252" | "iso-8859-1" | "iso8859-1" | "iso88591"
            | "iso_8859-1" | "iso_8859-1:1987" | "iso-ir-100" | "latin1" | "l1" | "us-ascii"
            | "ascii" | "ansi_x3.4-1968" | "cp819" | "ibm819" | "csisolatin1" => Self::Windows1252,
            _ => Self::Unsupported(crate::redact::cut_for_message(&lower, MAX_LABEL)),
        }
    }

    /// The canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
            Self::Windows1252 => "windows-1252",
            Self::Unsupported(label) => label,
        }
    }
}

impl fmt::Display for Charset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Serialize for Charset {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// The charset a byte order mark names, and the mark's length.
#[must_use]
pub const fn bom(bytes: &[u8]) -> Option<(Charset, usize)> {
    match bytes {
        [0xEF, 0xBB, 0xBF, ..] => Some((Charset::Utf8, 3)),
        [0xFF, 0xFE, ..] => Some((Charset::Utf16Le, 2)),
        [0xFE, 0xFF, ..] => Some((Charset::Utf16Be, 2)),
        _ => None,
    }
}

/// Text converted from a body, with what was lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    /// The text, at most the requested number of bytes.
    pub text: String,
    /// Some input could not be decoded and was replaced with U+FFFD (or the
    /// charset is unsupported and the bytes were read as UTF-8).
    pub lossy: bool,
    /// The output limit cut the text short.
    pub truncated: bool,
}

/// windows-1252's bytes 0x80 to 0x9F; the rest of the range is Latin-1.
const W1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2C6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}', '\u{8F}',
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2DC}', '\u{2122}', '\u{161}', '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}', '\u{178}',
];

/// One windows-1252 byte as a character.
#[must_use]
pub fn windows_1252_char(byte: u8) -> char {
    if (0x80..0xA0).contains(&byte) {
        W1252_HIGH[usize::from(byte - 0x80)]
    } else {
        char::from(byte)
    }
}

/// Bounded output: stops, marking `truncated`, before `max` bytes would be
/// passed.
struct Out {
    text: String,
    max: usize,
    truncated: bool,
}

impl Out {
    fn new(max: usize, hint: usize) -> Self {
        Self {
            text: String::with_capacity(hint.min(max)),
            max,
            truncated: false,
        }
    }

    /// Push a character; false once full.
    fn push(&mut self, c: char) -> bool {
        if self.text.len() + c.len_utf8() > self.max {
            self.truncated = true;
            return false;
        }
        self.text.push(c);
        true
    }
}

/// Convert `bytes` (without a byte order mark) from `charset` to UTF-8, at
/// most `max` bytes of output. Never fails: undecodable input becomes
/// U+FFFD and sets `lossy`.
#[must_use]
pub fn decode_text(bytes: &[u8], charset: &Charset, max: usize) -> Text {
    let mut out = Out::new(max, bytes.len());
    let mut lossy = false;
    match charset {
        Charset::Utf8 | Charset::Unsupported(_) => {
            lossy = matches!(charset, Charset::Unsupported(_));
            for chunk in bytes.utf8_chunks() {
                let valid = chunk.valid();
                if out.text.len() + valid.len() <= out.max {
                    out.text.push_str(valid);
                } else if !valid.chars().all(|c| out.push(c)) {
                    break;
                }
                if !chunk.invalid().is_empty() {
                    lossy = true;
                    if !out.push(char::REPLACEMENT_CHARACTER) {
                        break;
                    }
                }
            }
        }
        Charset::Windows1252 => {
            for &byte in bytes {
                if !out.push(windows_1252_char(byte)) {
                    break;
                }
            }
        }
        Charset::Utf16Le | Charset::Utf16Be => {
            let (units, rest) = bytes.as_chunks::<2>();
            let big = matches!(charset, Charset::Utf16Be);
            let units = units.iter().map(|&pair| {
                if big {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            });
            for c in char::decode_utf16(units) {
                let c = c.unwrap_or_else(|_| {
                    lossy = true;
                    char::REPLACEMENT_CHARACTER
                });
                if !out.push(c) {
                    break;
                }
            }
            if !rest.is_empty() && !out.truncated {
                lossy = true;
                out.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    Text {
        text: out.text,
        lossy,
        truncated: out.truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(Charset::from_label(" UTF-8 "), Charset::Utf8);
        assert_eq!(Charset::from_label("\"iso-8859-1\""), Charset::Windows1252);
        assert_eq!(Charset::from_label("US-ASCII"), Charset::Windows1252);
        assert_eq!(Charset::from_label("utf-16"), Charset::Utf16Le);
        assert_eq!(
            Charset::from_label("Shift_JIS"),
            Charset::Unsupported("shift_jis".into())
        );
        assert_eq!(Charset::from_label(&"x".repeat(1000)).name().len(), 40);
    }

    #[test]
    fn conversions() {
        let t = decode_text(b"caf\xe9 \x80", &Charset::Windows1252, 100);
        assert_eq!(t.text, "café €");
        assert!(!t.lossy);
        let t = decode_text(b"h\x00i\x00\x3d\xd8\x00\xde", &Charset::Utf16Le, 100);
        assert_eq!(t.text, "hi\u{1F600}");
        let t = decode_text(b"\x00h\x00i\x00", &Charset::Utf16Be, 100);
        assert_eq!((t.text.as_str(), t.lossy), ("hi\u{FFFD}", true));
        let t = decode_text(b"ok \xff\xfe end", &Charset::Utf8, 100);
        assert_eq!(
            (t.text.as_str(), t.lossy),
            ("ok \u{FFFD}\u{FFFD} end", true)
        );
    }

    #[test]
    fn output_is_bounded_on_a_char_boundary() {
        let t = decode_text("ééééé".as_bytes(), &Charset::Utf8, 5);
        assert_eq!((t.text.as_str(), t.truncated), ("éé", true));
        // Every invalid byte becomes three bytes of U+FFFD; still bounded.
        let t = decode_text(&[0xff; 1000], &Charset::Utf8, 100);
        assert!(t.text.len() <= 100 && t.truncated && t.lossy);
        let t = decode_text(&[0x80; 1000], &Charset::Windows1252, 10);
        assert!(t.text.len() <= 10 && t.truncated);
    }

    #[test]
    fn boms() {
        assert_eq!(bom(b"\xEF\xBB\xBFx"), Some((Charset::Utf8, 3)));
        assert_eq!(bom(b"\xFF\xFEx"), Some((Charset::Utf16Le, 2)));
        assert_eq!(bom(b"\xFE\xFFx"), Some((Charset::Utf16Be, 2)));
        assert_eq!(bom(b"x"), None);
    }
}
