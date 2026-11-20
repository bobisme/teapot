//! The hex view toggle: offset, hex, ASCII.
//!
//! One row per [`bytes_per_row`] bytes (16 when the pane is wide enough, 8
//! or 4 when it is not): the offset in hex, the bytes in hex (a gap after
//! each eight), and the bytes as ASCII with every byte outside printable
//! ASCII shown as `.`. Nothing a row holds is a control character, so a row
//! needs no escaping; it is escaped anyway, as everything drawn is.
//!
//! The bytes come from the body window cache in [`super::large_body`], which
//! fetches them through `flows show --offset --base64`, so a hex view of a
//! 20 MB body only ever holds the windows on screen. `x` (context `flows`)
//! toggles it on the Request or Response tab.
//!
//! Owner: bn-1ti.

use std::fmt::Write as _;

use crate::render_backend::highlight::{Class, Piece, Pieces};

/// Columns one row needs for `per_row` bytes: offset, gaps, hex, ASCII.
#[must_use]
pub const fn row_width(per_row: u64) -> u64 {
    // "00000000  " + "xx " each + an extra gap per 8 + " " + ASCII.
    10 + per_row * 3 + per_row.div_ceil(8) + per_row
}

/// Bytes shown per row in a pane `width` columns wide: 16, 8 or 4.
#[must_use]
pub const fn bytes_per_row(width: u16) -> u64 {
    let width = width as u64;
    if width >= row_width(16) {
        16
    } else if width >= row_width(8) {
        8
    } else {
        4
    }
}

/// Whether `byte` is shown as itself in the ASCII column.
const fn printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

/// One row: `offset` (of the first byte), then `bytes` (at most `per_row`),
/// padded so a short last row keeps the ASCII column in place.
#[must_use]
pub fn row(offset: u64, bytes: &[u8], per_row: u64) -> Pieces {
    let per_row = usize::try_from(per_row).unwrap_or(16);
    let bytes = &bytes[..bytes.len().min(per_row)];
    let mut pieces = vec![Piece::new(format!("{offset:08x}  "), Class::Muted)];
    let mut hex = String::with_capacity(per_row * 3 + 2);
    for i in 0..per_row {
        match bytes.get(i) {
            Some(b) => {
                let _ = write!(hex, "{b:02x} ");
            }
            None => hex.push_str("   "),
        }
        if i % 8 == 7 {
            hex.push(' ');
        }
    }
    pieces.push(Piece::new(hex, Class::Plain));
    let ascii: String = bytes
        .iter()
        .map(|&b| if printable(b) { char::from(b) } else { '.' })
        .collect();
    pieces.push(Piece::new(ascii, Class::String));
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(p: &Pieces) -> String {
        p.iter().map(|p| p.text.as_str()).collect()
    }

    #[test]
    fn a_row_has_offset_hex_and_ascii() {
        let r = row(0x10, b"PNG\r\n\x1a\n\0abcdefgh", 16);
        assert_eq!(
            text(&r),
            "00000010  50 4e 47 0d 0a 1a 0a 00  61 62 63 64 65 66 67 68  PNG.....abcdefgh"
        );
        assert!(text(&r).chars().all(|c| !c.is_control()));
    }

    #[test]
    fn a_short_row_keeps_the_ascii_column_in_place() {
        let full = text(&row(0, b"abcdefgh", 8));
        let short = text(&row(8, b"ab", 8));
        assert_eq!(full.find('a'), short.rfind("ab"));
        assert_eq!(short, format!("00000008  61 62{}ab", " ".repeat(20)));
    }

    #[test]
    fn rows_fit_the_width_they_are_chosen_for() {
        for width in [20_u16, 43, 44, 77, 78, 200] {
            let per = bytes_per_row(width);
            let shown = text(&row(0, &[b'x'; 16], per)).chars().count() as u64;
            assert!(shown <= row_width(per), "{width}: {shown}");
            if per > 4 {
                assert!(row_width(per) <= u64::from(width), "{width}");
            }
        }
        assert_eq!(bytes_per_row(80), 16);
        assert_eq!(bytes_per_row(60), 8);
        assert_eq!(bytes_per_row(30), 4);
    }
}
