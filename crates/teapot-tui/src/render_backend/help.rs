//! The two-column key table the help overlay draws: chord, then what it does.
//!
//! Drawn straight on the [`Surface`] from teapot types (no ftui widget): the
//! table is a few dozen lines and the overlay scrolls it by rows, which
//! `Surface::text_scrolled` already does.
//!
//! Owner: bn-pcp.

use super::cols::{display_cols, pad};
use super::style::Role;
use super::surface::{Line, Rect, Span, Surface, Wrap};

/// A line of the help page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelpRow {
    /// A section title.
    Title(String),
    /// A key and what it does.
    Key {
        /// The chord as text.
        chord: String,
        /// What it does.
        help: String,
    },
    /// A plain line.
    Text(String),
    /// An empty line.
    Blank,
}

/// The widest chord in `rows`, in columns.
#[must_use]
pub fn chord_width(rows: &[HelpRow]) -> usize {
    rows.iter()
        .filter_map(|row| match row {
            HelpRow::Key { chord, .. } => Some(display_cols(chord)),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// Draws `rows` in `area`, starting `skip` rows down. Lines are clipped, not
/// wrapped, so one row is one screen line and `skip` counts rows.
pub fn draw_rows(surface: &mut Surface<'_, '_>, area: Rect, rows: &[HelpRow], skip: usize) {
    let width = chord_width(rows);
    let lines: Vec<Line<'_>> = rows
        .iter()
        .skip(skip)
        .take(usize::from(area.height))
        .map(|row| match row {
            HelpRow::Title(text) => Line::from_spans([Span::role(text.as_str(), Role::Header)]),
            HelpRow::Key { chord, help } => Line::from_spans([
                Span::role(format!("{}  ", pad(chord, width)), Role::Accent),
                Span::raw(help.as_str()),
            ]),
            HelpRow::Text(text) => Line::from_spans([Span::raw(text.as_str())]),
            HelpRow::Blank => Line::raw(""),
        })
        .collect();
    surface.text(area, &lines, Wrap::Clip);
}
