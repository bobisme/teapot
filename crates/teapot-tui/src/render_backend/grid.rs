//! The grid widget adapter.
//!
//! Plan 10.2: column and row headers, virtualized rows (a contiguous slice,
//! as `list.rs`), cell selection by arrows and click (a hit target per cell),
//! a role per cell, horizontal scroll when the columns exceed the width.
//! Generic: the authorization matrix uses it in M4, the fuzz and race tables
//! in M5.
//!
//! What the view passes in: a [`GridSpec`] (the corner label, the width of
//! the row-header column, the columns with their widths, the row count) and
//! two closures, one for a row's header and one for a cell. Both are called
//! only for what is on screen, so a 1,000-row grid builds one screenful
//! ([`Grid::built_rows`], [`Grid::built_cells`] count it for a test).
//!
//! Growing tables (M5 fuzz results): the grid holds no rows. `spec.rows` is
//! the current count and the closures answer for any index, so a caller that
//! appends a row only raises the count; nothing is rebuilt, and a draw asks
//! for the visible cells only whatever the count. Seam, not built (bn-1tuw):
//! sorting. A column's sort key (a number sorted as a number) would be a
//! second closure beside `cell` that the caller uses to order its own index
//! before drawing; the grid draws rows in the order the closures give.
//!
//! What the grid does:
//!
//! - the header row and the first column (the row headers) are frozen; the
//!   cells scroll under them in both directions;
//! - the selected cell is kept in view and drawn reversed (an attribute, so
//!   it reads without colour); the row and column it sits in are marked in
//!   their headers;
//! - a "surprising" cell ([`GridCell::surprising`]) is drawn in the warning
//!   role and starts with [`SURPRISE_MARK`], so it reads under `NO_COLOR` and
//!   `TERM=dumb`;
//! - cell text is untrusted (captured traffic, session names): control,
//!   bidirectional and invisible characters are shown as escapes (the set
//!   `surface::needs_escape` names), a combining mark at the start of a cell is
//!   shown as an escape too (it could attach to the cell before), and the
//!   text is cut to the cell's width in display columns (wide characters
//!   count two, combining marks none, measured with [`Span::width`] as the
//!   toasts do) with `…`. A cell never draws outside its box, and the work
//!   per cell is bounded by its width, not by the text's length;
//! - every drawn cell records the hit target given to [`Grid::new`] with
//!   index `row * columns + column` ([`Grid::cell_at`] reads it back), and
//!   the whole area records the pane target for the wheel.
//!
//! Keys (those of the flow table, with `h`/`l` and Left/Right across):
//! `j`/`k`/Down/Up, `h`/`l`/Left/Right, PageUp/PageDown, Home/End and
//! `g g`/`G` (first and last row). A click on a cell selects it; the wheel
//! moves the selection by `Wheel::STEP` rows or columns.
//!
//! Owner: bn-1tuw (M4, notes/m4-layout.md).

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt::Write as _;

use super::event::{Key, KeyCode, Mouse, MouseButton, MouseKind};
use super::hit::wheel_over_any;
use super::style::{Role, Style};
use super::surface::{Rect, Span, Surface, needs_escape};

/// The character a surprising cell starts with.
pub const SURPRISE_MARK: char = '!';

/// Blank columns between two columns.
const GAP: u16 = 1;

/// Characters of one cell looked at, per column of its width: the text of a
/// hostile cell can be megabytes, the work stays proportional to its box.
const CHARS_PER_COLUMN: usize = 4;

/// A cell's position: zero-based row and column of the data (headers are not
/// cells).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GridPos {
    /// Row, from 0 at the top.
    pub row: usize,
    /// Column, from 0 at the left.
    pub col: usize,
}

/// One data column.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GridColumn<'a> {
    /// The header text (untrusted: escaped and cut like a cell).
    pub header: Cow<'a, str>,
    /// Columns the cell box takes, at least 1 to be seen.
    pub width: u16,
}

impl<'a> GridColumn<'a> {
    /// A column of `width` display columns.
    #[must_use]
    pub fn new(header: impl Into<Cow<'a, str>>, width: u16) -> Self {
        Self {
            header: header.into(),
            width,
        }
    }
}

/// The shape of the grid for one draw.
#[derive(Debug, Clone, Copy)]
pub struct GridSpec<'a> {
    /// Text of the top-left corner (above the row headers).
    pub corner: &'a str,
    /// Columns of the frozen row-header column (cut to half the area).
    pub row_header_width: u16,
    /// The data columns, left to right.
    pub columns: &'a [GridColumn<'a>],
    /// How many data rows there are.
    pub rows: usize,
}

/// One cell, as the view describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GridCell<'a> {
    /// The text (untrusted).
    pub text: Cow<'a, str>,
    /// What the cell means, drawn in that role's style.
    pub role: Role,
    /// Unexpected: drawn in [`Role::Warning`] and marked with
    /// [`SURPRISE_MARK`], whatever `role` says.
    pub surprising: bool,
}

impl<'a> GridCell<'a> {
    /// A plain cell in `role`.
    #[must_use]
    pub fn new(text: impl Into<Cow<'a, str>>, role: Role) -> Self {
        Self {
            text: text.into(),
            role,
            surprising: false,
        }
    }

    /// The same cell, marked surprising.
    #[must_use]
    pub const fn surprising(mut self) -> Self {
        self.surprising = true;
        self
    }
}

/// The grid's state: selection and scroll. The model keeps one.
#[derive(Debug)]
pub struct Grid {
    pane: &'static str,
    cell_target: &'static str,
    selected: GridPos,
    g_pending: bool,
    row_offset: Cell<usize>,
    col_offset: Cell<usize>,
    page: Cell<usize>,
    stride: Cell<usize>,
    built_rows: Cell<usize>,
    built_cells: Cell<usize>,
}

impl Grid {
    /// A grid with nothing selected but cell `(0, 0)`, scrolled to the
    /// top left. `pane` is the hit target of the whole area, `cell` the one
    /// of each cell.
    #[must_use]
    pub const fn new(pane: &'static str, cell: &'static str) -> Self {
        Self {
            pane,
            cell_target: cell,
            selected: GridPos { row: 0, col: 0 },
            g_pending: false,
            row_offset: Cell::new(0),
            col_offset: Cell::new(0),
            page: Cell::new(1),
            stride: Cell::new(0),
            built_rows: Cell::new(0),
            built_cells: Cell::new(0),
        }
    }

    /// The selected cell.
    #[must_use]
    pub const fn selected(&self) -> GridPos {
        self.selected
    }

    /// Selects `pos` (the next draw clamps it and scrolls it into view).
    pub const fn select(&mut self, pos: GridPos) {
        self.selected = pos;
        self.g_pending = false;
    }

    /// Index of the first data row drawn last time.
    #[must_use]
    pub const fn row_offset(&self) -> usize {
        self.row_offset.get()
    }

    /// Index of the first data column drawn last time.
    #[must_use]
    pub const fn col_offset(&self) -> usize {
        self.col_offset.get()
    }

    /// Rows that fitted last time (for page moves); at least 1.
    #[must_use]
    pub fn page(&self) -> usize {
        self.page.get().max(1)
    }

    /// Rows the last draw built: never more than fitted on screen.
    #[must_use]
    pub const fn built_rows(&self) -> usize {
        self.built_rows.get()
    }

    /// Cells the last draw built.
    #[must_use]
    pub const fn built_cells(&self) -> usize {
        self.built_cells.get()
    }

    /// The cell a mouse event hit (the hit is filled by the program from the
    /// last frame).
    #[must_use]
    pub fn cell_at(&self, mouse: &Mouse) -> Option<GridPos> {
        let hit = mouse.hit.filter(|h| h.target == self.cell_target)?;
        let stride = self.stride.get();
        if stride == 0 {
            return None;
        }
        Some(GridPos {
            row: hit.index / stride,
            col: hit.index % stride,
        })
    }

    /// Moves the selection for a key in a grid of `rows` by `cols`. Returns
    /// whether the key was the grid's.
    pub fn on_key(&mut self, key: &Key, rows: usize, cols: usize) -> bool {
        let was_g = std::mem::take(&mut self.g_pending);
        let last_row = rows.saturating_sub(1);
        let last_col = cols.saturating_sub(1);
        let page = self.page();
        let GridPos { row, col } = self.selected;
        let typed = key.typed();
        let to = match (key.code, typed) {
            (KeyCode::Down, _) | (_, Some('j')) => GridPos {
                row: row.saturating_add(1),
                col,
            },
            (KeyCode::Up, _) | (_, Some('k')) => GridPos {
                row: row.saturating_sub(1),
                col,
            },
            (KeyCode::Right, _) | (_, Some('l')) => GridPos {
                row,
                col: col.saturating_add(1),
            },
            (KeyCode::Left, _) | (_, Some('h')) => GridPos {
                row,
                col: col.saturating_sub(1),
            },
            (KeyCode::PageDown, _) => GridPos {
                row: row.saturating_add(page),
                col,
            },
            (KeyCode::PageUp, _) => GridPos {
                row: row.saturating_sub(page),
                col,
            },
            (KeyCode::Home, _) => GridPos { row: 0, col },
            (KeyCode::End, _) | (_, Some('G')) => GridPos { row: last_row, col },
            (_, Some('g')) if was_g => GridPos { row: 0, col },
            (_, Some('g')) => {
                self.g_pending = true;
                return true;
            }
            _ => return false,
        };
        self.selected = GridPos {
            row: to.row.min(last_row),
            col: to.col.min(last_col),
        };
        true
    }

    /// Selects the clicked cell or moves the selection with the wheel.
    /// Returns whether the event was the grid's.
    pub fn on_mouse(&mut self, mouse: &Mouse, rows: usize, cols: usize) -> bool {
        if mouse.kind == MouseKind::Down(MouseButton::Left) {
            let Some(pos) = self.cell_at(mouse) else {
                return false;
            };
            self.select(GridPos {
                row: pos.row.min(rows.saturating_sub(1)),
                col: pos.col.min(cols.saturating_sub(1)),
            });
            return true;
        }
        let Some(wheel) = wheel_over_any(mouse, &[self.pane, self.cell_target]) else {
            return false;
        };
        let GridPos { row, col } = self.selected;
        self.selected = GridPos {
            row: row
                .saturating_add_signed(wheel.rows())
                .min(rows.saturating_sub(1)),
            col: col
                .saturating_add_signed(wheel.columns())
                .min(cols.saturating_sub(1)),
        };
        self.g_pending = false;
        true
    }

    /// Moves the two offsets so `selected` is in view: `fits` rows and
    /// `avail` columns are free. Returns the new `(row, column)` offsets.
    fn scroll_to(
        &self,
        spec: &GridSpec<'_>,
        selected: GridPos,
        fits: usize,
        avail: u16,
    ) -> (usize, usize) {
        // Vertical window, as `VirtualList`.
        let mut row_offset = self.row_offset.get().min(spec.rows.saturating_sub(fits));
        if fits > 0 {
            if selected.row < row_offset {
                row_offset = selected.row;
            } else if selected.row >= row_offset + fits {
                row_offset = selected.row + 1 - fits;
            }
        }
        self.row_offset.set(row_offset);

        // Horizontal window: the selected column wholly in view if it fits.
        let mut col_offset = self
            .col_offset
            .get()
            .min(spec.columns.len().saturating_sub(1));
        if selected.col < col_offset {
            col_offset = selected.col;
        } else {
            while col_offset < selected.col
                && span_width(spec.columns, col_offset, selected.col) > usize::from(avail)
            {
                col_offset += 1;
            }
        }
        self.col_offset.set(col_offset);
        (row_offset, col_offset)
    }

    /// Draws the grid in `area`. `row_header(r)` gives the header of row
    /// `r` and `cell(r, c)` the cell; they are called only for the rows and
    /// columns that are drawn.
    pub fn draw<'a>(
        &self,
        surface: &mut Surface<'_, '_>,
        area: Rect,
        spec: &GridSpec<'_>,
        mut row_header: impl FnMut(usize) -> Cow<'a, str>,
        mut cell: impl FnMut(usize, usize) -> GridCell<'a>,
    ) {
        let area = area.intersection(surface.area());
        self.built_rows.set(0);
        self.built_cells.set(0);
        self.stride.set(spec.columns.len());
        self.page.set(usize::from(area.height.saturating_sub(1)));
        if area.is_empty() {
            return;
        }
        surface.record_hit(area, self.pane, 0);

        let ncols = spec.columns.len();
        let rh_width = spec.row_header_width.min(area.width / 2);
        let data_x = if rh_width == 0 {
            area.x
        } else {
            area.x.saturating_add(rh_width).saturating_add(GAP)
        }
        .min(area.right());
        let avail = area.right() - data_x;
        let fits = usize::from(area.height.saturating_sub(1));
        let selected = GridPos {
            row: self.selected.row.min(spec.rows.saturating_sub(1)),
            col: self.selected.col.min(ncols.saturating_sub(1)),
        };

        let (row_offset, col_offset) = self.scroll_to(spec, selected, fits, avail);

        // The columns drawn: index, x and the width that fits.
        let mut visible: Vec<(usize, u16, u16)> = Vec::new();
        let mut x = data_x;
        for (c, column) in spec.columns.iter().enumerate().skip(col_offset) {
            if x >= area.right() {
                break;
            }
            visible.push((c, x, column.width.min(area.right() - x)));
            x = x.saturating_add(column.width).saturating_add(GAP);
        }

        // The frozen header row.
        let header_y = area.y;
        let header = Role::Header.style();
        put(
            surface,
            Rect::new(area.x, header_y, rh_width, 1),
            spec.corner,
            None,
            header,
        );
        for &(c, x, w) in &visible {
            let style = if c == selected.col {
                Role::Accent.style()
            } else {
                header
            };
            put(
                surface,
                Rect::new(x, header_y, w, 1),
                &spec.columns[c].header,
                None,
                style,
            );
        }

        // The rows in the window, under the frozen header.
        let end = spec.rows.min(row_offset.saturating_add(fits));
        for (r, y) in (row_offset..end).zip(area.y.saturating_add(1)..) {
            self.built_rows.set(self.built_rows.get() + 1);
            let style = if r == selected.row {
                Role::Accent.style()
            } else {
                Role::Muted.style()
            };
            put(
                surface,
                Rect::new(area.x, y, rh_width, 1),
                &row_header(r),
                None,
                style,
            );
            for &(c, x, w) in &visible {
                let GridCell {
                    text,
                    role,
                    surprising,
                } = cell(r, c);
                self.built_cells.set(self.built_cells.get() + 1);
                let role = if surprising { Role::Warning } else { role };
                let mut style = role.style();
                if (r, c) == (selected.row, selected.col) {
                    style = style.patch(Role::Selected.style());
                }
                let rect = Rect::new(x, y, w, 1);
                put(
                    surface,
                    rect,
                    &text,
                    surprising.then_some(SURPRISE_MARK),
                    style,
                );
                surface.record_hit(rect, self.cell_target, r * ncols + c);
            }
        }
    }
}

/// Columns columns `from..=to` take with the gaps between them.
fn span_width(columns: &[GridColumn<'_>], from: usize, to: usize) -> usize {
    columns
        .get(from..=to)
        .map_or(0, |cs| {
            cs.iter()
                .map(|c| usize::from(c.width) + usize::from(GAP))
                .sum::<usize>()
        })
        .saturating_sub(usize::from(GAP))
}

/// Draws `text` (escaped, cut and padded to exactly `rect.width` columns, so
/// a selection bar fills the box) in `rect`.
fn put(surface: &mut Surface<'_, '_>, rect: Rect, text: &str, mark: Option<char>, style: Style) {
    if rect.is_empty() {
        return;
    }
    let shown = fit(text, usize::from(rect.width), mark);
    surface.print(rect.x, rect.y, &shown, style);
}

/// `text` shown in exactly `width` display columns: escaped, cut with `…` if
/// too long, padded with blanks if short. `mark` goes first.
///
/// The tree adapter (bn-1ygk) draws its labels with it too, and the
/// Sessions view (bn-1upj) its list columns, so all target text escapes
/// alike.
#[must_use]
pub fn fit(text: &str, width: usize, mark: Option<char>) -> String {
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    if let Some(m) = mark {
        out.push(m);
        used += 1;
    }
    let (escaped, looked_at_all) = escape(text, width);
    let total = used + cols(&escaped);
    if total <= width && looked_at_all {
        out.push_str(&escaped);
        used = total;
    } else {
        let budget = width - 1;
        for g in ftui_text::graphemes(&escaped) {
            let w = cols(g);
            if used + w > budget {
                break;
            }
            out.push_str(g);
            used += w;
        }
        out.push('…');
        used += 1;
    }
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out
}

/// Wrap one line of terminal text at display columns after escaping it.
/// The caller bounds the input and handles explicit line breaks.
pub(crate) fn wrap_escaped(text: &str, width: usize) -> Vec<String> {
    let (escaped, _) = escape(text, text.len());
    super::cols::wrap(&escaped, width)
}

/// Display columns of `text`, measured as toasts do.
fn cols(text: &str) -> usize {
    Span::raw(text).width()
}

/// `text` escaped, ready to measure and cut.
///
/// Control and invisible characters become escapes, tabs a space, and a
/// leading zero-width character an escape. Looks at no more than a few
/// characters per column of `width`; the flag says whether it saw all. This is
/// the escape of every text a view draws (bn-y6tby): what a user value is
/// before it is measured.
#[must_use]
pub fn escape(text: &str, width: usize) -> (String, bool) {
    let limit = width.saturating_mul(CHARS_PER_COLUMN).saturating_add(8);
    let mut out = String::new();
    let mut leading = true;
    let mut chars = text.chars();
    for c in chars.by_ref().take(limit) {
        let mut buf = [0; 4];
        let zero_width = cols(c.encode_utf8(&mut buf)) == 0;
        if c == '\t' {
            out.push(' ');
        } else if needs_escape(c) || (leading && zero_width) {
            let code = u32::from(c);
            if code < 0x80 {
                let _ = write!(out, "\\x{code:02x}");
            } else {
                let _ = write!(out, "\\u{{{code:x}}}");
            }
        } else {
            out.push(c);
        }
        leading &= zero_width;
    }
    (out, chars.next().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_pads_cuts_and_counts_columns() {
        assert_eq!(fit("ab", 5, None), "ab   ");
        assert_eq!(fit("abcdef", 4, None), "abc…");
        assert_eq!(fit("ab", 5, Some('!')), "!ab  ");
        assert_eq!(fit("ab", 0, None), "");
        assert_eq!(fit("ab", 1, None), "…");
        // A wide character that does not fit is not half drawn.
        assert_eq!(cols(&fit("a日本", 4, None)), 4);
        assert_eq!(fit("a日本", 4, None), "a日…");
        // Combining marks take no column.
        assert_eq!(fit("e\u{301}x", 3, None), "e\u{301}x ");
    }

    #[test]
    fn wrapping_counts_wide_characters_and_escapes() {
        assert_eq!(wrap_escaped("start 日本 end", 8), ["start", "日本 end"]);
        assert_eq!(wrap_escaped("abcd\u{1b} ef", 8), ["abcd\\x1b", "ef"]);
    }

    #[test]
    fn escape_shows_controls_bidi_and_leading_marks() {
        assert_eq!(escape("a\u{1b}[0m", 40).0, "a\\x1b[0m");
        assert_eq!(escape("a\u{202e}b", 40).0, "a\\u{202e}b");
        assert_eq!(escape("\u{301}a", 40).0, "\\u{301}a");
        assert_eq!(escape("a\tb", 40).0, "a b");
    }

    #[test]
    fn hostile_text_is_looked_at_in_bounded_part() {
        let long = "x".repeat(1_000_000);
        let (shown, all) = escape(&long, 10);
        assert!(!all);
        assert!(shown.len() <= 10 * CHARS_PER_COLUMN + 8);
        assert_eq!(cols(&fit(&long, 10, None)), 10);
    }

    #[test]
    fn keys_clamp_and_g_g_goes_to_the_top() {
        let mut grid = Grid::new("p", "c");
        assert!(grid.on_key(&Key::new(KeyCode::Up), 3, 2));
        assert_eq!(grid.selected(), GridPos { row: 0, col: 0 });
        assert!(grid.on_key(&Key::char('G'), 3, 2));
        assert_eq!(grid.selected().row, 2);
        assert!(grid.on_key(&Key::new(KeyCode::Right), 3, 2));
        assert!(grid.on_key(&Key::new(KeyCode::Right), 3, 2));
        assert_eq!(grid.selected().col, 1);
        assert!(grid.on_key(&Key::char('g'), 3, 2));
        assert!(grid.on_key(&Key::char('g'), 3, 2));
        assert_eq!(grid.selected().row, 0);
        assert!(!grid.on_key(&Key::char('x'), 3, 2));
        // An empty grid never moves.
        let mut empty = Grid::new("p", "c");
        assert!(empty.on_key(&Key::new(KeyCode::Down), 0, 0));
        assert_eq!(empty.selected(), GridPos::default());
    }
}
