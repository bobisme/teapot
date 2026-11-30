//! A virtualized list of one-row items laid out in cells, on ftui's
//! `VirtualizedList`.
//!
//! `VirtualizedList::new(&[T])` wants a contiguous slice of `T: RenderItem`,
//! and `RenderItem::render` is given no context. The flow table cannot hand
//! it the view store's slice: the rows are `Arc<FlowRow>` (a foreign type, so
//! no `RenderItem` impl), a sorted table is an index over the slice rather
//! than a slice, and a row needs the column widths and the scope to draw. So
//! [`VirtualList`] does the windowing itself (scroll offset, keeping the
//! selection in view, the scrollbar over the whole length) and builds only
//! the rows in the window, which `VirtualizedList` then draws. Building and
//! drawing are O(rows on screen) whatever the length: [`VirtualList::built`]
//! counts the rows the last draw asked for, so a test can check it.
//!
//! Views describe a row as [`ListRow`]: cells of a fixed width, left or right
//! aligned, each in its own style, over the row's style. The same row type
//! draws a header ([`draw_row`]).
//!
//! Owner: bn-3gx.

use std::borrow::Cow;
use std::cell::Cell;

use ftui_render::frame::Frame;
use ftui_widgets::StatefulWidget as _;
use ftui_widgets::Widget as _;
use ftui_widgets::scrollbar::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use ftui_widgets::virtualized::{RenderItem, VirtualizedList, VirtualizedListState};

use super::style::{self, Style};
use super::surface::{Rect, Span, Surface};

/// How a cell's text sits in its width.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Align {
    /// Against the left edge (text).
    #[default]
    Left,
    /// Against the right edge (numbers).
    Right,
}

/// One cell of a row: text cut to `width` columns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListCell<'a> {
    /// The text; it is cut at the cell's right edge.
    pub text: Cow<'a, str>,
    /// Columns the cell takes.
    pub width: u16,
    /// The cell's own style, under the row's.
    pub style: Style,
    /// Where the text sits.
    pub align: Align,
}

impl<'a> ListCell<'a> {
    /// A left-aligned cell.
    #[must_use]
    pub fn new(text: impl Into<Cow<'a, str>>, width: u16, style: Style) -> Self {
        Self {
            text: text.into(),
            width,
            style,
            align: Align::Left,
        }
    }

    /// The same cell, right-aligned.
    #[must_use]
    pub const fn right(mut self) -> Self {
        self.align = Align::Right;
        self
    }
}

/// One row: cells left to right with `gap` blank columns between them, over
/// `style` (the selection bar, a highlighted row), which wins over a cell's
/// own style where both set something.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListRow<'a> {
    /// The cells.
    pub cells: Vec<ListCell<'a>>,
    /// Blank columns between two cells.
    pub gap: u16,
    /// The row's style, filling the whole row.
    pub style: Style,
}

impl RenderItem for ListRow<'_> {
    fn render(
        &self,
        area: ftui_core::geometry::Rect,
        frame: &mut Frame,
        _selected: bool,
        skip_rows: u16,
    ) {
        if skip_rows == 0 {
            render_row(frame, Rect::from_ftui(area), self);
        }
    }
}

fn paragraph(frame: &mut Frame, area: Rect, text: &str, style: Style) {
    let line = ftui_text::Line::from_spans([ftui_text::Span::styled(text, style::to_ftui(style))]);
    ftui_widgets::paragraph::Paragraph::new(ftui_text::Text::from_lines([line]))
        .render(area.to_ftui(), frame);
}

fn render_row(frame: &mut Frame, area: Rect, row: &ListRow<'_>) {
    let area = area.row(0);
    if area.is_empty() {
        return;
    }
    paragraph(frame, area, &" ".repeat(usize::from(area.width)), row.style);
    let mut x = area.x;
    for cell in &row.cells {
        if x >= area.right() {
            break;
        }
        let width = cell.width.min(area.right() - x);
        let style = cell.style.patch(row.style);
        let text: Cow<'_, str> = match cell.align {
            Align::Left => Cow::Borrowed(cell.text.as_ref()),
            Align::Right => {
                let used = Span::raw(cell.text.as_ref()).width();
                let pad = usize::from(width).saturating_sub(used);
                Cow::Owned(format!("{}{}", " ".repeat(pad), cell.text))
            }
        };
        paragraph(frame, Rect::new(x, area.y, width, 1), &text, style);
        x = x.saturating_add(cell.width).saturating_add(row.gap);
    }
}

/// Draws `row` on the first line of `area` (a header above a list).
pub fn draw_row(surface: &mut Surface<'_, '_>, area: Rect, row: &ListRow<'_>) {
    let area = area.intersection(surface.area());
    render_row(surface.frame(), area, row);
}

/// A virtualized list. See the module docs.
///
/// The model keeps one and says, on each draw, how long the list is and
/// which index is selected; the list keeps its scroll offset (moved while
/// drawing so the selection stays in view, hence a `Cell`).
#[derive(Debug, Default)]
pub struct VirtualList {
    offset: Cell<usize>,
    height: Cell<u16>,
    built: Cell<usize>,
    /// The scrollbar's track is blank: a divider drawn right of the list is
    /// the one stroke, the thumb is the scrollbar (bn-3ov1).
    blank_track: bool,
}

impl VirtualList {
    /// The same list for a pane with a divider right beside it: the
    /// scrollbar draws only its thumb, so the divider is not doubled by the
    /// track.
    #[must_use]
    pub const fn beside_divider(mut self) -> Self {
        self.blank_track = true;
        self
    }

    /// An empty list scrolled to the top.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Index of the first row drawn last time.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset.get()
    }

    /// Rows that fitted last time (for page moves); at least 1.
    #[must_use]
    pub fn page(&self) -> usize {
        usize::from(self.height.get()).max(1)
    }

    /// Rows the last draw built: never more than fitted on screen.
    #[must_use]
    pub const fn built(&self) -> usize {
        self.built.get()
    }

    /// `n` rows were removed from the front of the list: keep showing the
    /// same rows.
    pub const fn shift_up(&mut self, n: usize) {
        let offset = self.offset.get_mut();
        *offset = offset.saturating_sub(n);
    }

    /// Columns a row gets in `area` for a list of `len` rows (one fewer when
    /// a scrollbar is drawn).
    #[must_use]
    pub fn content_width(area: Rect, len: usize) -> u16 {
        if len > usize::from(area.height) {
            area.width.saturating_sub(1)
        } else {
            area.width
        }
    }

    /// Rows visible after keeping the selection on screen.
    pub(crate) fn visible_rows(
        &self,
        area: Rect,
        len: usize,
        selected: Option<usize>,
    ) -> std::ops::Range<usize> {
        let fits = usize::from(area.height);
        if fits == 0 {
            return 0..0;
        }
        let mut offset = self.offset.get().min(len.saturating_sub(fits));
        if let Some(sel) = selected.filter(|&s| s < len) {
            if sel < offset {
                offset = sel;
            } else if sel >= offset + fits {
                offset = sel + 1 - fits;
            }
        }
        offset..len.min(offset + fits)
    }

    /// Draws rows `offset..` of a `len`-row list in `area`. `row(i, selected)`
    /// builds row `i`; it is called only for the rows that fit. Records the
    /// region `pane` (the whole area, for the wheel) and then `row_target`
    /// with index `i` for each row drawn.
    pub fn draw<'a>(
        &self,
        surface: &mut Surface<'_, '_>,
        area: Rect,
        len: usize,
        selected: Option<usize>,
        (pane, row_target): (&'static str, &'static str),
        mut row: impl FnMut(usize, bool) -> ListRow<'a>,
    ) {
        let area = area.intersection(surface.area());
        self.height.set(area.height);
        self.built.set(0);
        if area.is_empty() {
            return;
        }
        surface.record_hit(area, pane, 0);
        let rows = self.visible_rows(area, len, selected);
        let offset = rows.start;
        self.offset.set(offset);
        let window: Vec<ListRow<'a>> = rows.clone().map(|i| row(i, selected == Some(i))).collect();
        self.built.set(window.len());
        let content = Rect::new(area.x, area.y, Self::content_width(area, len), area.height);
        let list = VirtualizedList::new(&window)
            .fixed_height(1)
            .show_scrollbar(false);
        list.render(
            content.to_ftui(),
            surface.frame(),
            &mut VirtualizedListState::new(),
        );
        for (i, y) in rows.zip(content.y..) {
            surface.record_hit(Rect::new(content.x, y, content.width, 1), row_target, i);
        }
        if content.width < area.width {
            let bar = Rect::new(content.right(), area.y, 1, area.height);
            let mut state = ScrollbarState::new(len, offset, usize::from(area.height));
            ftui_widgets::StatefulWidget::render(
                &if self.blank_track {
                    Scrollbar::new(ScrollbarOrientation::VerticalRight)
                        .symbols(" ", "█", None, None)
                } else {
                    Scrollbar::new(ScrollbarOrientation::VerticalRight)
                },
                bar.to_ftui(),
                surface.frame(),
                &mut state,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_width_leaves_a_column_for_the_scrollbar() {
        let area = Rect::new(0, 0, 20, 5);
        assert_eq!(VirtualList::content_width(area, 5), 20);
        assert_eq!(VirtualList::content_width(area, 6), 19);
    }

    #[test]
    fn shift_up_saturates() {
        let mut list = VirtualList::new();
        list.offset.set(3);
        list.shift_up(10);
        assert_eq!(list.offset(), 0);
    }
}
