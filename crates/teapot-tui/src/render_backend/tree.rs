//! The tree widget adapter.
//!
//! Plan 10.2: expand, collapse, select, lazy children, a hit target per row.
//! A teapot type with its own `draw`; no ftui type in its API
//! (notes/m2-layout.md, "Writing a view against `render_backend`").
//!
//! # What it is
//!
//! A tree shown as **flat rows in tree order**, each with its depth and an
//! [`Expander`] (a leaf, closed, open, or loading). The widget knows nothing
//! about what the rows are: the view keeps its own rows, says how many there
//! are, and builds the [`TreeRow`] of an index when the widget asks. The
//! widget keeps the selection, the scroll offset and the column layout, and
//! records the hit targets. So a view whose tree is huge keeps only the
//! rows it loaded, and a draw builds only the rows on screen
//! ([`Tree::built`] counts them for a test), as `list.rs` does.
//!
//! **Lazy children.** Opening a closed row is the view's business: the
//! widget reports [`TreeEvent::Toggle`] (a click on the expander) and the
//! view's keys call its own expand; the view then shows the row as
//! [`Expander::Loading`] until it has the children, and inserts them after
//! the row with a depth one more. Nothing here waits.
//!
//! frankentui 0.7.0's `Tree` owns a nested `TreeNode` tree and draws every
//! visible node of it; it has no windowing, no per-row hit target and no
//! columns. So, as `list.rs` does for `VirtualizedList`, this adapter does the
//! windowing itself and draws each row with the list's row painter and the
//! ftui scrollbar.
//!
//! # Looks
//!
//! A header row (the label column's title and the other columns'), then one
//! line per row: the indent (two columns a level, at most half the label
//! column), the expander (`▸` closed, `▾` open, `⋯` loading), the label, and
//! the fixed columns on the right. Columns that do not fit are dropped from
//! the last one first, so the label keeps at least [`MIN_LABEL`] columns.
//! Every cell is untrusted text: shown through the grid's fitter (control,
//! bidirectional and invisible characters as escapes, cut to the cell's
//! width with `…`, the work bounded by the width, not by the text's length).
//!
//! # Mouse
//!
//! A click on a row selects it ([`TreeEvent::Select`]); a click on the
//! expander of a row that has one selects it and asks to toggle it
//! ([`TreeEvent::Toggle`]); the wheel moves the selection by
//! `Wheel::STEP`. Targets: the pane (whole area), one per row (index = row),
//! one per expander (index = row), recorded after the row so it is the
//! topmost there.
//!
//! Owner: bn-1ygk (M4, notes/m4-layout.md).

use std::borrow::Cow;
use std::cell::Cell;

use ftui_widgets::scrollbar::{Scrollbar, ScrollbarOrientation, ScrollbarState};

use super::event::{Mouse, MouseButton, MouseKind};
use super::grid::fit;
use super::hit::wheel_over_any;
use super::list::{ListCell, ListRow, draw_row};
use super::style::{Role, Style};
use super::surface::{Rect, Surface};

/// The fewest columns the label keeps before other columns are dropped.
pub const MIN_LABEL: u16 = 24;

/// Blank columns between two cells.
const GAP: u16 = 1;

/// Whether a row has children, and whether they are shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Expander {
    /// No children.
    #[default]
    Leaf,
    /// Children not shown (maybe not loaded yet).
    Closed,
    /// Children shown, after the row.
    Open,
    /// Asked for, not arrived yet.
    Loading,
}

impl Expander {
    /// The two columns drawn before the label.
    #[must_use]
    pub const fn glyph(self) -> &'static str {
        match self {
            Self::Leaf => "  ",
            Self::Closed => "▸ ",
            Self::Open => "▾ ",
            Self::Loading => "⋯ ",
        }
    }

    /// Whether a click on it toggles the row.
    #[must_use]
    pub const fn toggles(self) -> bool {
        matches!(self, Self::Closed | Self::Open)
    }
}

/// A column right of the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeColumn {
    /// The header text.
    pub title: &'static str,
    /// Columns it takes.
    pub width: u16,
    /// Numbers sit against the right edge.
    pub right: bool,
}

impl TreeColumn {
    /// A left-aligned column.
    #[must_use]
    pub const fn new(title: &'static str, width: u16) -> Self {
        Self {
            title,
            width,
            right: false,
        }
    }

    /// The same column, right-aligned.
    #[must_use]
    pub const fn right(mut self) -> Self {
        self.right = true;
        self
    }
}

/// One row as the view describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRow<'a> {
    /// Indent level: 0 at the top.
    pub depth: u16,
    /// Its expander.
    pub expander: Expander,
    /// The label (untrusted: escaped and cut).
    pub label: Cow<'a, str>,
    /// The label's look.
    pub role: Role,
    /// The cells of the columns, in their order (untrusted), with their look.
    /// Missing cells are blank.
    pub cells: Vec<(Cow<'a, str>, Role)>,
}

/// What a mouse event did to the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeEvent {
    /// The row at this index is selected now (a click, the wheel).
    Select(usize),
    /// The row at this index was selected and its expander clicked: the view
    /// opens or closes it.
    Toggle(usize),
}

/// The tree's state: selection, scroll and the hit targets' names. The view
/// keeps one beside its rows.
#[derive(Debug)]
pub struct Tree {
    pane: &'static str,
    row: &'static str,
    expander: &'static str,
    selected: usize,
    offset: Cell<usize>,
    height: Cell<u16>,
    built: Cell<usize>,
}

impl Tree {
    /// A tree with the first row selected, scrolled to the top. `pane` is the
    /// hit target of the whole area, `row` of each row, `expander` of each
    /// expander.
    #[must_use]
    pub const fn new(pane: &'static str, row: &'static str, expander: &'static str) -> Self {
        Self {
            pane,
            row,
            expander,
            selected: 0,
            offset: Cell::new(0),
            height: Cell::new(0),
            built: Cell::new(0),
        }
    }

    /// The selected row's index (clamp it to the rows you have).
    #[must_use]
    pub const fn selected(&self) -> usize {
        self.selected
    }

    /// Selects row `index`; the next draw scrolls it into view.
    pub const fn select(&mut self, index: usize) {
        self.selected = index;
    }

    /// Index of the first row drawn last time.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset.get()
    }

    /// Scrolls so that row `index` is the first drawn (the next draw still
    /// keeps the selection in view): a view that rebuilt its rows keeps the
    /// same row at the top.
    pub fn set_offset(&self, index: usize) {
        self.offset.set(index);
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

    /// Moves the selection `delta` rows in a tree of `len` rows.
    pub fn move_by(&mut self, delta: isize, len: usize) {
        self.selected = self
            .selected
            .min(len.saturating_sub(1))
            .saturating_add_signed(delta)
            .min(len.saturating_sub(1));
    }

    /// Moves a page down (`pages` > 0) or up.
    pub fn page_by(&mut self, pages: isize, len: usize) {
        let page = isize::try_from(self.page().saturating_sub(1).max(1)).unwrap_or(1);
        self.move_by(page.saturating_mul(pages), len);
    }

    /// Handles a mouse event over the tree of `len` rows: a click on a row
    /// or an expander, the wheel. `None` when the event was not the tree's.
    pub fn on_mouse(&mut self, mouse: &Mouse, len: usize) -> Option<TreeEvent> {
        if let Some(wheel) = wheel_over_any(mouse, &[self.pane, self.row, self.expander]) {
            self.move_by(wheel.rows(), len);
            return Some(TreeEvent::Select(self.selected));
        }
        if mouse.kind != MouseKind::Down(MouseButton::Left) {
            return None;
        }
        let hit = mouse.hit?;
        if hit.index >= len {
            return None;
        }
        if hit.target == self.expander {
            self.selected = hit.index;
            return Some(TreeEvent::Toggle(hit.index));
        }
        if hit.target == self.row {
            self.selected = hit.index;
            return Some(TreeEvent::Select(hit.index));
        }
        None
    }

    /// The columns that fit beside a label in `width`: dropped from the last
    /// so the label keeps [`MIN_LABEL`]. Returns them and the label's width.
    fn layout(columns: &[TreeColumn], width: u16) -> (&[TreeColumn], u16) {
        let mut shown = columns;
        loop {
            let used: u16 = shown
                .iter()
                .map(|c| c.width.saturating_add(GAP))
                .fold(0, u16::saturating_add);
            let label = width.saturating_sub(used);
            if label >= MIN_LABEL || shown.is_empty() {
                return (shown, label);
            }
            shown = &shown[..shown.len() - 1];
        }
    }

    /// A fixed column's cell: escaped, cut, aligned.
    fn cell<'c>(text: &str, column: &TreeColumn, style: Style) -> ListCell<'c> {
        let fitted = fit(text, usize::from(column.width), None);
        if column.right {
            ListCell::new(fitted.trim_end().to_owned(), column.width, style).right()
        } else {
            ListCell::new(fitted, column.width, style)
        }
    }

    fn draw_header(
        surface: &mut Surface<'_, '_>,
        head: Rect,
        (label, label_width): (&str, u16),
        shown: &[TreeColumn],
    ) {
        let header = Role::Header.style();
        let mut cells = vec![ListCell::new(
            fit(label, usize::from(label_width), None),
            label_width,
            header,
        )];
        cells.extend(shown.iter().map(|c| Self::cell(c.title, c, header)));
        draw_row(
            surface,
            head,
            &ListRow {
                cells,
                gap: GAP,
                style: Style::new(),
            },
        );
    }

    /// Draws one row in `rect`; returns its indent.
    fn draw_item(
        surface: &mut Surface<'_, '_>,
        rect: Rect,
        (label_width, shown): (u16, &[TreeColumn]),
        item: &TreeRow<'_>,
        selected: bool,
    ) -> u16 {
        let indent = item.depth.saturating_mul(2).min(label_width / 2);
        let lead = format!(
            "{}{}",
            " ".repeat(usize::from(indent)),
            item.expander.glyph()
        );
        let text_width = usize::from(label_width.saturating_sub(indent + 2));
        let mut cells = vec![ListCell::new(
            format!("{lead}{}", fit(&item.label, text_width, None)),
            label_width,
            item.role.style(),
        )];
        for (k, column) in shown.iter().enumerate() {
            let (text, role) = item
                .cells
                .get(k)
                .map_or(("", Role::Text), |(t, r)| (t.as_ref(), *r));
            cells.push(Self::cell(text, column, role.style()));
        }
        let style = if selected {
            Role::Selected.style()
        } else {
            Style::new()
        };
        draw_row(
            surface,
            rect,
            &ListRow {
                cells,
                gap: GAP,
                style,
            },
        );
        indent
    }

    /// Draws the header and rows `offset..` of a `len`-row tree in `area`.
    /// `label` is the label column's title; `row(i)` builds row `i` and is
    /// called only for the rows that fit.
    pub fn draw<'a>(
        &self,
        surface: &mut Surface<'_, '_>,
        area: Rect,
        (label, columns): (&str, &[TreeColumn]),
        len: usize,
        mut row: impl FnMut(usize) -> TreeRow<'a>,
    ) {
        let area = area.intersection(surface.area());
        self.built.set(0);
        if area.height < 2 || area.width == 0 {
            self.height.set(0);
            return;
        }
        surface.record_hit(area, self.pane, 0);
        let head = area.row(0);
        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        self.height.set(body.height);
        let fits = usize::from(body.height);
        let scrollbar = len > fits;
        let content_width = if scrollbar {
            body.width.saturating_sub(1)
        } else {
            body.width
        };
        let (shown, label_width) = Self::layout(columns, content_width);
        Self::draw_header(surface, head, (label, label_width), shown);

        // The window: the offset kept, moved only to show the selection.
        let mut offset = self.offset.get().min(len.saturating_sub(fits));
        let selected = (len > 0).then(|| self.selected.min(len - 1));
        if let Some(sel) = selected {
            if sel < offset {
                offset = sel;
            } else if fits > 0 && sel >= offset + fits {
                offset = sel + 1 - fits;
            }
        }
        self.offset.set(offset);
        let end = len.min(offset + fits);
        for (i, y) in (offset..end).zip(body.y..) {
            let item = row(i);
            self.built.set(self.built.get() + 1);
            let rect = Rect::new(body.x, y, content_width, 1);
            let indent = Self::draw_item(
                surface,
                rect,
                (label_width, shown),
                &item,
                selected == Some(i),
            );
            surface.record_hit(rect, self.row, i);
            if item.expander.toggles() && label_width >= indent + 2 {
                surface.record_hit(Rect::new(body.x + indent, y, 2, 1), self.expander, i);
            }
        }
        if scrollbar {
            let bar = Rect::new(body.x + content_width, body.y, 1, body.height);
            let mut state = ScrollbarState::new(len, offset, fits);
            ftui_widgets::StatefulWidget::render(
                &Scrollbar::new(ScrollbarOrientation::VerticalRight),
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
    fn columns_are_dropped_from_the_last_so_the_label_keeps_its_minimum() {
        let cols = [
            TreeColumn::new("a", 10),
            TreeColumn::new("b", 10),
            TreeColumn::new("c", 10),
        ];
        let (shown, label) = Tree::layout(&cols, 80);
        assert_eq!((shown.len(), label), (3, 47));
        let (shown, label) = Tree::layout(&cols, 50);
        assert_eq!(shown.len(), 2);
        assert!(label >= MIN_LABEL);
        let (shown, label) = Tree::layout(&cols, 5);
        assert_eq!((shown.len(), label), (0, 5));
    }

    #[test]
    fn moves_clamp_to_the_rows() {
        let mut tree = Tree::new("p", "r", "e");
        tree.move_by(5, 3);
        assert_eq!(tree.selected(), 2);
        tree.move_by(-10, 3);
        assert_eq!(tree.selected(), 0);
        tree.select(9);
        tree.move_by(1, 4);
        assert_eq!(tree.selected(), 3, "a stale selection is clamped first");
        tree.move_by(1, 0);
        assert_eq!(tree.selected(), 0);
    }

    #[test]
    fn only_closed_and_open_rows_toggle() {
        assert!(Expander::Closed.toggles() && Expander::Open.toggles());
        assert!(!Expander::Leaf.toggles() && !Expander::Loading.toggles());
    }
}
