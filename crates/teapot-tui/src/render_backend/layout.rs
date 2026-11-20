//! Layout: splitting a rectangle into rows or columns by constraints, and a
//! two-pane split with a movable divider.
//!
//! ```
//! use teapot_tui::render_backend::{Constraint, Rect, layout};
//!
//! let screen = Rect::new(0, 0, 80, 24);
//! let rows = layout::rows(screen, &[Constraint::Fixed(1), Constraint::Fill, Constraint::Fixed(1)]);
//! assert_eq!(rows[1], Rect::new(0, 1, 80, 22));
//! ```
//!
//! Not wrapped: ftui's `PaneTree` (any number of panes, docking). M2 has one
//! list/detail split, which [`Split`] covers; bn-2ws drags its divider. Wrap
//! `PaneTree` here if a view ever needs more than two panes.
//!
//! Owner: bn-12r.

use super::surface::Rect;

/// How much of the space one part takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constraint {
    /// Exactly this many cells.
    Fixed(u16),
    /// This percentage of the whole (0 to 100).
    Percent(u16),
    /// At least this many cells; grows like `Fill`.
    Min(u16),
    /// At most this many cells.
    Max(u16),
    /// What is left, shared equally with other `Fill`s.
    Fill,
}

impl Constraint {
    fn to_ftui(self) -> ftui_layout::Constraint {
        match self {
            Self::Fixed(n) => ftui_layout::Constraint::Fixed(n),
            Self::Percent(p) => ftui_layout::Constraint::Percentage(f32::from(p.min(100))),
            Self::Min(n) => ftui_layout::Constraint::Min(n),
            Self::Max(n) => ftui_layout::Constraint::Max(n),
            Self::Fill => ftui_layout::Constraint::Fill,
        }
    }
}

fn split(flex: ftui_layout::Flex, area: Rect, parts: &[Constraint]) -> Vec<Rect> {
    flex.constraints(parts.iter().map(|c| c.to_ftui()))
        .split(area.to_ftui())
        .iter()
        .map(|r| Rect::from_ftui(*r))
        .collect()
}

/// `area` cut into rows, top to bottom, one per constraint.
#[must_use]
pub fn rows(area: Rect, parts: &[Constraint]) -> Vec<Rect> {
    split(ftui_layout::Flex::vertical(), area, parts)
}

/// `area` cut into columns, left to right, one per constraint.
#[must_use]
pub fn columns(area: Rect, parts: &[Constraint]) -> Vec<Rect> {
    split(ftui_layout::Flex::horizontal(), area, parts)
}

/// Which way a [`Split`] divides its area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Side by side: first pane on the left.
    Horizontal,
    /// Stacked: first pane on top.
    Vertical,
}

/// Two panes and a one-cell divider between them. The model keeps a `Split`
/// and changes its ratio (keys, or a drag of the divider, bn-2ws).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Split {
    /// Which way it divides.
    pub direction: Direction,
    /// The first pane's share, in thousandths, clamped to 100..=900.
    permille: u16,
}

/// The three areas of a [`Split`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitAreas {
    /// The first pane (left or top).
    pub first: Rect,
    /// The divider, one cell wide or high.
    pub divider: Rect,
    /// The second pane.
    pub second: Rect,
}

impl Split {
    /// A split giving the first pane `percent` of the space.
    #[must_use]
    pub fn new(direction: Direction, percent: u16) -> Self {
        let mut s = Self {
            direction,
            permille: 500,
        };
        s.set_permille(percent.saturating_mul(10));
        s
    }

    /// The first pane's share, in thousandths.
    #[must_use]
    pub const fn permille(self) -> u16 {
        self.permille
    }

    /// Sets the first pane's share, in thousandths (clamped so neither pane
    /// vanishes).
    pub fn set_permille(&mut self, permille: u16) {
        self.permille = permille.clamp(100, 900);
    }

    /// Puts the divider at column (or row) `at` inside `area`, as a drag does.
    pub fn move_divider_to(&mut self, area: Rect, at: u16) {
        let (start, len) = match self.direction {
            Direction::Horizontal => (area.x, area.width),
            Direction::Vertical => (area.y, area.height),
        };
        if len == 0 {
            return;
        }
        // `areas` gives the first pane `(len - 1) * permille / 1000` cells, so
        // round up here and the divider lands on `at`, under the pointer.
        let offset = u32::from(at.saturating_sub(start));
        let usable = u32::from(len.saturating_sub(1)).max(1);
        let permille = (offset * 1000).div_ceil(usable);
        self.set_permille(u16::try_from(permille).unwrap_or(900));
    }

    /// The panes and divider for `area`.
    #[must_use]
    pub fn areas(self, area: Rect) -> SplitAreas {
        let len = match self.direction {
            Direction::Horizontal => area.width,
            Direction::Vertical => area.height,
        };
        let usable = u32::from(len.saturating_sub(1));
        let first = u16::try_from(usable * u32::from(self.permille) / 1000)
            .unwrap_or_else(|_| len.saturating_sub(1));
        let second = len.saturating_sub(1).saturating_sub(first);
        let divider_len = len.min(1);
        match self.direction {
            Direction::Horizontal => SplitAreas {
                first: Rect::new(area.x, area.y, first, area.height),
                divider: Rect::new(area.x + first, area.y, divider_len, area.height),
                second: Rect::new(area.x + first + divider_len, area.y, second, area.height),
            },
            Direction::Vertical => SplitAreas {
                first: Rect::new(area.x, area.y, area.width, first),
                divider: Rect::new(area.x, area.y + first, area.width, divider_len),
                second: Rect::new(area.x, area.y + first + divider_len, area.width, second),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_and_columns_cover_the_area() {
        let area = Rect::new(0, 0, 80, 24);
        let r = rows(
            area,
            &[Constraint::Fixed(1), Constraint::Fill, Constraint::Fixed(2)],
        );
        assert_eq!(
            r,
            vec![
                Rect::new(0, 0, 80, 1),
                Rect::new(0, 1, 80, 21),
                Rect::new(0, 22, 80, 2)
            ]
        );
        let c = columns(area, &[Constraint::Percent(25), Constraint::Fill]);
        assert_eq!(c[0].width + c[1].width, 80);
        assert_eq!(c[0].width, 20);
    }

    #[test]
    fn a_split_keeps_both_panes_and_the_divider_inside() {
        let area = Rect::new(0, 0, 101, 10);
        let mut s = Split::new(Direction::Horizontal, 60);
        let a = s.areas(area);
        assert_eq!(a.first.width, 60);
        assert_eq!(a.divider, Rect::new(60, 0, 1, 10));
        assert_eq!(a.second, Rect::new(61, 0, 40, 10));
        s.move_divider_to(area, 0);
        assert_eq!(s.permille(), 100);
        s.move_divider_to(area, 500);
        assert_eq!(s.permille(), 900);
        let tiny = Split::new(Direction::Vertical, 50).areas(Rect::new(0, 0, 5, 0));
        assert!(tiny.first.is_empty() && tiny.second.is_empty() && tiny.divider.is_empty());
    }
}
