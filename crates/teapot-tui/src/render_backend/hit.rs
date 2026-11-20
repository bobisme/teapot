//! Mouse hit testing on the regions a frame recorded.
//!
//! The 0.7.0 runtime builds frames without a hit grid, so teapot keeps its
//! own: `view` calls [`Surface::record_hit`] for every clickable part, the
//! program keeps the last frame's table and fills [`Mouse::hit`] with the
//! topmost region before `update` runs (`program.rs`, `surface.rs`). This
//! file adds what sits on top of that:
//!
//! - [`Wheel`], [`wheel_over`] and [`wheel_over_any`]: the wheel acts on the region under the
//!   pointer, whatever has focus. A view records its pane's rect and scrolls
//!   when `wheel_over(mouse, "owner.pane")` says so.
//! - [`DividerDrag`]: drag a [`Split`]'s divider with the left button. The
//!   view records `areas.divider` as a region and calls
//!   [`DividerDrag::handle`] from `update`; the drag keeps working when the
//!   pointer leaves the one-cell divider.
//! - [`WidgetFeed`] and [`Reaction`]: what an ftui widget's `handle_mouse`
//!   expects (an event plus a hit-test triple), built from [`Mouse::hit`].
//!   Adapters (`list.rs`, `chrome.rs`) use them; no `ftui_*` type leaves the
//!   module.
//!
//! Overlays come first for free: [`ModalStack::handle`] sees a mouse event
//! before the views do, and the regions an overlay records are drawn last, so
//! they are the topmost at their cells.
//!
//! [`ModalStack::handle`]: super::modal::ModalStack::handle
//!
//! ```
//! use teapot_tui::render_backend::{Direction, Mouse, MouseButton, MouseKind, Rect, Split};
//! use teapot_tui::render_backend::hit::DividerDrag;
//!
//! let area = Rect::new(0, 0, 101, 10);
//! let mut split = Split::new(Direction::Horizontal, 50);
//! let mut drag = DividerDrag::default();
//! let divider = split.areas(area).divider;
//! let hit = |kind, x| {
//!     let mut m = Mouse::new(kind, x, 3);
//!     m.hit = (x == divider.x).then_some(teapot_tui::render_backend::Hit {
//!         target: "demo.divider", index: 0, rect: divider,
//!     });
//!     m
//! };
//! assert!(drag.handle(&hit(MouseKind::Down(MouseButton::Left), divider.x), "demo.divider", &mut split, area));
//! assert!(drag.handle(&hit(MouseKind::Drag(MouseButton::Left), 70), "demo.divider", &mut split, area));
//! assert_eq!(split.areas(area).divider.x, 70);
//! ```
//!
//! Owner: bn-2ws.

use ftui_core::event as fe;
use ftui_render::frame::{HitId, HitRegion};
use ftui_widgets::MouseResult;

use super::event::{Mouse, MouseButton, MouseKind};
use super::layout::{Direction, Split};
use super::surface::Rect;

/// A wheel notch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Wheel {
    /// Away from the user: content moves down, the view scrolls up.
    Up,
    /// Towards the user.
    Down,
    /// Left.
    Left,
    /// Right.
    Right,
}

impl Wheel {
    /// Rows (or columns) one notch moves.
    pub const STEP: usize = 3;

    const STEP_SIGNED: isize = 3;

    /// The wheel direction of a mouse event kind, if it is a wheel.
    #[must_use]
    pub const fn of(kind: MouseKind) -> Option<Self> {
        match kind {
            MouseKind::ScrollUp => Some(Self::Up),
            MouseKind::ScrollDown => Some(Self::Down),
            MouseKind::ScrollLeft => Some(Self::Left),
            MouseKind::ScrollRight => Some(Self::Right),
            _ => None,
        }
    }

    /// The vertical move of one notch in rows: negative up, positive down,
    /// zero for a sideways notch.
    #[must_use]
    pub const fn rows(self) -> isize {
        match self {
            Self::Up => -Self::STEP_SIGNED,
            Self::Down => Self::STEP_SIGNED,
            Self::Left | Self::Right => 0,
        }
    }

    /// The horizontal move of one notch in columns: negative left.
    #[must_use]
    pub const fn columns(self) -> isize {
        match self {
            Self::Left => -Self::STEP_SIGNED,
            Self::Right => Self::STEP_SIGNED,
            Self::Up | Self::Down => 0,
        }
    }

    /// `offset` moved by this notch's rows, kept within `0..=max`.
    #[must_use]
    pub fn apply_rows(self, offset: usize, max: usize) -> usize {
        offset.saturating_add_signed(self.rows()).min(max)
    }
}

/// The wheel notch of `mouse` if the pointer is over a region named `target`
/// (any index). The pointer decides, not the focus.
#[must_use]
pub fn wheel_over(mouse: &Mouse, target: &str) -> Option<Wheel> {
    if mouse.hits(target) {
        Wheel::of(mouse.kind)
    } else {
        None
    }
}

/// Like [`wheel_over`] for a pane made of several regions.
///
/// The program fills
/// [`Mouse::hit`] with the topmost region only, and a pane's rows are drawn
/// over the pane, so a pane lists its own targets (`&["flows.pane",
/// "flows.row"]`) and the wheel works over any of them.
#[must_use]
pub fn wheel_over_any(mouse: &Mouse, targets: &[&str]) -> Option<Wheel> {
    targets.iter().find_map(|t| wheel_over(mouse, t))
}

/// A left-button drag of a [`Split`]'s divider. Keep one next to the
/// `Split` in the model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DividerDrag {
    active: bool,
}

impl DividerDrag {
    /// Whether a drag is in progress.
    #[must_use]
    pub const fn is_active(self) -> bool {
        self.active
    }

    /// Feeds a mouse event. A left press on the region `divider_target`
    /// starts a drag; while it lasts, moves put the divider under the pointer
    /// (`area` is the area the split was laid out in); the release ends it.
    /// Returns whether the event was part of the drag, so the caller does not
    /// treat it as a click on something else.
    pub fn handle(
        &mut self,
        mouse: &Mouse,
        divider_target: &str,
        split: &mut Split,
        area: Rect,
    ) -> bool {
        match mouse.kind {
            MouseKind::Down(MouseButton::Left) if mouse.hits(divider_target) => {
                self.active = true;
                true
            }
            MouseKind::Drag(MouseButton::Left) if self.active => {
                let at = match split.direction {
                    Direction::Horizontal => mouse.x,
                    Direction::Vertical => mouse.y,
                };
                split.move_divider_to(area, at);
                true
            }
            MouseKind::Up(MouseButton::Left) if self.active => {
                self.active = false;
                true
            }
            _ => false,
        }
    }
}

/// What an ftui widget did with a mouse event, in teapot's terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reaction {
    /// Not for this widget.
    Ignored,
    /// The selection moved to this index (row, tab).
    Selected(usize),
    /// The selected item was clicked again.
    Activated(usize),
    /// The scroll position changed.
    Scrolled,
    /// The hovered item changed.
    Hover,
}

impl From<MouseResult> for Reaction {
    fn from(r: MouseResult) -> Self {
        match r {
            MouseResult::Ignored => Self::Ignored,
            MouseResult::Selected(i) => Self::Selected(i),
            MouseResult::Activated(i) => Self::Activated(i),
            MouseResult::Scrolled => Self::Scrolled,
            MouseResult::HoverChanged => Self::Hover,
        }
    }
}

/// The widget id every adapter hands its ftui widget (one widget per feed).
const WIDGET_ID: HitId = HitId::new(1);

/// `part` in the scrollbar hit data: the track (a click jumps, a drag moves
/// the thumb).
const SCROLLBAR_TRACK: u64 = 0;

/// The arguments of an ftui widget's `handle_mouse`, built from a [`Mouse`]
/// whose [`Mouse::hit`] was filled by the program.
///
/// Rows, tabs and header cells follow the widget convention "the hit data is
/// the item index", which is the region's `index`.
#[derive(Debug, Clone, Copy)]
#[allow(
    dead_code,
    reason = "the adapters that read it are bn-3gx (list.rs) and bn-2kd (chrome.rs); unit tests drive it here"
)]
pub struct WidgetFeed {
    pub(in crate::render_backend) event: fe::MouseEvent,
    pub(in crate::render_backend) hit: Option<(HitId, HitRegion, u64)>,
    pub(in crate::render_backend) id: HitId,
}

#[allow(
    dead_code,
    reason = "the adapters that call it are bn-3gx (list.rs) and bn-2kd (chrome.rs); unit tests drive it here"
)]
impl WidgetFeed {
    /// For a list, table or tabs widget whose rows are the regions `target`.
    #[must_use]
    pub fn content(mouse: &Mouse, target: &str) -> Self {
        let hit = mouse
            .hits(target)
            .then(|| {
                mouse
                    .hit
                    .map(|h| (WIDGET_ID, HitRegion::Content, h.index as u64))
            })
            .flatten();
        Self::new(mouse, hit)
    }

    /// For a scrollbar whose track is the region `target`, drawn vertically
    /// or horizontally. A drag that leaves the track is still handled by the
    /// widget (it keeps the track layout it was drawn with).
    #[must_use]
    pub fn scrollbar(mouse: &Mouse, target: &str, vertical: bool) -> Self {
        let hit = mouse.hit.filter(|h| h.target == target).map(|h| {
            let (len, pos) = if vertical {
                (h.rect.height, mouse.y.saturating_sub(h.rect.y))
            } else {
                (h.rect.width, mouse.x.saturating_sub(h.rect.x))
            };
            let data = (SCROLLBAR_TRACK << 56) | (u64::from(len) << 28) | u64::from(pos);
            (WIDGET_ID, HitRegion::Scrollbar, data)
        });
        Self::new(mouse, hit)
    }

    const fn new(mouse: &Mouse, hit: Option<(HitId, HitRegion, u64)>) -> Self {
        let event = fe::MouseEvent::new(
            super::event::mouse_kind_to_ftui(mouse.kind),
            mouse.x,
            mouse.y,
        );
        Self {
            event,
            hit,
            id: WIDGET_ID,
        }
    }
}

#[cfg(test)]
mod tests {
    use ftui_widgets::list::ListState;
    use ftui_widgets::scrollbar::ScrollbarState;
    use ftui_widgets::tabs::TabsState;

    use super::*;
    use crate::render_backend::surface::Hit;

    fn mouse(kind: MouseKind, x: u16, y: u16, hit: Option<Hit>) -> Mouse {
        let mut m = Mouse::new(kind, x, y);
        m.hit = hit;
        m
    }

    fn region(target: &'static str, index: usize, rect: Rect) -> Option<Hit> {
        Some(Hit {
            target,
            index,
            rect,
        })
    }

    #[test]
    fn wheel_notches_move_by_three_and_clamp() {
        assert_eq!(Wheel::of(MouseKind::ScrollDown), Some(Wheel::Down));
        assert_eq!(Wheel::of(MouseKind::Moved), None);
        assert_eq!(Wheel::Down.apply_rows(0, 10), 3);
        assert_eq!(Wheel::Down.apply_rows(9, 10), 10);
        assert_eq!(Wheel::Up.apply_rows(1, 10), 0);
        assert_eq!(Wheel::Left.rows(), 0);
        assert_eq!(Wheel::Right.columns(), 3);
    }

    #[test]
    fn wheel_over_needs_the_region_under_the_pointer() {
        let r = Rect::new(0, 0, 5, 5);
        let on = mouse(MouseKind::ScrollDown, 1, 1, region("a.pane", 0, r));
        assert_eq!(wheel_over(&on, "a.pane"), Some(Wheel::Down));
        assert_eq!(wheel_over(&on, "b.pane"), None);
        let off = mouse(MouseKind::ScrollDown, 9, 9, None);
        assert_eq!(wheel_over(&off, "a.pane"), None);
        let row = mouse(MouseKind::ScrollUp, 1, 1, region("a.row", 2, r));
        assert_eq!(wheel_over_any(&row, &["a.pane", "a.row"]), Some(Wheel::Up));
        assert_eq!(wheel_over_any(&row, &["b.pane"]), None);
    }

    #[test]
    fn divider_drag_ignores_moves_without_a_press_and_ends_on_release() {
        let area = Rect::new(0, 0, 101, 10);
        let mut split = Split::new(Direction::Horizontal, 50);
        let before = split;
        let mut drag = DividerDrag::default();
        let on = region("d", 0, split.areas(area).divider);
        let moved = mouse(MouseKind::Drag(MouseButton::Left), 20, 0, None);
        assert!(!drag.handle(&moved, "d", &mut split, area));
        assert_eq!(split, before);
        let press = mouse(MouseKind::Down(MouseButton::Left), 50, 0, on);
        assert!(drag.handle(&press, "d", &mut split, area));
        assert!(drag.is_active());
        assert!(drag.handle(&moved, "d", &mut split, area));
        assert_eq!(split.areas(area).divider.x, 20);
        let up = mouse(MouseKind::Up(MouseButton::Left), 20, 0, None);
        assert!(drag.handle(&up, "d", &mut split, area));
        assert!(!drag.is_active());
        assert!(!drag.handle(&moved, "d", &mut split, area));
    }

    #[test]
    fn a_press_elsewhere_does_not_start_a_drag() {
        let area = Rect::new(0, 0, 101, 10);
        let mut split = Split::new(Direction::Vertical, 50);
        let mut drag = DividerDrag::default();
        let other = region("rows", 0, area);
        let press = mouse(MouseKind::Down(MouseButton::Left), 5, 5, other);
        assert!(!drag.handle(&press, "d", &mut split, area));
        assert!(!drag.is_active());
    }

    #[test]
    fn a_vertical_divider_follows_the_row() {
        let area = Rect::new(0, 2, 40, 21);
        let mut split = Split::new(Direction::Vertical, 50);
        let mut drag = DividerDrag::default();
        let on = region("d", 0, split.areas(area).divider);
        let press = mouse(
            MouseKind::Down(MouseButton::Left),
            3,
            on.map_or(0, |h| h.rect.y),
            on,
        );
        assert!(drag.handle(&press, "d", &mut split, area));
        for y in [6, 12, 18] {
            let m = mouse(MouseKind::Drag(MouseButton::Left), 3, y, None);
            assert!(drag.handle(&m, "d", &mut split, area));
            assert_eq!(split.areas(area).divider.y, y);
        }
    }

    #[test]
    fn the_list_widget_selects_the_clicked_row() {
        let rows = Rect::new(0, 1, 10, 1);
        let click = mouse(
            MouseKind::Down(MouseButton::Left),
            2,
            1,
            region("l.row", 4, rows),
        );
        let feed = WidgetFeed::content(&click, "l.row");
        let mut state = ListState::default();
        let r = state.handle_mouse(&feed.event, feed.hit, feed.id, 10);
        assert_eq!(Reaction::from(r), Reaction::Selected(4));
        assert_eq!(state.selected(), Some(4));
        let again = state.handle_mouse(&feed.event, feed.hit, feed.id, 10);
        assert_eq!(Reaction::from(again), Reaction::Activated(4));
        // A click on another region is not this list's.
        let feed = WidgetFeed::content(&click, "other.row");
        assert!(feed.hit.is_none());
    }

    #[test]
    fn the_tabs_widget_switches_on_a_click() {
        let click = mouse(
            MouseKind::Down(MouseButton::Left),
            12,
            0,
            region("t.tab", 2, Rect::new(10, 0, 6, 1)),
        );
        let feed = WidgetFeed::content(&click, "t.tab");
        let mut state = TabsState::default();
        let r = state.handle_mouse(&feed.event, feed.hit, feed.id, 4);
        assert_eq!(Reaction::from(r), Reaction::Selected(2));
    }

    #[test]
    fn the_scrollbar_widget_jumps_on_a_track_click_and_follows_a_drag() {
        let track = Rect::new(9, 0, 1, 20);
        let press = mouse(
            MouseKind::Down(MouseButton::Left),
            9,
            10,
            region("s", 0, track),
        );
        let feed = WidgetFeed::scrollbar(&press, "s", true);
        let mut state = ScrollbarState::new(100, 0, 20);
        let r = state.handle_mouse(&feed.event, feed.hit, feed.id);
        assert_eq!(Reaction::from(r), Reaction::Scrolled);
        let mid = state.position;
        assert!(mid > 0, "a click in the middle of the track moves the view");
        let drag = mouse(
            MouseKind::Drag(MouseButton::Left),
            9,
            19,
            region("s", 0, track),
        );
        let feed = WidgetFeed::scrollbar(&drag, "s", true);
        state.handle_mouse(&feed.event, feed.hit, feed.id);
        assert!(state.position > mid);
    }
}
