//! The Flows view: the flow table and the message view side by side (plan
//! 10.1), split by a divider the mouse can drag.
//!
//! [`FlowsView`] is a field of [`App`]. The shell (bn-2kd) draws it with
//! [`App::draw_flows`] in the area it owns; its keys are actions in
//! `app/actions.rs` (context `flows`); Dirty and mouse events reach it from
//! `App::update`'s slots ([`on_dirty`], [`on_mouse`]).
//!
//! What other views and bones read (all on [`App`]):
//!
//! - [`App::selected_flow`]: the selected flow's id. This is what `@sel`
//!   names; bn-1nb publishes it.
//! - [`App::selected_row`]: its summary row, for the message pane (bn-2un),
//!   which fetches the full flow with `Cmd::task`.
//! - [`App::marked_flows`]: the flows marked with `Space` (bn-3lf diff).
//! - [`App::flows_mut`] then [`table::FlowTable::set_scope`]: the scope rows
//!   are coloured by (bn-2to, bn-1nb).
//!
//! bn-2un adds the message pane here (one line, in `draw`).
//!
//! Owner: bn-3gx.

pub mod body;
pub mod copy;
pub mod hex;
pub mod large_body;
pub mod message;
pub mod table;
pub mod tokenize;

use std::cell::Cell;

use crate::app::{App, Msg};
use crate::bridge::store::{Row, ViewStore};
use crate::render_backend::hit::DividerDrag;
use crate::render_backend::{Cmd, Direction, Line, Mouse, Rect, Role, Span, Split, Surface};

use self::table::FlowTable;

/// Hit target of the divider between the table and the message pane.
pub const DIVIDER: &str = "flows.divider";

/// The Flows view. See the module docs.
#[derive(Debug)]
pub struct FlowsView {
    table: FlowTable,
    split: Split,
    drag: DividerDrag,
    /// The area the split was laid out in last frame (for the drag).
    area: Cell<Rect>,
}

impl Default for FlowsView {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowsView {
    /// The table on the left, following the tail; the message pane on the
    /// right.
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: FlowTable::new(),
            split: Split::new(Direction::Horizontal, 60),
            drag: DividerDrag::default(),
            area: Cell::new(Rect::default()),
        }
    }

    /// The flow table.
    #[must_use]
    pub const fn table(&self) -> &FlowTable {
        &self.table
    }

    /// The flow table, to change it (its scope).
    pub const fn table_mut(&mut self) -> &mut FlowTable {
        &mut self.table
    }

    /// Draws the view in `area` from `store` (under the store's lock).
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect, store: &ViewStore) {
        self.area.set(area);
        let areas = self.split.areas(area);
        self.table.draw(surface, areas.first, store);
        for y in areas.divider.y..areas.divider.bottom() {
            surface.print(areas.divider.x, y, "│", Role::Border.style());
        }
        surface.record_hit(areas.divider, DIVIDER, 0);
        // bn-2un: the message pane draws in `areas.second`; until then, the
        // selected flow's request line.
        self.draw_selected(surface, areas.second, store);
    }

    fn draw_selected(&self, surface: &mut Surface<'_, '_>, area: Rect, store: &ViewStore) {
        let line = self.table.selected_row(store).map_or_else(
            || Line::from_spans([Span::role("No flow selected", Role::Muted)]),
            |row| {
                let url = format!(
                    "{}://{}{}",
                    row.scheme.as_deref().unwrap_or("?"),
                    row.host.as_deref().unwrap_or("?"),
                    row.path.as_deref().unwrap_or(""),
                );
                Line::from_spans([
                    Span::role(format!("#{} ", row.id), Role::Muted),
                    Span::role(
                        format!("{} ", row.method.as_deref().unwrap_or("")),
                        Role::Header,
                    ),
                    Span::raw(url.chars().filter(|c| !c.is_control()).collect::<String>()),
                ])
            },
        );
        surface.line(area, &line);
    }
}

/// Runs `f` on the flow table and the store, under the store's lock.
fn with_table<R>(app: &mut App, f: impl FnOnce(&mut FlowTable, &ViewStore) -> R) -> R {
    let App { bridge, flows, .. } = app;
    bridge.with_store(|store| f(&mut flows.table, store))
}

/// The Dirty slot: take in the rows the bridge reported.
pub(crate) fn on_dirty(app: &mut App) {
    with_table(app, FlowTable::sync);
}

/// The mouse slot: the divider drag, then the table. True if the event was
/// the view's.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> bool {
    let area = app.flows.area.get();
    let FlowsView { split, drag, .. } = &mut app.flows;
    if drag.handle(mouse, DIVIDER, split, area) {
        return true;
    }
    with_table(app, |table, store| table.on_mouse(store, mouse))
}

// The actions of `app/actions.rs` (context `flows`).

/// `j`, Down: the next flow.
pub fn down(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.move_by(s, 1));
    Cmd::None
}

/// `k`, Up: the previous flow.
pub fn up(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.move_by(s, -1));
    Cmd::None
}

/// `PageDown`: a page down.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.page(s, 1));
    Cmd::None
}

/// `PageUp`: a page up.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.page(s, -1));
    Cmd::None
}

/// Home, `g g`: the first flow.
pub fn first(app: &mut App) -> Cmd<Msg> {
    with_table(app, FlowTable::first);
    Cmd::None
}

/// End, `G`: the newest flow, and follow new ones.
pub fn last(app: &mut App) -> Cmd<Msg> {
    with_table(app, FlowTable::last);
    Cmd::None
}

/// Space: mark or unmark the selected flow.
pub fn mark(app: &mut App) -> Cmd<Msg> {
    app.flows.table.toggle_mark();
    Cmd::None
}

/// `o`: sort by the next key.
pub fn sort_next(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.set_sort(s, t.sort().next()));
    Cmd::None
}

/// `O`: reverse the sort.
pub fn sort_reverse(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.set_sort(s, t.sort().reversed()));
    Cmd::None
}

impl App {
    /// The Flows view.
    #[must_use]
    pub const fn flows(&self) -> &FlowsView {
        &self.flows
    }

    /// The Flows view, to change it.
    pub const fn flows_mut(&mut self) -> &mut FlowsView {
        &mut self.flows
    }

    /// Draws the Flows view in `area` (the shell calls it; one draw under the
    /// store's lock).
    pub fn draw_flows(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        self.bridge
            .with_store(|store| self.flows.draw(surface, area, store));
    }

    /// The selected flow's id: what `@sel` resolves to (bn-1nb).
    #[must_use]
    pub fn selected_flow(&self) -> Option<u64> {
        self.flows.table.selected_id()
    }

    /// The selected flow's summary row (bn-2un's message pane).
    #[must_use]
    pub fn selected_row(&self) -> Option<Row> {
        self.bridge
            .with_store(|store| self.flows.table.selected_row(store))
    }

    /// The marked flows' ids, smallest first (bn-3lf).
    #[must_use]
    pub fn marked_flows(&self) -> Vec<u64> {
        self.flows.table.marked().iter().copied().collect()
    }
}
