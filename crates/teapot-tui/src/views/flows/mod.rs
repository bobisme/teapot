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
//! - Rows say themselves whether they are in scope (`FlowRow::in_scope`);
//!   when scope changes the attach code reloads the store (bn-2lre).
//! - The cursor moving (an action, the mouse, or a follow) publishes the
//!   selection for `@sel` ([`App::publish_selection`]).
//!
//! The message pane (bn-2un, [`message`]) draws in the right half and
//! follows the selection: everything here that can move the selection
//! returns the pane's fetch ([`message::follow`]).
//!
//! Owner: bn-3gx; bn-2un since bn-3gx merged.

pub mod body;
pub mod copy;
pub mod hex;
pub mod large_body;
pub mod message;
// bn-2dne (M3, notes/m3-layout.md): noise hidden by default.
pub mod noise;
pub mod table;
pub mod tokenize;

use std::cell::Cell;

use crate::app::{App, Msg};
use crate::bridge::store::{Row, ViewStore};
use crate::render_backend::hit::DividerDrag;
use crate::render_backend::{Cmd, Direction, Mouse, Rect, Role, Split, Surface};

use self::message::MessagePane;
use self::table::FlowTable;

/// Hit target of the divider between the table and the message pane.
pub const DIVIDER: &str = "flows.divider";

/// The Flows view. See the module docs.
#[derive(Debug)]
pub struct FlowsView {
    table: FlowTable,
    /// The message pane on the right (bn-2un).
    pub(crate) message: MessagePane,
    pub(crate) websocket: websocket::History,
    // bn-1ti: the whole-body and hex view over the message pane, and copy.
    pub(crate) body: large_body::BodyPane,
    pub(crate) copy: copy::Copier,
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
    /// The hosts the last scope suggestion named (bn-11e7): drawn as a hint,
    /// apart from in-scope hosts.
    pub(crate) fn set_suggested(&mut self, hosts: std::collections::BTreeSet<String>) {
        self.table.set_suggested(hosts);
    }

    /// The table on the left, following the tail; the message pane on the
    /// right.
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: FlowTable::new(),
            message: MessagePane::default(),
            websocket: websocket::History::default(),
            body: large_body::BodyPane::default(),
            copy: copy::Copier::default(),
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
        // bn-2un: the message pane.
        let selected = self.table.selected_row(store);
        self.message
            .draw(surface, areas.second, selected.as_ref(), &self.websocket);
        // bn-1ti: the whole body or hex view, over the message content.
        let target = selected.as_ref().and_then(|row| {
            let side = large_body::Side::of(self.message.tab())?;
            let form = match self.message.shown() {
                Some((id, p)) if id == row.id && p.has_sent(self.message.tab()) => {
                    self.message.form()
                }
                _ => message::Form::Received,
            };
            Some(large_body::Target::of(
                row.id,
                side,
                form,
                self.message
                    .shown()
                    .and_then(|(id, prepared)| (id == row.id).then_some(&prepared.detail)),
            ))
        });
        self.body.draw(surface, areas.second, target);
    }
}

/// Runs `f` on the flow table and the store, under the store's lock.
/// When the selected flow changed, publishes it for `@sel`.
///
/// A store reloaded since the last Dirty is taken in first (bn-1mdh): the
/// screen already shows it (`FlowTable::draw`), so a key or click acts on
/// those rows, not on sequence numbers the reload retired.
fn with_table<R>(app: &mut App, f: impl FnOnce(&mut FlowTable, &ViewStore) -> R) -> R {
    let before = app.flows.table.selected_id();
    let App { bridge, flows, .. } = &mut *app;
    let out = bridge.with_store(|store| {
        flows.table.sync_if_reloaded(store);
        f(&mut flows.table, store)
    });
    let after = app.flows.table.selected_id();
    if after != before {
        app.publish_selection(after);
    }
    out
}

fn follow_details(app: &mut App) -> Cmd<Msg> {
    let detail = message::follow(app);
    if app.flows.message.tab() == message::Tab::Messages {
        Cmd::Batch(vec![detail, websocket::follow(app)])
    } else {
        detail
    }
}

/// The Dirty slot: take in the rows the bridge reported; the message pane
/// follows a selection that moved.
pub(crate) fn on_dirty(app: &mut App) -> Cmd<Msg> {
    with_table(app, FlowTable::sync);
    follow_details(app)
}

/// The mouse slot: the divider drag, the message pane, then the table; the
/// message pane follows a selection a click moved.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> Cmd<Msg> {
    let area = app.flows.area.get();
    let FlowsView { split, drag, .. } = &mut app.flows;
    if drag.handle(mouse, DIVIDER, split, area) {
        return Cmd::None;
    }
    // bn-1ti: the wheel over the whole body or hex view.
    if let Some(cmd) = large_body::on_mouse(app, mouse) {
        return cmd;
    }
    if let Some(cmd) = websocket::on_mouse(app, mouse) {
        return cmd;
    }
    if message::on_mouse(app, mouse) {
        return websocket::follow(app);
    }
    if with_table(app, |table, store| table.on_mouse(store, mouse)) {
        return follow_details(app);
    }
    Cmd::None
}

/// Selects the flow `id` when the flow table holds it; the message pane
/// follows. `None` when the table does not hold it (bn-1ygk: Enter on a flow
/// in the Sitemap view).
pub(crate) fn select_flow(app: &mut App, id: u64) -> Option<Cmd<Msg>> {
    with_table(app, |t, s| t.select_id(s, id)).then(|| follow_details(app))
}

// The actions of `app/actions.rs` (context `flows`).

/// `j`, Down: the next flow.
pub fn down(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.move_by(s, 1));
    follow_details(app)
}

/// `k`, Up: the previous flow.
pub fn up(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.move_by(s, -1));
    follow_details(app)
}

/// `PageDown`: a page down.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.page(s, 1));
    follow_details(app)
}

/// `PageUp`: a page up.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.page(s, -1));
    follow_details(app)
}

/// Home, `g g`: the first flow.
pub fn first(app: &mut App) -> Cmd<Msg> {
    with_table(app, FlowTable::first);
    follow_details(app)
}

/// End, `G`: the newest flow, and follow new ones.
pub fn last(app: &mut App) -> Cmd<Msg> {
    with_table(app, FlowTable::last);
    follow_details(app)
}

/// Space: mark or unmark the selected flow.
pub fn mark(app: &mut App) -> Cmd<Msg> {
    app.flows.table.toggle_mark();
    Cmd::None
}

/// `o`: sort by the next key.
pub fn sort_next(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.set_sort(s, t.sort().next()));
    follow_details(app)
}

/// `O`: reverse the sort.
pub fn sort_reverse(app: &mut App) -> Cmd<Msg> {
    with_table(app, |t, s| t.set_sort(s, t.sort().reversed()));
    follow_details(app)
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

    /// Whether the flow list holds flow `id` with an open lead, which is
    /// what its row says (`has_lead`, bn-2nmj) and what draws the `◆` mark.
    /// A flow the list does not hold has no row to say it.
    #[must_use]
    pub fn flow_has_lead(&self, id: u64) -> bool {
        self.bridge
            .with_store(|store| store.rows().iter().any(|row| row.id == id && row.has_lead))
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

// M6 (notes/m6-layout.md): ownership in each module.
pub mod websocket;
