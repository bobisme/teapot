//! The flow table (plan 10.1, 10.2): columns `#  Method  Proto  Host  Path  St  Size
//! Type  Time` over the view store, typed sort keys, a clickable header,
//! follow, selection and marks.
//!
//! - **Rows come from the view store** (`crate::bridge::store`), drawn under
//!   its lock. The table never copies a row: it keeps sequence numbers. Its
//!   own window of the store (`first..end`, the epoch) moves only in
//!   [`FlowTable::sync`], called on each Dirty, so keys and clicks act on the
//!   rows the person saw, whatever the feed appended since. A store
//!   **replaced** since the last sync (a reload: its rows have new sequence
//!   numbers) or trimmed past the window is drawn from a copy of the table
//!   synced to it, so the frame between the reload and its Dirty shows the
//!   rows, not an empty table, and is taken in before a key or click acts
//!   ([`FlowTable::sync_if_reloaded`]), so they act on those rows (bn-1mdh).
//! - **Order.** By default rows are in arrival order, newest last, and the
//!   table follows the tail: the newest row is selected as rows arrive. A
//!   sort ([`Sort`]) is by a typed key ([`SortKey`]: id, status, size, time,
//!   host) compared as numbers or text, never as cell text. Id, status, size
//!   and time are in the order of `flows list --sort` (bn-1y28,
//!   `teapot_api::commands::flows::compare_rows`): flows in flight come last
//!   in either direction, a missing value is lowest, ties go by flow id (host
//!   ties, by arrival). A sorted table keeps an index of sequence numbers: built
//!   once (O(n log n)) when the sort or the store's epoch changes, then each
//!   Dirty sorts only the new rows and merges them in (O(n) worst case, O(k)
//!   when they sort last), and trims rows the store dropped.
//! - **Selection** is by sequence number and flow id, so it survives rows
//!   being trimmed from the front and the store being replaced (it is found
//!   again by id). It is what `@sel` names (bn-1nb) and what the message
//!   pane shows (bn-2un). **Marks** are a set of flow ids (`Space`), for
//!   views that act on two flows (bn-3lf diff).
//! - **Look.** A three-cell marker column: `*` marked, `●` in scope, `‖`
//!   intercepted or, in the same cell, `◆` a flow an open lead was raised on
//!   (bn-26xc: the set of flow ids comes from the Leads view's read, never a
//!   query per row; a paused flow has no lead yet). In-scope rows (the row's `in_scope`, which the engine
//!   answers with the same test as `in:scope`) have their host in the
//!   success colour; a host the scope suggestion names (not in scope) has
//!   `◇` in place of `●` and its host in the accent colour, a hint that is
//!   not scope; intercepted rows are drawn in the warning style; a
//!   replay shows its parent in the `#` cell (`431↻12`), and a flow from
//!   another origin (`requests send`, a script) shows it (`432·script`). Statuses are coloured by class. Captured text is drawn
//!   with control and bidirectional-override characters replaced.
//! - **Drawing** is O(rows on screen): the header, then
//!   `render_backend::list::VirtualList` asks for the visible rows only.
//!
//! Owner: bn-3gx.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeSet;

use teapot_api::commands::flows::{FlowRow, Order, SortBy, compare_rows};

use crate::bridge::store::{Row, ViewStore};
use crate::render_backend::list::{ListCell, ListRow, VirtualList, draw_row};
use crate::render_backend::{
    Constraint, Mouse, MouseButton, MouseKind, Rect, Role, Span, Style, Surface, layout,
};

/// Hit target of the table's whole area (the wheel works anywhere on it).
pub const PANE: &str = "flows.pane";
/// Hit target of a row; the index is the row's position in display order.
pub const ROW: &str = "flows.row";
/// Hit target of a sortable column header; the index is the
/// [`SortKey`]'s position in [`SortKey::ALL`].
pub const HEADER: &str = "flows.header";

/// What a sorted table compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortKey {
    /// Flow id.
    Id,
    /// Response status, as a number; no status sorts first, and flows in
    /// flight last.
    Status,
    /// Response body size in bytes.
    Size,
    /// Response time in milliseconds.
    Time,
    /// Destination host, as text.
    Host,
}

impl SortKey {
    /// Every key, in the order `o` cycles through them.
    pub const ALL: [Self; 5] = [Self::Id, Self::Status, Self::Size, Self::Time, Self::Host];

    fn index(self) -> usize {
        Self::ALL.iter().position(|k| *k == self).unwrap_or(0)
    }

    /// Compares two rows in direction `dir`. Id, status, size and time are
    /// `flows list`'s own order ([`compare_rows`]: flows in flight last, a
    /// missing value lowest, ties by flow id; bn-1y28).
    fn compare(self, dir: Dir, a: &FlowRow, b: &FlowRow) -> Ordering {
        let order = match dir {
            Dir::Asc => Order::Oldest,
            Dir::Desc => Order::Newest,
        };
        let listed = |sort| compare_rows(sort, order, a, b);
        match self {
            Self::Id => listed(SortBy::Id),
            Self::Status => listed(SortBy::Status),
            Self::Size => listed(SortBy::Size),
            Self::Time => listed(SortBy::Time),
            Self::Host => {
                let asc = a.host.as_deref().cmp(&b.host.as_deref());
                match dir {
                    Dir::Asc => asc,
                    Dir::Desc => asc.reverse(),
                }
            }
        }
    }
}

/// Which way a sort runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dir {
    /// Smallest first.
    Asc,
    /// Largest first.
    Desc,
}

/// The table's order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Sort {
    /// As the flows arrived, newest last (the default; follows the tail).
    #[default]
    Arrival,
    /// By a key; ties by flow id (host: in arrival order).
    By(SortKey, Dir),
}

impl Sort {
    /// What a click on `key`'s header does: ascending, then descending, then
    /// back to arrival order.
    #[must_use]
    pub fn clicked(self, key: SortKey) -> Self {
        match self {
            Self::By(k, Dir::Asc) if k == key => Self::By(key, Dir::Desc),
            Self::By(k, Dir::Desc) if k == key => Self::Arrival,
            _ => Self::By(key, Dir::Asc),
        }
    }

    /// The next key ascending (`o`): arrival, then each of [`SortKey::ALL`],
    /// then arrival again.
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::Arrival => Self::By(SortKey::ALL[0], Dir::Asc),
            Self::By(k, _) => SortKey::ALL
                .get(k.index() + 1)
                .map_or(Self::Arrival, |k| Self::By(*k, Dir::Asc)),
        }
    }

    /// The same key the other way (`O`); arrival order stays.
    #[must_use]
    pub const fn reversed(self) -> Self {
        match self {
            Self::Arrival => Self::Arrival,
            Self::By(k, Dir::Asc) => Self::By(k, Dir::Desc),
            Self::By(k, Dir::Desc) => Self::By(k, Dir::Asc),
        }
    }

    /// Compares two rows (sequence numbers `sa`, `sb`) in this order. A
    /// total order: ties are broken by sequence number.
    fn compare(self, (sa, a): (u64, &FlowRow), (sb, b): (u64, &FlowRow)) -> Ordering {
        let by = match self {
            Self::Arrival => Ordering::Equal,
            Self::By(key, dir) => key.compare(dir, a, b),
        };
        by.then(sa.cmp(&sb))
    }
}

/// The table's columns, left to right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Marks,
    Id,
    Method,
    Proto,
    Host,
    Path,
    Status,
    Size,
    Type,
    Time,
}

impl Column {
    const fn title(self) -> &'static str {
        match self {
            Self::Marks => "",
            Self::Id => "#",
            Self::Method => "Method",
            Self::Proto => "Proto",
            Self::Host => "Host",
            Self::Path => "Path",
            Self::Status => "St",
            Self::Size => "Size",
            Self::Type => "Type",
            Self::Time => "Time",
        }
    }

    const fn sort_key(self) -> Option<SortKey> {
        match self {
            Self::Id => Some(SortKey::Id),
            Self::Host => Some(SortKey::Host),
            Self::Status => Some(SortKey::Status),
            Self::Size => Some(SortKey::Size),
            Self::Time => Some(SortKey::Time),
            Self::Marks | Self::Method | Self::Proto | Self::Path | Self::Type => None,
        }
    }

    const fn right_aligned(self) -> bool {
        matches!(self, Self::Id | Self::Status | Self::Size | Self::Time)
    }
}

/// Blank columns between two cells.
const GAP: u16 = 1;

/// Columns given up, in this order, when Host and Path would get fewer than
/// this many columns between them.
const DROP_ORDER: [Column; 4] = [Column::Type, Column::Time, Column::Size, Column::Proto];
const MIN_FLEX: u16 = 24;
// Keep Method in the 80-column split even when the list needs a scrollbar.
const MIN_METHOD_FLEX: u16 = 20;

/// Column widths for a row `width` columns wide: the columns shown, in order.
fn columns(width: u16, id_width: u16, show_protocol: bool) -> Vec<(Column, u16)> {
    let mut fixed = vec![
        (Column::Marks, 3),
        (Column::Id, id_width),
        (Column::Method, 7),
        (Column::Proto, 5),
        (Column::Status, 3),
        (Column::Size, 7),
        (Column::Type, 6),
        (Column::Time, 7),
    ];
    let flex = |fixed: &[(Column, u16)]| {
        let used: u16 = fixed.iter().map(|(_, w)| *w).sum();
        // Every column, Host and Path included, is followed by a gap but the last.
        let gaps = GAP * u16::try_from(fixed.len() + 1).unwrap_or(u16::MAX);
        width.saturating_sub(used).saturating_sub(gaps)
    };
    for drop in DROP_ORDER {
        if flex(&fixed) >= MIN_FLEX {
            break;
        }
        if drop == Column::Proto && show_protocol && flex(&fixed) >= 18 {
            break;
        }
        fixed.retain(|(c, _)| *c != drop);
    }
    if flex(&fixed) < MIN_METHOD_FLEX && !fixed.iter().any(|(c, _)| *c == Column::Proto) {
        fixed.retain(|(c, _)| *c != Column::Method);
    }
    let rest = flex(&fixed);
    let width_of = |c: Column| fixed.iter().find(|(f, _)| *f == c).map(|(_, w)| *w);
    // The protocol takes space from the path before shortening the host.
    let protocol = width_of(Column::Proto).map_or(0, |w| w + GAP);
    let host = u16::try_from((u32::from(rest) + u32::from(protocol)) * 2 / 5)
        .unwrap_or(rest)
        .min(rest);
    let path = rest - host;
    let order = [
        Column::Marks,
        Column::Id,
        Column::Method,
        Column::Proto,
        Column::Host,
        Column::Path,
        Column::Status,
        Column::Size,
        Column::Type,
        Column::Time,
    ];
    order
        .into_iter()
        .filter_map(|c| match c {
            Column::Host => Some((c, host)),
            Column::Path => Some((c, path)),
            _ => width_of(c).map(|w| (c, w)),
        })
        .collect()
}

fn id_label(row: &FlowRow) -> String {
    match (row.parent, row.origin.as_str()) {
        (Some(parent), _) => format!("{}↻{parent}", row.id),
        (None, "" | "proxy") => row.id.to_string(),
        (None, origin) => format!("{}·{}", row.id, clean(origin)),
    }
}

/// bn-drg4: the path, and for a GraphQL request its operation after it
/// (`/graphql  mutation Login`): every call of such an app has one path. The
/// cell cuts the operation first when narrow.
fn path_cell(row: &FlowRow) -> Cow<'_, str> {
    let path = clean(row.path.as_deref().unwrap_or(""));
    match row.graphql.as_deref() {
        Some(op) => Cow::Owned(format!("{path}  {}", clean(op))),
        None => path,
    }
}

/// `text` with control characters and bidirectional overrides replaced, so
/// captured text cannot move the cursor or reorder the line (plan 7.2).
fn clean(text: &str) -> Cow<'_, str> {
    let bad =
        |c: char| c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    if text.chars().any(bad) {
        Cow::Owned(
            text.chars()
                .map(|c| if bad(c) { '\u{FFFD}' } else { c })
                .collect(),
        )
    } else {
        Cow::Borrowed(text)
    }
}

fn status_role(row: &FlowRow) -> Role {
    match row.status {
        Some(200..=299) => Role::Success,
        Some(300..=399) => Role::Accent,
        Some(400..=499) => Role::Warning,
        Some(500..=599) => Role::Error,
        Some(_) => Role::Text,
        None if row.state == "error" => Role::Error,
        None => Role::Muted,
    }
}

/// The selected row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Selected {
    seq: u64,
    id: u64,
}

/// The flow table. See the module docs.
#[derive(Debug)]
pub struct FlowTable {
    list: VirtualList,
    sort: Sort,
    /// Sequence numbers in display order; empty in arrival order.
    order: Vec<u64>,
    /// The part of the store the table has taken in: `first..end`.
    first: u64,
    end: u64,
    /// The store's epoch at the last sync; `None` before the first.
    epoch: Option<u64>,
    /// The store's in-place changes at the last sync (bn-s1oc).
    changes: u64,
    selected: Option<Selected>,
    follow: bool,
    marked: BTreeSet<u64>,
    /// Lower-case hosts of the last scope suggestion (bn-11e7).
    suggested: BTreeSet<String>,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTable {
    /// An empty table in arrival order, following the tail.
    #[must_use]
    pub fn new() -> Self {
        Self {
            list: VirtualList::new().beside_divider(),
            sort: Sort::Arrival,
            order: Vec::new(),
            first: 0,
            end: 0,
            epoch: None,
            changes: 0,
            selected: None,
            follow: true,
            marked: BTreeSet::new(),
            suggested: BTreeSet::new(),
        }
    }

    // --- what other views read -------------------------------------------

    /// The selected flow's id: what `@sel` names.
    #[must_use]
    pub fn selected_id(&self) -> Option<u64> {
        self.selected.map(|s| s.id)
    }

    /// The selected flow's summary row, if the store still holds it.
    #[must_use]
    pub fn selected_row(&self, store: &ViewStore) -> Option<Row> {
        let sel = self.selected?;
        let row = store.get(sel.seq).filter(|r| r.id == sel.id).cloned();
        if row.is_some() || !self.is_stale(store) {
            return row;
        }
        // bn-1mdh: replaced since the last sync, the flow has a new sequence
        // number until the next Dirty; find it by id (rare: one frame).
        store.rows().iter().rev().find(|r| r.id == sel.id).cloned()
    }

    /// Whether `store` was replaced, or trimmed past this table's window,
    /// since the last [`Self::sync`]: the window's sequence numbers no
    /// longer name its rows.
    fn is_stale(&self, store: &ViewStore) -> bool {
        self.epoch != Some(store.epoch()) || store.first_seq() > self.end
    }

    /// Takes `store` in if it was replaced or trimmed past the window since
    /// the last [`Self::sync`] (what the screen shows then; module docs),
    /// before a key or click acts on the table. Rows only appended wait for
    /// the Dirty, so keys act on the rows the person saw.
    pub fn sync_if_reloaded(&mut self, store: &ViewStore) {
        if self.is_stale(store) {
            self.sync(store);
        }
    }

    /// A copy of this table synced to `store`, for drawing a stale table.
    fn synced_copy(&self, store: &ViewStore) -> Self {
        let mut copy = Self {
            list: VirtualList::new().beside_divider(),
            sort: self.sort,
            order: self.order.clone(),
            first: self.first,
            end: self.end,
            epoch: self.epoch,
            changes: self.changes,
            selected: self.selected,
            follow: self.follow,
            marked: self.marked.clone(),
            suggested: self.suggested.clone(),
        };
        copy.sync(store);
        copy
    }

    /// The marked flows' ids, smallest first.
    #[must_use]
    pub const fn marked(&self) -> &BTreeSet<u64> {
        &self.marked
    }

    /// Whether new rows move the selection to the newest.
    #[must_use]
    pub const fn is_following(&self) -> bool {
        self.follow
    }

    /// The current order.
    #[must_use]
    pub const fn sort(&self) -> Sort {
        self.sort
    }

    /// Rows in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        if self.sort == Sort::Arrival {
            usize::try_from(self.end - self.first).unwrap_or(usize::MAX)
        } else {
            self.order.len()
        }
    }

    /// Whether the table has no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Rows the last draw built (it builds only the rows on screen).
    #[must_use]
    pub const fn rows_built(&self) -> usize {
        self.list.built()
    }

    // --- the store -------------------------------------------------------

    /// Takes in what changed in `store` since the last sync: call it on each
    /// Dirty, under the store's lock. See the module docs.
    pub fn sync(&mut self, store: &ViewStore) {
        let replaced = self.epoch != Some(store.epoch());
        // Rows arrived and left between two looks: rebuild from what is held.
        let gap = store.first_seq() > self.end;
        // bn-s1oc: a paused flow's row changed in place; a sorted order may
        // no longer hold (arrival order is by sequence number and still does).
        let resort = store.changes() != self.changes && self.sort != Sort::Arrival;
        self.changes = store.changes();
        if replaced || gap || resort {
            self.rebuild(store);
        } else {
            let first = store.first_seq();
            if first > self.first {
                if self.sort == Sort::Arrival {
                    self.list
                        .shift_up(usize::try_from(first - self.first).unwrap_or(usize::MAX));
                } else {
                    self.order.retain(|&s| s >= first);
                }
                self.first = first;
            }
            let end = store.end_seq();
            if end > self.end {
                if self.sort != Sort::Arrival {
                    self.merge(store, self.end..end);
                }
                self.end = end;
            }
        }
        self.reselect(store);
    }

    fn compare(&self, store: &ViewStore, a: u64, b: u64) -> Ordering {
        match (store.get(a), store.get(b)) {
            (Some(ra), Some(rb)) => self.sort.compare((a, ra), (b, rb)),
            _ => a.cmp(&b),
        }
    }

    /// Takes the whole store in again (a new epoch, a gap, a new sort).
    fn rebuild(&mut self, store: &ViewStore) {
        self.first = store.first_seq();
        self.end = store.end_seq();
        self.epoch = Some(store.epoch());
        self.order.clear();
        if self.sort != Sort::Arrival {
            self.order.extend(self.first..self.end);
            let mut order = std::mem::take(&mut self.order);
            order.sort_unstable_by(|&a, &b| self.compare(store, a, b));
            self.order = order;
        }
        // Positions mean nothing any more; the selection is found again.
        self.list = VirtualList::new().beside_divider();
    }

    /// Sorts the new rows `seqs` and merges them into the order, from the
    /// back, in place.
    fn merge(&mut self, store: &ViewStore, seqs: std::ops::Range<u64>) {
        let mut new: Vec<u64> = seqs.collect();
        new.sort_unstable_by(|&a, &b| self.compare(store, a, b));
        let mut order = std::mem::take(&mut self.order);
        let old = order.len();
        order.resize(old + new.len(), 0);
        let (mut i, mut j) = (old, new.len());
        for k in (0..order.len()).rev() {
            if j == 0 {
                break;
            }
            if i > 0 && self.compare(store, order[i - 1], new[j - 1]) == Ordering::Greater {
                order[k] = order[i - 1];
                i -= 1;
            } else {
                order[k] = new[j - 1];
                j -= 1;
            }
        }
        self.order = order;
    }

    /// The sequence number shown at `pos`.
    fn seq_at(&self, pos: usize) -> Option<u64> {
        if self.sort == Sort::Arrival {
            let seq = self.first.checked_add(u64::try_from(pos).ok()?)?;
            (seq < self.end).then_some(seq)
        } else {
            self.order.get(pos).copied()
        }
    }

    /// Where `seq` is shown.
    fn pos_of(&self, store: &ViewStore, seq: u64) -> Option<usize> {
        if seq < self.first || seq >= self.end {
            return None;
        }
        if self.sort == Sort::Arrival {
            usize::try_from(seq - self.first).ok()
        } else {
            self.order
                .binary_search_by(|&s| self.compare(store, s, seq))
                .ok()
        }
    }

    fn selected_pos(&self, store: &ViewStore) -> Option<usize> {
        self.pos_of(store, self.selected?.seq)
    }

    fn select_pos(&mut self, store: &ViewStore, pos: usize) {
        self.selected = self
            .seq_at(pos)
            .and_then(|seq| store.get(seq).map(|r| Selected { seq, id: r.id }));
    }

    /// After the window moved: follow the tail, keep the selected flow, or
    /// find it again by id; failing that, select the first row.
    fn reselect(&mut self, store: &ViewStore) {
        let len = self.len();
        if len == 0 {
            self.selected = None;
            return;
        }
        if self.follow {
            self.select_pos(store, len - 1);
            return;
        }
        let Some(sel) = self.selected else {
            return;
        };
        if store.get(sel.seq).is_some_and(|r| r.id == sel.id)
            && self.pos_of(store, sel.seq).is_some()
        {
            return;
        }
        let found = (self.first..self.end).find(|&s| store.get(s).is_some_and(|r| r.id == sel.id));
        match found {
            Some(seq) => self.selected = Some(Selected { seq, id: sel.id }),
            None => self.select_pos(store, 0),
        }
    }

    // --- moving ----------------------------------------------------------

    /// Moves the selection `delta` rows (negative: up). Stops following.
    pub fn move_by(&mut self, store: &ViewStore, delta: isize) {
        let len = self.len();
        if len == 0 {
            return;
        }
        self.follow = false;
        let from = self
            .selected_pos(store)
            .unwrap_or(if delta < 0 { len } else { 0 });
        let to = from.saturating_add_signed(delta).min(len - 1);
        self.select_pos(store, to);
    }

    /// Moves a page down (`pages` > 0) or up.
    pub fn page(&mut self, store: &ViewStore, pages: isize) {
        let page = isize::try_from(self.list.page().saturating_sub(1).max(1)).unwrap_or(1);
        self.move_by(store, page.saturating_mul(pages));
    }

    /// Selects the first row. Stops following.
    pub fn first(&mut self, store: &ViewStore) {
        self.follow = false;
        self.select_pos(store, 0);
    }

    /// Selects the last row and follows new ones.
    pub fn last(&mut self, store: &ViewStore) {
        self.follow = true;
        self.reselect(store);
    }

    /// Selects the row shown at `pos` (a click). Stops following.
    pub fn select(&mut self, store: &ViewStore, pos: usize) {
        if pos < self.len() {
            self.follow = false;
            self.select_pos(store, pos);
        }
    }

    /// Selects the flow `id` when the table shows it (a click elsewhere that
    /// names a flow: the Sitemap view's Enter, bn-1ygk). Stops following.
    /// True when it was found.
    pub fn select_id(&mut self, store: &ViewStore, id: u64) -> bool {
        let found = (0..self.len()).find(|&pos| {
            self.seq_at(pos)
                .and_then(|seq| store.get(seq))
                .is_some_and(|row| row.id == id)
        });
        found.is_some_and(|pos| {
            self.select(store, pos);
            true
        })
    }

    /// Marks the selected flow, or unmarks it.
    pub fn toggle_mark(&mut self) {
        if let Some(id) = self.selected_id()
            && !self.marked.remove(&id)
        {
            self.marked.insert(id);
        }
    }

    /// Orders the table by `sort`, keeping the selected flow selected.
    pub fn set_sort(&mut self, store: &ViewStore, sort: Sort) {
        if sort == self.sort {
            return;
        }
        self.sort = sort;
        if sort != Sort::Arrival {
            self.follow = false;
        }
        self.rebuild(store);
        self.reselect(store);
    }

    /// Handles a mouse event over the table: a header click sorts, a row
    /// click selects, the wheel moves the selection. True if it was the
    /// table's.
    pub fn on_mouse(&mut self, store: &ViewStore, mouse: &Mouse) -> bool {
        if let Some(wheel) = crate::render_backend::hit::wheel_over_any(mouse, &[PANE, ROW, HEADER])
        {
            if wheel.rows() != 0 {
                self.move_by(store, wheel.rows());
            }
            return true;
        }
        if mouse.kind != MouseKind::Down(MouseButton::Left) {
            return false;
        }
        match mouse.hit {
            Some(hit) if hit.target == HEADER => {
                if let Some(key) = SortKey::ALL.get(hit.index) {
                    self.set_sort(store, self.sort.clicked(*key));
                }
                true
            }
            Some(hit) if hit.target == ROW => {
                self.select(store, hit.index);
                true
            }
            _ => false,
        }
    }

    // --- drawing ---------------------------------------------------------

    /// Draws the header and the visible rows in `area`.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect, store: &ViewStore) {
        // bn-1mdh: a reload landed after the last Dirty: draw what the next
        // sync will show (module docs).
        if self.is_stale(store) {
            self.synced_copy(store).draw_synced(surface, area, store);
        } else {
            self.draw_synced(surface, area, store);
        }
    }

    fn draw_synced(&self, surface: &mut Surface<'_, '_>, area: Rect, store: &ViewStore) {
        let [head, body] = layout::rows(area, &[Constraint::Fixed(1), Constraint::Fill])[..] else {
            return;
        };
        let len = self.len();
        let selected = self.selected_pos(store);
        let width = VirtualList::content_width(body, len);
        let rows = self
            .list
            .visible_rows(body, len, selected)
            .filter_map(|pos| self.seq_at(pos).and_then(|seq| store.get(seq)));
        let show_protocol = rows
            .clone()
            .any(|row| row.proto.is_some_and(|proto| proto.as_str() != "h1"));
        let id_width = rows
            .map(|row| Span::raw(id_label(row)).width())
            .max()
            .unwrap_or(2)
            .clamp(2, usize::from((width / 6).clamp(2, 12)));
        let cols = columns(width, u16::try_from(id_width).unwrap_or(12), show_protocol);
        self.draw_header(surface, head, &cols);
        self.list.draw(
            surface,
            body,
            len,
            selected,
            (PANE, ROW),
            |pos, is_selected| {
                self.seq_at(pos)
                    .and_then(|seq| store.get(seq))
                    .map_or_else(ListRow::default, |row| self.row(row, &cols, is_selected))
            },
        );
    }

    fn draw_header(&self, surface: &mut Surface<'_, '_>, area: Rect, cols: &[(Column, u16)]) {
        let header = Role::Header.style();
        let mut x = area.x;
        let mut cells = Vec::with_capacity(cols.len());
        for &(col, width) in cols {
            let mut title = col.title().to_owned();
            if let (Some(key), Sort::By(k, dir)) = (col.sort_key(), self.sort)
                && key == k
            {
                title.push(if dir == Dir::Asc { '▲' } else { '▼' });
            }
            let mut cell = ListCell::new(title, width, header);
            if col.right_aligned() {
                cell = cell.right();
            }
            cells.push(cell);
            if let Some(key) = col.sort_key() {
                surface.record_hit(Rect::new(x, area.y, width, 1), HEADER, key.index());
            }
            x = x.saturating_add(width).saturating_add(GAP);
        }
        draw_row(
            surface,
            area,
            &ListRow {
                cells,
                gap: GAP,
                style: Style::new(),
            },
        );
    }

    /// Takes the hosts of the last scope suggestion (bn-11e7).
    pub fn set_suggested(&mut self, hosts: BTreeSet<String>) {
        self.suggested = hosts;
    }

    fn row<'a>(&self, row: &'a FlowRow, cols: &[(Column, u16)], selected: bool) -> ListRow<'a> {
        let intercepted = row.state == "intercepted";
        let scoped = row.in_scope == Some(true);
        // bn-11e7: a hint, never scope: its own mark and colour.
        let suggested = !scoped
            && row
                .host
                .as_deref()
                .is_some_and(|h| self.suggested.contains(&h.to_ascii_lowercase()));
        let mut style = if intercepted {
            Role::Warning.style()
        } else {
            Style::new()
        };
        if selected {
            style = style.patch(Role::Selected.style());
        }
        let text = |s: &'a Option<String>| clean(s.as_deref().unwrap_or(""));
        let proto = row.proto.map_or("", |proto| proto.as_str());
        let cells = cols
            .iter()
            .map(|&(col, width)| {
                let (content, role): (Cow<'a, str>, Role) = match col {
                    Column::Marks => {
                        let marks: String = [
                            if self.marked.contains(&row.id) {
                                '*'
                            } else {
                                ' '
                            },
                            if scoped {
                                '●'
                            } else if suggested {
                                '◇'
                            } else {
                                ' '
                            },
                            // bn-2nmj: the pause mark takes precedence over an open lead.
                            match (intercepted, row.has_lead) {
                                (true, _) => '‖',
                                (false, true) => '◆',
                                (false, false) => ' ',
                            },
                        ]
                        .iter()
                        .collect();
                        (Cow::Owned(marks), Role::Accent)
                    }
                    Column::Id => (
                        Cow::Owned(id_label(row)),
                        if row.parent.is_some() || !matches!(row.origin.as_str(), "" | "proxy") {
                            Role::Accent
                        } else {
                            Role::Muted
                        },
                    ),
                    Column::Method => (text(&row.method), Role::Text),
                    Column::Proto => (Cow::Borrowed(proto), Role::Muted),
                    Column::Host => (
                        text(&row.host),
                        if scoped {
                            Role::Success
                        } else if suggested {
                            Role::Accent
                        } else {
                            Role::Text
                        },
                    ),
                    Column::Path => (path_cell(row), Role::Text),
                    Column::Status => (
                        Cow::Owned(row.status.map_or_else(
                            || {
                                if row.state == "error" {
                                    "err".to_owned()
                                } else {
                                    String::new()
                                }
                            },
                            |s| s.to_string(),
                        )),
                        status_role(row),
                    ),
                    Column::Size => (text(&row.size), Role::Muted),
                    Column::Type => (text(&row.kind), Role::Muted),
                    Column::Time => (text(&row.time), Role::Muted),
                };
                let cell = ListCell::new(content, width, role.style());
                if col.right_aligned() {
                    cell.right()
                } else {
                    cell
                }
            })
            .collect();
        ListRow {
            cells,
            gap: GAP,
            style,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn row(id: u64, status: Option<u16>) -> Row {
        Arc::new(
            teapot_api::registry::from_wire(serde_json::json!({
                "id": id, "state": "complete", "started_at": "", "websocket": false,
                "status": status, "host": format!("h{}.example", id % 3),
            }))
            .expect("a flow row"),
        )
    }

    fn shown(table: &FlowTable, store: &ViewStore) -> Vec<u64> {
        (0..table.len())
            .filter_map(|p| table.seq_at(p).and_then(|s| store.get(s)).map(|r| r.id))
            .collect()
    }

    #[test]
    fn status_sorts_as_a_number_with_ties_by_flow_id_as_in_flows_list() {
        let mut store = ViewStore::new(16);
        store.append(
            [(1, 200), (2, 99), (3, 1000), (4, 200), (5, 404)]
                .map(|(id, s)| row(id, Some(s)))
                .to_vec(),
        );
        let mut t = FlowTable::new();
        t.sync(&store);
        t.set_sort(&store, Sort::By(SortKey::Status, Dir::Asc));
        assert_eq!(shown(&t, &store), [2, 1, 4, 5, 3]);
        t.set_sort(&store, Sort::By(SortKey::Status, Dir::Desc));
        // `flows list --order newest`: the reverse, ties by id, highest first.
        assert_eq!(shown(&t, &store), [3, 5, 4, 1, 2]);
    }

    /// bn-1y28: flows in flight come last in either direction (by id), and a
    /// missing status is the lowest, as in `flows list`.
    #[test]
    fn flows_in_flight_sort_last_in_either_direction() {
        let flight = |id, state: &str| -> Row {
            Arc::new(
                teapot_api::registry::from_wire(serde_json::json!({
                    "id": id, "state": state, "started_at": "", "websocket": false,
                    "status": serde_json::Value::Null,
                }))
                .expect("a flow row"),
            )
        };
        let mut store = ViewStore::new(16);
        store.append(vec![
            flight(1, "live"),
            row(2, Some(500)),
            row(3, None),
            flight(4, "intercepted"),
            row(5, Some(200)),
        ]);
        let mut t = FlowTable::new();
        t.sync(&store);
        t.set_sort(&store, Sort::By(SortKey::Status, Dir::Asc));
        assert_eq!(shown(&t, &store), [3, 5, 2, 1, 4]);
        t.set_sort(&store, Sort::By(SortKey::Status, Dir::Desc));
        assert_eq!(shown(&t, &store), [2, 5, 3, 4, 1]);
    }

    #[test]
    fn new_rows_merge_into_a_sorted_table_and_trimmed_rows_leave_it() {
        let mut store = ViewStore::new(4);
        let mut t = FlowTable::new();
        store.append(vec![row(1, Some(500)), row(2, Some(200))]);
        t.sync(&store);
        t.set_sort(&store, Sort::By(SortKey::Status, Dir::Asc));
        store.append(vec![row(3, Some(300)), row(4, Some(100)), row(5, None)]);
        t.sync(&store);
        assert_eq!(shown(&t, &store), [5, 4, 2, 3, 1]);
        // Past the high-water mark the store drops its oldest rows (1, 2).
        store.append(vec![row(6, Some(250))]);
        t.sync(&store);
        assert_eq!(store.rows().len(), 4);
        assert_eq!(shown(&t, &store), [5, 4, 6, 3]);
        // A full rebuild gives the same order as the incremental one.
        let mut fresh = FlowTable::new();
        fresh.sync(&store);
        fresh.set_sort(&store, Sort::By(SortKey::Status, Dir::Asc));
        assert_eq!(shown(&fresh, &store), shown(&t, &store));
    }

    #[test]
    fn follow_selects_the_newest_and_a_move_stops_it() {
        let mut store = ViewStore::new(100);
        let mut t = FlowTable::new();
        store.append((1..=5).map(|i| row(i, Some(200))).collect());
        t.sync(&store);
        assert_eq!(t.selected_id(), Some(5));
        t.move_by(&store, -2);
        assert_eq!(t.selected_id(), Some(3));
        assert!(!t.is_following());
        store.append(vec![row(6, Some(200))]);
        t.sync(&store);
        assert_eq!(t.selected_id(), Some(3), "a fixed selection stays");
        t.last(&store);
        assert_eq!(t.selected_id(), Some(6));
        store.append(vec![row(7, Some(200))]);
        t.sync(&store);
        assert_eq!(t.selected_id(), Some(7));
    }

    #[test]
    fn the_selection_survives_trimming_and_a_replaced_store() {
        let mut store = ViewStore::new(4);
        let mut t = FlowTable::new();
        store.append((1..=5).map(|i| row(i, Some(200))).collect());
        t.sync(&store);
        t.move_by(&store, -1);
        assert_eq!(t.selected_id(), Some(4));
        store.append(vec![row(6, Some(200))]); // drops 1 and 2
        t.sync(&store);
        assert_eq!(t.selected_id(), Some(4));
        assert_eq!(t.selected_row(&store).map(|r| r.id), Some(4));
        store.replace(vec![
            row(3, Some(200)),
            row(4, Some(200)),
            row(9, Some(200)),
        ]);
        t.sync(&store);
        assert_eq!(t.selected_id(), Some(4), "found again by id");
        store.replace(vec![row(10, Some(200))]);
        t.sync(&store);
        assert_eq!(t.selected_id(), Some(10), "gone: the first row");
    }

    #[test]
    fn header_clicks_cycle_ascending_descending_arrival() {
        let s = Sort::Arrival.clicked(SortKey::Status);
        assert_eq!(s, Sort::By(SortKey::Status, Dir::Asc));
        assert_eq!(
            s.clicked(SortKey::Status),
            Sort::By(SortKey::Status, Dir::Desc)
        );
        assert_eq!(
            s.clicked(SortKey::Status).clicked(SortKey::Status),
            Sort::Arrival
        );
        assert_eq!(s.clicked(SortKey::Host), Sort::By(SortKey::Host, Dir::Asc));
        let mut cycle = vec![Sort::Arrival];
        while cycle.len() < 7 {
            cycle.push(cycle.last().copied().unwrap_or_default().next());
        }
        assert_eq!(cycle.last(), Some(&Sort::Arrival));
    }

    #[test]
    fn columns_fit_the_width_and_drop_the_least_useful_first() {
        for width in [20u16, 40, 46, 60, 80, 100, 160, 320] {
            let cols = columns(width, 10, false);
            let used: u16 = cols.iter().map(|(_, w)| *w).sum::<u16>()
                + GAP * u16::try_from(cols.len() - 1).unwrap_or(0);
            assert!(used <= width, "{width}: {used}");
            assert!(cols.iter().any(|(c, _)| *c == Column::Path));
        }
        assert_eq!(columns(160, 10, false).len(), 10);
        assert!(
            columns(46, 7, false)
                .iter()
                .any(|(c, _)| *c == Column::Method)
        );
        assert!(
            !columns(60, 10, false)
                .iter()
                .any(|(c, _)| *c == Column::Type)
        );
    }

    #[test]
    fn captured_text_is_cleaned() {
        assert_eq!(clean("/a\x1b[2Jb\u{202E}c"), "/a\u{FFFD}[2Jb\u{FFFD}c");
        assert!(matches!(clean("/plain"), Cow::Borrowed(_)));
    }
}
