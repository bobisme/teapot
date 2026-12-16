//! The Sitemap view.
//!
//! Plan 10.1: the tree of hosts, template paths and methods with counts,
//! statuses and blocked/refused marks (`render_backend::tree`); the right
//! pane lists the selected endpoint's flows (the flow table); Enter on a
//! flow opens it in Flows; a key filters Flows by the endpoint; in-scope only
//! by default, with a toggle. Data from `sitemap.show` through the command
//! client, refreshed on Dirty.
//!
//! # Keys (context `sitemap`)
//!
//! | Key | Does |
//! |---|---|
//! | `3` (in Flows and Scripts) / `1` / `2` | show the Sitemap view / Flows / Scripts |
//! | `j` `k`, arrows, PageUp/PageDown | move in the pane that has the keys |
//! | `l` Right / `h` Left | open the selected branch / close it (or go to its parent) |
//! | Enter | open or close the branch; on an endpoint, give the keys to its flows; in the flows pane, open the flow in Flows |
//! | Tab | move the keys between the tree and the flows pane |
//! | `f` | show Flows filtered to the endpoint: `shape:<key>` |
//! | `o` | show or hide the hosts judged out of scope |
//! | `p` | show or hide the scan and fuzz probe endpoints that found nothing |
//! | `r` | read the site map again |
//!
//! Mouse: a click selects a row, a click on `▸`/`▾` opens or closes it, the
//! wheel moves the selection; in the flows pane the flow table's own clicks.
//!
//! # Loading only what is shown
//!
//! A project can have 100,000 endpoints, so the view never loads the whole
//! map. The first read is `sitemap show --depth 1` (the hosts and their
//! first segment, [`ROOT_LIMIT`] endpoints at most). Opening a host or a
//! directory asks for that branch only (`<host> --path <dir> --depth <its
//! segments + 1>`, [`EXPAND_LIMIT`] endpoints at most), so every branch
//! arrives one level at a time. A `... and K more` row (a folded directory)
//! opens by asking for that directory with `--all` under the same limit; a
//! branch cut by the limit ends with a row that says how many were left out.
//! The view holds at most [`MAX_HELD`] rows and [`MAX_OPEN`] open branches;
//! past that it says so instead of asking.
//!
//! **Refresh.** A Dirty (flows arrived) marks the map stale; while the view
//! has the focus, a stale map is read again at most every
//! [`REFRESH_EVERY`] of the TUI's tick: the first level, then each open
//! branch, in one worker, and nothing else. The selection and the scroll
//! position are kept by the row's identity (host, path, method, shape key),
//! not by its index.
//!
//! **The flows pane** is the Flows view's flow table over a store of its own,
//! filled with `flows list shape:<key>` for the selected endpoint, page by
//! page (the filter bar's paging, at most [`NODE_FLOWS`] flows). Moving the
//! selection does not ask at once: the pane asks once the selection has
//! stayed on the same endpoint for [`SETTLE_TICKS`] ticks, so holding an
//! arrow key sends no query per row.
//!
//! # Scope and freshness
//!
//! By default the engine hides hosts judged out of scope (`sitemap show`
//! without flags; a host never judged is shown); `o` asks with
//! `--include-out-of-scope`. The view's first line says how many hosts and
//! endpoints are shown, how many out-of-scope hosts are hidden, and whether
//! the map is behind the captured flows (the result's backlog and follower
//! state), in words.
//!
//! **Probes.** The engine also leaves out, by default, the endpoints that
//! only scan and fuzz requests reached and that got no answer below 400
//! (injected paths that found nothing); the first line says how many and
//! that `p` shows them (`--include-probes`).
//!
//! Everything from the map is target text (hosts, path segments, operation
//! names): drawn through the tree adapter's fitter, escaped and cut to the
//! pane with `…`.
//!
//! Owner: bn-1ygk (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use teapot_api::commands::flows::{FlowRow, FlowsListArgs};
use teapot_api::commands::sitemap::{
    DIR, FOLD, HOST, NODE, SitemapRow, SitemapShowArgs, SitemapShown,
};
use teapot_api::registry::Envelope;

use crate::app::actions::ActionId;
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::bridge::store::ViewStore;
use crate::render_backend::cols::display_cols;
use crate::render_backend::surface::needs_escape;
use crate::render_backend::text_area::graphemes;
use crate::render_backend::tree::{Expander, Tree, TreeColumn, TreeEvent, TreeRow};
use crate::render_backend::{Cmd, Direction, Line, Mouse, Rect, Role, Span, Split, Surface, Wrap};
use crate::shell::toasts::Level;
use crate::views::View;
use crate::views::flows::table::FlowTable;

/// The action that takes in what a site map read brought.
pub const REFRESHED: ActionId = "sitemap.refreshed";
/// The action that takes in the flows of the selected endpoint.
pub const FLOWS_READ: ActionId = "sitemap.flows-read";
/// The action that shows the view.
pub const SHOW: ActionId = "sitemap.show";

/// Hit target of the tree's whole area.
pub const PANE: &str = "sitemap.pane";
/// Hit target of a tree row; the index is the row.
pub const ROW: &str = "sitemap.row";
/// Hit target of a row's `▸`/`▾`; the index is the row.
pub const EXPANDER: &str = "sitemap.expander";

/// The registry command the view reads.
const COMMAND: &str = "sitemap.show";

/// Most rows the view holds, all branches together.
pub const MAX_HELD: usize = 2_000;
/// Most open branches (each is one query on a refresh).
pub const MAX_OPEN: usize = 32;
/// `--limit` of the first read.
pub const ROOT_LIMIT: u32 = 200;
/// `--limit` of a branch.
pub const EXPAND_LIMIT: u32 = 200;
/// Most flows the flows pane lists for one endpoint.
pub const NODE_FLOWS: usize = 2_000;
/// Ticks the selection stays on one endpoint before its flows are asked.
pub const SETTLE_TICKS: u32 = 3;
/// Least time between two refreshes of a stale map, on the TUI's tick.
pub const REFRESH_EVERY: Duration = Duration::from_secs(2);

/// Characters of a label kept (the pane is never wider).
const LABEL_CHARS: usize = 512;

/// What a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// A host (`scheme://host[:port]`).
    Host,
    /// A directory with endpoints below it and none of its own.
    Dir,
    /// An endpoint: a method on a path template (and a GraphQL operation).
    Node,
    /// `... and K more`: the literal children a directory folded away.
    Fold,
    /// What the view did not load (a limit, its own bound).
    More,
}

/// A row's identity, kept across refreshes (the selection and the scroll
/// position follow it).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeIdent {
    /// What the row is.
    pub kind: Kind,
    /// The host label (`https://shop.test`).
    pub host: String,
    /// The row's whole path (`/` for a host).
    pub path: String,
    /// An endpoint's method.
    pub method: Option<String>,
    /// An endpoint's shape key (`s1-...`).
    pub shape_key: Option<String>,
}

/// A branch of the tree: a host (`/`) or a path under it. Children belong to
/// the path, whatever its methods.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct BranchKey {
    host: String,
    path: String,
}

/// One row the view holds.
#[derive(Debug, Clone)]
struct Item {
    ident: NodeIdent,
    depth: u16,
    label: String,
    count: Option<u64>,
    refused: u64,
    blocked: u64,
    statuses: String,
    worst: Option<u16>,
    scope: Option<String>,
    nodes: Option<u64>,
    expandable: bool,
    expanded: bool,
    loading: bool,
}

/// The first `n` characters of `text`.
fn cut(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

impl Item {
    fn of(row: &SitemapRow, depth: u16) -> Self {
        let kind = match row.kind.as_str() {
            HOST => Kind::Host,
            DIR => Kind::Dir,
            NODE => Kind::Node,
            FOLD => Kind::Fold,
            _ => Kind::More,
        };
        let label = match kind {
            Kind::Fold => format!(
                "… and {} more (Enter shows them)",
                grouped(row.hidden.unwrap_or(0))
            ),
            _ => cut(row.tree.trim_start_matches(' '), LABEL_CHARS),
        };
        let codes: Vec<u16> = row
            .statuses
            .iter()
            .flat_map(|s| s.keys())
            .filter_map(|c| c.parse().ok())
            .collect();
        let mut statuses = String::new();
        for code in codes.iter().take(6) {
            if !statuses.is_empty() {
                statuses.push(' ');
            }
            let _ = write!(statuses, "{code}");
        }
        let expandable = match kind {
            Kind::Host => row.nodes.unwrap_or(0) > 0,
            Kind::Dir | Kind::Fold => true,
            Kind::Node => row.below.unwrap_or(0) > 0,
            Kind::More => false,
        };
        Self {
            ident: NodeIdent {
                kind,
                host: row.host.clone(),
                path: row.path.clone(),
                method: row.method.clone(),
                shape_key: row.shape_key.clone(),
            },
            depth,
            label,
            count: row.count,
            refused: row.refused.unwrap_or(0),
            blocked: row.blocked.unwrap_or(0),
            statuses,
            worst: codes.iter().copied().max(),
            scope: row.scope.clone(),
            nodes: row.nodes,
            expandable,
            expanded: false,
            loading: false,
        }
    }

    fn more(host: &str, path: &str, depth: u16, label: String) -> Self {
        Self {
            ident: NodeIdent {
                kind: Kind::More,
                host: host.to_owned(),
                path: path.to_owned(),
                method: None,
                shape_key: None,
            },
            depth,
            label,
            count: None,
            refused: 0,
            blocked: 0,
            statuses: String::new(),
            worst: None,
            scope: None,
            nodes: None,
            expandable: false,
            expanded: false,
            loading: false,
        }
    }

    /// The branch this row opens: its own path (a host: `/`); a fold row,
    /// its directory's.
    fn branch(&self) -> Option<BranchKey> {
        let path = match self.ident.kind {
            Kind::Host => "/".to_owned(),
            Kind::Dir | Kind::Node | Kind::Fold => self.ident.path.clone(),
            Kind::More => return None,
        };
        Some(BranchKey {
            host: self.ident.host.clone(),
            path,
        })
    }

    /// Whether this row is the one that holds `key`'s children.
    fn owns(&self, key: &BranchKey) -> bool {
        matches!(self.ident.kind, Kind::Host | Kind::Dir | Kind::Node)
            && self.expandable
            && self.branch().as_ref() == Some(key)
    }

    const fn expander(&self) -> Expander {
        if self.loading {
            Expander::Loading
        } else if self.expanded {
            Expander::Open
        } else if self.expandable {
            Expander::Closed
        } else {
            Expander::Leaf
        }
    }
}

/// Of several endpoints on one path (a method each), only the last holds the
/// path's children (the engine lists the methods, then what is below).
fn one_owner_per_path(items: &mut [Item]) {
    for i in 1..items.len() {
        let (before, after) = items.split_at_mut(i);
        let (a, b) = (&mut before[i - 1], &after[0]);
        if a.ident.kind == Kind::Node
            && b.ident.kind == Kind::Node
            && a.ident.host == b.ident.host
            && a.ident.path == b.ident.path
        {
            a.expandable = false;
        }
    }
}

/// Whether `path` is strictly below the directory `dir`, whole segments
/// compared.
fn below(path: &str, dir: &str) -> bool {
    if dir == "/" {
        return path != "/";
    }
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn segments(path: &str) -> u32 {
    u32::try_from(path.split('/').filter(|s| !s.is_empty()).count()).unwrap_or(u32::MAX)
}

/// The host name `sitemap show` takes, from a host label
/// (`https://[::1]:8443` is `::1`).
fn bare_host(label: &str) -> String {
    let rest = label.split_once("://").map_or(label, |(_, r)| r);
    if let Some(inner) = rest.strip_prefix('[') {
        return inner.split_once(']').map_or(inner, |(h, _)| h).to_owned();
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            host.to_owned()
        }
        _ => rest.to_owned(),
    }
}

/// `1234567` as `1,234,567`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", grouped(n), if n == 1 { one } else { many })
}

/// Target text for a line: escaped (the set the flow body escapes), at most
/// `width` columns, cut with `…`.
fn clip(text: &str, width: usize) -> String {
    let mut pieces: Vec<(String, usize)> = Vec::new();
    let mut used = 0;
    // By grapheme cluster, so the cut never splits an emoji or a letter from
    // its marks; each character of it is escaped (a tab is a blank).
    for g in graphemes(text) {
        let piece: String = g
            .chars()
            .map(|c| match c {
                '\t' => " ".to_owned(),
                c if needs_escape(c) => format!("\\u{{{:x}}}", u32::from(c)),
                c => c.to_string(),
            })
            .collect();
        let w = display_cols(&piece);
        used += w;
        pieces.push((piece, w));
        if used > width {
            break;
        }
    }
    if used <= width {
        return pieces.into_iter().map(|(p, _)| p).collect();
    }
    // Too long: as much as fits before the `…`.
    let mut out = String::new();
    let mut room = width.saturating_sub(1);
    for (piece, w) in pieces {
        if w > room {
            break;
        }
        room -= w;
        out.push_str(&piece);
    }
    out.push('…');
    out
}

/// What the first read said about the map as a whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Summary {
    hosts: u64,
    nodes: u64,
    hidden_hosts: u64,
    hidden_nodes: u64,
    hidden_probes: u64,
    backlog: u64,
    follower: Option<String>,
}

/// What a worker read.
#[derive(Debug, Default)]
struct TreeArrival {
    /// The first level, for a refresh; `None` for one branch.
    root: Option<Result<SitemapShown, String>>,
    branches: Vec<(BranchKey, Result<SitemapShown, String>)>,
}

#[derive(Debug)]
struct FlowsArrival {
    shape: String,
    rows: Result<(Vec<FlowRow>, bool), String>,
}

#[derive(Debug, Default)]
struct Inbox {
    tree: Option<TreeArrival>,
    flows: Option<FlowsArrival>,
}

/// Which pane has the keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pane {
    /// The tree.
    #[default]
    Tree,
    /// The selected endpoint's flows.
    Flows,
}

/// The Sitemap view. See the module docs.
#[derive(Debug)]
pub struct SitemapView {
    items: Vec<Item>,
    tree: Tree,
    summary: Option<Summary>,
    problem: Option<String>,
    read: bool,
    include_out: bool,
    /// Ask with `--include-probes` (`p`).
    include_probes: bool,
    /// Branches opened by the person, and whether they show every child.
    open: BTreeMap<BranchKey, bool>,
    /// Hosts the person closed (the first read opens hosts).
    closed_hosts: BTreeSet<String>,
    load: Loading,
    queue: VecDeque<BranchKey>,
    inbox: Arc<Mutex<Inbox>>,
    focus: Pane,
    split: Split,
    pane: FlowsPane,
    /// A flow Enter asked Flows to show, once its filter lands.
    pending_open: Option<(u64, String)>,
    /// `sitemap show` calls sent (for tests).
    asked: u64,
}

/// Where the reading of the map is.
#[derive(Debug, Default)]
struct Loading {
    /// A worker reads now.
    running: bool,
    /// Flows arrived since the last read.
    stale: bool,
    /// Time since the last refresh started, on the TUI's tick.
    since: Duration,
    /// The least time between refreshes (`None`: [`REFRESH_EVERY`]).
    every: Option<Duration>,
}

/// The flows pane: the flow table over a store of its own.
#[derive(Debug)]
struct FlowsPane {
    store: ViewStore,
    table: FlowTable,
    /// The endpoint whose flows the pane holds, with its title.
    shown: Option<(String, String)>,
    /// More flows match than the pane holds.
    more: bool,
    problem: Option<String>,
    loading: bool,
    /// The endpoint the selection rests on, waiting to settle.
    wanted: Option<String>,
    /// Ticks the selection has rested on `wanted`.
    quiet: u32,
}

impl Default for SitemapView {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            tree: Tree::new(PANE, ROW, EXPANDER),
            summary: None,
            problem: None,
            read: false,
            include_out: false,
            include_probes: false,
            open: BTreeMap::new(),
            closed_hosts: BTreeSet::new(),
            load: Loading::default(),
            queue: VecDeque::new(),
            inbox: Arc::default(),
            focus: Pane::Tree,
            // The tree gets more: at 80 columns a host label still fits
            // beside the count and mark columns.
            split: Split::new(Direction::Horizontal, 60),
            pane: FlowsPane {
                store: ViewStore::new(NODE_FLOWS),
                table: FlowTable::new(),
                shown: None,
                more: false,
                problem: None,
                loading: false,
                wanted: None,
                quiet: 0,
            },
            pending_open: None,
            asked: 0,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SitemapView {
    // --- what tests and other bones read ---------------------------------

    /// Rows the view holds (every loaded branch; never more than
    /// [`MAX_HELD`] plus one row that says what was left out).
    #[must_use]
    pub const fn held(&self) -> usize {
        self.items.len()
    }

    /// The rows' identities, in tree order.
    #[must_use]
    pub fn idents(&self) -> Vec<NodeIdent> {
        self.items.iter().map(|i| i.ident.clone()).collect()
    }

    /// The rows' labels with their depth, in tree order.
    #[must_use]
    pub fn labels(&self) -> Vec<(u16, String)> {
        self.items
            .iter()
            .map(|i| (i.depth, i.label.clone()))
            .collect()
    }

    /// The selected row's identity.
    #[must_use]
    pub fn selected(&self) -> Option<NodeIdent> {
        self.selected_item().map(|i| i.ident.clone())
    }

    /// The first row on screen at the last draw.
    #[must_use]
    pub fn top(&self) -> Option<NodeIdent> {
        self.items.get(self.tree.offset()).map(|i| i.ident.clone())
    }

    /// The shape key whose flows the pane holds.
    #[must_use]
    pub fn shown_shape(&self) -> Option<&str> {
        self.pane.shown.as_ref().map(|(s, _)| s.as_str())
    }

    /// The flows the pane holds, oldest first.
    #[must_use]
    pub fn pane_flows(&self) -> Vec<u64> {
        self.pane.store.rows().iter().map(|r| r.id).collect()
    }

    /// Which pane has the keys.
    #[must_use]
    pub const fn focus(&self) -> Pane {
        self.focus
    }

    /// `sitemap show` calls sent so far.
    #[must_use]
    pub const fn asked(&self) -> u64 {
        self.asked
    }

    /// Rows the last draw of the tree built.
    #[must_use]
    pub const fn built(&self) -> usize {
        self.tree.built()
    }

    /// Sets the least time between refreshes (default [`REFRESH_EVERY`]);
    /// for tests.
    pub const fn set_refresh_every(&mut self, every: Duration) {
        self.load.every = Some(every);
    }

    // --- rows --------------------------------------------------------------

    fn selected_item(&self) -> Option<&Item> {
        self.items
            .get(self.tree.selected().min(self.items.len().saturating_sub(1)))
    }

    fn owner(&self, key: &BranchKey) -> Option<usize> {
        self.items.iter().position(|i| i.owns(key))
    }

    /// The end of row `i`'s children (the first row after them).
    fn children_end(&self, i: usize) -> usize {
        let depth = self.items[i].depth;
        let mut j = i + 1;
        while j < self.items.len() && self.items[j].depth > depth {
            j += 1;
        }
        j
    }

    /// Puts `new` in place of row `i`'s children, keeping the selected row
    /// and the top row where they were (a selected child goes to `i`).
    fn replace_children(&mut self, i: usize, new: Vec<Item>) {
        let end = self.children_end(i);
        let removed = end - (i + 1);
        let added = new.len();
        let fix = |at: usize| {
            if at <= i {
                at
            } else if at < end {
                i
            } else {
                at - removed + added
            }
        };
        let selected = fix(self.tree.selected());
        let top = fix(self.tree.offset());
        self.items.splice(i + 1..end, new);
        self.tree.select(selected);
        self.tree.set_offset(top);
    }

    /// Row `i`'s children from `shown`, the answer for its branch.
    fn children_of(&self, i: usize, key: &BranchKey, shown: &SitemapShown) -> Vec<Item> {
        let depth = self.items[i].depth.saturating_add(1);
        let mut children: Vec<Item> = shown
            .rows
            .iter()
            .filter(|r| {
                r.host == key.host
                    && r.kind != HOST
                    && if r.kind == FOLD {
                        r.path == key.path
                    } else {
                        below(&r.path, &key.path) || (key.path == "/" && r.path == "/")
                    }
            })
            .map(|r| Item::of(r, depth))
            .collect();
        one_owner_per_path(&mut children);
        // The bound: what the view holds now, less this branch's rows.
        let end = self.children_end(i);
        let others = self.items.len() - (end - (i + 1));
        let room = MAX_HELD.saturating_sub(others).saturating_sub(1);
        let dropped = children.len().saturating_sub(room) as u64;
        children.truncate(room);
        if dropped > 0 {
            children.push(Item::more(
                &key.host,
                &key.path,
                depth,
                format!(
                    "… {} more not loaded (the view holds at most {} rows; close a branch)",
                    grouped(dropped + shown.more),
                    grouped(MAX_HELD as u64)
                ),
            ));
        } else if shown.more > 0 {
            children.push(Item::more(
                &key.host,
                &key.path,
                depth,
                format!(
                    "… {} more not listed (at most {} here; f lists flows in Flows)",
                    grouped(shown.more),
                    grouped(u64::from(EXPAND_LIMIT))
                ),
            ));
        }
        children
    }

    /// Takes in the answer for one branch.
    fn apply_branch(&mut self, key: &BranchKey, shown: &SitemapShown) {
        let Some(i) = self.owner(key) else {
            return;
        };
        for item in &mut self.items {
            item.loading &= item.branch().as_ref() != Some(key);
        }
        if !self.open.contains_key(key) {
            return;
        }
        let children = self.children_of(i, key, shown);
        self.replace_children(i, children);
        self.items[i].expanded = true;
    }

    fn branch_failed(&mut self, key: &BranchKey) {
        for item in &mut self.items {
            item.loading &= item.branch().as_ref() != Some(key);
        }
        if let Some(i) = self.owner(key)
            && !self.items[i].expanded
        {
            self.open.remove(key);
        }
    }

    /// Builds the rows again from a refresh, keeping the selection and the
    /// top row by identity.
    fn rebuild(
        &mut self,
        root: &SitemapShown,
        branches: &[(BranchKey, Result<SitemapShown, String>)],
    ) {
        let keep = self.selected();
        let at = self.tree.selected();
        let top = self.top();
        let offset = self.tree.offset();
        self.summary = Some(Summary {
            hosts: root.hosts,
            nodes: root.nodes,
            hidden_hosts: root.hidden_hosts,
            hidden_nodes: root.hidden_nodes,
            hidden_probes: root.hidden_probes,
            backlog: root.backlog,
            follower: root.follower.clone(),
        });
        self.items = from_root(root, &self.closed_hosts);
        self.tree.select(0);
        self.tree.set_offset(0);
        let answers: BTreeMap<&BranchKey, &Result<SitemapShown, String>> =
            branches.iter().map(|(k, r)| (k, r)).collect();
        let mut i = 0;
        while i < self.items.len() {
            if let Some(key) = self.items[i].branch()
                && self.items[i].owns(&key)
                && self.open.contains_key(&key)
            {
                // A branch that failed or was not asked shows closed.
                if let Some(Ok(shown)) = answers.get(&key) {
                    let children = self.children_of(i, &key, shown);
                    self.replace_children(i, children);
                    self.items[i].expanded = true;
                }
            }
            i += 1;
        }
        self.prune_open();
        let find = |ident: &Option<NodeIdent>| {
            ident
                .as_ref()
                .and_then(|id| self.items.iter().position(|i| &i.ident == id))
        };
        let selected = find(&keep).unwrap_or_else(|| at.min(self.items.len().saturating_sub(1)));
        let top = find(&top).unwrap_or(offset);
        self.tree.select(selected);
        self.tree.set_offset(top);
    }

    /// Forgets open branches that are not shown open any more.
    fn prune_open(&mut self) {
        let shown: BTreeSet<BranchKey> = self
            .items
            .iter()
            .filter(|i| i.expanded || i.loading)
            .filter_map(Item::branch)
            .collect();
        self.open.retain(|k, _| shown.contains(k));
    }

    /// The open branches in tree order.
    fn open_in_order(&self) -> Vec<(BranchKey, bool)> {
        let mut out = Vec::new();
        for item in &self.items {
            if let Some(key) = item.branch()
                && item.owns(&key)
                && item.expanded
                && let Some(all) = self.open.get(&key)
                && !out.iter().any(|(k, _)| k == &key)
            {
                out.push((key, *all));
            }
        }
        out
    }

    /// The selection moved (or the rows changed): the flows pane follows it
    /// once it settles.
    fn follow_selection(&mut self) {
        let shape = self
            .selected_item()
            .filter(|i| i.ident.kind == Kind::Node)
            .and_then(|i| i.ident.shape_key.clone());
        match shape {
            None => self.pane.wanted = None,
            Some(s) if self.shown_shape() == Some(s.as_str()) => self.pane.wanted = None,
            Some(s) => {
                if self.pane.wanted.as_deref() != Some(s.as_str()) {
                    self.pane.wanted = Some(s);
                    self.pane.quiet = 0;
                }
            }
        }
    }

    /// Closes row `i`'s branch.
    fn close(&mut self, i: usize) {
        if !self.items[i].expanded {
            return;
        }
        self.replace_children(i, Vec::new());
        let item = &mut self.items[i];
        item.expanded = false;
        if item.ident.kind == Kind::Host {
            self.closed_hosts.insert(item.ident.host.clone());
        }
        self.prune_open();
    }
}

/// The rows of a first-level read: each host open with its first segment,
/// unless the person closed it or the read had no room for its children.
fn from_root(root: &SitemapShown, closed: &BTreeSet<String>) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    let mut host: Option<usize> = None;
    let mut skip = false;
    let mut dropped = 0u64;
    for row in &root.rows {
        if items.len() >= MAX_HELD - 1 {
            dropped += 1;
            continue;
        }
        if row.kind == HOST {
            host = Some(items.len());
            skip = closed.contains(&row.host);
            items.push(Item::of(row, 0));
            continue;
        }
        if skip {
            continue;
        }
        let depth = u16::try_from(row.depth.max(1)).unwrap_or(u16::MAX);
        if let Some(h) = host {
            items[h].expanded = true;
        }
        items.push(Item::of(row, depth));
    }
    one_owner_per_path(&mut items);
    if dropped > 0 || root.more > 0 {
        let label = if dropped > 0 {
            format!(
                "… {} more rows not loaded (the view holds at most {}; close a host)",
                grouped(dropped),
                grouped(MAX_HELD as u64)
            )
        } else {
            format!(
                "… {} more not listed here (open a host to list its endpoints)",
                plural(root.more, "endpoint", "endpoints")
            )
        };
        items.push(Item::more("", "", 0, label));
    }
    items
}

fn root_args(include_out: bool, include_probes: bool) -> SitemapShowArgs {
    SitemapShowArgs {
        depth: Some(1),
        limit: ROOT_LIMIT,
        include_out_of_scope: include_out,
        include_probes,
        ..SitemapShowArgs::default()
    }
}

/// The rows a branch reply has before the branch's own: the host row and
/// at most one row per segment of its path.
fn above(path: &str) -> u32 {
    segments(path).saturating_add(1)
}

fn branch_args(
    key: &BranchKey,
    all: bool,
    include_out: bool,
    include_probes: bool,
) -> SitemapShowArgs {
    let path = (key.path != "/").then(|| key.path.clone());
    SitemapShowArgs {
        host: Some(bare_host(&key.host)),
        depth: Some(segments(&key.path).saturating_add(1)),
        path,
        // bn-slr6: `--limit` bounds every row of the reply, and the host row
        // and the rows of the path above the branch come first: room for
        // them, so the branch still lists EXPAND_LIMIT endpoints.
        limit: EXPAND_LIMIT.saturating_add(above(&key.path)),
        all,
        include_out_of_scope: include_out,
        include_probes,
        ..SitemapShowArgs::default()
    }
}

fn ask(client: &SharedClient, args: &SitemapShowArgs) -> Result<SitemapShown, String> {
    let value = serde_json::to_value(args).map_err(|e| e.to_string())?;
    let envelope = client
        .call(&Call::new(COMMAND, value))
        .map_err(|e| e.message().to_owned())?;
    teapot_api::registry::from_wire(envelope.value)
        .map_err(|e| format!("sitemap show answered something else: {e}"))
}

/// The cursor of the `next-page` advice (`after <cursor>`), as the filter
/// bar reads it.
fn next_page(envelope: &Envelope) -> Option<String> {
    envelope
        .advice
        .iter()
        .find(|a| a.kind == "next-page")
        .and_then(|a| a.message.strip_prefix("after "))
        .map(str::to_owned)
}

/// The newest flows of `shape`, newest first, page by page up to
/// [`NODE_FLOWS`]; true when there are more.
fn read_flows(client: &SharedClient, shape: &str) -> Result<(Vec<FlowRow>, bool), String> {
    let mut rows: Vec<FlowRow> = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let want = (NODE_FLOWS - rows.len()).min(crate::overlays::filter_bar::PAGE as usize);
        let args = FlowsListArgs {
            filter: vec![format!("shape:{shape}")],
            limit: u32::try_from(want).unwrap_or(crate::overlays::filter_bar::PAGE),
            after: after.take(),
            ..FlowsListArgs::default()
        };
        let value = serde_json::to_value(&args).map_err(|e| e.to_string())?;
        let envelope = client
            .call(&Call::new("flows.list", value))
            .map_err(|e| e.message().to_owned())?;
        let next = next_page(&envelope);
        let page: Vec<FlowRow> = teapot_api::registry::from_wire(envelope.value)
            .map_err(|e| format!("flows list answered something else: {e}"))?;
        let got = page.len();
        rows.extend(page);
        match next {
            Some(cursor) if got > 0 && rows.len() < NODE_FLOWS => after = Some(cursor),
            Some(_) if got > 0 => return Ok((rows, true)),
            _ => return Ok((rows, false)),
        }
    }
}

// ---- loading ----------------------------------------------------------------

fn spawn(app: &mut App, asks: Vec<(Option<BranchKey>, SitemapShowArgs)>) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        let sm = &mut app.sitemap;
        sm.problem = Some("no engine is connected".to_owned());
        sm.read = true;
        for item in &mut sm.items {
            item.loading = false;
        }
        return Cmd::None;
    };
    let sm = &mut app.sitemap;
    sm.load.running = true;
    sm.asked += asks.len() as u64;
    let inbox = Arc::clone(&sm.inbox);
    Cmd::task(move || {
        let mut arrival = TreeArrival::default();
        for (key, args) in asks {
            let answer = ask(&client, &args);
            match key {
                None => arrival.root = Some(answer),
                Some(key) => arrival.branches.push((key, answer)),
            }
        }
        lock(&inbox).tree = Some(arrival);
        Msg::Action(REFRESHED)
    })
}

/// Reads the first level and every open branch again (one worker).
fn refresh(app: &mut App) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    if sm.load.running {
        sm.load.stale = true;
        return Cmd::None;
    }
    sm.load.stale = false;
    sm.load.since = Duration::ZERO;
    let mut asks = vec![(None, root_args(sm.include_out, sm.include_probes))];
    for (key, all) in sm.open_in_order() {
        let args = branch_args(&key, all, sm.include_out, sm.include_probes);
        asks.push((Some(key), args));
    }
    // The pane's flows may have changed too: read them on the next tick.
    if let Some((shape, _)) = sm.pane.shown.clone()
        && sm.pane.wanted.is_none()
        && sm
            .selected_item()
            .and_then(|i| i.ident.shape_key.as_deref())
            == Some(shape.as_str())
    {
        sm.pane.wanted = Some(shape);
        sm.pane.quiet = SETTLE_TICKS;
    }
    spawn(app, asks)
}

/// Asks for one branch, or queues it behind the read that runs.
fn load_branch(app: &mut App, key: BranchKey) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    if sm.load.running {
        if !sm.queue.contains(&key) {
            sm.queue.push_back(key);
        }
        return Cmd::None;
    }
    let all = sm.open.get(&key).copied().unwrap_or(false);
    let args = branch_args(&key, all, sm.include_out, sm.include_probes);
    spawn(app, vec![(Some(key), args)])
}

/// [`REFRESHED`]: takes in what a read brought, then starts what waited.
pub fn refreshed(app: &mut App) -> Cmd<Msg> {
    let arrival = lock(&app.sitemap.inbox).tree.take();
    let mut failed: Vec<String> = Vec::new();
    {
        let sm = &mut app.sitemap;
        sm.load.running = false;
        if let Some(arrival) = arrival {
            match arrival.root {
                Some(Ok(root)) => {
                    sm.problem = None;
                    sm.read = true;
                    sm.rebuild(&root, &arrival.branches);
                }
                Some(Err(why)) => {
                    sm.problem = Some(why);
                    sm.read = true;
                    sm.items.clear();
                    sm.open.clear();
                }
                None => {
                    for (key, answer) in &arrival.branches {
                        match answer {
                            Ok(shown) => sm.apply_branch(key, shown),
                            Err(why) => {
                                sm.branch_failed(key);
                                failed.push(why.clone());
                            }
                        }
                    }
                }
            }
        }
        sm.follow_selection();
    }
    for why in failed {
        app.toast(Level::Error, &format!("site map: {why}"));
    }
    next_branch(app)
}

fn next_branch(app: &mut App) -> Cmd<Msg> {
    while let Some(key) = app.sitemap.queue.pop_front() {
        if app.sitemap.open.contains_key(&key) && app.sitemap.owner(&key).is_some() {
            return load_branch(app, key);
        }
    }
    Cmd::None
}

/// Starts reading the flows of the endpoint the selection settled on.
fn start_flows(app: &mut App) -> Cmd<Msg> {
    let Some(shape) = app.sitemap.pane.wanted.take() else {
        return Cmd::None;
    };
    let Some(client) = app.client.clone() else {
        app.sitemap.pane.problem = Some("no engine is connected".to_owned());
        return Cmd::None;
    };
    let sm = &mut app.sitemap;
    sm.pane.loading = true;
    let inbox = Arc::clone(&sm.inbox);
    Cmd::task(move || {
        let rows = read_flows(&client, &shape);
        lock(&inbox).flows = Some(FlowsArrival { shape, rows });
        Msg::Action(FLOWS_READ)
    })
}

/// [`FLOWS_READ`]: the pane takes in the endpoint's flows.
pub fn flows_read(app: &mut App) -> Cmd<Msg> {
    let arrival = lock(&app.sitemap.inbox).flows.take();
    let sm = &mut app.sitemap;
    sm.pane.loading = false;
    let Some(arrival) = arrival else {
        return Cmd::None;
    };
    let title = sm
        .items
        .iter()
        .find(|i| i.ident.shape_key.as_deref() == Some(arrival.shape.as_str()))
        .map_or_default(|i| {
            format!(
                "{} {}",
                i.ident.method.as_deref().unwrap_or(""),
                cut(&i.ident.path, LABEL_CHARS)
            )
        });
    match arrival.rows {
        Ok((mut rows, more)) => {
            rows.reverse();
            sm.pane
                .store
                .replace(rows.into_iter().map(Arc::new).collect());
            sm.pane.table.sync(&sm.pane.store);
            sm.pane.shown = Some((arrival.shape, title));
            sm.pane.more = more;
            sm.pane.problem = None;
        }
        Err(why) => {
            sm.pane.problem = Some(why);
        }
    }
    sm.follow_selection();
    Cmd::None
}

// ---- the app's slots --------------------------------------------------------

impl App {
    /// The Sitemap view.
    #[must_use]
    pub const fn sitemap(&self) -> &SitemapView {
        &self.sitemap
    }

    /// The Sitemap view, to change it (tests set the refresh period).
    pub const fn sitemap_mut(&mut self) -> &mut SitemapView {
        &mut self.sitemap
    }
}

/// The tick: the first read when the view is shown, a stale map now and
/// then, and the flows of a settled selection.
pub(crate) fn on_tick(app: &mut App, dt: Duration) -> Cmd<Msg> {
    if app.shell().view() != View::Sitemap {
        return Cmd::None;
    }
    let mut cmds = Vec::new();
    let sm = &mut app.sitemap;
    sm.load.since = sm.load.since.saturating_add(dt);
    let every = sm.load.every.unwrap_or(REFRESH_EVERY);
    if !sm.load.running && (!sm.read || (sm.load.stale && sm.load.since >= every)) {
        cmds.push(refresh(app));
    }
    let sm = &mut app.sitemap;
    if sm.pane.wanted.is_some() && !sm.pane.loading {
        sm.pane.quiet = sm.pane.quiet.saturating_add(1);
        if sm.pane.quiet >= SETTLE_TICKS {
            cmds.push(start_flows(app));
        }
    }
    Cmd::Batch(cmds)
}

/// The Dirty slot: flows arrived, so the map may have moved; a flow Enter
/// asked Flows for is selected once its filter has landed.
pub(crate) fn on_dirty(app: &mut App) -> Cmd<Msg> {
    app.sitemap.load.stale = true;
    let Some((id, text)) = app.sitemap.pending_open.clone() else {
        return Cmd::None;
    };
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        app.sitemap.pending_open = None;
        return cmd;
    }
    if app.filter().applied().is_some_and(|a| a.text == text) {
        // The filter landed and the flow is not in it (hidden as noise).
        app.sitemap.pending_open = None;
    }
    Cmd::None
}

/// The mouse slot: the tree's clicks and wheel, then the flow table's.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    let len = sm.items.len();
    if let Some(event) = sm.tree.on_mouse(mouse, len) {
        sm.focus = Pane::Tree;
        sm.follow_selection();
        if let TreeEvent::Toggle(i) = event {
            return toggle(app, i);
        }
        return Cmd::None;
    }
    let FlowsPane { table, store, .. } = &mut sm.pane;
    if table.on_mouse(store, mouse) {
        sm.focus = Pane::Flows;
    }
    Cmd::None
}

// ---- actions ----------------------------------------------------------------

/// `3`: shows the Sitemap view (read at once the first time).
pub fn show(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Sitemap);
    if app.sitemap.read || app.sitemap.load.running {
        Cmd::None
    } else {
        refresh(app)
    }
}

/// `1` in the view: Flows.
pub fn show_flows(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Flows);
    Cmd::None
}

/// `2` in the view: Scripts.
pub fn show_scripts(app: &mut App) -> Cmd<Msg> {
    crate::views::scripts::show(app)
}

fn move_by(app: &mut App, delta: isize) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    match sm.focus {
        Pane::Tree => {
            let len = sm.items.len();
            sm.tree.move_by(delta, len);
            sm.follow_selection();
        }
        Pane::Flows => sm.pane.table.move_by(&sm.pane.store, delta),
    }
    Cmd::None
}

fn page_by(app: &mut App, pages: isize) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    match sm.focus {
        Pane::Tree => {
            let len = sm.items.len();
            sm.tree.page_by(pages, len);
            sm.follow_selection();
        }
        Pane::Flows => sm.pane.table.page(&sm.pane.store, pages),
    }
    Cmd::None
}

/// `j`, Down.
pub fn down(app: &mut App) -> Cmd<Msg> {
    move_by(app, 1)
}

/// `k`, Up.
pub fn up(app: &mut App) -> Cmd<Msg> {
    move_by(app, -1)
}

/// `PageDown`.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    page_by(app, 1)
}

/// `PageUp`.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    page_by(app, -1)
}

/// Opens row `i`: asks the engine for its branch (a fold row: its directory,
/// every child).
fn open_at(app: &mut App, i: usize) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    let Some(item) = sm.items.get(i) else {
        return Cmd::None;
    };
    let Some(key) = item.branch() else {
        return Cmd::None;
    };
    match item.ident.kind {
        Kind::Fold => {
            sm.open.insert(key.clone(), true);
            sm.items[i].loading = true;
            if let Some(owner) = sm.owner(&key) {
                sm.items[owner].loading = true;
            }
            load_branch(app, key)
        }
        Kind::Host | Kind::Dir | Kind::Node if item.expandable && !item.expanded => {
            if sm.open.len() >= MAX_OPEN && !sm.open.contains_key(&key) {
                app.toast(
                    Level::Info,
                    &format!("{MAX_OPEN} branches are open: close one to open another"),
                );
                return Cmd::None;
            }
            if item.ident.kind == Kind::Host {
                sm.closed_hosts.remove(&item.ident.host);
            }
            sm.open.entry(key.clone()).or_insert(false);
            sm.items[i].loading = true;
            load_branch(app, key)
        }
        _ => Cmd::None,
    }
}

fn toggle(app: &mut App, i: usize) -> Cmd<Msg> {
    let Some(item) = app.sitemap.items.get(i) else {
        return Cmd::None;
    };
    if item.expanded {
        app.sitemap.close(i);
        app.sitemap.follow_selection();
        Cmd::None
    } else {
        open_at(app, i)
    }
}

/// `l`, Right: opens the selected branch; on an open one, goes to its first
/// child.
pub fn expand(app: &mut App) -> Cmd<Msg> {
    if app.sitemap.focus != Pane::Tree || app.sitemap.items.is_empty() {
        return Cmd::None;
    }
    let i = app.sitemap.tree.selected().min(app.sitemap.items.len() - 1);
    if app.sitemap.items[i].expanded {
        let len = app.sitemap.items.len();
        app.sitemap.tree.move_by(1, len);
        app.sitemap.follow_selection();
        return Cmd::None;
    }
    open_at(app, i)
}

/// `h`, Left: closes the selected branch; on a closed one, goes to its
/// parent.
pub fn collapse(app: &mut App) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    if sm.focus != Pane::Tree || sm.items.is_empty() {
        return Cmd::None;
    }
    let i = sm.tree.selected().min(sm.items.len() - 1);
    if sm.items[i].expanded {
        sm.close(i);
    } else {
        let depth = sm.items[i].depth;
        if let Some(parent) = (0..i).rev().find(|&j| sm.items[j].depth < depth) {
            sm.tree.select(parent);
        }
    }
    sm.follow_selection();
    Cmd::None
}

/// Enter: in the tree, opens or closes the branch (an endpoint with nothing
/// below gives the keys to its flows); in the flows pane, opens the flow in
/// Flows.
pub fn enter(app: &mut App) -> Cmd<Msg> {
    if app.sitemap.focus == Pane::Flows {
        return open_flow(app);
    }
    let sm = &mut app.sitemap;
    if sm.items.is_empty() {
        return Cmd::None;
    }
    let i = sm.tree.selected().min(sm.items.len() - 1);
    let item = &sm.items[i];
    if item.ident.kind == Kind::Node && !item.expandable {
        sm.focus = Pane::Flows;
        // Read its flows now, not after the selection settles.
        if sm.pane.wanted.is_some() {
            sm.pane.quiet = SETTLE_TICKS;
        }
        return Cmd::None;
    }
    toggle(app, i)
}

/// Tab: moves the keys between the tree and the flows pane.
pub const fn switch_pane(app: &mut App) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    sm.focus = match sm.focus {
        Pane::Tree => Pane::Flows,
        Pane::Flows => Pane::Tree,
    };
    Cmd::None
}

/// The filter term of the endpoint the selection is on.
fn selected_term(app: &App) -> Option<String> {
    app.sitemap
        .selected_item()
        .filter(|i| i.ident.kind == Kind::Node)
        .and_then(|i| i.ident.shape_key.as_ref())
        .map(|key| format!("shape:{key}"))
}

/// `f`: shows Flows filtered to the selected endpoint (`shape:<key>`).
pub fn filter_flows(app: &mut App) -> Cmd<Msg> {
    let Some(term) = selected_term(app) else {
        app.toast(
            Level::Info,
            "Select an endpoint (a row with a method) to filter Flows by it",
        );
        return Cmd::None;
    };
    match crate::overlays::filter_bar::apply(app, &term) {
        Ok(cmd) => {
            app.focus_view(View::Flows);
            cmd
        }
        Err(e) => {
            app.toast(Level::Error, &format!("filter: {e}"));
            Cmd::None
        }
    }
}

/// Enter in the flows pane: the flow in Flows, filtered to its endpoint when
/// the Flows table does not hold it.
fn open_flow(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.sitemap.pane.table.selected_id() else {
        app.toast(Level::Info, "There is no flow to open");
        return Cmd::None;
    };
    app.focus_view(View::Flows);
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        return cmd;
    }
    let Some((shape, _)) = app.sitemap.pane.shown.clone() else {
        return Cmd::None;
    };
    let term = format!("shape:{shape}");
    match crate::overlays::filter_bar::apply(app, &term) {
        Ok(cmd) => {
            app.sitemap.pending_open = Some((id, term));
            cmd
        }
        Err(e) => {
            app.toast(Level::Error, &format!("filter: {e}"));
            Cmd::None
        }
    }
}

/// `o`: shows or hides the hosts judged out of scope.
pub fn toggle_out_of_scope(app: &mut App) -> Cmd<Msg> {
    app.sitemap.include_out = !app.sitemap.include_out;
    refresh_now(app)
}

/// `p`: shows or hides the scan and fuzz probe endpoints that found nothing.
pub fn toggle_probes(app: &mut App) -> Cmd<Msg> {
    app.sitemap.include_probes = !app.sitemap.include_probes;
    refresh_now(app)
}

/// `r`: reads the map again now.
pub fn refresh_now(app: &mut App) -> Cmd<Msg> {
    let sm = &mut app.sitemap;
    if sm.load.running {
        sm.load.stale = true;
        sm.load.since = sm.load.every.unwrap_or(REFRESH_EVERY);
        return Cmd::None;
    }
    refresh(app)
}

// ---- drawing ----------------------------------------------------------------

const COLUMNS: [TreeColumn; 4] = [
    TreeColumn::new("Method", 7),
    TreeColumn::new("Flows", 6).right(),
    TreeColumn::new("Blk/Ref", 7),
    TreeColumn::new("Status", 11),
];

const fn status_role(code: Option<u16>) -> Role {
    match code {
        Some(200..=299) => Role::Success,
        Some(300..=399) => Role::Accent,
        Some(400..=499) => Role::Warning,
        Some(500..=599) => Role::Error,
        _ => Role::Muted,
    }
}

fn tree_row(item: &Item) -> TreeRow<'_> {
    let out = item.scope.as_deref() == Some("out");
    let role = match item.ident.kind {
        Kind::Fold | Kind::More => Role::Muted,
        Kind::Host | Kind::Node if out => Role::Muted,
        Kind::Host => Role::Accent,
        Kind::Dir | Kind::Node => Role::Text,
    };
    let label = match (item.ident.kind, item.nodes) {
        (Kind::Host, Some(n)) if out => format!("{} ({n}, out of scope)", item.label),
        (Kind::Host | Kind::Dir, Some(n)) => format!("{} ({n})", item.label),
        _ => item.label.clone(),
    };
    let marks = if item.blocked > 0 || item.refused > 0 {
        format!("{}/{}", item.blocked, item.refused)
    } else {
        String::new()
    };
    TreeRow {
        depth: item.depth,
        expander: item.expander(),
        label: label.into(),
        role,
        cells: vec![
            (
                item.ident.method.clone().unwrap_or_default().into(),
                Role::Text,
            ),
            (
                item.count.map_or_default(|c| c.to_string()).into(),
                Role::Muted,
            ),
            (marks.into(), Role::Warning),
            (item.statuses.as_str().into(), status_role(item.worst)),
        ],
    }
}

impl SitemapView {
    /// The view's first line: what is shown, what is hidden, how current.
    /// The first line, in the short form when the full one does not fit in
    /// `width`.
    fn header_line(&self, width: usize) -> Line<'static> {
        let mut parts = self.header_parts(false);
        let len: usize = parts.iter().map(|(t, _)| display_cols(t)).sum();
        if len > width {
            parts = self.header_parts(true);
        }
        Line::from_spans(parts.into_iter().map(|(t, r)| Span::role(t, r)))
    }

    fn header_parts(&self, short: bool) -> Vec<(String, Role)> {
        let Some(s) = &self.summary else {
            let text = match (&self.problem, self.read) {
                (Some(why), _) => format!(" Site map could not be read: {}", clip(why, 300)),
                _ => " Reading the site map…".to_owned(),
            };
            let role = if self.problem.is_some() {
                Role::Error
            } else {
                Role::Muted
            };
            return vec![(text, role)];
        };
        let mut parts = vec![(
            format!(
                " {}, {}",
                plural(s.hosts, "host", "hosts"),
                plural(s.nodes, "endpoint", "endpoints")
            ),
            Role::Header,
        )];
        let hosts = plural(s.hidden_hosts, "host", "hosts");
        let nodes = plural(s.hidden_nodes, "endpoint", "endpoints");
        let scope = match (self.include_out, s.hidden_hosts > 0, short) {
            (true, _, false) => Some(" · out-of-scope hosts shown (o hides them)".to_owned()),
            (true, _, true) => Some(" · out of scope shown (o)".to_owned()),
            (false, true, false) => Some(format!(
                " · {hosts} out of scope hidden, {nodes} (o shows them)"
            )),
            (false, true, true) => Some(format!(" · hidden: {hosts}, {nodes} (o)")),
            (false, false, _) => None,
        };
        if let Some(scope) = scope {
            parts.push((scope, Role::Muted));
        }
        let probes = match (self.include_probes, s.hidden_probes > 0, short) {
            (true, _, false) => Some(" · scan/fuzz probes shown (p hides them)".to_owned()),
            (true, _, true) => Some(" · probes shown (p)".to_owned()),
            (false, true, false) => Some(format!(
                " · {} hidden (p shows them)",
                plural(s.hidden_probes, "scan/fuzz probe", "scan/fuzz probes")
            )),
            (false, true, true) => Some(format!(" · {} probes hidden (p)", s.hidden_probes)),
            (false, false, _) => None,
        };
        if let Some(probes) = probes {
            parts.push((probes, Role::Muted));
        }
        let (fresh, role) = freshness(s.backlog, s.follower.as_deref(), short);
        parts.push((format!(" · {fresh}"), role));
        parts
    }

    fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if area.height < 4 || area.width < 30 {
            return;
        }
        surface.line(area.row(0), &self.header_line(usize::from(area.width)));
        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        let areas = self.split.areas(body);
        self.draw_tree(surface, areas.first);
        for y in areas.divider.y..areas.divider.bottom() {
            surface.print(areas.divider.x, y, "│", Role::Border.style());
        }
        self.draw_flows(surface, areas.second);
    }

    fn draw_tree(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if self.items.is_empty() {
            let text = match (&self.problem, self.read) {
                (Some(_), _) => " Nothing to show.".to_owned(),
                (None, false) => " Reading…".to_owned(),
                (None, true) => " The site map is empty: browse the target through the \
                                 proxy, or crawl it, and its endpoints show here."
                    .to_owned(),
            };
            surface.text(
                area,
                &[Line::from_spans([Span::role(text, Role::Muted)])],
                Wrap::Word,
            );
            return;
        }
        let title = if self.focus == Pane::Tree {
            "Site map ▸ keys here"
        } else {
            "Site map"
        };
        self.tree
            .draw(surface, area, (title, &COLUMNS), self.items.len(), |i| {
                self.items.get(i).map_or_else(
                    || TreeRow {
                        depth: 0,
                        expander: Expander::Leaf,
                        label: "".into(),
                        role: Role::Text,
                        cells: Vec::new(),
                    },
                    tree_row,
                )
            });
    }

    fn draw_flows(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if area.height < 2 {
            return;
        }
        let width = usize::from(area.width);
        let focused = self.focus == Pane::Flows;
        let role = if focused { Role::Header } else { Role::Muted };
        let selected_node = self
            .selected_item()
            .filter(|i| i.ident.kind == Kind::Node)
            .and_then(|i| i.ident.shape_key.as_deref());
        let title = match (&self.pane.shown, selected_node) {
            (_, None) if self.pane.shown.is_none() => {
                " Select an endpoint (a row with a method) to list its flows".to_owned()
            }
            (Some((_, title)), _) => {
                let n = self.pane.store.rows().len() as u64;
                let count = if self.pane.more {
                    format!("First {} flows", grouped(n))
                } else {
                    plural(n, "flow", "flows")
                };
                let waiting = if self.pane.wanted.is_some() || self.pane.loading {
                    " (reading…)"
                } else {
                    ""
                };
                // The count first: a narrow pane cuts the path, not the number.
                format!(" {count} of {title}{waiting}")
            }
            (None, Some(_)) => " Reading the endpoint's flows…".to_owned(),
            (None, None) => String::new(),
        };
        let title = self
            .pane
            .problem
            .as_ref()
            .map_or(title, |why| format!(" Flows could not be read: {why}"));
        surface.line(
            area.row(0),
            &Line::from_spans([Span::role(clip(&title, width), role)]),
        );
        let rest = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        if self.pane.shown.is_some() {
            self.pane.table.draw(surface, rest, &self.pane.store);
        }
    }
}

/// How current the map is, in words, from the backlog and the follower; in
/// fewer words when `short`.
fn freshness(backlog: u64, follower: Option<&str>, short: bool) -> (String, Role) {
    let flows = plural(backlog, "flow", "flows");
    if short {
        let text = match follower {
            _ if backlog == 0 => return ("up to date".to_owned(), Role::Muted),
            Some("starting" | "folding" | "caught_up") => format!("catching up: {flows} behind"),
            Some("waiting") => format!("waiting on a flow: {flows} behind"),
            Some("writer_unavailable" | "retrying") => format!("retrying: {flows} behind"),
            _ => format!("behind by {flows}, stopped"),
        };
        return (text, Role::Warning);
    }
    if backlog == 0 {
        return ("the map is up to date".to_owned(), Role::Muted);
    }
    match follower {
        Some("starting" | "folding" | "caught_up") => (
            format!("the map is catching up: {flows} not in it yet"),
            Role::Warning,
        ),
        Some("waiting") => (
            format!("the map waits for a flow still in progress: {flows} not in it yet"),
            Role::Warning,
        ),
        Some("writer_unavailable" | "retrying") => (
            format!("the map is behind and retrying: {flows} not in it yet"),
            Role::Warning,
        ),
        _ => (
            format!("the map is behind: {flows} not in it, and nothing is adding them now"),
            Role::Warning,
        ),
    }
}

impl App {
    /// Draws the Sitemap view in `area`.
    pub fn draw_sitemap(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        self.sitemap.draw(surface, area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_host_strips_scheme_port_and_brackets() {
        assert_eq!(bare_host("https://shop.test"), "shop.test");
        assert_eq!(bare_host("http://shop.test:8080"), "shop.test");
        assert_eq!(bare_host("https://[::1]:8443"), "::1");
        assert_eq!(bare_host("https://[a:b]"), "a:b");
        assert_eq!(bare_host("shop.test"), "shop.test");
    }

    #[test]
    fn below_compares_whole_segments() {
        assert!(below("/a/b", "/a"));
        assert!(!below("/ab", "/a"));
        assert!(!below("/a", "/a"));
        assert!(below("/a", "/"));
        assert!(!below("/", "/"));
    }

    #[test]
    fn a_branch_asks_one_level_below_its_path() {
        let key = BranchKey {
            host: "https://shop.test:8443".to_owned(),
            path: "/api/v1".to_owned(),
        };
        let args = branch_args(&key, true, false, false);
        assert_eq!(args.host.as_deref(), Some("shop.test"));
        assert_eq!(args.path.as_deref(), Some("/api/v1"));
        assert_eq!(args.depth, Some(3));
        assert!(args.all);
        // The host row and the two rows of `/api/v1` above the branch.
        assert_eq!(args.limit, EXPAND_LIMIT + 3);
        let host = BranchKey {
            host: "https://shop.test".to_owned(),
            path: "/".to_owned(),
        };
        let args = branch_args(&host, false, true, false);
        assert_eq!((args.path, args.depth), (None, Some(1)));
        assert!(args.include_out_of_scope);
    }

    #[test]
    fn clip_escapes_and_marks_the_cut() {
        assert_eq!(clip("ab", 10), "ab");
        assert_eq!(clip("a\u{1b}b", 20), "a\\u{1b}b");
        assert_eq!(clip("abcdef", 4), "abc…");
        assert!(!clip("\u{202e}x", 20).contains('\u{202e}'));
    }

    #[test]
    fn freshness_says_whether_the_map_is_behind_in_words() {
        assert_eq!(freshness(0, None, false).0, "the map is up to date");
        assert!(
            freshness(12, Some("folding"), false)
                .0
                .contains("catching up: 12 flows")
        );
        assert!(
            freshness(1, None, false)
                .0
                .contains("nothing is adding them")
        );
        // The short form still says it in words.
        assert_eq!(freshness(0, None, true).0, "up to date");
        assert_eq!(
            freshness(3, Some("retrying"), true).0,
            "retrying: 3 flows behind"
        );
        assert_eq!(freshness(1, None, true).0, "behind by 1 flow, stopped");
    }
}
