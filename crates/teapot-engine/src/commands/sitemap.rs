//! Handler of `sitemap show`, offline and live, from `teapot_store::sitemap`.
//!
//! Owner: bn-ybs6 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::sitemap`, whose module docs say what the output is.
//!
//! # Engine or not
//!
//! The same function serves the engine and the CLI's own process: it reads
//! the site map tables from a read-only connection. With an engine the
//! answer also says how far behind the follower is
//! ([`teapot_engine::discovery::Discovery::status`]); without one it says
//! how many flows are not folded and that nothing folds them until an engine
//! runs.
//!
//! # How a view is made, in bounded memory
//!
//! 1. The hosts come one grouped row at a time
//!    ([`teapot_store::sitemap::visit_hosts`]); scope hides hosts here.
//! 2. Each shown host's nodes are walked in tree order, one [`Slot`] at a
//!    time ([`teapot_store::sitemap::visit_tree_order`]). [`Walk`] decides for
//!    each whether it is shown, folded into its directory's `... and K more`
//!    line, cut by `--depth` or left for `--limit`, keeping one small state
//!    per directory on the current path and the (at most `--limit`) slots it
//!    shows. Nothing else is kept: a 100,000-node host is walked, not loaded.
//! 3. The nodes shown are read in full by id and laid out as rows.
//!
//! Probe nodes (`teapot_store::sitemap::PROBE_NODE_SQL`: only scan and
//! fuzz requests reached them and none got an answer below 400) are counted
//! and passed over in step 2 unless `--include-probes`, before `--filter`
//! looks them up, so they cost no flow query.
//!
//! Imported operations (bn-3hnr) are looked up after each host's walk:
//! [`teapot_store::api_docs::visit_ops`] gives the host's operations one at
//! a time and [`teapot_store::api_docs::is_seen`] asks the map about each
//! (one indexed query, [`MAX_UNSEEN_CHECKS`] in one call). The ones no node
//! matches become `unseen` rows after the host's tree; hosts that only a
//! description names come after the map's hosts.
//!
//! # One snapshot (bn-2ydc8)
//!
//! The follower commits while a command runs. The counts, the hosts, each
//! host's nodes and the imported operations are read one after the other,
//! and each read on its own would see the map at its own time: a host listed
//! with no nodes, nodes that the counts and the freshness line do not
//! count. So every store read of the view runs in one read transaction
//! ([`super::snapshot`]), and the reply is built from what it found. The
//! `--filter` lookups open flow transactions of their own, which cannot nest
//! in it: they go through a second reader, opened only for a filter.
//!
//! `--filter` asks, for each node the walk reaches, whether a flow matches
//! `<filter> shape:<key>` (a one-row query, [`FILTER_CHECKS`] of them at
//! most, for [`FILTER_TIME`] at most): the node is in the view when one
//! does. Past either bound the walk stops, `filter_cut` is set and the
//! `filter-cut` advice says how many nodes were looked at and which bound
//! stopped it; the counts are then lower bounds.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::future::{Future, ready};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::sitemap::{
    DIR, FOLD, HOST, LABEL_CLIP, MAX_LIMIT, MAX_UNSEEN_CHECKS, NODE, SitemapRow, SitemapShow,
    SitemapShowArgs, SitemapShown, UNSEEN,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::filter::Filter;
use teapot_store::api_docs::{self, ApiHost, PlacedOp};
use teapot_store::query::{FlowReader, ListOptions, ScanLimits};
use teapot_store::sitemap::{self, HostRow, Node, Slot, Under};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::flows::{filter_error, open_reader, query_error};
use super::projects::ProjectCtx;
use super::snapshot;
use crate::clock::{Clock as _, SharedClock, SystemClock};
use crate::engine::EngineCtx;

/// Most nodes `--filter` looks up in one call (one flow query each).
pub const FILTER_CHECKS: u32 = 2_000;

/// Most time `--filter` spends looking nodes up in one call (bn-2epn).
///
/// A check reads the flows of its node's host through the host index: on a
/// host with tens of thousands of flows that is tens of milliseconds a
/// check, so [`FILTER_CHECKS`] alone does not bound the time (notes/m4-perf.md,
/// "After bn-2epn").
pub const FILTER_TIME: Duration = Duration::from_secs(5);

/// What the handler needs to know about the context it runs in.
pub trait SitemapCtx: ProjectCtx {
    /// The follower's numbers, with an engine that runs one.
    fn follower(&self) -> Option<teapot_store::sitemap::FollowerStatus> {
        None
    }

    /// Whether an engine runs this command.
    fn engine(&self) -> bool {
        false
    }

    /// The clock [`FILTER_TIME`] is measured on.
    fn clock(&self) -> SharedClock {
        SystemClock::shared()
    }
}

impl SitemapCtx for Offline {}

impl SitemapCtx for EngineCtx {
    fn follower(&self) -> Option<teapot_store::sitemap::FollowerStatus> {
        self.discovery.status()
    }

    fn engine(&self) -> bool {
        true
    }
}

// ---- Text ------------------------------------------------------------------

/// `text` cut to [`LABEL_CLIP`] characters, with `~` where it was cut.
fn clip(text: &str) -> String {
    let mut chars = text.chars();
    let mut out: String = chars.by_ref().take(LABEL_CLIP).collect();
    if chars.next().is_some() {
        out.push('~');
    }
    out
}

/// The segments of a path template (`/a//b` has `a`, `b`).
fn segments(template: &str) -> Vec<String> {
    template
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A placeholder segment (`{id}`, `{id}.json`): never folded.
fn is_placeholder(segment: &str) -> bool {
    segment.contains('{')
}

fn path_of(segments: &[String]) -> String {
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// `scheme://host[:port]`, the port only when it is not the scheme's.
fn host_label(scheme: &str, host: &str, port: u16) -> String {
    let default = match scheme {
        "http" => 80,
        "https" => 443,
        _ => 0,
    };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn rfc3339(at: Option<OffsetDateTime>) -> Option<String> {
    at.and_then(|t| t.format(&Rfc3339).ok())
}

// ---- The walk -----------------------------------------------------------------

/// The state of one directory on the path being walked.
#[derive(Debug, Default)]
struct Level {
    /// The directory, as segments.
    path: Vec<String>,
    /// The child the walk is in.
    child: Option<String>,
    /// Literal children met so far.
    literals: u32,
    /// The current child is beyond `--fold`.
    folded: bool,
    /// A node below this directory was left for `--limit`: the directory's
    /// children after it are not folded, they are `more`.
    cut: bool,
    /// Literal children folded away.
    hidden_children: u64,
    /// Nodes below them.
    hidden_nodes: u64,
}

/// What the walk decided, in the order of the tree.
#[derive(Debug)]
enum Event {
    /// The node shown at this index.
    Node(usize),
    /// Nodes below `--depth` (how many, met one after the other): counted at
    /// the directory at the depth.
    Below(Vec<String>, u64),
}

/// A fold: a directory, the children left out and the nodes below them.
type FoldRecord = (Vec<String>, u64, u64);

/// Decides, for the nodes of one host in tree order, which are shown.
#[derive(Debug)]
struct Walk {
    fold: u32,
    depth: Option<usize>,
    room: usize,
    levels: Vec<Level>,
    events: Vec<Event>,
    shown: Vec<Slot>,
    folds: Vec<FoldRecord>,
    /// Nodes the view holds.
    counted: u64,
    /// Nodes left for `--limit`.
    more: u64,
    /// Nodes folded into a `... and K more` line.
    folded: u64,
    /// Directories that hold only nodes below `--depth` so far: each is a
    /// row, so each takes room as a shown node does (bn-slr6).
    below_dirs: usize,
}

impl Walk {
    const fn new(fold: u32, depth: Option<usize>, room: usize) -> Self {
        Self {
            fold,
            depth,
            room,
            levels: Vec::new(),
            events: Vec::new(),
            shown: Vec::new(),
            folds: Vec::new(),
            counted: 0,
            more: 0,
            folded: 0,
            below_dirs: 0,
        }
    }

    /// No room is left for another row.
    const fn full(&self) -> bool {
        self.shown.len() + self.below_dirs >= self.room
    }

    /// A node left for `--limit`: the directories down to it are cut, so
    /// their later children are `more` too.
    fn cut(&mut self, segments: usize) {
        let upto = segments.min(self.levels.len());
        for level in &mut self.levels[..upto] {
            level.cut = true;
        }
        self.more += 1;
    }

    /// Ends the directories from level `from` down: a directory that folded
    /// children and kept all its first ones leaves a fold record.
    fn finish_from(&mut self, from: usize) {
        for level in self.levels.drain(from.min(self.levels.len())..) {
            if level.hidden_children > 0 && !level.cut {
                self.folds
                    .push((level.path, level.hidden_children, level.hidden_nodes));
            }
        }
    }

    fn finish(&mut self) {
        self.finish_from(0);
    }

    /// Counts a node a host past the limit holds, without deciding anything.
    fn count_only(&mut self, template: &str) {
        self.counted += 1;
        if self.depth.is_none_or(|d| segments(template).len() <= d) {
            self.more += 1;
        }
    }

    fn feed(&mut self, slot: Slot) {
        self.counted += 1;
        let segs = segments(&slot.template);
        let seen = self.depth.map_or(segs.len(), |d| segs.len().min(d));
        for i in 0..seen {
            if self.levels.len() <= i {
                self.levels.push(Level {
                    path: segs[..i].to_vec(),
                    ..Level::default()
                });
            }
            if self.levels[i].child.as_deref() != Some(segs[i].as_str()) {
                self.finish_from(i + 1);
                let fold = self.fold;
                let level = &mut self.levels[i];
                level.child = Some(segs[i].clone());
                if is_placeholder(&segs[i]) {
                    level.folded = false;
                } else {
                    level.literals += 1;
                    level.folded = level.literals > fold;
                    if level.folded {
                        level.hidden_children += 1;
                    }
                }
            }
            let level = &mut self.levels[i];
            if level.folded {
                if level.cut {
                    self.more += 1;
                } else {
                    level.hidden_nodes += 1;
                    self.folded += 1;
                }
                return;
            }
        }
        if self.depth.is_some_and(|d| segs.len() > d) {
            // Nodes below one directory come one after the other in tree
            // order: one event per directory, however many nodes.
            if let Some(Event::Below(path, n)) = self.events.last_mut()
                && path[..] == segs[..seen]
            {
                *n += 1;
                return;
            }
            if self.full() {
                self.cut(seen);
                return;
            }
            self.below_dirs += 1;
            self.events.push(Event::Below(segs[..seen].to_vec(), 1));
            return;
        }
        if self.full() {
            self.cut(segs.len());
            return;
        }
        self.events.push(Event::Node(self.shown.len()));
        self.shown.push(slot);
    }
}

// ---- The tree -------------------------------------------------------------------

/// A directory of the shown nodes.
#[derive(Debug, Default)]
struct Tnode {
    segment: String,
    /// Indexes of the shown nodes at exactly this path.
    own: Vec<usize>,
    children: Vec<Self>,
    /// Folded children and the nodes below them.
    fold: Option<(u64, u64)>,
    /// Nodes below `--depth` under this directory.
    below: u64,
}

impl Tnode {
    fn child(&mut self, segment: &str) -> &mut Self {
        // Children come in tree order, so the one being filled is the last.
        if self.children.last().is_none_or(|c| c.segment != segment) {
            self.children.push(Self {
                segment: segment.to_owned(),
                ..Self::default()
            });
        }
        let last = self.children.len() - 1;
        &mut self.children[last]
    }

    fn at(&mut self, path: &[String]) -> &mut Self {
        let mut node = self;
        for segment in path {
            node = node.child(segment);
        }
        node
    }

    /// Nodes at or below: shown, folded away or below the depth.
    fn total(&self) -> u64 {
        self.own.len() as u64
            + self.below
            + self.fold.map_or(0, |(_, nodes)| nodes)
            + self.children.iter().map(Self::total).sum::<u64>()
    }
}

/// How a host's rows are made from what the walk decided.
struct Layout<'a> {
    host: &'a HostRow,
    host_name: String,
    nodes: &'a BTreeMap<i64, Node>,
    shown: &'a [Slot],
    /// The filter words as given: the fold command repeats them as the audit
    /// log records them.
    filter: &'a [String],
    rows: Vec<SitemapRow>,
}

/// A row of `kind` with nothing but its place in the tree.
fn blank_row(kind: &str, depth: u32, tree: String, host: String, path: String) -> SitemapRow {
    SitemapRow {
        kind: kind.to_owned(),
        depth,
        tree,
        host,
        path,
        method: None,
        operation: None,
        shape_key: None,
        flows_command: None,
        count: None,
        refused: None,
        blocked: None,
        statuses: None,
        content_types: Vec::new(),
        origins: Vec::new(),
        sessions: Vec::new(),
        first_flow: None,
        last_flow: None,
        first_at: None,
        last_at: None,
        scope: None,
        nodes: None,
        below: None,
        hidden: None,
        hidden_nodes: None,
        command: None,
        command_redacted: false,
        api_document: None,
    }
}

impl Layout<'_> {
    fn blank(&self, kind: &str, depth: u32, tree: String, path: String) -> SitemapRow {
        blank_row(kind, depth, tree, self.host_name.clone(), path)
    }

    fn indent(depth: u32) -> String {
        "  ".repeat(depth as usize)
    }

    /// The rows of `node` and below. `chain` is the segments joined into this
    /// row's label so far; `path` is the directory's whole path.
    fn render(&mut self, node: &Tnode, depth: u32, mut chain: Vec<String>, path: &mut Vec<String>) {
        // A directory with no node of its own and one child, and nothing to
        // say about folds or depth, is one line with its child.
        path.push(node.segment.clone());
        chain.push(clip(&node.segment));
        let plain = node.own.is_empty() && node.fold.is_none() && node.below == 0;
        if plain && node.children.len() == 1 {
            self.render(&node.children[0], depth, chain, path);
            path.pop();
            return;
        }
        let label = format!("/{}", chain.join("/"));
        let full = path_of(path);
        if node.own.is_empty() {
            let mut row = self.blank(
                DIR,
                depth,
                format!("{}{label}", Self::indent(depth)),
                full.clone(),
            );
            row.nodes = Some(node.total());
            row.below = (node.below > 0).then_some(node.below);
            self.rows.push(row);
        } else {
            for &i in &node.own {
                let row = self.node_row(self.shown[i].id, depth, &label, &full, node);
                self.rows.push(row);
            }
        }
        for child in &node.children {
            self.render(child, depth + 1, Vec::new(), path);
        }
        if let Some((hidden, hidden_nodes)) = node.fold {
            let command = fold_command(&self.host.host, &full, self.filter);
            let mut row = self.blank(
                FOLD,
                depth + 1,
                format!(
                    "{}... and {hidden} more ({command}{})",
                    Self::indent(depth + 1),
                    teapot_api::registry::redacted_note(command.is_redacted())
                ),
                full,
            );
            row.hidden = Some(hidden);
            row.hidden_nodes = Some(hidden_nodes);
            row.nodes = Some(hidden_nodes);
            // bn-3o32: a command whose filter was recorded is not runnable.
            (row.command, row.command_redacted) = command.runnable();
            self.rows.push(row);
        }
        path.pop();
    }

    fn node_row(&self, id: i64, depth: u32, label: &str, full: &str, at: &Tnode) -> SitemapRow {
        let Some(node) = self.nodes.get(&id) else {
            return self.blank(
                NODE,
                depth,
                format!("{}{label}", Self::indent(depth)),
                full.to_owned(),
            );
        };
        let mut tree = format!("{}{label}", Self::indent(depth));
        if let Some(op) = &node.operation {
            let _ = write!(tree, " (operation {})", clip(op));
        }
        if at.own.iter().any(|&i| {
            let other = self.shown[i].id;
            other != id
                && self.nodes.get(&other).is_some_and(|other| {
                    other.method == node.method && other.operation == node.operation
                })
        }) {
            let hash = node
                .shape_key
                .strip_prefix("s1-")
                .unwrap_or(&node.shape_key);
            let short = hash.get(..8).unwrap_or(hash);
            let _ = write!(tree, " [shape {short}]");
        }
        let mut row = self.blank(NODE, depth, tree, node.template.clone());
        row.method = Some(node.method.clone());
        row.operation.clone_from(&node.operation);
        row.shape_key = Some(node.shape_key.clone());
        row.flows_command = Some(CommandLine::with_classed(
            "teapot flows list {}",
            &[(ArgClass::Filter, &format!("shape:{}", node.shape_key))],
        ));
        row.count = Some(node.count);
        row.refused = Some(node.refused);
        row.blocked = Some(node.blocked);
        row.statuses = Some(
            node.statuses
                .iter()
                .map(|(code, n)| (code.to_string(), *n))
                .collect(),
        );
        row.content_types.clone_from(&node.content_types);
        row.origins.clone_from(&node.origins);
        row.sessions.clone_from(&node.sessions);
        row.first_flow = node.first_flow.map(|f| f.0);
        row.last_flow = node.last_flow.map(|f| f.0);
        row.first_at = rfc3339(node.first_at);
        row.last_at = rfc3339(node.last_at);
        row.scope = Some(
            match node.in_scope {
                Some(true) => "in",
                Some(false) => "out",
                None => "unknown",
            }
            .to_owned(),
        );
        row.below = (at.below > 0).then_some(at.below);
        row
    }
}

const fn host_scope(host: &HostRow) -> &'static str {
    match (host.in_scope > 0, host.out_of_scope > 0) {
        (true, true) => "mixed",
        (true, false) => "in",
        (false, true) => "out",
        (false, false) => "unknown",
    }
}

// ---- The handler ----------------------------------------------------------------

fn store_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

fn usage(reason_word: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason_word, message).with_fix("teapot sitemap show --help")
}

/// The command that repeats this one with changes, built from the call as
/// the audit log records it.
fn command(args: &SitemapShowArgs, limit: Option<u32>, include_out: bool) -> CommandLine {
    teapot_api::registry::call_command::<SitemapShow>(&SitemapShowArgs {
        limit: limit.unwrap_or(args.limit),
        include_out_of_scope: include_out,
        ..args.clone()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot sitemap show --help"))
}

/// The command that shows what a fold hides under `path` of `host`.
fn fold_command(host: &str, path: &str, filter: &[String]) -> CommandLine {
    teapot_api::registry::call_command::<SitemapShow>(&SitemapShowArgs {
        host: Some(host.to_owned()),
        path: Some(path.to_owned()),
        all: true,
        filter: filter.to_vec(),
        ..SitemapShowArgs::default()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot sitemap show --help"))
}

/// Whether some flow matching `filter` has the shape `key`.
fn has_matching_flow(
    reader: &FlowReader,
    source: &str,
    key: &str,
) -> Result<Option<bool>, CommandError> {
    let filter = Filter::parse(&format!("({source}) shape:{key}"))
        .map_err(|e| filter_error(source, &e, "list"))?;
    let page = reader
        .list(
            &filter,
            &ListOptions {
                limit: 1,
                scan: ScanLimits::default(),
                ..ListOptions::default()
            },
        )
        .map_err(query_error)?;
    if !page.flows.is_empty() {
        return Ok(Some(true));
    }
    // A scan that stopped at its bound did not decide.
    Ok(page.scan.stopped.is_none().then_some(false))
}

/// Why `--filter` stopped looking nodes up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterStop {
    /// [`FILTER_CHECKS`] lookups.
    Checks,
    /// [`FILTER_TIME`] spent.
    Time,
}

/// The two bounds of `--filter`: [`FILTER_CHECKS`] lookups and
/// [`FILTER_TIME`] on a clock, from the first lookup.
#[derive(Default)]
struct FilterBound {
    clock: Option<SharedClock>,
    start: Option<Duration>,
    checks: u32,
    stopped: Option<FilterStop>,
}

impl FilterBound {
    fn new(clock: SharedClock) -> Self {
        Self {
            clock: Some(clock),
            ..Self::default()
        }
    }

    /// Whether one more node may be looked up; counts it when so. The first
    /// always may, so a call makes progress.
    fn next(&mut self) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if self.checks >= FILTER_CHECKS {
            self.stopped = Some(FilterStop::Checks);
            return false;
        }
        if let Some(clock) = &self.clock {
            let now = clock.monotonic();
            match self.start {
                None => self.start = Some(now),
                Some(start) if now.saturating_sub(start) >= FILTER_TIME => {
                    self.stopped = Some(FilterStop::Time);
                    return false;
                }
                Some(_) => {}
            }
        }
        self.checks += 1;
        true
    }
}

/// What the walk of the hosts collects.
#[derive(Default)]
struct Totals {
    hosts: u64,
    hidden_hosts: u64,
    hidden_nodes: u64,
    hidden_probes: u64,
    nodes: u64,
    shown: usize,
    more: u64,
    folded: u64,
    filter_cut: bool,
    bound: FilterBound,
    first_command: Option<CommandLine>,
    rows: Vec<SitemapRow>,
    error: Option<CommandError>,
    /// Unseen rows shown, left for `--limit`, and the lookups made.
    unseen: u64,
    unseen_more: u64,
    unseen_checks: u32,
    unseen_cut: bool,
}

#[allow(clippy::too_many_lines, reason = "validate, walk the hosts, say how")]
fn show(
    ctx: &impl SitemapCtx,
    args: &SitemapShowArgs,
) -> Result<Reply<SitemapShown>, CommandError> {
    if args.limit == 0 || args.limit > MAX_LIMIT {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            format!("--limit must be 1 to {MAX_LIMIT}"),
        ));
    }
    if args.fold == 0 {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            "--fold must be at least 1",
        ));
    }
    if args.depth == Some(0) {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            "--depth must be at least 1",
        ));
    }
    if args.in_scope && args.include_out_of_scope {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            "--in-scope and --include-out-of-scope say opposite things: give one",
        ));
    }
    if let Some(path) = &args.path
        && !path.starts_with('/')
    {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            "--path is a path template and starts with `/`, as the tree shows it (`/api/orders/{id}`)",
        ));
    }
    let source = args.filter.join(" ");
    if !source.trim().is_empty() {
        Filter::parse(&source).map_err(|e| filter_error(&source, &e, "list"))?;
    }
    let scope = super::scope::scope_in_force(ctx);
    let scoped = !scope.entries().is_empty();
    if args.in_scope && !scoped {
        return Err(CommandError::usage(
            "empty-scope",
            "--in-scope needs scope entries: the scope has none, so no host is in scope",
        )
        .with_fix("teapot scope list"));
    }

    let reader = open_reader(ctx)?;
    let filtering = !source.trim().is_empty();
    // `--filter` asks the flow store about each node while the walk reads the
    // map, and a flow read opens a transaction of its own, which cannot nest
    // in the walk's snapshot (module docs, "One snapshot"): it has a reader
    // of its own.
    let flows = filtering.then(|| open_reader(ctx)).transpose()?;
    let (counts, totals) = snapshot::read(reader.connection(), |conn| {
        collect(ctx, args, conn, flows.as_ref(), &source, scoped)
    })?;
    // The reads of the store are over: the rest says what they found.

    let mut view = if args.in_scope {
        "only the hosts judged in scope".to_owned()
    } else if args.include_out_of_scope {
        "every host, out-of-scope ones included".to_owned()
    } else if scoped {
        "every host not judged out of scope (the scope has entries)".to_owned()
    } else {
        "every host (the scope has no entries, so none is judged)".to_owned()
    };
    if let Some(host) = &args.host {
        let _ = write!(view, "; host {}", clip(host));
    }
    if let Some(path) = &args.path {
        let _ = write!(view, "; path {}", clip(path));
    }
    if filtering {
        let _ = write!(view, "; flows matching {}", clip(&source));
    }
    if let Some(depth) = args.depth {
        let _ = write!(view, "; down to {depth} segments");
    }
    if args.include_probes {
        view.push_str("; scan and fuzz probe endpoints included");
    }

    let follower = ctx.follower();
    let map = freshness(ctx.engine(), &counts, follower.as_ref());
    let shown = SitemapShown {
        view,
        hosts: totals.hosts,
        hidden_hosts: totals.hidden_hosts,
        hidden_nodes: totals.hidden_nodes,
        hidden_probes: totals.hidden_probes,
        nodes: totals.nodes,
        shown: totals.shown as u64,
        more: totals.more,
        folded: totals.folded,
        filter_cut: totals.filter_cut,
        map,
        backlog: counts.backlog_flows,
        follower: follower.as_ref().map(|f| f.state.as_str().to_owned()),
        unseen: totals.unseen,
        unseen_more: totals.unseen_more,
        unseen_cut: totals.unseen_cut,
        rows: totals.rows,
    };
    Ok(advise(
        ctx,
        args,
        &counts,
        follower.as_ref(),
        &shown,
        totals.first_command,
        scoped,
        (totals.bound.checks, totals.bound.stopped),
    ))
}

/// Every store read of `sitemap show`, in the one snapshot `conn` is (module
/// docs, "One snapshot"): the counts, the hosts, each host's nodes, the
/// operations of imported descriptions. Nothing in the reply comes from the
/// store after it, so the counts, the hosts and the rows are of one moment,
/// whatever the follower commits meanwhile. `flows` is the reader the
/// `--filter` lookups go through (none without a filter).
fn collect(
    ctx: &impl SitemapCtx,
    args: &SitemapShowArgs,
    conn: &teapot_store::annotate::Connection,
    flows: Option<&FlowReader>,
    source: &str,
    scoped: bool,
) -> Result<(sitemap::Counts, Totals), CommandError> {
    let counts = sitemap::counts(conn).map_err(|e| store_error(&e))?;
    snapshot::between_reads();
    let limit = args.limit as usize;
    let fold = if args.all { u32::MAX } else { args.fold };
    let filtering = flows.is_some();

    let mut totals = Totals {
        bound: FilterBound::new(ctx.clock()),
        ..Totals::default()
    };
    // bn-3hnr: no flow matches an operation nobody has seen, so a filtered
    // view has no unseen rows.
    let unseen = !filtering && api_docs::any(conn).map_err(|e| store_error(&e))?;
    let mut visited: HashSet<(String, String, u16)> = HashSet::new();
    let hosts_result = sitemap::visit_hosts(conn, args.host.as_deref(), &mut |row| {
        if unseen {
            visited.insert((row.scheme.clone(), row.host.to_ascii_lowercase(), row.port));
        }
        if filtering && totals.rows.len() >= limit {
            // Hosts past the limit are not searched: their nodes are not counted.
            totals.filter_cut = true;
            return false;
        }
        let hidden = scoped
            && if args.in_scope {
                row.in_scope == 0
            } else {
                !args.include_out_of_scope && row.in_scope == 0 && row.out_of_scope > 0
            };
        if hidden {
            totals.hidden_hosts += 1;
            totals.hidden_nodes += row.nodes;
            return true;
        }
        let before = totals.rows.len();
        let mut result = one_host(conn, flows, &row, args, source, fold, limit, &mut totals);
        if unseen && result.is_ok() {
            let origin = ApiHost {
                scheme: row.scheme.clone(),
                host: row.host.clone(),
                port: row.port,
            };
            let shown = totals.rows.len() > before;
            let scope = (!shown).then(|| host_scope(&row));
            result = unseen_rows(conn, &origin, args, limit, scope, &mut totals);
        }
        if let Err(e) = result {
            totals.error = Some(e);
            return false;
        }
        true
    });
    hosts_result.map_err(|e| store_error(&e))?;
    if let Some(error) = totals.error.take() {
        return Err(error);
    }
    if unseen && !(args.in_scope && scoped) {
        // Hosts that only a description names: never judged, so `unknown`.
        let api_hosts = api_docs::visit_hosts(conn, args.host.as_deref(), &mut |origin| {
            if visited.contains(&(
                origin.scheme.clone(),
                origin.host.to_ascii_lowercase(),
                origin.port,
            )) {
                return true;
            }
            match unseen_rows(conn, &origin, args, limit, Some("unknown"), &mut totals) {
                Ok(()) => !totals.unseen_cut,
                Err(e) => {
                    totals.error = Some(e);
                    false
                }
            }
        });
        api_hosts.map_err(|e| store_error(&e))?;
        if let Some(error) = totals.error.take() {
            return Err(error);
        }
    }

    Ok((counts, totals))
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the walk's inputs: the snapshot, the flow reader, the host, the arguments and the running totals; one host from walk to rows"
)]
fn one_host(
    conn: &teapot_store::annotate::Connection,
    flows: Option<&FlowReader>,
    row: &HostRow,
    args: &SitemapShowArgs,
    source: &str,
    fold: u32,
    limit: usize,
    totals: &mut Totals,
) -> Result<(), CommandError> {
    let under = Under {
        scheme: &row.scheme,
        host: &row.host,
        port: row.port,
        path: args.path.as_deref(),
    };
    // bn-slr6: `--limit` bounds the rows of the reply, every kind. The
    // host's own row takes one; the walk keeps one per node shown and per
    // directory that holds only nodes below `--depth`; what the layout adds
    // (directory and fold rows) is cut below.
    let budget = limit.saturating_sub(totals.rows.len());
    let mut walk = Walk::new(
        fold,
        args.depth.map(|d| d as usize),
        budget.saturating_sub(1),
    );
    let mut failure: Option<CommandError> = None;
    let walked = sitemap::visit_tree_order(conn, &under, &mut |slot| {
        if slot.probe && !args.include_probes {
            totals.hidden_probes += 1;
            return true;
        }
        if let Some(flows) = flows {
            if budget == 0 || !totals.bound.next() {
                totals.filter_cut = true;
                return false;
            }
            match has_matching_flow(flows, source, &slot.shape_key) {
                Ok(Some(true)) => {}
                Ok(Some(false)) => return true,
                Ok(None) => {
                    totals.filter_cut = true;
                    return true;
                }
                Err(e) => {
                    failure = Some(e);
                    return false;
                }
            }
        }
        if budget == 0 {
            walk.count_only(&slot.template);
        } else {
            walk.feed(slot);
        }
        true
    });
    if let Some(e) = failure {
        return Err(e);
    }
    walked.map_err(|e| store_error(&e))?;
    walk.finish();
    if walk.counted == 0 {
        return Ok(());
    }
    if budget == 0 {
        // No row is left for this host: its nodes are counted, not shown.
        totals.nodes += walk.counted;
        totals.more += walk.more;
        return Ok(());
    }

    let ids: Vec<i64> = walk.shown.iter().map(|s| s.id).collect();
    let mut nodes = BTreeMap::new();
    for chunk in ids.chunks(1000) {
        for node in sitemap::nodes_by_ids(conn, chunk).map_err(|e| store_error(&e))? {
            nodes.insert(node.id, node);
        }
    }
    let mut root = Tnode::default();
    for event in &walk.events {
        match event {
            Event::Node(i) => {
                let segs = segments(&walk.shown[*i].template);
                root.at(&segs).own.push(*i);
            }
            Event::Below(path, n) => root.at(path).below += n,
        }
    }
    for (path, hidden, hidden_nodes) in &walk.folds {
        root.at(path).fold = Some((*hidden, *hidden_nodes));
    }

    let name = host_label(&row.scheme, &row.host, row.port);
    let mut layout = Layout {
        host: row,
        host_name: name.clone(),
        nodes: &nodes,
        shown: &walk.shown,
        filter: &args.filter,
        rows: Vec::new(),
    };
    let mut host_row = layout.blank(HOST, 0, clip(&name), "/".to_owned());
    host_row.scope = Some(host_scope(row).to_owned());
    host_row.nodes = Some(walk.counted);
    layout.rows.push(host_row);
    // The root path `/` is a node of its own; its other children follow it.
    let mut path = Vec::new();
    for &i in &root.own {
        let node = layout.node_row(walk.shown[i].id, 1, "/", "/", &root);
        layout.rows.push(node);
    }
    for child in &root.children {
        layout.render(child, 1, Vec::new(), &mut path);
    }
    if let Some((hidden, hidden_nodes)) = root.fold {
        let command = fold_command(&row.host, "/", &args.filter);
        let mut fold_row = layout.blank(
            FOLD,
            1,
            format!(
                "  ... and {hidden} more ({command}{})",
                teapot_api::registry::redacted_note(command.is_redacted())
            ),
            "/".to_owned(),
        );
        fold_row.hidden = Some(hidden);
        fold_row.hidden_nodes = Some(hidden_nodes);
        fold_row.nodes = Some(hidden_nodes);
        (fold_row.command, fold_row.command_redacted) = command.runnable();
        layout.rows.push(fold_row);
    }

    // The rows past the budget go, in tree order; what they stood for is
    // counted in `more`.
    let mut dropped_nodes = 0;
    let mut more = walk.more;
    let mut folded = walk.folded;
    if layout.rows.len() > budget {
        for row in layout.rows.drain(budget..) {
            let below = row.below.unwrap_or(0);
            match row.kind.as_str() {
                NODE => {
                    dropped_nodes += 1;
                    more += 1 + below;
                }
                FOLD => {
                    let hidden = row.hidden_nodes.unwrap_or(0);
                    folded = folded.saturating_sub(hidden);
                    more += hidden;
                }
                _ => more += below,
            }
        }
    }
    totals.hosts += 1;
    totals.nodes += walk.counted;
    totals.shown += walk.shown.len() - dropped_nodes;
    totals.more += more;
    totals.folded += folded;
    if totals.first_command.is_none() {
        totals.first_command = layout.rows.iter().find_map(|r| r.flows_command.clone());
    }
    totals.rows.append(&mut layout.rows);
    Ok(())
}

/// Whether `template` is `path` or below it, segment by segment; a
/// placeholder on either side stands for any one segment.
fn under_path(template: &str, path: Option<&str>) -> bool {
    let Some(path) = path else { return true };
    let want = segments(path);
    let have = segments(template);
    want.len() <= have.len()
        && want
            .iter()
            .zip(&have)
            .all(|(w, h)| w == h || is_placeholder(w) || is_placeholder(h))
}

/// The row of an imported operation no node matches.
fn unseen_row(host_name: &str, op: &PlacedOp) -> SitemapRow {
    let label = path_of(
        &segments(&op.template)
            .iter()
            .map(|s| clip(s))
            .collect::<Vec<_>>(),
    );
    let tree = op.graphql.as_ref().map_or_else(
        || format!("  {label} (unseen)"),
        |field| format!("  {label} (unseen, {})", clip(field)),
    );
    let mut row = blank_row(UNSEEN, 1, tree, host_name.to_owned(), op.template.clone());
    row.method = Some(op.method.clone());
    row.operation.clone_from(&op.graphql);
    row.api_document = u64::try_from(op.document).ok();
    row
}

/// Adds the unseen rows of one origin (module docs). `host_scope` is the
/// scope of the host row to add first, when the host has no row yet.
fn unseen_rows(
    conn: &teapot_store::annotate::Connection,
    origin: &ApiHost,
    args: &SitemapShowArgs,
    limit: usize,
    host_scope: Option<&str>,
    totals: &mut Totals,
) -> Result<(), CommandError> {
    let mut ops = Vec::new();
    let mut failure = None;
    let visited = api_docs::visit_ops(conn, origin, &mut |op| {
        if !under_path(&op.template, args.path.as_deref()) {
            return true;
        }
        if totals.unseen_checks >= MAX_UNSEEN_CHECKS {
            totals.unseen_cut = true;
            return false;
        }
        totals.unseen_checks += 1;
        match api_docs::is_seen(conn, origin, &op) {
            Ok(true) => {}
            Ok(false) => ops.push(op),
            Err(e) => {
                failure = Some(e);
                return false;
            }
        }
        true
    });
    if let Some(e) = failure {
        return Err(store_error(&e));
    }
    visited.map_err(|e| store_error(&e))?;
    if ops.is_empty() {
        return Ok(());
    }
    let name = host_label(&origin.scheme, &origin.host, origin.port);
    let mut room = limit.saturating_sub(totals.rows.len());
    if let Some(scope) = host_scope {
        if room == 0 {
            totals.unseen_more += ops.len() as u64;
            return Ok(());
        }
        let mut host_row = blank_row(HOST, 0, clip(&name), name.clone(), "/".to_owned());
        host_row.scope = Some(scope.to_owned());
        host_row.nodes = Some(0);
        totals.rows.push(host_row);
        totals.hosts += 1;
        room -= 1;
    }
    let shown = ops.len().min(room);
    for op in &ops[..shown] {
        totals.rows.push(unseen_row(&name, op));
    }
    totals.unseen += shown as u64;
    totals.unseen_more += (ops.len() - shown) as u64;
    Ok(())
}

/// How current the map is, in words.
fn freshness(
    engine: bool,
    counts: &sitemap::Counts,
    follower: Option<&teapot_store::sitemap::FollowerStatus>,
) -> String {
    let w = counts.watermark;
    match (follower, counts.backlog_flows) {
        (Some(f), 0) => format!(
            "current: every flow up to {w} is folded (follower {})",
            f.state.as_str()
        ),
        (Some(f), b) => {
            let mut text = format!(
                "behind: {b} flows after flow {w} are not folded yet (follower {}",
                f.state.as_str()
            );
            if let Some(at) = f.waiting_on {
                let _ = write!(text, ", waiting on flow {at}, which is not ready");
            }
            text.push(')');
            text
        }
        (None, 0) => format!("current: every flow up to {w} is folded"),
        (None, b) if engine => format!(
            "behind: {b} flows after flow {w} are not folded yet (the site-map follower is not running)"
        ),
        (None, b) => format!(
            "behind: {b} flows after flow {w} are not folded; no engine runs, so they are folded when one starts"
        ),
    }
}

/// The `probes-hidden` advice: how many probe nodes were left out and the
/// command that shows them.
fn probes_advice(args: &SitemapShowArgs, hidden: u64) -> Advice {
    Advice::new(
        AdviceLevel::Info,
        "probes-hidden",
        format!(
            "{hidden} endpoints that only scan or fuzz requests reached, with no answer below 400, \
             are not shown (their flows are kept); `--include-probes` shows them"
        ),
    )
    .with_command(command(
        &SitemapShowArgs {
            include_probes: true,
            ..args.clone()
        },
        None,
        args.include_out_of_scope,
    ))
}

/// The advice about unseen rows (module docs).
fn unseen_advice(args: &SitemapShowArgs, shown: &SitemapShown) -> Vec<Advice> {
    let mut out = Vec::new();
    if shown.unseen > 0 {
        out.push(Advice::new(
            AdviceLevel::Info,
            "unseen",
            format!(
                "{} operations of imported API descriptions have no node in the map: no \
                 captured flow has reached them (the `unseen` rows)",
                shown.unseen
            ),
        ));
    }
    if shown.unseen_more > 0 {
        let wider = args.limit.saturating_mul(4).clamp(1, MAX_LIMIT);
        out.push(
            Advice::new(
                AdviceLevel::Info,
                "unseen-more",
                format!(
                    "{} more unseen operations are not shown: `--limit` {} bounds the rows",
                    shown.unseen_more, args.limit
                ),
            )
            .with_command(command(args, Some(wider), args.include_out_of_scope)),
        );
    }
    if shown.unseen_cut {
        out.push(Advice::new(
            AdviceLevel::Warn,
            "unseen-cut",
            format!(
                "{MAX_UNSEEN_CHECKS} imported operations were looked up in the map and the \
                 lookups stopped: more may be unseen; narrow with a host or --path"
            ),
        ));
    }
    out
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "what the advice is about: the call, the map, the follower, the answer and how --filter ended; one advice after another"
)]
fn advise(
    ctx: &impl SitemapCtx,
    args: &SitemapShowArgs,
    counts: &sitemap::Counts,
    follower: Option<&teapot_store::sitemap::FollowerStatus>,
    shown: &SitemapShown,
    first_command: Option<CommandLine>,
    scoped: bool,
    (checks, stopped): (u32, Option<FilterStop>),
) -> Reply<SitemapShown> {
    let mut reply = Reply::new(shown.clone());
    if shown.hidden_hosts > 0 {
        let what = if args.in_scope {
            "not judged in scope"
        } else {
            "judged out of scope"
        };
        let advice = Advice::new(
            AdviceLevel::Info,
            "hosts-hidden",
            format!(
                "{} hosts ({} nodes) are {what} and not shown; `--include-out-of-scope` shows them",
                shown.hidden_hosts, shown.hidden_nodes
            ),
        );
        reply = reply.advise(advice.with_command(command(
            &SitemapShowArgs {
                in_scope: false,
                ..args.clone()
            },
            None,
            true,
        )));
    }
    if shown.hidden_probes > 0 {
        reply = reply.advise(probes_advice(args, shown.hidden_probes));
    }
    if shown.more > 0 {
        let wider = (args.limit.saturating_mul(4)).clamp(
            u32::try_from(shown.shown + shown.more)
                .unwrap_or(MAX_LIMIT)
                .min(MAX_LIMIT),
            MAX_LIMIT,
        );
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "more",
                format!(
                    "{} more nodes are not shown: `--limit` {} bounds the rows of the reply, host, directory and fold rows included",
                    shown.more, args.limit
                ),
            )
            .with_command(command(args, Some(wider), args.include_out_of_scope)),
        );
    }
    reply = unseen_advice(args, shown)
        .into_iter()
        .fold(reply, Reply::advise);
    if shown.filter_cut {
        let why = match stopped {
            Some(FilterStop::Checks) => format!(", its bound of {FILTER_CHECKS},"),
            Some(FilterStop::Time) => format!(" in its time bound of {} s,", FILTER_TIME.as_secs()),
            None => " (a flow search hit its scan bound, or --limit was met)".to_owned(),
        };
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "filter-cut",
            format!(
                "--filter looked at {checks} nodes{why} and stopped: the counts are lower \
                 bounds; narrow with a host or --path"
            ),
        ));
    }
    if counts.backlog_flows > 0 {
        let advice = Advice::new(
            AdviceLevel::Warn,
            "sitemap-behind",
            format!(
                "the site map is behind: {} flows are not folded yet{}",
                counts.backlog_flows,
                if ctx.engine() {
                    follower.map_or(", and the follower is not running", |f| {
                        if f.waiting_on.is_some() {
                            ", the follower waits on a flow that is not ready"
                        } else {
                            ", the follower is working through them"
                        }
                    })
                } else {
                    "; no engine runs, so nothing folds them until one starts"
                }
            ),
        );
        reply = reply.advise(if ctx.engine() {
            advice.with_command("teapot proxy status")
        } else {
            advice
        });
    }
    if shown.shown == 0 && shown.hidden_hosts == 0 && shown.hidden_probes == 0 {
        let message = if counts.nodes == 0 {
            "the site map is empty: it fills as flows are captured".to_owned()
        } else if args.host.is_some() || args.path.is_some() || !args.filter.is_empty() {
            "no node matches this host, path and filter".to_owned()
        } else if scoped {
            "nothing to show".to_owned()
        } else {
            "the site map has no nodes in this view".to_owned()
        };
        reply = reply.advise(Advice::new(AdviceLevel::Info, "no-nodes", message));
    }
    with_next_shape(reply, &shown.rows, first_command)
}

fn with_next_shape(
    mut reply: Reply<SitemapShown>,
    rows: &[SitemapRow],
    next: Option<CommandLine>,
) -> Reply<SitemapShown> {
    let Some(next) = next else { return reply };
    if let Some(row) = rows
        .iter()
        .find(|row| row.flows_command.as_ref() == Some(&next) && row.tree.contains(" [shape "))
    {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "next-shape",
            format!(
                "The next command opens {} {}",
                row.method.as_deref().unwrap_or(""),
                row.tree.trim()
            ),
        ));
    }
    reply.next(next)
}

macro_rules! handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for SitemapShow {
            fn run(
                ctx: &$ctx,
                args: SitemapShowArgs,
            ) -> impl Future<Output = Result<Reply<SitemapShown>, CommandError>> + Send {
                ready(show(ctx, &args))
            }
        }
    };
}

handlers!(Offline);
impl Handler<EngineCtx> for SitemapShow {
    async fn run(
        ctx: &EngineCtx,
        args: SitemapShowArgs,
    ) -> Result<Reply<SitemapShown>, CommandError> {
        if args.wait && asupersync::Cx::current().is_some() {
            let target = open_reader(ctx)
                .ok()
                .and_then(|reader| sitemap::newest_flow(reader.connection()).ok())
                .unwrap_or(0);
            crate::discovery::caught_up(
                ctx.discovery.progress(),
                target,
                crate::discovery::SITEMAP_WAIT,
            )
            .await;
        }
        show(ctx, &args)
    }
}

#[cfg(test)]
mod tests;
