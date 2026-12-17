//! `sitemap show [host]`: types (plan 3.2, 7.1, 7.2).
//!
//! A tree of host, path and method with count, statuses, origins, sessions
//! seen and blocked/refused counts; `--filter`, `--in-scope` (the default
//! when the scope has entries, stated in the output), `--depth`. Each node
//! carries its shape key and the command that lists its flows. Offline.
//! Handlers: `teapot-engine::commands::sitemap`.
//!
//! # The tree
//!
//! The output is one flat list of rows ([`SitemapRow`]) in tree order, each
//! with its `depth`, so a text table and a JSON consumer read the same rows
//! (the nesting is in `depth` and `path`, not in nested objects). Order is
//! fixed: hosts by name, then port, then scheme; under a host, paths in tree
//! order (a path, then the paths below it, whole segments compared, so
//! `/a`, `/a/b`, `/a-b`), then methods, then the GraphQL operation. A path
//! that has several methods has one row per method (a node is a shape: a
//! method, a path template, and for GraphQL an operation). A directory that
//! has no node of its own and one child is joined with it on one row
//! (`/api/v1`), so a chain of segments is one line.
//!
//! # What bounds it
//!
//! - `--limit` (default 50): most rows of the reply, of every kind (host,
//!   `dir`, `fold` and node rows), so `--all` with `--depth` cannot make a
//!   reply longer than the limit. The nodes left out are counted in `more`
//!   with the command that shows the next page's worth (`--limit` larger).
//! - A directory with more than `--fold` (default 20) distinct literal
//!   children (a segment that is not a placeholder: `/users/alice`,
//!   `/users/bob`) shows the first ones and one `fold` row,
//!   `... and K more (teapot sitemap show <host> --path <dir> --all)`, with K
//!   exact; placeholders (`{id}`) are never folded. `--all` shows every
//!   child. JSON has the same rows: the node rows of folded children are not
//!   in the list; `folded` is how many there are.
//! - `--depth N`: nodes with more than N path segments are not shown; the row
//!   of their directory at depth N says how many are `below`.
//! - A huge map (100,000 nodes) is walked one row at a time with only the
//!   bounded columns of a node, and full rows are read for the nodes shown:
//!   memory is a function of `--limit`, not of the map.
//!
//! # Scope
//!
//! With scope entries the default view hides the hosts judged out of scope
//! (every node of the host out of scope when its last flow was folded) and
//! says how many and how to show them (`--include-out-of-scope`); a host
//! never judged is shown with scope `unknown`, not as in scope. `--in-scope`
//! shows only the hosts judged in scope. With no scope entries every host
//! is shown with scope `unknown`.
//!
//! # Probes
//!
//! A scan or a fuzz job sends injected paths (`/..%2F..%2Fetc%2Fpasswd`),
//! and each new path is a node of the map. By default the view leaves out
//! the probe nodes: those that only scan and fuzz requests reached and that
//! got no answer below 400 (a 4xx or 5xx, or none), so they found nothing.
//! It counts them in `hidden_probes` and says how to show them
//! (`--include-probes`). A node that the proxy, the crawler or a replay
//! reached, or where a probe got a 1xx to 3xx answer, is always shown. The
//! flows stay in the store and in `flows list`.
//!
//! # Unseen operations
//!
//! Operations of the API descriptions `api import` stored, that no node of
//! the map matches, are `unseen` rows (bn-3hnr, notes/m6-5-layout.md). They
//! come after their host's tree, one row each, with the method and the path
//! as the description spells it, and `(unseen)` in the tree text; a host
//! that only a description names gets its own host row, after the hosts of
//! the map. A node matches an operation when it has the same scheme, host,
//! port and method and the same path segments, a placeholder of the
//! description standing for any one segment; a GraphQL field matches a node
//! of its endpoint whose requests selected that field at the root (`query
//! user`, `mutation login`; bn-2nui7): the operation's name is the client's
//! own label and does not count. A node captured before schema version 25
//! lists no fields, so its imported fields show as unseen until a request
//! is captured again. The rows are read
//! at show time: the map itself holds only what was seen.
//!
//! `--host` and `--path` apply to them; `--depth` and folding do not (they
//! are a list, not a tree). A host hidden by scope hides its unseen rows
//! too; a host that only a description names was never judged, so its
//! scope is `unknown` and `--in-scope` leaves it out. `--filter` leaves them out: no flow matches an
//! operation nobody has seen. They take room under `--limit` as other rows
//! do; what does not fit is counted in `unseen_more`. At most
//! [`MAX_UNSEEN_CHECKS`] operations are looked up in one call;
//! `unseen_cut` says when that bound stopped the lookups.
//!
//! # Credentials
//!
//! A node holds no parameter values, so the command shows none (`params
//! list` has the sample values and `--values`); path segments are shown as
//! the template reads them. Hosts, paths, operation names and content types
//! come from the target: text output escapes every one (every character
//! that is not plain ASCII too, `CommandSpec::ascii_text`) and clips a long
//! segment ([`LABEL_CLIP`]); JSON keeps the raw strings.
//!
//! Owner: bn-ybs6 (M4, notes/m4-layout.md).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction};

/// Most node rows `--limit` accepts.
pub const MAX_LIMIT: u32 = 10_000;

/// The default for `--limit`.
pub const DEFAULT_LIMIT: u32 = 50;

/// The default for `--fold`: literal children of one directory shown before
/// the rest are folded.
pub const DEFAULT_FOLD: u32 = 20;

/// Longest path segment, operation or host shown in a text label, in
/// characters; the rest is cut with `~` (JSON has the whole value).
pub const LABEL_CLIP: usize = 48;

/// `kind` of a host row.
pub const HOST: &str = "host";
/// `kind` of a directory row: a path with nodes below it and none of its own.
pub const DIR: &str = "dir";
/// `kind` of a node row.
pub const NODE: &str = "node";
/// `kind` of the row that stands for the children left out of a directory.
pub const FOLD: &str = "fold";
/// `kind` of an imported operation no node matches (bn-3hnr).
pub const UNSEEN: &str = "unseen";

/// Most imported operations one `sitemap show` looks up in the map
/// (bn-3hnr): each is one indexed query.
pub const MAX_UNSEEN_CHECKS: u32 = 20_000;

/// Arguments of `teapot sitemap show`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "these are independent command-line switches"
)]
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SitemapShowArgs {
    /// Only this host (any scheme and port), as `sitemap show` lists it.
    #[serde(default)]
    pub host: Option<String>,
    /// Only this path template and what is below it (`/api`): a directory as
    /// the tree shows it, with placeholders as written (`/orders/{id}`).
    #[serde(default)]
    pub path: Option<String>,
    /// Only the nodes with a flow that matches this filter (the flow filter
    /// language; terms are joined with a space and every one must match):
    /// the words after HOST, or `--filter`.
    /// Each node is looked up with `<filter> shape:<key>`: the number of
    /// nodes checked is bounded and a result cut by it says so.
    #[serde(default)]
    pub filter: Vec<String>,
    /// Show only nodes with at most this many path segments.
    #[serde(default)]
    pub depth: Option<u32>,
    /// Most rows of the reply (host, directory, fold and node rows), 1 to
    /// 10000.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Literal children of a directory shown before the rest are folded
    /// into one line; at least 1.
    #[serde(default = "default_fold")]
    pub fold: u32,
    /// Do not fold: show every child of every directory (still bounded by
    /// `--limit`).
    #[serde(default)]
    pub all: bool,
    /// Show only the hosts judged in scope. The default, when the scope has
    /// entries, is to hide the hosts judged out of scope.
    #[serde(default)]
    pub in_scope: bool,
    /// Show the hosts judged out of scope too.
    #[serde(default)]
    pub include_out_of_scope: bool,
    /// Show the probe nodes too: the endpoints that only scan and fuzz
    /// requests reached and that got no answer below 400.
    #[serde(default)]
    pub include_probes: bool,
    /// Wait up to five seconds for the running engine's map to fold the flows already stored.
    #[serde(default)]
    pub wait: bool,
    /// Columns to show in text (the global `--fields`).
    #[serde(default)]
    pub fields: Vec<String>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

const fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

const fn default_fold() -> u32 {
    DEFAULT_FOLD
}

/// What an empty argument object deserializes to.
impl Default for SitemapShowArgs {
    fn default() -> Self {
        Self {
            host: None,
            path: None,
            filter: Vec::new(),
            depth: None,
            limit: DEFAULT_LIMIT,
            fold: DEFAULT_FOLD,
            all: false,
            in_scope: false,
            include_out_of_scope: false,
            include_probes: false,
            wait: false,
            fields: Vec::new(),
        }
    }
}

/// One row of the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SitemapRow {
    /// `host`, `dir`, `node`, `fold` or `unseen`.
    pub kind: String,
    /// Indent level of the row in the tree: 0 for a host.
    pub depth: u32,
    /// The row as text lays the tree out: indented, a long segment cut with
    /// `~`. Target text: escaped before it reaches a terminal.
    pub tree: String,
    /// The host as `scheme://host[:port]` (the port only when it is not the
    /// scheme's). Target text.
    pub host: String,
    /// The whole path of the row: the template of a node, the directory of
    /// a `dir` or `fold` row; `/` for a host row. Never cut. Target text.
    pub path: String,
    /// For a node or an unseen row: the method.
    pub method: Option<String>,
    /// For a node: the GraphQL operation name of its shape, when it has one.
    /// For an unseen row: the GraphQL field (`query user`). Target text.
    pub operation: Option<String>,
    /// For a node: its shape key (`s1-...`).
    pub shape_key: Option<String>,
    /// For a node: the command that lists its flows.
    pub flows_command: Option<crate::registry::CommandLine>,
    /// For a node: flows that got their own answer.
    pub count: Option<u64>,
    /// For a node: refused flows of this shape.
    pub refused: Option<u64>,
    /// For a node: challenged flows of this shape.
    pub blocked: Option<u64>,
    /// For a node: status code to flows.
    pub statuses: Option<BTreeMap<String, u64>>,
    /// For a node: response media types seen. Target text.
    pub content_types: Vec<String>,
    /// For a node: origins seen (`proxy`, `crawl`, ...).
    pub origins: Vec<String>,
    /// For a node: session names seen.
    pub sessions: Vec<String>,
    /// For a node: the id of the first flow folded into it, and the last;
    /// null once deleted.
    pub first_flow: Option<u64>,
    /// See [`SitemapRow::first_flow`].
    pub last_flow: Option<u64>,
    /// For a node: when its first and last flows started, as RFC 3339.
    pub first_at: Option<String>,
    /// See [`SitemapRow::first_at`].
    pub last_at: Option<String>,
    /// `in`, `out`, `mixed` or `unknown`: for a node whether it was in scope
    /// at its last fold (`unknown`: never judged, or no scope), for a host
    /// what its nodes say.
    pub scope: Option<String>,
    /// For a host, `dir` or `fold` row: the nodes at or below it that the
    /// view counts (before `--limit` and folding).
    pub nodes: Option<u64>,
    /// For a `dir` or node row: nodes below it left out by `--depth`.
    pub below: Option<u64>,
    /// For a `fold` row: the children left out.
    pub hidden: Option<u64>,
    /// For a `fold` row: the nodes below them.
    pub hidden_nodes: Option<u64>,
    /// For a `fold` row: the command that shows them.
    pub command: Option<crate::registry::CommandLine>,
    /// The filter in `command` was recorded (user information or a
    /// secret value masked): it is not the call as typed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command_redacted: bool,
    /// For an unseen row: the ID of the API description that names it (the
    /// lowest, when several do).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_document: Option<u64>,
}

/// The result of `sitemap show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SitemapShown {
    /// What the view is, in words: which hosts it holds and why.
    pub view: String,
    /// Host rows shown.
    pub hosts: u64,
    /// Hosts left out because they are judged out of scope (or, with
    /// `--in-scope`, not judged in scope).
    pub hidden_hosts: u64,
    /// Nodes of those hosts.
    pub hidden_nodes: u64,
    /// Probe nodes left out (shown with `--include-probes`): endpoints that
    /// only scan and fuzz requests reached and that got no answer below 400.
    /// Counted in the hosts shown, under `--path` and `--depth`.
    #[serde(default)]
    pub hidden_probes: u64,
    /// Nodes the view holds: the shown hosts' nodes that pass `--path`,
    /// `--filter` and `--depth`.
    pub nodes: u64,
    /// Node rows shown.
    pub shown: u64,
    /// Nodes left out by `--limit` (with `--depth`, the nodes below a row
    /// that was left out too).
    pub more: u64,
    /// Nodes left out by folding.
    pub folded: u64,
    /// True when `--filter` stopped checking nodes at its bound: `nodes`
    /// and what follows are then a lower bound.
    pub filter_cut: bool,
    /// How current the site map is: the watermark and what is behind it.
    pub map: String,
    /// Flows not folded into the map yet.
    pub backlog: u64,
    /// The follower's state with a running engine; null without one.
    pub follower: Option<String>,
    /// Unseen rows shown: imported operations no node matches.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unseen: u64,
    /// Unseen operations left out by `--limit`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unseen_more: u64,
    /// True when [`MAX_UNSEEN_CHECKS`] stopped the lookups: more imported
    /// operations may be unseen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unseen_cut: bool,
    /// The rows.
    pub rows: Vec<SitemapRow>,
}

/// `teapot sitemap show`.
#[derive(Debug)]
pub struct SitemapShow;

impl Command for SitemapShow {
    type Args = SitemapShowArgs;
    type Output = SitemapShown;
    const SPEC: CommandSpec = CommandSpec::new(
        "sitemap.show",
        "Show the site map as a tree: hosts, paths, methods and what was seen at each",
        "sitemap",
    )
    .about(
        "Shows the endpoints the proxy, the crawler and replays have seen, as a tree \
         of host, then path, then method. A path is a template: `/orders/{id}` is every \
         `/orders/7`. Each node has its flow count, status codes, origins (`proxy`, \
         `crawl`, ...), sessions, and how many flows were `blocked` (challenged) or \
         `refused`; with `--json` it also has its shape key and the command that lists \
         its flows (`teapot flows list shape:<key>`). The view is bounded: \
         `--limit` rows in all, directory and fold rows included (the rest is \
         counted and the next command is given), a \
         directory with more than `--fold` literal children (`/users/alice`, \
         `/users/bob`) shows the first ones and one line that says how many more \
         there are and how to show them, and `--depth` cuts deep paths. With scope \
         entries, hosts judged out of scope are hidden and counted (`--include-out-of-scope` \
         shows them); a host never judged is `unknown`. Endpoints that only scan and fuzz \
         requests reached and that got no answer below 400 (probe paths that found \
         nothing) are hidden and counted (`--include-probes` shows them); their flows \
         are kept. A flow filter keeps the nodes that \
         have a flow matching it: the words after HOST, as `flows list` takes them, or \
         `--filter` (the form to use with no HOST); both forms add terms. A node holds no parameter values; `params \
         list` has those. Operations of imported API descriptions (`api import`) that no \
         node matches are listed after their host as `unseen` rows. \
         Hosts, paths and names come from the target and are escaped. \
         With a running engine the answer says how far behind the map is; without one \
         it is read from the store. Read-only.",
    )
    .rows_field("rows")
    .columns(&[
        "tree", "method", "count", "statuses", "origins", "sessions", "blocked", "refused",
        "scope",
    ])
    .ascii_text()
    .args(&[
        ArgHint::positional("host").value_name("HOST"),
        ArgHint::flag("path").value_name("PATH"),
        ArgHint::positional("filter").value_name("FILTER").also_flag().redact(Redaction::Filter),
        ArgHint::flag("depth").value_name("N"),
        ArgHint::flag("limit").short('n'),
        ArgHint::flag("fold").value_name("N"),
    ])
    .examples(&[
        Example::new("The whole map, in the order it is kept", "teapot sitemap show"),
        Example::new("One host", "teapot sitemap show app.example.test"),
        Example::new("One directory, every child", "teapot sitemap show app.example.test --path /api --all"),
        Example::new("As JSON for an agent", "teapot sitemap show --json"),
        Example::new("Only endpoints that returned a server error", "teapot sitemap show --filter status:5xx"),
        Example::new("One host's endpoints that returned a server error", "teapot sitemap show app.example.test status:5xx"),
        Example::new("Two levels deep", "teapot sitemap show --depth 2"),
    ])
    .workflow(&[
        Example::new("Read the map", "teapot sitemap show app.example.test --json").output(
            r#"{"sitemap":{"view":"all hosts","hosts":1,...,"rows":[{"kind":"host",...},{"kind":"node","depth":1,"tree":"/api/orders/{id}","method":"GET","shape_key":"s1-0123456789abcdef0123456789abcdef","flows_command":"teapot flows list shape:s1-0123456789abcdef0123456789abcdef","count":12,...}]},"advice":[...]}"#,
        ),
        Example::new("List one endpoint's flows", "teapot flows list shape:s1-0123456789abcdef0123456789abcdef"),
    ]);
}
