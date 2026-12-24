//! Compile a filter tree (teapot-core `filter::ast`) to SQL over `flows`.
//!
//! Owner: bn-55p.
//!
//! The in-memory evaluator (`teapot_core::filter::eval`) is the definition of
//! what a filter means. SQL cannot always answer exactly what it answers: a
//! column may be missing (a header value), lossy (a non-UTF-8 path is stored
//! with U+FFFD), or not yet filled (the full-text index lags capture). So every
//! node compiles to **two** SQL conditions over one `flows` row:
//!
//! - `maybe`: true for every row the evaluator could match. Never false for a
//!   match (an over-approximation is fine, an under-approximation is a bug).
//! - `sure`: true only for rows the evaluator does match. Never true for a
//!   non-match.
//!
//! A query selects `WHERE maybe`, accepts rows where `sure` holds, and runs the
//! evaluator ([`teapot_core::filter::eval::Matcher`]) on the rest (the
//! "residual"; `crate::query`). Composition keeps both properties:
//! `maybe(a and b) = maybe(a) and maybe(b)`, `sure(a and b) = sure(a) and
//! sure(b)`, the same for `or`, and `not` swaps them: `maybe(not a) = not
//! sure(a)`, `sure(not a) = not maybe(a)`. Every fragment is two-valued (never
//! SQL NULL), so `not` is exact. A filter is [`CompiledFilter::is_exact`] when
//! the two are the same text: no row needs the evaluator.
//!
//! **Values are always bound parameters** (`?N`), never written into the
//! statement: filter text is hostile input. The statement text is made only of
//! the fixed fragments in this file. FTS5 query strings are built with
//! [`crate::index::fts_match`] (its trigrams quoted and joined by `AND`, quotes doubled) or, for
//! body text, [`crate::index::fts_body_match`] (one quoted phrase, quotes doubled) and bound too.
//!
//! # What each term compiles to
//!
//! The columns and their relation to the evaluator, settled here (bn-55p):
//!
//! | Term | `sure` / `maybe` | Why not always exact |
//! |---|---|---|
//! | `method:` | `method IS ?` (index), then `COLLATE BINARY`: exact | methods are case-sensitive on the wire; the column is `NOCASE` |
//! | `status:` | `status` comparisons: exact | |
//! | `host:` plain | `host_rev` index range: exact. `host:example.com` is `example.com` and its subdomains, so the reversed host (`moc.elpmaxe` and `moc.elpmaxe.*`) is a range; trailing dots are trimmed as the evaluator does | a flow with no destination: the evaluator falls back to the target or `Host` header, so the row is unknown |
//! | `host:` glob | `LIKE` on `host` (literal prefix) or reversed on `host_rev` (literal suffix): exact, ASCII case folded as the evaluator | as above |
//! | `scheme:`, `port:` | destination columns: exact | as above |
//! | `path:` plain | `path = p OR path in [p/, p0)`: a prefix ending on a segment boundary, case-sensitive: exact | a path with U+FFFD may be a non-UTF-8 target (the evaluator has no path then), and an empty one was recorded before bn-sqkk7 for `http://host` (the evaluator says `/` or `*`): unknown |
//! | `path:` glob | `GLOB` with `?` and `[` escaped (only `*` is a wildcard): exact | as above |
//! | `type:` | `res_content_type` (lower-cased media type): `instr`/`LIKE`: exact | U+FFFD as above; a NULL column is an empty media type when the response has a `Content-Type` of only parameters, so a pattern that matches `""` is unknown there |
//! | `size:` | `req_size`/`res_size`; a message with no body is size 0; the response must exist (`messages` row): exact | |
//! | `time:` | `duration_ns` (response body end minus request start, ns) against the evaluator's whole microseconds: exact | |
//! | `is:intercepted/replay/error` | `state`, `origin` (Replay only), `error`: exact | |
//! | `is:websocket` | `websocket = 1` sure; `status 101` maybe | the `Upgrade` header is not a column |
//! | `is:tls` | `https` sure; TLS facts in the connection JSON maybe | a hostile JSON shape is decided by the evaluator |
//! | `is:challenge` | `flow_tags` row `challenge` (whole value, case kept): exact | |
//! | `shape:<key>` | `maybe` only: the key's node in `sitemap_nodes` gives scheme, host, port and method, looked up first and read through `flows_host` (below); `sure` is false (bn-ybs6, bn-2epn) | the shape also holds the path template and the parameter names, which only `teapot_core::shape` reads, so the evaluator decides every candidate row |
//! | `has:response/body` | `messages` rows: exact | |
//! | `tag:`, `session:` | `flow_tags` / `session` with `LIKE`: exact (whole value, ASCII case folded) | |
//! | bare word, `body:` text | FTS5: a body hit (`body_text`, one phrase on a `detail = full` table since schema version 24, bn-3mos) is exact on covered bodies at any length; a URL hit (`flow_text`) is exact for a 3-character needle and a trigram superset beyond. A confirmed hit on a distinct header line is exact | the backlog and partially indexed or cut bodies remain unknown; a needle with a newline or U+FFFD is confirmed in memory. Needles of 1–2 characters, over 1,024 bytes, or with NUL are evaluated in memory |
//! | `url:` | lower-cased FTS5 superset | URLs are matched case-sensitively by the evaluator |
//! | `header:`, `has:cookie` | exact name, value and side tests against the shared header dictionary | flows still in the backlog are evaluated in memory |
//! | any `~/regex/` | unknown (narrowed where cheap: a body regex needs a body) | SQLite has no regex |
//! | `in:scope` | compiled with [`compile_with_scope`] and a non-empty scope: `maybe` is "has a destination", `sure` is false, so the evaluator decides each row in memory with the same scope (bn-1dh, no column); with [`compile`] or an empty scope: false, exact | scope changes at any time and every wire name of the row decides, so a stored flag would need a recompute on each change; narrowing `maybe` by the entries' hosts is a later step |
//! | `noise:`, `is:noise` | `flows.noise`, the class the writer stored at capture; `none` also matches NULL (not classified yet): exact | |
//! | `has:finding` | `flows.id IN` the set of `evidence`-role flows of `finding_evidence` ([`crate::findings::HAS_FINDING_SET`], its `(flow, role)` index): exact; the evaluator's store context answers per flow from the same rows (bn-2xvu) | |
//!
//! # Index-backed terms are one set
//!
//! The `maybe` of an index-backed term is `flows.id IN m`, where `m` is one
//! materialized set: the FTS hits and the flows the index does not cover,
//! unioned. SQLite walks such a set in id order, so a list ordered by id
//! reads its rows in order and stops at the page's end. Written as `hits OR
//! not covered`, the same condition became a `MULTI-INDEX OR` that fetched
//! and sorted every candidate row before the first page (bn-qui).
//!
//! # Shapes through the host index
//!
//! `shape:<key>` keeps a row when the key's node (scheme `s`, host `h`,
//! port `p`, method `m`) could be its shape, and keeps every row when the
//! key has no node yet. Read per row from `sitemap_nodes`, that condition
//! read every flow, or every flow the rest of the filter's index gave: one
//! `sitemap show --filter` check took 0.57 s on 1,000,000 flows (bn-2epn,
//! notes/m4-perf.md). So the reader looks the node up first, in the
//! transaction the query runs in ([`look_up_shapes`]), and the term becomes
//! one set ([`Builder::set`]) of exactly the rows the per-row condition
//! keeps:
//!
//! - `flows.host` from `h` up to `h || '/'` in the column's `NOCASE` order,
//!   read through `flows_host` (`INDEXED BY`: with no `sqlite_stat1` the
//!   planner prefers the method index), then the per-row test itself:
//!   `rtrim(lower(host), '.') = h COLLATE NOCASE` and `scheme`, `port`,
//!   `method IS`. The range holds every host the test passes: `h` followed
//!   by dots only.
//! - The odd rows, whatever the node says: an oversized or non-ASCII host or
//!   method (the key writes those cut, escaped or folded beyond ASCII), and a
//!   host with no method (the per-row test was NULL there, which kept the
//!   row), and a host the key writes other than lower-cased without trailing
//!   dots (two trailing dots, `127.1`, `[::1]`, a port: bn-iq7y; the host
//!   `core::shape::canonical_host` gives is compared with it, so canonical
//!   addresses stay out). No index finds them, so they are read once per lookup from the
//!   two covering indexes ([`odd_rows`]; a `FlowReader` keeps them while the
//!   database does not change) and bound as ids; past [`MAX_ODD_IDS`] each
//!   statement reads them itself.
//!
//! A key with no node keeps every row with a destination, as before. The
//! test `shape_sets_equal_the_per_row_condition` (`crate::query::tests`)
//! compares both forms over projects with mixed case, trailing dots, IDN
//! and non-ASCII hosts, non-default ports, odd methods and oversized rows.

use std::collections::HashMap;
use std::fmt::Write as _;

use rusqlite::types::Value;
use teapot_core::filter::Filter;
use teapot_core::filter::ast::{
    BodyTerm, BodyTest, CmpOp, Compare, Expr, ExprKind, HasFlag, HeaderTerm, IsFlag, NoiseTerm,
    Pattern, Side, SizeTerm, StatusTest, StrField, StrTerm, StrTest, Term, TextTerm,
};
use teapot_core::filter::fields::REFUSED_PREFIX;
use teapot_core::flow::{FlowHttpVersion, FlowProtocol, FlowState, Origin, Scheme};
use teapot_core::noise::NoiseClass;
use teapot_core::scope::Scope;
use teapot_core::shape::canonical_host;

use crate::index::{
    BACKLOG_SQL, NOT_COVERED_SQL, fts_body_is_exact, fts_body_match, fts_is_exact, fts_match,
};

/// The recorded request version, with the same fallback as
/// `Flow::request_http_version`. Compare the lossless start-line BLOB directly
/// and return only known names. `(flow_id, kind)` is unique and indexed.
pub(crate) const REQUEST_HTTP_VERSION: &str = "coalesce(flows.http_version, (SELECT CASE m.version \
     WHEN CAST('HTTP/1.0' AS BLOB) THEN 'HTTP/1.0' \
     WHEN CAST('HTTP/1.1' AS BLOB) THEN 'HTTP/1.1' \
     WHEN CAST('HTTP/2' AS BLOB) THEN 'HTTP/2' END \
     FROM messages AS m WHERE m.flow_id = flows.id AND m.kind = 'request' \
     AND m.method IS NOT NULL AND m.target IS NOT NULL))";

/// The `host_rev` column value for a host: ASCII lower-cased, then reversed
/// character by character. The writer stores it beside `host`; the compiler
/// turns `host:example.com` into a range over it.
#[must_use]
pub fn host_key(host: &str) -> String {
    host.to_ascii_lowercase().chars().rev().collect()
}

/// A compiled filter: the two conditions of the module docs, the common table
/// expressions they use, and the parameters they bind (`?1` to `?n`).
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledFilter {
    with: String,
    maybe: Sql,
    sure: Sql,
    params: Vec<Value>,
}

impl CompiledFilter {
    /// `WITH ...` naming the sets the conditions use, followed by a space; or
    /// empty. Goes before the `SELECT`.
    #[must_use]
    pub fn with_clause(&self) -> &str {
        &self.with
    }

    /// The condition no match fails (`WHERE`).
    #[must_use]
    pub fn maybe(&self) -> &str {
        self.maybe.text()
    }

    /// The condition only matches pass.
    #[must_use]
    pub fn sure(&self) -> &str {
        self.sure.text()
    }

    /// The parameter values, `?1` first.
    #[must_use]
    pub fn params(&self) -> &[Value] {
        &self.params
    }

    /// True when SQL answers exactly: no row needs the evaluator.
    #[must_use]
    pub fn is_exact(&self) -> bool {
        self.maybe == self.sure
    }

    /// True when no row can match.
    #[must_use]
    pub fn matches_nothing(&self) -> bool {
        self.maybe == Sql::False
    }

    /// The full statement text, for tests and `EXPLAIN`: every fragment, so a
    /// test can check that no filter value is in it.
    #[must_use]
    pub fn statement_text(&self) -> String {
        format!("{}{} | {}", self.with, self.maybe(), self.sure())
    }
}

/// The hosts a key may write other than lower-cased without trailing dots
/// (bn-iq7y): a host ending in a dot, with a port or brackets, or whose last
/// label is a number or starts `0x` (an address `core::names` rewrites).
/// More than the hosts that differ (a canonical dotted quad ends in a
/// digit), so [`odd_rows`] checks each distinct one with
/// `core::shape::canonical_host`; the per-statement form ([`ODD_ROWS`]) keeps
/// them all.
macro_rules! host_candidates {
    () => {
        "(flows.host GLOB '*.' OR instr(flows.host, ':') > 0 \
         OR instr(flows.host, '[') > 0 OR instr(flows.host, ']') > 0 \
         OR flows.host GLOB '*[0-9]' OR flows.host GLOB '0[xX]*' OR flows.host GLOB '*.0[xX]*')"
    };
}
pub(crate) const HOST_CANDIDATES: &str = host_candidates!();

/// Every row a node's narrowing keeps whatever the node says (module docs,
/// "Shapes through the host index"): a host or method the key may write
/// cut, escaped or case-folded beyond ASCII (over 255 or 32 characters, or a
/// character outside space..`~`), a host with no method, or a host the key
/// may write otherwise than lower-cased without trailing dots
/// ([`HOST_CANDIDATES`]).
const ODD_ROWS: &str = concat!(
    "(length(flows.host) > 255 OR flows.host GLOB '*[^ -~]*' \
     OR length(flows.method) > 32 OR flows.method GLOB '*[^ -~]*' \
     OR (flows.host IS NOT NULL AND flows.method IS NULL) OR ",
    host_candidates!(),
    ")"
);
/// [`ODD_ROWS`] read through the two covering indexes, not the table: a
/// scan of each, once per lookup ([`odd_rows`]).
const ODD_ROWS_BY_INDEX: &str = "SELECT id FROM flows INDEXED BY flows_host \
     WHERE length(flows.host) > 255 OR flows.host GLOB '*[^ -~]*' \
     UNION ALL SELECT id FROM flows INDEXED BY flows_method \
     WHERE length(flows.method) > 32 OR flows.method GLOB '*[^ -~]*' \
     UNION ALL SELECT id FROM flows INDEXED BY flows_method \
     WHERE flows.method IS NULL AND flows.host IS NOT NULL";

/// Most odd rows ([`ODD_ROWS`]) bound into a statement as ids; with more,
/// each statement finds them itself (a scan per statement: slower, never
/// wrong).
pub const MAX_ODD_IDS: usize = 1_000;

/// A `shape:<key>` node's destination and method, as `sitemap_nodes` holds
/// them (bound as read, so a comparison sees the stored types).
#[derive(Debug, Clone, PartialEq)]
pub struct ShapeNode {
    /// `sitemap_nodes.scheme`.
    pub scheme: Value,
    /// `sitemap_nodes.host`.
    pub host: Value,
    /// `sitemap_nodes.port`.
    pub port: Value,
    /// `sitemap_nodes.method`.
    pub method: Value,
}

/// The rows no node narrows away ([`ODD_ROWS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OddRows {
    /// Their ids, at most [`MAX_ODD_IDS`] (usually none).
    Ids(Vec<i64>),
    /// More than [`MAX_ODD_IDS`]: each statement reads them itself.
    Many,
}

/// The `shape:` keys of a filter looked up before it is compiled
/// ([`look_up_shapes`]).
#[derive(Debug, Clone, PartialEq)]
pub struct ShapeLookup {
    /// Each key's node, `None` when the site map has none.
    pub nodes: HashMap<String, Option<ShapeNode>>,
    /// The odd rows; read only when some key has a node.
    pub odd: OddRows,
}

/// The keys of `filter`'s `shape:` terms, each once, in order.
#[must_use]
pub fn shape_keys(filter: &Filter) -> Vec<&str> {
    fn walk<'f>(expr: &'f Expr, out: &mut Vec<&'f str>) {
        match &expr.kind {
            ExprKind::And(items) | ExprKind::Or(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            ExprKind::Not(inner) => walk(inner, out),
            ExprKind::Term(Term::Shape(key)) => {
                if !out.contains(&key.as_str()) {
                    out.push(key);
                }
            }
            ExprKind::Term(_) => {}
        }
    }
    let mut out = Vec::new();
    if let Some(root) = &filter.root {
        walk(root, &mut out);
    }
    out
}

/// Looks up the nodes of `filter`'s `shape:` keys in `conn`.
///
/// The odd rows come from `odd`, only when some key has a node. Run it in
/// the transaction the query runs in, so both see the same rows. `None` for
/// a filter with no `shape:` term.
///
/// # Errors
///
/// SQLite errors.
pub fn look_up_shapes(
    conn: &rusqlite::Connection,
    filter: &Filter,
    odd: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<OddRows>,
) -> rusqlite::Result<Option<ShapeLookup>> {
    let keys = shape_keys(filter);
    if keys.is_empty() {
        return Ok(None);
    }
    let mut stmt = conn.prepare_cached(
        "SELECT scheme, host, port, method FROM sitemap_nodes WHERE shape_key = ?1",
    )?;
    let mut nodes = HashMap::new();
    for key in keys {
        let mut rows = stmt.query([key])?;
        let node = match rows.next()? {
            Some(r) => Some(ShapeNode {
                scheme: r.get(0)?,
                host: r.get(1)?,
                port: r.get(2)?,
                method: r.get(3)?,
            }),
            None => None,
        };
        nodes.insert(key.to_owned(), node);
    }
    let odd = if nodes.values().any(Option::is_some) {
        odd(conn)?
    } else {
        OddRows::Ids(Vec::new())
    };
    Ok(Some(ShapeLookup { nodes, odd }))
}

/// Reads the odd rows ([`ODD_ROWS`]): one scan of the `flows_host` and
/// `flows_method` indexes.
///
/// # Errors
///
/// SQLite errors.
pub fn odd_rows(conn: &rusqlite::Connection) -> rusqlite::Result<OddRows> {
    let mut stmt = conn.prepare_cached(&format!("{ODD_ROWS_BY_INDEX} LIMIT ?1"))?;
    // A row can be odd in each of the three parts, so read up to three
    // times the bound before the repeats go; one more says "cut".
    let most = MAX_ODD_IDS.saturating_mul(3);
    let mut ids: Vec<i64> = stmt
        .query_map([i64::try_from(most + 1).unwrap_or(i64::MAX)], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let cut = ids.len() > most;
    ids.sort_unstable();
    ids.dedup();
    if cut || ids.len() > MAX_ODD_IDS {
        return Ok(OddRows::Many);
    }
    // Rows whose host the key writes differently (bn-iq7y): the candidates'
    // distinct hosts (the index groups them without regard to case), each
    // against the host the key would carry. Over-long and non-ASCII hosts
    // are odd already.
    let mut hosts = conn.prepare_cached(&format!(
        "SELECT flows.host FROM flows INDEXED BY flows_host \
         WHERE ({HOST_CANDIDATES}) AND length(flows.host) <= 255 \
         AND flows.host NOT GLOB '*[^ -~]*' GROUP BY flows.host"
    ))?;
    let differing: Vec<String> = hosts
        .query_map([], |r| r.get::<_, String>(0))?
        .filter(|h| {
            h.as_ref().map_or(true, |h| {
                let plain = h.to_ascii_lowercase();
                canonical_host(h) != plain.trim_end_matches('.')
            })
        })
        .collect::<rusqlite::Result<_>>()?;
    let mut by_host =
        conn.prepare_cached("SELECT id FROM flows INDEXED BY flows_host WHERE host = ?1 LIMIT ?2")?;
    for host in differing {
        let room = MAX_ODD_IDS.saturating_sub(ids.len()) + 1;
        let found = by_host.query_map(
            rusqlite::params![host, i64::try_from(room).unwrap_or(i64::MAX)],
            |r| r.get::<_, i64>(0),
        )?;
        for id in found {
            ids.push(id?);
        }
        ids.sort_unstable();
        ids.dedup();
        if ids.len() > MAX_ODD_IDS {
            return Ok(OddRows::Many);
        }
    }
    Ok(OddRows::Ids(ids))
}

/// Compile `filter` with no scope: `in:scope` matches nothing, as the
/// evaluator's default context answers. An empty filter matches every row
/// exactly.
#[must_use]
pub fn compile(filter: &Filter) -> CompiledFilter {
    compile_inner(filter, false)
}

/// Compile `filter` for a query whose evaluator answers `in:scope` from
/// `scope`.
///
/// The evaluator side is `teapot_core::filter::eval::ScopedContext`. A
/// non-empty scope makes `in:scope` a residual term; an empty one matches
/// nothing, exactly.
#[must_use]
pub fn compile_with_scope(filter: &Filter, scope: &Scope) -> CompiledFilter {
    compile_inner(filter, !scope.is_empty())
}

/// Compile `filter` with its `shape:` nodes looked up first.
///
/// `shapes` comes from [`look_up_shapes`], in the transaction the query then
/// runs in; `scope` is that of [`compile_with_scope`] when there is one. A
/// key `shapes` does not hold is compiled as [`compile`] does.
#[must_use]
pub fn compile_looked_up(
    filter: &Filter,
    scope: Option<&Scope>,
    shapes: Option<&ShapeLookup>,
) -> CompiledFilter {
    compile_full(filter, scope.is_some_and(|s| !s.is_empty()), shapes)
}

fn compile_inner(filter: &Filter, scope_has_entries: bool) -> CompiledFilter {
    compile_full(filter, scope_has_entries, None)
}

fn compile_full(
    filter: &Filter,
    scope_has_entries: bool,
    shapes: Option<&ShapeLookup>,
) -> CompiledFilter {
    let mut b = Builder {
        scope_has_entries,
        shapes,
        ..Builder::default()
    };
    let cond = filter
        .root
        .as_ref()
        .map_or_else(|| Cond::exact(Sql::True), |e| b.expr(e));
    let with = if b.sets.is_empty() {
        String::new()
    } else {
        let mut w = String::from("WITH ");
        for (i, (name, sql)) in b.sets.iter().enumerate() {
            if i > 0 {
                w.push_str(", ");
            }
            let _ = write!(w, "{name} AS MATERIALIZED ({sql})");
        }
        w.push(' ');
        w
    };
    CompiledFilter {
        with,
        maybe: cond.maybe,
        sure: cond.sure,
        params: b.params,
    }
}

// ---------------------------------------------------------------------------
// SQL fragments with constant folding.

/// A two-valued SQL expression.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Sql {
    True,
    False,
    Expr(String),
}

impl Sql {
    fn text(&self) -> &str {
        match self {
            Self::True => "1",
            Self::False => "0",
            Self::Expr(s) => s,
        }
    }

    fn expr(s: impl Into<String>) -> Self {
        Self::Expr(s.into())
    }

    fn and(items: impl IntoIterator<Item = Self>) -> Self {
        let mut parts = Vec::new();
        for item in items {
            match item {
                Self::False => return Self::False,
                Self::True => {}
                Self::Expr(s) => parts.push(s),
            }
        }
        match parts.len() {
            0 => Self::True,
            1 => Self::Expr(parts.remove(0)),
            _ => Self::Expr(format!("({})", parts.join(" AND "))),
        }
    }

    fn or(items: impl IntoIterator<Item = Self>) -> Self {
        let mut parts = Vec::new();
        for item in items {
            match item {
                Self::True => return Self::True,
                Self::False => {}
                Self::Expr(s) => parts.push(s),
            }
        }
        match parts.len() {
            0 => Self::False,
            1 => Self::Expr(parts.remove(0)),
            _ => Self::Expr(format!("({})", parts.join(" OR "))),
        }
    }

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Expr(s) => Self::Expr(format!("(NOT {s})")),
        }
    }

    const fn bool(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }
}

/// The two conditions of one node.
#[derive(Debug, Clone)]
struct Cond {
    maybe: Sql,
    sure: Sql,
}

impl Cond {
    fn exact(sql: Sql) -> Self {
        Self {
            maybe: sql.clone(),
            sure: sql,
        }
    }

    const fn unknown() -> Self {
        Self {
            maybe: Sql::True,
            sure: Sql::False,
        }
    }

    /// `cond` decides the row exactly where the flow has a destination
    /// (`column`, one of the destination columns, is not NULL); without one
    /// the evaluator falls back to the target or `Host` header, so the row is
    /// unknown. `column` is the one `cond` searches, so both halves of
    /// `maybe` use the same index.
    fn with_destination(column: &str, cond: Sql) -> Self {
        Self {
            maybe: Sql::or([Sql::expr(format!("{column} IS NULL")), cond.clone()]),
            sure: Sql::and([Sql::expr(format!("{column} IS NOT NULL")), cond]),
        }
    }
}

// ---------------------------------------------------------------------------
// The compiler.

#[derive(Default)]
struct Builder<'a> {
    params: Vec<Value>,
    /// Common table expressions, in order: name and SQL.
    sets: Vec<(String, String)>,
    /// Set names by a key that identifies their content.
    set_names: HashMap<String, String>,
    /// True when the query's evaluator holds a scope with entries.
    scope_has_entries: bool,
    /// The `shape:` nodes, when they were looked up first.
    shapes: Option<&'a ShapeLookup>,
}

/// Rows with a captured upstream response.
const HAS_RESPONSE: &str = "EXISTS (SELECT 1 FROM messages AS m WHERE m.flow_id = flows.id \
     AND m.kind = 'response')";

impl Builder<'_> {
    /// Binds `value`; returns its placeholder.
    fn param(&mut self, value: impl Into<Value>) -> String {
        self.params.push(value.into());
        format!("?{}", self.params.len())
    }

    /// A named set (a materialized common table expression), made once per
    /// `key`; `sql` builds its body and may bind parameters.
    fn set(&mut self, key: &str, sql: impl FnOnce(&mut Self) -> String) -> String {
        if let Some(name) = self.set_names.get(key) {
            return name.clone();
        }
        let body = sql(self);
        let name = if matches!(key, "nc" | "bl") {
            key.to_owned()
        } else {
            format!("s{}", self.sets.len() + 1)
        };
        self.sets.push((name.clone(), body));
        self.set_names.insert(key.to_owned(), name.clone());
        name
    }

    /// The set of flows the body index does not cover yet (or not whole).
    fn not_covered(&mut self) -> String {
        self.set("nc", |_| NOT_COVERED_SQL.to_owned())
    }

    /// The set of flows not indexed at all yet: no URL or header text.
    fn backlog(&mut self) -> String {
        self.set("bl", |_| BACKLOG_SQL.to_owned())
    }

    /// The union of `sets` as one set (module docs, "Index-backed terms are
    /// one set").
    fn union(&mut self, sets: &[&str]) -> String {
        let key = format!("union\0{}", sets.join("\0"));
        self.set(&key, |_| {
            sets.iter()
                .map(|s| format!("SELECT * FROM {s}"))
                .collect::<Vec<_>>()
                // `IN` drops the repeats; `UNION` would sort every part.
                .join(" UNION ALL ")
        })
    }

    fn expr(&mut self, expr: &Expr) -> Cond {
        match &expr.kind {
            ExprKind::And(items) => {
                let conds: Vec<Cond> = items.iter().map(|e| self.expr(e)).collect();
                Cond {
                    maybe: Sql::and(conds.iter().map(|c| c.maybe.clone())),
                    sure: Sql::and(conds.into_iter().map(|c| c.sure)),
                }
            }
            ExprKind::Or(items) => {
                let conds: Vec<Cond> = items.iter().map(|e| self.expr(e)).collect();
                Cond {
                    maybe: Sql::or(conds.iter().map(|c| c.maybe.clone())),
                    sure: Sql::or(conds.into_iter().map(|c| c.sure)),
                }
            }
            ExprKind::Not(inner) => {
                let c = self.expr(inner);
                Cond {
                    maybe: c.sure.not(),
                    sure: c.maybe.not(),
                }
            }
            ExprKind::Term(term) => self.term(term),
        }
    }

    fn term(&mut self, term: &Term) -> Cond {
        match term {
            Term::Text(TextTerm { text, .. }) => self.text(text),
            Term::Str(StrTerm { field, test }) => self.str_term(*field, test),
            Term::Method(method) => {
                let p = self.param(method.clone());
                Cond::exact(Sql::expr(format!(
                    "(flows.method IS {p} AND flows.method IS {p} COLLATE BINARY)"
                )))
            }
            Term::Port(cmp) => {
                let cond = self.cmp_int("flows.port", cmp.op, u64::from(cmp.value));
                Cond::with_destination("flows.port", cond)
            }
            Term::Status(test) => Cond::exact(self.status(*test)),
            Term::Size(size) => Cond::exact(self.size(*size)),
            Term::Time(cmp) => Cond::exact(self.time(*cmp)),
            Term::Header(header) => self.header(header),
            Term::Body(BodyTerm { side, test }) => self.body(*side, test),
            Term::Is(flag) => self.is(*flag),
            Term::Has(flag) => self.has(*flag),
            Term::State(state) => {
                let p = self.param(state.as_str().to_owned());
                Cond::exact(Sql::expr(format!("flows.state = {p}")))
            }
            Term::Proto(protocol) => Cond::exact(self.proto(*protocol)),
            Term::Noise(term) => Cond::exact(self.noise(*term)),
            Term::Tag(pattern) => {
                let p = self.param(like_pattern(&pattern.text));
                Cond::exact(Sql::expr(format!(
                    "flows.id IN (SELECT flow_id FROM flow_tags WHERE tag LIKE {p} ESCAPE '\\')"
                )))
            }
            Term::Session(pattern) => {
                let p = self.param(like_pattern(&pattern.text));
                Cond::exact(Sql::expr(format!(
                    "(flows.session IS NOT NULL AND flows.session LIKE {p} ESCAPE '\\')"
                )))
            }
            // Decided in memory (bn-1dh): only a flow with a destination can
            // be in scope.
            Term::InScope if self.scope_has_entries => Cond {
                maybe: Sql::expr("flows.host IS NOT NULL"),
                sure: Sql::False,
            },
            Term::InScope => Cond::exact(Sql::False),
            Term::Shape(key) => self.shape(key),
            // bn-drg4: the operation is read from the request body, so no
            // column holds it and the evaluator decides every row. Only a
            // flow whose request has a body (or may still get one) can match.
            Term::Graphql(_) => Cond {
                maybe: Sql::expr("(flows.req_size IS NULL OR flows.req_size > 0)"),
                sure: Sql::False,
            },
        }
    }

    /// `shape:<key>` (bn-ybs6). The shape is decided from the request, its
    /// parameter names included, so no column holds it and the evaluator
    /// decides every row (`sure` is false). `maybe` narrows the rows it must
    /// read by what the key itself says: the key's node in `sitemap_nodes`
    /// gives the scheme, host, port and method every flow of that shape has
    /// (the destination is in the key as `core::shape` writes it; the
    /// host is compared lower-cased and without trailing dots, as the key
    /// writes it). A key with no node
    /// (not folded yet, or never seen) narrows by nothing but a destination.
    /// A host or method the key writes cut, escaped or case-folded beyond
    /// ASCII (over 255 or 32 bytes, or with a byte outside `!`..`~` and
    /// space) is never narrowed away.
    ///
    /// With the node looked up first ([`ShapeLookup`], bn-2epn) the same rows
    /// are one set read through `flows_host` (module docs, "Shapes through the
    /// host index"); without a lookup the node is read per row, as before.
    fn shape(&mut self, key: &str) -> Cond {
        let found = self
            .shapes
            .and_then(|s| s.nodes.get(key).map(|n| (n, &s.odd)));
        let maybe = match found {
            None => {
                let p = self.param(key.to_owned());
                Sql::expr(format!(
                    "COALESCE((SELECT (flows.scheme IS n.scheme AND rtrim(lower(flows.host), '.') = n.host \
                     AND flows.port IS n.port AND flows.method IS n.method) \
                     OR length(flows.host) > 255 OR length(flows.method) > 32 \
                     OR flows.host GLOB '*[^ -~]*' OR flows.method GLOB '*[^ -~]*' \
                     FROM sitemap_nodes AS n WHERE n.shape_key = {p}), flows.host IS NOT NULL)"
                ))
            }
            Some((None, _)) => Sql::expr("flows.host IS NOT NULL"),
            Some((Some(node), odd)) => {
                let set = self.set(&format!("shape\0{key}"), |b| {
                    let host = b.param(node.host.clone());
                    let scheme = b.param(node.scheme.clone());
                    let port = b.param(node.port.clone());
                    let method = b.param(node.method.clone());
                    let mut sql = format!(
                        "SELECT id FROM flows INDEXED BY flows_host \
                         WHERE flows.host >= {host} AND flows.host < {host} || '/' \
                         AND rtrim(lower(flows.host), '.') = {host} COLLATE NOCASE \
                         AND flows.scheme IS {scheme} AND flows.port IS {port} \
                         AND flows.method IS {method}"
                    );
                    match odd {
                        OddRows::Ids(ids) if ids.is_empty() => {}
                        OddRows::Ids(ids) => {
                            let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
                            let json = b.param(format!("[{list}]"));
                            let _ = write!(sql, " UNION ALL SELECT value FROM json_each({json})");
                        }
                        OddRows::Many => {
                            let _ = write!(sql, " UNION ALL SELECT id FROM flows WHERE {ODD_ROWS}");
                        }
                    }
                    sql
                });
                Sql::expr(format!("flows.id IN {set}"))
            }
        };
        Cond {
            maybe,
            sure: Sql::False,
        }
    }

    /// `column op value` for a non-NULL integer column, with values beyond
    /// SQLite's range folded to constants.
    fn cmp_int(&mut self, column: &str, op: CmpOp, value: u64) -> Sql {
        let Ok(v) = i64::try_from(value) else {
            // Every stored value is below `value`.
            return Sql::and([
                Sql::expr(format!("{column} IS NOT NULL")),
                Sql::bool(matches!(op, CmpOp::Lt | CmpOp::Le)),
            ]);
        };
        let p = self.param(v);
        // A one-sided range gets the other side too (always true), so the
        // planner, which has no statistics on a read-only file, rates it as
        // selective as a two-sided one and uses the column's index.
        let (op, other) = match op {
            CmpOp::Eq => return Sql::expr(format!("{column} IS {p}")),
            CmpOp::Lt => ("<", (">=", i64::MIN)),
            CmpOp::Le => ("<=", (">=", i64::MIN)),
            CmpOp::Gt => (">", ("<=", i64::MAX)),
            CmpOp::Ge => (">=", ("<=", i64::MAX)),
        };
        let q = self.param(other.1);
        Sql::expr(format!(
            "({column} IS NOT NULL AND {column} {op} {p} AND {column} {} {q})",
            other.0
        ))
    }

    fn status(&mut self, test: StatusTest) -> Sql {
        match test {
            StatusTest::Exact(code) => self.cmp_int("flows.status", CmpOp::Eq, u64::from(code)),
            StatusTest::Class(c) => {
                let lo = self.param(i64::from(c) * 100);
                let hi = self.param(i64::from(c) * 100 + 100);
                Sql::expr(format!(
                    "(flows.status IS NOT NULL AND flows.status >= {lo} AND flows.status < {hi})"
                ))
            }
            StatusTest::Cmp(Compare { op, value }) => {
                self.cmp_int("flows.status", op, u64::from(value))
            }
        }
    }

    /// `size:`: the observed (else captured) length; a message without a body
    /// section is 0, a missing response has no size.
    fn size(&mut self, term: SizeTerm) -> Sql {
        let side = |b: &mut Self, column: &str, present: Sql| {
            let stored = b.cmp_int(column, term.cmp.op, term.cmp.value);
            let empty = if term.cmp.test(&0) {
                Sql::and([Sql::expr(format!("{column} IS NULL")), present])
            } else {
                Sql::False
            };
            Sql::or([stored, empty])
        };
        match term.side {
            Side::Request => side(self, "flows.req_size", Sql::True),
            Side::Response => side(self, "flows.res_size", Sql::expr(HAS_RESPONSE)),
            Side::Either => {
                let req = side(self, "flows.req_size", Sql::True);
                let res = side(self, "flows.res_size", Sql::expr(HAS_RESPONSE));
                Sql::or([req, res])
            }
        }
    }

    /// `time:` in whole microseconds (truncated) against `duration_ns`.
    fn time(&mut self, cmp: Compare<u64>) -> Sql {
        let at = |us: u64| i128::from(us) * 1000;
        let x = cmp.value;
        // floor(ns / 1000) op x, as ns ranges.
        let (lo, hi) = match cmp.op {
            CmpOp::Eq => (Some(at(x)), Some(at(x) + 1000)),
            CmpOp::Gt => (Some(at(x) + 1000), None),
            CmpOp::Ge => (Some(at(x)), None),
            CmpOp::Lt => (None, Some(at(x))),
            CmpOp::Le => (None, Some(at(x) + 1000)),
        };
        let mut parts = vec![Sql::expr("flows.duration_ns IS NOT NULL")];
        // Both sides always, as in `cmp_int`.
        match lo.map(i64::try_from) {
            Some(Err(_)) => return Sql::False,
            Some(Ok(lo)) => {
                let p = self.param(lo);
                parts.push(Sql::expr(format!("flows.duration_ns >= {p}")));
            }
            None => {
                let p = self.param(i64::MIN);
                parts.push(Sql::expr(format!("flows.duration_ns >= {p}")));
            }
        }
        let hi = hi.and_then(|hi| i64::try_from(hi).ok());
        let p = self.param(hi.unwrap_or(i64::MAX));
        parts.push(Sql::expr(format!(
            "flows.duration_ns {} {p}",
            if hi.is_some() { "<" } else { "<=" }
        )));
        Sql::and(parts)
    }

    /// A bare word: the URL, header names and values, and both bodies. A
    /// URL or header hit is sure once the flow is indexed, whatever its
    /// bodies; a body hit once its bodies are covered.
    fn text(&mut self, needle: &str) -> Cond {
        let Some(phrase) = fts_match(needle) else {
            return Cond::unknown();
        };
        let urls = self.set(&format!("flow_text\0{phrase}"), |b| {
            let p = b.param(phrase.clone());
            format!("SELECT rowid FROM flow_text WHERE flow_text MATCH {p}")
        });
        let headers = self.set(&format!("header_text\0{needle}"), |b| {
            let query = b.param(phrase.clone());
            let value = b.param(needle.as_bytes().to_ascii_lowercase());
            // Refine candidates once per distinct line, before fanning out
            // to its flows. BLOB matching preserves the evaluator's bytes.
            format!(
                "SELECT l.flow_id FROM header_text AS t \
                 CROSS JOIN header_lines AS h ON h.id = t.rowid \
                 CROSS JOIN header_links AS l ON l.line_id = h.id \
                 WHERE header_text MATCH {query} \
                 AND (instr(h.name, {value}) > 0 OR instr(h.value, {value}) > 0)"
            )
        });
        let bodies = self.body_hits("", needle);
        let backlog = self.backlog();
        let nc = self.not_covered();
        let maybe = self.union(&[&headers, &urls, &bodies, &nc]);
        let mut sure = vec![in_set(&headers)];
        if reliable(needle) && fts_is_exact(needle) {
            sure.push(Sql::and([in_set(&urls), in_set(&backlog).not()]));
        }
        // bn-3mos: a body phrase is exact at any length the index answers.
        if reliable(needle) && fts_body_is_exact(needle) {
            sure.push(Sql::and([in_set(&bodies), in_set(&nc).not()]));
        }
        Cond {
            maybe: in_set(&maybe),
            sure: Sql::or(sure),
        }
    }

    /// Flows with a body (of the side `kind` names) whose indexed text
    /// contains `needle` (one FTS5 phrase, [`fts_body_match`]). The caller
    /// has checked that the index answers `needle` ([`fts_match`]).
    fn body_hits(&mut self, kind: &str, needle: &str) -> String {
        let phrase = fts_body_match(needle).unwrap_or_default();
        self.set(&format!("body\0{kind}\0{phrase}"), |b| {
            let p = b.param(phrase.clone());
            format!(
                "SELECT l.flow_id FROM body_text AS t JOIN body_links AS l \
                 ON l.body_id = (t.rowid >> 20) WHERE body_text MATCH {p}{kind}"
            )
        })
    }

    /// A case-folded URL superset; the evaluator checks case and glob shape.
    fn url_superset(&mut self, query: Option<String>) -> Cond {
        let Some(query) = query else {
            return Cond::unknown();
        };
        let hits = self.set(&format!("flow_text\0{query}"), |b| {
            let p = b.param(query.clone());
            format!("SELECT rowid FROM flow_text WHERE flow_text MATCH {p}")
        });
        let backlog = self.backlog();
        let maybe = self.union(&[&hits, &backlog]);
        Cond {
            maybe: in_set(&maybe),
            sure: Sql::False,
        }
    }

    fn body(&mut self, side: Side, test: &BodyTest) -> Cond {
        match test {
            BodyTest::Contains(needle) => {
                if fts_body_match(needle).is_none() {
                    return Cond::unknown();
                }
                let kind = match side {
                    Side::Request => " AND l.kind = 'request'",
                    Side::Response => " AND l.kind = 'response'",
                    Side::Either => "",
                };
                let hits = self.body_hits(kind, needle);
                let nc = self.not_covered();
                let maybe = self.union(&[&hits, &nc]);
                Cond {
                    maybe: in_set(&maybe),
                    sure: if reliable(needle) && fts_body_is_exact(needle) {
                        Sql::and([in_set(&hits), in_set(&nc).not()])
                    } else {
                        Sql::False
                    },
                }
            }
            // A regular expression needs a body to look at; which bodies it
            // matches, only the evaluator knows.
            BodyTest::Regex(_) => {
                let req = Sql::expr("flows.req_size IS NOT NULL");
                let res = Sql::expr("flows.res_size IS NOT NULL");
                Cond {
                    maybe: match side {
                        Side::Request => req,
                        Side::Response => res,
                        Side::Either => Sql::or([req, res]),
                    },
                    sure: Sql::False,
                }
            }
        }
    }

    fn header(&mut self, term: &HeaderTerm) -> Cond {
        let hits = self.header_hits(term.side, &term.name, term.value.as_deref());
        self.with_head_backlog(&hits)
    }

    fn header_hits(&mut self, side: Side, name: &str, value: Option<&str>) -> String {
        self.set(&format!("header\0{side:?}\0{name:?}\0{value:?}"), |b| {
            let name = b.param(name.as_bytes().to_ascii_lowercase());
            let value = value.map_or_else(String::new, |value| {
                let value = b.param(value.as_bytes().to_ascii_lowercase());
                format!(" AND instr(h.value, {value}) > 0")
            });
            let side = match side {
                Side::Request => " AND l.sides IN (1, 3)",
                Side::Response => " AND l.sides IN (2, 3)",
                Side::Either => "",
            };
            format!(
                "SELECT l.flow_id FROM header_lines AS h JOIN header_links AS l \
                 ON l.line_id = h.id WHERE h.name = {name}{value}{side}"
            )
        })
    }

    fn with_head_backlog(&mut self, hits: &str) -> Cond {
        let backlog = self.backlog();
        let maybe = self.union(&[hits, &backlog]);
        Cond {
            maybe: in_set(&maybe),
            sure: in_set(hits),
        }
    }

    fn str_term(&mut self, field: StrField, test: &StrTest) -> Cond {
        let pattern = match test {
            StrTest::Glob(p) => p,
            StrTest::Regex(_) => {
                return match field {
                    // The evaluator has no path where the column is NULL.
                    StrField::Path => Cond {
                        maybe: Sql::expr("flows.path IS NOT NULL"),
                        sure: Sql::False,
                    },
                    _ => Cond::unknown(),
                };
            }
        };
        match field {
            StrField::Url => self.url(pattern),
            StrField::Scheme => {
                let cond = if pattern.has_wildcards {
                    let p = self.param(like_pattern(&pattern.text));
                    Sql::expr(format!("flows.scheme LIKE {p} ESCAPE '\\'"))
                } else {
                    let p = self.param(pattern.text.clone());
                    Sql::expr(format!("flows.scheme = {p} COLLATE NOCASE"))
                };
                Cond::with_destination("flows.scheme", cond)
            }
            StrField::Host => {
                let (column, cond) = self.host(pattern);
                Cond::with_destination(column, cond)
            }
            StrField::Path => self.path(pattern),
            StrField::ContentType => self.content_type(pattern),
        }
    }

    /// `host:` on a row with a destination (`host` and `host_rev` not NULL), and
    /// the column it searches.
    fn host(&mut self, pattern: &Pattern) -> (&'static str, Sql) {
        if pattern.has_wildcards {
            let text = &pattern.text;
            return if !text.starts_with('*') || text.ends_with('*') {
                let p = self.param(like_pattern(text));
                (
                    "flows.host",
                    Sql::expr(format!("flows.host LIKE {p} ESCAPE '\\'")),
                )
            } else {
                let reversed: String = text.chars().rev().collect();
                let p = self.param(like_pattern(&reversed));
                (
                    "flows.host_rev",
                    Sql::expr(format!("flows.host_rev LIKE {p} ESCAPE '\\'")),
                )
            };
        }
        // The host or a subdomain of it, trailing dots trimmed on both sides.
        let lower = pattern.text.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches('.');
        if trimmed.is_empty() {
            return (
                "flows.host_rev",
                Sql::expr("ltrim(flows.host_rev, '.') = ''"),
            );
        }
        let rev: String = trimmed.chars().rev().collect();
        let a = self.param(rev.clone());
        let b = self.param(format!("{rev}."));
        let c = self.param(format!("{rev}/"));
        let at = |col: &str| format!("({col} = {a} OR ({col} >= {b} AND {col} < {c}))");
        let trimmed_col = "ltrim(flows.host_rev, '.')";
        (
            "flows.host_rev",
            Sql::expr(format!(
                "({} OR (flows.host_rev >= '.' AND flows.host_rev < '/' AND {}))",
                at("flows.host_rev"),
                at(trimmed_col)
            )),
        )
    }

    /// `path:`; a NULL path is no path (false), U+FFFD may be a lossy copy of
    /// a non-UTF-8 target (unknown). So is an empty path: older versions
    /// recorded one for `http://host`, which the origin was sent as `/` or `*`.
    fn path(&mut self, pattern: &Pattern) -> Cond {
        let cond = if pattern.has_wildcards {
            let p = self.param(glob_pattern(&pattern.text));
            Sql::expr(format!("flows.path GLOB {p}"))
        } else {
            let trimmed = pattern.text.trim_end_matches('/');
            let a = self.param(trimmed.to_owned());
            let b = self.param(format!("{trimmed}/"));
            let c = self.param(format!("{trimmed}0"));
            Sql::expr(format!(
                "(flows.path = {a} OR (flows.path >= {b} AND flows.path < {c}))"
            ))
        };
        let present = Sql::expr("flows.path IS NOT NULL");
        // Written as the expression index `flows_path_lossy` is, so the
        // planner can use it for this branch.
        // Bounded on both sides, as in `cmp_int`, or the planner scans.
        let lossy = Sql::expr(
            "(instr(flows.path, char(65533)) > 0 \
             AND instr(flows.path, char(65533)) < 9223372036854775807)",
        );
        let empty = Sql::expr("flows.path = ''");
        Cond {
            maybe: Sql::and([
                present.clone(),
                Sql::or([lossy.clone(), empty.clone(), cond.clone()]),
            ]),
            sure: Sql::and([present, lossy.not(), empty.not(), cond]),
        }
    }

    /// `type:` over the lower-cased media type column.
    fn content_type(&mut self, pattern: &Pattern) -> Cond {
        let lower = pattern.text.to_ascii_lowercase();
        let matches_empty = if pattern.has_wildcards {
            lower.chars().all(|c| c == '*')
        } else {
            lower.is_empty()
        };
        let cond = if pattern.has_wildcards {
            let p = self.param(like_pattern(&lower));
            Sql::expr(format!("flows.res_content_type LIKE {p} ESCAPE '\\'"))
        } else {
            let p = self.param(lower);
            Sql::expr(format!("instr(flows.res_content_type, {p}) > 0"))
        };
        let present = Sql::expr("flows.res_content_type IS NOT NULL");
        let lossy = Sql::expr("instr(flows.res_content_type, char(65533)) > 0");
        let absent = if matches_empty {
            // NULL is also an empty media type, which this pattern matches.
            Sql::expr("flows.res_content_type IS NULL")
        } else {
            Sql::False
        };
        Cond {
            maybe: Sql::or([
                Sql::and([present.clone(), Sql::or([lossy.clone(), cond.clone()])]),
                absent,
            ]),
            sure: Sql::and([present, lossy.not(), cond]),
        }
    }

    /// `url:` (case-sensitive) from the lower-cased URL index: a superset.
    fn url(&mut self, pattern: &Pattern) -> Cond {
        // Every literal run of a glob is in a matching URL; take the longest
        // the index can look up.
        let piece = pattern
            .text
            .split('*')
            .filter(|s| fts_match(s).is_some())
            .max_by_key(|s| s.len());
        self.url_superset(piece.and_then(fts_match))
    }

    fn is(&mut self, flag: IsFlag) -> Cond {
        match flag {
            IsFlag::Intercepted => {
                let p = self.param(FlowState::Intercepted.as_str().to_owned());
                Cond::exact(Sql::expr(format!("flows.state = {p}")))
            }
            // Origin `replay` only: crawl, scan and fuzz traffic is not a
            // replay (teapot-core filter::eval).
            IsFlag::Replay => {
                let p = self.param(Origin::Replay.as_str().to_owned());
                Cond::exact(Sql::expr(format!("flows.origin = {p}")))
            }
            IsFlag::Websocket => {
                let sure = Sql::expr("flows.websocket = 1");
                let p = self.param(101_i64);
                Cond {
                    maybe: Sql::or([sure.clone(), Sql::expr(format!("flows.status IS {p}"))]),
                    sure,
                }
            }
            IsFlag::Error => {
                let p = self.param(FlowState::Error.as_str().to_owned());
                Cond::exact(Sql::expr(format!(
                    "(flows.state = {p} OR flows.error IS NOT NULL)"
                )))
            }
            IsFlag::Refused => {
                let p = self.param(format!("{REFUSED_PREFIX}%"));
                // Never NULL, so `not is:refused` keeps the flows with
                // no error (bn-2p5n).
                Cond::exact(Sql::expr(format!("coalesce(flows.error LIKE {p}, 0)")))
            }
            // The class stored at capture (bn-272e), as `noise:any`.
            IsFlag::Noise => Cond::exact(self.noise(NoiseTerm::Any)),
            // bn-175c: the tag the classify stage puts on a challenge.
            IsFlag::Challenge => {
                let p = self.param(teapot_core::challenge::CHALLENGE_TAG.to_owned());
                Cond::exact(Sql::expr(format!(
                    "flows.id IN (SELECT flow_id FROM flow_tags WHERE tag = {p})"
                )))
            }
            IsFlag::Tls => {
                let p = self.param(Scheme::Https.as_str().to_owned());
                let sure = Sql::expr(format!("flows.scheme IS {p}"));
                Cond {
                    maybe: Sql::or([
                        sure.clone(),
                        Sql::expr(
                            "CASE WHEN json_valid(flows.connection) THEN \
                             (json_extract(flows.connection, '$.client_tls') IS NOT NULL \
                             OR json_extract(flows.connection, '$.server_tls') IS NOT NULL) \
                             ELSE 1 END",
                        ),
                    ]),
                    sure,
                }
            }
        }
    }

    /// `proto:` is exclusive. Comparisons produce false for a NULL version
    /// so negation includes flows without a known protocol.
    fn proto(&mut self, protocol: FlowProtocol) -> Sql {
        match protocol {
            FlowProtocol::WebSocket => Sql::expr("flows.websocket <> 0"),
            FlowProtocol::Http1 => {
                let v10 = self.param(FlowHttpVersion::Http1_0.as_str().to_owned());
                let v11 = self.param(FlowHttpVersion::Http1_1.as_str().to_owned());
                Sql::expr(format!(
                    "(flows.websocket = 0 AND coalesce({REQUEST_HTTP_VERSION} IN ({v10}, {v11}), 0))"
                ))
            }
            FlowProtocol::Http2 => {
                let v2 = self.param(FlowHttpVersion::Http2.as_str().to_owned());
                Sql::expr(format!(
                    "(flows.websocket = 0 AND {REQUEST_HTTP_VERSION} IS {v2})"
                ))
            }
        }
    }

    /// `noise:` from the column the writer fills. NULL (a flow not yet
    /// classified) reads as `none`, as the loader does.
    fn noise(&mut self, term: NoiseTerm) -> Sql {
        match term {
            NoiseTerm::Any => {
                let classes = [
                    NoiseClass::Static,
                    NoiseClass::Telemetry,
                    NoiseClass::Browser,
                ];
                let params: Vec<String> = classes
                    .iter()
                    .map(|c| self.param(c.as_str().to_owned()))
                    .collect();
                Sql::expr(format!("flows.noise IN ({})", params.join(", ")))
            }
            NoiseTerm::Class(NoiseClass::None) => {
                let p = self.param(NoiseClass::None.as_str().to_owned());
                Sql::expr(format!("(flows.noise IS NULL OR flows.noise = {p})"))
            }
            NoiseTerm::Class(class) => {
                let p = self.param(class.as_str().to_owned());
                Sql::expr(format!("flows.noise = {p}"))
            }
        }
    }

    fn has(&mut self, flag: HasFlag) -> Cond {
        match flag {
            // M3: findings come from the context, which answers "no" (bn-55p seam).
            // bn-2xvu (M5, notes/m5-layout.md): EXISTS in `finding_evidence`
            // (role 'evidence'), and the evaluator's context answers the same.
            // One set of flow ids read from the `(flow, role)` index, so a
            // list by id walks it in order (module docs, "Index-backed
            // terms are one set").
            HasFlag::Finding => {
                let set = self.set("has:finding", |_| {
                    crate::findings::HAS_FINDING_SET.to_owned()
                });
                Cond::exact(in_set(&set))
            }
            HasFlag::Response => Cond::exact(Sql::expr(HAS_RESPONSE)),
            HasFlag::Body => Cond::exact(Sql::expr(
                "EXISTS (SELECT 1 FROM messages AS m WHERE m.flow_id = flows.id \
                 AND m.kind IN ('request', 'response') AND m.body_captured > 0)",
            )),
            HasFlag::Cookie => {
                let req = self.header_hits(Side::Request, "cookie", None);
                let res = self.header_hits(Side::Response, "set-cookie", None);
                let hits = self.union(&[&req, &res]);
                self.with_head_backlog(&hits)
            }
        }
    }
}

/// `flows.id IN set`.
fn in_set(set: &str) -> Sql {
    Sql::expr(format!("flows.id IN {set}"))
}

/// True when an FTS match for `needle` can be exactly the evaluator's answer
/// on a covered flow (`crate::index`, "What a query can rely on"); the caller
/// also needs [`fts_is_exact`] for URL text, whose index finds trigrams, not
/// phrases, or [`fts_body_is_exact`] for body text.
fn reliable(needle: &str) -> bool {
    !needle.contains('\n') && !needle.contains('\u{FFFD}')
}

/// A filter glob (`*` the only wildcard) as a `LIKE` pattern with `\` as the
/// escape character. `LIKE` folds ASCII case, as the evaluator's
/// case-insensitive fields do.
fn like_pattern(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len() + 4);
    for c in glob.chars() {
        match c {
            '*' => out.push('%'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// A filter glob as a case-sensitive `GLOB` pattern: `?` and `[` are literal
/// in the filter language.
fn glob_pattern(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len() + 4);
    for c in glob.chars() {
        match c {
            '?' => out.push_str("[?]"),
            '[' => out.push_str("[[]"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;

    fn compiled(src: &str) -> CompiledFilter {
        compile(&teapot_core::filter::parse(src).expect("parse"))
    }

    #[test]
    fn host_keys_reverse_and_fold() {
        assert_eq!(host_key("API.Example.com"), "moc.elpmaxe.ipa");
        assert_eq!(host_key("é.x"), "x.é");
    }

    #[test]
    fn exact_terms_need_no_evaluator() {
        for src in [
            "",
            "status:5xx",
            "method:post",
            "size:>1mb",
            "time:>2s",
            "is:replay",
            "tag:todo session:admin",
            "not (status:404 or method:get)",
            "has:body has:response",
        ] {
            assert!(compiled(src).is_exact(), "{src}");
        }
        // Destination terms are exact where the flow has a destination; the
        // rest fall back to the target or Host header in the evaluator.
        for src in [
            "login",
            "header:authorization",
            "url:login",
            "body~/x/",
            "host:example.com",
            "port:443",
            // A path or type with U+FFFD may be a lossy copy of bytes that
            // were not UTF-8, which the evaluator reads as no value.
            "path:/admin/*",
            "type:json",
        ] {
            assert!(!compiled(src).is_exact(), "{src}");
        }
        assert!(compiled("in:scope").matches_nothing());
        // bn-2xvu: `has:finding` reads `finding_evidence`, exactly.
        assert!(compiled("status:200 has:finding").is_exact());
        assert!(!compiled("status:200 has:finding").matches_nothing());
    }

    #[test]
    fn in_scope_is_decided_in_memory_with_a_scope() {
        let parse = |src: &str| teapot_core::filter::parse(src).expect("filter");
        let empty = Scope::default();
        let c = compile_with_scope(&parse("in:scope"), &empty);
        assert!(c.matches_nothing() && c.is_exact());
        assert!(compile_with_scope(&parse("not in:scope"), &empty).is_exact());
        let mut scope = Scope::default();
        let entry = teapot_core::scope::ScopeEntry::parse("example.com").expect("entry");
        assert_eq!(scope.add(entry), Ok(true));
        let c = compile_with_scope(&parse("in:scope"), &scope);
        assert!(!c.is_exact());
        assert_eq!((c.maybe(), c.sure()), ("flows.host IS NOT NULL", "0"));
        let c = compile_with_scope(&parse("not in:scope"), &scope);
        assert_eq!((c.maybe(), c.sure()), ("1", "(NOT flows.host IS NOT NULL)"));
        // The scope's hosts never reach the statement text.
        assert!(!c.statement_text().contains("example"));
    }

    #[test]
    fn like_and_glob_patterns_escape_their_own_wildcards() {
        assert_eq!(like_pattern("a*b%c_d\\e"), "a%b\\%c\\_d\\\\e");
        assert_eq!(glob_pattern("/a?b[c]*"), "/a[?]b[[]c]*");
        let conn = Connection::open_in_memory().expect("db");
        let like = |v: &str, p: &str| -> bool {
            conn.query_row("SELECT ?1 LIKE ?2 ESCAPE '\\'", (v, like_pattern(p)), |r| {
                r.get(0)
            })
            .expect("like")
        };
        assert!(like("A%B", "a%b"));
        assert!(!like("AxB", "a%b"));
        assert!(like("AxyB", "a*b"));
        assert!(!like("aXb", "a_b"));
        let glob = |v: &str, p: &str| -> bool {
            conn.query_row("SELECT ?1 GLOB ?2", (v, glob_pattern(p)), |r| r.get(0))
                .expect("glob")
        };
        assert!(glob("/a?x=1&y", "/a?x=1*"));
        assert!(!glob("/ab?x=1", "/a?x=1*"));
        assert!(glob("/[x]", "/[x]"));
        assert!(!glob("/x", "/[x]"));
        assert!(!glob("/A", "/a*"));
    }

    #[test]
    fn values_are_parameters() {
        let c = compiled("host:evil.example path:/x method:post body:\"needle-text\"");
        let text = c.statement_text();
        for value in ["evil", "/x", "POST", "needle"] {
            assert!(!text.contains(value), "{value} in {text}");
        }
        assert_ne!(c.params().len(), 0);
    }
}
