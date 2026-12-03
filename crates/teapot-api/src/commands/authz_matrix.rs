//! `authz matrix [FILTER] [--sessions ...]`: types (plan 9.3, 10.2).
//!
//! Rows are endpoint shapes, columns sessions, each cell the latest stored
//! `authz compare` result for that shape and session (`untested` when none),
//! with a `surprising` flag and its reason; surprising rows first. Read-only,
//! sends nothing; offline and with an engine it reads the same tables
//! (`authz_results` and the site map) and gives the same answer. Handlers:
//! `teapot-engine::commands::authz_matrix`.
//!
//! # Cells
//!
//! | State | Mark | What it means |
//! |---|---|---|
//! | `same` | `S` + why | the session got what the reference got (always surprising, see below) |
//! | `different` | `D` | answered, not the same |
//! | `own-data` | `O` | the answers are the same once each session's own declared identity is masked (a profile that names who asks, or a "Signed in as" banner around another user's data; bn-28z2). A hint for review, never a pass: surprising (reason `own-data`) and kept under `--surprising`, with the reason `declared-identity` or without it (an older run) |
//! | `own-data`, reason `owner-evidence` | `Oe` | bn-2xgm: cleared by structured owner evidence: one owner object outside a viewer envelope follows each session's declared identity and protected fields other than flags changed (`authz compare` shows the paths and counts). Not surprising |
//! | any, with reason `other-identity` | `L` | a leak: one session's identity is in the other's answer, whatever the class (always surprising, see below) |
//! | not `same`, flagged `identity_partial` (or with the reason `identity-partial` an earlier build stored) | `I` | the identity check was cut (a cap, a body cut or not captured whole, or a session identity cut while it was derived), whatever the class; the class and reason stand: what it did not read may name another session. A flag for review, not a leak claim (always surprising, see below) |
//! | `denied` | `N` | refused (`reason`: `forbidden`, `not-found`, ...) |
//! | `blocked` | `B` | not judged: a challenge or a refused send |
//! | `skipped` | `K` | nothing sent (`reason`: `session-paused`, `session-origin`, ...) |
//! | `reference` | `R` | no result: the session is the shape's reference (the compare sends it the request twice and stores no row for it) |
//! | `untested` | `.` | no result for this shape and session |
//!
//! # Surprising
//!
//! The rule is `teapot_core::authz::surprise`, the one `authz compare`
//! applies for its notes (by the same codes: bn-32pm), so the two never disagree:
//! every `same` or `own-data` cell is surprising (each stored row is a
//! candidate of its own comparison, never its reference; masking explains
//! an `own-data` cell, it never clears it; only structured owner evidence,
//! the reason `owner-evidence`, does: bn-2xgm), and so is every cell with the
//! reason `other-identity` or flagged `identity_partial` whatever its class (a
//! leak with enough other changes reads `different`; bn-28z2; a cut
//! identity pass clears nothing: review cr-uxh733), with the first reason
//! that holds: `other-identity` (mark `L`), `own-data`, `identity-partial`
//! (mark `I`, a cell that is not `same`), `public` (anonymous gets `same` too), `seen-only-as` (the site map saw
//! the shape only in other named sessions' own traffic; `seen_in`), or
//! `check`. A shape with no sessions-seen data is never `seen-only-as`; its
//! `seen_in` is null and the text says `seen in: unknown`. The sessions
//! `authz compare` sent as do not count as seen (the site map leaves its
//! tagged flows out of the set).
//!
//! # Order and pages
//!
//! Rows are ordered by: surprising first; then shapes with a site-map node
//! before those without; then host, path template and method (byte order);
//! then shape key. The order is computed in SQL over the latest results,
//! so it holds across pages: `--limit` rows (default 50, at most 1000),
//! and when more follow, `next_cursor` and a `Next:` command with
//! `--after`.
//!
//! # FILTER
//!
//! Flow-filter terms, every one must match, answered from the site-map node
//! of each shape without reading flows: `host:` (a host and the hosts below
//! it), `path:` (a template prefix on a segment boundary: `path:/api/orders`
//! matches `/api/orders/{id}`), `method:` and `shape:`, each at most once
//! and without wildcards. Any other term is refused (exit 1): answering it
//! would mean scanning flows. A shape without a site-map node matches no
//! `host:`, `path:` or `method:` term.
//!
//! # Text
//!
//! A grid at most [`WIDTH`] columns wide: a header, one line per shape (a
//! host line before each run of shapes of one host), a note line under a
//! row that is surprising or has a skipped cell (a note several rows share
//! is printed once after the grid, with those rows: bn-32pm), the session
//! abbreviations and the legend. Every string from the target or the project (paths,
//! hosts, session names) is escaped to printable ASCII (`\u{202e}`) before
//! it is measured, so no character can move the columns; a long path is
//! cut in the middle with `...`. JSON has every value whole.
//!
//! Owner: bn-10kq (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::authz::Surprise;

use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction};

/// The dotted name.
pub const NAME: &str = "authz.matrix";

/// The default for `--limit`.
pub const DEFAULT_LIMIT: u32 = 50;

/// Most shape rows `--limit` accepts.
pub const MAX_LIMIT: u32 = 1_000;

/// Most session columns (as `authz compare --sessions`).
pub const MAX_COLUMNS: usize = 8;

/// The widest line of the text grid.
pub const WIDTH: usize = 80;

/// What a page is ordered by, in words (also in the result).
pub const ORDER: &str = "surprising first, then shapes in the site map, then host, path template and method, then shape key";

/// Arguments of `teapot authz matrix`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuthzMatrixArgs {
    /// Filter terms on the shapes: `host:`, `path:`, `method:`, `shape:`
    /// (no wildcards, each at most once); every term must match.
    #[serde(default)]
    pub filter: Vec<String>,
    /// The session columns, comma-separated (`alice,bob,anon`); at most 8.
    /// Default: the shown rows' reference sessions first, then every session
    /// that has a result (`anon` last; the first 8).
    #[serde(default)]
    pub sessions: Option<String>,
    /// Only the surprising rows.
    #[serde(default)]
    pub surprising: bool,
    /// Most shape rows, 1 to 1000.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Start after this row: the `next_cursor` of the page before.
    #[serde(default)]
    pub after: Option<String>,
}

const fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

/// What an empty argument object deserializes to.
impl Default for AuthzMatrixArgs {
    fn default() -> Self {
        Self {
            filter: Vec::new(),
            sessions: None,
            surprising: false,
            limit: DEFAULT_LIMIT,
            after: None,
        }
    }
}

/// One cell: a shape as one session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MatrixCell {
    /// The session (`anon` for no credentials).
    pub session: String,
    /// `same`, `different`, `own-data`, `denied`, `blocked`, `skipped`,
    /// `reference` or `untested`.
    pub state: String,
    /// The class as stored; null for `reference` and `untested`.
    pub class: Option<String>,
    /// The mark the text grid shows (module docs).
    pub mark: String,
    /// Why denied, blocked or skipped: a code; null otherwise.
    pub reason: Option<String>,
    /// The candidate's status.
    pub status: Option<u16>,
    /// The candidate's body length in bytes.
    pub length: Option<u64>,
    /// The body similarity, 0 to 1.
    pub similarity: Option<f64>,
    /// When the result was decided, RFC 3339.
    pub at: Option<String>,
    /// The `authz compare` job.
    pub job: Option<u64>,
    /// The reference session this cell's own result was compared against
    /// (its job's; it can differ from the row's `reference`, which is the
    /// newest comparison's); null for `reference` and `untested`, or when
    /// it is not known any more.
    pub reference: Option<String>,
    /// The selected flow the requests were built from.
    pub flow: Option<u64>,
    /// The candidate flow sent.
    pub candidate: Option<u64>,
    /// The reference flows sent.
    pub references: Vec<u64>,
    /// Every flow behind the cell: the references, then the candidate.
    pub evidence: Vec<u64>,
    /// The command that shows the difference (`teapot flows diff
    /// <reference> <candidate>`), when both were recorded.
    pub diff: Option<crate::registry::CommandLine>,
    /// The cell is surprising.
    pub surprising: bool,
    /// Why: `other-identity`, `public`, `seen-only-as` or `check`; null
    /// when not surprising.
    pub surprise: Option<Surprise>,
}

/// One row: an endpoint shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MatrixRow {
    /// The shape key (`s1-...`).
    pub shape_key: String,
    /// The method; null when the site map has no node for the shape.
    pub method: Option<String>,
    /// `scheme://host[:port]`; null without a node. Target text.
    pub host: Option<String>,
    /// The path template (`/api/orders/{id}`); null without a node. Target
    /// text.
    pub path: Option<String>,
    /// The GraphQL operation name, when the shape has one. Target text.
    pub operation: Option<String>,
    /// The sessions the site map saw the shape in (its own traffic, not the
    /// comparison's sends); null when unknown (no node). Empty: seen with
    /// no session only.
    pub seen_in: Option<Vec<String>>,
    /// The reference session of the shape's newest result, when known.
    pub reference: Option<String>,
    /// A cell of the row is surprising.
    pub surprising: bool,
    /// The reasons of its surprising cells, each once, in the order
    /// `other-identity`, `public`, `seen-only-as`, `check`.
    pub reasons: Vec<Surprise>,
    /// One cell per column, in the column order.
    pub cells: Vec<MatrixCell>,
    /// The command that lists the shape's flows.
    pub flows_command: Option<crate::registry::CommandLine>,
}

/// One line of the legend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LegendEntry {
    /// The mark as the grid shows it.
    pub mark: String,
    /// What it means.
    pub meaning: String,
}

/// The result of `authz matrix`: the grid's data model (rows, cells,
/// surprising flags and reasons, legend), which the TUI's Sessions view
/// renders too, and the grid as text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AuthzMatrix {
    /// No result is stored at all (`authz compare` has not run).
    pub empty: bool,
    /// The columns: session names, `anon` last.
    pub sessions: Vec<String>,
    /// The column headers of the text grid, one per session (abbreviated to
    /// fit; escaped).
    pub abbreviations: Vec<String>,
    /// Sessions with results, or reference sessions, that are not columns
    /// (past 8 without `--sessions`).
    pub sessions_not_shown: u64,
    /// The filter terms, as given.
    pub filter: Vec<String>,
    /// Only surprising rows (`--surprising`).
    pub surprising_only: bool,
    /// What the rows are ordered by.
    pub order: String,
    /// Rows on this page.
    pub shown: u64,
    /// Rows of this page that are surprising.
    pub surprising: u64,
    /// More rows follow.
    pub more: bool,
    /// `--after` for the next page; null on the last.
    pub next_cursor: Option<String>,
    /// The rows.
    pub rows: Vec<MatrixRow>,
    /// The marks of the grid.
    pub legend: Vec<LegendEntry>,
    /// The grid as text prints it (printable ASCII, at most 80 columns).
    pub text: String,
}

/// `teapot authz matrix`.
#[derive(Debug)]
pub struct AuthzMatrixCommand;

impl Command for AuthzMatrixCommand {
    type Args = AuthzMatrixArgs;
    type Output = AuthzMatrix;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Show the stored authorization results as a grid of endpoints by session, surprising cells marked",
        "matrix",
    )
    .about(
        "Reads the results `authz compare` stored and lays them out: one row per endpoint shape, one column per \
         session (--sessions, or every session with a result, anon last; at most 8), each cell the latest result: \
         same, different, own-data (the same once each session's own identity is masked: a hint for review, never \
         a pass, unless structured owner evidence cleared it: reason owner-evidence, mark Oe), denied, blocked, \
         skipped (with its reason), reference (the session the requests were compared against) or untested. Every same or own-data cell (but one cleared by owner evidence) is surprising, as the compare marks it, and so is \
         a cell with the reason other-identity whatever its class (mark L: one session's identity in the other's \
         answer, a leak); the reason says why: other-identity, own-data, public (anonymous gets it too), seen-only-as (the \
         site map saw the endpoint only in other sessions' own traffic) or check. Surprising rows come first, across pages: --limit rows (default 50, at \
         most 1000), then `Next:` with --after. FILTER takes host:, path: (a template prefix), method: and shape: \
         terms, answered from the site map without reading flows; other terms are refused. The text grid fits 80 \
         columns, with abbreviated session names and a legend; --json has every cell's class, reason, status, \
         time, job, evidence flow ids and the `teapot flows diff` command. Paths and names are escaped in text and \
         whole in JSON. Read-only: sends nothing, and gives the same answer with or without an engine.",
    )
    .document("text")
    .args(&[
        ArgHint::positional("filter").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("sessions").value_name("SESSIONS"),
        ArgHint::flag("limit").short('n'),
        ArgHint::flag("after").value_name("CURSOR"),
    ])
    .examples(&[
        Example::new("The whole matrix, surprising rows first", "teapot authz matrix"),
        Example::new(
            "Three columns, one host",
            "teapot authz matrix 'host:app.example.test' --sessions alice,bob,anon",
        ),
        Example::new("Only the surprising rows", "teapot authz matrix --surprising"),
        Example::new("As JSON for an agent", "teapot authz matrix --json"),
    ])
    .workflow(&[
        Example::new(
            "Compare first (the matrix reads what it stored)",
            "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
        ),
        Example::new("Read the matrix", "teapot authz matrix --surprising --json").output(
            r#"{"matrix":{"empty":false,"sessions":["alice","bob","anon"],...,"rows":[{"shape_key":"s1-...","method":"GET","host":"https://app.example.test","path":"/api/orders/{id}","seen_in":["alice"],"reference":"alice","surprising":true,"reasons":["seen-only-as"],"cells":[{"session":"bob","state":"same","mark":"So","evidence":[57,58,59],"diff":"teapot flows diff 57 59","surprising":true,"surprise":"seen-only-as",...},...]}],...},"advice":[...]}"#,
        ),
        Example::new("Look at the surprising cell", "teapot flows diff 57 59"),
    ]);
}
