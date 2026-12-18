//! Query API: list, count and fetch flows by filter, with keyset paging and
//! bounded work. Short read transactions only.
//!
//! Owner: bn-55p. Used by `flows list|show|tail|export` (bn-30v), the TUI view
//! store and the storage benchmark (bn-2js).
//!
//! # How a filter is answered
//!
//! [`crate::filter_sql`] compiles the filter to two SQL conditions: `maybe`
//! (no match fails it) and `sure` (only matches pass it). A query selects the
//! `maybe` rows in order; a row where `sure` holds is accepted from its
//! columns, and any other is read back ([`Depth::Filter`](load::Depth)) and
//! decided by the in-memory evaluator ([`Matcher`]), with bodies read through
//! the blob store ([`StoreContext`]). So the result of every call equals the
//! evaluator's over the same flows; the differential test in `query/tests.rs`
//! holds the two together.
//!
//! # Bounded work, reported honestly
//!
//! Rows decided by the evaluator cost a read of the flow and maybe of its
//! bodies, so a call checks at most [`ScanLimits::flows`] of them and reads at
//! most [`ScanLimits::body_bytes`] of body. When a limit stops it, the result
//! says so ([`ScanReport::stopped`]): a [`Page`] carries a cursor that resumes
//! exactly after the last row examined (no row is skipped or repeated), and a
//! [`Count`] gives a lower and an upper bound instead of a number. The first
//! row of a call always fits the body budget ([`MIN_BODY_BUDGET`]), so paging
//! always makes progress.
//!
//! # How a page is read in order
//!
//! A list ordered by flow id wants its rows in id order so it can stop at
//! the end of the page. When SQLite's plan for the statement reads them in
//! that order (one index range, an index-backed set, the primary key), the
//! statement runs as planned. When the plan would sort every candidate first
//! (`USE TEMP B-TREE FOR ORDER BY`, seen with `EXPLAIN QUERY PLAN` before the
//! call; an `OR` of index ranges such as `host:`, `status:5xx` or `time:`),
//! the call first counts candidates, at most `W = sqrt(limit * newest id)`
//! of them (through the same indexes, so at most `W` index entries). Fewer
//! than `W`: sorting them is cheap, and the planned statement runs. Otherwise
//! the call walks the primary key from the cursor through a window of `W` ids
//! with no index (`NOT INDEXED`), testing each row, and stops as soon as the
//! page is full; only when the window leaves the page short (the matches are
//! older than the window) does it run the planned statement on the ids
//! beyond it. With matches spread evenly no step reads much more than `W`
//! rows. The cursor and the answer are the same either way (bn-qui).
//!
//! # Order and paging
//!
//! Rows are ordered by a [`SortKey`] and then by flow id, newest or oldest
//! first, and paged by keyset ([`Cursor`]), never by offset. Flow ids are given
//! out in commit order (`crate::record`), so newest-first paging by id is
//! stable under concurrent capture: new flows have higher ids and never shift
//! a page. Oldest-first paging returns them at the end. A walk by id is exact:
//! every flow that matched for the whole walk is listed once, and none twice.
//!
//! Time, size and status are mutable while a flow is in flight (`live` or
//! `intercepted`: the response head, its body and its end arrive in separate
//! writer batches) and fixed once it is final. A keyset cursor knows only the
//! key a row has now, so a row listed under its old key and moved ahead of the
//! cursor would be listed again (bn-16cu: a live flow without a status, listed
//! first oldest-first, then given its status). So in these sorts every flow
//! in flight sorts after every final one, in either order, by id, under one
//! fixed key ([`SortKey`]): the walk reaches them last, a flow's key changes
//! once (when it ends), and that change moves it from the end of the walk to
//! a place before it. The promise for a walk by time, size or status:
//!
//! - no row twice;
//! - every flow that matched for the whole walk and did not end during it
//!   (final from the start, or still in flight at the end) is listed once;
//! - a flow that ended during the walk is listed at most once: it is missed
//!   when it ended before the walk reached it and its final key lies behind
//!   the cursor. Walk by id for an exact list of everything.
//!
//! This rests on the writer never changing a final flow's time, size, status
//! or state: it refuses any record that would (bn-1y28, `crate::writer`,
//! "Final flows"), whatever a caller sends.
//!
//! # Transactions
//!
//! Each call is one read transaction on the caller's `open_read` connection,
//! begun and ended inside the call, so no read transaction outlives a query
//! call and the WAL is never pinned across an idle wait (plan 5.4). In WAL
//! mode readers do not block the writer.

mod decoded_cache;
mod load;
mod of_job;
mod origins;
mod values;
pub use decoded_cache::DecodedBodyCache;
pub use origins::{MAX_ORIGINS, OriginTraffic, Traffic};
pub use values::{DistinctField, MAX_DISTINCT};
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::io::Read as _;
use std::str::FromStr;
use std::sync::Arc;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension as _, Row};
use teapot_core::decode::{self, ChainError, Coding, Limits, Status};
use teapot_core::filter::Filter;
use teapot_core::filter::eval::{
    BodySide, BodyText, FlowContext, MAX_BODY_TEXT, Matcher, Scratch, inline_body_text,
};
use teapot_core::flow::{
    Annotations, Body, BodyHash, BodyRef, Completeness, ConnectionFacts, Flow, FlowId,
    FlowProtocol, FlowState, Headers, Origin, Provenance, Request, Response, Timing, WireBytes,
    WsMessage,
};
use teapot_core::noise::NoiseClass;
use teapot_core::scope::Scope;
use time::OffsetDateTime;

use crate::blob::{BlobConfig, BlobError, BlobStore, Verify};
use crate::filter_sql::{self, CompiledFilter, REQUEST_HTTP_VERSION};
use crate::open::{self, OpenError};
use crate::project::ProjectDir;
use crate::record::MessageKind;
use decoded_cache::{CacheKey, CachedBody};

/// Rows a [`ListOptions`] gets when it does not say.
pub const DEFAULT_LIMIT: usize = 100;
/// Most rows one [`FlowReader::list`] call returns: a TUI table of 100,000
/// summaries in one call.
pub const MAX_LIMIT: usize = 100_000;
/// Default most flows decided in memory per call.
pub const DEFAULT_SCAN_FLOWS: usize = 10_000;
/// Default most body bytes read per call for in-memory checks.
pub const DEFAULT_BODY_BUDGET: u64 = 256 * 1024 * 1024;
/// Smallest body budget: two bodies at the evaluator's limit, so one flow is
/// always decided and paging makes progress.
pub const MIN_BODY_BUDGET: u64 = 2 * MAX_BODY_TEXT as u64;
/// Most bytes [`FlowReader::read_body`] returns.
pub const MAX_BODY_READ: usize = MAX_BODY_TEXT;
/// Rows returned by a WebSocket history page when the caller does not choose.
pub const DEFAULT_WEBSOCKET_LIMIT: usize = 100;
/// Largest WebSocket history page. The store reads at most one extra row to
/// decide whether another page exists.
pub const MAX_WEBSOCKET_LIMIT: usize = 1_000;

/// Why a query failed.
#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    /// The project could not be opened.
    #[error(transparent)]
    Open(#[from] OpenError),
    /// An option is out of range.
    #[error("invalid query option: {0}")]
    BadOption(&'static str),
    /// A cursor that is not one this module made.
    #[error("invalid cursor {0:?}")]
    BadCursor(String),
    /// A flow's rows cannot be read back (a value this build does not know,
    /// or a damaged row).
    #[error("flow {id} cannot be read: {what}")]
    Unreadable {
        /// The flow.
        id: FlowId,
        /// What is wrong.
        what: String,
    },
    /// A body could not be read.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// SQLite failed.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Newest or oldest first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Order {
    /// Highest key first (the default: the latest flows).
    #[default]
    NewestFirst,
    /// Lowest key first.
    OldestFirst,
}

/// What rows are ordered by, before the flow id.
///
/// By time, size or status, a final flow without the value sorts lowest, and
/// a flow still in flight (`live` or `intercepted`) sorts after every final
/// one in either order, by id: its value can still change, and the end of the
/// walk is the one place a change cannot move a row ahead of the walk (module
/// docs, "Order and paging").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortKey {
    /// Flow id: arrival order. Stable under concurrent capture.
    #[default]
    Id,
    /// `time:` (response body end minus request start).
    Time,
    /// Response body size.
    Size,
    /// Response status.
    Status,
}

/// The key of a flow in flight, newest first: below every final key (-1 is
/// the lowest, a final flow without the value).
const IN_FLIGHT_NEWEST: i64 = -2;
/// The key of a flow in flight, oldest first: above every final key.
const IN_FLIGHT_OLDEST: i64 = i64::MAX;

const fn in_flight_key(order: Order) -> i64 {
    match order {
        Order::NewestFirst => IN_FLIGHT_NEWEST,
        Order::OldestFirst => IN_FLIGHT_OLDEST,
    }
}

impl SortKey {
    /// The SQL key: never NULL, so keyset comparisons are total. Equal to
    /// [`Summary::cursor`]'s key for the same row.
    fn sql(self, order: Order) -> String {
        let column = match self {
            Self::Id => return "flows.id".to_owned(),
            Self::Time => "duration_ns",
            Self::Size => "res_size",
            Self::Status => "status",
        };
        format!(
            "(CASE WHEN flows.state IN ('{}', '{}') THEN {} ELSE coalesce(flows.{column}, -1) END)",
            FlowState::Live.as_str(),
            FlowState::Intercepted.as_str(),
            in_flight_key(order),
        )
    }
}

/// Where a page ended: the sort key and id of the last row examined. Resume
/// with the same filter, sort and order.
///
/// Text form ([`fmt::Display`], [`FromStr`]): the id alone for [`SortKey::Id`],
/// else `key:id` (`25000000:412`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    /// The sort key's value (the id itself for [`SortKey::Id`]).
    pub key: i64,
    /// The flow id.
    pub id: FlowId,
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.id.to_rowid() == Some(self.key) {
            write!(f, "{}", self.id)
        } else {
            write!(f, "{}:{}", self.key, self.id)
        }
    }
}

impl FromStr for Cursor {
    type Err = QueryError;

    fn from_str(text: &str) -> Result<Self, QueryError> {
        let fail = || QueryError::BadCursor(teapot_core::redact::cut_for_message(text, 64));
        if text.len() > 48 {
            return Err(fail());
        }
        let digits = |s: &str, signed: bool| {
            let body = if signed {
                s.strip_prefix('-').unwrap_or(s)
            } else {
                s
            };
            !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit())
        };
        let (key, id) = match text.split_once(':') {
            Some((key, id)) if digits(key, true) && digits(id, false) => {
                (key.parse().map_err(|_| fail())?, id)
            }
            None if digits(text, false) => (text.parse().map_err(|_| fail())?, text),
            _ => return Err(fail()),
        };
        let id = id
            .parse::<i64>()
            .ok()
            .and_then(FlowId::from_rowid)
            .ok_or_else(fail)?;
        Ok(Self { key, id })
    }
}

/// How much in-memory checking one call may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Most flows decided by the evaluator.
    pub flows: usize,
    /// Most body bytes read for them. At least [`MIN_BODY_BUDGET`].
    pub body_bytes: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            flows: DEFAULT_SCAN_FLOWS,
            body_bytes: DEFAULT_BODY_BUDGET,
        }
    }
}

impl ScanLimits {
    const fn check(self) -> Result<(), QueryError> {
        if self.flows == 0 {
            return Err(QueryError::BadOption("scan.flows must be at least 1"));
        }
        if self.body_bytes < MIN_BODY_BUDGET {
            return Err(QueryError::BadOption(
                "scan.body_bytes must be at least MIN_BODY_BUDGET",
            ));
        }
        Ok(())
    }
}

/// What [`FlowReader::list`] returns and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListOptions {
    /// Sort key (then flow id).
    pub sort: SortKey,
    /// Direction.
    pub order: Order,
    /// Start after this row (a [`Page::next`] from the same filter and sort).
    pub after: Option<Cursor>,
    /// Most rows returned, 1 to [`MAX_LIMIT`].
    pub limit: usize,
    /// In-memory checking bounds.
    pub scan: ScanLimits,
    /// Origins left out in SQL, before the limit counts a row (bn-3a33):
    /// a caller that never wants teapot's own active traffic passes
    /// [`Origin::ACTIVE`], so a history full of it cannot fill the page.
    /// Empty: every origin.
    pub skip_origins: &'static [Origin],
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            sort: SortKey::Id,
            order: Order::NewestFirst,
            after: None,
            limit: DEFAULT_LIMIT,
            scan: ScanLimits::default(),
            skip_origins: &[],
        }
    }
}

/// Why a call stopped before it ran out of rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// [`ScanLimits::flows`] flows were decided in memory.
    FlowLimit,
    /// The next flow would have read past [`ScanLimits::body_bytes`].
    BodyBudget,
}

/// The work a call did, so a caller can say how sure its answer is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Rows SQL selected that the call looked at.
    pub examined: u64,
    /// Of those, rows decided by the evaluator in memory.
    pub checked_in_memory: u64,
    /// Body bytes read for them.
    pub body_bytes: u64,
    /// Rows that could not be read back (a value this build does not know, a
    /// damaged row) and were left out, and bodies the evaluator needed whose
    /// blob could not be read (a missing or damaged file; decided as having
    /// no text, bn-3mos).
    pub unreadable: u64,
    /// Set when a limit stopped the call early: more rows may match.
    pub stopped: Option<Stop>,
}

/// One row of a flow table: the columns on `flows`, no messages or bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Flow id.
    pub id: FlowId,
    /// State name (teapot-core `FlowState`; a newer teapot may write one this
    /// build does not know, so it is text).
    pub state: String,
    /// Origin name (teapot-core `Origin`), text for the same reason.
    pub origin: String,
    /// The flow this one was derived from.
    pub parent: Option<FlowId>,
    /// First byte of the request.
    pub started_at: OffsetDateTime,
    /// When the flow ended.
    pub ended_at: Option<OffsetDateTime>,
    /// Destination scheme, host and port (all or none).
    pub scheme: Option<String>,
    /// See `scheme`.
    pub host: Option<String>,
    /// See `scheme`.
    pub port: Option<u16>,
    /// Request method (lossy UTF-8 copy).
    pub method: Option<String>,
    /// Request path without the query.
    pub path: Option<String>,
    /// Request query string.
    pub query: Option<String>,
    /// Response status.
    pub status: Option<u16>,
    /// Response media type, lower-case.
    pub content_type: Option<String>,
    /// Request body size.
    pub req_size: Option<u64>,
    /// Response body size.
    pub res_size: Option<u64>,
    /// `time:` in nanoseconds: response body end minus request start.
    pub time_ns: Option<u64>,
    /// A WebSocket flow.
    pub websocket: bool,
    /// The protocol label of the recorded request leg.
    pub proto: Option<FlowProtocol>,
    /// Why it failed.
    pub error: Option<String>,
    /// The session it was sent as.
    pub session: Option<String>,
    /// The noise class given at capture; `none` when the flow has none
    /// (written before schema version 4 and not classified yet).
    pub noise: NoiseClass,
}

impl Summary {
    /// The state, when this build knows it.
    #[must_use]
    pub fn flow_state(&self) -> Option<FlowState> {
        self.state.parse().ok()
    }

    /// The origin, when this build knows it.
    #[must_use]
    pub fn flow_origin(&self) -> Option<Origin> {
        self.origin.parse().ok()
    }

    /// The cursor just after this row in a list by `sort` and `order`: the
    /// key the store sorts it by, for a caller that cuts a page short itself
    /// (`flows list` asks for one row more than it shows).
    #[must_use]
    pub fn cursor(&self, sort: SortKey, order: Order) -> Cursor {
        let signed = |v: Option<u64>| v.map_or(-1, |v| i64::try_from(v).unwrap_or(i64::MAX));
        let in_flight = self.flow_state().is_some_and(|s| !s.is_final());
        let key = match sort {
            SortKey::Id => self.id.to_rowid().unwrap_or(i64::MAX),
            _ if in_flight => in_flight_key(order),
            SortKey::Time => signed(self.time_ns),
            SortKey::Size => signed(self.res_size),
            SortKey::Status => self.status.map_or(-1, i64::from),
        };
        Cursor { key, id: self.id }
    }
}

/// The columns [`Summary::read`] reads, in order, before the request version.
/// The query appends `exact` and the sort key.
const SUMMARY_COLUMNS: &str = "flows.id, flows.state, flows.origin, flows.parent, \
     flows.started_at, flows.ended_at, flows.scheme, flows.host, flows.port, flows.method, \
     flows.path, flows.query, flows.status, flows.res_content_type, flows.req_size, \
     flows.res_size, flows.duration_ns, flows.websocket, flows.error, flows.session, flows.noise";
const SUMMARY_LEN: usize = 22;

impl Summary {
    fn read(r: &Row<'_>) -> rusqlite::Result<Self> {
        let u = |v: Option<i64>| v.and_then(|v| u64::try_from(v).ok());
        let u16_of = |v: Option<i64>| v.and_then(|v| u16::try_from(v).ok());
        let id: i64 = r.get(0)?;
        let websocket = r.get::<_, i64>(17)? != 0;
        let version = r.get::<_, Option<String>>(21)?.and_then(|v| v.parse().ok());
        Ok(Self {
            id: FlowId::from_rowid(id).unwrap_or(FlowId(0)),
            state: r.get(1)?,
            origin: r.get(2)?,
            parent: r.get::<_, Option<i64>>(3)?.and_then(FlowId::from_rowid),
            started_at: load::time_of(r.get(4)?),
            ended_at: r.get::<_, Option<i64>>(5)?.map(load::time_of),
            scheme: r.get(6)?,
            host: r.get(7)?,
            port: u16_of(r.get(8)?),
            method: r.get(9)?,
            path: r.get(10)?,
            query: r.get(11)?,
            status: u16_of(r.get(12)?),
            content_type: r.get(13)?,
            req_size: u(r.get(14)?),
            res_size: u(r.get(15)?),
            time_ns: u(r.get(16)?),
            websocket,
            proto: FlowProtocol::of(websocket, version),
            error: r.get(18)?,
            session: r.get(19)?,
            noise: r
                .get::<_, Option<String>>(20)?
                .and_then(|name| name.parse().ok())
                .unwrap_or_default(),
        })
    }
}

/// One page of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The matching flows, in order.
    pub flows: Vec<Summary>,
    /// Where to resume: set when the page is full or a limit stopped the
    /// call; `None` when no rows are left.
    pub next: Option<Cursor>,
    /// The work done.
    pub scan: ScanReport,
}

/// The number of matching flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// Matches found. The exact count when `complete`, else a lower bound.
    pub matched: u64,
    /// No more than this many match. Equals `matched` when `complete`.
    pub at_most: u64,
    /// True when every candidate was decided.
    pub complete: bool,
    /// The work done.
    pub scan: ScanReport,
}

/// How [`FlowReader::read_body`] reads a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyRead {
    /// Undo the content coding (`Content-Encoding`) of the message.
    pub decode: bool,
    /// Most bytes returned (of the stored body, or of the decoded output), at
    /// most [`MAX_BODY_READ`].
    pub max_bytes: usize,
}

impl Default for BodyRead {
    fn default() -> Self {
        Self {
            decode: false,
            max_bytes: 64 * 1024,
        }
    }
}

/// What decoding did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoding {
    /// Not asked for, or the message has no content coding: the bytes are as
    /// stored.
    AsStored,
    /// Decoded; the status says whether the output is whole.
    Decoded {
        /// How the decode ended (a limit, a fault, or complete).
        status: Status,
        /// The codings undone, in decode order.
        codings: Vec<Coding>,
    },
    /// The coding is unknown or the chain too deep: the bytes are as stored.
    Unsupported {
        /// Why.
        reason: String,
    },
}

/// A body read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyBytes {
    /// The bytes, at most [`BodyRead::max_bytes`].
    pub bytes: Vec<u8>,
    /// The stored (captured) length.
    pub stored_len: u64,
    /// True when `bytes` is less than the whole (stored, or decoded) body:
    /// cut at `max_bytes`, or a decode stopped at a limit or fault.
    pub cut: bool,
    /// Whether the capture itself is whole (a `truncated` or `interrupted`
    /// body is a prefix of what was sent; plan 6.6).
    pub completeness: Completeness,
    /// What decoding did.
    pub decoding: Decoding,
}

/// One bounded page of WebSocket message metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketPage {
    /// Whether the flow is a WebSocket flow. A WebSocket flow may have no
    /// messages yet, so this cannot be inferred from `messages`.
    pub websocket: bool,
    /// At most the requested number of rows, in ascending sequence order.
    pub messages: Vec<WsMessage>,
    /// Sequence to pass as `after` for the next page, when more rows existed
    /// in this transaction's snapshot.
    pub next: Option<u64>,
}

/// Reads flows from a project: an `open_read` connection and the blob store.
#[derive(Debug)]
pub struct FlowReader {
    conn: Connection,
    blobs: BlobStore,
    decoded_body_cache: Option<Arc<DecodedBodyCache>>,
    /// The scope `in:scope` is answered from (bn-1dh); none: nothing is in
    /// scope, as the evaluator's default context answers.
    scope: Option<Arc<Scope>>,
    /// The odd rows of a `shape:` lookup ([`filter_sql::odd_rows`]) and the
    /// database version they were read at (bn-2epn): reused by later calls
    /// while no connection has changed the database.
    odd: RefCell<Option<(DataVersion, filter_sql::OddRows)>>,
    /// False only in tests: `shape:` compiled without the lookup, the
    /// per-row reference form.
    shape_lookup: bool,
}

/// What says that the database has not changed between two read
/// transactions on one connection: `PRAGMA data_version` (changes when
/// another connection commits) and this connection's own change count.
type DataVersion = (i64, u64);

impl FlowReader {
    /// Opens `dir` read-only (works with or without a running engine).
    ///
    /// # Errors
    ///
    /// [`QueryError::Open`] or [`QueryError::Blob`].
    pub fn open(dir: &ProjectDir) -> Result<Self, QueryError> {
        let conn = open::open_read(dir)?;
        let blobs = BlobStore::open(dir, BlobConfig::default())?;
        Ok(Self::new(conn, blobs))
    }

    /// A reader over an existing read connection and blob store.
    #[must_use]
    pub fn new(conn: Connection, blobs: BlobStore) -> Self {
        conn.set_prepared_statement_cache_capacity(64);
        Self {
            conn,
            blobs,
            decoded_body_cache: None,
            scope: None,
            odd: RefCell::new(None),
            shape_lookup: true,
        }
    }

    /// Reuse decoded stored bodies across reads. Offset-zero reads can
    /// decode only a prefix when the coding permits it.
    #[must_use]
    pub fn with_decoded_body_cache(mut self, cache: Option<Arc<DecodedBodyCache>>) -> Self {
        self.decoded_body_cache = cache;
        self
    }

    /// This reader with `shape:` read per row (the form before bn-2epn), the
    /// reference the lookup is tested against.
    #[cfg(test)]
    pub(crate) const fn without_shape_lookup(mut self) -> Self {
        self.shape_lookup = false;
        self
    }

    /// The filter compiled for this reader's scope, its `shape:` nodes
    /// looked up in `conn`'s open transaction, which the query then runs in
    /// (`crate::filter_sql`, "Shapes through the host index").
    fn compile(&self, conn: &Connection, filter: &Filter) -> Result<CompiledFilter, QueryError> {
        let shapes = if self.shape_lookup {
            filter_sql::look_up_shapes(conn, filter, |c| self.odd_rows(c))?
        } else {
            None
        };
        Ok(filter_sql::compile_looked_up(
            filter,
            self.scope.as_deref(),
            shapes.as_ref(),
        ))
    }

    /// The odd rows at the open transaction's snapshot: the kept ones when
    /// the database is the one they were read from, else read again.
    fn odd_rows(&self, conn: &Connection) -> rusqlite::Result<filter_sql::OddRows> {
        let version: DataVersion = (
            conn.query_row("PRAGMA data_version", [], |r| r.get(0))?,
            conn.total_changes(),
        );
        if let Some((at, odd)) = self.odd.borrow().as_ref()
            && *at == version
        {
            return Ok(odd.clone());
        }
        let odd = filter_sql::odd_rows(conn)?;
        *self.odd.borrow_mut() = Some((version, odd.clone()));
        Ok(odd)
    }

    /// Answers `in:scope` from `scope` in every later call (a snapshot: the
    /// caller swaps it when scope changes). Without one, nothing is in scope.
    pub fn set_scope(&mut self, scope: Arc<Scope>) {
        self.scope = Some(scope);
    }

    /// `in:scope` for a flow already loaded: [`Scope::contains_flow`] on this
    /// reader's scope. `None` when no scope is set or the scope has no
    /// entries (nothing to mark), so a row can leave the marker out.
    #[must_use]
    pub fn flow_in_scope(&self, flow: &Flow) -> Option<bool> {
        let scope = self.scope.as_ref().filter(|s| !s.entries().is_empty())?;
        Some(scope.contains_flow(flow))
    }

    /// [`Self::flow_in_scope`] for flow `id`, read from the store (the
    /// request headers and connection, as the filter evaluator reads them).
    ///
    /// # Errors
    ///
    /// SQLite errors, rows this build cannot read back.
    pub fn id_in_scope(&self, id: FlowId) -> Result<Option<bool>, QueryError> {
        if self.scope.as_ref().is_none_or(|s| s.entries().is_empty()) {
            return Ok(None);
        }
        let tx = self.conn.unchecked_transaction()?;
        let flow = load::flow(&tx, &self.blobs, id, load::Depth::Filter)?;
        tx.commit()?;
        Ok(flow.and_then(|f| self.flow_in_scope(&f)))
    }

    /// The connection, for callers that run their own read queries.
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.conn
    }

    /// The matching flows, one page.
    ///
    /// # Errors
    ///
    /// [`QueryError::BadOption`] for a limit out of range, SQLite errors.
    pub fn list(&self, filter: &Filter, opts: &ListOptions) -> Result<Page, QueryError> {
        if opts.limit == 0 || opts.limit > MAX_LIMIT {
            return Err(QueryError::BadOption("limit must be 1 to MAX_LIMIT"));
        }
        opts.scan.check()?;
        let mut page = Page {
            flows: Vec::new(),
            next: None,
            scan: ScanReport::default(),
        };
        let tx = self.conn.unchecked_transaction()?;
        let compiled = self.compile(&tx, filter)?;
        if compiled.matches_nothing() {
            return Ok(page);
        }
        {
            let mut residual = Residual::new(
                filter,
                &compiled,
                &tx,
                &self.blobs,
                self.scope.as_deref(),
                opts.scan,
            );
            let mut last = opts.after;
            for access in list_plan(&tx, &compiled, opts)? {
                let (sql, params) = list_sql(&compiled, opts, access);
                let mut stmt = tx.prepare_cached(&sql)?;
                let mut rows = bind(&mut stmt, &params)?;
                let mut done = false;
                while let Some(r) = rows.next()? {
                    let summary = Summary::read(r)?;
                    let exact: bool = r.get(SUMMARY_LEN)?;
                    let here = Cursor {
                        key: r.get(SUMMARY_LEN + 1)?,
                        id: summary.id,
                    };
                    let matched = if exact {
                        true
                    } else {
                        match residual.decide(summary.id)? {
                            Decision::Stop(stop) => {
                                page.scan.stopped = Some(stop);
                                page.next = last;
                                done = true;
                                break;
                            }
                            Decision::Matched(m) => m,
                        }
                    };
                    page.scan.examined += 1;
                    last = Some(here);
                    if matched {
                        page.flows.push(summary);
                        if page.flows.len() == opts.limit {
                            page.next = last;
                            done = true;
                            break;
                        }
                    }
                }
                if done {
                    break;
                }
            }
            residual.report(&mut page.scan);
        }
        tx.commit()?;
        Ok(page)
    }

    /// Look up committed summaries and scope marks in the caller's ID order.
    /// Only residual filters and scope marks need to read a flow's details.
    ///
    /// # Errors
    /// SQLite errors or unreadable flows needed by the evaluator.
    pub fn lookup_summaries(
        &self,
        ids: &[FlowId],
        filter: &Filter,
    ) -> Result<Vec<(Summary, Option<bool>)>, QueryError> {
        let rowids: Vec<_> = ids
            .iter()
            .filter_map(|id| id.to_rowid().filter(|rowid| *rowid > 0))
            .collect();
        if rowids.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.conn.unchecked_transaction()?;
        let compiled = self.compile(&tx, filter)?;
        let mut params = compiled.params().to_vec();
        params.push(Value::Text(format!("{rowids:?}")));
        let sql = format!(
            "{}SELECT {SUMMARY_COLUMNS}, {REQUEST_HTTP_VERSION}, ({}) AS exact \
             FROM json_each(?{}) AS requested CROSS JOIN flows ON flows.id = requested.value \
             WHERE ({}) ORDER BY requested.key",
            compiled.with_clause(),
            compiled.sure(),
            params.len(),
            compiled.maybe(),
        );
        let needs_scope = self
            .scope
            .as_ref()
            .is_some_and(|scope| !scope.entries().is_empty());
        let matcher = Matcher::new(filter);
        let mut scratch = Scratch::new();
        let mut summaries = Vec::with_capacity(rowids.len());
        {
            let mut stmt = tx.prepare_cached(&sql)?;
            let mut rows = bind(&mut stmt, &params)?;
            while let Some(row) = rows.next()? {
                let summary = Summary::read(row)?;
                let exact: bool = row.get(SUMMARY_LEN)?;
                let scope = if exact && !needs_scope {
                    None
                } else {
                    let Some(flow) = load::flow(&tx, &self.blobs, summary.id, load::Depth::Filter)?
                    else {
                        continue;
                    };
                    if !exact {
                        let context = StoreContext::new(
                            &tx,
                            &self.blobs,
                            self.scope.as_deref(),
                            DEFAULT_BODY_BUDGET,
                        );
                        if !matcher.matches_with(&mut scratch, &flow, &context) {
                            continue;
                        }
                    }
                    self.flow_in_scope(&flow)
                };
                summaries.push((summary, scope));
            }
        }
        tx.commit()?;
        Ok(summaries)
    }

    /// How many flows match.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn count(&self, filter: &Filter, scan: ScanLimits) -> Result<Count, QueryError> {
        scan.check()?;
        let mut count = Count {
            matched: 0,
            at_most: 0,
            complete: true,
            scan: ScanReport::default(),
        };
        let tx = self.conn.unchecked_transaction()?;
        let compiled = self.compile(&tx, filter)?;
        if compiled.matches_nothing() {
            return Ok(count);
        }
        let with = compiled.with_clause();
        let params = compiled.params();
        let (sure, candidates) = {
            let mut stmt = tx.prepare_cached(&count_sql(&compiled))?;
            let mut rows = bind(&mut stmt, params)?;
            let row = rows.next()?;
            let n = |i| -> Result<u64, QueryError> {
                let v: Option<i64> = row.map(|r| r.get(i)).transpose()?;
                Ok(v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
            };
            (n(0)?, n(1)?)
        };
        count.matched = sure;
        count.at_most = count.matched;
        count.scan.examined = count.matched;
        if candidates > 0 {
            let unsure = format!("({}) AND NOT ({})", compiled.maybe(), compiled.sure());
            let mut residual = Residual::new(
                filter,
                &compiled,
                &tx,
                &self.blobs,
                self.scope.as_deref(),
                scan,
            );
            let mut decided = 0_u64;
            {
                let mut stmt = tx.prepare_cached(&format!(
                    "{with}SELECT flows.id FROM flows WHERE {unsure} ORDER BY flows.id DESC"
                ))?;
                let mut rows = bind(&mut stmt, params)?;
                while let Some(r) = rows.next()? {
                    let id = FlowId::from_rowid(r.get(0)?).unwrap_or(FlowId(0));
                    match residual.decide(id)? {
                        Decision::Stop(stop) => {
                            count.scan.stopped = Some(stop);
                            break;
                        }
                        Decision::Matched(m) => {
                            decided += 1;
                            count.matched += u64::from(m);
                        }
                    }
                }
            }
            residual.report(&mut count.scan);
            count.scan.examined += decided;
            let undecided = candidates.saturating_sub(decided);
            count.complete = undecided == 0;
            count.at_most = count.matched + undecided;
        }
        tx.commit()?;
        Ok(count)
    }

    /// Flow `id` with all its messages, WebSocket messages, annotations and
    /// connection facts; bodies are [`BodyRef::Hash`] references (read them
    /// with [`Self::read_body`]). `None` when there is no such flow.
    ///
    /// # Errors
    ///
    /// [`QueryError::Unreadable`] for rows this build cannot read back, SQLite
    /// and blob errors (the certificate chain).
    pub fn get(&self, id: FlowId) -> Result<Option<Flow>, QueryError> {
        let tx = self.conn.unchecked_transaction()?;
        let flow = load::flow(&tx, &self.blobs, id, load::Depth::Full)?;
        tx.commit()?;
        Ok(flow)
    }

    /// Flow `id` as a parent-chain walk needs it, at a cost that does not
    /// grow with the flow: origin, parent, destination, connection facts and
    /// the request line and headers, read from one row. No response, body,
    /// tag, certificate or WebSocket message is read (`websocket` is `None`
    /// for every flow). For a flow's lineage and scope only; use
    /// [`Self::get`] for anything else. `None` when there is no such flow.
    ///
    /// # Errors
    ///
    /// [`QueryError::Unreadable`] for a row this build cannot read back,
    /// SQLite errors.
    pub fn lineage(&self, id: FlowId) -> Result<Option<Flow>, QueryError> {
        load::lineage(&self.conn, id)
    }

    /// Reads one bounded page of WebSocket message metadata in relay order.
    /// `after` is the sequence returned by the preceding page. `None` means
    /// the flow does not exist; a non-WebSocket flow is represented by a page
    /// whose `websocket` field is false.
    ///
    /// Concurrent appends are stable: sequence numbers only increase, so a
    /// page resumed after its last sequence neither shifts nor repeats rows.
    ///
    /// # Errors
    ///
    /// [`QueryError::BadOption`] unless `limit` is from 1 through
    /// [`MAX_WEBSOCKET_LIMIT`], or the same row errors as [`Self::get`].
    pub fn websocket_messages(
        &self,
        id: FlowId,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Option<WebSocketPage>, QueryError> {
        if limit == 0 || limit > MAX_WEBSOCKET_LIMIT {
            return Err(QueryError::BadOption(
                "WebSocket limit must be 1 to MAX_WEBSOCKET_LIMIT",
            ));
        }
        let Some(rowid) = id.to_rowid() else {
            return Ok(None);
        };
        let tx = self.conn.unchecked_transaction()?;
        let websocket: Option<i64> = tx
            .prepare_cached("SELECT websocket FROM flows WHERE id = ?1")?
            .query_row([rowid], |r| r.get(0))
            .optional()?;
        let Some(websocket) = websocket else {
            tx.commit()?;
            return Ok(None);
        };
        if websocket == 0 {
            tx.commit()?;
            return Ok(Some(WebSocketPage {
                websocket: false,
                messages: Vec::new(),
                next: None,
            }));
        }
        let after = after.map_or(-1, |seq| i64::try_from(seq).unwrap_or(i64::MAX));
        let sql = format!(
            "SELECT {} FROM ws_messages \
             WHERE flow_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            load::WS_MESSAGE_COLUMNS
        );
        let mut messages = Vec::with_capacity(limit);
        {
            let mut stmt = tx.prepare_cached(&sql)?;
            let mut rows = stmt.query(rusqlite::params![
                rowid,
                after,
                i64::try_from(limit + 1).unwrap_or(i64::MAX),
            ])?;
            while let Some(row) = rows.next()? {
                messages.push(load::ws_message(row, id)?);
            }
        }
        let next = if messages.len() > limit {
            messages.truncate(limit);
            messages.last().map(|message| message.seq)
        } else {
            None
        };
        tx.commit()?;
        Ok(Some(WebSocketPage {
            websocket: true,
            messages,
            next,
        }))
    }

    /// Reads one WebSocket message's metadata directly by `(flow, seq)`.
    /// This never materializes the rest of the flow's message history.
    ///
    /// # Errors
    ///
    /// The same row and SQLite errors as [`Self::get`].
    pub fn websocket_message(&self, id: FlowId, seq: u64) -> Result<Option<WsMessage>, QueryError> {
        let Some(rowid) = id.to_rowid() else {
            return Ok(None);
        };
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT {} FROM ws_messages WHERE flow_id = ?1 AND seq = ?2",
            load::WS_MESSAGE_COLUMNS
        );
        let tx = self.conn.unchecked_transaction()?;
        let message = {
            let mut stmt = tx.prepare_cached(&sql)?;
            let mut rows = stmt.query((rowid, seq))?;
            rows.next()?
                .map(|row| load::ws_message(row, id))
                .transpose()?
        };
        tx.commit()?;
        Ok(message)
    }

    /// Reads one captured WebSocket payload, bounded like an HTTP body.
    /// `received` selects the separately retained pre-edit payload.
    ///
    /// # Errors
    ///
    /// [`QueryError::BadOption`] when `max_bytes` exceeds [`MAX_BODY_READ`],
    /// or the same blob and row errors as [`Self::get`].
    pub fn read_websocket_payload(
        &self,
        id: FlowId,
        seq: u64,
        received: bool,
        max_bytes: usize,
    ) -> Result<Option<BodyBytes>, QueryError> {
        if max_bytes > MAX_BODY_READ {
            return Err(QueryError::BadOption(
                "max_bytes must be at most MAX_BODY_READ",
            ));
        }
        let Some(rowid) = id.to_rowid() else {
            return Ok(None);
        };
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let sql = if received {
            "SELECT received_hash, received_captured, received_completeness \
             FROM ws_messages WHERE flow_id = ?1 AND seq = ?2"
        } else {
            "SELECT payload_hash, payload_captured, payload_completeness \
             FROM ws_messages WHERE flow_id = ?1 AND seq = ?2"
        };
        let tx = self.conn.unchecked_transaction()?;
        let row: Option<WsPayloadRow> = tx
            .prepare_cached(sql)?
            .query_row((rowid, seq), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((Some(hash), captured, completeness)) = row else {
            return Ok(None);
        };
        let unreadable = |what: &str| QueryError::Unreadable {
            id,
            what: what.to_owned(),
        };
        let hash = <[u8; 32]>::try_from(hash)
            .map(BodyHash)
            .map_err(|_| unreadable("a WebSocket payload hash is not 32 bytes"))?;
        let completeness: Completeness = completeness
            .as_deref()
            .unwrap_or("")
            .parse()
            .map_err(|_| unreadable("unknown WebSocket payload completeness"))?;
        let stored_len = u64::try_from(captured.unwrap_or(0)).unwrap_or(0);
        let blob = self.blobs.open_blob(&tx, &hash, Verify::Length)?;
        let (bytes, skipped) = read_blob(blob, 0, max_bytes).map_err(|source| BlobError::Io {
            path: self.blobs.path_of(&hash),
            source,
        })?;
        tx.commit()?;
        Ok(Some(BodyBytes {
            cut: skipped.saturating_add(bytes.len() as u64) < stored_len,
            bytes,
            stored_len,
            completeness,
            decoding: Decoding::AsStored,
        }))
    }

    /// Evaluate a filter for one current flow with the same scope, finding,
    /// and stored-body context used by list queries.
    ///
    /// # Errors
    /// The project or flow could not be read.
    pub fn matches_id(&self, id: FlowId, filter: &Filter) -> Result<bool, QueryError> {
        let tx = self.conn.unchecked_transaction()?;
        let flow = load::flow(&tx, &self.blobs, id, load::Depth::Filter)?;
        let matched = flow.is_some_and(|flow| {
            let context =
                StoreContext::new(&tx, &self.blobs, self.scope.as_deref(), DEFAULT_BODY_BUDGET);
            let mut scratch = Scratch::new();
            Matcher::new(filter).matches_with(&mut scratch, &flow, &context)
        });
        tx.commit()?;
        Ok(matched)
    }

    /// bn-jo96: the lowest-id flow whose parent is `parent` and that has
    /// `tag` (a job's resend of an unknown outcome: `retry:outcome-unknown`).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn child_tagged(&self, parent: FlowId, tag: &str) -> Result<Option<FlowId>, QueryError> {
        let id = self
            .conn
            .prepare_cached(
                "SELECT f.id FROM flows AS f \
                 JOIN flow_tags AS t ON t.flow_id = f.id AND t.tag = ?2 \
                 WHERE f.parent = ?1 ORDER BY f.id LIMIT 1",
            )?
            .query_row(
                rusqlite::params![i64::try_from(parent.0).unwrap_or(i64::MAX), tag],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        Ok(id.and_then(|i| u64::try_from(i).ok()).map(FlowId))
    }

    /// The body of one message of flow `id`, bounded, decoded on request.
    /// `None` when the flow or message does not exist or has no body section.
    /// A body still arriving is read up to the last commit, with completeness
    /// [`Completeness::Partial`] (bn-2xer).
    ///
    /// # Errors
    ///
    /// [`QueryError::BadOption`] for `max_bytes` over [`MAX_BODY_READ`];
    /// blob errors (a missing or damaged file is an error, never an empty
    /// body); SQLite errors.
    pub fn read_body(
        &self,
        id: FlowId,
        kind: MessageKind,
        read: BodyRead,
    ) -> Result<Option<BodyBytes>, QueryError> {
        self.read_body_at(id, kind, read, 0)
    }

    /// [`Self::read_body`] from `offset` on: the first `offset` bytes (of the
    /// stored body, or of the decoded output) are skipped, and `cut` says
    /// whether more follow the bytes returned (bn-1ti reads long bodies a
    /// window at a time). An uncoded body is skipped on disk; a coded one is
    /// decoded from its start and only the window returned. Readers with a
    /// cache reuse the bounded decoded prefix of a stored body across seeks.
    ///
    /// # Errors
    ///
    /// As [`Self::read_body`].
    pub fn read_body_at(
        &self,
        id: FlowId,
        kind: MessageKind,
        read: BodyRead,
        offset: u64,
    ) -> Result<Option<BodyBytes>, QueryError> {
        if read.max_bytes > MAX_BODY_READ {
            return Err(QueryError::BadOption(
                "max_bytes must be at most MAX_BODY_READ",
            ));
        }
        let Some(rowid) = id.to_rowid() else {
            return Ok(None);
        };
        let tx = self.conn.unchecked_transaction()?;
        let row: Option<BodyRow> = tx
            .prepare_cached(
                "SELECT headers, body_hash, body_captured, body_completeness, id FROM messages \
                 WHERE flow_id = ?1 AND kind = ?2",
            )?
            .query_row((rowid, kind.as_str()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        let Some((headers, hash, captured, completeness, message)) = row else {
            return Ok(None);
        };
        let unreadable = |what: &str| QueryError::Unreadable {
            id,
            what: what.to_owned(),
        };
        let headers = Headers::from_blob(&headers).map_err(|_| unreadable("header blob"))?;
        let coded = read.decode && headers.contains(b"content-encoding");
        // A coded body is decoded from all of its stored bytes, at most the
        // decoders' input cap (the capture limit).
        let want = if coded {
            Limits::default().max_input
        } else {
            read.max_bytes
        };
        // Uncoded: the first `offset` bytes are skipped (a stored body on
        // disk, a live one as its pieces are joined); coded: decoded from the
        // start and windowed after.
        let skip = if coded { 0 } else { offset };
        let mut cache_entry = None;
        let (raw, skipped, stored_len, completeness) = if let Some(hash) = hash {
            let hash = <[u8; 32]>::try_from(hash)
                .map(BodyHash)
                .map_err(|_| unreadable("a body hash is not 32 bytes"))?;
            let completeness: Completeness = completeness
                .as_deref()
                .unwrap_or("")
                .parse()
                .map_err(|_| unreadable("unknown completeness"))?;
            let stored_len = u64::try_from(captured.unwrap_or(0)).unwrap_or(0);
            let blob = self.blobs.open_blob(&tx, &hash, Verify::Length)?;
            // A cache lookup requires hashing the whole stored body. Keep
            // oversized blobs on the bounded, uncached path.
            if coded
                && blob.len() <= want as u64
                && let Some(cache) = &self.decoded_body_cache
                && let Ok(codings) = decode::parse_header_values(
                    headers.get_all(b"content-encoding"),
                    Limits::default().max_depth,
                )
                && !codings.is_empty()
            {
                cache_entry = Some((cache.as_ref(), CacheKey { hash, codings }));
            }
            let (raw, skipped) = read_blob(blob, skip, want).map_err(|source| BlobError::Io {
                path: self.blobs.path_of(&hash),
                source,
            })?;
            (raw, skipped, stored_len, completeness)
        } else {
            // A body still arriving (bn-2xer): its committed pieces.
            let skip = usize::try_from(skip).unwrap_or(usize::MAX);
            let Some((mut raw, total)) =
                load::live_pieces(&tx, id, message, want.saturating_add(skip))?
            else {
                return Ok(None);
            };
            let skipped = raw.len().min(skip);
            raw.drain(..skipped);
            (raw, skipped as u64, total, Completeness::Partial)
        };
        tx.commit()?;
        let body = if coded {
            decoded_window(
                &headers,
                raw,
                read,
                offset,
                stored_len,
                completeness,
                cache_entry,
            )?
        } else {
            BodyBytes {
                cut: skipped.saturating_add(raw.len() as u64) < stored_len,
                bytes: raw,
                stored_len,
                completeness,
                decoding: Decoding::AsStored,
            }
        };
        Ok(Some(body))
    }
}

/// The window `offset..offset + max_bytes` of a coded body's decoded output
/// A cache fill decodes up to the usual limits once. A cache-eligible offset
/// zero read can decode a prefix when that gives the same window as a fill.
fn decoded_window(
    headers: &Headers,
    mut raw: Vec<u8>,
    read: BodyRead,
    offset: u64,
    stored_len: u64,
    completeness: Completeness,
    cache_entry: Option<(&DecodedBodyCache, CacheKey)>,
) -> Result<BodyBytes, BlobError> {
    let window = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = window.saturating_add(read.max_bytes);
    let mut limits = Limits::default();
    let cache_eligible = cache_entry.is_some();
    let (decoded, fill_cache) = if let Some((cache, key)) = cache_entry {
        key.verify(&raw)?;
        if let Some(body) = cache.window(&key, read, offset, stored_len, completeness) {
            return Ok(body);
        }
        if offset == 0
            && matches!(
                key.codings.as_slice(),
                [Coding::Gzip | Coding::Brotli | Coding::Zstd]
            )
        {
            (
                decode::decode_chain_preview(&key.codings, &raw, &limits, end),
                None,
            )
        } else {
            // A chain shares one allowance across its stages. Deflate can
            // also pick a different reader if the raw fallback completes.
            (
                decode::decode_chain(&key.codings, &raw, &limits),
                Some((cache, key)),
            )
        }
    } else {
        limits.max_output = limits.max_output.min(end);
        (decode::decode_body(headers, &raw, &limits), None)
    };
    #[cfg(test)]
    if let Ok(d) = &decoded {
        tests::record_decoded_bytes(d.data.len());
    }
    Ok(match decoded {
        Ok(d) if cache_eligible => {
            let cached = CachedBody {
                decoded: d,
                raw_len: raw.len() as u64,
            };
            let body = cached.window(read, offset, stored_len, completeness);
            if let Some((cache, key)) = fill_cache {
                cache.insert(key, cached);
            }
            body
        }
        Ok(mut d) => BodyBytes {
            cut: !d.is_complete() || (raw.len() as u64) < stored_len,
            bytes: {
                d.data.drain(..window.min(d.data.len()));
                d.data
            },
            stored_len,
            completeness,
            decoding: if d.codings.is_empty() {
                Decoding::AsStored
            } else {
                Decoding::Decoded {
                    status: d.status,
                    codings: d.codings,
                }
            },
        },
        Err(e) => {
            // Not decodable: the window is of the stored bytes.
            raw.drain(..window.min(raw.len()));
            raw.truncate(read.max_bytes);
            BodyBytes {
                cut: offset.saturating_add(raw.len() as u64) < stored_len,
                bytes: raw,
                stored_len,
                completeness,
                decoding: Decoding::Unsupported {
                    reason: chain_reason(&e),
                },
            }
        }
    })
}

/// Read at most `want` bytes of a validated blob after discarding `skip`.
fn read_blob(
    mut blob: crate::blob::BlobReader,
    skip: u64,
    want: usize,
) -> std::io::Result<(Vec<u8>, u64)> {
    let skipped = if skip == 0 {
        0
    } else {
        std::io::copy(&mut (&mut blob).take(skip), &mut std::io::sink())?
    };
    let mut raw = Vec::new();
    blob.take(want as u64).read_to_end(&mut raw)?;
    Ok((raw, skipped))
}

/// A message's headers, body hash, captured length, completeness and row id.
type BodyRow = (Vec<u8>, Option<Vec<u8>>, Option<i64>, Option<String>, i64);

/// A WebSocket payload hash, captured length and completeness.
type WsPayloadRow = (Option<Vec<u8>>, Option<i64>, Option<String>);

/// Binds the parameters `stmt` uses (`?1` to its highest placeholder; a
/// condition may leave some of a compiled filter's parameters unused) and
/// runs it.
fn bind<'s>(
    stmt: &'s mut rusqlite::Statement<'_>,
    params: &[Value],
) -> rusqlite::Result<rusqlite::Rows<'s>> {
    for i in 1..=stmt.parameter_count() {
        let value = params
            .get(i - 1)
            .ok_or(rusqlite::Error::InvalidParameterCount(i, params.len()))?;
        stmt.raw_bind_parameter(i, value)?;
    }
    Ok(stmt.raw_query())
}

fn chain_reason(e: &ChainError) -> String {
    e.to_string()
}

/// How one list statement reads `flows` (module docs, "How a page is read
/// in order").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Access {
    /// Walk the primary key (`NOT INDEXED`) instead of SQLite's plan.
    walk: bool,
    /// Only ids above this (a [`SortKey::Id`] list: the cursor or a window).
    above: Option<i64>,
    /// Only ids below this.
    below: Option<i64>,
}

impl Access {
    /// SQLite's plan, from the cursor.
    fn planned(opts: &ListOptions) -> Self {
        let mut access = Self {
            walk: false,
            above: None,
            below: None,
        };
        if opts.sort == SortKey::Id
            && let Some(after) = opts.after
        {
            let id = after.id.to_rowid().unwrap_or(i64::MAX);
            match opts.order {
                Order::NewestFirst => access.below = Some(id),
                Order::OldestFirst => access.above = Some(id),
            }
        }
        access
    }
}

/// The statements a list runs, in order, each going on where the one before
/// it stopped (module docs, "How a page is read in order").
fn list_plan(
    conn: &Connection,
    compiled: &CompiledFilter,
    opts: &ListOptions,
) -> Result<Vec<Access>, QueryError> {
    let planned = Access::planned(opts);
    if opts.sort != SortKey::Id {
        return Ok(vec![planned]);
    }
    let (sql, params) = list_sql(compiled, opts, planned);
    if !sorts_everything(conn, &sql, &params)? {
        return Ok(vec![planned]);
    }
    let newest: Option<i64> = conn
        .prepare_cached("SELECT max(id) FROM flows")?
        .query_row([], |r| r.get(0))?;
    let Some(newest) = newest else {
        return Ok(vec![planned]);
    };
    let window = walk_window(opts.limit, newest);
    if candidates(conn, compiled, planned, opts.skip_origins, window)? < window {
        return Ok(vec![planned]);
    }
    let walk = |above, below| Access {
        walk: true,
        above,
        below,
    };
    Ok(match opts.order {
        Order::NewestFirst => {
            let start = planned.below.unwrap_or_else(|| newest.saturating_add(1));
            let end = start.saturating_sub(window);
            if end <= 1 {
                vec![walk(None, Some(start))]
            } else {
                vec![
                    walk(Some(end - 1), Some(start)),
                    Access {
                        below: Some(end),
                        ..planned
                    },
                ]
            }
        }
        Order::OldestFirst => {
            let start = planned.above.unwrap_or(0);
            let end = start.saturating_add(window);
            if end >= newest {
                vec![walk(Some(start), None)]
            } else {
                vec![
                    walk(Some(start), Some(end + 1)),
                    Access {
                        above: Some(end),
                        ..planned
                    },
                ]
            }
        }
    })
}

/// How many rows in `access`'s id range `maybe` selects, counting at most
/// `most`.
fn candidates(
    conn: &Connection,
    compiled: &CompiledFilter,
    access: Access,
    skip_origins: &[Origin],
    most: i64,
) -> Result<i64, QueryError> {
    let mut params = compiled.params().to_vec();
    let mut wheres = vec![format!("({})", compiled.maybe())];
    wheres.extend(skip_origins_sql(&mut params, skip_origins));
    for (bound, op) in [(access.above, ">"), (access.below, "<")] {
        if let Some(id) = bound {
            params.push(Value::Integer(id));
            wheres.push(format!("flows.id {op} ?{}", params.len()));
        }
    }
    params.push(Value::Integer(most));
    let sql = format!(
        "{}SELECT count(*) FROM (SELECT 1 FROM flows WHERE {} LIMIT ?{})",
        compiled.with_clause(),
        wheres.join(" AND "),
        params.len()
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let n = bind(&mut stmt, &params)?
        .next()?
        .map(|r| r.get::<_, i64>(0))
        .transpose()?;
    Ok(n.unwrap_or(0))
}

/// Ids a list walks before it falls back to the planned statement:
/// `sqrt(limit * newest)`, at least `limit`. At the density where a walk of
/// that many rows just fails to fill the page, about as many matches lie
/// beyond it, so neither half costs much more than the other.
fn walk_window(limit: usize, newest: i64) -> i64 {
    let span = u64::try_from(newest).unwrap_or(0);
    let limit = limit as u64;
    let w = limit.saturating_mul(span).isqrt().max(limit);
    i64::try_from(w).unwrap_or(i64::MAX)
}

/// True when SQLite's plan for `sql` sorts its rows for the statement's own
/// `ORDER BY` (a temp b-tree at the top level of the plan, not one inside a
/// set it builds), so it reads every candidate before the first row comes
/// out.
fn sorts_everything(conn: &Connection, sql: &str, params: &[Value]) -> Result<bool, QueryError> {
    let mut stmt = conn.prepare_cached(&format!("EXPLAIN QUERY PLAN {sql}"))?;
    let mut rows = bind(&mut stmt, params)?;
    while let Some(r) = rows.next()? {
        let parent: i64 = r.get(1)?;
        let detail: String = r.get(3)?;
        if parent == 0 && detail.starts_with("USE TEMP B-TREE FOR") && detail.contains("ORDER BY") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `flows.origin NOT IN (...)` for [`ListOptions::skip_origins`], its
/// names bound after `params`; none when the list is empty. The column is
/// `NOT NULL`, so the condition is two-valued.
fn skip_origins_sql(params: &mut Vec<Value>, skip: &[Origin]) -> Option<String> {
    if skip.is_empty() {
        return None;
    }
    let mut names = Vec::with_capacity(skip.len());
    for origin in skip {
        params.push(Value::Text(origin.as_str().to_owned()));
        names.push(format!("?{}", params.len()));
    }
    Some(format!("flows.origin NOT IN ({})", names.join(", ")))
}

/// The list statement and its parameters.
fn list_sql(compiled: &CompiledFilter, opts: &ListOptions, access: Access) -> (String, Vec<Value>) {
    let mut params: Vec<Value> = compiled.params().to_vec();
    let skip = skip_origins_sql(&mut params, opts.skip_origins);
    let mut bind = |v: Value| {
        params.push(v);
        format!("?{}", params.len())
    };
    let key = opts.sort.sql(opts.order);
    let (cmp, dir) = match opts.order {
        Order::NewestFirst => ("<", "DESC"),
        Order::OldestFirst => (">", "ASC"),
    };
    let mut wheres = vec![format!("({})", compiled.maybe())];
    wheres.extend(skip);
    if opts.sort == SortKey::Id {
        if let Some(above) = access.above {
            let p = bind(Value::Integer(above));
            wheres.push(format!("flows.id > {p}"));
        }
        if let Some(below) = access.below {
            let p = bind(Value::Integer(below));
            wheres.push(format!("flows.id < {p}"));
        }
    } else if let Some(after) = opts.after {
        let id = bind(Value::Integer(after.id.to_rowid().unwrap_or(i64::MAX)));
        let k = bind(Value::Integer(after.key));
        wheres.push(format!(
            "({key} {cmp} {k} OR ({key} = {k} AND flows.id {cmp} {id}))"
        ));
    }
    let order = if opts.sort == SortKey::Id {
        format!("flows.id {dir}")
    } else {
        format!("{key} {dir}, flows.id {dir}")
    };
    // Every row examined is accepted (at most `limit`) or decided in memory
    // (at most `scan.flows`), so this bound never cuts a call short.
    let limit = bind(Value::Integer(
        i64::try_from(opts.limit.saturating_add(opts.scan.flows)).unwrap_or(i64::MAX),
    ));
    let sql = format!(
        "{}SELECT {SUMMARY_COLUMNS}, {REQUEST_HTTP_VERSION}, ({}) AS exact, {key} AS sort_key FROM flows{} \
         WHERE {} ORDER BY {order} LIMIT {limit}",
        compiled.with_clause(),
        compiled.sure(),
        if access.walk { " NOT INDEXED" } else { "" },
        wheres.join(" AND "),
    );
    (sql, params)
}

/// The statement a count starts with: the rows SQL is sure of, and the
/// other candidates (for the evaluator), in one pass over the `maybe` rows,
/// so the sets a filter uses are built once, not once per number (bn-qui).
fn count_sql(compiled: &CompiledFilter) -> String {
    let with = compiled.with_clause();
    let maybe = compiled.maybe();
    if compiled.is_exact() {
        return format!("{with}SELECT count(*), 0 FROM flows WHERE {maybe}");
    }
    let sure = compiled.sure();
    format!(
        "{with}SELECT coalesce(sum(CASE WHEN ({sure}) THEN 1 ELSE 0 END), 0), \
         coalesce(sum(CASE WHEN ({sure}) THEN 0 ELSE 1 END), 0) FROM flows WHERE {maybe}"
    )
}

/// The outcome of deciding one row in memory.
enum Decision {
    Matched(bool),
    Stop(Stop),
}

/// The in-memory half of a query: reads flows back and runs the evaluator.
struct Residual<'a> {
    matcher: Option<Matcher>,
    scratch: Scratch,
    conn: &'a Connection,
    ctx: StoreContext<'a>,
    limits: ScanLimits,
    checked: u64,
    unreadable: u64,
}

impl<'a> Residual<'a> {
    fn new(
        filter: &Filter,
        compiled: &CompiledFilter,
        conn: &'a Connection,
        blobs: &'a BlobStore,
        scope: Option<&'a Scope>,
        limits: ScanLimits,
    ) -> Self {
        Self {
            matcher: (!compiled.is_exact()).then(|| Matcher::new(filter)),
            scratch: Scratch::new(),
            conn,
            ctx: StoreContext::new(conn, blobs, scope, limits.body_bytes),
            limits,
            checked: 0,
            unreadable: 0,
        }
    }

    fn decide(&mut self, id: FlowId) -> Result<Decision, QueryError> {
        if self.checked >= self.limits.flows as u64 {
            return Ok(Decision::Stop(Stop::FlowLimit));
        }
        let Some(matcher) = &self.matcher else {
            return Ok(Decision::Matched(true));
        };
        let flow = match load::flow(self.conn, self.ctx.blobs, id, load::Depth::Filter) {
            Ok(Some(flow)) => flow,
            Ok(None) => return Ok(Decision::Matched(false)),
            Err(QueryError::Unreadable { .. }) => {
                self.unreadable += 1;
                self.checked += 1;
                return Ok(Decision::Matched(false));
            }
            Err(e) => return Err(e),
        };
        self.ctx.start_flow();
        let verdict = matcher.matches_with(&mut self.scratch, &flow, &self.ctx);
        if self.ctx.exhausted.get() {
            // This flow's answer is not trustworthy: a body was left unread.
            return Ok(Decision::Stop(Stop::BodyBudget));
        }
        self.ctx.commit_flow();
        self.checked += 1;
        Ok(Decision::Matched(verdict))
    }

    const fn report(&self, scan: &mut ScanReport) {
        scan.checked_in_memory = self.checked;
        scan.unreadable = self.unreadable + self.ctx.unreadable.get();
        scan.body_bytes = self.ctx.used.get();
    }
}

/// The evaluator's context over the store: bodies read through the blob
/// store and read as `filter::eval::inline_body_text` reads an inline body;
/// `in:scope` from the reader's scope (as `filter::eval::ScopedContext`, "no"
/// without one); noise as stored on the flow; `has:finding` from
/// `finding_evidence` (bn-2xvu; `crate::filter_sql` compiles those terms to
/// the same answers).
struct StoreContext<'a> {
    conn: &'a Connection,
    blobs: &'a BlobStore,
    scope: Option<&'a Scope>,
    budget: u64,
    /// Bytes read by flows already decided.
    used: Cell<u64>,
    /// Bytes read for the flow being decided.
    this_flow: Cell<u64>,
    exhausted: Cell<bool>,
    /// Bodies whose blob could not be read.
    unreadable: Cell<u64>,
    /// Bodies of the flow being decided, read once each (`None`: not read
    /// yet).
    cache: RefCell<[Option<BodyText<'static>>; 2]>,
}

impl<'a> StoreContext<'a> {
    const fn new(
        conn: &'a Connection,
        blobs: &'a BlobStore,
        scope: Option<&'a Scope>,
        budget: u64,
    ) -> Self {
        Self {
            conn,
            blobs,
            scope,
            budget,
            used: Cell::new(0),
            this_flow: Cell::new(0),
            exhausted: Cell::new(false),
            unreadable: Cell::new(0),
            cache: RefCell::new([None, None]),
        }
    }

    fn start_flow(&self) {
        self.this_flow.set(0);
        self.exhausted.set(false);
        *self.cache.borrow_mut() = [None, None];
    }

    fn commit_flow(&self) {
        self.used.set(self.used.get() + self.this_flow.get());
    }

    /// The text of one body; reads and decodes it.
    fn read_text(
        &self,
        side: BodySide,
        headers: &Headers,
        body: &Body,
        max: usize,
    ) -> BodyText<'static> {
        let hash = match &body.content {
            BodyRef::Hash(hash) => *hash,
            _ => return BodyText::Unavailable,
        };
        // A coded body is decoded from all its stored bytes (at most the
        // decoders' input cap); a plain one is read up to the limit.
        let want = if headers.contains(b"content-encoding") {
            Limits::default().max_input
        } else {
            max
        };
        let want = (want as u64).min(body.captured_len);
        let spent = self.used.get() + self.this_flow.get();
        if spent.saturating_add(want) > self.budget {
            self.exhausted.set(true);
            return BodyText::Unavailable;
        }
        let mut bytes = Vec::new();
        let read = self
            .blobs
            .open_blob(self.conn, &hash, Verify::Length)
            .map_err(|_| ())
            .and_then(|r| r.take(want).read_to_end(&mut bytes).map_err(|_| ()));
        self.this_flow
            .set(self.this_flow.get() + bytes.len() as u64);
        if read.is_err() {
            // As the indexer: an unreadable body has no text. Counted, so a
            // query says it decided without it.
            self.unreadable.set(self.unreadable.get() + 1);
            return BodyText::Unavailable;
        }
        // The evaluator's own reading, binary rule included.
        let scratch = scratch_flow(side, headers.clone(), bytes);
        match inline_body_text(&scratch, side, max) {
            BodyText::Text(text) => BodyText::Text(Cow::Owned(text.into_owned())),
            BodyText::Binary => BodyText::Binary,
            BodyText::Absent | BodyText::Unavailable => BodyText::Unavailable,
        }
    }
}

impl FlowContext for StoreContext<'_> {
    fn in_scope(&self, flow: &Flow) -> bool {
        self.scope.is_some_and(|s| s.contains_flow(flow))
    }

    // bn-2xvu (M5): from `finding_evidence`, as `crate::filter_sql` compiles
    // the term; a read error answers no, as an unreadable body has no text.
    fn has_finding(&self, flow: &Flow) -> bool {
        crate::findings::has_finding(self.conn, flow.id).unwrap_or(false)
    }

    fn body_text<'b>(&'b self, flow: &'b Flow, side: BodySide, max: usize) -> BodyText<'b> {
        let (body, headers) = match side {
            BodySide::Request => (flow.request.body.as_ref(), &flow.request.headers),
            BodySide::Response => match &flow.response {
                Some(r) => (r.body.as_ref(), &r.headers),
                None => return BodyText::Absent,
            },
        };
        let Some(body) = body else {
            return BodyText::Absent;
        };
        if let BodyRef::Bytes(_) = &body.content {
            return inline_body_text(flow, side, max);
        }
        let slot = usize::from(side == BodySide::Response);
        let cached = self.cache.borrow()[slot].clone();
        cached.unwrap_or_else(|| {
            let text = self.read_text(side, headers, body, max);
            if !self.exhausted.get() {
                self.cache.borrow_mut()[slot] = Some(text.clone());
            }
            text
        })
    }
}

/// A flow holding only one message's headers and body bytes, for
/// [`inline_body_text`].
fn scratch_flow(side: BodySide, headers: Headers, bytes: Vec<u8>) -> Flow {
    let timing = Timing::starting(OffsetDateTime::UNIX_EPOCH);
    let body = Some(Body::complete_bytes(bytes));
    let mut request = Request {
        line: None,
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: timing.clone(),
    };
    let response = match side {
        BodySide::Request => {
            request.headers = headers;
            request.body = body;
            None
        }
        BodySide::Response => Some(Response {
            line: None,
            headers,
            body,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing,
        }),
    };
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: None,
        connection: ConnectionFacts::default(),
        request,
        request_sent: None,
        response,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}
