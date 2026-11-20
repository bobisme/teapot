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
//! # Order and paging
//!
//! Rows are ordered by a [`SortKey`] and then by flow id, newest or oldest
//! first, and paged by keyset ([`Cursor`]), never by offset. Flow ids are given
//! out in commit order (`crate::record`), so newest-first paging by id is
//! stable under concurrent capture: new flows have higher ids and never shift
//! a page. Oldest-first paging returns them at the end. Sorting by time, size
//! or status is stable for final flows; a live flow's value can still change
//! between pages.
//!
//! # Transactions
//!
//! Each call is one read transaction on the caller's `open_read` connection,
//! begun and ended inside the call, so no read transaction outlives a query
//! call and the WAL is never pinned across an idle wait (plan 5.4). In WAL
//! mode readers do not block the writer.

mod load;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::io::Read as _;
use std::str::FromStr;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension as _, Row};
use teapot_core::decode::{self, ChainError, Coding, Limits, Status};
use teapot_core::filter::Filter;
use teapot_core::filter::eval::{
    BodySide, BodyText, FlowContext, MAX_BODY_TEXT, Matcher, Scratch, inline_body_text,
};
use teapot_core::flow::{
    Annotations, Body, BodyHash, BodyRef, Completeness, ConnectionFacts, Flow, FlowId, FlowState,
    Headers, Origin, Provenance, Request, Response, Timing, WireBytes,
};
use time::OffsetDateTime;

use crate::blob::{BlobConfig, BlobError, BlobStore, Verify};
use crate::filter_sql::{self, CompiledFilter};
use crate::open::{self, OpenError};
use crate::project::ProjectDir;
use crate::record::MessageKind;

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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortKey {
    /// Flow id: arrival order. Stable under concurrent capture.
    #[default]
    Id,
    /// `time:` (response body end minus request start); flows without one sort
    /// lowest.
    Time,
    /// Response body size; flows without one sort lowest.
    Size,
    /// Response status; flows without one sort lowest.
    Status,
}

impl SortKey {
    /// The SQL key: never NULL, so keyset comparisons are total.
    const fn sql(self) -> &'static str {
        match self {
            Self::Id => "flows.id",
            Self::Time => "coalesce(flows.duration_ns, -1)",
            Self::Size => "coalesce(flows.res_size, -1)",
            Self::Status => "coalesce(flows.status, -1)",
        }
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
        let fail = || QueryError::BadCursor(text.chars().take(64).collect());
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
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            sort: SortKey::Id,
            order: Order::NewestFirst,
            after: None,
            limit: DEFAULT_LIMIT,
            scan: ScanLimits::default(),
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
    /// damaged row) and were left out.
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
    /// Why it failed.
    pub error: Option<String>,
    /// The session it was sent as.
    pub session: Option<String>,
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
}

/// The columns [`Summary::read`] reads, in order; the query appends `exact`
/// and the sort key.
const SUMMARY_COLUMNS: &str = "flows.id, flows.state, flows.origin, flows.parent, \
     flows.started_at, flows.ended_at, flows.scheme, flows.host, flows.port, flows.method, \
     flows.path, flows.query, flows.status, flows.res_content_type, flows.req_size, \
     flows.res_size, flows.duration_ns, flows.websocket, flows.error, flows.session";
const SUMMARY_LEN: usize = 20;

impl Summary {
    fn read(r: &Row<'_>) -> rusqlite::Result<Self> {
        let u = |v: Option<i64>| v.and_then(|v| u64::try_from(v).ok());
        let u16_of = |v: Option<i64>| v.and_then(|v| u16::try_from(v).ok());
        let id: i64 = r.get(0)?;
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
            websocket: r.get::<_, i64>(17)? != 0,
            error: r.get(18)?,
            session: r.get(19)?,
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

/// Reads flows from a project: an `open_read` connection and the blob store.
#[derive(Debug)]
pub struct FlowReader {
    conn: Connection,
    blobs: BlobStore,
}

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
        Self { conn, blobs }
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
        let compiled = filter_sql::compile(filter);
        let mut page = Page {
            flows: Vec::new(),
            next: None,
            scan: ScanReport::default(),
        };
        if compiled.matches_nothing() {
            return Ok(page);
        }
        let (sql, params) = list_sql(&compiled, opts);
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut residual = Residual::new(filter, &compiled, &tx, &self.blobs, opts.scan);
            let mut stmt = tx.prepare_cached(&sql)?;
            let mut rows = bind(&mut stmt, &params)?;
            let mut last = opts.after;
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
                        break;
                    }
                }
            }
            residual.report(&mut page.scan);
        }
        tx.commit()?;
        Ok(page)
    }

    /// How many flows match.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn count(&self, filter: &Filter, scan: ScanLimits) -> Result<Count, QueryError> {
        scan.check()?;
        let compiled = filter_sql::compile(filter);
        let mut count = Count {
            matched: 0,
            at_most: 0,
            complete: true,
            scan: ScanReport::default(),
        };
        if compiled.matches_nothing() {
            return Ok(count);
        }
        let with = compiled.with_clause();
        let params = compiled.params();
        let one = |sql: &str| -> Result<u64, QueryError> {
            let mut stmt = self.conn.prepare_cached(sql)?;
            let n: Option<i64> = bind(&mut stmt, params)?
                .next()?
                .map(|r| r.get(0))
                .transpose()?;
            Ok(n.and_then(|n| u64::try_from(n).ok()).unwrap_or(0))
        };
        let tx = self.conn.unchecked_transaction()?;
        count.matched = one(&format!(
            "{with}SELECT count(*) FROM flows WHERE {}",
            compiled.sure()
        ))?;
        count.at_most = count.matched;
        count.scan.examined = count.matched;
        if !compiled.is_exact() {
            let unsure = format!("({}) AND NOT ({})", compiled.maybe(), compiled.sure());
            let candidates = one(&format!("{with}SELECT count(*) FROM flows WHERE {unsure}"))?;
            let mut residual = Residual::new(filter, &compiled, &tx, &self.blobs, scan);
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

    /// The body of one message of flow `id`, bounded, decoded on request.
    /// `None` when the flow or message does not exist or has no body section.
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
                "SELECT headers, body_hash, body_captured, body_completeness FROM messages \
                 WHERE flow_id = ?1 AND kind = ?2",
            )?
            .query_row((rowid, kind.as_str()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        let Some((headers, Some(hash), captured, completeness)) = row else {
            return Ok(None);
        };
        let unreadable = |what: &str| QueryError::Unreadable {
            id,
            what: what.to_owned(),
        };
        let hash = <[u8; 32]>::try_from(hash.as_slice())
            .map(BodyHash)
            .map_err(|_| unreadable("a body hash is not 32 bytes"))?;
        let completeness: Completeness = completeness
            .as_deref()
            .unwrap_or("")
            .parse()
            .map_err(|_| unreadable("unknown completeness"))?;
        let headers = Headers::from_blob(&headers).map_err(|_| unreadable("header blob"))?;
        let stored_len = u64::try_from(captured.unwrap_or(0)).unwrap_or(0);
        let coded = read.decode && headers.contains(b"content-encoding");
        // A coded body is decoded from all of its stored bytes, at most the
        // decoders' input cap (the capture limit).
        let want = if coded {
            Limits::default().max_input
        } else {
            read.max_bytes
        };
        let mut raw = Vec::new();
        self.blobs
            .open_blob(&tx, &hash, Verify::Length)?
            .take(want as u64)
            .read_to_end(&mut raw)
            .map_err(|e| BlobError::Io {
                path: self.blobs.path_of(&hash),
                source: e,
            })?;
        tx.commit()?;
        let body = if coded {
            let limits = Limits {
                max_output: read.max_bytes,
                ..Limits::default()
            };
            match decode::decode_body(&headers, &raw, &limits) {
                Ok(d) => BodyBytes {
                    cut: !d.is_complete() || (raw.len() as u64) < stored_len,
                    bytes: d.data,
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
                    raw.truncate(read.max_bytes);
                    BodyBytes {
                        cut: (raw.len() as u64) < stored_len,
                        bytes: raw,
                        stored_len,
                        completeness,
                        decoding: Decoding::Unsupported {
                            reason: chain_reason(&e),
                        },
                    }
                }
            }
        } else {
            BodyBytes {
                cut: (raw.len() as u64) < stored_len,
                bytes: raw,
                stored_len,
                completeness,
                decoding: Decoding::AsStored,
            }
        };
        Ok(Some(body))
    }
}

/// A message's headers, body hash, captured length and completeness.
type BodyRow = (Vec<u8>, Option<Vec<u8>>, Option<i64>, Option<String>);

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

/// The list statement and its parameters.
fn list_sql(compiled: &CompiledFilter, opts: &ListOptions) -> (String, Vec<Value>) {
    let mut params: Vec<Value> = compiled.params().to_vec();
    let mut bind = |v: Value| {
        params.push(v);
        format!("?{}", params.len())
    };
    let key = opts.sort.sql();
    let (cmp, dir) = match opts.order {
        Order::NewestFirst => ("<", "DESC"),
        Order::OldestFirst => (">", "ASC"),
    };
    let mut wheres = vec![format!("({})", compiled.maybe())];
    if let Some(after) = opts.after {
        let id = bind(Value::Integer(after.id.to_rowid().unwrap_or(i64::MAX)));
        if opts.sort == SortKey::Id {
            wheres.push(format!("flows.id {cmp} {id}"));
        } else {
            let k = bind(Value::Integer(after.key));
            wheres.push(format!(
                "({key} {cmp} {k} OR ({key} = {k} AND flows.id {cmp} {id}))"
            ));
        }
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
        "{}SELECT {SUMMARY_COLUMNS}, ({}) AS exact, {key} AS sort_key FROM flows \
         WHERE {} ORDER BY {order} LIMIT {limit}",
        compiled.with_clause(),
        compiled.sure(),
        wheres.join(" AND "),
    );
    (sql, params)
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
        limits: ScanLimits,
    ) -> Self {
        Self {
            matcher: (!compiled.is_exact()).then(|| Matcher::new(filter)),
            scratch: Scratch::new(),
            conn,
            ctx: StoreContext::new(conn, blobs, limits.body_bytes),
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
        scan.unreadable = self.unreadable;
        scan.body_bytes = self.ctx.used.get();
    }
}

/// The evaluator's context over the store: bodies read through the blob
/// store and read as `filter::eval::inline_body_text` reads an inline body;
/// scope, noise and findings "no" (as `DefaultContext`, until M2/M3 add them:
/// `crate::filter_sql` compiles those terms to the same answers).
struct StoreContext<'a> {
    conn: &'a Connection,
    blobs: &'a BlobStore,
    budget: u64,
    /// Bytes read by flows already decided.
    used: Cell<u64>,
    /// Bytes read for the flow being decided.
    this_flow: Cell<u64>,
    exhausted: Cell<bool>,
    /// Bodies of the flow being decided, read once each.
    #[allow(clippy::option_option)] // None: not read yet; Some(None): read, no text.
    cache: RefCell<[Option<Option<String>>; 2]>,
}

impl<'a> StoreContext<'a> {
    const fn new(conn: &'a Connection, blobs: &'a BlobStore, budget: u64) -> Self {
        Self {
            conn,
            blobs,
            budget,
            used: Cell::new(0),
            this_flow: Cell::new(0),
            exhausted: Cell::new(false),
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

    /// The text of one body, `None` for no text; reads and decodes it.
    fn read_text(
        &self,
        side: BodySide,
        headers: &Headers,
        body: &Body,
        max: usize,
    ) -> Option<String> {
        let hash = match &body.content {
            BodyRef::Hash(hash) => *hash,
            _ => return None,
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
            return None;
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
            // As the indexer: an unreadable body has no text.
            return None;
        }
        let scratch = scratch_flow(side, headers.clone(), bytes);
        match inline_body_text(&scratch, side, max) {
            BodyText::Text(text) => Some(text.into_owned()),
            BodyText::Absent | BodyText::Unavailable => None,
        }
    }
}

impl FlowContext for StoreContext<'_> {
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
        let text = cached.unwrap_or_else(|| {
            let text = self.read_text(side, headers, body, max);
            if !self.exhausted.get() {
                self.cache.borrow_mut()[slot] = Some(text.clone());
            }
            text
        });
        text.map_or(BodyText::Unavailable, |t| BodyText::Text(Cow::Owned(t)))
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
