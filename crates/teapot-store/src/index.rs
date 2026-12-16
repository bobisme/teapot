//! The background indexer covers URLs, distinct header lines, and decoded
//! bodies keyed by blob hash and coding (plan 5.4, 6.6).
//!
//! # Tables (`sql/v1_fts.sql`, `sql/v10_header_index.sql`, `sql/v24_body_text_full.sql`)
//!
//! | Table | Rows |
//! |---|---|
//! | `flow_text` (FTS5) | one URL row per indexed flow, rowid = flow id |
//! | `header_lines`, `header_text` (FTS5) | one row per distinct ASCII-folded header name and value |
//! | `header_links` | one link per flow and distinct header line, with a request/response mask |
//! | `body_index` | one per distinct body: blob hash and content coding, state, indexed length |
//! | `body_text` (FTS5, `detail = full` since version 24) | the text of a `body_index` row in overlapping chunks of about 32 KiB, rowid = body id * 2^20 + chunk number |
//! | `body_links` | which `body_index` row a flow's request or response body reads as |
//! | `index_state` | the watermark |
//! | `index_waiting` | flows below the watermark that were live when reached |
//!
//! A body is decoded and indexed once per (hash, coding) however many flows
//! share it; each further flow costs one `body_links` row. In a fuzz run where
//! most responses are the same page, indexing cost is per distinct body.
//!
//! # Off the commit path
//!
//! The indexer is a plain thread with its own connection, used for reads only
//! (and for passive checkpoints: it sets `wal_autocheckpoint = 0` like the
//! writer). It reads flows above the watermark in short read transactions,
//! reads and decodes bodies outside any transaction, and builds an
//! [`IndexBatch`] of finished rows. Writing that batch is the writer thread's
//! job: the batch goes through the writer's control channel
//! ([`IndexSink`], implemented for [`crate::queue::Sender`]) and is applied
//! between two capture batches, never inside one, in its own short
//! transaction. So there is still exactly one connection that writes, the
//! capture writer's `BEGIN IMMEDIATE` never meets a lock held by the indexer,
//! and the writer's stall limit cannot be reached because of indexing.
//!
//! With an idle capture writer, the indexer can build one successor while
//! the writer applies its predecessor. It predicts the predecessor's new
//! watermark and body keys, and uses the successor only after the writer
//! confirms the predecessor committed. A retry reads the durable state.
//! Batches touching waiting flows or partial bodies settle before building
//! the next batch. A batch built with larger limits is discarded if capture
//! is queued when the indexer is ready to submit it or the writer dispatches
//! it. The next build uses the capture-pressure limits and the durable state.
//!
//! Why not a second writing connection: the capture writer holds its write
//! transaction open for its whole batch window (50 ms) whenever records
//! trickle in, so a second connection gets the lock only in the gaps between
//! commits, and when it does get it the capture writer's `BEGIN` waits in
//! SQLite's busy handler, whose sleeps (1, 2, 5, 10 ms ...) are longer than
//! the index transaction itself. Measured (release, 12,000 flows from 8
//! threads, `throughput_with_a_second_writing_connection`): no second
//! connection 18,900 flows/s; a second connection writing 16 KiB index
//! transactions as fast as it gets the lock 10,100 flows/s (capture nearly
//! halved, max commit 2.9 -> 12.6 ms); the same connection keeping to a 25 %
//! share 18,900 flows/s but only 3 of its transactions got the lock (592
//! refused), so the index would not move under load. Through the control
//! channel (`throughput_with_and_without_the_indexer`): best of 5, 19,555 ->
//! 19,059 flows/s with unique bodies and 30,670 -> 29,889 with 20 distinct
//! bodies (-2.5 % each, inside the run-to-run spread of about 4 %), and the
//! backlog of 12,000 flows drained 1.5 to 3.5 s after capture stopped.
//!
//! What a batch may cost the writer is bounded twice:
//!
//! - Size: [`IndexerConfig::batch_text_bytes`] (64 KiB) of text plus at most
//!   the last flow's URL, headers and one additional chunk per body, and at
//!   most [`IndexerConfig::batch_flows`] indexed flows. A long body is
//!   written over several batches (`partial` until its last chunk is in).
//!   Each batch's header and link scratch data is bounded by charging every
//!   occurrence, including repeats, against the text budget.
//! - Share: the indexer looks at the writer's queue before each batch. Idle
//!   (nothing queued or being written): the batch goes at once. Active (a
//!   capture batch is open, nothing waiting): its batches may take
//!   [`IndexerConfig::active_share_percent`] (25 %) of the writer's time, which
//!   costs latency but not throughput, since the writer is keeping up.
//!   Saturated (records waiting): [`IndexerConfig::saturated_share_percent`]
//!   (10 %).
//! - Capture comes first (bn-1rq, lead's design call): the index never
//!   throttles capture or the proxy. A query stays correct while the index
//!   is behind, because flows above the watermark go through the residual
//!   scan (`BACKLOG_SQL`, bounded by the query's scan limits and reported).
//!   So under a saturated writer the indexer keeps to its fixed share and the
//!   backlog is allowed to grow during a sustained burst; it is visible in
//!   [`IndexStatus::backlog_flows`] and `proxy status` `pending.index_backlog`.
//!   Once capture stops or drops below saturation, the indexer takes what the
//!   writer leaves free, in batches of [`IndexerConfig::backlog_batch_flows`]
//!   (500 flows, text up to 1 MiB) while the backlog holds at least that
//!   many; under saturation batches stay small (50 flows, 64 KiB), so no index
//!   batch holds capture records for long. Measured
//!   (`index_cost_by_batch_and_merge` and the 100,000-flow benchmark,
//!   `notes/m1-storage-benchmark.md` finding 2): the FTS5 writes cost the
//!   writer 145 to 175 us a flow at 8,000 flows and about 280 us at 100,000
//!   (merges grow with the index), with batch size and merge settings moving
//!   it by about 10 % (so the defaults stay); capture costs the writer about
//!   100 us a flow. So the index cannot keep up with a saturating capture on
//!   one writer, by design it does not try, and the drain rate after a burst
//!   is in the note.
//!   Schema version 2 (bn-3m0n) cut that cost: the tables keep no positions
//!   (`detail = column`), merge when 8 segments are on a level, and a backlog
//!   goes in batches of 500 flows; the writer's time per flow fell by a third
//!   (`notes/m1-storage-benchmark.md`, "Cheaper text index"). Version 24
//!   (bn-3mos) gave body text its positions back for exact phrases; the
//!   100,000-flow cost is in `notes/m6-5-fts-design.md`.
//!
//! # Version 24 rebuild
//!
//! Moving a project to version 24 writes every indexed body's chunks again
//! from its blob, in the migration's transaction, under the engine lock
//! (`index/rebuild.rs`): the same rows the indexer would write, the
//! deduplication, links and watermark kept, the disk budget checked first.
//!
//! # Watermark
//!
//! Flow IDs are given out in commit order (`crate::writer`), so "every flow with
//! id <= watermark has been seen" is a single durable number. Each batch takes
//! the next flows above it in id order: final flows are indexed, live or
//! intercepted ones go to `index_waiting` (and are indexed from there when they
//! end). The watermark, the index rows and the waiting rows change in one
//! transaction, and the writer refuses a batch built on another watermark
//! ([`ApplyError::Stale`]), so after a crash or restart indexing resumes
//! exactly: nothing twice, nothing skipped.
//!
//! # What a query can rely on (bn-55p)
//!
//! The filter evaluator (`teapot_core::filter::eval`) is the definition. For a
//! needle (a bare word, or `body:` text):
//!
//! - **3 to 1,024 bytes long, at least 3 characters**: for body text,
//!   [`fts_body_match`] gives one FTS5 phrase. `body_text` keeps positions
//!   (`detail = full`, schema version 24, bn-3mos), so the phrase is exactly
//!   the evaluator's "contains, without ASCII case" on the indexed text
//!   ([`fts_body_is_exact`]): the text is ASCII lower-cased before insertion,
//!   the tokenizer is `trigram case_sensitive 1`. For URL and header text,
//!   [`fts_match`] gives the AND of the needle's trigrams (those tables keep
//!   no positions); a needle of exactly 3 characters is one trigram and
//!   exact ([`fts_is_exact`]), a longer one a superset. For headers, the
//!   query compiler confirms each candidate once against the original
//!   folded name and value before joining it to flows.
//!   Bare words search all three tables and body terms search `body_text`
//!   through `body_links` (`body_links.body_id = body_text.rowid >> 20`);
//!   `req.body:` / `res.body:` restrict `body_links.kind`. Body chunks overlap
//!   by 1,023 bytes, so a needle up to [`MAX_NEEDLE_BYTES`] is never split.
//! - **1 or 2 characters, over 1,024 bytes, or a NUL**: the index cannot answer.
//!   [`fts_match`] returns `None`; the query evaluates such a term in memory
//!   over the rows the other terms selected.
//! - **Not covered by the index; evaluate in memory** ([`NOT_COVERED_SQL`]):
//!   flows above the watermark or in `index_waiting` (the backlog,
//!   [`BACKLOG_SQL`]), and bodies whose state is `partial` (being written) or
//!   `cut` (text beyond [`IndexerConfig::max_body_text`]; never with the
//!   default cap, which is the evaluator's own 20 MiB limit). A `binary` body
//!   is covered: the indexer and the evaluator use the same rule
//!   (`teapot_core::filter::eval::is_binary_body`), and the evaluator never
//!   searches such a body, so "no text in the index" is its answer too
//!   (bn-qui). An `unavailable` body (an unknown coding, or a decode that
//!   gave nothing) has no text to the evaluator either: the same bytes give
//!   the same answer, so it is covered. An `unreadable` body is not covered
//!   (bn-3mos, review cr-3jumwt): its blob could not be read when it was
//!   indexed, which may have been for a while only (a file restored later),
//!   so its flows are evaluated in memory, which reads the blob now; a
//!   body still unreadable then is counted in the query's
//!   `ScanReport::unreadable`, not silently taken as "no match".
//! - **URL and header text** is written in the batch that moves
//!   the watermark past the flow (or takes it out of `index_waiting`), so for
//!   `url:`, `header:` and `has:cookie` only the backlog ([`BACKLOG_SQL`]) is
//!   not covered, whatever state the flow's bodies are in.
//! - Needles with a newline or U+FFFD undergo residual checks for URL and
//!   body candidates. Header matches use the original folded bytes.
//!
//! Trailers are not searched (as in the evaluator).
//!
//! # Garbage, verify, backup
//!
//! `body_index.hash` references `blobs` with `ON DELETE CASCADE`, so blob
//! garbage collection (which looks only at messages, WebSocket payloads and
//! chains) never sees the index as a reference, and a collected blob takes its
//! index row with it. Triggers remove URL and body FTS entries with their
//! corresponding rows. Flow deletion also removes its header links, and
//! the last link removes the normalized line and its FTS entry. Every index row is an
//! ordinary row, so `projects verify` (`integrity_check`, which checks FTS5
//! tables, and `foreign_key_check`) covers it. A backup (SQLite's backup API)
//! copies the index with the rest of the database, watermark included, so a
//! restored project needs no rebuild and resumes indexing where the snapshot
//! was.
//!
//! # Failure
//!
//! The indexer never fails the engine. A body that fails to decode is indexed
//! as far as it decoded ([`IndexStatus::decode_faults`]); a body that cannot
//! be read, or whose extraction panicked, is `unreadable` and counted; a batch
//! the writer could not apply is retried with backoff and
//! [`IndexStatus::last_error`] says why.
//!
//! Owner: bn-2r0.

mod extract;
mod header;
mod rebuild;
#[cfg(test)]
mod tests;

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use teapot_core::filter::eval::MAX_BODY_TEXT;
use teapot_core::flow::{BodyHash, FlowId, Headers};

pub use self::extract::BodyState;
use self::extract::{BodyText, Destination};
use self::header::{HeaderLine, HeaderLinks};
pub(crate) use self::rebuild::rebuild_body_text;
use crate::blob::{BlobConfig, BlobError, BlobStore, Verify};
use crate::lock::EngineLock;
use crate::open::{self, OpenError};
use crate::project::ProjectDir;
use crate::queue::{Intake, Sender};
use crate::writer::Control;

/// Shortest needle the trigram index can answer, in characters.
pub const MIN_NEEDLE_CHARS: usize = 3;

/// Longest needle the index answers, in bytes (body chunks overlap by one
/// byte less).
pub const MAX_NEEDLE_BYTES: usize = extract::MAX_NEEDLE_BYTES;

/// Default most text indexed per body: the evaluator's own limit (20 MiB), so
/// no body is `cut` and the index covers what the evaluator searches.
pub const DEFAULT_MAX_BODY_TEXT: usize = MAX_BODY_TEXT;

/// `body_text` rowids are `body id << CHUNK_SHIFT | chunk number`.
const CHUNK_SHIFT: u32 = 20;

/// The backlog as SQL text (one column, `flow_id`); a macro so that
/// [`NOT_COVERED_SQL`] can be built from it with `concat!`.
macro_rules! backlog_sql {
    () => {
        "SELECT id AS flow_id FROM flows WHERE id > (SELECT watermark FROM index_state)
UNION SELECT flow_id FROM index_waiting"
    };
}

/// Flows the indexer has not indexed yet. One column, `flow_id`.
///
/// Above the watermark, or waiting for a live flow to end: their URL and
/// header text is not in the indexes (module docs, "What a query can rely
/// on").
pub const BACKLOG_SQL: &str = backlog_sql!();

/// Flows a body search must evaluate in memory. One column, `flow_id`.
///
/// The index does not cover them (module docs, "What a query can rely on"):
/// the backlog, and flows with a `partial`, `cut` or `unreadable` body.
pub const NOT_COVERED_SQL: &str = concat!(
    backlog_sql!(),
    "
UNION SELECT l.flow_id FROM body_links AS l JOIN body_index AS b ON b.id = l.body_id
      WHERE b.state IN ('partial', 'cut', 'unreadable')"
);

/// The indexer's settings. The defaults suit an engine; tests shrink them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexerConfig {
    /// Most text indexed per body, in bytes. At most the filter language's
    /// own limit (20 MiB). Default [`DEFAULT_MAX_BODY_TEXT`].
    pub max_body_text: usize,
    /// Text per batch before it is closed (URL, headers, body chunks).
    /// Default 64 KiB.
    pub batch_text_bytes: usize,
    /// Flows per batch at most. Default 50: FTS rows cost per row as well as
    /// per byte (about 0.2 ms per flow row measured), so many small flows
    /// make a long batch even under the text budget.
    pub batch_flows: usize,
    /// Flows per batch while the backlog holds at least this many flows and
    /// the writer is not saturated by capture (bn-1rq). Default 500 (bn-3m0n;
    /// was 200): a larger batch costs the indexer thread less per flow (one
    /// read transaction for more flows) and the writer less (fewer, larger
    /// FTS5 segments to merge), so a backlog drains faster once capture
    /// leaves the writer free.
    pub backlog_batch_flows: usize,
    /// Text per batch with [`IndexerConfig::backlog_batch_flows`]. Default
    /// 1 MiB, which bounds such a batch to about 60 to 120 ms of writer time
    /// (measured, `index_cost_by_batch_and_merge`).
    pub backlog_batch_text_bytes: usize,
    /// How often an idle indexer looks for new flows. Default 100 ms.
    pub poll_interval: Duration,
    /// While the writer has a capture batch open but nothing waiting, the
    /// share of its time index batches may take, in percent (1 to 100).
    /// Default 25.
    pub active_share_percent: u32,
    /// While capture records wait for the writer, the share of its time index
    /// batches may take, in percent (1 to 100): the bound that keeps the index
    /// from throttling capture. Default 10 (bn-1rq: was 2; 10 measured to keep
    /// capture above 5,000 flows/s, `notes/m1-storage-benchmark.md`).
    pub saturated_share_percent: u32,
    /// Longest pause before retrying after an error. Default 5 s.
    pub retry_max: Duration,
}

impl Default for IndexerConfig {
    fn default() -> Self {
        Self {
            max_body_text: DEFAULT_MAX_BODY_TEXT,
            batch_text_bytes: 64 * 1024,
            batch_flows: 50,
            backlog_batch_flows: 500,
            backlog_batch_text_bytes: 1024 * 1024,
            poll_interval: Duration::from_millis(100),
            active_share_percent: 25,
            saturated_share_percent: 10,
            retry_max: Duration::from_secs(5),
        }
    }
}

/// An unusable [`IndexerConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("indexer setting {field} is out of range: {why}")]
pub struct BadIndexerConfig {
    /// The setting.
    pub field: &'static str,
    /// The rule it breaks.
    pub why: &'static str,
}

impl IndexerConfig {
    /// Checks the ranges.
    ///
    /// # Errors
    ///
    /// [`BadIndexerConfig`] naming the first setting out of range.
    pub const fn validate(&self) -> Result<(), BadIndexerConfig> {
        const fn bad(field: &'static str, why: &'static str) -> Result<(), BadIndexerConfig> {
            Err(BadIndexerConfig { field, why })
        }
        if self.max_body_text == 0 || self.max_body_text > MAX_BODY_TEXT {
            return bad("max_body_text", "1 byte to 20 MiB");
        }
        if self.batch_text_bytes == 0 || self.backlog_batch_text_bytes == 0 {
            return bad("batch_text_bytes/backlog_batch_text_bytes", "at least 1");
        }
        if self.batch_flows == 0 || self.batch_flows > 100_000 {
            return bad("batch_flows", "1 to 100000");
        }
        if self.backlog_batch_flows == 0 || self.backlog_batch_flows > 100_000 {
            return bad("backlog_batch_flows", "1 to 100000");
        }
        if self.active_share_percent == 0 || self.active_share_percent > 100 {
            return bad("active_share_percent", "1 to 100");
        }
        if self.saturated_share_percent == 0 || self.saturated_share_percent > 100 {
            return bad("saturated_share_percent", "1 to 100");
        }
        if self.poll_interval.is_zero() || self.retry_max.is_zero() {
            return bad("poll_interval/retry_max", "more than zero");
        }
        Ok(())
    }
}

/// The most trigrams one needle's `MATCH` string asks for. A longer needle
/// is looked up by an even sample of its trigrams: still a superset, and the
/// query stays small (a 1,024-byte needle would be 1,022 terms).
const MAX_MATCH_TRIGRAMS: usize = 12;

/// The FTS5 `MATCH` string for a needle in URL or header text.
///
/// Those tables are `detail = column` (schema version 2), which keeps no
/// positions, so FTS5 refuses a phrase. A substring test is then the AND of
/// the needle's trigrams (ASCII lower-cased, each quoted): every row that
/// contains the needle matches, and so may some that have its trigrams
/// apart. The result is a superset, exact only when [`fts_is_exact`]. Body
/// text keeps positions since version 24: [`fts_body_match`]. Also the test
/// of whether the index answers a needle at all: `None` when it has fewer than
/// [`MIN_NEEDLE_CHARS`] characters or more than [`MAX_NEEDLE_BYTES`] bytes
/// (the index cannot answer; evaluate in memory).
#[must_use]
pub fn fts_match(needle: &str) -> Option<String> {
    if needle.chars().count() < MIN_NEEDLE_CHARS
        || needle.len() > MAX_NEEDLE_BYTES
        || needle.contains('\0')
    {
        return None;
    }
    let chars: Vec<char> = needle.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut seen: Vec<&[char]> = Vec::new();
    for gram in chars.windows(3) {
        if !seen.contains(&gram) {
            seen.push(gram);
        }
    }
    let n = seen.len();
    let picked: Vec<&[char]> = if n <= MAX_MATCH_TRIGRAMS {
        seen
    } else {
        // Even sample, ends included.
        (0..MAX_MATCH_TRIGRAMS)
            .map(|i| seen[i * (n - 1) / (MAX_MATCH_TRIGRAMS - 1)])
            .collect()
    };
    let mut out = String::with_capacity(picked.len() * 7);
    for (i, gram) in picked.iter().enumerate() {
        if i > 0 {
            out.push_str(" AND ");
        }
        out.push('"');
        for &c in *gram {
            if c == '"' {
                out.push('"');
            }
            out.push(c);
        }
        out.push('"');
    }
    Some(out)
}

/// The FTS5 `MATCH` string for a needle in body text: one quoted phrase, the
/// needle ASCII lower-cased with its quotes doubled.
///
/// `body_text` keeps positions (`detail = full`, schema version 24), so the
/// trigram tokenizer reads a phrase as consecutive trigrams: a match is a
/// chunk that contains the needle, exactly ([`fts_body_is_exact`]). Chunks
/// overlap by [`MAX_NEEDLE_BYTES`] - 1 bytes, so a needle is never split
/// between two. `None` for the needles [`fts_match`] refuses.
#[must_use]
pub fn fts_body_match(needle: &str) -> Option<String> {
    fts_match(needle)?;
    let mut out = String::with_capacity(needle.len() + 2);
    out.push('"');
    for c in needle.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c.to_ascii_lowercase());
    }
    out.push('"');
    Some(out)
}

/// True when a `MATCH` of [`fts_body_match`] is exactly the substring test
/// on the indexed body text: for every needle the index answers.
#[must_use]
pub fn fts_body_is_exact(needle: &str) -> bool {
    fts_match(needle).is_some()
}

/// [`fts_match`] limited to FTS5 columns, e.g. `{url}`: `{url} : ("a" AND
/// "b")`.
#[must_use]
pub fn fts_match_in(columns: &str, needle: &str) -> Option<String> {
    fts_match(needle).map(|m| format!("{columns} : ({m})"))
}

/// True when a `MATCH` of [`fts_match`] is exactly the substring test.
///
/// That holds for a needle of one trigram (3 characters). Longer needles
/// match every text that has their trigrams anywhere, so a hit is a
/// candidate the evaluator must confirm.
#[must_use]
pub fn fts_is_exact(needle: &str) -> bool {
    needle.chars().count() == 3
}

/// Which message's body a body search looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodySide {
    /// The request body (`req.body:`).
    Request,
    /// The response body (`res.body:`).
    Response,
    /// Either (`body:`, bare words).
    Either,
}

fn ids(conn: &Connection, sql: &str, phrase: &str) -> rusqlite::Result<Vec<FlowId>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map([phrase], |r| r.get::<_, i64>(0))?;
    let mut out = Vec::new();
    for id in rows {
        if let Some(id) = FlowId::from_rowid(id?) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Flows whose indexed URL or header text has `needle`'s trigrams, or whose
/// indexed body text contains it.
///
/// Every flow that contains it, and for a needle over 3 characters possibly
/// more through the URL and header tables: see [`fts_is_exact`].
///
/// A bare word; ascending. `None` for a needle the index cannot answer.
/// Index only: add [`NOT_COVERED_SQL`]'s flows, checked in memory, for the
/// evaluator's answer.
///
/// # Errors
///
/// SQLite errors.
pub fn flows_with_text(conn: &Connection, needle: &str) -> rusqlite::Result<Option<Vec<FlowId>>> {
    let (Some(trigrams), Some(phrase)) = (fts_match(needle), fts_body_match(needle)) else {
        return Ok(None);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT rowid FROM flow_text WHERE flow_text MATCH ?1 \
         UNION SELECT l.flow_id FROM header_text AS t JOIN header_links AS l ON l.line_id = t.rowid \
         WHERE header_text MATCH ?1 \
         UNION SELECT l.flow_id FROM body_text AS t JOIN body_links AS l ON l.body_id = (t.rowid >> 20) \
         WHERE body_text MATCH ?2 ORDER BY 1",
    )?;
    let rows = stmt.query_map([&trigrams, &phrase], |r| r.get::<_, i64>(0))?;
    let mut out = Vec::new();
    for id in rows {
        if let Some(id) = FlowId::from_rowid(id?) {
            out.push(id);
        }
    }
    Ok(Some(out))
}

/// Flows whose indexed body text on `side` contains `needle`.
///
/// Ascending; exactly the indexed bodies that contain it
/// ([`fts_body_is_exact`]). `None` for a needle the index cannot answer.
/// Index only, as [`flows_with_text`].
///
/// # Errors
///
/// SQLite errors.
pub fn flows_with_body_text(
    conn: &Connection,
    needle: &str,
    side: BodySide,
) -> rusqlite::Result<Option<Vec<FlowId>>> {
    let Some(phrase) = fts_body_match(needle) else {
        return Ok(None);
    };
    let sql = match side {
        BodySide::Either => {
            "SELECT DISTINCT l.flow_id FROM body_text AS t JOIN body_links AS l ON l.body_id = (t.rowid >> 20) \
             WHERE body_text MATCH ?1 ORDER BY 1"
        }
        BodySide::Request => {
            "SELECT DISTINCT l.flow_id FROM body_text AS t JOIN body_links AS l ON l.body_id = (t.rowid >> 20) \
             WHERE body_text MATCH ?1 AND l.kind = 'request' ORDER BY 1"
        }
        BodySide::Response => {
            "SELECT DISTINCT l.flow_id FROM body_text AS t JOIN body_links AS l ON l.body_id = (t.rowid >> 20) \
             WHERE body_text MATCH ?1 AND l.kind = 'response' ORDER BY 1"
        }
    };
    ids(conn, sql, &phrase).map(Some)
}

/// The index's watermark: every flow at or below it has been seen.
///
/// # Errors
///
/// SQLite errors.
pub fn watermark(conn: &Connection) -> rusqlite::Result<u64> {
    let w: i64 = conn.query_row(
        "SELECT watermark FROM index_state WHERE singleton = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(w).unwrap_or(0))
}

// ---------------------------------------------------------------------------
// Batches and their application on the writer thread.

/// A flow's URL, ready to insert.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRow {
    id: i64,
    url: String,
}

/// A body not yet in `body_index`, with its first chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BodyRow {
    hash: BodyHash,
    coding: String,
    /// The state once every chunk is in; `partial` is written until then.
    state: BodyState,
    text_len: usize,
    /// Chunks in this batch, from chunk 0.
    chunks: Vec<String>,
    /// Chunks the body has in all.
    total: usize,
}

/// More chunks of a `partial` body.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MoreChunks {
    body: i64,
    /// The first chunk number here; must equal `body_index.chunks`.
    from: usize,
    chunks: Vec<String>,
    total: usize,
    state: BodyState,
}

type BodyKey = (BodyHash, String);

/// Which body row a link points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyRef {
    /// A key in `IndexBatch::existing_bodies`. Resolved when applying, since
    /// a deleted body's SQLite rowid can be reused before the batch runs.
    Existing(usize),
    /// The batch's `bodies[i]`.
    New(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    flow: i64,
    kind: &'static str,
    body: BodyRef,
}

/// Index rows built by the indexer thread, applied by the writer thread in
/// one transaction ([`apply_batch`]). Opaque outside this module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexBatch {
    /// The watermark this batch was built on.
    from: u64,
    /// The watermark after it.
    to: u64,
    /// The builder used a larger flow or text limit to drain the backlog.
    backlog_sized: bool,
    flows: Vec<FlowRow>,
    headers: BTreeMap<HeaderLine, HeaderLinks>,
    bodies: Vec<BodyRow>,
    existing_bodies: Vec<BodyKey>,
    more: Option<MoreChunks>,
    links: Vec<Link>,
    waiting_add: Vec<i64>,
    waiting_done: Vec<i64>,
    text_bytes: usize,
}

impl IndexBatch {
    pub(crate) const fn is_backlog_sized(&self) -> bool {
        self.backlog_sized
    }

    const fn is_empty(&self) -> bool {
        self.to == self.from
            && self.flows.is_empty()
            && self.waiting_done.is_empty()
            && self.more.is_none()
    }

    /// Speculate only after ordinary fresh batches. Batches changing the
    /// waiting set or handling partial bodies need a committed snapshot
    /// before the next build can decide what must be finished.
    fn lookahead(&self) -> Option<Lookahead> {
        (self.to > self.from
            && self.waiting_add.is_empty()
            && self.waiting_done.is_empty()
            && self.more.is_none()
            && self.bodies.iter().all(|b| b.chunks.len() == b.total))
        .then(|| Lookahead {
            from: self.to,
            bodies: self
                .bodies
                .iter()
                .map(|b| (b.hash, b.coding.clone()))
                .collect(),
        })
    }
}

struct Lookahead {
    /// Expected watermark, only usable after the prior batch succeeds.
    from: u64,
    /// Bodies the prior batch is about to write, possibly absent from a
    /// snapshot taken before its commit.
    bodies: HashSet<BodyKey>,
}

/// What applying a batch did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// `flow_text` rows inserted.
    pub flows: u64,
    /// `body_index` rows inserted.
    pub bodies: u64,
    /// `body_text` chunks inserted.
    pub chunks: u64,
    /// `body_links` rows inserted.
    pub links: u64,
}

/// Why the writer did not apply a batch. Nothing was changed.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The watermark (or a partial body's chunk count) moved since the batch
    /// was built: refused so nothing is indexed twice.
    #[error("the index moved on: it is at {found}, the batch was built on {expected}")]
    Stale {
        /// The batch's starting point.
        expected: u64,
        /// The database's.
        found: u64,
    },
    /// A shared body was removed between build and apply. Retry from the
    /// durable state so a reused rowid can never link an unrelated body.
    #[error("an indexed body changed while building the batch")]
    BodyChanged,
    /// Capture was queued at dispatch. Rebuild with the smaller limits.
    #[error("capture is queued for the writer")]
    CapturePressure,
    /// SQLite failed (disk full, I/O); the transaction was rolled back.
    #[error("writing the index: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// The writer's answer to an index batch.
#[derive(Debug)]
pub struct IndexReply {
    /// What was written, or why not.
    pub result: Result<Applied, ApplyError>,
    /// Writer time it took.
    pub took: Duration,
}

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn i64_len(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// The `body_text` rowid of chunk `n` of body `id`.
fn chunk_rowid(id: i64, n: usize) -> i64 {
    (id << CHUNK_SHIFT) | i64_len(n)
}

/// Inserts `chunks` of body `id`, numbered from `from`.
fn insert_chunks(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    from: usize,
    chunks: &[String],
) -> rusqlite::Result<u64> {
    let mut insert = tx.prepare_cached("INSERT INTO body_text (rowid, text) VALUES (?1, ?2)")?;
    for (i, chunk) in chunks.iter().enumerate() {
        insert.execute(params![chunk_rowid(id, from + i), chunk])?;
    }
    Ok(chunks.len() as u64)
}

/// Writes the next chunks of a `partial` body; refused as stale unless the
/// body is still partial with exactly `more.from` chunks in.
fn apply_more(tx: &Transaction<'_>, more: &MoreChunks) -> Result<u64, ApplyError> {
    let done: Option<(i64, String)> = tx
        .query_row(
            "SELECT chunks, state FROM body_index WHERE id = ?1",
            [more.body],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match done {
        // Collected meanwhile (its flows are gone): nothing to add.
        None => Ok(0),
        Some((n, state)) if n != i64_len(more.from) || state != BodyState::Partial.as_str() => {
            Err(ApplyError::Stale {
                expected: more.from as u64,
                found: u64::try_from(n).unwrap_or(0),
            })
        }
        Some(_) => {
            let added = insert_chunks(tx, more.body, more.from, &more.chunks)?;
            let now = more.from + more.chunks.len();
            let state = if now >= more.total {
                more.state
            } else {
                BodyState::Partial
            };
            tx.execute(
                "UPDATE body_index SET chunks = ?2, state = ?3 WHERE id = ?1",
                params![more.body, i64_len(now), state.as_str()],
            )?;
            Ok(added)
        }
    }
}

/// Writes `batch` in its own `BEGIN IMMEDIATE` transaction. Called by the
/// writer thread between capture batches (`writer::Control::Index`). Rows for
/// a flow or blob deleted since the batch was read are skipped.
pub(crate) fn apply_batch(
    conn: &mut Connection,
    batch: &IndexBatch,
) -> Result<Applied, ApplyError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found = watermark(&tx)?;
    if found != batch.from {
        return Err(ApplyError::Stale {
            expected: batch.from,
            found,
        });
    }
    let mut applied = Applied::default();
    if let Some(more) = &batch.more {
        applied.chunks += apply_more(&tx, more)?;
    }
    {
        let mut flow_text = tx.prepare_cached(
            "INSERT INTO flow_text (rowid, url) \
             SELECT ?1, ?2 WHERE EXISTS (SELECT 1 FROM flows WHERE id = ?1)",
        )?;
        let mut indexed = HashSet::with_capacity(batch.flows.len());
        for f in &batch.flows {
            if flow_text.execute(params![f.id, f.url])? != 0 {
                indexed.insert(f.id);
            }
        }
        applied.flows = indexed.len() as u64;
        header::apply(&tx, &batch.headers, &indexed)?;
        let mut body = tx.prepare_cached(
            "INSERT INTO body_index (hash, coding, state, text_len, chunks) \
             SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS (SELECT 1 FROM blobs WHERE hash = ?1) \
             ON CONFLICT (hash, coding) DO NOTHING",
        )?;
        let mut body_id =
            tx.prepare_cached("SELECT id FROM body_index WHERE hash = ?1 AND coding = ?2")?;
        let mut new_ids = Vec::with_capacity(batch.bodies.len());
        for b in &batch.bodies {
            let state = if b.chunks.len() < b.total {
                BodyState::Partial
            } else {
                b.state
            };
            let inserted = body.execute(params![
                &b.hash.0[..],
                b.coding,
                state.as_str(),
                i64_len(b.text_len),
                i64_len(b.chunks.len()),
            ])?;
            let id: Option<i64> = body_id
                .query_row(params![&b.hash.0[..], b.coding], |r| r.get(0))
                .optional()?;
            if inserted == 1
                && let Some(id) = id
            {
                applied.bodies += 1;
                applied.chunks += insert_chunks(&tx, id, 0, &b.chunks)?;
            }
            new_ids.push(id);
        }
        let mut link = tx.prepare_cached(
            "INSERT OR IGNORE INTO body_links (flow_id, kind, body_id) \
             SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM flows WHERE id = ?1) \
             AND EXISTS (SELECT 1 FROM body_index WHERE id = ?3)",
        )?;
        let shared_ids = batch
            .existing_bodies
            .iter()
            .map(|(hash, coding)| {
                body_id
                    .query_row(params![&hash.0[..], coding], |r| r.get(0))
                    .optional()?
                    .ok_or(ApplyError::BodyChanged)
            })
            .collect::<Result<Vec<i64>, ApplyError>>()?;
        for l in &batch.links {
            let id = match l.body {
                BodyRef::Existing(i) => shared_ids.get(i).copied(),
                BodyRef::New(i) => new_ids.get(i).copied().flatten(),
            };
            if let Some(id) = id {
                applied.links += link.execute(params![l.flow, l.kind, id])? as u64;
            }
        }
        let mut wait = tx.prepare_cached(
            "INSERT OR IGNORE INTO index_waiting (flow_id) \
             SELECT ?1 WHERE EXISTS (SELECT 1 FROM flows WHERE id = ?1)",
        )?;
        for id in &batch.waiting_add {
            wait.execute([id])?;
        }
        let mut done = tx.prepare_cached("DELETE FROM index_waiting WHERE flow_id = ?1")?;
        for id in &batch.waiting_done {
            done.execute([id])?;
        }
    }
    tx.execute(
        "UPDATE index_state SET watermark = ?1 WHERE singleton = 1",
        [i64_of(batch.to)],
    )?;
    tx.commit()?;
    Ok(applied)
}

// ---------------------------------------------------------------------------
// Where batches go.

/// A batch could not be handed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    /// An index batch is already waiting.
    #[error("an index batch is already waiting for the writer")]
    Busy,
    /// The writer is stopped or failed (capture stopped); try again later.
    #[error("the store writer is not running")]
    WriterGone,
}

/// Where the indexer sends its batches.
///
/// The thread that owns the write connection. Implemented for the writer's [`Sender`]. A capture supervisor
/// that replaces its writer (bn-ndu, resume after capture failed) implements
/// it to forward to the current writer.
pub trait IndexSink: Send + 'static {
    /// Leaves `batch` for the writer; the reply arrives on the receiver. A
    /// dropped sender means the writer stopped before running it.
    ///
    /// # Errors
    ///
    /// [`SubmitError`].
    fn submit(&self, batch: IndexBatch) -> Result<Receiver<IndexReply>, SubmitError>;

    /// How busy the writer is with capture: index batches keep to a share of
    /// its time that depends on it.
    fn writer_load(&self) -> WriterLoad;
}

/// How busy the writer is with capture, as [`IndexSink::writer_load`] sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterLoad {
    /// Nothing queued and nothing being written.
    Idle,
    /// A capture batch is being written; nothing waiting behind it.
    Active,
    /// Capture records are waiting for the writer.
    Saturated,
}

impl IndexSink for Sender {
    fn submit(&self, batch: IndexBatch) -> Result<Receiver<IndexReply>, SubmitError> {
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        let control = Control::Index {
            batch: Box::new(batch),
            reply,
        };
        match self.shared.request(control) {
            Ok(()) => Ok(rx),
            Err(_) if matches!(self.shared.intake(), Intake::Open) => Err(SubmitError::Busy),
            Err(_) => Err(SubmitError::WriterGone),
        }
    }

    fn writer_load(&self) -> WriterLoad {
        let depth = self.shared.depth();
        if depth.records > 0 {
            WriterLoad::Saturated
        } else if depth.oldest.is_some() {
            WriterLoad::Active
        } else {
            WriterLoad::Idle
        }
    }
}

// ---------------------------------------------------------------------------
// Status.

/// What the indexer is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexerState {
    /// Started, nothing read yet.
    Starting,
    /// Working through a backlog.
    Indexing,
    /// Nothing waiting (live flows aside).
    CaughtUp,
    /// The writer is not accepting batches (capture stopped); retrying.
    WriterUnavailable,
    /// The last round failed; retrying ([`IndexStatus::last_error`]).
    Retrying,
    /// Stopped.
    Stopped,
}

impl IndexerState {
    /// The name for status output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Indexing => "indexing",
            Self::CaughtUp => "caught_up",
            Self::WriterUnavailable => "writer_unavailable",
            Self::Retrying => "retrying",
            Self::Stopped => "stopped",
        }
    }
}

/// The indexer's numbers for `proxy status` (bn-1du: `pending.index_backlog`
/// is [`IndexStatus::backlog_flows`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexStatus {
    /// State.
    pub state: IndexerState,
    /// Every flow at or below this has been seen.
    pub watermark: u64,
    /// The newest committed flow seen.
    pub newest_flow: u64,
    /// Flows not yet searchable: above the watermark, plus those waiting to
    /// end. Refreshed at most every 500 ms.
    pub backlog_flows: u64,
    /// Body bytes of the flows above the watermark (request and response
    /// sizes as stored on `flows`).
    pub backlog_bytes: u64,
    /// Of the backlog, flows that are still live or intercepted.
    pub waiting_live: u64,
    /// How long the oldest flow above the watermark has been waiting, from
    /// when the indexer first saw it. `None` when nothing is above it.
    pub lag: Option<Duration>,
    /// Flows indexed since start.
    pub indexed_flows: u64,
    /// Distinct bodies indexed (decoded) since start.
    pub indexed_bodies: u64,
    /// Body links to a body already indexed (no decoding needed).
    pub shared_bodies: u64,
    /// Bodies skipped as binary.
    pub binary_bodies: u64,
    /// Bodies longer than the per-body cap (indexed in part).
    pub cut_bodies: u64,
    /// Bodies with no text to the filter language (unknown coding).
    pub unavailable_bodies: u64,
    /// Bodies that could not be read.
    pub unreadable_bodies: u64,
    /// Bodies whose decoder stopped on bad or short data (indexed as far as
    /// they decoded).
    pub decode_faults: u64,
    /// Batches the writer applied.
    pub batches: u64,
    /// Writer time of the last batch, and the longest.
    pub last_batch: Duration,
    /// See [`IndexStatus::last_batch`].
    pub max_batch: Duration,
    /// Writer time of every batch so far (bn-1rq: what indexing costs the
    /// writer).
    pub writer_time: Duration,
    /// Indexer-thread time spent building batches (reading flows and
    /// bodies, extracting text) so far.
    pub build_time: Duration,
    /// Times a batch waited or was rebuilt because the writer was busy.
    pub deferred: u64,
    /// Rounds that failed.
    pub errors: u64,
    /// Why the last one failed.
    pub last_error: Option<String>,
}

impl Default for IndexStatus {
    fn default() -> Self {
        Self {
            state: IndexerState::Starting,
            watermark: 0,
            newest_flow: 0,
            backlog_flows: 0,
            backlog_bytes: 0,
            waiting_live: 0,
            lag: None,
            indexed_flows: 0,
            indexed_bodies: 0,
            shared_bodies: 0,
            binary_bodies: 0,
            cut_bodies: 0,
            unavailable_bodies: 0,
            unreadable_bodies: 0,
            decode_faults: 0,
            batches: 0,
            last_batch: Duration::ZERO,
            max_batch: Duration::ZERO,
            writer_time: Duration::ZERO,
            build_time: Duration::ZERO,
            deferred: 0,
            errors: 0,
            last_error: None,
        }
    }
}

impl IndexStatus {
    /// True when everything committed and final is searchable.
    #[must_use]
    pub const fn caught_up(&self) -> bool {
        self.watermark >= self.newest_flow && self.backlog_flows == self.waiting_live
    }
}

// ---------------------------------------------------------------------------
// The thread.

/// The indexer could not start.
#[derive(Debug, thiserror::Error)]
pub enum IndexStartError {
    /// The settings are unusable.
    #[error(transparent)]
    Config(#[from] BadIndexerConfig),
    /// The connection could not be opened.
    #[error(transparent)]
    Open(#[from] OpenError),
    /// A pragma failed.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The blob directory is unusable.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// The thread could not be spawned.
    #[error("cannot start the indexer thread: {0}")]
    Spawn(#[source] std::io::Error),
}

#[derive(Debug, Default)]
struct Shared {
    status: Mutex<IndexStatus>,
    stop: AtomicBool,
    wake: Condvar,
    sleep: Mutex<()>,
}

impl Shared {
    fn status(&self) -> std::sync::MutexGuard<'_, IndexStatus> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Sleeps up to `d`, returning early on stop. True when stopped.
    fn sleep(&self, d: Duration) -> bool {
        drop(
            self.wake
                .wait_timeout_while(
                    self.sleep.lock().unwrap_or_else(PoisonError::into_inner),
                    d,
                    |()| !self.stopped(),
                )
                .unwrap_or_else(PoisonError::into_inner),
        );
        self.stopped()
    }
}

/// The running indexer. Dropping it stops it and waits.
#[derive(Debug)]
pub struct Indexer {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Indexer {
    /// Opens a connection (proof of being the engine: the held lock) and the
    /// blob store for reading, and starts the `teapot-indexer` thread, which
    /// sends its batches to `sink`.
    ///
    /// # Errors
    ///
    /// [`IndexStartError`].
    pub fn start(
        dir: &ProjectDir,
        lock: &EngineLock,
        sink: impl IndexSink,
        config: IndexerConfig,
    ) -> Result<Self, IndexStartError> {
        config.validate()?;
        let conn = open::open_write(dir, lock)?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        conn.set_prepared_statement_cache_capacity(32);
        let blobs = BlobStore::open(dir, BlobConfig::default())?;
        let shared = Arc::new(Shared::default());
        let run = Run {
            conn,
            blobs,
            sink: Box::new(sink),
            config,
            shared: Arc::clone(&shared),
            marks: VecDeque::new(),
            backlog_at: None,
            last_batch: None,
            carry: None,
            ready: None,
            force_capture_limits: false,
            batches_since_checkpoint: 0,
            last_checkpoint: Instant::now(),
            text_budget: config.batch_text_bytes,
        };
        let thread = std::thread::Builder::new()
            .name("teapot-indexer".to_owned())
            .spawn(move || run.run())
            .map_err(IndexStartError::Spawn)?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// The numbers for `proxy status`.
    #[must_use]
    pub fn status(&self) -> IndexStatus {
        self.shared.status().clone()
    }

    /// Asks the indexer to stop, without waiting. A batch with the writer is
    /// still applied (or not) whole.
    pub fn stop(&self) {
        let _guard = self
            .shared
            .sleep
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake.notify_all();
    }

    /// Stops and joins.
    pub fn shutdown(mut self) {
        self.join();
    }

    fn join(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::error!("the indexer thread panicked");
        }
    }
}

impl Drop for Indexer {
    fn drop(&mut self) {
        self.join();
    }
}

/// How often the backlog counts are refreshed.
const BACKLOG_REFRESH: Duration = Duration::from_millis(500);
/// How often the indexer runs a passive checkpoint after writing.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(1);
/// Lag marks kept at most.
const MAX_MARKS: usize = 1024;
/// How long one wait for the writer's reply lasts before checking stop.
const REPLY_POLL: Duration = Duration::from_millis(100);
/// Pause after the writer refused a batch as busy.
const BUSY_PAUSE: Duration = Duration::from_millis(5);

struct Run {
    conn: Connection,
    blobs: BlobStore,
    sink: Box<dyn IndexSink>,
    config: IndexerConfig,
    shared: Arc<Shared>,
    /// (newest flow id, when first seen), oldest first, for the lag.
    marks: VecDeque<(u64, Instant)>,
    /// When the backlog counts were last refreshed.
    backlog_at: Option<Instant>,
    /// The last batch: when the writer finished it and how long it took.
    last_batch: Option<(Instant, Duration)>,
    /// The extracted chunks of the `partial` body being written, by (hash,
    /// coding), so a long body is decoded once (again after a restart).
    carry: Option<((BodyHash, String), Carried)>,
    /// At most one prepared successor to an acknowledged batch.
    ready: Option<(IndexBatch, Counts)>,
    /// Use the smaller limits for the next rebuild after refusing a batch.
    force_capture_limits: bool,
    batches_since_checkpoint: u64,
    last_checkpoint: Instant,
    /// Text budget of the batch being built ([`IndexerConfig::batch_text_bytes`]
    /// or, with a large backlog, [`IndexerConfig::backlog_batch_text_bytes`]).
    text_budget: usize,
}

/// Why a round failed.
#[derive(Debug, thiserror::Error)]
enum RoundError {
    #[error("reading the project: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Apply(#[from] ApplyError),
    #[error(transparent)]
    Submit(#[from] SubmitError),
    #[error("the writer stopped before applying the batch")]
    NoReply,
    #[error("the indexer panicked while building the next batch")]
    BuildPanic,
}

enum Round {
    /// Nothing to do.
    Idle,
    /// Go again without waiting for new work.
    Progress,
    /// Stop was asked.
    Stopped,
}

/// Per-round counters, added to the status after a batch is applied.
#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    bodies: u64,
    shared: u64,
    binary: u64,
    cut: u64,
    unavailable: u64,
    unreadable: u64,
    faults: u64,
}

/// A flow read for indexing.
struct FlowRead {
    id: i64,
    final_state: bool,
    destination: Option<Destination>,
    messages: Vec<MessageRead>,
}

struct MessageRead {
    kind: &'static str,
    target: Option<Vec<u8>>,
    headers: Headers,
    body: Option<BodyHash>,
}

/// A body's chunks, ready to write.
#[derive(Debug)]
struct Carried {
    chunks: Vec<String>,
    /// The state once all are written.
    state: BodyState,
}

impl Carried {
    fn of(text: &BodyText) -> Self {
        Self {
            chunks: extract::chunks(&text.text)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            state: text.state,
        }
    }
}

impl Run {
    fn run(mut self) {
        let mut backoff = Duration::from_millis(50);
        loop {
            if self.shared.stopped() {
                break;
            }
            let round = catch_unwind(AssertUnwindSafe(|| self.round()));
            let pause = match round {
                Ok(Ok(Round::Progress)) => {
                    backoff = Duration::from_millis(50);
                    None
                }
                Ok(Ok(Round::Idle)) => {
                    backoff = Duration::from_millis(50);
                    Some(self.config.poll_interval)
                }
                Ok(Ok(Round::Stopped)) => break,
                Ok(Err(err)) => {
                    let state = match err {
                        RoundError::Submit(SubmitError::WriterGone) | RoundError::NoReply => {
                            IndexerState::WriterUnavailable
                        }
                        _ => IndexerState::Retrying,
                    };
                    let again_now = matches!(
                        err,
                        RoundError::Apply(ApplyError::Stale { .. } | ApplyError::BodyChanged)
                    );
                    self.failed(state, &err.to_string());
                    if again_now {
                        None
                    } else {
                        backoff = (backoff * 2).min(self.config.retry_max);
                        Some(backoff)
                    }
                }
                Err(_) => {
                    self.failed(IndexerState::Retrying, "the indexer panicked in a round");
                    backoff = (backoff * 2).min(self.config.retry_max);
                    Some(backoff)
                }
            };
            self.checkpoint(false);
            if let Some(pause) = pause
                && self.shared.sleep(pause)
            {
                break;
            }
        }
        self.checkpoint(true);
        self.shared.status().state = IndexerState::Stopped;
    }

    fn failed(&self, state: IndexerState, why: &str) {
        tracing::warn!(error = why, "indexer round failed");
        let mut s = self.shared.status();
        s.state = state;
        s.errors += 1;
        s.last_error = Some(why.to_owned());
    }

    /// A passive checkpoint after index writes: the writer's own checkpoint
    /// thread runs only after capture commits, and an index backlog drained
    /// while capture is idle would otherwise grow the WAL until shutdown.
    fn checkpoint(&mut self, force: bool) {
        if self.batches_since_checkpoint == 0
            || (!force && self.last_checkpoint.elapsed() < CHECKPOINT_EVERY)
        {
            return;
        }
        if let Err(err) = self
            .conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| r.get::<_, i64>(0))
        {
            tracing::warn!(error = %err, "indexer: passive WAL checkpoint failed");
        }
        self.batches_since_checkpoint = 0;
        self.last_checkpoint = Instant::now();
    }

    fn round(&mut self) -> Result<Round, RoundError> {
        let (batch, counts) = match self.ready.take() {
            Some(ready)
                if !ready.0.is_backlog_sized()
                    || self.sink.writer_load() != WriterLoad::Saturated =>
            {
                ready
            }
            Some(_) => {
                self.rebuild_for_capture();
                self.timed_build(None)?
            }
            None => self.timed_build(None)?,
        };
        self.force_capture_limits = false;
        if batch.is_empty() {
            self.shared.status().state = IndexerState::CaughtUp;
            return Ok(Round::Idle);
        }
        self.shared.status().state = IndexerState::Indexing;
        if self.shared.stopped() || !self.pace() {
            return Ok(Round::Stopped);
        }
        let load = self.sink.writer_load();
        if load == WriterLoad::Saturated && batch.is_backlog_sized() {
            self.rebuild_for_capture();
            return Ok(Round::Progress);
        }
        let to = batch.to;
        let lookahead = if load == WriterLoad::Idle {
            batch.lookahead()
        } else {
            None
        };
        let rx = match self.sink.submit(batch) {
            Ok(rx) => rx,
            Err(SubmitError::Busy) => {
                // A replacement writer may still have a batch outstanding.
                // Rebuild from the durable snapshot once its slot is free.
                return Ok(if self.shared.sleep(BUSY_PAUSE) {
                    Round::Stopped
                } else {
                    Round::Progress
                });
            }
            Err(err) => return Err(err.into()),
        };
        let next = lookahead
            .filter(|_| !self.shared.stopped())
            .map(|previous| {
                catch_unwind(AssertUnwindSafe(|| self.timed_build(Some(&previous))))
                    .unwrap_or(Err(RoundError::BuildPanic))
            });
        let reply = loop {
            match rx.recv_timeout(REPLY_POLL) {
                Ok(reply) => break reply,
                Err(RecvTimeoutError::Disconnected) => return Err(RoundError::NoReply),
                // The writer answers after its current batch; it may be
                // stopping, in which case the sender is dropped.
                Err(RecvTimeoutError::Timeout) => {}
            }
        };
        if matches!(reply.result, Err(ApplyError::CapturePressure)) {
            self.rebuild_for_capture();
            return Ok(Round::Progress);
        }
        self.last_batch = Some((Instant::now(), reply.took));
        let applied = reply.result?;
        self.batches_since_checkpoint += 1;
        let mut s = self.shared.status();
        s.watermark = to;
        s.indexed_flows += applied.flows;
        s.indexed_bodies += counts.bodies;
        s.shared_bodies += counts.shared;
        s.binary_bodies += counts.binary;
        s.cut_bodies += counts.cut;
        s.unavailable_bodies += counts.unavailable;
        s.unreadable_bodies += counts.unreadable;
        s.decode_faults += counts.faults;
        s.batches += 1;
        s.last_batch = reply.took;
        s.max_batch = s.max_batch.max(reply.took);
        s.writer_time += reply.took;
        s.last_error = None;
        drop(s);
        self.ready = next.transpose()?.filter(|(batch, _)| !batch.is_empty());
        Ok(Round::Progress)
    }

    fn rebuild_for_capture(&mut self) {
        self.carry = None;
        self.force_capture_limits = true;
        self.shared.status().deferred += 1;
    }

    fn timed_build(
        &mut self,
        previous: Option<&Lookahead>,
    ) -> Result<(IndexBatch, Counts), RoundError> {
        let started = Instant::now();
        let built = self.build(previous);
        self.shared.status().build_time += started.elapsed();
        built
    }

    /// Waits until the last batch's share of the writer's time, at the
    /// writer's current load, is paid back. False when stopped.
    fn pace(&self) -> bool {
        let Some((done, took)) = self.last_batch else {
            return true;
        };
        let mut counted = false;
        loop {
            let share = match self.sink.writer_load() {
                WriterLoad::Idle => return true,
                WriterLoad::Active => self.config.active_share_percent,
                WriterLoad::Saturated => self.config.saturated_share_percent,
            };
            // A batch of `took` is `share` % of `took * 100 / share`.
            let rest = took.saturating_mul(100 / share.max(1)).saturating_sub(took);
            let now = Instant::now();
            let at = done + rest;
            if now >= at {
                return true;
            }
            if !counted {
                self.shared.status().deferred += 1;
                counted = true;
            }
            if self.shared.sleep((at - now).min(Duration::from_millis(5))) {
                return false;
            }
        }
    }

    /// Flows and text per batch: larger while the backlog is large and the
    /// writer is not saturated by capture (a large batch would hold capture
    /// records behind it).
    fn batch_limits(&self) -> (usize, usize) {
        let cfg = &self.config;
        let backlog = self.shared.status().backlog_flows;
        if !self.force_capture_limits
            && backlog >= cfg.backlog_batch_flows as u64
            && self.sink.writer_load() != WriterLoad::Saturated
        {
            (
                cfg.backlog_batch_flows.max(cfg.batch_flows),
                cfg.backlog_batch_text_bytes.max(cfg.batch_text_bytes),
            )
        } else {
            (cfg.batch_flows, cfg.batch_text_bytes)
        }
    }

    /// Reads what to index (one short read transaction), then builds the
    /// rows outside it. A `partial` body is finished first.
    fn build(&mut self, previous: Option<&Lookahead>) -> Result<(IndexBatch, Counts), RoundError> {
        let (durable, from, newest, partial, waiting, fresh, existing, (max_flows, max_text)) = {
            // A deferred read transaction, short: rows only, no blob reads.
            let tx = self.conn.unchecked_transaction()?;
            let durable = watermark(&tx)?;
            let from = previous.map_or(durable, |batch| batch.from);
            let newest: i64 =
                tx.query_row("SELECT coalesce(max(id), 0) FROM flows", [], |r| r.get(0))?;
            refresh_backlog(&tx, durable, &mut self.backlog_at, &self.shared)?;
            let limits = self.batch_limits();
            let partial: Option<(i64, Vec<u8>, String, i64)> = tx
                .query_row(
                    "SELECT id, hash, coding, chunks FROM body_index WHERE state = 'partial' \
                     ORDER BY id LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let (waiting, fresh) = if partial.is_some() {
                (Vec::new(), Vec::new())
            } else {
                let limit = i64_len(limits.0);
                let waiting = read_flows(
                    &tx,
                    "SELECT f.id, f.state, f.scheme, f.host, f.port FROM index_waiting AS w \
                     JOIN flows AS f ON f.id = w.flow_id \
                     WHERE f.state NOT IN ('live', 'intercepted') ORDER BY f.id LIMIT ?1",
                    params![limit],
                    limits.1,
                )?;
                let fresh = read_flows(
                    &tx,
                    "SELECT id, state, scheme, host, port FROM flows WHERE id > ?1 ORDER BY id LIMIT ?2",
                    params![i64_of(from), limit],
                    limits.1,
                )?;
                (waiting, fresh)
            };
            let mut existing = HashMap::new();
            {
                let mut find =
                    tx.prepare_cached("SELECT 1 FROM body_index WHERE hash = ?1 AND coding = ?2")?;
                for m in waiting.iter().chain(&fresh).flat_map(|f| &f.messages) {
                    if let Some(hash) = m.body {
                        let key = (hash, extract::coding_key(&m.headers));
                        if let Entry::Vacant(slot) = existing.entry(key) {
                            let present = previous
                                .is_some_and(|batch| batch.bodies.contains(slot.key()))
                                || find.exists(params![&hash.0[..], slot.key().1])?;
                            slot.insert(present);
                        }
                    }
                }
            }
            tx.commit()?;
            (
                durable,
                from,
                u64::try_from(newest).unwrap_or(0),
                partial,
                waiting,
                fresh,
                existing,
                limits,
            )
        };
        self.text_budget = max_text;
        self.note_newest(durable, newest);

        let mut batch = IndexBatch {
            from,
            to: from,
            backlog_sized: max_flows > self.config.batch_flows
                || max_text > self.config.batch_text_bytes,
            ..IndexBatch::default()
        };
        let mut counts = Counts::default();
        if let Some((id, hash, coding, done)) = partial {
            self.continue_partial(id, &hash, coding, done, &mut batch);
            return Ok((batch, counts));
        }
        let mut bodies = HashMap::new();
        let full = |b: &IndexBatch| b.text_bytes >= max_text || b.flows.len() >= max_flows;
        for flow in &waiting {
            if full(&batch) {
                break;
            }
            self.add_flow(flow, &existing, &mut bodies, &mut batch, &mut counts);
            batch.waiting_done.push(flow.id);
        }
        for flow in &fresh {
            if full(&batch) {
                break;
            }
            if flow.final_state {
                self.add_flow(flow, &existing, &mut bodies, &mut batch, &mut counts);
            } else {
                batch.waiting_add.push(flow.id);
            }
            batch.to = u64::try_from(flow.id).unwrap_or(batch.to);
        }
        Ok((batch, counts))
    }

    /// Fills `batch` with the next chunks of the `partial` body `id`.
    fn continue_partial(
        &mut self,
        id: i64,
        hash: &[u8],
        coding: String,
        done: i64,
        batch: &mut IndexBatch,
    ) {
        let text_budget = self.text_budget;
        let hash = <[u8; 32]>::try_from(hash).map_or(BodyHash([0; 32]), BodyHash);
        let carried = match self.carry.take() {
            Some((key, carried)) if key == (hash, coding.clone()) => carried,
            // After a restart: extract the body again (deterministic, so
            // the chunks already written are the same).
            _ => Carried::of(&self.body_text(&hash, &coding)),
        };
        let from_chunk = usize::try_from(done)
            .unwrap_or(usize::MAX)
            .min(carried.chunks.len());
        let mut chunks = Vec::new();
        for chunk in &carried.chunks[from_chunk..] {
            if !chunks.is_empty() && batch.text_bytes + chunk.len() > text_budget {
                break;
            }
            batch.text_bytes += chunk.len();
            chunks.push(chunk.clone());
        }
        let finished = from_chunk + chunks.len() >= carried.chunks.len();
        batch.more = Some(MoreChunks {
            body: id,
            from: from_chunk,
            chunks,
            total: carried.chunks.len(),
            state: carried.state,
        });
        if !finished {
            self.carry = Some(((hash, coding), carried));
        }
    }

    fn add_flow(
        &mut self,
        flow: &FlowRead,
        existing: &HashMap<BodyKey, bool>,
        bodies: &mut HashMap<BodyKey, BodyRef>,
        batch: &mut IndexBatch,
        counts: &mut Counts,
    ) {
        let mut row = FlowRow {
            id: flow.id,
            url: String::new(),
        };
        for m in &flow.messages {
            if m.kind == "request" {
                row.url = extract::url(m.target.as_deref(), flow.destination.as_ref())
                    .unwrap_or_default();
            }
            batch.text_bytes += header::collect(&mut batch.headers, &m.headers, flow.id, m.kind);
            let Some(hash) = m.body else {
                continue;
            };
            let key = (hash, extract::coding_key(&m.headers));
            let body = if let Some(&body) = bodies.get(&key) {
                counts.shared += 1;
                body
            } else if existing.get(&key) == Some(&true) {
                counts.shared += 1;
                let body = BodyRef::Existing(batch.existing_bodies.len());
                batch.existing_bodies.push(key.clone());
                bodies.insert(key, body);
                body
            } else {
                let text = self.body_text(&hash, &key.1);
                match text.state {
                    BodyState::Text | BodyState::Partial => {}
                    BodyState::Cut => counts.cut += 1,
                    BodyState::Binary => counts.binary += 1,
                    BodyState::Unavailable => counts.unavailable += 1,
                    BodyState::Unreadable => counts.unreadable += 1,
                }
                counts.faults += u64::from(text.decode_fault);
                counts.bodies += 1;
                let text_len = text.text.len();
                let carried = Carried::of(&text);
                // As many chunks as the batch has room for, at least one.
                let mut take = 0;
                let mut bytes = 0;
                for chunk in &carried.chunks {
                    if take > 0 && batch.text_bytes + bytes + chunk.len() > self.text_budget {
                        break;
                    }
                    bytes += chunk.len();
                    take += 1;
                }
                batch.text_bytes += bytes;
                let total = carried.chunks.len();
                let i = batch.bodies.len();
                batch.bodies.push(BodyRow {
                    hash,
                    coding: key.1.clone(),
                    state: carried.state,
                    text_len,
                    chunks: carried.chunks[..take].to_vec(),
                    total,
                });
                if take < total {
                    // The rest goes in the next batches; nothing more is
                    // added to this one.
                    batch.text_bytes = batch.text_bytes.max(self.text_budget);
                    self.carry = Some((key.clone(), carried));
                }
                let body = BodyRef::New(i);
                bodies.insert(key, body);
                body
            };
            batch.links.push(Link {
                flow: flow.id,
                kind: m.kind,
                body,
            });
        }
        batch.text_bytes += row.url.len();
        batch.flows.push(row);
    }

    /// Reads and extracts one body, outside any transaction.
    fn body_text(&self, hash: &BodyHash, coding: &str) -> BodyText {
        read_body_text(
            &self.blobs,
            &self.conn,
            hash,
            coding,
            self.config.max_body_text,
        )
    }

    /// Records the newest flow for the lag.
    fn note_newest(&mut self, watermark: u64, newest: u64) {
        let now = Instant::now();
        while self.marks.front().is_some_and(|&(id, _)| id <= watermark) {
            self.marks.pop_front();
        }
        if newest > watermark && self.marks.back().is_none_or(|&(id, _)| id < newest) {
            if self.marks.len() >= MAX_MARKS {
                self.marks.pop_back();
            }
            self.marks.push_back((newest, now));
        }
        let mut s = self.shared.status();
        s.watermark = watermark;
        s.newest_flow = newest;
        s.lag = self.marks.front().map(|&(_, at)| now - at);
    }
}

/// Reads one body from `blobs` and extracts its index text, cut to `cap`
/// bytes. The one read the indexer and the version 24 rebuild share, so both
/// write the same text for a (hash, coding). A body that cannot be read, or
/// whose extraction panics, is `unreadable`.
fn read_body_text(
    blobs: &BlobStore,
    conn: &Connection,
    hash: &BodyHash,
    coding: &str,
    cap: usize,
) -> BodyText {
    let read = || -> Result<Vec<u8>, BlobError> {
        let reader = blobs.open_blob(conn, hash, Verify::Length)?;
        let limit = if coding.is_empty() {
            extract::plain_prefix(cap) as u64
        } else {
            // A coded body is decoded from all its stored bytes (at most
            // the capture limit, 20 MiB, which is also the decoders'
            // input cap).
            MAX_BODY_TEXT as u64
        };
        let mut bytes = Vec::new();
        reader
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| BlobError::Io {
                path: blobs.path_of(hash),
                source: e,
            })?;
        Ok(bytes)
    };
    let bytes = match read() {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(hash = %hash, error = %err, "indexer: body unreadable");
            return BodyText::empty(BodyState::Unreadable);
        }
    };
    catch_unwind(AssertUnwindSafe(|| extract::body_text(coding, &bytes, cap))).unwrap_or_else(
        |_| {
            tracing::error!(hash = %hash, "indexer: body extraction panicked");
            BodyText::empty(BodyState::Unreadable)
        },
    )
}

/// Refreshes the backlog counts, at most every [`BACKLOG_REFRESH`].
fn refresh_backlog(
    conn: &Connection,
    from: u64,
    refreshed: &mut Option<Instant>,
    shared: &Shared,
) -> rusqlite::Result<()> {
    if refreshed.is_some_and(|at| at.elapsed() < BACKLOG_REFRESH) {
        return Ok(());
    }
    let (above, bytes): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(sum(coalesce(req_size, 0) + coalesce(res_size, 0)), 0) \
             FROM flows WHERE id > ?1",
        [i64_of(from)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (waiting, live): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(sum(f.state IN ('live', 'intercepted')), 0) \
             FROM index_waiting AS w JOIN flows AS f ON f.id = w.flow_id",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let n = |v: i64| u64::try_from(v).unwrap_or(0);
    let mut s = shared.status();
    s.backlog_flows = n(above) + n(waiting);
    s.backlog_bytes = n(bytes);
    s.waiting_live = n(live);
    drop(s);
    *refreshed = Some(Instant::now());
    Ok(())
}

/// Reads flows and their request and response (as received). Stop reading
/// at the byte budget plus at most one flow's headers and target. Both the
/// waiting and fresh reads have this bound, even when body text closes a
/// batch before all of the read flows are used.
fn read_flows(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
    head_budget: usize,
) -> rusqlite::Result<Vec<FlowRead>> {
    let mut flows = Vec::new();
    {
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(args)?;
        while let Some(r) = rows.next()? {
            let state: String = r.get(1)?;
            let scheme: Option<String> = r.get(2)?;
            let host: Option<String> = r.get(3)?;
            let port: Option<i64> = r.get(4)?;
            let destination = match (scheme, host, port.and_then(|p| u16::try_from(p).ok())) {
                (Some(scheme), Some(host), Some(port)) => Some(Destination { scheme, host, port }),
                _ => None,
            };
            flows.push(FlowRead {
                id: r.get(0)?,
                final_state: !matches!(state.as_str(), "live" | "intercepted"),
                destination,
                messages: Vec::new(),
            });
        }
    }
    let mut stmt = conn.prepare_cached(
        "SELECT kind, target, headers, body_hash FROM messages \
         WHERE flow_id = ?1 AND kind IN ('request', 'response') ORDER BY kind",
    )?;
    let mut head_bytes = 0_usize;
    let mut read = 0;
    for flow in &mut flows {
        if head_bytes >= head_budget {
            break;
        }
        read += 1;
        if !flow.final_state {
            continue;
        }
        let mut rows = stmt.query([flow.id])?;
        while let Some(r) = rows.next()? {
            let kind: String = r.get(0)?;
            let kind = if kind == "request" {
                "request"
            } else {
                "response"
            };
            let target: Option<Vec<u8>> = r.get(1)?;
            let headers: Vec<u8> = r.get(2)?;
            head_bytes = head_bytes.saturating_add(headers.len());
            head_bytes = head_bytes.saturating_add(target.as_ref().map_or(0, Vec::len));
            // A damaged header blob (hostile file) is indexed as no headers.
            let headers = Headers::from_blob(&headers).unwrap_or_default();
            let body: Option<Vec<u8>> = r.get(3)?;
            let body = body
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .map(BodyHash);
            flow.messages.push(MessageRead {
                kind,
                target,
                headers,
                body,
            });
        }
    }
    flows.truncate(read);
    Ok(flows)
}
