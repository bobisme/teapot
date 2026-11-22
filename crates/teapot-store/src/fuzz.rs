//! Fuzz results in `project.db` (plan 9.8).
//!
//! Table `fuzz_results` of `sql/v8_m5.sql`: one row per request of a fuzz job
//! in order (`seq`), written in batches through the writer; read back sorted
//! by any column (`status`, `length`, `time_ns`, `similarity`; each has an
//! index on `(job, column, seq)`), `--matched` only, paged.
//!
//! # What a row holds
//!
//! The payload text per position, the response's status, body length and time
//! to the last byte, the baseline-aware similarity and difference class, whether
//! the match rule held, what the extract rules took, and how the request
//! ended (`sent`, `refused`, `unknown`, `skipped`) with a stable reason. Never a
//! request or response byte beyond that: the flow (`flow`, `flows show`) is
//! where the bytes are, redacted as every flow is. Extracted values come to
//! [`insert`] already redacted by the engine; the payloads are the person's
//! own input.
//!
//! # Bounds
//!
//! [`insert`] takes at most [`MAX_INSERT`] rows; [`rows`] returns at most
//! [`MAX_PAGE`]. A payload text is cut to [`MAX_PAYLOAD_TEXT`] bytes and an
//! extracted value to [`MAX_EXTRACTED_VALUE`], and a row holds at most
//! [`MAX_POSITIONS`] payloads, so one row is small whatever the payload list
//! holds.
//!
//! # Writes
//!
//! [`insert`] runs on the store writer's connection (the engine calls it
//! through `CaptureHandle::run_on_writer`). A flow id that is not in the store
//! is written as NULL, so a result is never lost to a flow that went away; the
//! job must be there ([`InsertError::JobNotRecorded`]).
//!
//! Owner: bn-1hcj (M5, notes/m5-layout.md).

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::Serialize;
use time::OffsetDateTime;

/// Rows one read returns at most, whatever the caller asks.
pub const MAX_PAGE: usize = 1_000;

/// Rows one [`insert`] writes at most.
pub const MAX_INSERT: usize = 1_000;

/// Payloads (one per position) one row holds at most.
pub const MAX_POSITIONS: usize = 128;

/// Bytes of one payload text kept in a row.
pub const MAX_PAYLOAD_TEXT: usize = 512;

/// Bytes of one extracted value kept in a row.
pub const MAX_EXTRACTED_VALUE: usize = 256;

/// Extracted values one row holds at most.
pub const MAX_EXTRACTED: usize = 8;

/// One result to write.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewRow {
    /// The fuzz job.
    pub job: u64,
    /// The request's place in the run, from 0.
    pub seq: u64,
    /// The flow sent; `None` when nothing was sent.
    pub flow: Option<u64>,
    /// The payload written at each position, as text.
    pub payloads: Vec<String>,
    /// The response status.
    pub status: Option<u16>,
    /// The response body length in bytes.
    pub length: Option<u64>,
    /// Time to the last byte, in nanoseconds.
    pub time_ns: Option<u64>,
    /// Baseline-aware similarity, 0 to 1.
    pub similarity: Option<f64>,
    /// `same`, `different` or `blocked` against the baseline.
    pub diff_class: Option<String>,
    /// The match rule held.
    pub matched: bool,
    /// What the extract rules took, by rule name (redacted).
    pub extracted: BTreeMap<String, String>,
    /// `sent`, `refused`, `unknown` or `skipped`.
    pub outcome: String,
    /// The stable reason for anything but `sent`.
    pub reason: Option<String>,
    /// When it was decided.
    pub at: OffsetDateTime,
}

/// One stored result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultRow {
    /// The request's place in the run.
    pub seq: u64,
    /// The flow; `None` once deleted or never recorded.
    pub flow: Option<u64>,
    /// The payload at each position.
    pub payloads: Vec<String>,
    /// The response status.
    pub status: Option<u16>,
    /// The response body length.
    pub length: Option<u64>,
    /// Time to the last byte, in nanoseconds.
    pub time_ns: Option<u64>,
    /// Similarity to the baseline.
    pub similarity: Option<f64>,
    /// `same`, `different` or `blocked`.
    pub diff_class: Option<String>,
    /// The match rule held.
    pub matched: bool,
    /// What the extract rules took.
    pub extracted: BTreeMap<String, String>,
    /// How the request ended.
    pub outcome: String,
    /// The reason.
    pub reason: Option<String>,
    /// When it was decided.
    pub at: OffsetDateTime,
}

/// What [`insert`] refused.
#[derive(Debug, thiserror::Error)]
pub enum InsertError {
    /// The job's row is not written yet: try again.
    #[error("job {0} has no row yet")]
    JobNotRecorded(u64),
    /// More rows than [`MAX_INSERT`], or a value that does not fit.
    #[error("{0}")]
    Invalid(String),
    /// SQLite refused.
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    /// A column could not be written as JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

fn int(name: &str, n: u64) -> Result<i64, InsertError> {
    i64::try_from(n).map_err(|_| InsertError::Invalid(format!("{name} {n} is too large")))
}

fn uint(n: Option<i64>) -> Option<u64> {
    n.and_then(|n| u64::try_from(n).ok())
}

/// `text` cut to `max` bytes on a character boundary.
#[must_use]
pub fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Writes `rows` in one transaction. Returns how many were written.
///
/// # Errors
///
/// [`InsertError::JobNotRecorded`] when a row's job has no row yet (nothing
/// is written); [`InsertError::Invalid`] for a value that does not fit (more
/// than [`MAX_INSERT`] rows, a similarity outside 0..=1, a repeated `seq`);
/// SQLite errors.
pub fn insert(conn: &mut Connection, rows: &[NewRow]) -> Result<usize, InsertError> {
    if rows.len() > MAX_INSERT {
        return Err(InsertError::Invalid(format!(
            "{} rows in one write, at most {MAX_INSERT}",
            rows.len()
        )));
    }
    let tx = conn.transaction()?;
    for row in rows {
        let job = int("job", row.job)?;
        let known: Option<i64> = tx
            .query_row("SELECT id FROM jobs WHERE id = ?1", [job], |r| r.get(0))
            .optional()?;
        if known.is_none() {
            return Err(InsertError::JobNotRecorded(row.job));
        }
        if let Some(s) = row.similarity
            && !(s.is_finite() && (0.0..=1.0).contains(&s))
        {
            return Err(InsertError::Invalid(format!(
                "similarity {s} is not in 0..=1"
            )));
        }
        let payloads: Vec<String> = row
            .payloads
            .iter()
            .take(MAX_POSITIONS)
            .map(|p| clip(p, MAX_PAYLOAD_TEXT))
            .collect();
        let extracted: BTreeMap<&String, String> = row
            .extracted
            .iter()
            .take(MAX_EXTRACTED)
            .map(|(k, v)| (k, clip(v, MAX_EXTRACTED_VALUE)))
            .collect();
        let flow = row.flow.map(|f| int("flow", f)).transpose()?;
        // A status outside 100..=999 would fail the table's CHECK and lose
        // the whole batch: it is not a status, so it is not stored.
        let status = row.status.filter(|s| (100..=999).contains(s));
        tx.execute(
            "INSERT INTO fuzz_results (job, seq, flow, payloads, status, length, time_ns, \
             similarity, diff_class, matched, extracted, outcome, reason, at) \
             VALUES (?1, ?2, (SELECT id FROM flows WHERE id = ?3), ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
             ?11, ?12, ?13, ?14)",
            params![
                job,
                int("seq", row.seq)?,
                flow,
                serde_json::to_string(&payloads)?,
                status,
                row.length.map(|n| int("length", n)).transpose()?,
                row.time_ns.map(|n| int("time", n)).transpose()?,
                row.similarity,
                row.diff_class,
                i64::from(row.matched),
                serde_json::to_string(&extracted)?,
                row.outcome,
                row.reason,
                nanos(row.at),
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                InsertError::Invalid(format!(
                    "row {} of job {} is already stored",
                    row.seq, row.job
                ))
            }
            other => InsertError::Sql(other),
        })?;
    }
    tx.commit()?;
    Ok(rows.len())
}

/// The column a read is ordered by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Sort {
    /// The order the requests were made in.
    #[default]
    Seq,
    /// The response status.
    Status,
    /// The response body length.
    Length,
    /// Time to the last byte.
    Time,
    /// Similarity to the baseline.
    Similarity,
}

impl Sort {
    /// The column the order uses.
    const fn column(self) -> &'static str {
        match self {
            Self::Seq => "seq",
            Self::Status => "status",
            Self::Length => "length",
            Self::Time => "time_ns",
            Self::Similarity => "similarity",
        }
    }
}

/// What [`rows`] reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Query {
    /// The fuzz job.
    pub job: u64,
    /// The order.
    pub sort: Sort,
    /// Largest first.
    pub descending: bool,
    /// Only the rows the match rule held on.
    pub matched_only: bool,
    /// Rows to skip.
    pub offset: u64,
    /// Most rows, 1 to [`MAX_PAGE`] (0 is [`MAX_PAGE`]).
    pub limit: usize,
}

const COLUMNS: &str = "seq, flow, payloads, status, length, time_ns, similarity, diff_class, \
                       matched, extracted, outcome, reason, at";

fn row(r: &Row<'_>) -> rusqlite::Result<ResultRow> {
    let payloads: String = r.get(2)?;
    let extracted: String = r.get(9)?;
    let status: Option<i64> = r.get(3)?;
    let at: i64 = r.get(12)?;
    Ok(ResultRow {
        seq: uint(Some(r.get(0)?)).unwrap_or(0),
        flow: uint(r.get(1)?),
        // A damaged JSON column (a hostile file) reads as empty.
        payloads: serde_json::from_str(&payloads).unwrap_or_default(),
        status: status.and_then(|s| u16::try_from(s).ok()),
        length: uint(r.get(4)?),
        time_ns: uint(r.get(5)?),
        similarity: r.get(6)?,
        diff_class: r.get(7)?,
        matched: r.get::<_, i64>(8)? != 0,
        extracted: serde_json::from_str(&extracted).unwrap_or_default(),
        outcome: r.get(10)?,
        reason: r.get(11)?,
        at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(at))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH),
    })
}

/// One page of a job's rows, in the order of `query`.
///
/// A row with no value in the sorted column (no response) comes first in
/// ascending order and last in descending order. Ties are in `seq` order.
///
/// # Errors
///
/// SQLite errors.
pub fn rows(conn: &Connection, query: &Query) -> rusqlite::Result<Vec<ResultRow>> {
    let limit = if query.limit == 0 {
        MAX_PAGE
    } else {
        query.limit.min(MAX_PAGE)
    };
    let direction = if query.descending { "DESC" } else { "ASC" };
    let column = query.sort.column();
    let order = if query.sort == Sort::Seq {
        format!("seq {direction}")
    } else {
        format!("{column} {direction}, seq ASC")
    };
    let sql = format!(
        "SELECT {COLUMNS} FROM fuzz_results WHERE job = ?1 AND (?2 = 0 OR matched = 1) \
         ORDER BY {order} LIMIT ?3 OFFSET ?4"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![
            i64::try_from(query.job).unwrap_or(i64::MAX),
            i64::from(query.matched_only),
            i64::try_from(limit).unwrap_or(i64::MAX),
            i64::try_from(query.offset).unwrap_or(i64::MAX),
        ],
        row,
    )?;
    rows.collect()
}

/// How many requests ended each way, and how the statuses fell.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Rows stored.
    pub rows: u64,
    /// Rows the match rule held on.
    pub matched: u64,
    /// Requests sent and answered.
    pub sent: u64,
    /// Requests refused before a byte was written.
    pub refused: u64,
    /// Requests written with no whole answer.
    pub unknown: u64,
    /// Payloads that could not be written at their position.
    pub skipped: u64,
    /// Rows whose answer differed from the baseline.
    pub different: u64,
    /// Statuses and their counts, most common first (at most 10).
    pub statuses: Vec<(u16, u64)>,
}

/// The totals of a job's rows.
///
/// # Errors
///
/// SQLite errors.
pub fn totals(conn: &Connection, job: u64) -> rusqlite::Result<Totals> {
    let job = i64::try_from(job).unwrap_or(i64::MAX);
    let mut totals = conn.query_row(
        "SELECT count(*), coalesce(sum(matched), 0), \
                coalesce(sum(outcome = 'sent'), 0), coalesce(sum(outcome = 'refused'), 0), \
                coalesce(sum(outcome = 'unknown'), 0), coalesce(sum(outcome = 'skipped'), 0), \
                coalesce(sum(diff_class = 'different'), 0) \
         FROM fuzz_results WHERE job = ?1",
        [job],
        |r| {
            let n = |i: usize| -> rusqlite::Result<u64> {
                Ok(uint(Some(r.get::<_, i64>(i)?)).unwrap_or(0))
            };
            Ok(Totals {
                rows: n(0)?,
                matched: n(1)?,
                sent: n(2)?,
                refused: n(3)?,
                unknown: n(4)?,
                skipped: n(5)?,
                different: n(6)?,
                statuses: Vec::new(),
            })
        },
    )?;
    let mut stmt = conn.prepare(
        "SELECT status, count(*) AS n FROM fuzz_results WHERE job = ?1 AND status IS NOT NULL \
         GROUP BY status ORDER BY n DESC, status LIMIT 10",
    )?;
    totals.statuses = stmt
        .query_map([job], |r| {
            let status: i64 = r.get(0)?;
            let n: i64 = r.get(1)?;
            Ok((
                u16::try_from(status).unwrap_or(0),
                u64::try_from(n).unwrap_or(0),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(totals)
}

/// How many rows a read of `job` with this `matched_only` has, for paging.
///
/// # Errors
///
/// SQLite errors.
pub fn count(conn: &Connection, job: u64, matched_only: bool) -> rusqlite::Result<u64> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM fuzz_results WHERE job = ?1 AND (?2 = 0 OR matched = 1)",
        params![
            i64::try_from(job).unwrap_or(i64::MAX),
            i64::from(matched_only)
        ],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

#[cfg(test)]
mod tests;
