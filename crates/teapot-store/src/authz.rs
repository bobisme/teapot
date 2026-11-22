//! Authorization results.
//!
//! Plan 9.3; on `authz_results`, schema version 6
//! (`sql/v6_m4.sql`): one row per selected flow and session of an `authz
//! compare` job, with the shape key, class (`same`, `different`, `denied`,
//! `blocked`, `skipped`), status, length, similarity, reason and the
//! evidence flows. `authz compare` (bn-yur1) writes them; `authz matrix`
//! (bn-10kq) reads the latest per shape and session, offline.
//!
//! # What a row holds
//!
//! Codes, numbers and flow ids only: the class, a reason code
//! (`forbidden`, `session-paused`, ...), the candidate's status and body
//! length, the similarity, the flows (the selected one, the candidate sent
//! and the two references). Never response text and never a credential
//! value: the request and response bytes are in the flows, which is where
//! `flows diff` reads them.
//!
//! # Writes
//!
//! [`insert`] runs on the store writer's connection (the engine calls it
//! through `CaptureHandle::run_on_writer`). A flow id that is not in the
//! store (capture off, deleted since) is written as NULL rather than
//! refused, so a result is never lost to a flow that went away; the job
//! must be there ([`InsertError::JobNotRecorded`]: the job row is written
//! by its own thread, and the caller tries again shortly).
//!
//! # Reads
//!
//! [`latest_by_shape`] gives, for each (shape key, session), the newest row:
//! what `authz matrix` shows. It is paged by the (shape key, session) of the
//! last row ([`LatestQuery::after`]) and bounded ([`MAX_PAGE`]). [`by_job`]
//! gives a job's rows in order.
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md).

use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::Serialize;
use time::OffsetDateTime;

/// Rows one read returns at most, whatever the caller asks.
pub const MAX_PAGE: usize = 1_000;

/// Rows one [`insert`] writes at most (one flow's sessions; a caller with
/// more writes several batches).
pub const MAX_INSERT: usize = 1_000;

/// One result to write.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewResult {
    /// The `authz compare` job.
    pub job: u64,
    /// The endpoint shape key of the selected flow (`s1-...`).
    pub shape_key: String,
    /// The selected flow the requests were built from.
    pub flow: Option<u64>,
    /// The session name, or `anon`.
    pub session: String,
    /// `same`, `different`, `denied`, `blocked` or `skipped`.
    pub class: String,
    /// The candidate's status.
    pub status: Option<u16>,
    /// The candidate's body length in bytes.
    pub length: Option<u64>,
    /// The body similarity, 0 to 1.
    pub similarity: Option<f64>,
    /// Why denied, blocked or skipped: a code.
    pub reason: Option<String>,
    /// The candidate flow sent.
    pub candidate_flow: Option<u64>,
    /// The reference flows sent.
    pub reference_flows: Vec<u64>,
    /// When it was decided.
    pub at: OffsetDateTime,
}

/// One stored result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultRow {
    /// The row id.
    pub id: i64,
    /// The job; `None` once the job row is gone.
    pub job: Option<u64>,
    /// The shape key.
    pub shape_key: String,
    /// The selected flow; `None` once deleted.
    pub flow: Option<u64>,
    /// The session name, or `anon`.
    pub session: String,
    /// The class.
    pub class: String,
    /// The candidate's status.
    pub status: Option<u16>,
    /// The candidate's body length.
    pub length: Option<u64>,
    /// The similarity.
    pub similarity: Option<f64>,
    /// The reason code.
    pub reason: Option<String>,
    /// The candidate flow; `None` once deleted or never recorded.
    pub candidate_flow: Option<u64>,
    /// The reference flows (ids as written; a deleted flow keeps its id
    /// here).
    pub reference_flows: Vec<u64>,
    /// When it was decided.
    pub at: OffsetDateTime,
}

/// What [`insert`] refused.
#[derive(Debug, thiserror::Error)]
pub enum InsertError {
    /// The job's row is not written yet (its thread writes it): try again.
    #[error("job {0} has no row yet")]
    JobNotRecorded(u64),
    /// A value does not fit (more than [`MAX_INSERT`] rows, a number past
    /// `i64`, a similarity outside 0..=1).
    #[error("{0}")]
    Invalid(String),
    /// SQLite refused.
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    /// The reference flows could not be written as JSON.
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

/// Writes `rows` in one transaction. Returns how many were written.
///
/// # Errors
///
/// [`InsertError::JobNotRecorded`] when a row's job has no row yet (nothing
/// is written); [`InsertError::Invalid`] for a value that does not fit;
/// SQLite errors.
pub fn insert(conn: &mut Connection, rows: &[NewResult]) -> Result<usize, InsertError> {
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
        let flow = row.flow.map(|f| int("flow", f)).transpose()?;
        let candidate = row
            .candidate_flow
            .map(|f| int("candidate_flow", f))
            .transpose()?;
        let length = row.length.map(|n| int("length", n)).transpose()?;
        tx.execute(
            "INSERT INTO authz_results (job, shape_key, flow, session, class, status, length, \
             similarity, reason, candidate_flow, reference_flows, at) \
             VALUES (?1, ?2, (SELECT id FROM flows WHERE id = ?3), ?4, ?5, ?6, ?7, ?8, ?9, \
             (SELECT id FROM flows WHERE id = ?10), ?11, ?12)",
            params![
                job,
                row.shape_key,
                flow,
                row.session,
                row.class,
                row.status,
                length,
                row.similarity,
                row.reason,
                candidate,
                serde_json::to_string(&row.reference_flows)?,
                nanos(row.at),
            ],
        )?;
    }
    tx.commit()?;
    Ok(rows.len())
}

/// What [`latest_by_shape`] reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LatestQuery<'a> {
    /// Only these shape keys (`None`: every shape).
    pub shapes: Option<&'a [String]>,
    /// Only these sessions (`None`: every session).
    pub sessions: Option<&'a [String]>,
    /// Start after this (shape key, session): the last row of the previous
    /// page.
    pub after: Option<(&'a str, &'a str)>,
    /// Most rows, 1 to [`MAX_PAGE`] (0 is [`MAX_PAGE`]).
    pub limit: usize,
}

const COLUMNS: &str = "id, job, shape_key, flow, session, class, status, length, similarity, \
                       reason, candidate_flow, reference_flows, at";

fn row(r: &Row<'_>) -> rusqlite::Result<ResultRow> {
    let refs: String = r.get(11)?;
    // A damaged JSON column (hostile file) reads as no references.
    let reference_flows = serde_json::from_str::<Vec<u64>>(&refs).unwrap_or_default();
    let at: i64 = r.get(12)?;
    let status: Option<i64> = r.get(6)?;
    Ok(ResultRow {
        id: r.get(0)?,
        job: uint(r.get(1)?),
        shape_key: r.get(2)?,
        flow: uint(r.get(3)?),
        session: r.get(4)?,
        class: r.get(5)?,
        status: status.and_then(|s| u16::try_from(s).ok()),
        length: uint(r.get(7)?),
        similarity: r.get(8)?,
        reason: r.get(9)?,
        candidate_flow: uint(r.get(10)?),
        reference_flows,
        at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(at))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH),
    })
}

fn json_list(items: Option<&[String]>) -> Result<Option<String>, rusqlite::Error> {
    items
        .map(|list| {
            serde_json::to_string(list)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })
        .transpose()
}

/// The newest row of each (shape key, session), ordered by shape key then
/// session, one page (module docs).
///
/// # Errors
///
/// SQLite errors.
pub fn latest_by_shape(
    conn: &Connection,
    query: &LatestQuery<'_>,
) -> rusqlite::Result<Vec<ResultRow>> {
    let limit = if query.limit == 0 {
        MAX_PAGE
    } else {
        query.limit.min(MAX_PAGE)
    };
    let shapes = json_list(query.shapes)?;
    let sessions = json_list(query.sessions)?;
    let (after_shape, after_session) = query.after.unzip();
    let sql = format!(
        "SELECT {COLUMNS} FROM authz_results AS r \
         WHERE r.id = (SELECT r2.id FROM authz_results AS r2 \
                       WHERE r2.shape_key = r.shape_key AND r2.session = r.session \
                       ORDER BY r2.at DESC, r2.id DESC LIMIT 1) \
           AND (?1 IS NULL OR r.shape_key IN (SELECT value FROM json_each(?1))) \
           AND (?2 IS NULL OR r.session IN (SELECT value FROM json_each(?2))) \
           AND (?3 IS NULL OR (r.shape_key, r.session) > (?3, ?4)) \
         ORDER BY r.shape_key, r.session LIMIT ?5"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![
            shapes,
            sessions,
            after_shape,
            after_session,
            i64::try_from(limit).unwrap_or(i64::MAX)
        ],
        row,
    )?;
    rows.collect()
}

/// The rows of `job`, in the order they were written, at most `limit`
/// (0 is [`MAX_PAGE`]; at most [`MAX_PAGE`]).
///
/// # Errors
///
/// SQLite errors.
pub fn by_job(conn: &Connection, job: u64, limit: usize) -> rusqlite::Result<Vec<ResultRow>> {
    let limit = if limit == 0 {
        MAX_PAGE
    } else {
        limit.min(MAX_PAGE)
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM authz_results WHERE job = ?1 ORDER BY id LIMIT ?2"
    ))?;
    let rows = stmt.query_map(
        params![
            i64::try_from(job).unwrap_or(i64::MAX),
            i64::try_from(limit).unwrap_or(i64::MAX)
        ],
        row,
    )?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::datetime;

    fn conn() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        crate::schema::migrate(&mut conn).expect("migrate");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        crate::jobs::insert(
            &conn,
            &crate::jobs::NewJob {
                id: 7,
                kind: "authz-compare".to_owned(),
                instance: "engine-1".to_owned(),
                started_at: datetime!(2030-01-01 00:00:00 UTC),
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: None,
                max_requests: None,
                max_time: None,
            },
        )
        .expect("job");
        conn
    }

    fn result(shape: &str, session: &str, class: &str, minute: u8) -> NewResult {
        NewResult {
            job: 7,
            shape_key: shape.to_owned(),
            flow: Some(1),
            session: session.to_owned(),
            class: class.to_owned(),
            status: Some(200),
            length: Some(12),
            similarity: Some(1.0),
            reason: None,
            candidate_flow: Some(2),
            reference_flows: vec![3, 4],
            at: datetime!(2030-01-01 00:00:00 UTC) + time::Duration::minutes(i64::from(minute)),
        }
    }

    #[test]
    fn missing_flows_are_null_and_a_missing_job_is_refused() {
        let mut conn = conn();
        let written = insert(&mut conn, &[result("s1-a", "bob", "same", 0)]).expect("insert");
        assert_eq!(written, 1);
        let rows = by_job(&conn, 7, 0).expect("rows");
        assert_eq!(rows.len(), 1);
        // No flow 1 or 2 in an empty store: NULL, not a refusal.
        assert_eq!(rows[0].flow, None);
        assert_eq!(rows[0].candidate_flow, None);
        assert_eq!(rows[0].reference_flows, vec![3, 4]);
        assert_eq!(rows[0].status, Some(200));
        let mut other = result("s1-a", "bob", "same", 1);
        other.job = 8;
        assert!(matches!(
            insert(&mut conn, &[result("s1-b", "bob", "same", 1), other]),
            Err(InsertError::JobNotRecorded(8))
        ));
        // All or nothing.
        assert_eq!(by_job(&conn, 7, 0).expect("rows").len(), 1);
        let mut bad = result("s1-a", "bob", "different", 2);
        bad.similarity = Some(1.5);
        assert!(matches!(
            insert(&mut conn, &[bad]),
            Err(InsertError::Invalid(_))
        ));
    }

    #[test]
    fn latest_by_shape_gives_the_newest_row_per_shape_and_session_paged() {
        let mut conn = conn();
        insert(
            &mut conn,
            &[
                result("s1-a", "bob", "denied", 0),
                result("s1-a", "bob", "same", 5),
                result("s1-a", "anon", "denied", 1),
                result("s1-b", "bob", "different", 2),
                result("s1-c", "alice", "skipped", 3),
            ],
        )
        .expect("insert");
        let all = latest_by_shape(&conn, &LatestQuery::default()).expect("read");
        let keys: Vec<(&str, &str, &str)> = all
            .iter()
            .map(|r| (r.shape_key.as_str(), r.session.as_str(), r.class.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("s1-a", "anon", "denied"),
                ("s1-a", "bob", "same"),
                ("s1-b", "bob", "different"),
                ("s1-c", "alice", "skipped"),
            ]
        );
        let first = latest_by_shape(
            &conn,
            &LatestQuery {
                limit: 2,
                ..LatestQuery::default()
            },
        )
        .expect("page 1");
        assert_eq!(first.len(), 2);
        let last = first.last().expect("row");
        let second = latest_by_shape(
            &conn,
            &LatestQuery {
                limit: 2,
                after: Some((&last.shape_key, &last.session)),
                ..LatestQuery::default()
            },
        )
        .expect("page 2");
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].shape_key, "s1-b");
        let shapes = vec!["s1-a".to_owned()];
        let sessions = vec!["bob".to_owned()];
        let only = latest_by_shape(
            &conn,
            &LatestQuery {
                shapes: Some(&shapes),
                sessions: Some(&sessions),
                ..LatestQuery::default()
            },
        )
        .expect("filtered");
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].class, "same");
    }
}
