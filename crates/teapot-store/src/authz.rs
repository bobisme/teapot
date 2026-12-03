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
    /// Review cr-2htawl of bn-28z2: the identity check was partial (a
    /// review flag beside the class and the reason, never in their place).
    pub identity_partial: bool,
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
    /// The identity check was partial (schema version 12; older rows read
    /// false, and a row an earlier build stored with the reason
    /// `identity-partial` reads true).
    pub identity_partial: bool,
    /// The candidate flow; `None` once deleted or never recorded.
    pub candidate_flow: Option<u64>,
    /// The reference flows (ids as written; a deleted flow keeps its id
    /// here).
    pub reference_flows: Vec<u64>,
    /// When it was decided.
    pub at: OffsetDateTime,
    /// bn-2p5n: the reference session this row was compared against (read
    /// from its job's `--reference`, else its selected flow's session);
    /// `None` when neither is known any more.
    pub reference: Option<String>,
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
             similarity, reason, candidate_flow, reference_flows, at, identity_partial) \
             VALUES (?1, ?2, (SELECT id FROM flows WHERE id = ?3), ?4, ?5, ?6, ?7, ?8, ?9, \
             (SELECT id FROM flows WHERE id = ?10), ?11, ?12, ?13)",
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
                i64::from(row.identity_partial),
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

/// bn-2p5n: the reference session of the row `r` (its own comparison's):
/// the job's `--reference` (`settings.reference`), else the session the
/// selected flow was recorded with; NULL when neither is known.
macro_rules! reference_sql {
    () => {
        "coalesce((SELECT CASE json_type(j.settings, '$.reference') \
                          WHEN 'text' THEN json_extract(j.settings, '$.reference') END \
                   FROM jobs AS j WHERE j.id = r.job), \
                  (SELECT CAST(f.session AS TEXT) FROM flows AS f WHERE f.id = r.flow))"
    };
}

/// The columns of a [`ResultRow`], over the table aliased `r`.
const COLUMNS: &str = concat!(
    "r.id, r.job, r.shape_key, r.flow, r.session, r.class, r.status, r.length, r.similarity, \
     r.reason, r.candidate_flow, r.reference_flows, r.at, ",
    reference_sql!(),
    ", r.identity_partial"
);

fn row(r: &Row<'_>) -> rusqlite::Result<ResultRow> {
    let refs: String = r.get(11)?;
    // A damaged JSON column (hostile file) reads as no references.
    let reference_flows = serde_json::from_str::<Vec<u64>>(&refs).unwrap_or_default();
    let at: i64 = r.get(12)?;
    let status: Option<i64> = r.get(6)?;
    // Every class reads as written, under the threshold its run had: none
    // is rebuilt from a stored similarity (review cr-uxh733 of bn-28z2).
    let class: String = r.get(5)?;
    let reason: Option<String> = r.get(9)?;
    let similarity: Option<f64> = r.get(8)?;
    let identity_partial = r.get::<_, i64>(14)? != 0
        || reason.as_deref() == Some(teapot_core::authz::Surprise::IdentityPartial.as_str());
    Ok(ResultRow {
        id: r.get(0)?,
        job: uint(r.get(1)?),
        shape_key: r.get(2)?,
        flow: uint(r.get(3)?),
        session: r.get(4)?,
        class,
        status: status.and_then(|s| u16::try_from(s).ok()),
        length: uint(r.get(7)?),
        similarity,
        reason,
        identity_partial,
        candidate_flow: uint(r.get(10)?),
        reference_flows,
        at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(at))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH),
        reference: r.get(13)?,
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

// ---------------------------------------------------------------------------
// bn-10kq `authz matrix`: the shapes of one page, surprising first.

/// Where a page of [`matrix_shapes`] starts: after the row with this flag
/// and shape key (the last row of the previous page).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeCursor<'a> {
    /// The row's `surprising` flag.
    pub surprising: bool,
    /// The row's shape key.
    pub shape_key: &'a str,
}

/// What [`matrix_shapes`] reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShapeQuery<'a> {
    /// The sessions shown (`None`: every session). A shape is listed when
    /// one of them has a result for it; it is surprising when the latest
    /// result of one of them is `same` or `own-data` (not one cleared by
    /// owner evidence, bn-2xgm), has the reason
    /// `other-identity`, or is flagged `identity_partial`.
    pub sessions: Option<&'a [String]>,
    /// Only shapes whose site-map host is this host or below it (`host:`
    /// without wildcards: ASCII case ignored, a label boundary).
    pub host: Option<&'a str>,
    /// Only shapes whose path template is this path or below it (`path:`
    /// without wildcards: a segment boundary; a trailing `/` is ignored).
    pub path: Option<&'a str>,
    /// Only shapes of this method (ASCII case ignored).
    pub method: Option<&'a str>,
    /// Only this shape key.
    pub shape: Option<&'a str>,
    /// Only surprising shapes.
    pub surprising_only: bool,
    /// Start after this row.
    pub after: Option<ShapeCursor<'a>>,
    /// Most rows, 1 to [`MAX_PAGE`] + 1 (0 is [`MAX_PAGE`]): one more than
    /// the largest page, so a caller can tell a cut page from a whole one.
    pub limit: usize,
}

/// The site-map node of a shape, as the matrix shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShapeNode {
    /// `http` or `https`.
    pub scheme: String,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The method.
    pub method: String,
    /// The path template.
    pub template: String,
    /// The GraphQL operation name, when the shape has one.
    pub operation: Option<String>,
    /// The sessions seen (JSON array as stored; at most the site map's
    /// `MAX_SET`).
    pub sessions: Vec<String>,
}

/// One shape of a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatrixShape {
    /// The shape key.
    pub shape_key: String,
    /// The latest result of one of the sessions asked for is `same`, or has
    /// the reason `other-identity` whatever its class (bn-28z2:
    /// `teapot_core::authz::surprise`), or is `own-data` (with its reason
    /// `declared-identity` or without it: masking explains a cell, it never
    /// clears one, review cr-uxh733; only the reason `owner-evidence`,
    /// structured owner evidence, clears it: bn-2xgm), or had its identity
    /// check cut
    /// whatever its class (the flag `identity_partial`, or the reason
    /// `identity-partial` an earlier build stored: a cut identity pass
    /// clears nothing).
    pub surprising: bool,
    /// Its site-map node; `None` when the site map has none (not folded
    /// yet, or rebuilt since).
    pub node: Option<ShapeNode>,
}

/// The page query of [`matrix_shapes`]. The sort key, as one row value:
/// (not surprising, no node, host, template, method, shape key); the
/// cursor's is computed the same way from its shape key's node.
const MATRIX_SQL: &str = "WITH latest AS ( \
           SELECT r.shape_key AS shape_key, \
                  r.class AS class, \
                  r.reason AS reason, \
                  r.identity_partial AS identity_partial, \
                  coalesce(r.session = (SELECT coalesce(CASE json_type(j3.settings, '$.reference') \
                                  WHEN 'text' THEN json_extract(j3.settings, '$.reference') END, \
                                  CAST(f3.session AS TEXT)) \
                   FROM authz_results AS r3 \
                   LEFT JOIN jobs AS j3 ON j3.id = r3.job \
                   LEFT JOIN flows AS f3 ON f3.id = r3.flow \
                   WHERE r3.shape_key = r.shape_key \
                   ORDER BY r3.at DESC, r3.id DESC LIMIT 1), 0) AS superseded \
           FROM authz_results AS r \
           WHERE r.id = (SELECT r2.id FROM authz_results AS r2 \
                         WHERE r2.shape_key = r.shape_key AND r2.session = r.session \
                         ORDER BY r2.at DESC, r2.id DESC LIMIT 1) \
             AND (?1 IS NULL OR r.session IN (SELECT value FROM json_each(?1))) \
             AND NOT EXISTS (SELECT 1 FROM flows AS fr \
                             WHERE fr.id = r.flow AND fr.error LIKE ?10) \
         ), shapes AS ( \
           SELECT shape_key, \
                  max((class = 'same' \
                       OR (class = 'own-data' AND coalesce(reason, '') <> ?13) \
                       OR identity_partial = 1 \
                       OR coalesce(reason IN (?11, ?12), 0)) \
                      AND NOT superseded) \
                  AS surprising \
           FROM latest GROUP BY shape_key \
         ), keyed AS ( \
           SELECT s.shape_key AS shape_key, s.surprising AS surprising, \
                  1 - s.surprising AS k0, n.id IS NULL AS k1, \
                  coalesce(n.host, '') AS k2, coalesce(n.template, '') AS k3, \
                  coalesce(n.method, '') AS k4, \
                  n.scheme, n.host, n.port, n.method, n.template, n.operation, n.sessions \
           FROM shapes AS s LEFT JOIN sitemap_nodes AS n ON n.shape_key = s.shape_key \
         ) \
         SELECT shape_key, surprising, scheme, host, port, method, template, operation, sessions \
         FROM keyed \
         WHERE (?2 IS NULL OR lower(host) = ?2 \
                OR (length(host) > length(?2) \
                    AND lower(substr(host, length(host) - length(?2))) = '.' || ?2)) \
           AND (?3 IS NULL OR template = ?3 OR substr(template, 1, length(?3) + 1) = ?3 || '/') \
           AND (?4 IS NULL OR method = ?4) \
           AND (?5 IS NULL OR shape_key = ?5) \
           AND (?6 = 0 OR surprising = 1) \
           AND (?7 IS NULL OR (k0, k1, k2, k3, k4, shape_key) > \
                (SELECT 1 - ?7, n.id IS NULL, coalesce(n.host, ''), coalesce(n.template, ''), \
                        coalesce(n.method, ''), ?8 \
                 FROM (SELECT 1) LEFT JOIN sitemap_nodes AS n ON n.shape_key = ?8)) \
         ORDER BY k0, k1, k2, k3, k4, shape_key LIMIT ?9";

/// The shapes that have results, one page, surprising first.
///
/// The order: surprising first; then shapes with a site-map node before
/// those without; then by host, path template and method (as stored, byte
/// order); then by shape key. Filtered and paged as [`ShapeQuery`] says.
/// The latest result per (shape, session) and the flag are computed in
/// SQL; only the page's rows are returned.
///
/// # Errors
///
/// SQLite errors.
pub fn matrix_shapes(
    conn: &Connection,
    query: &ShapeQuery<'_>,
) -> rusqlite::Result<Vec<MatrixShape>> {
    let limit = if query.limit == 0 {
        MAX_PAGE
    } else {
        query.limit.min(MAX_PAGE + 1)
    };
    let sessions = json_list(query.sessions)?;
    let host = query
        .host
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase());
    let path = query.path.map(|p| p.trim_end_matches('/').to_owned());
    let (after_flag, after_key) = query
        .after
        .map(|c| (i64::from(c.surprising), c.shape_key))
        .unzip();
    let mut stmt = conn.prepare_cached(MATRIX_SQL)?;
    let rows = stmt.query_map(
        params![
            sessions,
            host,
            path,
            query.method,
            query.shape,
            i64::from(query.surprising_only),
            after_flag,
            after_key,
            i64::try_from(limit).unwrap_or(i64::MAX),
            format!("{}%", teapot_core::filter::fields::REFUSED_PREFIX),
            teapot_core::authz::Surprise::OtherIdentity.as_str(),
            teapot_core::authz::Surprise::IdentityPartial.as_str(),
            teapot_core::authz::OWNER_EVIDENCE,
        ],
        |r| {
            let host: Option<String> = r.get(3)?;
            let node = match host {
                Some(host) => {
                    let sessions: String = r.get(8)?;
                    Some(ShapeNode {
                        scheme: r.get(2)?,
                        host,
                        port: u16::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                        method: r.get(5)?,
                        template: r.get(6)?,
                        operation: r.get(7)?,
                        // A damaged JSON column (hostile file) reads as unknown.
                        sessions: serde_json::from_str(&sessions).unwrap_or_default(),
                    })
                }
                None => None,
            };
            Ok(MatrixShape {
                shape_key: r.get(0)?,
                surprising: r.get::<_, i64>(1)? != 0,
                node,
            })
        },
    )?;
    rows.collect()
}

/// The sessions the site map saw a shape in (its node's `sessions`).
///
/// The facts `authz matrix` marks `seen-only-as` from (bn-32pm: the compare
/// names a cell as the matrix does). `None` when the site map has no node
/// for it; a damaged column reads as unknown.
///
/// # Errors
///
/// SQLite errors.
pub fn seen_in(conn: &Connection, shape_key: &str) -> rusqlite::Result<Option<Vec<String>>> {
    let mut stmt =
        conn.prepare_cached("SELECT sessions FROM sitemap_nodes WHERE shape_key = ?1 LIMIT 1")?;
    let text: Option<String> = stmt
        .query_row([shape_key], |r| r.get(0))
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
}

/// The session names that have a result, in byte order, at most `limit`.
///
/// # Errors
///
/// SQLite errors.
pub fn result_sessions(conn: &Connection, limit: usize) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn
        .prepare_cached("SELECT DISTINCT session FROM authz_results ORDER BY session LIMIT ?1")?;
    let rows = stmt.query_map([i64::try_from(limit).unwrap_or(i64::MAX)], |r| r.get(0))?;
    rows.collect()
}

/// Whether any result is stored.
///
/// # Errors
///
/// SQLite errors.
pub fn any_result(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS (SELECT 1 FROM authz_results)", [], |r| {
        r.get(0)
    })
}

/// The reference session of a shape's newest result: the job's
/// `--reference` (`settings.reference`), else the session the selected flow
/// was recorded with. `None` when neither is known.
///
/// # Errors
///
/// SQLite errors.
pub fn reference_of(conn: &Connection, shape_key: &str) -> rusqlite::Result<Option<String>> {
    conn.prepare_cached(
        "SELECT coalesce(CASE json_type(j.settings, '$.reference') \
                         WHEN 'text' THEN json_extract(j.settings, '$.reference') END, \
                         CAST(f.session AS TEXT)) \
         FROM authz_results AS r LEFT JOIN jobs AS j ON j.id = r.job \
         LEFT JOIN flows AS f ON f.id = r.flow \
         WHERE r.shape_key = ?1 ORDER BY r.at DESC, r.id DESC LIMIT 1",
    )?
    .query_row([shape_key], |r| r.get::<_, Option<String>>(0))
    .optional()
    .map(Option::flatten)
}

/// The rows of `job`, in the order they were written, at most `limit`
/// (0 is [`MAX_PAGE`]; at most [`MAX_PAGE`]).
///
/// # Errors
///
/// SQLite errors.
pub fn by_job(conn: &Connection, job: u64, limit: usize) -> rusqlite::Result<Vec<ResultRow>> {
    by_job_after(conn, job, 0, limit)
}

/// The next rows of `job` in write order, starting after the last row's id.
/// Use 0 for the first page. The limit is bounded as in [`by_job`].
///
/// # Errors
/// SQLite errors.
pub fn by_job_after(
    conn: &Connection,
    job: u64,
    after: i64,
    limit: usize,
) -> rusqlite::Result<Vec<ResultRow>> {
    let limit = if limit == 0 {
        MAX_PAGE
    } else {
        limit.min(MAX_PAGE)
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM authz_results AS r WHERE r.job = ?1 AND r.id > ?2 ORDER BY r.id LIMIT ?3"
    ))?;
    let rows = stmt.query_map(
        params![
            i64::try_from(job).unwrap_or(i64::MAX),
            after,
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
                reference: None,
                run: None,
                accounting: None,
                pass_path: None,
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
            identity_partial: false,
            candidate_flow: Some(2),
            reference_flows: vec![3, 4],
            at: datetime!(2030-01-01 00:00:00 UTC) + time::Duration::minutes(i64::from(minute)),
        }
    }

    fn node(conn: &Connection, key: &str, host: &str, template: &str, sessions: &str) {
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, sessions) \
             VALUES (?1, 'https', ?2, 443, 'GET', ?3, ?4)",
            params![key, host, template, sessions],
        )
        .expect("node");
    }

    fn keys(rows: &[MatrixShape]) -> Vec<(&str, bool)> {
        rows.iter()
            .map(|r| (r.shape_key.as_str(), r.surprising))
            .collect()
    }

    /// Three nodes and five shapes with results (two without a node).
    fn matrix_conn() -> Connection {
        let mut conn = conn();
        node(
            &conn,
            "s1-a",
            "app.example.test",
            "/api/orders/{id}",
            "[\"alice\"]",
        );
        node(&conn, "s1-b", "api.app.example.test", "/api/catalog", "[]");
        node(&conn, "s1-c", "other.test", "/admin", "[]");
        insert(
            &mut conn,
            &[
                result("s1-a", "bob", "same", 1),
                result("s1-a", "anon", "denied", 1),
                result("s1-b", "bob", "same", 2),
                // The latest of s1-c as bob is denied: not surprising.
                result("s1-c", "bob", "same", 0),
                result("s1-c", "bob", "denied", 3),
                // No node.
                result("s1-0", "bob", "denied", 3),
                result("s1-z", "anon", "same", 3),
            ],
        )
        .expect("insert");
        conn
    }

    #[test]
    fn job_pages_have_the_same_write_order_as_the_unpaged_read() {
        let conn = matrix_conn();
        let expected = by_job(&conn, 7, 0).expect("all rows");
        let mut read = Vec::new();
        let mut after = 0;
        loop {
            let page = by_job_after(&conn, 7, after, 2).expect("page");
            let Some(last) = page.last() else { break };
            after = last.id;
            read.extend(page);
        }
        assert_eq!(read, expected);
        assert_eq!(read.len(), 7);
    }

    /// bn-10kq: surprising first, then by node, host, template; paged by
    /// the cursor with the same order.
    #[test]
    fn matrix_shapes_are_surprising_first_and_paged_in_one_order() {
        let conn = matrix_conn();
        let all = matrix_shapes(&conn, &ShapeQuery::default()).expect("all");
        assert_eq!(
            keys(&all),
            vec![
                ("s1-b", true),
                ("s1-a", true),
                ("s1-z", true),
                ("s1-c", false),
                ("s1-0", false),
            ]
        );
        assert!(all[2].node.is_none());
        assert_eq!(
            all[1].node.as_ref().map(|n| n.sessions.clone()),
            Some(vec!["alice".to_owned()])
        );
        // Page by page, the same order.
        let mut paged = Vec::new();
        let mut after: Option<(bool, String)> = None;
        loop {
            let page = matrix_shapes(
                &conn,
                &ShapeQuery {
                    limit: 2,
                    after: after.as_ref().map(|(s, k)| ShapeCursor {
                        surprising: *s,
                        shape_key: k,
                    }),
                    ..ShapeQuery::default()
                },
            )
            .expect("page");
            let Some(last) = page.last() else { break };
            after = Some((last.surprising, last.shape_key.clone()));
            paged.extend(page);
        }
        assert_eq!(keys(&paged), keys(&all));
    }

    /// bn-10kq: the columns, host and path prefix, and `--surprising`.
    #[test]
    fn matrix_shapes_are_filtered_by_columns_host_path_and_flag() {
        let conn = matrix_conn();
        // Only bob's column: s1-z (anon same) is not listed.
        let bob = vec!["bob".to_owned()];
        let only = matrix_shapes(
            &conn,
            &ShapeQuery {
                sessions: Some(&bob),
                ..ShapeQuery::default()
            },
        )
        .expect("bob");
        assert!(only.iter().all(|r| r.shape_key != "s1-z"));
        // host: is a label boundary, no case; path: a segment boundary.
        let host = matrix_shapes(
            &conn,
            &ShapeQuery {
                host: Some("APP.example.test."),
                ..ShapeQuery::default()
            },
        )
        .expect("host");
        assert_eq!(keys(&host), vec![("s1-b", true), ("s1-a", true)]);
        let path = matrix_shapes(
            &conn,
            &ShapeQuery {
                path: Some("/api/orders/"),
                ..ShapeQuery::default()
            },
        )
        .expect("path");
        assert_eq!(keys(&path), vec![("s1-a", true)]);
        let none = matrix_shapes(
            &conn,
            &ShapeQuery {
                path: Some("/api/ord"),
                ..ShapeQuery::default()
            },
        )
        .expect("prefix");
        assert_eq!(none, Vec::<MatrixShape>::new());
        let surprising = matrix_shapes(
            &conn,
            &ShapeQuery {
                surprising_only: true,
                ..ShapeQuery::default()
            },
        )
        .expect("surprising");
        assert_eq!(surprising.len(), 3);
        assert_eq!(
            result_sessions(&conn, 10).expect("sessions"),
            vec!["anon".to_owned(), "bob".to_owned()]
        );
        assert!(any_result(&conn).expect("any"));
    }

    /// bn-28z2 (review cr-uxh733): a `different` with the reason
    /// `other-identity` is surprising: in the surprising part of the order,
    /// kept by `--surprising`, and paged with the same cursor. So is a
    /// `denied` whose identity check was partial (review cr-2htawl: the flag
    /// beside its own reason; a cut identity pass clears nothing).
    #[test]
    fn another_sessions_identity_is_surprising_whatever_the_class() {
        let mut conn = matrix_conn();
        let mut leak = result("s1-c", "carol", "different", 4);
        leak.reason = Some("other-identity".to_owned());
        let mut partial = result("s1-0", "carol", "denied", 4);
        partial.reason = Some("forbidden".to_owned());
        partial.identity_partial = true;
        insert(&mut conn, &[leak, partial]).expect("insert");
        let all = matrix_shapes(&conn, &ShapeQuery::default()).expect("all");
        assert_eq!(
            keys(&all),
            vec![
                ("s1-b", true),
                ("s1-a", true),
                ("s1-c", true),
                ("s1-0", true),
                ("s1-z", true),
            ]
        );
        let flagged = matrix_shapes(
            &conn,
            &ShapeQuery {
                surprising_only: true,
                ..ShapeQuery::default()
            },
        )
        .expect("surprising");
        assert_eq!(keys(&flagged), keys(&all));
        let after = matrix_shapes(
            &conn,
            &ShapeQuery {
                surprising_only: true,
                after: Some(ShapeCursor {
                    surprising: true,
                    shape_key: "s1-c",
                }),
                ..ShapeQuery::default()
            },
        )
        .expect("page");
        assert_eq!(keys(&after), vec![("s1-0", true), ("s1-z", true)]);
    }

    /// Review cr-uxh733 of bn-28z2: masking explains a cell, it never
    /// clears one. Every `own-data` row, from an older run (no reason) or
    /// with `declared-identity`, is surprising in the matrix flag (SQL) and
    /// reads `own-data` as written (Rust). No class is rebuilt from a
    /// similarity: `same` at 0.92 (written under a 0.90 threshold) stays
    /// `same`, `different` at 0.97 stays `different`.
    #[test]
    fn every_own_data_row_is_surprising_and_no_class_is_rebuilt_from_a_score() {
        let mut conn = matrix_conn();
        let row = |shape: &str, class: &str, similarity: f64, reason: Option<&str>| {
            let mut r = result(shape, "carol", class, 4);
            r.similarity = Some(similarity);
            r.reason = reason.map(str::to_owned);
            r
        };
        insert(
            &mut conn,
            &[
                row("s9-legacy", "own-data", 0.92, None),
                row(
                    "s9-declared",
                    "own-data",
                    0.99,
                    Some(teapot_core::authz::OWN_DATA_PROOF),
                ),
                row("s9-same", "same", 0.92, None),
                row("s9-different", "different", 0.97, None),
                // bn-2xgm: cleared by structured owner evidence.
                row(
                    "s9-owner",
                    "own-data",
                    0.97,
                    Some(teapot_core::authz::OWNER_EVIDENCE),
                ),
            ],
        )
        .expect("insert");
        let flagged = matrix_shapes(
            &conn,
            &ShapeQuery {
                surprising_only: true,
                ..ShapeQuery::default()
            },
        )
        .expect("surprising");
        let flagged = keys(&flagged);
        for key in ["s9-legacy", "s9-declared", "s9-same"] {
            assert!(flagged.contains(&(key, true)), "{key}: {flagged:?}");
        }
        for key in ["s9-different", "s9-owner"] {
            assert!(
                !flagged.iter().any(|(k, _)| *k == key),
                "{key}: {flagged:?}"
            );
        }
        let rows = by_job(&conn, 7, 0).expect("rows");
        let read = |key: &str| {
            rows.iter()
                .rev()
                .find(|r| r.shape_key == key && r.session == "carol")
                .map(|r| (r.class.clone(), r.reason.clone()))
                .expect("a row")
        };
        assert_eq!(read("s9-legacy"), ("own-data".to_owned(), None));
        assert_eq!(read("s9-declared").0, "own-data");
        assert_eq!(read("s9-same"), ("same".to_owned(), None));
        assert_eq!(read("s9-different"), ("different".to_owned(), None));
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
