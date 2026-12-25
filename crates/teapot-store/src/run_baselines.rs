//! Persistence of CI run baselines: `run_baselines` and
//! `run_baseline_items` (schema v14).
//!
//! Owner: bn-i3c1 (M6.5, notes/m6-5-layout.md). The baseline and its file
//! are `teapot_core::run_baseline`; the commands are `teapot baselines
//! save|list|show|export|import`. bn-3rkk's `baselines diff` reads them
//! back with [`load`].
//!
//! # One snapshot
//!
//! A save reads a finished job's evidence ([`evidence`]) and writes the
//! baseline ([`write`]) inside one transaction of the caller's, so the
//! baseline is one committed state of the store: no row another job writes
//! meanwhile is in it, and a failure leaves the baseline of that name as it
//! was. An import writes in one transaction too ([`store`]).
//!
//! # What belongs to the job
//!
//! - Its tests: the `endpoint_tests` rows of kind `scanned` that carry its
//!   ID. The rows of another job on the same endpoints are not read. A row
//!   that records a work item the scan decided not to run (`skipped`,
//!   bn-3ba1) is no evaluation and is not read here; [`outcomes`] reads it.
//! - The endpoints they name, from `sitemap_nodes` by shape key.
//! - Its findings: those it found first or last, or that hold evidence it
//!   wrote, as `findings list --job` selects them.
//!
//! Each list is read with a bound one past its limit, so a job too large for
//! a baseline is refused before it is built.

use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::Value;
use teapot_core::findings::{Confidence, FindingState, Severity};
use teapot_core::run_baseline::{
    self as core, EndpointFacts, Evidence, FileError, Finding, Limits, RunBaseline, Sealed, Test,
};

use crate::jobs::{self, JobRow};

/// Why a baseline could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum BaselinesError {
    /// A baseline of that name exists and the write did not replace it.
    #[error("a baseline named `{0}` exists")]
    Exists(String),
    /// The job's evidence is over a limit of the format.
    #[error(transparent)]
    File(#[from] FileError),
    /// A row the format cannot hold (an endpoint test with no check).
    #[error("{0}")]
    Row(String),
    /// The jobs table failed.
    #[error(transparent)]
    Jobs(#[from] jobs::JobsError),
    /// SQLite failed; nothing was written.
    #[error("baseline store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A stored JSON column is not what was written.
    #[error("baseline store: {0}")]
    Json(#[from] serde_json::Error),
}

/// Where a baseline came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// `baselines save`, from a job of this project.
    Saved,
    /// `baselines import`, from a file.
    Imported,
}

impl Origin {
    /// The `origin` column's text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Saved => "saved",
            Self::Imported => "imported",
        }
    }
}

/// What [`write`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// No baseline had the name.
    New,
    /// The baseline of that name was replaced.
    Replaced,
}

impl Written {
    /// The word the commands print.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "saved",
            Self::Replaced => "replaced",
        }
    }
}

/// One stored baseline without its items, as [`list`] and [`get`] read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineRow {
    /// Its name.
    pub name: String,
    /// Its file format version.
    pub format_version: u32,
    /// `saved` or `imported`.
    pub origin: String,
    /// The job it was saved from, while that job exists.
    pub job: Option<u64>,
    /// `sha256:` of its content.
    pub digest: String,
    /// The teapot that wrote it.
    pub teapot: String,
    /// When it was saved (RFC 3339).
    pub saved: String,
    /// What is local to the project that saved it.
    pub source: Value,
    /// The run.
    pub run: Value,
    /// Evaluated endpoints.
    pub endpoints: u64,
    /// Insertion points.
    pub points: u64,
    /// Evaluations.
    pub evaluations: u64,
    /// Unfinished check runs.
    pub unfinished: u64,
    /// Findings.
    pub findings: u64,
}

fn u64_of(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn i64_of(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn bound(limit: u64) -> i64 {
    i64_of(limit.saturating_add(1))
}

const fn too_many(what: &'static str, limit: u64) -> BaselinesError {
    BaselinesError::File(FileError::TooMany { what, limit })
}

/// `scheme://host:port`, an IPv6 address in brackets.
fn origin(scheme: &str, host: &str, port: i64) -> String {
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Job `job` and what it left, read in the caller's transaction, or `None`
/// when there is no such job (module docs, "What belongs to the job").
///
/// # Errors
///
/// [`BaselinesError::File`] when a list is over its limit;
/// [`BaselinesError::Row`] for a test row that names no check; SQLite
/// errors.
pub fn evidence(
    conn: &Connection,
    job: u64,
    limits: &Limits,
) -> Result<Option<(JobRow, Evidence)>, BaselinesError> {
    let Some(row) = jobs::get(conn, job)? else {
        return Ok(None);
    };
    let id = i64_of(job);
    let tests = tests_of(conn, job, id, limits)?;
    let endpoints = endpoints_of(conn, id, limits)?;
    let findings = findings_of(conn, id, limits)?;
    Ok(Some((
        row,
        Evidence {
            tests,
            endpoints,
            findings,
        },
    )))
}

/// What one row of a scan job says of one work item (bn-3ba1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The check ran and finished cleanly (with or without a finding).
    Clean,
    /// The check ran and did not finish cleanly: an error, a cut, a refused
    /// request, or (bn-3bhm) a read-back page left unread.
    Unfinished,
    /// The scan decided not to run it, for this reason (`check-method`,
    /// `silent`).
    Decided(String),
}

/// One work item's row: the endpoint, the point (`None`: the endpoint as a
/// whole), the check and what the row says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkOutcome {
    /// The shape key.
    pub shape_key: String,
    /// The point ID.
    pub point_id: Option<String>,
    /// The check ID.
    pub check: String,
    /// What it says.
    pub outcome: Outcome,
}

/// Every `scanned` row of scan `job`, decided skips included (bn-3ba1's
/// CI gate), read with the same bound as [`evidence`]'s tests: more than
/// [`Limits::max_evaluations`] rows is refused.
///
/// # Errors
///
/// Over the limit, a row that names no check, SQLite errors.
pub fn outcomes(
    conn: &Connection,
    job: u64,
    limits: &Limits,
) -> Result<Vec<WorkOutcome>, BaselinesError> {
    let mut stmt = conn.prepare(
        "SELECT shape_key, point_id, json_extract(detail, '$.check'), \
         json_extract(detail, '$.skipped'), \
         json_extract(detail, '$.error') IS NULL \
           AND coalesce(json_extract(detail, '$.cut'), 0) = 0 \
           AND coalesce(json_extract(detail, '$.refused'), 0) = 0 \
           AND coalesce(json_extract(detail, '$.unread'), 0) = 0 \
           AND coalesce(json_extract(detail, '$.partial'), 0) = 0 \
         FROM endpoint_tests WHERE job = ?1 AND kind = 'scanned' ORDER BY id LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![i64_of(job), bound(limits.max_evaluations)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, bool>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len() as u64 > limits.max_evaluations {
        return Err(too_many("evaluations", limits.max_evaluations));
    }
    rows.into_iter()
        .map(|(shape_key, point_id, check, skipped, clean)| {
            let check = check.filter(|c| !c.is_empty()).ok_or_else(|| {
                BaselinesError::Row(format!(
                    "an endpoint test of job {job} names no check, so it cannot be compared"
                ))
            })?;
            let outcome = match skipped {
                Some(reason) => Outcome::Decided(reason),
                None if clean => Outcome::Clean,
                None => Outcome::Unfinished,
            };
            Ok(WorkOutcome {
                shape_key,
                point_id,
                check,
                outcome,
            })
        })
        .collect()
}

/// The job's check runs ([`evidence`]).
fn tests_of(
    conn: &Connection,
    job: u64,
    id: i64,
    limits: &Limits,
) -> Result<Vec<Test>, BaselinesError> {
    let mut stmt = conn.prepare(
        "SELECT shape_key, point_id, json_extract(detail, '$.check'), \
         json_extract(detail, '$.error') IS NULL \
           AND coalesce(json_extract(detail, '$.cut'), 0) = 0 \
           AND coalesce(json_extract(detail, '$.refused'), 0) = 0 \
           AND coalesce(json_extract(detail, '$.unread'), 0) = 0 \
           AND coalesce(json_extract(detail, '$.partial'), 0) = 0 \
         FROM endpoint_tests WHERE job = ?1 AND kind = 'scanned' \
           AND json_extract(detail, '$.skipped') IS NULL ORDER BY id LIMIT ?2",
    )?;
    let tests = stmt
        .query_map(params![id, bound(limits.max_evaluations)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if tests.len() as u64 > limits.max_evaluations {
        return Err(too_many("evaluations", limits.max_evaluations));
    }
    let tests = tests
        .into_iter()
        .map(|(shape_key, point_id, check, clean)| {
            let check = check.filter(|c| !c.is_empty()).ok_or_else(|| {
                BaselinesError::Row(format!(
                    "an endpoint test of job {job} names no check, so it cannot be compared"
                ))
            })?;
            Ok(Test {
                shape_key,
                point_id,
                check,
                clean,
            })
        })
        .collect::<Result<Vec<_>, BaselinesError>>()?;
    Ok(tests)
}

/// The endpoints the job's tests name ([`evidence`]).
fn endpoints_of(
    conn: &Connection,
    id: i64,
    limits: &Limits,
) -> Result<Vec<EndpointFacts>, BaselinesError> {
    let mut stmt = conn.prepare(
        "SELECT shape_key, method, scheme, host, port, template FROM sitemap_nodes \
         WHERE shape_key IN (SELECT shape_key FROM endpoint_tests \
           WHERE job = ?1 AND kind = 'scanned' AND json_extract(detail, '$.skipped') IS NULL) \
         ORDER BY shape_key LIMIT ?2",
    )?;
    let endpoints = stmt
        .query_map(params![id, bound(limits.max_endpoints)], |r| {
            Ok(EndpointFacts {
                shape_key: r.get(0)?,
                method: r.get(1)?,
                origin: origin(&r.get::<_, String>(2)?, &r.get::<_, String>(3)?, r.get(4)?),
                template: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if endpoints.len() as u64 > limits.max_endpoints {
        return Err(too_many("endpoints", limits.max_endpoints));
    }
    Ok(endpoints)
}

/// The findings bound to the job ([`evidence`]).
fn findings_of(
    conn: &Connection,
    id: i64,
    limits: &Limits,
) -> Result<Vec<Finding>, BaselinesError> {
    let mut stmt = conn.prepare(
        "SELECT fingerprint, check_id, shape_key, point_id, severity, confidence, state, title \
         FROM findings WHERE first_job = ?1 OR last_job = ?1 \
           OR id IN (SELECT finding FROM finding_evidence WHERE job = ?1) \
         ORDER BY fingerprint LIMIT ?2",
    )?;
    let findings = stmt
        .query_map(params![id, bound(limits.max_findings)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if findings.len() as u64 > limits.max_findings {
        return Err(too_many("findings", limits.max_findings));
    }
    let bad = |what: &str, fingerprint: &str| {
        BaselinesError::Row(format!("finding {fingerprint} has an unknown {what}"))
    };
    let findings = findings
        .into_iter()
        .map(
            |(fingerprint, check, endpoint, point, severity, confidence, state, title)| {
                Ok(Finding {
                    severity: severity
                        .parse::<Severity>()
                        .map_err(|_| bad("severity", &fingerprint))?,
                    confidence: confidence
                        .parse::<Confidence>()
                        .map_err(|_| bad("confidence", &fingerprint))?,
                    state: state
                        .parse::<FindingState>()
                        .map_err(|_| bad("state", &fingerprint))?,
                    fingerprint,
                    check,
                    endpoint,
                    point,
                    title,
                })
            },
        )
        .collect::<Result<Vec<_>, BaselinesError>>()?;
    Ok(findings)
}

/// The ID of the baseline named `name`, if any.
fn id_of(conn: &Connection, name: &str) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT id FROM run_baselines WHERE name = ?1",
        [name],
        |r| r.get(0),
    )
    .optional()
}

/// Writes `sealed` in the caller's transaction.
///
/// A new row, or with `replace` in place of the baseline of the same name
/// (its items go with it). `job` is the job of a saved baseline. Only a
/// sealed baseline is stored ([`RunBaseline::seal`](teapot_core::run_baseline::RunBaseline::seal),
/// review th-3sqdct).
///
/// # Errors
///
/// [`BaselinesError::Exists`] when the name is taken and `replace` is
/// false; SQLite errors. The caller's transaction is then to be dropped.
pub fn write(
    conn: &Connection,
    sealed: &Sealed,
    origin: Origin,
    job: Option<u64>,
    replace: bool,
    at_ns: i64,
) -> Result<Written, BaselinesError> {
    let baseline = sealed.baseline();
    let written = match id_of(conn, &baseline.name)? {
        Some(_) if !replace => return Err(BaselinesError::Exists(baseline.name.clone())),
        Some(id) => {
            conn.execute("DELETE FROM run_baselines WHERE id = ?1", [id])?;
            Written::Replaced
        }
        None => Written::New,
    };
    let (evaluations, unfinished) = baseline.evaluations();
    conn.execute(
        "INSERT INTO run_baselines (name, format_version, origin, job, digest, teapot, saved, \
         source, run, identities, endpoints, points, evaluations, unfinished, findings, \
         created_at) \
         VALUES (?1, ?2, ?3, (SELECT id FROM jobs WHERE id = ?4), ?5, ?6, ?7, ?8, ?9, ?10, ?11, \
         ?12, ?13, ?14, ?15, ?16)",
        params![
            baseline.name,
            core::VERSION,
            origin.as_str(),
            job.map(i64_of),
            baseline.digest,
            baseline.teapot,
            baseline.saved,
            serde_json::to_string(&baseline.source)?,
            serde_json::to_string(&baseline.run)?,
            serde_json::to_string(&baseline.identities)?,
            i64_of(baseline.endpoints.len() as u64),
            i64_of(baseline.points()),
            i64_of(evaluations),
            i64_of(unfinished),
            i64_of(baseline.findings.len() as u64),
            at_ns,
        ],
    )?;
    let id = conn.last_insert_rowid();
    let mut item = conn.prepare(
        "INSERT INTO run_baseline_items (baseline, kind, shape_key, point_id, fingerprint, data) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for endpoint in &baseline.endpoints {
        let mut alone = endpoint.clone();
        let points = std::mem::take(&mut alone.points);
        item.execute(params![
            id,
            "endpoint",
            endpoint.key,
            "",
            "",
            serde_json::to_string(&alone)?
        ])?;
        for point in &points {
            item.execute(params![
                id,
                "point",
                endpoint.key,
                point.id,
                "",
                serde_json::to_string(point)?
            ])?;
        }
    }
    for finding in &baseline.findings {
        item.execute(params![
            id,
            "finding",
            finding.endpoint,
            finding.point.as_deref().unwrap_or(""),
            finding.fingerprint,
            serde_json::to_string(finding)?
        ])?;
    }
    Ok(written)
}

/// Stores `sealed` in a transaction of its own ([`write`]).
///
/// # Errors
///
/// As [`write`]; nothing is written on an error.
pub fn store(
    conn: &mut Connection,
    sealed: &Sealed,
    origin: Origin,
    replace: bool,
    at_ns: i64,
) -> Result<Written, BaselinesError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let written = write(&tx, sealed, origin, None, replace, at_ns)?;
    tx.commit()?;
    Ok(written)
}

const COLUMNS: &str = "name, format_version, origin, job, digest, teapot, saved, source, run, \
     endpoints, points, evaluations, unfinished, findings";

fn row_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<(BaselineRow, String, String)> {
    let source: String = r.get(7)?;
    let run: String = r.get(8)?;
    Ok((
        BaselineRow {
            name: r.get(0)?,
            format_version: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            origin: r.get(2)?,
            job: r.get::<_, Option<i64>>(3)?.map(u64_of),
            digest: r.get(4)?,
            teapot: r.get(5)?,
            saved: r.get(6)?,
            source: Value::Null,
            run: Value::Null,
            endpoints: u64_of(r.get(9)?),
            points: u64_of(r.get(10)?),
            evaluations: u64_of(r.get(11)?),
            unfinished: u64_of(r.get(12)?),
            findings: u64_of(r.get(13)?),
        },
        source,
        run,
    ))
}

fn parsed(
    (mut row, source, run): (BaselineRow, String, String),
) -> Result<BaselineRow, BaselinesError> {
    row.source = serde_json::from_str(&source)?;
    row.run = serde_json::from_str(&run)?;
    Ok(row)
}

/// Every baseline, by name.
///
/// # Errors
///
/// SQLite errors; a stored JSON column that does not parse.
pub fn list(conn: &Connection) -> Result<Vec<BaselineRow>, BaselinesError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM run_baselines ORDER BY name"
    ))?;
    let rows = stmt
        .query_map([], row_of)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(parsed).collect()
}

/// The baseline named `name` without its items, if any.
///
/// # Errors
///
/// As [`list`].
pub fn get(conn: &Connection, name: &str) -> Result<Option<BaselineRow>, BaselinesError> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM run_baselines WHERE name = ?1"),
        [name],
        row_of,
    )
    .optional()?
    .map(parsed)
    .transpose()
}

/// The whole baseline named `name`, if any: its rows put back into the file
/// form and read through [`core::read`], the one reader every way in
/// shares, so what comes out is checked as a file is.
///
/// # Errors
///
/// [`BaselinesError::File`] when the rows do not make a valid baseline (a
/// database changed by hand); SQLite errors.
pub fn load(conn: &Connection, name: &str) -> Result<Option<RunBaseline>, BaselinesError> {
    let Some(head) = conn
        .query_row(
            "SELECT id, name, format_version, saved, teapot, digest, source, identities, run \
             FROM run_baselines WHERE name = ?1",
            [name],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let (id, name, version, saved, teapot, digest, source, identities, run) = head;
    let mut endpoints: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT kind, data FROM run_baseline_items WHERE baseline = ?1 \
         ORDER BY kind = 'finding', \
           CASE kind WHEN 'finding' THEN fingerprint ELSE shape_key END, \
           kind = 'point', point_id",
    )?;
    let mut rows = stmt.query([id])?;
    while let Some(r) = rows.next()? {
        let kind: String = r.get(0)?;
        let data: Value = serde_json::from_str(&r.get::<_, String>(1)?)?;
        match kind.as_str() {
            "endpoint" => endpoints.push(data),
            "point" => {
                let Some(Value::Object(endpoint)) = endpoints.last_mut() else {
                    return Err(BaselinesError::Row(format!(
                        "baseline `{name}` has a point with no endpoint"
                    )));
                };
                let points = endpoint
                    .entry("points")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Value::Array(points) = points {
                    points.push(data);
                }
            }
            _ => findings.push(data),
        }
    }
    // A struct, so `format` and `version` are the first keys, as the reader
    // asks.
    let file = Stored {
        format: core::FORMAT,
        version,
        name,
        saved,
        teapot,
        digest,
        source: serde_json::from_str(&source)?,
        identities: serde_json::from_str(&identities)?,
        run: serde_json::from_str(&run)?,
        endpoints,
        findings,
    };
    let bytes = serde_json::to_vec(&file)?;
    Ok(Some(core::read(&bytes, &Limits::DEFAULT)?))
}

/// A stored baseline in the file form, for [`load`].
#[derive(serde::Serialize)]
struct Stored {
    format: &'static str,
    version: i64,
    name: String,
    saved: String,
    teapot: String,
    digest: String,
    source: Value,
    identities: Value,
    run: Value,
    endpoints: Vec<Value>,
    findings: Vec<Value>,
}

#[cfg(test)]
mod tests;
