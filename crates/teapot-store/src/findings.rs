//! Findings and endpoint tests in `project.db` (plan 6.6, 9.15; tables
//! `findings`, `finding_evidence`, `endpoint_tests` of `sql/v8_m5.sql`).
//!
//! # Writes
//!
//! Every write runs on the store writer's connection: the engine calls it
//! through `CaptureHandle::run_on_writer` (as `crate::authz` does), so the
//! one writer stays the only writer. A function that takes `&mut
//! Connection` runs one transaction of its own.
//!
//! [`record`] inserts or merges a finding by its fingerprint
//! (`teapot_core::findings::fingerprint`), adds its evidence and any
//! [`EndpointTest`] rows, in **one transaction**: a crash leaves the finding
//! with its evidence or neither. A re-found finding adds its evidence,
//! moves `last_seen_at`, `seen_count` and `last_job`; its text, severity
//! and confidence stay as first reported. A dismissed finding stays
//! dismissed; a `fixed` one found again is `open` again. A report whose every
//! evidence flow the finding names already is the same sighting judged again
//! (bn-3k31k): it moves neither `seen_count` nor a `fixed` state.
//!
//! - Evidence: a flow not in the store (capture off, deleted since) is
//!   written as NULL rather than refused, so no finding is lost to a flow
//!   that went away. The same flow in the same role is kept once. A finding
//!   keeps at most [`MAX_EVIDENCE_PER_FINDING`] rows; later evidence is
//!   counted ([`Recorded::evidence_dropped`]) and not stored.
//! - Jobs: a job id with no row yet is refused ([`FindingError::JobNotRecorded`],
//!   nothing written): the job's row is written by its own thread, and the
//!   caller tries again shortly.
//! - Bounds: every text and JSON value has a limit (the `MAX_*` constants);
//!   a value over it is refused, never cut, so the caller (the recorder)
//!   cuts first. JSON values must be objects.
//!
//! [`dismiss`], [`reopen`], [`set_repro`], [`set_verify`] and [`set_note`]
//! change one row in one statement. [`record_tests`] writes endpoint tests
//! alone (a scan that found nothing still tested the endpoint).
//!
//! # No credential values
//!
//! The store writes what it is given: the title, description, detail,
//! evidence notes and test detail are redacted by the code that builds them
//! (`teapot_engine::findings`, bn-89xq; layout rule 8). Nothing here copies
//! request or response bytes into a row: a finding points at flows by id.
//!
//! # Reads
//!
//! [`get`], [`get_by_fingerprint`], [`list`] (filters: severity, check,
//! state, host, job, group; paged by id, bounded by [`MAX_PAGE`]),
//! [`count`], [`evidence`], [`tests_of`], [`last_tested`].
//!
//! # `has:finding`
//!
//! A flow has a finding when an `evidence`-role row names it
//! ([`has_finding`]; baseline, control and reference flows do not count).
//! `crate::filter_sql` compiles the term to the set [`HAS_FINDING_SET`],
//! and the evaluator's context in `crate::query` answers per flow from the
//! same rows; both read the `finding_evidence_flow` index `(flow, role)`.
//!
//! Owner: bn-2xvu (M5, notes/m5-layout.md).

use rusqlite::types::{Type, Value};
use rusqlite::{Connection, OptionalExtension as _, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FINGERPRINT_VERSION, Finding, FindingSource,
    FindingState, Fingerprint, PointRef, Severity, TestKind,
};
use teapot_core::flow::FlowId;
use time::OffsetDateTime;

#[cfg(test)]
mod tests;

/// Rows one read returns at most, whatever the caller asks.
pub const MAX_PAGE: usize = 1_000;

/// Evidence entries one [`record`] takes at most.
pub const MAX_EVIDENCE_PER_REPORT: usize = 64;

/// Evidence rows a finding keeps at most; more are counted, not stored.
pub const MAX_EVIDENCE_PER_FINDING: u64 = 256;

/// Endpoint tests one write takes at most.
pub const MAX_TESTS_PER_WRITE: usize = 1_000;

/// Bytes of an id-like text at most: check id, group key, session, a state
/// name, a method.
pub const MAX_NAME: usize = 128;

/// Bytes of a title, a dismiss reason or a note at most.
pub const MAX_TITLE: usize = 4 * 1024;

/// Bytes of a description or remediation at most.
pub const MAX_TEXT: usize = 32 * 1024;

/// Bytes of an endpoint or point text at most: shape key, host, template,
/// point id.
pub const MAX_ENDPOINT_TEXT: usize = 4 * 1024;

/// Bytes of a JSON value (detail, note, point) at most, as written.
pub const MAX_JSON: usize = 64 * 1024;

/// The flows that answer `has:finding`: the set `crate::filter_sql` uses.
/// Read through the covering index `finding_evidence_flow (flow, role)`.
pub const HAS_FINDING_SET: &str = "SELECT flow FROM finding_evidence INDEXED BY finding_evidence_flow \
     WHERE flow IS NOT NULL AND role = 'evidence'";

/// What a write refused.
#[derive(Debug, thiserror::Error)]
pub enum FindingError {
    /// The job's row is not written yet (its thread writes it): try again.
    #[error("job {0} has no row yet")]
    JobNotRecorded(u64),
    /// A value does not fit its column or its bound. The message names the
    /// field and the bound, never the value.
    #[error("{0}")]
    Invalid(String),
    /// SQLite refused.
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    /// A JSON value could not be written.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// One finding to record.
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    /// The finding, redacted.
    pub finding: &'a Finding,
    /// The job it was found in (`None`: a passive check outside a job).
    pub job: Option<u64>,
    /// When, from the engine clock.
    pub at: OffsetDateTime,
}

/// What [`record`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Recorded {
    /// The finding's row id.
    pub id: i64,
    /// Its fingerprint.
    pub fingerprint: Fingerprint,
    /// True when this report made the row; false when it merged.
    pub new: bool,
    /// The state after the write (a dismissed finding stays dismissed).
    pub state: FindingState,
    /// Times reported, this one included.
    pub seen_count: u64,
    /// Evidence rows written.
    pub evidence_added: usize,
    /// Evidence entries not written: already there (same flow and role), or
    /// over [`MAX_EVIDENCE_PER_FINDING`].
    pub evidence_dropped: usize,
    /// Endpoint test rows written.
    pub tests_added: usize,
}

/// One stored finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingRow {
    /// The row id (the `7` of `findings show 7`).
    pub id: i64,
    /// The fingerprint.
    pub fingerprint: Fingerprint,
    /// Its encoding version.
    pub fingerprint_version: u32,
    /// The check's id.
    pub check_id: String,
    /// The group's key, if grouped.
    pub group_key: Option<String>,
    /// How bad.
    pub severity: Severity,
    /// How sure.
    pub confidence: Confidence,
    /// Open, dismissed, fixed.
    pub state: FindingState,
    /// Why it was dismissed.
    pub dismissed_reason: Option<String>,
    /// When it was dismissed.
    pub dismissed_at: Option<OffsetDateTime>,
    /// One line.
    pub title: String,
    /// What is wrong.
    pub description: String,
    /// How to fix it.
    pub remediation: String,
    /// The check's detail (a JSON object).
    pub detail: serde_json::Value,
    /// What reported it.
    pub source: FindingSource,
    /// The endpoint.
    pub endpoint: Endpoint,
    /// The point; `None` for the endpoint as a whole.
    pub point: Option<PointRef>,
    /// The session it was found as.
    pub session: Option<String>,
    /// The job that first found it; `None` outside a job or once deleted.
    pub first_job: Option<u64>,
    /// The job that last found it.
    pub last_job: Option<u64>,
    /// When first found.
    pub first_seen_at: OffsetDateTime,
    /// When last found.
    pub last_seen_at: OffsetDateTime,
    /// Times reported.
    pub seen_count: u64,
    /// The reproduction flow (bn-zjj3).
    pub repro_flow: Option<FlowId>,
    /// `none`, `minimised`, `not-minimised`, ...
    pub repro_state: String,
    /// Why (a JSON object).
    pub repro_note: Option<serde_json::Value>,
    /// The last `findings repro --verify` result (bn-29js).
    pub verify_state: Option<String>,
    /// When it was verified.
    pub verified_at: Option<OffsetDateTime>,
    /// A person's note (a promoted lead's note).
    pub note: Option<String>,
    /// bn-9ys7f: why the finding is doubtful, if it is ([`Doubt`]). Doubt
    /// is information: the state, severity and gates are as without it.
    pub doubt: Option<Doubt>,
}

/// bn-9ys7f: the reason word of a blind finding whose path-fetch control
/// label was called after the finding was decided.
pub const DOUBT_CONTROL_LATE: &str = "control-late";

/// bn-3gsw1: the reason word of a session that switched principal.
///
/// The identity probe read one principal right before a send that carried
/// the finding's label and another right after it (scourge ADR SSRF-06).
pub const DOUBT_SESSION_DRIFT: &str = "session-drift";

/// bn-3gsw1: the reason word of a failed identity probe.
///
/// A probe before or after a send that carried the finding's label got no
/// usable answer (no whole answer, a refusal, a challenge, a logged-out
/// answer, a status that is not 2xx).
pub const DOUBT_PROBE_FAILED: &str = "identity-probe-failed";

/// bn-3gsw1: the reason word of a blind finding whose send's identity
/// probe got an answer that did not hold the principal its rule reads.
pub const DOUBT_IDENTITY_UNREAD: &str = "identity-unread";

/// Every reason a doubt may give (the column's CHECK, store v21).
pub const DOUBT_REASONS: [&str; 4] = [
    DOUBT_CONTROL_LATE,
    DOUBT_SESSION_DRIFT,
    DOUBT_PROBE_FAILED,
    DOUBT_IDENTITY_UNREAD,
];

/// bn-9ys7f: why a finding is doubtful (`findings.doubt`, a JSON object).
///
/// [`DOUBT_CONTROL_LATE`]: the blind check's control label, sent with
/// every payload where no application reads it, was called after the
/// finding was decided, so something on the path may fetch the URLs it
/// sees, and the finding's callback may have been that path's. `at`,
/// `interaction`, `label`, `source` and `source_verified` describe the
/// control's call.
///
/// bn-3gsw1: [`DOUBT_SESSION_DRIFT`], [`DOUBT_PROBE_FAILED`] and
/// [`DOUBT_IDENTITY_UNREAD`]: the identity bracket of a send that carried
/// the label ([`IdentityDoubt`], in `identity`); `at` is the time of the
/// probe the reason is about, and the control's fields are empty (absent
/// in JSON; `source_verified` null).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Doubt {
    /// One of [`DOUBT_REASONS`].
    pub reason: String,
    /// When the control's interaction arrived (RFC 3339, the out-of-band
    /// server's clock), or when the identity probe was answered (the
    /// engine's clock).
    pub at: String,
    /// The control's interaction (`teapot oob show ID`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interaction: String,
    /// The control label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// The interaction's source address and port.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Whether that source is verified (TCP); false for DNS over UDP, null
    /// when the server did not say (and for an identity doubt).
    #[serde(default)]
    pub source_verified: Option<bool>,
    /// bn-3gsw1: the identity probe, for its three reasons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityDoubt>,
}

/// bn-3gsw1: what the identity bracket of one send found, in a finding's
/// doubt. It names the probes by their flows; it never holds a principal's
/// name or digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityDoubt {
    /// The session the scan sent as.
    pub session: String,
    /// `before` or `after` the send: the probe that failed or read no name;
    /// absent for a drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    /// What went wrong with that probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// The send the bracket is about: the flow that carried the label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send: Option<u64>,
    /// The flow of the probe the reason is about (for a drift, the probe
    /// after the send).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
}

/// One stored evidence row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceRow {
    /// The row id.
    pub id: i64,
    /// The finding.
    pub finding: i64,
    /// The flow; `None` when never saved or deleted since.
    pub flow: Option<FlowId>,
    /// The job it came from.
    pub job: Option<u64>,
    /// What it shows.
    pub role: EvidenceRole,
    /// The note (a JSON object).
    pub note: serde_json::Value,
    /// When.
    pub at: OffsetDateTime,
    /// The flow was sent in raw payload mode (it carries the `raw-payload`
    /// tag, bn-1iab): its request may be deliberately ambiguous.
    pub raw_payload: bool,
}

/// One thing done to an endpoint, to record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointTest {
    /// The endpoint shape key.
    pub shape_key: String,
    /// The point, when one point was tested.
    pub point_id: Option<String>,
    /// What was done.
    pub kind: TestKind,
    /// The job that did it.
    pub job: Option<u64>,
    /// A flow it sent (written as NULL when not in the store).
    pub flow: Option<FlowId>,
    /// More (a JSON object, no credential values).
    pub detail: serde_json::Value,
    /// When.
    pub at: OffsetDateTime,
}

/// One stored endpoint test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointTestRow {
    /// The row id.
    pub id: i64,
    /// The test; `job` and `flow` are `None` once deleted.
    #[serde(flatten)]
    pub test: EndpointTest,
}

/// What [`list`] and [`count`] select. Empty slices and `None` select
/// everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct FindingQuery<'a> {
    /// Only these severities.
    pub severities: &'a [Severity],
    /// Only this severity or worse.
    pub min_severity: Option<Severity>,
    /// Only these check ids.
    pub checks: &'a [String],
    /// Only these states.
    pub states: &'a [FindingState],
    /// Only this host (any case).
    pub host: Option<&'a str>,
    /// Only findings this job found (first, last, or in its evidence).
    pub job: Option<u64>,
    /// Only this group.
    pub group: Option<&'a str>,
    /// Rows with an id above this (the last id of the page before).
    pub after: Option<i64>,
    /// Rows at most (at most [`MAX_PAGE`]; 0 means [`MAX_PAGE`]).
    pub limit: usize,
}

/// A reproduction to store ([`set_repro`]).
#[derive(Debug, Clone, Copy)]
pub struct Repro<'a> {
    /// The reproduction flow (written as NULL when not in the store).
    pub flow: Option<FlowId>,
    /// `minimised`, `not-minimised`, ...
    pub state: &'a str,
    /// Why (a JSON object, no credential values).
    pub note: Option<&'a serde_json::Value>,
}

// ---------------------------------------------------------------------------
// Conversions and checks.

pub(crate) fn nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

pub(crate) fn int(name: &str, n: u64) -> Result<i64, FindingError> {
    i64::try_from(n).map_err(|_| FindingError::Invalid(format!("{name} {n} is too large")))
}

pub(crate) fn flow_rowid(flow: FlowId) -> Result<i64, FindingError> {
    flow.to_rowid()
        .ok_or_else(|| FindingError::Invalid(format!("flow {} is too large", flow.0)))
}

/// `text` is at most `max` bytes.
pub(crate) fn bounded(name: &str, text: &str, max: usize) -> Result<(), FindingError> {
    if text.len() > max {
        return Err(FindingError::Invalid(format!(
            "{name} is {} bytes, at most {max}",
            text.len()
        )));
    }
    Ok(())
}

/// `text` is not empty and at most `max` bytes.
pub(crate) fn named(name: &str, text: &str, max: usize) -> Result<(), FindingError> {
    if text.is_empty() {
        return Err(FindingError::Invalid(format!("{name} is empty")));
    }
    bounded(name, text, max)
}

/// `value` as JSON text: an object of at most [`MAX_JSON`] bytes.
pub(crate) fn object(name: &str, value: &serde_json::Value) -> Result<String, FindingError> {
    if !value.is_object() {
        return Err(FindingError::Invalid(format!(
            "{name} is not a JSON object"
        )));
    }
    json(name, value)
}

/// `value` as JSON text of at most [`MAX_JSON`] bytes.
pub(crate) fn json(name: &str, value: &serde_json::Value) -> Result<String, FindingError> {
    let text = serde_json::to_string(value)?;
    bounded(name, &text, MAX_JSON)?;
    Ok(text)
}

pub(crate) fn time_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<OffsetDateTime> {
    let n: i64 = row.get(idx)?;
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(n))
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Integer, Box::new(e)))
}

pub(crate) fn opt_time_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<OffsetDateTime>> {
    match row.get::<_, Option<i64>>(idx)? {
        None => Ok(None),
        Some(_) => time_at(row, idx).map(Some),
    }
}

/// A stored name read back as its enum.
pub(crate) fn name_at<T>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let text: String = row.get(idx)?;
    text.parse()
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, Box::new(e)))
}

pub(crate) fn json_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<serde_json::Value> {
    let text: String = row.get(idx)?;
    serde_json::from_str(&text)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, Box::new(e)))
}

pub(crate) fn opt_json_at(
    row: &Row<'_>,
    idx: usize,
) -> rusqlite::Result<Option<serde_json::Value>> {
    match row.get::<_, Option<String>>(idx)? {
        None => Ok(None),
        Some(_) => json_at(row, idx).map(Some),
    }
}

pub(crate) fn uint_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<u64>> {
    Ok(row
        .get::<_, Option<i64>>(idx)?
        .and_then(|n| u64::try_from(n).ok()))
}

pub(crate) fn flow_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<FlowId>> {
    Ok(row.get::<_, Option<i64>>(idx)?.and_then(FlowId::from_rowid))
}

/// The point's id and JSON text, checked.
pub(crate) fn point_parts(
    point: Option<&PointRef>,
) -> Result<(Option<&str>, Option<String>), FindingError> {
    match point {
        None => Ok((None, None)),
        Some(p) => {
            named("point id", &p.id, MAX_ENDPOINT_TEXT)?;
            Ok((Some(p.id.as_str()), Some(json("point", &p.point)?)))
        }
    }
}

/// The point read back from its two columns.
pub(crate) fn point_at(
    row: &Row<'_>,
    id: usize,
    json: usize,
) -> rusqlite::Result<Option<PointRef>> {
    let Some(point_id) = row.get::<_, Option<String>>(id)? else {
        return Ok(None);
    };
    Ok(Some(PointRef {
        id: point_id,
        point: json_at(row, json)?,
    }))
}

/// Refuses a job with no row yet.
pub(crate) fn job_known(conn: &Connection, job: Option<u64>) -> Result<Option<i64>, FindingError> {
    let Some(job) = job else {
        return Ok(None);
    };
    let id = int("job", job)?;
    let known: Option<i64> = conn
        .query_row("SELECT id FROM jobs WHERE id = ?1", [id], |r| r.get(0))
        .optional()?;
    if known.is_none() {
        return Err(FindingError::JobNotRecorded(job));
    }
    Ok(Some(id))
}

fn check_finding(finding: &Finding) -> Result<(), FindingError> {
    named("check id", &finding.check_id, MAX_NAME)?;
    named("title", &finding.title, MAX_TITLE)?;
    bounded("description", &finding.description, MAX_TEXT)?;
    bounded("remediation", &finding.remediation, MAX_TEXT)?;
    let e = &finding.endpoint;
    named("shape key", &e.shape_key, MAX_ENDPOINT_TEXT)?;
    named("scheme", &e.scheme, MAX_NAME)?;
    bounded("host", &e.host, MAX_ENDPOINT_TEXT)?;
    bounded("method", &e.method, MAX_NAME)?;
    bounded("template", &e.template, MAX_ENDPOINT_TEXT)?;
    if let Some(g) = &finding.group_key {
        named("group key", g, MAX_ENDPOINT_TEXT)?;
    }
    if let Some(s) = &finding.session {
        named("session", s, MAX_NAME)?;
    }
    if finding.evidence.len() > MAX_EVIDENCE_PER_REPORT {
        return Err(FindingError::Invalid(format!(
            "{} evidence entries in one report, at most {MAX_EVIDENCE_PER_REPORT}",
            finding.evidence.len()
        )));
    }
    Ok(())
}

fn check_tests(tests: &[EndpointTest]) -> Result<(), FindingError> {
    if tests.len() > MAX_TESTS_PER_WRITE {
        return Err(FindingError::Invalid(format!(
            "{} endpoint tests in one write, at most {MAX_TESTS_PER_WRITE}",
            tests.len()
        )));
    }
    for t in tests {
        named("shape key", &t.shape_key, MAX_ENDPOINT_TEXT)?;
        if let Some(p) = &t.point_id {
            named("point id", p, MAX_ENDPOINT_TEXT)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Writes.

/// Records `report` and `tests` in one transaction (module docs, "Writes").
///
/// # Errors
///
/// [`FindingError::JobNotRecorded`] when a job has no row yet,
/// [`FindingError::Invalid`] for a value over its bound; SQLite errors.
/// Nothing is written on an error.
pub fn record(
    conn: &mut Connection,
    report: &Report<'_>,
    tests: &[EndpointTest],
) -> Result<Recorded, FindingError> {
    record_with(conn, report, tests, || {})
}

/// bn-25qzi: [`record`], then `then` in the same transaction, given the
/// finding's row. `then` returns `None` to undo the whole write (nothing is
/// written and this returns `None`), or what to return beside the row.
///
/// A blind finding is written this way with its interaction's verdict, so
/// the finding and the verdict that links it to its label (and from which
/// its doubt is derived) are one write: a crash or another settle cannot
/// come between them.
///
/// # Errors
///
/// As [`record`], and `then`'s. Nothing is written on an error.
pub fn record_then<T>(
    conn: &mut Connection,
    report: &Report<'_>,
    tests: &[EndpointTest],
    then: impl FnOnce(&Connection, &Recorded) -> Result<Option<T>, FindingError>,
) -> Result<Option<(Recorded, T)>, FindingError> {
    check_finding(report.finding)?;
    check_tests(tests)?;
    let tx = conn.transaction()?;
    let recorded = write_report(&tx, report, tests, || {})?;
    let Some(out) = then(&tx, &recorded)? else {
        tx.rollback()?;
        return Ok(None);
    };
    tx.commit()?;
    Ok(Some((recorded, out)))
}

/// [`record`], with `between` run after the finding's row is written and
/// before its evidence (the crash test stops the process there).
fn record_with(
    conn: &mut Connection,
    report: &Report<'_>,
    tests: &[EndpointTest],
    between: impl FnOnce(),
) -> Result<Recorded, FindingError> {
    check_finding(report.finding)?;
    check_tests(tests)?;
    let tx = conn.transaction()?;
    let recorded = write_report(&tx, report, tests, between)?;
    tx.commit()?;
    Ok(recorded)
}

/// The body of [`record`], inside the caller's transaction.
pub(crate) fn write_report(
    conn: &Connection,
    report: &Report<'_>,
    tests: &[EndpointTest],
    between: impl FnOnce(),
) -> Result<Recorded, FindingError> {
    let finding = report.finding;
    let job = job_known(conn, report.job)?;
    let fingerprint = finding.fingerprint();
    let (point_id, point) = point_parts(finding.point.as_ref())?;
    let e = &finding.endpoint;
    let at = nanos(report.at);
    let again = names_already(conn, fingerprint.as_str(), &finding.evidence)?;
    let (id, state, seen): (i64, String, i64) = conn.query_row(
        "INSERT INTO findings (fingerprint, fingerprint_version, check_id, group_key, severity, \
         confidence, title, description, remediation, detail, source, shape_key, scheme, host, \
         port, method, template, point_id, point, session, first_job, last_job, first_seen_at, \
         last_seen_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
         ?18, ?19, ?20, ?21, ?21, ?22, ?22) \
         ON CONFLICT (fingerprint) DO UPDATE SET \
         seen_count = seen_count + NOT ?23, \
         first_seen_at = min(first_seen_at, excluded.first_seen_at), \
         last_seen_at = max(last_seen_at, excluded.last_seen_at), \
         first_job = coalesce(first_job, excluded.first_job), \
         last_job = coalesce(excluded.last_job, last_job), \
         state = CASE WHEN state = 'fixed' AND NOT ?23 THEN 'open' ELSE state END \
         RETURNING id, state, seen_count",
        params![
            fingerprint.as_str(),
            FINGERPRINT_VERSION,
            finding.check_id,
            finding.group_key,
            finding.severity.as_str(),
            finding.confidence.as_str(),
            finding.title,
            finding.description,
            finding.remediation,
            object("detail", &finding.detail)?,
            finding.source.as_str(),
            e.shape_key,
            e.scheme,
            e.host,
            e.port,
            e.method,
            e.template,
            point_id,
            point,
            finding.session,
            job,
            at,
            again,
        ],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    between();
    let mut stored: u64 = conn
        .query_row(
            "SELECT count(*) FROM finding_evidence WHERE finding = ?1",
            [id],
            |r| r.get::<_, i64>(0),
        )?
        .try_into()
        .unwrap_or(u64::MAX);
    let mut added = 0;
    let mut dropped = 0;
    for ev in &finding.evidence {
        let note = object("evidence note", &ev.note)?;
        if stored >= MAX_EVIDENCE_PER_FINDING {
            dropped += 1;
            continue;
        }
        let flow = ev.flow.map(flow_rowid).transpose()?;
        // The same flow in the same role once; a flow not in the store is
        // NULL (and never equal to another row's flow).
        let n = conn.execute(
            "INSERT INTO finding_evidence (finding, flow, job, role, note, at) \
             SELECT ?1, (SELECT id FROM flows WHERE id = ?2), ?3, ?4, ?5, ?6 \
             WHERE ?2 IS NULL OR NOT EXISTS (SELECT 1 FROM finding_evidence \
             WHERE finding = ?1 AND flow = ?2 AND role = ?4)",
            params![id, flow, job, ev.role.as_str(), note, at],
        )?;
        if n == 0 {
            dropped += 1;
        } else {
            added += 1;
            stored += 1;
        }
    }
    let tests_added = write_tests(conn, tests)?;
    Ok(Recorded {
        id,
        fingerprint,
        new: seen == 1 && !again,
        state: state
            .parse()
            .map_err(|_| FindingError::Invalid(format!("finding {id} has an unknown state")))?,
        seen_count: u64::try_from(seen).unwrap_or(0),
        evidence_added: added,
        evidence_dropped: dropped,
        tests_added,
    })
}

/// True when the finding of `fingerprint` names every flow of `evidence`
/// already, each in its role: the same flows were judged again (bn-3k31k: a
/// flow in progress is judged once more when it ends), which is no new
/// sighting. Evidence with no flow, or none at all, is always new.
fn names_already(
    conn: &Connection,
    fingerprint: &str,
    evidence: &[Evidence],
) -> Result<bool, FindingError> {
    let mut known = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM finding_evidence AS e JOIN findings AS f ON f.id = e.finding \
         WHERE f.fingerprint = ?1 AND e.flow = ?2 AND e.role = ?3)",
    )?;
    for ev in evidence {
        let Some(flow) = ev.flow else {
            return Ok(false);
        };
        let named: bool = known.query_row(
            params![fingerprint, flow_rowid(flow)?, ev.role.as_str()],
            |r| r.get(0),
        )?;
        if !named {
            return Ok(false);
        }
    }
    Ok(!evidence.is_empty())
}

/// Writes endpoint tests alone, in one transaction. Returns how many.
///
/// # Errors
///
/// As [`record`].
pub fn record_tests(conn: &mut Connection, tests: &[EndpointTest]) -> Result<usize, FindingError> {
    check_tests(tests)?;
    let tx = conn.transaction()?;
    let n = write_tests(&tx, tests)?;
    tx.commit()?;
    Ok(n)
}

fn write_tests(conn: &Connection, tests: &[EndpointTest]) -> Result<usize, FindingError> {
    for t in tests {
        let job = job_known(conn, t.job)?;
        let flow = t.flow.map(flow_rowid).transpose()?;
        conn.execute(
            "INSERT INTO endpoint_tests (shape_key, point_id, kind, job, flow, detail, at) \
             VALUES (?1, ?2, ?3, ?4, (SELECT id FROM flows WHERE id = ?5), ?6, ?7)",
            params![
                t.shape_key,
                t.point_id,
                t.kind.as_str(),
                job,
                flow,
                object("test detail", &t.detail)?,
                nanos(t.at),
            ],
        )?;
    }
    Ok(tests.len())
}

/// Dismisses finding `id` with `reason` (may be empty) at `at`. A dismissed
/// finding found again stays dismissed. Returns the row after, `None` when
/// there is no such finding.
///
/// # Errors
///
/// [`FindingError::Invalid`] for a reason over [`MAX_TITLE`]; SQLite errors.
pub fn dismiss(
    conn: &Connection,
    id: i64,
    reason: &str,
    at: OffsetDateTime,
) -> Result<Option<FindingRow>, FindingError> {
    bounded("reason", reason, MAX_TITLE)?;
    conn.execute(
        "UPDATE findings SET state = 'dismissed', dismissed_reason = ?2, dismissed_at = ?3 \
         WHERE id = ?1",
        params![id, reason, nanos(at)],
    )?;
    Ok(get(conn, id)?)
}

/// Undoes [`dismiss`] (or a `fixed` mark): the finding is open again.
/// Returns the row after, `None` when there is no such finding.
///
/// # Errors
///
/// SQLite errors.
pub fn reopen(conn: &Connection, id: i64) -> Result<Option<FindingRow>, FindingError> {
    conn.execute(
        "UPDATE findings SET state = 'open', dismissed_reason = NULL, dismissed_at = NULL \
         WHERE id = ?1",
        [id],
    )?;
    Ok(get(conn, id)?)
}

/// Stores finding `id`'s reproduction (bn-zjj3). Returns false when there
/// is no such finding.
///
/// # Errors
///
/// [`FindingError::Invalid`] for a value over its bound; SQLite errors.
pub fn set_repro(conn: &Connection, id: i64, repro: &Repro<'_>) -> Result<bool, FindingError> {
    named("repro state", repro.state, MAX_NAME)?;
    let note = repro.note.map(|n| object("repro note", n)).transpose()?;
    let flow = repro.flow.map(flow_rowid).transpose()?;
    let n = conn.execute(
        "UPDATE findings SET repro_flow = (SELECT id FROM flows WHERE id = ?2), \
         repro_state = ?3, repro_note = ?4 WHERE id = ?1",
        params![id, flow, repro.state, note],
    )?;
    Ok(n > 0)
}

/// Stores finding `id`'s last `--verify` result (bn-29js). Returns false
/// when there is no such finding.
///
/// # Errors
///
/// [`FindingError::Invalid`] for a state over its bound; SQLite errors.
pub fn set_verify(
    conn: &Connection,
    id: i64,
    state: &str,
    at: OffsetDateTime,
) -> Result<bool, FindingError> {
    named("verify state", state, MAX_NAME)?;
    let n = conn.execute(
        "UPDATE findings SET verify_state = ?2, verified_at = ?3 WHERE id = ?1",
        params![id, state, nanos(at)],
    )?;
    Ok(n > 0)
}

/// bn-9ys7f: marks finding `id` doubtful, unless it is already: the first
/// doubt is kept. Returns true when the row changed.
///
/// # Errors
///
/// [`FindingError::Invalid`] for a doubt over its bound or with a reason
/// not in [`DOUBT_REASONS`]; SQLite errors.
pub fn mark_doubt(conn: &Connection, id: i64, doubt: &Doubt) -> Result<bool, FindingError> {
    if !DOUBT_REASONS.contains(&doubt.reason.as_str()) {
        return Err(FindingError::Invalid(format!(
            "a doubt's reason is one of {}",
            DOUBT_REASONS.join(", ")
        )));
    }
    let text = serde_json::to_string(doubt)?;
    bounded("doubt", &text, MAX_DOUBT)?;
    let n = conn.execute(
        "UPDATE findings SET doubt = ?2 WHERE id = ?1 AND doubt IS NULL",
        params![id, text],
    )?;
    Ok(n > 0)
}

/// bn-9ys7f: the most bytes a finding's doubt holds as JSON (the column's
/// CHECK).
const MAX_DOUBT: usize = 4096;

/// The state a `--verify` leaves a finding in (bn-29js).
///
/// With `fixed`, an open finding becomes `fixed`; without, a `fixed`
/// finding is open again. A dismissed finding stays dismissed either way.
/// Returns true when the row changed.
///
/// # Errors
///
/// SQLite errors.
pub fn set_fixed(conn: &Connection, id: i64, fixed: bool) -> Result<bool, FindingError> {
    let (from, to) = if fixed {
        ("open", "fixed")
    } else {
        ("fixed", "open")
    };
    let n = conn.execute(
        "UPDATE findings SET state = ?3 WHERE id = ?1 AND state = ?2",
        params![id, from, to],
    )?;
    Ok(n > 0)
}

/// Raises finding `id`'s confidence to `to` when `to` is higher.
///
/// Order: `tentative` < `firm` < `certain`. It never lowers it, and the
/// text and the severity are not touched (a merge keeps the first report's
/// text and severity; only a check that finds more proof raises
/// confidence, bn-89xq). Returns true when the row changed; false when it
/// was already at `to` or above, or there is no such finding.
///
/// # Errors
///
/// SQLite errors.
pub fn raise_confidence(conn: &Connection, id: i64, to: Confidence) -> Result<bool, FindingError> {
    let rank = |name: &str| {
        format!(
            "CASE {name} WHEN 'tentative' THEN 0 WHEN 'firm' THEN 1 WHEN 'certain' THEN 2 \
             ELSE 3 END"
        )
    };
    let n = conn.execute(
        &format!(
            "UPDATE findings SET confidence = ?2 WHERE id = ?1 AND {} < {}",
            rank("confidence"),
            rank("?2")
        ),
        params![id, to.as_str()],
    )?;
    Ok(n > 0)
}

/// Whether [`set_note`] takes `note`.
///
/// It is the one check `set_note` makes on a note's text: at most
/// [`MAX_TITLE`] bytes, measured on the exact string; no character is
/// refused or changed. A writer that builds a note checks it with this, not
/// with a bound of its own (bn-irhh0).
#[must_use]
pub fn note_fits(note: &str) -> bool {
    note_check(note).is_ok()
}

fn note_check(note: &str) -> Result<(), FindingError> {
    bounded("note", note, MAX_TITLE)
}

/// Sets (or with `None` clears) finding `id`'s note. Returns false when
/// there is no such finding.
///
/// # Errors
///
/// [`FindingError::Invalid`] for a note [`note_fits`] refuses; SQLite errors.
pub fn set_note(conn: &Connection, id: i64, note: Option<&str>) -> Result<bool, FindingError> {
    if let Some(n) = note {
        note_check(n)?;
    }
    let n = conn.execute(
        "UPDATE findings SET note = ?2 WHERE id = ?1",
        params![id, note],
    )?;
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Reads.

const FINDING_COLUMNS: &str = "id, fingerprint, fingerprint_version, check_id, group_key, \
     severity, confidence, state, dismissed_reason, dismissed_at, title, description, \
     remediation, detail, source, shape_key, scheme, host, port, method, template, point_id, \
     point, session, first_job, last_job, first_seen_at, last_seen_at, seen_count, repro_flow, \
     repro_state, repro_note, verify_state, verified_at, note, doubt";

fn finding_row(r: &Row<'_>) -> rusqlite::Result<FindingRow> {
    Ok(FindingRow {
        id: r.get(0)?,
        fingerprint: name_at(r, 1)?,
        fingerprint_version: r.get(2)?,
        check_id: r.get(3)?,
        group_key: r.get(4)?,
        severity: name_at(r, 5)?,
        confidence: name_at(r, 6)?,
        state: name_at(r, 7)?,
        dismissed_reason: r.get(8)?,
        dismissed_at: opt_time_at(r, 9)?,
        title: r.get(10)?,
        description: r.get(11)?,
        remediation: r.get(12)?,
        detail: json_at(r, 13)?,
        source: name_at(r, 14)?,
        endpoint: Endpoint {
            shape_key: r.get(15)?,
            scheme: r.get(16)?,
            host: r.get(17)?,
            port: r.get(18)?,
            method: r.get(19)?,
            template: r.get(20)?,
        },
        point: point_at(r, 21, 22)?,
        session: r.get(23)?,
        first_job: uint_at(r, 24)?,
        last_job: uint_at(r, 25)?,
        first_seen_at: time_at(r, 26)?,
        last_seen_at: time_at(r, 27)?,
        seen_count: uint_at(r, 28)?.unwrap_or(1),
        repro_flow: flow_at(r, 29)?,
        repro_state: r.get(30)?,
        repro_note: opt_json_at(r, 31)?,
        verify_state: r.get(32)?,
        verified_at: opt_time_at(r, 33)?,
        note: r.get(34)?,
        doubt: opt_json_at(r, 35)?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(35, Type::Text, Box::new(e)))?,
    })
}

/// Finding `id`, if there is one.
///
/// # Errors
///
/// SQLite errors, and a row this build cannot read (an unknown state name).
pub fn get(conn: &Connection, id: i64) -> rusqlite::Result<Option<FindingRow>> {
    conn.query_row(
        &format!("SELECT {FINDING_COLUMNS} FROM findings WHERE id = ?1"),
        [id],
        finding_row,
    )
    .optional()
}

/// The finding with `fingerprint`, if there is one.
///
/// # Errors
///
/// As [`get`].
pub fn get_by_fingerprint(
    conn: &Connection,
    fingerprint: &Fingerprint,
) -> rusqlite::Result<Option<FindingRow>> {
    conn.query_row(
        &format!("SELECT {FINDING_COLUMNS} FROM findings WHERE fingerprint = ?1"),
        [fingerprint.as_str()],
        finding_row,
    )
    .optional()
}

/// The `WHERE` of `query` and its parameters.
fn query_where(query: &FindingQuery<'_>) -> (String, Vec<Value>) {
    let mut wheres: Vec<String> = Vec::new();
    let mut params: Vec<Value> = Vec::new();
    let bind = |params: &mut Vec<Value>, v: Value| {
        params.push(v);
        format!("?{}", params.len())
    };
    let severities: Vec<Severity> = Severity::ALL
        .iter()
        .copied()
        .filter(|s| query.severities.is_empty() || query.severities.contains(s))
        .filter(|s| query.min_severity.is_none_or(|min| *s >= min))
        .collect();
    if severities.len() < Severity::ALL.len() {
        let ps: Vec<String> = severities
            .iter()
            .map(|s| bind(&mut params, Value::Text(s.as_str().to_owned())))
            .collect();
        wheres.push(if ps.is_empty() {
            "0".to_owned()
        } else {
            format!("severity IN ({})", ps.join(", "))
        });
    }
    if !query.checks.is_empty() {
        let ps: Vec<String> = query
            .checks
            .iter()
            .map(|c| bind(&mut params, Value::Text(c.clone())))
            .collect();
        wheres.push(format!("check_id IN ({})", ps.join(", ")));
    }
    if !query.states.is_empty() {
        let ps: Vec<String> = query
            .states
            .iter()
            .map(|s| bind(&mut params, Value::Text(s.as_str().to_owned())))
            .collect();
        wheres.push(format!("state IN ({})", ps.join(", ")));
    }
    if let Some(host) = query.host {
        let p = bind(&mut params, Value::Text(host.to_owned()));
        wheres.push(format!("host = {p}"));
    }
    if let Some(job) = query.job {
        let p = bind(
            &mut params,
            Value::Integer(i64::try_from(job).unwrap_or(i64::MAX)),
        );
        wheres.push(format!(
            "(first_job = {p} OR last_job = {p} OR id IN \
             (SELECT finding FROM finding_evidence WHERE job = {p}))"
        ));
    }
    if let Some(group) = query.group {
        let p = bind(&mut params, Value::Text(group.to_owned()));
        wheres.push(format!("group_key = {p}"));
    }
    if let Some(after) = query.after {
        let p = bind(&mut params, Value::Integer(after));
        wheres.push(format!("id > {p}"));
    }
    let text = if wheres.is_empty() {
        "1".to_owned()
    } else {
        wheres.join(" AND ")
    };
    (text, params)
}

/// The findings `query` selects, by id, at most [`MAX_PAGE`]. The next page
/// starts after the last row's id.
///
/// # Errors
///
/// As [`get`].
pub fn list(conn: &Connection, query: &FindingQuery<'_>) -> rusqlite::Result<Vec<FindingRow>> {
    let (wheres, mut params) = query_where(query);
    let limit = if query.limit == 0 {
        MAX_PAGE
    } else {
        query.limit.min(MAX_PAGE)
    };
    params.push(Value::Integer(i64::try_from(limit).unwrap_or(1)));
    let sql = format!(
        "SELECT {FINDING_COLUMNS} FROM findings WHERE {wheres} ORDER BY id LIMIT ?{}",
        params.len()
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(params), finding_row)?;
    rows.collect()
}

/// How many findings `query` selects (its `after` and `limit` ignored).
///
/// # Errors
///
/// SQLite errors.
pub fn count(conn: &Connection, query: &FindingQuery<'_>) -> rusqlite::Result<u64> {
    let query = FindingQuery {
        after: None,
        ..*query
    };
    let (wheres, params) = query_where(&query);
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM findings WHERE {wheres}"),
        params_from_iter(params),
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Finding `finding`'s evidence, oldest first, at most `limit` (and
/// [`MAX_PAGE`]).
///
/// # Errors
///
/// SQLite errors.
pub fn evidence(
    conn: &Connection,
    finding: i64,
    limit: usize,
) -> rusqlite::Result<Vec<EvidenceRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.id, e.finding, e.flow, e.job, e.role, e.note, e.at, \
         EXISTS (SELECT 1 FROM flow_tags t WHERE t.flow_id = e.flow AND t.tag = ?3) \
         FROM finding_evidence e WHERE e.finding = ?1 ORDER BY e.at, e.id LIMIT ?2",
    )?;
    let limit = i64::try_from(limit.min(MAX_PAGE)).unwrap_or(1);
    let raw = teapot_core::flow::RAW_PAYLOAD_TAG;
    let rows = stmt.query_map(params![finding, limit, raw], |r| {
        Ok(EvidenceRow {
            id: r.get(0)?,
            finding: r.get(1)?,
            flow: flow_at(r, 2)?,
            job: uint_at(r, 3)?,
            role: name_at(r, 4)?,
            note: json_at(r, 5)?,
            at: time_at(r, 6)?,
            raw_payload: r.get(7)?,
        })
    })?;
    rows.collect()
}

/// True when flow `flow` is evidence of some finding (`has:finding`).
///
/// # Errors
///
/// SQLite errors.
pub fn has_finding(conn: &Connection, flow: FlowId) -> rusqlite::Result<bool> {
    let Some(id) = flow.to_rowid() else {
        return Ok(false);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM finding_evidence INDEXED BY finding_evidence_flow \
         WHERE flow = ?1 AND role = 'evidence')",
    )?;
    stmt.query_row([id], |r| r.get(0))
}

/// The tests of endpoint `shape_key`, newest first, at most `limit` (and
/// [`MAX_PAGE`]).
///
/// # Errors
///
/// SQLite errors.
pub fn tests_of(
    conn: &Connection,
    shape_key: &str,
    limit: usize,
) -> rusqlite::Result<Vec<EndpointTestRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, shape_key, point_id, kind, job, flow, detail, at FROM endpoint_tests \
         WHERE shape_key = ?1 ORDER BY at DESC, id DESC LIMIT ?2",
    )?;
    let limit = i64::try_from(limit.min(MAX_PAGE)).unwrap_or(1);
    let rows = stmt.query_map(params![shape_key, limit], |r| {
        Ok(EndpointTestRow {
            id: r.get(0)?,
            test: EndpointTest {
                shape_key: r.get(1)?,
                point_id: r.get(2)?,
                kind: name_at(r, 3)?,
                job: uint_at(r, 4)?,
                flow: flow_at(r, 5)?,
                detail: json_at(r, 6)?,
                at: time_at(r, 7)?,
            },
        })
    })?;
    rows.collect()
}

/// When endpoint `shape_key` was last tested in one of `kinds` (empty: any
/// kind), for lead ranking.
///
/// A row that records a work item a scan decided not to run
/// (`detail.skipped`, bn-3ba1) tested nothing and is not read.
///
/// # Errors
///
/// SQLite errors.
pub fn last_tested(
    conn: &Connection,
    shape_key: &str,
    kinds: &[TestKind],
) -> rusqlite::Result<Option<OffsetDateTime>> {
    let kinds: Vec<TestKind> = if kinds.is_empty() {
        TestKind::ALL.to_vec()
    } else {
        kinds.to_vec()
    };
    let mut params: Vec<Value> = vec![Value::Text(shape_key.to_owned())];
    let mut ps = Vec::new();
    for k in &kinds {
        params.push(Value::Text(k.as_str().to_owned()));
        ps.push(format!("?{}", params.len()));
    }
    // One index seek per kind (`endpoint_tests_shape (shape_key, kind, at)`).
    let n: Option<i64> = conn.query_row(
        &format!(
            "SELECT max(at) FROM endpoint_tests WHERE shape_key = ?1 AND kind IN ({}) \
             AND json_extract(detail, '$.skipped') IS NULL",
            ps.join(", ")
        ),
        params_from_iter(params),
        |r| r.get(0),
    )?;
    Ok(n.and_then(|n| OffsetDateTime::from_unix_timestamp_nanos(i128::from(n)).ok()))
}
