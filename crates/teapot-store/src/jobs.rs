//! Job rows.
//!
//! Plan 6.6, 7.2, 9.5; on the `jobs` table of schema version 6
//! (`sql/v6_m4.sql`): kind, state, the engine instance, times, the session,
//! the scope snapshot and settings it ran under, the pass ID and digest
//! (both NULL: unbound), budgets, counters (sent, refused, blocked, errors,
//! units, own-traffic refused) and the result. Writes go through the writer
//! like every row; reads work offline (`jobs list` with no engine).
//!
//! A job's id is its `JobId` from the engine's one counter
//! (`teapot_engine::lua::next_job_id`, shared with Lua jobs so job-scoped
//! stops never collide; lead, bn-2ci). The engine raises that counter above
//! `max(jobs.id)` at start-up under the engine lock, so ids never repeat
//! across runs. Rows left `running` by a crash are marked `interrupted` then
//! ([`interrupt_running`], which returns that maximum too).
//!
//! The life of a row: [`insert`] (state `running`), [`record_counters`] as
//! it runs, [`finish`] once with its end state. [`finish`] and
//! [`record_counters`] change only a `running` row, so a late write of a job
//! the engine already ended (`stopped` at engine stop, `interrupted` at
//! start-up) changes nothing.
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).

use std::time::Duration;

use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::send_refs::Accounting;

/// The `end_reason` of a row [`interrupt_running`] ended.
pub const ENGINE_CRASHED: &str = "engine-crashed";

/// Rows [`list`] returns at most, whatever the caller asks.
pub const LIST_MAX: usize = 10_000;

/// Largest exclusive dedicated-charge high-water SQLite can store.
///
/// A charge attempt persists `ordinal + 1` before Hallpass is called, so the
/// largest admissible ordinal is one less than this value. The public job
/// accounting contract must not claim the full `u64` domain: SQLite INTEGER
/// rows are signed 64-bit values.
pub const MAX_CHARGE_NEXT: u64 = i64::MAX as u64;

/// Largest dedicated-charge ordinal whose exclusive high-water is durable.
pub const MAX_CHARGE_ORDINAL: u64 = MAX_CHARGE_NEXT - 1;

/// A job's state: `running`, then exactly one end state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum JobState {
    /// Started and not ended.
    Running,
    /// The job did all its work.
    Completed,
    /// `teapot stop`, `jobs stop` or the engine stopping ended it.
    Stopped,
    /// Its request budget or its time budget ran out.
    Budget,
    /// It reached `[jobs] max-refused` refusals.
    RefusedLimit,
    /// A pass stop ended it (revoked, expired, changed, the window ending,
    /// the ceiling reached).
    PassStop,
    /// It failed.
    Failed,
    /// The engine died while it ran (found at the next start-up).
    Interrupted,
}

impl JobState {
    /// Every state.
    pub const ALL: [Self; 8] = [
        Self::Running,
        Self::Completed,
        Self::Stopped,
        Self::Budget,
        Self::RefusedLimit,
        Self::PassStop,
        Self::Failed,
        Self::Interrupted,
    ];

    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Budget => "budget",
            Self::RefusedLimit => "refused-limit",
            Self::PassStop => "pass-stop",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }

    /// The state spelled `s`, if any.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == s)
    }

    /// True for every state but `running`.
    #[must_use]
    pub const fn is_end(self) -> bool {
        !matches!(self, Self::Running)
    }
}

impl std::fmt::Display for JobState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The pass in force when a job started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PassRef {
    /// The pass ID.
    pub id: String,
    /// Its digest.
    pub digest: String,
}

/// A job's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct JobCounters {
    /// Requests the job sent (its request budget counts these).
    pub sent: u64,
    /// Requests refused (scope, pass, a redirect off scope): no unit, no
    /// request budget.
    pub refused: u64,
    /// Responses classed as blocked (a challenge, bn-175c).
    pub blocked: u64,
    /// Requests that failed (no connection, an unknown outcome).
    pub errors: u64,
    /// Its sends that count against a pass `requests` ceiling, whether or
    /// not the pass has one (one per request sent).
    pub units: u64,
    /// The browser's own requests refused on the job's listener (bn-241n).
    pub own_traffic_refused: u64,
}

/// A new job row (state `running`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewJob {
    /// The job's id (`JobId`), above every stored id.
    pub id: u64,
    /// `crawl`, `authz-compare`, `macro-run`, `macro-verify`, ...
    pub kind: String,
    /// The engine instance.
    pub instance: String,
    /// When it started.
    pub started_at: OffsetDateTime,
    /// The session it sends as, if any.
    pub session: Option<String>,
    /// The scope in force (a JSON array).
    pub scope: serde_json::Value,
    /// Its settings after defaults (a JSON object, no secret values).
    pub settings: serde_json::Value,
    /// The pass in force; `None`: unbound.
    pub pass: Option<PassRef>,
    /// The request budget.
    pub max_requests: Option<u64>,
    /// The time budget.
    pub max_time: Option<Duration>,
    /// The caller's opaque job reference, when this is an attributed job.
    pub reference: Option<String>,
    /// The caller's grouping key. Present only with [`Self::reference`].
    pub run: Option<String>,
    /// Where a referenced job's units come from.
    pub accounting: Option<Accounting>,
    /// The pass file whose receipts verify dedicated debits.
    pub pass_path: Option<String>,
}

/// One dedicated Hallpass debit of a referenced job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCharge {
    /// Ordinal in the job, starting at zero.
    pub n: u64,
    /// Derived Hallpass caller reference.
    pub reference: String,
    /// Ledger sequence.
    pub seq: u64,
    /// Pass digest Hallpass decided under.
    pub digest: String,
    /// Requests charged (one).
    pub amount: u64,
    /// Target Hallpass recorded, when any.
    pub target: Option<String>,
}

/// How a job ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobEnd {
    /// The end state (never `running`).
    pub state: JobState,
    /// When.
    pub ended_at: OffsetDateTime,
    /// A stable reason (`budget-requests`, `operator`, `pass-revoked`, ...).
    pub reason: Option<String>,
    /// The result (a JSON object).
    pub result: serde_json::Value,
    /// The final counters.
    pub counters: JobCounters,
}

/// One stored job, as `jobs list` and the TUI read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobRow {
    /// The id.
    pub id: u64,
    /// The kind.
    pub kind: String,
    /// The state, as stored (an unknown spelling from a newer teapot is
    /// kept as text).
    pub state: String,
    /// The engine instance that ran it.
    pub instance: String,
    /// Nanoseconds since the Unix epoch.
    pub started_at_ns: i64,
    /// Nanoseconds since the Unix epoch, once ended.
    pub ended_at_ns: Option<i64>,
    /// The session, if any.
    pub session: Option<String>,
    /// The scope it ran under.
    pub scope: serde_json::Value,
    /// Its settings.
    pub settings: serde_json::Value,
    /// The pass in force; `None`: unbound.
    pub pass: Option<PassRef>,
    /// The request budget.
    pub max_requests: Option<u64>,
    /// The time budget in nanoseconds.
    pub max_time_ns: Option<u64>,
    /// The counters.
    pub counters: JobCounters,
    /// Why it ended.
    pub end_reason: Option<String>,
    /// The result.
    pub result: Option<serde_json::Value>,
    /// The caller's job reference.
    pub reference: Option<String>,
    /// The caller's run grouping key.
    pub run: Option<String>,
    /// How its units were accounted.
    pub accounting: Option<Accounting>,
    /// The pass file used to verify receipts.
    pub pass_path: Option<String>,
    /// Dedicated debits recorded before their requests were dialled.
    pub charges: Vec<JobCharge>,
    /// Ordinals below this value may have reached Hallpass. Written before
    /// each debit so receipt lookup survives cancellation.
    pub charge_next: u64,
}

/// What [`list`] returns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobFilter {
    /// Only this state.
    pub state: Option<JobState>,
    /// Only this kind.
    pub kind: Option<String>,
    /// Only ids below this (paging, newest first).
    pub before: Option<u64>,
    /// At most this many (capped at [`LIST_MAX`]; 0 is [`LIST_MAX`]).
    pub limit: usize,
}

/// A job row could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum JobsError {
    /// SQLite refused (a constraint, I/O).
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    /// A JSON column could not be written or read.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A value does not fit a row (`running` as an end state, an id of 0,
    /// a number past `i64`).
    #[error("{0}")]
    Invalid(String),
}

fn nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

fn int(name: &str, n: u64) -> Result<i64, JobsError> {
    i64::try_from(n).map_err(|_| JobsError::Invalid(format!("{name} {n} is too large")))
}

fn uint(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// Records a new job, state `running`.
///
/// # Errors
///
/// [`JobsError`]: an id already stored or 0, a scope that is not an array,
/// settings that are not an object, SQLite errors.
pub fn insert(conn: &Connection, job: &NewJob) -> Result<(), JobsError> {
    if job.id == 0 {
        return Err(JobsError::Invalid("a job id is never 0".to_owned()));
    }
    if !job.scope.is_array() || !job.settings.is_object() {
        return Err(JobsError::Invalid(
            "a job's scope is a JSON array and its settings a JSON object".to_owned(),
        ));
    }
    if let Some(reference) = &job.reference
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM jobs WHERE reference = ?1)",
            [reference],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(JobsError::Invalid(format!(
            "job reference `{reference}` is already in use"
        )));
    }
    if job.run.is_some() && job.reference.is_none() {
        return Err(JobsError::Invalid(
            "a job run requires a caller reference".to_owned(),
        ));
    }
    if job
        .run
        .as_deref()
        .is_some_and(|run| !crate::send_refs::is_valid(run))
    {
        return Err(JobsError::Invalid("not a valid run".to_owned()));
    }
    let max_time = job
        .max_time
        .map(|d| {
            int(
                "max_time_ns",
                u64::try_from(d.as_nanos()).unwrap_or(u64::MAX),
            )
        })
        .transpose()?;
    conn.execute(
        "INSERT INTO jobs (id, kind, state, instance, started_at, session, scope, settings, \
         pass_id, pass_digest, max_requests, max_time_ns, reference, accounting, pass_path, run) \
         VALUES (?1, ?2, 'running', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            int("id", job.id)?,
            job.kind,
            job.instance,
            nanos(job.started_at),
            job.session,
            serde_json::to_string(&job.scope)?,
            serde_json::to_string(&job.settings)?,
            job.pass.as_ref().map(|p| &p.id),
            job.pass.as_ref().map(|p| &p.digest),
            job.max_requests
                .map(|n| int("max_requests", n))
                .transpose()?,
            max_time,
            job.reference,
            job.accounting.as_ref().map(Accounting::as_str),
            job.pass_path,
            job.run,
        ],
    )?;
    Ok(())
}

/// Appends one dedicated debit to a referenced job. The writer calls this
/// before the unit is returned to its requester, so the request cannot be
/// dialled without its charge being durable.
///
/// # Errors
///
/// The row is absent or unreferenced, or SQLite/JSON serialization fails.
pub fn charge(conn: &Connection, id: u64, charge: &JobCharge) -> Result<(), JobsError> {
    let changed = conn.execute(
        "UPDATE jobs SET charges = json_insert(charges, '$[#]', json(?2)) \
         WHERE id = ?1 AND reference IS NOT NULL",
        params![int("id", id)?, serde_json::to_string(charge)?],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(JobsError::Invalid(format!(
            "job {id} has no referenced row to record a charge"
        )))
    }
}

/// Advances the exclusive high-water mark of debit ordinals that may reach
/// Hallpass. The writer makes this durable before the debit starts.
///
/// The project store normally uses WAL `synchronous=NORMAL`, whose commits
/// survive process failure but can be lost with power or the kernel. Hallpass
/// fsyncs a debit before returning, so this one intent write temporarily uses
/// `FULL`: its WAL commit is synced before the acknowledgement that permits
/// Hallpass to run. Restoring the connection's prior mode happens only after
/// that commit. Calling this inside a transaction is refused because SQLite
/// cannot strengthen `synchronous` mid-transaction.
///
/// # Errors
///
/// The row is absent or unreferenced, the ordinal does not fit SQLite, or
/// SQLite fails.
pub fn charge_attempt(conn: &Connection, id: u64, next: u64) -> Result<(), JobsError> {
    if next > MAX_CHARGE_NEXT {
        return Err(JobsError::Invalid(format!(
            "charge_next {next} exceeds the durable SQLite limit {MAX_CHARGE_NEXT}"
        )));
    }
    if !conn.is_autocommit() {
        return Err(JobsError::Invalid(
            "a charge attempt must be its own durable transaction".to_owned(),
        ));
    }
    let prior: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    let raised = prior < 2; // SQLite: 0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA.
    if raised {
        conn.pragma_update(None, "synchronous", "FULL")?;
    }
    let changed = conn.execute(
        "UPDATE jobs SET charge_next = max(charge_next, ?2) \
         WHERE id = ?1 AND reference IS NOT NULL",
        params![int("id", id)?, int("charge_next", next)?],
    );
    let restored = if raised {
        conn.pragma_update(None, "synchronous", prior)
    } else {
        Ok(())
    };
    let changed = match changed {
        Ok(changed) => {
            // A restore failure is fail-closed: the intent is durable, but
            // its caller receives no acknowledgement and cannot spend.
            restored?;
            changed
        }
        Err(error) => {
            // Best effort only; leaving FULL in force is safe.
            let _ = restored;
            return Err(error.into());
        }
    };
    if changed == 1 {
        Ok(())
    } else {
        Err(JobsError::Invalid(format!(
            "job {id} has no referenced row to record a charge attempt"
        )))
    }
}

fn counter_params(c: &JobCounters) -> Result<[i64; 6], JobsError> {
    Ok([
        int("sent", c.sent)?,
        int("refused", c.refused)?,
        int("blocked", c.blocked)?,
        int("errors", c.errors)?,
        int("units", c.units)?,
        int("own_traffic_refused", c.own_traffic_refused)?,
    ])
}

/// Writes the counters of a `running` job. Returns false when the row is
/// not `running` (or not there): nothing changed.
///
/// # Errors
///
/// [`JobsError`].
pub fn record_counters(
    conn: &Connection,
    id: u64,
    counters: &JobCounters,
) -> Result<bool, JobsError> {
    let [sent, refused, blocked, errors, units, own] = counter_params(counters)?;
    let changed = conn.execute(
        "UPDATE jobs SET sent = ?2, refused = ?3, blocked = ?4, errors = ?5, units = ?6, \
         own_traffic_refused = ?7 WHERE id = ?1 AND state = 'running'",
        params![int("id", id)?, sent, refused, blocked, errors, units, own],
    )?;
    Ok(changed > 0)
}

/// Ends a `running` job: its end state, time, reason, result and final
/// counters. Returns false when the row is not `running` (or not there):
/// nothing changed, so a job ends once.
///
/// # Errors
///
/// [`JobsError::Invalid`] for `running` as an end state or a result that is
/// not an object; SQLite errors.
pub fn finish(conn: &Connection, id: u64, end: &JobEnd) -> Result<bool, JobsError> {
    if !end.state.is_end() {
        return Err(JobsError::Invalid(
            "`running` is not an end state".to_owned(),
        ));
    }
    if !end.result.is_object() {
        return Err(JobsError::Invalid(
            "a job's result is a JSON object".to_owned(),
        ));
    }
    let [sent, refused, blocked, errors, units, own] = counter_params(&end.counters)?;
    let changed = conn.execute(
        "UPDATE jobs SET state = ?2, ended_at = ?3, end_reason = ?4, result = ?5, \
         sent = ?6, refused = ?7, blocked = ?8, errors = ?9, units = ?10, own_traffic_refused = ?11 \
         WHERE id = ?1 AND state = 'running'",
        params![
            int("id", id)?,
            end.state.as_str(),
            nanos(end.ended_at),
            end.reason,
            serde_json::to_string(&end.result)?,
            sent,
            refused,
            blocked,
            errors,
            units,
            own,
        ],
    )?;
    Ok(changed > 0)
}

/// What [`interrupt_running`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Interrupted {
    /// Rows that were `running`, now `interrupted`.
    pub rows: u64,
    /// The largest stored job id (0 when there is none): the engine's job
    /// counter starts above it.
    pub max_id: u64,
}

/// Marks every `running` row `interrupted`, at engine start-up.
///
/// Under the engine lock, a `running` row was left by an engine that died:
/// it becomes `interrupted` at `at` with reason [`ENGINE_CRASHED`]. Also
/// returns the largest stored id. One transaction.
///
/// # Errors
///
/// SQLite errors; nothing changed then.
pub fn interrupt_running(
    conn: &mut Connection,
    at: OffsetDateTime,
) -> Result<Interrupted, JobsError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let rows = tx.execute(
        "UPDATE jobs SET state = 'interrupted', ended_at = ?1, end_reason = ?2 \
         WHERE state = 'running'",
        params![nanos(at), ENGINE_CRASHED],
    )?;
    let max: Option<i64> = tx.query_row("SELECT max(id) FROM jobs", [], |r| r.get(0))?;
    tx.commit()?;
    Ok(Interrupted {
        rows: u64::try_from(rows).unwrap_or(u64::MAX),
        max_id: max.map_or(0, uint),
    })
}

/// The largest stored job id, 0 when there is none.
///
/// # Errors
///
/// SQLite errors.
pub fn max_id(conn: &Connection) -> Result<u64, JobsError> {
    let max: Option<i64> = conn.query_row("SELECT max(id) FROM jobs", [], |r| r.get(0))?;
    Ok(max.map_or(0, uint))
}

/// The `n` stored ids nearest to `id` (by distance, the lower first on a
/// tie), for `jobs stop` of an id that is not stored (bn-19mi).
///
/// # Errors
///
/// SQLite errors.
pub fn nearest_ids(conn: &Connection, id: u64, n: usize) -> Result<Vec<u64>, JobsError> {
    let id = i64::try_from(id).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached("SELECT id FROM jobs ORDER BY abs(id - ?1), id LIMIT ?2")?;
    let rows = stmt.query_map(params![id, i64::try_from(n).unwrap_or(i64::MAX)], |r| {
        r.get::<_, i64>(0)
    })?;
    Ok(rows
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(uint)
        .collect())
}

const COLUMNS: &str = "id, kind, state, instance, started_at, ended_at, session, scope, settings, \
     pass_id, pass_digest, max_requests, max_time_ns, sent, refused, blocked, errors, units, \
     own_traffic_refused, end_reason, result, reference, accounting, pass_path, charges, charge_next, run";

fn json(text: &str) -> serde_json::Value {
    // A value the table's json_valid check let in always parses; anything
    // else (a hand-edited database) reads as its text.
    serde_json::from_str(text).unwrap_or_else(|_| serde_json::Value::String(text.to_owned()))
}

fn row_of(r: &Row<'_>) -> rusqlite::Result<JobRow> {
    let pass_id: Option<String> = r.get(9)?;
    let pass_digest: Option<String> = r.get(10)?;
    let pass = pass_id
        .zip(pass_digest)
        .map(|(id, digest)| PassRef { id, digest });
    let pass_path: Option<String> = r.get(23)?;
    let accounting = match r.get::<_, Option<String>>(22)?.as_deref() {
        Some("dedicated") => {
            pass.as_ref()
                .zip(pass_path.as_ref())
                .map(|(pass, path)| Accounting::Dedicated {
                    pass_id: pass.id.clone(),
                    pass_path: path.clone(),
                })
        }
        Some("no-pass") => Some(Accounting::NoPass),
        Some("not-metered") => Some(Accounting::NotMetered),
        _ => None,
    };
    Ok(JobRow {
        id: uint(r.get(0)?),
        kind: r.get(1)?,
        state: r.get(2)?,
        instance: r.get(3)?,
        started_at_ns: r.get(4)?,
        ended_at_ns: r.get(5)?,
        session: r.get(6)?,
        scope: json(&r.get::<_, String>(7)?),
        settings: json(&r.get::<_, String>(8)?),
        pass,
        max_requests: r.get::<_, Option<i64>>(11)?.map(uint),
        max_time_ns: r.get::<_, Option<i64>>(12)?.map(uint),
        counters: JobCounters {
            sent: uint(r.get(13)?),
            refused: uint(r.get(14)?),
            blocked: uint(r.get(15)?),
            errors: uint(r.get(16)?),
            units: uint(r.get(17)?),
            own_traffic_refused: uint(r.get(18)?),
        },
        end_reason: r.get(19)?,
        result: r.get::<_, Option<String>>(20)?.map(|t| json(&t)),
        reference: r.get(21)?,
        run: r.get(26)?,
        accounting,
        pass_path,
        charges: serde_json::from_str(&r.get::<_, String>(24)?).unwrap_or_default(),
        charge_next: uint(r.get(25)?),
    })
}

/// One job by its caller reference.
///
/// # Errors
///
/// SQLite cannot read the job row.
pub fn get_reference(conn: &Connection, reference: &str) -> Result<Option<JobRow>, JobsError> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM jobs WHERE reference = ?1"),
            [reference],
            row_of,
        )
        .optional()?)
}

/// One job by id.
///
/// # Errors
///
/// SQLite errors.
pub fn get(conn: &Connection, id: u64) -> Result<Option<JobRow>, JobsError> {
    let Ok(id) = i64::try_from(id) else {
        return Ok(None);
    };
    Ok(conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM jobs WHERE id = ?1"),
            [id],
            row_of,
        )
        .optional()?)
}

/// bn-3v8u: the newest job of `kind` whose settings have the string
/// `value` at the top-level key `key` (`macros list` finds a macro's last
/// run by `kind = 'macro-run'`, `settings.macro = <name>`).
///
/// # Errors
///
/// SQLite errors.
pub fn latest_with_setting(
    conn: &Connection,
    kind: &str,
    key: &str,
    value: &str,
) -> Result<Option<JobRow>, JobsError> {
    let path = format!("$.\"{}\"", key.replace('"', ""));
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM jobs WHERE kind = ?1 AND json_extract(settings, ?2) = ?3 \
             ORDER BY id DESC LIMIT 1"
        ))?
        .query_row(params![kind, path, value], row_of)
        .optional()?)
}

/// Jobs matching `filter`, newest (largest id) first.
///
/// # Errors
///
/// SQLite errors.
pub fn list(conn: &Connection, filter: &JobFilter) -> Result<Vec<JobRow>, JobsError> {
    let limit = if filter.limit == 0 {
        LIST_MAX
    } else {
        filter.limit.min(LIST_MAX)
    };
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM jobs \
         WHERE (?1 IS NULL OR state = ?1) AND (?2 IS NULL OR kind = ?2) AND (?3 IS NULL OR id < ?3) \
         ORDER BY id DESC LIMIT ?4"
    ))?;
    let rows = stmt.query_map(
        params![
            filter.state.map(JobState::as_str),
            filter.kind,
            filter.before.and_then(|b| i64::try_from(b).ok()),
            i64::try_from(limit).unwrap_or(i64::MAX),
        ],
        row_of,
    )?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use serde_json::json;
    use time::macros::datetime;

    fn conn() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        crate::schema::migrate(&mut conn).expect("migrate");
        conn
    }

    fn new_job(id: u64, pass: bool) -> NewJob {
        NewJob {
            id,
            kind: "crawl".to_owned(),
            instance: "engine-1".to_owned(),
            started_at: datetime!(2030-01-01 00:00:00 UTC),
            session: Some("alice".to_owned()),
            scope: json!([{"host": "app.example"}]),
            settings: json!({"max_requests": 50}),
            pass: pass.then(|| PassRef {
                id: "pass-1".to_owned(),
                digest: "sha256:ab".to_owned(),
            }),
            max_requests: Some(50),
            max_time: Some(Duration::from_secs(60)),
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
        }
    }

    #[test]
    fn a_row_keeps_scope_settings_pass_budgets_and_counters() {
        let conn = conn();
        insert(&conn, &new_job(7, true)).expect("insert");
        insert(&conn, &new_job(8, false)).expect("insert unbound");
        let counters = JobCounters {
            sent: 3,
            refused: 2,
            blocked: 1,
            errors: 1,
            units: 3,
            own_traffic_refused: 4,
        };
        assert!(record_counters(&conn, 7, &counters).expect("counters"));
        let row = get(&conn, 7).expect("get").expect("row");
        assert_eq!(row.state, "running");
        assert_eq!(row.scope, json!([{"host": "app.example"}]));
        assert_eq!(row.settings, json!({"max_requests": 50}));
        assert_eq!(
            row.pass,
            Some(PassRef {
                id: "pass-1".to_owned(),
                digest: "sha256:ab".to_owned()
            })
        );
        assert_eq!(row.max_requests, Some(50));
        assert_eq!(row.max_time_ns, Some(60_000_000_000));
        assert_eq!(row.counters, counters);
        assert_eq!(row.session.as_deref(), Some("alice"));
        let unbound = get(&conn, 8).expect("get").expect("row");
        assert_eq!(unbound.pass, None, "unbound: no pass id and no digest");
    }

    #[test]
    fn a_run_is_durable_only_with_the_referenced_job_insert() {
        let conn = conn();
        let mut grouped = new_job(9, false);
        grouped.reference = Some("scan-9".to_owned());
        grouped.run = Some("batch-7".to_owned());
        insert(&conn, &grouped).expect("insert grouped job");
        assert_eq!(
            get(&conn, 9).expect("get").expect("row").run.as_deref(),
            Some("batch-7")
        );

        let mut missing_ref = new_job(10, false);
        missing_ref.run = Some("batch-7".to_owned());
        assert!(matches!(
            insert(&conn, &missing_ref),
            Err(JobsError::Invalid(message)) if message.contains("requires")
        ));
    }

    #[test]
    fn the_latest_job_of_a_kind_with_a_setting() {
        let conn = conn();
        let job = |id: u64, kind: &str, name: &str| NewJob {
            kind: kind.to_owned(),
            settings: json!({"macro": name}),
            ..new_job(id, false)
        };
        insert(&conn, &job(1, "macro-run", "checkout")).expect("insert");
        insert(&conn, &job(2, "macro-run", "login")).expect("insert");
        insert(&conn, &job(3, "macro-run", "checkout")).expect("insert");
        insert(&conn, &job(4, "crawl", "checkout")).expect("insert");
        let found = latest_with_setting(&conn, "macro-run", "macro", "checkout")
            .expect("query")
            .expect("a row");
        assert_eq!(found.id, 3);
        let login = latest_with_setting(&conn, "macro-run", "macro", "login").expect("query");
        assert_eq!(login.map(|r| r.id), Some(2));
        assert!(
            latest_with_setting(&conn, "macro-run", "macro", "nothing")
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn a_referenced_job_is_unique_and_keeps_large_ordinal_charges() {
        let conn = conn();
        let mut job = new_job(1, true);
        job.reference = Some("nightly".to_owned());
        job.accounting = Some(Accounting::Dedicated {
            pass_id: "pass-1".to_owned(),
            pass_path: "/tmp/engagement.pass.toml".to_owned(),
        });
        job.pass_path = Some("/tmp/engagement.pass.toml".to_owned());
        insert(&conn, &job).expect("referenced job");
        let debit = JobCharge {
            n: 10_000,
            reference: "teapot/project/job/nightly/10000".to_owned(),
            seq: 42,
            digest: "sha256:ab".to_owned(),
            amount: 1,
            target: Some("192.0.2.1:443/tcp".to_owned()),
        };
        charge_attempt(&conn, 1, 10_001).expect("attempt");
        charge(&conn, 1, &debit).expect("charge");
        let row = get_reference(&conn, "nightly")
            .expect("lookup")
            .expect("row");
        assert_eq!(row.reference.as_deref(), Some("nightly"));
        assert_eq!(row.charges, vec![debit]);
        assert_eq!(row.charge_next, 10_001);

        let mut duplicate = job;
        duplicate.id = 2;
        let error = insert(&conn, &duplicate).expect_err("duplicate reference");
        assert!(error.to_string().contains("already in use"), "{error}");
    }

    #[test]
    fn a_charge_attempt_is_full_synced_before_ack_and_restores_normal() {
        let mut conn = conn();
        let mut job = new_job(1, true);
        job.reference = Some("durable".to_owned());
        job.accounting = Some(Accounting::Dedicated {
            pass_id: "pass-1".to_owned(),
            pass_path: "/tmp/engagement.pass.toml".to_owned(),
        });
        job.pass_path = Some("/tmp/engagement.pass.toml".to_owned());
        insert(&conn, &job).expect("referenced job");
        conn.pragma_update(None, "synchronous", "NORMAL")
            .expect("normal fixture");
        let statements = Arc::new(Mutex::new(Vec::new()));
        let traced = Arc::clone(&statements);
        conn.trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(move |event: TraceEvent<'_>| {
                if let TraceEvent::Stmt(_, sql) = event {
                    traced
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(sql.to_ascii_lowercase());
                }
            }),
        )
        .expect("trace");

        charge_attempt(&conn, 1, 3).expect("durable intent");
        let mode: i64 = conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .expect("restored mode");
        assert_eq!(mode, 1, "the capture writer remains NORMAL");
        assert_eq!(get(&conn, 1).expect("get").expect("row").charge_next, 3);
        let statements = statements.lock().unwrap_or_else(PoisonError::into_inner);
        let full = statements
            .iter()
            .position(|sql| sql.contains("pragma synchronous") && sql.contains("full"))
            .expect("FULL before the intent");
        let update = statements
            .iter()
            .position(|sql| sql.contains("update jobs set charge_next"))
            .expect("intent update");
        let normal = statements
            .iter()
            .enumerate()
            .skip(update + 1)
            .find(|(_, sql)| sql.contains("pragma synchronous") && sql.contains('1'))
            .map(|(index, _)| index)
            .expect("NORMAL after the intent");
        assert!(full < update && update < normal, "{statements:?}");
        drop(statements);
    }

    #[test]
    fn a_charge_attempt_refuses_a_rollbackable_outer_transaction_and_u64_tail() {
        let conn = conn();
        let mut job = new_job(1, true);
        job.reference = Some("bounded".to_owned());
        insert(&conn, &job).expect("referenced job");
        conn.execute_batch("BEGIN IMMEDIATE").expect("transaction");
        let rollbackable = charge_attempt(&conn, 1, 1).expect_err("must be standalone");
        assert!(
            rollbackable.to_string().contains("own durable transaction"),
            "{rollbackable}"
        );
        conn.execute_batch("ROLLBACK").expect("rollback");
        assert_eq!(get(&conn, 1).expect("get").expect("row").charge_next, 0);

        let too_large = charge_attempt(&conn, 1, MAX_CHARGE_NEXT + 1).expect_err("signed bound");
        assert!(
            too_large.to_string().contains("durable SQLite limit"),
            "{too_large}"
        );
        assert_eq!(get(&conn, 1).expect("get").expect("row").charge_next, 0);
    }

    #[test]
    fn a_job_ends_once() {
        let conn = conn();
        insert(&conn, &new_job(1, true)).expect("insert");
        let end = JobEnd {
            state: JobState::Budget,
            ended_at: datetime!(2030-01-01 00:01:00 UTC),
            reason: Some("budget-requests".to_owned()),
            result: json!({"pages": 4}),
            counters: JobCounters {
                sent: 50,
                ..JobCounters::default()
            },
        };
        assert!(finish(&conn, 1, &end).expect("finish"));
        let again = JobEnd {
            state: JobState::Stopped,
            ..end.clone()
        };
        assert!(!finish(&conn, 1, &again).expect("finish again"));
        assert!(!record_counters(&conn, 1, &JobCounters::default()).expect("late counters"));
        let row = get(&conn, 1).expect("get").expect("row");
        assert_eq!(row.state, "budget");
        assert_eq!(row.end_reason.as_deref(), Some("budget-requests"));
        assert_eq!(row.result, Some(json!({"pages": 4})));
        assert_eq!(row.counters.sent, 50);
        assert!(
            finish(
                &conn,
                1,
                &JobEnd {
                    state: JobState::Running,
                    ..end
                }
            )
            .is_err()
        );
    }

    #[test]
    fn running_rows_become_interrupted_and_the_largest_id_is_returned() {
        let mut conn = conn();
        assert_eq!(max_id(&conn).expect("max"), 0);
        insert(&conn, &new_job(3, true)).expect("insert");
        let mut referenced = new_job(41, true);
        referenced.reference = Some("crashed-run".to_owned());
        referenced.accounting = Some(Accounting::Dedicated {
            pass_id: "pass-1".to_owned(),
            pass_path: "/tmp/engagement.pass.toml".to_owned(),
        });
        referenced.pass_path = Some("/tmp/engagement.pass.toml".to_owned());
        insert(&conn, &referenced).expect("insert");
        let debit = JobCharge {
            n: 0,
            reference: "teapot/project/job/crashed-run/0".to_owned(),
            seq: 17,
            digest: "sha256:crash".to_owned(),
            amount: 1,
            target: None,
        };
        charge_attempt(&conn, 41, 1).expect("attempt");
        charge(&conn, 41, &debit).expect("charge");
        finish(
            &conn,
            3,
            &JobEnd {
                state: JobState::Completed,
                ended_at: datetime!(2030-01-01 00:01:00 UTC),
                reason: None,
                result: json!({}),
                counters: JobCounters::default(),
            },
        )
        .expect("finish");
        let done =
            interrupt_running(&mut conn, datetime!(2030-01-02 00:00:00 UTC)).expect("interrupt");
        assert_eq!(
            done,
            Interrupted {
                rows: 1,
                max_id: 41
            }
        );
        let row = get(&conn, 41).expect("get").expect("row");
        assert_eq!(row.state, "interrupted");
        assert_eq!(row.end_reason.as_deref(), Some(ENGINE_CRASHED));
        assert!(row.ended_at_ns.is_some());
        assert_eq!(row.reference.as_deref(), Some("crashed-run"));
        assert_eq!(row.charges, [debit]);
        assert_eq!(row.charge_next, 1);
        let mut reused = referenced;
        reused.id = 42;
        assert!(
            insert(&conn, &reused).is_err(),
            "a restart cannot reuse the crashed job's caller reference"
        );
        assert_eq!(get(&conn, 3).expect("get").expect("row").state, "completed");
        // Listing, newest first, by state.
        let all = list(&conn, &JobFilter::default()).expect("list");
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), [41, 3]);
        let interrupted = list(
            &conn,
            &JobFilter {
                state: Some(JobState::Interrupted),
                ..JobFilter::default()
            },
        )
        .expect("list");
        assert_eq!(interrupted.len(), 1);
    }

    #[test]
    fn bad_rows_are_refused() {
        let conn = conn();
        assert!(insert(&conn, &new_job(0, true)).is_err());
        let mut bad = new_job(2, true);
        bad.settings = json!([]);
        assert!(insert(&conn, &bad).is_err());
        insert(&conn, &new_job(2, true)).expect("insert");
        assert!(
            insert(&conn, &new_job(2, true)).is_err(),
            "ids never repeat"
        );
    }

    #[test]
    fn the_nearest_ids_are_by_distance_and_empty_for_no_rows() {
        let conn = conn();
        assert_eq!(nearest_ids(&conn, 5, 3).expect("none"), Vec::<u64>::new());
        for id in [2, 10, 11, 40] {
            insert(&conn, &new_job(id, false)).expect("insert");
        }
        assert_eq!(nearest_ids(&conn, 9, 3).expect("near"), [10, 11, 2]);
        assert_eq!(nearest_ids(&conn, 1000, 2).expect("near"), [40, 11]);
    }

    #[test]
    fn every_state_round_trips() {
        for state in JobState::ALL {
            assert_eq!(JobState::parse(state.as_str()), Some(state));
        }
        assert_eq!(JobState::parse("nope"), None);
    }
}
