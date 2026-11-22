//! `t.findings.list` and `t.findings.get` in the engine (plan 8.2,
//! m5-plan-fixes fix 16; bn-3jf5).
//!
//! Read only store reads on the job's task, through
//! `teapot_store::findings` (`list`, `get`, `evidence`) on a read-only
//! connection, after the store writers have written what they already
//! accepted (the wait `flows list` makes), so a finding a passive check
//! just recorded is found.
//!
//! What goes back is exactly what the store holds, as JSON
//! ([`teapot_lua::ops::OpValue::Json`]): the recorder redacts a finding's
//! detail and evidence notes before it writes them, so no credential value
//! is here, and nothing is added from a request or a response. `values =
//! true` changes nothing today for that reason: the store has no unredacted
//! value to give (the one place that would decide is [`values_wanted`]).
//!
//! - `List`: findings by id, oldest first, at most `limit`; the page asks
//!   for one more row to know whether more matched. `{ findings, cut,
//!   next }`; `next` is the last id returned when `cut`. Each finding has
//!   at most [`LIST_EVIDENCE`] evidence rows.
//! - `Get`: one finding with all its evidence (at most [`GET_EVIDENCE`]);
//!   an unknown id is `no-such-finding`.
//!
//! Owner: bn-3jf5.

use asupersync::Cx;
use serde_json::{Value, json};
use teapot_api::registry::CommandError;
use teapot_lua::api::findings::{FindingsFilter, FindingsOp, GET_EVIDENCE, LIST_EVIDENCE};
use teapot_lua::ops::{OpError, OpRequest, OpResult, OpValue};
use teapot_store::annotate::Connection;
use teapot_store::findings::{self as store, FindingQuery, FindingRow};
use teapot_store::open::{self, OpenError};

use crate::commands::flows::Settle;
use crate::commands::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;

/// Runs a `Findings` request against the engine's project.
///
/// # Errors
///
/// `no-such-finding`, an unreadable store, or not-available without an
/// engine (or for an operation that is not a findings one).
pub async fn run(_cx: &Cx, engine: Option<&EngineCtx>, request: OpRequest) -> OpResult {
    let Some(engine) = engine else {
        return Err(refusal(
            2,
            "not-available",
            "no engine is attached: the store cannot be read".to_owned(),
        ));
    };
    let OpRequest::Findings(op) = request else {
        return Err(refusal(
            1,
            "not-available",
            "not a findings operation".to_owned(),
        ));
    };
    // The same wait `flows list` makes in an engine.
    engine.settled().await;
    let conn = open_read(engine).map_err(|e| op_error(&e))?;
    read(&conn, &op).map_err(|e| op_error(&e))
}

fn open_read(ctx: &impl ProjectCtx) -> Result<Connection, CommandError> {
    let dir = existing(ctx)?;
    open::open_read(&dir).map_err(|e| match e {
        OpenError::NotFound { .. } => CommandError::system("project-unreadable", e.to_string())
            .with_fix("teapot projects init"),
        other => CommandError::system("project-unreadable", other.to_string())
            .with_fix("teapot projects verify"),
    })
}

fn op_error(error: &CommandError) -> OpError {
    refusal_with(
        i32::from(error.exit().code()),
        error.reason(),
        error.message().to_owned(),
        error.fix().map(str::to_owned),
    )
}

fn refusal(code: i32, reason: &str, message: String) -> OpError {
    refusal_with(code, reason, message, None)
}

fn refusal_with(code: i32, reason: &str, message: String, fix: Option<String>) -> OpError {
    OpError {
        code,
        reason: reason.to_owned(),
        message,
        fix,
    }
}

/// Whether the script asked for values. Today the answer changes nothing:
/// see the module doc. Kept as the one place a recorder that someday keeps
/// an unredacted value would be consulted (and audited, as a `t.sessions`
/// values read is).
const fn values_wanted(op: &FindingsOp) -> bool {
    match op {
        FindingsOp::List { values, .. } | FindingsOp::Get { values, .. } => *values,
    }
}

/// The answer to `op` from `conn`. The testable core of [`run`].
///
/// # Errors
///
/// `no-such-finding`, or SQLite failing.
pub fn read(conn: &Connection, op: &FindingsOp) -> Result<OpValue, CommandError> {
    let _ = values_wanted(op);
    match op {
        FindingsOp::List {
            filter,
            limit,
            after,
            ..
        } => list(conn, filter, *limit, *after),
        FindingsOp::Get { id, .. } => get(conn, *id),
    }
}

fn sql(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system(
        "project-unreadable",
        format!("the findings could not be read: {error}"),
    )
    .with_fix("teapot projects verify")
}

fn list(
    conn: &Connection,
    filter: &FindingsFilter,
    limit: u32,
    after: Option<i64>,
) -> Result<OpValue, CommandError> {
    let limit = limit as usize;
    let query = FindingQuery {
        severities: &filter.severities,
        min_severity: filter.min_severity,
        checks: &filter.checks,
        states: &filter.states,
        host: filter.host.as_deref(),
        job: filter.job,
        group: filter.group.as_deref(),
        after,
        // One more than asked, to know whether there is a next page.
        limit: limit + 1,
    };
    let mut rows = store::list(conn, &query).map_err(|e| sql(&e))?;
    let cut = rows.len() > limit;
    rows.truncate(limit);
    let next = cut.then(|| rows.last().map(|r| r.id.to_string())).flatten();
    let mut findings = Vec::with_capacity(rows.len());
    for row in &rows {
        findings.push(finding_json(conn, row, LIST_EVIDENCE as usize)?);
    }
    Ok(OpValue::Json(json!({
        "findings": findings,
        "cut": cut,
        "next": next,
    })))
}

fn get(conn: &Connection, id: i64) -> Result<OpValue, CommandError> {
    let row = store::get(conn, id).map_err(|e| sql(&e))?.ok_or_else(|| {
        CommandError::usage("no-such-finding", format!("there is no finding {id}"))
            .with_fix("teapot findings list")
    })?;
    Ok(OpValue::Json(finding_json(
        conn,
        &row,
        GET_EVIDENCE as usize,
    )?))
}

/// One finding as the stored row, with its evidence.
fn finding_json(
    conn: &Connection,
    row: &FindingRow,
    evidence: usize,
) -> Result<Value, CommandError> {
    let mut value = serde_json::to_value(row).map_err(|e| {
        CommandError::system(
            "project-unreadable",
            format!("a finding could not be read: {e}"),
        )
    })?;
    let rows = store::evidence(conn, row.id, evidence).map_err(|e| sql(&e))?;
    let rows = serde_json::to_value(rows).map_err(|e| {
        CommandError::system(
            "project-unreadable",
            format!("evidence could not be read: {e}"),
        )
    })?;
    if let Value::Object(map) = &mut value {
        map.insert("evidence".to_owned(), rows);
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
