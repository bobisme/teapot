//! Leads in `project.db` (plan 6.6, 9.6; tables `leads`, `lead_flows`,
//! `lead_dismissals` of `sql/v8_m5.sql`).
//!
//! # Writes
//!
//! As `crate::findings`: every write runs on the store writer's connection
//! (`CaptureHandle::run_on_writer`), and a function that takes `&mut
//! Connection` is one transaction.
//!
//! - [`raise`] inserts or merges a lead by its merge key
//!   (`teapot_core::findings::lead_key` of rule, shape key and point id) and
//!   links the flows it was raised on, at most [`MAX_LEAD_FLOWS`] per lead
//!   (a flow not in the store is skipped). A merged lead moves `last_at` and
//!   `seen`; its title, detail, weight and follow-up stay as first raised.
//!   A lead that a dismissal covers is stored `dismissed`, so a lead raised
//!   again after a dismissal, or first raised after it, stays hidden.
//! - [`dismiss`] stores a dismissal in one of three scopes
//!   (`DismissScope`: this lead, this rule on this endpoint, this rule
//!   everywhere) and marks the open leads it covers `dismissed`, in one
//!   transaction. A dismissal outlives the lead row.
//! - [`promote`] records the finding (`crate::findings::record`'s body) and
//!   marks the lead `promoted` with `promoted_finding`, in one transaction.
//! - [`close`] marks an open lead `dismissed` with a word why in its detail
//!   and stores no dismissal (bn-20fd8): what it said stopped being true, and
//!   nobody judged it. Raised again it is open again.
//! - [`set_ranks`] writes ranks (bn-2l53 computes them).
//!
//! As for findings, text and JSON are redacted by the caller (layout rule
//! 8); the follow-up is a `teapot ...` line with no credential.
//!
//! # Reads
//!
//! [`get`], [`get_by_key`], [`list`] (ranked: rank descending, then id;
//! filters: state, rule, host, shape; paged by [`LeadCursor`]),
//! [`flows_of`], [`has_lead`] (the Flows view marker), [`dismissals`].
//!
//! Owner: bn-2xvu (M5, notes/m5-layout.md).

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension as _, Row, params, params_from_iter};
use serde::Serialize;
use teapot_core::findings::{DismissScope, LeadKey, LeadSource, LeadState, PointRef, lead_key};
use teapot_core::flow::FlowId;
use time::OffsetDateTime;

use crate::findings::{
    FindingError, MAX_ENDPOINT_TEXT, MAX_NAME, MAX_PAGE, MAX_TITLE, Recorded, Report, bounded,
    flow_at, flow_rowid, json_at, name_at, named, nanos, object, point_at, point_parts, time_at,
    write_report,
};

#[cfg(test)]
mod tests;

/// Flows linked to one lead at most (its evidence and the TUI marker).
pub const MAX_LEAD_FLOWS: u64 = 32;

/// Flows one [`raise`] takes at most.
pub const MAX_FLOWS_PER_RAISE: usize = 64;

/// Ranks one [`set_ranks`] takes at most.
pub const MAX_RANKS: usize = 10_000;

/// What a lead write refused.
#[derive(Debug, thiserror::Error)]
pub enum LeadError {
    /// A value does not fit its column or its bound (the message names the
    /// field, never the value).
    #[error("{0}")]
    Invalid(String),
    /// No lead has this id.
    #[error("no lead {0}")]
    NotFound(i64),
    /// The finding of a promotion was refused.
    #[error(transparent)]
    Finding(FindingError),
    /// SQLite refused.
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    /// A JSON value could not be written.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl From<FindingError> for LeadError {
    fn from(e: FindingError) -> Self {
        match e {
            FindingError::Invalid(m) => Self::Invalid(m),
            FindingError::Sql(e) => Self::Sql(e),
            FindingError::Json(e) => Self::Json(e),
            e @ FindingError::JobNotRecorded(_) => Self::Finding(e),
        }
    }
}

/// A lead to raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLead {
    /// The rule's id (`lead.reflection`, `cross.session-diff`).
    pub rule: String,
    /// The endpoint shape key.
    pub shape_key: String,
    /// The endpoint's host.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// Its method.
    pub method: String,
    /// Its path template.
    pub template: String,
    /// The point, if the lead is about one.
    pub point: Option<PointRef>,
    /// One line (redacted).
    pub title: String,
    /// The rule's detail (a JSON object, redacted).
    pub detail: serde_json::Value,
    /// 1 to 10.
    pub weight: u8,
    /// The suggested next command: a `teapot ...` line with no credential.
    pub follow_up: Option<String>,
    /// What raised it.
    pub source: LeadSource,
    /// The flows it was raised on.
    pub flows: Vec<FlowId>,
    /// When, from the engine clock.
    pub at: OffsetDateTime,
}

impl NewLead {
    /// Its merge key.
    #[must_use]
    pub fn key(&self) -> LeadKey {
        lead_key(
            &self.rule,
            &self.shape_key,
            self.point.as_ref().map(|p| p.id.as_str()),
        )
    }
}

/// What [`raise`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Raised {
    /// The lead's row id.
    pub id: i64,
    /// Its merge key.
    pub key: LeadKey,
    /// True when this call made the row.
    pub new: bool,
    /// The state after the write: `dismissed` when a dismissal covers it.
    pub state: LeadState,
    /// Times raised, this one included.
    pub seen: u64,
    /// Flows newly linked.
    pub flows_linked: usize,
}

/// One stored lead.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LeadRow {
    /// The row id.
    pub id: i64,
    /// The rule.
    pub rule: String,
    /// The merge key.
    pub key: LeadKey,
    /// The endpoint shape key.
    pub shape_key: String,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The method.
    pub method: String,
    /// The path template.
    pub template: String,
    /// The point.
    pub point: Option<PointRef>,
    /// One line.
    pub title: String,
    /// The detail (a JSON object).
    pub detail: serde_json::Value,
    /// 1 to 10.
    pub weight: u8,
    /// The suggested next command.
    pub follow_up: Option<String>,
    /// The ranking score.
    pub rank: f64,
    /// What raised it.
    pub source: LeadSource,
    /// Open, dismissed, promoted.
    pub state: LeadState,
    /// The finding it became.
    pub promoted_finding: Option<i64>,
    /// Times raised.
    pub seen: u64,
    /// When first raised.
    pub first_at: OffsetDateTime,
    /// When last raised.
    pub last_at: OffsetDateTime,
}

/// What a dismissal hides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Target {
    /// This lead (its merge key).
    Lead(LeadKey),
    /// The rule on this endpoint (a shape key), every point.
    Endpoint(String),
    /// The rule everywhere.
    Rule,
}

impl Target {
    /// The scope it is stored as.
    #[must_use]
    pub const fn scope(&self) -> DismissScope {
        match self {
            Self::Lead(_) => DismissScope::Lead,
            Self::Endpoint(_) => DismissScope::Endpoint,
            Self::Rule => DismissScope::Rule,
        }
    }
}

/// A dismissal to store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dismissal {
    /// The rule it is about (every scope names one).
    pub rule: String,
    /// What it hides.
    pub target: Target,
    /// Why (may be empty).
    pub reason: String,
    /// When.
    pub at: OffsetDateTime,
}

impl Dismissal {
    /// The dismissal of `scope` that `leads dismiss <id> --scope` makes from
    /// lead `lead`.
    #[must_use]
    pub fn of_lead(
        lead: &LeadRow,
        scope: DismissScope,
        reason: impl Into<String>,
        at: OffsetDateTime,
    ) -> Self {
        let target = match scope {
            DismissScope::Lead => Target::Lead(lead.key.clone()),
            DismissScope::Endpoint => Target::Endpoint(lead.shape_key.clone()),
            DismissScope::Rule => Target::Rule,
        };
        Self {
            rule: lead.rule.clone(),
            target,
            reason: reason.into(),
            at,
        }
    }
}

/// What [`dismiss`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dismissed {
    /// False when the same dismissal was already stored (its first reason
    /// is kept).
    pub new: bool,
    /// Open leads it marked dismissed now.
    pub hidden: usize,
}

/// One stored dismissal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DismissalRow {
    /// The row id.
    pub id: i64,
    /// The dismissal.
    #[serde(flatten)]
    pub dismissal: Dismissal,
}

/// What [`promote`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Promoted {
    /// The lead.
    pub lead: i64,
    /// The finding it became.
    pub finding: Recorded,
}

/// Where a ranked page ends: the last row's rank and id.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LeadCursor {
    /// The last row's rank.
    pub rank: f64,
    /// The last row's id.
    pub id: i64,
}

/// What [`list`] selects. Empty slices and `None` select everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeadQuery<'a> {
    /// Only these states (`leads list` passes `[Open]` by default).
    pub states: &'a [LeadState],
    /// Only this rule.
    pub rule: Option<&'a str>,
    /// Only this host (any case).
    pub host: Option<&'a str>,
    /// Only this endpoint.
    pub shape_key: Option<&'a str>,
    /// Rows after this one in rank order.
    pub after: Option<LeadCursor>,
    /// Rows at most (at most [`MAX_PAGE`]; 0 means [`MAX_PAGE`]).
    pub limit: usize,
}

// ---------------------------------------------------------------------------
// Writes.

fn check_lead(lead: &NewLead) -> Result<(), LeadError> {
    named("rule", &lead.rule, MAX_NAME)?;
    named("shape key", &lead.shape_key, MAX_ENDPOINT_TEXT)?;
    bounded("host", &lead.host, MAX_ENDPOINT_TEXT)?;
    bounded("method", &lead.method, MAX_NAME)?;
    bounded("template", &lead.template, MAX_ENDPOINT_TEXT)?;
    named("title", &lead.title, MAX_TITLE)?;
    if !(1..=10).contains(&lead.weight) {
        return Err(LeadError::Invalid(format!(
            "weight {} is not 1 to 10",
            lead.weight
        )));
    }
    if let Some(f) = &lead.follow_up {
        bounded("follow-up", f, MAX_TITLE)?;
        if !f.starts_with("teapot ") {
            return Err(LeadError::Invalid(
                "a follow-up is a `teapot ...` command line".to_owned(),
            ));
        }
    }
    if lead.flows.len() > MAX_FLOWS_PER_RAISE {
        return Err(LeadError::Invalid(format!(
            "{} flows in one raise, at most {MAX_FLOWS_PER_RAISE}",
            lead.flows.len()
        )));
    }
    Ok(())
}

/// True when a stored dismissal covers a lead of `rule` on `shape_key`
/// with merge key `key`.
fn covered(conn: &Connection, rule: &str, shape_key: &str, key: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM lead_dismissals WHERE rule = ?1 AND (scope = 'rule' \
         OR (scope = 'endpoint' AND shape_key = ?2) OR (scope = 'lead' AND lead_key = ?3)))",
        params![rule, shape_key, key],
        |r| r.get(0),
    )
}

/// Whether [`raise`] would open `lead` again: it is dismissed and no stored
/// dismissal covers it, so [`close`] closed it and no person has judged it.
///
/// # Errors
///
/// SQLite errors.
pub fn opens_again(conn: &Connection, lead: &LeadRow) -> rusqlite::Result<bool> {
    Ok(lead.state == LeadState::Dismissed
        && !covered(conn, &lead.rule, &lead.shape_key, lead.key.as_str())?)
}

/// Raises `lead` (module docs, "Writes"), in one transaction.
///
/// # Errors
///
/// [`LeadError::Invalid`] for a value over its bound or a weight outside 1
/// to 10; SQLite errors. Nothing is written on an error.
pub fn raise(conn: &mut Connection, lead: &NewLead) -> Result<Raised, LeadError> {
    check_lead(lead)?;
    let key = lead.key();
    let (point_id, point) = point_parts(lead.point.as_ref())?;
    let detail = object("detail", &lead.detail)?;
    let tx = conn.transaction()?;
    let hidden = covered(&tx, &lead.rule, &lead.shape_key, key.as_str())?;
    let at = nanos(lead.at);
    let again = names_already(&tx, key.as_str(), &lead.flows)?;
    let (id, state, seen): (i64, String, i64) = tx.query_row(
        "INSERT INTO leads (rule, merge_key, shape_key, host, port, method, template, point_id, \
         point, title, detail, weight, follow_up, source, state, first_at, last_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, \
         CASE WHEN ?15 THEN 'dismissed' ELSE 'open' END, ?16, ?16) \
         ON CONFLICT (merge_key) DO UPDATE SET \
         seen = seen + NOT ?17, \
         first_at = min(first_at, excluded.first_at), \
         last_at = max(last_at, excluded.last_at), \
         detail = CASE WHEN state = 'dismissed' AND NOT ?15 THEN excluded.detail \
         ELSE detail END, \
         state = CASE WHEN state = 'open' AND ?15 THEN 'dismissed' \
         WHEN state = 'dismissed' AND NOT ?15 THEN 'open' ELSE state END \
         RETURNING id, state, seen",
        params![
            lead.rule,
            key.as_str(),
            lead.shape_key,
            lead.host,
            lead.port,
            lead.method,
            lead.template,
            point_id,
            point,
            lead.title,
            detail,
            lead.weight,
            lead.follow_up,
            lead.source.as_str(),
            hidden,
            at,
            again,
        ],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut linked_now: u64 = tx
        .query_row(
            "SELECT count(*) FROM lead_flows WHERE lead = ?1",
            [id],
            |r| r.get::<_, i64>(0),
        )?
        .try_into()
        .unwrap_or(u64::MAX);
    let mut linked = 0;
    for flow in &lead.flows {
        if linked_now >= MAX_LEAD_FLOWS {
            break;
        }
        let n = tx.execute(
            "INSERT OR IGNORE INTO lead_flows (lead, flow) SELECT ?1, id FROM flows WHERE id = ?2",
            params![id, flow_rowid(*flow)?],
        )?;
        linked += n;
        linked_now += u64::try_from(n).unwrap_or(0);
    }
    tx.commit()?;
    Ok(Raised {
        id,
        key,
        new: seen == 1 && !again,
        state: state
            .parse()
            .map_err(|_| LeadError::Invalid(format!("lead {id} has an unknown state")))?,
        seen: u64::try_from(seen).unwrap_or(0),
        flows_linked: linked,
    })
}

/// True when the lead of `key` names every one of `flows` already: they were
/// judged again (bn-3k31k), which is no new sighting. No flow is always new.
fn names_already(conn: &Connection, key: &str, flows: &[FlowId]) -> Result<bool, LeadError> {
    let mut known = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM lead_flows AS f JOIN leads AS l ON l.id = f.lead \
         WHERE l.merge_key = ?1 AND f.flow = ?2)",
    )?;
    for flow in flows {
        let named: bool = known.query_row(params![key, flow_rowid(*flow)?], |r| r.get(0))?;
        if !named {
            return Ok(false);
        }
    }
    Ok(!flows.is_empty())
}

/// The key of a lead's detail that says why [`close`] closed it.
pub const CLOSED: &str = "closed";

/// Closes lead `id` because it is no longer true (module docs, "Writes"),
/// inside the caller's transaction. True when it was open: a lead a person
/// dismissed or promoted stays as it is.
///
/// # Errors
///
/// SQLite errors.
pub fn close(conn: &Connection, id: i64, why: &str) -> rusqlite::Result<bool> {
    let closed = conn.execute(
        "UPDATE leads SET state = 'dismissed', detail = json_set(detail, '$.' || ?3, ?2) \
         WHERE id = ?1 AND state = 'open'",
        params![id, why, CLOSED],
    )?;
    Ok(closed > 0)
}

/// Stores `dismissal` and marks the open leads it covers dismissed, in one
/// transaction.
///
/// # Errors
///
/// [`LeadError::Invalid`] for a value over its bound; SQLite errors.
pub fn dismiss(conn: &mut Connection, dismissal: &Dismissal) -> Result<Dismissed, LeadError> {
    named("rule", &dismissal.rule, MAX_NAME)?;
    bounded("reason", &dismissal.reason, MAX_TITLE)?;
    let (lead_key, shape_key) = match &dismissal.target {
        Target::Lead(k) => (Some(k.as_str()), None),
        Target::Endpoint(s) => {
            named("shape key", s, MAX_ENDPOINT_TEXT)?;
            (None, Some(s.as_str()))
        }
        Target::Rule => (None, None),
    };
    let scope = dismissal.target.scope().as_str();
    let tx = conn.transaction()?;
    let new = tx.execute(
        "INSERT OR IGNORE INTO lead_dismissals (scope, rule, lead_key, shape_key, reason, at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            scope,
            dismissal.rule,
            lead_key,
            shape_key,
            dismissal.reason,
            nanos(dismissal.at)
        ],
    )? > 0;
    let hidden = tx.execute(
        "UPDATE leads SET state = 'dismissed' WHERE state = 'open' AND rule = ?1 \
         AND (?2 = 'rule' OR (?2 = 'endpoint' AND shape_key = ?4) \
         OR (?2 = 'lead' AND merge_key = ?3))",
        params![dismissal.rule, scope, lead_key, shape_key],
    )?;
    tx.commit()?;
    Ok(Dismissed { new, hidden })
}

/// Promotes lead `lead`: records `report` as a finding (as
/// `crate::findings::record`, with `note` as its note) and marks the lead
/// `promoted`, in one transaction.
///
/// # Errors
///
/// [`LeadError::NotFound`]; [`LeadError::Finding`] when the finding was
/// refused ([`FindingError::JobNotRecorded`]); [`LeadError::Invalid`];
/// SQLite errors. Nothing is written on an error.
pub fn promote(
    conn: &mut Connection,
    lead: i64,
    report: &Report<'_>,
    note: Option<&str>,
) -> Result<Promoted, LeadError> {
    if let Some(n) = note {
        bounded("note", n, MAX_TITLE)?;
    }
    let tx = conn.transaction()?;
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM leads WHERE id = ?1)",
        [lead],
        |r| r.get(0),
    )?;
    if !exists {
        return Err(LeadError::NotFound(lead));
    }
    let finding = write_report(&tx, report, &[], || {}).map_err(LeadError::from)?;
    if note.is_some() {
        tx.execute(
            "UPDATE findings SET note = ?2 WHERE id = ?1",
            params![finding.id, note],
        )?;
    }
    tx.execute(
        "UPDATE leads SET state = 'promoted', promoted_finding = ?2 WHERE id = ?1",
        params![lead, finding.id],
    )?;
    tx.commit()?;
    Ok(Promoted { lead, finding })
}

/// Writes `(lead id, rank)` pairs in one transaction; returns how many
/// leads there were.
///
/// # Errors
///
/// [`LeadError::Invalid`] for a rank that is not finite or more than
/// [`MAX_RANKS`] pairs; SQLite errors.
pub fn set_ranks(conn: &mut Connection, ranks: &[(i64, f64)]) -> Result<usize, LeadError> {
    if ranks.len() > MAX_RANKS {
        return Err(LeadError::Invalid(format!(
            "{} ranks in one write, at most {MAX_RANKS}",
            ranks.len()
        )));
    }
    if let Some((id, _)) = ranks.iter().find(|(_, r)| !r.is_finite()) {
        return Err(LeadError::Invalid(format!("lead {id}: rank is not finite")));
    }
    let tx = conn.transaction()?;
    let mut n = 0;
    {
        let mut stmt = tx.prepare_cached("UPDATE leads SET rank = ?2 WHERE id = ?1")?;
        for (id, rank) in ranks {
            n += stmt.execute(params![id, rank])?;
        }
    }
    tx.commit()?;
    Ok(n)
}

/// Replaces the detail and the linked flows of lead `id` with the latest
/// provenance, in one transaction (bn-1m2s). Returns the flows the lead was
/// linked to before.
///
/// [`raise`] keeps a merged lead's detail as first raised and never drops a
/// link. A lead whose evidence is one run's (the flows a `params discover`
/// run sent) needs the latest run's instead: a repeated run, or the same
/// name found again, says which job and which flows now show it. Only the
/// detail and the links change: the key, title, weight, state, `seen` and
/// times stay as [`raise`] left them, so a dismissal or a promotion holds.
/// At most [`MAX_LEAD_FLOWS`] flows are linked (a flow not in the store is
/// skipped). As for [`raise`], the caller redacts the detail.
///
/// # Errors
///
/// [`LeadError::NotFound`] when no lead has `id`; [`LeadError::Invalid`]
/// for a detail over its bound; SQLite errors. Nothing is written on an
/// error.
pub fn replace_evidence(
    conn: &mut Connection,
    id: i64,
    detail: &serde_json::Value,
    flows: &[FlowId],
) -> Result<Vec<FlowId>, LeadError> {
    let detail = object("detail", detail)?;
    let tx = conn.transaction()?;
    let before = {
        let mut stmt = tx.prepare("SELECT flow FROM lead_flows WHERE lead = ?1 ORDER BY flow")?;
        let rows = stmt.query_map([id], |r| r.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(flow) = u64::try_from(row?) {
                out.push(FlowId(flow));
            }
        }
        out
    };
    let changed = tx.execute(
        "UPDATE leads SET detail = ?2 WHERE id = ?1",
        params![id, detail],
    )?;
    if changed == 0 {
        return Err(LeadError::NotFound(id));
    }
    tx.execute("DELETE FROM lead_flows WHERE lead = ?1", [id])?;
    let mut linked: u64 = 0;
    for flow in flows {
        if linked >= MAX_LEAD_FLOWS {
            break;
        }
        let n = tx.execute(
            "INSERT OR IGNORE INTO lead_flows (lead, flow) SELECT ?1, id FROM flows WHERE id = ?2",
            params![id, flow_rowid(*flow)?],
        )?;
        linked += u64::try_from(n).unwrap_or(0);
    }
    tx.commit()?;
    Ok(before)
}

// ---------------------------------------------------------------------------
// Reads.

const LEAD_COLUMNS: &str = "id, rule, merge_key, shape_key, host, port, method, template, \
     point_id, point, title, detail, weight, follow_up, rank, source, state, promoted_finding, \
     seen, first_at, last_at";

fn lead_row(r: &Row<'_>) -> rusqlite::Result<LeadRow> {
    Ok(LeadRow {
        id: r.get(0)?,
        rule: r.get(1)?,
        key: name_at(r, 2)?,
        shape_key: r.get(3)?,
        host: r.get(4)?,
        port: r.get(5)?,
        method: r.get(6)?,
        template: r.get(7)?,
        point: point_at(r, 8, 9)?,
        title: r.get(10)?,
        detail: json_at(r, 11)?,
        weight: r.get(12)?,
        follow_up: r.get(13)?,
        rank: r.get(14)?,
        source: name_at(r, 15)?,
        state: name_at(r, 16)?,
        promoted_finding: r.get(17)?,
        seen: r.get::<_, i64>(18).map(|n| u64::try_from(n).unwrap_or(1))?,
        first_at: time_at(r, 19)?,
        last_at: time_at(r, 20)?,
    })
}

/// Lead `id`, if there is one.
///
/// # Errors
///
/// SQLite errors, and a row this build cannot read.
pub fn get(conn: &Connection, id: i64) -> rusqlite::Result<Option<LeadRow>> {
    conn.query_row(
        &format!("SELECT {LEAD_COLUMNS} FROM leads WHERE id = ?1"),
        [id],
        lead_row,
    )
    .optional()
}

/// The lead with merge key `key`, if there is one.
///
/// # Errors
///
/// As [`get`].
pub fn get_by_key(conn: &Connection, key: &LeadKey) -> rusqlite::Result<Option<LeadRow>> {
    conn.query_row(
        &format!("SELECT {LEAD_COLUMNS} FROM leads WHERE merge_key = ?1"),
        [key.as_str()],
        lead_row,
    )
    .optional()
}

/// The leads `query` selects, rank descending then id, at most
/// [`MAX_PAGE`]. The next page starts after the last row's
/// [`LeadCursor`].
///
/// # Errors
///
/// As [`get`].
pub fn list(conn: &Connection, query: &LeadQuery<'_>) -> rusqlite::Result<Vec<LeadRow>> {
    let mut wheres: Vec<String> = Vec::new();
    let mut params: Vec<Value> = Vec::new();
    let bind = |params: &mut Vec<Value>, v: Value| {
        params.push(v);
        format!("?{}", params.len())
    };
    if !query.states.is_empty() {
        let ps: Vec<String> = query
            .states
            .iter()
            .map(|s| bind(&mut params, Value::Text(s.as_str().to_owned())))
            .collect();
        wheres.push(format!("state IN ({})", ps.join(", ")));
    }
    if let Some(rule) = query.rule {
        let p = bind(&mut params, Value::Text(rule.to_owned()));
        wheres.push(format!("rule = {p}"));
    }
    if let Some(host) = query.host {
        let p = bind(&mut params, Value::Text(host.to_owned()));
        wheres.push(format!("host = {p}"));
    }
    if let Some(shape) = query.shape_key {
        let p = bind(&mut params, Value::Text(shape.to_owned()));
        wheres.push(format!("shape_key = {p}"));
    }
    if let Some(after) = query.after {
        let r = bind(&mut params, Value::Real(after.rank));
        let i = bind(&mut params, Value::Integer(after.id));
        wheres.push(format!("(rank < {r} OR (rank = {r} AND id > {i}))"));
    }
    let limit = if query.limit == 0 {
        MAX_PAGE
    } else {
        query.limit.min(MAX_PAGE)
    };
    let l = bind(
        &mut params,
        Value::Integer(i64::try_from(limit).unwrap_or(1)),
    );
    let wheres = if wheres.is_empty() {
        "1".to_owned()
    } else {
        wheres.join(" AND ")
    };
    let sql =
        format!("SELECT {LEAD_COLUMNS} FROM leads WHERE {wheres} ORDER BY rank DESC, id LIMIT {l}");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(params), lead_row)?;
    rows.collect()
}

/// The flows lead `lead` was raised on, by id, at most [`MAX_LEAD_FLOWS`].
///
/// # Errors
///
/// SQLite errors.
pub fn flows_of(conn: &Connection, lead: i64) -> rusqlite::Result<Vec<FlowId>> {
    let mut stmt =
        conn.prepare_cached("SELECT flow FROM lead_flows WHERE lead = ?1 ORDER BY flow LIMIT ?2")?;
    let rows = stmt.query_map(
        params![lead, i64::try_from(MAX_LEAD_FLOWS).unwrap_or(32)],
        |r| flow_at(r, 0),
    )?;
    rows.filter_map(Result::transpose).collect()
}

/// The scheme (`http`, `https`) of the lowest-id flow still linked to lead
/// `lead` that has one, or `None` when no such flow is left. A lead row keeps no
/// scheme; a promotion reads it from its evidence (bn-2l53).
///
/// # Errors
///
/// SQLite errors.
pub fn scheme_of(conn: &Connection, lead: i64) -> rusqlite::Result<Option<String>> {
    conn.prepare_cached(
        "SELECT f.scheme FROM lead_flows AS lf JOIN flows AS f ON f.id = lf.flow \
         WHERE lf.lead = ?1 AND f.scheme IS NOT NULL ORDER BY lf.flow LIMIT 1",
    )?
    .query_row([lead], |r| r.get::<_, String>(0))
    .optional()
}

/// True when flow `flow` has an open lead (the Flows view marker).
///
/// # Errors
///
/// SQLite errors.
pub fn has_lead(conn: &Connection, flow: FlowId) -> rusqlite::Result<bool> {
    let Some(id) = flow.to_rowid() else {
        return Ok(false);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM lead_flows AS lf JOIN leads AS l ON l.id = lf.lead \
         WHERE lf.flow = ?1 AND l.state = 'open')",
    )?;
    stmt.query_row([id], |r| r.get(0))
}

/// The flows among `flows` that have an open lead (the `has_lead` of a
/// `flows list` row, bn-2nmj): [`has_lead`] for a whole page in one
/// statement.
///
/// The mark has no column of its own: it is the join of `lead_flows` and an
/// open lead, so a dismissed or promoted lead no longer marks its flows, and
/// this answers from that join. The statement is driven by the ids given
/// (one `lead_flows_flow` search each); a project with no leads searches an
/// empty table and reads nothing else. A flow not in the store, or whose id
/// is not a row id, is not marked.
///
/// # Errors
///
/// SQLite errors.
pub fn flows_with_open_lead(
    conn: &Connection,
    flows: &[FlowId],
) -> rusqlite::Result<std::collections::BTreeSet<FlowId>> {
    let ids: Vec<i64> = flows.iter().filter_map(|f| f.to_rowid()).collect();
    if ids.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    let mut stmt = conn.prepare_cached(FLOWS_WITH_OPEN_LEAD)?;
    let ids = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_owned());
    let rows = stmt.query_map([ids], |r| r.get::<_, i64>(0))?;
    let mut marked = std::collections::BTreeSet::new();
    for id in rows {
        marked.extend(FlowId::from_rowid(id?));
    }
    Ok(marked)
}

/// The statement of [`flows_with_open_lead`]; its plan is tested. `CROSS
/// JOIN` pins the order SQLite would otherwise pick by guess: the ids given,
/// then the index on `lead_flows (flow)`, then the lead by its key.
pub(crate) const FLOWS_WITH_OPEN_LEAD: &str = "SELECT DISTINCT lf.flow \
     FROM json_each(?1) AS j \
     CROSS JOIN lead_flows AS lf ON lf.flow = j.value \
     CROSS JOIN leads AS l ON l.id = lf.lead AND l.state = 'open'";

/// The stored dismissals, oldest first, at most `limit` (and
/// [`MAX_PAGE`]).
///
/// # Errors
///
/// SQLite errors, and a row this build cannot read.
pub fn dismissals(conn: &Connection, limit: usize) -> rusqlite::Result<Vec<DismissalRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, scope, rule, lead_key, shape_key, reason, at FROM lead_dismissals \
         ORDER BY id LIMIT ?1",
    )?;
    let limit = i64::try_from(limit.min(MAX_PAGE)).unwrap_or(1);
    let rows = stmt.query_map([limit], |r| {
        let scope: DismissScope = name_at(r, 1)?;
        let target = match scope {
            DismissScope::Lead => Target::Lead(name_at(r, 3)?),
            DismissScope::Endpoint => Target::Endpoint(r.get(4)?),
            DismissScope::Rule => Target::Rule,
        };
        Ok(DismissalRow {
            id: r.get(0)?,
            dismissal: Dismissal {
                rule: r.get(2)?,
                target,
                reason: r.get(5)?,
                at: time_at(r, 6)?,
            },
        })
    })?;
    rows.collect()
}
