//! Discovered parameters, read for the inventory (bn-1m2s, M6.5,
//! notes/m6-5-layout.md).
//!
//! A name `params discover` found is a lead of rule
//! `teapot_core::leads::params::DISCOVERED`, written by the lead store
//! ([`crate::leads`]); this module only reads those rows as the parameter
//! inventory groups them, by location and name. No table is added: the lead
//! holds the endpoint (`shape_key`, `host`, `method`, `template`), the point
//! (`point.location`, `point.inventory_name`, the name the inventory groups
//! the parameter by), the latest run's detail (`job`) and its evidence flows
//! (`lead_flows`).
//!
//! # Marks and marked rows
//!
//! - [`marks`] gives the discovery of each group of a page of the inventory
//!   (`params list` shows the group marked).
//! - [`only_discovered`] lists the groups that no flow carries (no `params`
//!   row of that location and name): they show as marked rows with no
//!   observed counts.
//! - A group is *observed* ([`Discovery::observed`]) when a node of the
//!   lead's own endpoint shape key carries it: traffic that later carried the
//!   name landed on the endpoint the discovery named.
//!
//! A lead in any state counts: a dismissed or promoted lead is still a
//! discovery.
//!
//! # Cost
//!
//! Each group is two small reads over the leads of the one rule (at most the
//! open leads' cap plus the dismissed ones) and one over their flows: the
//! work is bounded by the page. A read only.

use rusqlite::{Connection, OptionalExtension as _, params};
use teapot_core::flow::FlowId;
use teapot_core::leads::params::DISCOVERED;
use time::OffsetDateTime;

/// Leads one group lists at most (the whole count is beside them).
pub const MAX_LEADS_SHOWN: usize = 8;

/// Evidence flows one group lists at most (the whole count is beside them).
pub const MAX_EVIDENCE_SHOWN: usize = 16;

/// The endpoint of a group's latest discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// Its lead.
    pub lead: i64,
    /// Its shape key.
    pub shape_key: String,
    /// The scheme, when a flow of the lead still names it.
    pub scheme: Option<String>,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The method.
    pub method: String,
    /// The path template.
    pub template: String,
    /// The site map's node of this shape key, when a flow made one.
    pub node: Option<i64>,
}

/// What was discovered for one parameter group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// The location (`query`, `form`, `json`, `cookie`, `header`).
    pub location: String,
    /// The name as the inventory groups it.
    pub name: String,
    /// The leads, latest first, at most [`MAX_LEADS_SHOWN`].
    pub leads: Vec<i64>,
    /// How many leads there are.
    pub leads_total: u64,
    /// A node of a lead's own shape key carries this parameter.
    pub observed: bool,
    /// The job of the latest discovery.
    pub job: Option<u64>,
    /// When the latest discovery last saw it.
    pub last_at: OffsetDateTime,
    /// The latest discovery's evidence flows, at most
    /// [`MAX_EVIDENCE_SHOWN`], by id.
    pub evidence: Vec<FlowId>,
    /// How many evidence flows it has.
    pub evidence_total: u64,
    /// Its endpoint.
    pub example: Endpoint,
}

/// The groups that no flow carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnlyQuery<'a> {
    /// Only endpoints of this host (no case).
    pub host: Option<&'a str>,
    /// Only this location (`query`, ...).
    pub location: Option<&'a str>,
    /// Only names that contain this text (ASCII case-insensitive).
    pub name_contains: Option<&'a str>,
    /// Most groups.
    pub limit: usize,
    /// Groups to pass over first.
    pub offset: usize,
}

fn limit_of(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn time_of(nanos: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Most names [`names_at`] gives.
pub const MAX_NAMES_AT: usize = 1000;

/// bn-gcg6: the names discovered on an endpoint, as `(location, name)`, the
/// first ones first, whatever became of their leads.
///
/// # Errors
///
/// SQLite errors.
pub fn names_at(
    conn: &Connection,
    host: &str,
    port: u16,
    method: &str,
    template: &str,
) -> rusqlite::Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT json_extract(point, '$.location'), json_extract(point, '$.name') FROM leads \
         WHERE rule = ?1 AND host = ?2 AND port = ?3 AND method = ?4 AND template = ?5 \
         AND json_type(point, '$.location') = 'text' AND json_type(point, '$.name') = 'text' \
         ORDER BY id LIMIT ?6",
    )?;
    let rows = stmt.query_map(
        params![
            DISCOVERED,
            host,
            port,
            method,
            template,
            limit_of(MAX_NAMES_AT)
        ],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    rows.collect()
}

/// The leads of the rule as `(location, inventory name)` rows.
const GROUPED: &str = "WITH d AS (SELECT l.*, json_extract(l.point, '$.location') AS loc, \
     json_extract(l.point, '$.inventory_name') AS nm FROM leads AS l \
     WHERE l.rule = ?1 AND l.point IS NOT NULL)";

/// One lead of a group, as the group's read takes it.
#[derive(Debug, Clone)]
struct LeadRow {
    id: i64,
    shape_key: String,
    host: String,
    port: i64,
    method: String,
    template: String,
    last_at: i64,
    job: Option<i64>,
}

/// The discovery of `location` and `name`, when a lead of the rule says so;
/// `host` narrows it to one host's endpoints.
fn of_group(
    conn: &Connection,
    location: &str,
    name: &str,
    host: Option<&str>,
) -> rusqlite::Result<Option<Discovery>> {
    // bn-2tw3j: the work is bounded by a page, not by the leads kept: only
    // the first page of leads is read into memory (the latest first), the
    // whole count and "a node carries it" are each one query, and nothing
    // runs per lead. Dismissed and promoted leads count like open ones.
    let host = host.map(str::to_ascii_lowercase);
    let sql = format!(
        "{GROUPED} SELECT id, shape_key, host, port, method, template, last_at, \
         json_extract(detail, '$.job') FROM d \
         WHERE loc = ?2 AND nm = ?3 AND (?4 IS NULL OR host = ?4) \
         ORDER BY last_at DESC, id DESC LIMIT ?5"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows: Vec<LeadRow> = stmt
        .query_map(
            params![DISCOVERED, location, name, host, limit_of(MAX_LEADS_SHOWN)],
            |r| {
                Ok(LeadRow {
                    id: r.get(0)?,
                    shape_key: r.get(1)?,
                    host: r.get(2)?,
                    port: r.get(3)?,
                    method: r.get(4)?,
                    template: r.get(5)?,
                    last_at: r.get(6)?,
                    job: r.get(7)?,
                })
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    let Some(LeadRow {
        id: lead,
        shape_key,
        host: lead_host,
        port,
        method,
        template,
        last_at,
        job,
    }) = rows.first().cloned()
    else {
        return Ok(None);
    };
    let leads_total: i64 = conn
        .prepare_cached(&format!(
            "{GROUPED} SELECT count(*) FROM d \
             WHERE loc = ?2 AND nm = ?3 AND (?4 IS NULL OR host = ?4)"
        ))?
        .query_row(params![DISCOVERED, location, name, host], |r| r.get(0))?;
    let (evidence, evidence_total) = flows_of(conn, lead)?;
    let observed = conn
        .prepare_cached(&format!(
            "{GROUPED} SELECT EXISTS (SELECT 1 FROM d \
             JOIN sitemap_nodes AS n ON n.shape_key = d.shape_key \
             JOIN params AS p ON p.node = n.id \
             WHERE d.loc = ?2 AND d.nm = ?3 AND (?4 IS NULL OR d.host = ?4) \
             AND p.location = ?2 AND p.name = ?3)"
        ))?
        .query_row(params![DISCOVERED, location, name, host], |r| {
            r.get::<_, bool>(0)
        })?;
    let scheme = crate::leads::scheme_of(conn, lead)?;
    let node = conn
        .prepare_cached("SELECT id FROM sitemap_nodes WHERE shape_key = ?1")?
        .query_row([&shape_key], |r| r.get::<_, i64>(0))
        .optional()?;
    Ok(Some(Discovery {
        location: location.to_owned(),
        name: name.to_owned(),
        leads: rows.iter().map(|r| r.id).take(MAX_LEADS_SHOWN).collect(),
        leads_total: u64::try_from(leads_total).unwrap_or(0),
        observed,
        job: job.and_then(|j| u64::try_from(j).ok()),
        last_at: time_of(last_at),
        evidence,
        evidence_total,
        example: Endpoint {
            lead,
            shape_key,
            scheme,
            host: lead_host,
            port: u16::try_from(port).unwrap_or(0),
            method,
            template,
            node,
        },
    }))
}

/// The first [`MAX_EVIDENCE_SHOWN`] flows of lead `lead`, by id, and how
/// many it has.
fn flows_of(conn: &Connection, lead: i64) -> rusqlite::Result<(Vec<FlowId>, u64)> {
    let total: i64 = conn
        .prepare_cached("SELECT count(*) FROM lead_flows WHERE lead = ?1")?
        .query_row([lead], |r| r.get(0))?;
    let mut stmt =
        conn.prepare_cached("SELECT flow FROM lead_flows WHERE lead = ?1 ORDER BY flow LIMIT ?2")?;
    let rows = stmt.query_map(params![lead, limit_of(MAX_EVIDENCE_SHOWN)], |r| {
        r.get::<_, i64>(0)
    })?;
    let mut out = Vec::new();
    for row in rows {
        if let Some(flow) = FlowId::from_rowid(row?) {
            out.push(flow);
        }
    }
    Ok((out, u64::try_from(total).unwrap_or(0)))
}

/// The discovery of each of `groups` (`(location, name)`), in the same
/// order, `None` for a group nobody discovered. `host` narrows the leads to
/// one host's endpoints, as it narrows the inventory.
///
/// # Errors
///
/// SQLite errors.
pub fn marks(
    conn: &Connection,
    groups: &[(&str, &str)],
    host: Option<&str>,
) -> rusqlite::Result<Vec<Option<Discovery>>> {
    groups
        .iter()
        .map(|(location, name)| of_group(conn, location, name, host))
        .collect()
}

/// The groups a lead of the rule names that no `params` row carries (at
/// the host, when one is given), by location and name, one page.
///
/// # Errors
///
/// SQLite errors.
pub fn only_discovered(
    conn: &Connection,
    query: &OnlyQuery<'_>,
) -> rusqlite::Result<Vec<Discovery>> {
    let host = query.host.map(str::to_ascii_lowercase);
    let contains = query.name_contains.map(str::to_ascii_lowercase);
    let sql = format!(
        "{GROUPED} SELECT loc, nm FROM d \
         WHERE (?2 IS NULL OR host = ?2) AND (?3 IS NULL OR loc = ?3) \
         AND (?4 IS NULL OR instr(lower(nm), ?4) > 0) \
         AND NOT EXISTS (SELECT 1 FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node \
         WHERE p.location = d.loc AND p.name = d.nm AND (?2 IS NULL OR n.host = ?2)) \
         GROUP BY loc, nm ORDER BY loc, nm LIMIT ?5 OFFSET ?6"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let heads: Vec<(String, String)> = stmt
        .query_map(
            params![
                DISCOVERED,
                host,
                query.location,
                contains,
                limit_of(query.limit),
                limit_of(query.offset)
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::with_capacity(heads.len());
    for (location, name) in heads {
        if let Some(found) = of_group(conn, &location, &name, query.host)? {
            out.push(found);
        }
    }
    Ok(out)
}

/// How many groups the inventory has under the same filters as
/// `sitemap::param_groups`: where the marked rows of [`only_discovered`]
/// start in one list.
///
/// # Errors
///
/// SQLite errors.
pub fn observed_groups(
    conn: &Connection,
    host: Option<&str>,
    location: Option<&str>,
    name_contains: Option<&str>,
) -> rusqlite::Result<u64> {
    let host = host.map(str::to_ascii_lowercase);
    let contains = name_contains.map(str::to_ascii_lowercase);
    let n: i64 = conn
        .prepare_cached(
            "SELECT count(*) FROM (SELECT 1 FROM params AS p \
             JOIN sitemap_nodes AS n ON n.id = p.node \
             WHERE (?1 IS NULL OR n.host = ?1) AND (?2 IS NULL OR p.location = ?2) \
             AND (?3 IS NULL OR instr(lower(p.name), ?3) > 0) \
             GROUP BY p.location, p.name)",
        )?
        .query_row(params![host, location, contains], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

#[cfg(test)]
mod tests;
