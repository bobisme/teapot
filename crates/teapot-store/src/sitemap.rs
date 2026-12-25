//! The site map and parameter inventory (plan 3.2, 6.6).
//!
//! # Tables (`sql/v6_m4.sql`)
//!
//! | Table | Rows |
//! |---|---|
//! | `sitemap_state` | the watermark: every flow at or below it has been folded |
//! | `sitemap_nodes` | one per endpoint shape (`teapot_core::shape::ShapeKey`) |
//! | `params` | one per node, location and name ([`teapot_core::shape::Param::shape_name`]) |
//!
//! # Behind the writer
//!
//! A [`Follower`] thread folds every flow (proxy, replay, crawl, script,
//! import) into the two tables, like the text indexer (`crate::index`): it
//! reads the flows above the watermark on its own connection, outside any
//! capture transaction, analyses each request with `teapot_core::shape`,
//! and builds a [`SitemapBatch`] of per-node changes. Writing that batch is
//! the store writer's job: it goes through the writer's job slot
//! ([`SitemapSink`], implemented for [`crate::queue::Sender`]) and is applied
//! between two capture batches, in its own short transaction, so there is
//! still one writing connection and the follower never holds capture up. It
//! paces its batches by the writer's load as the indexer does (25 % of the
//! writer's time while capture is active, 10 % while records wait), so it
//! never slows capture: under a saturated writer the backlog grows and is
//! shown in `proxy status` (`pending.sitemap_backlog`).
//!
//! # Watermark and crashes
//!
//! Flows are folded in id order. The rows of a batch and the new watermark
//! are written in one transaction, and the writer refuses a batch built on
//! another watermark ([`ApplyError::Stale`]), so a kill at any moment (a
//! `kill -9` in the middle of a batch included) loses the batch whole and
//! the next start folds it again: no count twice, nothing skipped. A project
//! from before schema version 6 starts at watermark 0, so its old flows are
//! folded from the first one (the automatic rebuild).
//!
//! A flow is folded once, when it is *ready*:
//!
//! - **final**: folded whole;
//! - **held at intercept** (`intercepted`: waiting on a person, for as long
//!   as they like): folded at once from its request alone. It makes or
//!   updates its node and parameters and counts in `count`, but adds no
//!   status and no content type, also when it completes later: a live site
//!   map may lack the status of a flow folded while held (a rebuild has
//!   it). So an operator holding one request never stalls the site map;
//! - **live** with its response head in and its request ended (a long
//!   WebSocket, a streamed response): folded while it runs, with its status;
//! - **live** with its response head in for [`PATIENCE`] and its request still
//!   open (bn-1z2hk): folded from its head alone, like a held one. The names in
//!   a body are part of the shape, so its body is waited for, but a stream open
//!   in both directions may have no end. Whether a request has ended is what
//!   was recorded of it, its body or its end without one: an HTTP/2 head does
//!   not say that none comes. (The proxy ends a request in the store before it
//!   records a response head, also one the server answered early, so none of
//!   its own flows waits here.)
//!
//! A live flow still waiting on its upstream is not ready and stops the
//! batch before it ([`FollowerStatus::waiting_on`], which never names a held
//! flow), so the watermark never passes an unfolded flow. That wait is
//! bounded by the engine's own timeouts: `[proxy] upstream-connect-timeout-secs`
//! (lookup, attempts and TLS) and `upstream-response-timeout-secs` (request
//! written to response head); then the flow ends in `error` and is folded.
//! Flows whose request is open wait side by side, each from its own response
//! head, so together they hold the map back no longer than one. A wall clock
//! that stands still would hold it for ever, so the follower also counts
//! [`PATIENCE`] on a clock that only runs forward, from when it first waited on
//! a flow with its head in: then one after another (th-2o4ci2).
//!
//! # What is folded
//!
//! - **Not folded at all:** flows tagged `browser-own` (the browser's own
//!   calls), `params discover` probes (origin `params-discover`, bn-2bvs:
//!   their names are guesses, not observations, and each batch would be a
//!   shape of its own), `token attack` controls and cases (origin
//!   `token-attack`, bn-1hvi: forged tokens, not observations),
//!   `malformed` and `passthrough` flows, flows with no destination or no
//!   request line.
//! - **Refused flows** (error text `refused (...)`) add 1 to `refused` of
//!   the node of their shape when that node exists by then (an earlier flow
//!   made it); they never make a node, never count, and add no parameter.
//! - **Challenged flows** (tag `challenge`, bn-175c) add 1 to `blocked`,
//!   never a status and never `count`; they make or update the node
//!   otherwise (first and last flow, origins, sessions, scope, parameters).
//! - **Every other flow** adds 1 to `count`, its status to `statuses` when
//!   it has one, its response media type to `content_types`, its origin
//!   and session, and each of its parameters.
//!
//! `count`, `refused` and `blocked` are apart: `count` is the flows that got
//! an answer of their own (or none, for a failed upstream). Sets
//! (`content_types`, `origins`, `sessions`) keep the [`MAX_SET`] smallest
//! values, `statuses` the [`MAX_STATUSES`] lowest codes, samples the first
//! [`MAX_SAMPLES`] distinct values: each rule gives the same rows whatever
//! the batch boundaries. Over flows that were final when folded, a rebuild,
//! a resume after a crash and a single pass all give identical rows (node
//! ids included). A flow folded while held or live can differ from its
//! final form (a held flow's status, a live flow's tags or end), so a
//! rebuild after such flows completed is the rows of their final form.
//!
//! # Keys and rebuilds
//!
//! A shape key is decided from one flow alone (`teapot_core::shape`) and is
//! stable within a key version (`s1-`). A build whose
//! `teapot_core::shape::KEY_VERSION` differs from the one the tables were
//! built with rebuilds the site map from watermark 0. `sitemap_state` has
//! no column for that version (and this bone adds no migration), so the
//! follower checks at start-up whether any stored key lacks the current
//! prefix ([`stale_keys`]: one index range, not a scan); if one does, it
//! empties both tables and sets the watermark to 0 in one transaction
//! ([`FollowerStatus::rebuilds`]).
//!
//! # Sample values
//!
//! Samples are credentials in waiting. A sample is never stored for a
//! sensitive parameter ([`sample_is_sensitive`]: every cookie, a header or
//! a name the export redaction rules call sensitive, `Authorization` and
//! `password`-like names among them, any JSON path segment so named, and a
//! value in which a secret format is found); [`SAMPLE_MASK`] is stored in
//! its place, so the inventory still shows the parameter exists. The rules
//! are the export redactor's (`crate::export::redact`), not new ones. Other
//! samples are stored as sent (the store is private, plan 13); outputs mask
//! them unless `--values` (bn-9y70, bn-ybs6).
//!
//! # Deleting flows
//!
//! `flows delete` sets `first_flow` and `last_flow` of nodes and `first_flow`
//! of parameters to NULL (`ON DELETE SET NULL`); counts are not decremented
//! (they say what was seen, not what is kept), and `projects verify` stays
//! clean. A rebuild after a delete counts only the flows that are left. A
//! batch never points at a flow deleted after it was read: the references
//! are written through `(SELECT id FROM flows WHERE id = ?)`.
//!
//! # Cost
//!
//! The writer's share: a batch of N flows over K nodes with P distinct
//! (node, location, name) parameters and R shapes of refused flows whose
//! node was not in the batch costs `4 + R + 2K + 2P` SQL statements at most
//! (`BEGIN`, the watermark read and write, `COMMIT`; one update per refused
//! shape; one select and one write per node and per parameter, and a
//! parameter of a node new in the batch costs one), independent of N: 200
//! flows of one endpoint cost as much as one. Pinned with SQLite's statement
//! trace (bn-1y28's method) by
//! `a_batch_costs_the_writer_4_plus_r_plus_2k_plus_2p_statements`.
//! The follower's share (its own connection):
//! one select for the flows of the batch, one body read for each request
//! with a body (at most [`teapot_core::shape::MAX_BODY`] + 1 bytes, decoded),
//! and one flow read per node for its scope flag. A batch holds at most
//! [`FollowerConfig::batch_flows`] flows, [`FollowerConfig::batch_body_bytes`]
//! body bytes and [`FollowerConfig::batch_params`] parameters (one flow more
//! at most).
//!
//! Measured (release, 12,000 flows from 8 threads over 200 shapes, a query
//! and a form body each, `throughput_with_and_without_the_follower`, on a
//! loaded 64-core machine, 2026-11-21): best of 5 without the follower
//! 20,057 flows/s, with it 19,609 flows/s (-2.2 %, inside the run-to-run
//! spread of 18,528 to 20,057 without it); about 72 batches of some 170
//! flows, 22 to 24 ms of writer time in all (0.3 ms a batch, 4 ms the
//! longest), and the follower caught up within 10 ms of capture stopping.
//!
//! Owner: bn-2de1 (M4, notes/m4-layout.md). The engine side (starting the
//! follower, its writer sink, its status line) is `teapot_engine::discovery`.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use teapot_core::filter::fields::REFUSED_PREFIX;
use teapot_core::flow::{FlowId, Headers, Origin};
use teapot_core::scope::Scope;
use teapot_core::shape::{self, Input, Location, Param};
use time::OffsetDateTime;

use crate::blob::{BlobConfig, BlobError, BlobStore};
use crate::export::redact::Redactor;
use crate::index::{SubmitError, WriterLoad};
use crate::lock::EngineLock;
use crate::open::{self, OpenError};
use crate::project::ProjectDir;
use crate::query::{BodyRead, FlowReader};
use crate::queue::{Intake, Sender};
use crate::record::{MessageKind, to_nanos};
use crate::writer::{Control, WriterJob};

/// How long after its response head a flow whose request is still open is
/// waited for (module docs, "Watermark and crashes").
pub const PATIENCE: Duration = Duration::from_secs(5);

/// What is stored in place of a sensitive sample: the export mask
/// (`crate::export::redact::MASK`), as text.
pub const SAMPLE_MASK: &str = "[REDACTED]";

/// Most distinct sample values kept per parameter (the schema checks it).
pub const MAX_SAMPLES: usize = 5;

/// Most values kept in each set of a node (`content_types`, `origins`,
/// `sessions`): the smallest ones in byte order.
pub const MAX_SET: usize = 16;

/// Longest value kept in a set, in bytes (longer ones are cut on a
/// character boundary).
pub const MAX_SET_ITEM: usize = 128;

/// Most GraphQL root fields (`query user`) kept for a node: the smallest
/// by text, as the sets above.
pub const MAX_FIELDS: usize = 256;

/// Most distinct status codes kept per node: the lowest ones.
pub const MAX_STATUSES: usize = 32;

/// The tag of the browser's own calls (`teapot_engine::browser::own_traffic`):
/// such flows are not folded.
pub const BROWSER_OWN_TAG: &str = "browser-own";

/// The tag of a challenged flow (bn-175c): counted as `blocked`.
pub const CHALLENGE_TAG: &str = "challenge";

/// The key prefix of this build (`s1-`).
#[must_use]
pub fn key_prefix() -> String {
    format!("s{}-", shape::KEY_VERSION)
}

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn u64_of(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn time_of(nanos: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

// ---------------------------------------------------------------------------
// Sensitive samples.

/// True when a sample of this parameter must not be stored.
///
/// Module docs, "Sample values": a cookie; a header, name or JSON path
/// segment that the export redaction rules call sensitive; or a value in
/// which they find a secret format. `name` is the parameter's name (for JSON
/// its path, `$.user.token`).
#[must_use]
pub fn sample_is_sensitive(location: Location, name: &str, value: &str) -> bool {
    let redactor = redactor();
    if location == Location::Cookie || redactor.is_sensitive_name(name.as_bytes()) {
        return true;
    }
    if location == Location::Json
        && name
            .split(['.', '[', ']', '"', '$'])
            .any(|segment| redactor.is_sensitive_name(segment.as_bytes()))
    {
        return true;
    }
    text_is_secret(value)
}

/// True when the export redaction rules find a secret in `text`.
///
/// bn-2u1k (review th-5saxbb): a secret format, a `Bearer` or `Basic`
/// credential, the value after a sensitive name, a `user:secret@` token:
/// the value half of [`sample_is_sensitive`]. `api infer` judges every
/// name, path segment, media type, session and host it takes from a flow by
/// it.
#[must_use]
pub fn text_is_secret(text: &str) -> bool {
    redactor().scrub(text.as_bytes()) != text.as_bytes()
}

fn redactor() -> &'static Redactor {
    static REDACTOR: std::sync::LazyLock<Redactor> = std::sync::LazyLock::new(Redactor::standard);
    &REDACTOR
}

/// The sample stored for `param`: its value, or [`SAMPLE_MASK`].
fn sample_of(param: &Param) -> String {
    if sample_is_sensitive(param.location, &param.name, &param.value)
        || sample_is_sensitive(param.location, &param.shape_name, &param.value)
    {
        SAMPLE_MASK.to_owned()
    } else {
        param.value.clone()
    }
}

/// `text` cut to at most `max` bytes on a character boundary.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

// ---------------------------------------------------------------------------
// Batches.

/// One parameter's change in a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParamDelta {
    location: &'static str,
    name: String,
    count: u64,
    /// Distinct, in the order first seen, at most [`MAX_SAMPLES`].
    samples: Vec<String>,
    first_flow: i64,
}

/// One node's change in a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeDelta {
    key: String,
    scheme: String,
    host: String,
    port: u16,
    method: String,
    template: String,
    operation: Option<String>,
    first_flow: i64,
    first_at: i64,
    last_flow: i64,
    last_at: i64,
    count: u64,
    refused: u64,
    blocked: u64,
    statuses: BTreeMap<u16, u64>,
    content_types: BTreeSet<String>,
    origins: BTreeSet<String>,
    sessions: BTreeSet<String>,
    /// The GraphQL root fields the node's requests selected (`query user`).
    graphql_fields: BTreeSet<String>,
    in_scope: Option<bool>,
    params: Vec<ParamDelta>,
    param_index: HashMap<(&'static str, String), usize>,
}

/// Site-map rows built by the follower, applied by the writer in one
/// transaction. Opaque outside this module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SitemapBatch {
    /// The watermark it was built on.
    from: u64,
    /// The watermark after it.
    to: u64,
    /// New and changed nodes, in the order their first flow came.
    nodes: Vec<NodeDelta>,
    /// Refused flows of shapes with no node in this batch yet, by key: they
    /// count only on a node that existed before the batch.
    refused_prior: Vec<(String, u64)>,
    /// Flows folded (counted, blocked or refused) and passed over.
    folded: u64,
    skipped: u64,
    /// The first flow not ready (live, no response yet), if the batch
    /// stopped at one.
    waiting_on: Option<u64>,
}

impl SitemapBatch {
    /// True when applying it would change nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.to == self.from
    }

    /// The watermark after it.
    #[must_use]
    pub const fn to(&self) -> u64 {
        self.to
    }

    /// Nodes it touches.
    #[must_use]
    pub const fn nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Distinct parameters it touches.
    #[must_use]
    pub fn params(&self) -> usize {
        self.nodes.iter().map(|n| n.params.len()).sum()
    }

    fn node_mut(&mut self, key: &str) -> Option<&mut NodeDelta> {
        self.nodes.iter_mut().find(|n| n.key == key)
    }
}

/// What applying a batch did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// Nodes inserted.
    pub nodes_added: u64,
    /// Nodes updated.
    pub nodes_updated: u64,
    /// Parameters inserted.
    pub params_added: u64,
    /// Parameters updated.
    pub params_updated: u64,
}

/// Why the writer did not apply a batch. Nothing was changed.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The watermark moved since the batch was built: refused so nothing is
    /// folded twice.
    #[error("the site map moved on: it is at {found}, the batch was built on {expected}")]
    Stale {
        /// The batch's starting point.
        expected: u64,
        /// The database's.
        found: u64,
    },
    /// SQLite failed; the transaction was rolled back.
    #[error("writing the site map: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// The site map's watermark: every flow at or below it has been folded.
///
/// # Errors
///
/// SQLite errors.
pub fn watermark(conn: &Connection) -> rusqlite::Result<u64> {
    let w: i64 = conn.query_row(
        "SELECT watermark FROM sitemap_state WHERE singleton = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(u64_of(w))
}

/// The newest flow id in the store (0 when there is none): the flow a
/// command that reads the site map waits for the follower to pass
/// ([`Progress::reached`], bn-1ohf).
///
/// # Errors
///
/// SQLite errors.
pub fn newest_flow(conn: &Connection) -> rusqlite::Result<u64> {
    let id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM flows", [], |r| r.get(0))?;
    Ok(u64_of(id))
}

/// True when a stored key does not start with `prefix` (normally
/// [`key_prefix`]): the tables were built by another key version and must
/// be rebuilt. One range on the unique index of `shape_key`.
///
/// # Errors
///
/// SQLite errors.
pub fn stale_keys(conn: &Connection, prefix: &str) -> rusqlite::Result<bool> {
    // Every key with the prefix sorts in [prefix, prefix with its last byte
    // raised); anything outside is another version.
    let mut upper = prefix.as_bytes().to_vec();
    if let Some(last) = upper.last_mut() {
        *last = last.saturating_add(1);
    }
    let upper = String::from_utf8_lossy(&upper).into_owned();
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sitemap_nodes WHERE shape_key < ?1) \
             OR EXISTS (SELECT 1 FROM sitemap_nodes WHERE shape_key >= ?2)",
        params![prefix, upper],
        |r| r.get(0),
    )
}

/// Empties both tables and sets the watermark to 0, in one transaction.
///
/// The next batches rebuild the site map from the first flow. Call on the
/// writer's connection ([`SitemapWork::reset`] through a [`SitemapSink`]) or,
/// with no engine, under the engine lock.
///
/// # Errors
///
/// [`ApplyError::Stale`] when the watermark is not `expected` (`None`: any),
/// SQLite errors.
pub fn reset(conn: &mut Connection, expected: Option<u64>) -> Result<(), ApplyError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found = watermark(&tx)?;
    if let Some(expected) = expected
        && expected != found
    {
        return Err(ApplyError::Stale { expected, found });
    }
    tx.execute("DELETE FROM params", [])?;
    tx.execute("DELETE FROM sitemap_nodes", [])?;
    tx.execute(
        "UPDATE sitemap_state SET watermark = 0 WHERE singleton = 1",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

/// Writes `batch` in its own `BEGIN IMMEDIATE` transaction (module docs,
/// "Cost"). Called on the writer thread between capture batches.
///
/// # Errors
///
/// [`ApplyError`]; nothing is written when it is returned.
pub fn apply_batch(conn: &mut Connection, batch: &SitemapBatch) -> Result<Applied, ApplyError> {
    apply_batch_with(conn, batch, || {})
}

/// [`apply_batch`] with `before_commit` run inside the transaction, after
/// every row and before `COMMIT` (the crash tests kill the process there).
fn apply_batch_with(
    conn: &mut Connection,
    batch: &SitemapBatch,
    before_commit: impl FnOnce(),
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
    {
        let mut refused = tx.prepare_cached(
            "UPDATE sitemap_nodes SET refused = refused + ?2 WHERE shape_key = ?1",
        )?;
        for (key, n) in &batch.refused_prior {
            refused.execute(params![key, i64_of(*n)])?;
        }
    }
    for node in &batch.nodes {
        apply_node(&tx, node, &mut applied)?;
    }
    tx.execute(
        "UPDATE sitemap_state SET watermark = ?1 WHERE singleton = 1",
        [i64_of(batch.to)],
    )?;
    before_commit();
    tx.commit()?;
    Ok(applied)
}

/// The stored sets of a node, as read back for a merge.
struct StoredSets {
    id: i64,
    statuses: String,
    content_types: String,
    origins: String,
    sessions: String,
    graphql_fields: Option<String>,
}

fn apply_node(
    tx: &Transaction<'_>,
    node: &NodeDelta,
    applied: &mut Applied,
) -> Result<(), ApplyError> {
    let stored: Option<StoredSets> = tx
        .prepare_cached(
            "SELECT id, statuses, content_types, origins, sessions, graphql_fields FROM sitemap_nodes \
             WHERE shape_key = ?1",
        )?
        .query_row([&node.key], |r| {
            Ok(StoredSets {
                id: r.get(0)?,
                statuses: r.get(1)?,
                content_types: r.get(2)?,
                origins: r.get(3)?,
                sessions: r.get(4)?,
                graphql_fields: r.get(5)?,
            })
        })
        .optional()?;
    match stored {
        None => insert_node(tx, node, applied),
        Some(stored) => update_node(tx, node, &stored, applied),
    }
}

/// A node new to the tables, and all its parameters.
fn insert_node(
    tx: &Transaction<'_>,
    node: &NodeDelta,
    applied: &mut Applied,
) -> Result<(), ApplyError> {
    let in_scope = node.in_scope.map(i64::from);
    {
        // The operation is part of the key, so it is written once, here.
        let id: i64 = tx
            .prepare_cached(
                "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, \
                 first_flow, last_flow, first_at, last_at, count, refused, blocked, statuses, \
                 content_types, origins, sessions, in_scope, operation, graphql_fields) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, (SELECT id FROM flows WHERE id = ?7), \
                 (SELECT id FROM flows WHERE id = ?8), ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                 ?17, ?18, ?19, ?20) RETURNING id",
            )?
            .query_row(
                params![
                    node.key,
                    node.scheme,
                    node.host,
                    node.port,
                    node.method,
                    node.template,
                    node.first_flow,
                    node.last_flow,
                    node.first_at,
                    node.last_at,
                    i64_of(node.count),
                    i64_of(node.refused),
                    i64_of(node.blocked),
                    statuses_json(&node.statuses),
                    set_json(&node.content_types),
                    set_json(&node.origins),
                    set_json(&node.sessions),
                    in_scope,
                    node.operation,
                    fields_json(&node.graphql_fields),
                ],
                |r| r.get(0),
            )?;
        applied.nodes_added += 1;
        let mut insert = tx.prepare_cached(
            "INSERT INTO params (node, location, name, count, samples, first_flow) \
             VALUES (?1, ?2, ?3, ?4, ?5, (SELECT id FROM flows WHERE id = ?6))",
        )?;
        for p in &node.params {
            insert.execute(params![
                id,
                p.location,
                p.name,
                i64_of(p.count),
                samples_json(&p.samples),
                p.first_flow,
            ])?;
            applied.params_added += 1;
        }
    }
    Ok(())
}

/// A node already stored: its counters and sets merged, its parameters
/// merged or added.
fn update_node(
    tx: &Transaction<'_>,
    node: &NodeDelta,
    stored: &StoredSets,
    applied: &mut Applied,
) -> Result<(), ApplyError> {
    let in_scope = node.in_scope.map(i64::from);
    let mut statuses = parse_statuses(&stored.statuses);
    merge_statuses(&mut statuses, &node.statuses);
    let content_types = merged_set(&stored.content_types, &node.content_types);
    let origins = merged_set(&stored.origins, &node.origins);
    let sessions = merged_set(&stored.sessions, &node.sessions);
    let mut graphql_fields = stored.graphql_fields.as_deref().map_or_default(parse_set);
    for field in &node.graphql_fields {
        fields_add(&mut graphql_fields, field);
    }
    tx.prepare_cached(
        "UPDATE sitemap_nodes SET last_flow = (SELECT id FROM flows WHERE id = ?2), last_at = ?3, \
         count = count + ?4, refused = refused + ?5, blocked = blocked + ?6, statuses = ?7, \
         content_types = ?8, origins = ?9, sessions = ?10, in_scope = ?11, graphql_fields = ?12 \
         WHERE id = ?1",
    )?
    .execute(params![
        stored.id,
        node.last_flow,
        node.last_at,
        i64_of(node.count),
        i64_of(node.refused),
        i64_of(node.blocked),
        statuses_json(&statuses),
        set_json(&content_types),
        set_json(&origins),
        set_json(&sessions),
        in_scope,
        fields_json(&graphql_fields),
    ])?;
    applied.nodes_updated += 1;
    let mut find = tx.prepare_cached(
        "SELECT samples FROM params WHERE node = ?1 AND location = ?2 AND name = ?3",
    )?;
    let mut insert = tx.prepare_cached(
        "INSERT INTO params (node, location, name, count, samples, first_flow) \
         VALUES (?1, ?2, ?3, ?4, ?5, (SELECT id FROM flows WHERE id = ?6))",
    )?;
    let mut update = tx.prepare_cached(
        "UPDATE params SET count = count + ?4, samples = ?5 \
         WHERE node = ?1 AND location = ?2 AND name = ?3",
    )?;
    for p in &node.params {
        let old: Option<String> = find
            .query_row(params![stored.id, p.location, p.name], |r| r.get(0))
            .optional()?;
        if let Some(old) = old {
            let mut samples = parse_samples(&old);
            merge_samples(&mut samples, &p.samples);
            update.execute(params![
                stored.id,
                p.location,
                p.name,
                i64_of(p.count),
                samples_json(&samples),
            ])?;
            applied.params_updated += 1;
        } else {
            insert.execute(params![
                stored.id,
                p.location,
                p.name,
                i64_of(p.count),
                samples_json(&p.samples),
                p.first_flow,
            ])?;
            applied.params_added += 1;
        }
    }
    Ok(())
}

// JSON columns. Each is written by this module only; a damaged value (a
// hostile file) is read as empty.

fn statuses_json(statuses: &BTreeMap<u16, u64>) -> String {
    let map: serde_json::Map<String, serde_json::Value> = statuses
        .iter()
        .map(|(code, n)| (code.to_string(), serde_json::Value::from(*n)))
        .collect();
    serde_json::Value::Object(map).to_string()
}

fn parse_statuses(text: &str) -> BTreeMap<u16, u64> {
    serde_json::from_str::<BTreeMap<String, u64>>(text)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(code, n)| code.parse::<u16>().ok().map(|c| (c, n)))
        .collect()
}

/// Adds `more` to `into`, keeping the [`MAX_STATUSES`] lowest codes.
fn merge_statuses(into: &mut BTreeMap<u16, u64>, more: &BTreeMap<u16, u64>) {
    for (code, n) in more {
        *into.entry(*code).or_insert(0) += n;
    }
    while into.len() > MAX_STATUSES {
        into.pop_last();
    }
}

fn set_json(set: &BTreeSet<String>) -> String {
    serde_json::Value::from(set.iter().cloned().collect::<Vec<_>>()).to_string()
}

/// The stored list of a node's GraphQL root fields; NULL when none was read.
fn fields_json(set: &BTreeSet<String>) -> Option<String> {
    (!set.is_empty()).then(|| set_json(set))
}

/// Adds a root field, keeping the [`MAX_FIELDS`] smallest.
fn fields_add(set: &mut BTreeSet<String>, value: &str) {
    set.insert(cut(value, MAX_SET_ITEM + 16));
    while set.len() > MAX_FIELDS {
        set.pop_last();
    }
}

fn parse_set(text: &str) -> BTreeSet<String> {
    serde_json::from_str::<Vec<String>>(text)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// Adds `value` to `set`, keeping the [`MAX_SET`] smallest values.
fn set_add(set: &mut BTreeSet<String>, value: &str) {
    set.insert(cut(value, MAX_SET_ITEM));
    while set.len() > MAX_SET {
        set.pop_last();
    }
}

fn merged_set(stored: &str, more: &BTreeSet<String>) -> BTreeSet<String> {
    let mut set = parse_set(stored);
    for v in more {
        set_add(&mut set, v);
    }
    set
}

fn samples_json(samples: &[String]) -> String {
    serde_json::Value::from(samples.to_vec()).to_string()
}

fn parse_samples(text: &str) -> Vec<String> {
    let mut out: Vec<String> = serde_json::from_str(text).unwrap_or_default();
    out.truncate(MAX_SAMPLES);
    out
}

/// Appends the values of `more` not in `into`, up to [`MAX_SAMPLES`].
fn merge_samples(into: &mut Vec<String>, more: &[String]) {
    for v in more {
        if into.len() >= MAX_SAMPLES {
            break;
        }
        if !into.contains(v) {
            into.push(v.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Building a batch (the follower's side).

/// How big a batch may grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    flows: usize,
    body_bytes: usize,
    params: usize,
}

/// A flow row as the follower reads it.
#[allow(clippy::struct_excessive_bools)] // One SQL row, column for column; the flags are independent.
struct FlowRow {
    id: i64,
    state: String,
    origin: String,
    scheme: Option<String>,
    host: Option<String>,
    port: Option<i64>,
    status: Option<i64>,
    res_content_type: Option<String>,
    error: Option<String>,
    session: Option<String>,
    started_at: i64,
    browser_own: bool,
    challenged: bool,
    method: Option<Vec<u8>>,
    target: Option<Vec<u8>>,
    headers: Option<Vec<u8>>,
    /// Its body is recorded, or that it ended without one.
    request_done: bool,
    /// When the response head of a live flow came.
    answered_at: Option<i64>,
    has_body: bool,
    /// bn-10kq: tagged [`AUTHZ_COMPARE_TAG`]: sent by `authz compare` as a
    /// candidate or a reference, so not its session's own traffic.
    compared: bool,
}

/// bn-10kq: the tag `authz compare` puts on every flow it sends.
///
/// It is `teapot_api::commands::authz_compare::TAG` (the store does not
/// depend on the api crate). Such a flow is folded like any other, but its session
/// is not added to the node's sessions seen: the comparison sent it as that
/// session to test access, so it says nothing about where the session's
/// own traffic went, which is what `authz matrix` reads the set for (an
/// endpoint seen only in alice's traffic that bob also gets).
pub const AUTHZ_COMPARE_TAG: &str = "authz-compare";

impl FlowRow {
    fn is_final(&self) -> bool {
        !matches!(self.state.as_str(), "live" | "intercepted")
    }

    /// Held at intercept: waiting on a person, folded from its request.
    fn held(&self) -> bool {
        self.state == "intercepted"
    }

    /// Module docs, "Watermark and crashes": final; held; or live with its
    /// response head in and its request ended, or waited for long enough:
    /// by the head's time, or `waited` out by the builder's own clock.
    fn ready(&self, now: i64, waited: bool) -> bool {
        self.is_final()
            || self.held()
            || (self.status.is_some()
                && self.method.is_some()
                && (self.request_done || waited || !self.just_answered(now)))
    }

    /// Whether the response head came within [`PATIENCE`] before `now`. Not
    /// when it lies ahead: a clock set back must not hold the map up.
    fn just_answered(&self, now: i64) -> bool {
        self.answered_at
            .and_then(|at| u128::try_from(now.saturating_sub(at)).ok())
            .is_some_and(|since| since < PATIENCE.as_nanos())
    }

    fn excluded(&self) -> bool {
        self.browser_own
            // bn-2bvs (notes/m6-5-layout.md, "Discovery probes are not
            // observations"): a `params discover` probe carries candidate
            // names the application never advertised; folded, each batch
            // would make a node of its own (the shape key has the names)
            // and add the guesses as parameters.
            || self.origin == Origin::ParamsDiscover.as_str()
            // bn-1hvi: a `token attack` control or case carries a forged
            // token; it is not how the application is used.
            || self.origin == Origin::TokenAttack.as_str()
            || matches!(self.state.as_str(), "malformed" | "passthrough")
            || self.method.is_none()
            || self.target.is_none()
            || self.host.is_none()
    }

    fn refused(&self) -> bool {
        self.error
            .as_deref()
            .is_some_and(|e| e.starts_with(REFUSED_PREFIX))
    }
}

const FLOWS_SQL: &str = "SELECT f.id, f.state, f.origin, f.scheme, f.host, f.port, f.status, \
     f.res_content_type, f.error, f.session, f.started_at, \
     EXISTS (SELECT 1 FROM flow_tags WHERE flow_id = f.id AND tag = 'browser-own'), \
     EXISTS (SELECT 1 FROM flow_tags WHERE flow_id = f.id AND tag = 'challenge'), \
     m.method, m.target, m.headers, \
     (m.body_hash IS NOT NULL OR m.body_done_at IS NOT NULL), \
     (m.body_hash IS NOT NULL AND coalesce(m.body_captured, 0) > 0), \
     EXISTS (SELECT 1 FROM flow_tags WHERE flow_id = f.id AND tag = 'authz-compare'), \
     CASE f.state WHEN 'live' THEN (SELECT coalesce(r.headers_done_at, r.started_at) \
     FROM messages AS r WHERE r.flow_id = f.id AND r.kind = 'response') END \
     FROM flows AS f LEFT JOIN messages AS m ON m.flow_id = f.id AND m.kind = 'request' \
     WHERE f.id > ?1 ORDER BY f.id LIMIT ?2";

fn read_rows(conn: &Connection, from: u64, limit: usize) -> rusqlite::Result<Vec<FlowRow>> {
    let mut stmt = conn.prepare_cached(FLOWS_SQL)?;
    let rows = stmt.query_map(
        params![i64_of(from), i64::try_from(limit).unwrap_or(i64::MAX)],
        |r| {
            Ok(FlowRow {
                id: r.get(0)?,
                state: r.get(1)?,
                origin: r.get(2)?,
                scheme: r.get(3)?,
                host: r.get(4)?,
                port: r.get(5)?,
                status: r.get(6)?,
                res_content_type: r.get(7)?,
                error: r.get(8)?,
                session: r.get(9)?,
                started_at: r.get(10)?,
                browser_own: r.get(11)?,
                challenged: r.get(12)?,
                method: r.get(13)?,
                target: r.get(14)?,
                headers: r.get(15)?,
                request_done: r.get(16)?,
                has_body: r.get(17)?,
                compared: r.get(18)?,
                answered_at: r.get(19)?,
            })
        },
    )?;
    rows.collect()
}

/// Reads flows and builds batches: the follower's side, on its own
/// connection. Public for the engine's tests and tools; the engine runs it
/// through [`Follower`].
pub struct Builder {
    reader: FlowReader,
    /// The flow it waits on for the end of its request, and since when.
    waits: Option<(i64, Instant)>,
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sitemap::Builder")
    }
}

/// What one build read, besides the batch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BuildInfo {
    newest: u64,
}

impl Builder {
    /// A builder over a connection and the project's blob store.
    #[must_use]
    pub fn new(conn: Connection, blobs: BlobStore) -> Self {
        Self {
            reader: FlowReader::new(conn, blobs),
            waits: None,
        }
    }

    /// Opens `dir` read-only.
    ///
    /// # Errors
    ///
    /// [`OpenError`] and [`BlobError`] as [`FollowerStartError`].
    pub fn open_read(dir: &ProjectDir) -> Result<Self, FollowerStartError> {
        Ok(Self::new(
            open::open_read(dir)?,
            BlobStore::open(dir, BlobConfig::default())?,
        ))
    }

    /// The connection (reads only).
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        self.reader.connection()
    }

    /// The next batch above the current watermark, with the default limits
    /// of [`FollowerConfig`]; `scope` answers the nodes' `in_scope` (none:
    /// NULL).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn next_batch(&mut self, scope: Option<Arc<Scope>>) -> rusqlite::Result<SitemapBatch> {
        let cfg = FollowerConfig::default();
        self.build(
            scope,
            cfg.limits(),
            OffsetDateTime::now_utc(),
            Instant::now(),
        )
        .map(|(b, _)| b)
    }

    fn build(
        &mut self,
        scope: Option<Arc<Scope>>,
        limits: Limits,
        now: OffsetDateTime,
        tick: Instant,
    ) -> rusqlite::Result<(SitemapBatch, BuildInfo)> {
        let now = to_nanos(now);
        let (from, newest, rows) = {
            // A short read transaction: rows only, no blob reads.
            let tx = self.reader.connection().unchecked_transaction()?;
            let from = watermark(&tx)?;
            let newest: i64 =
                tx.query_row("SELECT coalesce(max(id), 0) FROM flows", [], |r| r.get(0))?;
            let rows = read_rows(&tx, from, limits.flows)?;
            tx.commit()?;
            (from, u64_of(newest), rows)
        };
        let mut batch = SitemapBatch {
            from,
            to: from,
            ..SitemapBatch::default()
        };
        let mut body_bytes = 0usize;
        for row in &rows {
            let started = batch.folded + batch.skipped > 0;
            if started && (body_bytes >= limits.body_bytes || batch.params() >= limits.params) {
                break;
            }
            let since = self.waits.filter(|w| w.0 == row.id).map(|w| w.1);
            let waited = since.is_some_and(|at| tick.saturating_duration_since(at) >= PATIENCE);
            if !row.ready(now, waited) {
                batch.waiting_on = Some(u64_of(row.id));
                if row.status.is_some() && since.is_none() {
                    self.waits = Some((row.id, tick));
                }
                break;
            }
            if row.excluded() {
                batch.skipped += 1;
            } else {
                let body = if row.has_body {
                    self.request_body(row.id)
                } else {
                    Vec::new()
                };
                body_bytes += body.len();
                let analysed = catch_unwind(AssertUnwindSafe(|| analyse(row, &body)));
                match analysed {
                    Ok(Some(analysis)) => {
                        fold(&mut batch, row, &analysis);
                        batch.folded += 1;
                    }
                    Ok(None) => batch.skipped += 1,
                    Err(_) => {
                        tracing::error!(flow = row.id, "site map: shape analysis panicked");
                        batch.skipped += 1;
                    }
                }
            }
            batch.to = u64_of(row.id);
        }
        self.scope_flags(&mut batch, scope);
        Ok((batch, BuildInfo { newest }))
    }

    /// The request body, content-decoded, at most the shape module's cap and
    /// one byte (a longer JSON body gives no parameters, a form body the
    /// ones in that prefix). Unreadable: empty.
    fn request_body(&self, id: i64) -> Vec<u8> {
        let Some(flow) = FlowId::from_rowid(id) else {
            return Vec::new();
        };
        let read = BodyRead {
            decode: true,
            max_bytes: shape::MAX_BODY + 1,
        };
        match self.reader.read_body(flow, MessageKind::Request, read) {
            Ok(Some(body)) => body.bytes,
            Ok(None) => Vec::new(),
            Err(err) => {
                tracing::warn!(flow = id, error = %err, "site map: request body unreadable");
                Vec::new()
            }
        }
    }

    /// Sets each node's `in_scope` from its last flow in the batch.
    fn scope_flags(&mut self, batch: &mut SitemapBatch, scope: Option<Arc<Scope>>) {
        let Some(scope) = scope.filter(|s| !s.is_empty()) else {
            return;
        };
        self.reader.set_scope(scope);
        for node in &mut batch.nodes {
            node.in_scope = FlowId::from_rowid(node.last_flow)
                .and_then(|id| self.reader.id_in_scope(id).ok().flatten());
        }
    }
}

/// The shape and parameters of a row's request.
fn analyse(row: &FlowRow, body: &[u8]) -> Option<shape::Analysis> {
    let (Some(scheme), Some(host), Some(method), Some(target)) = (
        row.scheme.as_deref(),
        row.host.as_deref(),
        row.method.as_deref(),
        row.target.as_deref(),
    ) else {
        return None;
    };
    let port = row.port.and_then(|p| u16::try_from(p).ok())?;
    // A damaged header blob (hostile file) is read as no headers.
    let headers = row
        .headers
        .as_deref()
        .and_then(|h| Headers::from_blob(h).ok())
        .unwrap_or_default();
    let input = Input::new(method, scheme, host, port, target)
        .with_headers(&headers)
        .with_body(body);
    Some(shape::analyze(&input))
}

/// Folds one ready, not excluded row into `batch` (module docs, "What is
/// folded").
fn fold(batch: &mut SitemapBatch, row: &FlowRow, analysis: &shape::Analysis) {
    let key = analysis.shape.key().as_str();
    if row.refused() {
        if let Some(node) = batch.node_mut(key) {
            node.refused += 1;
        } else if let Some((_, n)) = batch.refused_prior.iter_mut().find(|(k, _)| k == key) {
            *n += 1;
        } else {
            batch.refused_prior.push((key.to_owned(), 1));
        }
        return;
    }
    if batch.node_mut(key).is_none() {
        let shape = &analysis.shape;
        batch.nodes.push(NodeDelta {
            key: key.to_owned(),
            scheme: shape.scheme().to_owned(),
            host: shape.host().to_owned(),
            port: shape.port(),
            method: shape.method().to_owned(),
            template: shape.template().to_owned(),
            operation: shape.operation().map(str::to_owned),
            first_flow: row.id,
            first_at: row.started_at,
            last_flow: row.id,
            last_at: row.started_at,
            count: 0,
            refused: 0,
            blocked: 0,
            statuses: BTreeMap::new(),
            content_types: BTreeSet::new(),
            origins: BTreeSet::new(),
            sessions: BTreeSet::new(),
            graphql_fields: BTreeSet::new(),
            in_scope: None,
            params: Vec::new(),
            param_index: HashMap::new(),
        });
    }
    let Some(node) = batch.node_mut(key) else {
        return;
    };
    node.last_flow = row.id;
    node.last_at = row.started_at;
    if row.challenged {
        node.blocked += 1;
    } else if row.held() {
        // Folded from its request alone; its status is never added.
        node.count += 1;
    } else {
        node.count += 1;
        if let Some(status) = row.status.and_then(|s| u16::try_from(s).ok()) {
            let one = BTreeMap::from([(status, 1)]);
            merge_statuses(&mut node.statuses, &one);
        }
        if let Some(ct) = row.res_content_type.as_deref().filter(|c| !c.is_empty()) {
            set_add(&mut node.content_types, ct);
        }
    }
    set_add(&mut node.origins, &row.origin);
    for field in &analysis.graphql_fields {
        fields_add(&mut node.graphql_fields, field);
    }
    // bn-10kq: a comparison's own sends are not their session's traffic.
    if let Some(session) = row
        .session
        .as_deref()
        .filter(|s| !s.is_empty() && !row.compared)
    {
        set_add(&mut node.sessions, session);
    }
    // Each (location, name) counts once per flow.
    let mut seen: BTreeSet<(&'static str, &str)> = BTreeSet::new();
    for p in &analysis.params {
        let loc = p.location.as_str();
        let first_in_flow = seen.insert((loc, p.shape_name.as_str()));
        let sample = sample_of(p);
        let slot = (loc, p.shape_name.clone());
        let i = if let Some(&i) = node.param_index.get(&slot) {
            i
        } else {
            node.params.push(ParamDelta {
                location: loc,
                name: p.shape_name.clone(),
                count: 0,
                samples: Vec::new(),
                first_flow: row.id,
            });
            node.param_index.insert(slot, node.params.len() - 1);
            node.params.len() - 1
        };
        if let Some(delta) = node.params.get_mut(i) {
            if first_in_flow {
                delta.count += 1;
            }
            merge_samples(&mut delta.samples, std::slice::from_ref(&sample));
        }
    }
}

// ---------------------------------------------------------------------------
// Where batches go.

/// One piece of work for the writer: a batch, or a reset for a rebuild.
#[derive(Debug, Clone)]
pub struct SitemapWork(Work);

#[derive(Debug, Clone)]
enum Work {
    Batch(Box<SitemapBatch>),
    Reset { expected: u64 },
}

impl SitemapWork {
    /// Applying `batch`.
    #[must_use]
    pub fn batch(batch: SitemapBatch) -> Self {
        Self(Work::Batch(Box::new(batch)))
    }

    /// Emptying the tables for a rebuild ([`reset`]), refused unless the
    /// watermark is still `expected`.
    #[must_use]
    pub const fn reset(expected: u64) -> Self {
        Self(Work::Reset { expected })
    }

    /// Does the work on `conn` (the writer's connection) and says how it
    /// went.
    #[must_use]
    pub fn run(self, conn: &mut Connection) -> SitemapReply {
        let started = Instant::now();
        let result = match self.0 {
            Work::Batch(batch) => apply_batch(conn, &batch),
            Work::Reset { expected } => reset(conn, Some(expected)).map(|()| Applied::default()),
        };
        SitemapReply {
            result,
            took: started.elapsed(),
        }
    }
}

/// The writer's answer to a piece of work.
#[derive(Debug)]
pub struct SitemapReply {
    /// What was written, or why not.
    pub result: Result<Applied, ApplyError>,
    /// Writer time it took.
    pub took: Duration,
}

/// Where the follower sends its work: the thread that owns the write
/// connection. Implemented for the writer's [`Sender`] (through its job
/// slot); the engine implements it to forward to the current writer.
pub trait SitemapSink: Send + 'static {
    /// Leaves `work` for the writer; the reply arrives on the receiver. A
    /// dropped sender means the writer stopped before running it.
    ///
    /// # Errors
    ///
    /// [`SubmitError`].
    fn submit(&self, work: SitemapWork) -> Result<Receiver<SitemapReply>, SubmitError>;

    /// How busy the writer is with capture.
    fn writer_load(&self) -> WriterLoad;
}

impl SitemapSink for Sender {
    fn submit(&self, work: SitemapWork) -> Result<Receiver<SitemapReply>, SubmitError> {
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        let job = WriterJob::new(move |conn: &mut Connection, _| {
            // The follower may have stopped waiting; that is fine.
            let _ = reply.try_send(work.run(conn));
            crate::writer::WriterJobOutcome::no_flow_change(())
        });
        match self.shared.request(Control::Job(job)) {
            Ok(()) => Ok(rx),
            Err(_) if matches!(self.shared.intake(), Intake::Open) => Err(SubmitError::Busy),
            Err(_) => Err(SubmitError::WriterGone),
        }
    }

    fn writer_load(&self) -> WriterLoad {
        crate::index::IndexSink::writer_load(self)
    }
}

/// Where the follower takes the scope from, for `in_scope`.
pub trait ScopeSource: Send + 'static {
    /// The scope now; `None` or an empty scope: `in_scope` is left NULL.
    fn scope(&self) -> Option<Arc<Scope>>;
}

impl<F: Fn() -> Option<Arc<Scope>> + Send + 'static> ScopeSource for F {
    fn scope(&self) -> Option<Arc<Scope>> {
        self()
    }
}

// ---------------------------------------------------------------------------
// The follower thread.

/// The follower's settings. The defaults suit an engine; tests shrink them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowerConfig {
    /// Flows per batch at most. Default 200.
    pub batch_flows: usize,
    /// Request body bytes read per batch before it is closed. Default 4 MiB.
    pub batch_body_bytes: usize,
    /// Distinct parameters per batch before it is closed. Default 4,096.
    pub batch_params: usize,
    /// How often an idle follower looks for new flows. Default 200 ms.
    pub poll_interval: Duration,
    /// Share of the writer's time while capture is active, percent. Default 25.
    pub active_share_percent: u32,
    /// Share while capture records wait, percent. Default 10.
    pub saturated_share_percent: u32,
    /// Longest pause before retrying after an error. Default 5 s.
    pub retry_max: Duration,
}

impl Default for FollowerConfig {
    fn default() -> Self {
        Self {
            batch_flows: 200,
            batch_body_bytes: 4 * 1024 * 1024,
            batch_params: 4096,
            poll_interval: Duration::from_millis(200),
            active_share_percent: 25,
            saturated_share_percent: 10,
            retry_max: Duration::from_secs(5),
        }
    }
}

/// An unusable [`FollowerConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("site-map follower setting {field} is out of range: {why}")]
pub struct BadFollowerConfig {
    /// The setting.
    pub field: &'static str,
    /// The rule it breaks.
    pub why: &'static str,
}

impl FollowerConfig {
    /// Checks the ranges.
    ///
    /// # Errors
    ///
    /// [`BadFollowerConfig`] naming the first setting out of range.
    pub const fn validate(&self) -> Result<(), BadFollowerConfig> {
        const fn bad(field: &'static str, why: &'static str) -> Result<(), BadFollowerConfig> {
            Err(BadFollowerConfig { field, why })
        }
        if self.batch_flows == 0 || self.batch_flows > 100_000 {
            return bad("batch_flows", "1 to 100000");
        }
        if self.batch_body_bytes == 0 || self.batch_params == 0 {
            return bad("batch_body_bytes/batch_params", "at least 1");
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

    const fn limits(&self) -> Limits {
        Limits {
            flows: self.batch_flows,
            body_bytes: self.batch_body_bytes,
            params: self.batch_params,
        }
    }
}

/// What the follower is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowerState {
    /// Started, nothing read yet.
    Starting,
    /// Working through a backlog.
    Folding,
    /// Nothing above the watermark.
    CaughtUp,
    /// Stopped at a flow that is not ready ([`FollowerStatus::waiting_on`]).
    Waiting,
    /// The writer is not accepting work (capture stopped); retrying.
    WriterUnavailable,
    /// The last round failed; retrying ([`FollowerStatus::last_error`]).
    Retrying,
    /// Stopped.
    Stopped,
}

impl FollowerState {
    /// The name for status output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Folding => "folding",
            Self::CaughtUp => "caught_up",
            Self::Waiting => "waiting",
            Self::WriterUnavailable => "writer_unavailable",
            Self::Retrying => "retrying",
            Self::Stopped => "stopped",
        }
    }
}

/// The follower's numbers for `proxy status` (`pending.sitemap_backlog` is
/// [`FollowerStatus::backlog_flows`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowerStatus {
    /// State.
    pub state: FollowerState,
    /// Every flow at or below this has been folded.
    pub watermark: u64,
    /// The newest committed flow seen.
    pub newest_flow: u64,
    /// Flows above the watermark. Refreshed at most every 500 ms.
    pub backlog_flows: u64,
    /// The first flow above the watermark that is not ready yet, when the
    /// follower is held at it.
    pub waiting_on: Option<u64>,
    /// Flows folded since start (counted, blocked or refused).
    pub folded_flows: u64,
    /// Flows passed over since start (excluded, or no request to read).
    pub skipped_flows: u64,
    /// Batches the writer applied.
    pub batches: u64,
    /// Rebuilds from watermark 0 because stored keys were of another
    /// version.
    pub rebuilds: u64,
    /// Writer time of the last batch, and the longest.
    pub last_batch: Duration,
    /// See [`FollowerStatus::last_batch`].
    pub max_batch: Duration,
    /// Writer time of every batch so far.
    pub writer_time: Duration,
    /// Times a batch waited because of the writer's load.
    pub deferred: u64,
    /// Rounds that failed.
    pub errors: u64,
    /// Why the last one failed.
    pub last_error: Option<String>,
}

impl Default for FollowerStatus {
    fn default() -> Self {
        Self {
            state: FollowerState::Starting,
            watermark: 0,
            newest_flow: 0,
            backlog_flows: 0,
            waiting_on: None,
            folded_flows: 0,
            skipped_flows: 0,
            batches: 0,
            rebuilds: 0,
            last_batch: Duration::ZERO,
            max_batch: Duration::ZERO,
            writer_time: Duration::ZERO,
            deferred: 0,
            errors: 0,
            last_error: None,
        }
    }
}

/// The follower could not start.
#[derive(Debug, thiserror::Error)]
pub enum FollowerStartError {
    /// The settings are unusable.
    #[error(transparent)]
    Config(#[from] BadFollowerConfig),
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
    #[error("cannot start the site-map follower thread: {0}")]
    Spawn(#[source] std::io::Error),
}

#[derive(Debug, Default)]
struct Shared {
    status: Mutex<FollowerStatus>,
    stop: AtomicBool,
    wake: Condvar,
    sleep: Mutex<()>,
    /// Tasks waiting in [`Progress::reached`]; woken when the watermark
    /// moves or the follower ends.
    waiters: Mutex<Vec<Waker>>,
}

impl Shared {
    /// Wakes every task waiting for the watermark (call after the status
    /// changed, not while holding its lock).
    fn moved(&self) {
        let waiters =
            std::mem::take(&mut *self.waiters.lock().unwrap_or_else(PoisonError::into_inner));
        for waker in waiters {
            waker.wake();
        }
    }

    fn status(&self) -> std::sync::MutexGuard<'_, FollowerStatus> {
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

/// The running follower. Dropping it stops it and waits.
#[derive(Debug)]
pub struct Follower {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Follower {
    /// Opens a connection (proof of being the engine: the held lock) and the
    /// blob store for reading, and starts the `teapot-sitemap` thread, which
    /// sends its work to `sink` and takes the scope from `scope`.
    ///
    /// # Errors
    ///
    /// [`FollowerStartError`].
    pub fn start(
        dir: &ProjectDir,
        lock: &EngineLock,
        sink: impl SitemapSink,
        scope: impl ScopeSource,
        config: FollowerConfig,
    ) -> Result<Self, FollowerStartError> {
        config.validate()?;
        let conn = open::open_write(dir, lock)?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        let blobs = BlobStore::open(dir, BlobConfig::default())?;
        let shared = Arc::new(Shared::default());
        let run = Run {
            builder: Builder::new(conn, blobs),
            sink: Box::new(sink),
            scope: Box::new(scope),
            config,
            shared: Arc::clone(&shared),
            key_prefix: key_prefix(),
            checked_keys: false,
            backlog_at: None,
            last_batch: None,
            batches_since_checkpoint: 0,
            last_checkpoint: Instant::now(),
        };
        let thread = std::thread::Builder::new()
            .name("teapot-sitemap".to_owned())
            .spawn(move || run.run())
            .map_err(FollowerStartError::Spawn)?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// The numbers for `proxy status`.
    #[must_use]
    pub fn status(&self) -> FollowerStatus {
        self.shared.status().clone()
    }

    /// A handle to wait for the watermark with (bn-1ohf); it outlives the
    /// follower and then answers "not reached".
    #[must_use]
    pub fn progress(&self) -> Progress {
        Progress(Arc::clone(&self.shared))
    }

    /// Asks the follower to stop, without waiting. Work with the writer is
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
            tracing::error!("the site-map follower thread panicked");
        }
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.join();
    }
}

/// A way to wait for the site map to catch up (bn-1ohf), from
/// [`Follower::progress`]: the same condition the follower's own status
/// shows (the watermark), as a future instead of a poll.
#[derive(Debug, Clone)]
pub struct Progress(Arc<Shared>);

impl Progress {
    /// Every flow at or below this has been folded.
    #[must_use]
    pub fn watermark(&self) -> u64 {
        self.0.status().watermark
    }

    /// Resolves to true once the watermark is at or above `flow` (every
    /// flow up to it is folded), or to false when the follower has ended
    /// first. It has no bound of its own: the caller bounds it (a flow still
    /// waiting on its upstream holds the watermark, `waiting_on`).
    pub fn reached(&self, flow: u64) -> impl Future<Output = bool> + Send + use<> {
        Reached {
            shared: Arc::clone(&self.0),
            flow,
        }
    }
}

struct Reached {
    shared: Arc<Shared>,
    flow: u64,
}

impl Reached {
    fn state(&self) -> Option<bool> {
        let s = self.shared.status();
        if s.watermark >= self.flow {
            Some(true)
        } else if s.state == FollowerState::Stopped {
            Some(false)
        } else {
            None
        }
    }
}

impl Future for Reached {
    type Output = bool;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
        if let Some(done) = self.state() {
            return Poll::Ready(done);
        }
        {
            let mut waiters = self
                .shared
                .waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                waiters.push(cx.waker().clone());
            }
        }
        // A move between the first look and the registration found no
        // waker to wake; it is visible now.
        self.state().map_or(Poll::Pending, Poll::Ready)
    }
}

/// How often the backlog count is refreshed.
const BACKLOG_REFRESH: Duration = Duration::from_millis(500);
/// How often the follower runs a passive checkpoint after writing.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(1);
/// How long one wait for the writer's reply lasts before checking stop.
const REPLY_POLL: Duration = Duration::from_millis(100);
/// Pause after the writer's job slot was busy.
const BUSY_PAUSE: Duration = Duration::from_millis(5);

struct Run {
    builder: Builder,
    sink: Box<dyn SitemapSink>,
    scope: Box<dyn ScopeSource>,
    config: FollowerConfig,
    shared: Arc<Shared>,
    /// The key prefix of this build; a stored key without it means rebuild.
    key_prefix: String,
    checked_keys: bool,
    backlog_at: Option<Instant>,
    /// The last batch: when the writer finished it and how long it took.
    last_batch: Option<(Instant, Duration)>,
    batches_since_checkpoint: u64,
    last_checkpoint: Instant,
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
    #[error("the writer stopped before applying the work")]
    NoReply,
}

enum Round {
    Idle,
    Progress,
    Stopped,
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
                            FollowerState::WriterUnavailable
                        }
                        _ => FollowerState::Retrying,
                    };
                    let again_now = matches!(err, RoundError::Apply(ApplyError::Stale { .. }));
                    self.failed(state, &err.to_string());
                    if again_now {
                        None
                    } else {
                        backoff = (backoff * 2).min(self.config.retry_max);
                        Some(backoff)
                    }
                }
                Err(_) => {
                    self.failed(FollowerState::Retrying, "the follower panicked in a round");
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
        self.shared.status().state = FollowerState::Stopped;
        self.shared.moved();
    }

    fn failed(&self, state: FollowerState, why: &str) {
        tracing::warn!(error = why, "site-map follower round failed");
        let mut s = self.shared.status();
        s.state = state;
        s.errors += 1;
        s.last_error = Some(why.to_owned());
    }

    /// A passive checkpoint after writes, as the indexer does: the writer's
    /// checkpoints follow capture commits only.
    fn checkpoint(&mut self, force: bool) {
        if self.batches_since_checkpoint == 0
            || (!force && self.last_checkpoint.elapsed() < CHECKPOINT_EVERY)
        {
            return;
        }
        if let Err(err) =
            self.builder
                .connection()
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| r.get::<_, i64>(0))
        {
            tracing::warn!(error = %err, "site-map follower: passive WAL checkpoint failed");
        }
        self.batches_since_checkpoint = 0;
        self.last_checkpoint = Instant::now();
    }

    fn round(&mut self) -> Result<Round, RoundError> {
        if !self.checked_keys {
            let conn = self.builder.connection();
            if stale_keys(conn, &self.key_prefix)? {
                let expected = watermark(conn)?;
                tracing::info!(
                    prefix = %self.key_prefix,
                    "site map: stored keys are of another version; rebuilding from the first flow"
                );
                match self.send(&SitemapWork::reset(expected))? {
                    None => return Ok(Round::Stopped),
                    Some(reply) => {
                        reply.result?;
                    }
                }
                self.shared.status().rebuilds += 1;
            }
            self.checked_keys = true;
        }
        self.refresh_backlog()?;
        let (batch, info) = self.builder.build(
            self.scope.scope(),
            self.config.limits(),
            OffsetDateTime::now_utc(),
            Instant::now(),
        )?;
        {
            let mut s = self.shared.status();
            s.watermark = batch.from;
            s.newest_flow = info.newest;
            s.waiting_on = batch.waiting_on;
        }
        self.shared.moved();
        if batch.is_empty() {
            self.shared.status().state = if batch.waiting_on.is_some() {
                FollowerState::Waiting
            } else {
                FollowerState::CaughtUp
            };
            return Ok(Round::Idle);
        }
        self.shared.status().state = FollowerState::Folding;
        if !self.pace() {
            return Ok(Round::Stopped);
        }
        let (to, folded, skipped) = (batch.to, batch.folded, batch.skipped);
        let Some(reply) = self.send(&SitemapWork::batch(batch))? else {
            return Ok(Round::Stopped);
        };
        self.last_batch = Some((Instant::now(), reply.took));
        reply.result?;
        self.batches_since_checkpoint += 1;
        let mut s = self.shared.status();
        s.watermark = to;
        s.backlog_flows = s.newest_flow.saturating_sub(to);
        s.folded_flows += folded;
        s.skipped_flows += skipped;
        s.batches += 1;
        s.last_batch = reply.took;
        s.max_batch = s.max_batch.max(reply.took);
        s.writer_time += reply.took;
        s.last_error = None;
        drop(s);
        self.shared.moved();
        Ok(Round::Progress)
    }

    /// Hands `work` to the writer and waits for its reply. `None` when stop
    /// was asked meanwhile.
    fn send(&self, work: &SitemapWork) -> Result<Option<SitemapReply>, RoundError> {
        let rx = loop {
            match self.sink.submit(work.clone()) {
                Ok(rx) => break rx,
                // Another job (a delete, an annotation) has the slot.
                Err(SubmitError::Busy) => {
                    if self.shared.sleep(BUSY_PAUSE) {
                        return Ok(None);
                    }
                }
                Err(err) => return Err(err.into()),
            }
        };
        loop {
            match rx.recv_timeout(REPLY_POLL) {
                Ok(reply) => return Ok(Some(reply)),
                Err(RecvTimeoutError::Disconnected) => return Err(RoundError::NoReply),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// Waits until the last batch's share of the writer's time is paid back.
    /// False when stopped.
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

    fn refresh_backlog(&mut self) -> rusqlite::Result<()> {
        if self
            .backlog_at
            .is_some_and(|at| at.elapsed() < BACKLOG_REFRESH)
        {
            return Ok(());
        }
        let conn = self.builder.connection();
        let from = watermark(conn)?;
        let above: i64 = conn.query_row(
            "SELECT count(*) FROM flows WHERE id > ?1",
            [i64_of(from)],
            |r| r.get(0),
        )?;
        self.shared.status().backlog_flows = u64_of(above);
        self.backlog_at = Some(Instant::now());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Reading the tables (bn-ybs6 `sitemap show`, bn-9y70 `params list`,
// bn-1ygk the Sitemap view, bn-10kq `authz matrix`).

/// One node of the site map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Row id (stable while the tables are not rebuilt).
    pub id: i64,
    /// The shape key (`s1-...`).
    pub shape_key: String,
    /// `http` or `https`.
    pub scheme: String,
    /// Canonical host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Method, upper case.
    pub method: String,
    /// Path template (`/api/orders/{id}`).
    pub template: String,
    /// The GraphQL operation name of the shape (`Shape::operation()`), part
    /// of its key; `None` for every other shape.
    pub operation: Option<String>,
    /// First flow folded into it (NULL once deleted).
    pub first_flow: Option<FlowId>,
    /// Last flow folded into it (NULL once deleted).
    pub last_flow: Option<FlowId>,
    /// When the first and last flows started.
    pub first_at: Option<OffsetDateTime>,
    /// See [`Node::first_at`].
    pub last_at: Option<OffsetDateTime>,
    /// Flows folded that got their own answer (module docs).
    pub count: u64,
    /// Refused flows of this shape.
    pub refused: u64,
    /// Challenged flows of this shape.
    pub blocked: u64,
    /// Status code to flows.
    pub statuses: BTreeMap<u16, u64>,
    /// Response media types seen.
    pub content_types: Vec<String>,
    /// Origins seen (`proxy`, `replay`, ...).
    pub origins: Vec<String>,
    /// Session names seen.
    pub sessions: Vec<String>,
    /// In scope at the last fold; `None` with no scope or before the first.
    pub in_scope: Option<bool>,
}

/// One parameter of a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamEntry {
    /// The node's row id.
    pub node: i64,
    /// `query`, `form`, `json`, `multipart`, `cookie`, `header` or `path`.
    pub location: String,
    /// The name as the inventory groups it (`$.items[].qty`, `{id}@3`).
    pub name: String,
    /// Flows that carried it.
    pub count: u64,
    /// Up to [`MAX_SAMPLES`] distinct values, first seen first;
    /// [`SAMPLE_MASK`] for a sensitive parameter.
    pub samples: Vec<String>,
    /// First flow that carried it (NULL once deleted).
    pub first_flow: Option<FlowId>,
}

/// Which nodes [`nodes`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeQuery<'a> {
    /// Only this host (no case).
    pub host: Option<&'a str>,
    /// Most rows.
    pub limit: usize,
    /// Rows to pass over first.
    pub offset: usize,
}

impl Default for NodeQuery<'_> {
    fn default() -> Self {
        Self {
            host: None,
            limit: 1000,
            offset: 0,
        }
    }
}

/// Which parameters [`params`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamQuery<'a> {
    /// Only this node.
    pub node: Option<i64>,
    /// Only nodes of this host (no case).
    pub host: Option<&'a str>,
    /// Only this name (exact).
    pub name: Option<&'a str>,
    /// Only this location.
    pub location: Option<Location>,
    /// Most rows.
    pub limit: usize,
    /// Rows to pass over first.
    pub offset: usize,
}

impl Default for ParamQuery<'_> {
    fn default() -> Self {
        Self {
            node: None,
            host: None,
            name: None,
            location: None,
            limit: 1000,
            offset: 0,
        }
    }
}

/// How far the site map is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Every flow at or below this has been folded.
    pub watermark: u64,
    /// Flows above the watermark (not in the site map yet).
    pub backlog_flows: u64,
    /// Nodes.
    pub nodes: u64,
    /// Parameters.
    pub params: u64,
}

const NODE_COLUMNS: &str = "id, shape_key, scheme, host, port, method, template, first_flow, \
     last_flow, first_at, last_at, count, refused, blocked, statuses, content_types, origins, \
     sessions, in_scope, operation";

fn node_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<Node> {
    let flow = |v: Option<i64>| v.and_then(FlowId::from_rowid);
    let statuses: String = r.get(14)?;
    let set = |text: String| parse_set(&text).into_iter().collect::<Vec<_>>();
    Ok(Node {
        id: r.get(0)?,
        shape_key: r.get(1)?,
        scheme: r.get(2)?,
        host: r.get(3)?,
        port: u16::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
        method: r.get(5)?,
        template: r.get(6)?,
        first_flow: flow(r.get(7)?),
        last_flow: flow(r.get(8)?),
        first_at: r.get::<_, Option<i64>>(9)?.map(time_of),
        last_at: r.get::<_, Option<i64>>(10)?.map(time_of),
        count: u64_of(r.get(11)?),
        refused: u64_of(r.get(12)?),
        blocked: u64_of(r.get(13)?),
        statuses: parse_statuses(&statuses),
        content_types: set(r.get(15)?),
        origins: set(r.get(16)?),
        sessions: set(r.get(17)?),
        in_scope: r.get::<_, Option<i64>>(18)?.map(|v| v != 0),
        operation: r.get(19)?,
    })
}

fn param_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<ParamEntry> {
    let samples: String = r.get(4)?;
    Ok(ParamEntry {
        node: r.get(0)?,
        location: r.get(1)?,
        name: r.get(2)?,
        count: u64_of(r.get(3)?),
        samples: parse_samples(&samples),
        first_flow: r.get::<_, Option<i64>>(5)?.and_then(FlowId::from_rowid),
    })
}

fn limit_of(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Nodes, ordered by host, template, method and id (the index's order).
///
/// # Errors
///
/// SQLite errors.
pub fn nodes(conn: &Connection, query: &NodeQuery<'_>) -> rusqlite::Result<Vec<Node>> {
    let sql = format!(
        "SELECT {NODE_COLUMNS} FROM sitemap_nodes WHERE (?1 IS NULL OR host = ?1) \
         ORDER BY host, template, method, id LIMIT ?2 OFFSET ?3"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(
        params![query.host, limit_of(query.limit), limit_of(query.offset)],
        node_of,
    )?;
    rows.collect()
}

/// Node `id`.
///
/// # Errors
///
/// SQLite errors.
pub fn node(conn: &Connection, id: i64) -> rusqlite::Result<Option<Node>> {
    let sql = format!("SELECT {NODE_COLUMNS} FROM sitemap_nodes WHERE id = ?1");
    conn.prepare_cached(&sql)?
        .query_row([id], node_of)
        .optional()
}

/// The node of a shape key.
///
/// # Errors
///
/// SQLite errors.
pub fn node_by_key(conn: &Connection, key: &str) -> rusqlite::Result<Option<Node>> {
    let sql = format!("SELECT {NODE_COLUMNS} FROM sitemap_nodes WHERE shape_key = ?1");
    conn.prepare_cached(&sql)?
        .query_row([key], node_of)
        .optional()
}

/// One host of the site map: a scheme, host and port, with what its nodes
/// say about scope (bn-ybs6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRow {
    /// `http` or `https`.
    pub scheme: String,
    /// Canonical host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Nodes of the host.
    pub nodes: u64,
    /// Of them, judged in scope at their last fold.
    pub in_scope: u64,
    /// Of them, judged out of scope.
    pub out_of_scope: u64,
}

/// Calls `visit` for every host of the site map, one grouped row at a time.
///
/// Only `host` when given (no case); ordered by host, port and scheme. The
/// memory used does not depend on the number of hosts or nodes (bn-ybs6).
/// `visit` returns whether to go on.
///
/// # Errors
///
/// SQLite errors.
pub fn visit_hosts(
    conn: &Connection,
    host: Option<&str>,
    visit: &mut dyn FnMut(HostRow) -> bool,
) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare_cached(
        "SELECT scheme, host, port, count(*), coalesce(sum(in_scope = 1), 0), \
                coalesce(sum(in_scope = 0), 0) \
         FROM sitemap_nodes WHERE (?1 IS NULL OR host = ?1) \
         GROUP BY host, port, scheme ORDER BY host, port, scheme",
    )?;
    let mut rows = stmt.query(params![host])?;
    while let Some(r) = rows.next()? {
        let row = HostRow {
            scheme: r.get(0)?,
            host: r.get(1)?,
            port: u16::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
            nodes: u64_of(r.get(3)?),
            in_scope: u64_of(r.get(4)?),
            out_of_scope: u64_of(r.get(5)?),
        };
        if !visit(row) {
            break;
        }
    }
    Ok(())
}

/// The part of a node that decides where it sits in a tree (bn-ybs6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// Row id.
    pub id: i64,
    /// The shape key.
    pub shape_key: String,
    /// The path template.
    pub template: String,
    /// Method, upper case.
    pub method: String,
    /// A probe node ([`PROBE_NODE_SQL`]): made only by scan or fuzz requests
    /// and none of them got an answer below 400, so it discovered nothing.
    pub probe: bool,
}

/// The origins of flows that send injected requests: a node made only by
/// them, with no answer below 400, is a probe node ([`PROBE_NODE_SQL`]).
pub const PROBE_ORIGINS: [&str; 2] = ["scan", "fuzz"];

/// An SQL expression over a `sitemap_nodes` row, true for a probe node.
///
/// Its origins are all [`PROBE_ORIGINS`] and none of its statuses is below
/// 400 (a 4xx or 5xx answer, or none: refused, blocked, cut). A node that any
/// other origin reached (proxy, crawl, replay, ...) is never a probe node,
/// and neither is one where a probe got a 1xx to 3xx answer.
///
/// Both sets keep their smallest values ([`MAX_SET`], [`MAX_STATUSES`]),
/// so an origin outside the probe ones and a status below 400 are never
/// dropped from them.
pub const PROBE_NODE_SQL: &str = "(json_array_length(origins) > 0 \
     AND NOT EXISTS (SELECT 1 FROM json_each(origins) WHERE value NOT IN ('scan', 'fuzz')) \
     AND NOT EXISTS (SELECT 1 FROM json_each(statuses) WHERE CAST(key AS INTEGER) < 400))";

impl Node {
    /// Whether this is a probe node: the rule of [`PROBE_NODE_SQL`].
    #[must_use]
    pub fn is_probe(&self) -> bool {
        !self.origins.is_empty()
            && self
                .origins
                .iter()
                .all(|o| PROBE_ORIGINS.contains(&o.as_str()))
            && self.statuses.keys().all(|code| *code >= 400)
    }
}

/// Which nodes [`visit_tree_order`] reads: one host, and the subtree of one
/// path when given.
#[derive(Debug, Clone, Copy)]
pub struct Under<'a> {
    /// `http` or `https`.
    pub scheme: &'a str,
    /// Canonical host.
    pub host: &'a str,
    /// Port.
    pub port: u16,
    /// Only this path template and the ones below it (`/api` and
    /// `/api/orders`, not `/apix`); `None` or `/`: all.
    pub path: Option<&'a str>,
}

/// Calls `visit` for each node of one host, in tree order.
///
/// A path comes before the paths below it and every segment is compared as
/// a whole (`/a`, `/a/b`, `/a-b`; byte order of the template would put `/a-b`
/// between `/a` and `/a/b`), then by method and id. It reads only
/// [`Slot`], one row at a time, so a host of 100,000 nodes is walked in
/// constant memory; SQLite sorts it (the order is not the index's). `visit`
/// returns whether to go on (bn-ybs6).
///
/// # Errors
///
/// SQLite errors.
pub fn visit_tree_order(
    conn: &Connection,
    under: &Under<'_>,
    visit: &mut dyn FnMut(Slot) -> bool,
) -> rusqlite::Result<()> {
    let path = under
        .path
        .map(|p| p.trim_end_matches('/'))
        .filter(|p| !p.is_empty());
    let sql = format!(
        "SELECT id, shape_key, template, method, {PROBE_NODE_SQL} FROM sitemap_nodes \
         WHERE scheme = ?1 AND host = ?2 AND port = ?3 AND (?4 IS NULL OR template = ?4 \
               OR (template >= ?4 || '/' AND template < ?4 || '0')) \
         ORDER BY replace(template, '/', char(1)), method, id"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut rows = stmt.query(params![
        under.scheme,
        under.host,
        i64::from(under.port),
        path
    ])?;
    while let Some(r) = rows.next()? {
        let slot = Slot {
            id: r.get(0)?,
            shape_key: r.get(1)?,
            template: r.get(2)?,
            method: r.get(3)?,
            probe: r.get(4)?,
        };
        if !visit(slot) {
            break;
        }
    }
    Ok(())
}

/// The nodes with these row ids (at most 1,000 are read), in no particular
/// order (bn-ybs6).
///
/// # Errors
///
/// SQLite errors.
pub fn nodes_by_ids(conn: &Connection, ids: &[i64]) -> rusqlite::Result<Vec<Node>> {
    let ids: Vec<&i64> = ids.iter().take(1000).collect();
    let list = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_owned());
    let sql = format!(
        "SELECT {NODE_COLUMNS} FROM sitemap_nodes WHERE id IN (SELECT value FROM json_each(?1))"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map([list], node_of)?;
    rows.collect()
}

/// Parameters, ordered by node, location and name.
///
/// # Errors
///
/// SQLite errors.
pub fn params(conn: &Connection, query: &ParamQuery<'_>) -> rusqlite::Result<Vec<ParamEntry>> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.node, p.location, p.name, p.count, p.samples, p.first_flow \
         FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node \
         WHERE (?1 IS NULL OR p.node = ?1) AND (?2 IS NULL OR n.host = ?2) \
         AND (?3 IS NULL OR p.name = ?3) AND (?4 IS NULL OR p.location = ?4) \
         ORDER BY p.node, p.location, p.name LIMIT ?5 OFFSET ?6",
    )?;
    let rows = stmt.query_map(
        params![
            query.node,
            query.host,
            query.name,
            query.location.map(Location::as_str),
            limit_of(query.limit),
            limit_of(query.offset),
        ],
        param_of,
    )?;
    rows.collect()
}

/// The watermark, the backlog and the row counts.
///
/// # Errors
///
/// SQLite errors.
pub fn counts(conn: &Connection) -> rusqlite::Result<Counts> {
    let watermark = watermark(conn)?;
    let (backlog, nodes, params): (i64, i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM flows WHERE id > ?1), \
                (SELECT count(*) FROM sitemap_nodes), (SELECT count(*) FROM params)",
        [i64_of(watermark)],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(Counts {
        watermark,
        backlog_flows: u64_of(backlog),
        nodes: u64_of(nodes),
        params: u64_of(params),
    })
}

// ---------------------------------------------------------------------------
// The parameter inventory by name (bn-9y70 `params list`).

/// Most nodes whose samples [`param_groups`] merges into one group's
/// samples, busiest first.
pub const GROUP_SAMPLE_NODES: usize = 16;

/// Which parameter groups [`param_groups`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupQuery<'a> {
    /// Only nodes of this host (no case).
    pub host: Option<&'a str>,
    /// Only this location.
    pub location: Option<Location>,
    /// Only names that contain this text (ASCII case-insensitive; the text
    /// is matched as is, no wildcards).
    pub name_contains: Option<&'a str>,
    /// Most groups.
    pub limit: usize,
    /// Groups to pass over first.
    pub offset: usize,
}

impl Default for GroupQuery<'_> {
    fn default() -> Self {
        Self {
            host: None,
            location: None,
            name_contains: None,
            limit: 100,
            offset: 0,
        }
    }
}

/// One parameter (location and name) over every node that carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamGroup {
    /// `query`, `form`, `json`, `multipart`, `cookie`, `header` or `path`.
    pub location: String,
    /// The name as the inventory groups it.
    pub name: String,
    /// Flows that carried it, over the nodes counted.
    pub count: u64,
    /// Nodes that carry it.
    pub nodes: u64,
    /// The node where it was seen most (the lowest id among equals).
    pub example: Node,
    /// The first flow that carried it on [`ParamGroup::example`] (NULL once
    /// deleted).
    pub first_flow: Option<FlowId>,
    /// Distinct stored samples of the busiest [`GROUP_SAMPLE_NODES`] nodes,
    /// busiest first, at most [`MAX_SAMPLES`]; [`SAMPLE_MASK`] stands for a
    /// sensitive one.
    pub samples: Vec<String>,
}

/// The page's groups of one host: the parameters join their nodes.
const HEADS_BY_HOST: &str = "SELECT p.location, p.name, sum(p.count), count(*) \
     FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node \
     WHERE (?1 IS NULL OR n.host = ?1) AND (?2 IS NULL OR p.location = ?2) \
     AND (?3 IS NULL OR instr(lower(p.name), ?3) > 0) \
     GROUP BY p.location, p.name \
     ORDER BY sum(p.count) DESC, p.location, p.name LIMIT ?4 OFFSET ?5";

/// The page's groups of every host (bn-22fg): no join, since every
/// parameter has its node (`ON DELETE CASCADE`), so the groups are read from
/// the covering index `params_group (location, name, count)` in group order.
/// `?1` is not used; the numbering is [`HEADS_BY_HOST`]'s.
const HEADS_PLAIN: &str = "SELECT p.location, p.name, sum(p.count), count(*) \
     FROM params AS p \
     WHERE (?2 IS NULL OR p.location = ?2) \
     AND (?3 IS NULL OR instr(lower(p.name), ?3) > 0) \
     GROUP BY p.location, p.name \
     ORDER BY sum(p.count) DESC, p.location, p.name LIMIT ?4 OFFSET ?5";

/// Parameters grouped by location and name, most carried first (then by
/// location and name), one page.
///
/// One `GROUP BY` over the inventory for the page's groups, then for each
/// group one read of its busiest nodes (at most [`GROUP_SAMPLE_NODES`]
/// rows): the work is bounded by `limit`, not by the inventory's size in
/// memory. A read only.
///
/// # Errors
///
/// SQLite errors.
pub fn param_groups(
    conn: &Connection,
    query: &GroupQuery<'_>,
) -> rusqlite::Result<Vec<ParamGroup>> {
    let host = query.host.map(str::to_ascii_lowercase);
    let location = query.location.map(Location::as_str);
    let contains = query.name_contains.map(str::to_ascii_lowercase);
    let mut stmt = conn.prepare_cached(if host.is_some() {
        HEADS_BY_HOST
    } else {
        HEADS_PLAIN
    })?;
    let heads: Vec<(String, String, i64, i64)> = stmt
        .query_map(
            params![
                host,
                location,
                contains,
                limit_of(query.limit),
                limit_of(query.offset)
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut by_node = conn.prepare_cached(
        "SELECT p.node, p.samples, p.first_flow \
         FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node \
         WHERE p.location = ?1 AND p.name = ?2 AND (?3 IS NULL OR n.host = ?3) \
         ORDER BY p.count DESC, p.node LIMIT ?4",
    )?;
    let mut groups = Vec::with_capacity(heads.len());
    for (location, name, count, nodes) in heads {
        let rows: Vec<(i64, String, Option<i64>)> = by_node
            .query_map(
                params![location, name, host, limit_of(GROUP_SAMPLE_NODES)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let Some((first_node, _, first_flow)) = rows.first() else {
            continue;
        };
        // The node was read a moment ago: a delete between the two reads
        // drops the group from this page instead of failing it.
        let Some(example) = node(conn, *first_node)? else {
            continue;
        };
        let mut samples = Vec::new();
        for (_, text, _) in &rows {
            merge_samples(&mut samples, &parse_samples(text));
        }
        groups.push(ParamGroup {
            location,
            name,
            count: u64_of(count),
            nodes: u64_of(nodes),
            example,
            first_flow: first_flow.and_then(FlowId::from_rowid),
            samples,
        });
    }
    Ok(groups)
}
