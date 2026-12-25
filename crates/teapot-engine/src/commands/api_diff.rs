//! Handler of `api diff [host]` (plan 9.11, "Diff").
//!
//! Owner: bn-3907 (M6.5, notes/m6-5-layout.md). Types:
//! `teapot_api::commands::api_diff`.
//!
//! # The two sides
//!
//! - **Documented**: every operation of every imported description, read
//!   through the store's bounded reader (`teapot_store::api_docs::crawl_operations`,
//!   [`READ_LIMITS`], each row charged as it is read). The same operation in
//!   several descriptions is one: its parameters are the union of theirs.
//! - **Observed**: the flows `api infer` reads, by its reading
//!   (`super::api_infer::read`: the same flows left out, the same redaction
//!   rules), folded into one `core::api_infer::Inferrer` per origin so each
//!   origin keeps its own operations and parameters. One budget
//!   ([`ObservedLimits`]) is charged across them as the flows are read.
//!
//! With a host named, both sides are that host's (every scheme and port).
//! Without one, the hosts are those the descriptions place an operation on;
//! a description's operation placed on no origin is listed `unjoined`.
//!
//! # One join key
//!
//! An operation is joined on its method, origin (scheme, canonical host,
//! port) and [`join_path`] of its pattern. Both sides store the pattern in
//! one form, `core::api_doc::pattern` (`api import` writes it, and
//! `Inferred::operations` gives it): a segment with a placeholder is `{*}`,
//! a literal segment is what the site map's templating makes of it, so `42`
//! is `{id}`. [`join_path`] maps every segment that holds a placeholder,
//! of either spelling, to `{*}`; a pattern writes a literal `{` as `%7B`,
//! so nothing else is touched. Nothing matches loosely: no prefix, no case
//! folding (the method is upper case and the host canonical on both
//! sides), no segment count but the exact one.
//!
//! An operation that cannot be joined is listed `unjoined` with its reason
//! ([`Unjoinable`]): a documented one on no origin, a GraphQL field (the
//! flows are not read for the fields they select), and a path of more than
//! [`MAX_SEGMENTS`] segments (the site map keeps 32 and folds the rest into
//! `{rest}`, so such a path cannot be told from another).
//!
//! # Evidence
//!
//! An operation is observed when at least one flow `api infer` reads (a
//! proxied, replayed or crawled flow, complete, not refused, not the
//! browser's own call, not sent by teapot's scans, fuzzing, races or
//! minimisation) is on its origin with its method and joined path. A
//! running engine settles its writes first, so every flow captured before
//! the call is read. Documented-only means there is no such flow.
//!
//! # Parameters
//!
//! For an operation in both, the query and body parameters are compared by
//! name (`location name`). Not compared: path parameters (the path already
//! matched, and their names are the placeholders'), headers and cookies
//! (teapot keeps only some headers, and cookies belong to the session), a
//! name the flows' rules withheld as a secret or one that is itself
//! variable (an id, a hash; a map keyed by id). Which names those are is
//! what `api infer` decided as it read them (`core::api_infer::Name`,
//! review th-kecpg0), never read back from a spelling: a literal name
//! `debug{mode}` or `[REDACTED]` is compared, counted and raises its lead.
//! The names not compared are counted (`parameters_withheld`,
//! `parameters_variable`).
//!
//! The body is compared on neither side when a description declares one
//! without naming its fields (a scalar, an array, a reference not followed:
//! `body-not-described`; the declared body is never taken for an empty
//! one). When `api infer` did not read a flow's body (cut, not the JSON,
//! form or multipart it claimed, or of a type no fields are read from:
//! `core::api_infer::RequestBody`, review th-3h73wi), the row says
//! `body-not-read` and no documented body field is claimed missing; the
//! fields of the bodies it read are still compared.
//!
//! # Leads
//!
//! Each observed-only operation, and each observed-only parameter of an
//! operation in both, raises a lead of `core::leads::api` when its origin is
//! one a description places an operation on (traffic to an origin no
//! description names says nothing about the descriptions). At most
//! [`MAX_LEADS_RAISED`] a run, in the order of the rows; the leads merge
//! by rule, endpoint key and point, so a repeated comparison merges into the
//! same rows. Each links the first flows that show it, at most
//! [`teapot_core::api_infer::MAX_EVIDENCE`]: those of the operation, or those that carried the
//! parameter. A comparison that finds the same ones is no new sighting.
//! Nothing is raised when a limit is passed.
//!
//! An `api import` that changes a description's server judges the open ones
//! again ([`close_untrue`], bn-20fd8): one this comparison could not raise
//! from the descriptions as they are now is closed, with a word why.
//!
//! # Untrusted text
//!
//! A description's text is the tester's input, and a flow's the target's.
//! A path, origin or parameter name shown in a row passes the export
//! redaction rules (`teapot_store::sitemap::text_is_secret`, as `api infer`
//! judges wire text): a path segment that holds a secret is `{secret}`, a
//! name or host `[REDACTED]`. A name is otherwise shown with `%`, `{` and
//! `}` percent-encoded and a name that is `[REDACTED]` as `%5BREDACTED%5D`,
//! so those spellings are only ever the printer's; a path keeps the
//! pattern's spelling, where a literal `{` is already `%7B`. Examples,
//! summaries and operation ids are never shown. A lead's texts pass the findings recorder's cleaner, as
//! every lead's do.
//!
//! # Output
//!
//! Rows are ordered by origin, joined path, method and status, so the same
//! inputs give the same bytes. The counts are whole; the list holds
//! `MAX_ROWS` rows and each parameter list `MAX_PARAMS_LISTED` names.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;

use teapot_api::commands::api_diff::{
    ApiDiff, ApiDiffArgs, ApiDiffed, DiffOperation, MAX_PARAMS_LISTED, MAX_ROWS,
};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, Reply, clipped_for_record,
};
use teapot_core::api_doc::{Location as DocLocation, Origin};
use teapot_core::api_infer::{
    InferError, Inferrer, Limits, MASK, Name, Observed, RequestBody, SECRET_SEGMENT,
};
use teapot_core::findings::{LeadSource, LeadState, PointRef};
use teapot_core::flow::FlowId;
use teapot_core::leads::api as kinds;
use teapot_core::shape::canonical_host;
use teapot_store::annotate::Connection;
use teapot_store::api_docs::{self, ApiDocsError, CrawlOp, CrawlReadError, CrawlReadLimits};
use teapot_store::findings as sfindings;
use teapot_store::leads::{self as store_leads, LeadCursor, LeadQuery, LeadRow, NewLead};
use teapot_store::project::ProjectDir;
use teapot_store::query::{FlowReader, Summary};
use teapot_store::sitemap::text_is_secret;
use time::OffsetDateTime;

use super::Offline;
use super::api_infer::{InferFailure, RULES, Read, Sink, read};
use super::findings::{FindingsHost, open_error};
use super::flows::{Settle, query_error};
use super::flows_import::on_thread;
use super::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;
use crate::findings::clean::Cleaner;

/// What is read of the imported operations at most.
pub const READ_LIMITS: CrawlReadLimits = CrawlReadLimits {
    max_operations: 50_000,
    max_parameters: 512,
    max_bytes: 32 << 20,
};

/// The budget of the observed side, charged across every origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedLimits {
    /// Most flows admitted.
    pub max_flows: u64,
    /// Most body bytes read.
    pub max_body_bytes: u64,
    /// Most operations, every origin's together.
    pub max_operations: usize,
    /// Most bytes of description made, every origin's together.
    pub max_bytes: u64,
    /// Most origins kept apart.
    pub max_origins: usize,
}

impl ObservedLimits {
    /// The defaults: `api infer`'s, for all the origins together.
    pub const DEFAULT: Self = Self {
        max_flows: Limits::DEFAULT.max_flows,
        max_body_bytes: Limits::DEFAULT.max_body_bytes,
        max_operations: Limits::DEFAULT.max_operations,
        max_bytes: Limits::DEFAULT.max_bytes,
        max_origins: 256,
    };
}

/// Most segments of a path that can be joined (the site map's
/// `MAX_SEGMENTS`: a longer path ends in `{rest}`).
pub const MAX_SEGMENTS: usize = 32;

/// Most leads one comparison raises.
pub const MAX_LEADS_RAISED: usize = 200;

/// Longest path, origin or parameter text shown, in bytes.
const MAX_SHOWN: usize = 512;

/// The parameter locations compared (module docs, "Parameters").
const COMPARED: [DocLocation; 2] = [DocLocation::Query, DocLocation::Body];

// ---- The join key ---------------------------------------------------------------

/// Why an operation cannot be joined (module docs, "One join key").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unjoinable {
    /// A documented operation on no origin.
    Unplaced,
    /// A GraphQL field.
    GraphQl,
    /// More than [`MAX_SEGMENTS`] segments.
    PathTooLong,
}

impl Unjoinable {
    /// The word shown.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unplaced => "unplaced",
            Self::GraphQl => "graphql",
            Self::PathTooLong => "path-too-long",
        }
    }
}

/// The joined path of a pattern in `core::api_doc::pattern`'s form: every
/// segment that holds a placeholder is `{*}`, every other segment is kept.
///
/// The `{` test reads the pattern's grammar, not a guess: a pattern writes
/// a literal `{` as `%7B` (`core::shape` writes every literal segment so),
/// so a `{` in it is always a placeholder the templating made.
///
/// # Errors
///
/// [`Unjoinable::PathTooLong`] past [`MAX_SEGMENTS`] segments.
pub fn join_path(pattern: &str) -> Result<String, Unjoinable> {
    let mut out = String::with_capacity(pattern.len());
    let mut segments = 0;
    for segment in pattern.split('/').filter(|s| !s.is_empty()) {
        segments += 1;
        if segments > MAX_SEGMENTS {
            return Err(Unjoinable::PathTooLong);
        }
        out.push('/');
        out.push_str(if segment.contains('{') {
            "{*}"
        } else {
            segment
        });
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// The join key: origin, method, joined path.
type Key = (Origin, String, String);

// ---- Shown text -----------------------------------------------------------------

/// Whether `text`, as it is or percent-decoded, holds a secret (the rule
/// `api infer` judges wire text by).
fn holds_secret(text: &str) -> bool {
    text_is_secret(text)
        || (text.contains('%')
            && text_is_secret(&String::from_utf8_lossy(
                &teapot_core::shape::percent_decode(text.as_bytes()),
            )))
}

/// `text` cut to at most `max` bytes on a character boundary.
fn cut(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// A path as shown: each segment that holds a secret is `{secret}`.
fn shown_path(path: &str) -> String {
    let shown: Vec<&str> = path
        .split('/')
        .map(|s| {
            if !s.is_empty() && holds_secret(s) {
                SECRET_SEGMENT
            } else {
                s
            }
        })
        .collect();
    cut(&shown.join("/"), MAX_SHOWN)
}

/// A host as shown: itself, or [`MASK`].
fn shown_host(host: &str) -> &str {
    if holds_secret(host) { MASK } else { host }
}

/// An origin as shown.
fn shown_origin(origin: &Origin) -> String {
    let shown = Origin {
        host: shown_host(&origin.host).to_owned(),
        ..origin.clone()
    };
    cut(&shown.label(), MAX_SHOWN)
}

/// A name as shown: [`MASK`] when it holds a secret; else the name with
/// `%`, `{` and `}` percent-encoded and a name that is [`MASK`] written
/// `%5BREDACTED%5D`, so `{...}` and [`MASK`] are only ever the printer's
/// (module docs, "Untrusted text").
fn shown_name(name: &str) -> String {
    if holds_secret(name) {
        return MASK.to_owned();
    }
    if name == MASK {
        return "%5BREDACTED%5D".to_owned();
    }
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '%' => out.push_str("%25"),
            '{' => out.push_str("%7B"),
            '}' => out.push_str("%7D"),
            c => out.push(c),
        }
    }
    out
}

/// A parameter as shown: `location name`, the name as [`shown_name`].
fn shown_param(location: &str, name: &str) -> String {
    cut(&format!("{location} {}", shown_name(name)), MAX_SHOWN)
}

// ---- The documented side --------------------------------------------------------

/// One documented operation, every description's together.
#[derive(Debug, Default)]
struct Documented {
    /// The path shown: the least of the descriptions' templates.
    template: String,
    /// Compared parameters: (location, name).
    params: BTreeSet<(String, String)>,
    /// A description declares a body and names none of its fields.
    body_not_described: bool,
}

/// A row before it is shown.
#[derive(Debug)]
struct Row {
    /// Origin, joined path, method, status rank: the order.
    order: (Option<Origin>, String, String, u8),
    status: &'static str,
    method: String,
    origin: Option<Origin>,
    path: String,
    side: Option<&'static str>,
    reason: Option<&'static str>,
    observed_only: Vec<(String, String)>,
    documented_only: Vec<(String, String)>,
    /// Observed names not compared: withheld, variable (by location).
    withheld: u64,
    variable: u64,
    /// The flows that show an observed operation, and each name of it.
    flows: Vec<FlowId>,
    name_flows: BTreeMap<(DocLocation, String), Vec<FlowId>>,
}

const BOTH: (&str, u8) = ("both", 0);
const OBSERVED_ONLY: (&str, u8) = ("observed-only", 1);
const DOCUMENTED_ONLY: (&str, u8) = ("documented-only", 2);
const UNJOINED: (&str, u8) = ("unjoined", 3);

impl Row {
    fn new(
        (status, rank): (&'static str, u8),
        origin: Option<Origin>,
        method: &str,
        joined: &str,
        path: &str,
    ) -> Self {
        Self {
            order: (origin.clone(), joined.to_owned(), method.to_owned(), rank),
            status,
            method: method.to_owned(),
            origin,
            path: path.to_owned(),
            side: None,
            reason: None,
            observed_only: Vec::new(),
            documented_only: Vec::new(),
            withheld: 0,
            variable: 0,
            flows: Vec::new(),
            name_flows: BTreeMap::new(),
        }
    }

    /// The flows that carried the parameter `name` at `location`.
    fn flows_of(&self, location: &str, name: &str) -> Vec<FlowId> {
        (self.name_flows.iter())
            .find(|((l, n), _)| l.as_str() == location && n == name)
            .map_or_else(Vec::new, |(_, flows)| flows.clone())
    }

    fn unjoined(
        side: &'static str,
        why: Unjoinable,
        origin: Option<Origin>,
        method: &str,
        path: &str,
    ) -> Self {
        let mut row = Self::new(UNJOINED, origin, method, path, path);
        row.side = Some(side);
        row.reason = Some(why.as_str());
        row
    }
}

/// The documented operations of `ops` on the hosts `wanted` admits, joined
/// by key; the ones that cannot be joined become rows.
fn documented(
    ops: &[CrawlOp],
    wanted: &dyn Fn(Option<&str>) -> bool,
    rows: &mut Vec<Row>,
) -> HashMap<Key, Documented> {
    let mut joined: HashMap<Key, Documented> = HashMap::new();
    for op in ops {
        let host = op.origin.as_ref().map(|o| canonical_host(&o.host));
        if !wanted(host.as_deref()) {
            continue;
        }
        let shown = op.graphql.as_deref().unwrap_or(&op.template);
        let Some(origin) = op.origin.as_ref().zip(host).map(|(o, host)| Origin {
            scheme: o.scheme.clone(),
            host,
            port: o.port,
        }) else {
            rows.push(Row::unjoined(
                "documented",
                Unjoinable::Unplaced,
                None,
                &op.method,
                shown,
            ));
            continue;
        };
        if op.graphql.is_some() {
            rows.push(Row::unjoined(
                "documented",
                Unjoinable::GraphQl,
                Some(origin),
                &op.method,
                shown,
            ));
            continue;
        }
        let path = match join_path(&op.pattern) {
            Ok(path) => path,
            Err(why) => {
                rows.push(Row::unjoined(
                    "documented",
                    why,
                    Some(origin),
                    &op.method,
                    shown,
                ));
                continue;
            }
        };
        let entry = joined.entry((origin, op.method.clone(), path)).or_default();
        if entry.template.is_empty() || op.template < entry.template {
            entry.template.clone_from(&op.template);
        }
        let mut body_fields = false;
        for p in &op.params {
            if p.location == DocLocation::Body.as_str() {
                body_fields = true;
            }
            if COMPARED.iter().any(|l| l.as_str() == p.location) {
                entry.params.insert((p.location.clone(), p.name.clone()));
            }
        }
        if op.content_type.is_some() && !body_fields {
            entry.body_not_described = true;
        }
    }
    joined
}

// ---- The observed side ----------------------------------------------------------

/// One inferrer per origin, under one budget (module docs, "The two sides").
struct ByOrigin {
    /// The hosts read (canonical).
    hosts: HashSet<String>,
    limits: ObservedLimits,
    inferrers: BTreeMap<Origin, Inferrer>,
    flows: u64,
    body_bytes: u64,
    operations: usize,
    bytes: u64,
    /// The origin [`Sink::inferrer`] gave last, with its operations and
    /// bytes then.
    pending: Option<(Origin, usize, u64)>,
}

impl ByOrigin {
    const fn new(hosts: HashSet<String>, limits: ObservedLimits) -> Self {
        Self {
            hosts,
            limits,
            inferrers: BTreeMap::new(),
            flows: 0,
            body_bytes: 0,
            operations: 0,
            bytes: 0,
            pending: None,
        }
    }
}

impl Sink for ByOrigin {
    fn counted(&self, host: Option<&str>) -> bool {
        host.is_some_and(|h| self.hosts.contains(&canonical_host(h)))
    }

    fn inferrer(
        &mut self,
        summary: &Summary,
        host: &str,
    ) -> Result<Option<&mut Inferrer>, InferFailure> {
        let host = canonical_host(host);
        if !self.hosts.contains(&host) {
            return Ok(None);
        }
        let (Some(scheme), Some(port)) = (summary.scheme.as_deref(), summary.port) else {
            return Ok(None);
        };
        if self.flows >= self.limits.max_flows {
            return Err(InferError::TooManyFlows {
                limit: self.limits.max_flows,
            }
            .into());
        }
        let origin = Origin {
            scheme: scheme.to_ascii_lowercase(),
            host,
            port,
        };
        if !self.inferrers.contains_key(&origin) {
            if self.inferrers.len() >= self.limits.max_origins {
                return Err(InferFailure::TooManyOrigins {
                    limit: self.limits.max_origins,
                });
            }
            let inferrer = Inferrer::new(Some(&origin.host), Limits::DEFAULT, RULES);
            self.inferrers.insert(origin.clone(), inferrer);
        }
        self.flows += 1;
        let Some(inferrer) = self.inferrers.get_mut(&origin) else {
            return Ok(None);
        };
        if !inferrer.admit(&origin.host)? {
            return Ok(None);
        }
        self.pending = Some((origin, inferrer.operation_count(), inferrer.bytes()));
        Ok(Some(inferrer))
    }

    fn folded(&mut self, body_bytes: u64) -> Result<(), InferFailure> {
        self.body_bytes = self.body_bytes.saturating_add(body_bytes);
        if self.body_bytes > self.limits.max_body_bytes {
            return Err(InferError::TooMuchBody {
                limit: self.limits.max_body_bytes,
            }
            .into());
        }
        let Some((origin, ops, bytes)) = self.pending.take() else {
            return Ok(());
        };
        let Some(inferrer) = self.inferrers.get(&origin) else {
            return Ok(());
        };
        self.operations += inferrer.operation_count().saturating_sub(ops);
        self.bytes = self
            .bytes
            .saturating_add(inferrer.bytes().saturating_sub(bytes));
        if self.operations > self.limits.max_operations {
            return Err(InferError::TooManyOperations {
                limit: self.limits.max_operations,
            }
            .into());
        }
        if self.bytes > self.limits.max_bytes {
            return Err(InferError::TooLarge {
                limit: self.limits.max_bytes,
            }
            .into());
        }
        Ok(())
    }
}

/// The names of an observed operation as compared (module docs,
/// "Parameters"): what `api infer` decided each is, not their spelling.
struct Seen {
    /// The literal names: (location, name).
    params: BTreeSet<(String, String)>,
    /// Locations with a withheld name, and with a variable one.
    withheld: u64,
    variable: u64,
}

fn observed_params(op: &Observed) -> Seen {
    let mut seen = Seen {
        params: BTreeSet::new(),
        withheld: 0,
        variable: 0,
    };
    for (location, name) in op.names.iter().filter(|(l, _)| COMPARED.contains(l)) {
        match name {
            Name::Literal(name) => {
                seen.params
                    .insert((location.as_str().to_owned(), name.clone()));
            }
            Name::Variable => seen.variable += 1,
            Name::Withheld => seen.withheld += 1,
        }
    }
    seen
}

// ---- The comparison -------------------------------------------------------------

/// What one comparison found, before it is shown.
#[derive(Debug)]
pub struct Compared {
    host: Option<String>,
    documents: u64,
    read: Read,
    flows: u64,
    rows: Vec<Row>,
    /// Origins a description places an operation on.
    documented_origins: HashSet<Origin>,
}

/// Why a comparison could not be made.
#[derive(Debug)]
pub enum DiffFailure {
    /// No description is imported.
    NoDocument,
    /// The imported operations are over [`READ_LIMITS`], or unreadable.
    Documented(CrawlReadError),
    /// The flows are over [`ObservedLimits`], or unreadable.
    Observed(InferFailure),
}

/// The row of one observed operation on `origin`: joined with (and taken
/// out of) `docs`, or observed-only, or unjoined.
fn join_observed(origin: &Origin, observed: Observed, docs: &mut HashMap<Key, Documented>) -> Row {
    let mut row = joined_row(origin, &observed, docs);
    row.flows = observed.flows;
    row.name_flows = observed.name_flows;
    row
}

fn joined_row(origin: &Origin, observed: &Observed, docs: &mut HashMap<Key, Documented>) -> Row {
    let op = &observed.operation;
    let path = match join_path(&op.pattern) {
        Ok(path) => path,
        Err(why) => {
            return Row::unjoined(
                "observed",
                why,
                Some(origin.clone()),
                &op.method,
                &op.template,
            );
        }
    };
    let key = (origin.clone(), op.method.clone(), path);
    let Seen {
        params: seen,
        withheld,
        variable,
    } = observed_params(observed);
    let Some(doc) = docs.remove(&key) else {
        let mut row = Row::new(OBSERVED_ONLY, Some(key.0), &op.method, &key.2, &op.template);
        row.observed_only = seen.into_iter().collect();
        row.withheld = withheld;
        row.variable = variable;
        return row;
    };
    let mut row = Row::new(BOTH, Some(key.0), &op.method, &key.2, &doc.template);
    row.withheld = withheld;
    row.variable = variable;
    let body = |(location, _): &&(String, String)| location == DocLocation::Body.as_str();
    // A body the description does not describe is compared on neither
    // side; a body not read makes no claim that a documented field is
    // missing, and the fields of the bodies read still count.
    let (observed_body, documented_body) = if doc.body_not_described {
        row.reason = Some("body-not-described");
        (false, false)
    } else if let RequestBody::NotRead(_) = observed.body {
        row.reason = Some("body-not-read");
        (true, false)
    } else {
        (true, true)
    };
    row.observed_only = seen
        .difference(&doc.params)
        .filter(|p| observed_body || !body(p))
        .cloned()
        .collect();
    row.documented_only = doc
        .params
        .difference(&seen)
        .filter(|p| documented_body || !body(p))
        .cloned()
        .collect();
    row
}

/// The origins the descriptions place an operation on.
fn documented_origins(ops: &[CrawlOp]) -> HashSet<Origin> {
    ops.iter()
        .filter_map(|op| op.origin.as_ref())
        .map(|o| Origin {
            scheme: o.scheme.clone(),
            host: canonical_host(&o.host),
            port: o.port,
        })
        .collect()
}

/// Compares the documented and observed operations of `host` (or of every
/// host a description names): pure over the store's two readers.
///
/// # Errors
///
/// [`DiffFailure`]: nothing is compared.
pub fn compare(
    conn: &Connection,
    reader: &FlowReader,
    host: Option<&str>,
    limits: ObservedLimits,
) -> Result<Compared, DiffFailure> {
    let documents = api_docs::document_ids(conn)
        .map_err(|e| DiffFailure::Documented(CrawlReadError::Sqlite(e)))?;
    if documents.is_empty() {
        return Err(DiffFailure::NoDocument);
    }
    let ops =
        api_docs::crawl_operations(conn, None, READ_LIMITS).map_err(DiffFailure::Documented)?;
    let named = host.map(canonical_host);
    let documented_origins = documented_origins(&ops);
    let wanted = |h: Option<&str>| named.as_deref().is_none_or(|named| h == Some(named));
    let mut rows = Vec::new();
    let mut docs = documented(&ops, &wanted, &mut rows);
    drop(ops);
    let hosts: HashSet<String> = named.as_ref().map_or_else(
        || documented_origins.iter().map(|o| o.host.clone()).collect(),
        |named| std::iter::once(named.clone()).collect(),
    );
    let mut sink = ByOrigin::new(hosts, limits);
    let read = read(reader, &mut sink).map_err(DiffFailure::Observed)?;
    let flows = sink.flows;
    for (origin, inferrer) in std::mem::take(&mut sink.inferrers) {
        for observed in inferrer.finish().observed() {
            rows.push(join_observed(&origin, observed, &mut docs));
        }
    }
    for ((origin, method, path), doc) in docs {
        let mut row = Row::new(DOCUMENTED_ONLY, Some(origin), &method, &path, &doc.template);
        row.documented_only = doc.params.into_iter().collect();
        rows.push(row);
    }
    rows.sort_by(|a, b| a.order.cmp(&b.order));
    Ok(Compared {
        host: named,
        documents: documents.len() as u64,
        read,
        flows,
        rows,
        documented_origins,
    })
}

// ---- Leads ------------------------------------------------------------------------

/// The leads of `compared` (module docs, "Leads"), at most
/// [`MAX_LEADS_RAISED`], and how many more there were.
fn leads(compared: &Compared, at: OffsetDateTime) -> (Vec<NewLead>, u64) {
    let cleaner = Cleaner::standard();
    let mut out = Vec::new();
    let mut more = 0_u64;
    let mut push = |lead: NewLead| {
        if out.len() < MAX_LEADS_RAISED {
            out.push(lead);
        } else {
            more += 1;
        }
    };
    for row in &compared.rows {
        let Some(origin) = row
            .origin
            .as_ref()
            .filter(|o| compared.documented_origins.contains(o))
        else {
            continue;
        };
        let joined = &row.order.1;
        let key = kinds::endpoint_key(
            &row.method,
            &origin.scheme,
            &origin.host,
            origin.port,
            joined,
        );
        let (host, _) = cleaner.text(shown_host(&origin.host), sfindings::MAX_ENDPOINT_TEXT);
        let (template, _) = cleaner.text(&shown_path(&row.path), sfindings::MAX_ENDPOINT_TEXT);
        let follow_up = (!holds_secret(&origin.host)).then(|| {
            CommandLine::with_classed("teapot api diff {}", &[(ArgClass::Url, &origin.host)])
                .to_string()
        });
        let base = |rule: &str,
                    title: String,
                    point: Option<PointRef>,
                    detail: serde_json::Value,
                    weight: u8,
                    flows: Vec<FlowId>| {
            let (title, _) = cleaner.text(&title, sfindings::MAX_TITLE);
            let (detail, _) = cleaner.object(&detail, sfindings::MAX_JSON);
            NewLead {
                rule: rule.to_owned(),
                shape_key: key.clone(),
                host: host.clone(),
                port: origin.port,
                method: row.method.clone(),
                template: template.clone(),
                point,
                title: title.replace(['\n', '\r'], " "),
                detail,
                weight,
                follow_up: follow_up.clone(),
                source: LeadSource::Cross,
                flows,
                at,
            }
        };
        let where_ = serde_json::json!({
            "origin": shown_origin(origin),
            "method": row.method,
            "path": joined,
        });
        if row.status == OBSERVED_ONLY.0 {
            push(base(
                kinds::UNDOCUMENTED_ENDPOINT,
                format!("Undocumented endpoint: {} {template}", row.method),
                None,
                where_,
                kinds::ENDPOINT_WEIGHT,
                row.flows.clone(),
            ));
        } else if row.status == BOTH.0 {
            for (location, written) in &row.observed_only {
                let id = point_id(&cleaner, location, written);
                let (name, _) = cleaner.text(&shown_name(written), MAX_SHOWN);
                let mut detail = where_.clone();
                detail["parameter"] = serde_json::json!(format!("{location} {name}"));
                push(base(
                    kinds::UNDOCUMENTED_PARAMETER,
                    format!(
                        "Undocumented {location} parameter {name} on {} {template}",
                        row.method
                    ),
                    Some(PointRef {
                        id,
                        point: serde_json::json!({"location": location, "name": name}),
                    }),
                    detail,
                    kinds::PARAMETER_WEIGHT,
                    row.flows_of(location, written),
                ));
            }
        }
    }
    (out, more)
}

/// A parameter's point id: its location and its name as shown.
fn point_id(cleaner: &Cleaner, location: &str, name: &str) -> String {
    let (name, _) = cleaner.text(&shown_name(name), MAX_SHOWN);
    format!("{location}:{name}")
}

/// Closes the open leads of [`leads`] that the stored descriptions no longer
/// raise (module docs, "Leads"): how many, and the flows whose lead mark
/// changed. Past a read limit it closes none,
/// as the comparison then raises none.
///
/// # Errors
///
/// SQLite errors.
pub(super) fn close_untrue(conn: &Connection) -> Result<(u64, Vec<FlowId>), ApiDocsError> {
    let ops = match api_docs::crawl_operations(conn, None, READ_LIMITS) {
        Ok(ops) => ops,
        Err(CrawlReadError::Sqlite(e)) => return Err(e.into()),
        Err(_) => return Ok((0, Vec::new())),
    };
    let cleaner = Cleaner::standard();
    let origins: HashSet<String> = documented_origins(&ops).iter().map(shown_origin).collect();
    let docs: HashMap<String, Documented> = documented(&ops, &|_| true, &mut Vec::new())
        .into_iter()
        .map(|((o, method, path), doc)| {
            let key = kinds::endpoint_key(&method, &o.scheme, &o.host, o.port, &path);
            (key, doc)
        })
        .collect();
    let untrue = |lead: &LeadRow| {
        let origin = lead.detail["origin"].as_str().unwrap_or(MASK);
        if !origin.contains(MASK) && !origins.contains(origin) {
            return Some("no imported description names this origin any more");
        }
        let doc = docs.get(&lead.shape_key);
        let Some(point) = &lead.point else {
            return doc.map(|_| "an imported description names this operation now");
        };
        let Some(doc) = doc else {
            return Some("no imported description names this operation any more");
        };
        let body = format!("{}:", DocLocation::Body.as_str());
        let named = (doc.params.iter()).any(|(l, name)| point_id(&cleaner, l, name) == point.id);
        if named {
            return Some("an imported description names this parameter now");
        }
        (doc.body_not_described && point.id.starts_with(&body))
            .then_some("an imported description does not say what this body holds now")
    };
    let mut closed = 0;
    let mut marked = Vec::new();
    for rule in kinds::KINDS {
        let mut after = None;
        loop {
            let query = LeadQuery {
                states: &[LeadState::Open],
                rule: Some(rule),
                after,
                ..LeadQuery::default()
            };
            let page = store_leads::list(conn, &query)?;
            let Some(last) = page.last() else { break };
            after = Some(LeadCursor {
                rank: last.rank,
                id: last.id,
            });
            for lead in &page {
                if let Some(why) = untrue(lead)
                    && store_leads::close(conn, lead.id, why)?
                {
                    closed += 1;
                    marked.extend(store_leads::flows_of(conn, lead.id)?);
                }
            }
        }
    }
    Ok((closed, marked))
}

// ---- Errors -----------------------------------------------------------------------

fn failure(error: DiffFailure) -> CommandError {
    let (reason, message) = match error {
        DiffFailure::NoDocument => {
            return CommandError::usage(
                "no-api-document",
                "no API description is imported: there is nothing to compare the flows with",
            )
            .with_fix("teapot api import ./openapi.yaml");
        }
        DiffFailure::Documented(CrawlReadError::Sqlite(e)) => {
            return CommandError::system("store-error", format!("API description store: {e}"))
                .with_fix("teapot projects verify");
        }
        DiffFailure::Documented(e @ CrawlReadError::TooLarge { .. }) => {
            ("api-diff-too-many-operations", e.to_string())
        }
        DiffFailure::Observed(InferFailure::Query(e)) => return query_error(e),
        DiffFailure::Observed(InferFailure::TooManyOrigins { limit }) => (
            "api-diff-too-many-origins",
            format!("the flows are on more than {limit} origins"),
        ),
        DiffFailure::Observed(InferFailure::Infer(e)) => {
            let reason = match e {
                InferError::TooManyFlows { .. } => "api-diff-too-many-flows",
                InferError::TooMuchBody { .. } => "api-diff-too-much-body",
                InferError::TooManyOperations { .. } | InferError::TooManyParameters { .. } => {
                    "api-diff-too-many-operations"
                }
                InferError::TooLarge { .. } => "api-diff-too-large",
                _ => "api-diff-failed",
            };
            (reason, e.to_string())
        }
    };
    CommandError::usage(
        reason,
        format!("{message}; nothing was compared and no lead was raised"),
    )
}

/// The host argument: a host name or address, nothing else.
fn host_arg(arg: Option<&str>) -> Result<Option<String>, CommandError> {
    let Some(arg) = arg else {
        return Ok(None);
    };
    let host = arg.trim();
    let bad = host.is_empty()
        || host.len() > 255
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/?#@".contains(c));
    if bad {
        return Err(CommandError::usage(
            "invalid-host",
            format!(
                "`{}` is not a host name: give the host alone, as `sitemap show` lists it",
                clipped_for_record(arg, 256)
            ),
        )
        .with_fix("teapot api diff app.example.test"));
    }
    Ok(Some(host.to_owned()))
}

// ---- The run ----------------------------------------------------------------------

/// What a run needs, owned, so it can move to a thread.
struct Job {
    dir: ProjectDir,
    host: Option<String>,
}

fn prepare(ctx: &impl ProjectCtx, args: &ApiDiffArgs) -> Result<Job, CommandError> {
    Ok(Job {
        host: host_arg(args.host.as_deref())?,
        dir: existing(ctx)?,
    })
}

fn run(job: &Job) -> Result<Compared, CommandError> {
    let conn = teapot_store::open::open_read(&job.dir).map_err(|e| open_error(&e))?;
    let reader = FlowReader::open(&job.dir).map_err(query_error)?;
    compare(&conn, &reader, job.host.as_deref(), ObservedLimits::DEFAULT).map_err(failure)
}

/// The listed form of a parameter list: at most [`MAX_PARAMS_LISTED`].
fn listed(params: &[(String, String)]) -> Vec<String> {
    params
        .iter()
        .take(MAX_PARAMS_LISTED)
        .map(|(location, name)| shown_param(location, name))
        .collect()
}

fn result(compared: &Compared, leads: u64, leads_not_raised: u64) -> ApiDiffed {
    let mut out = ApiDiffed {
        host: compared.host.as_deref().map(|h| shown_host(h).to_owned()),
        documents: compared.documents,
        flows: compared.flows,
        excluded_active: compared.read.excluded_active,
        excluded_other: compared.read.excluded_other,
        operations: compared.rows.len() as u64,
        both: 0,
        observed_only: 0,
        documented_only: 0,
        unjoined: 0,
        parameters_observed_only: 0,
        parameters_documented_only: 0,
        parameters_withheld: 0,
        parameters_variable: 0,
        leads,
        leads_not_raised,
        rows: Vec::new(),
    };
    for row in &compared.rows {
        out.parameters_withheld += row.withheld;
        out.parameters_variable += row.variable;
        match row.status {
            s if s == BOTH.0 => {
                out.both += 1;
                out.parameters_observed_only += row.observed_only.len() as u64;
                out.parameters_documented_only += row.documented_only.len() as u64;
            }
            s if s == OBSERVED_ONLY.0 => out.observed_only += 1,
            s if s == DOCUMENTED_ONLY.0 => out.documented_only += 1,
            _ => out.unjoined += 1,
        }
        if out.rows.len() < MAX_ROWS {
            out.rows.push(DiffOperation {
                status: row.status.to_owned(),
                method: row.method.clone(),
                origin: row.origin.as_ref().map_or_else(String::new, shown_origin),
                path: shown_path(&row.path),
                side: row.side.map(str::to_owned),
                reason: row.reason.map(str::to_owned),
                observed_only: listed(&row.observed_only),
                observed_only_count: row.observed_only.len() as u64,
                documented_only: listed(&row.documented_only),
                documented_only_count: row.documented_only.len() as u64,
            });
        }
    }
    out
}

fn reply(result: ApiDiffed, host_documented: bool) -> Reply<ApiDiffed> {
    let mut advice = Vec::new();
    if result.flows == 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "no-flows",
            "no captured flow of the hosts compared could be read: every operation is documented-only",
        ));
    }
    if !host_documented {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "host-not-documented",
            "no imported description places an operation on this host: what the flows show is listed as observed-only and raises no lead",
        ));
    }
    if result.excluded_active > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "active-flows-not-read",
            format!(
                "{} flows that teapot's scans, fuzzing, races or minimisation sent were not read",
                result.excluded_active
            ),
        ));
    }
    if result.operations > result.rows.len() as u64 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "rows-cut",
            format!(
                "{} of {} operations are listed; the counts are whole",
                result.rows.len(),
                result.operations
            ),
        ));
    }
    if result.leads_not_raised > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "leads-not-raised",
            format!(
                "{} leads were not raised: one comparison raises at most {MAX_LEADS_RAISED}, and the open leads are capped",
                result.leads_not_raised
            ),
        ));
    }
    let next = (result.leads > 0).then_some("teapot leads list --rule api.undocumented-endpoint");
    let mut reply = Reply::new(result);
    for a in advice {
        reply = reply.advise(a);
    }
    match next {
        Some(next) => reply.next(next),
        None => reply,
    }
}

/// Raises the leads of `compared` through `ctx` and builds the reply.
async fn finish(
    ctx: &impl FindingsHost,
    compared: Compared,
) -> Result<Reply<ApiDiffed>, CommandError> {
    let (news, more) = leads(&compared, ctx.clock().now_utc());
    let (raised, capped) = if news.is_empty() {
        (0, 0)
    } else {
        ctx.write_marking(move |conn| {
            let mut marked = Vec::new();
            let outcome = crate::leads::raise_rows(conn, &news, &kinds::KINDS, &mut marked)
                .map_err(|e| {
                    CommandError::system(
                        "lead-store-failed",
                        format!("the leads were not raised: {e}"),
                    )
                })?;
            let counts = (outcome.raised.len() as u64, outcome.capped as u64);
            Ok((counts, false, marked))
        })
        .await?
    };
    let host_documented = compared
        .host
        .as_ref()
        .is_none_or(|h| compared.documented_origins.iter().any(|o| &o.host == h));
    Ok(reply(
        result(&compared, raised, more + capped),
        host_documented,
    ))
}

// ---- Handlers ---------------------------------------------------------------------

impl Handler<Offline> for ApiDiff {
    async fn run(ctx: &Offline, args: ApiDiffArgs) -> Result<Reply<ApiDiffed>, CommandError> {
        let compared = prepare(ctx, &args).and_then(|job| run(&job))?;
        finish(ctx, compared).await
    }
}

impl Handler<EngineCtx> for ApiDiff {
    fn run(
        ctx: &EngineCtx,
        args: ApiDiffArgs,
    ) -> impl Future<Output = Result<Reply<ApiDiffed>, CommandError>> + Send {
        let prepared = prepare(ctx, &args);
        async move {
            let job = prepared?;
            // The flows the engine captured are committed before they are
            // read.
            ctx.settled().await;
            let running = on_thread(move || run(&job)).map_err(|e| {
                CommandError::system("thread-failed", format!("cannot start the comparison: {e}"))
            })?;
            let compared = running.await.map_err(|()| {
                CommandError::system("diff-failed", "the comparison stopped unexpectedly")
            })??;
            finish(ctx, compared).await
        }
    }
}

#[cfg(test)]
mod tests;
