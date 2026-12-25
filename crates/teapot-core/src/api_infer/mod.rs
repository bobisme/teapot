//! API descriptions inferred from observed flows (plan 9.11, "Infer").
//!
//! `teapot api infer [HOST]` (bn-2u1k) reads the captured flows of one host
//! and writes an `OpenAPI` 3.1 description of what was observed: path
//! templates, parameters with types and examples, request and response
//! schemas folded across every flow, and the sessions that reached each
//! operation. The engine reads the flows (`teapot-engine`'s
//! `commands::api_infer`); this module is sans-io: it folds one
//! [`Exchange`] at a time into an [`Inferrer`] and writes the result.
//!
//! # What is reused
//!
//! - **Endpoints.** Each request is read by `crate::shape::analyze`, the
//!   reading the site map folds: its method, canonical host, path template
//!   (`/v1/orders/{id}`) and parameters. Operations are keyed by method and
//!   template with the placeholder *names* erased (`/a/{}`), because
//!   `OpenAPI` holds `/a/{id}` and `/a/{uuid}` to be the same path; a
//!   segment seen as both is named `{id_or_uuid}`. The key names of the
//!   shape key are not part of the operation: `?q=1` and `?q=1&page=2` are
//!   one operation with an optional `page`.
//! - **Normalized types.** [`Inferred::operations`] gives the operations
//!   as `crate::api_doc::Operation`, the type `api import` stores, with the
//!   site map's spelling of the template ([`crate::api_doc::Operation::pattern`]),
//!   so an imported and an inferred description of one API can be compared
//!   (`api diff`, bn-3907). The written document reads back through
//!   `crate::api_doc::parse` as those same operations (tested).
//! - **Sessions.** As the site map attributes them: the session a flow was
//!   sent as, unless the caller withholds it (a comparison's own sends,
//!   bn-10kq); the 16 smallest names, each cut to 128 bytes.
//! - **Samples.** The caller's [`Sensitive`] rule decides which values may
//!   be shown; the engine passes the site map's
//!   (`teapot_store::sitemap::sample_is_sensitive`: every cookie, a name the
//!   export redaction rules call sensitive, a value in which they find a
//!   secret format). A parameter is judged by its name and its shape name, a
//!   JSON value by its path from the root (`$.user.token`).
//! - **Everything else from the wire.** Path segments, names, keys, media
//!   types, session labels and the host pass the caller's [`Secret`] rule
//!   (the same export rules' secret half) before the folded state holds
//!   them, and the writer checks every string it writes by it again (`wire`
//!   says how each is shown when it holds a secret).
//!
//! # Unions
//!
//! Every place folds what it sees into a union that only grows (`schema`):
//! JSON types are a set, written most structured first (`["object",
//! "null"]`); text values join (`integer` and `number` make `number`,
//! anything with text `string`); an object property is required when every
//! object seen there held it, a query, header or cookie parameter when every
//! flow of its operation did, a body when every flow had one. Examples are
//! the *smallest* value seen that the rule does not call sensitive; a place
//! where every value was sensitive shows [`MASK`]. Counts, sets and minimums
//! do not depend on the order of the flows, and the document holds no flow
//! ID, time or path of the project: the same flows give the same bytes in
//! any capture order.
//!
//! # Bounds
//!
//! One budget ([`Limits`], defaults in brackets) is charged as reading goes,
//! before each thing is read or made: each flow admitted (`max_flows`,
//! 100,000), each body byte read (`max_body_bytes`, 256 MiB), each operation
//! (`max_operations`, 2,000), each parameter, form field and top-level JSON
//! field of a request body of one operation (`max_parameters`, 512), and
//! the bytes of every operation, parameter, origin, media type and schema
//! node made (`max_bytes`, 16 MiB, each node charged the most its example
//! can hold). The written document is cut off at `max_document` (32 MiB).
//! A charge past a limit refuses the whole run with an [`InferError`]: there
//! is no partial description. Nothing is evicted, so a limit is passed in
//! every order of a capture or in none.
//!
//! A body is folded only when it was read whole and is at most [`MAX_BODY`]
//! bytes; a JSON document is folded from its bytes by a streaming visitor
//! (no tree is built), objects and arrays deeper than [`MAX_JSON_DEPTH`]
//! typed and not walked.
//!
//! Owner: bn-2u1k (M6.5, notes/m6-5-layout.md).

mod budget;
mod openapi;
mod schema;
#[cfg(test)]
mod tests;
mod wire;

use std::collections::{BTreeMap, BTreeSet};

use budget::Budget;
use schema::{Ctx, Example, Node, Rank, Scalar, Shown};
use wire::{Named, Wire};
pub use wire::{REDACTED_MEDIA, SECRET_SEGMENT};

use crate::api_doc::{self, ExampleSource, Location as DocLocation, Operation, Origin, ParamType};
use crate::flow::FlowId;
use crate::shape::{self, Location};

/// The rule that says a value must not be shown: `(location, name, value)`
/// (module docs, "Samples").
pub type Sensitive = fn(Location, &str, &str) -> bool;

/// The rule that says a text from the wire holds a secret (module docs,
/// "Everything else from the wire").
pub type Secret = fn(&str) -> bool;

/// The caller's redaction rules.
#[derive(Debug, Clone, Copy)]
pub struct Rules {
    /// Which example values must not be shown.
    pub sample: Sensitive,
    /// Which other texts hold a secret.
    pub secret: Secret,
}

/// What is shown in place of a sensitive example: the export mask.
pub const MASK: &str = "[REDACTED]";

/// Longest value shown as an example, in bytes; longer values are never
/// examples.
pub const MAX_EXAMPLE: usize = 256;

/// Deepest JSON nesting walked (as the site map's parameters).
pub const MAX_JSON_DEPTH: usize = shape::MAX_JSON_DEPTH;

/// Longest body folded, in bytes (as the site map's parameters).
pub const MAX_BODY: usize = shape::MAX_BODY;

/// Most session names kept per operation: the smallest.
pub const MAX_SESSIONS: usize = 16;

/// Longest session name kept, in bytes.
pub const MAX_SESSION: usize = 128;

/// Most media types of unread request bodies kept per operation: the
/// smallest.
pub const MAX_MEDIA: usize = 16;

/// Longest media type kept, in bytes.
pub const MAX_MEDIA_TYPE: usize = 128;

/// The `OpenAPI` version written.
pub const OPENAPI_VERSION: &str = "3.1.0";

/// The methods an `OpenAPI` path item holds; flows with another method are
/// counted in [`Skipped::methods`].
pub const METHODS: [&str; 8] = [
    "delete", "get", "head", "options", "patch", "post", "put", "trace",
];

/// The limits of one run (module docs, "Bounds").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most flows admitted.
    pub max_flows: u64,
    /// Most body bytes read, requests and responses.
    pub max_body_bytes: u64,
    /// Most operations.
    pub max_operations: usize,
    /// Most parameters, form fields and top-level JSON fields of the
    /// request body, of one operation.
    pub max_parameters: usize,
    /// Most bytes of description made.
    pub max_bytes: u64,
    /// Most bytes of the written document.
    pub max_document: usize,
}

impl Limits {
    /// The defaults `api infer` uses.
    pub const DEFAULT: Self = Self {
        max_flows: 100_000,
        max_body_bytes: 256 << 20,
        max_operations: 2_000,
        max_parameters: 512,
        max_bytes: 16 << 20,
        max_document: 32 << 20,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a run was refused. Nothing of it is kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InferError {
    /// More flows than [`Limits::max_flows`].
    #[error("the host has more than {limit} flows to read")]
    TooManyFlows {
        /// The limit.
        limit: u64,
    },
    /// More body bytes than [`Limits::max_body_bytes`].
    #[error("the flows have more than {limit} bytes of bodies to read")]
    TooMuchBody {
        /// The limit.
        limit: u64,
    },
    /// More operations than [`Limits::max_operations`].
    #[error("the flows show more than {limit} operations")]
    TooManyOperations {
        /// The limit.
        limit: usize,
    },
    /// An operation with more than [`Limits::max_parameters`] parameters.
    #[error("an operation has more than {limit} parameters and body fields")]
    TooManyParameters {
        /// The limit.
        limit: usize,
    },
    /// More than [`Limits::max_bytes`] of description.
    #[error("the description would be larger than {limit} bytes")]
    TooLarge {
        /// The limit.
        limit: u64,
    },
    /// The written document passed [`Limits::max_document`].
    #[error("the written description would be larger than {limit} bytes")]
    DocumentTooLarge {
        /// The limit.
        limit: usize,
    },
    /// No host was named and the flows are on more than one.
    #[error("the flows are on more than one host ({first}, {second}, ...); name one")]
    SeveralHosts {
        /// The first host by name.
        first: String,
        /// The second.
        second: String,
    },
    /// A fault that should not happen (the reason).
    #[error("the description could not be made: {0}")]
    Internal(String),
}

/// One captured exchange, as the caller read it.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    /// The request, with its headers and its content-decoded body (at most
    /// [`MAX_BODY`] and one byte of it).
    pub request: shape::Input<'a>,
    /// The request body is whole: captured complete, decoded completely and
    /// not cut by the read.
    pub request_body_whole: bool,
    /// The session the flow is attributed to (module docs, "Sessions").
    pub session: Option<&'a str>,
    /// The flow, for the evidence of what it shows ([`Observed::flows`]).
    pub flow: Option<FlowId>,
    /// The response, when one came.
    pub response: Option<Answer<'a>>,
}

/// The response of an [`Exchange`].
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    /// The status code.
    pub status: u16,
    /// The media type (`application/json`), lower case, no parameters.
    pub media_type: Option<&'a str>,
    /// The content-decoded body, only when [`reads_response_body`] said so
    /// and it was read whole.
    pub body: Option<&'a [u8]>,
}

/// Whether a response body of this media type is folded (JSON:
/// `application/json` and `*/*+json`), so worth reading.
#[must_use]
pub fn reads_response_body(media_type: Option<&str>) -> bool {
    media_type.is_some_and(is_json_media)
}

fn is_json_media(media: &str) -> bool {
    media == "application/json" || (media.contains('/') && media.ends_with("+json"))
}

/// What was left out, counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Flows whose method an `OpenAPI` path item cannot hold.
    pub methods: u64,
    /// Flows whose target is not a path (`OPTIONS *`).
    pub targets: u64,
    /// Bodies not folded: cut, over [`MAX_BODY`], or not the JSON they
    /// claimed to be.
    pub bodies: u64,
}

/// What one name the flows carried is (bn-3907).
///
/// It is the decision of the step that made it, not read back from its
/// spelling. [`Operation::params`]
/// writes a [`Self::Withheld`] name [`MASK`] and a [`Self::Variable`] one
/// `{id}`; a literal name may spell either, and is still literal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Name {
    /// The name as the flows carried it (decoded, bracket indexes `[]`).
    Literal(String),
    /// The name is itself variable (`shape::pair_name`).
    Variable,
    /// The name holds a secret (`wire`): it is not given.
    Withheld,
}

/// Why a request body was not read for its fields (bn-3907).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotRead {
    /// Not captured whole, or over [`MAX_BODY`].
    Cut,
    /// Not the JSON, form or multipart body it claimed to be, or doubtful.
    Invalid,
    /// Of a media type no fields are read from.
    Media,
}

/// Whether an operation's request bodies were read for their fields
/// (bn-3907).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBody {
    /// No flow of the operation carried a body.
    Absent,
    /// Every body was read: the body parameters are all their fields.
    Read,
    /// At least one body was not read (the least reason): the body
    /// parameters are the fields of the others only.
    NotRead(NotRead),
}

/// One observed operation with what its spelling cannot say (bn-3907):
/// what each name is, and whether its bodies were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The operation, as [`Inferred::operations`] gives it.
    pub operation: Operation,
    /// The names of its query, header, cookie and body parameters by
    /// location, sorted: one written name is several when the flows
    /// carried several kinds under it.
    pub names: Vec<(DocLocation, Name)>,
    /// Whether its request bodies were read.
    pub body: RequestBody,
    /// The first [`MAX_EVIDENCE`] flows of it (bn-13a6o).
    pub flows: Vec<FlowId>,
    /// The first [`MAX_EVIDENCE`] flows that carried each literal name.
    pub name_flows: BTreeMap<(DocLocation, String), Vec<FlowId>>,
}

/// Most flows kept to show an operation, or one name of it.
pub const MAX_EVIDENCE: usize = 8;

/// The flows with the smallest ids of those added, so in any order the same.
#[derive(Debug, Default, Clone, Copy)]
struct Evidence {
    ids: [u64; MAX_EVIDENCE],
    len: usize,
}

impl Evidence {
    fn add(&mut self, flow: Option<FlowId>) {
        let Some(FlowId(id)) = flow else { return };
        let held = &self.ids[..self.len];
        let Err(at) = held.binary_search(&id) else {
            return;
        };
        if at == MAX_EVIDENCE {
            return;
        }
        self.len = (self.len + 1).min(MAX_EVIDENCE);
        self.ids[at..self.len].rotate_right(1);
        self.ids[at] = id;
    }

    fn flows(&self) -> Vec<FlowId> {
        self.ids
            .iter()
            .take(self.len)
            .map(|id| FlowId(*id))
            .collect()
    }
}

/// The kinds of name folded under one written name (bn-3907).
#[derive(Debug, Default, Clone, Copy)]
struct Seen {
    literal: bool,
    variable: bool,
    withheld: bool,
    /// Flows that carried the literal name.
    flows: Evidence,
}

impl Seen {
    /// A name of `flow` the wire judged, `variable` when `shape::pair_name`
    /// says so.
    fn add(&mut self, named: Named<'_>, variable: bool, flow: Option<FlowId>) {
        if variable {
            self.variable = true;
        } else if matches!(named, Named::Withheld) {
            self.withheld = true;
        } else {
            self.literal = true;
            self.flows.add(flow);
        }
    }

    /// The names folded under `written`.
    fn names(self, written: &str) -> impl Iterator<Item = Name> {
        [
            self.literal.then(|| Name::Literal(written.to_owned())),
            self.variable.then_some(Name::Variable),
            self.withheld.then_some(Name::Withheld),
        ]
        .into_iter()
        .flatten()
    }
}

// ---- Folding ---------------------------------------------------------------------

/// A text-valued parameter or form field.
#[derive(Debug, Default)]
struct Field {
    scalar: Option<Scalar>,
    /// Flows (or bodies) that carried it.
    present: u64,
    /// The flow it was last counted for.
    stamp: u64,
    example: Example,
    /// What its name was, for each flow (bn-3907).
    seen: Seen,
}

impl Field {
    fn observe(&mut self, serial: u64, value: &str, judge: impl FnOnce(&str) -> bool) {
        if self.stamp != serial {
            self.stamp = serial;
            self.present += 1;
        }
        let scalar = Scalar::of(value);
        self.scalar = Some(self.scalar.map_or(scalar, |s| s.join(scalar)));
        self.example.offer(Rank::Text, value, judge);
    }
}

/// A templated path segment.
#[derive(Debug, Default)]
struct PathParam {
    /// The placeholder names seen there (`id`, `uuid`, `hex`, `date`).
    names: BTreeSet<String>,
    field: Field,
}

/// Form or multipart fields.
#[derive(Debug, Default)]
struct Fields {
    /// Bodies read.
    bodies: u64,
    fields: BTreeMap<String, Field>,
}

/// One response status.
#[derive(Debug, Default)]
struct Response {
    count: u64,
    /// Media type and, for JSON, the schema.
    media: BTreeMap<String, Option<Node>>,
}

/// Where a text parameter is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Query,
    Header,
    Cookie,
}

impl Place {
    const fn doc(self) -> DocLocation {
        match self {
            Self::Query => DocLocation::Query,
            Self::Header => DocLocation::Header,
            Self::Cookie => DocLocation::Cookie,
        }
    }
}

/// One operation (a method on a path).
#[derive(Debug, Default)]
struct Op {
    flows: u64,
    evidence: Evidence,
    origins: BTreeSet<Origin>,
    sessions: BTreeSet<String>,
    path: BTreeMap<usize, PathParam>,
    params: BTreeMap<(Place, String), Field>,
    /// Parameters, fields and top-level JSON fields made, against
    /// [`Limits::max_parameters`].
    made: usize,
    /// Flows with a request body.
    bodies: u64,
    /// JSON request bodies folded, and their schema.
    json: Option<(u64, Node)>,
    form: Option<Fields>,
    multipart: Option<Fields>,
    /// Media types of request bodies not read as JSON, form or multipart.
    other_media: BTreeSet<String>,
    /// The least reason a request body was not read (bn-3907).
    unread: Option<NotRead>,
    responses: BTreeMap<u16, Response>,
}

/// What an operation costs besides its key, its sets included at their
/// most.
const OP_COST: usize = std::mem::size_of::<Op>()
    + MAX_SESSIONS * (MAX_SESSION + 24)
    + MAX_MEDIA * (MAX_MEDIA_TYPE + 24);
/// What a parameter or field costs besides its name.
const FIELD_COST: usize = std::mem::size_of::<Field>() + MAX_EXAMPLE + 48;
/// What an origin or a response costs besides its text.
const ENTRY_COST: usize = 64;

/// Folds exchanges (module docs). Feed it with [`Self::admit`] and
/// [`Self::add`]; [`Self::finish`] gives the description.
pub struct Inferrer {
    budget: Budget,
    sensitive: Sensitive,
    wire: Wire,
    /// The host: named by the caller, or the first admitted.
    host: Option<String>,
    /// The host holds a secret: it is not written ([`Inferred::host`]).
    host_hidden: bool,
    named: bool,
    /// The serial of the flow being added.
    serial: u64,
    flows: u64,
    ops: BTreeMap<(String, String), Op>,
    skipped: Skipped,
}

impl std::fmt::Debug for Inferrer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inferrer")
            .field("host", &self.host)
            .field("flows", &self.flows)
            .field("operations", &self.ops.len())
            .finish_non_exhaustive()
    }
}

/// `text` cut to at most `max` bytes on a character boundary.
fn clip(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A template with its placeholder names erased (`/a/{}.json`), and the
/// names by 1-based segment number.
fn erase(template: &str) -> (String, Vec<(usize, &str)>) {
    let mut key = String::with_capacity(template.len());
    let mut names = Vec::new();
    for (n, segment) in template.split('/').filter(|s| !s.is_empty()).enumerate() {
        key.push('/');
        match (segment.find('{'), segment.find('}')) {
            (Some(open), Some(close)) if open < close => {
                key.push_str(&segment[..=open]);
                key.push_str(&segment[close..]);
                names.push((n + 1, &segment[open + 1..close]));
            }
            _ => key.push_str(segment),
        }
    }
    if key.is_empty() {
        key.push('/');
    }
    (key, names)
}

/// The segment number of a path parameter's shape name (`{id}@3`).
fn segment_of(param: &shape::Param) -> Option<usize> {
    param.segment.or_else(|| {
        param
            .name
            .rsplit_once('@')
            .and_then(|(_, n)| n.parse().ok())
    })
}

impl Inferrer {
    /// An inferrer for `host` (any spelling; canonicalized), or for the one
    /// host the flows are on when `None`.
    #[must_use]
    pub fn new(host: Option<&str>, limits: Limits, rules: Rules) -> Self {
        let host = host.map(shape::canonical_host);
        let wire = Wire::new(rules.secret);
        Self {
            budget: Budget::new(limits),
            sensitive: rules.sample,
            wire,
            named: host.is_some(),
            host_hidden: host.as_deref().is_some_and(|h| wire.holds_secret(h)),
            host,
            serial: 0,
            flows: 0,
            ops: BTreeMap::new(),
            skipped: Skipped::default(),
        }
    }

    /// Whether a flow to `host` is read, charging it when it is. Call it
    /// before reading the flow's bodies.
    ///
    /// # Errors
    ///
    /// [`InferError::TooManyFlows`]; [`InferError::SeveralHosts`] when no
    /// host was named and `host` is a second one.
    pub fn admit(&mut self, host: &str) -> Result<bool, InferError> {
        let host = shape::canonical_host(host);
        match &self.host {
            Some(known) if *known == host => {}
            Some(_) if self.named => return Ok(false),
            Some(known) => {
                let (first, second) = if *known < host {
                    (known.as_str(), host.as_str())
                } else {
                    (host.as_str(), known.as_str())
                };
                return Err(InferError::SeveralHosts {
                    first: self.wire.name(first).text().to_owned(),
                    second: self.wire.name(second).text().to_owned(),
                });
            }
            None => {
                self.host_hidden = self.wire.holds_secret(&host);
                self.host = Some(host);
            }
        }
        self.budget.flow()?;
        self.flows += 1;
        Ok(true)
    }

    /// Folds one admitted exchange.
    ///
    /// # Errors
    ///
    /// A limit passed ([`InferError`]).
    pub fn add(&mut self, exchange: &Exchange<'_>) -> Result<(), InferError> {
        self.budget.body(exchange.request.body.len())?;
        if let Some(answer) = &exchange.response {
            self.budget.body(answer.body.map_or(0, <[u8]>::len))?;
        }
        let analysis = shape::analyze(&exchange.request);
        let shape = &analysis.shape;
        let method = shape.method().to_ascii_lowercase();
        if !METHODS.contains(&method.as_str()) {
            self.skipped.methods += 1;
            return Ok(());
        }
        if !shape.template().starts_with('/') {
            self.skipped.targets += 1;
            return Ok(());
        }
        self.serial += 1;
        let limits = *self.budget.limits();
        let template = self.wire.template(shape.template());
        let (key, names) = erase(&template);
        let slot = (key, method);
        if !self.ops.contains_key(&slot) {
            if self.ops.len() >= limits.max_operations {
                return Err(InferError::TooManyOperations {
                    limit: limits.max_operations,
                });
            }
            self.budget.spend(OP_COST + slot.0.len() + slot.1.len())?;
        }
        let mut cx = OpCx {
            op: self.ops.entry(slot).or_default(),
            budget: &mut self.budget,
            sensitive: self.sensitive,
            wire: self.wire,
            host_hidden: self.host_hidden,
            skipped: &mut self.skipped,
            serial: self.serial,
            flow: exchange.flow,
            max_parameters: limits.max_parameters,
        };
        cx.op.flows += 1;
        cx.op.evidence.add(exchange.flow);
        cx.origin(shape)?;
        cx.session(exchange.session);
        cx.path_names(&names)?;
        let read = cx.params(&analysis.params, exchange.request_body_whole)?;
        cx.request_body(exchange, read)?;
        if let Some(answer) = &exchange.response {
            cx.response(answer)?;
        }
        Ok(())
    }

    /// Operations made so far. bn-3907: `api diff` keeps one inferrer per
    /// origin and charges them all to one budget.
    #[must_use]
    pub fn operation_count(&self) -> usize {
        self.ops.len()
    }

    /// Bytes of description charged so far (as [`Inferred::bytes`]).
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.budget.bytes()
    }

    /// The description.
    #[must_use]
    pub fn finish(self) -> Inferred {
        Inferred {
            host: self.host.filter(|_| !self.host_hidden),
            wire: self.wire,
            flows: self.flows,
            ops: self.ops,
            skipped: self.skipped,
            bytes: self.budget.bytes(),
            max_document: self.budget.limits().max_document,
        }
    }
}

/// One more parameter of an operation, against the limit.
const fn made(count: &mut usize, limit: usize) -> Result<(), InferError> {
    if *count >= limit {
        return Err(InferError::TooManyParameters { limit });
    }
    *count += 1;
    Ok(())
}

/// How a request body was read by `shape`.
#[derive(Debug, Clone, Copy, Default)]
struct BodyRead {
    json: bool,
    form: bool,
    multipart: bool,
}

/// The media types a request body is read as; another body of one of these
/// that was not read (cut, doubtful) is counted, not listed.
const READ_MEDIA: [&str; 3] = [
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
];

/// One exchange being folded into its operation.
struct OpCx<'c> {
    op: &'c mut Op,
    budget: &'c mut Budget,
    sensitive: Sensitive,
    wire: Wire,
    /// The host holds a secret: no origin is kept.
    host_hidden: bool,
    skipped: &'c mut Skipped,
    serial: u64,
    flow: Option<FlowId>,
    max_parameters: usize,
}

impl OpCx<'_> {
    /// One more parameter or field of the operation, charged.
    fn new_field(&mut self, name_len: usize) -> Result<(), InferError> {
        made(&mut self.op.made, self.max_parameters)?;
        self.budget.spend(FIELD_COST + name_len)
    }

    fn origin(&mut self, shape: &shape::Shape) -> Result<(), InferError> {
        if self.host_hidden {
            return Ok(());
        }
        let origin = Origin {
            scheme: shape.scheme().to_owned(),
            host: shape.host().to_owned(),
            port: shape.port(),
        };
        #[expect(clippy::set_contains_or_insert, reason = "charged before it is made")]
        if !self.op.origins.contains(&origin) {
            self.budget
                .spend(ENTRY_COST + origin.scheme.len() + origin.host.len())?;
            self.op.origins.insert(origin);
        }
        Ok(())
    }

    /// The site map's rule: the smallest names, each cut (judged whole,
    /// before the cut).
    fn session(&mut self, session: Option<&str>) {
        if let Some(session) = session.filter(|s| !s.is_empty()) {
            let session = self.wire.name(session).text();
            self.op
                .sessions
                .insert(clip(session, MAX_SESSION).to_owned());
            if self.op.sessions.len() > MAX_SESSIONS {
                self.op.sessions.pop_last();
            }
        }
    }

    /// Path segments, from the template, so a placeholder with no value
    /// still has its parameter.
    fn path_names(&mut self, names: &[(usize, &str)]) -> Result<(), InferError> {
        for &(n, name) in names {
            if !self.op.path.contains_key(&n) {
                self.new_field(0)?;
            }
            let known = self.op.path.get(&n).is_some_and(|p| p.names.contains(name));
            if !known {
                self.budget.spend(name.len() + 24)?;
                self.op
                    .path
                    .entry(n)
                    .or_default()
                    .names
                    .insert(name.to_owned());
            }
        }
        Ok(())
    }

    /// The parameters `shape` read; says how it read the body. The fields
    /// of a body not read whole are not folded (review th-1fguk3): its
    /// bytes stop where the capture did.
    fn params(&mut self, params: &[shape::Param], whole: bool) -> Result<BodyRead, InferError> {
        let sensitive = self.sensitive;
        let wire = self.wire;
        let serial = self.serial;
        let mut read = BodyRead::default();
        for p in params {
            let judge = |v: &str| {
                sensitive(p.location, &p.name, v) || sensitive(p.location, &p.shape_name, v)
            };
            let place = match p.location {
                Location::Path => {
                    if let Some(param) = segment_of(p).and_then(|n| self.op.path.get_mut(&n)) {
                        param.field.observe(serial, path_value(p), judge);
                    }
                    continue;
                }
                Location::Json => {
                    read.json = true;
                    continue;
                }
                Location::Form | Location::Multipart => {
                    let form = p.location == Location::Form;
                    read.form |= form;
                    read.multipart |= !form;
                    if !whole {
                        continue;
                    }
                    let named = wire.name(&p.shape_name);
                    let name = named.text();
                    let known = if form {
                        &self.op.form
                    } else {
                        &self.op.multipart
                    }
                    .as_ref()
                    .is_some_and(|f| f.fields.contains_key(name));
                    if !known {
                        self.new_field(name.len())?;
                    }
                    let fields = if form {
                        self.op.form.get_or_insert_with(Fields::default)
                    } else {
                        self.op.multipart.get_or_insert_with(Fields::default)
                    };
                    let field = fields.fields.entry(name.to_owned()).or_default();
                    field.seen.add(named, variable(p), self.flow);
                    field.observe(serial, &p.value, judge);
                    continue;
                }
                Location::Query => Place::Query,
                Location::Header => Place::Header,
                Location::Cookie => Place::Cookie,
            };
            let named = wire.name(&p.shape_name);
            let slot = (place, named.text().to_owned());
            if !self.op.params.contains_key(&slot) {
                self.new_field(slot.1.len())?;
            }
            let field = self.op.params.entry(slot).or_default();
            field.seen.add(named, variable(p), self.flow);
            field.observe(serial, &p.value, judge);
        }
        Ok(read)
    }

    fn request_body(&mut self, exchange: &Exchange<'_>, read: BodyRead) -> Result<(), InferError> {
        let body = exchange.request.body;
        if body.is_empty() {
            return Ok(());
        }
        self.op.bodies += 1;
        if (read.form || read.multipart) && !exchange.request_body_whole {
            // Its fields were not folded (`params`): counted, as every body
            // not read whole.
            self.not_read(NotRead::Cut);
            return Ok(());
        }
        if read.form
            && let Some(fields) = self.op.form.as_mut()
        {
            fields.bodies += 1;
        }
        if read.multipart
            && let Some(fields) = self.op.multipart.as_mut()
        {
            fields.bodies += 1;
        }
        if read.json {
            if !(exchange.request_body_whole && body.len() <= MAX_BODY) {
                self.not_read(NotRead::Cut);
                return Ok(());
            }
            if !schema::is_json(body) {
                self.not_read(NotRead::Invalid);
                return Ok(());
            }
            if self.op.json.is_none() {
                self.budget.spend(schema::NODE_COST)?;
            }
            let (count, node) = self.op.json.get_or_insert_with(|| (0, Node::default()));
            *count += 1;
            let mut ctx = Ctx::new(
                self.budget,
                self.sensitive,
                self.wire,
                Some((&mut self.op.made, self.max_parameters)),
            );
            ctx.flow = self.flow;
            return schema::fold_json(node, body, &mut ctx);
        }
        if read.form || read.multipart {
            return Ok(());
        }
        // Judged as captured, before the case is folded (`wire`).
        let raw = exchange
            .request
            .content_type
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .map(|t| t.split(';').next().unwrap_or("").trim().to_owned())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let held = self.wire.holds_secret(&raw);
        let media = raw.to_ascii_lowercase();
        if READ_MEDIA.contains(&media.as_str()) {
            // A JSON, form or multipart body `shape` did not read (over its
            // size, or doubtful): not described, counted.
            self.not_read(if exchange.request_body_whole && body.len() <= MAX_BODY {
                NotRead::Invalid
            } else {
                NotRead::Cut
            });
            return Ok(());
        }
        self.op.unread = Some(
            self.op
                .unread
                .map_or(NotRead::Media, |r| r.min(NotRead::Media)),
        );
        let media = if held {
            REDACTED_MEDIA.into()
        } else {
            self.wire.media(&media)
        };
        self.op
            .other_media
            .insert(clip(&media, MAX_MEDIA_TYPE).to_owned());
        if self.op.other_media.len() > MAX_MEDIA {
            self.op.other_media.pop_last();
        }
        Ok(())
    }

    /// A request body not read for its fields: counted, and kept on the
    /// operation (bn-3907).
    fn not_read(&mut self, why: NotRead) {
        self.skipped.bodies += 1;
        self.op.unread = Some(self.op.unread.map_or(why, |r| r.min(why)));
    }

    fn response(&mut self, answer: &Answer<'_>) -> Result<(), InferError> {
        if !(100..=599).contains(&answer.status) {
            return Ok(());
        }
        if !self.op.responses.contains_key(&answer.status) {
            self.budget
                .spend(ENTRY_COST + std::mem::size_of::<Response>())?;
        }
        let response = self.op.responses.entry(answer.status).or_default();
        response.count += 1;
        let Some(media) = answer.media_type.filter(|m| !m.is_empty()) else {
            return Ok(());
        };
        let media = self.wire.media(media);
        let media = clip(&media, MAX_MEDIA_TYPE);
        if !response.media.contains_key(media) {
            let json = is_json_media(media);
            self.budget
                .spend(ENTRY_COST + media.len() + if json { schema::NODE_COST } else { 0 })?;
            response
                .media
                .insert(media.to_owned(), json.then(Node::default));
        }
        let (Some(Some(node)), Some(body)) = (response.media.get_mut(media), answer.body) else {
            return Ok(());
        };
        if body.len() <= MAX_BODY && schema::is_json(body) {
            let mut ctx = Ctx::new(self.budget, self.sensitive, self.wire, None);
            schema::fold_json(node, body, &mut ctx)
        } else {
            self.skipped.bodies += 1;
            Ok(())
        }
    }
}

/// Whether a query, form or multipart parameter's name is itself variable
/// (`shape::pair_name`, the decision its shape name spells); a header's or
/// a cookie's never is.
fn variable(p: &shape::Param) -> bool {
    matches!(
        p.location,
        Location::Query | Location::Form | Location::Multipart
    ) && shape::pair_name(&p.name) == shape::PairName::Variable
}

/// A path parameter's value without the extension its segment kept
/// (`42.json` of `{id}.json@3` is `42`).
fn path_value(p: &shape::Param) -> &str {
    p.name
        .rsplit_once('@')
        .and_then(|(written, _)| written.split_once("}."))
        .and_then(|(_, ext)| p.value.strip_suffix(ext))
        .and_then(|v| v.strip_suffix('.'))
        .unwrap_or(&p.value)
}

// ---- The result ------------------------------------------------------------------

/// An inferred description.
#[derive(Debug)]
pub struct Inferred {
    host: Option<String>,
    /// The gate's judge (`openapi`).
    wire: Wire,
    flows: u64,
    ops: BTreeMap<(String, String), Op>,
    skipped: Skipped,
    bytes: u64,
    max_document: usize,
}

/// The operations of one path, with the names of its placeholders.
struct PathItem<'a> {
    /// The `OpenAPI` path (`/orders/{id}`).
    path: String,
    /// Placeholder segment number, parameter name.
    names: BTreeMap<usize, String>,
    /// Method (lower case) and operation.
    ops: Vec<(&'a str, &'a Op)>,
}

impl Inferred {
    /// The host described (canonical), when one was named or seen and it
    /// holds no secret (`wire`).
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Flows admitted.
    #[must_use]
    pub const fn flows(&self) -> u64 {
        self.flows
    }

    /// What was left out.
    #[must_use]
    pub const fn skipped(&self) -> Skipped {
        self.skipped
    }

    /// Bytes of description charged.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Operations.
    #[must_use]
    pub fn operation_count(&self) -> usize {
        self.ops.len()
    }

    /// Examples shown as [`MASK`]: parameters, fields and schema values.
    #[must_use]
    pub fn masked(&self) -> u64 {
        let field = |f: &Field| u64::from(matches!(f.example.shown(), Some(Shown::Masked)));
        let mut total = 0;
        for op in self.ops.values() {
            total += op.path.values().map(|p| field(&p.field)).sum::<u64>();
            total += op.params.values().map(field).sum::<u64>();
            for fields in [&op.form, &op.multipart].into_iter().flatten() {
                total += fields.fields.values().map(field).sum::<u64>();
            }
            total += op.json.as_ref().map_or(0, |(_, n)| n.masked());
            for response in op.responses.values() {
                total += response
                    .media
                    .values()
                    .flatten()
                    .map(Node::masked)
                    .sum::<u64>();
            }
        }
        total
    }

    /// Every origin the operations are on, sorted.
    fn origins(&self) -> BTreeSet<&Origin> {
        self.ops.values().flat_map(|op| &op.origins).collect()
    }

    /// The path items, in path-key order.
    fn path_items(&self) -> Vec<PathItem<'_>> {
        let mut items: Vec<PathItem<'_>> = Vec::new();
        let mut last: Option<&str> = None;
        for ((key, method), op) in &self.ops {
            if last != Some(key.as_str()) {
                items.push(PathItem {
                    path: key.clone(),
                    names: BTreeMap::new(),
                    ops: Vec::new(),
                });
                last = Some(key);
            }
            if let Some(item) = items.last_mut() {
                item.ops.push((method, op));
            }
        }
        for item in &mut items {
            let mut seen: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
            for (_, op) in &item.ops {
                for (n, param) in &op.path {
                    seen.entry(*n)
                        .or_default()
                        .extend(param.names.iter().map(String::as_str));
                }
            }
            let joined: BTreeMap<usize, String> = seen
                .into_iter()
                .map(|(n, names)| (n, names.into_iter().collect::<Vec<_>>().join("_or_")))
                .collect();
            let mut uses: BTreeMap<&str, usize> = BTreeMap::new();
            for name in joined.values() {
                *uses.entry(name).or_default() += 1;
            }
            let names: BTreeMap<usize, String> = joined
                .iter()
                .map(|(n, name)| {
                    let unique = uses.get(name.as_str()).copied().unwrap_or(0) <= 1;
                    let name = if name.is_empty() { "param" } else { name };
                    (
                        *n,
                        if unique {
                            name.to_owned()
                        } else {
                            format!("{name}{n}")
                        },
                    )
                })
                .collect();
            let mut path = String::new();
            for (n, segment) in item.path.split('/').filter(|s| !s.is_empty()).enumerate() {
                path.push('/');
                match (segment.find("{}"), names.get(&(n + 1))) {
                    (Some(at), Some(name)) => {
                        path.push_str(&segment[..=at]);
                        path.push_str(name);
                        path.push_str(&segment[at + 1..]);
                    }
                    _ => path.push_str(segment),
                }
            }
            if path.is_empty() {
                path.push('/');
            }
            item.path = path;
            item.names = names;
        }
        items
    }

    /// The operations as `api import` normalizes a document's: the same
    /// method, origin (the smallest the operation was seen on), template,
    /// pattern, body media type and parameters (location, name, type,
    /// whether required, example) that reading the written document back
    /// with `crate::api_doc::parse` gives. Ordered by key.
    #[must_use]
    pub fn operations(&self) -> Vec<Operation> {
        self.observed().into_iter().map(|o| o.operation).collect()
    }

    /// bn-3907: [`Self::operations`], each with what its names are and
    /// whether its request bodies were read ([`Observed`]). Ordered by key.
    #[must_use]
    pub fn observed(&self) -> Vec<Observed> {
        let mut out: Vec<Observed> = Vec::new();
        for item in self.path_items() {
            for (method, op) in &item.ops {
                out.push(operation(&item, method, op));
            }
        }
        out.sort_by_key(|o| o.operation.key());
        out
    }

    /// The `OpenAPI` 3.1 document, as JSON: ASCII, two-space indents, one
    /// line feed at the end.
    ///
    /// # Errors
    ///
    /// [`InferError::DocumentTooLarge`] past [`Limits::max_document`].
    pub fn to_json(&self) -> Result<Vec<u8>, InferError> {
        openapi::write(self, self.max_document)
    }
}

/// The request body media type `api_doc` reads an operation's body fields
/// from: JSON, then a form, then multipart, then the first `+json`, then
/// the first.
fn chosen_media(op: &Op) -> Option<String> {
    if op.json.is_some() {
        return Some("application/json".to_owned());
    }
    if op.form.is_some() {
        return Some("application/x-www-form-urlencoded".to_owned());
    }
    if op.multipart.is_some() {
        return Some("multipart/form-data".to_owned());
    }
    op.other_media
        .iter()
        .find(|m| m.starts_with("application/") && m.ends_with("+json"))
        .or_else(|| op.other_media.first())
        .cloned()
}

/// A field's type and format for `api_doc` and the document.
fn field_type(field: &Field) -> ParamType {
    field.scalar.map_or(ParamType::String, Scalar::param_type)
}

/// An example's text for `api_doc`.
fn example_text(example: &Example) -> Option<(String, ExampleSource)> {
    example.shown().map(|shown| {
        let text = match shown {
            Shown::Sample(sample) => sample.text.clone(),
            Shown::Masked => MASK.to_owned(),
        };
        (text, ExampleSource::Example)
    })
}

fn param(
    location: DocLocation,
    name: &str,
    ty: ParamType,
    required: bool,
    example: &Example,
) -> api_doc::Param {
    let (example, example_source) = match example_text(example) {
        Some((text, source)) => (Some(text), Some(source)),
        None => (None, None),
    };
    api_doc::Param {
        location,
        name: name.to_owned(),
        ty,
        required,
        example,
        example_source,
    }
}

#[expect(clippy::too_many_lines, reason = "one operation, field by field")]
fn operation(item: &PathItem<'_>, method: &str, op: &Op) -> Observed {
    let mut params: BTreeMap<(DocLocation, String), api_doc::Param> = BTreeMap::new();
    let mut names: BTreeSet<(DocLocation, Name)> = BTreeSet::new();
    let mut name_flows = BTreeMap::new();
    let mut put = |p: api_doc::Param, seen: Seen| {
        if seen.literal {
            name_flows.insert((p.location, p.name.clone()), seen.flows.flows());
        }
        names.extend(seen.names(&p.name).map(|n| (p.location, n)));
        params.insert((p.location, p.name.clone()), p);
    };
    for (n, path) in &op.path {
        if let Some(name) = item.names.get(n) {
            put(
                param(
                    DocLocation::Path,
                    name,
                    field_type(&path.field),
                    true,
                    &path.field.example,
                ),
                Seen::default(),
            );
        }
    }
    for ((place, name), field) in &op.params {
        put(
            param(
                place.doc(),
                name,
                field_type(field),
                field.present == op.flows,
                &field.example,
            ),
            field.seen,
        );
    }
    let media = chosen_media(op);
    let body_required = op.bodies == op.flows;
    match media.as_deref() {
        Some("application/json") => {
            if let Some((_, node)) = &op.json
                && node.kinds & schema::kind::OBJECT != 0
            {
                for (name, prop) in &node.props {
                    let example =
                        if prop.node.kinds & (schema::kind::OBJECT | schema::kind::ARRAY) == 0 {
                            prop.node.example.clone()
                        } else {
                            Example::default()
                        };
                    put(
                        param(
                            DocLocation::Body,
                            name,
                            schema::primary(prop.node.kinds),
                            body_required && prop.present == node.objects,
                            &example,
                        ),
                        prop.seen,
                    );
                }
            }
        }
        Some("application/x-www-form-urlencoded" | "multipart/form-data") => {
            let fields = if op.json.is_none() && op.form.is_some() {
                op.form.as_ref()
            } else {
                op.multipart.as_ref()
            };
            for (name, field) in fields.map(|f| &f.fields).into_iter().flatten() {
                put(
                    param(
                        DocLocation::Body,
                        name,
                        field_type(field),
                        body_required && fields.is_some_and(|f| field.present == f.bodies),
                        &field.example,
                    ),
                    field.seen,
                );
            }
        }
        _ => {}
    }
    Observed {
        operation: Operation {
            method: method.to_ascii_uppercase(),
            origin: op.origins.first().cloned(),
            pattern: api_doc::pattern(&item.path),
            template: item.path.clone(),
            graphql: None,
            operation_id: None,
            summary: None,
            content_type: media,
            params: params.into_values().collect(),
        },
        names: names.into_iter().collect(),
        body: match op.unread {
            Some(why) => RequestBody::NotRead(why),
            None if op.bodies == 0 => RequestBody::Absent,
            None => RequestBody::Read,
        },
        flows: op.evidence.flows(),
        name_flows,
    }
}
