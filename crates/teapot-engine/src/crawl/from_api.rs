//! `crawl start --from-api` (bn-35go, plan 9.11): imported API operations
//! as ordinary frontier entries.
//!
//! `api import` (bn-3hnr) stores the operations of a description in the
//! `api_*` tables. This module reads them ([`read`]), builds one request for
//! each operation ([`plan`]) and pushes the requests into the crawl's
//! frontier ([`queue`], `Frontier::push_api`). From there they are items
//! like any other: the frontier's rules, then `JobRef::admit` (budgets,
//! stop, window), the session sender, the gate (scope and pass) and the
//! allocator. There is no other send path. Each flow keeps origin `crawl`
//! (the layout gives new origins only to probe traffic, which this is not)
//! and carries the tag [`TAG`] and `api-doc:<ID>` (the document the request
//! was built from), so the flows of an API crawl can be told apart.
//!
//! # The descriptions are untrusted
//!
//! A description is the tester's input, not captured authority. Nothing in
//! it is followed or trusted as a credential:
//!
//! - A reference to another file or a URL was never opened by `api import`,
//!   and nothing here opens one: the only inputs are the stored rows.
//! - The origin of a request is the stored origin of its operation (scheme,
//!   canonical host, port), and its path is the template's. Neither an
//!   example nor the template can change them: path values are
//!   percent-encoded as one segment (every byte but `A-Z a-z 0-9 - . _ ~`),
//!   query values are form-encoded, every path segment is checked once the
//!   values are in (rule 2), and the URL must hold exactly the path built.
//! - Only a value the document supplied (`example`, `default`, `enum`) or a
//!   Postman collection recorded goes into a request; one `api import` made
//!   from the type alone (`schema`) is no value (review cr-nxbzl8).
//! - A request body is judged by the frontier's avoid rules as an HTML
//!   form's fields are (`Frontier::push_api`): `--include-destructive`
//!   alone lets a destructive pair through.
//! - Header and cookie parameters are never sent, whatever they hold. The
//!   crawl's session alone supplies credentials. A sensitive example was
//!   masked by `api import` and is no value at all here.
//! - An origin out of scope is skipped (`out-of-scope`) before the frontier,
//!   which checks the same scope again, and the gate judges every request
//!   when it is sent.
//!
//! # Methods
//!
//! An operation on no origin is `unplaced` and one out of scope
//! `out-of-scope`, whatever its method. Then [`ApiMethods::Safe`] (the default) sends only `GET`, `HEAD` and
//! `OPTIONS` operations; the others are `method-not-allowed`.
//! [`ApiMethods::All`] adds `POST`, `PUT`, `PATCH` and `DELETE` (level 2:
//! `crawl start` confirms with [`will_send`], the count per method and
//! origin). Any other method (`TRACE`) is `method-not-crawled`. GraphQL
//! fields are `graphql`: a field needs a selection set the stored rows do
//! not have.
//!
//! # Values: one rule, the same output in any order
//!
//! For one operation of one document:
//!
//! 1. A parameter's value is its stored example when the document supplied
//!    it or a collection recorded it. A masked example, or one made from
//!    the type (`schema`), is no value. There are no invented values.
//! 2. Path: every `{name}` of the template takes the value of the path
//!    parameter `name`. None, or an empty one: `missing-value` (`path
//!    name`). Each segment, values in and percent-decoded, must not be `.`
//!    or `..` nor hold `/` or `\`, and the URL must hold the very path
//!    built: otherwise `malformed-example` (`path name`, or `path
//!    template` when the template's own text is at fault). One check for
//!    every importer: they all store `{name}` templates.
//! 3. Query: every query parameter with a value, in name order. A required
//!    one with none: `missing-value` (`query name`); an optional one is left
//!    out.
//! 4. Body (state-changing methods only): every body field with a value, in
//!    name order, as a JSON object (a document naming no media type, or a
//!    JSON one) or form-encoded (`application/x-www-form-urlencoded`). Any
//!    other media type: `unsupported-body` (`body application/xml`). A
//!    required field with none: `missing-value` (`body name`). A declared
//!    body (a media type, or any field) is built in full or not at all:
//!    with no field to build it from (a scalar or array schema, an object
//!    whose properties were not read, a Postman raw body that is not an
//!    object), `unsupported-body` (`body has no fields`). The importers
//!    store a media type for every body a description declares, an empty
//!    or unreadable one too (`api_doc::UNNAMED_MEDIA` when none is named),
//!    so a declared body is never read as no body. The stored rows
//!    do not say whether a body is optional, so none is left out.
//! 5. A value must be of its type: an `integer` an integer, a `number` a
//!    JSON number, a `boolean` `true` or `false`; in a JSON body an `array`
//!    or `object` must parse as one. Otherwise `malformed-example` (`query
//!    limit`).
//! 6. A value longer than [`MAX_VALUE_BYTES`] or a body longer than
//!    [`MAX_BODY_BYTES`]: `too-large`.
//!
//! The same method on the same path pattern of the same origin is one
//! operation however many documents name it. Each document's version is
//! resolved by the rule above; the operation's request is the least of the
//! resolved ones by URL, then body. When none resolves, its outcome is the
//! least skip by reason, then detail. Operations are ordered by origin,
//! pattern, method and GraphQL field. Nothing depends on the order the
//! documents were imported in or their IDs, except which document a tie
//! names (`api-doc:`).
//!
//! # Bounds
//!
//! The rows are read under [`LIMITS`] (operations, parameters of one
//! operation, bytes of text), each row charged as it is read
//! (`teapot_store::api_docs::crawl_operations`); past a limit nothing is
//! read and the crawl does not start. Values and bodies are bounded above.
//! The frontier's own bounds (`max-pages`, `max-url-bytes`, the memory and
//! queue caps) hold over the requests, and the job's budget over the sends.
//!
//! Owner: bn-35go (notes/m6-5-layout.md).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Map, Value};
use teapot_api::commands::crawl::{
    API_LISTED, ApiCrawl, ApiEstimate, ApiMethods, ApiOperation, ReasonCount,
};
use teapot_core::api_doc::{ExampleSource, Origin};
use teapot_core::crawl::{ApiBody, ApiEntry, Frontier, InScope, Method, Verdict};
use teapot_core::html::Url;
use teapot_core::redact::{RecordedText, RecordedUrl};
use teapot_store::annotate::Connection;
use teapot_store::api_docs::{self, CrawlOp, CrawlParam, CrawlReadError, CrawlReadLimits};

/// What is read of the stored operations at most.
pub const LIMITS: CrawlReadLimits = CrawlReadLimits {
    max_operations: 50_000,
    max_parameters: 512,
    max_bytes: 32 << 20,
};
/// Longest value put in a request.
pub const MAX_VALUE_BYTES: usize = teapot_core::api_doc::MAX_EXAMPLE;
/// Longest body built.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// The tag on every flow of a request built from an operation.
pub const TAG: &str = "from-api";
/// The prefix of the tag naming the document (`api-doc:3`).
pub const DOC_TAG: &str = "api-doc:";

/// The stable words of the operations not requested before the frontier
/// (the frontier adds its own: `duplicate`, `destructive`, ...).
pub mod skip {
    /// The origin is not in scope.
    pub const OUT_OF_SCOPE: &str = "out-of-scope";
    /// The operation is on no origin.
    pub const UNPLACED: &str = "unplaced";
    /// A required value has no example.
    pub const MISSING_VALUE: &str = "missing-value";
    /// An example is not of its type.
    pub const MALFORMED_EXAMPLE: &str = "malformed-example";
    /// A state-changing method without `--api-methods all`.
    pub const METHOD_NOT_ALLOWED: &str = "method-not-allowed";
    /// A method the crawl never sends (`TRACE`).
    pub const METHOD_NOT_CRAWLED: &str = "method-not-crawled";
    /// A GraphQL field.
    pub const GRAPHQL: &str = "graphql";
    /// A body of a media type the crawl does not build.
    pub const UNSUPPORTED_BODY: &str = "unsupported-body";
    /// A value or body over its bound.
    pub const TOO_LARGE: &str = "too-large";
}

/// Which documents a crawl reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// Every stored document.
    All,
    /// One document, by its ID.
    Document(i64),
}

/// Why an operation is not requested.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Skip {
    /// One of [`skip`].
    pub reason: &'static str,
    /// The parameter concerned (`path id`), for `missing-value`,
    /// `malformed-example` and `too-large`.
    pub detail: Option<String>,
}

impl Skip {
    const fn of(reason: &'static str) -> Self {
        Self {
            reason,
            detail: None,
        }
    }

    fn on(reason: &'static str, param: &CrawlParam) -> Self {
        Self {
            reason,
            detail: Some(format!("{} {}", param.location, param.name)),
        }
    }
}

/// A request built for an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The frontier entry.
    pub entry: ApiEntry,
    /// Header and cookie parameters of the operation, never sent.
    pub headers_left_out: u64,
}

/// One operation and what the plan made of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The method as stored (upper case).
    pub method: String,
    /// The origin, when the operation has one (`http://127.0.0.1:8080`).
    pub origin: Option<String>,
    /// The path as the description spells it, or the GraphQL field.
    pub operation: String,
    /// The request, or why there is none.
    pub outcome: Result<Resolved, Skip>,
}

/// The operations of a crawl from `--from-api`, in the crawl's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPlan {
    /// The documents read, ascending.
    pub documents: Vec<i64>,
    /// The method policy.
    pub methods: ApiMethods,
    /// The operations.
    pub ops: Vec<Planned>,
}

impl ApiPlan {
    /// The requests, in order.
    pub fn entries(&self) -> impl Iterator<Item = &ApiEntry> {
        self.ops
            .iter()
            .filter_map(|p| p.outcome.as_ref().ok().map(|r| &r.entry))
    }
}

/// Why no plan could be read.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    /// No document is stored.
    #[error("no API description is imported")]
    NoDocument,
    /// The document asked for is not stored.
    #[error("no imported API description has ID {0}")]
    UnknownDocument(i64),
    /// The rows could not be read, or are over [`LIMITS`].
    #[error(transparent)]
    Read(#[from] CrawlReadError),
}

/// Reads the operations `selection` names and plans them ([`plan`]).
///
/// # Errors
///
/// [`PlanError`]: nothing is planned.
pub fn read(
    conn: &Connection,
    selection: Selection,
    methods: ApiMethods,
    in_scope: &dyn Fn(&Url) -> bool,
) -> Result<ApiPlan, PlanError> {
    let ids = api_docs::document_ids(conn).map_err(CrawlReadError::from)?;
    let (documents, filter) = match selection {
        Selection::All if ids.is_empty() => return Err(PlanError::NoDocument),
        Selection::All => (ids, None),
        Selection::Document(id) if ids.contains(&id) => (vec![id], Some(id)),
        Selection::Document(id) => return Err(PlanError::UnknownDocument(id)),
    };
    let ops = api_docs::crawl_operations(conn, filter, LIMITS)?;
    Ok(plan(&ops, documents, methods, in_scope))
}

/// Sort key of a method: the crawl's methods in [`Method::ALL`] order, then
/// any other by its text.
fn method_rank(method: &str) -> (usize, String) {
    Method::ALL
        .iter()
        .position(|m| m.as_str() == method)
        .map_or_else(
            || (Method::ALL.len(), method.to_owned()),
            |i| (i, String::new()),
        )
}

type GroupKey = (String, String, (usize, String), String);

/// Plans `ops` (module docs, "Values"): pure, the same output for the same
/// rows in any order.
#[must_use]
pub fn plan(
    ops: &[CrawlOp],
    documents: Vec<i64>,
    methods: ApiMethods,
    in_scope: &dyn Fn(&Url) -> bool,
) -> ApiPlan {
    let mut groups: BTreeMap<GroupKey, (String, Vec<Result<Resolved, Skip>>)> = BTreeMap::new();
    for op in ops {
        let origin = op.origin.as_ref().map(|o| {
            Origin {
                scheme: o.scheme.clone(),
                host: o.host.clone(),
                port: o.port,
            }
            .label()
        });
        let key = (
            origin.clone().unwrap_or_default(),
            op.pattern.clone(),
            method_rank(&op.method),
            op.graphql.clone().unwrap_or_default(),
        );
        let shown = op.graphql.clone().unwrap_or_else(|| op.template.clone());
        let resolved = resolve(op, origin.as_deref(), methods, in_scope);
        let slot = groups
            .entry(key)
            .or_insert_with(|| (shown.clone(), Vec::new()));
        // The operation's text shown: the least of its documents'.
        if shown < slot.0 {
            slot.0 = shown;
        }
        slot.1.push(resolved);
    }
    let ops = groups
        .into_iter()
        .map(|((origin, _, (rank, other), _), (operation, members))| {
            let method = Method::ALL
                .get(rank)
                .map_or(other, |m| m.as_str().to_owned());
            Planned {
                method,
                origin: (!origin.is_empty()).then_some(origin),
                operation,
                outcome: choose(members),
            }
        })
        .collect();
    ApiPlan {
        documents,
        methods,
        ops,
    }
}

/// The least resolved request by URL then body; else the least skip.
fn choose(members: Vec<Result<Resolved, Skip>>) -> Result<Resolved, Skip> {
    let (oks, errs): (Vec<_>, Vec<_>) = members.into_iter().partition(Result::is_ok);
    let best = oks.into_iter().flatten().min_by(|a, b| {
        let key = |r: &Resolved| {
            (
                r.entry.url.as_str().to_owned(),
                r.entry.body.as_ref().map(|b| b.bytes.clone()),
                r.entry.document,
            )
        };
        key(a).cmp(&key(b))
    });
    best.ok_or_else(|| {
        errs.into_iter()
            .filter_map(Result::err)
            .min()
            .unwrap_or_else(|| Skip::of(skip::UNPLACED))
    })
}

/// One operation of one document by the rule (module docs).
fn resolve(
    op: &CrawlOp,
    origin: Option<&str>,
    methods: ApiMethods,
    in_scope: &dyn Fn(&Url) -> bool,
) -> Result<Resolved, Skip> {
    // Where first: an origin out of scope is said as such whatever else.
    let origin = origin.ok_or_else(|| Skip::of(skip::UNPLACED))?;
    let mut url = Url::parse(&format!("{origin}/")).map_err(|_| Skip::of(skip::UNPLACED))?;
    if !in_scope(&url) {
        return Err(Skip::of(skip::OUT_OF_SCOPE));
    }
    if op.graphql.is_some() {
        return Err(Skip::of(skip::GRAPHQL));
    }
    let method = Method::of(&op.method).ok_or_else(|| Skip::of(skip::METHOD_NOT_CRAWLED))?;
    if !method.is_safe() && methods != ApiMethods::All {
        return Err(Skip::of(skip::METHOD_NOT_ALLOWED));
    }
    let by = |location: &'static str| op.params.iter().filter(move |p| p.location == location);
    // Path (rule 2), built and checked here, segment by segment.
    let path = build_path(&op.template, |name| {
        let missing = || Skip {
            reason: skip::MISSING_VALUE,
            detail: Some(format!("path {name}")),
        };
        let param = by("path").find(|p| p.name == name).ok_or_else(missing)?;
        value(param)?.filter(|v| !v.is_empty()).ok_or_else(missing)
    })?;
    url.set_path(&path);
    // The request's path is exactly the one built: nothing the URL parser
    // does (a dot segment, a `\`) may move it.
    if url.path() != path {
        return Err(Skip {
            reason: skip::MALFORMED_EXAMPLE,
            detail: Some("path template".to_owned()),
        });
    }
    // Query, in name order.
    let mut query: Vec<(&str, String)> = Vec::new();
    for param in sorted(by("query")) {
        match value(param)? {
            Some(v) => query.push((&param.name, v)),
            None if param.required => return Err(Skip::on(skip::MISSING_VALUE, param)),
            None => {}
        }
    }
    if !query.is_empty() {
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
    }
    // Body (rule 4): state-changing methods only. A body the description
    // declares (a media type, or any field) is built in full or the
    // operation is skipped: it is never sent without it.
    let fields: Vec<&CrawlParam> = sorted(by("body"));
    let declared = op.content_type.is_some() || !fields.is_empty();
    let body = if method.is_safe() || !declared {
        None
    } else {
        Some(body(op, &fields)?)
    };
    let headers_left_out = op
        .params
        .iter()
        .filter(|p| p.location == "header" || p.location == "cookie")
        .count() as u64;
    Ok(Resolved {
        entry: ApiEntry {
            method,
            url,
            body,
            operation: format!("{} {}", op.method, op.template),
            document: op.document,
        },
        headers_left_out,
    })
}

fn sorted<'a>(params: impl Iterator<Item = &'a CrawlParam>) -> Vec<&'a CrawlParam> {
    let mut v: Vec<&CrawlParam> = params.collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// A parameter's value (rule 1): its example, only when the document
/// supplied it (`example`, `default`, `enum`) or a Postman collection
/// recorded it, and it is not masked. A value made from the type alone
/// (`schema`), or of no known source, is no value. The one place a value
/// for a request is taken from.
fn value(param: &CrawlParam) -> Result<Option<String>, Skip> {
    let documented = matches!(
        param.source,
        Some(
            ExampleSource::Example
                | ExampleSource::Default
                | ExampleSource::Enum
                | ExampleSource::Recorded
        )
    );
    let Some(example) = param
        .example
        .as_deref()
        .filter(|_| documented && !param.masked)
    else {
        return Ok(None);
    };
    if example.len() > MAX_VALUE_BYTES {
        return Err(Skip::on(skip::TOO_LARGE, param));
    }
    if !of_type(&param.ty, example) {
        return Err(Skip::on(skip::MALFORMED_EXAMPLE, param));
    }
    Ok(Some(example.to_owned()))
}

/// The path of `template` with `path_value` for each `{name}` (rule 2),
/// checked before any URL parser sees it: every segment, values in, is
/// percent-decoded and must not be `.` or `..` nor hold a `/` or a `\`.
/// The template's own text is held to the same rule (`/../x`).
fn build_path(
    template: &str,
    path_value: impl Fn(&str) -> Result<String, Skip>,
) -> Result<String, Skip> {
    let malformed = |detail: String| Skip {
        reason: skip::MALFORMED_EXAMPLE,
        detail: Some(detail),
    };
    let Some(rest) = template.strip_prefix('/') else {
        return Err(malformed("path template".to_owned()));
    };
    let mut path = String::new();
    for segment in rest.split('/') {
        let mut built = String::new();
        let names = fill_segment(segment, &mut built, &path_value)?;
        let decoded = percent_decoded(&built);
        if decoded == b"." || decoded == b".." || decoded.iter().any(|b| matches!(b, b'/' | b'\\'))
        {
            return Err(malformed(if names.is_empty() {
                "path template".to_owned()
            } else {
                format!("path {}", names.join(" "))
            }));
        }
        path.push('/');
        path.push_str(&built);
    }
    Ok(path)
}

/// The bytes `text` stands for, each `%XX` decoded.
fn percent_decoded(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let hex = |i: usize| bytes.get(i).and_then(|b| char::from(*b).to_digit(16));
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(h), Some(l)) = (hex(i + 1), hex(i + 2))
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(0));
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

/// The body of `op` from `fields` (module docs, rule 4).
fn body(op: &CrawlOp, fields: &[&CrawlParam]) -> Result<ApiBody, Skip> {
    let media = op
        .content_type
        .as_deref()
        .map(|t| t.split(';').next().unwrap_or(t).trim().to_ascii_lowercase());
    let json = media
        .as_deref()
        .is_none_or(|m| m == "application/json" || m.ends_with("+json"));
    let form = media.as_deref() == Some("application/x-www-form-urlencoded");
    if !json && !form {
        return Err(Skip {
            reason: skip::UNSUPPORTED_BODY,
            detail: media.map(|m| format!("body {m}")),
        });
    }
    // No field to build it from (a scalar or array schema, an object with
    // no properties read, a Postman raw body that is not an object).
    if fields.is_empty() {
        return Err(Skip {
            reason: skip::UNSUPPORTED_BODY,
            detail: Some("body has no fields".to_owned()),
        });
    }
    let mut pairs: Vec<(&CrawlParam, String)> = Vec::new();
    for &field in fields {
        match value(field)? {
            Some(v) => pairs.push((field, v)),
            None if field.required => return Err(Skip::on(skip::MISSING_VALUE, field)),
            None => {}
        }
    }
    let (bytes, content_type) = if json {
        let mut object = Map::new();
        for (field, v) in &pairs {
            let typed =
                json_value(&field.ty, v).ok_or_else(|| Skip::on(skip::MALFORMED_EXAMPLE, field))?;
            object.insert(field.name.clone(), typed);
        }
        (
            serde_json::to_vec(&Value::Object(object)).unwrap_or_default(),
            "application/json".to_owned(),
        )
    } else {
        let mut out = Url::parse("http://x/").expect("a fixed URL parses");
        out.query_pairs_mut()
            .extend_pairs(pairs.iter().map(|(f, v)| (f.name.as_str(), v.as_str())));
        (
            out.query().unwrap_or_default().as_bytes().to_vec(),
            "application/x-www-form-urlencoded".to_owned(),
        )
    };
    if bytes.len() > MAX_BODY_BYTES {
        return Err(Skip::of(skip::TOO_LARGE));
    }
    Ok(ApiBody {
        bytes,
        content_type,
    })
}

/// Rule 5: `example` is of type `ty` (path, query and body alike).
fn of_type(ty: &str, example: &str) -> bool {
    match ty {
        "integer" => {
            let digits = example.strip_prefix('-').unwrap_or(example);
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (example.parse::<i64>().is_ok() || example.parse::<u64>().is_ok())
        }
        "number" => serde_json::from_str::<Value>(example).is_ok_and(|v| v.is_number()),
        "boolean" => matches!(example, "true" | "false"),
        _ => true,
    }
}

/// A body field's JSON value: a number, boolean, array or object parsed
/// from the example (it must be one), anything else a string.
fn json_value(ty: &str, example: &str) -> Option<Value> {
    match ty {
        "integer" | "number" | "boolean" => serde_json::from_str(example).ok(),
        "array" => serde_json::from_str::<Value>(example)
            .ok()
            .filter(Value::is_array),
        "object" => serde_json::from_str::<Value>(example)
            .ok()
            .filter(Value::is_object),
        _ => Some(Value::String(example.to_owned())),
    }
}

/// Appends `segment` of a template to `out`, each `{name}` replaced by
/// `value(name)` percent-encoded (every byte but the unreserved ones), the
/// literal text encoded as a path segment holds it ([`push_literal`]).
/// Returns the names, in order.
fn fill_segment(
    segment: &str,
    out: &mut String,
    value: impl Fn(&str) -> Result<String, Skip>,
) -> Result<Vec<String>, Skip> {
    let mut names = Vec::new();
    let mut rest = segment;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}').map(|c| open + c) else {
            break;
        };
        push_literal(&rest[..open], out);
        let name = &rest[open + 1..close];
        let v = value(name)?;
        names.push(name.to_owned());
        for b in v.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        rest = &rest[close + 1..];
    }
    push_literal(rest, out);
    Ok(names)
}

/// A template's literal text as a path segment: the unreserved and
/// sub-delimiter characters, `:`, `@` and a `%XX` escape as they are,
/// every other byte percent-encoded, so `Url::set_path` changes nothing.
fn push_literal(text: &str, out: &mut String) {
    let bytes = text.as_bytes();
    let hex = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_hexdigit);
    for (i, &b) in bytes.iter().enumerate() {
        let kept = b.is_ascii_alphanumeric()
            || b"-._~!$&'()*+,;=:@".contains(&b)
            || (b == b'%' && hex(i + 1) && hex(i + 2));
        if kept {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// Pushes the plan's requests into `frontier`, in order: one verdict per
/// operation, `None` for one with no request.
pub fn queue<S: InScope>(frontier: &mut Frontier<S>, plan: &ApiPlan) -> Vec<Option<Verdict>> {
    plan.ops
        .iter()
        .map(|p| p.outcome.as_ref().ok().map(|r| frontier.push_api(&r.entry)))
        .collect()
}

/// The report of `plan` once [`queue`] gave `verdicts`.
#[must_use]
pub fn report(plan: &ApiPlan, verdicts: &[Option<Verdict>]) -> ApiCrawl {
    let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
    let mut estimate: BTreeMap<(String, usize), u64> = BTreeMap::new();
    let mut out = ApiCrawl {
        documents: plan
            .documents
            .iter()
            .map(|d| u64::try_from(*d).unwrap_or(0))
            .collect(),
        methods: plan.methods.as_str().to_owned(),
        allowed: Method::ALL
            .iter()
            .filter(|m| m.is_safe() || plan.methods == ApiMethods::All)
            .map(|m| m.as_str().to_owned())
            .collect(),
        read: plan.ops.len() as u64,
        ..ApiCrawl::default()
    };
    for (i, op) in plan.ops.iter().enumerate() {
        let verdict = verdicts.get(i).copied().flatten();
        let (outcome, detail) = match (&op.outcome, verdict) {
            (Ok(_), Some(Verdict::Queued)) => ("queued", None),
            (Ok(_), Some(Verdict::Skipped(reason))) => (reason.as_str(), None),
            (Ok(_), None) => ("not-queued", None),
            (Err(skip), _) => (skip.reason, skip.detail.clone()),
        };
        if let Ok(r) = &op.outcome {
            out.headers_left_out += r.headers_left_out;
            if outcome == "queued" {
                out.planned += 1;
                if !r.entry.method.is_safe() {
                    out.state_changing += 1;
                }
                let rank = method_rank(r.entry.method.as_str()).0;
                *estimate
                    .entry((op.origin.clone().unwrap_or_default(), rank))
                    .or_insert(0) += 1;
            }
        }
        if outcome != "queued" {
            *skipped.entry(outcome.to_owned()).or_insert(0) += 1;
        }
        if out.operations.len() < API_LISTED {
            let entry = op.outcome.as_ref().ok().map(|r| &r.entry);
            out.operations.push(ApiOperation {
                method: op.method.clone(),
                origin: op.origin.clone(),
                operation: RecordedText::record_cut(
                    &op.operation,
                    teapot_core::crawl::MAX_LABEL_BYTES,
                ),
                target: entry.map(|e| RecordedUrl::record(e.url.as_str())),
                body_bytes: entry.and_then(|e| e.body.as_ref().map(|b| b.bytes.len() as u64)),
                outcome: outcome.to_owned(),
                detail,
            });
        } else {
            out.operations_cut = true;
        }
    }
    out.skipped = skipped
        .into_iter()
        .map(|(reason, count)| ReasonCount { reason, count })
        .collect();
    out.estimate = estimate
        .into_iter()
        .map(|((origin, rank), count)| ApiEstimate {
            method: Method::ALL
                .get(rank)
                .map_or_else(String::new, |m| m.as_str().to_owned()),
            origin,
            count,
        })
        .collect();
    out
}

/// The confirmation's words (`--api-methods all`): every request queued, per
/// method and origin, the state-changing ones first.
#[must_use]
pub fn will_send(report: &ApiCrawl) -> String {
    let list = |unsafe_only: bool| -> Vec<String> {
        report
            .estimate
            .iter()
            .filter(|e| Method::of(&e.method).is_some_and(|m| m.is_safe() != unsafe_only))
            .map(|e| format!("{} {} to {}", e.count, e.method, e.origin))
            .collect()
    };
    let changing = list(true);
    let safe = list(false);
    let mut text = format!(
        "--api-methods all sends {} state-changing request(s) built from the API descriptions' \
         examples ({}), which may change state on the target",
        report.state_changing,
        if changing.is_empty() {
            "none".to_owned()
        } else {
            changing.join(", ")
        }
    );
    if !safe.is_empty() {
        let _ = write!(text, ", and {}", safe.join(", "));
    }
    text.push_str("; links in the answers are crawled with GET as usual");
    text
}

#[cfg(test)]
mod tests {
    use teapot_store::api_docs::ApiHost;

    use super::*;

    fn param(
        location: &str,
        name: &str,
        ty: &str,
        required: bool,
        example: Option<&str>,
    ) -> CrawlParam {
        CrawlParam {
            location: location.to_owned(),
            name: name.to_owned(),
            ty: ty.to_owned(),
            required,
            example: example.map(str::to_owned),
            masked: false,
            source: example.map(|_| ExampleSource::Example),
        }
    }

    fn op(method: &str, template: &str, params: Vec<CrawlParam>) -> CrawlOp {
        CrawlOp {
            document: 1,
            method: method.to_owned(),
            origin: Some(ApiHost {
                scheme: "http".to_owned(),
                host: "api.test".to_owned(),
                port: 8080,
            }),
            template: template.to_owned(),
            pattern: template
                .split('/')
                .map(|s| if s.starts_with('{') { "{*}" } else { s })
                .collect::<Vec<_>>()
                .join("/"),
            graphql: None,
            content_type: None,
            params,
        }
    }

    fn any(_: &Url) -> bool {
        true
    }

    fn one(o: CrawlOp, methods: ApiMethods) -> Result<Resolved, Skip> {
        plan(&[o], vec![1], methods, &any).ops.remove(0).outcome
    }

    fn url_of(o: CrawlOp) -> String {
        one(o, ApiMethods::Safe)
            .expect("resolved")
            .entry
            .url
            .to_string()
    }

    #[test]
    fn values_come_from_examples_encoded_so_they_cannot_move_the_request() {
        let get = op(
            "GET",
            "/teas/{id}/notes",
            vec![
                param("path", "id", "string", true, Some("a?c#d@evil.test:80")),
                param("query", "q", "string", false, Some("x&y=z")),
                param("query", "a", "integer", false, Some("10")),
                param("query", "unused", "string", false, None),
            ],
        );
        assert_eq!(
            url_of(get),
            "http://api.test:8080/teas/a%3Fc%23d%40evil.test%3A80/notes?a=10&q=x%26y%3Dz"
        );
        // Two placeholders in one segment, literal text kept.
        let file = op(
            "GET",
            "/files/{name}.{ext}",
            vec![
                param("path", "name", "string", true, Some("r e")),
                param("path", "ext", "string", true, Some("txt")),
            ],
        );
        assert_eq!(url_of(file), "http://api.test:8080/files/r%20e.txt");
    }

    fn malformed(detail: &str) -> Result<String, Skip> {
        Err(Skip {
            reason: skip::MALFORMED_EXAMPLE,
            detail: Some(detail.to_owned()),
        })
    }

    fn target(template: &str, values: &[(&str, &str)]) -> Result<String, Skip> {
        let params = values
            .iter()
            .map(|(n, v)| param("path", n, "string", true, Some(v)))
            .collect();
        one(op("GET", template, params), ApiMethods::Safe).map(|r| r.entry.url.to_string())
    }

    #[test]
    fn no_segment_is_a_dot_segment_or_holds_a_slash_once_the_values_are_in() {
        // Review cr-nxbzl8 (th-a3qx2g): every form, from a value, from the
        // template's own text, or from both joined in one segment.
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);
        let cases: [Case<'_>; 14] = [
            ("/a/{p}", &[("p", ".")], "path p"),
            ("/a/{p}", &[("p", "..")], "path p"),
            ("/base/.{id}/charge", &[("id", ".")], "path id"),
            ("/base/{id}./charge", &[("id", ".")], "path id"),
            ("/base/{a}{b}/charge", &[("a", "."), ("b", ".")], "path a b"),
            ("/base/{id}", &[("id", "a/b")], "path id"),
            ("/base/{id}", &[("id", "a\\b")], "path id"),
            ("/base/%2e/charge", &[], "path template"),
            ("/base/%2E%2e/charge", &[], "path template"),
            ("/base/%2e./charge", &[], "path template"),
            ("/base/.%2e/charge", &[], "path template"),
            ("/base/../charge", &[], "path template"),
            ("/base/a%2Fb/charge", &[], "path template"),
            ("/base/a%5Cb/charge", &[], "path template"),
        ];
        for (template, values, detail) in cases {
            assert_eq!(target(template, values), malformed(detail), "{template}");
        }
        // What is not a dot segment stays exactly as built.
        assert_eq!(
            target("/base/.{id}/x", &[("id", "a")]),
            Ok("http://api.test:8080/base/.a/x".to_owned())
        );
        assert_eq!(
            target("/base/{id}", &[("id", "...")]),
            Ok("http://api.test:8080/base/...".to_owned())
        );
        // A value's own `%` is a character, never an escape.
        assert_eq!(
            target("/base/{id}", &[("id", "%2e")]),
            Ok("http://api.test:8080/base/%252e".to_owned())
        );
        // A template's text the URL parser would change is refused too.
        assert_eq!(
            target("/base/a b|c", &[]),
            Ok("http://api.test:8080/base/a%20b%7Cc".to_owned())
        );
        assert_eq!(target("/base\\x", &[]), malformed("path template"));
    }

    #[test]
    fn a_value_made_from_the_type_alone_is_no_value() {
        // Review cr-nxbzl8 (th-p4b62q): path, query, JSON and form body.
        let schema = |location: &str, name: &str, ty: &str, v: &str| {
            let mut p = param(location, name, ty, true, Some(v));
            p.source = Some(ExampleSource::Schema);
            p
        };
        let missing = |detail: &str| Skip {
            reason: skip::MISSING_VALUE,
            detail: Some(detail.to_owned()),
        };
        let path = op(
            "GET",
            "/users/{id}",
            vec![schema("path", "id", "integer", "1")],
        );
        assert_eq!(one(path, ApiMethods::All), Err(missing("path id")));
        let query = op(
            "GET",
            "/users",
            vec![schema("query", "limit", "integer", "1")],
        );
        assert_eq!(one(query, ApiMethods::All), Err(missing("query limit")));
        let json = op(
            "POST",
            "/settings",
            vec![schema("body", "enabled", "boolean", "true")],
        );
        assert_eq!(one(json, ApiMethods::All), Err(missing("body enabled")));
        let mut form = op(
            "POST",
            "/settings",
            vec![schema("body", "mode", "string", "string")],
        );
        form.content_type = Some("application/x-www-form-urlencoded".to_owned());
        assert_eq!(one(form, ApiMethods::All), Err(missing("body mode")));
        // An optional one is left out; a source the store did not know is
        // no value either; every document or collection source is one.
        let mut optional = schema("query", "page", "integer", "1");
        optional.required = false;
        let r = one(op("GET", "/users", vec![optional]), ApiMethods::Safe).expect("resolved");
        assert_eq!(r.entry.url.as_str(), "http://api.test:8080/users");
        let mut unknown = param("query", "q", "string", true, Some("x"));
        unknown.source = None;
        assert_eq!(
            one(op("GET", "/s", vec![unknown]), ApiMethods::Safe),
            Err(missing("query q"))
        );
        for source in [
            ExampleSource::Example,
            ExampleSource::Default,
            ExampleSource::Enum,
            ExampleSource::Recorded,
        ] {
            let mut p = param("query", "q", "string", true, Some("x"));
            p.source = Some(source);
            assert!(
                one(op("GET", "/s", vec![p]), ApiMethods::Safe).is_ok(),
                "{source:?}"
            );
        }
    }

    #[test]
    fn a_declared_body_is_built_in_full_or_the_operation_is_skipped() {
        // Review cr-nxbzl8 (th-1y8lys): never a send without it.
        let unsupported = |detail: &str| Skip {
            reason: skip::UNSUPPORTED_BODY,
            detail: Some(detail.to_owned()),
        };
        let declared = |method: &str, media: Option<&str>, fields: Vec<CrawlParam>| {
            let mut o = op(method, "/charge", fields);
            o.content_type = media.map(str::to_owned);
            one(o, ApiMethods::All)
        };
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            // XML, multipart, Postman raw text: no field, or with fields.
            assert_eq!(
                declared(method, Some("application/xml"), Vec::new()),
                Err(unsupported("body application/xml")),
                "{method}"
            );
            assert_eq!(
                declared(
                    method,
                    Some("multipart/form-data"),
                    vec![param("body", "f", "string", true, Some("x"))]
                ),
                Err(unsupported("body multipart/form-data")),
                "{method}"
            );
            assert_eq!(
                declared(method, Some("text/plain"), Vec::new()),
                Err(unsupported("body text/plain")),
                "{method}"
            );
            // JSON or a form with nothing to build it from: a scalar or array
            // schema, an object with no properties read, a Postman raw body
            // that is not an object.
            for media in ["application/json", "application/x-www-form-urlencoded"] {
                assert_eq!(
                    declared(method, Some(media), Vec::new()),
                    Err(unsupported("body has no fields")),
                    "{method} {media}"
                );
            }
        }
        // No body declared: none is sent. Optional fields with no value: the
        // empty object the description allows.
        let none = declared("POST", None, Vec::new()).expect("resolved");
        assert!(none.entry.body.is_none());
        let empty = declared(
            "POST",
            Some("application/json"),
            vec![param("body", "note", "string", false, None)],
        )
        .expect("resolved");
        assert_eq!(empty.entry.body.expect("body").bytes, b"{}");
        // A safe method sends no body, declared or not.
        let get = op("GET", "/charge", Vec::new());
        let mut get = get;
        get.content_type = Some("application/xml".to_owned());
        assert!(
            one(get, ApiMethods::Safe)
                .expect("get")
                .entry
                .body
                .is_none()
        );
    }

    #[test]
    fn absent_and_malformed_values_have_stable_outcomes() {
        let missing_path = op("GET", "/teas/{id}", Vec::new());
        assert_eq!(
            one(missing_path, ApiMethods::Safe).expect_err("refused"),
            Skip {
                reason: skip::MISSING_VALUE,
                detail: Some("path id".to_owned())
            }
        );
        let required_query = op(
            "GET",
            "/teas",
            vec![param("query", "limit", "integer", true, None)],
        );
        assert_eq!(
            one(required_query, ApiMethods::Safe).expect_err("refused"),
            Skip {
                reason: skip::MISSING_VALUE,
                detail: Some("query limit".to_owned())
            }
        );
        for (ty, bad) in [
            ("integer", "ten"),
            ("integer", "1.5"),
            ("number", "x"),
            ("boolean", "yes"),
        ] {
            let o = op(
                "GET",
                "/teas",
                vec![param("query", "v", ty, false, Some(bad))],
            );
            assert_eq!(
                one(o, ApiMethods::Safe).expect_err("refused").reason,
                skip::MALFORMED_EXAMPLE,
                "{ty} {bad}"
            );
        }
        let long = "x".repeat(MAX_VALUE_BYTES + 1);
        let o = op(
            "GET",
            "/t",
            vec![param("query", "v", "string", false, Some(&long))],
        );
        assert_eq!(
            one(o, ApiMethods::Safe).expect_err("refused").reason,
            skip::TOO_LARGE
        );
    }

    #[test]
    fn a_masked_example_is_no_value_and_headers_and_cookies_are_never_sent() {
        let mut token = param("query", "token", "string", true, None);
        token.masked = true;
        let o = op("GET", "/me", vec![token]);
        assert_eq!(
            one(o, ApiMethods::Safe).expect_err("refused").reason,
            skip::MISSING_VALUE
        );
        let o = op(
            "GET",
            "/me",
            vec![
                param(
                    "header",
                    "Authorization",
                    "string",
                    true,
                    Some("Bearer abc"),
                ),
                param("cookie", "sid", "string", true, Some("s1")),
            ],
        );
        let r = one(o, ApiMethods::Safe).expect("resolved");
        assert_eq!(r.entry.url.as_str(), "http://api.test:8080/me");
        assert!(r.entry.body.is_none());
        assert_eq!(r.headers_left_out, 2);
    }

    #[test]
    fn only_safe_methods_without_the_opt_in() {
        for m in ["GET", "HEAD", "OPTIONS"] {
            assert!(
                one(op(m, "/x", Vec::new()), ApiMethods::Safe).is_ok(),
                "{m}"
            );
        }
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(
                one(op(m, "/x", Vec::new()), ApiMethods::Safe)
                    .expect_err("refused")
                    .reason,
                skip::METHOD_NOT_ALLOWED,
                "{m}"
            );
            assert!(one(op(m, "/x", Vec::new()), ApiMethods::All).is_ok(), "{m}");
        }
        assert_eq!(
            one(op("TRACE", "/x", Vec::new()), ApiMethods::All)
                .expect_err("refused")
                .reason,
            skip::METHOD_NOT_CRAWLED
        );
        let mut gql = op("POST", "/graphql", Vec::new());
        gql.graphql = Some("query teas".to_owned());
        assert_eq!(
            one(gql, ApiMethods::All).expect_err("refused").reason,
            skip::GRAPHQL
        );
        let mut unplaced = op("GET", "/x", Vec::new());
        unplaced.origin = None;
        assert_eq!(
            one(unplaced, ApiMethods::Safe).expect_err("refused").reason,
            skip::UNPLACED
        );
        let out = plan(
            &[op("GET", "/x", Vec::new())],
            vec![1],
            ApiMethods::Safe,
            &|_| false,
        );
        assert_eq!(
            out.ops[0].outcome.clone().expect_err("refused").reason,
            skip::OUT_OF_SCOPE
        );
    }

    #[test]
    fn bodies_are_typed_json_or_a_form_and_nothing_else() {
        let fields = || {
            vec![
                param("body", "name", "string", true, Some("sencha")),
                param("body", "count", "integer", false, Some("3")),
                param("body", "tags", "array", false, Some("[\"a\"]")),
                param("body", "note", "string", false, None),
            ]
        };
        let r = one(op("POST", "/teas", fields()), ApiMethods::All).expect("json");
        let body = r.entry.body.expect("body");
        assert_eq!(body.content_type, "application/json");
        assert_eq!(
            String::from_utf8(body.bytes).expect("utf-8"),
            r#"{"count":3,"name":"sencha","tags":["a"]}"#
        );
        let mut form = op("PUT", "/teas", fields());
        form.content_type = Some("application/x-www-form-urlencoded".to_owned());
        let body = one(form, ApiMethods::All)
            .expect("form")
            .entry
            .body
            .expect("body");
        assert_eq!(body.bytes, b"count=3&name=sencha&tags=%5B%22a%22%5D");
        let mut xml = op("POST", "/teas", fields());
        xml.content_type = Some("application/xml".to_owned());
        assert_eq!(
            one(xml, ApiMethods::All).expect_err("refused").reason,
            skip::UNSUPPORTED_BODY
        );
        let bad = op(
            "POST",
            "/teas",
            vec![param("body", "tags", "array", false, Some("{}"))],
        );
        assert_eq!(
            one(bad, ApiMethods::All).expect_err("refused"),
            Skip {
                reason: skip::MALFORMED_EXAMPLE,
                detail: Some("body tags".to_owned())
            }
        );
        let missing = op(
            "PATCH",
            "/teas",
            vec![param("body", "name", "string", true, None)],
        );
        assert_eq!(
            one(missing, ApiMethods::All).expect_err("refused").reason,
            skip::MISSING_VALUE
        );
        // A safe method never carries a body.
        let get = one(op("GET", "/teas", fields()), ApiMethods::Safe).expect("get");
        assert!(get.entry.body.is_none());
    }

    #[test]
    fn the_plan_is_the_same_in_any_order_and_one_request_per_operation() {
        let mut by_id = op(
            "GET",
            "/teas/{id}",
            vec![param("path", "id", "integer", true, Some("2"))],
        );
        by_id.document = 1;
        let mut by_tea = op(
            "GET",
            "/teas/{tea}",
            vec![param("path", "tea", "integer", true, Some("1"))],
        );
        by_tea.document = 2;
        let mut unvalued = op("GET", "/teas/{id}", Vec::new());
        unvalued.document = 3;
        let mut health = op("GET", "/health", Vec::new());
        health.document = 2;
        let mut delete = op(
            "DELETE",
            "/teas/{id}",
            vec![param("path", "id", "integer", true, Some("1"))],
        );
        delete.document = 1;
        let rows = [by_id, by_tea, unvalued, health, delete];
        let first = plan(&rows, vec![1, 2, 3], ApiMethods::All, &any);
        let mut reversed = rows.to_vec();
        reversed.reverse();
        assert_eq!(plan(&reversed, vec![1, 2, 3], ApiMethods::All, &any), first);
        let shown: Vec<(String, String, String)> = first
            .ops
            .iter()
            .map(|p| {
                (
                    p.method.clone(),
                    p.operation.clone(),
                    p.outcome
                        .as_ref()
                        .map_or_else(|s| s.reason.to_owned(), |r| r.entry.url.to_string()),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                (
                    "GET".to_owned(),
                    "/health".to_owned(),
                    "http://api.test:8080/health".to_owned()
                ),
                (
                    "GET".to_owned(),
                    "/teas/{id}".to_owned(),
                    "http://api.test:8080/teas/1".to_owned()
                ),
                (
                    "DELETE".to_owned(),
                    "/teas/{id}".to_owned(),
                    "http://api.test:8080/teas/1".to_owned()
                ),
            ]
        );
        // The least resolved request is document 2's (`/teas/1`).
        assert_eq!(
            first.ops[1].outcome.as_ref().map(|r| r.entry.document),
            Ok(2)
        );
    }

    #[test]
    fn the_report_counts_per_method_and_origin_and_the_confirmation_says_so() {
        let rows = [
            op("GET", "/a", Vec::new()),
            op("GET", "/b", Vec::new()),
            op("DELETE", "/a", Vec::new()),
            op("POST", "/b", Vec::new()),
            op("TRACE", "/a", Vec::new()),
        ];
        let p = plan(&rows, vec![1], ApiMethods::All, &any);
        let mut frontier =
            Frontier::new(teapot_core::crawl::Options::default(), any).expect("frontier");
        let verdicts = queue(&mut frontier, &p);
        let r = report(&p, &verdicts);
        assert_eq!((r.read, r.planned, r.state_changing), (5, 4, 2));
        let est: Vec<(&str, u64)> = r
            .estimate
            .iter()
            .map(|e| (e.method.as_str(), e.count))
            .collect();
        assert_eq!(est, [("GET", 2), ("POST", 1), ("DELETE", 1)]);
        assert_eq!(r.skipped.len(), 1);
        assert_eq!(r.skipped[0].reason, skip::METHOD_NOT_CRAWLED);
        let words = will_send(&r);
        assert!(
            words.contains("2 state-changing request(s)")
                && words.contains("1 POST to http://api.test:8080")
                && words.contains("1 DELETE to http://api.test:8080")
                && words.contains("2 GET to http://api.test:8080"),
            "{words}"
        );
        // Every item is queued once, in plan order, depth 0, tagged as API.
        let mut seen = Vec::new();
        while let Some(item) = frontier.next() {
            assert!(item.from_api() && item.depth == 0);
            seen.push(format!("{} {}", item.method.as_str(), item.url.path()));
        }
        assert_eq!(seen, ["GET /a", "DELETE /a", "GET /b", "POST /b"]);
    }
}
