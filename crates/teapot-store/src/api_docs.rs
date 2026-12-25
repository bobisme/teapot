//! Persistence of supplied API descriptions: `api_documents`,
//! `api_operations` and `api_parameters` (schema v13).
//!
//! Owner: bn-3hnr (M6.5, notes/m6-5-layout.md). The documents are read and
//! normalized by `teapot_core::api_doc`; `teapot api import` stores them
//! here; `sitemap show` reads them back as `unseen` operations.
//!
//! # One document per source
//!
//! A document is known by its source: the kind (`file` now; `url` and
//! `graphql` for bn-1r35) and the source text (an absolute path, a URL).
//! Importing the same source again replaces what it said, in one
//! transaction ([`store`]):
//!
//! - the same normalized content (the fingerprint) writes only the
//!   document's digest, size and import time: [`Outcome::Unchanged`];
//! - other content keeps the document's ID and the ID of every operation
//!   whose key is still there, rewrites the parameters and removes the
//!   operations that are gone: [`Outcome::Updated`].
//!
//! [`store_then`] runs one more step in that transaction when the import
//! changed the document's server (bn-20fd8).
//!
//! A failure anywhere rolls the whole import back: the tables hold the old
//! document or the new one, never a part.
//!
//! # Masking
//!
//! An example that looks like a credential is not stored: the site map's
//! rule for samples decides ([`crate::sitemap::sample_is_sensitive`]), and
//! the parameter row keeps its name with `masked = 1` and no example.
//!
//! # Unseen operations
//!
//! [`is_seen`] asks whether the site map holds a node for an operation:
//! the same scheme, host, port and method, and a template with the
//! operation's segments, where a `{*}` segment of the operation matches any
//! one segment. A GraphQL field is seen when a node of its endpoint lists
//! it among the root fields its requests selected (`query user`, `mutation
//! login`, exact text: bn-2nui7), which teapot reads from the captured query
//! text. The operation name does not count: it is the client's own label.
//! A node stored before schema version 25 lists none, so its fields show as
//! unseen until they are captured again.
//!
//! # The crawl's read side (bn-35go)
//!
//! [`crawl_operations`] reads the operations of one document or all of
//! them, with their parameters, for `crawl start --from-api`. Every row is
//! charged against [`CrawlReadLimits`] as it is read; past a limit nothing
//! is returned.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension as _, params};
use teapot_core::api_doc::{ApiDoc, ExampleSource, Location as DocLocation, Operation, Param};
use teapot_core::shape::Location;

/// Where a document came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceKind {
    /// A local file, by its absolute path.
    File,
    /// A URL (bn-1r35).
    Url,
    /// A GraphQL endpoint asked for its schema (bn-1r35).
    GraphQl,
}

impl SourceKind {
    /// The `source_kind` column's text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Url => "url",
            Self::GraphQl => "graphql",
        }
    }
}

/// The longest source text stored.
pub const MAX_SOURCE: usize = 4096;

/// What one import says about where its bytes came from.
#[derive(Debug, Clone, Copy)]
pub struct Import<'a> {
    /// The kind of source.
    pub kind: SourceKind,
    /// The absolute path or the URL.
    pub source: &'a str,
    /// `sha256:` of the bytes read (`teapot_core::api_doc::digest`).
    pub digest: &'a str,
    /// Bytes read.
    pub size: u64,
    /// The `--server` given, when one was.
    pub server: Option<&'a str>,
    /// When, in Unix nanoseconds.
    pub at_ns: i64,
}

/// What an import did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A new document.
    Imported,
    /// A known source whose content changed.
    Updated,
    /// A known source with the same normalized content.
    Unchanged,
}

impl Outcome {
    /// The word the command prints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imported => "imported",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
        }
    }
}

/// What [`store`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    /// The document's ID.
    pub document: i64,
    /// New, changed or the same.
    pub outcome: Outcome,
    /// Operations the document holds now.
    pub operations: u64,
    /// Parameters the document holds now.
    pub parameters: u64,
    /// Of them, examples not stored because they look like credentials.
    pub masked: u64,
}

/// A stored document, as [`document`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentRow {
    /// Its ID.
    pub id: i64,
    /// `sha256:` of the bytes last read.
    pub digest: String,
    /// The normalized document's digest.
    pub fingerprint: String,
    /// Operations.
    pub operations: u64,
    /// The `--server` it was imported with.
    pub server: Option<String>,
}

/// Why an import could not be stored.
#[derive(Debug, thiserror::Error)]
pub enum ApiDocsError {
    /// The source text is empty or longer than [`MAX_SOURCE`].
    #[error("the source is empty or longer than {MAX_SOURCE} bytes")]
    Source,
    /// SQLite failed; nothing was written.
    #[error("API description store: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// The site map's location for a parameter of `location`, for the masking
/// rule.
const fn mask_location(location: DocLocation) -> Location {
    match location {
        DocLocation::Path => Location::Path,
        DocLocation::Query => Location::Query,
        DocLocation::Header => Location::Header,
        DocLocation::Cookie => Location::Cookie,
        // A body field, a GraphQL argument, and any later location: the
        // JSON rule also reads each segment of a dotted name.
        _ => Location::Json,
    }
}

/// The example stored for `param`: `None` and masked when it looks like a
/// credential.
fn stored_example(param: &Param) -> (Option<&str>, Option<&'static str>, bool) {
    match (&param.example, param.example_source) {
        (Some(example), Some(source)) => {
            if crate::sitemap::sample_is_sensitive(
                mask_location(param.location),
                &param.name,
                example,
            ) {
                (None, None, true)
            } else {
                (Some(example.as_str()), Some(source.as_str()), false)
            }
        }
        _ => (None, None, false),
    }
}

fn u64_of(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn i64_of(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The stored document of a source, if there is one.
///
/// # Errors
///
/// SQLite errors.
pub fn document(
    conn: &Connection,
    kind: SourceKind,
    source: &str,
) -> rusqlite::Result<Option<DocumentRow>> {
    conn.query_row(
        "SELECT id, digest, fingerprint, operations, server FROM api_documents \
         WHERE source_kind = ?1 AND source = ?2",
        params![kind.as_str(), source],
        |r| {
            Ok(DocumentRow {
                id: r.get(0)?,
                digest: r.get(1)?,
                fingerprint: r.get(2)?,
                operations: u64_of(r.get(3)?),
                server: r.get(4)?,
            })
        },
    )
    .optional()
}

/// Stores `doc` as what `import`'s source says now, in one transaction.
///
/// # Errors
///
/// [`ApiDocsError::Source`] for a source text out of bounds; SQLite errors.
/// Either way nothing is written.
pub fn store(
    conn: &mut Connection,
    doc: &ApiDoc,
    import: &Import<'_>,
) -> Result<Stored, ApiDocsError> {
    store_then(conn, doc, import, |_| Ok(())).map(|(stored, _)| stored)
}

/// [`store`]; when the source was stored before with another `server`, runs
/// `moved` in the same transaction, over the new rows, and gives its result.
///
/// # Errors
///
/// As [`store`], and what `moved` fails with. Either way nothing is written.
pub fn store_then<T>(
    conn: &mut Connection,
    doc: &ApiDoc,
    import: &Import<'_>,
    moved: impl FnOnce(&Connection) -> Result<T, ApiDocsError>,
) -> Result<(Stored, Option<T>), ApiDocsError> {
    if import.source.is_empty() || import.source.len() > MAX_SOURCE {
        return Err(ApiDocsError::Source);
    }
    let fingerprint = doc.fingerprint();
    let tx = conn.transaction()?;
    let known = document(&tx, import.kind, import.source)?;
    let other_server = known
        .as_ref()
        .is_some_and(|row| row.server.as_deref() != import.server);
    let stored = match known {
        Some(row) if row.fingerprint == fingerprint => {
            tx.execute(
                "UPDATE api_documents SET digest = ?2, size = ?3, imported_at = ?4, server = ?5 \
                 WHERE id = ?1",
                params![
                    row.id,
                    import.digest,
                    i64_of(import.size),
                    import.at_ns,
                    import.server
                ],
            )?;
            let (parameters, masked) = tx.query_row(
                "SELECT count(*), coalesce(sum(p.masked), 0) FROM api_parameters AS p \
                 JOIN api_operations AS o ON o.id = p.operation WHERE o.document = ?1",
                [row.id],
                |r| Ok((u64_of(r.get(0)?), u64_of(r.get(1)?))),
            )?;
            Stored {
                document: row.id,
                outcome: Outcome::Unchanged,
                operations: row.operations,
                parameters,
                masked,
            }
        }
        known => write(&tx, doc, import, &fingerprint, known.map(|row| row.id))?,
    };
    let then = other_server.then(|| moved(&tx)).transpose()?;
    tx.commit()?;
    Ok((stored, then))
}

/// Writes the document row, its operations and their parameters.
fn write(
    tx: &Connection,
    doc: &ApiDoc,
    import: &Import<'_>,
    fingerprint: &str,
    known: Option<i64>,
) -> Result<Stored, ApiDocsError> {
    let operations = doc.operations.len() as u64;
    let values = params![
        import.kind.as_str(),
        import.source,
        doc.format.as_str(),
        doc.spec_version,
        doc.title,
        doc.version,
        import.server,
        import.digest,
        fingerprint,
        i64_of(import.size),
        import.at_ns,
        i64_of(operations),
        i64_of(doc.external_refs),
    ];
    let document = tx.query_row(
        "INSERT INTO api_documents (source_kind, source, format, spec_version, title, version, \
             server, digest, fingerprint, size, imported_at, operations, external_refs) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT (source_kind, source) DO UPDATE SET format = excluded.format, \
             spec_version = excluded.spec_version, title = excluded.title, \
             version = excluded.version, server = excluded.server, digest = excluded.digest, \
             fingerprint = excluded.fingerprint, size = excluded.size, \
             imported_at = excluded.imported_at, operations = excluded.operations, \
             external_refs = excluded.external_refs \
         RETURNING id",
        values,
        |r| r.get::<_, i64>(0),
    )?;
    let mut keys = BTreeSet::new();
    let mut parameters = 0;
    let mut masked = 0;
    for op in &doc.operations {
        let key = op.key();
        let id = upsert_operation(tx, document, &key, op)?;
        keys.insert(key);
        tx.execute("DELETE FROM api_parameters WHERE operation = ?1", [id])?;
        let mut insert = tx.prepare_cached(
            "INSERT INTO api_parameters (operation, location, name, type, required, example, \
                 example_source, masked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for param in &op.params {
            let (example, source, hidden) = stored_example(param);
            insert.execute(params![
                id,
                param.location.as_str(),
                param.name,
                param.ty.as_str(),
                i64::from(param.required),
                example,
                source,
                i64::from(hidden),
            ])?;
            parameters += 1;
            masked += u64::from(hidden);
        }
    }
    if known.is_some() {
        // The operations the new content no longer has.
        let mut gone = Vec::new();
        {
            let mut stmt =
                tx.prepare("SELECT id, op_key FROM api_operations WHERE document = ?1")?;
            let mut rows = stmt.query([document])?;
            while let Some(r) = rows.next()? {
                let key: String = r.get(1)?;
                if !keys.contains(&key) {
                    gone.push(r.get::<_, i64>(0)?);
                }
            }
        }
        for id in gone {
            tx.execute("DELETE FROM api_operations WHERE id = ?1", [id])?;
        }
    }
    Ok(Stored {
        document,
        outcome: if known.is_some() {
            Outcome::Updated
        } else {
            Outcome::Imported
        },
        operations,
        parameters,
        masked,
    })
}

fn upsert_operation(
    tx: &Connection,
    document: i64,
    key: &str,
    op: &Operation,
) -> rusqlite::Result<i64> {
    let (scheme, host, port) = op.origin.as_ref().map_or((None, None, None), |o| {
        (
            Some(o.scheme.as_str()),
            Some(o.host.as_str()),
            Some(i64::from(o.port)),
        )
    });
    let mut stmt = tx.prepare_cached(
        "INSERT INTO api_operations (document, op_key, method, scheme, host, port, template, \
             pattern, graphql, operation_id, summary, content_type) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
         ON CONFLICT (document, op_key) DO UPDATE SET method = excluded.method, \
             scheme = excluded.scheme, host = excluded.host, port = excluded.port, \
             template = excluded.template, pattern = excluded.pattern, \
             graphql = excluded.graphql, operation_id = excluded.operation_id, \
             summary = excluded.summary, content_type = excluded.content_type \
         RETURNING id",
    )?;
    stmt.query_row(
        params![
            document,
            key,
            op.method,
            scheme,
            host,
            port,
            op.template,
            op.pattern,
            op.graphql,
            op.operation_id,
            op.summary,
            op.content_type,
        ],
        |r| r.get(0),
    )
}

// ---- The site map's read side ---------------------------------------------------

/// An origin some imported operation is placed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiHost {
    /// `http` or `https`.
    pub scheme: String,
    /// Canonical host.
    pub host: String,
    /// Port.
    pub port: u16,
}

/// An imported operation placed on an origin, once however many documents
/// name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedOp {
    /// Upper-case method.
    pub method: String,
    /// The path as the first document spells it.
    pub template: String,
    /// The path as the site map spells it, `{*}` for a placeholder.
    pub pattern: String,
    /// `query NAME` (and so on) for a GraphQL field.
    pub graphql: Option<String>,
    /// The lowest ID of the documents that name it.
    pub document: i64,
}

/// Whether any document is stored.
///
/// # Errors
///
/// SQLite errors.
pub fn any(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS (SELECT 1 FROM api_documents)", [], |r| {
        r.get(0)
    })
}

/// Calls `visit` for every origin with a placed operation, `host` only when
/// given (no case), ordered as `sitemap::visit_hosts` orders the site map's
/// hosts. `visit` returns whether to go on.
///
/// # Errors
///
/// SQLite errors.
pub fn visit_hosts(
    conn: &Connection,
    host: Option<&str>,
    visit: &mut dyn FnMut(ApiHost) -> bool,
) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT scheme, host, port FROM api_operations \
         WHERE host IS NOT NULL AND (?1 IS NULL OR host = ?1) ORDER BY host, port, scheme",
    )?;
    let mut rows = stmt.query(params![host])?;
    while let Some(r) = rows.next()? {
        let row = ApiHost {
            scheme: r.get(0)?,
            host: r.get(1)?,
            port: u16::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
        };
        if !visit(row) {
            break;
        }
    }
    Ok(())
}

/// Calls `visit` for each operation placed on one origin, ordered by
/// pattern, method and GraphQL field. `visit` returns whether to go on.
///
/// # Errors
///
/// SQLite errors.
pub fn visit_ops(
    conn: &Connection,
    origin: &ApiHost,
    visit: &mut dyn FnMut(PlacedOp) -> bool,
) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare_cached(
        "SELECT method, min(template), pattern, graphql, min(document) FROM api_operations \
         WHERE host = ?1 AND port = ?2 AND scheme = ?3 \
         GROUP BY method, pattern, graphql ORDER BY pattern, method, graphql",
    )?;
    let mut rows = stmt.query(params![origin.host, i64::from(origin.port), origin.scheme])?;
    while let Some(r) = rows.next()? {
        let op = PlacedOp {
            method: r.get(0)?,
            template: r.get(1)?,
            pattern: r.get(2)?,
            graphql: r.get(3)?,
            document: r.get(4)?,
        };
        if !visit(op) {
            break;
        }
    }
    Ok(())
}

// ---- The crawl's read side (bn-35go) ---------------------------------------------

/// One stored parameter, as `crawl start --from-api` reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrawlParam {
    /// `path`, `query`, `header`, `cookie`, `body` or `argument`.
    pub location: String,
    /// Its name.
    pub name: String,
    /// `string`, `integer`, `number`, `boolean`, `array`, `object`, `file`
    /// or `unknown`.
    pub ty: String,
    /// The description says it is required.
    pub required: bool,
    /// The stored example; `None` when the description gave none or it was
    /// masked as a credential.
    pub example: Option<String>,
    /// The example looked like a credential and was not stored.
    pub masked: bool,
    /// Where [`CrawlParam::example`] came from (review cr-nxbzl8): the
    /// document (`example`, `default`, `enum`), a Postman collection
    /// (`recorded`), or the type alone (`schema`, which no request may
    /// carry). `None` with no example.
    pub source: Option<ExampleSource>,
}

/// The stored name of an example's source, read back; any other text is
/// `None`, a value of unknown source.
fn example_source(name: Option<&str>) -> Option<ExampleSource> {
    [
        ExampleSource::Example,
        ExampleSource::Default,
        ExampleSource::Enum,
        ExampleSource::Schema,
        ExampleSource::Recorded,
    ]
    .into_iter()
    .find(|s| Some(s.as_str()) == name)
}

/// One stored operation with its parameters, as `crawl start --from-api`
/// reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrawlOp {
    /// The document it belongs to.
    pub document: i64,
    /// Upper-case method.
    pub method: String,
    /// The origin it is placed on; `None` for an unplaced operation.
    pub origin: Option<ApiHost>,
    /// The path as the document spells it.
    pub template: String,
    /// The path as the site map spells it.
    pub pattern: String,
    /// `query NAME` (and so on) for a GraphQL field.
    pub graphql: Option<String>,
    /// The request body's media type the document names.
    pub content_type: Option<String>,
    /// Its parameters, ordered by location and name.
    pub params: Vec<CrawlParam>,
}

impl CrawlOp {
    /// The bytes of text it holds, for the reader's charge.
    fn bytes(&self) -> u64 {
        let texts = self.method.len()
            + self.template.len()
            + self.pattern.len()
            + self.graphql.as_ref().map_or(0, String::len)
            + self.content_type.as_ref().map_or(0, String::len)
            + self
                .origin
                .as_ref()
                .map_or(0, |o| o.scheme.len() + o.host.len());
        texts as u64
    }
}

/// What [`crawl_operations`] reads at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrawlReadLimits {
    /// Operations.
    pub max_operations: u64,
    /// Parameters of one operation.
    pub max_parameters: u64,
    /// Bytes of text in all (methods, paths, names, examples).
    pub max_bytes: u64,
}

/// Why [`crawl_operations`] read nothing.
#[derive(Debug, thiserror::Error)]
pub enum CrawlReadError {
    /// A limit was passed while reading: nothing is returned.
    #[error("the imported operations are over the crawl's limit of {limit} {what}")]
    TooLarge {
        /// `operations`, `parameters of one operation` or `bytes`.
        what: &'static str,
        /// The limit.
        limit: u64,
    },
    /// SQLite failed.
    #[error("API description store: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// The IDs of the stored documents, ascending.
///
/// # Errors
///
/// SQLite errors.
pub fn document_ids(conn: &Connection) -> rusqlite::Result<Vec<i64>> {
    let mut stmt = conn.prepare_cached("SELECT id FROM api_documents ORDER BY id")?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    rows.collect()
}

/// Every operation of `document` (of every document when `None`) with its
/// parameters, for `crawl start --from-api`.
///
/// Each row is charged against
/// `limits` as it is read, before it is kept; a row past a limit ends the
/// read with [`CrawlReadError::TooLarge`] and returns nothing. Ordered by
/// operation ID; the crawl puts them in its own order.
///
/// # Errors
///
/// [`CrawlReadError`].
pub fn crawl_operations(
    conn: &Connection,
    document: Option<i64>,
    limits: CrawlReadLimits,
) -> Result<Vec<CrawlOp>, CrawlReadError> {
    let mut stmt = conn.prepare_cached(
        "SELECT o.id, o.document, o.method, o.scheme, o.host, o.port, o.template, o.pattern,                 o.graphql, o.content_type, p.location, p.name, p.type, p.required, p.example,                 p.masked, p.example_source          FROM api_operations AS o LEFT JOIN api_parameters AS p ON p.operation = o.id          WHERE (?1 IS NULL OR o.document = ?1) ORDER BY o.id, p.location, p.name",
    )?;
    let mut rows = stmt.query(params![document])?;
    let mut ops: Vec<CrawlOp> = Vec::new();
    let mut last: Option<i64> = None;
    let mut bytes = 0_u64;
    let mut charge = |n: u64| -> Result<(), CrawlReadError> {
        bytes = bytes.saturating_add(n);
        if bytes > limits.max_bytes {
            return Err(CrawlReadError::TooLarge {
                what: "bytes",
                limit: limits.max_bytes,
            });
        }
        Ok(())
    };
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        if last != Some(id) {
            if ops.len() as u64 >= limits.max_operations {
                return Err(CrawlReadError::TooLarge {
                    what: "operations",
                    limit: limits.max_operations,
                });
            }
            let host: Option<String> = r.get(4)?;
            let origin = match (
                r.get::<_, Option<String>>(3)?,
                host,
                r.get::<_, Option<i64>>(5)?,
            ) {
                (Some(scheme), Some(host), Some(port)) => Some(ApiHost {
                    scheme,
                    host,
                    port: u16::try_from(port).unwrap_or(0),
                }),
                _ => None,
            };
            let op = CrawlOp {
                document: r.get(1)?,
                method: r.get(2)?,
                origin,
                template: r.get(6)?,
                pattern: r.get(7)?,
                graphql: r.get(8)?,
                content_type: r.get(9)?,
                params: Vec::new(),
            };
            charge(op.bytes())?;
            ops.push(op);
            last = Some(id);
        }
        let Some(location) = r.get::<_, Option<String>>(10)? else {
            continue;
        };
        let param = CrawlParam {
            location,
            name: r.get(11)?,
            ty: r.get(12)?,
            required: r.get::<_, i64>(13)? != 0,
            example: r.get(14)?,
            masked: r.get::<_, i64>(15)? != 0,
            source: example_source(r.get::<_, Option<String>>(16)?.as_deref()),
        };
        charge(
            (param.location.len()
                + param.name.len()
                + param.ty.len()
                + param.example.as_ref().map_or(0, String::len)) as u64,
        )?;
        let Some(op) = ops.last_mut() else {
            continue;
        };
        if op.params.len() as u64 >= limits.max_parameters {
            return Err(CrawlReadError::TooLarge {
                what: "parameters of one operation",
                limit: limits.max_parameters,
            });
        }
        op.params.push(param);
    }
    Ok(ops)
}

/// `pattern` as a GLOB over site-map templates: `{*}` is `*`, and the
/// characters GLOB reads are escaped.
#[must_use]
pub fn glob_of(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    for (i, segment) in pattern.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        if segment == "{*}" {
            out.push('*');
            continue;
        }
        for c in segment.chars() {
            match c {
                '*' => out.push_str("[*]"),
                '?' => out.push_str("[?]"),
                '[' => out.push_str("[[]"),
                c => out.push(c),
            }
        }
    }
    out
}

/// Whether the site map holds a node for `op` on `origin` (module docs,
/// "Unseen operations").
///
/// The template must have as many `/` as the pattern, so a `*` stands for
/// one whole segment: site-map templates have no empty segment.
///
/// # Errors
///
/// SQLite errors.
pub fn is_seen(conn: &Connection, origin: &ApiHost, op: &PlacedOp) -> rusqlite::Result<bool> {
    let slashes = i64::try_from(op.pattern.matches('/').count()).unwrap_or(i64::MAX);
    let field = op.graphql.as_deref();
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM sitemap_nodes \
         WHERE host = ?1 AND template GLOB ?2 AND method = ?3 AND port = ?4 AND scheme = ?5 \
           AND length(template) - length(replace(template, '/', '')) = ?6 \
           AND (?7 IS NULL OR EXISTS (SELECT 1 FROM json_each(graphql_fields) WHERE value = ?7)))",
    )?;
    stmt.query_row(
        params![
            origin.host,
            glob_of(&op.pattern),
            op.method,
            i64::from(origin.port),
            origin.scheme,
            slashes,
            field,
        ],
        |r| r.get(0),
    )
}

#[cfg(test)]
mod tests;
