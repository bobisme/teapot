//! Supplied API descriptions (plan 9.11), normalized to operations.
//!
//! The formats are `OpenAPI` 3, Swagger 2, Postman collections (v2.0 and
//! v2.1) and saved GraphQL introspection results, read from bytes.
//!
//! `teapot api import` (bn-3hnr) reads a local file and stores the result
//! (`teapot_store::api_docs`); `sitemap show` lists the operations no flow
//! has reached as `unseen`. Later bones read the same [`ApiDoc`]: a fetched
//! description (bn-1r35) is parsed here from the bytes it fetched, a crawl
//! from it (bn-35go) builds requests from the stored parameters.
//!
//! # Input is hostile, and this module has no I/O
//!
//! [`parse`] takes bytes and returns a value. It opens no file and no
//! socket, so a reference to another document can never be followed from
//! here. One budget (`budget.rs`) is made per document, and every step of
//! reading is charged to it *before* the step is taken: the JSON and YAML
//! tree builders, the reference resolver and the four readers all charge the
//! same totals, and a charge past a limit refuses the document. Nothing is
//! built first and measured after ([`Limits`], defaults in brackets):
//!
//! - **Size**: at most `max_bytes` (16 MiB) of input.
//! - **Depth**: at most `max_depth` (64) nested objects and arrays, each
//!   level charged as it opens (JSON by a streaming visitor, YAML as its
//!   events arrive), an alias's height carried into the collection it is
//!   placed in.
//! - **Nodes**: at most `max_nodes` (1,000,000) values, keys included, YAML
//!   aliases counted as the copies they make. An alias is charged the size
//!   of what it names *before* it is copied, so "billion laughs" stops at the
//!   limit and costs no more than it.
//! - **Text**: at most `max_scalar` (1 MiB) in one string, a string grown by
//!   a substituted variable included; at most `max_expanded` (64 MiB) made in
//!   all: strings and keys of the tree (aliases counted), substituted
//!   variables, decoded reference pointers, and the operations and
//!   parameters the readers make.
//! - **References**: at most `max_ref_follows` (100,000) local `$ref` steps;
//!   each step costs the same however long its chain is.
//! - **Steps**: at most `max_steps` (10,000,000) values the readers look at,
//!   a value looked at again through a reference counted each time: each
//!   value they look into (a path item, a parameter, a schema, a composition
//!   member) and each item of a list they search (`required`, `enum`, a
//!   `type` list, `consumes`). A schema shared by many operations costs its
//!   size each time it is read, and that is charged.
//! - **Output**: at most `max_operations` (20,000) operations read, each
//!   with at most `max_parameters` (512) parameter entries read. Both are
//!   counted as the readers read them, a repeated or left-out one too, so a
//!   document over a limit is refused at the entry that passes it.
//!
//! A document over any limit, or not valid JSON or YAML, or not one of the
//! four formats, is refused whole with a [`DocError`]: there is no partial
//! result to store.
//!
//! # References
//!
//! Only local references (`$ref: '#/components/schemas/Pet'`) are followed,
//! inside the document. A reference to anything else (`https://...`,
//! `./common.yaml#/X`, `/etc/passwd`) is never resolved: it is counted in
//! [`ApiDoc::external_refs`], and what it stands for is typed `unknown` (a
//! parameter or path item that is only such a reference is left out). A
//! chain of references that comes back to itself (`A` is `$ref B`, `B` is
//! `$ref A`), or an `allOf` that contains itself, is refused
//! ([`DocError::RefCycle`]); so is a local reference to nothing
//! ([`DocError::RefMissing`]). A schema that is recursive through its
//! properties (a tree node) is valid and is not walked: only the top level of
//! a request body becomes parameters.
//!
//! # Normalization
//!
//! - Methods are upper case; only the HTTP methods the formats name are
//!   kept.
//! - The origin (scheme, canonical host, port) comes from the document's
//!   first usable server, or from `--server` ([`Options::server`]), which
//!   replaces the document's servers. An operation with no origin is still
//!   stored ("unplaced"); `sitemap show` cannot place it under a host.
//! - The template is the base path and the path, one `/` between segments,
//!   no trailing `/`; placeholders keep their names (`/pets/{petId}`;
//!   Postman's `:id` and `{{id}}` become `{id}`).
//! - [`Operation::pattern`] is how the site map would spell the template:
//!   each segment with a placeholder is `{*}`, each literal segment is
//!   templated by `crate::shape::path_template`, the rule that names
//!   site-map nodes. `sitemap show` matches nodes against it.
//! - Each parameter has a location, a name, a type (`string`, `integer`,
//!   `number`, `boolean`, `array`, `object`, `file` or `unknown`), whether it
//!   is required, and an example with where it came from
//!   ([`ExampleSource`]). Examples are kept here as the document gives them;
//!   the store masks sensitive ones before it writes (`teapot_store::api_docs`).
//!
//! Owner: bn-3hnr (notes/m6-5-layout.md).

mod budget;
mod graphql;
mod normal;
mod openapi;
mod postman;
mod refs;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod text_tests;
mod tree;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use normal::parse_server;
// bn-2u1k: `core::api_infer` spells its templates' patterns by the same rule.
pub(crate) use normal::pattern;

/// The limits [`parse`] enforces; see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes of input.
    pub max_bytes: usize,
    /// Deepest nesting of objects and arrays.
    pub max_depth: usize,
    /// Most values in the tree, YAML aliases counted as copies.
    pub max_nodes: u64,
    /// Longest string (or key), in bytes.
    pub max_scalar: usize,
    /// Most bytes made in all: strings and keys of the tree (aliases counted
    /// as copies), substituted variables, decoded reference pointers, and
    /// the operations and parameters made.
    pub max_expanded: u64,
    /// Most local `$ref` steps followed in one document.
    pub max_ref_follows: u32,
    /// Most values the readers look at, a value looked at again through a
    /// reference counted each time.
    pub max_steps: u64,
    /// Most operations read in one document (a repeated method and path
    /// counted each time).
    pub max_operations: usize,
    /// Most parameter entries read for one operation (a repeated or
    /// left-out one counted too), and most parameters once a repeated
    /// operation is merged.
    pub max_parameters: usize,
}

impl Limits {
    /// The defaults `api import` uses.
    pub const DEFAULT: Self = Self {
        max_bytes: 16 << 20,
        max_depth: 64,
        max_nodes: 1_000_000,
        max_scalar: 1 << 20,
        max_expanded: 64 << 20,
        max_ref_follows: 100_000,
        max_steps: 10_000_000,
        max_operations: 20_000,
        max_parameters: 512,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Longest title, version, summary or operation id kept, in bytes.
pub const MAX_LABEL: usize = 256;
/// Longest parameter name kept, in bytes; a longer one leaves the parameter
/// out (counted in [`ApiDoc::skipped`]).
pub const MAX_NAME: usize = 256;
/// Longest template kept, in bytes; a longer one leaves the operation out.
pub const MAX_TEMPLATE: usize = 2048;
/// Longest example kept, in bytes; a longer one is dropped (the parameter is
/// kept without an example).
pub const MAX_EXAMPLE: usize = 1024;

/// Why a document was refused. Nothing of it is kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DocError {
    /// More bytes than [`Limits::max_bytes`].
    #[error("the document is larger than {limit} bytes")]
    TooLarge {
        /// The limit.
        limit: usize,
    },
    /// Deeper than [`Limits::max_depth`].
    #[error("the document nests objects and arrays deeper than {limit} levels")]
    TooDeep {
        /// The limit.
        limit: usize,
    },
    /// More values than [`Limits::max_nodes`] (YAML aliases counted).
    #[error("the document has more than {limit} values (YAML aliases counted as copies)")]
    TooManyNodes {
        /// The limit.
        limit: u64,
    },
    /// A string longer than [`Limits::max_scalar`].
    #[error("the document has a string longer than {limit} bytes")]
    ScalarTooLarge {
        /// The limit.
        limit: usize,
    },
    /// More bytes made than [`Limits::max_expanded`].
    #[error(
        "the document expands to more than {limit} bytes of text (YAML aliases, variables, references and the operations made counted)"
    )]
    Expansion {
        /// The limit.
        limit: u64,
    },
    /// More `$ref` steps than [`Limits::max_ref_follows`].
    #[error("the document needs more than {limit} reference steps to read")]
    TooComplex {
        /// The limit.
        limit: u32,
    },
    /// More values looked at than [`Limits::max_steps`].
    #[error(
        "the document needs more than {limit} steps to read (a value read again through a reference counted each time)"
    )]
    TooMuchWork {
        /// The limit.
        limit: u64,
    },
    /// More operations than [`Limits::max_operations`].
    #[error("the document has more than {limit} operations")]
    TooManyOperations {
        /// The limit.
        limit: usize,
    },
    /// An operation with more parameters than [`Limits::max_parameters`].
    #[error("an operation has more than {limit} parameters")]
    TooManyParameters {
        /// The limit.
        limit: usize,
    },
    /// Not UTF-8.
    #[error("the document is not UTF-8 text")]
    NotUtf8,
    /// Not valid JSON or YAML (where, and what the parser said).
    #[error("the document is not valid {syntax}: {detail}")]
    Syntax {
        /// `JSON` or `YAML`.
        syntax: &'static str,
        /// The parser's message, with the line and column.
        detail: String,
    },
    /// Valid JSON or YAML, but none of the four formats.
    #[error(
        "the document is not OpenAPI 3, Swagger 2, a Postman collection (v2.0, v2.1) or a GraphQL introspection result"
    )]
    UnknownFormat,
    /// A format this module reads, at a version it does not.
    #[error("{format} version {version} is not supported")]
    Unsupported {
        /// The format.
        format: &'static str,
        /// The version the document states (cut).
        version: String,
    },
    /// The format's structure is broken (what, and where).
    #[error("the document is malformed: {0}")]
    Malformed(String),
    /// A chain of local references that comes back to itself.
    #[error("the reference {pointer} is part of a cycle")]
    RefCycle {
        /// The reference (cut).
        pointer: String,
    },
    /// A local reference to nothing.
    #[error("the reference {pointer} points to nothing in the document")]
    RefMissing {
        /// The reference (cut).
        pointer: String,
    },
    /// A `--server` that is not an absolute `http` or `https` URL.
    #[error("the server {0}")]
    BadServer(String),
}

/// The format of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Format {
    /// `OpenAPI` 3.0 or 3.1.
    #[serde(rename = "openapi-3")]
    OpenApi3,
    /// Swagger (`OpenAPI`) 2.0.
    #[serde(rename = "swagger-2")]
    Swagger2,
    /// A Postman collection, v2.0 or v2.1.
    Postman,
    /// A GraphQL introspection result (`__schema`).
    #[serde(rename = "graphql")]
    GraphQl,
}

impl Format {
    /// The stored and printed name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenApi3 => "openapi-3",
            Self::Swagger2 => "swagger-2",
            Self::Postman => "postman",
            Self::GraphQl => "graphql",
        }
    }
}

/// Where a parameter goes in a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Location {
    /// A templated path segment.
    Path,
    /// The query string.
    Query,
    /// A request header.
    Header,
    /// A cookie.
    Cookie,
    /// A top-level field of the request body.
    Body,
    /// An argument of a GraphQL field.
    Argument,
}

impl Location {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Body => "body",
            Self::Argument => "argument",
        }
    }
}

/// The type of a parameter's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ParamType {
    /// Text.
    String,
    /// A whole number.
    Integer,
    /// Any number.
    Number,
    /// `true` or `false`.
    Boolean,
    /// A list.
    Array,
    /// An object.
    Object,
    /// A file upload.
    File,
    /// The document does not say (or says it through a reference that is not
    /// followed).
    Unknown,
}

impl ParamType {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Array => "array",
            Self::Object => "object",
            Self::File => "file",
            Self::Unknown => "unknown",
        }
    }
}

/// Where a parameter's example came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ExampleSource {
    /// An example the document gives (`example`, `examples`, `x-example`).
    Example,
    /// The default value the document gives.
    Default,
    /// The first of the values the document allows (`enum`).
    Enum,
    /// Made from the type alone (`1` for an integer, a date for
    /// `format: date`).
    Schema,
    /// A value recorded in a Postman collection.
    Recorded,
}

impl ExampleSource {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Example => "example",
            Self::Default => "default",
            Self::Enum => "enum",
            Self::Schema => "schema",
            Self::Recorded => "recorded",
        }
    }
}

/// The media type stored for a declared body whose document names none (an
/// `OpenAPI` `requestBody` with an empty `content`, one behind an external
/// reference, a Postman `file` body): arbitrary bytes.
pub const UNNAMED_MEDIA: &str = "application/octet-stream";

/// Scheme, canonical host and port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Origin {
    /// `http` or `https`.
    pub scheme: String,
    /// Canonical host (`crate::shape::canonical_host`).
    pub host: String,
    /// Port, the scheme's when the URL gives none.
    pub port: u16,
}

impl Origin {
    /// `scheme://host[:port]`, the port only when it is not the scheme's.
    #[must_use]
    pub fn label(&self) -> String {
        let default = match self.scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => 0,
        };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            format!("{}://{host}", self.scheme)
        } else {
            format!("{}://{host}:{}", self.scheme, self.port)
        }
    }
}

/// A base URL: an origin (none for a relative server URL) and a base path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// The origin, when the URL names one.
    pub origin: Option<Origin>,
    /// The base path, without a trailing `/` (`""` for none).
    pub base_path: String,
}

/// One parameter of an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    /// Where it goes.
    pub location: Location,
    /// Its name (for a body field, the top-level key).
    pub name: String,
    /// Its type.
    pub ty: ParamType,
    /// The document says it is required (path parameters always are).
    pub required: bool,
    /// An example value, as text (JSON for an object or array).
    pub example: Option<String>,
    /// Where [`Param::example`] came from; `None` exactly when there is none.
    pub example_source: Option<ExampleSource>,
}

/// One operation: a method on a path template of an origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    /// Upper case.
    pub method: String,
    /// Where it is served; `None` when neither the document nor `--server`
    /// says.
    pub origin: Option<Origin>,
    /// The base path and path, placeholders named as the document names them.
    pub template: String,
    /// [`Operation::template`] as the site map spells it, a placeholder
    /// segment as `{*}` (module docs, "Normalization").
    pub pattern: String,
    /// For GraphQL: `query NAME`, `mutation NAME` or `subscription NAME`.
    pub graphql: Option<String>,
    /// The document's `operationId`, when it has one.
    pub operation_id: Option<String>,
    /// The document's summary.
    pub summary: Option<String>,
    /// The request body's media type: set for every body the document
    /// declares, whatever the body holds (empty, whitespace, unreadable),
    /// and [`UNNAMED_MEDIA`] when the document names none. `None` only when
    /// it declares no body (bn-35go, review cr-nxbzl8: a crawl must never
    /// take a declared body for no body).
    pub content_type: Option<String>,
    /// The parameters, ordered by location and name.
    pub params: Vec<Param>,
}

impl Operation {
    /// The operation's identity inside its document: method, origin,
    /// template and GraphQL field. Stable across imports of the same
    /// document, so a repeat import updates the same row.
    #[must_use]
    pub fn key(&self) -> String {
        let origin = self.origin.as_ref().map_or_else(String::new, |o| {
            format!("{}://{}:{}", o.scheme, o.host, o.port)
        });
        format!(
            "{} {origin}{} {}",
            self.method,
            self.template,
            self.graphql.as_deref().unwrap_or("")
        )
    }
}

/// A normalized document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDoc {
    /// Its format.
    pub format: Format,
    /// The version of the format it states (`3.0.3`, `2.0`, `v2.1.0`).
    pub spec_version: Option<String>,
    /// Its title (`info.title`, a collection's name).
    pub title: Option<String>,
    /// The API's own version (`info.version`).
    pub version: Option<String>,
    /// The operations, ordered by key; one per key (a repeated method and
    /// path is merged into the first).
    pub operations: Vec<Operation>,
    /// References to other documents, never followed.
    pub external_refs: u64,
    /// Operations and parameters left out: a method that is not HTTP, a path
    /// or name over its length limit, a parameter that is only an external
    /// reference.
    pub skipped: u64,
}

impl ApiDoc {
    /// Parameters of every operation.
    #[must_use]
    pub fn parameters(&self) -> u64 {
        self.operations.iter().map(|o| o.params.len() as u64).sum()
    }

    /// A digest of the normalized document: equal for two imports that
    /// would store the same rows.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let text = serde_json::to_vec(self).unwrap_or_default();
        digest(&text)
    }
}

/// What [`parse`] needs besides the bytes.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Replaces the document's servers (module docs, "Normalization").
    pub server: Option<Server>,
    /// The limits.
    pub limits: Limits,
}

/// `sha256:` and the hex SHA-256 of `bytes`.
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Reads one document: JSON when its first character (after white space and
/// a byte-order mark) is `{` or `[`, YAML otherwise; then the format from its
/// top-level keys.
///
/// # Errors
///
/// [`DocError`]: over a limit, not JSON or YAML, not one of the formats, a
/// broken structure or reference.
pub fn parse(bytes: &[u8], options: &Options) -> Result<ApiDoc, DocError> {
    let limits = &options.limits;
    let text = document_text(bytes, limits)?;
    let first = text.trim_start().chars().next();
    // One budget for the whole reading: the tree, references, variables
    // and what the readers emit are all charged to it as they happen.
    let budget = budget::Budget::new(*limits);
    let root = if matches!(first, Some('{' | '[')) {
        tree::json(text, &budget)?
    } else {
        tree::yaml(text, &budget)?
    };
    let mut doc = match detect(&root)? {
        Format::OpenApi3 => openapi::read(&root, Format::OpenApi3, options, &budget)?,
        Format::Swagger2 => openapi::read(&root, Format::Swagger2, options, &budget)?,
        Format::Postman => postman::read(&root, options, &budget)?,
        Format::GraphQl => graphql::read(&root, options, &budget)?,
    };
    normal::finish(&mut doc, limits)?;
    Ok(doc)
}

/// Reads YAML for another reader, under the same budget: every scalar is a
/// string, as it was written, and aliases and tags are refused.
///
/// # Errors
///
/// [`DocError`]: over a limit, or not YAML of that kind.
pub fn yaml_text(bytes: &[u8], limits: Limits) -> Result<Value, DocError> {
    let text = document_text(bytes, &limits)?;
    tree::yaml_as(text, &budget::Budget::new(limits), tree::Reading::Text)
}

/// The text of a document that is not too large, without a byte-order mark.
fn document_text<'a>(bytes: &'a [u8], limits: &Limits) -> Result<&'a str, DocError> {
    if bytes.len() > limits.max_bytes {
        return Err(DocError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|_| DocError::NotUtf8)
}

/// The format of a parsed document.
fn detect(root: &Value) -> Result<Format, DocError> {
    let Some(object) = root.as_object() else {
        return Err(DocError::UnknownFormat);
    };
    if let Some(version) = object.get("openapi") {
        let version = normal::version_text(version);
        return if version.starts_with("3.") {
            Ok(Format::OpenApi3)
        } else {
            Err(DocError::Unsupported {
                format: "OpenAPI",
                version: normal::clip(&version, 32),
            })
        };
    }
    if let Some(version) = object.get("swagger") {
        let version = normal::version_text(version);
        return if version == "2.0" || version == "2" {
            Ok(Format::Swagger2)
        } else {
            Err(DocError::Unsupported {
                format: "Swagger",
                version: normal::clip(&version, 32),
            })
        };
    }
    if object.contains_key("__schema")
        || object
            .get("data")
            .and_then(Value::as_object)
            .is_some_and(|d| d.contains_key("__schema"))
    {
        return Ok(Format::GraphQl);
    }
    if let Some(info) = object.get("info").and_then(Value::as_object) {
        let schema = info.get("schema").and_then(Value::as_str).unwrap_or("");
        if schema.contains("collection/v1") {
            return Err(DocError::Unsupported {
                format: "Postman collection",
                version: "v1".to_owned(),
            });
        }
        if schema.contains("collection/v2") || object.get("item").is_some_and(Value::is_array) {
            return Ok(Format::Postman);
        }
    }
    Err(DocError::UnknownFormat)
}
