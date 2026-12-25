//! `api import <file|url>`: arguments and result (plan 9.11).
//!
//! Owner: bn-3hnr (M6.5, notes/m6-5-layout.md). The readers are
//! `teapot_core::api_doc`, the tables `teapot_store::api_docs`, the handler
//! `teapot-engine::commands::api_import`. bn-1r35 added the URL form: a URL
//! in place of the file, fetched by the engine (`teapot-engine::api_fetch`)
//! and stored with the source kind `url`, or with `--graphql` asked for its
//! schema and stored with the source kind `graphql`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, Redaction, ValueHint};

/// Arguments of `teapot api import`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ApiImportArgs {
    /// The description: an OpenAPI 3 or Swagger 2 document (JSON or YAML),
    /// a Postman collection (v2.0 or v2.1) or a saved GraphQL introspection
    /// result (JSON). A file (a relative path is relative to where you run
    /// teapot), or an http or https URL the engine fetches; with --graphql,
    /// the URL of a GraphQL endpoint.
    #[allow(
        clippy::doc_markdown,
        reason = "this is the help text: the format's name as people write it"
    )]
    pub file: String,
    /// Ask the GraphQL endpoint at the URL for its schema: one POST of the
    /// standard introspection query to that URL, no redirect followed. The
    /// operations are placed on the endpoint.
    #[serde(default)]
    pub graphql: bool,
    /// The origin (and base path) the operations are on, in place of the
    /// servers the document names: `https://api.example.test/v1`. Needed
    /// for a GraphQL schema, and for a document whose servers are relative
    /// or missing.
    #[serde(default)]
    pub server: Option<String>,
    /// Read and check the description and report what it holds, without
    /// writing. A URL is still fetched.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `api import` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiImported {
    /// The file or URL read, as given.
    pub file: String,
    /// `file`, `url` (fetched) or `graphql` (asked for its schema).
    pub source: String,
    /// Requests sent: the first and each redirect hop; 0 for a file.
    pub requests: u64,
    /// The flows the requests were recorded as.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<u64>,
    /// True when nothing was written.
    pub dry_run: bool,
    /// `imported` (a new document), `updated` (a file imported before whose
    /// content changed), `unchanged` (the same content again: no row
    /// changed), or with `--dry-run` what an import would do.
    pub result: String,
    /// The document's ID; with `--dry-run`, the ID it has when the file
    /// was imported before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<u64>,
    /// `openapi-3`, `swagger-2`, `postman` or `graphql`.
    pub format: String,
    /// The version of the format the file states (`3.0.3`, `2.0`, `v2.1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    /// The title the file gives. Target text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The API version the file gives. Target text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `sha256:` of the bytes read.
    pub digest: String,
    /// Bytes read.
    pub size: u64,
    /// Operations: a method on a path (for GraphQL, a field).
    pub operations: u64,
    /// Parameters of all of them.
    pub parameters: u64,
    /// Operations placed on an origin, so `sitemap show` can list them.
    pub placed: u64,
    /// Operations on no origin (the document names none, or only a relative
    /// one): `--server` places them.
    pub unplaced: u64,
    /// The origins the operations are on (`https://api.example.test`), at
    /// most 20. Target text.
    pub hosts: Vec<String>,
    /// References to other files or URLs: counted and never followed.
    pub external_refs: u64,
    /// Operations and parameters left out (a method that is not HTTP, a
    /// path or name over its length limit, a parameter that is only an
    /// external reference).
    pub skipped: u64,
    /// Example values not stored because they look like credentials.
    pub masked_examples: u64,
    /// Open leads of `api diff` closed because the document's server changed
    /// and the descriptions no longer raise them; 0 with `--dry-run`.
    #[serde(default)]
    pub leads_closed: u64,
}

/// Most origins [`ApiImported::hosts`] lists.
pub const MAX_HOSTS_LISTED: usize = 20;

/// `teapot api import <file|url>`.
#[derive(Debug)]
pub struct ApiImport;

impl Command for ApiImport {
    type Args = ApiImportArgs;
    type Output = ApiImported;
    const SPEC: CommandSpec = CommandSpec::new(
        "api.import",
        "Import an API description (OpenAPI, Swagger, Postman, GraphQL) as known operations",
        "api",
    )
    .about(
        "Reads an API description from a local file or a URL and stores its operations: \
         each method and path (a GraphQL field), its parameters, their types and an \
         example for each. It reads OpenAPI 3.0 and 3.1 and Swagger 2.0 (JSON or YAML), \
         Postman collections v2.0 and v2.1, and a GraphQL introspection result saved as \
         JSON. A URL (http or https, with no user information, query or fragment) is \
         fetched by the running engine with one GET and no credentials: the request and \
         each redirect it follows (at most 5, never from https to http) are judged by \
         the scope and the pass before anything is sent, spend a unit each and are \
         recorded as flows tagged `api-import`; the body is read through the 16 MiB \
         limit, decoded under it (gzip, deflate, br, zstd), and the fetch is cut after \
         60 s. `--graphql URL` sends one POST of the standard introspection query to \
         that URL only, follows no redirect, and places the operations on it. Anything \
         but a complete 2xx answer writes nothing, and so does a GraphQL result that \
         carries `errors` (its schema may be partial; a saved one too). \
         The description is untrusted input and is read with limits: 16 MiB, 64 levels of \
         nesting, 1,000,000 values, 1 MiB for one string, 64 MiB of text made in all \
         (YAML aliases, variables and references counted), 100,000 `$ref` steps, \
         10,000,000 values looked at, 20,000 operations and 512 parameters each \
         (repeats counted), each charged as the file is read; a file over a limit, \
         malformed, or with a `$ref` loop is refused whole and writes nothing. A \
         `$ref` inside the file is followed; a reference to another file or a URL is never \
         opened or fetched: it is counted in `external_refs` and what it stands for is \
         left out. Nothing is sent for a file. The operations are placed on the origin the \
         document's servers name (Swagger: `https` unless only `http` is listed); \
         `--server URL` replaces it, and places the operations of a GraphQL schema or \
         of a document whose servers are relative. Importing the same file again \
         replaces what it said, keeping its ID (`updated`), or changes nothing \
         (`unchanged`). Importing it with another `--server` closes the open leads of \
         `api diff` that no longer hold; a lead you dismissed or promoted stays as it is. \
         An example that looks like a credential is not stored. \
         `sitemap show` lists the imported operations no captured flow has reached \
         as `unseen`. With --dry-run the description is read and checked and nothing \
         is written (a URL is still fetched). A file works with no engine running; with \
         one, the engine's writer stores the rows. A URL needs the engine.",
    )
    .mutating()
    .offline()
    .ascii_text()
    .args(&[
        ArgHint::positional("file")
            .value_name("FILE|URL")
            .hint(ValueHint::FilePath)
            .path(PathForm::FileOrUrl)
            .redact(Redaction::Url),
        ArgHint::flag("server")
            .redact(Redaction::Url)
            .value_name("URL")
            .hint(ValueHint::Url),
    ])
    .examples(&[
        Example::new(
            "Check what a description holds",
            "teapot api import ./openapi.yaml --dry-run",
        ),
        Example::new("Import it", "teapot api import ./openapi.yaml"),
        Example::new(
            "Import a saved GraphQL schema for its endpoint",
            "teapot api import ./schema.json --server https://app.example.test/graphql",
        ),
        Example::new(
            "Fetch a description the site publishes",
            "teapot api import https://app.example.test/openapi.json",
        ),
        Example::new(
            "Ask a GraphQL endpoint for its schema",
            "teapot api import --graphql https://app.example.test/graphql",
        ),
    ])
    .workflow(&[
        Example::new(
            "Check the file",
            "teapot api import ./openapi.yaml --dry-run --json",
        ),
        Example::new("Import it", "teapot api import ./openapi.yaml"),
        Example::new(
            "See what nobody has reached yet",
            "teapot sitemap show app.example.test",
        ),
    ]);
}
