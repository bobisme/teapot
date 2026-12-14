//! `api infer [host]`: arguments and result (plan 9.11, "Infer").
//!
//! Owner: bn-2u1k (M6.5, notes/m6-5-layout.md). The folding and the
//! document are `teapot_core::api_infer`, the handler
//! `teapot-engine::commands::api_infer`. `api diff` (bn-3907) compares
//! `teapot_core::api_infer::Inferred::operations` with an imported
//! description's.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, ValueHint};

/// Arguments of `teapot api infer`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ApiInferArgs {
    /// The host to describe (any scheme and port), as `sitemap show` names
    /// it. Without it the flows must all be on one host.
    #[serde(default)]
    pub host: Option<String>,
    /// Write the description to this file (mode 0600, a regular file there
    /// is replaced) instead of standard output. A relative path is relative
    /// to where you run teapot.
    #[serde(default)]
    pub output: Option<String>,
}

/// What `api infer` read and wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiInferred {
    /// The host described (canonical form); none when no flow was read and
    /// none was named. Target text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The `OpenAPI` version of the document: `3.1.0`.
    #[allow(
        clippy::doc_markdown,
        reason = "this is the help text: the format's name as people write it"
    )]
    pub openapi: String,
    /// Flows of the host read.
    pub flows: u64,
    /// Flows not read because teapot's own active work sent them (scan,
    /// fuzz, race and minimise flows): they carry payloads, not the
    /// application's own requests.
    pub excluded_active: u64,
    /// Other flows not read: an origin or state this build does not know,
    /// a request teapot refused, a flow still in flight, a malformed or
    /// passed-through one, or a method or target a description cannot hold.
    pub excluded_other: u64,
    /// Bodies not described: cut, over 1 MiB, or not the JSON they claimed
    /// to be.
    pub bodies_not_read: u64,
    /// Operations described: a method on a path.
    pub operations: u64,
    /// Parameters of all of them (path, query, header, cookie and body
    /// fields).
    pub parameters: u64,
    /// Examples written as `[REDACTED]` because every value seen there
    /// looked like a credential.
    pub masked_examples: u64,
    /// Bytes of the document.
    pub bytes: u64,
    /// The file written, with `--output`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The file's mode, with `--output`: always `0600`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The document, without `--output` (at most 4 MiB). Text output prints
    /// it alone, as the file would hold it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Most bytes of a document returned in the reply; a larger one needs
/// `--output`.
pub const MAX_CONTENT: usize = 4 << 20;

/// `teapot api infer [host]`.
#[derive(Debug)]
pub struct ApiInfer;

impl Command for ApiInfer {
    type Args = ApiInferArgs;
    type Output = ApiInferred;
    const SPEC: CommandSpec = CommandSpec::new(
        "api.infer",
        "Write an OpenAPI description of the API the captured flows show",
        "api",
    )
    .about(
        "Reads the captured flows of one host and writes an OpenAPI 3.1 description \
         (JSON) of what they show: each method and path template as the site map names \
         it (`/orders/{id}`), its query, header, cookie and path parameters with the type \
         their values have, request and response schemas folded from every JSON, form \
         and multipart body seen (a field present in only some bodies is optional, a \
         field seen with several types lists them all), the responses by status, and the \
         sessions that reached each operation. The same flows give the same document \
         whatever order they were captured in. Flows that teapot's own scans, fuzzing, \
         races and minimisation sent are never read, so their payloads are never \
         described; nor are the browser's own calls, challenged or refused requests and \
         flows still in flight. Each example is the smallest value seen that the export \
         redaction rules do not call a credential (every cookie, authorization and \
         token-like names, secret formats); where every value was one, the example is \
         `[REDACTED]`. The same rules judge every other text taken from a flow: a path \
         segment that holds a secret is written `{secret}`, a parameter, field or JSON \
         name or a session `[REDACTED]`, a media type `application/x-redacted`, and a \
         host is not written at all; every string is checked again as the document is \
         written, and one that still holds a secret fails the command. The work has \
         limits, charged as flows are read: 100,000 flows, \
         256 MiB of bodies, 2,000 operations, 512 parameters an operation, 16 MiB of \
         description and a 32 MiB document; past one the command fails and writes \
         nothing. Without HOST the flows must all be on one host. With --output the file \
         is created mode 0600 (a regular file there is replaced); without it the \
         document is printed alone on standard output, at most 4 MiB. Nothing is sent. \
         It works with no engine running. A relative --output is relative to where you \
         run teapot, also when an engine writes it.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("host").value_name("HOST"),
        ArgHint::flag("output")
            .short('o')
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
    ])
    .document("content")
    .examples(&[
        Example::new(
            "Describe what the captured flows show of one host",
            "teapot api infer app.example.test",
        ),
        Example::new(
            "Write it to a file",
            "teapot api infer app.example.test --output api.json",
        ),
    ])
    .workflow(&[
        Example::new("See the endpoints captured", "teapot sitemap show app.example.test"),
        Example::new(
            "Write their description",
            "teapot api infer app.example.test -o api.json --json",
        )
        .output(
            r#"{"api":{"host":"app.example.test","openapi":"3.1.0","flows":42,"excluded_active":0,"excluded_other":0,"bodies_not_read":0,"operations":9,"parameters":23,"masked_examples":2,"bytes":18234,"path":"/home/me/api.json","mode":"0600"},"advice":[...]}"#,
        ),
    ]);
}
