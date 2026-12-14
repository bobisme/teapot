//! `api diff [host]`: arguments and result (plan 9.11, "Diff").
//!
//! Owner: bn-3907 (M6.5, notes/m6-5-layout.md). The handler, the join and
//! the leads are `teapot-engine::commands::api_diff`; the documented side
//! is what `api import` stored (`teapot_store::api_docs`), the observed
//! side what `api infer` reads (`teapot-engine::commands::api_infer`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// Arguments of `teapot api diff`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ApiDiffArgs {
    /// The host to compare (every scheme and port of it), as `sitemap show`
    /// names it. Without it, every host an imported description places an
    /// operation on.
    #[serde(default)]
    pub host: Option<String>,
}

/// One operation of the comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiffOperation {
    /// `both` (documented and observed), `observed-only`, `documented-only`,
    /// or `unjoined` (it cannot be compared; `reason` says why).
    pub status: String,
    /// The method, upper case.
    pub method: String,
    /// The origin (`https://api.example.test`); empty for a documented
    /// operation placed on none. Target text.
    pub origin: String,
    /// The path: as the description spells it when one documents it, else
    /// as `api infer` writes it. Target text.
    pub path: String,
    /// For an `unjoined` operation, which side it is from: `documented` or
    /// `observed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<String>,
    /// Why an `unjoined` operation cannot be compared: `unplaced` (on no
    /// origin), `graphql` (a GraphQL field) or `path-too-long`; or, for
    /// `both`, which parameters were not compared: `body-not-described` (the
    /// description declares a body and names none of its fields: no body
    /// parameter is compared) or `body-not-read` (a flow's body was cut, was
    /// not the JSON, form or multipart body it claimed to be, or is of a
    /// type no fields are read from: no documented body parameter is
    /// claimed missing; the fields of the bodies read are still compared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Query and body parameters the flows carry that no description names
    /// (`query debug`), at most 32. Target text. A name is shown as it is,
    /// but for `%`, `{` and `}`, written `%25`, `%7B` and `%7D`, and a name
    /// that is `[REDACTED]`, written `%5BREDACTED%5D`: `{...}` and
    /// `[REDACTED]` are never a name's own spelling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_only: Vec<String>,
    /// How many there are.
    pub observed_only_count: u64,
    /// Query and body parameters a description names that no flow carried,
    /// at most 32, shown as `observed_only` is; `[REDACTED]` is a name
    /// that holds a secret. Target text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documented_only: Vec<String>,
    /// How many there are.
    pub documented_only_count: u64,
}

/// What `api diff` compared and found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiDiffed {
    /// The host compared (canonical form), when one was named. Target text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Imported descriptions read.
    pub documents: u64,
    /// Flows read as evidence.
    pub flows: u64,
    /// Flows not read because teapot's own active work sent them (scan,
    /// fuzz, race and minimise flows).
    pub excluded_active: u64,
    /// Other flows of the hosts compared not read (as `api infer`).
    pub excluded_other: u64,
    /// Operations in the comparison: every row, listed or not.
    pub operations: u64,
    /// Operations documented and observed.
    pub both: u64,
    /// Operations observed and documented by no description.
    pub observed_only: u64,
    /// Operations documented and observed in no flow.
    pub documented_only: u64,
    /// Operations that cannot be compared.
    pub unjoined: u64,
    /// Parameters of operations in both that flows carry and no description
    /// names.
    pub parameters_observed_only: u64,
    /// Parameters of operations in both that a description names and no flow
    /// carried.
    pub parameters_documented_only: u64,
    /// Observed query and body names not compared because they hold a
    /// secret, by operation and location (withheld names are one there).
    pub parameters_withheld: u64,
    /// Observed query and body names not compared because the name is
    /// itself variable (an id, a hash), by operation and location.
    pub parameters_variable: u64,
    /// Leads raised or merged: one per observed-only operation and parameter
    /// on an origin a description documents.
    pub leads: u64,
    /// Leads not raised: past the most one comparison raises, or the open
    /// leads' cap.
    pub leads_not_raised: u64,
    /// The operations, ordered by origin, path, method and status, at most
    /// 500.
    pub rows: Vec<DiffOperation>,
}

/// Most operations [`ApiDiffed::rows`] lists.
pub const MAX_ROWS: usize = 500;

/// Most parameters a [`DiffOperation`] list holds.
pub const MAX_PARAMS_LISTED: usize = 32;

/// `teapot api diff [host]`.
#[derive(Debug)]
pub struct ApiDiff;

impl Command for ApiDiff {
    type Args = ApiDiffArgs;
    type Output = ApiDiffed;
    const SPEC: CommandSpec = CommandSpec::new(
        "api.diff",
        "Compare the imported API descriptions with the operations the flows show",
        "api",
    )
    .about(
        "Joins the operations of every imported API description (`api import`) with the \
         operations the captured flows show (as `api infer` reads them) and lists each \
         one as both, observed-only, documented-only or unjoined. The join key is the \
         method, the origin (scheme, host and port) and the path with each placeholder \
         segment as one wildcard: `/pets/{petId}` on a description and `/pets/42` in a flow \
         are one operation, `/pets` and `/pets/42` are not, and nothing else matches \
         (no prefix, no case folding). The evidence for an operation is the flows `api \
         infer` reads: proxied, replayed and crawled flows that are complete, not refused, \
         not the browser's own calls and not sent by teapot's scans, fuzzing, races or \
         minimisation, on that origin, with that method and path. Documented-only means \
         no such flow. For an operation in both, the query and body parameters are \
         compared by name; path parameters are not (the path already matched), nor \
         headers and cookies (teapot records only some headers, and cookies belong to the \
         session), nor a name the flows' redaction withheld or one that is itself \
         variable (an id or a hash; both are counted). A body the description declares \
         without naming its fields is not compared, and when a flow's body was not read \
         (cut, invalid, or of a type no fields are read from) no documented body field \
         is claimed missing. A name is shown with `%`, `{` and `}` percent-encoded, so \
         `{...}` and `[REDACTED]` are never a name's own spelling. Unjoined operations cannot be compared and say why: a documented \
         operation on no origin (unplaced), a GraphQL field, or a path past 32 segments. \
         Each observed-only operation and \
         each observed-only parameter of an operation in both raises a lead \
         (api.undocumented-endpoint, api.undocumented-parameter) when its origin is one a \
         description documents, at most 200 a run; a repeated comparison merges into the \
         same leads. Text from the descriptions and the flows is shown only when the \
         export redaction rules find no secret in it (else `{secret}` for a path segment, \
         `[REDACTED]` for a name or host), and examples are never shown. Without HOST, \
         the hosts compared are those the descriptions place operations on. The reading \
         has limits, charged as rows and flows are read: 50,000 imported operations, \
         100,000 flows, 256 MiB of bodies, 2,000 observed operations, 256 origins; past \
         one, nothing is compared and no lead is raised. The list holds 500 operations \
         and 32 parameters each; the counts are always whole. Nothing is sent. It works \
         with no engine running.",
    )
    .mutating()
    .offline()
    .ascii_text()
    .wide_as_blocks()
    .rows_field("rows")
    .columns(&[
        "status",
        "method",
        "origin",
        "path",
        "reason",
        "observed_only",
        "documented_only",
    ])
    .args(&[ArgHint::positional("host").value_name("HOST")])
    .examples(&[
        Example::new(
            "Compare one host with its imported descriptions",
            "teapot api diff app.example.test",
        ),
        Example::new("Compare every host the descriptions name", "teapot api diff"),
    ])
    .workflow(&[
        Example::new("Import the description", "teapot api import ./openapi.yaml"),
        Example::new(
            "Compare it with what the flows show",
            "teapot api diff app.example.test --json",
        )
        .output(
            r#"{"api":{"host":"app.example.test","documents":1,"flows":42,"excluded_active":0,"excluded_other":0,"operations":12,"both":9,"observed_only":1,"documented_only":2,"unjoined":0,"parameters_observed_only":1,"parameters_documented_only":3,"parameters_withheld":0,"parameters_variable":1,"leads":2,"leads_not_raised":0,"rows":[...]},"advice":[...]}"#,
        ),
        Example::new(
            "Look at the undocumented endpoints and parameters",
            "teapot leads list --rule api.undocumented-endpoint",
        ),
    ]);
}
