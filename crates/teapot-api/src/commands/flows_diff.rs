//! `flows diff <a> <b>` arguments and results (plan 7.1, 7.3): `--part`, `--context`;
//! the structured diff of `teapot_core::diff`.
//!
//! Owner: bn-1w9.
//!
//! The Comparer (plan 3.2): what differs between two flows, usually a flow
//! and its replay (`flows replay` ends with `Next: teapot flows diff 412
//! 431`). `--json` carries the whole [`FlowDiff`] of `teapot_core::diff`;
//! text shows the same facts for people, the way a unified diff does.
//!
//! # Captured data is hostile
//!
//! Header names and values, JSON paths and previews, and body lines in the
//! result come from the flows. JSON escaping makes them safe in `--json`;
//! the CLI escapes terminal control sequences in text and pretty output
//! unless the global `--raw` is given (plan 7.2).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::diff::FlowDiff;

use super::flows::{Part, RequestRepresentation, ResponseRepresentation};
use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// Context lines around a changed text hunk when `--context` is not given.
pub const DEFAULT_CONTEXT: u32 = 3;
/// Most context lines per side of a hunk.
pub const MAX_CONTEXT: u32 = 100;

const fn default_context() -> u32 {
    DEFAULT_CONTEXT
}

/// Arguments of `teapot flows diff`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsDiffArgs {
    /// The first flow: an ID, `@last`, `@-n` or `@sel`.
    pub a: String,
    /// The second flow: an ID, `@last`, `@-n` or `@sel`.
    pub b: String,
    /// What the text shows: `all` (default), `request`, `response`,
    /// `headers` (both messages' start lines and headers) or `body`
    /// (both bodies). `--json` always carries the whole diff.
    #[serde(default)]
    pub part: Part,
    /// Unchanged lines shown around each changed run of a text body, 0 to
    /// 100.
    #[serde(default = "default_context")]
    pub context: u32,
    /// Compare each flow's request as the client sent it, not its captured
    /// sent form. For an edited flow the default is the physical upstream
    /// form when captured, or the logical checked form when an alternate
    /// transport did not expose physical request bytes.
    #[serde(default)]
    pub original: bool,
}

/// Which form of the request `flows diff` compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequestForm {
    /// The captured sent form (the default for an edited flow; a flow that
    /// was not edited has one form). See each side's representation.
    Sent,
    /// The request as the client sent it (`--original`).
    Original,
}

/// `flows diff`: the two flows compared.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct FlowsDiffed {
    /// The first flow's ID (what `a` resolved to).
    pub a: u64,
    /// The second flow's ID.
    pub b: u64,
    /// Requested comparison mode. In `sent` mode each edited flow uses its
    /// captured sent request when complete, otherwise its client request;
    /// `a_edited` and `b_edited` identify which sent forms were used.
    pub request_form: RequestForm,
    /// Whether flow `a` has an edited, fully captured sent request to compare.
    pub a_edited: bool,
    /// Whether flow `b` has an edited, fully captured sent request to compare.
    pub b_edited: bool,
    /// What form of flow `a` was actually compared.
    pub a_request_representation: RequestRepresentation,
    /// What form of flow `b` was actually compared.
    pub b_request_representation: RequestRepresentation,
    /// What relationship flow `a`'s compared response has to origin bytes.
    pub a_response_representation: ResponseRepresentation,
    /// What relationship flow `b`'s compared response has to origin bytes.
    pub b_response_representation: ResponseRepresentation,
    /// One line saying which form was compared and how to see the other,
    /// when either flow was edited; null otherwise.
    pub request_note: Option<String>,
    /// One line qualifying parsed/rebuilt or unknown response evidence; null
    /// when both compared responses are known physical upstream forms.
    pub response_note: Option<String>,
    /// The comparison: summary, request and response.
    #[serde(flatten)]
    pub diff: FlowDiff,
    /// The comparison as text for people: the summary, then each message's
    /// start line, header and body changes, `-` for what only `a` has and
    /// `+` for what only `b` has. Holds captured bytes; the CLI escapes it.
    pub text: String,
}

/// The fields text shows (the rest is in `--json`).
pub const DIFF_COLUMNS: &[&str] = &["text"];

/// `teapot flows diff <a> <b>`.
#[derive(Debug)]
pub struct FlowsDiff;

impl Command for FlowsDiff {
    type Args = FlowsDiffArgs;
    type Output = FlowsDiffed;
    const SPEC: CommandSpec = CommandSpec::new("flows.diff", "Compare two flows", "diff")
        .about(
            "Compares two flows' requests and responses: status, start lines, headers \
             (by name, case-insensitive), trailers and bodies. Bodies are compared \
             decoded: JSON by path (key order and whitespace do not matter), text by \
             line, anything else by length and hash. A body that was cut, interrupted \
             or not stored is never called equal: the summary says which side and \
             why, and a body that is not there has no similarity (null in `--json`). \
             `--json` is the whole structured diff; text is the changes only, \
             `-` for flow A and `+` for flow B. Text lines of a body diff come with \
             `--context` unchanged lines around them. A body pair too different to \
             line up is shown as one replaced block, and a long report ends with a \
             line that says changes were left out. Captured data is escaped in text \
             output unless the global --raw is given. Read-only; works with no \
             engine running. For a flow whose request was edited (an intercept edit \
             or a rule) the captured sent form is compared by default: physical upstream \
             bytes when available, otherwise the logical checked request. The output and \
             representation fields say which; `--original` compares the client-received requests. \
             Response representation fields and the response note distinguish physical origin \
             evidence from parsed/rebuilt alternate-transport responses.",
        )
        .args(&[
            ArgHint::positional("a").flow().value_name("A"),
            ArgHint::positional("b").flow().value_name("B"),
        ])
        .columns(DIFF_COLUMNS)
        .examples(&[
            Example::new("A flow and its replay", "teapot flows diff 412 431"),
            Example::new(
                "The two newest flows' responses",
                "teapot flows diff @-2 @last --part response",
            ),
            Example::new(
                "An edited flow as the client sent it",
                "teapot flows diff 412 431 --original",
            ),
            Example::new(
                "Headers only",
                "teapot flows diff @-2 @last --part headers",
            ),
            Example::new(
                "More lines around a text change",
                "teapot flows diff @-2 @last --part body --context 10",
            ),
        ])
        .workflow(&[
            Example::new("Find the two flows", "teapot flows list host:api.example.com --limit 2"),
            Example::new(
                "Or make the second: replay one with a value changed",
                "teapot flows replay 412 --set json:items[0].qty=-1",
            ),
            Example::new("Compare it with the original", "teapot flows diff 412 431 --json").output(
                r#"{"diff":{"a":412,"b":431,"summary":{"status":"same","body_similarity":0.97,"identical":false,...},"request":{...},"response":{...},"text":"..."},"advice":[...]}"#,
            ),
            Example::new("Read one side in full", "teapot flows show 431"),
        ]);
}
