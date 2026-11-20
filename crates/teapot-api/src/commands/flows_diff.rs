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

use super::flows::Part;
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
    /// The first flow: an ID, `@last` or `@-n`.
    pub a: String,
    /// The second flow: an ID, `@last` or `@-n`.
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
}

/// `flows diff`: the two flows compared.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct FlowsDiffed {
    /// The first flow's ID (what `a` resolved to).
    pub a: u64,
    /// The second flow's ID.
    pub b: u64,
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
             why. `--json` is the whole structured diff; text is the changes only, \
             `-` for flow A and `+` for flow B. Text lines of a body diff come with \
             `--context` unchanged lines around them. A body pair too different to \
             line up is shown as one replaced block, and a long report ends with a \
             line that says changes were left out. Captured data is escaped in text \
             output unless the global --raw is given. Read-only; works with no \
             engine running.",
        )
        .args(&[
            ArgHint::positional("a").value_name("A"),
            ArgHint::positional("b").value_name("B"),
        ])
        .columns(DIFF_COLUMNS)
        .examples(&[
            Example::new("A flow and its replay", "teapot flows diff 412 431"),
            Example::new(
                "The two newest flows' responses",
                "teapot flows diff @-2 @last --part response",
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
