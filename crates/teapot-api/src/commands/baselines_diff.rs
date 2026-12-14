//! `baselines diff`: types (plan 9.15).
//!
//! Compares two run baselines by their versioned identities: what is new,
//! gone, unchanged and unevaluated among endpoints, insertion points and
//! findings (`teapot_core::run_baseline::diff`).
//!
//! Owner: bn-3rkk (M6.5, notes/m6-5-layout.md). Handler:
//! `teapot-engine::commands::baselines_diff`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::run_baseline::diff::Diff;

use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction};

/// Arguments of `teapot baselines diff`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesDiffArgs {
    /// The earlier baseline's name (A).
    pub a: String,
    /// The later baseline's name (B).
    pub b: String,
}

/// Two baselines compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct BaselinesDiffed {
    /// The comparison.
    #[serde(flatten)]
    pub diff: Diff,
    /// The comparison as text for people: both sides, the status, the
    /// counts, then one line per listed item that is not unchanged, `+` new,
    /// `-` gone and `?` unevaluated, with the reason. Holds target text
    /// (templates, titles); the CLI escapes it.
    pub text: String,
}

/// The fields text shows (the rest is in `--json`).
pub const DIFF_COLUMNS: &[&str] = &["text"];

/// `teapot baselines diff`.
#[derive(Debug)]
pub struct BaselinesDiff;

impl Command for BaselinesDiff {
    type Args = BaselinesDiffArgs;
    type Output = BaselinesDiffed;
    const SPEC: CommandSpec = CommandSpec::new(
        "baselines.diff",
        "Compare two baselines: what is new, gone and unevaluated",
        "diff",
    )
    .about(
        "Compares baseline A (the earlier) with baseline B by their versioned identities, \
         never by row IDs: endpoints by shape key, insertion points by point ID, findings \
         by fingerprint. Each item is `new` (B has it, A does not), `unchanged` (both \
         have it), `gone` or `unevaluated`. A finding is gone only when B evaluated it \
         comparably and did not find it: B's run has a clean evaluation of the same \
         check at the same endpoint and point, under the same scope, teapot version and \
         profile, with the check a member of both runs' recorded check sets. Anything \
         else is unevaluated, with the reason: no evidence (skipped, never reached, or \
         tested by another run), a check that did not finish cleanly (an error, a stop, a \
         refused request), a host that challenged or blocked the run and was not cleared \
         (an origin that is not exactly `scheme://host[:port]` counts as challenged), a \
         change of scope, teapot version, profile, check set or identity version, or a \
         check set a run recorded only in part (`check-set-unknown`). Endpoints and points are \
         never gone: a baseline holds what its scan evaluated, not what it looked for. \
         A new item says why A did not evaluate it, when it did not. `status` is \
         `incomparable` when the runs differ (`differences`), `incomplete` when B ended \
         incomplete or left a planned insertion point unevaluated, else `comparable`. \
         The lists are sorted by class (new, gone, unevaluated, unchanged) and identity, \
         the first 1000 of each; the counts are whole. The same two baselines give the \
         same bytes. Text shows the counts and every listed change; `--json` has \
         everything. Both baselines are read and checked as an imported file is. \
         Read-only; works with no engine running.",
    )
    .args(&[
        ArgHint::positional("a")
            .redact(Redaction::Kept)
            .value_name("A"),
        ArgHint::positional("b")
            .redact(Redaction::Kept)
            .value_name("B"),
    ])
    .columns(DIFF_COLUMNS)
    .examples(&[Example::new(
        "What changed since `main`",
        "teapot baselines diff main ci",
    )])
    .workflow(&[
        Example::new(
            "Read the committed baseline",
            "teapot baselines import ./baseline.json --replace",
        ),
        Example::new(
            "Save this run's scan as `ci`",
            "teapot baselines save ci --job 9",
        ),
        Example::new("Compare them", "teapot baselines diff main ci --json"),
    ]);
}
