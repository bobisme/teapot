//! `flows values <field>` arguments and results: the distinct tags, sessions
//! or hosts of a project, with how many flows have each.
//!
//! Owner: bn-24ts.
//!
//! The filter bar of the TUI completes `tag:` and `session:` from this
//! command, and people and agents use it to see which tags and sessions a
//! project holds before writing `flows list tag:...`. It reads the store on
//! the reader connection, so it works with no engine running.
//!
//! # Captured data is hostile
//!
//! Tags and sessions are names a person or an agent typed, and hosts come
//! from traffic. JSON escaping makes them safe in `--json`; the CLI escapes
//! terminal control sequences in text and pretty output unless the global
//! `--raw` is given (plan 7.2).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// Values returned when `--limit` is not given.
pub const DEFAULT_VALUES_LIMIT: u32 = 200;
/// Most values one `flows values` call returns.
pub const MAX_VALUES_LIMIT: u32 = 1000;

const fn default_limit() -> u32 {
    DEFAULT_VALUES_LIMIT
}

/// The flow field whose distinct values are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ValuesField {
    /// Tags (`tag:`).
    Tag,
    /// Session names (`session:`).
    Session,
    /// Destination hosts (`host:`).
    Host,
}

impl ValuesField {
    /// The field as written in the command and in a filter.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::Session => "session",
            Self::Host => "host",
        }
    }
}

/// Arguments of `teapot flows values`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsValuesArgs {
    /// `tag`, `session` or `host`.
    pub field: ValuesField,
    /// Only values that start with this (case-insensitive).
    #[serde(default)]
    pub prefix: Option<String>,
    /// Most values, 1 to 1000.
    #[serde(default = "default_limit")]
    pub limit: u32,
}

/// One distinct value and the flows that have it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValueCount {
    /// The value, as stored (hosts in the case they were first seen).
    pub value: String,
    /// How many flows have it.
    pub count: u64,
}

/// The columns text shows.
pub const VALUES_COLUMNS: &[&str] = &["value", "count"];

/// `teapot flows values <field>`.
#[derive(Debug)]
pub struct FlowsValues;

impl Command for FlowsValues {
    type Args = FlowsValuesArgs;
    type Output = Vec<ValueCount>;
    const SPEC: CommandSpec = CommandSpec::new(
        "flows.values",
        "List the distinct tags, sessions or hosts",
        "values",
    )
    .about(
        "Lists the distinct values of one field across the project's flows, with \
                 the number of flows that have each, most used first. `--prefix` keeps \
                 the values that start with it. The list is bounded by `--limit` (default \
                 200, at most 1000); when more exist the reply says so (`truncated`) \
                 and shows how to narrow it. The TUI completes `tag:` and `session:` \
                 from this command. Names are escaped in text output unless the global \
                 --raw is given. Read-only; works with no engine running.",
    )
    .args(&[
        ArgHint::positional("field").value_name("FIELD"),
        ArgHint::flag("limit").short('n'),
    ])
    .columns(VALUES_COLUMNS)
    .examples(&[
        Example::new("Every tag in use", "teapot flows values tag"),
        Example::new(
            "Sessions starting with `adm`",
            "teapot flows values session --prefix adm",
        ),
        Example::new(
            "The ten busiest hosts",
            "teapot flows values host --limit 10",
        ),
        Example::new("The same as JSON", "teapot flows values tag --json"),
    ])
    .workflow(&[
        Example::new("See which tags exist", "teapot flows values tag --json").output(
            r#"{"values":[{"value":"todo","count":3},{"value":"login","count":1}],"advice":[...]}"#,
        ),
        Example::new("List the flows with one", "teapot flows list tag:todo"),
    ]);
}
