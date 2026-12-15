//! `params list`: types (plan 3.2, 7.1, 13).
//!
//! One row per parameter (location and name) over the whole site map: on how
//! many endpoints it appears, how many flows carried it, one example
//! endpoint, and sample values. Most carried first; `--host`, `--location`
//! and `--name` narrow it; `--limit` and `--offset` page it. Offline.
//! Handlers: `teapot-engine::commands::params`.
//!
//! # What the samples are
//!
//! Sample values come from the site map's `params` table (module docs of
//! `teapot_store::sitemap`): the first few distinct values each endpoint
//! saw. Parameter names and values come from the target and from clients, so
//! they are hostile text: JSON keeps them as they are; text and pretty output
//! escape them and show a clipped copy (`samples_shown`).
//!
//! # Masking (lead decision, plan 13)
//!
//! The output is pasted into agent transcripts and tickets, so a sensitive
//! sample is never printed unless `--values` is given:
//!
//! - A cookie, an `Authorization` or other credential header, a name the
//!   export redaction rules call sensitive (`password`, `token`, ...), a JSON
//!   path with such a segment, and a value in which a secret format is found
//!   are all sensitive (`teapot_store::sitemap::sample_is_sensitive`). The
//!   decision is made again at print time, not trusted from the store: a
//!   value stored while its name looked harmless is masked now.
//! - The store keeps `[REDACTED]` in place of a sensitive sample (it never
//!   holds a credential as a sample), so that mask is shown as it is. A
//!   sample the store kept that is sensitive now is shown as `••••(N)`, `N`
//!   its length in characters.
//! - `--values` shows more, never less than the store holds. A sample that
//!   the store replaced by `[REDACTED]` is read again, at print time, from
//!   the first flow that carried the parameter on the example endpoint
//!   (`first_flow`): that flow's request is analysed as the site map's
//!   follower did and the parameter's values are shown in its place. One
//!   flow is read for each such row, so the cost is bounded by `--limit`.
//!   When that flow was deleted, the mask stays and a warning says so. A row
//!   that shows a credential has `sensitive: true`, and the command warns
//!   (`sensitive-output`). `--values` is destructive level 2 (off a terminal
//!   it needs `--yes`), so it is a deliberate act, and it is recorded in the
//!   audit log with its arguments (the filters; never a value).
//!
//! # Discovered parameters (bn-1m2s)
//!
//! A name `params discover` found (isolated alone and confirmed) is marked on
//! its row: `discovered` holds the leads that record it (`teapot leads show
//! ID`), the job and time of the latest discovery, and its evidence flows
//! (the reference, the controls and the probes: `teapot flows show ID`).
//! `observed` says traffic that carried the name has landed on the endpoint
//! the discovery named. `nodes` and `count` stay what flows carried: a name
//! that no flow carried is listed after the observed ones as a marked row
//! with `nodes` 0, `count` 0 and no samples, never as an observed count. A
//! name that was inconclusive, blocked or not judged is never marked: it
//! lives in the job's result (`jobs show ID`). `--host`, `--location` and
//! `--name` narrow the marked rows as they narrow the others; a lead in any
//! state (open, dismissed or promoted) marks.
//!
//! # JSON
//!
//! `{"params": [ParamRow, ...], "advice": [...]}`.
//!
//! The text columns are the same with or without discoveries; a discovered
//! row is named in a `discovered` line after the table (names escaped, the
//! leads and the job), at most 8 rows beside the whole count.
//!
//! Owner: bn-9y70 (M4, notes/m4-layout.md); discovered parameters bn-1m2s
//! (M6.5, notes/m6-5-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::shape::Location;

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// Rows returned when `--limit` is not given.
pub const DEFAULT_LIMIT: u32 = 50;
/// Most rows one call returns.
pub const MAX_LIMIT: u32 = 500;
/// Longest `--name` or `--host`, in bytes.
pub const MAX_FILTER: usize = 256;
/// Longest sample shown in `samples_shown`, in characters.
pub const CLIP: usize = 60;

const fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

/// The columns text shows.
pub const COLUMNS: &[&str] = &[
    "location",
    "name",
    "nodes",
    "count",
    "example",
    "samples_shown",
];

/// Arguments of `teapot params list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ParamsListArgs {
    /// Only endpoints of this host (no case).
    #[serde(default)]
    pub host: Option<String>,
    /// Only this location: `query`, `form`, `json`, `multipart`, `cookie`,
    /// `header` or `path`.
    #[serde(default)]
    pub location: Option<Location>,
    /// Only names that contain this text (no case, no wildcards).
    #[serde(default)]
    pub name: Option<String>,
    /// Most rows, 1 to 500.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Rows to skip first (the `more` line gives the next page's value).
    #[serde(default)]
    pub offset: u32,
    /// Show sensitive sample values (cookies, credentials, secret formats)
    /// too. They are credentials: the rows are marked sensitive, so do not
    /// paste the output into a report.
    #[serde(default)]
    pub values: bool,
}

impl Default for ParamsListArgs {
    fn default() -> Self {
        Self {
            host: None,
            location: None,
            name: None,
            limit: DEFAULT_LIMIT,
            offset: 0,
            values: false,
        }
    }
}

/// One parameter over the whole site map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParamRow {
    /// `query`, `form`, `json`, `multipart`, `cookie`, `header` or `path`.
    pub location: String,
    /// The name as the inventory groups it: for `json` the path
    /// (`$.items[].qty`), for `path` the placeholder and segment (`{id}@3`),
    /// for `header` the lower-case name. Text from the target: escaped
    /// before it reaches a terminal.
    pub name: String,
    /// Endpoints (site map nodes) that carry it.
    pub nodes: u64,
    /// Flows that carried it.
    pub count: u64,
    /// The endpoint where it is seen most, as `METHOD scheme://host/template`.
    pub example: String,
    /// The row id of that endpoint (`sitemap show` names the same node); 0
    /// for a discovered name that no flow carried, when no node has its
    /// shape.
    pub example_node: i64,
    /// The first flow that carried it on the example endpoint; null once that
    /// flow was deleted, and for a discovered name no flow carried.
    pub first_flow: Option<u64>,
    /// Up to 5 distinct sample values, whole, masked as the module docs say
    /// (`••••(N)` or the store's `[REDACTED]`) unless `--values`.
    pub samples: Vec<String>,
    /// `samples` for a terminal: each longer than 60 characters is cut and
    /// ends in `...(N chars)`, `N` its whole length.
    pub samples_shown: Vec<String>,
    /// At least one sample is a mask.
    pub masked: bool,
    /// Always true when `samples` holds a credential (`--values`): do not
    /// paste it into a report, a ticket or a chat.
    pub sensitive: bool,
    /// What `params discover` found, when it found this name (module docs,
    /// "Discovered parameters"); null otherwise.
    pub discovered: Option<Discovered>,
}

/// A parameter `params discover` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Discovered {
    /// The leads that record it, latest first, at most 8: one for each
    /// endpoint it was found on (`teapot leads show ID`).
    pub leads: Vec<u64>,
    /// How many leads there are.
    pub leads_total: u64,
    /// Traffic that carried the name has landed on an endpoint a discovery
    /// named: the counts above are observed ones.
    pub observed: bool,
    /// The job of the latest discovery (`teapot jobs show ID`).
    pub job: Option<u64>,
    /// When the latest discovery last saw it (UTC).
    pub last_seen: String,
    /// The flows that show it in the latest discovery: the reference, the
    /// controls, the probe that sent it alone and the confirmation. At most
    /// 16, by id.
    pub evidence_flows: Vec<u64>,
    /// How many evidence flows there are.
    pub evidence_total: u64,
}

/// `teapot params list`.
#[derive(Debug)]
pub struct ParamsList;

impl Command for ParamsList {
    type Args = ParamsListArgs;
    type Output = Vec<ParamRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "params.list",
        "List every parameter seen, with where it appears and sample values",
        "params",
    )
    .about(
        "Lists the parameters the proxy and the crawler saw (query, form, JSON, \
         multipart, cookie, header and path), one row for each location and \
         name, most carried first: on how many endpoints it appears, how many \
         flows carried it, one example endpoint (`sitemap show` has the rest) \
         and up to five sample values. `--host`, `--location` and `--name` \
         (a part of the name, no case) narrow the list; `--limit` and \
         `--offset` page it, and a `more` line says how. Values of cookies, \
         `Authorization` and other credentials, sensitive names and secret \
         formats are masked (`••••(32)`, or `[REDACTED]` as the store keeps \
         them): the output is often pasted into agent transcripts. `--values` \
         shows them, from the first flow that carried the parameter: it is \
         destructive level 2 (off a terminal it needs `--yes`), marks the rows \
         `sensitive`, warns, and is recorded in the audit log without any \
         value. Names and values come from the target and are escaped in text \
         output; JSON keeps them as they are. The map is folded behind \
         capture: when it lags, the reply says by how many flows. A name `params \
         discover` found is marked `discovered`, with the leads that record it, the \
         job and the evidence flows (text output names them in a `discovered` line); a \
         discovered name that no flow carried is listed after the others as a marked row with no counts and no samples, and a name \
         that was only inconclusive is never marked. Read-only; works with or without \
         a running engine.",
    )
    .args(&[ArgHint::flag("limit").short('n')])
    .columns(COLUMNS)
    .destructive(Destructive::Confirm)
    .examples(&[
        Example::new("Every parameter seen", "teapot params list"),
        Example::new(
            "The cookies of one host",
            "teapot params list --host app.example.test --location cookie",
        ),
        Example::new("Parameters named id", "teapot params list --name id"),
        Example::new(
            "Parameters a discovery found, marked with their leads and evidence",
            "teapot params list --name debug --json",
        ),
        Example::new("As JSON for an agent", "teapot params list --json"),
        Example::new(
            "With the credential values (sensitive, audited)",
            "teapot params list --location cookie --values --yes",
        ),
    ])
    .workflow(&[
        Example::new("List the parameters", "teapot params list --json").output(
            r#"{"params":[{"location":"query","name":"id","nodes":2,"count":14,"example":"GET https://app.example.test/orders","example_node":3,"first_flow":1,"samples":["7","9"],"samples_shown":["7","9"],"masked":false,"sensitive":false,"discovered":null}],"advice":[...]}"#,
        ),
        Example::new("Read the first flow that had one", "teapot flows show 1"),
    ]);

    fn destructive(args: &ParamsListArgs) -> Destructive {
        if args.values {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}
