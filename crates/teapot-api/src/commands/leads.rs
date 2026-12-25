//! `leads list|show|dismiss|promote`: types (plan 7.1, 7.2, 9.6;
//! notes/m5-plan-fixes.md question 9).
//!
//! A lead is a ranked hint that an endpoint deserves a person's attention.
//! A person reads the list, follows the top lead's command, then dismisses
//! the lead or promotes it to a finding with a note.
//!
//! # list
//!
//! Ranked, best first (the store's order: rank descending, then id). Filters
//! map to the store's `LeadQuery`: `--rule`, `--host`, `--state` (repeat; the
//! default is `open`, `all` lists every state), and `--untested` or
//! `--tested` (whether a scan, fuzz, race or minimise ran against the lead's
//! endpoint). `-n/--limit` bounds the page, `--after` continues it (a lead id:
//! the `next-page` advice and a `Next:` line carry it). The `Next:` line is
//! the top lead's own follow-up command, as the rule wrote it.
//!
//! Lead rules run on a follower after a flow is stored (bn-3li3), so a list
//! made just after browsing can come before them. `--wait` answers once
//! every stage a lead depends on (the store writer, the per-flow lead rules,
//! the site map, the cross-flow rules) has passed every flow stored when the
//! command arrived, at most `--wait-timeout` seconds (default
//! [`WAIT_DEFAULT_SECS`]); past it, the list is what is there and the
//! `lead-rules-behind` advice says how many flows the rules were behind.
//! Without `--wait`, a list made while they are behind says so
//! (`lead-rules-running`, and the `Next:` line is `leads list --wait`); when
//! nothing runs them (no engine, capture paused) `lead-rules-not-running`
//! says why and the wait answers at once. Exit 0 in every case.
//!
//! # show
//!
//! One lead: where, why it ranks where it does, its rule detail, the flows it
//! was raised on and its follow-up. The store holds text the engine redacted
//! when the lead was raised; every free text and JSON value is masked again
//! at print time (the export redaction rules). `show --values` prints what
//! the store holds without that second mask: destructive level 2 (off a
//! terminal it needs `--yes`), recorded in the audit log without any value.
//!
//! # dismiss
//!
//! Level 1 (reversible); never asks. `--scope lead` (the default) hides this
//! lead; `endpoint` hides the rule's leads on this endpoint, every point;
//! `rule` hides the rule's leads everywhere. A dismissal outlives the lead: a
//! lead raised again stays hidden. Dismissing again changes nothing and says
//! so. With no engine it takes the project lock as `findings dismiss` does;
//! with one it goes through the engine's leads handle.
//!
//! # promote
//!
//! Turns a lead into one finding (source `lead`, confidence `tentative`,
//! severity `info`, the lead's flows as evidence) with the person's `--note`.
//! Promoting twice is one finding and says `already promoted`. It needs the
//! engine, which owns the findings recorder.
//!
//! Owner: bn-1ae3 (M5, notes/m5-layout.md). Handlers:
//! `teapot_engine::commands::leads`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, NoArgs, Redaction};

/// Rows `leads list` returns when `--limit` is not given.
pub const DEFAULT_LIMIT: u32 = 50;

/// Most rows one `leads list` call returns.
pub const MAX_LIMIT: u32 = 1_000;

/// How long `leads list --wait` waits when `--wait-timeout` is not given,
/// in seconds.
pub const WAIT_DEFAULT_SECS: u64 = 30;

/// The longest `--wait-timeout`, in seconds.
pub const WAIT_MAX_SECS: u64 = 3600;

/// Longest `--reason` or `--note`, in bytes.
pub const MAX_TEXT: usize = 4 * 1024;

/// Most flows `leads show` lists (the store keeps at most 32 per lead).
pub const MAX_FLOWS: usize = 32;

/// The text columns of `leads list`.
const LIST_COLUMNS: &[&str] = &[
    "id", "rank", "weight", "rule", "host", "path", "point", "seen", "tested", "state",
];

const fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

// ---- status -------------------------------------------------------------------

/// Cross-flow endpoint admission counters from the current engine lifetime.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeadsStatusResult {
    /// Passive follower state; `not-running` when there is no engine.
    pub follower: String,
    /// Endpoint shapes tracked, or null until the worker is available.
    pub endpoints_tracked: Option<usize>,
    /// Maximum number of tracked shapes.
    pub endpoints_limit: usize,
    /// Tracked shapes eligible for eviction, or null when unavailable.
    pub endpoints_single_session: Option<usize>,
    /// Single-session shapes evicted, or null when unavailable.
    pub endpoints_evicted: Option<u64>,
    /// Admission attempts dropped because no single-session shape was available, or null.
    pub endpoints_dropped: Option<u64>,
    /// Admission policy when every tracked shape has multiple sessions.
    pub saturation_policy: String,
    /// OAuth authorizations the OAuth rules hold in memory at most.
    pub oauth_authorizations_limit: usize,
    /// OAuth authorizations dropped from memory before their flows ended,
    /// or null when unavailable. Nonzero: OAuth leads may be missed, and the
    /// `oauth-incomplete` advice says so.
    pub oauth_authorizations_dropped: Option<u64>,
    /// OAuth redirects (`Location`s) dropped from memory before the browser
    /// followed them, or null when unavailable. Nonzero: as above.
    pub oauth_redirects_dropped: Option<u64>,
}

/// `teapot leads status`.
#[derive(Debug)]
pub struct LeadsStatus;

impl Command for LeadsStatus {
    type Args = NoArgs;
    type Output = LeadsStatusResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "leads.status",
        "Show cross-flow endpoint capacity and admission counters",
        "leads",
    )
    .about(
        "Shows the current engine's cross-flow endpoint capacity, the single-session \
         endpoints eligible for eviction, evictions and drops. At the 2,000 endpoint limit \
         the oldest single-session endpoint is evicted; if all 2,000 have been seen in \
         multiple sessions they can pin the table, and new endpoints are dropped and \
         counted (repeated attempts count again). The OAuth rules hold at most 256 \
         authorizations and 256 redirects in memory, the oldest dropped and counted; when \
         any was dropped, the `oauth-incomplete` advice (here and on `leads list`) says \
         OAuth leads may be missed. On engine restart, counters start from \
         zero and are recomputed as the follower processes stored flows. Counts can lag by a \
         follower pass. With no engine, or before the worker starts, counts are null. \
         Only aggregate counts are shown. Read-only.",
    )
    .offline()
    .examples(&[
        Example::new("Inspect endpoint capacity", "teapot leads status"),
        Example::new("Read counters as JSON", "teapot leads status --json"),
    ])
    .workflow(&[
        Example::new("Wait for lead rules", "teapot leads list --wait"),
        Example::new("Inspect capacity", "teapot leads status --json"),
    ]);
}

// ---- list ---------------------------------------------------------------------

/// Arguments of `teapot leads list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeadsListArgs {
    /// Only this rule (`lead.reflection`).
    #[serde(default)]
    pub rule: Option<String>,
    /// Only this host (no case).
    #[serde(default)]
    pub host: Option<String>,
    /// Only leads whose endpoint no scan, fuzz, race or minimise has tested.
    #[serde(default)]
    pub untested: bool,
    /// Only leads whose endpoint has been tested.
    #[serde(default)]
    pub tested: bool,
    /// Only these states (`open`, `dismissed`, `promoted`, or `all`). Default:
    /// `open`.
    #[serde(default)]
    pub state: Vec<String>,
    /// Most rows, 1 to 1000.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Continue after this lead id: the `after` of the `next-page` advice of
    /// the call before (same filters).
    #[serde(default)]
    pub after: Option<u64>,
    /// Answer once the lead rules have run on every flow stored when the
    /// command arrived (needs a running engine to wait for; without one it
    /// answers at once and says so).
    #[serde(default)]
    pub wait: bool,
    /// With `--wait`: answer with what is there after this many seconds
    /// (default 30, 1 to 3600), with the `lead-rules-behind` advice.
    #[serde(default)]
    pub wait_timeout: Option<u64>,
}

impl Default for LeadsListArgs {
    fn default() -> Self {
        Self {
            rule: None,
            host: None,
            untested: false,
            tested: false,
            state: Vec::new(),
            limit: DEFAULT_LIMIT,
            after: None,
            wait: false,
            wait_timeout: None,
        }
    }
}

/// One row of `leads list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LeadListRow {
    /// The lead, for `leads show`, `dismiss` and `promote`.
    pub id: i64,
    /// The ranking score (weight, how rare the rule is, halved when tested).
    pub rank: f64,
    /// The rule's weight, 1 to 10.
    pub weight: u8,
    /// The rule's id.
    pub rule: String,
    /// `lua` or `cross`.
    pub source: String,
    /// `open`, `dismissed` or `promoted`.
    pub state: String,
    /// One line: what looks worth a look (masked).
    pub title: String,
    /// The endpoint's host.
    pub host: String,
    /// The endpoint's method.
    pub method: String,
    /// The endpoint's path template.
    pub path: String,
    /// The point's name; null for the endpoint as a whole.
    pub point: Option<String>,
    /// How many times the lead was raised. The same flows read again count
    /// once.
    pub seen: u64,
    /// A scan, fuzz, race or minimise has tested this endpoint.
    pub tested: bool,
    /// The command that follows the lead up, as the rule wrote it; null for
    /// none.
    pub follow_up: Option<crate::registry::CommandLine>,
    /// The finding it became (state `promoted`).
    pub finding: Option<i64>,
    /// When it was last raised (RFC 3339).
    pub last_seen: String,
}

/// What `leads list` returns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LeadsListed {
    /// Leads the page holds.
    pub count: u64,
    /// More rows follow: the `next-page` advice has the command.
    pub more: bool,
    /// The page, ranked.
    pub rows: Vec<LeadListRow>,
}

/// `teapot leads list`.
#[derive(Debug)]
pub struct LeadsList;

impl Command for LeadsList {
    type Args = LeadsListArgs;
    type Output = LeadsListed;
    const SPEC: CommandSpec = CommandSpec::new(
        "leads.list",
        "List leads, ranked: what to look at next, with the command that follows it up",
        "leads",
    )
    .about(
        "Lists the leads of the project, best first. A lead is a hint that an endpoint \
         deserves a person's attention; its rank is the rule's weight, made lower when the \
         rule fires on many endpoints and halved once the endpoint has been tested. Only \
         open leads are listed unless `--state` says otherwise (`dismissed`, `promoted`, \
         `all`). Filters: `--rule`, `--host`, `--untested` or `--tested`. `-n/--limit` \
         bounds the page (default 50, at most 1000); `--after` continues it, and the \
         `next-page` advice carries the command. The `Next:` line is the top lead's \
         follow-up command, ready to run; with `--json` every row has its `follow_up`. \
         Titles and names come from targets and rules and are escaped in text. Lead rules \
         run after a flow is stored: `--wait` answers once they have run on every flow \
         stored when the command arrived (the per-flow rules, the site map and the \
         cross-flow rules), at most `--wait-timeout` seconds (default 30); past it the list \
         is what is there and the `lead-rules-behind` advice says how many flows the rules \
         were behind. Without `--wait`, a list made while they are behind says so \
         (`lead-rules-running`, and the `Next:` line is `teapot leads list --wait`). When \
         nothing runs them (no engine, capture paused) `lead-rules-not-running` says why and \
         `--wait` answers at once. Exit 0 in every case. Read-only; works with or without a \
         running engine.",
    )
    .args(&[
        ArgHint::flag("rule").value_name("RULE"),
        ArgHint::flag("host").value_name("HOST"),
        ArgHint::flag("state").value_name("open|dismissed|promoted|all"),
        ArgHint::flag("limit").short('n'),
        ArgHint::flag("after").value_name("ID"),
        ArgHint::flag("wait_timeout").value_name("SECS"),
    ])
    .rows_field("rows")
    .columns(LIST_COLUMNS)
    .bool_words(&[("tested", "tested", "-")])
    .ascii_text()
    .wide_as_blocks()
    .examples(&[
        Example::new("The open leads, best first", "teapot leads list"),
        Example::new(
            "Just after browsing: once the lead rules have run on what was stored",
            "teapot leads list --wait",
        ),
        Example::new(
            "What nobody has tested yet",
            "teapot leads list --untested",
        ),
        Example::new(
            "One rule on one host",
            "teapot leads list --rule lead.reflection --host app.example.test",
        ),
        Example::new("What was dismissed", "teapot leads list --state dismissed"),
        Example::new("As JSON for an agent", "teapot leads list --json"),
    ])
    .workflow(&[
        Example::new("List the leads", "teapot leads list --json").output(
            r#"{"leads":{"count":2,"more":false,"rows":[{"id":3,"rank":8.0,"weight":8,"rule":"lead.reflection","host":"app.example.test","path":"/search","point":"q","tested":false,"follow_up":"teapot flows show 12",...}]},"advice":[{"level":"info","type":"next","message":"teapot flows show 12","command":"teapot flows show 12"}]}"#,
        ),
        Example::new("Read one", "teapot leads show 3"),
    ]);
}

// ---- show ---------------------------------------------------------------------

/// Arguments of `teapot leads show`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LeadsShowArgs {
    /// The lead's id (from `leads list`).
    pub target: String,
    /// Print what the store holds without the print-time mask (level 2).
    #[serde(default)]
    pub values: bool,
}

/// The endpoint a lead is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeadEndpoint {
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The method.
    pub method: String,
    /// The path template.
    pub path: String,
    /// The endpoint's shape key (`teapot flows list shape:<key>`).
    pub shape: String,
}

/// The insertion point a lead is about: where, never the value there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeadPoint {
    /// The point's stable id.
    pub id: String,
    /// The point's name.
    pub name: Option<String>,
    /// Its class.
    pub class: Option<String>,
}

/// A dismissal that covers a lead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeadDismissal {
    /// `lead`, `endpoint` or `rule`.
    pub scope: String,
    /// Why (masked); empty when none was given.
    pub reason: String,
    /// When (RFC 3339).
    pub at: String,
}

/// One lead, as `leads show` shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LeadDetail {
    /// The id.
    pub id: i64,
    /// The rule's id.
    pub rule: String,
    /// The merge key (rule, endpoint shape and point).
    pub key: String,
    /// `lua` or `cross`.
    pub source: String,
    /// `open`, `dismissed` or `promoted`.
    pub state: String,
    /// The ranking score.
    pub rank: f64,
    /// The rule's weight, 1 to 10.
    pub weight: u8,
    /// A scan, fuzz, race or minimise has tested this endpoint.
    pub tested: bool,
    /// One line (masked).
    pub title: String,
    /// The endpoint.
    pub endpoint: LeadEndpoint,
    /// The insertion point; null for the endpoint as a whole.
    pub point: Option<LeadPoint>,
    /// What the rule recorded (masked).
    pub detail: serde_json::Value,
    /// The command that follows the lead up; null for none.
    pub follow_up: Option<crate::registry::CommandLine>,
    /// How many times it was raised. The same flows read again count once.
    pub seen: u64,
    /// When it was first raised (RFC 3339).
    pub first_seen: String,
    /// When it was last raised (RFC 3339).
    pub last_seen: String,
    /// The flows it was raised on, lowest first.
    pub flows: Vec<u64>,
    /// The finding it became (state `promoted`).
    pub finding: Option<i64>,
    /// The dismissals that cover it (state `dismissed`).
    pub dismissals: Vec<LeadDismissal>,
    /// `--values` was given: nothing was masked at print time.
    pub values_shown: bool,
    /// The page text prints: printable ASCII, at most 80 columns.
    pub text: String,
}

/// `teapot leads show`.
#[derive(Debug)]
pub struct LeadsShow;

impl Command for LeadsShow {
    type Args = LeadsShowArgs;
    type Output = LeadDetail;
    const SPEC: CommandSpec = CommandSpec::new(
        "leads.show",
        "Show one lead: where, why it ranks, its flows and the command that follows it up",
        "lead",
    )
    .about(
        "Shows the lead with this id: rule, state, rank and weight, the endpoint, the \
         insertion point (its id and name, never a value), how many times it was raised, \
         the rule's detail, the flows it was raised on as ids (`teapot flows show <id>` \
         reads one), its follow-up command and, for a dismissed lead, the dismissals that \
         cover it. Text is a page of at most 80 columns; --json has every field. The \
         store holds text the engine redacted when the lead was raised; free text and JSON \
         are masked again at print time. `--values` prints the stored text without that \
         second mask: it is destructive level 2 (off a terminal it needs `--yes`) and \
         recorded in the audit log without any value. An unknown id is an error with \
         `teapot leads list` as the fix. Read-only; works with or without a running engine.",
    )
    .document("text")
    .destructive(Destructive::Confirm)
    .args(&[ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID")])
    .examples(&[
        Example::new("Read a lead", "teapot leads show 3"),
        Example::new("As JSON for an agent", "teapot leads show 3 --json"),
        Example::new(
            "Without the print-time mask (level 2, audited)",
            "teapot leads show 3 --values --yes",
        ),
    ])
    .workflow(&[
        Example::new("Find the lead", "teapot leads list"),
        Example::new("Read it", "teapot leads show 3 --json").output(
            r#"{"lead":{"id":3,"rule":"lead.reflection","state":"open","rank":8.0,"endpoint":{"host":"app.example.test","method":"GET","path":"/search",...},"point":{"id":"query:q","name":"q"},"flows":[12],"follow_up":"teapot flows show 12",...},"advice":[{"level":"info","type":"next","message":"teapot flows show 12","command":"teapot flows show 12"}]}"#,
        ),
        Example::new("Follow it up", "teapot flows show 12"),
        Example::new("Keep it as a finding", "teapot leads promote 3 --note \"reflects in an attribute\""),
    ]);

    fn destructive(args: &LeadsShowArgs) -> Destructive {
        if args.values {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

// ---- dismiss ------------------------------------------------------------------

/// Arguments of `teapot leads dismiss`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LeadsDismissArgs {
    /// The lead's id (from `leads list`).
    pub target: String,
    /// What to hide: `lead` (this lead; the default), `endpoint` (this rule on
    /// this endpoint) or `rule` (this rule everywhere).
    #[serde(default)]
    pub scope: Option<String>,
    /// Why it is not worth a look (at most 4 KiB).
    #[serde(default)]
    pub reason: Option<String>,
}

/// What `leads dismiss` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeadDismissed {
    /// The lead the dismissal was made from.
    pub id: i64,
    /// Its rule.
    pub rule: String,
    /// `lead`, `endpoint` or `rule`.
    pub scope: String,
    /// The lead's state now: `dismissed`, or `promoted` when it already was.
    pub state: String,
    /// The reason the dismissal has: the one given, or, when it was stored
    /// before, the earlier one (masked).
    pub reason: String,
    /// Open leads this call hid (the lead itself and the ones its scope
    /// covers).
    pub hidden: u64,
    /// True when this call changed anything; false for `already dismissed`.
    pub changed: bool,
    /// What happened, in words.
    pub result: String,
}

/// `teapot leads dismiss`.
#[derive(Debug)]
pub struct LeadsDismiss;

impl Command for LeadsDismiss {
    type Args = LeadsDismissArgs;
    type Output = LeadDismissed;
    const SPEC: CommandSpec = CommandSpec::new(
        "leads.dismiss",
        "Dismiss a lead, or a rule on one endpoint, or a rule everywhere",
        "lead",
    )
    .about(
        "Hides a lead from `leads list`. `--scope lead` (the default) hides this lead; \
         `--scope endpoint` hides the lead's rule on this endpoint, every point; `--scope \
         rule` hides the rule everywhere. A dismissal outlives the lead: a lead raised \
         again stays hidden, and `leads list --state dismissed` shows what was hidden. \
         `--reason` says why (optional). It never asks for a confirmation: it deletes \
         nothing. Dismissing again changes nothing and says `already dismissed`. With no \
         engine running the command takes the project lock; with one it goes through the \
         engine's leads handle.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID"),
        ArgHint::flag("scope").value_name("lead|endpoint|rule"),
        ArgHint::flag("reason").value_name("TEXT"),
    ])
    .examples(&[
        Example::new("Dismiss one lead", "teapot leads dismiss 3"),
        Example::new(
            "Hide a noisy rule on this endpoint",
            "teapot leads dismiss 3 --scope endpoint --reason \"static page\"",
        ),
        Example::new(
            "Hide a rule everywhere",
            "teapot leads dismiss 3 --scope rule --json",
        ),
    ])
    .workflow(&[
        Example::new("Read it first", "teapot leads show 3"),
        Example::new("Dismiss it", "teapot leads dismiss 3 --scope lead --json").output(
            r#"{"lead":{"id":3,"scope":"lead","state":"dismissed","hidden":1,"changed":true,"result":"dismissed",...},"advice":[...]}"#,
        ),
        Example::new("See what is left", "teapot leads list"),
    ]);
}

// ---- promote ------------------------------------------------------------------

/// Arguments of `teapot leads promote`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LeadsPromoteArgs {
    /// The lead's id (from `leads list`).
    pub target: String,
    /// What you found: kept on the finding (at most 4 KiB).
    #[serde(default)]
    pub note: Option<String>,
}

/// What `leads promote` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeadPromoted {
    /// The lead.
    pub id: i64,
    /// Its rule (the finding's check id).
    pub rule: String,
    /// The lead's state now: `promoted`.
    pub state: String,
    /// The finding it became, for `findings show`.
    pub finding: i64,
    /// The finding's fingerprint.
    pub fingerprint: String,
    /// True when this call promoted it; false for `already promoted`.
    pub changed: bool,
    /// What happened, in words.
    pub result: String,
}

/// `teapot leads promote`.
#[derive(Debug)]
pub struct LeadsPromote;

impl Command for LeadsPromote {
    type Args = LeadsPromoteArgs;
    type Output = LeadPromoted;
    const SPEC: CommandSpec = CommandSpec::new(
        "leads.promote",
        "Promote a lead to a finding, with your note",
        "lead",
    )
    .needs_engine("records the finding in a running engine, which holds the findings recorder")
    .about(
        "Turns the lead into one finding: its check id is the lead's rule, its confidence \
         `tentative`, its severity `info` (a person grades it later), its source `lead`, the \
         lead's title and detail are kept and the flows the lead was raised on are its \
         evidence. `--note` is what you found; it is kept on the finding. The lead is then \
         `promoted` and leaves `leads list`. Promoting a promoted lead changes nothing and \
         says `already promoted`. It needs the running engine (the findings recorder \
         lives there) and never asks for a confirmation: it deletes nothing and sends \
         nothing.",
    )
    .mutating()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID"),
        ArgHint::flag("note").value_name("TEXT"),
    ])
    .examples(&[
        Example::new(
            "Keep a lead as a finding",
            "teapot leads promote 3 --note \"reflects unescaped in an attribute\"",
        ),
        Example::new("As JSON for an agent", "teapot leads promote 3 --json"),
    ])
    .workflow(&[
        Example::new("Read it first", "teapot leads show 3"),
        Example::new("Promote it", "teapot leads promote 3 --note \"confirmed by hand\" --json")
            .output(
                r#"{"lead":{"id":3,"state":"promoted","finding":9,"changed":true,"result":"promoted",...},"advice":[{"type":"next","command":"teapot findings show 9",...}]}"#,
            ),
        Example::new("Read the finding", "teapot findings show 9"),
    ]);
}
