//! `intercept rules add|list|remove`, `intercept on|off|status` and
//! `intercept queue list|show|resume|drop` arguments and results (plan 7.1,
//! 7.2); `queue list --wait`.
//!
//! Owner: bn-2bn.
//!
//! The rules and the switch are `[intercept]` in `config.toml`
//! (`teapot_store::config::intercept`, bn-1he); they work with no engine and
//! a running engine uses a change from the next message. The queue lives in
//! the engine: `queue show`, `resume` and `drop` need one, and `queue list`
//! with no engine lists nothing.
//!
//! # A paused flow's number
//!
//! `queue list` numbers paused flows by their place in the engine's queue
//! (`id`, unique for the engine's life), not by flow ID: a flow that is not
//! captured has none. Every row carries both.
//!
//! # Files and standard input
//!
//! The handlers run in the engine, which has neither the caller's working
//! directory nor its standard input. The CLI resolves them first
//! ([`resolve_input`]): `--request FILE|-` becomes the request's text,
//! `--response FILE|-` the response's text and `--body -` the text read from standard input. `@FILE` values of `--body`
//! and `--set` are read by the engine, so the CLI and the TUI make a relative
//! one absolute (their `PathForm`, bn-1n7m); the engine refuses a relative one. A client of
//! the control socket (the TUI's intercept editor, bn-317) puts the request
//! text in `request` itself, or the response text in `response` for a paused
//! response.
//!
//! # Captured data is hostile
//!
//! `queue list` and `queue show` print a paused message's method, target,
//! headers and body: bytes a client or a server sent. JSON escaping makes
//! them safe in `--json`; the CLI escapes terminal control sequences in text
//! output unless `--raw` is given.

use std::io::Read;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{
    ArgHint, Command, CommandError, CommandSpec, Example, NoArgs, PathForm, Redaction,
};

/// The dotted name of `intercept queue resume`.
pub const QUEUE_RESUME: &str = "intercept.queue.resume";

/// Most bytes of a `--request` text or a `--body -` read from standard input:
/// the edit language's own bound (`teapot_core::edit::MAX_VALUE_BYTES`).
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// Default `--timeout` of `queue list --wait`, in seconds.
pub const WAIT_DEFAULT_SECS: u64 = 60;

/// Longest `--timeout` of `queue list --wait`, in seconds.
pub const WAIT_MAX_SECS: u64 = 3600;

const RULE_COLUMNS: &[&str] = &["n", "name", "filter", "direction", "enabled"];
const CHANGE_COLUMNS: &[&str] = &["change", "n", "name", "filter", "direction"];
const QUEUE_COLUMNS: &[&str] = &[
    "id",
    "flow",
    "direction",
    "rule",
    "waited_secs",
    "method",
    "destination",
    "target",
    "status",
];
const DECISION_COLUMNS: &[&str] = &["id", "flow", "direction", "decision", "destination"];
const RESUME_COLUMNS: &[&str] = &[
    "id",
    "flow",
    "direction",
    "decision",
    "destination",
    "status",
    "body_bytes",
];

/// Which message an intercept rule pauses (`config.toml` `direction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum InterceptDirection {
    /// The request, before it is sent.
    Request,
    /// The response, before the client gets it.
    Response,
    /// Both.
    Both,
}

/// One intercept rule, as `intercept rules list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterceptRuleRow {
    /// Its place in `config.toml` (1 is the first); `rules remove` takes it.
    pub n: u32,
    /// Its name; a flow it pauses carries the tag `intercept:<name>`.
    pub name: String,
    /// Which flows it pauses; `in:scope` when none was given.
    pub filter: String,
    /// Which message it pauses.
    pub direction: InterceptDirection,
    /// False for a rule switched off in `config.toml`.
    pub enabled: bool,
}

/// One rule an `add` or `remove` looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterceptRuleChange {
    /// `added`, `already-present` (the same filter and direction is a rule
    /// already; nothing was written) or `removed`.
    pub change: String,
    /// The rule (for a removed rule, as it was).
    #[serde(flatten)]
    pub rule: InterceptRuleRow,
}

/// Arguments of `teapot intercept rules add`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InterceptRulesAddArgs {
    /// Which flows to pause, in the filter language (quote it); `-` for
    /// none, which means `in:scope`.
    pub filter: String,
    /// Pause the `request` (default), the `response` or `both`.
    #[serde(default)]
    pub direction: Option<InterceptDirection>,
    /// The rule's name (`a-z 0-9 - _ .`, not only digits); default
    /// `intercept-<number>`.
    #[serde(default)]
    pub name: Option<String>,
}

/// `teapot intercept rules add`.
#[derive(Debug)]
pub struct InterceptRulesAdd;

impl Command for InterceptRulesAdd {
    type Args = InterceptRulesAddArgs;
    type Output = Vec<InterceptRuleChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "intercept.rules.add",
        "Pause flows that match a filter",
        "added",
    )
    .about(
        "Adds an intercept rule: a request (or response, with --direction) that \
         matches the filter is paused before it goes on, and waits in the queue \
         until it is resumed (with or without edits) or dropped. Rules pause \
         only while intercepting is on (`teapot intercept status`, \
         `teapot intercept on`). The filter is \
         the filter language; `-` means none, and a rule with no filter pauses \
         in-scope traffic only (listed as `in:scope`). Adding a rule that is \
         there already (same filter and direction) changes nothing and says \
         `already-present`. The rule is written to `[intercept]` in config.toml \
         atomically and a running engine uses it from the next message. A \
         streamed body is never paused; the flow is tagged `intercept-skipped`. \
         Works with no engine running. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("filter").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("direction").value_name("DIRECTION"),
        ArgHint::flag("name").value_name("NAME"),
    ])
    .columns(CHANGE_COLUMNS)
    .examples(&[
        Example::new(
            "Pause one host's POST requests",
            "teapot intercept rules add 'host:app.example.com method:POST'",
        ),
        Example::new(
            "Pause server errors on their way back",
            "teapot intercept rules add status:5xx --direction response",
        ),
        Example::new(
            "Pause every in-scope request, named",
            "teapot intercept rules add - --name everything",
        ),
    ])
    .workflow(&[
        Example::new(
            "Pause the requests to look at",
            "teapot intercept rules add 'host:app.example.com path:/api/*' --json",
        )
        .output(
            r#"{"added":[{"change":"added","n":1,"name":"intercept-1","filter":"host:app.example.com path:/api/*","direction":"request","enabled":true}],"advice":[...]}"#,
        ),
        Example::new("Wait for one", "teapot intercept queue list --wait --json"),
        Example::new(
            "Change it and let it go",
            "teapot intercept queue resume 1 --set json:qty=-1 --json",
        ),
        Example::new("Stop pausing", "teapot intercept rules remove intercept-1"),
    ]);
}

/// `teapot intercept rules list`.
#[derive(Debug)]
pub struct InterceptRulesList;

impl Command for InterceptRulesList {
    type Args = NoArgs;
    type Output = Vec<InterceptRuleRow>;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.rules.list", "List the intercept rules", "rules")
            .about(
                "Shows the intercept rules in config.toml order: number, name, \
                 filter (`in:scope` when none was given), direction and whether \
                 the rule is switched on. While `intercept off` is in force no \
                 rule pauses anything, and the advice says so. Read-only; works \
                 with no engine running.",
            )
            .columns(RULE_COLUMNS)
            .examples(&[
                Example::new("Every intercept rule", "teapot intercept rules list"),
                Example::new("The same as JSON", "teapot intercept rules list --json"),
            ])
            .workflow(&[
                Example::new("Read the rules", "teapot intercept rules list --json").output(
                    r#"{"rules":[{"n":1,"name":"intercept-1","filter":"host:app.example.com","direction":"request","enabled":true}],"advice":[...]}"#,
                ),
                Example::new("Remove one", "teapot intercept rules remove 1"),
            ]);
}

/// Arguments of `teapot intercept rules remove`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InterceptRulesRemoveArgs {
    /// The rule: its number in `intercept rules list`, its name, or its
    /// filter exactly as listed.
    pub rule: String,
}

/// `teapot intercept rules remove`.
#[derive(Debug)]
pub struct InterceptRulesRemove;

impl Command for InterceptRulesRemove {
    type Args = InterceptRulesRemoveArgs;
    type Output = Vec<InterceptRuleChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "intercept.rules.remove",
        "Delete an intercept rule",
        "removed",
    )
    .about(
        "Deletes one intercept rule from config.toml, named by its number, its \
         name or its filter; a running engine stops pausing on it from the next \
         message. Flows it already paused stay paused. The numbers of the rules \
         after it move up. This is destructive level 1 (reversible): the advice \
         carries the `intercept rules add` command that puts the rule back. \
         Works with no engine running. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("rule").value_name("N|NAME|FILTER").redact(Redaction::Filter)])
    .columns(CHANGE_COLUMNS)
    .examples(&[
        Example::new("By number", "teapot intercept rules remove 1"),
        Example::new("By name", "teapot intercept rules remove intercept-1"),
        Example::new("By filter", "teapot intercept rules remove 'method:POST'"),
    ])
    .workflow(&[
        Example::new("See the numbers", "teapot intercept rules list --json"),
        Example::new("Remove one", "teapot intercept rules remove 1 --json").output(
            r#"{"removed":[{"change":"removed","n":1,"name":"intercept-1",...}],"advice":[{"type":"restore","command":"teapot intercept rules add host:app.example.com --name intercept-1",...}]}"#,
        ),
    ]);
}

/// What `intercept on|off|status` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterceptStatus {
    /// The global switch: false is `intercept off`, when nothing is paused
    /// whatever the rules say.
    pub enabled: bool,
    /// For `on` and `off`: `enabled`, `disabled`, or `unchanged` when the
    /// switch was already so. Null for `status`.
    pub change: Option<String>,
    /// How many intercept rules there are.
    pub rules: u32,
    /// How many of them can pause something now (switched on, and the
    /// global switch on).
    pub active_rules: u32,
    /// How many flows are paused now; null when no engine runs.
    pub paused: Option<u64>,
    /// How long a paused flow waits before `on_timeout` lets it go; null
    /// waits as long as its client stays.
    pub timeout_secs: Option<u64>,
    /// `forward` or `drop`: what a wait that ran out does.
    pub on_timeout: String,
}

/// `teapot intercept on`.
#[derive(Debug)]
pub struct InterceptOn;

impl Command for InterceptOn {
    type Args = NoArgs;
    type Output = InterceptStatus;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.on", "Turn intercepting on", "intercept")
            .about(
                "Turns the global intercept switch on in config.toml: the intercept \
                 rules pause what they match again, from the next message in a \
                 running engine. The rules are kept while the switch is off. Works \
                 with no engine running. Recorded in the audit log.",
            )
            .mutating()
            .offline()
            .examples(&[Example::new("Turn it on", "teapot intercept on")])
            .workflow(&[
                Example::new("Turn it on", "teapot intercept on --json").output(
                    r#"{"intercept":{"enabled":true,"change":"enabled","rules":2,"active_rules":2,"paused":0,...},"advice":[...]}"#,
                ),
                Example::new("Wait for a paused flow", "teapot intercept queue list --wait"),
            ]);
}

/// `teapot intercept off`.
#[derive(Debug)]
pub struct InterceptOff;

impl Command for InterceptOff {
    type Args = NoArgs;
    type Output = InterceptStatus;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.off", "Turn intercepting off", "intercept")
            .about(
                "Turns the global intercept switch off in config.toml: no rule pauses \
                 anything from the next message in a running engine, and the rules \
                 are kept. Flows already paused stay paused until resumed or dropped. \
                 Works with no engine running. Recorded in the audit log.",
            )
            .mutating()
            .offline()
            .examples(&[Example::new("Turn it off", "teapot intercept off")])
            .workflow(&[
                Example::new("Turn it off", "teapot intercept off --json"),
                Example::new(
                    "Let anything still paused go",
                    "teapot intercept queue list",
                ),
            ]);
}

/// `teapot intercept status`.
#[derive(Debug)]
pub struct InterceptStatusCommand;

impl Command for InterceptStatusCommand {
    type Args = NoArgs;
    type Output = InterceptStatus;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.status", "Is intercepting on", "intercept")
            .about(
                "Shows the global intercept switch, how many rules there are and \
                 how many can pause something, the paused-flow timeout, and how \
                 many flows are paused now (null with no engine running). \
                 Read-only.",
            )
            .examples(&[Example::new("The switch and the queue", "teapot intercept status")])
            .workflow(&[
                Example::new("Read it", "teapot intercept status --json").output(
                    r#"{"intercept":{"enabled":false,"change":null,"rules":1,"active_rules":0,"paused":0,"timeout_secs":null,"on_timeout":"forward"},"advice":[...]}"#,
                ),
                Example::new("Turn it on", "teapot intercept on"),
            ]);
}

/// One paused flow, as `intercept queue list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PausedRow {
    /// Its number in the queue; `queue show`, `resume` and `drop` take it.
    pub id: u64,
    /// The stored flow's ID; null when capture is off.
    pub flow: Option<u64>,
    /// Which message is paused: `request` (nothing was sent yet) or
    /// `response` (the client has none of it yet).
    pub direction: String,
    /// The rule that paused it.
    pub rule: String,
    /// When it was paused (RFC 3339).
    pub held_at: String,
    /// How long it has waited, in whole seconds.
    pub waited_secs: u64,
    /// The request method (captured bytes, escaped in text output).
    pub method: Option<String>,
    /// Where the request goes: `scheme://host:port`.
    pub destination: String,
    /// The request target as sent on the wire (captured bytes).
    pub target: Option<String>,
    /// The response status, when a response is paused.
    pub status: Option<u16>,
}

/// Arguments of `teapot intercept queue list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct QueueListArgs {
    /// When nothing is paused, wait until a flow pauses (or `--timeout` runs
    /// out), then list. Needs a running engine.
    #[serde(default)]
    pub wait: bool,
    /// With `--wait`: give up after this many seconds (default 60, at most
    /// 3600) and list nothing.
    #[serde(default)]
    pub timeout: Option<u64>,
}

/// `teapot intercept queue list`.
#[derive(Debug)]
pub struct QueueList;

impl Command for QueueList {
    type Args = QueueListArgs;
    type Output = Vec<PausedRow>;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.queue.list", "List the paused flows", "queue")
            .about(
                "Lists the flows the intercept rules paused, oldest first, with how \
                 long each has waited. `--wait` blocks until at least one flow is \
                 paused, then lists them: an agent's way to wait for traffic. A \
                 wait that runs out (`--timeout`) lists nothing, exits 0 and says \
                 so in the advice. With no engine running nothing can be paused: \
                 the list is empty, and `--wait` exits 2. Method, target and \
                 status are bytes a peer sent; text output escapes them. Read-only.",
            )
            .args(&[ArgHint::flag("timeout").value_name("SECS")])
            .columns(QUEUE_COLUMNS)
            .examples(&[
                Example::new("What is paused", "teapot intercept queue list"),
                Example::new(
                    "Wait up to two minutes for a flow to pause",
                    "teapot intercept queue list --wait --timeout 120 --json",
                ),
            ])
            .workflow(&[
                Example::new(
                    "Wait for a paused flow",
                    "teapot intercept queue list --wait --json",
                )
                .output(
                    r#"{"queue":[{"id":1,"flow":412,"direction":"request","rule":"intercept-1","held_at":"2026-11-20T10:00:00Z","waited_secs":0,"method":"POST","destination":"https://app.example.com:443","target":"/api/cart","status":null}],"advice":[...]}"#,
                ),
                Example::new("Read it whole", "teapot intercept queue show 1 --json"),
                Example::new(
                    "Let it go with an edit",
                    "teapot intercept queue resume 1 --set json:qty=-1",
                ),
            ]);
}

/// Arguments of `queue show` and `queue drop`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QueueTargetArgs {
    /// The paused flow's number in `intercept queue list` (`id`).
    pub id: u64,
}

/// One paused flow, whole: what `intercept queue show` prints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PausedDetail {
    /// The row `queue list` shows.
    #[serde(flatten)]
    pub row: PausedRow,
    /// The request line and headers as they will be sent (or, for a paused
    /// response, as they were sent), one per line. Captured bytes.
    pub request_head: String,
    /// The request body as text, when it has one and it is UTF-8.
    pub request_body: Option<String>,
    /// The request body as base64, when it is not UTF-8.
    pub request_body_base64: Option<String>,
    /// The response status line and headers, when a response is paused.
    pub response_head: Option<String>,
    /// The response body as text, when it is UTF-8.
    pub response_body: Option<String>,
    /// The response body as base64, when it is not UTF-8.
    pub response_body_base64: Option<String>,
}

/// `teapot intercept queue show`.
#[derive(Debug)]
pub struct QueueShow;

impl Command for QueueShow {
    type Args = QueueTargetArgs;
    type Output = PausedDetail;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.queue.show", "Read one paused flow", "held")
            .needs_engine("reads a paused flow, and only a running engine pauses flows")
            .about(
                "Shows a paused flow whole: the request as it will be sent (head and \
                 body) and, for a paused response, the response. `request_head` and \
                 `request_body` joined by a blank line are a text `queue resume \
                 --request` takes back. Needs a running engine. A number that is \
                 not paused (never was, or already left) exits 1. Every field is \
                 bytes a peer sent and may include credentials or other secrets. Text output \
                 escapes terminal control sequences. Read-only.",
            )
            .args(&[ArgHint::positional("id").value_name("ID")])
            .examples(&[Example::new("The first paused flow", "teapot intercept queue show 1")])
            .workflow(&[
                Example::new("Read it", "teapot intercept queue show 1 --json").output(
                    r#"{"held":{"id":1,"flow":412,"direction":"request",...,"request_head":"POST /api/cart HTTP/1.1\r\nhost: app.example.com\r\n...","request_body":"{\"qty\":1}",...},"advice":[...]}"#,
                ),
                Example::new(
                    "Send it edited",
                    "teapot intercept queue resume 1 --set json:qty=-1",
                ),
            ]);
}

/// Arguments of `teapot intercept queue resume`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct QueueResumeArgs {
    /// The paused flow's number in `intercept queue list` (`id`).
    pub id: u64,
    /// An edit of the paused request, `LOCATION:PATH=VALUE`
    /// (`json:items[0].qty=-1`). Repeatable; the locations are listed in the
    /// description below.
    #[serde(default)]
    pub set: Vec<String>,
    /// A header, `'Name: value'`; replaces every header of that name,
    /// `'Name:'` removes it. Repeatable.
    #[serde(default)]
    pub header: Vec<String>,
    /// A new body: text, `@FILE` (a file) or `-` (standard input).
    #[serde(default)]
    pub body: Option<String>,
    /// The whole edited request, start line, headers and body: a file or
    /// `-` for standard input (the CLI reads it; over the control socket
    /// this is the request text). `Content-Length` is corrected; `--set`,
    /// `--header` and `--body` apply after it.
    #[serde(default)]
    pub request: Option<String>,
    /// The whole edited response of a paused response, status line, headers
    /// and body: a file or `-` for standard input (the CLI reads it; over
    /// the control socket this is the response text). `Content-Length` is
    /// corrected; `--header` and `--body` apply after it. A response edit
    /// needs no scope check and no pass unit: nothing is sent to the target.
    #[serde(default)]
    pub response: Option<String>,
    /// Check the edit and report its summary. The flow stays paused.
    #[serde(default)]
    pub dry_run: bool,
}

impl QueueResumeArgs {
    /// Resume paused flow `id` unchanged.
    #[must_use]
    pub fn forward(id: u64) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }
}

/// What `queue drop` did with a paused flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QueueDecision {
    /// Its number in the queue.
    pub id: u64,
    /// The stored flow's ID; null when capture is off.
    pub flow: Option<u64>,
    /// Which message was paused.
    pub direction: String,
    /// Always `dropped`.
    pub decision: String,
    /// Where the request goes: `scheme://host:port`.
    pub destination: String,
    /// Legacy field. Always null on a drop.
    pub request: Option<String>,
    /// Legacy field. Always null on a drop.
    #[serde(default)]
    pub response: Option<String>,
}

/// The queue decision and edited-message metadata returned by `queue resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QueueResumeReceipt {
    /// Its number in the queue.
    pub id: u64,
    /// The stored flow's ID; null when capture is off.
    pub flow: Option<u64>,
    /// Which message was paused.
    pub direction: String,
    /// `forwarded` (unchanged) or `edited`; with `--dry-run`
    /// `would-forward` or `would-send-edited` (the flow stays paused).
    pub decision: String,
    /// Where the request goes: `scheme://host:port` (an edit of `Host` can
    /// change it).
    pub destination: String,
    /// HTTP status code of the edited response, when available.
    #[serde(default)]
    pub status: Option<u16>,
    /// Buffered body length of the edited request or response, in bytes.
    /// Null when the decision has no edit.
    #[serde(default)]
    pub body_bytes: Option<u64>,
}

/// `teapot intercept queue resume`.
#[derive(Debug)]
pub struct QueueResume;

impl Command for QueueResume {
    type Args = QueueResumeArgs;
    type Output = QueueResumeReceipt;
    const SPEC: CommandSpec = CommandSpec::new(
        "intercept.queue.resume",
        "Let a paused flow go on, edited or not",
        "resumed",
    )
    .about(
        "Lets paused flow ID go on. With no edit it goes on unchanged and stays a \
         relayed request. With --set, --header, --body or --request the request \
         is edited first: an edited request is teapot's own, so the scope and the \
         pass judge it, and an edit that changes the destination (a new `Host`) \
         spends one unit of the pass's `requests` ceiling while a content edit \
         spends none. An edit aimed out of scope is refused with exit 4 before \
         anything is sent and the flow stays paused. A refusal about the effective \
         destination can suggest a scope entry. --dry-run checks the edit and returns a \
         summary while the flow stays paused. A paused \
         response is edited with --response, --header or --body (--set and \
         --request edit requests and exit 1 on a response, and --response exits 1 on \
         a request, each with the fix): the client gets exactly the edited response, \
         `Content-Length` corrected, and the flow keeps both forms and is tagged \
         `intercept-edited`. A response edit needs no scope check and no pass unit, \
         because nothing is sent to the target. The receipt confirms the queue decision \
         and reports `body_bytes` for an edit and `status` for an edited response, \
         with no message headers or body contents. Use `teapot intercept queue show` \
         to read a paused message or `teapot flows show` with the captured flow ID to \
         see what was written. Both displays can include secrets. A number that \
         is not paused exits 1. Needs a running engine. Recorded in the audit log.\n\n\
         --set LOCATION:PATH=VALUE edits the request (repeatable). Locations: \
         json:items[0].qty=-1 (a value in a JSON body; the path must exist), \
         json+:path=value (adds the last key), json-:path (removes it), \
         form:name=value, query:name=value, cookie:name=value (added when \
         absent), form-:name, query-:name, cookie-:name (remove one), \
         path:=/v2/items, method:=PUT, header:Name=value. --header 'Name: value' \
         replaces every header of that name; 'Name:' removes it. --body TEXT, \
         @FILE or - replaces the body. Edits apply in this order: --request, \
         --body, each --set, each --header. --response FILE|- is the whole \
         response (status line, headers, blank line, body) and replaces the paused \
         response; --body and --header apply after it. Replacing the body drops a \
         `Content-Encoding` header the response had, as the new body is plain.",
    )
    .mutating()
    .needs_engine("resumes a paused flow, and only a running engine pauses flows")
    .args(&[
        ArgHint::positional("id").value_name("ID"),
        ArgHint::flag("set")
                .redact(Redaction::Set).value_name("LOCATION:PATH=VALUE")
                .path(PathForm::SetAtFile),
        ArgHint::flag("header")
                .redact(Redaction::Header).value_name("'NAME: VALUE'"),
        ArgHint::flag("body")
                .redact(Redaction::Body).value_name("TEXT|@FILE|-")
                .path(PathForm::AtFile),
        ArgHint::flag("request")
                .redact(Redaction::Body).value_name("FILE|-"),
        ArgHint::flag("response")
                .redact(Redaction::Body).value_name("FILE|-"),
    ])
    .columns(RESUME_COLUMNS)
    .examples(&[
        Example::new("Let it go unchanged", "teapot intercept queue resume 1"),
        Example::new(
            "Send an edited copy of a paused response",
            "teapot intercept queue resume 1 --response edited-response.http",
        ),
        Example::new(
            "Replace a paused response's body",
            "teapot intercept queue resume 1 --header 'X-Debug: 1' --body '{\"ok\":true}'",
        ),
        Example::new(
            "Change one JSON value",
            "teapot intercept queue resume 1 --set json:items[0].qty=-1",
        ),
        Example::new(
            "Replace a header and the body",
            "teapot intercept queue resume 1 --header 'X-Role: admin' --body '{}'",
        ),
        Example::new(
            "Send an edited copy of the whole request",
            "teapot intercept queue resume 1 --request edited.http",
        ),
        Example::new(
            "Check an edit without sending",
            "teapot intercept queue resume 1 --header 'Host: other.example.com' --dry-run",
        ),
    ])
    .workflow(&[
        Example::new("Wait for a paused flow", "teapot intercept queue list --wait --json"),
        Example::new(
            "Check the edit first",
            "teapot intercept queue resume 1 --set json:qty=-1 --dry-run --json",
        )
        .output(
            r#"{"resumed":{"id":1,"flow":412,"direction":"request","decision":"would-send-edited","destination":"https://app.example.com:443","status":null,"body_bytes":10},"advice":[...]}"#,
        ),
        Example::new(
            "Send it",
            "teapot intercept queue resume 1 --set json:qty=-1 --json",
        ),
        Example::new("Read what came back", "teapot flows show 412"),
    ]);
}

/// `teapot intercept queue drop`.
#[derive(Debug)]
pub struct QueueDrop;

impl Command for QueueDrop {
    type Args = QueueTargetArgs;
    type Output = QueueDecision;
    const SPEC: CommandSpec =
        CommandSpec::new("intercept.queue.drop", "Drop a paused flow", "dropped")
            .about(
                "Drops paused flow ID. A dropped request is never sent: its client \
                 gets a local 502 (`intercept-dropped`). A dropped response is never \
                 written: the client's connection closes. The flow is tagged \
                 `intercept-dropped`. Destructive level 1: it changes no stored data \
                 and the client may send again. A number that is not paused exits 1. \
                 Needs a running engine. Recorded in the audit log.",
            )
            .mutating()
            .needs_engine("drops a paused flow, and only a running engine pauses flows")
            .args(&[ArgHint::positional("id").value_name("ID")])
            .columns(DECISION_COLUMNS)
            .examples(&[Example::new("Drop it", "teapot intercept queue drop 1")])
            .workflow(&[
                Example::new("See what is paused", "teapot intercept queue list --json"),
                Example::new("Drop one", "teapot intercept queue drop 1 --json").output(
                    r#"{"dropped":{"id":1,"flow":412,"direction":"request","decision":"dropped",...},"advice":[...]}"#,
                ),
            ]);
}

/// Reads the caller's files and standard input for an engine (module docs).
///
/// The CLI calls it before it sends `intercept queue resume`: `request` and `response` (`-`
/// or a file, relative to `cwd`) become the message text and `body` `-` the
/// text read from `stdin`.
///
/// # Errors
///
/// Exit 1 when the input cannot be read, is not UTF-8 text or is over
/// [`MAX_INPUT_BYTES`].
pub fn resolve_input(
    args: &mut Value,
    stdin: &mut dyn Read,
    cwd: &Path,
) -> Result<(), CommandError> {
    let Some(map) = args.as_object_mut() else {
        return Ok(());
    };
    for (key, label) in [
        ("request", "request input file"),
        ("response", "response input file"),
    ] {
        let Some(Value::String(given)) = map.get(key) else {
            continue;
        };
        let text = if given == "-" {
            read_text(stdin, "standard input")?
        } else {
            let mut file = std::fs::File::open(cwd.join(given))
                .map_err(|e| input_io_error("open", label, &e))?;
            read_text(&mut file, label)?
        };
        map.insert(key.to_owned(), Value::String(text));
    }
    if let Some(Value::String(given)) = map.get("body")
        && given == "-"
    {
        let text = read_text(stdin, "standard input")?;
        // The edit language reads `@...` as a file name, so a body that
        // starts with `@` is written `@@...` to stay literal.
        let text = if text.starts_with('@') {
            format!("@{text}")
        } else {
            text
        };
        map.insert("body".to_owned(), Value::String(text));
    }
    Ok(())
}

fn input_io_error(action: &str, label: &str, error: &std::io::Error) -> CommandError {
    let detail = error.raw_os_error().map_or_else(
        || error.kind().to_string(),
        |errno| std::io::Error::from_raw_os_error(errno).to_string(),
    );
    CommandError::usage(
        "input-unreadable",
        format!("cannot {action} {label}: {detail}"),
    )
}

fn read_text(input: &mut dyn Read, what: &str) -> Result<String, CommandError> {
    let mut bytes = Vec::new();
    input
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| input_io_error("read", what, &e))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(CommandError::usage(
            "input-too-large",
            format!("{what} is longer than {MAX_INPUT_BYTES} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        CommandError::usage(
            "input-not-utf8",
            format!("{what} is not UTF-8 text; give a binary body as --body @FILE"),
        )
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn request_files_and_standard_input_become_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("r.http"), "GET / HTTP/1.1\r\n\r\n").expect("write");
        let mut args = json!({"id": 1, "request": "r.http"});
        resolve_input(&mut args, &mut &b""[..], dir.path()).expect("ok");
        assert_eq!(args["request"], "GET / HTTP/1.1\r\n\r\n");
        let mut args = json!({"id": 1, "body": "-"});
        resolve_input(&mut args, &mut &b"@home"[..], dir.path()).expect("ok");
        assert_eq!(args["body"], "@@home", "a leading @ stays literal");
        let mut args = json!({"id": 1, "body": "plain"});
        resolve_input(&mut args, &mut &b"unused"[..], dir.path()).expect("ok");
        assert_eq!(args["body"], "plain");
        let mut args = json!({"id": 1, "request": "-"});
        let err = resolve_input(&mut args, &mut &b"\xff\xfe"[..], dir.path()).expect_err("utf8");
        assert_eq!(err.reason(), "input-not-utf8");
        let mut args = json!({"id": 1, "request": "missing.http"});
        let err = resolve_input(&mut args, &mut &b""[..], dir.path()).expect_err("missing");
        assert_eq!(err.reason(), "input-unreadable");
    }

    #[test]
    fn input_errors_discard_the_operand_and_custom_io_detail() {
        const SECRET: &str = "sentinel-file-input-8y4rmkz2v-3sbn7x5hj-6p9fqa4w";
        let dir = tempfile::tempdir().expect("tempdir");
        let operand = format!("{SECRET}/missing.http");
        for (key, label) in [
            ("request", "request input file"),
            ("response", "response input file"),
        ] {
            let mut args = json!({(key): operand});
            let err = resolve_input(&mut args, &mut &b""[..], dir.path()).expect_err("missing");
            assert!(err.message().starts_with(&format!("cannot open {label}")));
            assert!(err.message().contains("os error 2"));
            let custom = input_io_error("read", label, &std::io::Error::other(SECRET));
            assert!(
                custom
                    .message()
                    .starts_with(&format!("cannot read {label}"))
            );
            for err in [err, custom] {
                assert_eq!(err.reason(), "input-unreadable");
                assert!(err.fix().is_none() && err.advice().is_empty());
                let mut cause = Some(&err as &dyn std::error::Error);
                while let Some(error) = cause {
                    assert!(!error.to_string().contains(SECRET));
                    assert!(!format!("{error:?}").contains(SECRET));
                    cause = error.source();
                }
                let envelope = serde_json::to_string(&err.to_envelope()).expect("envelope");
                assert!(!envelope.contains(SECRET));
            }
        }
    }
}
