//! WebSocket intercept rule and paused-message commands (bn-2je8).

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, PathForm, Redaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const RULE_COLUMNS: &[&str] = &["n", "name", "filter", "direction", "opcode", "enabled"];
const QUEUE_COLUMNS: &[&str] = &[
    "id",
    "flow",
    "seq",
    "direction",
    "opcode",
    "rule",
    "bytes",
    "waited_secs",
];
const SHOW_COLUMNS: &[&str] = &[
    "id",
    "flow",
    "seq",
    "direction",
    "opcode",
    "rule",
    "bytes",
    "payload",
    "payload_base64",
];
const DECISION_COLUMNS: &[&str] = &["id", "flow", "seq", "direction", "decision"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WsRuleDirection {
    ClientToServer,
    ServerToClient,
    #[default]
    Both,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WsRuleOpcode {
    Text,
    Binary,
    #[default]
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WsRulesAddArgs {
    /// Flow filter matched against the WebSocket upgrade.
    pub filter: String,
    /// Wire direction to pause.
    #[serde(default)]
    pub direction: WsRuleDirection,
    /// Data-message opcode to pause.
    #[serde(default)]
    pub opcode: WsRuleOpcode,
    /// Optional literal required in a UTF-8 text payload.
    #[serde(default)]
    pub payload_contains: Option<String>,
    /// Stable rule name; generated when omitted.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsRuleRow {
    pub n: u32,
    pub name: String,
    pub filter: String,
    pub direction: WsRuleDirection,
    pub opcode: WsRuleOpcode,
    pub payload_contains: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsRuleChange {
    pub change: String,
    #[serde(flatten)]
    pub rule: WsRuleRow,
}

#[derive(Debug)]
pub struct WsRulesAdd;
impl Command for WsRulesAdd {
    type Args = WsRulesAddArgs;
    type Output = Vec<WsRuleChange>;
    const SPEC: CommandSpec = CommandSpec::new("intercept.ws.rules.add", "Pause matching WebSocket messages", "added")
        .about("Adds a WebSocket intercept rule. Matching is performed on the upgrade flow, explicit wire direction and data opcode; an optional literal matches only valid UTF-8 text. Control frames never pause. Rules are saved atomically and a running engine uses the next message. Works offline.")
        .mutating().offline()
        .args(&[ArgHint::positional("filter").value_name("FILTER").redact(Redaction::Filter), ArgHint::flag("direction").value_name("DIRECTION"), ArgHint::flag("opcode").value_name("OPCODE"), ArgHint::flag("payload_contains").value_name("TEXT").redact(Redaction::Body), ArgHint::flag("name").value_name("NAME")])
        .columns(RULE_COLUMNS)
        .examples(&[Example::new("Pause client chat commands", "teapot intercept ws rules add 'host:chat.example.test' --direction client-to-server --opcode text --payload-contains command="), Example::new("Pause in-scope binary messages", "teapot intercept ws rules add - --opcode binary")])
        .workflow(&[Example::new("Add a rule", "teapot intercept ws rules add 'host:chat.example.test' --opcode text --json"), Example::new("Watch the queue", "teapot intercept ws queue list --json"), Example::new("Forward one", "teapot intercept ws forward 1 --json")]);
}

#[derive(Debug)]
pub struct WsRulesList;
impl Command for WsRulesList {
    type Args = NoArgs;
    type Output = Vec<WsRuleRow>;
    const SPEC: CommandSpec = CommandSpec::new("intercept.ws.rules.list", "List WebSocket intercept rules", "rules")
        .about("Lists WebSocket intercept rules in config order. Payload literals are operator configuration, not captured peer data. Read-only and works offline.")
        .columns(RULE_COLUMNS)
        .examples(&[Example::new("List rules", "teapot intercept ws rules list"), Example::new("List as JSON", "teapot intercept ws rules list --json")])
        .workflow(&[Example::new("Read rules", "teapot intercept ws rules list --json"), Example::new("Remove the first", "teapot intercept ws rules remove 1")]);
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WsRulesRemoveArgs {
    /// Rule number or name.
    pub rule: String,
}
#[derive(Debug)]
pub struct WsRulesRemove;
impl Command for WsRulesRemove {
    type Args = WsRulesRemoveArgs;
    type Output = Vec<WsRuleChange>;
    const SPEC: CommandSpec = CommandSpec::new("intercept.ws.rules.remove", "Delete a WebSocket intercept rule", "removed")
        .about("Removes a WebSocket intercept rule by number or name, saves atomically and updates a running engine. Already paused messages remain paused. Works offline.")
        .mutating().offline().args(&[ArgHint::positional("rule").value_name("RULE")]).columns(RULE_COLUMNS)
        .examples(&[Example::new("Remove the first rule", "teapot intercept ws rules remove 1")])
        .workflow(&[Example::new("List rules", "teapot intercept ws rules list"), Example::new("Remove one", "teapot intercept ws rules remove 1 --json")]);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PausedWsRow {
    pub id: u64,
    pub flow: Option<u64>,
    pub seq: u64,
    pub direction: String,
    pub opcode: String,
    pub rule: String,
    pub held_at: String,
    pub waited_secs: u64,
    pub bytes: u64,
    pub retained_bytes: u64,
}

#[derive(Debug)]
pub struct WsQueueList;
impl Command for WsQueueList {
    type Args = NoArgs;
    type Output = Vec<PausedWsRow>;
    const SPEC: CommandSpec = CommandSpec::new("intercept.ws.queue.list", "List paused WebSocket messages", "messages")
        .about("Lists paused WebSocket data messages without payloads or upgrade credentials. With no engine running the queue is empty. Read one explicit message with `queue show`.")
        .columns(QUEUE_COLUMNS)
        .examples(&[Example::new("List paused messages", "teapot intercept ws queue list"), Example::new("List as JSON", "teapot intercept ws queue list --json")])
        .workflow(&[Example::new("See what is paused", "teapot intercept ws queue list --json"), Example::new("Inspect one", "teapot intercept ws queue show 1 --json"), Example::new("Forward it", "teapot intercept ws forward 1")]);
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WsQueueTargetArgs {
    /// Paused-message id from `intercept ws queue list`.
    pub id: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PausedWsDetail {
    #[serde(flatten)]
    pub row: PausedWsRow,
    pub payload: Option<String>,
    pub payload_base64: Option<String>,
}

#[derive(Debug)]
pub struct WsQueueShow;
impl Command for WsQueueShow {
    type Args = WsQueueTargetArgs;
    type Output = PausedWsDetail;
    const SPEC: CommandSpec = CommandSpec::new("intercept.ws.queue.show", "Show one paused WebSocket message", "message")
        .needs_engine("reads a paused WebSocket message, and only a running engine pauses them")
        .about("Shows one explicitly selected paused payload. Text is terminal-escaped by default; global `--raw` disables display escaping. Binary is base64. Needs a running engine.")
        .args(&[ArgHint::positional("id").value_name("ID")]).columns(SHOW_COLUMNS)
        .examples(&[Example::new("Show the first paused message", "teapot intercept ws queue show 1")])
        .workflow(&[Example::new("List paused messages", "teapot intercept ws queue list"), Example::new("Read one safely", "teapot intercept ws queue show 1 --json"), Example::new("Edit it", "teapot intercept ws edit 1 --text replacement")]);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsDecision {
    pub id: u64,
    pub flow: Option<u64>,
    pub seq: u64,
    pub direction: String,
    pub decision: String,
}

macro_rules! decision_command {
    ($type:ident, $name:literal, $summary:literal, $collection:literal, $about:literal, $example:literal, $why:literal) => {
        #[derive(Debug)]
        pub struct $type;
        impl Command for $type {
            type Args = WsQueueTargetArgs;
            type Output = WsDecision;
            const SPEC: CommandSpec = CommandSpec::new($name, $summary, $collection)
                .about($about)
                .mutating()
                .needs_engine($why)
                .args(&[ArgHint::positional("id").value_name("ID")])
                .columns(DECISION_COLUMNS)
                .examples(&[Example::new($summary, $example)])
                .workflow(&[
                    Example::new(
                        "List paused messages",
                        "teapot intercept ws queue list --json",
                    ),
                    Example::new($summary, $example),
                ]);
        }
    };
}
decision_command!(
    WsForward,
    "intercept.ws.forward",
    "Forward a paused WebSocket message",
    "forwarded",
    "Forwards the paused post-Lua message unchanged. This explicit bypass does not reinterpret an out-of-scope connection as originated traffic. Needs a running engine.",
    "teapot intercept ws forward 1",
    "forwards a paused WebSocket message, and only a running engine pauses them"
);
decision_command!(
    WsDrop,
    "intercept.ws.drop",
    "Drop a paused WebSocket message",
    "dropped",
    "Drops the paused data message without writing it to its peer. Needs a running engine and is recorded in the audit log.",
    "teapot intercept ws drop 1",
    "drops a paused WebSocket message, and only a running engine pauses them"
);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WsEditArgs {
    /// Paused-message id from `intercept ws queue list`.
    pub id: u64,
    /// Replace the payload with UTF-8 text.
    #[serde(default)]
    pub text: Option<String>,
    /// Replace the payload with bytes read from this file.
    #[serde(default)]
    pub file: Option<String>,
}
#[derive(Debug)]
pub struct WsEdit;
impl Command for WsEdit {
    type Args = WsEditArgs;
    type Output = WsDecision;
    const SPEC: CommandSpec = CommandSpec::new("intercept.ws.edit", "Edit and forward a paused WebSocket message", "edited")
        .about("Replaces one paused data-message payload and forwards it. Text messages require UTF-8. A client-to-server edit rechecks current scope and pass before release. A policy refusal exits 4 and leaves the message paused. Content edits spend no request unit.")
        .mutating()
        .needs_engine("edits a paused WebSocket message, and only a running engine pauses them")
        .args(&[ArgHint::positional("id").value_name("ID"), ArgHint::flag("text").value_name("TEXT").redact(Redaction::Body), ArgHint::flag("file").value_name("FILE").path(PathForm::File)])
        .columns(DECISION_COLUMNS)
        .examples(&[Example::new("Replace text", "teapot intercept ws edit 1 --text replacement"), Example::new("Replace binary", "teapot intercept ws edit 1 --file payload.bin")])
        .workflow(&[Example::new("Read the paused payload", "teapot intercept ws queue show 1 --json"), Example::new("Replace and forward it", "teapot intercept ws edit 1 --text replacement --json")]);
}
