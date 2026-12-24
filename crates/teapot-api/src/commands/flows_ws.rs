//! WebSocket message history and live injection commands (bn-2je8).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, PathForm, Redaction};

/// Largest payload returned by `flows ws show` or accepted from a command.
pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Default number of WebSocket message rows in one history page.
pub const DEFAULT_LIST_LIMIT: u32 = 100;
/// Largest WebSocket message history page accepted by the command.
pub const MAX_LIST_LIMIT: u32 = 1_000;

const fn default_list_limit() -> u32 {
    DEFAULT_LIST_LIMIT
}

const LIST_COLUMNS: &[&str] = &["seq", "direction", "opcode", "bytes", "provenance", "at"];
const SHOW_COLUMNS: &[&str] = &[
    "flow",
    "seq",
    "direction",
    "opcode",
    "bytes",
    "provenance",
    "compression",
    "payload",
    "payload_base64",
    "received_payload",
    "received_payload_base64",
];
const SEND_COLUMNS: &[&str] = &["flow", "seq", "to", "opcode", "bytes", "status"];

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsWsListArgs {
    /// Flow id, or a selector such as `@last`.
    pub flow: String,
    /// Most message rows, 1 to 1000.
    #[serde(default = "default_list_limit")]
    pub limit: u32,
    /// Continue after this message sequence, from the `next-page` advice of
    /// the preceding call for the same flow.
    #[serde(default)]
    pub after: Option<u64>,
    /// Include a short captured payload prefix for each row in JSON.
    #[serde(default)]
    pub preview: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsMessageRow {
    pub seq: u64,
    pub direction: String,
    pub opcode: String,
    pub bytes: u64,
    pub captured: u64,
    pub completeness: String,
    pub provenance: String,
    /// `none`; `inflated` (it travelled compressed, the payload is the
    /// readable one); `compressed` (it could not be read: the payload is the
    /// compressed bytes). Absent when not known: an older capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    /// Payload bytes on the wire as received, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_bytes: Option<u64>,
    pub at: String,
    /// At most 64 captured bytes, decoded as text or base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

#[derive(Debug)]
pub struct FlowsWsList;
impl Command for FlowsWsList {
    type Args = FlowsWsListArgs;
    type Output = Vec<WsMessageRow>;
    const SPEC: CommandSpec = CommandSpec::new("flows.ws.list", "List the messages captured on a WebSocket flow", "messages")
        .about("Lists one bounded page of complete WebSocket messages in relay order, including direction, opcode, capture length and provenance. The `next-page` advice gives the stable sequence cursor and command for the next page. Concurrent appends have higher sequences and never shift or repeat earlier pages. Payload bytes are omitted by default; opt into short previews or use `flows ws show`. Works with no engine running and never exposes connection credentials.")
        .args(&[ArgHint::positional("flow").flow().value_name("FLOW"), ArgHint::flag("limit").value_name("N"), ArgHint::flag("after").value_name("SEQ"), ArgHint::flag("preview")]).columns(LIST_COLUMNS)
        .examples(&[Example::new("Messages on the latest flow", "teapot flows ws list @last"), Example::new("Machine-readable history", "teapot flows ws list 42 --limit 100 --json")])
        .workflow(&[Example::new("Find WebSocket flows", "teapot flows list is:websocket"), Example::new("List one flow's messages", "teapot flows ws list @last --json"), Example::new("Read one payload", "teapot flows ws show @last 0 --json")]);
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsWsShowArgs {
    /// Flow id, or a selector such as `@last`.
    pub flow: String,
    /// Message sequence number from `flows ws list`.
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsMessageDetail {
    pub flow: u64,
    pub seq: u64,
    pub direction: String,
    pub opcode: String,
    pub bytes: u64,
    pub captured: u64,
    pub completeness: String,
    pub provenance: String,
    /// `none`; `inflated` (it travelled compressed, the payload is the
    /// readable one); `compressed` (it could not be read: the payload is the
    /// compressed bytes). Absent when not known: an older capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    /// Payload bytes on the wire as received, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_bytes: Option<u64>,
    pub at: String,
    pub payload: Option<String>,
    pub payload_base64: Option<String>,
    pub received_payload: Option<String>,
    pub received_payload_base64: Option<String>,
    pub cut: bool,
}

#[derive(Debug)]
pub struct FlowsWsShow;
impl Command for FlowsWsShow {
    type Args = FlowsWsShowArgs;
    type Output = WsMessageDetail;
    const SPEC: CommandSpec = CommandSpec::new("flows.ws.show", "Show one captured WebSocket message", "message")
        .about("Shows one message and its bounded payload. Text payloads are terminal-escaped by default; global `--raw` disables only that display escaping. Binary payloads are base64. An edited message also shows the separately captured original. Works with no engine running.")
        .args(&[ArgHint::positional("flow").flow().value_name("FLOW"), ArgHint::positional("seq").value_name("SEQ")]).columns(SHOW_COLUMNS)
        .examples(&[Example::new("Show message zero", "teapot flows ws show @last 0"), Example::new("JSON preserves exact text", "teapot flows ws show 42 3 --json"), Example::new("Unescaped terminal text", "teapot flows ws show 42 3 --raw")])
        .workflow(&[Example::new("List messages", "teapot flows ws list @last"), Example::new("Inspect one safely", "teapot flows ws show @last 0 --json")]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WsSendTarget {
    Server,
    Client,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsWsSendArgs {
    /// Live WebSocket flow id, or a selector such as `@last`.
    pub flow: String,
    /// Send one UTF-8 text message.
    #[serde(default)]
    pub text: Option<String>,
    /// Read one binary message from this file.
    #[serde(default)]
    pub file: Option<String>,
    /// Peer that receives the injected message.
    pub to: WsSendTarget,
    /// Validate the send without enqueueing a message.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsSendResult {
    pub flow: u64,
    pub seq: Option<u64>,
    pub to: WsSendTarget,
    pub opcode: String,
    pub bytes: u64,
    pub status: String,
}

#[derive(Debug)]
pub struct FlowsWsSend;
impl Command for FlowsWsSend {
    type Args = FlowsWsSendArgs;
    type Output = WsSendResult;
    const SPEC: CommandSpec = CommandSpec::new("flows.ws.send", "Inject a message into a live WebSocket flow", "sent")
        .about("Injects one complete text or binary message into an existing live WebSocket connection; it never opens a connection. Server-bound injection is originated traffic: current scope, pass, exact connected address, stop state and one request unit are checked before enqueue. It is level 2 and needs `--yes` off a terminal. Client-bound injection spends no request unit. `--dry-run` validates arguments and live-flow identity but sends nothing.")
        .mutating().destructive(Destructive::Confirm)
        .needs_engine("injects into a live WebSocket connection, and only a running engine holds one")
        .args(&[ArgHint::positional("flow").flow().value_name("FLOW"), ArgHint::flag("text").value_name("TEXT").redact(Redaction::Body), ArgHint::flag("file").value_name("FILE").path(PathForm::File), ArgHint::flag("to").value_name("server|client")])
        .columns(SEND_COLUMNS)
        .examples(&[Example::new("Preview a server-bound message", "teapot flows ws send @last --text ping --to server --dry-run"), Example::new("Send confirmed text", "teapot flows ws send 42 --text ping --to server --yes"), Example::new("Send a binary file to the client", "teapot flows ws send 42 --file reply.bin --to client")])
        .workflow(&[Example::new("Find the live connection", "teapot flows ws list @last --json"), Example::new("Check without sending", "teapot flows ws send @last --text ping --to server --dry-run --json"), Example::new("Send after checking", "teapot flows ws send @last --text ping --to server --yes --json")]);
    fn destructive(args: &Self::Args) -> Destructive {
        if args.dry_run || args.to == WsSendTarget::Client {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
