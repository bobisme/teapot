//! Section `intercept` of `config.toml`: the global on/off, the paused-flow
//! timeout, and the intercept rules (filter and direction).
//!
//! ```toml
//! [intercept]
//! enabled = true          # the global switch (default true)
//! timeout-secs = 300      # a paused flow waits at most this long (default: no limit)
//! on-timeout = "forward"  # or "drop" (default "forward")
//!
//! [[intercept.rules]]
//! name = "api-posts"
//! filter = "host:app.example.com and method:POST"
//! direction = "request"   # "request", "response" or "both" (default "request")
//!
//! [[intercept.rules]]
//! name = "errors"
//! filter = "status:500"
//! direction = "response"
//! enabled = false
//!
//! [[intercept.websocket-rules]]
//! name = "chat-commands"
//! filter = "host:chat.example.com"
//! direction = "client-to-server"
//! opcode = "text"
//! payload-contains = "command="
//! ```
//!
//! A rule's `filter` is the filter language; absent means `in:scope`, as for
//! `[[rules]]`, so a rule with no filter never pauses out-of-scope traffic.
//! `name` follows the `[[rules]]` spelling (1 to [`NAME_MAX`] bytes of
//! `a-z 0-9 - _ .`, unique); a paused flow is tagged `intercept:<name>`.
//!
//! # The timeout
//!
//! A person at the TUI may take minutes over an edit, so by default a paused
//! flow waits for as long as its client keeps the connection open. An agent
//! or a client with its own timeout may want a bound: with `timeout-secs`
//! set, a flow still paused after that long is let go as `on-timeout` says,
//! `forward` (unchanged, as if resumed with no edit) or `drop`.
//! WebSocket pauses are always bounded by `websocket-timeout-secs` because a
//! connection can otherwise remain open indefinitely. They use the same
//! `on-timeout` decision. The three `websocket-*-retained-bytes` limits charge
//! the exact held wire suffix plus four payload-sized buffers per pause
//! (capture, post-hook form, match candidate and queue snapshot), before the
//! queue clones the operator-visible payload.
//!
//! Written by `teapot intercept` (bn-2bn) through `Config::set_section`.
//!
//! Owner: bn-1he.

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
pub use super::rules::Direction;
use super::{KeyInfo, Section};

/// Most intercept rules in one project.
pub const MAX_RULES: usize = 64;

/// Longest rule name, in bytes (as `[[rules]]`).
pub const NAME_MAX: usize = super::rules::NAME_MAX;

/// Longest filter, in bytes (as `[[rules]]`).
pub const FILTER_MAX: usize = super::rules::TEXT_MAX;

/// Longest `timeout-secs`: one day.
pub const TIMEOUT_MAX_SECS: u64 = 86_400;

/// Default bound on a WebSocket operator pause. Unlike an HTTP exchange, a
/// WebSocket connection can otherwise stay open indefinitely.
pub const WEBSOCKET_TIMEOUT_DEFAULT_SECS: u64 = 300;
/// Default number of WebSocket messages that may be paused at once.
pub const WEBSOCKET_QUEUE_DEFAULT: usize = 64;
/// Most WebSocket messages that may be paused at once.
pub const WEBSOCKET_QUEUE_MAX: usize = 1_024;
/// Default retained-memory charge allowed for one paused message (4 MiB).
pub const WEBSOCKET_MESSAGE_RETAINED_DEFAULT: usize = 4 * 1024 * 1024;
/// Largest configurable retained-memory charge for one message (32 MiB).
pub const WEBSOCKET_MESSAGE_RETAINED_MAX: usize = 32 * 1024 * 1024;
/// Default retained-memory charge allowed for one connection (8 MiB).
pub const WEBSOCKET_CONNECTION_RETAINED_DEFAULT: usize = 8 * 1024 * 1024;
/// Largest configurable retained-memory charge for one connection (64 MiB).
pub const WEBSOCKET_CONNECTION_RETAINED_MAX: usize = 64 * 1024 * 1024;
/// Default retained-memory charge across the operator queue (64 MiB).
pub const WEBSOCKET_QUEUE_RETAINED_DEFAULT: usize = 64 * 1024 * 1024;
/// Largest configurable retained-memory charge across the queue (256 MiB).
pub const WEBSOCKET_QUEUE_RETAINED_MAX: usize = 256 * 1024 * 1024;
/// Longest literal WebSocket payload selector.
pub const WEBSOCKET_PAYLOAD_FILTER_MAX: usize = 4 * 1024;

/// Section `intercept` (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Intercept {
    /// The global switch: off, no flow is paused, whatever the rules say.
    pub enabled: bool,
    /// How long a paused flow waits for a decision; `None` waits as long as
    /// the client stays.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// What happens to a flow whose wait ran out.
    pub on_timeout: OnTimeout,
    /// The rules, in file order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<InterceptRule>,
    /// How long a WebSocket message may pause its direction. WebSocket
    /// pauses are always bounded so they cannot suppress idle timeout forever.
    pub websocket_timeout_secs: u64,
    /// Most WebSocket messages paused across all connections. A match while
    /// the queue is full is forwarded unchanged.
    pub websocket_queue_capacity: usize,
    /// Retained-memory charge allowed for one paused WebSocket message.
    pub websocket_message_retained_bytes: usize,
    /// Retained-memory charge allowed for both directions of one connection.
    pub websocket_connection_retained_bytes: usize,
    /// Retained-memory charge allowed across the WebSocket operator queue.
    pub websocket_queue_retained_bytes: usize,
    /// WebSocket rules are separate so their direction cannot be confused
    /// with an HTTP request or response direction.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub websocket_rules: Vec<WebSocketRule>,
}

impl Default for Intercept {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_secs: None,
            on_timeout: OnTimeout::Forward,
            rules: Vec::new(),
            websocket_timeout_secs: WEBSOCKET_TIMEOUT_DEFAULT_SECS,
            websocket_queue_capacity: WEBSOCKET_QUEUE_DEFAULT,
            websocket_message_retained_bytes: WEBSOCKET_MESSAGE_RETAINED_DEFAULT,
            websocket_connection_retained_bytes: WEBSOCKET_CONNECTION_RETAINED_DEFAULT,
            websocket_queue_retained_bytes: WEBSOCKET_QUEUE_RETAINED_DEFAULT,
            websocket_rules: Vec::new(),
        }
    }
}

impl Section for Intercept {
    const NAME: &'static str = "intercept";
    // `change_with`: `intercept on|off` (`switch`) and `intercept rules
    // add|remove` (`add`, `remove`) in engine/commands/intercept.rs save the
    // section and `commit` replaces the live one. No command writes
    // `timeout-secs`, `on-timeout` or a rule's `enabled`.
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "intercept.enabled",
            "boolean",
            Some("true"),
            AtStart,
            "The global switch: off, no flow is paused, whatever the rules say",
        )
        .change_with("teapot intercept on|off"),
        KeyInfo::new(
            "intercept.timeout-secs",
            "integer",
            None,
            AtStart,
            "Seconds a paused flow waits for a decision. Unset: as long as the client stays",
        )
        .range(1, TIMEOUT_MAX_SECS),
        KeyInfo::new(
            "intercept.on-timeout",
            "enum:forward|drop",
            Some("\"forward\""),
            AtStart,
            "What happens to a flow whose wait ran out: forward it unchanged or drop it",
        ),
        KeyInfo::new(
            "intercept.rules",
            "table-list",
            Some("[]"),
            AtStart,
            "Intercept rules, up to 64; `intercept rules add` writes them",
        )
        .change_with("teapot intercept rules add|remove"),
        KeyInfo::new(
            "intercept.rules[].name",
            "string",
            None,
            AtStart,
            "The rule's name, unique, 1 to 48 bytes of a-z 0-9 - _ . ; required",
        )
        .change_with("teapot intercept rules add"),
        KeyInfo::new(
            "intercept.rules[].filter",
            "string",
            Some("\"in:scope\""),
            AtStart,
            "Which flows the rule pauses, in the filter language",
        )
        .change_with("teapot intercept rules add"),
        KeyInfo::new(
            "intercept.rules[].direction",
            "enum:request|response|both",
            Some("\"request\""),
            AtStart,
            "Which message is paused",
        )
        .change_with("teapot intercept rules add"),
        KeyInfo::new(
            "intercept.rules[].enabled",
            "boolean",
            Some("true"),
            AtStart,
            "Off rules are kept but never pause anything",
        ),
        KeyInfo::new(
            "intercept.websocket-timeout-secs",
            "integer",
            Some("300"),
            AtStart,
            "Seconds a WebSocket message may pause its direction",
        )
        .range(1, TIMEOUT_MAX_SECS),
        KeyInfo::new(
            "intercept.websocket-queue-capacity",
            "integer",
            Some("64"),
            AtStart,
            "WebSocket messages that may be paused across all connections",
        )
        .range(1, WEBSOCKET_QUEUE_MAX as u64),
        KeyInfo::new(
            "intercept.websocket-message-retained-bytes",
            "integer",
            Some("4194304"),
            AtStart,
            "Retained-memory charge allowed for one paused WebSocket message",
        )
        .range(1, WEBSOCKET_MESSAGE_RETAINED_MAX as u64),
        KeyInfo::new(
            "intercept.websocket-connection-retained-bytes",
            "integer",
            Some("8388608"),
            AtStart,
            "Retained-memory charge allowed for one WebSocket connection",
        )
        .range(1, WEBSOCKET_CONNECTION_RETAINED_MAX as u64),
        KeyInfo::new(
            "intercept.websocket-queue-retained-bytes",
            "integer",
            Some("67108864"),
            AtStart,
            "Retained-memory charge allowed across the WebSocket intercept queue",
        )
        .range(1, WEBSOCKET_QUEUE_RETAINED_MAX as u64),
        KeyInfo::new(
            "intercept.websocket-rules",
            "table-list",
            Some("[]"),
            AtStart,
            "WebSocket intercept rules, sharing the 64-rule total",
        ),
        KeyInfo::new(
            "intercept.websocket-rules[].name",
            "string",
            None,
            AtStart,
            "The WebSocket rule's unique name; required",
        ),
        KeyInfo::new(
            "intercept.websocket-rules[].filter",
            "string",
            Some("\"in:scope\""),
            AtStart,
            "Flow filter matched against the upgrade exchange",
        ),
        KeyInfo::new(
            "intercept.websocket-rules[].direction",
            "enum:client-to-server|server-to-client|both",
            Some("\"both\""),
            AtStart,
            "Which WebSocket direction the rule pauses",
        ),
        KeyInfo::new(
            "intercept.websocket-rules[].opcode",
            "enum:text|binary|both",
            Some("\"both\""),
            AtStart,
            "Which data-message opcode the rule pauses; control frames never pause",
        ),
        KeyInfo::new(
            "intercept.websocket-rules[].payload-contains",
            "string",
            None,
            AtStart,
            "A case-sensitive literal in a valid UTF-8 text payload",
        ),
        KeyInfo::new(
            "intercept.websocket-rules[].enabled",
            "boolean",
            Some("true"),
            AtStart,
            "Off WebSocket rules are kept but never pause anything",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        if let Some(t) = self.timeout_secs
            && !(1..=TIMEOUT_MAX_SECS).contains(&t)
        {
            return Err(format!(
                "intercept.timeout-secs must be from 1 to {TIMEOUT_MAX_SECS}"
            ));
        }
        if !(1..=TIMEOUT_MAX_SECS).contains(&self.websocket_timeout_secs) {
            return Err(format!(
                "intercept.websocket-timeout-secs must be from 1 to {TIMEOUT_MAX_SECS}"
            ));
        }
        if !(1..=WEBSOCKET_QUEUE_MAX).contains(&self.websocket_queue_capacity) {
            return Err(format!(
                "intercept.websocket-queue-capacity must be from 1 to {WEBSOCKET_QUEUE_MAX}"
            ));
        }
        if !(1..=WEBSOCKET_MESSAGE_RETAINED_MAX).contains(&self.websocket_message_retained_bytes) {
            return Err(format!(
                "intercept.websocket-message-retained-bytes must be from 1 to {WEBSOCKET_MESSAGE_RETAINED_MAX}"
            ));
        }
        if !(1..=WEBSOCKET_CONNECTION_RETAINED_MAX)
            .contains(&self.websocket_connection_retained_bytes)
        {
            return Err(format!(
                "intercept.websocket-connection-retained-bytes must be from 1 to {WEBSOCKET_CONNECTION_RETAINED_MAX}"
            ));
        }
        if !(1..=WEBSOCKET_QUEUE_RETAINED_MAX).contains(&self.websocket_queue_retained_bytes) {
            return Err(format!(
                "intercept.websocket-queue-retained-bytes must be from 1 to {WEBSOCKET_QUEUE_RETAINED_MAX}"
            ));
        }
        let total = self.rules.len().saturating_add(self.websocket_rules.len());
        if total > MAX_RULES {
            return Err(format!(
                "at most {MAX_RULES} HTTP and WebSocket intercept rules are allowed in all"
            ));
        }
        let mut names = std::collections::HashSet::with_capacity(total);
        for rule in &self.rules {
            rule.check()
                .map_err(|e| format!("intercept rule `{}`: {e}", rule.name.escape_debug()))?;
            if !names.insert(rule.name.as_str()) {
                return Err(format!("intercept rule `{}` is listed twice", rule.name));
            }
        }
        for rule in &self.websocket_rules {
            rule.check().map_err(|e| {
                format!(
                    "WebSocket intercept rule `{}`: {e}",
                    rule.name.escape_debug()
                )
            })?;
            if !names.insert(rule.name.as_str()) {
                return Err(format!("intercept rule `{}` is listed twice", rule.name));
            }
        }
        Ok(())
    }
}

impl Intercept {
    /// The rules that can pause anything: none while the switch is off.
    pub fn active_rules(&self) -> impl Iterator<Item = &InterceptRule> {
        self.rules.iter().filter(move |r| self.enabled && r.enabled)
    }

    /// WebSocket rules that can pause a message: none while the global
    /// switch is off.
    pub fn active_websocket_rules(&self) -> impl Iterator<Item = &WebSocketRule> {
        self.websocket_rules
            .iter()
            .filter(move |r| self.enabled && r.enabled)
    }
}

/// Direction selector of a WebSocket intercept rule. These names are kept
/// distinct from HTTP request/response directions at the configuration
/// boundary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebSocketDirection {
    /// Messages read from the client and sent to the server.
    ClientToServer,
    /// Messages read from the server and sent to the client.
    ServerToClient,
    /// Either direction.
    #[default]
    Both,
}

/// Data opcode selector of a WebSocket intercept rule. Control opcodes are
/// intentionally absent: ping, pong and close are never paused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebSocketOpcode {
    /// Text messages.
    Text,
    /// Binary messages.
    Binary,
    /// Either data opcode.
    #[default]
    Both,
}

/// One WebSocket message intercept rule. All selectors are conjoined: the
/// ordinary `filter` sees the upgrade flow, and the other fields see the
/// complete, unmasked message after the Lua hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct WebSocketRule {
    /// Unique rule name.
    pub name: String,
    /// Ordinary flow filter; absent is `in:scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// WebSocket direction.
    #[serde(default)]
    pub direction: WebSocketDirection,
    /// Data opcode.
    #[serde(default)]
    pub opcode: WebSocketOpcode,
    /// Case-sensitive literal in a valid UTF-8 text payload. It never
    /// matches binary payloads or invalid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_contains: Option<String>,
    /// Off rules remain in the file but do not pause anything.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl WebSocketRule {
    /// The tag placed on a flow whose message this rule paused.
    #[must_use]
    pub fn tag(&self) -> String {
        format!("intercept-ws:{}", self.name)
    }

    fn check(&self) -> Result<(), String> {
        check_name(&self.name)?;
        if let Some(filter) = &self.filter {
            if filter.len() > FILTER_MAX {
                return Err(format!("`filter` is longer than {FILTER_MAX} bytes"));
            }
            teapot_core::filter::parse(filter).map_err(|e| format!("filter: {e}"))?;
        }
        if let Some(payload) = &self.payload_contains
            && payload.len() > WEBSOCKET_PAYLOAD_FILTER_MAX
        {
            return Err(format!(
                "`payload-contains` is longer than {WEBSOCKET_PAYLOAD_FILTER_MAX} bytes"
            ));
        }
        if self.payload_contains.is_some() && self.opcode == WebSocketOpcode::Binary {
            return Err("`payload-contains` requires opcode `text` or `both`".to_owned());
        }
        Ok(())
    }
}

/// What a paused flow whose wait ran out does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnTimeout {
    /// Sent on unchanged, as a resume with no edit.
    #[default]
    Forward,
    /// Dropped, as `drop`.
    Drop,
}

/// One intercept rule (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InterceptRule {
    /// The rule's name: a flow it pauses is tagged `intercept:<name>`.
    pub name: String,
    /// Which flows it pauses; `None` is `in:scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Which message it pauses.
    #[serde(default)]
    pub direction: Direction,
    /// Off rules are kept but never pause.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl InterceptRule {
    /// A rule pausing `direction` messages that match `filter`.
    #[must_use]
    pub fn new(name: &str, filter: Option<&str>, direction: Direction) -> Self {
        Self {
            name: name.to_owned(),
            filter: filter.map(str::to_owned),
            direction,
            enabled: true,
        }
    }

    /// The tag a flow this rule paused carries.
    #[must_use]
    pub fn tag(&self) -> String {
        format!("intercept:{}", self.name)
    }

    /// Checks the name and that the filter parses.
    ///
    /// # Errors
    ///
    /// What is wrong, naming the key.
    pub fn check(&self) -> Result<(), String> {
        check_name(&self.name)?;
        if let Some(filter) = &self.filter {
            if filter.len() > FILTER_MAX {
                return Err(format!("`filter` is longer than {FILTER_MAX} bytes"));
            }
            teapot_core::filter::parse(filter).map_err(|e| format!("filter: {e}"))?;
        }
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(format!("`name` must be 1 to {NAME_MAX} bytes"));
    }
    let ok = name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'));
    if !ok || name.starts_with('-') {
        return Err(
            "`name` may hold lower-case letters, digits and `- _ .` only, and not start with `-`"
                .to_owned(),
        );
    }
    Ok(())
}

const fn yes() -> bool {
    true
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_true(b: &bool) -> bool {
    *b
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, SECTIONS};

    fn parse(text: &str) -> Result<Intercept, String> {
        Config::parse_with(Path::new("config.toml"), text, SECTIONS)
            .map_err(|e| e.to_string())?
            .section::<Intercept>()
            .map_err(|e| e.to_string())
    }

    #[test]
    fn absent_is_on_with_no_rules_and_no_timeout() {
        let section = parse("").expect("empty");
        assert_eq!(section, Intercept::default());
        assert!(section.enabled);
        assert_eq!(section.active_rules().count(), 0);
    }

    #[test]
    fn reads_the_documented_example() {
        let text = r#"
[intercept]
timeout-secs = 300
on-timeout = "drop"

[[intercept.rules]]
name = "api-posts"
filter = "host:app.example.com and method:POST"

[[intercept.rules]]
name = "errors"
filter = "status:500"
direction = "response"
enabled = false

[[intercept.websocket-rules]]
name = "chat-commands"
filter = "host:app.example.com"
direction = "client-to-server"
opcode = "text"
payload-contains = "command="
"#;
        let section = parse(text).expect("example");
        assert_eq!(section.timeout_secs, Some(300));
        assert_eq!(section.on_timeout, OnTimeout::Drop);
        assert_eq!(section.rules.len(), 2);
        assert_eq!(section.rules[0].direction, Direction::Request);
        assert_eq!(section.rules[0].tag(), "intercept:api-posts");
        let active: Vec<_> = section.active_rules().map(|r| r.name.as_str()).collect();
        assert_eq!(active, ["api-posts"]);
        assert_eq!(section.websocket_timeout_secs, 300);
        assert_eq!(section.websocket_queue_capacity, 64);
        assert_eq!(section.websocket_message_retained_bytes, 4 * 1024 * 1024);
        assert_eq!(section.websocket_connection_retained_bytes, 8 * 1024 * 1024);
        assert_eq!(section.websocket_queue_retained_bytes, 64 * 1024 * 1024);
        let ws = &section.websocket_rules[0];
        assert_eq!(ws.tag(), "intercept-ws:chat-commands");
        assert_eq!(ws.direction, WebSocketDirection::ClientToServer);
        assert_eq!(ws.opcode, WebSocketOpcode::Text);
        assert_eq!(ws.payload_contains.as_deref(), Some("command="));
        let off = Intercept {
            enabled: false,
            ..section
        };
        assert_eq!(off.active_rules().count(), 0, "the switch wins");
    }

    #[test]
    fn refuses_bad_values_naming_the_key() {
        for (text, needle) in [
            ("[intercept]\ntimeout-secs = 0\n", "timeout-secs"),
            ("[intercept]\nbogus = 1\n", "bogus"),
            ("[[intercept.rules]]\nname = \"A\"\n", "`name`"),
            (
                "[[intercept.rules]]\nname = \"a\"\nfilter = \"host:\"\n",
                "filter",
            ),
            (
                "[[intercept.rules]]\nname = \"a\"\n[[intercept.rules]]\nname = \"a\"\n",
                "twice",
            ),
            (
                "[[intercept.rules]]\nname = \"a\"\ndirection = \"sideways\"\n",
                "sideways",
            ),
            (
                "[intercept]\nwebsocket-timeout-secs = 0\n",
                "websocket-timeout-secs",
            ),
            (
                "[intercept]\nwebsocket-queue-capacity = 0\n",
                "websocket-queue-capacity",
            ),
            (
                "[intercept]\nwebsocket-message-retained-bytes = 0\n",
                "websocket-message-retained-bytes",
            ),
            (
                "[[intercept.websocket-rules]]\nname = \"ws\"\ndirection = \"request\"\n",
                "request",
            ),
            (
                "[[intercept.websocket-rules]]\nname = \"same\"\n[[intercept.rules]]\nname = \"same\"\n",
                "twice",
            ),
            (
                "[[intercept.websocket-rules]]\nname = \"ws\"\nopcode = \"binary\"\npayload-contains = \"x\"\n",
                "requires opcode",
            ),
        ] {
            let err = parse(text).expect_err(text);
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn round_trips_through_set_section() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        let mut config = Config::load(&path).expect("load");
        let section = Intercept {
            rules: vec![InterceptRule::new(
                "posts",
                Some("method:POST"),
                Direction::Both,
            )],
            websocket_rules: vec![WebSocketRule {
                name: "chat".to_owned(),
                filter: Some("host:chat.example".to_owned()),
                direction: WebSocketDirection::ClientToServer,
                opcode: WebSocketOpcode::Text,
                payload_contains: Some("hello".to_owned()),
                enabled: true,
            }],
            ..Intercept::default()
        };
        config.set_section(&section).expect("set");
        config.save().expect("save");
        let reloaded = Config::load(&path).expect("reload");
        assert_eq!(reloaded.section::<Intercept>().expect("section"), section);
    }
}
