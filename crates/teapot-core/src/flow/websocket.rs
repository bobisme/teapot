//! WebSocket message list: direction, opcode, payload reference, in order.
//!
//! Messages, not frames: fragments are joined by the relay. A payload is the
//! readable one also when the message travelled compressed (bn-3s5la);
//! [`WsCompression`] says so, and names the exception.
//!
//! Owner: bn-2at. Filled at run time by bn-qap.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::body::Body;

name_enum! {
    /// Which way a message went.
    pub enum WsDirection {
        /// From the client to the server.
        ClientToServer = "client_to_server",
        /// From the server to the client.
        ServerToClient = "server_to_client",
    }
}

name_enum! {
    /// The message's opcode (RFC 6455 section 5.2). Continuation frames are
    /// joined into the message they continue, so they do not appear.
    #[non_exhaustive]
    pub enum WsOpcode {
        /// UTF-8 text.
        Text = "text",
        /// Binary data.
        Binary = "binary",
        /// Close, with an optional code and reason in the payload.
        Close = "close",
        /// Ping.
        Ping = "ping",
        /// Pong.
        Pong = "pong",
    }
}

name_enum! {
    /// What happened to a captured WebSocket message.
    #[derive(Default)]
    #[non_exhaustive]
    pub enum WsProvenance {
        /// Received and sent without changes, or a legacy capture.
        #[default]
        Relayed = "relayed",
        /// Received and sent with changes.
        Edited = "edited",
        /// Created by the operator and sent.
        Injected = "injected",
        /// Received and dropped without sending.
        Dropped = "dropped",
    }
}

impl WsProvenance {
    /// Whether this is the default stored by older captures.
    #[must_use]
    pub const fn is_relayed(&self) -> bool {
        matches!(self, Self::Relayed)
    }
}

name_enum! {
    /// How a message was compressed on the wire (`permessage-deflate`), and
    /// what its payload holds.
    #[non_exhaustive]
    pub enum WsCompression {
        /// Not compressed.
        None = "none",
        /// Compressed; the payload is inflated.
        Inflated = "inflated",
        /// Compressed, and it could not be read: the payload is the
        /// compressed bytes.
        Compressed = "compressed",
    }
}

/// One WebSocket message on a flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsMessage {
    /// Position in the flow's list, from 0, in the order the relay saw them.
    pub seq: u64,
    /// Which way it went.
    pub direction: WsDirection,
    /// Opcode.
    pub opcode: WsOpcode,
    /// The captured payload: as sent, or as received for a dropped message.
    /// Has the same completeness and capture-cap rules as an HTTP body.
    pub payload: Body,
    /// What happened to the message. Older records default to relayed.
    #[serde(default, skip_serializing_if = "WsProvenance::is_relayed")]
    pub provenance: WsProvenance,
    /// The separately captured original payload for an edited message.
    /// A relayed or dropped message already keeps its original in `payload`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_payload: Option<Body>,
    /// How it was compressed as received. Absent when it is not known: a
    /// capture from before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<WsCompression>,
    /// Its payload bytes on the wire as received. Absent when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_len: Option<u64>,
    /// When the relay finished reading it. JSON: RFC 3339.
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "String", extend("format" = "date-time"))]
    pub at: OffsetDateTime,
}
