//! WebSocket message list: direction, opcode, payload reference, in order.
//!
//! Messages, not frames: fragments are joined by the relay. Payloads are
//! uncompressed, because the relay strips the extension offer (plan 6.3).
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

/// One WebSocket message on a flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsMessage {
    /// Position in the flow's list, from 0, in the order the relay saw them.
    pub seq: u64,
    /// Which way it went.
    pub direction: WsDirection,
    /// Opcode.
    pub opcode: WsOpcode,
    /// The payload, with the same completeness rules as an HTTP body (a large
    /// message may be truncated at the capture cap).
    pub payload: Body,
    /// When the relay finished reading it. JSON: RFC 3339.
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "String", extend("format" = "date-time"))]
    pub at: OffsetDateTime,
}
