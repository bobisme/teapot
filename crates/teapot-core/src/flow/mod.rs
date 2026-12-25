//! The flow model: one request and its response with everything needed to
//! reproduce it (plan 6.1, 6.5, 6.6).
//!
//! serde for the store and the JSON API; `schemars::JsonSchema` for `teapot
//! schema`.
//!
//! Owner: bn-2at (Flow model types). Read by nearly every other bone; the codec
//! (bn-136, bn-3gj, bn-2u3), names (bn-2mk), filter (bn-3nu), store and engine.
//!
//! # JSON conventions
//!
//! - Raw wire bytes (header names and values, methods, targets, reason
//!   phrases, raw heads) are [`WireBytes`]: a string when valid UTF-8,
//!   otherwise `{"base64": "..."}`. Lossless either way.
//! - Headers are an array of `[name, value]` pairs, in order, casing kept.
//! - Names of states, origins, anomaly kinds and the like are snake-case
//!   strings; the same text is the store column value (`as_str`).
//! - Timestamps are RFC 3339 strings in UTC.
//! - Absent fields are `null` by default. Newly added optional metadata can
//!   be omitted so older records retain their existing shape.
//!
//! Enums marked `#[non_exhaustive]` will grow; consumers must accept values
//! they do not know.

/// Defines a fieldless enum whose serde, schema, text and store form is one
/// name per variant, from a single list.
macro_rules! name_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $text:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant, )+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The name: the JSON, text and store form.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::flow::UnknownName;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err($crate::flow::UnknownName::new(stringify!($name), text)),
                }
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <::std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
                text.parse().map_err(::serde::de::Error::custom)
            }
        }

        impl ::schemars::JsonSchema for $name {
            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                ::std::borrow::Cow::Borrowed(stringify!($name))
            }

            fn json_schema(_: &mut ::schemars::SchemaGenerator) -> ::schemars::Schema {
                let mut map = ::serde_json::Map::new();
                map.insert("type".to_owned(), "string".into());
                map.insert("enum".to_owned(), ::serde_json::Value::from(vec![$($text),+]));
                ::schemars::Schema::from(map)
            }
        }
    };
}

pub mod annotations;
pub mod anomaly;
pub mod body;
pub mod bytes;
pub mod connection;
pub mod headers;
pub mod id;
pub mod message;
pub mod state;
pub mod websocket;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use annotations::{Annotations, RAW_PAYLOAD_TAG};
pub use anomaly::{Anomaly, AnomalyKind};
pub use body::{Body, BodyHash, BodyRef, Completeness, Delivery, IncompleteBody};
pub use bytes::WireBytes;
pub use connection::{
    CertificateDer, ConnectionFacts, Destination, ResponseRepresentation, Scheme, ServerTls,
    TlsFacts, UpstreamBackend, Verification,
};
pub use headers::{Header, HeaderBlobError, Headers};
pub use id::{ConnectionId, FlowId};
pub use message::{HttpVersion, Request, RequestLine, Response, StatusLine, Timing};
pub use state::{FlowState, Origin, Provenance};
pub use websocket::{WsCompression, WsDirection, WsMessage, WsOpcode, WsProvenance};

/// A name that is not one of an enum's values (a state, origin, anomaly kind).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind} {name:?}")]
pub struct UnknownName {
    /// The enum's name.
    pub kind: &'static str,
    /// The text given, cut to 64 characters.
    pub name: String,
}

impl UnknownName {
    fn new(kind: &'static str, name: &str) -> Self {
        Self {
            kind,
            // bn-13yf: never cut before the record.
            name: crate::redact::cut_for_message(name, 64),
        }
    }
}

name_enum! {
    /// Protocol of the recorded request: the client leg for relayed traffic
    /// and the upstream leg for originated traffic. Wire start lines retain
    /// their separate, lossless [`HttpVersion`] type.
    #[non_exhaustive]
    pub enum FlowHttpVersion {
        /// HTTP/1.0.
        Http1_0 = "HTTP/1.0",
        /// HTTP/1.1.
        Http1_1 = "HTTP/1.1",
        /// HTTP/2.
        Http2 = "HTTP/2",
    }
}

impl FlowHttpVersion {
    /// A recognized version in a message's start line.
    #[must_use]
    pub fn from_start_line(version: &HttpVersion) -> Option<Self> {
        match version.as_bytes() {
            b"HTTP/1.0" => Some(Self::Http1_0),
            b"HTTP/1.1" => Some(Self::Http1_1),
            b"HTTP/2" => Some(Self::Http2),
            _ => None,
        }
    }
}

name_enum! {
    /// Protocol label used in flow lists and filters.
    pub enum FlowProtocol {
        /// HTTP/1.0 or HTTP/1.1.
        Http1 = "h1",
        /// HTTP/2.
        Http2 = "h2",
        /// A recorded WebSocket upgrade.
        WebSocket = "ws",
    }
}

impl FlowProtocol {
    /// Classify the recorded request leg. A WebSocket upgrade takes precedence.
    #[must_use]
    pub const fn of(websocket: bool, version: Option<FlowHttpVersion>) -> Option<Self> {
        if websocket {
            return Some(Self::WebSocket);
        }
        match version {
            Some(FlowHttpVersion::Http1_0 | FlowHttpVersion::Http1_1) => Some(Self::Http1),
            Some(FlowHttpVersion::Http2) => Some(Self::Http2),
            None => None,
        }
    }
}

name_enum! {
    /// The transport procedure selected for a race.
    #[derive(Default)]
    #[non_exhaustive]
    pub enum RaceProtocol {
        /// HTTP/1 last-byte release.
        #[default]
        Http1LastByte = "http1-last-byte",
        /// HTTP/2 plaintext single-write release. The serialized name is retained for compatibility.
        Http2SinglePacket = "http2-single-packet",
    }
}

/// One request and its response, with everything needed to reproduce it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Flow {
    /// Id, per project, increasing.
    pub id: FlowId,
    /// Where it is in its life.
    pub state: FlowState,
    /// What produced it.
    pub origin: Origin,
    /// The flow this one was derived from (a replay's original, a fuzz
    /// case's base request).
    pub parent: Option<FlowId>,
    /// Which policy the request falls under.
    pub provenance: Provenance,
    /// Scheme, host and port of the upstream. Null when never determined (a
    /// head too malformed to name a destination).
    pub destination: Option<Destination>,
    /// Addresses and TLS.
    pub connection: ConnectionFacts,
    /// The request protocol, absent when unrecorded or when there is no HTTP
    /// request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<FlowHttpVersion>,
    /// The HTTP/2 stream id on the recorded request leg, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_stream: Option<u32>,
    /// The request as received from the client (for an originated flow, as
    /// teapot built it).
    pub request: Request,
    /// The request as written upstream, after the next-hop rewrite and any
    /// edits. Null when nothing was written.
    pub request_sent: Option<Request>,
    /// The captured upstream response. It may be a parsed/rebuilt logical form
    /// rather than physical origin bytes; see
    /// [`ConnectionFacts::response_representation`]. Null when none arrived.
    pub response: Option<Response>,
    /// The response as written to the client, after any edits. Null when
    /// nothing was written, or the flow had no client.
    pub response_sent: Option<Response>,
    /// Byte counts of a relayed tunnel (pass-through, raw `CONNECT` tunnel).
    pub tunnel: Option<TunnelSummary>,
    /// Messages of a WebSocket flow, in order; null for other flows.
    pub websocket: Option<Vec<WsMessage>>,
    /// Why the flow ended in `error` or `malformed`, for people. Null otherwise.
    pub error: Option<String>,
    /// Tags, note and session.
    pub annotations: Annotations,
}

impl Flow {
    /// The recorded request version, falling back to a recognized start line
    /// for flows that predate the protocol column and HTTP/1 capture paths.
    #[must_use]
    pub fn request_http_version(&self) -> Option<FlowHttpVersion> {
        self.http_version.or_else(|| {
            self.request
                .line
                .as_ref()
                .and_then(|line| FlowHttpVersion::from_start_line(&line.version))
        })
    }

    /// The protocol label used for this flow in filters and lists.
    #[must_use]
    pub fn protocol(&self) -> Option<FlowProtocol> {
        FlowProtocol::of(self.websocket.is_some(), self.request_http_version())
    }

    /// Every anomaly on the flow's messages, in message order: request
    /// request received, request sent, captured upstream response, response sent.
    pub fn anomalies(&self) -> impl Iterator<Item = &Anomaly> {
        let requests = std::iter::once(&self.request)
            .chain(self.request_sent.as_ref())
            .flat_map(|m| &m.anomalies);
        let responses = self
            .response
            .iter()
            .chain(self.response_sent.as_ref())
            .flat_map(|m| &m.anomalies);
        requests.chain(responses)
    }

    /// What this record can say of the request's body ([`BodyPresence`]).
    #[must_use]
    pub fn request_body_presence(&self) -> BodyPresence {
        self.presence_in(&self.request)
    }

    /// [`Self::request_body_presence`] for `request`, the flow's request as
    /// received or as sent.
    #[must_use]
    pub fn presence_in(&self, request: &Request) -> BodyPresence {
        // An HTTP/1 head that announces no body rules one out. An HTTP/2
        // stream may carry one whatever its head and its method say: only its
        // recorded end shows that none came.
        let bodiless = self.request_http_version() != Some(FlowHttpVersion::Http2)
            && !request.announces_body();
        self.presence(request.body.as_ref(), &request.timing, bodiless)
    }

    /// What this record can say of the response's body ([`BodyPresence`]).
    /// With no response yet, the body may still come; with none in a flow
    /// that ended, there is none.
    #[must_use]
    pub fn response_body_presence(&self) -> BodyPresence {
        let Some(response) = &self.response else {
            return if self.state.is_final() {
                BodyPresence::Absent
            } else {
                BodyPresence::Open
            };
        };
        let bodiless = Self::bodiless(self.asked_upstream(), response);
        self.presence(response.body.as_ref(), &response.timing, bodiless)
    }

    /// The request the upstream response answers: the one written upstream,
    /// which an edit may have given another method.
    #[must_use]
    pub fn asked_upstream(&self) -> &Request {
        self.request_sent.as_ref().unwrap_or(&self.request)
    }

    /// Whether `response`, the answer to `request`, has no body whatever its
    /// fields say.
    fn bodiless(request: &Request, response: &Response) -> bool {
        let method = request.method().unwrap_or_default();
        response.status().is_some_and(|status| {
            matches!(status, 100..=199 | 204 | 304)
                || (method == b"CONNECT" && (200..300).contains(&status))
        }) || method == b"HEAD"
    }

    /// Why `request`, this flow's as received or as sent, has no body
    /// recorded though it had one or may have; `None` when there is one, or
    /// there was none.
    #[must_use]
    pub fn request_gap(&self, request: &Request) -> Option<BodyGap> {
        if request.body.is_some() {
            return None;
        }
        // A recorded end does not say that there was no body: the end may be
        // stored and the body's own record lost. A message that ended empty
        // has an empty body.
        self.gap(self.presence_in(request), request.announces_body())
    }

    /// [`Self::request_gap`] for the flow's upstream response.
    #[must_use]
    pub fn response_gap(&self) -> Option<BodyGap> {
        self.gap_of_answer(self.asked_upstream(), self.response.as_ref()?)
    }

    /// [`Self::request_gap`] for the response sent on to the client.
    #[must_use]
    pub fn response_sent_gap(&self) -> Option<BodyGap> {
        self.gap_of_answer(&self.request, self.response_sent.as_ref()?)
    }

    fn gap_of_answer(&self, request: &Request, response: &Response) -> Option<BodyGap> {
        if response.body.is_some() {
            return None;
        }
        let bodiless = Self::bodiless(request, response);
        self.gap(
            self.presence(None, &response.timing, bodiless),
            !bodiless && response.headers.announce_body(),
        )
    }

    fn gap(&self, presence: BodyPresence, announced: bool) -> Option<BodyGap> {
        match presence {
            BodyPresence::Open => Some(BodyGap::Open),
            _ if announced && self.state != FlowState::Interrupted => Some(BodyGap::NotStored),
            _ if announced => Some(BodyGap::Lost),
            BodyPresence::Lost => Some(BodyGap::Lost),
            BodyPresence::Absent | BodyPresence::Recorded => None,
        }
    }

    const fn presence(&self, body: Option<&Body>, timing: &Timing, bodiless: bool) -> BodyPresence {
        match body {
            Some(body) if matches!(body.completeness, Completeness::Partial) => {
                if self.state.is_final() {
                    BodyPresence::Lost
                } else {
                    BodyPresence::Open
                }
            }
            Some(_) => BodyPresence::Recorded,
            None if bodiless || timing.body_done.is_some() => BodyPresence::Absent,
            None => match self.state {
                FlowState::Live | FlowState::Intercepted => BodyPresence::Open,
                FlowState::Complete => BodyPresence::Absent,
                _ => BodyPresence::Lost,
            },
        }
    }
}

/// Why a message's body is not in its flow's record, though it had one or may
/// have ([`Flow::request_gap`], [`Flow::response_gap`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyGap {
    /// The message had not ended.
    Open,
    /// The flow broke off before a body was kept.
    Lost,
    /// The head announces a body, and the flow holds none: an import without
    /// it, or a message sent as given, without one.
    NotStored,
}

impl BodyGap {
    /// The word `flows show` has for it (`request_body_info.capture`), and
    /// the exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "partial",
            Self::Lost => "interrupted",
            Self::NotStored => "missing",
        }
    }

    /// What to say of the body of a `side` (`request`, `response`).
    #[must_use]
    pub fn note(self, side: &str) -> String {
        match self {
            Self::Open => format!("the {side} had not ended: its body may still come"),
            Self::Lost => format!("the flow broke off, and no {side} body was kept"),
            Self::NotStored => {
                format!("the {side}'s head announces a body that is not stored")
            }
        }
    }
}

/// What a flow's record can say of one message's body (bn-3k31k).
///
/// "The record holds no body" is not "the message has no body": the body may
/// still be arriving, or its flow may have broken off before any of it was
/// kept. Whoever reads a body to judge it asks this first
/// ([`Flow::request_body_presence`], [`Flow::response_body_presence`]), and
/// only [`Self::Absent`] is a message without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyPresence {
    /// The body ended and is recorded; its [`Completeness`] says how much.
    Recorded,
    /// The message has no body: it ended without one, its flow completed
    /// without one, or its head rules one out (a `HEAD` answer, a 204).
    Absent,
    /// The message has not ended: the body, or the rest of it, may still
    /// come. What is recorded (often nothing) is not the whole.
    Open,
    /// The flow broke off after the head and nothing says there was no body:
    /// whether there was one, and what it held, is not known.
    Lost,
}

/// What a tunnel relayed without interception: a TCP flow summary
/// (plan 6.3). Filled by bn-1v0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelSummary {
    /// Bytes from the client to the server.
    pub client_to_server: u64,
    /// Bytes from the server to the client.
    pub server_to_client: u64,
}

#[cfg(test)]
mod tests;
