//! What the writer accepts: the write commands the engine's capture path sends
//! (plan 5.4, 6.6), as plain data built from the flow model.
//!
//! A flow is written incrementally, so a live flow is visible to readers
//! before its response arrives:
//!
//! 1. [`FlowStart`], sent with `crate::queue::Sender::try_start_flow`, which
//!    returns the new flow's [`FlowId`] (see "Flow IDs" below). The row is
//!    `live`.
//! 2. [`Record::Head`] for each message as its head is parsed or written
//!    (request, request sent, response, response sent). The request head as
//!    received fills `method`, `path`, `query` and `req_content_type` on
//!    `flows`; the response head as received fills `status` and
//!    `res_content_type`.
//! 3. For a body: zero or more [`Record::BodyChunk`] (a streamed body, sent as
//!    it is relayed, so a slow store slows the relay rather than growing
//!    memory) then one [`Record::Body`] with the lengths and completeness. The
//!    body columns of `messages` are set at once by the [`Record::Body`]
//!    (the schema requires hash, captured length, completeness and delivery
//!    together). The body of a message as received also sets `req_size` or
//!    `res_size`. A message with no body section gets no body records.
//!    A message with no body section (204, 304, a response to HEAD) gets no
//!    body records but one [`Record::MessageDone`] carrying its end time, so
//!    `duration_ns` is set for it too.
//! 4. [`Record::FlowUpdate`] whenever the destination, connection facts,
//!    provenance or the live/intercepted state change.
//! 5. [`Record::FlowEnd`] once: the final state, end time, error text and
//!    tunnel summary. (`duration_ns` is the filter language's `time:`, set
//!    when the response body ends.) Any body still open
//!    for the flow is closed as `interrupted`.
//!
//! [`Record::WebSocket`], [`Record::Annotate`] and [`Record::Audit`] may come at
//! any time after the flow (or, for audit, with no flow).
//!
//! # Flow IDs
//!
//! The store allocates them, but without a round trip: the queue holds the
//! next ID, seeded at writer start from the database (`sqlite_sequence` and
//! `max(id)`), and `try_start_flow` takes one under the same lock that
//! enqueues the start. So:
//!
//! - a connection task learns its flow's ID at once, and can attach every
//!   later record to it without waiting for a commit (the writer returning a
//!   rowid would cost one round trip per flow, through a full queue at worst);
//! - IDs are in queue order, and the queue is FIFO, so flows are committed in
//!   ID order. A reader tailing by `id > last_seen` never skips a flow that
//!   commits late (an ID taken from a free-running atomic would allow that);
//! - a start refused because the queue is full takes no ID.
//!
//! The cost: an ID given out for a start that is then lost (the writer
//! failed, or the process crashed before the commit) is never in the
//! database, and after a crash the next engine may give it to another flow.
//! The engine reports a flow's ID to a client only after the flow is
//! committed (bn-32s notifies after commit), so no one holds a reused ID.
//!
//! # Validation
//!
//! Records are checked when applied, not when built: a record that does not
//! fit (an unknown flow, a final state where a live one is needed, a body for
//! a message whose head was never written, a constraint) is rejected on its
//! own, counted and logged by the writer, and the rest of its batch commits.
//!
//! Owner: bn-2m6. Read by bn-32s, bn-25s and bn-qap.

use std::fmt;

use teapot_core::flow::{
    Anomaly, Body, BodyHash, BodyRef, Completeness, ConnectionFacts, Delivery, Destination, Flow,
    FlowHttpVersion, FlowId, FlowState, Headers, Origin, Provenance, Request, RequestLine,
    Response, StatusLine, TunnelSummary, WsCompression, WsDirection, WsMessage, WsOpcode,
    WsProvenance,
};
use time::OffsetDateTime;

/// Fixed cost counted for every queued record on top of its payload bytes, so
/// a flood of tiny records is bounded in bytes too.
pub const RECORD_OVERHEAD: usize = 64;

/// Which of a flow's up to four messages (teapot-core `Flow::request`,
/// `request_sent`, `response`, `response_sent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MessageKind {
    /// The request as received from the client.
    Request,
    /// The request as written upstream.
    RequestSent,
    /// The captured upstream response. Connection facts say whether it is
    /// physical origin evidence or a parsed/rebuilt logical form.
    Response,
    /// The response as written to the client.
    ResponseSent,
}

impl MessageKind {
    /// Every kind, in flow order.
    pub const ALL: [Self; 4] = [
        Self::Request,
        Self::RequestSent,
        Self::Response,
        Self::ResponseSent,
    ];

    /// The `messages.kind` column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::RequestSent => "request_sent",
            Self::Response => "response",
            Self::ResponseSent => "response_sent",
        }
    }

    /// True for the two request kinds.
    #[must_use]
    pub const fn is_request(self) -> bool {
        matches!(self, Self::Request | Self::RequestSent)
    }

    /// True for the two "as received" kinds, whose fields are the filter
    /// columns on `flows` (plan 6.6).
    #[must_use]
    pub const fn is_received(self) -> bool {
        matches!(self, Self::Request | Self::Response)
    }
}

impl fmt::Display for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A new flow. Sent with `crate::queue::Sender::try_start_flow`, which
/// allocates its ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowStart {
    /// What produced it.
    pub origin: Origin,
    /// Which policy it falls under (may change later, [`FlowUpdate`]).
    pub provenance: Provenance,
    /// The flow it was derived from.
    pub parent: Option<FlowId>,
    /// First byte of the request.
    pub started_at: OffsetDateTime,
    /// Where it goes, when already known.
    pub destination: Option<Destination>,
    /// Connection facts known so far. Boxed: they are large.
    pub connection: Box<ConnectionFacts>,
    /// The known protocol of the request leg.
    pub http_version: Option<FlowHttpVersion>,
    /// The known stream id for an HTTP/2 request.
    pub h2_stream: Option<u32>,
}

impl FlowStart {
    /// The start of `flow` (its id is ignored: the queue allocates one).
    #[must_use]
    pub fn from_flow(flow: &Flow) -> Self {
        Self {
            origin: flow.origin,
            provenance: flow.provenance,
            parent: flow.parent,
            started_at: flow.request.timing.start,
            destination: flow.destination.clone(),
            connection: Box::new(flow.connection.clone()),
            http_version: flow.http_version,
            h2_stream: flow.h2_stream,
        }
    }

    pub(crate) fn cost(&self) -> usize {
        RECORD_OVERHEAD + connection_cost(&self.connection)
    }
}

/// One write command for an existing flow, or an audit event. The large
/// variants are boxed so the enum stays small to move through the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Facts of a live flow that changed.
    FlowUpdate(Box<FlowUpdate>),
    /// A message head.
    Head(Box<MessageHead>),
    /// Bytes of a streamed body, in order.
    BodyChunk(BodyChunk),
    /// A body is complete (or ended): its content and lengths.
    Body(Box<BodyEnd>),
    /// A message with no body section ended (204, 304, HEAD): only its end
    /// time, so `duration_ns` is set as for a message with a body.
    MessageDone(MessageDone),
    /// The flow ended.
    FlowEnd(FlowEnd),
    /// A WebSocket message on the flow.
    WebSocket(Box<WsRecord>),
    /// A tag, note or session change.
    Annotate(Annotation),
    /// A row for the audit log.
    Audit(Box<AuditEvent>),
}

impl Record {
    /// The flow this record is for; `None` for an audit event.
    #[must_use]
    pub const fn flow(&self) -> Option<FlowId> {
        match self {
            Self::FlowUpdate(r) => Some(r.flow),
            Self::Head(r) => Some(r.flow),
            Self::BodyChunk(r) => Some(r.flow),
            Self::Body(r) => Some(r.flow),
            Self::MessageDone(r) => Some(r.flow),
            Self::FlowEnd(r) => Some(r.flow),
            Self::WebSocket(r) => Some(r.flow),
            Self::Annotate(r) => Some(r.flow),
            Self::Audit(_) => None,
        }
    }

    /// What the record counts against the queue's byte bound: its payload
    /// bytes plus [`RECORD_OVERHEAD`]. Cheap: sums lengths, copies nothing.
    #[must_use]
    pub fn cost(&self) -> usize {
        RECORD_OVERHEAD
            + match self {
                Self::FlowUpdate(r) => r.connection.as_deref().map_or(0, connection_cost),
                Self::Head(r) => r.raw_head.len() + r.headers.blob_len() + 32 * r.anomalies.len(),
                Self::BodyChunk(r) => r.bytes.len(),
                Self::Body(r) => {
                    r.content.cost() + r.trailers.as_ref().map_or(0, Headers::blob_len)
                }
                Self::MessageDone(_) => 0,
                Self::FlowEnd(r) => r.error.as_ref().map_or(0, String::len),
                Self::WebSocket(r) => {
                    r.payload.cost() + r.received_payload.as_ref().map_or(0, |p| p.content.cost())
                }
                Self::Annotate(r) => r.change.cost(),
                Self::Audit(r) => {
                    r.command.len()
                        + r.client.len()
                        + r.args.len()
                        + r.reason.as_ref().map_or(0, String::len)
                }
            }
    }
}

fn connection_cost(facts: &ConnectionFacts) -> usize {
    facts
        .server_tls
        .as_ref()
        .map_or(0, |tls| tls.chain.iter().map(|c| c.0.len()).sum::<usize>())
        + 256
}

/// Changes to a live flow. `None` fields are left as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowUpdate {
    /// The flow.
    pub flow: FlowId,
    /// The destination, once known.
    pub destination: Option<Destination>,
    /// The connection facts, replacing the stored ones (server address and
    /// TLS arrive after the start). Boxed: they are large and rarely sent.
    pub connection: Option<Box<ConnectionFacts>>,
    /// A new provenance (an edit makes a relayed request originated).
    pub provenance: Option<Provenance>,
    /// `live` or `intercepted`; a final state goes in [`FlowEnd`].
    pub state: Option<FlowState>,
    /// The flow upgraded to WebSocket: it now has a (possibly empty) message
    /// list. Sent when the upgrade is accepted, before any [`WsRecord`], so
    /// a WebSocket flow that carried no message is still one (decision of
    /// bn-1jv: an empty list round-trips as `Some(vec![])`). Never unset.
    pub websocket: bool,
    /// The request protocol, when newly known.
    pub http_version: Option<FlowHttpVersion>,
    /// The request's stream id, when newly known.
    pub h2_stream: Option<u32>,
}

impl FlowUpdate {
    /// An update that changes nothing yet.
    #[must_use]
    pub const fn new(flow: FlowId) -> Self {
        Self {
            flow,
            destination: None,
            connection: None,
            provenance: None,
            state: None,
            websocket: false,
            http_version: None,
            h2_stream: None,
        }
    }
}

/// A start line as parsed, or nothing when it could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    /// A request line.
    Request(RequestLine),
    /// A status line.
    Status(StatusLine),
    /// It did not parse; `raw_head` holds what arrived.
    Unparsed,
}

/// A message head: everything about a message except its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageHead {
    /// The flow.
    pub flow: FlowId,
    /// Which message.
    pub kind: MessageKind,
    /// The start line.
    pub line: StartLine,
    /// Header fields in order.
    pub headers: Headers,
    /// The head exactly as received or written.
    pub raw_head: Vec<u8>,
    /// Oddities found while parsing.
    pub anomalies: Vec<Anomaly>,
    /// First byte.
    pub started_at: OffsetDateTime,
    /// Head complete.
    pub headers_done_at: Option<OffsetDateTime>,
}

impl MessageHead {
    /// The head of a request (`kind` is [`MessageKind::Request`] or
    /// [`MessageKind::RequestSent`]).
    #[must_use]
    pub fn from_request(flow: FlowId, kind: MessageKind, request: &Request) -> Self {
        Self {
            flow,
            kind,
            line: request
                .line
                .clone()
                .map_or(StartLine::Unparsed, StartLine::Request),
            headers: request.headers.clone(),
            raw_head: request.raw_head.as_bytes().to_vec(),
            anomalies: request.anomalies.clone(),
            started_at: request.timing.start,
            headers_done_at: request.timing.headers_done,
        }
    }

    /// The head of a response (`kind` is [`MessageKind::Response`] or
    /// [`MessageKind::ResponseSent`]).
    #[must_use]
    pub fn from_response(flow: FlowId, kind: MessageKind, response: &Response) -> Self {
        Self {
            flow,
            kind,
            line: response
                .line
                .clone()
                .map_or(StartLine::Unparsed, StartLine::Status),
            headers: response.headers.clone(),
            raw_head: response.raw_head.as_bytes().to_vec(),
            anomalies: response.anomalies.clone(),
            started_at: response.timing.start,
            headers_done_at: response.timing.headers_done,
        }
    }
}

/// Bytes of a streamed body, appended in order to the message's open body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyChunk {
    /// The flow.
    pub flow: FlowId,
    /// Which message.
    pub kind: MessageKind,
    /// The bytes (transfer coding removed, content coding kept).
    pub bytes: Vec<u8>,
}

/// Where a body's captured bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyContent {
    /// The [`BodyChunk`] records sent before this one (none: an empty body).
    Chunks,
    /// All of it, here.
    Bytes(Vec<u8>),
    /// Already in the store (a replay reusing a captured body): the hash and
    /// its length. The `blobs` row must exist.
    Stored {
        /// The hash.
        hash: BodyHash,
        /// Its length in bytes.
        len: u64,
    },
}

impl BodyContent {
    const fn cost(&self) -> usize {
        match self {
            Self::Chunks | Self::Stored { .. } => 0,
            Self::Bytes(bytes) => bytes.len(),
        }
    }
}

/// The end of a message that has no body section (HEAD, 204, 304).
///
/// It is the only record that carries such a message's end time. A message
/// with a body ends with [`BodyEnd`] instead. Sent at most once per message,
/// after its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageDone {
    /// The flow.
    pub flow: FlowId,
    /// Which message.
    pub kind: MessageKind,
    /// When the message ended.
    pub done_at: OffsetDateTime,
}

/// The end of a message body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyEnd {
    /// The flow.
    pub flow: FlowId,
    /// Which message.
    pub kind: MessageKind,
    /// The captured bytes.
    pub content: BodyContent,
    /// Bytes seen on the wire, when known (teapot-core `Body::observed_len`).
    pub observed_len: Option<u64>,
    /// Whether the captured bytes are the whole body.
    pub completeness: Completeness,
    /// Buffered or streamed.
    pub delivery: Delivery,
    /// Body complete (or ended).
    pub done_at: Option<OffsetDateTime>,
    /// Trailer fields, when there was a trailer section.
    pub trailers: Option<Headers>,
}

impl BodyEnd {
    /// The body of a message from the flow model. `None` when its content is
    /// a [`BodyRef`] variant this build does not know.
    #[must_use]
    pub fn from_body(
        flow: FlowId,
        kind: MessageKind,
        body: &Body,
        done_at: Option<OffsetDateTime>,
        trailers: Option<Headers>,
    ) -> Option<Self> {
        let content = match &body.content {
            BodyRef::Bytes(bytes) => BodyContent::Bytes(bytes.as_bytes().to_vec()),
            BodyRef::Hash(hash) => BodyContent::Stored {
                hash: *hash,
                len: body.captured_len,
            },
            _ => return None,
        };
        Some(Self {
            flow,
            kind,
            content,
            observed_len: body.observed_len,
            completeness: body.completeness,
            delivery: body.delivery,
            done_at,
            trailers,
        })
    }
}

/// The end of a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEnd {
    /// The flow.
    pub flow: FlowId,
    /// The final state ([`FlowState::is_final`]).
    pub state: FlowState,
    /// Last byte of the flow.
    pub ended_at: OffsetDateTime,
    /// Why it ended in `error` or `malformed`.
    pub error: Option<String>,
    /// A relayed tunnel's byte counts.
    pub tunnel: Option<TunnelSummary>,
}

/// A WebSocket message (bn-qap). Also marks the flow as a WebSocket flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRecord {
    /// The flow.
    pub flow: FlowId,
    /// Position from 0.
    pub seq: u64,
    /// Which way.
    pub direction: WsDirection,
    /// Opcode.
    pub opcode: WsOpcode,
    /// When the relay finished reading it.
    pub at: OffsetDateTime,
    /// The payload bytes ([`BodyContent::Chunks`] is not valid here).
    pub payload: BodyContent,
    /// Bytes seen, when known.
    pub observed_len: Option<u64>,
    /// Whether the payload is whole.
    pub completeness: Completeness,
    /// Buffered or streamed.
    pub delivery: Delivery,
    /// Whether the message was relayed, edited, injected or dropped.
    pub provenance: WsProvenance,
    /// The separately captured original payload for an edited message.
    pub received_payload: Option<WsPayload>,
    /// How it was compressed as received, when known.
    pub compression: Option<WsCompression>,
    /// Payload bytes on the wire as received, when known.
    pub wire_len: Option<u64>,
}

/// Body bytes and capture facts of a received WebSocket payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsPayload {
    /// Captured bytes or an existing blob.
    pub content: BodyContent,
    /// Bytes seen, when known.
    pub observed_len: Option<u64>,
    /// Whether the payload is whole.
    pub completeness: Completeness,
    /// Buffered or streamed.
    pub delivery: Delivery,
}

impl WsPayload {
    fn from_body(body: &Body) -> Option<Self> {
        let content = match &body.content {
            BodyRef::Bytes(bytes) => BodyContent::Bytes(bytes.as_bytes().to_vec()),
            BodyRef::Hash(hash) => BodyContent::Stored {
                hash: *hash,
                len: body.captured_len,
            },
            _ => return None,
        };
        Some(Self::with_content(body, content))
    }

    const fn with_content(body: &Body, content: BodyContent) -> Self {
        Self {
            content,
            observed_len: body.observed_len,
            completeness: body.completeness,
            delivery: body.delivery,
        }
    }
}

impl WsRecord {
    /// Builds the record from an owned message, moving its inline payload
    /// into the queue.
    #[must_use]
    pub fn from_owned_message(flow: FlowId, mut message: WsMessage) -> Option<Self> {
        let BodyRef::Bytes(bytes) = &mut message.payload.content else {
            return Self::from_message(flow, &message);
        };
        let content = BodyContent::Bytes(std::mem::take(&mut bytes.0));
        let payload = WsPayload::with_content(&message.payload, content);
        Self::with_payload(flow, &message, payload)
    }

    /// The record for a message from the flow model. `None` when its payload
    /// is a [`BodyRef`] variant this build does not know.
    #[must_use]
    pub fn from_message(flow: FlowId, message: &WsMessage) -> Option<Self> {
        let payload = WsPayload::from_body(&message.payload)?;
        Self::with_payload(flow, message, payload)
    }

    fn with_payload(flow: FlowId, message: &WsMessage, payload: WsPayload) -> Option<Self> {
        let received_payload = match &message.received_payload {
            Some(body) => Some(WsPayload::from_body(body)?),
            None => None,
        };
        Some(Self {
            flow,
            seq: message.seq,
            direction: message.direction,
            opcode: message.opcode,
            at: message.at,
            payload: payload.content,
            observed_len: payload.observed_len,
            completeness: payload.completeness,
            delivery: payload.delivery,
            provenance: message.provenance,
            received_payload,
            compression: message.compression,
            wire_len: message.wire_len,
        })
    }
}

/// A change to a flow's annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    /// The flow.
    pub flow: FlowId,
    /// The change.
    pub change: AnnotationChange,
}

/// One annotation change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnotationChange {
    /// Add a tag (no effect when present).
    AddTag(String),
    /// Remove a tag (no effect when absent).
    RemoveTag(String),
    /// Set or clear the note.
    Note(Option<String>),
    /// Set or clear the session name.
    Session(Option<String>),
    /// bn-wef0: the job the flow was sent for (`flows.job`, schema version
    /// 6): a crawl, `authz compare` or macro step sent through the replay
    /// client with a job id. Ids are positive; `0` is not stored.
    Job(u64),
}

impl AnnotationChange {
    fn cost(&self) -> usize {
        match self {
            Self::AddTag(text) | Self::RemoveTag(text) => text.len(),
            Self::Note(text) | Self::Session(text) => text.as_ref().map_or(0, String::len),
            Self::Job(_) => 8,
        }
    }
}

/// One row of the `events` audit table (plan 13). Built by the registry's
/// audit middleware (bn-3je, `crate::audit`); the writer only stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// When the request was accepted.
    pub at: OffsetDateTime,
    /// Dotted command name.
    pub command: String,
    /// Client kind (`cli`, `tui`, `lua`, `socket`, `engine`).
    pub client: String,
    /// The transport's client identifier.
    pub client_id: Option<String>,
    /// Arguments as a JSON object text, secrets as references.
    pub args: String,
    /// Destructive level 1 to 3.
    pub destructive: u8,
    /// `none`, `yes` or `typed`.
    pub confirmation: String,
    /// Pass ID and digest in force.
    pub pass: Option<(String, String)>,
    /// Exit code 0 to 4.
    pub exit_code: u8,
    /// Stable reason of a failure or refusal.
    pub reason: Option<String>,
}

/// Nanoseconds since the Unix epoch, the store's time column form, saturating
/// outside the `i64` range (years before 1678 or after 2262).
#[must_use]
pub fn to_nanos(at: OffsetDateTime) -> i64 {
    let nanos = at.unix_timestamp_nanos();
    i64::try_from(nanos).unwrap_or(if nanos < 0 { i64::MIN } else { i64::MAX })
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{HttpVersion, Timing, WireBytes};

    use super::*;

    fn request() -> Request {
        let mut headers = Headers::default();
        headers.push("Host", "example.com");
        Request {
            line: Some(RequestLine {
                method: WireBytes::from(&b"GET"[..]),
                target: WireBytes::from(&b"/a?b"[..]),
                version: HttpVersion::Http11,
            }),
            headers,
            body: Some(Body::complete_bytes(b"hello".to_vec())),
            trailers: None,
            raw_head: WireBytes::from(&b"GET /a?b HTTP/1.1\r\nHost: example.com\r\n\r\n"[..]),
            anomalies: Vec::new(),
            timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
        }
    }

    #[test]
    fn built_from_the_flow_model() {
        let req = request();
        let head = MessageHead::from_request(FlowId(3), MessageKind::Request, &req);
        assert!(matches!(head.line, StartLine::Request(_)));
        assert_eq!(head.raw_head, req.raw_head.as_bytes());
        let body = req.body.as_ref().expect("body");
        let end = BodyEnd::from_body(FlowId(3), MessageKind::Request, body, None, None)
            .expect("known content");
        assert_eq!(end.content, BodyContent::Bytes(b"hello".to_vec()));
        assert_eq!(end.observed_len, Some(5));
        assert!(Record::Body(Box::new(end)).cost() >= RECORD_OVERHEAD + 5);
    }

    #[test]
    fn kinds() {
        assert_eq!(
            MessageKind::ALL.map(MessageKind::as_str),
            ["request", "request_sent", "response", "response_sent"]
        );
        assert!(MessageKind::RequestSent.is_request());
        assert!(!MessageKind::RequestSent.is_received());
        assert!(MessageKind::Response.is_received());
    }

    #[test]
    fn nanos_saturate() {
        assert_eq!(to_nanos(OffsetDateTime::UNIX_EPOCH), 0);
        let far = OffsetDateTime::UNIX_EPOCH + time::Duration::days(365 * 400);
        assert_eq!(to_nanos(far), i64::MAX);
    }
}
