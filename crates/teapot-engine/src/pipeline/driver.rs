//! The flow driver: one exchange (a request and its response) through every
//! phase, in order, sans-I/O.
//!
//! # Contract with the proxy loop (bn-2g9)
//!
//! The loop owns the sockets and the two `MessageReader`s. It creates one
//! [`Exchange`] per request, then repeatedly asks [`Exchange::wants`] what to
//! deliver next, delivers it with [`Exchange::handle`], and performs the
//! returned [`Action`]s in order:
//!
//! | [`Want`] | Deliver |
//! |---|---|
//! | `Request` | the next event from the client's reader ([`Input::Request`]) |
//! | `Connection` | the outcome of the dial it was asked for ([`Input::Connected`] or [`Input::ConnectFailed`]) |
//! | `Response` | the next event from the server's reader ([`Input::Response`]), or [`Input::UpstreamClosed`] when the server closed and `close()` had nothing to report |
//! | `RequestOrResponse` | whichever comes first: a streamed request body is being forwarded, and the server may answer early (an interim `100`, or a final response that cuts the upload short) |
//! | `Nothing` | the exchange finished: the last action was [`Action::Finish`] |
//!
//! | `Decision` | the intercept queue's decision ([`Input::Decision`]) on the message held by the last [`Action::Hold`] (bn-1he); the client is watched meanwhile, and [`Input::ClientGone`] ends the flow `interrupted` |
//! | `HookReply` | the reply ([`Input::HookReply`]) to the Lua hook call of the last [`Action::CallHook`] (bn-39op): `HookSend::call`, which waits at most the hook deadline |
//!
//! While the response prefix phase holds a response (bn-175c, a stage's
//! `Stage::response_prefix`), `Response` also takes [`Input::PrefixDeadline`],
//! which the loop delivers when [`Exchange::prefix_wait_left`] runs out with
//! no server event. The held body pieces are then forwarded or buffered in
//! the order they came, as if never held.
//!
//! [`Input::ClientGone`] and [`Input::Abort`] may be delivered at any time
//! (the loop watches the client for the whole upstream wait, plan 5.4). An
//! input that does not fit the current phase is a bug in the caller; the
//! exchange then fails closed (state `error`, both connections closed),
//! never forwards, and never panics.
//!
//! Actions: [`Action::Capture`] goes to the flow's `capture::FlowRecorder`
//! before the next action is performed (that is the backpressure);
//! [`Action::Dial`] asks for an upstream connection to a destination the gate
//! allowed; [`Action::WriteUpstream`] and [`Action::WriteClient`] are bytes to
//! write; [`Action::Finish`] says what to do with each connection after.
//!
//! # The order, by construction
//!
//! request headers phase → request body phase (buffered, or streamed) →
//! gate → dial → send → response headers phase → response body phase →
//! finish. The phases are the states of one private state machine and the
//! transitions are written once, here: the only way to an
//! [`Action::Dial`] is [`Exchange::gate_and_dial`], which runs the gate on
//! the final request first, and the only states that write upstream are
//! entered from a successful connection, which only a dial leads to. So
//! nothing reaches the upstream before the gate allowed it, whatever the
//! inputs (property-tested in `tests`).
//!
//! # Early exits
//!
//! - **Local reply** from a stage: written to the client; the request is not
//!   sent (headers or body phase), or the server's response is replaced.
//! - **Refusal** by the gate (or by the connector's address check): `403`
//!   naming the reason, flow `error`, the upstream never dialled.
//! - **Abort** by a stage: nothing written, both connections closed.
//! - **Hold** by a stage in a body phase (the intercept queue, bn-1he): the
//!   flow is recorded `intercepted`, [`Action::Hold`] hands the loop the
//!   message, and the exchange waits for [`Input::Decision`]. Forwarded or
//!   edited, it goes on from the stage after the one that held (an edited
//!   request is compared with the request as received like any stage's
//!   edit, so it turns originated and the gate checks it); dropped, a held
//!   request gets a local `502` and a held response closes both connections.
//! - **Hook call** by the Lua stage in a body phase (bn-39op) or a headers
//!   phase (bn-s57n): not an exit, a wait of at most the hook deadline.
//!   [`Action::CallHook`] hands the loop the call, the exchange waits for
//!   [`Input::HookReply`], applies it on the working message (an edit is
//!   compared with the message as received like any stage's), and goes on
//!   from the stage after the Lua stage. The reply may itself answer
//!   locally, refuse, abort or hold (a hold only in a body phase); in a
//!   headers phase it may ask for the body to be streamed, which the
//!   buffer-or-stream decision after the last headers stage honours.
//! - **Malformed request** (ambiguous framing, a head over a limit, a body
//!   whose chunked framing broke, a head the serializer will not write):
//!   `400` (`431` for a head over a limit), flow `malformed`, nothing
//!   forwarded, connection closed (plan 6.2).
//! - **Malformed response**: `502`, flow `malformed`.
//!
//! Owner: bn-3ad.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;

use teapot_core::codec::body::{End, Interrupted, Malformed};
use teapot_core::codec::event::Event;
use teapot_core::codec::framing::Framing;
use teapot_core::codec::head::{Head, HeadOverLimit};
use teapot_core::codec::serialize::{
    BodyWriter, Forwarding, Message, NextHop, OutFraming, Persistence, Start, WrittenHead,
    write_buffered, write_head,
};
use teapot_core::flow::{
    Body, Completeness, ConnectionFacts, Delivery, Destination, FlowState, Headers, HttpVersion,
    Request, RequestLine, Response, ServerTls, StatusLine, Timing, WireBytes,
};
use teapot_store::record::{BodyContent, FlowStart, MessageKind};
use time::OffsetDateTime;

use super::body_phase::{
    BodyBuffer, request_edit, request_streamed_tags, response_streamed_tags, run_request_body,
    run_response_body,
};
use super::capture::{BodyRecord, CaptureEvent, FlowChange, FlowFinal};
use super::gate::{GateQuery, GateVerdict, OFF_PASS_TAG, Refusal, RequestGate};
use super::headers_phase::{
    BodyLimits, BodyPlan, StreamReason, asks_close, destination_of, request_plan, response_plan,
    run_request_finalizers, run_request_headers, run_response_headers, value_is,
};
use super::provenance::FlowProvenance;
use super::stage::{LocalReply, PrefixWant, StageOutcome, Stages};
use crate::clock::SharedClock;
use crate::intercept::queue::{Decided, Decision, Direction, Hold, Snapshot};
use crate::lua::stage::{HookResume, HookSend, HookWait};
use crate::relay::local_reply;
use teapot_lua::handoff::HookReply;

/// Tag on a flow whose body was streamed although a stage wanted it whole:
/// the body stages did not run (plan 6.5).
pub const BODY_STAGES_SKIPPED_TAG: &str = "body-stages-skipped";

/// Everything an exchange needs, fixed when it starts.
#[derive(Clone)]
pub struct ExchangeParts {
    /// The engine's clock (timestamps).
    pub clock: SharedClock,
    /// The client connection's facts.
    pub facts: ConnectionFacts,
    /// Provenance, decided by its constructor.
    pub provenance: FlowProvenance,
    /// The stages to run; empty forwards everything unchanged.
    pub stages: Stages,
    /// The pass and scope decision (`gate::UnboundGate` with no pass).
    pub gate: Arc<dyn RequestGate>,
    /// Buffer limit and capture cap.
    pub limits: BodyLimits,
    /// Origin or upstream proxy.
    pub next_hop: NextHop,
    /// When the request's first byte arrived.
    pub started_at: OffsetDateTime,
    /// bn-32o40: set for a client that must never hold a cookie (a browser
    /// visit's): every response head and trailer section written to it
    /// loses its `Set-Cookie` and `Set-Cookie2` (`super::client_cookies`).
    pub client_cookies: Option<Arc<super::client_cookies::ClientCookies>>,
}

impl std::fmt::Debug for ExchangeParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeParts")
            .field("provenance", &self.provenance)
            .field("stages", &self.stages)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Something for the exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// The next event of the client's request reader.
    Request(Event),
    /// The upstream connection asked for is open.
    Connected(Upstream),
    /// An upstream HTTP/2 open ended after the request may have been emitted.
    H2OpenInterrupted {
        /// The checked upstream connection.
        upstream: Box<Upstream>,
        /// The flow's error text.
        reason: String,
    },
    /// The upstream connection could not be opened.
    ConnectFailed(ConnectFailure),
    /// The next event of the server's response reader.
    Response(Event),
    /// The server closed between messages: no response at all.
    UpstreamClosed,
    /// The client went away.
    ClientGone,
    /// The intercept queue decided about the held message (bn-1he).
    Decision(Box<Decided>),
    /// The reply to the last [`Action::CallHook`] (bn-39op).
    HookReply(Box<HookReply>),
    /// The prefix phase's wait ran out ([`Exchange::prefix_wait_left`],
    /// bn-175c): the body bytes held so far go to the stages and the
    /// response goes on. Ignored in any other phase.
    PrefixDeadline,
    /// Stop now (timeout, shutdown). The reply, if any, is written only when
    /// the client has received nothing yet.
    Abort {
        /// The flow's error text.
        reason: String,
        /// What to tell the client (a `504` for an upstream timeout).
        reply: Option<LocalReply>,
    },
}

/// An open upstream connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// The address connected to (checked by the connector's gate).
    pub server_addr: SocketAddr,
    /// TLS to the server, when the destination is https.
    pub server_tls: Option<ServerTls>,
    /// The gate admitted the address with a pass attached but no
    /// destination: relayed off-pass (`pass.relay = "allow"`). The flow is
    /// tagged [`OFF_PASS_TAG`] (bn-nto).
    pub off_pass: bool,
}

/// Why no upstream connection was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectFailure {
    /// The connector's per-address gate refused (hallpass, bn-3e1).
    Refused(Refusal),
    /// Resolving, connecting or TLS failed.
    Failed(String),
}

/// What the proxy loop does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Hand this to the flow's recorder.
    Capture(CaptureEvent),
    /// Open (or take from the pool) a connection for this request.
    Dial(Box<DialRequest>),
    /// Write these bytes to the server.
    WriteUpstream {
        /// The bytes, framing included.
        bytes: Vec<u8>,
        /// Where request body data sits in `bytes` (empty for none): the
        /// proxy loop records as sent only the body bytes it wrote
        /// (bn-1mko). Body data of one write is always contiguous: a whole
        /// buffered body after its head, or one piece (inside its chunk
        /// framing when chunked).
        body: Range<usize>,
    },
    /// Finish the streaming request on the HTTP/2 upstream leg.
    FinishUpstreamH2(Option<Headers>),
    /// Write these bytes to the client.
    WriteClient(Vec<u8>),
    /// Put the message in the intercept queue and wait for its decision
    /// ([`Want::Decision`], bn-1he).
    Hold(Box<HoldRequest>),
    /// Send this Lua hook call and wait for its reply ([`Want::HookReply`],
    /// bn-39op): [`HookSend::call`], at most the hook deadline.
    CallHook(Box<HookSend>),
    /// The exchange is over.
    Finish(Finish),
}

/// A message a stage held (bn-1he): the queue to wait in and the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRequest {
    /// What the stage asked for.
    pub hold: Hold,
    /// The message as it stands.
    pub snapshot: Snapshot,
}

/// A connection the gate allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialRequest {
    /// Where.
    pub destination: Destination,
    /// The method of the request as it will be sent, exact case: the
    /// response reader needs it (`MessageReader::responses`).
    pub method: Vec<u8>,
    /// Exact applied record plus its live manager. The connector must select
    /// the same backend, then the wire owner acquires its emission lease
    /// before credential-bearing request bytes are written.
    pub clearance: Option<crate::clearance::EmissionAuthorization>,
}

/// How an exchange ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finish {
    /// The flow's final state.
    pub state: FlowState,
    /// What to do with the client connection.
    pub client: After,
    /// What to do with the upstream connection, if one was opened.
    pub upstream: After,
}

/// A connection's fate after an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum After {
    /// Read the next request (client) or return it to the pool (upstream).
    Reuse,
    /// Close it.
    Close,
    /// The protocol switched (`101`): hand both connections to the relay for
    /// that protocol (bn-qap), with the readers' read-ahead.
    Tunnel,
}

/// What the exchange waits for (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Want {
    /// The next client event.
    Request,
    /// The dial's outcome.
    Connection,
    /// The next server event.
    Response,
    /// Either, whichever comes first.
    RequestOrResponse,
    /// The intercept queue's decision on the held message (bn-1he).
    Decision,
    /// The reply to the Lua hook call asked for (bn-39op).
    HookReply,
    /// Nothing: finished.
    Nothing,
}

/// What to do once connected.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OnConnect {
    /// Write the buffered request (head and body).
    SendBuffered,
    /// Write the head and these first body bytes, then stream the rest.
    Stream { prefix: Vec<u8> },
}

#[derive(Debug)]
enum Phase {
    ReqHead,
    ReqFraming,
    ReqBuffer(BodyBuffer),
    AwaitConnect(OnConnect),
    ReqStream(BodyWriter),
    RespHead,
    RespFraming,
    /// bn-175c: the first body pieces held for the stages' prefix.
    RespPrefix(PrefixHold),
    RespBuffer(ResponseBuffer),
    RespStream(ResponseStream),
    /// Held by a stage (bn-1he), waiting for [`Input::Decision`].
    Held(HeldAt),
    /// Waiting for a Lua hook call's reply (bn-39op), [`Input::HookReply`].
    Hooked(HookedAt),
    Done,
}

/// Where a hook call was made, and what applying its reply needs.
#[derive(Debug)]
enum HookedAt {
    /// In the request headers phase, by the stage at `at`; `stream` is
    /// whether a stage asked to stream so far (bn-s57n).
    RequestHeaders {
        at: usize,
        stream: bool,
        resume: Box<HookResume>,
    },
    /// In the response headers phase. As `RequestHeaders`.
    ResponseHeaders {
        at: usize,
        stream: bool,
        resume: Box<HookResume>,
    },
    /// In the request body phase, by the stage at `at`.
    Request { at: usize, resume: Box<HookResume> },
    /// In the response body phase, by the stage at `at`, with the working
    /// body.
    Response {
        at: usize,
        body: Option<Vec<u8>>,
        resume: Box<HookResume>,
    },
}

/// Where an exchange was held, and what it needs to go on.
#[derive(Debug)]
enum HeldAt {
    /// In the request body phase; the stages from `next` run on resume.
    Request { next: usize },
    /// In the response body phase, with the working body.
    Response { next: usize, body: Option<Vec<u8>> },
}

/// The response body pieces held for the prefix phase (bn-175c): the events
/// as read, in order, replayed unchanged once the stages saw the prefix.
#[derive(Debug)]
struct PrefixHold {
    want: PrefixWant,
    /// The clock's monotonic reading when the hold began.
    since: std::time::Duration,
    events: Vec<Event>,
    /// Body bytes in `events`.
    held: usize,
}

#[derive(Debug)]
struct ResponseBuffer {
    body: BodyBuffer,
    run_stages: bool,
}

#[derive(Debug)]
struct ResponseStream {
    writer: BodyWriter,
    /// The last fixed-length octet is also the HTTP/1.0 completion signal.
    held: Option<u8>,
}

/// Byte counts of one streamed body.
#[derive(Debug, Clone, Copy, Default)]
struct Streamed {
    /// Body offset where streaming began.
    from: u64,
    /// Bytes seen.
    observed: u64,
    /// Bytes captured (at most the cap).
    captured: u64,
}

impl Streamed {
    const EMPTY: Self = Self {
        from: 0,
        observed: 0,
        captured: 0,
    };
}

/// One exchange through the pipeline (module docs).
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one exchange, each read in a different place"
)]
pub struct Exchange {
    parts: ExchangeParts,
    /// A stop cut this exchange after originated bytes were written (set by
    /// [`Exchange::note_originated_written`]): the abort is `interrupted`.
    originated_written: bool,
    phase: Phase,
    out: Vec<Action>,
    // Request.
    /// True once the flow's start was emitted; no other capture comes before it.
    flow_started: bool,
    /// Binding evidence for clearance identity applied at finalization.
    clearance_applied: Option<crate::clearance::EmissionAuthorization>,
    received: Option<Request>,
    received_body: Option<Vec<u8>>,
    working: Option<Request>,
    working_body: Option<Vec<u8>>,
    original_destination: Option<Destination>,
    destination: Option<Destination>,
    /// The destination the store was told last.
    recorded_destination: Option<Destination>,
    request_framing: Option<Framing>,
    request_stream: Streamed,
    request_done: bool,
    /// bn-1x3zm: why the request body, as the client framed it, cannot be
    /// rebuilt unchanged by a backend that re-encodes it (chunk extensions,
    /// trailers); set when the body ends.
    body_not_rebuildable: Option<&'static str>,
    /// bn-16w2u: why the request was refused for it.
    backend_refusal: Option<&'static str>,
    sent_request: Option<Request>,
    sent_trailers: Option<Headers>,
    client_asked_close: bool,
    // Response.
    received_response: Option<Response>,
    working_response: Option<Response>,
    response_framing: Option<Framing>,
    response_stream: Streamed,
    response_sent_stream: Streamed,
    // Bookkeeping.
    tags: Vec<String>,
    /// bn-2iph: the classify stage's verdict on the response, if any.
    challenge: Option<teapot_core::challenge::Challenge>,
    tags_sent: usize,
    connected: bool,
    client_written: bool,
    /// An interim `1xx` was forwarded; its framing and end come next.
    in_interim: bool,
    /// bn-1he: the intercept queue resumed the request with an edit.
    intercept_edited: bool,
    /// A materially changed intercepted request awaits an upstream write.
    intercept_request_changed: bool,
    /// The exact Host value the operator changed, if still present at the gate.
    intercept_host_edit: Option<Vec<u8>>,
    /// bn-175c: the body prefix held for the response headers stages.
    response_prefix: Option<Vec<u8>>,
    /// bn-175c: inputs held by the prefix phase, delivered in order once
    /// the response is in its body phase again.
    queued: VecDeque<Input>,
    /// bn-arg6: reverse mode's route (`crate::modes::reverse`): where every
    /// request goes, in place of what it names.
    reverse: Option<Arc<crate::modes::reverse::ReverseRoute>>,
    h2_stream: Option<u32>,
    h2_upstream: bool,
}

impl Exchange {
    /// bn-arg6: the exchange of a reverse listener (`crate::modes::reverse`):
    /// the request goes to `route`'s target, with its `Host`, whatever it
    /// names; `None` changes nothing.
    #[must_use]
    pub fn with_reverse(mut self, route: Option<Arc<crate::modes::reverse::ReverseRoute>>) -> Self {
        self.reverse = route;
        self
    }
    /// The incoming leg is an HTTP/2 stream.
    #[must_use]
    pub(crate) const fn with_h2_stream(mut self, stream_id: Option<u32>) -> Self {
        self.h2_stream = stream_id;
        self
    }

    /// A new exchange, waiting for the request head.
    #[must_use]
    pub const fn new(parts: ExchangeParts) -> Self {
        Self {
            parts,
            originated_written: false,
            phase: Phase::ReqHead,
            out: Vec::new(),
            flow_started: false,
            clearance_applied: None,
            received: None,
            received_body: None,
            working: None,
            working_body: None,
            original_destination: None,
            destination: None,
            recorded_destination: None,
            request_framing: None,
            request_stream: Streamed::EMPTY,
            request_done: false,
            body_not_rebuildable: None,
            backend_refusal: None,
            sent_request: None,
            sent_trailers: None,
            client_asked_close: false,
            received_response: None,
            working_response: None,
            response_framing: None,
            response_stream: Streamed::EMPTY,
            response_sent_stream: Streamed::EMPTY,
            tags: Vec::new(),
            challenge: None,
            tags_sent: 0,
            connected: false,
            client_written: false,
            in_interim: false,
            intercept_edited: false,
            intercept_request_changed: false,
            intercept_host_edit: None,
            response_prefix: None,
            queued: VecDeque::new(),
            reverse: None,
            h2_stream: None,
            h2_upstream: false,
        }
    }

    /// What to deliver next.
    #[must_use]
    pub const fn wants(&self) -> Want {
        match self.phase {
            Phase::ReqHead | Phase::ReqFraming | Phase::ReqBuffer(_) => Want::Request,
            Phase::AwaitConnect(_) => Want::Connection,
            Phase::ReqStream(_) => Want::RequestOrResponse,
            Phase::RespHead
            | Phase::RespFraming
            | Phase::RespPrefix(_)
            | Phase::RespBuffer(_)
            | Phase::RespStream(_) => Want::Response,
            Phase::Held(_) => Want::Decision,
            Phase::Hooked(_) => Want::HookReply,
            Phase::Done => Want::Nothing,
        }
    }

    /// True when the intercept queue resumed the request with an edit
    /// (bn-1he: the proxy loop admits it as `WorkKind::InterceptResume`).
    #[must_use]
    pub const fn intercept_edited(&self) -> bool {
        self.intercept_edited
    }

    /// The request as it will be sent, once its head phase ran (bn-2g9: the
    /// proxy loop asks the gate for a permit on it).
    #[must_use]
    pub const fn working_request(&self) -> Option<&Request> {
        self.working.as_ref()
    }

    /// How the HTTP/1 adapter will write the working request head.
    pub(crate) fn upstream_forwarding(&self, request: &Request) -> Forwarding {
        let framing = match &self.phase {
            Phase::AwaitConnect(OnConnect::SendBuffered) => {
                self.buffered_request_framing(request.trailers.as_ref())
            }
            _ => self.stream_request_framing(),
        };
        Forwarding {
            next_hop: self.parts.next_hop,
            persistence: request_persistence(request),
            framing,
        }
    }

    fn buffered_request_framing(&self, trailers: Option<&Headers>) -> OutFraming {
        if trailers.is_some_and(|t| !t.is_empty()) {
            return OutFraming::Chunked;
        }
        self.working_body.as_ref().map_or(
            OutFraming::NoBody {
                advertised_length: None,
            },
            |body| OutFraming::Length(body.len() as u64),
        )
    }

    const fn stream_request_framing(&self) -> OutFraming {
        match self.request_framing {
            // An H2 Content-Length constrains DATA octets but permits trailing
            // fields. Keep that length for admission and inbound validation.
            Some(Framing::FixedLength(_)) if self.h2_stream.is_some() => OutFraming::Chunked,
            Some(Framing::FixedLength(n)) => OutFraming::Length(n),
            Some(Framing::Chunked) => OutFraming::Chunked,
            _ => OutFraming::NoBody {
                advertised_length: None,
            },
        }
    }

    pub(crate) const fn use_h2_upstream(&mut self) {
        self.h2_upstream = true;
    }

    pub(crate) const fn upstream_buffers_body(&self) -> bool {
        matches!(self.phase, Phase::AwaitConnect(OnConnect::SendBuffered))
    }

    /// The request body the dial decision can read: `Some` when the body
    /// was buffered whole (an empty slice for none), `None` when it is
    /// streamed and not held (the job's wire boundary then fails closed).
    pub(crate) fn dial_request_body(&self) -> Option<&[u8]> {
        self.upstream_buffers_body()
            .then(|| self.working_body.as_deref().unwrap_or_default())
    }

    /// Records the upstream backend before the successful connection update.
    pub(crate) const fn set_upstream_backend(
        &mut self,
        backend: teapot_core::flow::connection::UpstreamBackend,
    ) {
        self.parts.facts.upstream_response_representation = match &backend {
            teapot_core::flow::connection::UpstreamBackend::Native => {
                teapot_core::flow::connection::ResponseRepresentation::PhysicalUpstream
            }
            teapot_core::flow::connection::UpstreamBackend::Impersonate => {
                teapot_core::flow::connection::ResponseRepresentation::ParsedRebuilt
            }
            _ => teapot_core::flow::connection::ResponseRepresentation::Unknown,
        };
        self.parts.facts.upstream_backend = Some(backend);
    }

    /// Records alternate-backend metadata before the successful connection update.
    pub(crate) fn set_upstream_impersonation(
        &mut self,
        profile: Option<String>,
        alpn: Option<Vec<u8>>,
    ) {
        self.parts.facts.upstream_request_rebuilt = profile.is_some();
        self.parts.facts.upstream_profile = profile;
        self.parts.facts.upstream_alpn = alpn.map(WireBytes);
    }

    /// bn-2xtfq: records the protocol an alternate backend's response came
    /// over, known only once its response head came, on the stored flow.
    #[cfg(feature = "impersonate")]
    pub(crate) fn record_upstream_alpn(&mut self, alpn: &[u8]) {
        if self
            .parts
            .facts
            .upstream_alpn
            .as_ref()
            .is_some_and(|known| known.as_bytes() == alpn)
        {
            return;
        }
        self.parts.facts.upstream_alpn = Some(WireBytes(alpn.to_vec()));
        if self.connected {
            self.capture(CaptureEvent::Update(Box::new(FlowChange {
                connection: Some(self.parts.facts.clone()),
                ..FlowChange::default()
            })));
        }
    }

    /// Where the request goes, once its head phase ran (bn-2nel: the
    /// `flow_error` and `websocket_message` hooks' flow).
    #[must_use]
    pub const fn destination(&self) -> Option<&Destination> {
        self.destination.as_ref()
    }

    /// The flow's tags so far (bn-2nel: the hooks' flow).
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// bn-16w2u: why the request's body was refused after the backend took
    /// its head; the proxy loop lists it in the job.
    pub(crate) const fn backend_refusal(&self) -> Option<&'static str> {
        self.backend_refusal
    }

    /// The classify stage's verdict on the response, once its headers
    /// stages ran (bn-2iph: a job's listener reports it to its job).
    #[must_use]
    pub const fn challenge(&self) -> Option<&teapot_core::challenge::Challenge> {
        self.challenge.as_ref()
    }

    /// The request as written upstream, once sent (bn-qap: the WebSocket
    /// handshake check after a `101`).
    #[must_use]
    pub const fn sent_request(&self) -> Option<&Request> {
        self.sent_request.as_ref()
    }

    /// The response head as received, once read (bn-qap).
    #[must_use]
    pub const fn received_response(&self) -> Option<&Response> {
        self.received_response.as_ref()
    }

    /// The flow's provenance as it stands.
    #[must_use]
    pub const fn provenance(&self) -> &FlowProvenance {
        &self.parts.provenance
    }

    /// Records that a stop cut this exchange after originated bytes were
    /// written: a following [`Input::Abort`] ends the flow `interrupted`
    /// (`stop.rs`, step 4), not `error`. Without any byte written the abort
    /// stays a refusal.
    pub const fn note_originated_written(&mut self) {
        self.originated_written = true;
    }

    /// While the prefix phase holds the response (bn-175c), how much longer
    /// it may hold it, on the engine's clock: the proxy loop delivers
    /// [`Input::PrefixDeadline`] when this passes with no server event.
    /// `None` in every other phase.
    #[must_use]
    pub fn prefix_wait_left(&self) -> Option<std::time::Duration> {
        match &self.phase {
            Phase::RespPrefix(hold) => {
                let spent = self.parts.clock.monotonic().saturating_sub(hold.since);
                Some(hold.want.wait.saturating_sub(spent))
            }
            _ => None,
        }
    }

    /// Delivers one input; returns the actions to perform, in order.
    pub fn handle(&mut self, input: Input) -> Vec<Action> {
        self.dispatch(input);
        // bn-175c: the inputs the prefix phase held go on in order once the
        // response is back in a body phase; a wait (a hook call, a hold)
        // keeps them for the input that ends it.
        while matches!(self.phase, Phase::RespBuffer(_) | Phase::RespStream(_))
            && let Some(next) = self.queued.pop_front()
        {
            self.dispatch(next);
        }
        if matches!(self.phase, Phase::Done) {
            self.queued.clear();
        }
        std::mem::take(&mut self.out)
    }

    fn dispatch(&mut self, input: Input) {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        match (phase, input) {
            (Phase::Done, _) => {}
            (phase, Input::PrefixDeadline) => match phase {
                Phase::RespPrefix(hold) => self.release_prefix(hold, None),
                other => self.phase = other,
            },
            (Phase::RespPrefix(hold), Input::Response(event)) => self.response_prefix(hold, event),
            (Phase::RespPrefix(hold), input @ (Input::Abort { .. } | Input::UpstreamClosed)) => {
                self.release_prefix(hold, Some(input));
            }
            (Phase::Held(_), Input::ClientGone) => self.client_gone_held(),
            (_, Input::ClientGone) => self.client_gone(),
            (Phase::Held(at), Input::Decision(decided)) => self.decided(at, *decided),
            (Phase::Hooked(at), Input::HookReply(reply)) => self.hook_replied(at, *reply),
            (phase, Input::Abort { reason, reply }) => self.abort(&phase, reason, reply),
            (Phase::ReqHead, Input::Request(event)) => self.request_head(event),
            (Phase::ReqFraming, Input::Request(Event::Framing(framing))) => {
                self.request_framing(framing);
            }
            (Phase::ReqBuffer(buffer), Input::Request(event)) => self.request_buffer(buffer, event),
            (Phase::AwaitConnect(next), Input::Connected(upstream)) => {
                self.connected(next, upstream);
            }
            (Phase::AwaitConnect(_), Input::H2OpenInterrupted { upstream, reason }) => {
                self.h2_open_interrupted(*upstream, reason);
            }
            (Phase::AwaitConnect(_), Input::ConnectFailed(failure)) => {
                self.connect_failed(failure);
            }
            (Phase::ReqStream(writer), Input::Request(event)) => self.request_stream(writer, event),
            (Phase::ReqStream(writer), Input::Response(event)) => {
                self.early_response(writer, event);
            }
            (Phase::RespHead, Input::Response(event)) => self.response_head(event),
            (Phase::RespFraming, Input::Response(Event::Framing(framing))) => {
                self.response_framing(framing);
            }
            (Phase::RespBuffer(buffer), Input::Response(event)) => {
                self.response_buffer(buffer, event);
            }
            (Phase::RespStream(writer), Input::Response(event)) => {
                self.response_stream(writer, event);
            }
            (
                Phase::RespHead
                | Phase::RespFraming
                | Phase::RespBuffer(_)
                | Phase::RespStream(_)
                | Phase::ReqStream(_),
                Input::UpstreamClosed,
            ) => self.upstream_closed(),
            (phase, input) => self.misuse(&phase, &input),
        }
    }

    // ----- request headers phase -------------------------------------------

    fn request_head(&mut self, event: Event) {
        match event {
            Event::Head(head) => {
                let request = self.start_request(*head);
                self.received = Some(request);
                self.phase = Phase::ReqFraming;
            }
            Event::HeadOverLimit(over) => {
                let limit = over.limit;
                self.start_request_over_limit(*over);
                self.refuse_request(
                    431,
                    "Request Header Fields Too Large",
                    FlowState::Malformed,
                    &format!("the request head is over a limit: {limit}"),
                );
            }
            Event::Interrupted(interrupted) => {
                let raw = match *interrupted {
                    Interrupted::Head { raw } => raw,
                    Interrupted::Body { .. } => Vec::new(),
                };
                self.start_partial_request(raw);
                self.finish(
                    FlowState::Interrupted,
                    Some("the client closed inside the request head".to_owned()),
                );
            }
            other => self.misuse(&Phase::ReqHead, &Input::Request(other)),
        }
    }

    fn start_request(&mut self, head: Head) -> Request {
        let now = self.now();
        let request = head.into_request(self.received_timing(now));
        self.client_asked_close =
            asks_close(&request.headers, request.line.as_ref().map(|l| &l.version));
        self.emit_start(&request);
        request
    }

    fn start_request_over_limit(&mut self, over: HeadOverLimit) {
        let now = self.now();
        let request = Request {
            line: over.start.request_line().cloned(),
            headers: over.headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(over.raw),
            anomalies: over.anomalies,
            timing: self.received_timing(now),
        };
        self.client_asked_close = true;
        self.emit_start(&request);
        self.received = Some(request);
    }

    fn start_partial_request(&mut self, raw: Vec<u8>) {
        let request = Request {
            line: None,
            headers: Headers::default(),
            body: None,
            trailers: None,
            raw_head: WireBytes(raw),
            anomalies: Vec::new(),
            timing: Timing::starting(self.parts.started_at),
        };
        self.client_asked_close = true;
        self.emit_start(&request);
        self.received = Some(request);
    }

    const fn received_timing(&self, now: OffsetDateTime) -> Timing {
        Timing {
            start: self.parts.started_at,
            headers_done: Some(now),
            body_done: None,
        }
    }

    fn emit_start(&mut self, request: &Request) {
        let start = FlowStart {
            http_version: self
                .h2_stream
                .map(|_| teapot_core::flow::FlowHttpVersion::Http2),
            h2_stream: self.h2_stream,
            origin: self.parts.provenance.origin(),
            provenance: self.parts.provenance.policy(),
            parent: self.parts.provenance.parent(),
            started_at: self.parts.started_at,
            destination: None,
            connection: Box::new(self.parts.facts.clone()),
        };
        self.capture(CaptureEvent::Start(Box::new(start)));
        self.capture(CaptureEvent::RequestHead(
            MessageKind::Request,
            Box::new(request.clone()),
        ));
    }

    fn request_framing(&mut self, framing: Framing) {
        if let Framing::Ambiguous(anomaly) = &framing {
            let text = format!("the request's framing is ambiguous: {}", anomaly.kind);
            self.refuse_request(400, "Bad Request", FlowState::Malformed, &text);
            return;
        }
        // bn-2g9 (lead decision): only HTTP/1.0 and HTTP/1.1 are forwarded.
        if self.h2_stream.is_none()
            && let Some(line) = self.received.as_ref().and_then(|r| r.line.as_ref())
            && !matches!(line.version, HttpVersion::Http10 | HttpVersion::Http11)
        {
            let text = format!(
                "the request's version {:?} is not HTTP/1.0 or HTTP/1.1",
                String::from_utf8_lossy(line.version.as_bytes())
            );
            self.refuse_request(
                505,
                "HTTP Version Not Supported",
                FlowState::Malformed,
                &text,
            );
            return;
        }
        // bn-arg6: a reverse listener sends the request to its target, or
        // refuses it (`CONNECT`, absolute-form) before anything else. The
        // request as received was recorded as the client sent it; from here
        // on it is the routed one, so the routing is not an edit.
        if let Some(route) = self.reverse.clone()
            && let Some(received) = self.received.as_ref()
        {
            match route.route(received) {
                Ok(routed) => self.received = Some(routed.request),
                Err(refused) => {
                    self.refuse_request(400, "Bad Request", FlowState::Error, &refused.to_string());
                    return;
                }
            }
        }
        if matches!(framing, Framing::Tunnel) {
            self.refuse_request(
                400,
                "Bad Request",
                FlowState::Error,
                "a tunnel request reached the pipeline",
            );
            return;
        }
        let Some(received) = self.received.clone() else {
            return self.misuse(&Phase::ReqFraming, &Input::Request(Event::Framing(framing)));
        };
        let found = match &self.reverse {
            // bn-arg6: the target, whatever the request names.
            Some(route) => Ok(route.target().clone()),
            None => destination_of(&received, &self.parts.facts),
        };
        let destination = match found {
            Ok(destination) => destination,
            Err(e) => {
                let text = format!("no destination: {e}");
                self.refuse_request(400, "Bad Request", FlowState::Error, &text);
                return;
            }
        };
        self.capture(CaptureEvent::Update(Box::new(FlowChange {
            destination: Some(destination.clone()),
            ..FlowChange::default()
        })));
        self.original_destination = Some(destination.clone());
        self.recorded_destination = Some(destination.clone());
        self.working = Some(received);
        self.destination = Some(destination);
        self.request_framing = Some(framing);
        self.request_headers_from(0, false);
    }

    /// The request headers stages from `from` on (after a hook call, the
    /// stage after the Lua stage, bn-s57n), then the buffer-or-stream
    /// decision. `stream` is whether a stage asked to stream so far.
    fn request_headers_from(&mut self, from: usize, mut stream: bool) {
        if let (Some(working), Some(destination), Some(original)) = (
            self.working.as_mut(),
            self.destination.as_mut(),
            self.original_destination.as_ref(),
        ) {
            let (outcome, at) = run_request_headers(
                &self.parts.stages,
                from,
                working,
                (destination, original),
                &mut self.tags,
                (&mut stream, &mut self.clearance_applied),
                &self.parts.facts,
            );
            self.note_request_edits();
            self.flush_tags();
            match outcome {
                StageOutcome::Call(wait) => {
                    return self.call_hook_request_headers(*wait, at, stream);
                }
                // No hold in a headers phase: the stages after it run.
                StageOutcome::Hold(_) => return self.request_headers_from(at + 1, stream),
                outcome => {
                    if !self.stage_outcome_on_request(outcome) {
                        return;
                    }
                }
            }
        }
        self.request_body_plan(stream);
    }

    /// How the request body travels, once every headers stage ran.
    fn request_body_plan(&mut self, stream_asked: bool) {
        let wants = self.wants_request_body();
        let plan = match (&self.working, &self.request_framing) {
            (Some(working), Some(framing)) => {
                request_plan(framing, working, wants, stream_asked, &self.parts.limits)
            }
            _ => BodyPlan::NoBody,
        };
        match plan {
            BodyPlan::NoBody | BodyPlan::Buffer => {
                self.phase = Phase::ReqBuffer(BodyBuffer::new(self.parts.limits.buffer_limit));
            }
            BodyPlan::Stream(reason) => {
                if wants && reason != StreamReason::NoConsumer {
                    self.tag(BODY_STAGES_SKIPPED_TAG);
                    self.tag_request_streamed();
                }
                self.gate_and_dial(OnConnect::Stream { prefix: Vec::new() });
            }
        }
    }

    /// Whether some stage wants the whole request body, asked about the
    /// working request and destination (bn-2476: a Lua stage none of whose
    /// hooks can match the head does not).
    fn wants_request_body(&self) -> bool {
        match (&self.working, &self.destination) {
            (Some(working), Some(destination)) => self
                .parts
                .stages
                .wants_request_body_for(working, destination),
            _ => self.parts.stages.wants_request_body(),
        }
    }

    /// Acts on a request stage's outcome; true to go on.
    fn stage_outcome_on_request(&mut self, outcome: StageOutcome) -> bool {
        match outcome {
            StageOutcome::Reply(reply) => {
                self.reply_and_finish(&reply, FlowState::Complete, None);
                false
            }
            StageOutcome::Refuse(reply, text) => {
                self.reply_and_finish(&reply, FlowState::Error, Some(text));
                false
            }
            StageOutcome::Abort(reason) => {
                self.finish(
                    FlowState::Error,
                    Some(format!("aborted by a stage: {reason}")),
                );
                false
            }
            _ => true,
        }
    }

    // ----- request body phase, buffered -------------------------------------

    fn request_buffer(&mut self, mut buffer: BodyBuffer, event: Event) {
        match event {
            Event::BodyChunk(data) => {
                if buffer.push(&data).is_ok() {
                    self.phase = Phase::ReqBuffer(buffer);
                } else {
                    // Cut over to streaming at this point (plan 6.5).
                    let mut prefix = buffer.into_bytes();
                    self.request_stream.from = prefix.len() as u64;
                    prefix.extend_from_slice(&data);
                    if self.wants_request_body() {
                        self.tag(BODY_STAGES_SKIPPED_TAG);
                        self.tag_request_streamed();
                    }
                    self.gate_and_dial(OnConnect::Stream { prefix });
                }
            }
            Event::End(end) => self.request_buffered_end(buffer.into_bytes(), &end),
            Event::Malformed(malformed) => {
                self.record_request_body(buffer.as_bytes(), Completeness::Interrupted, None);
                let text = request_malformed_text(&malformed);
                self.refuse_request(400, "Bad Request", FlowState::Malformed, &text);
            }
            Event::Interrupted(_) => {
                self.record_request_body(buffer.as_bytes(), Completeness::Interrupted, None);
                self.finish(
                    FlowState::Interrupted,
                    Some("the client closed inside the request body".to_owned()),
                );
            }
            other => self.misuse(&Phase::ReqBuffer(buffer), &Input::Request(other)),
        }
    }

    fn request_buffered_end(&mut self, bytes: Vec<u8>, end: &End) {
        self.request_done = true;
        self.body_not_rebuildable = not_rebuildable(end);
        let has_body = !matches!(self.request_framing, Some(Framing::Empty) | None);
        let trailers = end.trailers.as_ref().map(|t| t.headers.clone());
        let now = self.now();
        if let Some(received) = self.received.as_mut() {
            received.timing.body_done = Some(now);
            received.trailers.clone_from(&trailers);
        }
        if let Some(working) = self.working.as_mut() {
            working.trailers.clone_from(&trailers);
        }
        if has_body {
            self.record_request_body(&bytes, Completeness::Complete, trailers);
            self.received_body = Some(bytes.clone());
            self.working_body = Some(bytes);
        } else {
            // bn-3k31k: no Body record carries the end, and only this says
            // that none will come (HTTP/2 may send one no field announced).
            self.capture(CaptureEvent::MessageDone(MessageKind::Request, now));
        }
        self.request_stages_from(0);
    }

    /// The request body stages from `from` on (after a hold, the stage
    /// after the one that held), then the gate.
    fn request_stages_from(&mut self, from: usize) {
        if let (Some(working), Some(destination), Some(original)) = (
            self.working.as_mut(),
            self.destination.as_mut(),
            self.original_destination.as_ref(),
        ) {
            let (outcome, at) = run_request_body(
                &self.parts.stages,
                from,
                working,
                &mut self.working_body,
                (destination, original),
                &mut self.tags,
                &self.parts.facts,
            );
            self.note_request_edits();
            self.flush_tags();
            match outcome {
                StageOutcome::Hold(hold) => return self.hold_request(hold, at + 1),
                StageOutcome::Call(wait) => return self.call_hook_request(*wait, at),
                outcome => {
                    if !self.stage_outcome_on_request(outcome) {
                        return;
                    }
                }
            }
        }
        self.gate_and_dial(OnConnect::SendBuffered);
    }

    // ----- a Lua hook call (bn-39op) ----------------------------------------

    fn call_hook_request(&mut self, wait: HookWait, at: usize) {
        let (send, resume) = wait.split();
        self.out.push(Action::CallHook(Box::new(send)));
        self.phase = Phase::Hooked(HookedAt::Request {
            at,
            resume: Box::new(resume),
        });
    }

    fn call_hook_request_headers(&mut self, wait: HookWait, at: usize, stream: bool) {
        let (send, resume) = wait.split();
        self.out.push(Action::CallHook(Box::new(send)));
        self.phase = Phase::Hooked(HookedAt::RequestHeaders {
            at,
            stream,
            resume: Box::new(resume),
        });
    }

    fn call_hook_response_headers(&mut self, wait: HookWait, at: usize, stream: bool) {
        let (send, resume) = wait.split();
        self.out.push(Action::CallHook(Box::new(send)));
        self.phase = Phase::Hooked(HookedAt::ResponseHeaders {
            at,
            stream,
            resume: Box::new(resume),
        });
    }

    fn call_hook_response(&mut self, wait: HookWait, at: usize, body: Option<Vec<u8>>) {
        let (send, resume) = wait.split();
        self.out.push(Action::CallHook(Box::new(send)));
        self.phase = Phase::Hooked(HookedAt::Response {
            at,
            body,
            resume: Box::new(resume),
        });
    }

    /// A request headers hook call came back (bn-s57n): apply it, then the
    /// headers stages after the Lua stage.
    fn request_headers_replied(
        &mut self,
        at: usize,
        mut stream: bool,
        resume: &HookResume,
        reply: HookReply,
    ) {
        let (Some(working), Some(destination), Some(original)) = (
            self.working.as_mut(),
            self.destination.as_mut(),
            self.original_destination.as_ref(),
        ) else {
            return self.fail_closed("a hook reply for a request that is not there");
        };
        let mut edit = super::stage::RequestEdit {
            request: working,
            body: None,
            destination,
            original,
            tags: &mut self.tags,
            stream: Some(&mut stream),
            facts: &self.parts.facts,
            clearance: None,
        };
        let resumed = resume.on_request(reply, &mut edit);
        self.note_request_edits();
        self.record_note(resumed.note);
        self.flush_tags();
        // A hold cannot come from a headers hook (`flow:intercept()`
        // raises there); were one to, the stages after it run.
        if self.stage_outcome_on_request(resumed.outcome) {
            self.request_headers_from(at + 1, stream);
        }
    }

    /// As [`Self::request_headers_replied`], for a response headers hook.
    fn response_headers_replied(
        &mut self,
        at: usize,
        mut stream: bool,
        resume: &HookResume,
        reply: HookReply,
    ) {
        let request = self
            .sent_request
            .clone()
            .unwrap_or_else(|| empty_request(self.parts.started_at));
        let Some(mut working) = self.working_response.take() else {
            return self.fail_closed("a hook reply for a response that is not there");
        };
        let request_body = request_body_sent(
            self.request_framing.as_ref(),
            self.received_body.as_ref(),
            self.working_body.as_deref(),
        );
        let mut edit = super::stage::ResponseEdit {
            request: &request,
            request_body,
            response: &mut working,
            body: None,
            tags: &mut self.tags,
            stream: Some(&mut stream),
            facts: &self.parts.facts,
            destination: self.destination.as_ref(),
            prefix: self.response_prefix.as_deref(),
            // The classify stage runs first, never after a hook call.
            challenge: None,
            provenance: self.parts.provenance.policy(),
        };
        let resumed = resume.on_response(reply, &mut edit);
        self.working_response = Some(working);
        self.record_note(resumed.note);
        self.flush_tags();
        if self.stage_outcome_on_response(resumed.outcome) {
            self.response_headers_from(at + 1, stream);
        }
    }

    /// The hook call came back: apply it on the working message, as the
    /// stage that made it, then go on from the stage after it.
    fn hook_replied(&mut self, at: HookedAt, reply: HookReply) {
        match at {
            HookedAt::RequestHeaders { at, stream, resume } => {
                self.request_headers_replied(at, stream, &resume, reply);
            }
            HookedAt::ResponseHeaders { at, stream, resume } => {
                self.response_headers_replied(at, stream, &resume, reply);
            }
            HookedAt::Request { at, resume } => {
                let (Some(working), Some(destination), Some(original)) = (
                    self.working.as_mut(),
                    self.destination.as_mut(),
                    self.original_destination.as_ref(),
                ) else {
                    return self.fail_closed("a hook reply for a request that is not there");
                };
                let mut edit = super::stage::RequestEdit {
                    request: working,
                    body: Some(&mut self.working_body),
                    destination,
                    original,
                    tags: &mut self.tags,
                    stream: None,
                    facts: &self.parts.facts,
                    clearance: None,
                };
                let resumed = resume.on_request(reply, &mut edit);
                self.note_request_edits();
                self.record_note(resumed.note);
                self.flush_tags();
                match resumed.outcome {
                    StageOutcome::Hold(hold) => self.hold_request(hold, at + 1),
                    outcome => {
                        if self.stage_outcome_on_request(outcome) {
                            self.request_stages_from(at + 1);
                        }
                    }
                }
            }
            HookedAt::Response {
                at,
                mut body,
                resume,
            } => {
                let request = self
                    .sent_request
                    .clone()
                    .unwrap_or_else(|| empty_request(self.parts.started_at));
                let Some(mut working) = self.working_response.take() else {
                    return self.fail_closed("a hook reply for a response that is not there");
                };
                let request_body = request_body_sent(
                    self.request_framing.as_ref(),
                    self.received_body.as_ref(),
                    self.working_body.as_deref(),
                );
                let mut edit = super::stage::ResponseEdit {
                    request: &request,
                    request_body,
                    response: &mut working,
                    body: Some(&mut body),
                    tags: &mut self.tags,
                    stream: None,
                    facts: &self.parts.facts,
                    destination: self.destination.as_ref(),
                    prefix: None,
                    challenge: None,
                    provenance: self.parts.provenance.policy(),
                };
                let resumed = resume.on_response(reply, &mut edit);
                self.working_response = Some(working);
                self.record_note(resumed.note);
                self.flush_tags();
                match resumed.outcome {
                    StageOutcome::Hold(hold) => self.hold_response(hold, at + 1, body),
                    outcome => {
                        if self.stage_outcome_on_response(outcome) {
                            self.response_stages_from(at + 1, body);
                        }
                    }
                }
            }
        }
    }

    /// Records a note a stage set (`flow.note = ...`, bn-39op).
    fn record_note(&mut self, note: Option<String>) {
        if let Some(note) = note {
            self.capture(CaptureEvent::Note(note));
        }
    }

    // ----- held (the intercept queue, bn-1he) --------------------------------

    fn set_live_state(&mut self, state: FlowState) {
        self.capture(CaptureEvent::Update(Box::new(FlowChange {
            state: Some(state),
            ..FlowChange::default()
        })));
    }

    fn hold_request(&mut self, hold: Hold, next: usize) {
        let (Some(request), Some(destination)) = (self.working.clone(), self.destination.clone())
        else {
            return self.fail_closed("a request was held without a request");
        };
        self.set_live_state(FlowState::Intercepted);
        let snapshot = Snapshot {
            direction: Direction::Request,
            request,
            request_body: self.working_body.clone(),
            destination,
            facts: self.parts.facts.clone(),
            response: None,
            response_body: None,
        };
        self.out
            .push(Action::Hold(Box::new(HoldRequest { hold, snapshot })));
        self.phase = Phase::Held(HeldAt::Request { next });
    }

    fn hold_response(&mut self, hold: Hold, next: usize, body: Option<Vec<u8>>) {
        let request = self
            .sent_request
            .clone()
            .or_else(|| self.working.clone())
            .unwrap_or_else(|| empty_request(self.parts.started_at));
        let Some(destination) = self.destination.clone() else {
            return self.fail_closed("a response was held without a destination");
        };
        self.set_live_state(FlowState::Intercepted);
        let snapshot = Snapshot {
            direction: Direction::Response,
            request,
            request_body: self.working_body.clone(),
            destination,
            facts: self.parts.facts.clone(),
            response: self.working_response.clone(),
            response_body: body.clone(),
        };
        self.out
            .push(Action::Hold(Box::new(HoldRequest { hold, snapshot })));
        self.phase = Phase::Held(HeldAt::Response { next, body });
    }

    /// The queue decided: go on, edited or not, or drop.
    fn decided(&mut self, at: HeldAt, decided: Decided) {
        use crate::intercept as tags;
        self.set_live_state(FlowState::Live);
        if decided.timed_out {
            self.tag(tags::TIMED_OUT_TAG);
        }
        match (at, decided.decision) {
            (HeldAt::Request { next }, Decision::Forward) => self.request_stages_from(next),
            (HeldAt::Request { next }, Decision::Request(change)) => {
                self.tag(tags::EDITED_TAG);
                self.intercept_edited = true;
                self.intercept_request_changed = self.working.as_ref().is_some_and(|working| {
                    crate::operator_edit::request_changed(
                        working,
                        self.working_body.as_deref(),
                        &change.request,
                        change.body.as_deref(),
                    ) || change
                        .destination
                        .as_ref()
                        .is_some_and(|to| Some(to) != self.destination.as_ref())
                });
                self.apply_request_change(*change);
                self.request_stages_from(next);
            }
            // The queue forwards a paused response at stop (bn-1rux); `Stop`
            // here keeps the match total.
            (HeldAt::Response { next, body }, Decision::Forward | Decision::Stop) => {
                self.response_stages_from(next, body);
            }
            (HeldAt::Response { next, .. }, Decision::Response(change)) => {
                self.tag(tags::EDITED_TAG);
                let change = *change;
                let mut response = change.response;
                response.body = None;
                self.working_response = Some(response);
                self.response_stages_from(next, change.body);
            }
            (HeldAt::Request { .. }, Decision::Drop) => {
                self.tag(tags::DROPPED_TAG);
                self.flush_tags();
                let reply = tags::dropped_reply();
                self.reply_and_finish(
                    &reply,
                    FlowState::Error,
                    Some(tags::DROPPED_TEXT.to_owned()),
                );
            }
            (HeldAt::Request { .. }, Decision::Stop) => {
                self.tag(tags::STOPPED_TAG);
                self.flush_tags();
                let reply = tags::stopped_reply();
                self.reply_and_finish(
                    &reply,
                    FlowState::Error,
                    Some(tags::STOPPED_TEXT.to_owned()),
                );
            }
            (HeldAt::Response { .. }, Decision::Drop) => {
                self.tag(tags::DROPPED_TAG);
                self.finish(FlowState::Error, Some(tags::DROPPED_TEXT.to_owned()));
            }
            (HeldAt::Request { .. }, Decision::Response(_))
            | (HeldAt::Response { .. }, Decision::Request(_)) => {
                self.fail_closed("the intercept decision was for the other message");
            }
        }
    }

    /// Puts an edited request in place of the working one, as a Lua edit
    /// is put (`crate::lua::change::put_request`):
    /// unless the change names a destination, an edited absolute-form target
    /// moves it (`Destination::edited`, the reading replay shares); Host alone
    /// changes only the wire header.
    fn apply_request_change(&mut self, mut change: crate::intercept::queue::RequestChange) {
        let (Some(working), Some(destination), Some(original)) = (
            self.working.as_mut(),
            self.destination.as_mut(),
            self.original_destination.as_ref(),
        ) else {
            return;
        };
        let before_host = working.headers.get(b"host");
        let after_host = change.request.headers.get(b"host");
        self.intercept_host_edit = after_host
            .filter(|host| Some(*host) != before_host)
            .map(<[u8]>::to_vec);
        if change.destination.is_none() {
            change.destination = Some(Destination::edited(
                destination,
                working,
                &change.request,
                teapot_core::flow::connection::HostEdit::HeaderOnly,
            ));
        }
        let mut edit = super::stage::RequestEdit {
            request: working,
            body: Some(&mut self.working_body),
            destination,
            original,
            tags: &mut self.tags,
            stream: None,
            facts: &self.parts.facts,
            clearance: None,
        };
        crate::lua::change::put_request(&mut edit, change);
    }

    fn client_gone_held(&mut self) {
        self.tag(crate::intercept::CLIENT_GONE_TAG);
        self.finish(
            FlowState::Interrupted,
            Some("the client went away while the flow was held in the intercept queue".to_owned()),
        );
    }

    /// bn-1he: the stages' own tags for a request body they will not see.
    fn tag_request_streamed(&mut self) {
        if let (Some(working), Some(destination), Some(original)) = (
            self.working.as_mut(),
            self.destination.as_mut(),
            self.original_destination.as_ref(),
        ) {
            let tags = request_streamed_tags(
                &self.parts.stages,
                working,
                (destination, original),
                &self.parts.facts,
            );
            for tag in tags {
                self.tag(&tag);
            }
        }
    }

    /// As [`Self::tag_request_streamed`], for the response.
    fn tag_response_streamed(&mut self) {
        let request = self
            .sent_request
            .clone()
            .unwrap_or_else(|| empty_request(self.parts.started_at));
        if let Some(working) = self.working_response.as_mut() {
            let tags = response_streamed_tags(
                &self.parts.stages,
                &request,
                working,
                (
                    &self.parts.facts,
                    self.destination.as_ref(),
                    self.parts.provenance.policy(),
                ),
            );
            for tag in tags {
                self.tag(&tag);
            }
        }
    }

    fn record_request_body(
        &mut self,
        bytes: &[u8],
        completeness: Completeness,
        trailers: Option<Headers>,
    ) {
        let record = self.buffered_record(MessageKind::Request, bytes, completeness, trailers);
        self.capture(CaptureEvent::Body(Box::new(record)));
    }

    fn buffered_record(
        &self,
        kind: MessageKind,
        bytes: &[u8],
        completeness: Completeness,
        trailers: Option<Headers>,
    ) -> BodyRecord {
        let cap = usize::try_from(self.parts.limits.capture_cap).unwrap_or(usize::MAX);
        let captured = &bytes[..bytes.len().min(cap)];
        let completeness = if captured.len() < bytes.len() && completeness == Completeness::Complete
        {
            Completeness::Truncated
        } else {
            completeness
        };
        BodyRecord {
            kind,
            content: BodyContent::Bytes(captured.to_vec()),
            observed_len: Some(bytes.len() as u64),
            completeness,
            delivery: Delivery::Buffered,
            done_at: Some(self.now()),
            trailers,
        }
    }

    // ----- gate --------------------------------------------------------------

    /// The pass and scope decision on the final request, then the dial. The
    /// only path to [`Action::Dial`].
    fn gate_and_dial(&mut self, next: OnConnect) {
        let outcome = match (
            self.working.as_mut(),
            self.destination.as_mut(),
            self.original_destination.as_ref(),
        ) {
            (Some(working), Some(destination), Some(original)) => run_request_finalizers(
                &self.parts.stages,
                working,
                (destination, original),
                &mut self.tags,
                &mut self.clearance_applied,
                &self.parts.facts,
            ),
            _ => return self.fail_closed("the final request hook was reached without a request"),
        };
        self.note_request_edits();
        self.flush_tags();
        if !self.stage_outcome_on_request(outcome) {
            return;
        }
        let (Some(request), Some(destination)) = (self.working.as_ref(), self.destination.as_ref())
        else {
            return self.fail_closed("the gate was reached without a request");
        };
        // bn-arg6: a reverse request is judged without the client side's
        // names, and with `--keep-host` about the kept name
        // (`crate::modes::reverse`, "A request").
        let (facts, judged) = match &self.reverse {
            Some(route) => (
                crate::modes::reverse::ReverseRoute::judged_facts(&self.parts.facts),
                Cow::Owned(route.gate_destination(request, destination)),
            ),
            None => (Cow::Borrowed(&self.parts.facts), Cow::Borrowed(destination)),
        };
        let query = GateQuery {
            request,
            destination: &judged,
            provenance: &self.parts.provenance,
            facts: &facts,
        };
        let verdict = if self
            .intercept_host_edit
            .as_deref()
            .is_some_and(|host| request.headers.get(b"host") == Some(host))
        {
            self.parts.gate.check_intercept_edit(&query)
        } else {
            self.parts.gate.check(&query)
        };
        match verdict {
            GateVerdict::Allow { tags } => {
                let dial = DialRequest {
                    destination: destination.clone(),
                    method: request.method().unwrap_or_default().to_vec(),
                    clearance: self.clearance_applied.clone(),
                };
                for tag in tags {
                    self.tag(&tag);
                }
                self.flush_tags();
                self.out.push(Action::Dial(Box::new(dial)));
                self.phase = Phase::AwaitConnect(next);
            }
            GateVerdict::Refuse(refusal) => self.refused(&refusal),
        }
    }

    fn refused(&mut self, refusal: &Refusal) {
        for tag in &refusal.tags {
            self.tag(tag);
        }
        self.flush_tags();
        let reply = local_reply::refused(&refusal.code, &refusal.message);
        self.reply_and_finish(&reply, FlowState::Error, Some(refusal.to_string()));
    }

    fn connect_failed(&mut self, failure: ConnectFailure) {
        match failure {
            ConnectFailure::Refused(refusal) => self.refused(&refusal),
            ConnectFailure::Failed(reason) => {
                let text = format!("could not connect upstream: {reason}");
                let reply = local_reply::upstream_failed(&text);
                self.reply_and_finish(&reply, FlowState::Error, Some(text));
            }
        }
    }

    // ----- send ----------------------------------------------------------------

    fn record_upstream(&mut self, upstream: Upstream) {
        self.connected = true;
        self.parts.facts.server_addr = Some(upstream.server_addr);
        self.parts.facts.server_tls = upstream.server_tls;
        self.capture(CaptureEvent::Update(Box::new(FlowChange {
            connection: Some(self.parts.facts.clone()),
            ..FlowChange::default()
        })));
        if upstream.off_pass {
            self.tag(OFF_PASS_TAG);
            self.flush_tags();
        }
    }

    fn h2_open_interrupted(&mut self, upstream: Upstream, reason: String) {
        self.record_upstream(upstream);
        if let Some(mut request) = self.working.clone() {
            request.body = None;
            request.trailers = None;
            request.timing = Timing::starting(self.now());
            // The relay substitutes the owner's counted frame prefix and the
            // translated request headers before persisting this record.
            self.capture(CaptureEvent::RequestHead(
                MessageKind::RequestSent,
                Box::new(request),
            ));
        }
        self.interrupt(reason);
    }

    #[allow(clippy::too_many_lines)] // The two framing modes intentionally remain side by side.
    fn connected(&mut self, next: OnConnect, upstream: Upstream) {
        self.record_upstream(upstream);
        // bn-1x3zm: a buffered body has ended already; nothing is written.
        if self.refuse_unrebuildable_body() {
            return;
        }
        let Some(mut working) = self.working.clone() else {
            return self.fail_closed("connected without a request");
        };
        // bn-qap: forwarding normalisation, not an edit (plan 6.3).
        crate::websocket::handshake::forward_extension_offer(&mut working.headers);
        if self.h2_stream.is_some()
            && let Some(line) = &mut working.line
        {
            line.version = HttpVersion::Http11;
        }
        let persistence = request_persistence(&working);
        let Ok(message) = Message::of_request(&working) else {
            return self.unsendable_request("the request line did not parse");
        };
        let mut bytes = Vec::new();
        let now = self.now();
        match next {
            OnConnect::SendBuffered => {
                let body = self.working_body.clone();
                let trailers = match self.upstream_trailers(working.trailers.as_ref()) {
                    Ok(fields) => fields,
                    Err(reason) => return self.unsendable_request(reason),
                };
                self.sent_trailers.clone_from(&trailers);
                let framing = self.buffered_request_framing(trailers.as_ref());
                let forwarding = Forwarding {
                    next_hop: self.parts.next_hop,
                    persistence,
                    framing,
                };
                let written = match write_head(&message, &forwarding, &mut bytes) {
                    Ok(written) => written,
                    Err(e) => return self.unsendable_request(&e.to_string()),
                };
                let head_len = bytes.len();
                let body_bytes = body.as_deref().unwrap_or_default();
                let mut writer = BodyWriter::new(framing);
                let appended = match writer.write(body_bytes, &mut bytes) {
                    Ok(len) => len,
                    Err(e) => return self.unsendable_request(&e.to_string()),
                };
                if let Err(e) = writer.finish(trailers.as_ref(), &mut bytes) {
                    return self.unsendable_request(&e.to_string());
                }
                let sent = sent_request(
                    &working,
                    &written,
                    &bytes[..head_len],
                    now,
                    true,
                    self.parts.facts.upstream_request_rebuilt,
                );
                self.write_upstream(bytes, data_span(head_len, appended, body_bytes.len()));
                self.capture(CaptureEvent::RequestHead(
                    MessageKind::RequestSent,
                    Box::new(sent.clone()),
                ));
                // An explicit empty record distinguishes removal from missing capture.
                if body.is_some() || self.received_body.is_some() {
                    let record = self.buffered_record(
                        MessageKind::RequestSent,
                        body.as_deref().unwrap_or_default(),
                        Completeness::Complete,
                        trailers,
                    );
                    self.capture(CaptureEvent::Body(Box::new(record)));
                }
                self.sent_request = Some(sent);
                self.phase = Phase::RespHead;
            }
            OnConnect::Stream { prefix } => {
                let framing = self.stream_request_framing();
                let forwarding = Forwarding {
                    next_hop: self.parts.next_hop,
                    persistence,
                    framing,
                };
                let written = match write_head(&message, &forwarding, &mut bytes) {
                    Ok(written) => written,
                    Err(e) => return self.unsendable_request(&e.to_string()),
                };
                let sent = sent_request(
                    &working,
                    &written,
                    &bytes,
                    now,
                    false,
                    self.parts.facts.upstream_request_rebuilt,
                );
                let mut writer = BodyWriter::new(framing);
                let at = bytes.len();
                let span = match writer.write(&prefix, &mut bytes) {
                    Ok(appended) => data_span(at, appended, prefix.len()),
                    Err(_) if prefix.is_empty() => at..at,
                    Err(_) => return self.unsendable_request("the body does not fit its framing"),
                };
                self.write_upstream(bytes, span);
                self.capture(CaptureEvent::RequestHead(
                    MessageKind::RequestSent,
                    Box::new(sent.clone()),
                ));
                self.sent_request = Some(sent);
                // Even when empty: the first piece opens the body in the
                // store (bn-2xer).
                self.stream_request_chunk(&prefix);
                self.phase = Phase::ReqStream(writer);
            }
        }
    }

    /// bn-1x3zm: refuses, before the request's last byte is written, a
    /// request bound for the impersonate backend whose client body framing
    /// held what that backend's rebuild would drop. True when it refused.
    fn refuse_unrebuildable_body(&mut self) -> bool {
        let rebuilt = self.parts.facts.upstream_backend
            == Some(teapot_core::flow::connection::UpstreamBackend::Impersonate);
        let Some(reason) = self.body_not_rebuildable.filter(|_| rebuilt) else {
            return false;
        };
        let text =
            format!("the impersonate backend refused the request: {reason}; nothing was sent");
        self.backend_refusal = Some(reason);
        // bn-16w2u: a job's listener answers with its own reply.
        let reply = if self.parts.provenance.entered() == teapot_core::flow::Provenance::Relayed {
            local_reply::refused(crate::replay::outcome::BACKEND_REFUSED, &text)
        } else {
            crate::jobs::listener::backend_refusal_reply(
                crate::replay::outcome::BACKEND_REFUSED,
                reason,
            )
        };
        self.reply_and_finish(&reply, FlowState::Error, Some(text));
        true
    }

    fn unsendable_request(&mut self, reason: &str) {
        let text = format!("the request cannot be forwarded: {reason}");
        self.refuse_request(400, "Bad Request", FlowState::Malformed, &text);
    }

    fn write_upstream(&mut self, bytes: Vec<u8>, body: Range<usize>) {
        if !bytes.is_empty() {
            if self.intercept_request_changed {
                self.tag(crate::intercept::REQUEST_EDITED_TAG);
                self.intercept_request_changed = false;
            }
            self.out.push(Action::WriteUpstream { bytes, body });
        }
    }

    fn write_client(&mut self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            self.client_written = true;
            self.out.push(Action::WriteClient(bytes));
        }
    }

    // ----- request body phase, streamed ------------------------------------

    fn request_stream(&mut self, mut writer: BodyWriter, event: Event) {
        match event {
            Event::BodyChunk(data) => {
                let mut bytes = Vec::new();
                let Ok(appended) = writer.write(&data, &mut bytes) else {
                    return self.interrupt("the request body did not fit its framing".to_owned());
                };
                self.write_upstream(bytes, data_span(0, appended, data.len()));
                self.stream_request_chunk(&data);
                self.phase = Phase::ReqStream(writer);
            }
            Event::End(end) => {
                // bn-1x3zm: a rebuilt request whose client framing carried
                // what the rebuild drops is refused before its last byte,
                // so the backend never dispatches it.
                self.body_not_rebuildable = not_rebuildable(&end);
                if self.refuse_unrebuildable_body() {
                    self.close_streamed_request(
                        Completeness::Interrupted,
                        end.trailers.as_ref().map(|t| &t.headers),
                        None,
                    );
                    return;
                }
                let mut bytes = Vec::new();
                let received = end.trailers.as_ref().map(|t| &t.headers);
                let sent = match self.upstream_trailers(received) {
                    Ok(fields) => fields,
                    Err(reason) => {
                        self.close_streamed_request(Completeness::Interrupted, received, None);
                        return self.unsendable_request(reason);
                    }
                };
                if writer.finish(sent.as_ref(), &mut bytes).is_err() {
                    return self.interrupt("the request body did not fit its framing".to_owned());
                }
                if self.h2_upstream {
                    self.out.push(Action::FinishUpstreamH2(sent.clone()));
                } else {
                    self.write_upstream(bytes, 0..0);
                }
                self.request_done = true;
                self.close_streamed_request(Completeness::Complete, received, sent.as_ref());
                self.phase = Phase::RespHead;
            }
            Event::Malformed(malformed) => {
                self.close_streamed_request(Completeness::Interrupted, None, None);
                let text = format!(
                    "{}, after part of it was forwarded",
                    request_malformed_text(&malformed)
                );
                self.refuse_request(400, "Bad Request", FlowState::Malformed, &text);
            }
            Event::Interrupted(_) => {
                self.close_streamed_request(Completeness::Interrupted, None, None);
                self.finish(
                    FlowState::Interrupted,
                    Some("the client closed inside the request body".to_owned()),
                );
            }
            other => self.misuse(&Phase::ReqStream(writer), &Input::Request(other)),
        }
    }

    fn stream_request_chunk(&mut self, data: &[u8]) {
        let take = capped(
            &mut self.request_stream,
            self.parts.limits.capture_cap,
            data,
        );
        if take > 0 || data.is_empty() {
            for kind in [MessageKind::Request, MessageKind::RequestSent] {
                self.capture(CaptureEvent::Chunk(kind, data[..take].to_vec()));
            }
        }
    }

    /// The received trailers as they go upstream
    /// ([`teapot_core::http2_translate::request_trailers`]).
    fn upstream_trailers(
        &self,
        trailers: Option<&Headers>,
    ) -> Result<Option<Headers>, &'static str> {
        use teapot_core::http2_translate::{http1_fields, request_trailers};
        let Some(fields) = trailers else {
            return Ok(None);
        };
        let heads: Vec<&Headers> = [&self.received, &self.working]
            .into_iter()
            .flatten()
            .map(|request| &request.headers)
            .collect();
        let session = self.parts.stages.credential_fields(&self.parts.facts);
        let kept = request_trailers(&heads, fields, &session)?;
        if self.h2_stream.is_none() {
            return Ok(Some(kept));
        }
        http1_fields(&kept, true).map(|fields| Some(fields).filter(|f| !f.is_empty()))
    }

    /// The trailers of a request sent whole, as [`Self::upstream_trailers`]
    /// gave them.
    pub(crate) const fn sent_trailers(&self) -> Option<&Headers> {
        self.sent_trailers.as_ref()
    }

    fn close_streamed_request(
        &mut self,
        completeness: Completeness,
        received: Option<&Headers>,
        sent: Option<&Headers>,
    ) {
        let now = self.now();
        if let Some(received) = self.received.as_mut() {
            received.timing.body_done = Some(now);
        }
        let stream = self.request_stream;
        for (kind, trailers) in [
            (MessageKind::Request, received),
            (MessageKind::RequestSent, sent),
        ] {
            let record = streamed_record(kind, stream, completeness, now, trailers.cloned());
            self.capture(CaptureEvent::Body(Box::new(record)));
        }
    }

    /// A response while the request body is still being streamed.
    fn early_response(&mut self, writer: BodyWriter, event: Event) {
        if let Some(go_on) = self.interim(&event) {
            if go_on {
                self.phase = Phase::ReqStream(writer);
            }
            return;
        }
        // A final response before the upload ended: stop forwarding the
        // request; neither connection can be reused.
        self.close_streamed_request(Completeness::Interrupted, None, None);
        self.client_asked_close = true;
        self.response_head(event);
    }

    /// The framing and end of an interim response already forwarded: true
    /// when `event` was one and has been taken.
    const fn swallow_interim(&mut self, event: &Event) -> bool {
        if !self.in_interim {
            return false;
        }
        match event {
            Event::Framing(_) => true,
            Event::End(_) => {
                self.in_interim = false;
                true
            }
            _ => false,
        }
    }

    /// Forwards an interim `1xx` head (not `101`); true when `event` was one.
    /// Takes an interim response's head, framing or end: `None` when `event`
    /// is none of them, `Some(true)` when it was taken and the exchange goes
    /// on, `Some(false)` when forwarding it failed and the exchange finished.
    fn interim(&mut self, event: &Event) -> Option<bool> {
        if self.swallow_interim(event) {
            return Some(true);
        }
        let head = event.as_head()?;
        let interim = head
            .start
            .status_line()
            .is_some_and(|l| (100..200).contains(&l.status) && l.status != 101);
        if !interim {
            return None;
        }
        self.in_interim = true;
        if is_http10(self.received.as_ref()) {
            // No 1xx to an HTTP/1.0 client (RFC 9110 15.2): taken, not sent.
            return Some(true);
        }
        Some(self.forward_interim(head))
    }

    // ----- response headers phase -----------------------------------------------

    fn response_head(&mut self, event: Event) {
        if let Some(go_on) = self.interim(&event) {
            if go_on {
                self.phase = Phase::RespHead;
            }
            return;
        }
        match event {
            Event::Head(head) => {
                let now = self.now();
                let response = head.into_response(Timing {
                    start: now,
                    headers_done: Some(now),
                    body_done: None,
                });
                self.capture(CaptureEvent::ResponseHead(
                    MessageKind::Response,
                    Box::new(response.clone()),
                ));
                // bn-2g9 (lead decision): a status outside 100-599 is malformed.
                if let Some(status) = response.status()
                    && !(100..=599).contains(&status)
                {
                    let text = format!("the response status {status} is outside 100-599");
                    return self.bad_gateway(FlowState::Malformed, text);
                }
                self.received_response = Some(response);
                self.phase = Phase::RespFraming;
            }
            Event::HeadOverLimit(over) => {
                let text = format!("the response head is over a limit: {}", over.limit);
                self.bad_gateway(FlowState::Malformed, text);
            }
            Event::Interrupted(_) => {
                self.bad_gateway(
                    FlowState::Error,
                    "the server closed inside the response head".to_owned(),
                );
            }
            other => self.misuse(&Phase::RespHead, &Input::Response(other)),
        }
    }

    /// Forwards an interim head; false when it could not be (the exchange
    /// then finished with a `502`).
    fn forward_interim(&mut self, head: &Head) -> bool {
        let mut bytes = Vec::new();
        let forwarding = Forwarding {
            next_hop: NextHop::Origin,
            persistence: Persistence::KeepAlive,
            framing: OutFraming::NoBody {
                advertised_length: None,
            },
        };
        let mut line = head
            .start
            .status_line()
            .cloned()
            .expect("informational status line");
        if self.h2_upstream {
            line.version = HttpVersion::Http11;
        }
        let mut headers = head.headers.clone();
        self.strip_client_cookies(&mut headers);
        let message = Message {
            start: Start::Response(&line),
            headers: &headers,
            anomalies: &head.anomalies,
        };
        let written = write_head(&message, &forwarding, &mut bytes);
        if written.is_err() {
            self.bad_gateway(
                FlowState::Malformed,
                "an interim response cannot be forwarded".to_owned(),
            );
            return false;
        }
        // An informational head leaves room for a final local response.
        self.out.push(Action::WriteClient(bytes));
        true
    }

    fn response_framing(&mut self, framing: Framing) {
        if let Framing::Ambiguous(anomaly) = &framing {
            let text = format!("the response's framing is ambiguous: {}", anomaly.kind);
            return self.bad_gateway(FlowState::Malformed, text);
        }
        let Some(received) = self.received_response.clone() else {
            return self.misuse(
                &Phase::RespFraming,
                &Input::Response(Event::Framing(framing)),
            );
        };
        if matches!(framing, Framing::Tunnel) {
            return self.switch_protocols(&received);
        }
        // bn-175c: a stage that asks for the body prefix (the classifier,
        // for a status a signature could match) gets it before the headers
        // stages run; a response with no body bytes is never held.
        let has_body = match framing {
            Framing::FixedLength(n) => n > 0,
            Framing::Chunked | Framing::UntilClose => true,
            _ => false,
        };
        let want = if has_body {
            self.parts.stages.response_prefix(&received)
        } else {
            None
        };
        self.working_response = Some(received);
        self.response_framing = Some(framing);
        match want {
            Some(want) => {
                self.phase = Phase::RespPrefix(PrefixHold {
                    want,
                    since: self.parts.clock.monotonic(),
                    events: Vec::new(),
                    held: 0,
                });
            }
            None => self.response_headers_from(0, false),
        }
    }

    /// One server event while the prefix is held (bn-175c): a body piece is
    /// kept until the prefix is full or the wait ran out; the end of the
    /// body (or anything else) ends the hold at once.
    fn response_prefix(&mut self, mut hold: PrefixHold, event: Event) {
        let more = match &event {
            Event::BodyChunk(data) => {
                hold.held = hold.held.saturating_add(data.len());
                let spent = self.parts.clock.monotonic().saturating_sub(hold.since);
                hold.held < hold.want.bytes && spent < hold.want.wait
            }
            _ => false,
        };
        hold.events.push(event);
        if more {
            self.phase = Phase::RespPrefix(hold);
        } else {
            self.release_prefix(hold, None);
        }
    }

    /// Ends the hold (bn-175c): the prefix (at most the bytes asked for)
    /// goes to the headers stages, and the held events, then `then`, are
    /// delivered in order once the body phase is chosen, exactly as they
    /// would have been without the hold.
    fn release_prefix(&mut self, hold: PrefixHold, then: Option<Input>) {
        let mut prefix = Vec::with_capacity(hold.held.min(hold.want.bytes));
        for event in &hold.events {
            if let Event::BodyChunk(data) = event {
                let room = hold.want.bytes.saturating_sub(prefix.len());
                prefix.extend_from_slice(&data[..data.len().min(room)]);
            }
        }
        self.response_prefix = Some(prefix);
        self.queued
            .extend(hold.events.into_iter().map(Input::Response).chain(then));
        self.response_headers_from(0, false);
    }

    /// The response headers stages from `from` on (after a hook call, the
    /// stage after the Lua stage, bn-s57n), then the buffer-or-stream
    /// decision. As [`Self::request_headers_from`].
    fn response_headers_from(&mut self, from: usize, mut stream: bool) {
        let request = self
            .sent_request
            .clone()
            .unwrap_or_else(|| empty_request(self.parts.started_at));
        let Some(mut working) = self.working_response.take() else {
            return self.fail_closed("a response head without a response");
        };
        let request_body = request_body_sent(
            self.request_framing.as_ref(),
            self.received_body.as_ref(),
            self.working_body.as_deref(),
        );
        let (outcome, at) = run_response_headers(
            &self.parts.stages,
            from,
            &request,
            &mut working,
            &mut self.tags,
            &mut stream,
            (
                &self.parts.facts,
                self.destination.as_ref(),
                request_body,
                self.parts.provenance.policy(),
            ),
            (self.response_prefix.as_deref(), &mut self.challenge),
        );
        self.flush_tags();
        self.working_response = Some(working);
        match outcome {
            StageOutcome::Call(wait) => return self.call_hook_response_headers(*wait, at, stream),
            StageOutcome::Hold(_) => return self.response_headers_from(at + 1, stream),
            outcome => {
                if !self.stage_outcome_on_response(outcome) {
                    return;
                }
            }
        }
        self.response_body_plan(stream);
    }

    /// How the response body travels, once every headers stage ran.
    fn response_body_plan(&mut self, stream_asked: bool) {
        let wants = self.parts.stages.wants_response_body();
        let plan = match (&self.working_response, &self.response_framing) {
            (Some(working), Some(framing)) => {
                response_plan(framing, working, wants, stream_asked, &self.parts.limits)
            }
            _ => BodyPlan::NoBody,
        };
        let run_stages = if let BodyPlan::Stream(reason) = plan {
            if wants && reason != StreamReason::NoConsumer {
                self.tag(BODY_STAGES_SKIPPED_TAG);
                self.tag_response_streamed();
                self.flush_tags();
            }
            if !self.needs_h2_http10_buffer() {
                return self.start_response_stream(&[]);
            }
            false
        } else {
            true
        };
        self.phase = Phase::RespBuffer(ResponseBuffer {
            body: BodyBuffer::new(self.parts.limits.buffer_limit),
            run_stages,
        });
    }

    fn h2_http10(&self) -> bool {
        self.h2_upstream && is_http10(self.received.as_ref())
    }

    fn needs_h2_http10_buffer(&self) -> bool {
        // An HTTP/1.0 EOF cannot distinguish successful close-delimited
        // delivery from an upstream reset. A zero-length head is itself a
        // completion signal. Both have to wait for a validated HTTP/2 end.
        self.h2_http10() && !matches!(self.response_framing, Some(Framing::FixedLength(n)) if n > 0)
    }

    fn response_piece(
        &self,
        stream: &mut ResponseStream,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<usize, teapot_core::codec::serialize::BodyError> {
        let sent = if self.h2_http10()
            && let Some(Framing::FixedLength(n)) = self.response_framing
            && stream.writer.body_bytes().saturating_add(data.len() as u64) == n
            && let Some((&last, prefix)) = data.split_last()
        {
            stream.held = Some(last);
            prefix
        } else {
            data
        };
        stream.writer.write(sent, out)?;
        Ok(sent.len())
    }

    fn stage_outcome_on_response(&mut self, outcome: StageOutcome) -> bool {
        match outcome {
            StageOutcome::Reply(reply) => {
                self.reply_and_finish(&reply, FlowState::Complete, None);
                false
            }
            StageOutcome::Refuse(reply, text) => {
                self.reply_and_finish(&reply, FlowState::Error, Some(text));
                false
            }
            StageOutcome::Abort(reason) => {
                self.finish(
                    FlowState::Error,
                    Some(format!("aborted by a stage: {reason}")),
                );
                false
            }
            _ => true,
        }
    }

    fn switch_protocols(&mut self, response: &Response) {
        // bn-32o40: a WebSocket handshake may set a cookie too.
        let mut response = response.clone();
        self.strip_client_cookies(&mut response.headers);
        let response = &response;
        let mut bytes = Vec::new();
        let forwarding = Forwarding {
            next_hop: NextHop::Origin,
            persistence: Persistence::Upgrade,
            framing: OutFraming::NoBody {
                advertised_length: None,
            },
        };
        let now = self.now();
        let written = match Message::of_response(response)
            .and_then(|m| write_head(&m, &forwarding, &mut bytes))
        {
            Ok(written) => written,
            Err(e) => {
                return self.bad_gateway(
                    FlowState::Malformed,
                    format!("the protocol switch cannot be forwarded: {e}"),
                );
            }
        };
        let sent = sent_response(response, &written, &bytes, now, true);
        self.write_client(bytes);
        self.capture(CaptureEvent::ResponseHead(
            MessageKind::ResponseSent,
            Box::new(sent),
        ));
        self.end_flow(FlowState::Complete, None);
        self.out.push(Action::Finish(Finish {
            state: FlowState::Complete,
            client: After::Tunnel,
            upstream: After::Tunnel,
        }));
        self.phase = Phase::Done;
    }

    const fn client_persistence(&self) -> Persistence {
        let until_close = matches!(self.response_framing, Some(Framing::UntilClose));
        if self.client_asked_close || until_close || !self.request_done {
            Persistence::Close
        } else {
            Persistence::KeepAlive
        }
    }

    /// `persistence` as written on a response to the client (bn-1mko): an
    /// HTTP/1.0 client keeps its connection only when the response says so
    /// (RFC 9112 9.3.1), so a kept connection is announced to it whatever the
    /// response's own version. Only a self-delimiting response keeps the
    /// connection: an until-close body is written with `Close`.
    fn to_client(&self, persistence: Persistence) -> Persistence {
        if persistence == Persistence::KeepAlive && is_http10(self.received.as_ref()) {
            Persistence::AnnouncedKeepAlive
        } else {
            persistence
        }
    }

    // The downstream H2 adapter consumes the existing HTTP/1 output framing.
    fn project_upstream_h2_response(&self, response: &mut Response) {
        if self.h2_upstream
            && let Some(line) = &mut response.line
        {
            line.version = HttpVersion::Http11;
        }
    }

    fn start_response_stream(&mut self, prefix: &[u8]) {
        let Some(mut working) = self.working_response.clone() else {
            return self.fail_closed("streaming without a response");
        };
        self.project_upstream_h2_response(&mut working);
        self.strip_client_cookies(&mut working.headers);
        let persistence = self.client_persistence();
        let framing = match self.response_framing {
            Some(Framing::FixedLength(_))
                if self.h2_upstream && !is_http10(self.received.as_ref()) =>
            {
                OutFraming::Chunked
            }
            Some(Framing::FixedLength(n)) => OutFraming::Length(n),
            Some(Framing::Chunked) if !is_http10(self.received.as_ref()) => OutFraming::Chunked,
            Some(Framing::Chunked | Framing::UntilClose) => OutFraming::UntilClose,
            _ => OutFraming::NoBody {
                advertised_length: None,
            },
        };
        // An until-close body needs the client connection closed too.
        let persistence = if framing == OutFraming::UntilClose {
            Persistence::Close
        } else {
            persistence
        };
        if framing == OutFraming::UntilClose {
            self.client_asked_close = true;
        }
        let forwarding = Forwarding {
            next_hop: NextHop::Origin,
            persistence: self.to_client(persistence),
            framing,
        };
        let now = self.now();
        let mut bytes = Vec::new();
        let written = match Message::of_response(&working)
            .and_then(|m| write_head(&m, &forwarding, &mut bytes))
        {
            Ok(written) => written,
            Err(e) => {
                return self.bad_gateway(
                    FlowState::Malformed,
                    format!("the response cannot be forwarded: {e}"),
                );
            }
        };
        let sent = sent_response(&working, &written, &bytes, now, false);
        let mut stream = ResponseStream {
            writer: BodyWriter::new(framing),
            held: None,
        };
        let Ok(sent_len) = self.response_piece(&mut stream, prefix, &mut bytes) else {
            return self.interrupt("the response body did not fit its framing".to_owned());
        };
        self.write_client(bytes);
        self.capture(CaptureEvent::ResponseHead(
            MessageKind::ResponseSent,
            Box::new(sent),
        ));
        // Even when empty: the first piece opens the body in the store, so a
        // body that gets no byte before the flow ends (or the engine stops)
        // is recorded as an interrupted empty body, not as none (bn-2xer).
        self.stream_response_chunk(MessageKind::Response, prefix);
        self.stream_response_chunk(MessageKind::ResponseSent, &prefix[..sent_len]);
        self.phase = Phase::RespStream(stream);
    }

    // ----- response body phase --------------------------------------------------

    fn response_buffer(&mut self, mut buffer: ResponseBuffer, event: Event) {
        match event {
            Event::BodyChunk(data) => {
                if buffer.body.push(&data).is_ok() {
                    self.phase = Phase::RespBuffer(buffer);
                } else if self.needs_h2_http10_buffer() {
                    let mut record = self.buffered_record(
                        MessageKind::Response,
                        buffer.body.as_bytes(),
                        Completeness::Interrupted,
                        None,
                    );
                    record.observed_len = Some(
                        (buffer.body.as_bytes().len() as u64).saturating_add(data.len() as u64),
                    );
                    self.capture(CaptureEvent::Body(Box::new(record)));
                    self.bad_gateway(
                        FlowState::Interrupted,
                        "the HTTP/2 response exceeded the HTTP/1.0 buffering limit".to_owned(),
                    );
                } else {
                    let mut prefix = buffer.body.into_bytes();
                    self.response_stream.from = prefix.len() as u64;
                    self.response_sent_stream.from = self.response_stream.from;
                    prefix.extend_from_slice(&data);
                    if self.parts.stages.wants_response_body() {
                        self.tag(BODY_STAGES_SKIPPED_TAG);
                        self.tag_response_streamed();
                        self.flush_tags();
                    }
                    self.start_response_stream(&prefix);
                }
            }
            Event::End(end) => self.response_buffered_end(buffer, &end),
            Event::Malformed(malformed) => {
                let record = self.buffered_record(
                    MessageKind::Response,
                    buffer.body.as_bytes(),
                    Completeness::Interrupted,
                    None,
                );
                self.capture(CaptureEvent::Body(Box::new(record)));
                let text = format!("the response body is malformed: {}", malformed.error);
                self.bad_gateway(FlowState::Malformed, text);
            }
            Event::Interrupted(_) => {
                let record = self.buffered_record(
                    MessageKind::Response,
                    buffer.body.as_bytes(),
                    Completeness::Interrupted,
                    None,
                );
                self.capture(CaptureEvent::Body(Box::new(record)));
                self.bad_gateway(
                    FlowState::Interrupted,
                    "the server closed inside the response body".to_owned(),
                );
            }
            other => self.misuse(&Phase::RespBuffer(buffer), &Input::Response(other)),
        }
    }

    fn response_buffered_end(&mut self, buffer: ResponseBuffer, end: &End) {
        let bytes = buffer.body.into_bytes();
        let has_body = !matches!(self.response_framing, Some(Framing::Empty) | None);
        let trailers = end.trailers.as_ref().map(|t| t.headers.clone());
        if has_body {
            let record = self.buffered_record(
                MessageKind::Response,
                &bytes,
                Completeness::Complete,
                trailers.clone(),
            );
            self.capture(CaptureEvent::Body(Box::new(record)));
        } else {
            // bn-1jv: no body section, so no Body record to carry the end time.
            let now = self.now();
            self.capture(CaptureEvent::MessageDone(MessageKind::Response, now));
        }
        let body = has_body.then_some(bytes);
        let Some(working) = self.working_response.as_mut() else {
            return self.fail_closed("a response body without a response");
        };
        working.trailers.clone_from(&trailers);
        if buffer.run_stages {
            self.response_stages_from(0, body);
        } else {
            let working = working.clone();
            self.write_buffered_response(working, body.as_deref());
        }
    }

    /// The response body stages from `from` on (after a hold, the stage
    /// after the one that held), then the write to the client.
    fn response_stages_from(&mut self, from: usize, mut body: Option<Vec<u8>>) {
        let request = self
            .sent_request
            .clone()
            .unwrap_or_else(|| empty_request(self.parts.started_at));
        let Some(mut working) = self.working_response.take() else {
            return self.fail_closed("a response body without a response");
        };
        let request_body = request_body_sent(
            self.request_framing.as_ref(),
            self.received_body.as_ref(),
            self.working_body.as_deref(),
        );
        let (outcome, at) = run_response_body(
            &self.parts.stages,
            from,
            &request,
            &mut working,
            &mut body,
            &mut self.tags,
            (
                &self.parts.facts,
                self.destination.as_ref(),
                request_body,
                self.parts.provenance.policy(),
            ),
        );
        self.flush_tags();
        self.working_response = Some(working.clone());
        match outcome {
            StageOutcome::Hold(hold) => return self.hold_response(hold, at + 1, body),
            StageOutcome::Call(wait) => return self.call_hook_response(*wait, at, body),
            outcome => {
                if !self.stage_outcome_on_response(outcome) {
                    return;
                }
            }
        }
        self.write_buffered_response(working, body.as_deref());
    }

    fn write_buffered_response(&mut self, mut working: Response, body: Option<&[u8]>) {
        self.project_upstream_h2_response(&mut working);
        // After every stage: a body-phase rule, hook or edit included.
        self.strip_client_cookies(&mut working.headers);
        let now = self.now();
        let mut out = Vec::new();
        let persistence = self.to_client(self.client_persistence());
        let message = match Message::of_response(&working) {
            Ok(message) => message,
            Err(e) => {
                return self.bad_gateway(
                    FlowState::Malformed,
                    format!("the response cannot be forwarded: {e}"),
                );
            }
        };
        let trailers = (self.h2_upstream || self.h2_stream.is_some())
            .then(|| self.client_trailers(working.trailers.as_ref()))
            .flatten();
        let (written, head_len) =
            match buffered_response(&message, body, trailers.as_ref(), persistence, &mut out) {
                Ok(written) => written,
                Err(reason) => {
                    return self.bad_gateway(
                        FlowState::Malformed,
                        format!("the response cannot be forwarded: {reason}"),
                    );
                }
            };
        let sent = sent_response(&working, &written, &out[..head_len], now, true);
        self.write_client(out);
        self.capture(CaptureEvent::ResponseHead(
            MessageKind::ResponseSent,
            Box::new(sent),
        ));
        if let Some(body) = body {
            let record = self.buffered_record(
                MessageKind::ResponseSent,
                body,
                Completeness::Complete,
                trailers,
            );
            self.capture(CaptureEvent::Body(Box::new(record)));
        }
        self.complete();
    }

    fn response_stream(&mut self, mut stream: ResponseStream, event: Event) {
        match event {
            Event::BodyChunk(data) => {
                let mut bytes = Vec::new();
                let Ok(sent_len) = self.response_piece(&mut stream, &data, &mut bytes) else {
                    return self.interrupt("the response body did not fit its framing".to_owned());
                };
                self.write_client(bytes);
                self.stream_response_chunk(MessageKind::Response, &data);
                self.stream_response_chunk(MessageKind::ResponseSent, &data[..sent_len]);
                self.phase = Phase::RespStream(stream);
            }
            Event::End(end) => {
                let trailers = end.trailers.as_ref().map(|t| &t.headers);
                let mut sent = self.client_trailers(trailers);
                let mut bytes = Vec::new();
                if stream
                    .writer
                    .write(stream.held.as_slice(), &mut bytes)
                    .is_err()
                {
                    return self.interrupt("the response body did not fit its framing".to_owned());
                }
                if stream.writer.finish(sent.as_ref(), &mut bytes).is_err() {
                    sent = None;
                    if stream.writer.finish(None, &mut bytes).is_err() {
                        return self
                            .interrupt("the response body did not fit its framing".to_owned());
                    }
                }
                self.write_client(bytes);
                if let Some(held) = stream.held {
                    self.stream_response_chunk(MessageKind::ResponseSent, &[held]);
                }
                self.close_streamed_response(Completeness::Complete, trailers, sent.as_ref());
                self.complete();
            }
            Event::Malformed(malformed) => {
                self.close_streamed_response(Completeness::Interrupted, None, None);
                self.finish(
                    FlowState::Malformed,
                    Some(format!(
                        "the response body is malformed after part of it was forwarded: {}",
                        malformed.error
                    )),
                );
            }
            Event::Interrupted(_) => {
                self.close_streamed_response(Completeness::Interrupted, None, None);
                self.finish(
                    FlowState::Interrupted,
                    Some("the server closed inside the response body".to_owned()),
                );
            }
            other => self.misuse(&Phase::RespStream(stream), &Input::Response(other)),
        }
    }

    fn stream_response_chunk(&mut self, kind: MessageKind, data: &[u8]) {
        let stream = if kind == MessageKind::Response {
            &mut self.response_stream
        } else {
            &mut self.response_sent_stream
        };
        let take = capped(stream, self.parts.limits.capture_cap, data);
        if take > 0 || data.is_empty() {
            self.capture(CaptureEvent::Chunk(kind, data[..take].to_vec()));
        }
    }

    fn client_trailers(&self, trailers: Option<&Headers>) -> Option<Headers> {
        let mut out = self.client_trailers_unfiltered(trailers)?;
        if let Some(filter) = &self.parts.client_cookies {
            filter.strip(&mut out);
        }
        Some(out)
    }

    fn client_trailers_unfiltered(&self, trailers: Option<&Headers>) -> Option<Headers> {
        if self.h2_stream.is_none() && !self.h2_upstream {
            return trailers.cloned();
        }
        let trailers = trailers.filter(|fields| !fields.is_empty())?;
        if is_http10(self.received.as_ref()) {
            return None;
        }
        let head = &self.received_response.as_ref()?.headers;
        teapot_core::http2_translate::http1_trailers(head, trailers)
            .ok()
            .filter(|fields| !fields.is_empty())
    }

    fn close_streamed_response(
        &mut self,
        completeness: Completeness,
        received: Option<&Headers>,
        sent: Option<&Headers>,
    ) {
        let now = self.now();
        for (kind, stream, trailers) in [
            (MessageKind::Response, self.response_stream, received),
            (MessageKind::ResponseSent, self.response_sent_stream, sent),
        ] {
            let record = streamed_record(kind, stream, completeness, now, trailers.cloned());
            self.capture(CaptureEvent::Body(Box::new(record)));
        }
    }

    // ----- finish ---------------------------------------------------------------

    fn complete(&mut self) {
        let upstream_reusable = self.request_done
            && self
                .response_framing
                .as_ref()
                .is_some_and(Framing::allows_next_message)
            && !self
                .working_response
                .as_ref()
                .is_some_and(|r| asks_close(&r.headers, r.line.as_ref().map(|l| &l.version)));
        let client = if self.client_persistence() == Persistence::KeepAlive {
            After::Reuse
        } else {
            After::Close
        };
        let upstream = if upstream_reusable {
            After::Reuse
        } else {
            After::Close
        };
        self.end_flow(FlowState::Complete, None);
        self.out.push(Action::Finish(Finish {
            state: FlowState::Complete,
            client,
            upstream,
        }));
        self.phase = Phase::Done;
    }

    /// Ends the flow with both connections closed.
    fn finish(&mut self, state: FlowState, error: Option<String>) {
        self.end_flow(state, error);
        self.out.push(Action::Finish(Finish {
            state,
            client: After::Close,
            upstream: After::Close,
        }));
        self.phase = Phase::Done;
    }

    fn end_flow(&mut self, state: FlowState, error: Option<String>) {
        self.flush_tags();
        let ended_at = self.now();
        self.capture(CaptureEvent::End(FlowFinal {
            state,
            ended_at,
            error,
        }));
    }

    /// A local reply to a request that is not sent. The client connection
    /// stays open only when the whole request was read and the client did not
    /// ask to close.
    fn refuse_request(&mut self, status: u16, reason: &str, state: FlowState, text: &str) {
        let reply = local_reply::for_status(status, reason, text);
        self.reply_and_finish(&reply, state, Some(text.to_owned()));
    }

    fn bad_gateway(&mut self, state: FlowState, text: String) {
        if self.client_written {
            return self.finish(state, Some(text));
        }
        let reply = local_reply::for_status(502, "Bad Gateway", &text);
        self.reply_and_finish(&reply, state, Some(text));
    }

    fn interrupt(&mut self, text: String) {
        self.finish(FlowState::Interrupted, Some(text));
    }

    /// Writes `reply` to the client, records it as the response sent, and
    /// finishes.
    fn reply_and_finish(&mut self, reply: &LocalReply, state: FlowState, error: Option<String>) {
        if self.client_written {
            return self.finish(state, error);
        }
        let keep = state == FlowState::Complete
            && self.request_done
            && !self.client_asked_close
            && !self.connected;
        let persistence = self.to_client(if keep {
            Persistence::KeepAlive
        } else {
            Persistence::Close
        });
        let head_request = self
            .received
            .as_ref()
            .and_then(Request::method)
            .is_some_and(|m| m.eq_ignore_ascii_case(b"HEAD"));
        let now = self.now();
        let mut response = local_response(reply, now);
        self.strip_client_cookies(&mut response.headers);
        let body = (!head_request).then_some(reply.body.as_slice());
        let mut out = Vec::new();
        let written = Message::of_response(&response)
            .and_then(|m| write_buffered(&m, body, NextHop::Origin, persistence, &mut out));
        match written {
            Ok(written) => {
                let head_len = written.bytes - body.map_or(0, <[u8]>::len);
                let sent = sent_response(&response, &written, &out[..head_len], now, true);
                self.write_client(out);
                self.capture(CaptureEvent::ResponseHead(
                    MessageKind::ResponseSent,
                    Box::new(sent),
                ));
                if let Some(body) = body {
                    let record = self.buffered_record(
                        MessageKind::ResponseSent,
                        body,
                        Completeness::Complete,
                        None,
                    );
                    self.capture(CaptureEvent::Body(Box::new(record)));
                }
            }
            Err(_) if reply.status != 500 => {
                // A stage's reply that cannot be written: say so instead.
                let fallback = local_reply::for_status(
                    500,
                    "Internal Server Error",
                    "teapot could not write a local reply",
                );
                return self.reply_and_finish(&fallback, FlowState::Error, error);
            }
            Err(_) => {}
        }
        self.end_flow(state, error);
        let client = if keep { After::Reuse } else { After::Close };
        self.out.push(Action::Finish(Finish {
            state,
            client,
            upstream: After::Close,
        }));
        self.phase = Phase::Done;
    }

    fn client_gone(&mut self) {
        self.finish(
            FlowState::Interrupted,
            Some("the client went away".to_owned()),
        );
    }

    fn upstream_closed(&mut self) {
        self.bad_gateway(
            FlowState::Error,
            "the server closed the connection without a response".to_owned(),
        );
    }

    fn abort(&mut self, phase: &Phase, reason: String, reply: Option<LocalReply>) {
        let interrupted_h2_http10 =
            self.h2_http10() && matches!(phase, Phase::RespBuffer(_) | Phase::RespStream(_));
        let state = if self.originated_written
            || interrupted_h2_http10
            || matches!(phase, Phase::ReqStream(_) | Phase::RespStream(_))
        {
            FlowState::Interrupted
        } else {
            FlowState::Error
        };
        if self.received.is_none() {
            // Nothing arrived: no flow to record.
            self.out.push(Action::Finish(Finish {
                state,
                client: After::Close,
                upstream: After::Close,
            }));
            self.phase = Phase::Done;
            return;
        }
        if interrupted_h2_http10 {
            match phase {
                Phase::RespStream(_) => {
                    self.close_streamed_response(Completeness::Interrupted, None, None);
                }
                Phase::RespBuffer(buffer) => {
                    let record = self.buffered_record(
                        MessageKind::Response,
                        buffer.body.as_bytes(),
                        Completeness::Interrupted,
                        None,
                    );
                    self.capture(CaptureEvent::Body(Box::new(record)));
                }
                _ => unreachable!("HTTP/1.0 response body phase"),
            }
        }
        match reply {
            Some(reply) if !self.client_written => {
                self.client_asked_close = true;
                self.reply_and_finish(&reply, state, Some(reason));
            }
            _ => self.finish(state, Some(reason)),
        }
    }

    /// An input that does not fit the phase: fail closed.
    fn misuse(&mut self, phase: &Phase, input: &Input) {
        let text = format!(
            "pipeline input out of order: {} in {}",
            input_name(input),
            phase_name(phase)
        );
        self.fail_closed(&text);
    }

    fn fail_closed(&mut self, text: &str) {
        if self.received.is_none() {
            self.out.push(Action::Finish(Finish {
                state: FlowState::Error,
                client: After::Close,
                upstream: After::Close,
            }));
            self.phase = Phase::Done;
            return;
        }
        self.client_asked_close = true;
        let reply = local_reply::for_status(500, "Internal Server Error", text);
        self.reply_and_finish(&reply, FlowState::Error, Some(text.to_owned()));
    }

    // ----- helpers ----------------------------------------------------------------

    fn now(&self) -> OffsetDateTime {
        self.parts.clock.now_utc()
    }

    /// Queues a capture. Before the flow's start there is no flow to attach
    /// to (a client that closed before sending anything), so such events are
    /// dropped here rather than handed to the recorder.
    fn capture(&mut self, event: CaptureEvent) {
        match event {
            CaptureEvent::Start(_) if self.flow_started => return,
            CaptureEvent::Start(_) => self.flow_started = true,
            _ if !self.flow_started => return,
            _ => {}
        }
        self.out.push(Action::Capture(event));
    }

    /// bn-32o40: removes the cookie headers of a head about to be written
    /// to a client that must hold none, and tags the flow.
    fn strip_client_cookies(&mut self, headers: &mut Headers) {
        let stripped = self
            .parts
            .client_cookies
            .as_ref()
            .is_some_and(|filter| filter.strip(headers));
        if stripped {
            self.tag(super::client_cookies::COOKIES_WITHHELD);
            self.flush_tags();
        }
    }

    fn tag(&mut self, tag: &str) {
        if !self.tags.iter().any(|t| t == tag) {
            self.tags.push(tag.to_owned());
        }
    }

    fn flush_tags(&mut self) {
        while self.tags_sent < self.tags.len() {
            let tag = self.tags[self.tags_sent].clone();
            self.tags_sent += 1;
            self.capture(CaptureEvent::Tag(tag));
        }
    }

    /// Compares the working request with the request as received and
    /// records what changed (provenance, tags, the new destination).
    fn note_request_edits(&mut self) {
        let (Some(received), Some(working), Some(original), Some(destination)) = (
            self.received.as_ref(),
            self.working.as_ref(),
            self.original_destination.as_ref(),
            self.destination.as_ref(),
        ) else {
            return;
        };
        let scope = request_edit(
            received,
            self.received_body.as_deref(),
            working,
            self.working_body.as_deref(),
            original,
            destination,
        );
        // bn-3k31k: each move, also a second one, or one back: the flow's scope
        // is read from the store.
        let moved_to =
            (self.recorded_destination.as_ref() != Some(destination)).then(|| destination.clone());
        let before = self.parts.provenance.edit();
        let clearance_changed =
            self.clearance_applied.is_some() && self.parts.provenance.note_clearance();
        let policy_changed = self.parts.provenance.note_edit(scope);
        if self.parts.provenance.edit() > before
            && let Some(tag) = self.parts.provenance.edit().tag()
        {
            self.tag(tag);
        }
        if clearance_changed || policy_changed || moved_to.is_some() {
            if moved_to.is_some() {
                self.recorded_destination.clone_from(&moved_to);
            }
            self.capture(CaptureEvent::Update(Box::new(FlowChange {
                destination: moved_to,
                provenance: (clearance_changed || policy_changed)
                    .then_some(self.parts.provenance.policy()),
                ..FlowChange::default()
            })));
        }
    }
}

/// Where `len` body bytes that a `BodyWriter` appended (`appended` bytes in
/// all, from `at`) sit: after a chunk's size line and before its CRLF when
/// chunked, else all of it.
const fn data_span(at: usize, appended: usize, len: usize) -> Range<usize> {
    let lead = if appended > len {
        appended - len - 2
    } else {
        0
    };
    at + lead..at + lead + len
}

/// Takes from `data` what still fits under the capture cap.
fn capped(stream: &mut Streamed, cap: u64, data: &[u8]) -> usize {
    stream.observed = stream.observed.saturating_add(data.len() as u64);
    let room = cap.saturating_sub(stream.captured);
    let take = usize::try_from(room).unwrap_or(usize::MAX).min(data.len());
    stream.captured += take as u64;
    take
}

fn streamed_record(
    kind: MessageKind,
    stream: Streamed,
    completeness: Completeness,
    now: OffsetDateTime,
    trailers: Option<Headers>,
) -> BodyRecord {
    let completeness =
        if completeness == Completeness::Complete && stream.captured < stream.observed {
            Completeness::Truncated
        } else {
            completeness
        };
    BodyRecord {
        kind,
        content: BodyContent::Chunks,
        observed_len: Some(stream.observed),
        completeness,
        delivery: Delivery::Streamed { from: stream.from },
        done_at: Some(now),
        trailers,
    }
}

fn request_malformed_text(malformed: &Malformed) -> String {
    format!("the request body is malformed: {}", malformed.error)
}

fn is_upgrade(headers: &Headers) -> bool {
    headers.contains(b"upgrade") && value_is(headers, b"connection", b"upgrade")
}

fn is_http10(request: Option<&Request>) -> bool {
    request
        .and_then(|r| r.line.as_ref())
        .is_some_and(|l| l.version == HttpVersion::Http10)
}

/// The value of a single valid `Content-Length`.
fn content_length(headers: &Headers) -> Option<u64> {
    let mut values = headers.get_all(b"content-length");
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = std::str::from_utf8(first.trim_ascii()).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn request_persistence(request: &Request) -> Persistence {
    if is_upgrade(&request.headers) {
        Persistence::Upgrade
    } else {
        Persistence::KeepAlive
    }
}

/// The request as written upstream.
fn sent_request(
    working: &Request,
    written: &WrittenHead,
    head: &[u8],
    now: OffsetDateTime,
    body_done: bool,
    rebuilt: bool,
) -> Request {
    let line = working.line.as_ref().map(|line| RequestLine {
        method: line.method.clone(),
        target: written
            .target
            .clone()
            .map_or_else(|| line.target.clone(), WireBytes),
        version: line.version.clone(),
    });
    Request {
        line,
        headers: written.headers.clone(),
        body: None,
        trailers: None,
        raw_head: WireBytes(if rebuilt { Vec::new() } else { head.to_vec() }),
        anomalies: Vec::new(),
        timing: Timing {
            start: now,
            headers_done: Some(now),
            body_done: body_done.then_some(now),
        },
    }
}

/// The response as written to the client.
fn buffered_response(
    message: &Message<'_>,
    body: Option<&[u8]>,
    trailers: Option<&Headers>,
    persistence: Persistence,
    out: &mut Vec<u8>,
) -> Result<(WrittenHead, usize), String> {
    let (mut written, head_len) = match (body, trailers) {
        (Some(body), Some(trailers)) => {
            let forwarding = Forwarding {
                next_hop: NextHop::Origin,
                persistence,
                framing: OutFraming::Chunked,
            };
            let written =
                write_head(message, &forwarding, out).map_err(|error| error.to_string())?;
            let head_len = written.bytes;
            let mut writer = BodyWriter::new(OutFraming::Chunked);
            writer.write(body, out).map_err(|error| error.to_string())?;
            writer
                .finish(Some(trailers), out)
                .map_err(|error| error.to_string())?;
            (written, head_len)
        }
        (Some(body), None) => {
            let written = write_buffered(message, Some(body), NextHop::Origin, persistence, out)
                .map_err(|error| error.to_string())?;
            let head_len = written.bytes - body.len();
            (written, head_len)
        }
        (None, _) => {
            let forwarding = Forwarding {
                next_hop: NextHop::Origin,
                persistence,
                framing: OutFraming::NoBody {
                    advertised_length: content_length(message.headers),
                },
            };
            let written =
                write_head(message, &forwarding, out).map_err(|error| error.to_string())?;
            let head_len = written.bytes;
            (written, head_len)
        }
    };
    written.bytes = out.len();
    Ok((written, head_len))
}

fn sent_response(
    working: &Response,
    written: &WrittenHead,
    head: &[u8],
    now: OffsetDateTime,
    body_done: bool,
) -> Response {
    Response {
        line: working.line.clone(),
        headers: written.headers.clone(),
        body: None,
        trailers: None,
        raw_head: WireBytes(head.to_vec()),
        anomalies: Vec::new(),
        timing: Timing {
            start: now,
            headers_done: Some(now),
            body_done: body_done.then_some(now),
        },
    }
}

fn local_response(reply: &LocalReply, now: OffsetDateTime) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status: reply.status,
            reason: WireBytes::from(reply.reason.as_str()),
        }),
        headers: reply.headers.clone(),
        body: Some(Body::complete_bytes(reply.body.clone())),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    }
}

fn empty_request(at: OffsetDateTime) -> Request {
    Request {
        line: None,
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(at),
    }
}

/// The request body as sent, for a response stage: none, the buffered
/// bytes (the working body is what was sent), or not held (streamed).
const fn request_body_sent<'a>(
    framing: Option<&Framing>,
    received: Option<&Vec<u8>>,
    working: Option<&'a [u8]>,
) -> super::stage::SentBody<'a> {
    use super::stage::SentBody;
    match (framing, received, working) {
        (Some(Framing::Empty) | None, _, _) | (_, Some(_), None) => SentBody::Absent,
        (_, Some(_), Some(body)) => SentBody::Buffered(body),
        (_, None, _) => SentBody::NotHeld,
    }
}

const fn input_name(input: &Input) -> &'static str {
    match input {
        Input::Request(_) => "a request event",
        Input::Connected(_) => "a connection",
        Input::H2OpenInterrupted { .. } => "an interrupted HTTP/2 open",
        Input::ConnectFailed(_) => "a connection failure",
        Input::Response(_) => "a response event",
        Input::UpstreamClosed => "an upstream close",
        Input::ClientGone => "a client close",
        Input::Decision(_) => "an intercept decision",
        Input::HookReply(_) => "a hook reply",
        Input::PrefixDeadline => "the prefix deadline",
        Input::Abort { .. } => "an abort",
    }
}

const fn phase_name(phase: &Phase) -> &'static str {
    match phase {
        Phase::ReqHead => "the request head phase",
        Phase::ReqFraming => "the request framing phase",
        Phase::ReqBuffer(_) => "the request body phase",
        Phase::AwaitConnect(_) => "the connect wait",
        Phase::ReqStream(_) => "the request stream",
        Phase::RespHead => "the response head phase",
        Phase::RespFraming => "the response framing phase",
        Phase::RespPrefix(_) => "the response prefix phase",
        Phase::RespBuffer(_) => "the response body phase",
        Phase::RespStream(_) => "the response stream",
        Phase::Held(_) => "the intercept wait",
        Phase::Hooked(_) => "the hook wait",
        Phase::Done => "a finished exchange",
    }
}

/// bn-1x3zm: what in a request body's client framing a rebuild would drop:
/// a chunk extension (the decoder notes it as an anomaly of the body), or a
/// trailer section with any line in it. `None` when the body can be
/// rebuilt unchanged.
fn not_rebuildable(end: &End) -> Option<&'static str> {
    if let Some(anomaly) = end.anomalies.first() {
        return Some(
            if anomaly.kind == teapot_core::flow::AnomalyKind::ChunkExtension {
                "chunk extensions cannot be sent without changing them"
            } else {
                "the request body framing cannot be sent without changing it"
            },
        );
    }
    end.trailers
        .as_ref()
        .filter(|t| t.raw.as_slice() != b"\r\n" || !t.headers.is_empty())
        .map(|_| "request trailers cannot be sent without changing them")
}
