//! Direction-local WebSocket message interception (bn-2f58).
//!
//! The Lua `websocket_message` hook runs first. Its post-hook data message is
//! matched against the WebSocket selectors and the upgrade flow's ordinary
//! filter terms, then one direction is held in the shared intercept queue.
//! The opposite direction keeps polling. Ping, pong and close frames never
//! enter this module.
//!
//! A client-to-server operator edit is teapot's act: it is checked against
//! the current scope and pass before the queue releases it and during each
//! write and flush. The lease checks the exact connected address with
//! originated provenance. Content edits spend no pass unit. Forward and
//! drop remain available out of scope.
//!
//! Queue summaries contain no payload or upgrade headers. The explicit show
//! path can read a held payload for editing; filter failures and logs never
//! print it.

use std::sync::Arc;
use std::time::Duration;

use memchr::memmem::Finder;
use teapot_core::filter::eval::{Matcher, ScopedContext, Scratch};
use teapot_core::flow::{
    Annotations, BodyRef, Completeness, Flow, FlowId, FlowState, Origin, Provenance, WsDirection,
    WsMessage, WsOpcode,
};
use teapot_core::names::extract::{Extraction, extract_names};
use teapot_core::scope::Scope;
use teapot_store::config::intercept::{
    OnTimeout, WebSocketDirection, WebSocketOpcode, WebSocketRule,
};

use super::frames::Observed;
use crate::gate::lease::{LeaseCheckError, LeaseGuard};
use crate::intercept::queue::{
    HoldId, WebSocketConnectionBudget, WebSocketDecision, WebSocketEditGuard, WebSocketHoldError,
    WebSocketQueueError, WebSocketQueueLimits, WebSocketWaiter,
};
use crate::intercept::{IMPLICIT_FILTER, Intercept};
use crate::lua::events::Upgrade;
use crate::noise::FlowNoise;

/// A saturated WebSocket queue fails open and records this tag on the flow.
pub const QUEUE_FULL_TAG: &str = "intercept-ws-skipped:queue-full";
/// A message that would exceed a retained-byte budget, or (bn-3dgxq) that is
/// over the capture cap where a rule covers it, fails open with this
/// non-secret tag.
pub const BYTE_BUDGET_TAG: &str = "intercept-ws-skipped:byte-budget";
/// A message encountered after shutdown began fails open with this tag.
pub const STOPPING_TAG: &str = "intercept-ws-skipped:stopping";
/// A WebSocket message whose configured operator-pause deadline elapsed.
pub const TIMED_OUT_TAG: &str = "intercept-ws-timed-out";
/// Largest payload accepted from an operator edit.
pub const MAX_EDIT_BYTES: usize = 20 * 1024 * 1024;

/// A compiled WebSocket rule stored in `InterceptSet`.
#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    name: String,
    tag: String,
    matcher: Matcher,
    direction: WebSocketDirection,
    opcode: WebSocketOpcode,
    payload_contains: Option<Finder<'static>>,
}

impl CompiledRule {
    pub(crate) fn compile(rule: &WebSocketRule) -> Result<Self, String> {
        let filter = rule.filter.as_deref().unwrap_or(IMPLICIT_FILTER);
        let parsed = teapot_core::filter::parse(filter).map_err(|e| format!("filter: {e}"))?;
        Ok(Self {
            name: rule.name.clone(),
            tag: rule.tag(),
            matcher: Matcher::new(&parsed),
            direction: rule.direction,
            opcode: rule.opcode,
            payload_contains: rule
                .payload_contains
                .as_ref()
                .map(|needle| Finder::new(needle.as_bytes()).into_owned()),
        })
    }

    fn selects_message(&self, direction: WsDirection, opcode: WsOpcode, payload: &[u8]) -> bool {
        direction_matches(self.direction, direction)
            && opcode_matches(self.opcode, opcode)
            && self.payload_contains.as_ref().is_none_or(|finder| {
                // A byte miss also rules out a UTF-8 match. A byte hit
                // still needs valid UTF-8 for the entire text message.
                opcode == WsOpcode::Text
                    && finder.find(payload).is_some()
                    && std::str::from_utf8(payload).is_ok()
            })
    }

    fn matches_flow(&self, flow: &Flow, message: &WsMessage, scope: &Scope) -> bool {
        let mut view = flow.clone();
        view.websocket = Some(vec![message.clone()]);
        let noise = FlowNoise(None);
        let ctx = ScopedContext::new(scope, &noise);
        self.matcher.matches_with(&mut Scratch::new(), &view, &ctx)
    }
}

const fn direction_matches(rule: WebSocketDirection, message: WsDirection) -> bool {
    matches!(
        (rule, message),
        (WebSocketDirection::Both, _)
            | (
                WebSocketDirection::ClientToServer,
                WsDirection::ClientToServer
            )
            | (
                WebSocketDirection::ServerToClient,
                WsDirection::ServerToClient
            )
    )
}

const fn opcode_matches(rule: WebSocketOpcode, message: WsOpcode) -> bool {
    matches!(
        (rule, message),
        (WebSocketOpcode::Both, WsOpcode::Text | WsOpcode::Binary)
            | (WebSocketOpcode::Text, WsOpcode::Text)
            | (WebSocketOpcode::Binary, WsOpcode::Binary)
    )
}

fn message_bytes(message: &WsMessage) -> Option<&[u8]> {
    match &message.payload.content {
        BodyRef::Bytes(bytes) => Some(&bytes.0),
        _ => None,
    }
}

/// Per-upgraded-flow matcher. It keeps the live `Intercept` handle, not a
/// compiled snapshot, so a config replacement applies to the next message.
#[derive(Clone)]
pub struct WebSocketIntercept {
    intercept: Intercept,
    flow: Flow,
    flow_id: Option<FlowId>,
    edit_guard: Option<WebSocketEditGuard>,
    connection_budget: Arc<WebSocketConnectionBudget>,
}

impl std::fmt::Debug for WebSocketIntercept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketIntercept")
            .field("intercept", &self.intercept)
            .field("flow_id", &self.flow_id)
            .field("has_edit_guard", &self.edit_guard.is_some())
            .field("has_connection_budget", &true)
            .finish_non_exhaustive()
    }
}

impl WebSocketIntercept {
    /// Creates the matcher for a valid WebSocket upgrade.
    #[must_use]
    pub fn new(intercept: Intercept, upgrade: &Upgrade<'_>, lease: LeaseGuard) -> Self {
        let mut annotations = Annotations::default();
        annotations.tags.extend(upgrade.tags.iter().cloned());
        let flow_id = upgrade.id;
        let flow = Flow {
            http_version: None,
            h2_stream: None,
            id: flow_id.unwrap_or(FlowId(0)),
            state: FlowState::Live,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: upgrade.destination.cloned(),
            connection: upgrade.facts.clone(),
            request: upgrade.request.clone(),
            request_sent: None,
            response: Some(upgrade.response.clone()),
            response_sent: None,
            tunnel: None,
            websocket: Some(Vec::new()),
            error: None,
            annotations,
        };
        Self {
            intercept,
            flow,
            flow_id,
            edit_guard: upgrade
                .destination
                .cloned()
                .map(|destination| WebSocketEditGuard {
                    request: upgrade.request.clone(),
                    destination,
                    facts: upgrade.facts.clone(),
                    lease,
                }),
            connection_budget: Arc::new(WebSocketConnectionBudget::default()),
        }
    }

    /// Conservative whole-message wire bytes the live configuration may hold
    /// for one candidate. Admission later charges the exact held wire suffix
    /// plus four payload-sized buffers.
    pub(crate) fn payload_hold_cap(&self, relay_cap: u64) -> Option<u64> {
        let set = self.intercept.current();
        if set.websocket.is_empty() {
            return None;
        }
        let payload = set.websocket_message_retained_bytes / 5;
        Some(relay_cap.min(u64::try_from(payload).unwrap_or(u64::MAX)))
    }

    /// bn-3s5la: whether a rule covers `message`, whose payload could not be
    /// read. A rule's `payload_contains` counts as met for a text message,
    /// since it cannot be ruled out. For a binary one it can: it only ever
    /// matches text ([`CompiledRule::selects_message`]), so such a rule would not
    /// have paused the message had it been readable, and must not close the
    /// connection over it.
    pub(crate) fn applies(&self, message: &WsMessage, scope: &Scope) -> bool {
        let set = self.intercept.current();
        set.websocket.iter().any(|rule| {
            direction_matches(rule.direction, message.direction)
                && opcode_matches(rule.opcode, message.opcode)
                && (rule.payload_contains.is_none() || message.opcode == WsOpcode::Text)
                && rule.matches_flow(&self.flow, message, scope)
        })
    }

    /// Checks complete, untouched data messages from one read before its
    /// wire bytes are released. A config change during this check leaves the
    /// batch to the ordinary per-message path.
    pub(crate) fn batch_misses(&self, direction: WsDirection, found: &[Observed]) -> bool {
        let set = self.intercept.current();
        let misses = found.iter().all(|observed| {
            let Observed::Message(captured) = observed else {
                return false;
            };
            captured.completeness == Completeness::Complete
                && captured.unreadable.is_none()
                && matches!(captured.opcode, WsOpcode::Text | WsOpcode::Binary)
                && !set
                    .websocket
                    .iter()
                    .any(|rule| rule.selects_message(direction, captured.opcode, &captured.payload))
        });
        misses && Arc::ptr_eq(&set, &self.intercept.current())
    }

    /// Matches and queues one post-Lua complete data message. `None` means no
    /// rule matched. A hold error means fail open with a non-secret tag.
    pub(crate) fn hold(
        &self,
        message: &WsMessage,
        held_wire_bytes: usize,
        scope: &Scope,
    ) -> Option<Result<Pause, WebSocketHoldError>> {
        if !matches!(message.opcode, WsOpcode::Text | WsOpcode::Binary) {
            return None;
        }
        let payload = message_bytes(message)?;
        let cut_from = (message.payload.completeness != Completeness::Complete).then(|| {
            let kept = payload.len() as u64;
            message
                .payload
                .observed_len
                .map_or(kept, |len| len.max(kept))
        });
        let set = self.intercept.current();
        let rule = set.websocket.iter().find(|rule| {
            rule.selects_message(message.direction, message.opcode, payload)
                && rule.matches_flow(&self.flow, message, scope)
        })?;
        let limits = WebSocketQueueLimits {
            items: set.websocket_queue_capacity,
            message_bytes: set.websocket_message_retained_bytes,
            connection_bytes: set.websocket_connection_retained_bytes,
            queue_bytes: set.websocket_queue_retained_bytes,
        };
        Some(
            self.intercept
                .queue()
                .hold_websocket(
                    self.flow_id,
                    &rule.name,
                    message.seq,
                    message.direction,
                    message.opcode,
                    payload,
                    cut_from,
                    held_wire_bytes,
                    self.edit_guard.clone(),
                    &self.connection_budget,
                    limits,
                )
                .map(|waiter| Pause {
                    waiter,
                    tag: rule.tag.clone(),
                    timeout: set.websocket_timeout,
                    on_timeout: set.on_timeout,
                }),
        )
    }
}

/// Relay state for a direction-local operator pause.
#[derive(Debug)]
pub(crate) struct Pause {
    pub(crate) waiter: WebSocketWaiter,
    pub(crate) tag: String,
    pub(crate) timeout: Duration,
    pub(crate) on_timeout: OnTimeout,
}

/// A safe edit refusal. The queue remains paused for every error.
#[derive(Debug, Clone, thiserror::Error)]
pub enum WebSocketEditError {
    /// The message is no longer paused.
    #[error(transparent)]
    Queue(#[from] WebSocketQueueError),
    /// A text edit must remain valid UTF-8.
    #[error("a WebSocket text-message edit must be valid UTF-8")]
    InvalidUtf8,
    /// Only the first part of the message was kept. An edit would replace
    /// all of it, and the operator never saw the rest.
    #[error("{}", cut_refusal(*kept, *len))]
    Cut {
        /// The paused message.
        id: HoldId,
        /// Bytes kept.
        kept: usize,
        /// Bytes seen of the message. No more than `kept` when the rest could
        /// not be inflated: its length is not known then.
        len: u64,
    },
    /// Bounded operator edit size.
    #[error("a WebSocket message edit is larger than {MAX_EDIT_BYTES} bytes")]
    TooLarge,
    /// The current scope or pass refused the client-to-server edit.
    #[error("{0}")]
    Refused(Box<crate::gate::Refusal>),
    /// A malformed upgrade without a known destination cannot be edited
    /// toward the server.
    #[error("the WebSocket destination is unknown; the message stays paused")]
    NoDestination,
    /// The upstream connection ended before authorization.
    #[error("the WebSocket upstream connection ended; the message stays paused")]
    ConnectionEnded,
    /// Originated edits are refused while stop admission is closed.
    #[error(transparent)]
    Stopped(#[from] crate::stop::StopRefused),
    /// The handle was not bound to its engine's stop controller.
    #[error("the WebSocket edit stop controller is unavailable")]
    StopUnavailable,
}

fn cut_refusal(kept: usize, len: u64) -> String {
    let of = if len > kept as u64 {
        format!("{kept} of {len} bytes")
    } else {
        format!("{kept} bytes")
    };
    format!(
        "teapot kept only the first {of} of this WebSocket message, and an edit would lose the rest; the message stays paused: forward it unchanged or drop it"
    )
}

/// An operator replacement's authorization, carried through partial writes
/// and the flush. A refusal after queue release interrupts delivery.
pub(crate) struct AdmittedEdit {
    pub(crate) ticket: crate::stop::Ticket,
    gate: crate::gate::Gate,
    scope: crate::gate::scope::ScopeSnapshot,
    connection: WebSocketEditGuard,
    extraction: Extraction,
    permit: crate::gate::Permit,
}

impl std::fmt::Debug for AdmittedEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedEdit").finish_non_exhaustive()
    }
}

impl AdmittedEdit {
    /// Lock order is scope, then pass. The callback only performs one
    /// nonblocking transport poll. Neither lock is kept across an await.
    pub(crate) fn poll_if_allowed<T>(
        &self,
        poll: impl FnOnce() -> T,
    ) -> Result<T, WebSocketEditError> {
        let guard = &self.connection;
        let result = self.scope.poll_allowed(
            |scope| {
                crate::gate::scope::check_originated_extracted(
                    scope,
                    &guard.request,
                    &guard.facts,
                    &guard.destination,
                    &self.extraction,
                )
                .map_err(|refusal| self.refused(refusal))
            },
            || guard.lease.check_then(&self.permit, poll),
        )?;
        result.map_err(|error| match error {
            LeaseCheckError::Closed => WebSocketEditError::ConnectionEnded,
            LeaseCheckError::Refused(refusal) => self.refused(refusal),
        })
    }

    fn refused(&self, refusal: crate::gate::Refusal) -> WebSocketEditError {
        WebSocketEditError::Refused(Box::new(self.gate.count_refusal(refusal)))
    }
}

impl Intercept {
    /// Forward a paused WebSocket message in its current post-Lua form.
    ///
    /// # Errors
    ///
    /// [`WebSocketQueueError::NotHeld`] when `id` is no longer paused.
    pub fn websocket_forward(&self, id: HoldId) -> Result<(), WebSocketQueueError> {
        self.queue()
            .resume_websocket(id, WebSocketDecision::Forward)
    }

    /// Drop a paused WebSocket data message.
    ///
    /// # Errors
    ///
    /// [`WebSocketQueueError::NotHeld`] when `id` is no longer paused.
    pub fn websocket_drop(&self, id: HoldId) -> Result<(), WebSocketQueueError> {
        self.queue().resume_websocket(id, WebSocketDecision::Drop)
    }

    /// Edit and release a paused message. On every error it stays paused, so
    /// an out-of-scope original is forwarded only by a later explicit forward.
    ///
    /// # Errors
    ///
    /// [`WebSocketEditError`] when the message is gone or was not kept whole,
    /// the payload is too
    /// large or invalid UTF-8 text, or a client-to-server edit is outside the
    /// current scope.
    pub fn websocket_edit(&self, id: HoldId, payload: Vec<u8>) -> Result<(), WebSocketEditError> {
        let held = self
            .queue()
            .websocket_get(id)
            .ok_or(WebSocketQueueError::NotHeld(id))?;
        // A guard: with today's limits no message over the capture cap gets
        // here. The cap is 20 MiB (`DEFAULT_MESSAGE_CAP`, not a setting), a
        // pause is charged four times the kept part plus the wire bytes
        // (`websocket_retained_charge`), so 80 MiB and more, and the largest
        // `intercept.websocket-message-retained-bytes` is 32 MiB. It matters
        // once one of the three changes.
        //
        // One that fails to inflate part-way can get here at any size: held
        // for one rule, and matched by another that was added after the
        // failure. It is refused too. One that could not be inflated from its
        // start is not: it is kept whole, but as its compressed wire bytes.
        if let Some(len) = held.snapshot.cut_from {
            return Err(WebSocketEditError::Cut {
                id,
                kept: held.snapshot.payload.len(),
                len,
            });
        }
        if payload.len() > MAX_EDIT_BYTES {
            return Err(WebSocketEditError::TooLarge);
        }
        if held.snapshot.opcode == WsOpcode::Text && std::str::from_utf8(&payload).is_err() {
            return Err(WebSocketEditError::InvalidUtf8);
        }
        let admitted = if held.snapshot.direction == WsDirection::ClientToServer {
            let guard = held
                .snapshot
                .edit_guard
                .ok_or(WebSocketEditError::NoDestination)?;
            let stop = self.stop.get();
            let extraction = extract_names(&guard.request, &guard.facts);
            crate::gate::scope::check_originated_extracted(
                &self.scope().current(),
                &guard.request,
                &guard.facts,
                &guard.destination,
                &extraction,
            )
            .map_err(|refusal| {
                let refusal = match stop {
                    Some(stop) => stop.gate().count_refusal(refusal),
                    None => refusal,
                };
                WebSocketEditError::Refused(Box::new(refusal))
            })?;
            let stop = stop.ok_or(WebSocketEditError::StopUnavailable)?;
            let ticket = stop.admit(crate::stop::Work::new(
                crate::stop::WorkKind::InterceptResume,
                "an intercepted WebSocket message resumed with edits",
            ))?;
            let gate = stop.gate();
            let permit = gate
                .check_request(&extraction, crate::gate::Provenance::Originated)
                .map_err(|refusal| WebSocketEditError::Refused(Box::new(refusal)))?;
            let admitted = AdmittedEdit {
                ticket,
                gate: gate.clone(),
                scope: self.scope().clone(),
                connection: guard,
                extraction,
                permit,
            };
            admitted.poll_if_allowed(|| ())?;
            Some(Box::new(admitted))
        } else {
            None
        };
        self.queue()
            .resume_websocket(id, WebSocketDecision::Edit(payload, admitted))?;
        Ok(())
    }
}

/// Maps the configured timeout action to the relay decision.
pub(crate) const fn timeout_decision(on_timeout: OnTimeout) -> WebSocketDecision {
    match on_timeout {
        OnTimeout::Forward => WebSocketDecision::Forward,
        OnTimeout::Drop => WebSocketDecision::Drop,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use teapot_core::flow::{
        Body, ConnectionFacts, Delivery, Destination, Headers, HttpVersion, Request, RequestLine,
        Response, Scheme, StatusLine, Timing, WireBytes,
    };
    use teapot_core::scope::{Scope, ScopeEntry};
    use teapot_store::config::intercept::{Intercept as Section, WebSocketRule};
    use time::OffsetDateTime;

    use super::*;
    use crate::clock::{Clock, SharedClock};
    use crate::gate::scope::ScopeSnapshot;

    #[derive(Debug)]
    struct FixedClock;

    fn epoch() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(0).expect("epoch")
    }

    impl Clock for FixedClock {
        fn now_utc(&self) -> OffsetDateTime {
            epoch()
        }

        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
    }

    fn clock() -> SharedClock {
        Arc::new(FixedClock)
    }

    fn scope() -> ScopeSnapshot {
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse("example.test").expect("scope entry")),
            Ok(true)
        );
        ScopeSnapshot::new(scope)
    }

    fn request() -> Request {
        let mut headers = Headers::new();
        headers.push(b"host".to_vec(), b"example.test".to_vec());
        headers.push(b"authorization".to_vec(), b"Bearer top-secret".to_vec());
        Request {
            line: Some(RequestLine {
                method: WireBytes::from(b"GET".as_slice()),
                target: WireBytes::from(b"/ws".as_slice()),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(Vec::new()),
            anomalies: Vec::new(),
            timing: Timing::starting(epoch()),
        }
    }

    fn response() -> Response {
        Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 101,
                reason: WireBytes::from(b"Switching Protocols".as_slice()),
            }),
            headers: Headers::new(),
            body: None,
            trailers: None,
            raw_head: WireBytes(Vec::new()),
            anomalies: Vec::new(),
            timing: Timing::starting(epoch()),
        }
    }

    fn section(capacity: usize) -> Section {
        Section {
            websocket_queue_capacity: capacity,
            websocket_rules: vec![WebSocketRule {
                name: "commands".to_owned(),
                filter: Some("host:example.test".to_owned()),
                direction: WebSocketDirection::ClientToServer,
                opcode: WebSocketOpcode::Text,
                payload_contains: Some("command=".to_owned()),
                enabled: true,
            }],
            ..Section::default()
        }
    }

    fn setup(section: &Section) -> (Intercept, WebSocketIntercept, ScopeSnapshot) {
        let scope = scope();
        let intercept = Intercept::load(section, scope.clone(), clock(), None);
        let request = request();
        let response = response();
        let destination = Destination {
            scheme: Scheme::Http,
            host: "example.test".to_owned(),
            port: 80,
        };
        let facts = ConnectionFacts::default();
        let upgrade = Upgrade {
            id: Some(FlowId(7)),
            request: &request,
            response: &response,
            destination: Some(&destination),
            facts: &facts,
            tags: &[],
            provenance: teapot_core::flow::Provenance::Relayed,
        };
        let websocket = WebSocketIntercept::new(
            intercept.clone(),
            &upgrade,
            crate::gate::Lease::never().guard(),
        );
        (intercept, websocket, scope)
    }

    fn message(direction: WsDirection, opcode: WsOpcode, payload: &[u8]) -> WsMessage {
        let mut body = Body::complete_bytes(payload.to_vec());
        body.delivery = Delivery::Streamed { from: 0 };
        WsMessage {
            compression: None,
            wire_len: None,
            seq: 2,
            direction,
            opcode,
            payload: body,
            provenance: teapot_core::flow::WsProvenance::Relayed,
            received_payload: None,
            at: epoch(),
        }
    }

    mod cancelled_write {
        use teapot_store::config::lua::LuaConfig;

        use super::*;
        use crate::lua::Lua;
        use crate::lua::events::WsHooks;
        use crate::lua::loader::ScriptDirs;

        use std::future::{Future, ready};
        use std::io;
        use std::pin::Pin;
        use std::sync::Mutex;
        use std::task::{Context, Poll};

        use asupersync::Cx;
        use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
        use asupersync::runtime::RuntimeBuilder;
        use teapot_store::queue::CommitMark;
        use teapot_store::record::{FlowStart, Record};

        use crate::capture::bus::{BusConfig, EventBus};
        use crate::capture::flow::{FlowCapture, Marks};
        use crate::gate::Lease;
        use crate::obs::counters::Counters;
        use crate::pipeline::capture::{CaptureEvent, RecordSink, SinkClosed};
        use crate::websocket::WsLimits;
        use crate::websocket::handshake::Switch;
        use crate::websocket::relay::{Early, WsCapture, WsEnd, frame_bytes, relay};

        #[derive(Clone)]
        struct Sink {
            records: Arc<Mutex<Vec<Record>>>,
            accept_batch: bool,
        }

        impl RecordSink for Sink {
            fn start_flow(
                &self,
                _: FlowStart,
            ) -> impl Future<Output = Result<FlowId, SinkClosed>> + Send + '_ {
                ready(Ok(FlowId(7)))
            }

            fn send(
                &self,
                record: Record,
            ) -> impl Future<Output = Result<(), SinkClosed>> + Send + '_ {
                self.records.lock().expect("sink").push(record);
                ready(Ok(()))
            }

            fn try_send_batch(&self, records: &mut Vec<Record>) -> bool {
                if self.accept_batch {
                    self.records.lock().expect("sink").append(records);
                }
                self.accept_batch
            }
        }

        impl Marks for Sink {
            fn mark(&self) -> Option<CommitMark> {
                None
            }

            fn watch(&self, _: &EventBus) {}
        }

        struct Stream<'a> {
            input: &'a [u8],
            written: Vec<u8>,
            cx: &'a Cx,
        }

        impl AsyncRead for Stream<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let (read, rest) = self.input.split_at(self.input.len().min(out.remaining()));
                out.put_slice(read);
                self.input = rest;
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Stream<'_> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.written.is_empty() {
                    self.written.push(data[0]);
                    return Poll::Ready(Ok(1));
                }
                self.cx.set_cancel_requested(true);
                Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        #[test]
        fn a_rule_miss_cut_part_way_by_a_cancelled_write_is_captured_as_interrupted() {
            for accept_batch in [false, true] {
                check_cancelled_write(accept_batch);
            }
        }

        fn check_cancelled_write(accept_batch: bool) {
            let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
            runtime.block_on(async {
                let cx = Cx::current().expect("task context");
                let (intercept, websocket, _) = setup(&section(4));
                let payload = b"status";
                let wire = frame_bytes(WsDirection::ClientToServer, WsOpcode::Text, payload)
                    .expect("masked frame");
                let mut client = Stream {
                    input: &wire,
                    written: Vec::new(),
                    cx: &cx,
                };
                let mut server = Stream {
                    input: &[],
                    written: Vec::new(),
                    cx: &cx,
                };
                let sink = Sink {
                    records: Arc::default(),
                    accept_batch,
                };
                let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
                let mut recorder = FlowCapture::new(Some(sink.clone()), Arc::default(), &bus);
                recorder
                    .record(
                        CaptureEvent::Start(Box::new(FlowStart::from_flow(&websocket.flow))),
                        std::future::pending(),
                    )
                    .await;
                let report = Box::pin(relay(
                    &cx,
                    &mut client,
                    &mut server,
                    Early::default(),
                    Switch::WebSocket {
                        extensions: crate::websocket::deflate::Answer::None,
                    },
                    WsLimits::default(),
                    WsCapture {
                        recorder: &mut recorder,
                        clock: clock(),
                        give_up: Duration::from_secs(1),
                        scope: scope(),
                        hooks: None,
                        intercept: Some(websocket),
                        injection: None,
                    },
                    &Lease::never(),
                ))
                .await;
                assert_eq!(report.end, WsEnd::Cancelled);
                assert_eq!(server.written, wire[..1]);
                assert_eq!(report.summary.client_to_server, 1);
                assert_eq!(intercept.queue().websocket_len(), 0);
                let records = std::mem::take(&mut *sink.records.lock().expect("sink"));
                let [Record::FlowUpdate(_), Record::WebSocket(record)] = records.as_slice() else {
                    panic!("expected one WebSocket record, got {records:?}");
                };
                assert_eq!(
                    record.payload,
                    teapot_store::record::BodyContent::Bytes(payload.to_vec())
                );
                // bn-23vf: one byte of its frame was written: as far as it
                // went, not relayed whole.
                assert_eq!(record.completeness, Completeness::Interrupted);
            });
        }

        /// th-2v69kp: a peer whose read puts a rule in place just before it
        /// returns the read's bytes.
        struct RuleInRead<'a> {
            reads: std::collections::VecDeque<Vec<u8>>,
            rule: Option<(&'a Intercept, Section)>,
            written: Vec<u8>,
        }

        impl AsyncRead for RuleInRead<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let Some(read) = self.reads.pop_front() else {
                    return Poll::Ready(Ok(()));
                };
                if self.reads.is_empty()
                    && let Some((intercept, rule)) = self.rule.take()
                {
                    intercept.replace(&rule).expect("rule");
                }
                out.put_slice(&read);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for RuleInRead<'_> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.written.extend_from_slice(data);
                Poll::Ready(Ok(data.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        /// A rule in place before the bytes were read judges every message
        /// that begins in them: whole reads, and one that also ends the
        /// message under way.
        #[test]
        fn a_rule_that_comes_during_a_read_judges_the_messages_that_begin_in_it() {
            for direction in [WsDirection::ClientToServer, WsDirection::ServerToClient] {
                for compressed in [false, true] {
                    for tail in [false, true] {
                        check_rule_in_read(direction, compressed, tail);
                    }
                }
            }
        }

        /// bn-3dgxq: the same without a valid handshake, where nothing is
        /// parsed: the connection ends before a byte of that read goes on,
        /// whichever side sent it.
        #[test]
        fn a_rule_that_comes_during_a_read_closes_a_connection_without_a_handshake() {
            for direction in [WsDirection::ClientToServer, WsDirection::ServerToClient] {
                let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
                runtime.block_on(async {
                    let cx = Cx::current().expect("task context");
                    let (intercept, websocket, _) = setup(&Section::default());
                    let source = RuleInRead {
                        reads: [b"before".to_vec(), b"after".to_vec()].into(),
                        rule: Some((&intercept, section(4))),
                        written: Vec::new(),
                    };
                    let sink = RuleInRead {
                        reads: std::collections::VecDeque::new(),
                        rule: None,
                        written: Vec::new(),
                    };
                    let (mut client, mut server) = match direction {
                        WsDirection::ClientToServer => (source, sink),
                        WsDirection::ServerToClient => (sink, source),
                    };
                    let records = Sink {
                        records: Arc::default(),
                        accept_batch: true,
                    };
                    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
                    let mut recorder = FlowCapture::new(Some(records), Arc::default(), &bus);
                    let report = Box::pin(relay(
                        &cx,
                        &mut client,
                        &mut server,
                        Early::default(),
                        Switch::Invalid(crate::websocket::handshake::Invalid::NoKey),
                        WsLimits::default(),
                        WsCapture {
                            recorder: &mut recorder,
                            clock: clock(),
                            give_up: Duration::from_secs(1),
                            scope: scope(),
                            hooks: None,
                            intercept: Some(websocket),
                            injection: None,
                        },
                        &Lease::never(),
                    ))
                    .await;
                    let received = match direction {
                        WsDirection::ClientToServer => server.written,
                        WsDirection::ServerToClient => client.written,
                    };
                    assert_eq!(received, b"before", "{direction:?}");
                    assert_eq!(report.end, WsEnd::Unreadable, "{direction:?}");
                });
            }
        }

        /// th-1zo9xx: a peer that takes at most `take` bytes a write, after
        /// `stalls` polls that take none, and whose write puts a rule in
        /// place before it returns, once so many bytes have arrived. One that
        /// `resets` sends nothing and fails once it got a byte.
        struct RuleInWrite<'a> {
            reads: std::collections::VecDeque<Vec<u8>>,
            take: usize,
            stalls: usize,
            resets: bool,
            act: Option<(Act<'a>, usize)>,
            /// bn-urw5j: done as the last read returns.
            last_read: Option<Act<'a>>,
            /// bn-urw5j: once so many bytes have arrived no more are taken
            /// until this is done. It is done between two writes, from this
            /// peer's read: a script's edit is written under the scope's
            /// guard, where the scope cannot change.
            between: Option<(Act<'a>, usize)>,
            refusing: bool,
            written: Vec<u8>,
        }

        type Act<'a> = Box<dyn FnOnce() + 'a>;

        /// Puts `rule` in place.
        fn adds(intercept: &Intercept, rule: Section) -> Act<'_> {
            Box::new(move || {
                intercept.replace(&rule).expect("rule");
            })
        }

        impl RuleInWrite<'_> {
            fn sending(bytes: &[u8]) -> Self {
                Self {
                    reads: [bytes.to_vec()].into(),
                    take: usize::MAX,
                    stalls: 0,
                    resets: false,
                    act: None,
                    last_read: None,
                    between: None,
                    refusing: false,
                    written: Vec::new(),
                }
            }
        }

        impl AsyncRead for RuleInWrite<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                task: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.resets {
                    if !self.written.is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                    }
                    task.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if self.between.is_some() && !self.refusing {
                    task.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if let Some((act, _)) = self.between.take() {
                    act();
                }
                if let Some(read) = self.reads.pop_front() {
                    if self.reads.is_empty()
                        && let Some(act) = self.last_read.take()
                    {
                        act();
                    }
                    out.put_slice(&read);
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for RuleInWrite<'_> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                task: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.stalls > 0 {
                    self.stalls -= 1;
                    task.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if (self.between.as_ref()).is_some_and(|(_, at)| self.written.len() >= *at) {
                    self.refusing = true;
                    task.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let n = data.len().min(self.take);
                self.written.extend_from_slice(&data[..n]);
                let arrived = self.written.len();
                if let Some((act, _)) = self.act.take_if(|(_, at)| arrived >= *at) {
                    act();
                }
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        const BOTH: [WsDirection; 2] = [WsDirection::ClientToServer, WsDirection::ServerToClient];

        /// [`section`] with its rule for text messages in `direction`.
        fn section_for(direction: WsDirection) -> Section {
            let mut section = section(4);
            section.websocket_rules[0].direction = match direction {
                WsDirection::ClientToServer => WebSocketDirection::ClientToServer,
                WsDirection::ServerToClient => WebSocketDirection::ServerToClient,
            };
            section
        }

        /// Relays `direction` from `source` to `sink` until the end. What
        /// each side got, how it ended, and what was recorded.
        fn relay_between(
            direction: WsDirection,
            switch: Switch,
            websocket: WebSocketIntercept,
            source: RuleInWrite<'_>,
            sink: RuleInWrite<'_>,
        ) -> (Vec<u8>, Vec<u8>, WsEnd, Vec<Record>) {
            relay_with(direction, switch, websocket, None, scope(), source, sink)
        }

        /// [`relay_between`] with `hooks`, under `scope`.
        fn relay_with(
            direction: WsDirection,
            switch: Switch,
            websocket: WebSocketIntercept,
            hooks: Option<WsHooks<'_>>,
            scope: ScopeSnapshot,
            mut source: RuleInWrite<'_>,
            mut sink: RuleInWrite<'_>,
        ) -> (Vec<u8>, Vec<u8>, WsEnd, Vec<Record>) {
            let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
            runtime.block_on(async {
                let cx = Cx::current().expect("task context");
                let records = Sink {
                    records: Arc::default(),
                    accept_batch: true,
                };
                let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
                let mut recorder = FlowCapture::new(Some(records.clone()), Arc::default(), &bus);
                recorder
                    .record(
                        CaptureEvent::Start(Box::new(FlowStart::from_flow(&websocket.flow))),
                        std::future::pending(),
                    )
                    .await;
                let (client, server) = match direction {
                    WsDirection::ClientToServer => (&mut source, &mut sink),
                    WsDirection::ServerToClient => (&mut sink, &mut source),
                };
                let report = Box::pin(relay(
                    &cx,
                    client,
                    server,
                    Early::default(),
                    switch,
                    WsLimits::default(),
                    WsCapture {
                        recorder: &mut recorder,
                        clock: clock(),
                        give_up: Duration::from_secs(1),
                        scope,
                        hooks,
                        intercept: Some(websocket),
                        injection: None,
                    },
                    &Lease::never(),
                ))
                .await;
                let records = std::mem::take(&mut *records.records.lock().expect("sink"));
                (source.written, sink.written, report.end, records)
            })
        }

        const NO_HANDSHAKE: Switch = Switch::Invalid(crate::websocket::handshake::Invalid::NoKey);

        /// th-1zo9xx: a rule that comes between two partial writes stops the
        /// rest of a read that passed when it was looked at.
        #[test]
        fn a_rule_that_comes_during_a_write_stops_the_rest_without_a_handshake() {
            for direction in BOTH {
                let (intercept, websocket, _) = setup(&Section::default());
                let mut sink = RuleInWrite::sending(b"");
                sink.take = 1;
                sink.act = Some((adds(&intercept, section(4)), 1));
                let source = RuleInWrite::sending(b"AB");
                let (_, got, end, records) =
                    relay_between(direction, NO_HANDSHAKE, websocket, source, sink);
                assert_eq!(got, b"A", "{direction:?}");
                assert_eq!(end, WsEnd::Unreadable, "{direction:?}");
                let records = format!("{records:?}");
                assert!(
                    records.contains("websocket-closed-handshake:"),
                    "{direction:?}: {records}"
                );
            }
        }

        /// th-1zo9xx: the same where the other direction's write brings the
        /// rule, and this one has written nothing of its read yet.
        #[test]
        fn a_rule_that_comes_during_the_other_directions_write_stops_a_read_that_waits() {
            for direction in BOTH {
                let (intercept, websocket, _) = setup(&Section::default());
                let mut source = RuleInWrite::sending(b"waits");
                source.act = Some((adds(&intercept, section(4)), 1));
                let mut sink = RuleInWrite::sending(b"goes");
                sink.stalls = 1;
                let (back, got, end, _) =
                    relay_between(direction, NO_HANDSHAKE, websocket, source, sink);
                assert_eq!(back, b"goes", "{direction:?}");
                assert_eq!(got, b"", "{direction:?}");
                assert_eq!(end, WsEnd::Unreadable, "{direction:?}");
            }
        }

        /// th-1zo9xx: the connection ends for another reason in the same
        /// step in which the rule stopped the rest: it ends, and nothing
        /// more is written.
        #[test]
        fn a_connection_that_ends_as_a_rule_stops_the_rest_writes_no_more() {
            let (intercept, websocket, _) = setup(&Section::default());
            let source = RuleInWrite::sending(b"AB");
            let mut sink = RuleInWrite::sending(b"");
            sink.resets = true;
            sink.take = 1;
            sink.act = Some((adds(&intercept, section(4)), 1));
            let (_, got, end, _) = relay_between(
                WsDirection::ClientToServer,
                NO_HANDSHAKE,
                websocket,
                source,
                sink,
            );
            assert_eq!(got, b"A");
            assert!(!matches!(end, WsEnd::Closed | WsEnd::Unreadable), "{end:?}");
        }

        /// th-1zo9xx: without a rule every byte passes, however slowly.
        #[test]
        fn what_nothing_covers_passes_whole_through_partial_writes() {
            for direction in BOTH {
                let (_, websocket, _) = setup(&Section::default());
                let mut sink = RuleInWrite::sending(b"");
                sink.take = 1;
                let source = RuleInWrite::sending(b"not a frame");
                let (_, got, end, _) =
                    relay_between(direction, NO_HANDSHAKE, websocket, source, sink);
                assert_eq!(got, b"not a frame", "{direction:?}");
                assert_eq!(end, WsEnd::Closed, "{direction:?}");
            }
        }

        /// th-1zo9xx: after bytes that break the protocol. The frame before
        /// them was parsed and goes on whole. Of the rest nothing more is
        /// written: the connection closes, or, behind a Close, goes on to its
        /// end without them. `held`: a rule for the other direction had
        /// teapot hold the bytes first.
        #[test]
        fn a_rule_that_comes_during_a_write_stops_the_rest_of_a_broken_stream() {
            for direction in BOTH {
                for held in [false, true] {
                    for after_close in [false, true] {
                        for past in [false, true] {
                            check_rule_in_broken_write(direction, held, after_close, past);
                        }
                    }
                }
            }
        }

        /// The rule comes with the first byte of the good frame, or, `past`
        /// it, with the first byte that was not parsed.
        fn check_rule_in_broken_write(
            direction: WsDirection,
            held: bool,
            after_close: bool,
            past: bool,
        ) {
            let case = format!("{direction:?} held={held} after_close={after_close} past={past}");
            let other = match direction {
                WsDirection::ClientToServer => WsDirection::ServerToClient,
                WsDirection::ServerToClient => WsDirection::ClientToServer,
            };
            let first = if held {
                section_for(other)
            } else {
                Section::default()
            };
            let (intercept, websocket, _) = setup(&first);
            let mut good = frame_bytes(direction, WsOpcode::Text, &[0x03, 0xe8]).expect("frame");
            if after_close {
                // The same two bytes as a Close's code.
                good[0] = 0x88;
            }
            let mut bad = frame_bytes(direction, WsOpcode::Text, b"command=list").expect("frame");
            if !after_close {
                // A reserved opcode.
                bad[0] = 0x83;
            }
            let wire = [&good[..], &bad[..]].concat();
            let rule_at = if past { good.len() + 1 } else { 1 };
            let mut sink = RuleInWrite::sending(b"");
            sink.take = 1;
            sink.act = Some((adds(&intercept, section_for(direction)), rule_at));
            let (_, got, end, records) = relay_between(
                direction,
                Switch::WebSocket {
                    extensions: crate::websocket::deflate::Answer::None,
                },
                websocket,
                RuleInWrite::sending(&wire),
                sink,
            );
            assert_eq!(got, wire[..good.len() + usize::from(past)], "{case}");
            let messages: Vec<_> = records
                .iter()
                .filter_map(|record| match record {
                    Record::WebSocket(message) => Some(message),
                    _ => None,
                })
                .collect();
            let [message] = messages.as_slice() else {
                panic!("{case}: expected one message, got {messages:?}");
            };
            // It went out whole, and is recorded once and so.
            assert_eq!(message.completeness, Completeness::Complete, "{case}");
            assert_eq!(
                message.provenance,
                teapot_core::flow::WsProvenance::Relayed,
                "{case}"
            );
            let tagged = format!("{records:?}").contains("websocket-closed-unread:");
            assert_eq!(tagged, !after_close, "{case}");
            let expected = if after_close {
                WsEnd::Closed
            } else {
                WsEnd::Unreadable
            };
            assert_eq!(end, expected, "{case}");
        }

        /// Uppercases every text message.
        const UPPER: &str = "local t = require('teapot')\nt.on('websocket_message', function(flow)\n  flow.message.text = flow.message.text:upper()\nend)\n";

        /// bn-urw5j: the real Lua host over a directory of its own.
        struct Scripts {
            dir: tempfile::TempDir,
            lua: Lua,
        }

        impl Scripts {
            /// With no script loaded.
            fn none() -> Self {
                let scripts = Self {
                    dir: tempfile::tempdir().expect("directory"),
                    lua: Lua::start(&LuaConfig {
                        hook_deadline: Duration::from_secs(30),
                        ..LuaConfig::default()
                    }),
                };
                let dirs = ScriptDirs {
                    user: Some(scripts.dir.path().to_owned()),
                    project: None,
                };
                scripts.on_a_thread(async |cx, lua| {
                    lua.load_scripts(cx, dirs, None).await.expect("load");
                });
                scripts
            }

            /// Adds [`UPPER`] by a reload.
            fn upper(&self) {
                std::fs::write(self.dir.path().join("upper.lua"), UPPER).expect("script");
                self.on_a_thread(async |cx, lua| {
                    let set = lua.reload_scripts(cx, None).await.expect("reload");
                    assert!(set.running.iter().any(|id| id.name == "upper"));
                });
            }

            /// A load waits for the Lua threads: not in the relay's runtime.
            fn on_a_thread(&self, work: impl AsyncFnOnce(&Cx, &Lua) + Send) {
                std::thread::scope(|threads| {
                    threads.spawn(|| {
                        let runtime = RuntimeBuilder::new().build().expect("runtime");
                        runtime.block_on(async {
                            work(&Cx::current().expect("task context"), &self.lua).await;
                        });
                    });
                });
            }
        }

        impl Drop for Scripts {
            fn drop(&mut self) {
                self.lua.stop();
            }
        }

        const PLAIN: Switch = Switch::WebSocket {
            extensions: crate::websocket::deflate::Answer::None,
        };

        /// [`relay_with`] the hooks of `scripts`, under `scope`.
        fn relay_hooked(
            direction: WsDirection,
            scripts: &Scripts,
            scope: &ScopeSnapshot,
            source: RuleInWrite<'_>,
            sink: RuleInWrite<'_>,
        ) -> (Vec<u8>, WsEnd, Vec<Record>) {
            let (_, websocket, _) = setup(&Section::default());
            let (request, response) = (request(), response());
            let destination = Destination {
                scheme: Scheme::Http,
                host: "example.test".to_owned(),
                port: 80,
            };
            let facts = ConnectionFacts::default();
            let hooks = scripts.lua.events(scope.clone()).websocket(&Upgrade {
                id: Some(FlowId(7)),
                request: &request,
                response: &response,
                destination: Some(&destination),
                facts: &facts,
                tags: &[],
                provenance: teapot_core::flow::Provenance::Relayed,
            });
            let hooks = Some(hooks);
            let (_, got, end, records) = relay_with(
                direction,
                PLAIN,
                websocket,
                hooks,
                scope.clone(),
                source,
                sink,
            );
            (got, end, records)
        }

        /// The text messages in `wire`, whole frames of `direction`'s sender.
        fn texts(direction: WsDirection, wire: &[u8]) -> Vec<String> {
            use crate::websocket::frames::{Observer, Reading};
            let mut observer = Observer::new(direction, 1 << 20, Reading::Plain);
            let mut seen = Vec::new();
            observer.feed(wire, &mut seen);
            assert!(observer.at_message_boundary(), "{wire:02x?}");
            seen.into_iter()
                .map(|observed| match observed {
                    Observed::Message(m) => String::from_utf8(m.payload).expect("text"),
                    other => panic!("{other:?}"),
                })
                .collect()
        }

        /// bn-urw5j: a hook loaded before the bytes of a read were returned
        /// gets every message that begins in them, and not the one whose
        /// first bytes went on before.
        #[test]
        fn a_hook_loaded_during_a_read_gets_the_messages_that_begin_in_it() {
            for direction in BOTH {
                for tail in [false, true] {
                    let scripts = Scripts::none();
                    let one = frame_bytes(direction, WsOpcode::Text, b"one").expect("frame");
                    let two = frame_bytes(direction, WsOpcode::Text, b"two").expect("frame");
                    let mut source = RuleInWrite::sending(b"");
                    source.reads = if tail {
                        [one[..4].to_vec(), [&one[4..], &two].concat()].into()
                    } else {
                        [two].into()
                    };
                    source.last_read = Some(Box::new(|| scripts.upper()));
                    let sink = RuleInWrite::sending(b"");
                    let (got, end, _) = relay_hooked(direction, &scripts, &scope(), source, sink);
                    let expected: &[&str] = if tail { &["one", "TWO"] } else { &["TWO"] };
                    assert_eq!(texts(direction, &got), expected, "{direction:?} {tail}");
                    assert_eq!(end, WsEnd::Closed, "{direction:?} {tail}");
                }
            }
        }

        /// bn-urw5j: scope that goes after the hook's answer, before or
        /// during the write of its edit, stops the edit there and ends the
        /// connection.
        #[test]
        fn a_script_edit_is_not_written_once_the_scope_is_gone() {
            use teapot_core::flow::WsProvenance::{Dropped, Relayed};
            for direction in BOTH {
                for written in [0, 1] {
                    let case = format!("{direction:?} after {written}");
                    let scripts = Scripts::none();
                    scripts.upper();
                    let scope = scope();
                    let frame = frame_bytes(direction, WsOpcode::Text, b"hello").expect("frame");
                    let mut sink = RuleInWrite::sending(b"");
                    sink.take = 1;
                    let narrow = || {
                        scope.replace(Scope::default());
                    };
                    sink.between = Some((Box::new(narrow), written));
                    let source = RuleInWrite::sending(&frame);
                    let (got, end, records) =
                        relay_hooked(direction, &scripts, &scope, source, sink);
                    assert_eq!(got, [0x81][..written], "{case}");
                    let denied = io::ErrorKind::PermissionDenied;
                    let expected = match direction {
                        WsDirection::ClientToServer => WsEnd::ServerFailed(denied),
                        WsDirection::ServerToClient => WsEnd::ClientFailed(denied),
                    };
                    assert_eq!(end, expected, "{case}");
                    let messages: Vec<_> = records
                        .iter()
                        .filter_map(|record| match record {
                            Record::WebSocket(m) => Some((m.provenance, m.completeness)),
                            _ => None,
                        })
                        .collect();
                    let expected = if written == 0 {
                        (Dropped, Completeness::Complete)
                    } else {
                        (Relayed, Completeness::Interrupted)
                    };
                    assert_eq!(messages, [expected], "{case}");
                    let records = format!("{records:?}");
                    assert!(
                        records.contains("script-ws-refused:upper"),
                        "{case}: {records}"
                    );
                }
            }
        }

        fn check_rule_in_read(direction: WsDirection, compressed: bool, tail: bool) {
            let case = format!("{direction:?} compressed={compressed} tail={tail}");
            let how = crate::websocket::deflate::Direction {
                takeover: true,
                window_bits: 15,
            };
            let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
            runtime.block_on(async {
                let cx = Cx::current().expect("task context");
                let (intercept, websocket, _) = setup(&Section::default());
                let mut rule = section(4);
                rule.websocket_rules[0].direction = match direction {
                    WsDirection::ClientToServer => WebSocketDirection::ClientToServer,
                    WsDirection::ServerToClient => WebSocketDirection::ServerToClient,
                };
                let first = frame_bytes(direction, WsOpcode::Text, b"under way").expect("frame");
                let covered: &[u8] = b"command=list";
                let next = if compressed {
                    let mut zip = crate::websocket::deflate::Deflater::new(how).expect("deflater");
                    let small = zip.message(covered).await.expect("deflated");
                    let mut frame = frame_bytes(direction, WsOpcode::Text, &small).expect("frame");
                    frame[0] |= 0x40;
                    frame
                } else {
                    frame_bytes(direction, WsOpcode::Text, covered).expect("frame")
                };
                let (reads, expected) = if tail {
                    let (start, end) = first.split_at(4);
                    (vec![start.to_vec(), [end, &next[..]].concat()], first)
                } else {
                    (vec![next], Vec::new())
                };
                let peer = |rule: Option<(_, _)>, reads: Vec<Vec<u8>>| RuleInRead {
                    reads: reads.into(),
                    rule,
                    written: Vec::new(),
                };
                let source = peer(Some((&intercept, rule)), reads);
                let sink = peer(None, Vec::new());
                let (mut client, mut server) = match direction {
                    WsDirection::ClientToServer => (source, sink),
                    WsDirection::ServerToClient => (sink, source),
                };
                let records = Sink {
                    records: Arc::default(),
                    accept_batch: true,
                };
                let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
                let mut recorder = FlowCapture::new(Some(records), Arc::default(), &bus);
                recorder
                    .record(
                        CaptureEvent::Start(Box::new(FlowStart::from_flow(&websocket.flow))),
                        std::future::pending(),
                    )
                    .await;
                let extensions = if compressed {
                    crate::websocket::deflate::Answer::Deflate(crate::websocket::deflate::Params {
                        client: how,
                        server: how,
                    })
                } else {
                    crate::websocket::deflate::Answer::None
                };
                let lease = Lease::never();
                let mut relay = Box::pin(relay(
                    &cx,
                    &mut client,
                    &mut server,
                    Early::default(),
                    Switch::WebSocket { extensions },
                    WsLimits::default(),
                    WsCapture {
                        recorder: &mut recorder,
                        clock: clock(),
                        give_up: Duration::from_secs(1),
                        scope: scope(),
                        hooks: None,
                        intercept: Some(websocket),
                        injection: None,
                    },
                    &lease,
                ));
                // The operator drops what is paused.
                let mut paused = 0;
                let report = std::future::poll_fn(|task| {
                    let polled = relay.as_mut().poll(task);
                    for held in intercept.queue().websocket_list() {
                        intercept.websocket_drop(held.id).expect("paused");
                        paused += 1;
                    }
                    polled
                })
                .await;
                drop(relay);
                assert_eq!(report.end, WsEnd::Closed, "{case}");
                let received = match direction {
                    WsDirection::ClientToServer => server.written,
                    WsDirection::ServerToClient => client.written,
                };
                assert_eq!(received, expected, "{case}");
                assert_eq!(paused, 1, "{case}");
            });
        }
    }

    #[test]
    fn selectors_are_direction_opcode_and_utf8_exact() {
        let (_, websocket, _) = setup(&section(4));
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ClientToServer, WsOpcode::Text, b"command=list",),
                    0,
                    &scope().current()
                )
                .is_some_and(|result| result.is_ok())
        );
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ServerToClient, WsOpcode::Text, b"command=list",),
                    0,
                    &scope().current()
                )
                .is_none()
        );
        assert!(
            websocket
                .hold(
                    &message(
                        WsDirection::ClientToServer,
                        WsOpcode::Binary,
                        b"command=list",
                    ),
                    0,
                    &scope().current()
                )
                .is_none()
        );
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ClientToServer, WsOpcode::Text, b"command=\xff",),
                    0,
                    &scope().current()
                )
                .is_none()
        );
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ClientToServer, WsOpcode::Ping, b"command=list",),
                    0,
                    &scope().current()
                )
                .is_none()
        );
    }

    #[test]
    fn a_connection_reads_replaced_rules_not_its_start_snapshot() {
        let mut initial = section(4);
        initial.websocket_rules[0].payload_contains = Some("never=".to_owned());
        let (intercept, websocket, _) = setup(&initial);
        let matching = message(WsDirection::ClientToServer, WsOpcode::Text, b"command=list");
        assert!(websocket.hold(&matching, 0, &scope().current()).is_none());
        intercept.replace(&section(4)).expect("replace rules");
        let pause = websocket
            .hold(&matching, 0, &scope().current())
            .expect("new rule matched")
            .expect("queue room");
        assert_eq!(intercept.queue().websocket_len(), 1);
        drop(pause);
        assert_eq!(intercept.queue().websocket_len(), 0);
    }

    #[test]
    fn queue_bound_and_current_scope_refusal_leave_the_message_paused() {
        let (intercept, websocket, scope) = setup(&section(1));
        let matching = message(WsDirection::ClientToServer, WsOpcode::Text, b"command=list");
        let first = websocket
            .hold(&matching, 0, &scope.current())
            .expect("match")
            .expect("first room");
        assert!(matches!(
            websocket.hold(&matching, 0, &scope.current()),
            Some(Err(WebSocketHoldError::Full))
        ));
        let id = intercept.queue().websocket_list()[0].id;
        let debug = format!(
            "{:?}",
            intercept.queue().websocket_get(id).expect("held message")
        );
        assert!(!debug.contains("command=list"), "payload leaked: {debug}");
        assert!(!debug.contains("top-secret"), "credential leaked: {debug}");
        scope.replace(Scope::default());
        assert!(matches!(
            intercept.websocket_edit(id, b"command=delete".to_vec()),
            Err(WebSocketEditError::Refused(_))
        ));
        assert_eq!(intercept.queue().websocket_len(), 1);
        assert!(matches!(
            intercept.websocket_edit(id, vec![0xff]),
            Err(WebSocketEditError::InvalidUtf8)
        ));
        intercept.websocket_forward(id).expect("explicit forward");
        drop(first);
        assert_eq!(intercept.queue().websocket_len(), 0);
    }

    /// bn-3dgxq: also where inflating failed part-way, so that the length of
    /// the rest is not known.
    #[test]
    fn an_edit_of_a_cut_message_is_refused_and_says_what_was_kept() {
        for (observed, says) in [(40, "first 12 of 40 bytes of"), (12, "first 12 bytes of")] {
            let (intercept, websocket, _) = setup(&section(1));
            let mut cut = message(WsDirection::ClientToServer, WsOpcode::Text, b"command=list");
            cut.payload.completeness = Completeness::Truncated;
            cut.payload.observed_len = Some(observed);
            let _pause = websocket
                .hold(&cut, 0, &scope().current())
                .expect("match")
                .expect("room");
            let id = intercept.queue().websocket_list()[0].id;
            let refusal = intercept
                .websocket_edit(id, b"command=delete".to_vec())
                .expect_err("refused");
            assert!(refusal.to_string().contains(says), "{refusal}");
            intercept.websocket_forward(id).expect("still paused");
        }
    }

    #[test]
    fn retained_bytes_bound_each_message_and_both_connection_directions() {
        let mut limited = section(8);
        limited.websocket_message_retained_bytes = 64;
        limited.websocket_connection_retained_bytes = 99;
        limited.websocket_queue_retained_bytes = 200;
        let (intercept, websocket, _) = setup(&limited);
        let matching = message(WsDirection::ClientToServer, WsOpcode::Text, b"command=list");

        // 4 exact held wire bytes + four 12-byte payload buffers.
        let first = websocket
            .hold(&matching, 4, &scope().current())
            .expect("match")
            .expect("first fits");
        let paused = intercept.queue().websocket_list();
        assert_eq!(paused[0].retained_bytes, 52);
        assert_eq!(intercept.queue().websocket_retained_bytes(), 52);

        // The shared connection budget covers both directions. This second
        // 48-byte reservation would bring it to 100.
        assert!(matches!(
            websocket.hold(&matching, 0, &scope().current()),
            Some(Err(WebSocketHoldError::ConnectionBytes))
        ));
        drop(first);
        assert_eq!(intercept.queue().websocket_retained_bytes(), 0);

        // Admission fails before the queue-owned payload clone is made.
        assert!(matches!(
            websocket.hold(&matching, 17, &scope().current()),
            Some(Err(WebSocketHoldError::MessageBytes))
        ));
        assert_eq!(intercept.queue().websocket_len(), 0);
    }
}
