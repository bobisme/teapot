//! Direction-local WebSocket message interception (bn-2f58).
//!
//! The Lua `websocket_message` hook runs first. Its post-hook data message is
//! matched against the WebSocket selectors and the upgrade flow's ordinary
//! filter terms, then one direction is held in the shared intercept queue.
//! The opposite direction keeps polling. Ping, pong and close frames never
//! enter this module.
//!
//! A client-to-server operator edit is teapot's act: it is checked against
//! the current scope before the queue releases it. The connection's gate
//! lease is polled before relay output, so the current pass still permits the
//! already-admitted destination; content edits spend no pass unit. Forward
//! and drop do not widen traffic and remain available out of scope.
//!
//! Queue summaries contain no payload or upgrade headers. The explicit show
//! path can read a held payload for editing; filter failures and logs never
//! print it.

use std::sync::Arc;
use std::time::Duration;

use teapot_core::filter::eval::{Matcher, ScopedContext, Scratch};
use teapot_core::flow::{
    Annotations, BodyRef, Flow, FlowId, FlowState, Origin, Provenance, WsDirection, WsMessage,
    WsOpcode,
};
use teapot_store::config::intercept::{
    OnTimeout, WebSocketDirection, WebSocketOpcode, WebSocketRule,
};

use crate::intercept::queue::{
    HoldId, WebSocketConnectionBudget, WebSocketDecision, WebSocketEditGuard, WebSocketHoldError,
    WebSocketQueueError, WebSocketQueueLimits, WebSocketWaiter,
};
use crate::intercept::{IMPLICIT_FILTER, Intercept};
use crate::lua::events::Upgrade;
use crate::noise::FlowNoise;

/// A saturated WebSocket queue fails open and records this tag on the flow.
pub const QUEUE_FULL_TAG: &str = "intercept-ws-skipped:queue-full";
/// A message that would exceed a retained-byte budget fails open with this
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
    payload_contains: Option<String>,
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
            payload_contains: rule.payload_contains.clone(),
        })
    }

    fn matches(&self, flow: &Flow, message: &WsMessage, scope: &teapot_core::scope::Scope) -> bool {
        if !direction_matches(self.direction, message.direction)
            || !opcode_matches(self.opcode, message.opcode)
            || !payload_matches(self.payload_contains.as_deref(), message)
        {
            return false;
        }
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

fn payload_matches(contains: Option<&str>, message: &WsMessage) -> bool {
    let Some(needle) = contains else {
        return true;
    };
    if message.opcode != WsOpcode::Text {
        return false;
    }
    message_bytes(message)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .is_some_and(|text| text.contains(needle))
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
    pub fn new(intercept: Intercept, upgrade: &Upgrade<'_>) -> Self {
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

    /// Matches and queues one post-Lua complete data message. `None` means no
    /// rule matched. A hold error means fail open with a non-secret tag.
    pub(crate) fn hold(
        &self,
        message: &WsMessage,
        held_wire_bytes: usize,
    ) -> Option<Result<Pause, WebSocketHoldError>> {
        if !matches!(message.opcode, WsOpcode::Text | WsOpcode::Binary) {
            return None;
        }
        let payload = message_bytes(message)?;
        let set = self.intercept.current();
        let scope = self.intercept.scope().current();
        let rule = set
            .websocket
            .iter()
            .find(|rule| rule.matches(&self.flow, message, &scope))?;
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
    /// Bounded operator edit size.
    #[error("a WebSocket message edit is larger than {MAX_EDIT_BYTES} bytes")]
    TooLarge,
    /// A client-to-server content edit is outside the current scope.
    #[error("{0}")]
    Refused(Box<crate::gate::Refusal>),
    /// A malformed upgrade without a known destination cannot be edited
    /// toward the server.
    #[error("the WebSocket destination is unknown; the message stays paused")]
    NoDestination,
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
    /// [`WebSocketEditError`] when the message is gone, the payload is too
    /// large or invalid UTF-8 text, or a client-to-server edit is outside the
    /// current scope.
    pub fn websocket_edit(&self, id: HoldId, payload: Vec<u8>) -> Result<(), WebSocketEditError> {
        let held = self
            .queue()
            .websocket_get(id)
            .ok_or(WebSocketQueueError::NotHeld(id))?;
        if payload.len() > MAX_EDIT_BYTES {
            return Err(WebSocketEditError::TooLarge);
        }
        if held.snapshot.opcode == WsOpcode::Text && std::str::from_utf8(&payload).is_err() {
            return Err(WebSocketEditError::InvalidUtf8);
        }
        if held.snapshot.direction == WsDirection::ClientToServer {
            let guard = held
                .snapshot
                .edit_guard
                .as_ref()
                .ok_or(WebSocketEditError::NoDestination)?;
            crate::gate::scope::check_originated(
                &self.scope().current(),
                &guard.request,
                &guard.facts,
                &guard.destination,
            )
            .map_err(|refusal| WebSocketEditError::Refused(Box::new(refusal)))?;
        }
        self.queue()
            .resume_websocket(id, WebSocketDecision::Edit(payload))?;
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
        };
        let websocket = WebSocketIntercept::new(intercept.clone(), &upgrade);
        (intercept, websocket, scope)
    }

    fn message(direction: WsDirection, opcode: WsOpcode, payload: &[u8]) -> WsMessage {
        let mut body = Body::complete_bytes(payload.to_vec());
        body.delivery = Delivery::Streamed { from: 0 };
        WsMessage {
            seq: 2,
            direction,
            opcode,
            payload: body,
            provenance: teapot_core::flow::WsProvenance::Relayed,
            received_payload: None,
            at: epoch(),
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
                )
                .is_some_and(|result| result.is_ok())
        );
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ServerToClient, WsOpcode::Text, b"command=list",),
                    0,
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
                )
                .is_none()
        );
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ClientToServer, WsOpcode::Text, b"command=\xff",),
                    0,
                )
                .is_none()
        );
        assert!(
            websocket
                .hold(
                    &message(WsDirection::ClientToServer, WsOpcode::Ping, b"command=list",),
                    0,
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
        assert!(websocket.hold(&matching, 0).is_none());
        intercept.replace(&section(4)).expect("replace rules");
        let pause = websocket
            .hold(&matching, 0)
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
            .hold(&matching, 0)
            .expect("match")
            .expect("first room");
        assert!(matches!(
            websocket.hold(&matching, 0),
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
            .hold(&matching, 4)
            .expect("match")
            .expect("first fits");
        let paused = intercept.queue().websocket_list();
        assert_eq!(paused[0].retained_bytes, 52);
        assert_eq!(intercept.queue().websocket_retained_bytes(), 52);

        // The shared connection budget covers both directions. This second
        // 48-byte reservation would bring it to 100.
        assert!(matches!(
            websocket.hold(&matching, 0),
            Some(Err(WebSocketHoldError::ConnectionBytes))
        ));
        drop(first);
        assert_eq!(intercept.queue().websocket_retained_bytes(), 0);

        // Admission fails before the queue-owned payload clone is made.
        assert!(matches!(
            websocket.hold(&matching, 17),
            Some(Err(WebSocketHoldError::MessageBytes))
        ));
        assert_eq!(intercept.queue().websocket_len(), 0);
    }
}
