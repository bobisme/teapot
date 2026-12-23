//! Bounded injection into a live WebSocket connection (bn-cad7).
//!
//! A server-bound message is originated traffic. Admission checks the
//! upgrade request against the current scope and pass, re-checks the exact
//! address held by the connection's gate lease, admits the engine/job stop
//! ticket, and reserves exactly [`SERVER_REQUEST_UNITS`] before the message
//! is made visible to the relay. Client-bound messages do none of those
//! things and spend no unit. Operator edits are not injection and continue to
//! spend no unit in [`super::intercept`].
//!
//! A queued message can wait: for a message still open on its direction, for
//! injections before it, for a peer that takes no byte. Until the connection
//! has taken a byte of it, every write attempt judges the scope and the pass
//! again, under their locks ([`Queued::poll_first_write`], bn-168tn). One
//! that is refused then is answered with the refusal, sends nothing, counts as
//! a refusal of its job and gives its unit back; the connection goes on. One
//! that has started finishes. A referenced job's unit is a durable debit of
//! its own, made before the message is queued: that is never given back
//! (`crate::allocator`, bn-6e58).
//!
//! Reservations are ordered but are not relay-visible. This lets concurrent
//! callers wait on the allocator without reordering their messages, while a
//! refusal still fails before enqueue. The queue counts reservations and
//! active writes against both its message and retained-byte bounds. The relay
//! takes only the oldest ready reservation, and only at a whole-message
//! boundary in that direction.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use asupersync::Cx;
use asupersync::channel::oneshot;
use sha2::{Digest as _, Sha256};
use teapot_core::flow::{
    ConnectionFacts, Destination, FlowId, Origin, Request, WsDirection, WsOpcode,
};

use crate::allocator::{AllocError, Allocator, Draw, Units};
use crate::gate::lease::LeaseCheckError;
use crate::gate::{Gate, Permit, Refusal};
use crate::jobs::{Admission, AdmitError, JobRef, RequestTarget};
use crate::pipeline::gate::GateQuery;
use crate::pipeline::provenance::FlowProvenance;
use crate::stop::{Interruption, StopController, StopRefused, Ticket, Work, WorkKind};

/// The adopted owner decision: one request unit per message injected toward
/// the server. Kept as one named constant so a later policy change is local.
pub const SERVER_REQUEST_UNITS: u64 = 1;
/// Client-bound injection and content-only edits spend no request units.
pub const NON_SERVER_REQUEST_UNITS: u64 = 0;

/// Conservative defaults for one live connection's injection lane.
pub const DEFAULT_LIMITS: Limits = Limits {
    messages: 64,
    message_bytes: 20 * 1024 * 1024,
    retained_bytes: 48 * 1024 * 1024,
};

/// Bounds for one live connection's ordered injection lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Reservations plus messages being written.
    pub messages: usize,
    /// Largest unmasked payload accepted.
    pub message_bytes: usize,
    /// Sum of retained payload and framed bytes across reservations and
    /// messages being written.
    pub retained_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        DEFAULT_LIMITS
    }
}

/// A completed injection, after its bytes and capture row were accepted by
/// the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    /// Flow that owned the connection.
    pub flow: FlowId,
    /// Position in the flow's ordered WebSocket message list.
    pub seq: u64,
    /// Direction written.
    pub direction: WsDirection,
    /// Payload bytes written, excluding framing and masking.
    pub payload_bytes: u64,
}

/// Why an injection did not complete. Payload bytes are never included.
#[derive(Debug, thiserror::Error)]
pub enum InjectError {
    /// No live WebSocket relay is registered for the flow.
    #[error("WebSocket flow {0} is not live")]
    NotLive(FlowId),
    /// Only complete text and binary data messages can be injected.
    #[error("only WebSocket text and binary messages can be injected")]
    ControlOpcode,
    /// Text messages must be UTF-8.
    #[error("a WebSocket text message must be valid UTF-8")]
    InvalidUtf8,
    /// The one-message retained-byte bound was exceeded.
    #[error("the WebSocket injection is larger than the per-message byte budget")]
    MessageBytes,
    /// The bounded lane has no message slot.
    #[error("the WebSocket injection queue is full")]
    QueueFull,
    /// The bounded lane has no retained-byte room.
    #[error("the WebSocket injection queue exceeds its retained-byte budget")]
    QueueBytes,
    /// Scope or pass refused the destination.
    #[error("{0}")]
    Refused(Box<Refusal>),
    /// The request-unit allocator refused the message.
    #[error(transparent)]
    Allocator(#[from] AllocError),
    /// The engine stop path refused admission.
    #[error(transparent)]
    Stopped(#[from] StopRefused),
    /// A job connection's own budget, rate, or lifecycle refused admission.
    #[error(transparent)]
    Job(#[from] AdmitError),
    /// A stop reached an admitted server-bound message before it was whole.
    #[error("WebSocket injection stopped before completion: {0:?}")]
    Interrupted(Box<Interruption>),
    /// The relay ended after enqueue and before the whole message was sent.
    #[error("the WebSocket connection ended before the injection completed")]
    ConnectionEnded,
    /// bn-23vf: the browser's sandbox gate closed before the whole message
    /// was sent.
    #[error("the browser's sandbox gate closed before the WebSocket injection completed")]
    SandboxGate,
    /// Internal acknowledgement channel ended with the connection.
    #[error("the WebSocket connection ended without an injection result")]
    AcknowledgementEnded,
    /// Bytes were written, but the captured message could not be committed.
    #[error("WebSocket injection may have been sent but its message record was not committed")]
    EvidenceUnavailable,
    /// The pass in force changed since the durable intent was recorded.
    #[error("the pass changed after the WebSocket injection intent was recorded")]
    IntentPassChanged,
    /// A durable intent could not be committed before queueing.
    #[error("could not commit WebSocket injection intent: {0}")]
    IntentUnavailable(String),
}

impl InjectError {
    /// Stable non-secret reason for command/API surfaces.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::NotLive(_) | Self::ConnectionEnded | Self::AcknowledgementEnded => "not-live",
            Self::ControlOpcode => "control-opcode",
            Self::InvalidUtf8 => "invalid-utf8",
            Self::MessageBytes => "message-bytes",
            Self::QueueFull => "queue-full",
            Self::QueueBytes => "queue-bytes",
            Self::Refused(r) => r.code(),
            Self::Allocator(e) => {
                use teapot_api::registry::Failure as _;
                e.reason()
            }
            Self::Stopped(e) => e.reason.as_str(),
            Self::Job(_) => "job-ended",
            Self::Interrupted(e) => e.reason.as_str(),
            Self::SandboxGate => crate::browser::gate::SANDBOX_UNVERIFIED,
            Self::EvidenceUnavailable => "evidence-unavailable",
            Self::IntentPassChanged => "intent-pass-changed",
            Self::IntentUnavailable(_) => "intent-unavailable",
        }
    }
}

/// Live WebSocket connections addressable by stored flow id. Clone freely.
#[derive(Clone)]
pub struct Registry {
    inner: Arc<RegistryInner>,
}

struct RegistryInner {
    limits: Limits,
    next: Mutex<u64>,
    live: Mutex<BTreeMap<FlowId, (u64, Weak<Connection>)>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("live", &self.list())
            .field("limits", &self.inner.limits)
            .finish()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new(DEFAULT_LIMITS)
    }
}

impl Registry {
    /// An empty registry with per-connection `limits`.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                limits,
                next: Mutex::new(0),
                live: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    /// Registers one valid upgraded connection. Dropping the returned value
    /// closes its lane, fails all waiters, and removes exactly this instance.
    #[must_use]
    pub fn register(&self, spec: ConnectionSpec) -> Registered {
        let token = {
            let mut next = locked(&self.inner.next);
            *next = next.saturating_add(1);
            *next
        };
        let flow = spec.flow;
        let queue = Arc::new(Queue::new(self.inner.limits));
        let spec = Arc::new(spec);
        let connection = Arc::new(Connection { spec, queue });
        locked(&self.inner.live).insert(flow, (token, Arc::downgrade(&connection)));
        Registered {
            registry: self.clone(),
            flow,
            token,
            connection,
        }
    }

    /// Live flow ids, in stable order.
    #[must_use]
    pub fn list(&self) -> Vec<FlowId> {
        let mut live = locked(&self.inner.live);
        live.retain(|_, (_, connection)| connection.strong_count() > 0);
        live.keys().copied().collect()
    }

    /// Whether two handles address the same registry instance.
    ///
    /// This is intentionally identity-only: command wiring tests use it to
    /// prove the engine and listener did not accidentally receive two empty
    /// registries.
    #[must_use]
    pub fn shares_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Validates one injection without reserving a pass unit or making a
    /// relay-visible queue row. Used by command `--dry-run`.
    ///
    /// # Errors
    ///
    /// The same validation, live-connection, queue-bound and current
    /// scope/pass errors that can be known before asynchronous admission.
    pub fn preflight(
        &self,
        flow: FlowId,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: &[u8],
    ) -> Result<(), InjectError> {
        let connection = locked(&self.inner.live)
            .get(&flow)
            .and_then(|(_, connection)| connection.upgrade())
            .ok_or(InjectError::NotLive(flow))?;
        connection.preflight(direction, opcode, payload)
    }

    /// Injects and waits until the relay wrote and recorded the whole
    /// message. Every refusal before the commit point leaves no queue row.
    ///
    /// # Errors
    ///
    /// [`InjectError`] when the flow is not live, validation/bounds fail,
    /// policy or accounting refuses, a stop intervenes, or delivery ends.
    pub async fn inject(
        &self,
        cx: &Cx,
        flow: FlowId,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: Vec<u8>,
    ) -> Result<Receipt, InjectError> {
        let connection = locked(&self.inner.live)
            .get(&flow)
            .and_then(|(_, connection)| connection.upgrade())
            .ok_or(InjectError::NotLive(flow))?;
        connection
            .preflight(direction, opcode, &payload)
            .inspect_err(|error| connection.refused_unadmitted(error))?;
        let capture = connection
            .spec
            .capture
            .clone()
            .ok_or_else(|| InjectError::IntentUnavailable("capture is off".to_owned()))?;
        let pass =
            crate::policy_lock::pass_in_force(&connection.spec.gate).map(|p| (p.id, p.digest));
        let event = teapot_store::audit::Event {
            at_ns: i64::try_from(connection.spec.clock.now_utc().unix_timestamp_nanos()).unwrap_or(i64::MAX),
            command: "flows.ws.send.intent".to_owned(), client: "engine".to_owned(), client_id: None,
            args: serde_json::json!({"flow": flow.0, "direction": direction.to_string(), "opcode": opcode.to_string(), "payload_sha256": payload_sha256(&payload), "payload_bytes": payload.len()}).to_string(),
            destructive: if direction == WsDirection::ClientToServer { 2 } else { 1 }, confirmation: "none".to_owned(), pass: pass.clone(), exit_code: 0, reason: Some("pending".to_owned()),
        };
        let intent = Intent::begin(
            cx,
            capture,
            event,
            connection.spec.simulated_evidence_scheduler,
        )
        .await
        .map_err(InjectError::IntentUnavailable)?;
        let result = connection
            .inject(cx, direction, opcode, payload, pass, intent.clone())
            .await;
        if let Err(error) = &result {
            let _ = intent
                .settle(cx, format!("refused-or-unknown:{}", error.reason()), 2)
                .await;
        }
        result
    }

    /// Inject using the pass identity recorded in an already durable intent.
    #[allow(
        clippy::too_many_arguments,
        reason = "the durable intent binds each injection property"
    )]
    pub(crate) async fn inject_for_intent(
        &self,
        cx: &Cx,
        flow: FlowId,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: Vec<u8>,
        pass: Option<(String, String)>,
        intent: Intent,
    ) -> Result<Receipt, InjectError> {
        let connection = locked(&self.inner.live)
            .get(&flow)
            .and_then(|(_, connection)| connection.upgrade())
            .ok_or(InjectError::NotLive(flow))?;
        let result = connection
            .inject(cx, direction, opcode, payload, pass, intent.clone())
            .await;
        if let Err(error) = &result {
            let _ = intent
                .settle(cx, format!("refused-or-unknown:{}", error.reason()), 2)
                .await;
        }
        result
    }
}

/// Durable intent follows the queued work even if its caller disconnects.
#[derive(Clone)]
pub(crate) struct Intent {
    capture: teapot_store::budget::CaptureHandle,
    id: i64,
    settling: Arc<AtomicBool>,
    pub(crate) simulated_scheduler: bool,
}

impl Intent {
    pub(crate) async fn begin(
        cx: &Cx,
        capture: teapot_store::budget::CaptureHandle,
        event: teapot_store::audit::Event,
        simulated_scheduler: bool,
    ) -> Result<Self, String> {
        let mut writer = crate::capture::EvidenceWriter::new(capture.clone());
        if simulated_scheduler {
            writer.use_simulated_scheduler();
        }
        let id = writer
            .write(cx, move |conn| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::audit::insert(conn, &event).map_err(|error| error.to_string()),
                )
            })
            .await
            .map_err(|error| error.to_string())??;
        Ok(Self::new(capture, id, simulated_scheduler))
    }

    fn new(
        capture: teapot_store::budget::CaptureHandle,
        id: i64,
        simulated_scheduler: bool,
    ) -> Self {
        Self {
            capture,
            id,
            settling: Arc::new(AtomicBool::new(false)),
            simulated_scheduler,
        }
    }

    pub(crate) async fn settle(&self, cx: &Cx, reason: String, exit: u8) -> bool {
        if self.settling.swap(true, Ordering::AcqRel) {
            return false;
        }
        let id = self.id;
        let mut writer = crate::capture::EvidenceWriter::new(self.capture.clone());
        if self.simulated_scheduler {
            writer.use_simulated_scheduler();
        }
        matches!(writer.write(cx, move |conn| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(
                conn.execute("UPDATE events SET reason = ?1, exit_code = ?2 WHERE id = ?3 AND command = 'flows.ws.send.intent' AND reason = 'pending'", (reason, exit, id))
                    .map_err(|e| e.to_string())
            )
        }).await, Ok(Ok(1)))
    }

    pub(crate) async fn message_exists(
        &self,
        cx: &Cx,
        flow: FlowId,
        seq: u64,
        direction: WsDirection,
        opcode: WsOpcode,
        bytes: u64,
    ) -> bool {
        let (Some(flow), Ok(seq), Ok(bytes)) =
            (flow.to_rowid(), i64::try_from(seq), i64::try_from(bytes))
        else {
            return false;
        };
        let direction = direction.as_str().to_owned();
        let opcode = opcode.as_str().to_owned();
        let mut writer = crate::capture::EvidenceWriter::new(self.capture.clone());
        if self.simulated_scheduler {
            writer.use_simulated_scheduler();
        }
        matches!(writer.write(cx, move |conn| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM ws_messages WHERE flow_id = ?1 AND seq = ?2 AND direction = ?3 AND opcode = ?4 AND payload_captured = ?5 AND provenance = 'injected')",
                (flow, seq, direction, opcode, bytes), |row| row.get::<_, bool>(0),
            ).map_err(|error| error.to_string()))
        }).await, Ok(Ok(true)))
    }
}

/// Immutable policy and accounting context of one upgraded connection.
#[derive(Clone)]
pub struct ConnectionSpec {
    /// Stored flow id used by commands.
    pub flow: FlowId,
    /// Upgrade request as sent.
    pub request: Request,
    /// Connected destination.
    pub destination: Destination,
    /// Client connection facts used by the ordinary gate.
    pub facts: ConnectionFacts,
    /// Current scope/pass gate.
    pub gate: Arc<Gate>,
    /// Exact connected address/name guard from the gate lease.
    pub lease: crate::gate::lease::LeaseGuard,
    /// Shared pass request allocator.
    pub allocator: Allocator,
    /// The writer and clock used for durable injection evidence.
    pub capture: Option<teapot_store::budget::CaptureHandle>,
    /// The engine clock for the intent timestamp.
    pub clock: crate::clock::SharedClock,
    /// Hold virtual time while the real evidence writer runs in the lab.
    pub simulated_evidence_scheduler: bool,
    /// Engine-wide originated-work stop path. `None` only in focused tests.
    pub stop: Option<StopController>,
    /// A job browser connection keeps the job's budgets, rate and stop rules.
    pub job: Option<JobRef>,
}

impl std::fmt::Debug for ConnectionSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionSpec")
            .field("flow", &self.flow)
            .field("destination", &self.destination)
            .field("has_stop", &self.stop.is_some())
            .field("job", &self.job.as_ref().map(JobRef::id))
            .finish_non_exhaustive()
    }
}

struct Connection {
    spec: Arc<ConnectionSpec>,
    queue: Arc<Queue>,
}

impl Connection {
    fn preflight(
        &self,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: &[u8],
    ) -> Result<(), InjectError> {
        validate(opcode, payload)?;
        if payload.len() > self.queue.limits.message_bytes {
            return Err(InjectError::MessageBytes);
        }
        let wire = super::relay::frame_bytes(direction, opcode, payload)
            .ok_or(InjectError::ControlOpcode)?;
        let charge = payload.len().saturating_add(wire.len());
        let reservation = self.queue.reserve(payload.len(), charge)?;
        drop(reservation);
        if direction == WsDirection::ClientToServer {
            let _ = self.check_gate()?;
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the ordered fail-before-enqueue admission sequence is kept together"
    )]
    async fn inject(
        self: &Arc<Self>,
        cx: &Cx,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: Vec<u8>,
        intent_pass: Option<(String, String)>,
        intent: Intent,
    ) -> Result<Receipt, InjectError> {
        validate(opcode, &payload)?;
        if payload.len() > self.queue.limits.message_bytes {
            return Err(InjectError::MessageBytes);
        }
        // One payload clone and its framed copy. Reject before making the
        // latter, so an over-budget command cannot transiently double memory.
        if payload
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(14))
            .is_none_or(|charge| charge > self.queue.limits.retained_bytes)
        {
            return Err(InjectError::QueueBytes);
        }
        let wire = super::relay::frame_bytes(direction, opcode, &payload)
            .ok_or(InjectError::ControlOpcode)?;
        let charge = payload.len().saturating_add(wire.len());
        let reservation = self.queue.reserve(payload.len(), charge)?;
        let (reply, mut rx) = oneshot::channel();

        let mut ticket = None;
        let mut admission = None;
        let start = if direction == WsDirection::ClientToServer {
            let permit = self
                .check_gate()
                .inspect_err(|error| self.refused_unadmitted(error))?;
            let label = format!("WebSocket injection on flow {}", self.spec.flow.0);
            let units = if let Some(job) = &self.spec.job {
                let target = RequestTarget::new(
                    self.spec.destination.scheme.as_str(),
                    self.spec.destination.host.clone(),
                    self.spec.destination.port,
                );
                admission = Some(job.admit(cx, label, &target).await?);
                job_injection_unit(cx, job, &self.spec.destination).await?
            } else {
                if let Some(stop) = &self.spec.stop {
                    ticket = Some(stop.admit(Work::new(WorkKind::WebSocketInject, label))?);
                }
                self.spec
                    .allocator
                    .reserve(cx, Draw::units(SERVER_REQUEST_UNITS))
                    .await?
            };
            Some(ServerStart {
                connection: Arc::clone(&self.spec),
                permit,
                units,
            })
        } else {
            None
        };

        let item = Queued {
            flow: self.spec.flow,
            direction,
            opcode,
            payload,
            wire,
            ticket,
            admission,
            start,
            reply: Some(reply),
            charge: None,
            intent,
        };
        reservation.commit(item, |item| {
            let current =
                crate::policy_lock::pass_in_force(&self.spec.gate).map(|p| (p.id, p.digest));
            if current != intent_pass {
                return Err(InjectError::IntentPassChanged);
            }
            if direction == WsDirection::ClientToServer {
                // Scope/pass/address and stops are current at the atomic
                // commit. Nothing after this closure can fail before enqueue.
                let _ = self.check_gate()?;
                item.check()
                    .map_err(|e| InjectError::Interrupted(Box::new(e)))?;
                if item
                    .start
                    .as_ref()
                    .is_none_or(|start| start.units.left() < SERVER_REQUEST_UNITS)
                {
                    return Err(AllocError::Exhausted.into());
                }
            }
            Ok(())
        })?;

        rx.recv(cx)
            .await
            .unwrap_or(Err(InjectError::AcknowledgementEnded))
    }

    /// Counts a refusal by scope, pass or address in the job, before the job
    /// admitted the injection ([`Queued::refused`] counts one after). A dry
    /// run counts nothing.
    fn refused_unadmitted(&self, error: &InjectError) {
        if let (InjectError::Refused(refusal), Some(job)) = (error, &self.spec.job) {
            let what = crate::jobs::listener::listed(&self.spec.request, &self.spec.destination);
            // An ended job counts nothing more.
            let _ = job.refuse(refusal.code(), &what);
        }
    }

    fn check_gate(&self) -> Result<Permit, InjectError> {
        let provenance = FlowProvenance::originated(Origin::Script, Some(self.spec.flow));
        let query = GateQuery {
            request: &self.spec.request,
            destination: &self.spec.destination,
            provenance: &provenance,
            facts: &self.spec.facts,
        };
        let permit = self
            .spec
            .gate
            .permit_checked(&query)
            .map_err(|e| InjectError::Refused(Box::new(e)))?;
        self.check_address(&permit)?;
        Ok(permit)
    }

    fn check_address(&self, permit: &Permit) -> Result<(), InjectError> {
        self.spec
            .lease
            .check(permit)
            .map_err(|error| self.spec.refused(error))
    }
}

impl ConnectionSpec {
    fn refused(&self, error: LeaseCheckError) -> InjectError {
        match error {
            LeaseCheckError::Closed => InjectError::NotLive(self.flow),
            LeaseCheckError::Refused(refusal) => {
                InjectError::Refused(Box::new(self.gate.count_refusal(refusal)))
            }
        }
    }
}

/// What a server-bound injection still needs at its first write.
struct ServerStart {
    connection: Arc<ConnectionSpec>,
    permit: Permit,
    units: Units,
}

pub(crate) async fn job_injection_unit(
    cx: &Cx,
    job: &JobRef,
    destination: &Destination,
) -> Result<crate::allocator::Units, AllocError> {
    job.unit(cx, destination).await
}

pub(crate) fn payload_sha256(payload: &[u8]) -> String {
    teapot_lua::Digest(Sha256::digest(payload).into()).to_hex()
}

fn validate(opcode: WsOpcode, payload: &[u8]) -> Result<(), InjectError> {
    if !matches!(opcode, WsOpcode::Text | WsOpcode::Binary) {
        return Err(InjectError::ControlOpcode);
    }
    if opcode == WsOpcode::Text && std::str::from_utf8(payload).is_err() {
        return Err(InjectError::InvalidUtf8);
    }
    Ok(())
}

/// Relay-owned registration and receiver. Dropping it contains the lifetime.
pub struct Registered {
    registry: Registry,
    flow: FlowId,
    token: u64,
    connection: Arc<Connection>,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("flow", &self.flow)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl Registered {
    /// Takes the oldest ready injection when its direction is at a whole
    /// message boundary. Registers `waker` for a later commit otherwise.
    pub(crate) fn poll_next(
        &self,
        waker: &Waker,
        to_server_boundary: bool,
        to_client_boundary: bool,
    ) -> Poll<Queued> {
        self.connection
            .queue
            .poll_next(waker, to_server_boundary, to_client_boundary)
    }
}

impl Registered {
    /// bn-23vf: the relay ended. No injection is taken any more: one not yet
    /// queued fails with the end's error (`gate_cut`: the browser's sandbox
    /// gate's, [`InjectError::SandboxGate`]). The injections queued and not
    /// started, oldest first, for the relay to settle.
    pub(crate) fn close(&self, gate_cut: bool) -> Vec<Queued> {
        self.connection.queue.close(gate_cut)
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        drop(self.connection.queue.close(false));
        let mut live = locked(&self.registry.inner.live);
        if live
            .get(&self.flow)
            .is_some_and(|(token, _)| *token == self.token)
        {
            live.remove(&self.flow);
        }
    }
}

/// One relay-ready injection. Kept crate-private so only the WebSocket relay
/// can turn it into wire bytes and an audit row.
pub(crate) struct Queued {
    pub(crate) flow: FlowId,
    pub(crate) direction: WsDirection,
    pub(crate) opcode: WsOpcode,
    pub(crate) payload: Vec<u8>,
    pub(crate) wire: Vec<u8>,
    pub(crate) ticket: Option<Ticket>,
    pub(crate) admission: Option<Admission>,
    /// `None` toward the client.
    start: Option<ServerStart>,
    pub(crate) reply: Option<oneshot::Sender<Result<Receipt, InjectError>>>,
    charge: Option<Charge>,
    pub(crate) intent: Intent,
}

impl std::fmt::Debug for Queued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queued")
            .field("flow", &self.flow)
            .field("direction", &self.direction)
            .field("opcode", &self.opcode)
            .field("payload_len", &self.payload.len())
            .field("wire_len", &self.wire.len())
            .finish_non_exhaustive()
    }
}

impl Queued {
    pub(crate) fn check(&self) -> Result<(), Interruption> {
        if let Some(admission) = &self.admission {
            admission.ticket().check()?;
        }
        if let Some(ticket) = &self.ticket {
            ticket.check()?;
        }
        Ok(())
    }

    pub(crate) fn poll_interruption(
        &self,
        cx: &Cx,
        task: &mut Context<'_>,
    ) -> Option<Interruption> {
        if let Some(admission) = &self.admission {
            let mut interrupted = admission.ticket().interrupted(cx);
            if let Poll::Ready(interruption) = Pin::new(&mut interrupted).poll(task) {
                return Some(interruption);
            }
        }
        if let Some(ticket) = &self.ticket {
            let mut interrupted = ticket.interrupted(cx);
            if let Poll::Ready(interruption) = Pin::new(&mut interrupted).poll(task) {
                return Some(interruption);
            }
        }
        None
    }

    /// One attempt to write the frame's first byte (module docs): `write`
    /// runs only if the scope and the pass still allow the message, under
    /// their locks. Only if the connection took bytes, its unit is used and
    /// it counts as sent in its job, under the same locks; otherwise the next
    /// attempt judges again.
    ///
    /// HTTP counts just before it hands the bytes over (bn-1u4m). Counting
    /// just after is safe here: the unit was reserved before the message was
    /// queued, so the pass's meter and the job's budget hold it already and
    /// nobody else can spend it, whatever a peer does with the bytes.
    ///
    /// # Errors
    ///
    /// The refusal, counted in the job ([`Self::refused`]): nothing was sent.
    pub(crate) fn poll_first_write(
        &mut self,
        write: impl FnOnce(&[u8]) -> Poll<std::io::Result<usize>>,
    ) -> Result<Poll<std::io::Result<usize>>, InjectError> {
        let Some(start) = &mut self.start else {
            return Ok(write(&self.wire));
        };
        let (connection, permit, units) = (&start.connection, &start.permit, &mut start.units);
        let (wire, admission) = (&self.wire, &mut self.admission);
        let attempt = || {
            let polled = write(wire);
            if matches!(polled, Poll::Ready(Ok(1..))) {
                for _ in 0..SERVER_REQUEST_UNITS {
                    // `commit` refuses a reservation with too few left.
                    let _ = units.use_one();
                }
                if let Some(admission) = admission {
                    admission.connected();
                }
            }
            polled
        };
        let polled = permit
            .poll_start(|| connection.lease.check_then(permit, attempt))
            .map_err(|refusal| InjectError::Refused(Box::new(refusal)))
            .and_then(|checked| checked.map_err(|error| connection.refused(error)));
        polled.inspect_err(|error| self.refused(error))
    }

    /// The one place an admitted injection that ends with `error`, not
    /// started, settles in its job. A refusal by scope, pass or address
    /// counts toward `[jobs] max-refused` and is listed, as a refused HTTP
    /// request of the job is (`JobSend::refused`). Any other end only frees
    /// its slot, when the admission drops. Never call it under a lock: the
    /// refusal at the cap ends the job.
    fn refused(&mut self, error: &InjectError) {
        if !matches!(
            error,
            InjectError::Refused(_) | InjectError::IntentPassChanged
        ) {
            return;
        }
        let (Some(start), Some(admission)) = (self.start.take(), self.admission.take()) else {
            return;
        };
        let what =
            crate::jobs::listener::listed(&start.connection.request, &start.connection.destination);
        drop(start);
        admission.refused(error.reason(), &what);
    }

    pub(crate) fn sent(&self, bytes: u64) {
        if let Some(admission) = &self.admission {
            admission.ticket().sent(bytes);
        }
        if let Some(ticket) = &self.ticket {
            ticket.sent(bytes);
        }
    }

    pub(crate) fn settle_job(&mut self) {
        if let Some(admission) = self.admission.take() {
            admission.sent();
        }
    }

    pub(crate) fn answer(&mut self, cx: &Cx, result: Result<Receipt, InjectError>) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(cx, result);
        }
    }
}

struct Queue {
    limits: Limits,
    state: Mutex<QueueState>,
}

struct QueueState {
    next: u64,
    order: VecDeque<u64>,
    entries: BTreeMap<u64, Entry>,
    messages: usize,
    bytes: usize,
    closed: bool,
    /// bn-23vf: the browser's sandbox gate's cut closed it.
    gate_cut: bool,
    waker: Option<Waker>,
}

impl QueueState {
    /// The error of an injection the closed queue no longer takes.
    const fn closed_error(&self) -> InjectError {
        if self.gate_cut {
            InjectError::SandboxGate
        } else {
            InjectError::ConnectionEnded
        }
    }
}

struct Entry {
    payload_bytes: usize,
    charge: usize,
    ready: Option<Queued>,
}

impl Queue {
    const fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: Mutex::new(QueueState {
                next: 0,
                order: VecDeque::new(),
                entries: BTreeMap::new(),
                messages: 0,
                bytes: 0,
                closed: false,
                gate_cut: false,
                waker: None,
            }),
        }
    }

    fn reserve(
        self: &Arc<Self>,
        payload_bytes: usize,
        charge: usize,
    ) -> Result<Reservation, InjectError> {
        if payload_bytes > self.limits.message_bytes {
            return Err(InjectError::MessageBytes);
        }
        let mut state = locked(&self.state);
        if state.closed {
            return Err(state.closed_error());
        }
        if state.messages >= self.limits.messages {
            return Err(InjectError::QueueFull);
        }
        let Some(bytes) = state.bytes.checked_add(charge) else {
            return Err(InjectError::QueueBytes);
        };
        if bytes > self.limits.retained_bytes {
            return Err(InjectError::QueueBytes);
        }
        state.next = state.next.saturating_add(1);
        let id = state.next;
        state.order.push_back(id);
        state.entries.insert(
            id,
            Entry {
                payload_bytes,
                charge,
                ready: None,
            },
        );
        state.messages += 1;
        state.bytes = bytes;
        let reservation = Reservation {
            queue: Arc::clone(self),
            id,
            committed: false,
        };
        drop(state);
        Ok(reservation)
    }

    fn poll_next(
        self: &Arc<Self>,
        waker: &Waker,
        to_server_boundary: bool,
        to_client_boundary: bool,
    ) -> Poll<Queued> {
        let mut state = locked(&self.state);
        loop {
            let Some(id) = state.order.front().copied() else {
                state.waker = Some(waker.clone());
                return Poll::Pending;
            };
            let Some(entry) = state.entries.get_mut(&id) else {
                state.order.pop_front();
                continue;
            };
            let Some(queued) = entry.ready.as_ref() else {
                state.waker = Some(waker.clone());
                return Poll::Pending;
            };
            let boundary = match queued.direction {
                WsDirection::ClientToServer => to_server_boundary,
                WsDirection::ServerToClient => to_client_boundary,
            };
            if !boundary {
                return Poll::Pending;
            }
            let mut entry = state.entries.remove(&id).expect("entry just read");
            state.order.pop_front();
            let mut queued = entry.ready.take().expect("ready entry");
            queued.charge = Some(Charge {
                queue: Arc::downgrade(self),
                messages: 1,
                bytes: entry.charge,
            });
            drop(state);
            return Poll::Ready(queued);
        }
    }

    fn release(&self, messages: usize, bytes: usize) {
        let waker = {
            let mut state = locked(&self.state);
            state.messages = state.messages.saturating_sub(messages);
            state.bytes = state.bytes.saturating_sub(bytes);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Closes the queue; the ready entries, in order (bn-23vf).
    fn close(&self, gate_cut: bool) -> Vec<Queued> {
        let (order, mut entries, waker) = {
            let mut state = locked(&self.state);
            if state.closed {
                return Vec::new();
            }
            state.closed = true;
            state.gate_cut = gate_cut;
            state.messages = 0;
            state.bytes = 0;
            (
                std::mem::take(&mut state.order),
                std::mem::take(&mut state.entries),
                state.waker.take(),
            )
        };
        let ready = order
            .iter()
            .filter_map(|id| entries.remove(id).and_then(|entry| entry.ready))
            .collect();
        drop(entries);
        if let Some(waker) = waker {
            waker.wake();
        }
        ready
    }
}

struct Reservation {
    queue: Arc<Queue>,
    id: u64,
    committed: bool,
}

impl Reservation {
    fn commit(
        mut self,
        mut item: Queued,
        finalize: impl FnOnce(&Queued) -> Result<(), InjectError>,
    ) -> Result<(), InjectError> {
        let waker = {
            let mut state = locked(&self.queue.state);
            if state.closed {
                return Err(state.closed_error());
            }
            if !state.entries.contains_key(&self.id) {
                return Err(InjectError::ConnectionEnded);
            }
            // The queue lock is the lifecycle boundary: close cannot race
            // the last checks, spend, and visibility to the relay.
            if let Err(error) = finalize(&item) {
                drop(state);
                item.refused(&error);
                return Err(error);
            }
            let entry = state.entries.get_mut(&self.id).expect("reserved entry");
            debug_assert_eq!(entry.payload_bytes, item.payload.len());
            entry.ready = Some(item);
            self.committed = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let (charge, waker) = {
            let mut state = locked(&self.queue.state);
            let charge = state.entries.remove(&self.id).map(|entry| entry.charge);
            if let Some(charge) = charge {
                state.order.retain(|id| *id != self.id);
                state.messages = state.messages.saturating_sub(1);
                state.bytes = state.bytes.saturating_sub(charge);
            }
            (charge, state.waker.take())
        };
        if charge.is_some()
            && let Some(waker) = waker
        {
            waker.wake();
        }
    }
}

struct Charge {
    queue: Weak<Queue>,
    messages: usize,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        if let Some(queue) = self.queue.upgrade() {
            queue.release(self.messages, self.bytes);
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A project with its capture writer running.
    pub fn capture() -> (
        tempfile::TempDir,
        teapot_store::project::ProjectDir,
        teapot_store::project::Acquired,
        teapot_store::budget::CaptureSupervisor,
    ) {
        use std::time::Duration;
        use teapot_store::backup::GcGate;
        use teapot_store::blob::BlobConfig;
        use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
        use teapot_store::config::budget::BudgetConfig;
        use teapot_store::project::ProjectDir;
        use teapot_store::writer::WriterConfig;
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("intent-test").expect("project");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig::default(),
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| time::OffsetDateTime::from_unix_timestamp(0).expect("epoch")),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("capture");
        (tmp, dir, acquired, supervisor)
    }

    pub fn intent_event() -> teapot_store::audit::Event {
        teapot_store::audit::Event {
            at_ns: 1,
            command: "flows.ws.send.intent".to_owned(),
            client: "cli".to_owned(),
            client_id: Some("test".to_owned()),
            args: "{\"flow\":1,\"payload_sha256\":\"test\"}".to_owned(),
            destructive: 2,
            confirmation: "yes".to_owned(),
            pass: None,
            exit_code: 0,
            reason: Some("pending".to_owned()),
        }
    }

    #[test]
    fn failed_writer_leaves_a_committed_pending_intent_and_refuses_new_intents() {
        let (_tmp, dir, _acquired, supervisor) = capture();
        let capture = supervisor.handle();
        let runtime =
            crate::runtime::build(crate::runtime::RuntimeSettings::new(2)).expect("runtime");
        runtime.runtime.block_on(async move {
            let cx = Cx::current().expect("context");
            let intent = Intent::begin(&cx, capture.clone(), intent_event(), false)
                .await
                .expect("durable intent");
            supervisor.shutdown().expect("stop writer");
            assert!(!intent.settle(&cx, "sent:1".to_owned(), 0).await);
            assert!(
                Intent::begin(&cx, capture, intent_event(), false)
                    .await
                    .is_err(),
                "no send may follow a failed intent write"
            );
        });
        let conn = teapot_store::open::open_read(&dir).expect("reader");
        let rows = teapot_store::audit::recent(&conn, 10).expect("audit");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].reason.as_deref(), Some("pending"));
    }

    #[test]
    fn the_owner_accounting_decision_is_explicit() {
        assert_eq!(SERVER_REQUEST_UNITS, 1);
        assert_eq!(NON_SERVER_REQUEST_UNITS, 0);
        assert_eq!(crate::allocator::Origin::Generated.units(), 1);
        assert_eq!(
            crate::allocator::Origin::Relayed {
                destination_changed: false
            }
            .units(),
            0,
            "a content-only intercept edit spends nothing"
        );
    }

    #[test]
    fn validation_and_bounds_fail_before_a_queue_row_is_ready() {
        assert!(matches!(
            validate(WsOpcode::Ping, b"x"),
            Err(InjectError::ControlOpcode)
        ));
        assert!(matches!(
            validate(WsOpcode::Text, &[0xff]),
            Err(InjectError::InvalidUtf8)
        ));

        let queue = Arc::new(Queue::new(Limits {
            messages: 1,
            message_bytes: 2,
            retained_bytes: 4,
        }));
        assert!(matches!(
            queue.reserve(3, 3),
            Err(InjectError::MessageBytes)
        ));
        let reservation = queue.reserve(2, 4).expect("one reservation");
        assert!(matches!(queue.reserve(1, 1), Err(InjectError::QueueFull)));
        drop(reservation);
        assert!(
            queue.reserve(1, 1).is_ok(),
            "a failed admission releases its bounds"
        );

        let bytes = Arc::new(Queue::new(Limits {
            messages: 2,
            message_bytes: 4,
            retained_bytes: 4,
        }));
        let reservation = bytes.reserve(2, 4).expect("fills retained bytes");
        assert!(matches!(bytes.reserve(1, 1), Err(InjectError::QueueBytes)));
        drop(reservation);
        assert!(bytes.reserve(1, 1).is_ok());
    }
}
