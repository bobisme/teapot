//! The Lua pipeline stage, `StageSlot::Lua` (plan 6.5; bn-39op, bn-s57n).
//!
//! Request: rules, then Lua `request` hooks, then intercept, then the pass
//! and scope decision. Response: rules, Lua `response` hooks, intercept,
//! client (`pipeline::stage::StageSlot` ranks). Only hooks whose filter
//! matches cause a hand-off (bn-2430's compiled filters, evaluated here on
//! the flow's task). An edited request is originated: the driver compares
//! the working request with the request as received and the gate checks the
//! final request (content: scope and pass, no unit; destination: one unit;
//! the CONNECT-tunnel rule of bn-etr1). Timeout, Busy, stop or error: the
//! flow goes on unedited and is tagged ([`ERROR_TAG`], [`TIMEOUT_TAG`],
//! [`BUSY_TAG`], [`STOPPED_TAG`] with the script's name). A streamed body
//! skips the body hooks and the flow says so ([`SKIPPED_TAG`]).
//!
//! # The headers phase (bn-s57n)
//!
//! `request_headers` and `response_headers` hooks run as soon as the head is
//! parsed, before the body is read, through the same call, wait and reply
//! as the body hooks: one hook thread, the same deadline, instruction and
//! memory limits, and the same fail-open outcomes and tags. The snapshot's
//! own body is [`BodyState::NotRead`] (every body reader raises
//! `teapot_lua::error::BODY_NOT_READ` there; a response headers hook still
//! reads the request body as sent). A header edit goes through the same
//! [`RequestEdit`] handle, so the driver compares it with the request as
//! received and the gate judges the final request exactly as for a body
//! edit. `flow:stream()` asks the driver to stream the body
//! ([`RequestEdit::stream_body`]): the body hooks do not run, and the flow
//! is tagged [`STREAMED_TAG`] with the script's name, plus the driver's
//! `body-stages-skipped` and [`SKIPPED_TAG`] when a body stage wanted the
//! body. `flow:intercept()` raises in a headers hook.
//!
//! # The wait
//!
//! `pipeline::stage::Stage` methods are synchronous, and a hook reply is
//! awaited with a deadline (`super::call`). So the stage never waits: it
//! answers `StageOutcome::Call` with a [`HookWait`], the driver splits it
//! into the [`HookSend`] it hands the proxy loop (`driver::Action::CallHook`)
//! and the [`HookResume`] it keeps, the loop awaits [`HookSend::call`] (at
//! most the deadline, never blocking a worker on the hook thread) and feeds
//! the reply back (`driver::Input::HookReply`), and the driver applies it
//! through [`HookResume::on_request`] or [`HookResume::on_response`] on the
//! same edit handle every stage gets, then runs the stages after this one.
//! That is the intercept hold's shape (`StageOutcome::Hold`,
//! `driver::Input::Decision`), bounded by the deadline.
//!
//! # Cost of a flow no hook wants
//!
//! [`HookTable::wants`] is asked before anything else: with no hook for the
//! event, no snapshot is built and nothing crosses to the hook thread. With
//! hooks for the event, a snapshot is built to evaluate their filters
//! ([`LuaStage::snapshots`] counts them); with no filter matching, nothing
//! is sent ([`HookTable::handoffs`]). The body is buffered only while some
//! hook of that direction exists ([`Stage::wants_request_body`]).
//!
//! # Filters answered from the request head (bn-2476)
//!
//! Before a request phase builds its snapshot, the hook filters are asked
//! about the request head alone (`HookTable::may_match_request_head`,
//! `teapot_core::filter::eval::Matcher::on_request_head`): `host`,
//! `method`, `path`, `scheme`, `port`, `url`, `header` and `type` are
//! decided from the working request and destination, everything else
//! (scope, noise, tags, bodies, state, ...) is unknown, and the filter is
//! evaluated in three values. When every hook of the event is certainly
//! false, the phase builds nothing and sends nothing, and the request body
//! is not asked for ([`Stage::wants_request_body_for`]): a flow with five
//! `host:nope.test` hooks costs what a flow with none does. Anything the
//! head does not decide falls through to the snapshot and the full
//! evaluation, as before. A certain "no" from the head is the full
//! evaluation's "no": the snapshot's request and destination are copies of
//! the very head the check read, the head terms are evaluated by the same
//! code on the same values, and a three-valued answer holds whatever the
//! unknown terms turn out to be. Response hooks are not checked early.
//!
//! # What a reply does
//!
//! `teapot_engine::lua::change` applies the change (one edit model with
//! the intercept editor). A note is recorded on the flow; `flow:intercept()`
//! holds the flow in the intercept queue as an intercept rule would
//! (unless the intercept switch is off: then the flow is tagged
//! [`INTERCEPT_OFF_TAG`] and goes on); a drop names its script.
//! A failed call keeps the edits of the hooks before the failing one
//! (`HookOutcome::Failed::partial`).
//!
//! Owner: bn-39op (body phase, this file); bn-s57n (the headers phase:
//! `request_headers`, `response_headers`, `flow:stream()`).

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use asupersync::Cx;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::filter::eval::FlowContext;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, Origin,
    Provenance, Request, Response,
};
use teapot_core::noise::NoiseSource;
use teapot_lua::Limits;
use teapot_lua::api::on::HookTable;
use teapot_lua::handoff::{
    BodyState, FlowAction, FlowChange, FlowSnapshot, HookEvent, HookOutcome, HookRef, HookReply,
};
use teapot_store::config::lua::LuaConfig;

use super::call::{HookCaller, HookRequest};
use super::change::{self, ScriptRef};
use super::health::Health;
use super::loader::{Loader, ScriptSet};
use crate::gate::scope::ScopeSnapshot;
use crate::intercept::Intercept;
use crate::intercept::queue::Hold;
use crate::pipeline::stage::{RequestEdit, ResponseEdit, SentBody, Stage, StageOutcome};

/// Tag prefix of a flow whose hook call failed: `script-error:<name>`.
pub const ERROR_TAG: &str = "script-error";
/// Tag prefix of a flow whose hook call ran past the deadline.
pub const TIMEOUT_TAG: &str = "script-timeout";
/// Tag prefix of a flow whose hook call found the hook queue full.
pub const BUSY_TAG: &str = "script-busy";
/// Tag prefix of a flow whose hook call found the hook thread stopped.
pub const STOPPED_TAG: &str = "script-stopped";
/// Tag prefix of a flow a script paused in the intercept queue.
pub const INTERCEPTED_TAG: &str = "script-intercepted";
/// Tag of a flow a script asked to pause while the intercept switch is off.
pub const INTERCEPT_OFF_TAG: &str = "script-intercept-off";
/// Tag of a flow whose body was streamed although a body hook matched its
/// head: the hook did not run (plan 6.5).
pub const SKIPPED_TAG: &str = "script-skipped";

/// Tag prefix of a flow whose headers hook asked for its body to be
/// streamed (`flow:stream()`, bn-s57n): `script-streamed:<name>`.
pub const STREAMED_TAG: &str = "script-streamed";

/// A boxed hook-call future.
pub type HookFuture<'a> = Pin<Box<dyn Future<Output = HookReply> + Send + 'a>>;

/// What sends a hook call and waits for its reply, at most the deadline.
///
/// The engine's is [`HookCaller`] (bn-2zkj). A test may put a stand-in in
/// front of it ([`LuaStage::with_service`]): under the lab runtime's
/// virtual time a real wait on the hook thread would always time out.
pub trait HookService: Send + Sync {
    /// Sends `request` and waits for its reply: `Busy` at once on a full
    /// queue, `TimedOut` after the deadline.
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a>;

    /// bn-2nel: sends `request` without waiting (a notification hook,
    /// `flow_error`); `done` gets the outcome when there is one. A service
    /// that cannot notify answers `Stopped` (the default).
    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        drop(request);
        done(HookOutcome::Stopped);
    }
}

impl HookService for HookCaller {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        Box::pin(Self::call(self, cx, request))
    }

    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        Self::notify(self, request, done);
    }
}

/// The Lua body hooks as a pipeline stage (module docs). Cheap to clone.
#[derive(Clone)]
pub struct LuaStage {
    service: Arc<dyn HookService>,
    scripts: Arc<Loader>,
    scope: ScopeSnapshot,
    intercept: Option<Intercept>,
    /// Answers `noise:` in hook filters and `flow.noise` (bn-272e); none
    /// reads the flow's own (`none` for a flow in hand).
    noise: Option<Arc<dyn NoiseSource>>,
    snapshots: Arc<AtomicU64>,
    /// bn-2476: request bodies the stage was handed buffered.
    bodies: Arc<AtomicU64>,
    /// bn-2476: answer hook filters from the request head first (on, but
    /// for the equivalence tests, [`LuaStage::without_head_check`]).
    head_check: bool,
    /// Counts every call's outcome per script and withholds the calls of a
    /// disabled script (bn-30oe).
    health: Arc<Health>,
}

impl fmt::Debug for LuaStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LuaStage")
            .field("generation", &self.scripts.current().generation)
            .field("snapshots", &self.snapshots())
            .finish_non_exhaustive()
    }
}

impl super::Lua {
    /// The pipeline stage over this host's hook thread and script set,
    /// answering `in:scope` from `scope` (`pipeline::installed`).
    #[must_use]
    pub fn stage(&self, scope: ScopeSnapshot) -> LuaStage {
        LuaStage {
            service: Arc::clone(&self.hook) as Arc<dyn HookService>,
            scripts: Arc::clone(&self.scripts),
            scope,
            intercept: None,
            noise: None,
            snapshots: Arc::new(AtomicU64::new(0)),
            bodies: Arc::new(AtomicU64::new(0)),
            head_check: true,
            health: Arc::clone(&self.health),
        }
    }
}

impl LuaStage {
    /// A stage with no scripts and no hook thread: it never buffers, never
    /// builds a snapshot, never calls (listeners without Lua, tests).
    #[must_use]
    pub fn off() -> Self {
        Self {
            service: Arc::new(HookCaller::unavailable(&Limits::default())),
            scripts: Arc::new(Loader::new()),
            scope: ScopeSnapshot::new(teapot_core::scope::Scope::default()),
            intercept: None,
            noise: None,
            snapshots: Arc::new(AtomicU64::new(0)),
            bodies: Arc::new(AtomicU64::new(0)),
            head_check: true,
            health: Arc::new(Health::new(LuaConfig::default().disable_after)),
        }
    }

    /// The stage without the head check (bn-2476): every request phase with
    /// a hook for its event builds a snapshot and the body is buffered, as
    /// before the check existed. For the tests that hold the two equal.
    #[must_use]
    pub const fn without_head_check(mut self) -> Self {
        self.head_check = false;
        self
    }

    /// Request bodies the stage was handed buffered, by this stage and its
    /// clones (bn-2476).
    #[must_use]
    pub fn buffered_bodies(&self) -> u64 {
        self.bodies.load(Ordering::Relaxed)
    }

    /// False when it is certain that no hook of the request event `event`
    /// matches the request in hand (`HookTable::may_match_request_head`):
    /// then nothing is built and nothing is sent. True otherwise, and
    /// always without the head check.
    fn may_match(
        &self,
        set: &ScriptSet,
        event: HookEvent,
        request: &Request,
        destination: &Destination,
    ) -> bool {
        !self.head_check
            || set
                .table
                .may_match_request_head(event, request, Some(destination))
    }

    /// Counts hook outcomes in `health` instead (tests; the engine's is the
    /// host's, [`super::Lua::health`]).
    #[must_use]
    pub fn with_health(mut self, health: Arc<Health>) -> Self {
        self.health = health;
        self
    }

    /// Pauses a flow whose hook called `flow:intercept()` in `intercept`'s
    /// queue, with its timeout settings. Without it the call only tags.
    #[must_use]
    pub fn with_intercept(mut self, intercept: Intercept) -> Self {
        self.intercept = Some(intercept);
        self
    }

    /// Classifies the flow in hand with `noise` for hook filters and
    /// `flow.noise` (bn-272e).
    #[must_use]
    pub fn with_noise(mut self, noise: Arc<dyn NoiseSource>) -> Self {
        self.noise = Some(noise);
        self
    }

    /// Sends hook calls through `service` instead (tests).
    #[must_use]
    pub fn with_service(mut self, service: Arc<dyn HookService>) -> Self {
        self.service = service;
        self
    }

    /// Snapshots built so far, by this stage and its clones: one per body
    /// phase that had a hook for its event.
    #[must_use]
    pub fn snapshots(&self) -> u64 {
        self.snapshots.load(Ordering::Relaxed)
    }

    /// The flow in hand as a hook filter and a flow object see it, labelled
    /// with `provenance`, the clearance fact of `request` (bn-gg6g).
    fn flow(
        &self,
        (request, provenance): (Request, Provenance),
        response: Option<Response>,
        destination: Option<&Destination>,
        (facts, tags): (&ConnectionFacts, &[String]),
    ) -> (Flow, bool) {
        let mut flow = Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(0),
            state: FlowState::Live,
            origin: Origin::Proxy,
            parent: None,
            provenance,
            destination: destination.cloned(),
            connection: facts.clone(),
            request,
            request_sent: None,
            response,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations {
                tags: tags.iter().cloned().collect::<BTreeSet<_>>(),
                ..Annotations::default()
            },
        };
        flow.annotations.noise = crate::noise::FlowNoise(self.noise.as_deref()).noise(&flow);
        let in_scope = self.scope.current().contains_flow(&flow);
        (flow, in_scope)
    }

    /// bn-gg6g: both snapshots go through `script_snapshot` with the
    /// request's clearance fact, so a hook never sees the identity a
    /// clearance supplied (the response hooks get the request as sent,
    /// after the finalizer).
    fn request_snapshot(&self, edit: &RequestEdit<'_>, body: BodyState) -> FlowSnapshot {
        let (flow, in_scope) = self.flow(
            (edit.request().clone(), edit.clearance_provenance()),
            None,
            Some(edit.destination()),
            (edit.facts(), edit.tags.as_slice()),
        );
        crate::replay::script_snapshot(flow, body, BodyState::None, in_scope)
    }

    fn response_snapshot(&self, edit: &ResponseEdit<'_>, body: BodyState) -> FlowSnapshot {
        let request = edit.request();
        let request_body = match edit.request_body() {
            SentBody::NotHeld => BodyState::Streamed,
            SentBody::Absent => BodyState::None,
            SentBody::Buffered(sent) => body_state(&request.headers, Some(sent.to_vec())),
        };
        let (flow, in_scope) = self.flow(
            (request.clone(), edit.provenance),
            Some(edit.response().clone()),
            edit.destination(),
            (edit.facts(), edit.tags.as_slice()),
        );
        crate::replay::script_snapshot(flow, request_body, body, in_scope)
    }

    /// The call for `event` on `snapshot`, or `Continue` when no hook
    /// matches it. The message's own body was moved into the snapshot;
    /// `put_back` puts it back in place (from the snapshot when no hook
    /// matched, as a copy of the call's when one did: the working message
    /// must stay whole for a reply that never comes).
    fn plan(
        &self,
        set: Arc<ScriptSet>,
        event: HookEvent,
        snapshot: FlowSnapshot,
        put_back: impl FnOnce(Option<Vec<u8>>),
    ) -> StageOutcome {
        self.snapshots.fetch_add(1, Ordering::Relaxed);
        let response = matches!(event, HookEvent::Response | HookEvent::ResponseHeaders);
        let plan = match set.table.plan_or_back(event, snapshot) {
            Ok(mut plan) => {
                // bn-30oe: a disabled script is sent nothing.
                self.health.withhold(&set, &mut plan.hooks);
                if plan.hooks.is_empty() {
                    let own = plan.flow.map(|snap| {
                        if response {
                            snap.response_body
                        } else {
                            snap.request_body
                        }
                    });
                    put_back(own.and_then(into_wire));
                    return StageOutcome::Continue;
                }
                plan
            }
            Err(snapshot) => {
                // Nothing matched: the bytes move back, uncopied.
                let snapshot = *snapshot;
                let own = if response {
                    snapshot.response_body
                } else {
                    snapshot.request_body
                };
                put_back(into_wire(own));
                return StageOutcome::Continue;
            }
        };
        put_back(plan.flow.as_deref().and_then(|snap| {
            let own = if response {
                &snap.response_body
            } else {
                &snap.request_body
            };
            wire_of(own).map(<[u8]>::to_vec)
        }));
        let scripts = script_names(&set, &plan.hooks);
        StageOutcome::Call(Box::new(HookWait {
            send: HookSend {
                service: Arc::clone(&self.service),
                request: HookRequest {
                    generation: plan.generation,
                    event: plan.event,
                    hooks: plan.hooks,
                    flow: plan.flow,
                },
                health: Arc::clone(&self.health),
                scripts,
                scripts_of: Arc::clone(&self.scripts),
            },
            set,
            intercept: self.intercept.clone(),
        }))
    }
}

impl Stage for LuaStage {
    fn name(&self) -> &'static str {
        "lua"
    }

    fn wants_request_body(&self) -> bool {
        self.scripts.current().table.wants(HookEvent::Request)
    }

    fn wants_request_body_for(&self, request: &Request, destination: &Destination) -> bool {
        let set = self.scripts.current();
        set.table.wants(HookEvent::Request)
            && self.may_match(&set, HookEvent::Request, request, destination)
    }

    fn wants_response_body(&self) -> bool {
        self.scripts.current().table.wants(HookEvent::Response)
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let set = self.scripts.current();
        if !set.table.wants(HookEvent::RequestHeaders)
            || !self.may_match(
                &set,
                HookEvent::RequestHeaders,
                edit.request(),
                edit.destination(),
            )
        {
            return StageOutcome::Continue;
        }
        let snapshot = self.request_snapshot(edit, BodyState::NotRead);
        // No body is held in a headers phase: nothing to put back.
        self.plan(set, HookEvent::RequestHeaders, snapshot, |_| {})
    }

    fn response_headers(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let set = self.scripts.current();
        if !set.table.wants(HookEvent::ResponseHeaders) {
            return StageOutcome::Continue;
        }
        let snapshot = self.response_snapshot(edit, BodyState::NotRead);
        self.plan(set, HookEvent::ResponseHeaders, snapshot, |_| {})
    }

    fn request_body(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        if edit.body().flatten().is_some() {
            self.bodies.fetch_add(1, Ordering::Relaxed);
        }
        let set = self.scripts.current();
        if !set.table.wants(HookEvent::Request)
            || !self.may_match(&set, HookEvent::Request, edit.request(), edit.destination())
        {
            return StageOutcome::Continue;
        }
        let Some(wire) = edit.body_mut().map(Option::take) else {
            return StageOutcome::Continue;
        };
        let body = body_state(&edit.request().headers, wire);
        let snapshot = self.request_snapshot(edit, body);
        self.plan(set, HookEvent::Request, snapshot, |body| {
            if let Some(slot) = edit.body_mut() {
                *slot = body;
            }
        })
    }

    fn response_body(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let set = self.scripts.current();
        if !set.table.wants(HookEvent::Response) {
            return StageOutcome::Continue;
        }
        let Some(wire) = edit.body_mut().map(Option::take) else {
            return StageOutcome::Continue;
        };
        let body = body_state(&edit.response().headers, wire);
        let snapshot = self.response_snapshot(edit, body);
        self.plan(set, HookEvent::Response, snapshot, |body| {
            if let Some(slot) = edit.body_mut() {
                *slot = body;
            }
        })
    }

    fn request_streamed(&self, edit: &RequestEdit<'_>) -> Option<String> {
        let set = self.scripts.current();
        if !set.table.wants(HookEvent::Request)
            || !self.may_match(&set, HookEvent::Request, edit.request(), edit.destination())
        {
            return None;
        }
        let snapshot = self.request_snapshot(edit, BodyState::Streamed);
        would_match(&set.table, HookEvent::Request, &snapshot).then(|| SKIPPED_TAG.to_owned())
    }

    fn response_streamed(&self, edit: &ResponseEdit<'_>) -> Option<String> {
        let set = self.scripts.current();
        if !set.table.wants(HookEvent::Response) {
            return None;
        }
        let snapshot = self.response_snapshot(edit, BodyState::Streamed);
        would_match(&set.table, HookEvent::Response, &snapshot).then(|| SKIPPED_TAG.to_owned())
    }
}

/// True when a hook of `event` would match the head in hand (its body
/// streamed: body terms are false).
fn would_match(table: &HookTable, event: HookEvent, snapshot: &FlowSnapshot) -> bool {
    !table.matching(event, Some(snapshot)).is_empty()
}

/// A body as a hook sees it: content-coding removed when it can be undone
/// whole, else the wire bytes (as `t.http.send` presents them). The wire
/// bytes move in.
fn body_state(headers: &Headers, body: Option<Vec<u8>>) -> BodyState {
    let Some(wire) = body else {
        return BodyState::None;
    };
    match decode_body(headers, &wire, &DecodeLimits::default()) {
        Ok(decoded) if decoded.is_complete() && !decoded.codings.is_empty() => {
            BodyState::Buffered {
                decoded: decoded.data,
                raw: Some(wire),
            }
        }
        _ => BodyState::Buffered {
            decoded: wire,
            raw: None,
        },
    }
}

/// The wire bytes of a body [`body_state`] made.
fn wire_of(state: &BodyState) -> Option<&[u8]> {
    match state {
        BodyState::Buffered { decoded, raw } => Some(raw.as_deref().unwrap_or(decoded)),
        _ => None,
    }
}

/// As [`wire_of`], moving them out.
fn into_wire(state: BodyState) -> Option<Vec<u8>> {
    match state {
        BodyState::Buffered { decoded, raw } => Some(raw.unwrap_or(decoded)),
        _ => None,
    }
}

/// What a body-phase stage asks for when it calls its hooks
/// (`StageOutcome::Call`): the call to send and what applying the reply
/// needs. The driver splits it ([`HookWait::split`]).
#[derive(Clone)]
pub struct HookWait {
    send: HookSend,
    set: Arc<ScriptSet>,
    intercept: Option<Intercept>,
}

impl HookWait {
    /// The call (for the proxy loop) and the resume (for the driver). The
    /// snapshot goes with the call only: the driver keeps no copy of it.
    #[must_use]
    pub fn split(self) -> (HookSend, HookResume) {
        let scripts = script_names(&self.set, &self.send.request.hooks);
        (
            self.send,
            HookResume {
                set: self.set,
                intercept: self.intercept,
                scripts,
            },
        )
    }

    /// The call it will send.
    #[must_use]
    pub const fn request(&self) -> &HookRequest {
        &self.send.request
    }
}

impl fmt::Debug for HookWait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookWait")
            .field("send", &self.send)
            .field("generation", &self.set.generation)
            .finish_non_exhaustive()
    }
}

impl PartialEq for HookWait {
    fn eq(&self, other: &Self) -> bool {
        self.send == other.send && Arc::ptr_eq(&self.set, &other.set)
    }
}

impl Eq for HookWait {}

/// A hook call the proxy loop sends and waits for (`driver::Action::CallHook`).
#[derive(Clone)]
pub struct HookSend {
    service: Arc<dyn HookService>,
    request: HookRequest,
    /// Where the call's outcome is counted (bn-30oe): the one place every
    /// pipeline hook call passes through.
    health: Arc<Health>,
    /// The scripts the call runs hooks of, in order, each once.
    scripts: Vec<String>,
    /// The loaded set, to read which script the hook thread is running.
    scripts_of: Arc<Loader>,
}

impl HookSend {
    /// The call.
    #[must_use]
    pub const fn request(&self) -> &HookRequest {
        &self.request
    }

    /// Gives the flow in the call its store id, once the loop knows it.
    pub fn set_flow_id(&mut self, id: FlowId) {
        if let Some(flow) = self.request.flow.as_deref_mut() {
            flow.flow.id = id;
        }
    }

    /// Sends the call and waits for its reply, at most the deadline (never
    /// blocks a worker on the hook thread: `super::call`).
    pub async fn call(self, cx: &Cx) -> HookReply {
        let Self {
            service,
            request,
            health,
            scripts,
            scripts_of,
        } = self;
        let (generation, event) = (request.generation, request.event);
        let began = cx.now();
        let reply = service.call(cx, request).await;
        let round_trip = Duration::from_nanos(cx.now().duration_since(began));
        health.observe(
            &scripts_of,
            (generation, event, &scripts),
            Some(round_trip),
            &reply.outcome,
        );
        reply
    }
}

impl fmt::Debug for HookSend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookSend")
            .field("generation", &self.request.generation)
            .field("event", &self.request.event)
            .field("hooks", &self.request.hooks)
            .finish_non_exhaustive()
    }
}

impl PartialEq for HookSend {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request && Arc::ptr_eq(&self.service, &other.service)
    }
}

impl Eq for HookSend {}

/// What the driver keeps while the call is out, to apply its reply.
#[derive(Clone)]
pub struct HookResume {
    set: Arc<ScriptSet>,
    intercept: Option<Intercept>,
    /// The scripts the call ran hooks of, in order, each once.
    scripts: Vec<String>,
}

impl fmt::Debug for HookResume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookResume")
            .field("generation", &self.set.generation)
            .field("scripts", &self.scripts)
            .finish_non_exhaustive()
    }
}

/// Tags the flow `script-error:<name>` for each script that raised an
/// ordinary error in a call that went on (bn-9lfc), once each.
fn tag_failed(change: &mut FlowChange, tag: &mut impl FnMut(&str), op: impl fmt::Display) {
    for error in std::mem::take(&mut change.failed) {
        tracing::warn!(%op, script = %error.script, %error, "a hook failed; the later scripts' hooks ran on");
        tag(&script_tag(ERROR_TAG, &error.script));
    }
}

/// What a reply asks of the driver.
#[derive(Debug)]
pub struct Resumed {
    /// What the stage answers: go on, answer locally, refuse, abort, hold.
    pub outcome: StageOutcome,
    /// `flow.note = ...`: the driver records it on the flow.
    pub note: Option<String>,
}

impl HookResume {
    /// Applies a `request` or `request_headers` hook call's reply to the
    /// working request.
    pub fn on_request(&self, reply: HookReply, edit: &mut RequestEdit<'_>) -> Resumed {
        let change = self.change(reply, |tag| edit.tag(tag));
        let by = self.by(&change);
        let streams = matches!(change.action, Some(FlowAction::Stream));
        let applied = change::apply_request(change, edit, by.as_ref());
        if streams && edit.stream_asked() {
            edit.tag(&streamed_tag(by.as_ref()));
        }
        self.finish(applied, by.as_ref(), |tag| edit.tag(tag))
    }

    /// Applies a `response` or `response_headers` hook call's reply to the
    /// working response.
    pub fn on_response(&self, reply: HookReply, edit: &mut ResponseEdit<'_>) -> Resumed {
        let change = self.change(reply, |tag| edit.tag(tag));
        let by = self.by(&change);
        let streams = matches!(change.action, Some(FlowAction::Stream));
        let applied = change::apply_response(change, edit, by.as_ref());
        if streams && edit.stream_asked() {
            edit.tag(&streamed_tag(by.as_ref()));
        }
        self.finish(applied, by.as_ref(), |tag| edit.tag(tag))
    }

    /// The change to apply: the hooks' own, the edits before a failure, or
    /// none; tags the flow for every outcome but `Done`.
    fn change(&self, reply: HookReply, mut tag: impl FnMut(&str)) -> FlowChange {
        let mut tag_all = |prefix: &str| {
            for script in &self.scripts {
                tag(&script_tag(prefix, script));
            }
        };
        match reply.outcome {
            HookOutcome::Done(mut change) => {
                // bn-9lfc: scripts that raised while the later ones ran on.
                tag_failed(&mut change, &mut tag, reply.op);
                change
            }
            HookOutcome::Failed { error, mut partial } => {
                tracing::warn!(op = %reply.op, script = %error.script, %error, "a hook failed; the flow goes on with the edits before it");
                tag_failed(&mut partial, &mut tag, reply.op);
                tag(&script_tag(ERROR_TAG, &error.script));
                partial
            }
            HookOutcome::TimedOut => {
                tracing::debug!(op = %reply.op, "a hook call timed out; the flow goes on unedited");
                tag_all(TIMEOUT_TAG);
                FlowChange::default()
            }
            HookOutcome::Busy => {
                tracing::debug!(op = %reply.op, "the hook queue is full; the flow goes on unedited");
                tag_all(BUSY_TAG);
                FlowChange::default()
            }
            HookOutcome::Stopped => {
                tag_all(STOPPED_TAG);
                FlowChange::default()
            }
            _ => {
                tag_all(ERROR_TAG);
                FlowChange::default()
            }
        }
    }

    /// The script and line of the hook that set the change's action.
    ///
    /// bn-a8jf: the name is the one the hook thread sent. A call queued
    /// across a reload runs in the newer set, so `action_by` may index that
    /// set and not the one planned with; the line is read from the planned
    /// set only when the hook there is the same script's.
    fn by(&self, change: &FlowChange) -> Option<ScriptRef> {
        let at = change.action_by?;
        let planned = script_name(&self.set, at);
        let name = change.action_script.as_deref().or(planned)?.to_owned();
        let line = (planned == Some(name.as_str()))
            .then(|| self.set.table.line(at))
            .flatten();
        Some(ScriptRef { name, line })
    }

    fn finish(
        &self,
        applied: change::Applied,
        by: Option<&ScriptRef>,
        mut tag: impl FnMut(&str),
    ) -> Resumed {
        let mut outcome = applied.outcome;
        if applied.intercept {
            let name = by.map_or("script", |b| b.name.as_str());
            let hold = self.intercept.as_ref().and_then(|intercept| {
                let set = intercept.current();
                set.section().enabled.then(|| Hold {
                    queue: intercept.queue().clone(),
                    rule: format!("script:{name}"),
                    timeout: set.timeout,
                    on_timeout: set.on_timeout,
                })
            });
            if let Some(hold) = hold {
                tag(&script_tag(INTERCEPTED_TAG, name));
                outcome = StageOutcome::Hold(hold);
            } else {
                tag(INTERCEPT_OFF_TAG);
            }
        }
        Resumed {
            outcome,
            note: applied.note,
        }
    }
}

/// `script-streamed:<name>` for the script that called `flow:stream()`.
fn streamed_tag(by: Option<&ScriptRef>) -> String {
    script_tag(STREAMED_TAG, by.map_or("script", |b| b.name.as_str()))
}

/// The name of the script `at` belongs to in `set`.
fn script_name(set: &ScriptSet, at: HookRef) -> Option<&str> {
    let index = usize::try_from(at.script).ok()?;
    set.running.get(index).map(|id| id.name.as_str())
}

/// The scripts of `hooks`, in order, each once.
fn script_names(set: &ScriptSet, hooks: &[HookRef]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for &at in hooks {
        if let Some(name) = script_name(set, at)
            && !names.iter().any(|n| n == name)
        {
            names.push(name.to_owned());
        }
    }
    names
}

/// `<prefix>:<name>`, kept to what a tag may hold (the store's rule: 1 to
/// 64 bytes of letters, digits and `_ - . : / @ + =`). bn-2nel tags with it
/// too (`events.rs`).
pub(crate) fn script_tag(prefix: &str, name: &str) -> String {
    let mut tag = String::with_capacity(prefix.len() + 1 + name.len());
    tag.push_str(prefix);
    tag.push(':');
    for c in name.chars() {
        if tag.len() >= 64 {
            break;
        }
        let ok = c.is_ascii_alphanumeric() || "_-.:/@+=".contains(c);
        tag.push(if ok { c } else { '_' });
    }
    tag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_tag_stays_within_the_tag_rules() {
        assert_eq!(script_tag(ERROR_TAG, "orders"), "script-error:orders");
        assert_eq!(script_tag(TIMEOUT_TAG, "a b\u{e9}"), "script-timeout:a_b_");
        let long = "x".repeat(200);
        assert_eq!(script_tag(BUSY_TAG, &long).len(), 64);
    }

    #[test]
    fn the_off_stage_never_wants_a_body() {
        let stage = LuaStage::off();
        assert!(!stage.wants_request_body());
        assert!(!stage.wants_response_body());
        assert_eq!(stage.snapshots(), 0);
    }
}
