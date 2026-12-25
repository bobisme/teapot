//! The hooks that are not flow stages (plan 8.2; bn-2nel).
//!
//! | hook | where it runs | it gets | it may change |
//! |---|---|---|---|
//! | `websocket_message` | the WebSocket relay (`crate::websocket::relay`), once per text or binary message, before the message is forwarded | the upgrade flow with `flow.message` | the payload, tags, a drop |
//! | `tls_connect` | an intercepted `CONNECT` (`crate::connect`), after the client's TLS handshake and the gate's name check, before the first request is read | a flow whose request is the `CONNECT` request (`flow.request.method`, `.host`, `.port`) | tags (every flow of the connection carries them) |
//! | `flow_error` | the proxy loop (`crate::relay::http1`), when an exchange records its end in the `error` state | the flow as it ended, `flow.error` the reason | nothing (read-only) |
//! | `start` | each state, when a script's revision becomes live (`teapot_lua::loader`) | `{ role = "hook" \| "check" }` | nothing of a flow |
//! | `stop` | each state, when that revision is replaced, dropped, disabled, or the engine stops | as `start` | as `start` |
//!
//! # Safety
//!
//! Every one of them runs on the one hook thread (`start` and `stop` also in
//! the check state), under the per-call instruction limit; the engine waits
//! for a reply at most the hook deadline, and a failure, a timeout, a full
//! queue or a stopped thread changes nothing and is counted
//! ([`EventStats`]) and, where there is a flow, tagged on it (the stage's
//! tags: `script-error:<name>`, `script-timeout:<name>`, ...).
//!
//! - `tls_connect` cannot change the connection (plan 8.3; bn-2nel lead
//!   decision): it runs after the gate admitted the `CONNECT` and checked
//!   the server name, and its reply carries tags only. It can never make
//!   teapot intercept, or relay to, anything the scope and pass refuse.
//! - A `websocket_message` edit is a content edit (bn-39op's rule: scope
//!   and pass, no unit): the connection already holds the gate's lease for
//!   its address (a revoked lease ends the relay), and an edited payload is
//!   sent only when the flow is in the confirmed scope; out of scope the
//!   edit is refused, the original goes on and the flow is tagged
//!   [`WS_REFUSED_TAG`]. That is asked for each message (bn-urw5j), before
//!   the call and after it, and again with each write of the edit: scope
//!   gone by then ends the connection, as it does for an operator's edit,
//!   since the original is no longer there to send.
//!   A drop sends less, so it is always allowed. The
//!   relay keeps frame order: a message is held until it is whole (with the
//!   control frames that came inside it), and what the hook decided goes in
//!   its place. Edits and drops are marked on the flow ([`WS_EDITED_TAG`],
//!   [`WS_DROPPED_TAG`]); the store keeps the message as it was received.
//! - `flow_error` is a notification: it is sent without waiting
//!   (`HookCaller::notify`) and its reply is only counted. It is sent for
//!   an exchange of the HTTP/1 loop only: a `CONNECT` whose tunnel failed
//!   (an error flow of the connection, before any exchange) is not sent
//!   (bn-a8jf, `tests/lab/lua_faults.rs`).
//! - `stop` at engine stop ([`super::Lua::stop`]) gets [`STOP_HOOKS_BOUND`]
//!   in all, both states at once; past it the states are stopped anyway,
//!   which ends a hook still running at its next instruction step. A
//!   script cannot hold shutdown.
//!
//! Owner: bn-2nel.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::time::Duration;

use asupersync::Cx;
use teapot_core::filter::eval::FlowContext;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Origin, Provenance,
    Request, Response, WsMessage,
};
use teapot_core::noise::NoiseSource;
use teapot_core::scope::Scope;
use teapot_lua::Limits;
use teapot_lua::error::ScriptError;
use teapot_lua::handoff::{
    BodyState, FlowAction, FlowChange, FlowSnapshot, HookEvent, HookOutcome, HookRef,
};
use teapot_lua::loader::{self, Stopped};

use super::call::{HookCaller, HookRequest};
use super::health::Health;
use super::loader::{Loader, ScriptSet};
use super::stage::{BUSY_TAG, ERROR_TAG, HookService, STOPPED_TAG, TIMEOUT_TAG, script_tag};
use crate::gate::scope::ScopeSnapshot;

/// How long the `stop` hooks of both states may take in all at engine stop.
pub const STOP_HOOKS_BOUND: Duration = Duration::from_secs(1);

/// Tag prefix of a WebSocket flow whose message a script edited.
pub const WS_EDITED_TAG: &str = "script-ws-edited";
/// Tag prefix of a WebSocket flow whose message a script dropped.
pub const WS_DROPPED_TAG: &str = "script-ws-dropped";
/// Tag prefix of a WebSocket flow whose message edit was refused: the flow
/// is not in the confirmed scope.
pub const WS_REFUSED_TAG: &str = "script-ws-refused";
/// Tag of a WebSocket flow with a message a hook could not see: over the
/// capture cap, or the relay stopped parsing that direction.
pub const WS_SKIPPED_TAG: &str = "script-ws-skipped";

/// The five events this module counts, in [`EventStats`] order.
const EVENTS: [HookEvent; 5] = [
    HookEvent::WebsocketMessage,
    HookEvent::FlowError,
    HookEvent::TlsConnect,
    HookEvent::Start,
    HookEvent::Stop,
];

/// Counts of one event's calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventCount {
    /// Calls sent (or, for `start` and `stop`, hooks run).
    pub calls: u64,
    /// A hook failed (error, instruction or memory limit).
    pub failed: u64,
    /// No reply within the deadline.
    pub timed_out: u64,
    /// The hook queue was full: nothing ran.
    pub busy: u64,
    /// The hook thread had stopped.
    pub stopped: u64,
}

/// What the hooks of this module did since the engine started: every
/// failure is counted here, none is silent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventStats {
    /// `websocket_message`.
    pub websocket_message: EventCount,
    /// `flow_error`.
    pub flow_error: EventCount,
    /// `tls_connect`.
    pub tls_connect: EventCount,
    /// `start`.
    pub start: EventCount,
    /// `stop`.
    pub stop: EventCount,
    /// WebSocket messages a hook edited and that were sent edited.
    pub ws_edited: u64,
    /// WebSocket messages a hook dropped.
    pub ws_dropped: u64,
    /// WebSocket message edits refused (out of scope).
    pub ws_refused: u64,
    /// Engine stops whose `stop` hooks ran past [`STOP_HOOKS_BOUND`].
    pub stop_cut: u64,
}

impl EventStats {
    /// The count of `event` (one of the five).
    #[must_use]
    pub const fn of(&self, event: HookEvent) -> Option<&EventCount> {
        match event {
            HookEvent::WebsocketMessage => Some(&self.websocket_message),
            HookEvent::FlowError => Some(&self.flow_error),
            HookEvent::TlsConnect => Some(&self.tls_connect),
            HookEvent::Start => Some(&self.start),
            HookEvent::Stop => Some(&self.stop),
            _ => None,
        }
    }
}

/// The counters behind [`EventStats`], shared by the host and every
/// [`LuaEvents`] made from it.
#[derive(Debug, Default)]
pub struct EventCounters {
    /// calls, failed, timed out, busy, stopped; per event of [`EVENTS`].
    counts: [[AtomicU64; 5]; 5],
    ws_edited: AtomicU64,
    ws_dropped: AtomicU64,
    ws_refused: AtomicU64,
    stop_cut: AtomicU64,
}

impl EventCounters {
    fn slot(&self, event: HookEvent) -> Option<&[AtomicU64; 5]> {
        let at = EVENTS.iter().position(|e| *e == event)?;
        self.counts.get(at)
    }

    fn bump(&self, event: HookEvent, which: usize) {
        if let Some(slot) = self.slot(event)
            && let Some(counter) = slot.get(which)
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts one call of `event` and how it ended.
    fn outcome(&self, event: HookEvent, outcome: &HookOutcome) {
        self.bump(event, 0);
        match outcome {
            HookOutcome::Done(change) if change.failed.is_empty() => {}
            HookOutcome::Done(_) | HookOutcome::Failed { .. } => self.bump(event, 1),
            HookOutcome::TimedOut => self.bump(event, 2),
            HookOutcome::Busy => self.bump(event, 3),
            _ => self.bump(event, 4),
        }
    }

    /// Counts `start` or `stop` hooks of a load or a stop: `ran` hooks ran,
    /// `failed` of them failed (each logged).
    pub fn lifecycle(&self, event: HookEvent, ran: usize, failed: &[ScriptError]) {
        if let Some(calls) = self.slot(event).and_then(|s| s.first()) {
            calls.fetch_add(ran as u64, Ordering::Relaxed);
        }
        for error in failed {
            tracing::warn!(%event, script = %error.script, %error, "a script's lifecycle hook failed; the script stays loaded");
            self.bump(event, 1);
        }
    }

    fn count(&self, event: HookEvent) -> EventCount {
        let read = |i: usize| {
            self.slot(event)
                .and_then(|s| s.get(i))
                .map_or(0, |c| c.load(Ordering::Relaxed))
        };
        EventCount {
            calls: read(0),
            failed: read(1),
            timed_out: read(2),
            busy: read(3),
            stopped: read(4),
        }
    }

    /// A copy of the counts now.
    #[must_use]
    pub fn stats(&self) -> EventStats {
        EventStats {
            websocket_message: self.count(HookEvent::WebsocketMessage),
            flow_error: self.count(HookEvent::FlowError),
            tls_connect: self.count(HookEvent::TlsConnect),
            start: self.count(HookEvent::Start),
            stop: self.count(HookEvent::Stop),
            ws_edited: self.ws_edited.load(Ordering::Relaxed),
            ws_dropped: self.ws_dropped.load(Ordering::Relaxed),
            ws_refused: self.ws_refused.load(Ordering::Relaxed),
            stop_cut: self.stop_cut.load(Ordering::Relaxed),
        }
    }
}

/// The connection-side handle on these hooks (`ConnContext::lua`): cheap to
/// clone, shareable across workers. [`LuaEvents::off`] where no Lua runs.
#[derive(Clone)]
pub struct LuaEvents {
    service: Arc<dyn HookService>,
    scripts: Arc<Loader>,
    scope: ScopeSnapshot,
    noise: Option<Arc<dyn NoiseSource>>,
    counters: Arc<EventCounters>,
    /// Counts each call per script and withholds disabled scripts (bn-30oe).
    health: Arc<Health>,
}

impl fmt::Debug for LuaEvents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LuaEvents")
            .field("generation", &self.scripts.current().generation)
            .finish_non_exhaustive()
    }
}

impl Default for LuaEvents {
    fn default() -> Self {
        Self::off()
    }
}

impl super::Lua {
    /// The connection-side handle on this host's non-stage hooks, answering
    /// `in:scope` from `scope` (`engine.rs` puts it in `ConnContext::lua`).
    #[must_use]
    pub fn events(&self, scope: ScopeSnapshot) -> LuaEvents {
        LuaEvents {
            service: Arc::clone(&self.hook) as Arc<dyn HookService>,
            scripts: Arc::clone(&self.scripts),
            scope,
            noise: None,
            counters: Arc::clone(&self.events),
            health: Arc::clone(&self.health),
        }
    }

    /// What the non-stage hooks did so far ([`EventStats`]).
    #[must_use]
    pub fn event_stats(&self) -> EventStats {
        self.events.stats()
    }

    /// The counters, for the loader's `start` and `stop` failures.
    pub(super) fn event_counters(&self) -> &EventCounters {
        &self.events
    }

    /// Runs the `stop` hook of the script called `name` in both states,
    /// without waiting (bn-30oe: health disabled it). Each revision stops at
    /// most once, so the engine stop later does not run it again; a refusal
    /// (a queue full, a state gone) is logged.
    pub fn stop_script(&self, name: &str) {
        let names = vec![name.to_owned()];
        let counters = Arc::clone(&self.events);
        let note = move |stopped: Stopped| {
            counters.lifecycle(HookEvent::Stop, stopped.ran, &stopped.failed);
        };
        let on_hook = {
            let note = note.clone();
            Box::new(note) as loader::Answer<Stopped>
        };
        if self
            .hook
            .try_run(loader::stop_on_hook(Some(names.clone()), on_hook))
            .is_err()
        {
            tracing::warn!(script = %name.escape_debug(), "the hook state did not take the stop hook of a disabled script");
        }
        if let Some(host) = self.check.current()
            && host
                .run(loader::stop_on_check(Some(names), Box::new(note)))
                .is_err()
        {
            tracing::warn!(script = %name.escape_debug(), "the check state did not take the stop hook of a disabled script");
        }
    }

    /// bn-2nel's step of [`super::Lua::stop`]: the `stop` hooks of every
    /// running script in both states, at once, within
    /// [`STOP_HOOKS_BOUND`] in all. Blocks the caller for at most that bound
    /// (teardown only). A state still running its hooks then is stopped by
    /// the steps after this one, which ends them.
    pub fn run_stop_hooks(&self) -> StopReport {
        let pending = Arc::new(AtomicUsize::new(2));
        let results: Arc<Mutex<StopReport>> = Arc::default();
        let (all_done, wait) = mpsc::sync_channel::<()>(1);
        let answer = |check: bool| -> loader::Answer<Stopped> {
            let pending = Arc::clone(&pending);
            let results = Arc::clone(&results);
            let all_done = all_done.clone();
            Box::new(move |stopped: Stopped| {
                {
                    let mut report = results.lock().unwrap_or_else(PoisonError::into_inner);
                    if check {
                        report.check = Some(stopped);
                    } else {
                        report.hook = Some(stopped);
                    }
                }
                if pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                    let _ = all_done.try_send(());
                }
            })
        };
        let not_run = |pending: &AtomicUsize| {
            if pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                let _ = all_done.try_send(());
            }
        };
        if self
            .hook
            .try_run(loader::stop_on_hook(None, answer(false)))
            .is_err()
        {
            tracing::warn!("the hook state did not take its stop hooks (busy or stopped)");
            not_run(&pending);
        }
        let check = loader::stop_on_check(None, answer(true));
        match self.check.current() {
            Some(host) if host.run(check).is_ok() => {}
            _ => not_run(&pending),
        }
        let cut = wait.recv_timeout(STOP_HOOKS_BOUND).is_err();
        let mut report = results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        report.cut = cut;
        if cut {
            self.events.stop_cut.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                bound_ms = STOP_HOOKS_BOUND.as_millis(),
                "the scripts' stop hooks ran past their bound; the Lua states are stopped anyway"
            );
        }
        for stopped in [&report.hook, &report.check].into_iter().flatten() {
            self.events
                .lifecycle(HookEvent::Stop, stopped.ran, &stopped.failed);
        }
        report
    }
}

/// What the `stop` hooks at engine stop did ([`super::Lua::run_stop_hooks`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StopReport {
    /// The hook state's answer; `None` when it did not answer in time.
    pub hook: Option<Stopped>,
    /// The check state's answer; `None` when it did not answer in time.
    pub check: Option<Stopped>,
    /// True when the bound ran out first.
    pub cut: bool,
}

/// What a `websocket_message` hook decided for one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsAction {
    /// Send it as it came.
    Forward,
    /// Send this payload in its place (same opcode).
    Replace {
        /// The payload.
        payload: Vec<u8>,
        /// The script that set it.
        by: String,
    },
    /// Send nothing for it.
    Drop,
}

/// The answer for one message: what to send, and the tags for the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsVerdict {
    /// What to send.
    pub action: WsAction,
    /// Tags for the flow: the hooks' own and the outcome's.
    pub tags: Vec<String>,
}

impl WsVerdict {
    const fn forward(tags: Vec<String>) -> Self {
        Self {
            action: WsAction::Forward,
            tags,
        }
    }
}

/// The `websocket_message` hooks of one upgraded flow
/// ([`LuaEvents::websocket`]): those of the scripts loaded when it is asked,
/// not of those loaded when the connection opened (bn-urw5j).
pub struct WsHooks<'a> {
    events: LuaEvents,
    upgrade: Upgrade<'a>,
    /// The upgrade flow as hook filters and `flow` see it (no messages),
    /// copied when a hook first counts.
    base: OnceLock<Flow>,
}

impl fmt::Debug for WsHooks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsHooks")
            .field("wanted", &self.wanted())
            .finish_non_exhaustive()
    }
}

/// The upgrade exchange a WebSocket relay carries, for its hooks.
#[derive(Debug, Clone, Copy)]
pub struct Upgrade<'a> {
    /// The flow's store id, once known.
    pub id: Option<FlowId>,
    /// The request as sent.
    pub request: &'a Request,
    /// The `101`.
    pub response: &'a Response,
    /// Where it went.
    pub destination: Option<&'a Destination>,
    /// The client connection.
    pub facts: &'a ConnectionFacts,
    /// The flow's tags so far.
    pub tags: &'a [String],
    /// bn-gg6g: the provenance the store records for the exchange
    /// (`FlowProvenance::policy`): `clearance-sent` when the finalizer
    /// applied a clearance to `request`, which the hooks then see withheld.
    pub provenance: Provenance,
}

impl LuaEvents {
    /// A handle with no scripts and no hook thread: no event is ever sent.
    #[must_use]
    pub fn off() -> Self {
        Self {
            service: Arc::new(HookCaller::unavailable(&Limits::default())),
            scripts: Arc::new(Loader::new()),
            scope: ScopeSnapshot::new(teapot_core::scope::Scope::default()),
            noise: None,
            counters: Arc::default(),
            health: Arc::new(Health::new(u32::MAX)),
        }
    }

    /// Classifies flows with `noise` for hook filters and `flow.noise`.
    #[must_use]
    pub fn with_noise(mut self, noise: Arc<dyn NoiseSource>) -> Self {
        self.noise = Some(noise);
        self
    }

    /// Sends hook calls through `service` instead (tests: the lab runtime).
    #[must_use]
    pub fn with_service(mut self, service: Arc<dyn HookService>) -> Self {
        self.service = service;
        self
    }

    /// True when some loaded script has a hook for `event` (cheap: no
    /// snapshot is built when false).
    #[must_use]
    pub fn wants(&self, event: HookEvent) -> bool {
        self.scripts.current().table.wants(event)
    }

    /// The scope it asks.
    #[must_use]
    pub const fn scope(&self) -> &ScopeSnapshot {
        &self.scope
    }

    /// The counts so far.
    #[must_use]
    pub fn stats(&self) -> EventStats {
        self.counters.stats()
    }

    /// Counts a finished call of `event`: per event ([`EventCounters`]) and
    /// per script ([`Health`], which also decides the disabling). One call
    /// site for both, so the two never disagree.
    fn observe(
        &self,
        event: HookEvent,
        (generation, names): (teapot_lua::script::Generation, &[String]),
        round_trip: Option<Duration>,
        outcome: &HookOutcome,
    ) {
        self.counters.outcome(event, outcome);
        self.health.observe(
            &self.scripts,
            (generation, event, names),
            round_trip,
            outcome,
        );
    }

    /// bn-gg6g: through `script_snapshot`, with the flow's clearance fact
    /// (`live_flow`'s provenance), so an event never shows the identity a
    /// clearance supplied.
    fn snapshot(&self, mut flow: Flow) -> FlowSnapshot {
        flow.annotations.noise = crate::noise::FlowNoise(self.noise.as_deref()).noise(&flow);
        let in_scope = self.scope.current().contains_flow(&flow);
        crate::replay::script_snapshot(flow, BodyState::None, BodyState::None, in_scope)
    }

    /// The `websocket_message` hooks for a relay that starts now. They count
    /// only while a loaded script has one ([`WsHooks::wanted`]): until then
    /// nothing is copied, and the relay holds no byte for them.
    #[must_use]
    pub fn websocket<'a>(&self, upgrade: &Upgrade<'a>) -> WsHooks<'a> {
        WsHooks {
            events: self.clone(),
            upgrade: *upgrade,
            base: OnceLock::new(),
        }
    }

    /// `tls_connect` for an intercepted `CONNECT` whose client handshake
    /// finished (`connect`): the tags the hooks gave, for every flow of the
    /// connection. Waits at most the hook deadline; never changes the
    /// connection.
    pub async fn tls_connect(
        &self,
        cx: &Cx,
        request: &Request,
        destination: Destination,
        facts: &ConnectionFacts,
    ) -> Vec<String> {
        if !self.wants(HookEvent::TlsConnect) {
            return Vec::new();
        }
        let set = self.scripts.current();
        // The `CONNECT` request: no finalizer has run on it.
        let flow = live_flow(
            None,
            (request.clone(), Provenance::Relayed),
            None,
            Some(destination),
            facts.clone(),
            &[],
        );
        let Ok(mut plan) = set
            .table
            .plan_or_back(HookEvent::TlsConnect, self.snapshot(flow))
        else {
            return Vec::new();
        };
        self.health.withhold(&set, &mut plan.hooks);
        if plan.hooks.is_empty() {
            return Vec::new();
        }
        let names = script_names(&set, &plan.hooks);
        let began = cx.now();
        let generation = plan.generation;
        let reply = self
            .service
            .call(
                cx,
                HookRequest {
                    generation: plan.generation,
                    event: plan.event,
                    hooks: plan.hooks,
                    flow: plan.flow,
                },
            )
            .await;
        let took = Duration::from_nanos(cx.now().duration_since(began));
        self.observe(
            HookEvent::TlsConnect,
            (generation, &names),
            Some(took),
            &reply.outcome,
        );
        let (change, mut tags) = outcome_tags(reply.outcome, &names);
        tags.extend(change.tags);
        tags
    }

    /// `flow_error` for a flow that ended in error: sent without waiting
    /// (module docs). `flow` is the record as it ended.
    pub fn flow_error(&self, flow: Flow) {
        if !self.wants(HookEvent::FlowError) {
            return;
        }
        let set = self.scripts.current();
        let Ok(mut plan) = set
            .table
            .plan_or_back(HookEvent::FlowError, self.snapshot(flow))
        else {
            return;
        };
        self.health.withhold(&set, &mut plan.hooks);
        if plan.hooks.is_empty() {
            return;
        }
        let names = script_names(&set, &plan.hooks);
        let generation = plan.generation;
        let me = self.clone();
        self.service.notify(
            HookRequest {
                generation: plan.generation,
                event: plan.event,
                hooks: plan.hooks,
                flow: plan.flow,
            },
            Box::new(move |outcome| {
                log_flow_error(&outcome);
                // No round trip: a notification is not waited for.
                me.observe(HookEvent::FlowError, (generation, &names), None, &outcome);
            }),
        );
    }

    /// `flow_error` for an exchange of the proxy loop that ended (one line in
    /// `relay::http1`): only an `error` end is sent.
    pub fn exchange_ended(
        &self,
        ex: &crate::pipeline::driver::Exchange,
        event: &crate::pipeline::capture::CaptureEvent,
        id: Option<FlowId>,
        facts: &ConnectionFacts,
    ) {
        let crate::pipeline::capture::CaptureEvent::End(end) = event else {
            return;
        };
        if end.state != FlowState::Error || !self.wants(HookEvent::FlowError) {
            return;
        }
        let Some(request) = ex.sent_request().or_else(|| ex.working_request()) else {
            return;
        };
        let mut flow = live_flow(
            id,
            (request.clone(), ex.provenance().policy()),
            ex.received_response().cloned(),
            ex.destination().cloned(),
            facts.clone(),
            ex.tags(),
        );
        flow.state = FlowState::Error;
        flow.error.clone_from(&end.error);
        self.flow_error(flow);
    }
}

impl WsHooks<'_> {
    /// Whether a loaded script has a `websocket_message` hook now, whatever
    /// its filter. One atomic load.
    #[must_use]
    pub fn wanted(&self) -> bool {
        self.events.scripts.websocket_wanted()
    }

    /// The flow and its tags as they were at the upgrade.
    fn base(&self) -> &Flow {
        self.base.get_or_init(|| {
            let upgrade = &self.upgrade;
            let flow = live_flow(
                upgrade.id,
                (upgrade.request.clone(), upgrade.provenance),
                Some(upgrade.response.clone()),
                upgrade.destination.cloned(),
                upgrade.facts.clone(),
                upgrade.tags,
            );
            self.events.snapshot(flow).flow
        })
    }

    /// Whether `scope` covers the flow: an edit needs that.
    #[must_use]
    pub fn in_scope(&self, scope: &Scope) -> bool {
        scope.contains_flow(self.base())
    }

    /// The upgrade flow with `message` in hand.
    fn snapshot(&self, message: &WsMessage, in_scope: bool) -> FlowSnapshot {
        let mut flow = self.base().clone();
        flow.websocket = Some(vec![message.clone()]);
        crate::replay::script_snapshot(flow, BodyState::None, BodyState::None, in_scope)
    }

    /// bn-3s5la: whether a hook would be called for `message`, whose payload
    /// could not be read (it has none here), with `scope` in force.
    #[must_use]
    pub fn applies(&self, message: &WsMessage, scope: &Scope) -> bool {
        if !self.wanted() {
            return false;
        }
        let set = self.events.scripts.current();
        set.table
            .plan_or_back(
                HookEvent::WebsocketMessage,
                self.snapshot(message, self.in_scope(scope)),
            )
            .is_ok_and(|mut plan| {
                self.events.health.withhold(&set, &mut plan.hooks);
                !plan.hooks.is_empty()
            })
    }

    /// The end of a verdict: an edit stays only when `scope`, the one in
    /// force after the call, covers the flow too. Tags and counts it.
    pub fn settle(&self, verdict: &mut WsVerdict, scope: &Scope) {
        let WsAction::Replace { by, .. } = &verdict.action else {
            return;
        };
        if self.in_scope(scope) {
            self.events
                .counters
                .ws_edited
                .fetch_add(1, Ordering::Relaxed);
            verdict.tags.push(script_tag(WS_EDITED_TAG, by));
        } else {
            verdict.tags.push(self.refused(by));
            verdict.action = WsAction::Forward;
        }
    }

    /// Counts an edit of the script `by` that is not sent, since the scope
    /// does not cover the flow; the tag that says so.
    #[must_use]
    pub fn refused(&self, by: &str) -> String {
        // A content edit needs the confirmed scope (bn-39op's rule).
        self.events
            .counters
            .ws_refused
            .fetch_add(1, Ordering::Relaxed);
        tracing::info!(script = %by, "a WebSocket message edit out of scope was refused");
        script_tag(WS_REFUSED_TAG, by)
    }

    /// Runs the hooks for one whole text or binary `message`; at most the
    /// hook deadline. `scope` is the one in force now: a filter's `in:scope`
    /// and an edit are judged with it. The caller ends with [`Self::settle`].
    pub async fn message(&self, cx: &Cx, message: &WsMessage, scope: &Scope) -> WsVerdict {
        let events = &self.events;
        if !self.wanted() {
            return WsVerdict::forward(Vec::new());
        }
        let set = events.scripts.current();
        let in_scope = self.in_scope(scope);
        let Ok(mut plan) = set.table.plan_or_back(
            HookEvent::WebsocketMessage,
            self.snapshot(message, in_scope),
        ) else {
            return WsVerdict::forward(Vec::new());
        };
        // A disabled script is sent nothing: frames pass byte for byte.
        events.health.withhold(&set, &mut plan.hooks);
        if plan.hooks.is_empty() {
            return WsVerdict::forward(Vec::new());
        }
        let names = script_names(&set, &plan.hooks);
        let began = cx.now();
        let generation = plan.generation;
        let reply = events
            .service
            .call(
                cx,
                HookRequest {
                    generation: plan.generation,
                    event: plan.event,
                    hooks: plan.hooks,
                    flow: plan.flow,
                },
            )
            .await;
        let took = Duration::from_nanos(cx.now().duration_since(began));
        events.observe(
            HookEvent::WebsocketMessage,
            (generation, &names),
            Some(took),
            &reply.outcome,
        );
        let (change, mut tags) = outcome_tags(reply.outcome, &names);
        // bn-a8jf: the name the hook thread sent first (a call queued across
        // a reload ran in the newer set, which `action_by` then indexes).
        let by = change
            .action_script
            .as_deref()
            .or_else(|| change.action_by.and_then(|at| script_name(&set, at)))
            .or_else(|| names.first().map(String::as_str))
            .unwrap_or("script")
            .to_owned();
        tags.extend(change.tags);
        let action = if change.action == Some(FlowAction::Drop) {
            events.counters.ws_dropped.fetch_add(1, Ordering::Relaxed);
            tags.push(script_tag(WS_DROPPED_TAG, &by));
            WsAction::Drop
        } else if let Some(payload) = change.message {
            if in_scope {
                WsAction::Replace { payload, by }
            } else {
                tags.push(self.refused(&by));
                WsAction::Forward
            }
        } else {
            WsAction::Forward
        };
        WsVerdict { action, tags }
    }
}

/// A flow in hand as a hook sees it, labelled with `provenance`, the
/// clearance fact of `request` (bn-gg6g: never `relayed` for a request the
/// finalizer gave a clearance).
fn live_flow(
    id: Option<FlowId>,
    (request, provenance): (Request, Provenance),
    response: Option<Response>,
    destination: Option<Destination>,
    connection: ConnectionFacts,
    tags: &[String],
) -> Flow {
    Flow {
        http_version: None,
        h2_stream: None,
        id: id.unwrap_or(FlowId(0)),
        state: FlowState::Live,
        origin: Origin::Proxy,
        parent: None,
        provenance,
        destination,
        connection,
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
    }
}

/// The change to use and the tags for how the call ended (as the stage tags
/// them).
/// Logs at warn each script whose `flow_error` hook failed: the call's
/// fatal error, and (bn-2f2m) each ordinary error of a call that went on to
/// the later scripts (bn-9lfc), as the flow stages do.
fn log_flow_error(outcome: &HookOutcome) {
    let soft = match outcome {
        HookOutcome::Done(change) => change.failed.as_slice(),
        HookOutcome::Failed { error, partial } => {
            tracing::warn!(script = %error.script, %error, "a flow_error hook failed");
            partial.failed.as_slice()
        }
        _ => &[],
    };
    for error in soft {
        tracing::warn!(script = %error.script, %error, "a flow_error hook failed; the later scripts' hooks ran on");
    }
}

fn outcome_tags(outcome: HookOutcome, names: &[String]) -> (FlowChange, Vec<String>) {
    let all = |prefix: &str| names.iter().map(|n| script_tag(prefix, n)).collect();
    match outcome {
        HookOutcome::Done(mut change) => {
            // bn-9lfc: a script raised, the later ones ran on.
            let tags = std::mem::take(&mut change.failed)
                .iter()
                .map(|e| script_tag(ERROR_TAG, &e.script))
                .collect();
            (change, tags)
        }
        HookOutcome::Failed { error, partial } => {
            // A failed call changes nothing here: a message goes on as it
            // came (its partial edits are not half-applied).
            tracing::warn!(script = %error.script, %error, "a hook failed; nothing changes");
            let mut tags: Vec<String> = partial
                .failed
                .iter()
                .map(|e| script_tag(ERROR_TAG, &e.script))
                .collect();
            tags.push(script_tag(ERROR_TAG, &error.script));
            (FlowChange::default(), tags)
        }
        HookOutcome::TimedOut => (FlowChange::default(), all(TIMEOUT_TAG)),
        HookOutcome::Busy => (FlowChange::default(), all(BUSY_TAG)),
        HookOutcome::Stopped => (FlowChange::default(), all(STOPPED_TAG)),
        _ => (FlowChange::default(), all(ERROR_TAG)),
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_count_every_outcome_per_event() {
        let c = EventCounters::default();
        c.outcome(HookEvent::TlsConnect, &HookOutcome::Busy);
        c.outcome(HookEvent::TlsConnect, &HookOutcome::TimedOut);
        c.outcome(
            HookEvent::FlowError,
            &HookOutcome::Done(FlowChange::default()),
        );
        c.outcome(HookEvent::Request, &HookOutcome::Busy);
        let s = c.stats();
        assert_eq!(
            s.tls_connect,
            EventCount {
                calls: 2,
                timed_out: 1,
                busy: 1,
                ..EventCount::default()
            }
        );
        assert_eq!(s.flow_error.calls, 1);
        assert_eq!(s.of(HookEvent::Request), None);
    }

    #[test]
    fn an_off_handle_wants_nothing() {
        let events = LuaEvents::off();
        for e in EVENTS {
            assert!(!events.wants(e));
        }
    }

    #[test]
    fn a_failed_call_changes_nothing_and_is_tagged() {
        let names = vec!["a".to_owned(), "b".to_owned()];
        let (change, tags) = outcome_tags(HookOutcome::TimedOut, &names);
        assert!(change.is_empty());
        assert_eq!(tags, ["script-timeout:a", "script-timeout:b"]);
        let (change, tags) = outcome_tags(
            HookOutcome::Failed {
                error: ScriptError::new("b", teapot_lua::error::ErrorKind::Runtime, "x"),
                partial: FlowChange {
                    message: Some(b"half".to_vec()),
                    ..FlowChange::default()
                },
            },
            &names,
        );
        assert!(change.is_empty());
        assert_eq!(tags, ["script-error:b"]);
    }

    #[test]
    fn a_call_that_went_on_past_an_error_keeps_the_change_and_tags_the_script() {
        // bn-9lfc (websocket_message and the notification hooks too).
        let names = vec!["a".to_owned(), "b".to_owned()];
        let done = HookOutcome::Done(FlowChange {
            message: Some(b"from b".to_vec()),
            failed: vec![ScriptError::new(
                "a",
                teapot_lua::error::ErrorKind::Runtime,
                "x",
            )],
            ..FlowChange::default()
        });
        let (change, tags) = outcome_tags(done, &names);
        assert_eq!(change.message.as_deref(), Some(&b"from b"[..]));
        assert_eq!(tags, ["script-error:a"]);
    }

    /// A buffer the test subscriber writes to.
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_flow_error_hook_that_raised_in_a_call_that_went_on_is_logged_at_warn() {
        // bn-2f2m: a plain error in a flow_error hook (bn-9lfc: the later
        // scripts ran on) is logged at warn like the flow stages' errors.
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let soft = HookOutcome::Done(FlowChange {
            failed: vec![ScriptError::new(
                "a-raises",
                teapot_lua::error::ErrorKind::Runtime,
                "boom",
            )],
            ..FlowChange::default()
        });
        tracing::subscriber::with_default(subscriber, || {
            log_flow_error(&HookOutcome::Done(FlowChange::default()));
            log_flow_error(&soft);
        });
        let text = String::from_utf8_lossy(
            &buf.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains("a-raises"), "{text}");
        assert!(text.contains("a flow_error hook failed"), "{text}");
    }
}
