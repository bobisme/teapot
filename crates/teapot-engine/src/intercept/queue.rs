//! The queue of paused flows, visible through the event bus and the registry;
//! resume (with or without edits), drop, client disconnect, paused timeout.
//!
//! # How a flow gets here and leaves
//!
//! 1. The intercept stage answers `StageOutcome::Hold` with a [`Hold`] in a
//!    body phase. The driver records the flow's state as `intercepted`
//!    (store) and yields `driver::Action::Hold` with a [`Snapshot`] of the
//!    message as it stands.
//! 2. The proxy loop puts it in the queue ([`InterceptQueue::hold`]), which
//!    gives it a [`HoldId`], publishes [`InterceptChange::Held`] on the bus
//!    and hands back a [`Waiter`]. The loop waits on the waiter while it
//!    watches the client and, when the rules set one, the timeout.
//! 3. A command (bn-2bn), the TUI (bn-317) or quit (bn-1cq) decides:
//!    [`InterceptQueue::resume`] with a [`Decision`], or
//!    [`InterceptQueue::drop_held`]. The flow leaves the queue at once
//!    (later calls on it answer [`QueueError::NotHeld`]), the bus says
//!    [`InterceptChange::Released`], and the loop delivers the decision to
//!    the driver, which goes on from the stage after the one that held.
//! 4. Or the client goes away while waiting: the loop takes the flow out
//!    ([`Waiter::give_up`] with [`Release::ClientGone`]) and the flow ends
//!    `interrupted` with the tag `intercept-client-gone`. A wait that runs out
//!    gives up with [`Release::TimedOut`] and goes on as `on-timeout` says.
//!    A waiter dropped any other way (shutdown) takes its flow out too
//!    ([`Release::Ended`]), so the queue never lists a flow nobody waits for.
//!
//! # Decisions
//!
//! | decision | request held | response held |
//! |---|---|---|
//! | [`Decision::Forward`] | sent on unchanged; stays relayed | written to the client unchanged |
//! | [`Decision::Request`] | the edited request: originated, scope and pass checked, a unit only for a new destination | refused ([`QueueError::WrongDirection`]) |
//! | [`Decision::Response`] | refused | the edited response is what the client gets; both forms recorded |
//! | [`Decision::Drop`] | the client gets a local `502` (`intercept-dropped`); nothing is sent | both connections close, nothing written |
//!
//! A [`RequestChange`] replaces the request line, headers, trailers and
//! body. Its destination is where `destination` says; when that is `None`
//! and the `Host` header changed, the new `Host` names it (the rules'
//! reading, `notes/m2-rules.md`), so an edit of `Host` to another host is a
//! destination change: one allocator unit when the pass has a `requests`
//! ceiling. Changes built from the edit language (bn-29j) come from
//! [`RequestChange::from_edits`].
//!
//! Engine shutdown (a signal, `proxy stop`; bn-1rux) never closes a paused
//! client's connection silently: [`InterceptQueue::release_for_stop`] answers
//! every paused request with a local `502` ("teapot stopped; nothing was
//! sent", [`Decision::Stop`]) and forwards every paused response unchanged,
//! before the listener's connections are cancelled. From then on the queue
//! decides a new hold at once the same way.
//!
//! An operator stop of originated work (bn-1ih) leaves paused flows paused; an edited resume is
//! admitted as originated work ([`crate::stop::WorkKind::InterceptResume`])
//! when it is dialled, so after a latched stop it is refused (`403`).
//!
//! Owner: bn-1he.

use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::time::Duration;

use serde::Serialize;
use teapot_core::edit::{ApplyError, ApplyOptions, EditList};
use teapot_core::flow::{
    Body, ConnectionFacts, Destination, FlowId, Request, Response, StatusLine,
};
use teapot_store::config::intercept::OnTimeout;
use time::OffsetDateTime;

use crate::capture::bus::{EventBus, InterceptChange, InterceptEvent};
use crate::clock::SharedClock;

/// A paused flow's number in the queue, unique for the engine's life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct HoldId(pub u64);

impl fmt::Display for HoldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Which message of the flow is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// The request, before the gate: nothing was sent yet.
    Request,
    /// The response, before the client got any of it.
    Response,
}

impl Direction {
    /// The stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// What a stage asks for when it holds a message (`StageOutcome::Hold`).
#[derive(Clone)]
pub struct Hold {
    pub(crate) queue: InterceptQueue,
    /// The rule that matched.
    pub rule: String,
    /// How long the flow may wait; `None` waits as long as the client stays.
    pub timeout: Option<Duration>,
    /// What a wait that ran out does.
    pub on_timeout: OnTimeout,
}

impl Hold {
    /// The queue the flow waits in.
    #[must_use]
    pub const fn queue(&self) -> &InterceptQueue {
        &self.queue
    }
}

impl fmt::Debug for Hold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hold")
            .field("rule", &self.rule)
            .field("timeout", &self.timeout)
            .field("on_timeout", &self.on_timeout)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Hold {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.queue.inner, &other.queue.inner)
            && self.rule == other.rule
            && self.timeout == other.timeout
            && self.on_timeout == other.on_timeout
    }
}

impl Eq for Hold {}

/// The message as it stood when it was paused (the driver builds it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Which message is paused.
    pub direction: Direction,
    /// The request: as it will be sent (request paused), or as it was sent
    /// (response paused). Its `body` field is not filled.
    pub request: Request,
    /// The request's body bytes; `None` when it has no body section.
    pub request_body: Option<Vec<u8>>,
    /// Where the request goes (or went).
    pub destination: Destination,
    /// The client connection's facts.
    pub facts: ConnectionFacts,
    /// The response, when it is the response that is paused (its `body`
    /// field is not filled).
    pub response: Option<Response>,
    /// The response's body bytes.
    pub response_body: Option<Vec<u8>>,
}

/// A paused flow, whole: what an editor shows ([`InterceptQueue::get`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFlow {
    /// Its number in the queue.
    pub id: HoldId,
    /// The stored flow, when it is captured.
    pub flow: Option<FlowId>,
    /// The rule that paused it.
    pub rule: String,
    /// When it was paused.
    pub held_at: OffsetDateTime,
    /// The message.
    pub snapshot: Snapshot,
}

impl HeldFlow {
    /// The paused request with its body inline, as the edit language
    /// (bn-29j) and the request editor take it.
    #[must_use]
    pub fn request_with_body(&self) -> Request {
        with_body(
            &self.snapshot.request,
            self.snapshot.request_body.as_deref(),
        )
    }

    /// The paused response with its body inline, when a response is paused.
    #[must_use]
    pub fn response_with_body(&self) -> Option<Response> {
        let response = self.snapshot.response.as_ref()?;
        let mut copy = response.clone();
        copy.body = self
            .snapshot
            .response_body
            .clone()
            .map(Body::complete_bytes);
        Some(copy)
    }

    /// One line's worth: what `intercept queue list` prints.
    #[must_use]
    pub fn summary(&self) -> Paused {
        let s = &self.snapshot;
        Paused {
            id: self.id,
            flow: self.flow,
            direction: s.direction,
            rule: self.rule.clone(),
            held_at: self.held_at,
            method: s
                .request
                .method()
                .map(|m| String::from_utf8_lossy(m).into_owned()),
            destination: s.destination.clone(),
            target: s
                .request
                .line
                .as_ref()
                .map(|l| String::from_utf8_lossy(l.target.as_bytes()).into_owned()),
            status: s
                .response
                .as_ref()
                .and_then(|r| r.line.as_ref())
                .map(|l: &StatusLine| l.status),
        }
    }
}

/// A paused flow in brief ([`InterceptQueue::list`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Paused {
    /// Its number in the queue.
    pub id: HoldId,
    /// The stored flow, when it is captured.
    pub flow: Option<FlowId>,
    /// Which message is paused.
    pub direction: Direction,
    /// The rule that paused it.
    pub rule: String,
    /// When it was paused.
    #[serde(with = "time::serde::rfc3339")]
    pub held_at: OffsetDateTime,
    /// The request method.
    pub method: Option<String>,
    /// Where the request goes.
    pub destination: Destination,
    /// The request target as sent on the wire.
    pub target: Option<String>,
    /// The response status, when a response is paused.
    pub status: Option<u16>,
}

/// An edited request to send instead of the paused one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestChange {
    /// The request line, headers and trailers to send (its `body` field is
    /// ignored: see `body`).
    pub request: Request,
    /// The body; `None` for no body section. `Content-Length` is corrected
    /// when the request is written.
    pub body: Option<Vec<u8>>,
    /// Where to send it; `None` keeps the destination unless the `Host`
    /// header changed, when the new `Host` names it (module docs).
    pub destination: Option<Destination>,
}

impl RequestChange {
    /// The change the edit language (bn-29j: `--set`, `--header`, `--body`,
    /// or the TUI's whole-request text) makes to `held`'s request.
    ///
    /// # Errors
    ///
    /// The edit that cannot be applied ([`ApplyError`]).
    pub fn from_edits(
        held: &HeldFlow,
        edits: &EditList,
        options: &ApplyOptions,
    ) -> Result<Self, ApplyError> {
        let edited = edits.apply(&held.request_with_body(), None, options)?;
        let body = edited.body().map(<[u8]>::to_vec);
        let mut request = edited.request;
        request.body = None;
        Ok(Self {
            request,
            body,
            destination: None,
        })
    }
}

/// An edited response to write to the client instead of the paused one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseChange {
    /// The status line, headers and trailers (its `body` field is ignored).
    pub response: Response,
    /// The body; `None` for no body section.
    pub body: Option<Vec<u8>>,
}

/// What to do with a paused flow (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Go on unchanged.
    Forward,
    /// Send this request instead (a paused request only).
    Request(Box<RequestChange>),
    /// Write this response instead (a paused response only).
    Response(Box<ResponseChange>),
    /// Drop the flow.
    Drop,
    /// The engine is stopping (bn-1rux): a request gets a local `502`,
    /// nothing is sent.
    Stop,
}

impl Decision {
    const fn release(&self) -> Release {
        match self {
            Self::Forward => Release::Forwarded,
            Self::Request(_) | Self::Response(_) => Release::Edited,
            Self::Drop => Release::Dropped,
            Self::Stop => Release::Stopped,
        }
    }
}

/// What the proxy loop hands the driver (`driver::Input::Decision`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    /// The decision.
    pub decision: Decision,
    /// The wait ran out and `on-timeout` decided.
    pub timed_out: bool,
}

/// Why a flow left the queue (on the bus).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Release {
    /// Resumed with no edit.
    Forwarded,
    /// Resumed with an edit.
    Edited,
    /// Dropped.
    Dropped,
    /// Released by the engine's shutdown (bn-1rux).
    Stopped,
    /// The wait ran out (`on-timeout` decides what follows).
    TimedOut,
    /// The client went away.
    ClientGone,
    /// The connection ended another way (shutdown).
    Ended,
}

impl Release {
    /// The stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::Edited => "edited",
            Self::Dropped => "dropped",
            Self::Stopped => "stopped",
            Self::TimedOut => "timed-out",
            Self::ClientGone => "client-gone",
            Self::Ended => "ended",
        }
    }
}

/// A queue call that cannot be done.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QueueError {
    /// Nothing with this number is paused (never was, or already left).
    #[error("no paused flow {0} in the intercept queue")]
    NotHeld(HoldId),
    /// An edit of the other message: the flow is still paused.
    #[error("flow {id} is paused at its {held}; the edit is of a {given}", held = .held.as_str(), given = .given.as_str())]
    WrongDirection {
        /// The paused flow.
        id: HoldId,
        /// What is paused.
        held: Direction,
        /// What the edit was for.
        given: Direction,
    },
}

impl QueueError {
    /// The stable code (`not-held`, `wrong-direction`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotHeld(_) => "not-held",
            Self::WrongDirection { .. } => "wrong-direction",
        }
    }
}

/// Where a waiter's decision lands.
#[derive(Debug, Default)]
struct Slot {
    decision: Option<Decision>,
    waker: Option<Waker>,
}

struct Entry {
    held: HeldFlow,
    slot: Arc<Mutex<Slot>>,
}

#[derive(Default)]
struct State {
    next: u64,
    entries: BTreeMap<HoldId, Entry>,
    /// Set by [`InterceptQueue::release_for_stop`]: a hold from now on is
    /// decided at once.
    stopping: bool,
}

struct Inner {
    clock: SharedClock,
    bus: Option<EventBus>,
    state: Mutex<State>,
}

/// The queue of paused flows (module docs). Cheap to clone; clones share it.
#[derive(Clone)]
pub struct InterceptQueue {
    inner: Arc<Inner>,
}

impl fmt::Debug for InterceptQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterceptQueue")
            .field("paused", &self.len())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl InterceptQueue {
    /// An empty queue, stamping holds with `clock` and publishing on `bus`.
    #[must_use]
    pub fn new(clock: SharedClock, bus: Option<EventBus>) -> Self {
        Self {
            inner: Arc::new(Inner {
                clock,
                bus,
                state: Mutex::new(State {
                    next: 1,
                    entries: BTreeMap::new(),
                    stopping: false,
                }),
            }),
        }
    }

    /// Puts a flow in the queue; the proxy loop waits on the [`Waiter`].
    #[must_use]
    pub fn hold(&self, flow: Option<FlowId>, rule: &str, snapshot: Snapshot) -> Waiter {
        let slot = Arc::new(Mutex::new(Slot::default()));
        let direction = snapshot.direction;
        let id = {
            let mut state = lock(&self.inner.state);
            let id = HoldId(state.next);
            state.next += 1;
            let held = HeldFlow {
                id,
                flow,
                rule: rule.to_owned(),
                held_at: self.inner.clock.now_utc(),
                snapshot,
            };
            state.entries.insert(
                id,
                Entry {
                    held,
                    slot: Arc::clone(&slot),
                },
            );
            id
        };
        self.publish(id, flow, InterceptChange::Held(direction));
        let stopping = lock(&self.inner.state).stopping;
        if stopping {
            // Too late to wait: the engine is stopping (bn-1rux).
            let _ = self.resume(id, Self::stop_decision(direction));
        }
        Waiter {
            queue: self.clone(),
            id,
            flow,
            slot,
            settled: false,
        }
    }

    /// The paused flows, oldest first.
    #[must_use]
    pub fn list(&self) -> Vec<Paused> {
        lock(&self.inner.state)
            .entries
            .values()
            .map(|e| e.held.summary())
            .collect()
    }

    /// One paused flow, whole.
    #[must_use]
    pub fn get(&self, id: HoldId) -> Option<HeldFlow> {
        lock(&self.inner.state)
            .entries
            .get(&id)
            .map(|e| e.held.clone())
    }

    /// The queue number of a stored flow that is paused.
    #[must_use]
    pub fn by_flow(&self, flow: FlowId) -> Option<HoldId> {
        lock(&self.inner.state)
            .entries
            .values()
            .find(|e| e.held.flow == Some(flow))
            .map(|e| e.held.id)
    }

    /// How many flows are paused.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.inner.state).entries.len()
    }

    /// True when no flow is paused.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lets paused flow `id` go on as `decision` says (module docs). It
    /// leaves the queue now.
    ///
    /// # Errors
    ///
    /// [`QueueError::NotHeld`], or [`QueueError::WrongDirection`] for an
    /// edit of the other message (the flow stays paused).
    pub fn resume(&self, id: HoldId, decision: Decision) -> Result<(), QueueError> {
        let release = decision.release();
        let mut state = lock(&self.inner.state);
        let entry = state.entries.get(&id).ok_or(QueueError::NotHeld(id))?;
        let held = entry.held.snapshot.direction;
        let given = match &decision {
            Decision::Request(_) => Some(Direction::Request),
            Decision::Response(_) => Some(Direction::Response),
            Decision::Forward | Decision::Drop | Decision::Stop => None,
        };
        if let Some(given) = given
            && given != held
        {
            return Err(QueueError::WrongDirection { id, held, given });
        }
        let entry = state.entries.remove(&id).ok_or(QueueError::NotHeld(id))?;
        // Filled under the queue lock, so a waiter giving up at the same
        // time finds either its entry or its decision (`Waiter::give_up`).
        let mut slot = lock(&entry.slot);
        slot.decision = Some(decision);
        let waker = slot.waker.take();
        drop(slot);
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        let flow = entry.held.flow;
        self.publish(id, flow, InterceptChange::Released(release));
        Ok(())
    }

    /// Drops paused flow `id` (a request: local `502`; a response: closed).
    ///
    /// # Errors
    ///
    /// [`QueueError::NotHeld`].
    pub fn drop_held(&self, id: HoldId) -> Result<(), QueueError> {
        self.resume(id, Decision::Drop)
    }

    /// Lets every paused flow go with `forward` (unchanged) or dropped
    /// (bn-1cq: quitting with paused flows). Returns how many there were.
    #[must_use = "the count says how many flows were let go"]
    pub fn release_all(&self, forward: bool) -> usize {
        let decision = if forward {
            Decision::Forward
        } else {
            Decision::Drop
        };
        let mut released = 0;
        // One at a time: `resume` takes the lock itself. Each turn removes
        // the first entry (or finds it already gone), so this ends.
        while let Some(id) = self.first() {
            if self.resume(id, decision.clone()).is_ok() {
                released += 1;
            }
        }
        released
    }

    const fn stop_decision(direction: Direction) -> Decision {
        match direction {
            Direction::Request => Decision::Stop,
            Direction::Response => Decision::Forward,
        }
    }

    /// The engine is stopping (bn-1rux): answers every paused request with a
    /// local `502` ("teapot stopped; nothing was sent") and lets every paused
    /// response go on unchanged, and decides later holds the same way. Call
    /// it before the connections are cancelled, then wait for the flows to
    /// write their answers. Returns how many flows were released.
    #[must_use = "the count says how many flows must still write their answer"]
    pub fn release_for_stop(&self) -> usize {
        lock(&self.inner.state).stopping = true;
        let mut released = 0;
        // One at a time, as `release_all`: each turn removes the first entry.
        while let Some((id, direction)) = self.first_with_direction() {
            if self.resume(id, Self::stop_decision(direction)).is_ok() {
                released += 1;
            }
        }
        released
    }

    fn first_with_direction(&self) -> Option<(HoldId, Direction)> {
        lock(&self.inner.state)
            .entries
            .iter()
            .next()
            .map(|(id, e)| (*id, e.held.snapshot.direction))
    }

    fn first(&self) -> Option<HoldId> {
        lock(&self.inner.state).entries.keys().next().copied()
    }

    fn take(&self, id: HoldId) -> Option<Entry> {
        lock(&self.inner.state).entries.remove(&id)
    }

    fn publish(&self, hold: HoldId, flow: Option<FlowId>, change: InterceptChange) {
        if let Some(bus) = &self.inner.bus {
            bus.publish_intercept(InterceptEvent { hold, flow, change });
        }
    }
}

/// The proxy loop's side of one paused flow ([`InterceptQueue::hold`]).
///
/// Dropping it before a decision takes the flow out of the queue
/// ([`Release::Ended`]).
pub struct Waiter {
    queue: InterceptQueue,
    id: HoldId,
    flow: Option<FlowId>,
    slot: Arc<Mutex<Slot>>,
    settled: bool,
}

impl fmt::Debug for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waiter")
            .field("id", &self.id)
            .field("flow", &self.flow)
            .finish_non_exhaustive()
    }
}

impl Waiter {
    /// The flow's number in the queue.
    #[must_use]
    pub const fn id(&self) -> HoldId {
        self.id
    }

    /// Waits for the decision. Cancel-safe: dropping the future loses
    /// nothing (a decision that came stays in the slot).
    pub async fn wait(&mut self) -> Decision {
        let decision = poll_fn(|task| {
            let mut slot = lock(&self.slot);
            slot.decision.take().map_or_else(
                || {
                    slot.waker = Some(task.waker().clone());
                    Poll::Pending
                },
                Poll::Ready,
            )
        })
        .await;
        self.settled = true;
        decision
    }

    /// Takes the flow out of the queue for `why` (the client went away, the
    /// wait ran out). A decision that arrived first is returned instead and
    /// wins.
    #[must_use = "a decision that arrived first wins and must be acted on"]
    pub fn give_up(mut self, why: Release) -> Option<Decision> {
        self.settled = true;
        if self.queue.take(self.id).is_some() {
            self.queue
                .publish(self.id, self.flow, InterceptChange::Released(why));
            None
        } else {
            // `resume` took the entry and filled the slot under the same
            // lock, so the decision is there.
            lock(&self.slot).decision.take()
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        if !self.settled && self.queue.take(self.id).is_some() {
            self.queue.publish(
                self.id,
                self.flow,
                InterceptChange::Released(Release::Ended),
            );
        }
    }
}

/// `request` with `body` inline.
pub(crate) fn with_body(request: &Request, body: Option<&[u8]>) -> Request {
    let mut copy = request.clone();
    copy.body = body.map(|b| Body::complete_bytes(b.to_vec()));
    copy
}
