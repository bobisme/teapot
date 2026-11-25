//! The event bus: live engine events for subscribers (`flows tail` over the
//! control socket now; the TUI and Lua later), with a bounded buffer per
//! subscriber and a gap marker on overflow (plan 5.1, 5.4).
//!
//! # What is published
//!
//! Small summaries with IDs, never bodies ([`EventKind`]): a flow started,
//! a request or response head was seen, a body ended, the flow was updated
//! or tagged, the flow finished; and engine-level changes (capture state,
//! pass state, listener up or down). A subscriber reads the details from the
//! store. Flow events come from one place, [`super::flow::FlowCapture`],
//! once per transition.
//!
//! # A slow subscriber never slows the proxy
//!
//! - Publishing is a plain function, never a future: it never waits for a
//!   subscriber. With no subscribers it is one atomic load and a return
//!   ([`EventBus::is_active`]); nothing is built, locked or allocated, and
//!   [`super::flow::FlowCapture`] checks it before it builds a summary.
//! - Each subscriber has its own ring of at most
//!   [`BusConfig::subscriber_capacity`] items. When it is full the bus drops
//!   the event for that subscriber only, counts it
//!   ([`crate::obs::counters::Counters::events_dropped`]) and keeps one
//!   [`Gap`] per run of drops: how many were missed, their sequence numbers
//!   and the range of stored flow IDs they were about, so the subscriber can
//!   re-read that range from the store. The gap takes its place in the
//!   stream, before the next event that fits.
//! - A publish costs one offer per subscriber, each O(1) (a push into a ring
//!   or a counter bump), whatever any subscriber's backlog: memory per
//!   subscriber is bounded by its ring, and the work per event by the number
//!   of subscribers ([`BusStats::offers`] counts them, which is how the tests
//!   check it).
//! - Locks are short and never held across an await: the bus lock (the
//!   subscriber list and the hold queue below), then one subscriber's ring
//!   lock. A subscriber only ever takes its own ring lock.
//!
//! # Readable when published (the store guarantee)
//!
//! `flows tail` must be able to run `flows show N` on any flow it was told
//! about. The writer commits in batches about 50 ms apart, so an event
//! published when its record is queued can name a flow that no reader can see
//! yet. So a flow event whose record went to the store waits in a hold queue
//! until that record is committed, then is delivered with
//! [`FlowEvent::readable`] true: **an event with `readable` set means the
//! store already shows this transition of this flow** (its row, and the head
//! or end the event is about). Commits are seen through
//! `teapot_store::queue::CommitMark` and `CommitWatch` (a small addition to
//! the store for this bone): the writer calls the bus after each commit, so
//! the hold adds at most one batch window of latency.
//!
//! The alternative (publish at once, mark "not yet durable", send a later
//! "committed up to" event) was rejected: every consumer would need to buffer
//! and re-order, and the obvious client (`tail` then `show`) would get "not
//! found" on a busy store.
//!
//! `readable` is false when the bus cannot promise it: the flow is not
//! captured (capture off or failed: [`FlowRef::Uncaptured`], or capture
//! stopped part-way), the writer failed before the commit, or the hold queue
//! was full ([`BusConfig::hold_capacity`]) and the event was let through
//! early ([`BusStats::released_early`]). The hold queue holds at most what
//! the writer's queue and one batch hold, so with the default bounds an early
//! release does not happen unless the writer is stuck; it exists so that even
//! then memory stays bounded.
//!
//! # Order
//!
//! Every subscriber sees events in one order, the order they were published,
//! numbered by [`Event::seq`] (consecutive; a [`Gap`] covers the numbers it
//! missed). The hold queue is first in, first out, and events that need no
//! commit wait behind earlier ones that do, so the events of one flow are
//! never re-ordered. A subscriber sees only events published after it
//! subscribed (events already held count as published later).
//!
//! # Filtering
//!
//! A subscription carries no filter. The filter language (`Matcher`)
//! evaluates a whole `Flow` (headers, URL, bodies up to 20 MB), which the bus
//! does not have and must not build per event; summaries are not enough for
//! most terms. So the bus delivers every summary and the subscriber filters
//! after reading the flow from the store (bn-30v: the filter is applied to
//! what `flows show` would return).
//!
//! # Subscribers
//!
//! The same core serves two bridges (`notify` has the details):
//!
//! - [`Subscription`]: for an asupersync task (the control socket's
//!   streaming command). [`Subscription::recv`] is a `std` future woken by a
//!   `std::task::Waker`, like the store queue's sends, so it needs no `Cx`.
//! - [`ThreadSubscription`]: for a plain thread (the TUI bridge of spike 2).
//!   At most one notice is outstanding; the consumer acknowledges it before
//!   it drains, so an event that races the drain raises a fresh notice.
//!
//! Subscribing and unsubscribing are safe at any time from any thread.
//! Dropping a handle unsubscribes. Closing the bus ([`EventBus::close`], or
//! dropping its last handle) ends every subscription after what it holds.
//!
//! Owner: bn-32s.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::task::Waker;

use teapot_core::flow::{Completeness, FlowId, FlowState};
use teapot_store::queue::{CommitMark, CommitWatch, MarkState, Sender};
use teapot_store::record::MessageKind;

use super::notify::{Subscription, ThreadSubscription};
use crate::obs::counters::Counters;

/// Items one subscriber may hold unread by default.
pub const DEFAULT_SUBSCRIBER_CAPACITY: usize = 1024;

/// Events waiting for their commit by default: more than the store writer's
/// default queue (10,000 records) plus one batch (500).
pub const DEFAULT_HOLD_CAPACITY: usize = 16_384;

/// A tag longer than this is cut (at a character boundary) in its event.
pub const MAX_TAG_BYTES: usize = 256;

/// Bounds of a bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusConfig {
    /// Items (events and gap markers) one subscriber may hold unread; at
    /// least 2, so that a gap and the event after it always fit.
    pub subscriber_capacity: usize,
    /// Events waiting for their commit; past it the oldest is delivered
    /// early, not readable (module docs).
    pub hold_capacity: usize,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            subscriber_capacity: DEFAULT_SUBSCRIBER_CAPACITY,
            hold_capacity: DEFAULT_HOLD_CAPACITY,
        }
    }
}

/// Which flow an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowRef {
    /// A flow the store gave an ID.
    Stored(FlowId),
    /// A flow relayed without capture: a number the bus gives it, unique for
    /// the bus's life, so its events can be told apart. Not in the store.
    Uncaptured(u64),
}

impl FlowRef {
    /// The store ID, for a stored flow.
    #[must_use]
    pub const fn stored(self) -> Option<FlowId> {
        match self {
            Self::Stored(id) => Some(id),
            Self::Uncaptured(_) => None,
        }
    }
}

/// What changed in a flow update.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Changed {
    /// The destination.
    pub destination: bool,
    /// The connection facts.
    pub connection: bool,
    /// The policy provenance.
    pub provenance: bool,
}

/// One transition of a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowTransition {
    /// The flow began.
    Started,
    /// A request head, as received or as sent.
    RequestHead(MessageKind),
    /// A response head, as received or as sent, with its status when it
    /// parsed.
    ResponseHead {
        /// Which message.
        kind: MessageKind,
        /// The status code.
        status: Option<u16>,
    },
    /// A body ended.
    BodyEnded {
        /// Which message.
        kind: MessageKind,
        /// Whether all of it was captured.
        completeness: Completeness,
    },
    /// Facts of the live flow changed.
    Updated(Changed),
    /// A tag was added (cut to [`MAX_TAG_BYTES`]).
    Tagged(String),
    /// The flow ended (complete, error, interrupted, ...).
    Finished {
        /// The final state.
        state: FlowState,
        /// Whether an error message was recorded.
        error: bool,
    },
}

/// A flow event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEvent {
    /// The flow.
    pub flow: FlowRef,
    /// True when the store already shows this transition (module docs).
    pub readable: bool,
    /// What happened.
    pub transition: FlowTransition,
}

/// An engine-level change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// Capture to the store started or stopped (bn-ndu's supervisor states;
    /// the engine publishes it when it sees the state change).
    CaptureChanged {
        /// True while flows are captured.
        capturing: bool,
        /// Why capture stopped, when it did.
        reason: Option<String>,
    },
    /// A pass was attached, changed or detached (bn-3e1 publishes it).
    PassChanged {
        /// True while a pass is attached.
        attached: bool,
    },
    /// The proxy listener is accepting connections.
    ListenerUp(SocketAddr),
    /// The proxy listener stopped.
    ListenerDown(SocketAddr),
    // M3 (notes/m3-layout.md). bn-3vtc publishes this one.
    /// The loaded script set changed: a load, a reload, a script left out
    /// for an error. Clients re-read `scripts list` and the script
    /// commands (bn-1904's palette).
    ScriptsChanged {
        /// The new set's generation.
        generation: u64,
    },
    // M5 (bn-89xq): the findings recorder publishes this one after a commit.
    /// A finding was recorded (new, or a repeat that merged): the row id,
    /// whether it is new, its severity, and the open findings by severity
    /// now (the TUI header's count). Read `findings show` for the rest.
    FindingRecorded {
        /// The finding's row id.
        id: i64,
        /// True when this report made the row.
        new: bool,
        /// The severity the report carried.
        severity: teapot_core::findings::Severity,
        /// Open findings by severity after the write.
        counts: crate::findings::FindingCounts,
    },
    /// Stored flow rows or their filter membership changed in a writer job.
    FlowChanged {
        /// IDs whose current state must be re-read.
        flows: Vec<FlowId>,
    },
    /// A writer-ordered marker for an attaching flow view.
    SnapshotFence { token: String },
    /// Recovery may have changed rows outside the writer feed.
    FlowReset,
    // bn-2nmj: the leads engine publishes this one after a commit.
    /// The lead mark of these stored flows may have changed: a lead was
    /// raised on them, or dismissed or promoted. At most
    /// [`crate::leads::MAX_MARK_FLOWS`] flows, newest first; a larger change
    /// leaves the rest to the next read of the rows. `flows tail` turns it
    /// into `lead` items.
    LeadFlows {
        /// The flows.
        flows: Vec<FlowId>,
    },
    // bn-30oe (repeated failures) and bn-2o5i (changed since trusted) publish this one.
    /// A script was disabled until reload or re-trust.
    ScriptDisabled {
        /// The script's name.
        script: String,
        /// Why, for people (escaped when shown).
        reason: String,
    },
}

/// A change to the intercept queue (bn-1he, `crate::intercept::queue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterceptEvent {
    /// The paused flow's number in the queue.
    pub hold: crate::intercept::queue::HoldId,
    /// The stored flow, when it is captured.
    pub flow: Option<FlowId>,
    /// What happened.
    pub change: InterceptChange,
}

/// What happened in the intercept queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptChange {
    /// A flow was paused at this message.
    Held(crate::intercept::queue::Direction),
    /// A flow left the queue.
    Released(crate::intercept::queue::Release),
}

/// The body of an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    /// About one flow.
    Flow(FlowEvent),
    /// About the engine.
    Engine(EngineEvent),
    /// About the intercept queue (bn-1he): read the queue for the details.
    Intercept(InterceptEvent),
}

/// One delivered event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Its number in the bus's one order: consecutive from 0, the same for
    /// every subscriber.
    pub seq: u64,
    /// What it says.
    pub kind: EventKind,
}

/// Events a subscriber missed because its buffer was full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    /// How many.
    pub missed: u64,
    /// The first one's [`Event::seq`].
    pub first_seq: u64,
    /// The last one's [`Event::seq`].
    pub last_seq: u64,
    /// The lowest and highest stored flow IDs they were about; `None` when
    /// none was about a stored flow. Re-read this range from the store.
    pub flows: Option<(FlowId, FlowId)>,
    /// bn-2nmj: one of them was an [`EngineEvent::LeadFlows`]: some lead
    /// mark may not have reached the reader, and no flow range says which.
    pub lead_marks: bool,
}

impl Gap {
    const fn new(seq: u64) -> Self {
        Self {
            missed: 0,
            first_seq: seq,
            last_seq: seq,
            flows: None,
            lead_marks: false,
        }
    }

    fn add(&mut self, event: &Event) {
        self.missed += 1;
        self.last_seq = event.seq;
        if matches!(
            event.kind,
            EventKind::Engine(
                EngineEvent::LeadFlows { .. }
                    | EngineEvent::FlowChanged { .. }
                    | EngineEvent::SnapshotFence { .. }
                    | EngineEvent::FlowReset
            )
        ) {
            self.lead_marks = true;
        }
        if let EventKind::Flow(FlowEvent {
            flow: FlowRef::Stored(id),
            ..
        }) = event.kind
        {
            self.flows = Some(match self.flows {
                None => (id, id),
                Some((lo, hi)) => (lo.min(id), hi.max(id)),
            });
        }
    }
}

/// What a subscriber receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// An event.
    Event(Event),
    /// Events were dropped here.
    Gap(Gap),
}

/// The bus's numbers, for `proxy status` and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BusStats {
    /// Subscribers now.
    pub subscribers: usize,
    /// Events taken in while someone subscribed.
    pub published: u64,
    /// Events delivered (each once, to every subscriber there then).
    pub delivered: u64,
    /// Offers of a delivered event to one subscriber: delivered times
    /// subscribers. Each is O(1); this is the publishing work.
    pub offers: u64,
    /// Offers dropped because a subscriber's buffer was full.
    pub dropped: u64,
    /// Events waiting for their commit now.
    pub held: usize,
    /// Held events let through before their commit (hold queue full).
    pub released_early: u64,
    /// Held events whose commit never came (the writer failed or stopped).
    pub lost: u64,
}

#[derive(Debug, Default)]
struct Stats {
    published: AtomicU64,
    delivered: AtomicU64,
    offers: AtomicU64,
    dropped: AtomicU64,
    released_early: AtomicU64,
    lost: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing panics while holding these locks, and every update is a
    // single step; a poisoned lock still holds a consistent state.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A wake-up hook of a [`ThreadSubscription`].
///
/// Called on the publishing thread when a notice is raised. It must be
/// quick, must not block and must not call the bus (for the TUI: send `Dirty` on frankentui's channel).
pub type Notify = Box<dyn Fn() + Send + Sync>;

/// How a subscriber is woken.
pub(super) enum Wake {
    /// An async task: the waker of its last pending `recv`.
    Task(Option<Waker>),
    /// A thread: one outstanding notice at a time.
    Thread { outstanding: bool },
}

pub(super) struct SlotState {
    ring: VecDeque<Item>,
    capacity: usize,
    gap: Option<Gap>,
    pub(super) wake: Wake,
    pub(super) closed: bool,
}

impl SlotState {
    pub(super) fn pop(&mut self) -> Option<Item> {
        self.ring
            .pop_front()
            .or_else(|| self.gap.take().map(Item::Gap))
    }

    pub(super) fn has_items(&self) -> bool {
        !self.ring.is_empty() || self.gap.is_some()
    }

    /// Items unread (a pending gap counts as one).
    pub(super) fn len(&self) -> usize {
        self.ring.len() + usize::from(self.gap.is_some())
    }
}

/// One subscriber's ring.
pub(super) struct Slot {
    pub(super) id: u64,
    attach: bool,
    pub(super) state: Mutex<SlotState>,
    pub(super) notice: Condvar,
    notify: Option<Notify>,
}

/// What to do after an offer, outside the ring lock.
pub(super) enum Woken {
    No,
    Task(Waker),
    Thread,
}

impl Slot {
    fn new(id: u64, capacity: usize, wake: Wake, notify: Option<Notify>, attach: bool) -> Self {
        let capacity = capacity.max(2);
        Self {
            id,
            attach,
            state: Mutex::new(SlotState {
                ring: VecDeque::with_capacity(capacity.min(DEFAULT_SUBSCRIBER_CAPACITY)),
                capacity,
                gap: None,
                wake,
                closed: false,
            }),
            notice: Condvar::new(),
            notify,
        }
    }

    /// Offers one event: into the ring, or counted into the gap. O(1).
    fn offer(&self, event: Event, counters: &Counters, numbers: &Stats) {
        let attach_only = matches!(
            event.kind,
            EventKind::Engine(
                EngineEvent::FlowChanged { .. }
                    | EngineEvent::SnapshotFence { .. }
                    | EngineEvent::FlowReset
            )
        );
        if (attach_only && !self.attach)
            || (self.attach && !attach_only && !matches!(event.kind, EventKind::Intercept(_)))
        {
            return;
        }
        bump(&numbers.offers);
        let mut state = lock(&self.state);
        if state.closed {
            return;
        }
        let needs = if state.gap.is_some() { 2 } else { 1 };
        if state.ring.len() + needs > state.capacity {
            state
                .gap
                .get_or_insert_with(|| Gap::new(event.seq))
                .add(&event);
            drop(state);
            bump(&numbers.dropped);
            counters.events_dropped(1);
            // The subscriber has a full ring unread, so it has been woken.
            return;
        }
        if let Some(gap) = state.gap.take() {
            state.ring.push_back(Item::Gap(gap));
        }
        state.ring.push_back(Item::Event(event));
        let woken = raise(&mut state);
        drop(state);
        self.signal(woken);
    }

    pub(super) fn signal(&self, woken: Woken) {
        match woken {
            Woken::No => {}
            Woken::Task(waker) => waker.wake(),
            Woken::Thread => {
                self.notice.notify_all();
                if let Some(notify) = &self.notify {
                    notify();
                }
            }
        }
    }

    fn close(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        let woken = match &mut state.wake {
            Wake::Task(waker) => waker.take().map_or(Woken::No, Woken::Task),
            Wake::Thread { outstanding } => {
                *outstanding = true;
                Woken::Thread
            }
        };
        drop(state);
        self.signal(woken);
    }
}

/// Raises the subscriber's wake-up: takes a task's waker, or raises a
/// thread's notice if none is outstanding.
pub(super) fn raise(state: &mut SlotState) -> Woken {
    match &mut state.wake {
        Wake::Task(waker) => waker.take().map_or(Woken::No, Woken::Task),
        Wake::Thread { outstanding } if !*outstanding => {
            *outstanding = true;
            Woken::Thread
        }
        Wake::Thread { .. } => Woken::No,
    }
}

/// An event waiting for its commit.
struct Held {
    kind: EventKind,
    mark: Option<CommitMark>,
}

struct Inner {
    subs: Vec<Arc<Slot>>,
    hold: VecDeque<Held>,
    next_seq: u64,
    next_sub: u64,
}

pub(super) struct Core {
    /// Subscribers now: the fast path's one check.
    active: AtomicUsize,
    closed: AtomicBool,
    config: BusConfig,
    inner: Mutex<Inner>,
    counters: Arc<Counters>,
    stats: Stats,
    next_uncaptured: AtomicU64,
}

impl Core {
    /// Delivers held events from the front while their commit is settled,
    /// at most `max`.
    fn pump(&self, inner: &mut Inner, max: usize) {
        for _ in 0..max {
            let Some(front) = inner.hold.front() else {
                return;
            };
            let readable = match front.mark.as_ref().map(CommitMark::state) {
                None => false,
                Some(MarkState::Committed) => true,
                Some(MarkState::Lost) => {
                    bump(&self.stats.lost);
                    false
                }
                Some(MarkState::Pending) => return,
            };
            if let Some(held) = inner.hold.pop_front() {
                self.deliver(inner, held.kind, readable);
            }
        }
    }

    /// Numbers an event and offers it to every subscriber.
    fn deliver(&self, inner: &mut Inner, mut kind: EventKind, readable: bool) {
        if let EventKind::Flow(flow) = &mut kind {
            flow.readable = readable;
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        bump(&self.stats.delivered);
        let Some((last, rest)) = inner.subs.split_last() else {
            return;
        };
        for slot in rest {
            let event = Event {
                seq,
                kind: kind.clone(),
            };
            slot.offer(event, &self.counters, &self.stats);
        }
        last.offer(Event { seq, kind }, &self.counters, &self.stats);
    }

    fn publish(&self, kind: EventKind, mark: Option<CommitMark>) {
        // The fast path: nobody listens.
        if self.active.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut inner = lock(&self.inner);
        if inner.subs.is_empty() {
            return;
        }
        bump(&self.stats.published);
        // Settle up to two earlier events first, so the hold drains even if a
        // commit notice were missed; bounded work per publish.
        self.pump(&mut inner, 2);
        if inner.hold.is_empty() {
            match mark.as_ref().map(CommitMark::state) {
                None => return self.deliver(&mut inner, kind, false),
                Some(MarkState::Committed) => return self.deliver(&mut inner, kind, true),
                Some(MarkState::Lost) => {
                    bump(&self.stats.lost);
                    return self.deliver(&mut inner, kind, false);
                }
                Some(MarkState::Pending) => {}
            }
        } else if inner.hold.len() >= self.config.hold_capacity
            && let Some(early) = inner.hold.pop_front()
        {
            bump(&self.stats.released_early);
            self.deliver(&mut inner, early.kind, false);
        }
        inner.hold.push_back(Held { kind, mark });
    }

    fn subscribe(&self, wake: Wake, notify: Option<Notify>, attach: bool) -> (Arc<Slot>, u64) {
        let mut inner = lock(&self.inner);
        let id = inner.next_sub;
        inner.next_sub += 1;
        let slot = Arc::new(Slot::new(
            id,
            self.config.subscriber_capacity,
            wake,
            notify,
            attach,
        ));
        if self.closed.load(Ordering::Acquire) {
            slot.close();
        } else {
            inner.subs.push(Arc::clone(&slot));
            self.active.store(inner.subs.len(), Ordering::Release);
        }
        (slot, inner.next_seq)
    }

    pub(super) fn unsubscribe(&self, id: u64) {
        let mut inner = lock(&self.inner);
        inner.subs.retain(|slot| slot.id != id);
        self.active.store(inner.subs.len(), Ordering::Release);
        if inner.subs.is_empty() {
            inner.hold.clear();
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let subs = {
            let mut inner = lock(&self.inner);
            self.active.store(0, Ordering::Release);
            inner.hold.clear();
            std::mem::take(&mut inner.subs)
        };
        for slot in subs {
            slot.close();
        }
    }
}

impl CommitWatch for Core {
    fn commits_changed(&self) {
        if self.active.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut inner = lock(&self.inner);
        self.pump(&mut inner, usize::MAX);
    }
}

/// The supervisor's durable change feed is distinct from the per-flow
/// commit-mark watcher, which only releases legacy held events.
struct ChangeWatch(Weak<Core>);

impl CommitWatch for ChangeWatch {
    fn commits_changed(&self) {}

    fn flows_changed(&self, flows: &[FlowId]) {
        let Some(core) = self.0.upgrade() else {
            return;
        };
        for chunk in flows.chunks(256) {
            core.publish(
                EventKind::Engine(EngineEvent::FlowChanged {
                    flows: chunk.to_vec(),
                }),
                None,
            );
        }
    }

    fn reset_required(&self) {
        if let Some(core) = self.0.upgrade() {
            core.publish(EventKind::Engine(EngineEvent::FlowReset), None);
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.close();
    }
}

/// The event bus (module docs). Cheap to clone; every clone is the same bus.
#[derive(Clone)]
pub struct EventBus {
    core: Arc<Core>,
    changes: Arc<ChangeWatch>,
}

impl std::fmt::Debug for EventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventBus")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl EventBus {
    /// Observe flow changes from the capture supervisor across writer restarts.
    pub fn watch_capture(&self, capture: &teapot_store::budget::CaptureHandle) {
        let watch: Arc<dyn CommitWatch> = self.changes.clone();
        capture.watch_commits(&watch);
    }
    /// A bus that counts dropped events in `counters`.
    #[must_use]
    pub fn new(config: BusConfig, counters: Arc<Counters>) -> Self {
        let core = Arc::new(Core {
            active: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            config,
            inner: Mutex::new(Inner {
                subs: Vec::new(),
                hold: VecDeque::new(),
                next_seq: 0,
                next_sub: 0,
            }),
            counters,
            stats: Stats::default(),
            next_uncaptured: AtomicU64::new(1),
        });
        let changes = Arc::new(ChangeWatch(Arc::downgrade(&core)));
        Self { core, changes }
    }

    /// True while someone subscribes. One atomic load: check it before
    /// building an event, so a bus nobody listens to costs nothing more.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.core.active.load(Ordering::Acquire) != 0
    }

    /// Publishes a flow event. With a `mark` (the store sender's
    /// [`Sender::mark`] taken after the record was queued) it is held until
    /// that commit; without one it is not readable. Never blocks.
    pub fn publish_flow(
        &self,
        flow: FlowRef,
        transition: FlowTransition,
        mark: Option<CommitMark>,
    ) {
        if !self.is_active() {
            return;
        }
        let event = EventKind::Flow(FlowEvent {
            flow,
            readable: false,
            transition,
        });
        self.core.publish(event, mark);
    }

    /// Publishes an engine event. Never blocks.
    pub fn publish_engine(&self, event: EngineEvent) {
        if !self.is_active() {
            return;
        }
        self.core.publish(EventKind::Engine(event), None);
    }

    /// Publishes an intercept queue change (bn-1he). Never blocks.
    pub fn publish_intercept(&self, event: InterceptEvent) {
        if !self.is_active() {
            return;
        }
        self.core.publish(EventKind::Intercept(event), None);
    }

    /// Asks `sender`'s writer to tell the bus about its commits, so held
    /// events are delivered as soon as they are readable. Idempotent; call it
    /// with each sender a flow takes (a new writer after a resume is a new
    /// queue).
    pub fn watch(&self, sender: &Sender) {
        let watch: Arc<dyn CommitWatch> = self.core.clone();
        sender.watch_commits(&watch);
    }

    /// A number for a flow relayed without capture ([`FlowRef::Uncaptured`]).
    #[must_use]
    pub fn next_uncaptured(&self) -> u64 {
        self.core.next_uncaptured.fetch_add(1, Ordering::Relaxed)
    }

    /// A subscriber for an async task.
    #[must_use]
    pub fn subscribe(&self) -> Subscription {
        let (slot, _) = self.core.subscribe(Wake::Task(None), None, false);
        Subscription::new(slot, Arc::downgrade(&self.core))
    }

    /// Subscribe and return the first sequence that can be delivered.
    #[must_use]
    pub fn subscribe_with_watermark(&self, attach: bool) -> (Subscription, u64) {
        let (slot, watermark) = self.core.subscribe(Wake::Task(None), None, attach);
        (
            Subscription::new(slot, Arc::downgrade(&self.core)),
            watermark,
        )
    }

    /// A subscriber for a plain thread, with an optional hook called when a
    /// notice is raised ([`Notify`]).
    #[must_use]
    pub fn subscribe_thread(&self, notify: Option<Notify>) -> ThreadSubscription {
        let (slot, _) = self
            .core
            .subscribe(Wake::Thread { outstanding: false }, notify, false);
        ThreadSubscription::new(slot, Arc::downgrade(&self.core))
    }

    /// Ends every subscription (after what each holds) and refuses new
    /// ones; publishing does nothing from now on. Engine shutdown.
    pub fn close(&self) {
        self.core.close();
    }

    /// The numbers now.
    #[must_use]
    pub fn stats(&self) -> BusStats {
        let s = &self.core.stats;
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let (subscribers, held) = {
            let inner = lock(&self.core.inner);
            (inner.subs.len(), inner.hold.len())
        };
        BusStats {
            subscribers,
            published: l(&s.published),
            delivered: l(&s.delivered),
            offers: l(&s.offers),
            dropped: l(&s.dropped),
            held,
            released_early: l(&s.released_early),
            lost: l(&s.lost),
        }
    }
}
