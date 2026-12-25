//! Capture of one flow: the pipeline's capture events turned into the store's
//! records and sent, with bounded backpressure, through a sender taken per
//! flow (plan 5.4, 6.6).
//!
//! # Shape
//!
//! The driver (`driver`) is sans-I/O: it yields [`CaptureEvent`]s as actions,
//! in flow order, beside the bytes to write. The proxy loop (bn-2g9) hands
//! each one to the flow's [`FlowRecorder`] before it acts on the next action,
//! so a slow store slows the relay (it stops reading from the peer) instead of
//! growing memory, and nothing is reordered.
//!
//! # When capture is not available
//!
//! A flow is never blocked forever by capture:
//!
//! - no sender at the start ([`CaptureSource::flow_sink`] is `None`: capture
//!   is off, `capture-failed`): the flow is relayed uncaptured and counted
//!   ([`CaptureCounts::not_captured`]; the store's `CaptureHandle` counts it
//!   too);
//! - a send refused because the writer stopped or failed: the rest of the
//!   flow is relayed uncaptured and counted ([`CaptureCounts::lost`]);
//! - a send waiting for room in a full queue: the wait is raced against the
//!   caller's `give_up` future. The plan's rule is that backpressure lasts
//!   until the writer catches up, and that a writer which cannot commit fails
//!   after its stall limit (`[writer] stall-secs`, 30 s by default), which
//!   releases every waiting sender. bn-2g9 passes a timer of that stall limit
//!   as `give_up`, so the bound holds even if the writer is wedged in a way
//!   the store does not notice. A wait that gives up drops capture for the
//!   rest of the flow and is counted ([`CaptureCounts::gave_up`]);
//! - except for a piece of a streamed body sent with
//!   [`FlowRecorder::record_chunk`] (bn-25s): a wait that gives up drops the
//!   rest of that body only, the flow goes on captured, and the body is
//!   recorded as truncated ([`CaptureCounts::truncated`]).
//!
//! A flow whose capture stopped part-way keeps its row `live` in the store
//! until the next start-up recovery (or `resume`, bn-ndu) marks it
//! `interrupted`: with the writer gone there is no way to send its end.
//!
//! # Seams
//!
//! [`CaptureSource`] is implemented for the store's `CaptureHandle`. The
//! engine context does not carry one yet (bn-1du wires it into
//! `dispatch::ConnContext`); the proxy loop takes it from there. [`RecordSink`]
//! is implemented for the store's `Sender`; bn-32s's event bus can implement
//! it to see the same records.
//!
//! Owner: bn-3ad.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use teapot_core::flow::{
    Completeness, ConnectionFacts, Delivery, Destination, FlowId, FlowState, Headers, Provenance,
    Request, Response, WsMessage,
};
use teapot_store::budget::CaptureHandle;
use teapot_store::queue::Sender;
use teapot_store::record::{
    Annotation, AnnotationChange, BodyChunk, BodyContent, BodyEnd, FlowEnd, FlowStart, FlowUpdate,
    MessageDone, MessageHead, MessageKind, Record, WsRecord,
};
use time::OffsetDateTime;

/// Bounds temporary capture records for a read full of small WebSocket frames.
pub(crate) const MAX_WEBSOCKET_BATCH_RECORDS: usize = 64;

/// One thing the pipeline records about its flow, in flow order. The first
/// is always [`CaptureEvent::Start`]; the last is [`CaptureEvent::End`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureEvent {
    /// The flow begins; the store gives it its ID.
    Start(Box<FlowStart>),
    /// A request head, as received or as sent.
    RequestHead(MessageKind, Box<Request>),
    /// A response head, as received or as sent.
    ResponseHead(MessageKind, Box<Response>),
    /// Bytes of a streamed body, in order.
    Chunk(MessageKind, Vec<u8>),
    /// A body ended: its captured bytes, lengths and completeness.
    Body(Box<BodyRecord>),
    /// A message with no body section (204, 304, HEAD; a request without one)
    /// ended at this time (bn-1jv: the store's `duration_ns` needs it;
    /// bn-3k31k: the passive checks wait for the end of the request).
    MessageDone(MessageKind, OffsetDateTime),
    /// Facts of the live flow changed.
    Update(Box<FlowChange>),
    /// A tag for the flow.
    Tag(String),
    /// The flow's note, set by a stage (bn-39op: `flow.note = ...` in a
    /// hook).
    Note(String),
    /// bn-wef0: the session the flow was sent as (`flows.session`; `anon`
    /// for the pseudo-session), set by `crate::sessions`.
    Session(String),
    /// bn-wef0: the job the flow was sent for (`flows.job`).
    Job(u64),
    /// The flow ended.
    End(FlowFinal),
    /// A WebSocket message relayed after the `101` (bn-qap); may come after
    /// [`CaptureEvent::End`], which the switch records.
    WebSocket(Box<WsMessage>),
}

/// The end of one body (`teapot_store::record::BodyEnd` without the flow).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyRecord {
    /// Which message.
    pub kind: MessageKind,
    /// The captured bytes: here, or the chunks sent before.
    pub content: BodyContent,
    /// Bytes seen on the wire.
    pub observed_len: Option<u64>,
    /// Whether the captured bytes are all of it.
    pub completeness: Completeness,
    /// Buffered or streamed.
    pub delivery: Delivery,
    /// When it ended.
    pub done_at: Option<OffsetDateTime>,
    /// Trailers of a chunked body.
    pub trailers: Option<Headers>,
}

/// Changes to the live flow. `None` fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowChange {
    /// Where it goes.
    pub destination: Option<Destination>,
    /// The connection facts, replacing the stored ones.
    pub connection: Option<ConnectionFacts>,
    /// A new policy provenance (an edit made a relayed request originated).
    pub provenance: Option<Provenance>,
    /// The flow upgraded to WebSocket (an empty message list from now on).
    pub websocket: bool,
    /// `live` or `intercepted` (bn-1he: the intercept queue holds it).
    pub state: Option<FlowState>,
}

/// The end of the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowFinal {
    /// The final state.
    pub state: FlowState,
    /// When.
    pub ended_at: OffsetDateTime,
    /// Why it ended in `error`, `malformed` or `interrupted`.
    pub error: Option<String>,
}

impl CaptureEvent {
    /// The store record for `flow`. `None` for [`CaptureEvent::Start`],
    /// which is not a record (it is how the flow gets its ID).
    #[must_use]
    pub fn into_record(self, flow: FlowId) -> Option<Record> {
        Some(match self {
            Self::Start(_) => return None,
            Self::RequestHead(kind, request) => {
                Record::Head(Box::new(MessageHead::from_request(flow, kind, &request)))
            }
            Self::ResponseHead(kind, response) => {
                Record::Head(Box::new(MessageHead::from_response(flow, kind, &response)))
            }
            Self::Chunk(kind, bytes) => Record::BodyChunk(BodyChunk { flow, kind, bytes }),
            Self::Body(body) => Record::Body(Box::new(BodyEnd {
                flow,
                kind: body.kind,
                content: body.content,
                observed_len: body.observed_len,
                completeness: body.completeness,
                delivery: body.delivery,
                done_at: body.done_at,
                trailers: body.trailers,
            })),
            Self::MessageDone(kind, done_at) => Record::MessageDone(MessageDone {
                flow,
                kind,
                done_at,
            }),
            Self::Update(change) => Record::FlowUpdate(Box::new(FlowUpdate {
                websocket: change.websocket,
                destination: change.destination,
                connection: change.connection.map(Box::new),
                provenance: change.provenance,
                state: change.state,
                ..FlowUpdate::new(flow)
            })),
            Self::Tag(tag) => Record::Annotate(Annotation {
                flow,
                change: AnnotationChange::AddTag(tag),
            }),
            Self::Note(note) => Record::Annotate(Annotation {
                flow,
                change: AnnotationChange::Note(Some(note)),
            }),
            Self::Session(name) => Record::Annotate(Annotation {
                flow,
                change: AnnotationChange::Session(Some(name)),
            }),
            Self::Job(job) => Record::Annotate(Annotation {
                flow,
                change: AnnotationChange::Job(job),
            }),
            Self::End(end) => Record::FlowEnd(FlowEnd {
                flow,
                state: end.state,
                ended_at: end.ended_at,
                error: end.error,
                tunnel: None,
            }),
            Self::WebSocket(message) => {
                Record::WebSocket(Box::new(WsRecord::from_message(flow, &message)?))
            }
        })
    }
}

/// Capture is not available for the rest of this flow.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("capture is not available: {reason}")]
pub struct SinkClosed {
    /// Why, for logs.
    pub reason: String,
}

/// Where a flow's records go: the store writer's queue, or anything that
/// stands in for it. Each future waits for room (backpressure) and fails
/// only when the sink can no longer accept anything.
pub trait RecordSink: Send + Sync {
    /// Queues a new flow and returns its ID.
    fn start_flow(
        &self,
        start: FlowStart,
    ) -> impl Future<Output = Result<FlowId, SinkClosed>> + Send + '_;

    /// Queues a record for a flow already started.
    fn send(&self, record: Record) -> impl Future<Output = Result<(), SinkClosed>> + Send + '_;

    /// Queues all records in order or leaves the batch available for normal
    /// per-record sends.
    fn try_send_batch(&self, _records: &mut Vec<Record>) -> bool {
        false
    }

    /// bn-23vf: queues a new flow and the records `records(id, whole)`
    /// builds for its ID right after it, all or nothing, within the
    /// store's bounds (`whole` false: without what can be spared, for a
    /// group that could never fit whole; `Sender::try_start_flow_with`).
    /// `Ready(Some(Ok))`: queued; `Ready(Some(Err))`: the sink is closed,
    /// or the group could never fit; `Pending`: no room for all of them
    /// now (the task is woken when room frees); `Ready(None)`: this sink
    /// cannot, and the caller starts the flow and sends the records as
    /// usual.
    fn poll_start_with(
        &self,
        _start: &FlowStart,
        _records: &dyn Fn(FlowId, bool) -> Vec<Record>,
        _task: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<FlowId, SinkClosed>>> {
        Poll::Ready(None)
    }
}

impl RecordSink for Sender {
    async fn start_flow(&self, start: FlowStart) -> Result<FlowId, SinkClosed> {
        Self::start_flow(self, start).await.map_err(|e| SinkClosed {
            reason: e.to_string(),
        })
    }

    async fn send(&self, record: Record) -> Result<(), SinkClosed> {
        Self::send(self, record)
            .await
            .map(drop)
            .map_err(|e| SinkClosed {
                reason: e.to_string(),
            })
    }

    fn try_send_batch(&self, records: &mut Vec<Record>) -> bool {
        Self::try_send_batch(self, records)
    }

    fn poll_start_with(
        &self,
        start: &FlowStart,
        records: &dyn Fn(FlowId, bool) -> Vec<Record>,
        task: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<FlowId, SinkClosed>>> {
        use teapot_store::queue::StartWithError;
        if stall::on() && stall::poll_held_for(records(FlowId(0), true).len() + 1, task) {
            return Poll::Pending;
        }
        match self.try_start_flow_with(start.clone(), records, Some(task.waker())) {
            Ok(id) => Poll::Ready(Some(Ok(id))),
            Err(StartWithError::Full) => Poll::Pending,
            Err(e) => {
                if matches!(e, StartWithError::TooLarge) {
                    tracing::warn!("a flow and its end were not recorded: {e}");
                }
                Poll::Ready(Some(Err(SinkClosed {
                    reason: e.to_string(),
                })))
            }
        }
    }
}

/// Gives out one sink per flow, or none while capture is off.
pub trait CaptureSource: Send + Sync {
    /// The sink type.
    type Sink: RecordSink;

    /// A sink for one new flow; `None` while capture is off.
    fn flow_sink(&self) -> Option<Self::Sink>;
}

impl CaptureSource for CaptureHandle {
    type Sink = Sender;

    fn flow_sink(&self) -> Option<Sender> {
        self.sender()
    }
}

/// Capture is never available: every flow is relayed uncaptured.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCapture;

/// The sink of [`NoCapture`]. [`NoCapture`] never gives one out; one made
/// anyway accepts nothing.
#[derive(Debug, Clone, Copy)]
pub struct NoSink;

impl RecordSink for NoSink {
    fn start_flow(
        &self,
        _: FlowStart,
    ) -> impl Future<Output = Result<FlowId, SinkClosed>> + Send + '_ {
        std::future::ready(Err(SinkClosed {
            reason: "capture is off".to_owned(),
        }))
    }

    fn send(&self, _: Record) -> impl Future<Output = Result<(), SinkClosed>> + Send + '_ {
        std::future::ready(Err(SinkClosed {
            reason: "capture is off".to_owned(),
        }))
    }
}

impl CaptureSource for NoCapture {
    type Sink = NoSink;

    fn flow_sink(&self) -> Option<NoSink> {
        None
    }
}

/// Counts of flows that were relayed without (full) capture. Shared by every
/// recorder of an engine; status shows it (bn-1du).
#[derive(Debug, Default)]
pub struct CaptureCounters {
    not_captured: AtomicU64,
    lost: AtomicU64,
    gave_up: AtomicU64,
    truncated: AtomicU64,
}

/// A reading of [`CaptureCounters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureCounts {
    /// Flows that started while capture was off.
    pub not_captured: u64,
    /// Flows whose capture stopped because the writer stopped or failed.
    pub lost: u64,
    /// Flows whose capture stopped because a wait for room gave up.
    pub gave_up: u64,
    /// Streamed bodies whose capture stopped part-way because a wait for room
    /// gave up ([`FlowRecorder::record_chunk`]); the flow went on, captured
    /// apart from the rest of that body, which is recorded as truncated
    /// (bn-25s).
    pub truncated: u64,
}

impl CaptureCounters {
    /// The counts now.
    #[must_use]
    pub fn counts(&self) -> CaptureCounts {
        CaptureCounts {
            not_captured: self.not_captured.load(Ordering::Relaxed),
            lost: self.lost.load(Ordering::Relaxed),
            gave_up: self.gave_up.load(Ordering::Relaxed),
            truncated: self.truncated.load(Ordering::Relaxed),
        }
    }
}

/// What happened to one capture event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// Queued for the store.
    Captured,
    /// Not captured: capture is off for this flow (from the start, or from
    /// now on).
    Uncaptured,
    /// A piece of a streamed body not captured because the wait for room gave
    /// up; capture stays on for the flow's later records
    /// ([`FlowRecorder::record_chunk`]).
    Skipped,
    /// bn-23vf: not captured because the browser's sandbox gate cut the
    /// wait for room first ([`GiveUp::Cut`]); capture stays on, so the
    /// caller records the gate's cut in its place.
    Cut,
}

#[derive(Debug)]
enum State<S> {
    /// A sink, no flow started yet.
    Ready(S),
    /// Started; records go to the flow.
    Capturing { sink: S, flow: FlowId },
    /// No capture for this flow.
    Off,
}

/// Sends one flow's capture events to its sink, in order (module docs).
#[derive(Debug)]
pub struct FlowRecorder<S> {
    state: State<S>,
    counters: Arc<CaptureCounters>,
}

impl<S: RecordSink> FlowRecorder<S> {
    /// A recorder for a new flow, from a source.
    #[must_use]
    pub fn from_source<C: CaptureSource<Sink = S>>(
        source: &C,
        counters: Arc<CaptureCounters>,
    ) -> Self {
        Self::new(source.flow_sink(), counters)
    }

    /// A recorder for a new flow with this sink; `None` is a flow relayed
    /// uncaptured (counted now).
    #[must_use]
    pub fn new(sink: Option<S>, counters: Arc<CaptureCounters>) -> Self {
        let state = sink.map_or_else(
            || {
                counters.not_captured.fetch_add(1, Ordering::Relaxed);
                State::Off
            },
            State::Ready,
        );
        Self { state, counters }
    }

    /// The flow's store ID, once started.
    #[must_use]
    pub const fn flow(&self) -> Option<FlowId> {
        match self.state {
            State::Capturing { flow, .. } => Some(flow),
            _ => None,
        }
    }

    /// True while events still reach the store.
    #[must_use]
    pub const fn is_capturing(&self) -> bool {
        !matches!(self.state, State::Off)
    }

    /// Sends one event, waiting for room while the queue is full, until
    /// `give_up` completes (module docs). Never fails: an event that cannot
    /// be captured turns capture off for the rest of the flow
    /// ([`record_with`](Self::record_with) can skip one event instead).
    pub async fn record<G: Future<Output = ()>>(
        &mut self,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        self.record_with(event, async move {
            give_up.await;
            GiveUp::Lose
        })
        .await
    }

    /// [`record`](Self::record), where `give_up` says how it gave up: with
    /// [`GiveUp::Skip`] (not for a start) only this event is missing
    /// ([`Recorded::Skipped`]) and capture stays on.
    pub async fn record_with<G: Future<Output = GiveUp>>(
        &mut self,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        let state = std::mem::replace(&mut self.state, State::Off);
        let (next, recorded) = match (state, event) {
            (State::Off, _) => (State::Off, Recorded::Uncaptured),
            (State::Ready(sink), CaptureEvent::Start(start)) => {
                match race(sink.start_flow(*start), give_up).await {
                    Ok(Ok(flow)) => (State::Capturing { sink, flow }, Recorded::Captured),
                    Ok(Err(_)) => lose(&self.counters.lost),
                    Err(GiveUp::Cut) => (State::Ready(sink), Recorded::Cut),
                    Err(_) => lose(&self.counters.gave_up),
                }
            }
            // Nothing to attach a record to before the start, and nothing
            // to start twice: the driver never does either.
            (state @ State::Ready(_), _) => (state, Recorded::Uncaptured),
            (state @ State::Capturing { .. }, CaptureEvent::Start(_)) => {
                (state, Recorded::Uncaptured)
            }
            (State::Capturing { sink, flow }, event) => {
                let Some(record) = event.into_record(flow) else {
                    self.state = State::Capturing { sink, flow };
                    return Recorded::Uncaptured;
                };
                let end = matches!(record, Record::FlowEnd(_));
                match race(stall::end_room(end, sink.send(record)), give_up).await {
                    Ok(Ok(())) => (State::Capturing { sink, flow }, Recorded::Captured),
                    Ok(Err(_)) => lose(&self.counters.lost),
                    Err(why) => match why {
                        GiveUp::Skip => {
                            self.counters.truncated.fetch_add(1, Ordering::Relaxed);
                            (State::Capturing { sink, flow }, Recorded::Skipped)
                        }
                        GiveUp::Cut => (State::Capturing { sink, flow }, Recorded::Cut),
                        GiveUp::Lose => lose(&self.counters.gave_up),
                    },
                }
            }
        };
        self.state = next;
        recorded
    }

    /// bn-23vf: records `events` and then `last` (a cut's tags and the
    /// flow's end) together: one batch when the queue has room for all,
    /// else one after another under the one `give_up`, `last` first: the
    /// flow's end is never the record the wait runs out on while a tag
    /// before it took the room (a tag after the end is stored as any
    /// other). As [`record`](Self::record) otherwise.
    pub async fn record_final<G: Future<Output = ()>>(
        &mut self,
        events: Vec<CaptureEvent>,
        last: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        let State::Capturing { sink, flow } = &self.state else {
            let mut give_up = pin!(give_up);
            for event in events {
                self.record(event, give_up.as_mut()).await;
            }
            return self.record(last, give_up).await;
        };
        let flow = *flow;
        let mut records: Vec<Record> = events
            .into_iter()
            .chain(std::iter::once(last))
            .filter_map(|event| event.into_record(flow))
            .collect();
        if !stall::held(records.len()) && sink.try_send_batch(&mut records) {
            return Recorded::Captured;
        }
        records.rotate_right(1);
        let mut give_up = pin!(give_up);
        for record in records {
            let unavailable = match race(sink.send(record), give_up.as_mut()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => &self.counters.lost,
                Err(()) => &self.counters.gave_up,
            };
            let (next, recorded) = lose(unavailable);
            self.state = next;
            return recorded;
        }
        Recorded::Captured
    }

    /// Records completed WebSocket messages before the relay writes their
    /// bytes. A full batch falls back to the usual per-record wait and deadline.
    pub(crate) async fn record_websocket_batch<G>(
        &mut self,
        messages: impl ExactSizeIterator<Item = WsMessage>,
        give_up: impl Fn() -> G,
    ) where
        G: Future,
        G::Output: Into<GiveUp>,
    {
        debug_assert!(messages.len() <= MAX_WEBSOCKET_BATCH_RECORDS);
        let State::Capturing { sink, flow } = &self.state else {
            messages.for_each(drop);
            return;
        };
        let mut records = Vec::with_capacity(messages.len());
        records.extend(
            messages
                .filter_map(|message| WsRecord::from_owned_message(*flow, message))
                .map(|record| Record::WebSocket(Box::new(record))),
        );
        if !stall::held(records.len()) && sink.try_send_batch(&mut records) {
            return;
        }
        for record in records {
            let wait = give_up();
            let wait = async move { wait.await.into() };
            let unavailable = match race(sink.send(record), wait).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => &self.counters.lost,
                Err(why) => match why {
                    // bn-23vf: only this message is missing.
                    GiveUp::Skip | GiveUp::Cut => {
                        self.counters.truncated.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    GiveUp::Lose => &self.counters.gave_up,
                },
            };
            self.state = lose(unavailable).0;
            return;
        }
    }
}

impl<S: RecordSink> FlowRecorder<S> {
    /// Sends one piece of a streamed body ([`CaptureEvent::Chunk`]) as
    /// [`record`](Self::record) does, except that a wait that gives up skips
    /// this piece and leaves capture on ([`Recorded::Skipped`], counted in
    /// [`CaptureCounts::truncated`]): the relay goes on at once, and the
    /// body's end and the flow's end are still sent, so the store records the
    /// body as truncated (captured length below the observed length) rather
    /// than leaving the flow `live`. The caller must send no later piece of
    /// the same body, or the captured bytes would have a hole (bn-25s's
    /// streaming path does this).
    pub async fn record_chunk<G: Future<Output = ()>>(
        &mut self,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        let State::Capturing { sink, flow } = &self.state else {
            return self.record(event, give_up).await;
        };
        let Some(record) = event.into_record(*flow) else {
            return Recorded::Uncaptured;
        };
        match race(sink.send(record), give_up).await {
            Ok(Ok(())) => Recorded::Captured,
            Ok(Err(_)) => {
                let (next, recorded) = lose(&self.counters.lost);
                self.state = next;
                recorded
            }
            Err(()) => {
                self.counters.truncated.fetch_add(1, Ordering::Relaxed);
                Recorded::Skipped
            }
        }
    }
}

/// Counts a flow whose capture stopped; capture is off from now on.
fn lose<S>(counter: &AtomicU64) -> (State<S>, Recorded) {
    counter.fetch_add(1, Ordering::Relaxed);
    (State::Off, Recorded::Uncaptured)
}

/// How a capture wait that gave up ends ([`FlowRecorder::record`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiveUp {
    /// Capture is off for the rest of the flow (a deadline).
    Lose,
    /// bn-23vf: only this event is missing; the flow's end still goes to
    /// the store (the browser's sandbox gate cut the flow, and its records
    /// of the cut come first).
    Skip,
    /// bn-23vf: the browser's sandbox gate cut the wait (polled before the
    /// work, so a close and room seen in the same poll are the cut): this
    /// event is not recorded and capture stays on; the caller records the
    /// gate's cut in its place ([`Recorded::Cut`]). The give-up of every
    /// revocation-aware capture wait (`relay::streaming::cut_give_up`).
    Cut,
}

impl From<()> for GiveUp {
    fn from((): ()) -> Self {
        Self::Lose
    }
}

/// A capture wait: `work` until `give_up`, `Err` with how it gave up when
/// giving up came first.
///
/// bn-23vf: the one capture wait of every flow's records. Once the wait
/// has waited (from its second poll), a give-up that is the gate's cut
/// ([`GiveUp::Cut`]) wins even when `work` is ready in the same poll: no
/// record is committed after the cut. Any other give-up loses to ready
/// work, as a deadline does. The first poll tries `work` alone, as a
/// queue with room needs nothing more (the callers check the gate before
/// a wait of a flow's end: [`race_cut_first`] for one that does not).
pub(crate) fn race<F, G>(work: F, give_up: G) -> impl Future<Output = Result<F::Output, G::Output>>
where
    F: Future,
    G: Future,
    G::Output: Into<GiveUp> + Copy,
{
    race_from(work, give_up, false)
}

/// [`race`], the gate's cut polled before `work` from the first poll on.
pub(crate) fn race_cut_first<F, G>(
    work: F,
    give_up: G,
) -> impl Future<Output = Result<F::Output, G::Output>>
where
    F: Future,
    G: Future,
    G::Output: Into<GiveUp> + Copy,
{
    race_from(work, give_up, true)
}

async fn race_from<F, G>(work: F, give_up: G, cut_first: bool) -> Result<F::Output, G::Output>
where
    F: Future,
    G: Future,
    G::Output: Into<GiveUp> + Copy,
{
    let mut work = pin!(work);
    let mut give_up = pin!(give_up);
    let mut given = None;
    let mut waited = cut_first;
    poll_fn(|cx| {
        if std::mem::replace(&mut waited, true)
            && given.is_none()
            && let Poll::Ready(why) = give_up.as_mut().poll(cx)
        {
            if why.into() == GiveUp::Cut {
                return Poll::Ready(Err(why));
            }
            given = Some(why);
        }
        if !stall::poll_held(cx)
            && let Poll::Ready(out) = work.as_mut().poll(cx)
        {
            return Poll::Ready(Ok(out));
        }
        if given.is_none()
            && let Poll::Ready(why) = give_up.as_mut().poll(cx)
        {
            given = Some(why);
        }
        given.map_or(Poll::Pending, |why| Poll::Ready(Err(why)))
    })
    .await
}

/// Tests (bn-23vf): the capture queue of the flows this thread polls has
/// no room (or room for a few records) until released, as when the store's
/// writer stalls.
#[cfg(any(test, feature = "test-hooks"))]
pub mod stall {
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    thread_local! {
        static HELD: Cell<bool> = const { Cell::new(false) };
        static ENDS: Cell<bool> = const { Cell::new(false) };
        static ROOM: Cell<usize> = const { Cell::new(0) };
        static WAITING: RefCell<Vec<Waker>> = const { RefCell::new(Vec::new()) };
    }

    /// From now on, no capture record of this thread's flows gets room.
    pub fn hold() {
        hold_with_room(0);
    }

    /// From now on, only `room` more capture records of this thread's flows
    /// get room (a flow's start counts as one).
    pub fn hold_with_room(room: usize) {
        HELD.set(true);
        ROOM.set(room);
    }

    /// From now on, the queue has room for every record of this thread's
    /// flows but a flow's ordinary end ([`end_room`]): a store that stalls
    /// right as the flow ends.
    pub fn hold_ends() {
        ENDS.set(true);
    }

    /// Records get room again; every wait goes on.
    pub fn release() {
        HELD.set(false);
        ENDS.set(false);
        for waker in WAITING.take() {
            waker.wake();
        }
    }

    /// Whether `count` records get no room now; takes the room when they
    /// do.
    pub(crate) fn held(count: usize) -> bool {
        if !HELD.get() {
            return false;
        }
        let room = ROOM.get();
        if room >= count {
            ROOM.set(room - count);
            return false;
        }
        true
    }

    /// [`held`] for one record, the task woken at [`release`] when held.
    pub(crate) fn poll_held(cx: &Context<'_>) -> bool {
        poll_held_for(1, cx)
    }

    /// [`held`], the task woken at [`release`] when held.
    pub(crate) fn poll_held_for(count: usize, cx: &Context<'_>) -> bool {
        if !held(count) {
            return false;
        }
        WAITING.with_borrow_mut(|waiting| waiting.push(cx.waker().clone()));
        true
    }

    /// Whether a seam is on (a record count is worth working out).
    pub(crate) fn on() -> bool {
        HELD.get()
    }

    /// `send`, the queueing of a flow's end when `end`, waits while
    /// [`hold_ends`] holds.
    pub(crate) async fn end_room<F: Future>(end: bool, send: F) -> F::Output {
        if end {
            std::future::poll_fn(|cx| {
                if !ENDS.get() {
                    return Poll::Ready(());
                }
                WAITING.with_borrow_mut(|waiting| waiting.push(cx.waker().clone()));
                Poll::Pending
            })
            .await;
        }
        send.await
    }
}

#[cfg(not(any(test, feature = "test-hooks")))]
// bn-15k3p: the items are `pub`, not `pub(crate)`. The module is already
// crate-private, so `pub(crate)` on them is `clippy::redundant_pub_crate`, and
// `cargo clippy -p teapot` builds the engine without `test-hooks`, which
// reaches this twin.
pub(crate) mod stall {
    pub const fn held(_: usize) -> bool {
        false
    }

    pub const fn poll_held(_: &std::task::Context<'_>) -> bool {
        false
    }

    pub const fn poll_held_for(_: usize, _: &std::task::Context<'_>) -> bool {
        false
    }

    pub const fn on() -> bool {
        false
    }

    pub async fn end_room<F: std::future::Future>(_: bool, send: F) -> F::Output {
        send.await
    }
}
