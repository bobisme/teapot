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
    /// A message with no body section (204, 304, HEAD) ended at this time
    /// (bn-1jv: the store's `duration_ns` needs it).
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
    /// be captured turns capture off for the rest of the flow.
    pub async fn record<G: Future<Output = ()>>(
        &mut self,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        let state = std::mem::replace(&mut self.state, State::Off);
        let (next, recorded) = match (state, event) {
            (State::Off, _) => (State::Off, Recorded::Uncaptured),
            (State::Ready(sink), CaptureEvent::Start(start)) => {
                match race(sink.start_flow(*start), give_up).await {
                    Some(Ok(flow)) => (State::Capturing { sink, flow }, Recorded::Captured),
                    Some(Err(_)) => lose(&self.counters.lost),
                    None => lose(&self.counters.gave_up),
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
                match race(sink.send(record), give_up).await {
                    Some(Ok(())) => (State::Capturing { sink, flow }, Recorded::Captured),
                    Some(Err(_)) => lose(&self.counters.lost),
                    None => lose(&self.counters.gave_up),
                }
            }
        };
        self.state = next;
        recorded
    }

    /// Records completed WebSocket messages before the relay writes their
    /// bytes. A full batch falls back to the usual per-record wait and deadline.
    pub(crate) async fn record_websocket_batch<G: Future<Output = ()>>(
        &mut self,
        messages: impl ExactSizeIterator<Item = WsMessage>,
        give_up: impl Fn() -> G,
    ) {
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
        if sink.try_send_batch(&mut records) {
            return;
        }
        for record in records {
            let unavailable = match race(sink.send(record), give_up()).await {
                Some(Ok(())) => continue,
                Some(Err(_)) => &self.counters.lost,
                None => &self.counters.gave_up,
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
            Some(Ok(())) => Recorded::Captured,
            Some(Err(_)) => {
                let (next, recorded) = lose(&self.counters.lost);
                self.state = next;
                recorded
            }
            None => {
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

/// Polls `work` first, then `give_up`: `None` when giving up came first.
async fn race<F: Future, G: Future<Output = ()>>(work: F, give_up: G) -> Option<F::Output> {
    let mut work = pin!(work);
    let mut give_up = pin!(give_up);
    poll_fn(|cx| {
        if let Poll::Ready(out) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(out));
        }
        if give_up.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}
