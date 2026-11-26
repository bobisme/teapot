//! The one place where a flow's capture events reach the bus.
//!
//! [`FlowCapture`] wraps the pipeline's `FlowRecorder` (bn-3ad): the proxy
//! loop (bn-2g9), and later replay and scan, hand every
//! `Action::Capture(event)` to it instead of to the recorder. It records the
//! event (in order, with the recorder's backpressure) and then publishes the
//! event's transition, once:
//!
//! | Capture event | Published |
//! |---|---|
//! | `Start` | `Started` |
//! | `RequestHead`, `ResponseHead` | `RequestHead`, `ResponseHead` (with the status) |
//! | `Body` | `BodyEnded` |
//! | `Update`, `Tag` | `Updated`, `Tagged` |
//! | `End` | `Finished` |
//! | `Chunk`, `MessageDone`, `WebSocket` | nothing (not a transition) |
//!
//! An event that reached the store is published with the store's commit mark,
//! so the bus holds it until it is readable. One that did not (capture off
//! from the start, or stopped part-way) is published at once, not readable;
//! a flow that never got a store ID is [`FlowRef::Uncaptured`]. Every flow
//! is published, captured or not.
//!
//! With nobody subscribed, a record costs one atomic load more than the
//! recorder alone: the summary is not built and nothing is allocated.
//!
//! Owner: bn-32s.

use std::future::Future;
use std::sync::Arc;

use teapot_store::queue::{CommitMark, Sender};

use super::bus::{Changed, EventBus, FlowRef, FlowTransition, MAX_TAG_BYTES};
use crate::pipeline::capture::{
    CaptureCounters, CaptureEvent, CaptureSource, FlowRecorder, NoSink, RecordSink, Recorded,
};

/// A sink whose sends can be followed to their commit. Implemented for the
/// store's [`Sender`]; a sink that cannot say returns `None`, and its events
/// are published as not readable.
pub trait Marks {
    /// A mark covering every record sent so far ([`Sender::mark`]).
    fn mark(&self) -> Option<CommitMark>;

    /// Asks the sink's writer to tell `bus` about commits.
    fn watch(&self, bus: &EventBus);
}

impl Marks for Sender {
    fn mark(&self) -> Option<CommitMark> {
        Some(Self::mark(self))
    }

    fn watch(&self, bus: &EventBus) {
        bus.watch(self);
    }
}

impl Marks for NoSink {
    fn mark(&self) -> Option<CommitMark> {
        None
    }

    fn watch(&self, _: &EventBus) {}
}

/// One flow's recorder, publishing to the bus (module docs).
#[derive(Debug)]
pub struct FlowCapture<S> {
    recorder: FlowRecorder<S>,
    marks: Option<S>,
    bus: EventBus,
    flow: Option<FlowRef>,
}

impl<S: RecordSink + Marks + Clone> FlowCapture<S> {
    /// For a new flow, with a sink from `source` (none while capture is off).
    #[must_use]
    pub fn from_source<C: CaptureSource<Sink = S>>(
        source: &C,
        counters: Arc<CaptureCounters>,
        bus: &EventBus,
    ) -> Self {
        Self::new(source.flow_sink(), counters, bus)
    }

    /// For a new flow with this sink; `None` relays it uncaptured (counted
    /// by the recorder, still published).
    #[must_use]
    pub fn new(sink: Option<S>, counters: Arc<CaptureCounters>, bus: &EventBus) -> Self {
        if let Some(sink) = &sink {
            sink.watch(bus);
        }
        Self {
            marks: sink.clone(),
            recorder: FlowRecorder::new(sink, counters),
            bus: bus.clone(),
            flow: None,
        }
    }

    /// The flow as the bus names it, once started.
    #[must_use]
    pub const fn flow(&self) -> Option<FlowRef> {
        self.flow
    }

    /// The recorder (its store ID and whether it still captures).
    #[must_use]
    pub const fn recorder(&self) -> &FlowRecorder<S> {
        &self.recorder
    }

    /// Records one event (`FlowRecorder::record`: waits for room until
    /// `give_up`), then publishes its transition. Never fails.
    pub async fn record<G: Future<Output = ()>>(
        &mut self,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        // Built only when someone listens: the fast path allocates nothing.
        let transition = if self.bus.is_active() {
            transition(&event)
        } else {
            None
        };
        let start = matches!(event, CaptureEvent::Start(_));
        let recorded = self.recorder.record(event, give_up).await;
        if start && self.flow.is_none() {
            self.flow = Some(self.recorder.flow().map_or_else(
                || FlowRef::Uncaptured(self.bus.next_uncaptured()),
                FlowRef::Stored,
            ));
        }
        if let (Some(transition), Some(flow)) = (transition, self.flow) {
            let mark = match recorded {
                Recorded::Captured => self.marks.as_ref().and_then(Marks::mark),
                Recorded::Uncaptured | Recorded::Skipped => None,
            };
            self.bus.publish_flow(flow, transition, mark);
        }
        recorded
    }
}

impl<S: RecordSink> FlowCapture<S> {
    /// Captures a read of WebSocket messages, which carry no bus transition.
    pub(crate) async fn record_websocket_batch<G: Future<Output = ()>>(
        &mut self,
        messages: impl ExactSizeIterator<Item = teapot_core::flow::WsMessage>,
        give_up: impl Fn() -> G,
    ) {
        self.recorder
            .record_websocket_batch(messages, give_up)
            .await;
    }

    /// Records one piece of a body (`FlowRecorder::record_chunk`: a wait
    /// that gives up skips the piece and leaves capture on). A piece is not a
    /// transition, so nothing is published (bn-25s).
    pub async fn record_chunk<G: Future<Output = ()>>(
        &mut self,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded {
        self.recorder.record_chunk(event, give_up).await
    }
}

/// The transition a capture event is, if any.
fn transition(event: &CaptureEvent) -> Option<FlowTransition> {
    Some(match event {
        CaptureEvent::Start(_) => FlowTransition::Started,
        CaptureEvent::RequestHead(kind, _) => FlowTransition::RequestHead(*kind),
        CaptureEvent::ResponseHead(kind, response) => FlowTransition::ResponseHead {
            kind: *kind,
            status: response.line.as_ref().map(|line| line.status),
        },
        // bn-qap: no bus transition per WebSocket message yet.
        // bn-39op: a note set by a stage is no bus transition.
        // bn-wef0: nor the session or job a send was made for.
        CaptureEvent::Chunk(..)
        | CaptureEvent::MessageDone(..)
        | CaptureEvent::WebSocket(_)
        | CaptureEvent::Note(_)
        | CaptureEvent::Session(_)
        | CaptureEvent::Job(_) => {
            return None;
        }
        CaptureEvent::Body(body) => FlowTransition::BodyEnded {
            kind: body.kind,
            completeness: body.completeness,
        },
        CaptureEvent::Update(change) => FlowTransition::Updated(Changed {
            destination: change.destination.is_some(),
            connection: change.connection.is_some(),
            provenance: change.provenance.is_some(),
        }),
        CaptureEvent::Tag(tag) => FlowTransition::Tagged(cut(tag, MAX_TAG_BYTES).to_owned()),
        CaptureEvent::End(end) => FlowTransition::Finished {
            state: end.state,
            error: end.error.is_some(),
        },
    })
}

/// `text` cut to at most `max` bytes at a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::cut;

    #[test]
    fn tags_are_cut_at_a_character_boundary() {
        assert_eq!(cut("abc", 5), "abc");
        assert_eq!(cut("abcdef", 3), "abc");
        // "é" is two bytes: cutting inside it backs off.
        assert_eq!(cut("aé", 2), "a");
    }
}
