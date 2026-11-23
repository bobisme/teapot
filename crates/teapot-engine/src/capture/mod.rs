//! Event bus and flow capture (plan 5.1, 5.4).
//!
//! - [`bus`]: the bus core. Small summaries of engine events, a bounded ring
//!   per subscriber with a gap marker on overflow, flow events held until
//!   the store has committed them, one order for every subscriber.
//! - [`notify`]: the two subscriber bridges: an async [`notify::Subscription`]
//!   for asupersync tasks (`flows tail`) and a [`notify::ThreadSubscription`]
//!   with one outstanding notice, acknowledged before the drain (the TUI).
//! - [`flow`]: [`flow::FlowCapture`], the one place a flow's capture events
//!   go to the store (through the pipeline's `FlowRecorder`, bounded
//!   backpressure, in order) and to the bus (once per transition).
//!
//! Delivery per consumer (the bone's goal):
//!
//! | Consumer | Delivery | When it cannot keep up |
//! |---|---|---|
//! | Store writer | every record, in flow order | backpressure: the flow waits (bn-3ad, bn-2m6) |
//! | Bus subscriber | every transition, readable when marked so | its events are dropped and it gets a gap with the count and flow range |
//!
//! Stop and cancel do not travel here: the engine's shutdown and the
//! connection regions have their own path.
//!
//! Owner: bn-32s.

pub mod bus;
pub mod flow;
pub mod notify;

pub use bus::{
    BusConfig, BusStats, Changed, EngineEvent, Event, EventBus, EventKind, FlowEvent, FlowRef,
    FlowTransition, Gap, Item,
};
pub use flow::FlowCapture;
pub use notify::{Subscription, ThreadSubscription};

/// Wait for a writer reply without occupying an engine worker.
///
/// # Errors
///
/// Returns a writer error, or a timeout after 30 seconds.
pub async fn writer_wait<R>(
    cx: &asupersync::Cx,
    reply: impl std::future::Future<Output = Result<R, teapot_store::budget::GcError>>,
) -> Result<R, teapot_store::budget::GcError> {
    let mut reply = std::pin::pin!(reply);
    let mut cancelled = std::pin::pin!(cx.cancelled());
    let wait = std::future::poll_fn(|task_cx| {
        if cancelled.as_mut().poll(task_cx).is_ready() {
            return std::task::Poll::Ready(Err(teapot_store::budget::GcError::Timeout));
        }
        reply.as_mut().poll(task_cx)
    });
    asupersync::time::timeout(cx.now(), std::time::Duration::from_secs(30), wait)
        .await
        .unwrap_or(Err(teapot_store::budget::GcError::Timeout))
}
