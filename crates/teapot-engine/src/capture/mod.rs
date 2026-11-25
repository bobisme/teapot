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

use teapot_store::annotate::Connection;
use teapot_store::budget::{CaptureHandle, GcError};

/// Writer access for evidence stores with virtual-time integration tests.
#[derive(Debug, Clone)]
pub(crate) struct EvidenceWriter {
    pub(crate) capture: CaptureHandle,
    simulated_scheduler: bool,
}

impl EvidenceWriter {
    pub(crate) const fn new(capture: CaptureHandle) -> Self {
        Self {
            capture,
            simulated_scheduler: false,
        }
    }

    pub(crate) const fn use_simulated_scheduler(&mut self) {
        self.simulated_scheduler = true;
    }

    pub(crate) async fn write<R: Send + 'static>(
        &self,
        cx: &asupersync::Cx,
        job: impl FnOnce(&mut Connection) -> teapot_store::writer::WriterJobOutcome<R> + Send + 'static,
    ) -> Result<R, GcError> {
        if self.simulated_scheduler {
            // All virtual workers run on the test driver thread. Complete
            // the external SQLite action before advancing virtual time.
            self.capture.run_on_writer(move |conn, _, _, _| job(conn))
        } else {
            writer_wait(
                cx,
                self.capture
                    .run_on_writer_async(move |conn, _, _, _| job(conn)),
            )
            .await
        }
    }
}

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
