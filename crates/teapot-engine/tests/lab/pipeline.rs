//! Flow pipeline on the lab runtime (bn-3ad): the capture wait is bounded by a
//! runtime timer, so a store whose queue never frees cannot hold a flow, and
//! the production default gate relays a client's request through the driver.
//!
//! The driver itself is sans-I/O and tested next to the code
//! (`src/pipeline/tests.rs`); this file checks the parts that meet asupersync.

use std::sync::Arc;
use std::time::Duration;

use asupersync::time::sleep;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::NextHop;
use teapot_core::flow::{ConnectionFacts, FlowId, FlowState, Origin, Provenance};
use teapot_engine::clock::Clock;
use teapot_engine::pipeline::capture::{
    CaptureCounters, CaptureEvent, FlowRecorder, RecordSink, Recorded, SinkClosed,
};
use teapot_engine::pipeline::driver::{Action, Exchange, ExchangeParts, Input, Upstream, Want};
use teapot_engine::pipeline::gate::UnboundGate;
use teapot_engine::pipeline::headers_phase::BodyLimits;
use teapot_engine::pipeline::provenance::{FlowProvenance, ListenerRole};
use teapot_engine::pipeline::stage::Stages;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_store::record::{FlowStart, Record};
use time::macros::datetime;

/// The writer's default stall limit (`[writer] stall-secs`).
const STALL_LIMIT: Duration = Duration::from_secs(30);

/// A queue that never has room.
struct Full;

impl RecordSink for Full {
    async fn start_flow(&self, _: FlowStart) -> Result<FlowId, SinkClosed> {
        std::future::pending().await
    }

    async fn send(&self, _: Record) -> Result<(), SinkClosed> {
        std::future::pending().await
    }
}

fn start() -> CaptureEvent {
    CaptureEvent::Start(Box::new(FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: datetime!(2026-11-19 12:00 UTC),
        destination: None,
        connection: Box::default(),
    }))
}

#[test]
fn a_capture_queue_that_never_frees_gives_up_at_the_stall_limit() {
    let run = Lab::new("pipeline-capture-give-up").run(7, |cx| async move {
        let counters = Arc::new(CaptureCounters::default());
        let mut recorder = FlowRecorder::new(Some(Full), Arc::clone(&counters));
        let first = recorder.record(start(), sleep(cx.now(), STALL_LIMIT)).await;
        // Capture is off now: later events do not wait at all.
        let second = recorder
            .record(start(), sleep(cx.now(), Duration::from_secs(3600)))
            .await;
        (first, second, counters.counts().gave_up)
    });
    assert_eq!(run.output, (Recorded::Uncaptured, Recorded::Uncaptured, 1));
    let waited = Duration::from_nanos(run.report.now_nanos);
    assert!(waited >= STALL_LIMIT, "gave up early: {waited:?}");
    assert!(
        waited < STALL_LIMIT * 2,
        "waited past the bound: {waited:?}"
    );
}

#[test]
fn the_default_gate_relays_a_client_request_through_the_driver() {
    let run = Lab::new("pipeline-default-gate").run(3, |cx| async move {
        let clock = LabClock::default();
        clock.observe(&cx);
        let mut exchange = Exchange::new(ExchangeParts {
            clock: clock.shared(),
            facts: ConnectionFacts::default(),
            provenance: FlowProvenance::from_listener(ListenerRole::Main),
            stages: Stages::default(),
            gate: Arc::new(UnboundGate),
            limits: BodyLimits::default(),
            next_hop: NextHop::Origin,
            started_at: clock.shared().now_utc(),

            client_cookies: None,
        });
        let mut reader = MessageReader::requests(Limits::default());
        let mut input: &[u8] = b"GET http://192.0.2.10/ HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n";
        let mut actions = Vec::new();
        while exchange.wants() == Want::Request {
            let Step::Event {
                event, leftover, ..
            } = reader.feed(input)
            else {
                break;
            };
            input = leftover;
            actions.extend(exchange.handle(Input::Request(event)));
        }
        let wants = exchange.wants();
        actions.extend(exchange.handle(Input::Connected(Upstream {
            server_addr: "192.0.2.10:80".parse().expect("addr"),
            server_tls: None,
            off_pass: false,
        })));
        (wants, actions, exchange.wants())
    });
    let (wants, actions, after) = run.output;
    assert_eq!(wants, Want::Connection);
    assert_eq!(after, Want::Response);
    let upstream: Vec<u8> = actions
        .iter()
        .filter_map(|a| match a {
            Action::WriteUpstream { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(upstream, b"GET / HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n");
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::Capture(CaptureEvent::Tag(t)) if t == "unbound"))
    );
    assert!(!actions.iter().any(|a| matches!(
        a,
        Action::Capture(CaptureEvent::End(e)) if e.state != FlowState::Complete
    )));
}
