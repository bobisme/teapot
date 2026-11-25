//! Event bus and flow capture (bn-32s): delivery order per flow, a stuck
//! subscriber's gap and bounded cost, subscribe and unsubscribe races under
//! the seed loop, the one-outstanding-notice bridge, and the store guarantee
//! (an event marked readable can be read at once) against the real writer.

use std::collections::BTreeMap;
use std::future::{Future, pending};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::Duration;

use asupersync::runtime::yield_now;
use teapot_core::flow::{
    Destination, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, Request, RequestLine,
    Response, Scheme, StatusLine, Timing,
};
use teapot_engine::capture::bus::{
    BusConfig, EngineEvent, Event, EventBus, EventKind, FlowEvent, FlowRef, FlowTransition, Gap,
    Item,
};
use teapot_engine::capture::flow::{FlowCapture, Marks};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::capture::{
    CaptureCounters, CaptureEvent, FlowFinal, RecordSink, Recorded, SinkClosed,
};
use teapot_lab::driver::Lab;
use teapot_lab::seed_loop::SeedLoop;
use teapot_store::blob::BlobConfig;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_store::queue::CommitMark;
use teapot_store::record::{FlowStart, MessageKind, Record};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

/// Hang guard for the tests that wait on the real writer thread; never a
/// performance bound.
const HANG_GUARD: Duration = Duration::from_secs(30);

#[test]
fn attach_events_do_not_use_legacy_ring_capacity() {
    let (bus, _) = bus(4);
    let mut legacy = bus.subscribe();
    let (mut attach, _) = bus.subscribe_with_watermark(true);
    for id in 1..=100 {
        bus.publish_engine(EngineEvent::FlowChanged {
            flows: vec![FlowId(id)],
        });
    }
    assert!(
        legacy.try_recv().is_none(),
        "attach events must not fill legacy ring"
    );
    let mut saw_gap = false;
    while let Some(item) = attach.try_recv() {
        saw_gap |= matches!(item, Item::Gap(_));
    }
    assert!(
        saw_gap,
        "the bounded attach subscriber reports its own overflow"
    );
    bus.publish_engine(EngineEvent::LeadFlows {
        flows: vec![FlowId(1)],
    });
    assert!(matches!(legacy.try_recv(), Some(Item::Event(_))));
    assert!(
        attach.try_recv().is_none(),
        "legacy lead events must not fill the attach ring"
    );
}

fn at() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_763_500_000)
}

fn start() -> FlowStart {
    FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: at(),
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "example.test".to_owned(),
            port: 80,
        }),
        connection: Box::default(),
    }
}

fn request() -> Request {
    Request {
        line: Some(RequestLine {
            method: "GET".into(),
            target: "/x".into(),
            version: HttpVersion::Http11,
        }),
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: "GET /x HTTP/1.1\r\n\r\n".into(),
        anomalies: Vec::new(),
        timing: Timing::starting(at()),
    }
}

fn response(status: u16) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "OK".into(),
        }),
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: format!("HTTP/1.1 {status} OK\r\n\r\n").as_str().into(),
        anomalies: Vec::new(),
        timing: Timing::starting(at()),
    }
}

/// One flow's capture events, as the pipeline yields them.
fn flow_events(status: u16) -> Vec<CaptureEvent> {
    vec![
        CaptureEvent::Start(Box::new(start())),
        CaptureEvent::RequestHead(MessageKind::Request, Box::new(request())),
        CaptureEvent::ResponseHead(MessageKind::Response, Box::new(response(status))),
        CaptureEvent::End(FlowFinal {
            state: FlowState::Complete,
            ended_at: at(),
            error: None,
        }),
    ]
}

/// The transitions those events publish, in order.
fn expected(status: u16) -> Vec<FlowTransition> {
    vec![
        FlowTransition::Started,
        FlowTransition::RequestHead(MessageKind::Request),
        FlowTransition::ResponseHead {
            kind: MessageKind::Response,
            status: Some(status),
        },
        FlowTransition::Finished {
            state: FlowState::Complete,
            error: false,
        },
    ]
}

/// A sink that takes everything at once and gives IDs from a counter; it
/// cannot follow commits.
#[derive(Debug, Clone)]
struct MemSink(Arc<AtomicU64>);

impl RecordSink for MemSink {
    fn start_flow(&self, _: FlowStart) -> impl Future<Output = Result<FlowId, SinkClosed>> {
        std::future::ready(Ok(FlowId(self.0.fetch_add(1, Ordering::Relaxed) + 1)))
    }

    fn send(&self, _: Record) -> impl Future<Output = Result<(), SinkClosed>> {
        std::future::ready(Ok(()))
    }
}

impl Marks for MemSink {
    fn mark(&self) -> Option<CommitMark> {
        None
    }

    fn watch(&self, _: &EventBus) {}
}

fn bus(capacity: usize) -> (EventBus, Arc<Counters>) {
    let counters = Counters::shared();
    let bus = EventBus::new(
        BusConfig {
            subscriber_capacity: capacity,
            ..BusConfig::default()
        },
        Arc::clone(&counters),
    );
    (bus, counters)
}

const fn flow_event(item: &Item) -> Option<(&Event, &FlowEvent)> {
    match item {
        Item::Event(
            event @ Event {
                kind: EventKind::Flow(flow),
                ..
            },
        ) => Some((event, flow)),
        _ => None,
    }
}

/// Runs a std future on this thread, parking between polls (the store
/// queue's sends are std futures; no runtime is needed for them).
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::park_timeout(Duration::from_millis(50));
    }
}

// ---- order ------------------------------------------------------------------

/// Six flows recorded by concurrent tasks, interleaved by the seed: every
/// flow's transitions arrive in its own order, sequence numbers are
/// consecutive, nothing is lost or doubled.
#[test]
fn every_flow_is_delivered_in_order_while_flows_interleave() {
    let lab = Lab::new("bus order").workers(3);
    SeedLoop::new(0..16).check(|seed| {
        lab.run(seed, |cx| async move {
            let (bus, _) = bus(4096);
            let mut sub = bus.subscribe();
            let reader = cx
                .spawn(move |_| async move {
                    let mut got = Vec::new();
                    while let Some(item) = sub.recv().await {
                        got.push(item);
                    }
                    got
                })
                .expect("spawn reader");
            let ids = Arc::new(AtomicU64::new(0));
            let counters = Arc::new(CaptureCounters::default());
            let mut tasks = Vec::new();
            for f in 0..6_u16 {
                let (bus, ids, counters) = (bus.clone(), Arc::clone(&ids), Arc::clone(&counters));
                tasks.push(
                    cx.spawn(move |_| async move {
                        let mut capture = FlowCapture::new(Some(MemSink(ids)), counters, &bus);
                        for event in flow_events(200 + f) {
                            assert_eq!(capture.record(event, pending()).await, Recorded::Captured);
                            yield_now().await;
                        }
                        (capture.flow(), 200 + f)
                    })
                    .expect("spawn flow"),
                );
            }
            let mut statuses = BTreeMap::new();
            for mut task in tasks {
                let (flow, status) = task.join(&cx).await.expect("flow task");
                statuses.insert(flow.expect("started"), status);
            }
            bus.close();
            let mut reader = reader;
            let got = reader.join(&cx).await.expect("reader");

            let mut per_flow: BTreeMap<FlowRef, Vec<FlowTransition>> = BTreeMap::new();
            let mut trace = Vec::new();
            for (i, item) in got.iter().enumerate() {
                let (event, flow) = flow_event(item).expect("only flow events");
                assert_eq!(event.seq, i as u64, "consecutive");
                assert!(!flow.readable, "this sink cannot follow commits");
                per_flow
                    .entry(flow.flow)
                    .or_default()
                    .push(flow.transition.clone());
                trace.push((flow.flow, per_flow[&flow.flow].len()));
            }
            assert_eq!(per_flow.len(), 6);
            for (flow, transitions) in &per_flow {
                assert_eq!(transitions, &expected(statuses[flow]), "{flow:?}");
            }
            trace
        })
    });
}

// ---- a stuck subscriber -----------------------------------------------------

/// A subscriber that never reads gets the first `capacity` events, then one
/// gap with the exact count, sequence range and flow range; a healthy
/// subscriber on the same bus gets everything; every publish costs exactly
/// one offer per subscriber, and the stuck one's buffer never grows past its
/// bound.
#[test]
fn a_stuck_subscriber_gets_an_exact_gap_and_costs_the_publisher_nothing_more() {
    const CAPACITY: usize = 8;
    const EVENTS: u64 = 1000;
    let (bus, counters) = bus(CAPACITY);
    let stuck = bus.subscribe_thread(None);
    let mut healthy = bus.subscribe();
    let mut got = Vec::new();
    for n in 0..EVENTS {
        let before = bus.stats().offers;
        bus.publish_flow(
            FlowRef::Stored(FlowId(n + 1)),
            FlowTransition::Started,
            None,
        );
        assert_eq!(bus.stats().offers - before, 2, "one offer per subscriber");
        assert!(stuck.backlog() <= CAPACITY + 1, "bounded: ring plus a gap");
        while let Some(item) = healthy.try_recv() {
            got.push(item);
        }
    }
    assert_eq!(got.len() as u64, EVENTS, "the healthy one missed nothing");
    for (i, item) in got.iter().enumerate() {
        let (event, _) = flow_event(item).expect("event");
        assert_eq!(event.seq, i as u64);
    }

    let dropped = EVENTS - CAPACITY as u64;
    assert_eq!(
        counters.snapshot().events_dropped,
        dropped,
        "counted for status"
    );
    let stats = bus.stats();
    assert_eq!(stats.dropped, dropped);
    assert_eq!(stats.offers, EVENTS * 2);

    stuck.ack();
    let mut items = Vec::new();
    assert_eq!(stuck.drain_into(&mut items, usize::MAX), CAPACITY + 1);
    for (i, item) in items[..CAPACITY].iter().enumerate() {
        assert_eq!(flow_event(item).expect("event").0.seq, i as u64);
    }
    assert_eq!(
        items[CAPACITY],
        Item::Gap(Gap {
            missed: dropped,
            first_seq: CAPACITY as u64,
            last_seq: EVENTS - 1,
            flows: Some((FlowId(CAPACITY as u64 + 1), FlowId(EVENTS))),
            lead_marks: false, // bn-2nmj
        })
    );

    // Caught up, it gets new events again, numbered after the gap.
    bus.publish_engine(EngineEvent::PassChanged { attached: true });
    items.clear();
    stuck.ack();
    stuck.drain_into(&mut items, usize::MAX);
    assert_eq!(
        items,
        [Item::Event(Event {
            seq: EVENTS,
            kind: EventKind::Engine(EngineEvent::PassChanged { attached: true }),
        })]
    );
}

/// A gap takes its place in the stream: events before it, the gap, then the
/// events after it, for an async subscriber that falls behind and catches up.
#[test]
fn a_gap_sits_between_the_events_around_it() {
    let (bus, _) = bus(2);
    let mut sub = bus.subscribe();
    for n in 1..=5 {
        bus.publish_flow(FlowRef::Stored(FlowId(n)), FlowTransition::Started, None);
    }
    assert_eq!(flow_event(&sub.try_recv().expect("1")).expect("e").0.seq, 0);
    // One slot free; a gap is pending, so the next event needs two.
    bus.publish_flow(FlowRef::Uncaptured(1), FlowTransition::Started, None);
    assert_eq!(flow_event(&sub.try_recv().expect("2")).expect("e").0.seq, 1);
    bus.publish_flow(FlowRef::Uncaptured(2), FlowTransition::Started, None);
    let gap = sub.try_recv().expect("gap");
    assert_eq!(
        gap,
        Item::Gap(Gap {
            missed: 4,
            first_seq: 2,
            last_seq: 5,
            flows: Some((FlowId(3), FlowId(5))),
            lead_marks: false, // bn-2nmj
        }),
        "uncaptured flows are counted but are not in the store's range"
    );
    let (event, flow) = flow_event(sub.try_recv().as_ref().expect("after"))
        .map(|(e, f)| (e.seq, f.flow))
        .expect("e");
    assert_eq!((event, flow), (6, FlowRef::Uncaptured(2)));
    assert_eq!(sub.try_recv(), None);
}

// ---- the thread bridge: one notice, acknowledged before the read -------------

/// One notice at most, whatever arrives; acknowledging before the drain
/// means an event that races the drain raises a further notice.
#[test]
fn an_event_racing_the_read_raises_a_further_notice() {
    let (bus, _) = bus(64);
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = {
        let calls = Arc::clone(&calls);
        Box::new(move || {
            calls.fetch_add(1, Ordering::Relaxed);
        })
    };
    let sub = bus.subscribe_thread(Some(hook));
    let engine = |attached| EngineEvent::PassChanged { attached };

    for _ in 0..10 {
        bus.publish_engine(engine(true));
    }
    assert!(sub.notice_outstanding());
    assert_eq!(calls.load(Ordering::Relaxed), 1, "ten events, one notice");

    // The consumer acknowledges, then an event lands before it reads.
    sub.ack();
    bus.publish_engine(engine(false));
    assert!(
        sub.notice_outstanding(),
        "the racing event raised a new notice"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    let mut items = Vec::new();
    assert_eq!(
        sub.drain_into(&mut items, usize::MAX),
        11,
        "it reads all of them"
    );

    // The next round finds nothing: a spurious notice at worst, never a lost one.
    sub.ack();
    items.clear();
    assert_eq!(sub.drain_into(&mut items, usize::MAX), 0);
    assert!(!sub.notice_outstanding());

    // A drain that stops early keeps the notice up for what is left.
    for _ in 0..3 {
        bus.publish_engine(engine(true));
    }
    sub.ack();
    assert_eq!(sub.drain_into(&mut items, 2), 2);
    assert!(sub.notice_outstanding(), "one item left behind");
    assert!(sub.wait_timeout(Duration::ZERO));
}

// ---- subscribe and unsubscribe at any time ----------------------------------

/// Publishers and subscribers come and go concurrently, interleaved by the
/// seed. Each subscriber sees a consecutive run of sequence numbers (nothing
/// skipped, nothing twice), and when all are gone the bus is idle again.
#[test]
fn subscribe_and_unsubscribe_race_safely_with_publishers() {
    let lab = Lab::new("bus subscribe races").workers(3);
    SeedLoop::new(0..24).check(|seed| {
        lab.run(seed, |cx| async move {
            let (bus, _) = bus(4096);
            let mut tasks = Vec::new();
            for p in 0..3_u64 {
                let bus = bus.clone();
                tasks.push(
                    cx.spawn(move |_| async move {
                        for n in 0..20 {
                            bus.publish_flow(
                                FlowRef::Stored(FlowId(p * 100 + n + 1)),
                                FlowTransition::Started,
                                None,
                            );
                            yield_now().await;
                        }
                        None
                    })
                    .expect("spawn publisher"),
                );
            }
            for s in 0..4_usize {
                let bus = bus.clone();
                tasks.push(
                    cx.spawn(move |_| async move {
                        for _ in 0..(s * 7) {
                            yield_now().await;
                        }
                        let mut sub = bus.subscribe();
                        let mut seqs = Vec::new();
                        for _ in 0..(5 + s * 5) {
                            while let Some(item) = sub.try_recv() {
                                seqs.push(flow_event(&item).expect("event").0.seq);
                            }
                            yield_now().await;
                        }
                        drop(sub);
                        if let (Some(first), Some(last)) = (seqs.first(), seqs.last()) {
                            let run: Vec<u64> = (*first..=*last).collect();
                            assert_eq!(seqs, run, "subscriber {s}: consecutive");
                        }
                        Some((seqs.first().copied(), seqs.len()))
                    })
                    .expect("spawn subscriber"),
                );
            }
            let mut trace = Vec::new();
            for mut task in tasks {
                trace.push(task.join(&cx).await.expect("task"));
            }
            let stats = bus.stats();
            assert_eq!(stats.subscribers, 0);
            assert_eq!(stats.held, 0);
            assert!(!bus.is_active(), "back to the one-load fast path");
            trace
        })
    });
}

/// With nobody subscribed a recorded flow publishes nothing and the bus
/// holds nothing. The fast path is one atomic load (`EventBus::is_active`)
/// checked before the summary is built, so it allocates nothing: there is no
/// allocation counter to assert it with, so this checks the visible half.
#[test]
fn without_subscribers_recording_touches_nothing_on_the_bus() {
    let (bus, _) = bus(8);
    let ids = Arc::new(AtomicU64::new(0));
    let mut capture = FlowCapture::new(
        Some(MemSink(ids)),
        Arc::new(CaptureCounters::default()),
        &bus,
    );
    for event in flow_events(200) {
        assert_eq!(
            block_on(capture.record(event, pending())),
            Recorded::Captured
        );
    }
    assert_eq!(capture.flow(), Some(FlowRef::Stored(FlowId(1))));
    let stats = bus.stats();
    assert_eq!((stats.published, stats.delivered, stats.held), (0, 0, 0));
}

/// A flow that cannot be captured is still published, once per transition,
/// as uncaptured and not readable.
#[test]
fn an_uncaptured_flow_is_published_marked_uncaptured() {
    let (bus, _) = bus(64);
    let mut sub = bus.subscribe();
    let counters = Arc::new(CaptureCounters::default());
    let mut capture: FlowCapture<MemSink> = FlowCapture::new(None, Arc::clone(&counters), &bus);
    for event in flow_events(204) {
        assert_eq!(
            block_on(capture.record(event, pending())),
            Recorded::Uncaptured
        );
    }
    assert_eq!(counters.counts().not_captured, 1);
    let mut items = Vec::new();
    sub.drain_into(&mut items, usize::MAX);
    let flows: Vec<&FlowEvent> = items
        .iter()
        .filter_map(|i| flow_event(i).map(|(_, f)| f))
        .collect();
    assert_eq!(flows.len(), 4);
    for (flow, transition) in flows.iter().zip(expected(204)) {
        assert_eq!(flow.flow, FlowRef::Uncaptured(1));
        assert!(!flow.readable);
        assert_eq!(flow.transition, transition);
    }
}

// ---- the store guarantee, against the real writer ---------------------------

fn writer_config(window: Duration) -> WriterConfig {
    WriterConfig {
        batch_window: window,
        checkpoint_interval: Duration::from_millis(50),
        ..WriterConfig::default()
    }
}

/// What a reader sees of one flow right now: its state, its status, and its
/// message kinds. A macro because the reader's type is rusqlite's, which
/// this crate does not depend on.
macro_rules! read_flow {
    ($conn:expr, $id:expr) => {{
        let rowid = $id.to_rowid().expect("rowid");
        let row: Option<(String, Option<i64>)> = $conn
            .query_row(
                "SELECT state, status FROM flows WHERE id = ?1",
                [rowid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        row.map(|(state, status)| {
            let mut stmt = $conn
                .prepare("SELECT kind FROM messages WHERE flow_id = ?1 ORDER BY id")
                .expect("prepare");
            let kinds = stmt
                .query_map([rowid], |r| r.get(0))
                .expect("query")
                .collect::<Result<Vec<String>, _>>()
                .expect("rows");
            (state, status, kinds)
        })
    }};
}

/// A tailing client that reads the store the moment it sees an event finds
/// that transition there: the flow for `Started`, the request message for
/// `RequestHead`, the status for `ResponseHead`, the final state for
/// `Finished`. Every event is readable, the records reached the store in
/// order (none rejected), and nothing was let out before its commit.
#[test]
fn an_event_marked_readable_is_readable_at_once() {
    const FLOWS: u64 = 40;
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        writer_config(Duration::from_millis(20)),
        BlobConfig::default(),
    )
    .expect("writer");
    let (bus, counters) = bus(4096);
    let sub = bus.subscribe_thread(None);

    let checker = {
        std::thread::spawn(move || {
            let conn = open_read(&dir).expect("reader");
            let mut seen: BTreeMap<FlowId, Vec<FlowTransition>> = BTreeMap::new();
            let mut finished = 0;
            let mut items = Vec::new();
            while finished < FLOWS {
                assert!(sub.wait_timeout(HANG_GUARD), "hang guard: no notice");
                sub.ack();
                items.clear();
                sub.drain_into(&mut items, usize::MAX);
                for item in &items {
                    let (_, event) = flow_event(item).expect("flow events only");
                    assert!(event.readable, "every record was captured: {event:?}");
                    let id = event.flow.stored().expect("stored");
                    let (state, status, kinds) =
                        read_flow!(conn, id).unwrap_or_else(|| panic!("{id:?} not found"));
                    match &event.transition {
                        FlowTransition::Started => {}
                        FlowTransition::RequestHead(_) => {
                            assert!(kinds.iter().any(|k| k == "request"), "{kinds:?}");
                        }
                        FlowTransition::ResponseHead { status: s, .. } => {
                            assert_eq!(status, s.map(i64::from));
                        }
                        FlowTransition::Finished { .. } => {
                            assert_eq!(state, "complete");
                            finished += 1;
                        }
                        other => panic!("unexpected {other:?}"),
                    }
                    seen.entry(id).or_default().push(event.transition.clone());
                }
            }
            seen
        })
    };

    let capture_counters = Arc::new(CaptureCounters::default());
    // Two flows at a time, their events interleaved.
    for pair in 0..FLOWS / 2 {
        let mut a = FlowCapture::new(Some(writer.sender()), Arc::clone(&capture_counters), &bus);
        let mut b = FlowCapture::new(Some(writer.sender()), Arc::clone(&capture_counters), &bus);
        let status = |n: u64| 200 + u16::try_from(n % 50).expect("small");
        for (ea, eb) in flow_events(status(pair * 2))
            .into_iter()
            .zip(flow_events(status(pair * 2 + 1)))
        {
            assert_eq!(block_on(a.record(ea, pending())), Recorded::Captured);
            assert_eq!(block_on(b.record(eb, pending())), Recorded::Captured);
        }
    }
    let seen = checker.join().expect("checker");
    assert_eq!(seen.len() as u64, FLOWS);
    for (id, transitions) in &seen {
        let n = id.0 - 1;
        assert_eq!(
            transitions,
            &expected(200 + u16::try_from(n % 50).expect("small")),
            "{id:?}"
        );
    }
    let stats = bus.stats();
    assert_eq!(stats.released_early, 0);
    assert_eq!(stats.lost, 0);
    assert_eq!(stats.held, 0);
    assert_eq!(counters.snapshot().events_dropped, 0);
    let writer_stats = writer.stats();
    assert_eq!(
        writer_stats.rejected_records, 0,
        "records arrived in flow order"
    );
    assert_eq!(writer_stats.committed_records, FLOWS * 4);
    writer.shutdown().expect("shutdown");
}

/// An event waits for its commit; the commit, not the publish, raises the
/// consumer's notice, after the consumer has acknowledged and found nothing.
#[test]
fn the_commit_releases_a_held_event_and_raises_the_notice() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    // A long window, so the read below almost surely comes before the commit.
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        writer_config(Duration::from_secs(1)),
        BlobConfig::default(),
    )
    .expect("writer");
    let (bus, _) = bus(16);
    let sub = bus.subscribe_thread(None);
    let mut capture = FlowCapture::new(
        Some(writer.sender()),
        Arc::new(CaptureCounters::default()),
        &bus,
    );
    let first = flow_events(200).into_iter().next().expect("start");
    assert_eq!(
        block_on(capture.record(first, pending())),
        Recorded::Captured
    );

    let mut items = Vec::new();
    if bus.stats().held == 1 {
        // Held: published but not delivered, so no notice yet. The consumer
        // reads (nothing), then the commit lands and raises the notice.
        assert!(!sub.notice_outstanding());
        sub.ack();
        assert_eq!(sub.drain_into(&mut items, usize::MAX), 0);
    }
    // Hang guard only: the commit comes within the batch window.
    assert!(sub.wait_timeout(HANG_GUARD), "the commit raised the notice");
    sub.ack();
    assert_eq!(sub.drain_into(&mut items, usize::MAX), 1);
    let (_, event) = flow_event(&items[0]).expect("event");
    assert_eq!(event.transition, FlowTransition::Started);
    assert!(event.readable);
    let conn = open_read(&dir).expect("reader");
    assert!(read_flow!(conn, event.flow.stored().expect("stored")).is_some());
    drop(capture);
    writer.shutdown().expect("shutdown");
}
