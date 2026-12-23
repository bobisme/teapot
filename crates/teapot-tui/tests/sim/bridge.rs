//! Tests of the bridge: one outstanding Dirty, racing commit, gap reload,
//! Dirty as flow arrival, and the stall tests in process and over the socket.
//!
//! The deterministic tests count (messages queued, rows held, bytes
//! allocated) instead of timing anything. The two `#[ignore]`d tests are
//! spike 2's stall run (runs B and D): 5,000 events/s for 10 s with the UI
//! not reading, RSS measured from `/proc/self/status`. Run them alone:
//!
//! ```text
//! cargo test -p teapot-tui --test sim bridge::rss -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! Owner: bn-3tu.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::{FlowRow, FlowsTailArgs};
use teapot_api::registry::{ClientKind, CommandError, Exit, ItemSink as _};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::{
    ClientFrame, FrameDecoder, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, PROTOCOL_VERSION,
    ServerFrame, Welcome, decode, encode,
};
use teapot_test_support::sock::bounded;
use teapot_tui::app::{App, Msg};
use teapot_tui::bridge::store::high_water;
use teapot_tui::bridge::{Bridge, Feed, Snapshot};
use teapot_tui::render_backend::subscription::{Sender, Stop, StopHandle};
use teapot_tui::render_backend::{Event, LogBuffer, Model, Simulator};

/// Hang guard for waits on another thread: never a performance bound.
const HANG: Duration = Duration::from_secs(30);

fn flow(id: u64) -> FlowRow {
    serde_json::from_value(flow_json(id)).expect("a flow row")
}

/// A `flows tail` flow item, with the columns a real row fills.
fn flow_json(id: u64) -> Value {
    json!({
        "item": "flow", "id": id, "method": "GET", "host": "app.example.test",
        "path": format!("/api/items/{id}"), "status": 200, "size": "1.2kb", "type": "json",
        "time": "12ms", "length": 1234, "time_ms": 12, "state": "complete",
        "scheme": "https", "port": 443, "started_at": "2026-11-20T12:00:00Z",
        "websocket": false,
    })
}

/// The bridge thread, run as the runtime would, into a plain channel.
struct Pump {
    rx: Receiver<Msg>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Pump {
    fn start(sub: Box<dyn teapot_tui::render_backend::subscription::Subscription<Msg>>) -> Self {
        let (tx, rx) = mpsc::channel();
        let (stop, handle) = Stop::manual();
        let thread = thread::spawn(move || sub.run(Sender::from_std(tx), stop));
        Self {
            rx,
            stop: handle,
            thread: Some(thread),
        }
    }

    fn of(bridge: &Bridge) -> Self {
        Self::start(bridge.subscription::<Msg>())
    }

    fn next_dirty(&self) {
        let msg = self
            .rx
            .recv_timeout(HANG)
            .expect("a Dirty within the hang guard");
        assert_eq!(msg, Msg::Event(Event::Dirty));
    }

    /// Messages queued right now (what a stalled UI holds).
    fn queued(&self) -> usize {
        self.rx.try_iter().count()
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Waits (hang guard only) until the bridge has sent `n` Dirty messages.
fn wait_sent(feed: &Feed, n: u64) {
    let start = Instant::now();
    while feed.stats().dirty_sent < n {
        assert!(start.elapsed() < HANG, "no Dirty sent: {:?}", feed.stats());
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_stalled_ui_holds_one_dirty_and_a_bounded_store() {
    let (mut bridge, feed) = Bridge::new(1_000);
    let pump = Pump::of(&bridge);
    let allocated = bridge.allocated();

    // 50,000 events while the UI handles nothing: ten seconds of spike 2's
    // load, in batches as a store commit gives them.
    feed.commit(vec![flow(1)]);
    wait_sent(&feed, 1);
    let mut sink = feed.clone();
    for id in 2..=50_000 {
        sink.send(flow_json(id)).expect("the feed takes items");
    }
    let stats = feed.stats();
    assert_eq!(stats.committed, 50_000);
    assert_eq!(stats.dirty_sent, 1, "one Dirty outstanding, never more");
    assert_eq!(pump.queued(), 1);
    assert_eq!(bridge.allocated(), allocated, "no growth while stalled");

    // The UI wakes: it is far more than a store behind: a gap, and it rebuilds.
    let synced = bridge.on_dirty();
    assert!(synced.gap && synced.reloaded);
    assert_eq!(bridge.cursor().gaps(), 1);
    assert!(bridge.rows().len() <= high_water(1_000));
    assert_eq!(bridge.rows().last().map(|r| r.id), Some(50_000));
    assert_eq!(bridge.allocated(), allocated);
    // The ack let the thread send one more (the revision moved past the one
    // it sent); that Dirty finds nothing new.
    let stats = feed.stats();
    assert!(stats.dirty_sent - stats.dirty_acked <= 1, "{stats:?}");
}

#[test]
fn a_commit_racing_the_read_produces_a_further_dirty() {
    let (mut bridge, feed) = Bridge::new(100);
    let pump = Pump::of(&bridge);

    feed.commit(vec![flow(1)]);
    pump.next_dirty();

    // update(Dirty): acknowledge, then (racing) a commit, then the read.
    bridge.ack();
    feed.commit(vec![flow(2)]);
    let first = bridge.sync();
    assert_eq!(first.added, 2, "the read already sees the racing commit");

    // The racing commit still raises a further Dirty: nothing can be lost
    // whichever side of the read it lands on.
    pump.next_dirty();
    feed.commit(vec![flow(3)]);
    assert_eq!(bridge.on_dirty().added, 1);
    pump.next_dirty();
    assert_eq!(bridge.on_dirty().added, 0, "at worst a read finds nothing");
    let ids: Vec<u64> = bridge.rows().iter().map(|r| r.id).collect();
    assert_eq!(ids, [1, 2, 3]);
    let stats = feed.stats();
    assert!(stats.dirty_sent - stats.dirty_acked <= 1);
}

#[test]
fn a_ui_more_than_a_store_length_behind_reloads_a_snapshot_and_counts_a_gap() {
    let (bridge, feed) = Bridge::new(10);
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_bridge(bridge));

    feed.commit((1..=5).map(flow).collect());
    sim.event(&Event::Dirty);
    assert_eq!(sim.model().bridge().rows().len(), 5);
    assert_eq!(sim.model().bridge().cursor().gaps(), 0);

    // 30 rows arrive while the UI handles nothing: three stores' worth.
    feed.commit((6..=35).map(flow).collect());
    sim.event(&Event::Dirty);
    let b = sim.model().bridge();
    assert_eq!(b.cursor().gaps(), 1);
    assert!(b.last_synced().reloaded);
    let ids: Vec<u64> = b.rows().iter().map(|r| r.id).collect();
    assert_eq!(
        ids,
        (26..=35).collect::<Vec<_>>(),
        "the store's rows are the snapshot"
    );

    // Caught up again: the next Dirty appends, no gap.
    feed.commit(vec![flow(36)]);
    sim.event(&Event::Dirty);
    assert_eq!(sim.model().bridge().cursor().gaps(), 1);
    assert_eq!(sim.model().bridge().last_synced().added, 1);
}

/// A snapshot that answers with fixed rows (bn-1nb's runs `flows list`).
struct Fixed(Vec<u64>);

impl Snapshot for Fixed {
    fn newest(&self, limit: usize) -> Result<Vec<FlowRow>, CommandError> {
        let skip = self.0.len().saturating_sub(limit);
        Ok(self.0.iter().skip(skip).map(|&id| flow(id)).collect())
    }
}

#[test]
fn a_gap_in_the_engine_stream_reloads_the_store_through_the_snapshot() {
    let (mut bridge, feed) = Bridge::new(4);
    let mut sink = feed.clone();
    sink.send(flow_json(1)).expect("a flow");
    bridge.on_dirty();

    // No snapshot: the gap is counted and the store kept.
    let gap = json!({"item": "gap", "missed": 9, "first": 2, "last": 10, "command": null});
    sink.send(gap.clone()).expect("a gap");
    assert_eq!(feed.stats().source_gaps, 1);
    assert_eq!(feed.stats().snapshots, 0);

    feed.set_snapshot(Fixed((1..=10).collect()));
    sink.send(gap).expect("a gap");
    assert_eq!(feed.stats().snapshots, 1);
    let synced = bridge.on_dirty();
    assert!(
        synced.reloaded && !synced.gap,
        "a replaced store is not a UI gap"
    );
    let ids: Vec<u64> = bridge.rows().iter().map(|r| r.id).collect();
    assert_eq!(ids, [7, 8, 9, 10]);
    assert_eq!(bridge.cursor().gaps(), 0);

    // Not a tail item: left out and counted; the stream goes on.
    sink.send(json!({"item": "nonsense"})).expect("kept going");
    assert_eq!(feed.stats().malformed, 1);
    // A closed feed refuses items (ends the tail).
    feed.close();
    assert!(sink.send(flow_json(11)).is_err());
}

#[test]
fn each_dirty_the_bridge_sends_is_flow_arrival_to_the_model() {
    let (bridge, feed) = Bridge::new(100);
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_bridge(bridge));

    // The app lists the bridge's subscription, with the same id every call.
    let subs = sim.model().subscriptions();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].id(), sim.model().subscriptions()[0].id());
    let pump = Pump::start(subs.into_iter().next().expect("one subscription"));

    for round in 1..=3_u64 {
        feed.commit(vec![flow(round)]);
        let msg = pump.rx.recv_timeout(HANG).expect("a Dirty");
        // What the runtime does with a subscription's message.
        sim.send(msg);
        let b = sim.model().bridge();
        assert_eq!(b.dirties(), round, "each Dirty is seen by the model");
        assert_eq!(b.last_synced().added, 1, "and says flows arrived");
    }
    let stats = feed.stats();
    assert_eq!(stats.dirty_sent, 3);
    assert_eq!(stats.dirty_acked, 3);
}

// ---------------------------------------------------------------------------
// Over the socket: a fake engine end that speaks the control protocol on a
// Unix socket pair, and the real client (`Connection`) on the bridge's side.

/// Serves one `flows tail`: `count` flow items, paced to `rate` per second
/// (0: as fast as the socket takes them), then `done`.
fn fake_engine(mut stream: UnixStream, count: u64, rate: u64, stop: &AtomicBool) {
    let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
    let mut buf = [0_u8; 4096];
    let mut next = |stream: &mut UnixStream| -> ClientFrame {
        // One frame, one bound; writes through `stream` are not bounded.
        let mut reader = bounded(stream.try_clone().expect("clone"));
        loop {
            if let Some(frame) = decoder.next_frame().expect("a frame") {
                return decode(&frame, MAX_CLIENT_FRAME).expect("a client frame");
            }
            let n = reader.read(&mut buf).expect("read");
            assert!(n > 0, "client closed early");
            decoder.push(&buf[..n]).expect("push");
        }
    };
    let ClientFrame::Hello(_) = next(&mut stream) else {
        panic!("expected hello")
    };
    let welcome = ServerFrame::Welcome(Welcome {
        protocol: PROTOCOL_VERSION,
        build: "test".into(),
        project: "p".into(),
        instance: "i".into(),
        pid: 1,
        directory: None,
    });
    stream
        .write_all(&encode(&welcome, MAX_SERVER_FRAME).expect("encode"))
        .expect("welcome");
    let ClientFrame::Request(req) = next(&mut stream) else {
        panic!("expected a request")
    };
    assert_eq!(req.command, "flows.tail");
    let start = Instant::now();
    for id in 1..=count {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if let Some(micros) = id.saturating_mul(1_000_000).checked_div(rate) {
            let due = Duration::from_micros(micros);
            if let Some(wait) = due.checked_sub(start.elapsed()) {
                thread::sleep(wait);
            }
        }
        let frame = ServerFrame::Item {
            id: req.id,
            item: flow_json(id),
        };
        if stream
            .write_all(&encode(&frame, MAX_SERVER_FRAME).expect("encode"))
            .is_err()
        {
            return;
        }
    }
    let done = ServerFrame::Done {
        id: req.id,
        exit: Exit::Success,
        body: json!({"tail": {"recovered": 0}, "advice": []}),
    };
    let _ = stream.write_all(&encode(&done, MAX_SERVER_FRAME).expect("encode"));
}

/// Connects a feed to a fake engine; the follow runs on its own thread, as
/// bn-1nb runs it.
fn attach(feed: &Feed, count: u64, rate: u64) -> (JoinHandle<()>, JoinHandle<()>, Arc<AtomicBool>) {
    let (client, server) = UnixStream::pair().expect("socket pair");
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let engine = thread::spawn(move || fake_engine(server, count, rate, &s));
    let feed = feed.clone();
    let follower = thread::spawn(move || {
        let mut conn = Connection::handshake(
            client,
            Path::new("test.sock"),
            &Hello::new(ClientKind::Tui, None),
            &ClientConfig::default(),
        )
        .expect("handshake");
        let _ = feed.follow(&mut conn, &FlowsTailArgs::default());
    });
    (engine, follower, stop)
}

#[test]
fn attached_over_the_socket_a_stalled_ui_holds_one_dirty_and_a_bounded_store() {
    let (mut bridge, feed) = Bridge::new(1_000);
    let pump = Pump::of(&bridge);
    let allocated = bridge.allocated();

    let (engine, follower, _stop) = attach(&feed, 50_000, 0);
    follower.join().expect("the follow ends with the stream");
    engine.join().expect("the fake engine ends");

    let stats = feed.stats();
    assert_eq!(stats.committed, 50_000);
    assert_eq!(stats.dirty_sent, 1, "one Dirty outstanding, never more");
    assert_eq!(pump.queued(), 1);
    assert_eq!(bridge.allocated(), allocated);
    assert_eq!(
        feed.resume_since(),
        Some(50_000),
        "where a reconnect resumes"
    );

    let synced = bridge.on_dirty();
    assert!(synced.gap);
    assert_eq!(bridge.rows().last().map(|r| r.id), Some(50_000));
    assert!(bridge.rows().len() <= high_water(1_000));
}

// ---------------------------------------------------------------------------
// Spike 2's stall run, in real time (ignored: 25 s each).

mod rss {
    use super::*;

    const RATE: u64 = 5_000;
    const STALL: Duration = Duration::from_secs(10);
    const LIMIT_KIB: u64 = 1024;

    fn rss_kib() -> u64 {
        // skip-guard: this process's own state
        let status = std::fs::read_to_string("/proc/self/status").expect("proc status");
        status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .expect("VmRSS")
    }

    /// The UI: handles every Dirty, except during the stall.
    fn ui_until(bridge: &mut Bridge, pump: &Pump, until: Instant) {
        while Instant::now() < until {
            if pump.rx.recv_timeout(Duration::from_millis(33)).is_ok() {
                bridge.on_dirty();
            }
        }
    }

    /// Warm up 5 s, stall the UI 10 s, recover 5 s; RSS before, at the end
    /// of the stall and after.
    fn run(bridge: &mut Bridge, pump: &Pump, feed: &Feed, label: &str) {
        ui_until(bridge, pump, Instant::now() + Duration::from_secs(5));
        let before = rss_kib();
        let sent = feed.stats().dirty_sent;
        thread::sleep(STALL); // the UI handles nothing
        let during = rss_kib();
        let stats = feed.stats();
        assert!(stats.dirty_sent - sent <= 1, "{stats:?}");
        assert!(pump.queued() <= 1);
        ui_until(bridge, pump, Instant::now() + Duration::from_secs(5));
        let after = rss_kib();
        let stats = feed.stats();
        eprintln!(
            "{label}: RSS KiB before {before}, end of stall {during}, +5 s {after}; \
             committed {}, dirty sent {} acked {}, gaps {}",
            stats.committed,
            stats.dirty_sent,
            stats.dirty_acked,
            bridge.cursor().gaps()
        );
        assert!(
            during.saturating_sub(before) <= LIMIT_KIB,
            "grew during the stall"
        );
        assert!(
            after.saturating_sub(before) <= LIMIT_KIB,
            "grew after the stall"
        );
        assert!(stats.dirty_sent - stats.dirty_acked <= 1);
    }

    #[test]
    #[ignore = "real time: 20 s at 5,000 events/s; run alone (module docs)"]
    fn in_process_rss_is_flat_through_a_10s_ui_stall() {
        let (mut bridge, feed) = Bridge::new(20_000);
        let pump = Pump::of(&bridge);
        let stop = Arc::new(AtomicBool::new(false));
        // Prefill the store, then the paced producer.
        feed.commit((1..=20_000).map(flow).collect());
        let producer = {
            let (feed, stop) = (feed.clone(), Arc::clone(&stop));
            thread::spawn(move || {
                let mut sink = feed;
                let start = Instant::now();
                let mut id = 20_000_u64;
                while !stop.load(Ordering::Relaxed) {
                    let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let due = 20_000 + ms.saturating_mul(RATE) / 1_000;
                    while id < due {
                        id += 1;
                        let _ = sink.send(flow_json(id));
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            })
        };
        run(&mut bridge, &pump, &feed, "in process");
        stop.store(true, Ordering::Relaxed);
        producer.join().expect("producer");
    }

    #[test]
    #[ignore = "real time: 20 s at 5,000 events/s; run alone (module docs)"]
    fn attached_rss_is_flat_through_a_10s_ui_stall() {
        let (mut bridge, feed) = Bridge::new(20_000);
        let pump = Pump::of(&bridge);
        feed.commit((1..=20_000).map(flow).collect());
        let (engine, follower, stop) = attach(&feed, u64::MAX, RATE);
        run(&mut bridge, &pump, &feed, "attached");
        stop.store(true, Ordering::Relaxed);
        feed.close();
        engine.join().expect("engine");
        follower.join().expect("follower");
    }
}
