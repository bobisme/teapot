//! Lab tests of the stop path (bn-1ih): `crate::stop`, with the gate loaded
//! from a real pass file, the lab clock and the virtual network.
//!
//! Originated work here is a sender written the way the stop path's API
//! asks (admit, check before every write, cut every wait, record the
//! interruption): bn-2gv's replay client is not built yet, so these tests
//! stand in for it with the same calls. Every assertion about bytes is made
//! at the peer (`VirtualNet`'s byte counts), never from teapot's own report
//! alone. Relayed traffic goes through the production listener, dispatcher
//! and HTTP/1 loop.

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::types::Time;
use teapot_api::registry::{AuditError, AuditRecord, AuditSink, ClientKind, Exit};
use teapot_core::flow::{FlowId, FlowState};
use teapot_engine::capture::bus::{BusConfig, EngineEvent, EventBus};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::watch::{self, RECHECK_PERIOD};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::stop::{
    Interruption, JobId, Resumed, StopController, StopReason, Ticket, Work, WorkKind,
};
use teapot_engine::upstream::dial::Dial;
use teapot_lab::clock::{LabClock, ManualClock};
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::record::{AnnotationChange, Record};
use time::macros::datetime;

const PROXY: &str = "127.0.0.1:8080";
/// The listed destination: an HTTP origin on 80, silent sinks on 81 and 82.
const HTTP: &str = "192.0.2.20:80";
const SINK: &str = "192.0.2.20:81";
const SINK2: &str = "192.0.2.20:82";

const FROM: &str = "2029-12-31T00:00:00Z";
const UNTIL: &str = "2030-01-01T01:00:00Z";
/// Thirty seconds after the lab clock's base date.
const UNTIL_SOON: &str = "2030-01-01T00:00:30Z";

const CHUNK: usize = 100;
const MAX_STEPS: u64 = 1_000_000;
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn pass_text(until: &str, revoked: bool, id: &str) -> String {
    format!(
        r#"format = 1
id = "{id}"
name = "stop lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "{FROM}"
valid_until = "{until}"
revoked = {revoked}

[[destination]]
label = "open"
address = "192.0.2.20"
protocol = "tcp"
ports = [80, 81, 82]
"#
    )
}

fn write_pass(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// A pass file in `dir`, and a gate over it on `clock`.
fn gate_on(dir: &Path, text: &str, clock: teapot_engine::clock::SharedClock) -> (Gate, PathBuf) {
    let path = dir.join("engagement.pass.toml");
    write_pass(&path, text);
    let gate = load::open(
        Some(&PassLocation {
            path: path.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock,
    );
    (gate, path)
}

fn world() -> VirtualNet {
    let net = VirtualNet::new();
    net.peer(addr(HTTP), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(addr(SINK), Peer::silent());
    net.peer(addr(SINK2), Peer::silent());
    net
}

/// An audit sink that can stall like a full writer queue (`try_send`
/// refused), and records what it took.
#[derive(Default)]
struct StallingSink {
    stalled: AtomicBool,
    rows: Mutex<Vec<AuditRecord>>,
    refused: Mutex<u64>,
}

impl StallingSink {
    fn rows(&self) -> Vec<AuditRecord> {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AuditSink for StallingSink {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        if self.stalled.load(Ordering::SeqCst) {
            *self.refused.lock().unwrap_or_else(PoisonError::into_inner) += 1;
            return Err(AuditError("the writer's queue is full".to_owned()));
        }
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Ok(())
    }
}

/// What an originated sender saw.
#[derive(Debug)]
struct Sent {
    /// The interruption, or `None` when it finished.
    interrupted: Option<Interruption>,
    /// Virtual time when it ended.
    ended: Time,
    /// Its count of bytes written.
    written: u64,
}

/// Originated work as bn-2gv will write it: the gate's address check, then
/// every write checked first and every wait cut. Writes `chunks` chunks
/// of [`CHUNK`] bytes, `every` apart, then waits for an answer the silent
/// peer never gives (so only a stop ends it).
async fn originate(
    cx: &Cx,
    net: &VirtualNet,
    gate: &Gate,
    ticket: &Ticket,
    to: SocketAddr,
    chunks: usize,
    every: Duration,
) -> Sent {
    let out = async {
        gate.check_address(to, None, None)
            .expect("the pass lists it");
        let mut stream: NetStream = ticket
            .cut(cx, net.dial(cx, to, Duration::from_secs(5)))
            .await?
            .expect("dial");
        for i in 0..chunks {
            if i > 0 {
                ticket.cut(cx, sleep(cx.now(), every)).await?;
            }
            ticket.check()?;
            ticket
                .cut(cx, stream.write_all(&[b'x'; CHUNK]))
                .await?
                .expect("write");
            ticket.sent(CHUNK as u64);
        }
        let mut buf = [0_u8; 16];
        let _ = ticket.cut(cx, stream.read(&mut buf)).await?;
        Ok::<(), Interruption>(())
    }
    .await;
    Sent {
        interrupted: out.err(),
        ended: cx.now(),
        written: ticket.sent_total(),
    }
}

/// Spawns [`originate`] for a newly admitted ticket.
fn spawn_sender(
    cx: &Cx,
    net: &VirtualNet,
    gate: &Gate,
    controller: &StopController,
    work: Work,
    to: SocketAddr,
    chunks: usize,
) -> asupersync::runtime::TaskHandle<Sent> {
    let ticket = controller.admit(work).expect("admitted");
    let (net, gate) = (net.clone(), gate.clone());
    cx.spawn(move |scx| async move {
        name_task(&scx, "originate");
        originate(
            &scx,
            &net,
            &gate,
            &ticket,
            to,
            chunks,
            Duration::from_millis(10),
        )
        .await
    })
    .expect("spawn sender")
}

/// Runs `fut` until `stop` completes.
async fn until_stopped<F: Future<Output = ()>>(controller: &ShutdownController, fut: F) {
    let mut rx = controller.subscribe();
    let mut fut = pin!(fut);
    let mut stopped = pin!(async move { rx.wait().await });
    poll_fn(|task| {
        if fut.as_mut().poll(task).is_ready() {
            return Poll::Ready(());
        }
        stopped.as_mut().poll(task)
    })
    .await;
}

// ---- after a stop no new originated byte reaches a peer --------------------------------------

#[derive(Debug)]
struct OperatorRun {
    stop_at: Time,
    streaming: Sent,
    waiting: Sent,
    record: teapot_engine::stop::StopRecord,
    sink_bytes_at_stop: u64,
    sink_bytes_later: u64,
    sink2_bytes_later: u64,
    new_generation: u64,
    old_generation: u64,
    after: Sent,
    sink_bytes_after: u64,
}

fn operator_stop(seed: u64) -> OperatorRun {
    let net = world();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("stop operator")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let clock = LabClock::default().shared();
            let (gate, _) = gate_on(&path, &pass_text(UNTIL, false, "stop-lab"), clock.clone());
            let controller = StopController::new(gate.clone(), clock);
            // Ten chunks 10 ms apart; the stop at 35 ms lets four out.
            let mut streaming = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Replay, "replay of flow 1"),
                addr(SINK),
                10,
            );
            // One chunk, then a wait for an answer that never comes.
            let mut waiting = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Send, "requests send"),
                addr(SINK2),
                1,
            );
            sleep(cx.now(), Duration::from_millis(35)).await;
            let stop_at = cx.now();
            let old_generation = controller.generation();
            let record = controller.stop(StopReason::Operator, "teapot stop");
            let bytes_at_stop = net.handle(addr(SINK)).bytes_received();
            let streaming = streaming.join(&cx).await.expect("streaming");
            let waiting = waiting.join(&cx).await.expect("waiting");
            sleep(cx.now(), Duration::from_millis(200)).await;
            let sink_bytes_later = net.handle(addr(SINK)).bytes_received();
            let other_bytes_later = net.handle(addr(SINK2)).bytes_received();
            // No resume: new work is admitted at once, under the new
            // generation, and reaches the peer.
            let mut after = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Replay, "replay of flow 1 again"),
                addr(SINK),
                1,
            );
            sleep(cx.now(), Duration::from_millis(50)).await;
            let new_generation = controller.generation();
            let sink_bytes_after = net.handle(addr(SINK)).bytes_received();
            controller.stop(StopReason::Operator, "end of the test");
            let after = after.join(&cx).await.expect("after");
            peers.stop(&cx).await;
            OperatorRun {
                stop_at,
                streaming,
                waiting,
                record,
                sink_bytes_at_stop: bytes_at_stop,
                sink_bytes_later,
                sink2_bytes_later: other_bytes_later,
                new_generation,
                old_generation,
                after,
                sink_bytes_after,
            }
        });
    drop(dir);
    run.output
}

#[test]
fn after_an_operator_stop_no_new_originated_byte_reaches_a_peer() {
    for seed in 0..4 {
        let r = operator_stop(seed);
        // The streaming sender wrote four chunks (0, 10, 20, 30 ms) and was
        // cut while waiting for the fifth: the peer has exactly those bytes,
        // at the stop and long after.
        let cut = r.streaming.interrupted.as_ref().expect("cut");
        assert_eq!(cut.reason, StopReason::Operator);
        assert_eq!(cut.sent_before_stop, 4 * CHUNK as u64, "{r:?}");
        assert_eq!(r.streaming.written, 4 * CHUNK as u64);
        assert_eq!(r.streaming.ended, r.stop_at, "cut at the stop's instant");
        assert_eq!(r.sink_bytes_later, 4 * CHUNK as u64, "{r:?}");
        assert!(r.sink_bytes_at_stop <= r.sink_bytes_later);
        // The waiting sender was woken by the stop itself.
        let cut2 = r.waiting.interrupted.as_ref().expect("cut");
        assert_eq!(cut2.sent_before_stop, CHUNK as u64);
        assert_eq!(r.waiting.ended, r.stop_at);
        assert_eq!(r.sink2_bytes_later, CHUNK as u64);
        // `teapot stop --json` lists both, with what each had sent.
        let mut listed: Vec<(WorkKind, u64)> = r
            .record
            .cancelled
            .iter()
            .map(|c| (c.work.kind, c.sent_before_stop))
            .collect();
        listed.sort_by_key(|(_, n)| *n);
        assert_eq!(
            listed,
            [
                (WorkKind::Send, CHUNK as u64),
                (WorkKind::Replay, 4 * CHUNK as u64)
            ]
        );
        assert_eq!(r.record.generation, r.old_generation + 1);
        // New work after the stop is new: its own generation, its own count,
        // and it reaches the peer without a resume.
        assert_eq!(r.new_generation, r.record.generation);
        assert_eq!(r.after.written, CHUNK as u64);
        assert_eq!(r.sink_bytes_after, 5 * CHUNK as u64);
    }
}

#[test]
fn the_flow_record_tells_bytes_sent_before_the_stop_from_new_sends() {
    let r = operator_stop(7);
    let cut = r.streaming.interrupted.expect("cut");
    let at = datetime!(2030-01-01 00:00:00 UTC);
    let records: Vec<Record> = cut
        .capture_events(at)
        .into_iter()
        .filter_map(|e| e.into_record(FlowId(41)))
        .collect();
    let [Record::Annotate(tag), Record::FlowEnd(end)] = records.as_slice() else {
        panic!("{records:?}");
    };
    assert_eq!(
        tag.change,
        AnnotationChange::AddTag("operator-stopped".to_owned())
    );
    assert_eq!(end.state, FlowState::Interrupted);
    let error = end.error.as_deref().expect("error");
    assert!(
        error.contains("stopped (operator) after 400 originated bytes were sent; not retried"),
        "{error}"
    );
    // The send after the stop is another piece of work: it counts only its
    // own bytes.
    assert_eq!(r.after.written, CHUNK as u64);
    assert_eq!(
        r.after
            .interrupted
            .expect("ended by the last stop")
            .sent_before_stop,
        CHUNK as u64
    );
}

// ---- stop acts while the store writer and the UI are stalled ---------------------------------

#[test]
fn a_stop_acts_while_the_writer_and_the_ui_are_stalled_at_5000_events_a_second() {
    let net = world();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let sink = Arc::new(StallingSink::default());
    sink.stalled.store(true, Ordering::SeqCst);
    let audit = Arc::clone(&sink);
    let run = Lab::new("stop stalled")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(3, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let clock = LabClock::default().shared();
            let (gate, _) = gate_on(&path, &pass_text(UNTIL, false, "stop-lab"), clock.clone());
            let controller = StopController::new(gate.clone(), clock);
            controller.attach_audit(audit);
            // The UI: subscribed to the bus and never reading it.
            let bus = EventBus::new(BusConfig::default(), Counters::shared());
            let ui = bus.subscribe();
            // 5,000 events a second: five every virtual millisecond.
            let flood_stop = Arc::new(ShutdownController::new());
            let mut flood = {
                let bus = bus.clone();
                let stop = Arc::clone(&flood_stop);
                cx.spawn(move |fcx| async move {
                    name_task(&fcx, "flood");
                    let mut published = 0_u64;
                    until_stopped(&stop, async {
                        loop {
                            for _ in 0..5 {
                                bus.publish_engine(EngineEvent::ListenerUp(addr(PROXY)));
                                published += 1;
                            }
                            sleep(fcx.now(), Duration::from_millis(1)).await;
                        }
                    })
                    .await;
                    published
                })
                .expect("flood")
            };
            let mut streaming = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Rule, "map-remote rule"),
                addr(SINK),
                100,
            );
            sleep(cx.now(), Duration::from_millis(500)).await;
            let stop_at = cx.now();
            let record = controller.stop(StopReason::Operator, "teapot stop");
            let streaming = streaming.join(&cx).await.expect("streaming");
            let pending_while_stalled = controller.status().audit_pending;
            sleep(cx.now(), Duration::from_millis(200)).await;
            let bytes = net.handle(addr(SINK)).bytes_received();
            flood_stop.shutdown();
            let published = flood.join(&cx).await.expect("flood");
            drop(ui);
            peers.stop(&cx).await;
            (
                stop_at,
                record,
                streaming,
                pending_while_stalled,
                bytes,
                published,
                controller,
            )
        });
    let (stop_at, record, streaming, pending_while_stalled, bytes, published, controller) =
        run.output;
    assert!(published >= 3_000, "the flood ran ({published} events)");
    let cut = streaming.interrupted.expect("cut");
    // The stop took effect at its own instant: the sender, sleeping between
    // chunks, was woken then, and the peer has only what was written before.
    assert_eq!(streaming.ended, stop_at);
    assert_eq!(cut.sent_before_stop, streaming.written);
    assert_eq!(bytes, streaming.written);
    assert!(
        streaming.written >= 40 * CHUNK as u64,
        "{}",
        streaming.written
    );
    assert_eq!(record.cancelled.len(), 1);
    // The audit row did not wait for the writer: it is kept, and written
    // once the writer takes rows again.
    assert_eq!(pending_while_stalled, 1);
    assert_eq!(sink.rows().len(), 0);
    sink.stalled.store(false, Ordering::SeqCst);
    assert_eq!(controller.status().audit_pending, 0);
    let rows = sink.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].command, "stop");
    assert_eq!(rows[0].client.kind, ClientKind::Engine);
    assert_eq!(rows[0].reason.as_deref(), Some("operator"));
    assert_eq!(
        rows[0].pass.as_ref().map(|p| p.id.as_str()),
        Some("stop-lab")
    );
    drop(dir);
}

// ---- relayed traffic keeps flowing after an operator stop ------------------------------------

async fn get_via_proxy(net: &VirtualNet) -> Option<u16> {
    let mut client = net.client(addr(PROXY)).ok()?;
    client
        .write_all(
            b"GET http://192.0.2.20/ HTTP/1.1\r\nHost: 192.0.2.20\r\nConnection: close\r\n\r\n",
        )
        .await
        .ok()?;
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out);
    text.split(' ').nth(1)?.parse().ok()
}

#[test]
fn after_an_operator_stop_relayed_traffic_flows_and_new_work_needs_no_resume() {
    let net = world();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let watched = net.clone();
    let run = Lab::new("stop relayed")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(5, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let (gate, _) = gate_on(&path, &pass_text(UNTIL, false, "stop-lab"), clock.clone());
            let controller = StopController::new(gate.clone(), clock.clone());
            let ctx = Arc::new(
                ConnContext::new(
                    clock,
                    Arc::new(NoResolver),
                    Arc::new(net.clone()),
                    ConnSettings::new(Duration::from_secs(5), Duration::from_secs(30)),
                )
                .with_relay(RelayParts::new(Arc::new(gate.clone()), vec![addr(PROXY)])),
            );
            let shutdown = Arc::new(ShutdownController::new());
            let mut serve = {
                let ctx = Arc::clone(&ctx);
                let mut rx = shutdown.subscribe();
                cx.spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        ctx,
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("serve")
            };
            let before = get_via_proxy(&net).await;
            let mut job = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Job, "crawl").in_job(JobId(1)),
                addr(SINK),
                100,
            );
            sleep(cx.now(), Duration::from_millis(25)).await;
            let record = controller.stop(StopReason::Operator, "teapot stop");
            let job = job.join(&cx).await.expect("job");
            // The browser's traffic goes on.
            let after = get_via_proxy(&net).await;
            let again = get_via_proxy(&net).await;
            // A new command is accepted at once: new originated work.
            let mut fresh = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Replay, "replay"),
                addr(SINK2),
                2,
            );
            sleep(cx.now(), Duration::from_millis(100)).await;
            let fresh_bytes = net.handle(addr(SINK2)).bytes_received();
            controller.stop(StopReason::Operator, "end of the test");
            let _ = fresh.join(&cx).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve").expect("serve");
            assert!(report.quiescent, "{report:?}");
            drop(ctx);
            peers.stop(&cx).await;
            (before, after, again, record, job, fresh_bytes)
        });
    let (before, after, again, record, job, fresh_bytes) = run.output;
    assert_eq!(before, Some(200));
    assert_eq!(after, Some(200), "relayed traffic flows after the stop");
    assert_eq!(again, Some(200));
    assert_eq!(watched.handle(addr(HTTP)).requests().len(), 3);
    assert_eq!(record.cancelled.len(), 1);
    assert_eq!(job.interrupted.expect("cut").reason, StopReason::Operator);
    assert_eq!(
        fresh_bytes,
        2 * CHUNK as u64,
        "new work reached the peer, no resume"
    );
    drop(dir);
}

// ---- pass stops: revoked, lifted, resumed; the window's end ----------------------------------

#[derive(Debug)]
struct RevokeRun {
    waiting: Sent,
    revoked_at: Time,
    admit_while_revoked: Option<StopReason>,
    resume_while_revoked: Option<StopReason>,
    latched_after_refused_resume: Option<StopReason>,
    resumed: Option<StopReason>,
    sink_before: u64,
    sink_after: u64,
    reasons_seen: Vec<StopReason>,
    audit_reasons: Vec<Option<String>>,
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario in the order it runs; split, its steps lose their order"
)]
fn resume_is_refused_while_revoked_and_lifts_the_stop_once_the_owner_lifts_it() {
    let net = world();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let sink = Arc::new(StallingSink::default());
    let audit = Arc::clone(&sink);
    let run = Lab::new("stop revoked")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(11, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let clock = LabClock::default().shared();
            let (gate, pass) = gate_on(&path, &pass_text(UNTIL, false, "stop-lab"), clock.clone());
            let controller = StopController::new(gate.clone(), clock);
            controller.attach_audit(audit);
            // The engine's two watch tasks, as engine.rs runs them.
            let shutdown = Arc::new(ShutdownController::new());
            let mut gate_watch = {
                let gate = gate.clone();
                let stop = Arc::clone(&shutdown);
                cx.spawn(move |wcx| async move {
                    name_task(&wcx, "pass-watch");
                    until_stopped(
                        &stop,
                        watch::run(&wcx, &gate, RECHECK_PERIOD, |_| ControlFlow::Continue(())),
                    )
                    .await;
                })
                .expect("gate watch")
            };
            let mut stop_watch = {
                let controller = controller.clone();
                let rx = shutdown.subscribe();
                cx.spawn(move |wcx| async move {
                    name_task(&wcx, "stop-watch");
                    teapot_engine::stop::watch(&wcx, &controller, rx).await;
                })
                .expect("stop watch")
            };
            let mut waiting = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Replay, "replay"),
                addr(SINK),
                1,
            );
            sleep(cx.now(), Duration::from_millis(1_200)).await;
            write_pass(&pass, &pass_text(UNTIL, true, "stop-lab"));
            let revoked_at = cx.now();
            // Nothing is called here: the watches find it.
            let waiting = waiting.join(&cx).await.expect("waiting");
            let admit_while_revoked = controller
                .admit(Work::new(WorkKind::Send, "x"))
                .err()
                .map(|e| e.reason);
            let resume_while_revoked = controller.resume().err().map(|e| e.reason);
            let latched_after_refused_resume = controller.latched().map(|l| l.reason);
            // The owner lifts the revocation; no restart.
            write_pass(&pass, &pass_text(UNTIL, false, "stop-lab"));
            let resumed = match controller.resume() {
                Ok(Resumed::Lifted(l)) => Some(l.reason),
                _ => None,
            };
            let sink_before = net.handle(addr(SINK2)).bytes_received();
            let mut replay = spawn_sender(
                &cx,
                &net,
                &gate,
                &controller,
                Work::new(WorkKind::Replay, "replay after resume"),
                addr(SINK2),
                1,
            );
            sleep(cx.now(), Duration::from_millis(50)).await;
            let sink_after = net.handle(addr(SINK2)).bytes_received();
            controller.stop(StopReason::Operator, "end of the test");
            let _ = replay.join(&cx).await;
            shutdown.shutdown();
            gate_watch.join(&cx).await.expect("gate watch");
            stop_watch.join(&cx).await.expect("stop watch");
            peers.stop(&cx).await;
            let reasons_seen = controller
                .status()
                .history
                .iter()
                .map(|r| r.reason)
                .collect();
            RevokeRun {
                waiting,
                revoked_at,
                admit_while_revoked,
                resume_while_revoked,
                latched_after_refused_resume,
                resumed,
                sink_before,
                sink_after,
                reasons_seen,
                audit_reasons: Vec::new(),
            }
        });
    let mut r = run.output;
    r.audit_reasons = sink.rows().iter().map(|row| row.reason.clone()).collect();
    let cut = r
        .waiting
        .interrupted
        .as_ref()
        .expect("cut by the revocation");
    assert_eq!(cut.reason, StopReason::PassRevoked, "{r:?}");
    assert_eq!(cut.sent_before_stop, CHUNK as u64);
    // Found by the one-second re-read and acted on by the stop watch
    // within two periods, with nothing calling in.
    let waited = r.waiting.ended.duration_since(r.revoked_at);
    assert!(waited <= 2 * 1_000_000_000, "{waited} ns");
    assert_eq!(r.admit_while_revoked, Some(StopReason::PassRevoked));
    assert_eq!(r.resume_while_revoked, Some(StopReason::PassRevoked));
    assert_eq!(
        r.latched_after_refused_resume,
        Some(StopReason::PassRevoked)
    );
    assert_eq!(r.resumed, Some(StopReason::PassRevoked));
    assert_eq!(
        r.sink_after - r.sink_before,
        CHUNK as u64,
        "the replay reached the peer"
    );
    assert_eq!(
        r.reasons_seen,
        [StopReason::PassRevoked, StopReason::Operator]
    );
    assert_eq!(
        r.audit_reasons,
        [Some("pass-revoked".to_owned()), Some("operator".to_owned())]
    );
    drop(dir);
}

#[test]
fn a_stop_at_the_end_of_the_window_cannot_be_resumed_even_with_a_later_valid_until() {
    let net = world();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run =
        Lab::new("stop window")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(13, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let clock = LabClock::default().shared();
                let (gate, pass) = gate_on(
                    &path,
                    &pass_text(UNTIL_SOON, false, "stop-lab"),
                    clock.clone(),
                );
                let controller = StopController::new(gate.clone(), clock);
                let start = cx.now();
                // No watch task: the ticket's own timer at `valid_until` ends it.
                let mut waiting = spawn_sender(
                    &cx,
                    &net,
                    &gate,
                    &controller,
                    Work::new(WorkKind::Replay, "replay"),
                    addr(SINK),
                    1,
                );
                let waiting = waiting.join(&cx).await.expect("waiting");
                write_pass(&pass, &pass_text(UNTIL, false, "stop-lab"));
                let resume = controller.resume().err().map(|e| e.reason);
                let latched = controller.latched();
                let admit = controller.admit(Work::new(WorkKind::Send, "x")).err();
                peers.stop(&cx).await;
                (start, waiting, resume, latched, admit)
            });
    let (start, waiting, resume, latched, admit) = run.output;
    let cut = waiting.interrupted.expect("cut at the window's end");
    assert_eq!(cut.reason, StopReason::PassExpired);
    assert_eq!(waiting.ended.duration_since(start), 30 * 1_000_000_000);
    assert_eq!(resume, Some(StopReason::PassExpired));
    let latched = latched.expect("still latched");
    assert_eq!(latched.reason, StopReason::PassExpired);
    assert!(!latched.resumable);
    let admit = admit.expect("refused");
    assert_eq!(admit.reason, StopReason::PassExpired);
    assert!(
        admit.fix_text().contains("proxy start"),
        "{}",
        admit.fix_text()
    );
    drop(dir);
}

// ---- every reason is audited and in status ---------------------------------------------------

/// Every stop reason gives one audit row (command `stop`, client `engine`,
/// `reason` the stop reason) and one status history entry. Pass reasons come
/// from the gate's latch, one gate each; the others are called.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario in the order it runs; split, its steps lose their order"
)]
fn every_stop_reason_is_in_the_audit_log_and_in_status() {
    let base = datetime!(2030-01-01 00:00:00 UTC);
    let mut seen_audit: Vec<String> = Vec::new();
    let mut seen_status: Vec<StopReason> = Vec::new();
    let mut gate_reasons: Vec<Option<&'static str>> = Vec::new();
    // (pass text after the edit (`None`: the file deleted), the clock moved).
    let cases: [(StopReason, Option<String>, Duration); 5] = [
        (
            StopReason::PassRevoked,
            Some(pass_text(UNTIL, true, "stop-lab")),
            Duration::ZERO,
        ),
        (StopReason::PassExpired, None, Duration::from_secs(7_200)),
        (
            StopReason::PassChanged,
            Some(pass_text(UNTIL, false, "another")),
            Duration::ZERO,
        ),
        (StopReason::PassUnreadable, None, Duration::ZERO),
        (
            StopReason::PassInvalid,
            Some("format = 1\nid = \"stop-lab\"\n".to_owned()),
            Duration::ZERO,
        ),
    ];
    for (want, edit, advance) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = ManualClock::new(base);
        let (gate, pass) = gate_on(
            dir.path(),
            &pass_text(UNTIL, false, "stop-lab"),
            clock.shared(),
        );
        let controller = StopController::new(gate.clone(), clock.shared());
        let sink = Arc::new(StallingSink::default());
        controller.attach_audit(Arc::clone(&sink) as Arc<dyn AuditSink>);
        match (&edit, advance.is_zero()) {
            (Some(text), _) => write_pass(&pass, text),
            (None, true) => std::fs::remove_file(&pass).expect("rm"),
            (None, false) => clock.advance(advance),
        }
        let _ = gate.recheck();
        let status = controller.status();
        let latched = status.latched.as_ref().expect("latched");
        assert_eq!(latched.reason, want);
        assert_eq!(status.history.last().map(|r| r.reason), Some(want));
        gate_reasons.push(gate.status().stop_reason);
        let rows = sink.rows();
        assert_eq!(rows.len(), 1, "{want}");
        assert_eq!(rows[0].exit, Exit::Refused);
        assert_eq!(rows[0].client.kind, ClientKind::Engine);
        seen_audit.extend(rows.iter().filter_map(|r| r.reason.clone()));
        seen_status.extend(status.history.iter().map(|r| r.reason));
    }
    // The one-shot and job-scoped reasons.
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = ManualClock::new(base);
    let (gate, _) = gate_on(
        dir.path(),
        &pass_text(UNTIL, false, "stop-lab"),
        clock.shared(),
    );
    let controller = StopController::new(gate, clock.shared());
    let sink = Arc::new(StallingSink::default());
    controller.attach_audit(Arc::clone(&sink) as Arc<dyn AuditSink>);
    let in_job = controller
        .admit(Work::new(WorkKind::Job, "scan").in_job(JobId(9)))
        .expect("admit");
    let other = controller
        .admit(Work::new(WorkKind::Replay, "replay"))
        .expect("admit");
    let ceiling = controller
        .stop_job(
            JobId(9),
            StopReason::CeilingReached,
            "ceiling of job 9 reached",
        )
        .expect("untracked job stop");
    assert_eq!(ceiling.cancelled.len(), 1, "only the job's work");
    assert!(in_job.check().is_err());
    assert!(other.check().is_ok(), "a job-scoped stop leaves other work");
    assert_eq!(ceiling.generation, 0);
    // bn-1woy: a job's time budget, job-scoped like the ceiling.
    let budget = controller
        .stop_job(JobId(9), StopReason::JobBudget, "job 9 ran its time")
        .expect("untracked job stop");
    assert_eq!(budget.generation, 0);
    assert!(other.check().is_ok(), "a job-scoped stop leaves other work");
    controller.stop_job(JobId(9), StopReason::CallerGone, "caller left");
    controller.stop_job(JobId(9), StopReason::EngineStopping, "engine stopping");
    controller.stop(StopReason::WindowEnding, "the window ends in 60 s");
    controller.stop(StopReason::Operator, "teapot stop");
    assert!(other.check().is_err());
    drop((in_job, other));
    let status = controller.status();
    assert!(status.latched.is_none(), "one-shot stops latch nothing");
    assert_eq!(status.in_flight, 0);
    seen_status.extend(status.history.iter().map(|r| r.reason));
    seen_audit.extend(sink.rows().iter().filter_map(|r| r.reason.clone()));
    // bn-1968: `deadline` is one piece of work's own deadline
    // (`Ticket::cut_at`), never a controller stop: no history, no audit row.
    let mut want: Vec<&str> = StopReason::ALL
        .iter()
        .filter(|r| **r != StopReason::Deadline)
        .map(|r| r.as_str())
        .collect();
    want.sort_unstable();
    let mut audited: Vec<&str> = seen_audit.iter().map(String::as_str).collect();
    audited.sort_unstable();
    assert_eq!(audited, want);
    let mut in_status: Vec<&str> = seen_status.iter().map(|r| r.as_str()).collect();
    in_status.sort_unstable();
    assert_eq!(in_status, want);
    assert_eq!(
        gate_reasons,
        [
            Some("pass-revoked"),
            Some("pass-expired"),
            Some("pass-changed"),
            Some("pass-unreadable"),
            Some("pass-invalid")
        ]
    );
}

/// bn-3j26: a passive check call is the engine's own work. A stop ends it
/// (its interrupt callback runs) but the stop's report, `in_flight` and the
/// history list only the operator's work.
#[test]
fn a_stop_ends_internal_work_but_neither_counts_nor_lists_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = ManualClock::new(datetime!(2030-01-01 00:00:00 UTC));
    let (gate, _) = gate_on(
        dir.path(),
        &pass_text(UNTIL, false, "stop-lab"),
        clock.shared(),
    );
    let stop = StopController::new(gate, clock.shared());
    let replay = stop
        .admit(Work::new(WorkKind::Replay, "replay of flow 1"))
        .expect("admitted");
    let call = stop
        .admit(Work::new(WorkKind::Job, "lua job 9 (passive-cookies)").internal())
        .expect("admitted");
    let ended = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&ended);
    call.on_interrupt(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
    assert_eq!(stop.status().in_flight, 1, "the call is not in flight work");

    let record = stop.stop(StopReason::Operator, "stop key");
    assert!(ended.load(Ordering::SeqCst), "the stop still ends the call");
    assert_eq!(record.cancelled.len(), 1, "{:?}", record.cancelled);
    assert_eq!(record.cancelled[0].work.label, "replay of flow 1");
    let listed = serde_json::to_string(&stop.status().history).expect("json");
    assert!(!listed.contains("passive-cookies"), "{listed}");
    drop((replay, call));
}
