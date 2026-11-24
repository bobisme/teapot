//! Streaming path and mid-body cutover on the lab runtime (bn-25s).
//!
//! Every scenario but two runs the production path: the engine's
//! `listener::serve` with the production `Dispatcher`, so the proxy loop
//! (`relay::http1`) applying `relay::streaming`. It runs on a `VirtualNet`
//! listener, in virtual time, and dials a scripted origin through the same
//! net, with the gate in front. Where capture matters, flows are read back
//! from a real store (a capture supervisor in a temporary directory under
//! the target directory).
//!
//! The virtual TCP pipes hold at most 64 KiB each way and push back when
//! full, so a slow reader really slows its writer. Byte counts come from the
//! net's `Counted` ends (what crossed each wire), never from teapot's own
//! report.
//!
//! The early-answer scenarios (bn-22q) have an origin that answers while the
//! engine's write of the upload is blocked on a full pipe, with every
//! timeout set to a day.
//!
//! The two store tests (a slow store, a wedged store) drive
//! `streaming::BodyCapture`, the capture call the proxy loop makes for every
//! capture action, with a scripted sink. The production store's sender has no
//! deterministic way to stall.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use asupersync::types::Time;
use teapot_core::codec::event::Event;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::flow::{
    Completeness, Delivery, Destination, FlowId, FlowState, Origin, Provenance, Scheme,
};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::capture::flow::{FlowCapture, Marks};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::{Counters, CountersSnapshot};
use teapot_engine::pipeline::capture::{
    BodyRecord, CaptureCounters, CaptureCounts, CaptureEvent, FlowFinal, RecordSink, SinkClosed,
};
use teapot_engine::pipeline::driver::BODY_STAGES_SKIPPED_TAG;
use teapot_engine::pipeline::headers_phase::BodyLimits;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::streaming::{BodyCapture, StreamSettings};
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::stream::{read_some, write_all};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{Peer, PeerConn};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{ConnInfo, Initiator, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::queue::CommitMark;
use teapot_store::record::{BodyContent, FlowStart, MessageKind, Record};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

/// Bytes a virtual TCP pipe holds each way before a write waits.
const PIPE: u64 = 64 * 1024;
/// Bytes the client watch may read ahead while the engine waits on the
/// server (`ConnSettings::max_pipelined`).
const READ_AHEAD: u64 = 64 * 1024;
/// The capture copies kept by the scripted sink, per message.
const KEEP: usize = 4 << 20;
const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

/// Byte `i` of a test body: a pattern with no short period, so a lost,
/// duplicated or reordered piece shows.
const fn pat(i: u64, salt: u8) -> u8 {
    let x = i.wrapping_mul(2_654_435_761) ^ (i >> 7);
    x.to_le_bytes()[0] ^ salt
}

fn body(len: u64, salt: u8) -> Vec<u8> {
    (0..len).map(|i| pat(i, salt)).collect()
}

const fn secs(d: u64) -> Duration {
    Duration::from_secs(d)
}

const fn since(start: Time, now: Time) -> Duration {
    Duration::from_nanos(now.as_nanos().saturating_sub(start.as_nanos()))
}

// ----- the store -----------------------------------------------------------------

/// A project in a temporary directory under the target directory (not the
/// small `/tmp`) with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("streaming-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 512 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer (every record committed) and reads every flow.
    fn flows(&mut self) -> Vec<FlowRow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let mut flows = conn
            .prepare("SELECT id, state, status FROM flows ORDER BY id")
            .expect("prepare");
        let rows: Vec<(i64, String, Option<i64>)> = flows
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut messages = conn
            .prepare(
                "SELECT kind, body_captured, body_observed, body_completeness, body_delivery, \
                 body_stream_from FROM messages WHERE flow_id = ?1 ORDER BY id",
            )
            .expect("prepare");
        let mut tags = conn
            .prepare("SELECT tag FROM flow_tags WHERE flow_id = ?1 ORDER BY tag")
            .expect("prepare");
        rows.into_iter()
            .map(|(id, state, status)| FlowRow {
                state,
                status,
                messages: messages
                    .query_map([id], |r| {
                        Ok(MsgRow {
                            kind: r.get(0)?,
                            captured: r.get(1)?,
                            observed: r.get(2)?,
                            completeness: r.get(3)?,
                            delivery: r.get(4)?,
                            from: r.get(5)?,
                        })
                    })
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows"),
                tags: tags
                    .query_map([id], |r| r.get(0))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows"),
            })
            .collect()
    }
}

/// One message's body as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MsgRow {
    kind: String,
    captured: Option<i64>,
    observed: Option<i64>,
    completeness: Option<String>,
    delivery: Option<String>,
    from: Option<i64>,
}

/// One flow as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRow {
    state: String,
    status: Option<i64>,
    messages: Vec<MsgRow>,
    tags: Vec<String>,
}

const KINDS: [&str; 4] = ["request", "request_sent", "response", "response_sent"];

impl FlowRow {
    fn msg(&self, kind: &str) -> &MsgRow {
        self.messages
            .iter()
            .find(|m| m.kind == kind)
            .unwrap_or_else(|| panic!("no {kind} message in {self:?}"))
    }
}

fn len_i64(n: u64) -> Option<i64> {
    Some(i64::try_from(n).expect("small"))
}

// ----- the proxy -------------------------------------------------------------------

#[derive(Clone)]
struct Setup {
    streaming: StreamSettings,
    relay: RelayTimeouts,
    /// The client side's idle timeout (keep-alive, request body reads,
    /// writes to the client).
    idle: Duration,
    store: bool,
    workers: usize,
    max_steps: u64,
    trace: usize,
    /// Faults on the origin's end of every connection.
    origin_plan: Option<FaultPlan>,
    /// TLS: teapot's CA in the minter slot (interception) and the origins'
    /// CA trusted upstream (bn-22q).
    pki: Option<Pki>,
}

/// teapot's CA and the origins' CA, made outside any task.
#[derive(Clone)]
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    fn new(seed: u64) -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(seed, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(seed + 1, clock).expect("origin pki"),
        }
    }
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            streaming: StreamSettings::default(),
            relay: RelayTimeouts {
                upstream_response: secs(60),
                upstream_idle: secs(60),
                capture_give_up: secs(30),
            },
            idle: secs(60),
            store: true,
            workers: 1,
            max_steps: 20_000_000,
            trace: 1 << 16,
            origin_plan: None,
            pki: None,
        }
    }
}

/// What a scenario gave.
struct Outcome<T> {
    client: T,
    counters: CountersSnapshot,
    capture: CaptureCounts,
    flows: Vec<FlowRow>,
    /// The origin's connections.
    origin: Vec<ConnInfo>,
}

/// What the lab run of a scenario returns.
type Ran<T> = (T, CountersSnapshot, Vec<ConnInfo>);

/// Runs the engine on a fresh net with the origin `origin` (built with the
/// net, so it can look at the engine's counters), drives `client` against
/// it, then shuts the engine down; asserts the listener stopped quiescent.
fn scenario<T, P, F, Fut>(name: &str, seed: u64, setup: Setup, origin: P, client: F) -> Outcome<T>
where
    T: Send + 'static,
    P: FnOnce(&VirtualNet) -> Peer + Send + 'static,
    F: FnOnce(Cx, NetStream, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let mut store = setup.store.then(Store::start);
    let handle = store.as_ref().map(Store::handle);
    let capture = Arc::new(CaptureCounters::default());
    let run = scenario_run(
        name,
        seed,
        setup,
        handle,
        Arc::clone(&capture),
        origin,
        client,
    );
    let (client, counters, origin) = run.output;
    let flows = store.as_mut().map_or_else(Vec::new, Store::flows);
    Outcome {
        client,
        counters,
        capture: capture.counts(),
        flows,
        origin,
    }
}

/// [`scenario`]'s lab run, with the lab's report (for the seed loop).
#[allow(
    clippy::needless_pass_by_value,
    reason = "the setup moves into the lab task"
)]
fn scenario_run<T, P, F, Fut>(
    name: &str,
    seed: u64,
    setup: Setup,
    handle: Option<CaptureHandle>,
    capture: Arc<CaptureCounters>,
    origin: P,
    client: F,
) -> LabRun<Ran<T>>
where
    T: Send + 'static,
    P: FnOnce(&VirtualNet) -> Peer + Send + 'static,
    F: FnOnce(Cx, NetStream, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    Lab::new(name)
        .workers(setup.workers)
        .max_steps(setup.max_steps)
        .trace_capacity(setup.trace)
        .run(seed, move |cx| async move {
            let net = VirtualNet::new();
            net.peer(addr(ORIGIN), origin(&net));
            if let Some(plan) = &setup.origin_plan {
                net.fault_peer(addr(ORIGIN), plan.clone());
            }
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
            let tls = setup.pki.as_ref().map(|pki| {
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
                )
                .expect("upstream tls")
            });
            let minter = Arc::new(setup.pki.as_ref().map_or_else(MinterSlot::default, |pki| {
                MinterSlot::new(pki.teapot.minter())
            }));
            let ctx = ConnContext {
                minter,
                capture: handle,
                capture_counters: capture,
                relay: setup.relay,
                streaming: setup.streaming.clone(),
                ..ConnContext::new(
                    clock,
                    Arc::new(NoResolver),
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: secs(10),
                        ..ConnSettings::new(secs(30), setup.idle)
                    },
                )
            }
            .with_relay(RelayParts {
                tls,
                ..RelayParts::new(gate, vec![addr(PROXY)])
            });
            let counters = Arc::clone(&ctx.counters);
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        Arc::new(ctx),
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let stream = net.client(addr(PROXY)).expect("client");
            let out = client(cx.clone(), stream, net.clone()).await;
            // Let connections the client left end by themselves first.
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            assert_eq!(report.stragglers, 0);
            peers.stop(&cx).await;
            (
                out,
                counters.snapshot(),
                net.handle(addr(ORIGIN)).connections(),
            )
        })
}

/// What the engine's two ends have moved so far: (read from the server,
/// written to the client, read from the client, written to the server).
fn engine_counts(net: &VirtualNet) -> (u64, u64, u64, u64) {
    let mut counts = (0, 0, 0, 0);
    for conn in net.connections() {
        match conn.initiator {
            Initiator::Engine => {
                counts.0 += conn.near.bytes_in;
                counts.3 += conn.near.bytes_out;
            }
            Initiator::Client => {
                counts.1 += conn.far.bytes_out;
                counts.2 += conn.far.bytes_in;
            }
        }
    }
    counts
}

#[derive(Debug)]
struct WantsBodies;

impl Stage for WantsBodies {
    fn name(&self) -> &'static str {
        "wants-bodies"
    }

    fn wants_request_body(&self) -> bool {
        true
    }

    fn wants_response_body(&self) -> bool {
        true
    }
}

fn wants_bodies() -> Stages {
    Stages::new(vec![(
        StageSlot::Rules,
        Arc::new(WantsBodies) as Arc<dyn Stage>,
    )])
}

// ----- reading and writing messages on the test side -------------------------------

/// How a message read by a test peer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MsgEnd {
    /// Its framing said it was complete.
    Complete,
    /// The other side closed before the end (an honest cut).
    Interrupted,
    /// The framing broke.
    Malformed,
    /// The other side closed with no message at all.
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Msg {
    statuses: Vec<u16>,
    head: Vec<u8>,
    body_len: u64,
    end: MsgEnd,
}

/// Reads one message (and any interim heads before it) with the codec,
/// handing each body piece to `on_body`.
async fn read_msg<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut reader: MessageReader,
    pending: &mut Vec<u8>,
    on_body: &mut (dyn FnMut(u64, &[u8]) + Send),
) -> Msg {
    let mut msg = Msg {
        statuses: Vec::new(),
        head: Vec::new(),
        body_len: 0,
        end: MsgEnd::Nothing,
    };
    let mut buf = vec![0_u8; 8191];
    let mut closed = false;
    loop {
        let event = match reader.feed(pending) {
            Step::Event {
                event, consumed, ..
            } => {
                pending.drain(..consumed);
                event
            }
            Step::NeedMore if pending.is_empty() && closed => match reader.close() {
                Some(event) => event,
                None => return msg,
            },
            Step::NeedMore if pending.is_empty() => {
                match read_some(stream, &mut buf).await {
                    Ok(0) | Err(_) => closed = true,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                }
                continue;
            }
            Step::NeedMore => {
                pending.clear();
                continue;
            }
            Step::Paused { .. } | Step::Stopped { .. } => return msg,
        };
        match event {
            Event::Head(head) => {
                if let Some(line) = head.start.status_line() {
                    msg.statuses.push(line.status);
                }
                msg.head.clone_from(&head.raw);
            }
            Event::BodyChunk(data) => {
                on_body(msg.body_len, &data);
                msg.body_len += data.len() as u64;
            }
            Event::End(_) => {
                if msg.statuses.last().is_none_or(|s| *s >= 200) {
                    msg.end = MsgEnd::Complete;
                    return msg;
                }
            }
            Event::Interrupted(_) => {
                msg.end = MsgEnd::Interrupted;
                return msg;
            }
            Event::Malformed(_) | Event::HeadOverLimit(_) => {
                msg.end = MsgEnd::Malformed;
                return msg;
            }
            _ => {}
        }
    }
}

/// Checks body bytes against the pattern; counts mismatches.
fn checker(salt: u8, bad: Arc<Mutex<u64>>) -> impl FnMut(u64, &[u8]) + Send {
    move |offset, data| {
        let wrong = data
            .iter()
            .enumerate()
            .filter(|(i, b)| **b != pat(offset + *i as u64, salt))
            .count() as u64;
        if wrong > 0 {
            *bad.lock().unwrap_or_else(PoisonError::into_inner) += wrong;
        }
    }
}

/// Writes `len` pattern bytes in pieces of `step`, chunked or not.
async fn write_body<S: AsyncWrite + Unpin>(
    stream: &mut S,
    len: u64,
    salt: u8,
    step: usize,
    chunked: bool,
) -> io::Result<()> {
    let mut offset = 0;
    let mut piece = Vec::with_capacity(step + 32);
    while offset < len {
        let n = (len - offset).min(step as u64);
        piece.clear();
        if chunked {
            piece.extend_from_slice(format!("{n:x}\r\n").as_bytes());
        }
        piece.extend((offset..offset + n).map(|i| pat(i, salt)));
        if chunked {
            piece.extend_from_slice(b"\r\n");
        }
        write_all(stream, &piece).await?;
        offset += n;
    }
    if chunked {
        write_all(stream, b"0\r\n\r\n").await?;
    }
    Ok(())
}

/// Reads until the other side closes; the bytes are dropped.
async fn drain<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut sink = [0_u8; 512];
    while matches!(read_some(stream, &mut sink).await, Ok(n) if n > 0) {}
}

/// An origin that reads one request (checking its body against
/// [`REQ_SALT`]) and answers with `head` and a pattern body of `len` bytes.
fn origin(head: String, len: u64, chunked: bool, step: usize) -> (Peer, Arc<Mutex<Option<Msg>>>) {
    let seen: Arc<Mutex<Option<Msg>>> = Arc::default();
    let task_seen = Arc::clone(&seen);
    let peer = Peer::handler(move |_cx, conn: PeerConn| {
        let head = head.clone();
        let seen = Arc::clone(&task_seen);
        async move {
            let mut stream = conn.stream;
            let mut pending = Vec::new();
            let bad = Arc::new(Mutex::new(0));
            let mut check = checker(REQ_SALT, Arc::clone(&bad));
            let msg = read_msg(
                &mut stream,
                MessageReader::requests(Limits::default()),
                &mut pending,
                &mut check,
            )
            .await;
            assert_eq!(*bad.lock().expect("lock"), 0, "request body differs");
            *seen.lock().expect("lock") = Some(msg);
            if write_all(&mut stream, head.as_bytes()).await.is_ok() {
                let _ = write_body(&mut stream, len, RESP_SALT, step, chunked).await;
            }
            // Hold the connection until the engine closes it.
            drain(&mut stream).await;
        }
    });
    (peer, seen)
}

const REQ_SALT: u8 = 0x5a;
const RESP_SALT: u8 = 0xc3;

/// A client that sends `request` and reads the response, checking its body.
async fn get(stream: &mut NetStream, request: &[u8], method: &[u8]) -> (Msg, u64) {
    write_all(stream, request).await.expect("request");
    let bad = Arc::new(Mutex::new(0));
    let mut check = checker(RESP_SALT, Arc::clone(&bad));
    let mut pending = Vec::new();
    let msg = read_msg(
        stream,
        MessageReader::responses(method, Limits::default()),
        &mut pending,
        &mut check,
    )
    .await;
    let bad = *bad.lock().expect("lock");
    (msg, bad)
}

fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    text.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// The response head the origin writes in the backpressure tests.
fn ok_head(len: u64) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n")
}

const fn get_request() -> &'static [u8] {
    b"GET http://192.0.2.10/r HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n"
}

// ----- byte-exact relay ---------------------------------------------------------------

#[test]
fn large_bodies_are_relayed_byte_exact_both_ways_with_odd_pieces() {
    for (piece, step, chunked) in [
        (997, 1_009, true),
        (4_099, 3_001, false),
        (65_537, 7_919, true),
    ] {
        let len: u64 = (3 << 20) + 17;
        let mut setup = Setup::default();
        setup.streaming.piece = piece;
        let framing = if chunked {
            "Transfer-Encoding: chunked".to_owned()
        } else {
            format!("Content-Length: {len}")
        };
        let resp_head = format!("HTTP/1.1 200 OK\r\n{framing}\r\n\r\n");
        let seen = Arc::new(Mutex::new(None));
        let origin_seen = Arc::clone(&seen);
        let out = scenario(
            "streaming-byte-exact",
            1,
            setup,
            move |_| {
                let (peer, seen) = origin(resp_head, len, chunked, step);
                *origin_seen.lock().expect("lock") = Some(seen);
                peer
            },
            move |_cx, mut stream, _| async move {
                let head = format!(
                    "POST http://192.0.2.10/up HTTP/1.1\r\nHost: 192.0.2.10\r\n{framing}\r\n\r\n"
                );
                write_all(&mut stream, head.as_bytes()).await.expect("head");
                write_body(&mut stream, len, REQ_SALT, step, chunked)
                    .await
                    .expect("body");
                get(&mut stream, b"", b"POST").await
            },
        );
        let seen = seen.lock().expect("lock").take().expect("origin");
        let seen = seen.lock().expect("lock").clone().expect("a request");
        let (msg, bad) = out.client;
        assert_eq!(
            (seen.end, seen.body_len),
            (MsgEnd::Complete, len),
            "upload {piece}"
        );
        assert_eq!((msg.end, msg.body_len, bad), (MsgEnd::Complete, len, 0));
        assert_eq!(out.counters.flows.completed, 1);
        let flow = &out.flows[0];
        assert_eq!(flow.state, "complete");
        // Captured whole, as relayed, streamed from the start.
        for kind in KINDS {
            let m = flow.msg(kind);
            assert_eq!(m.captured, len_i64(len), "{kind}");
            assert_eq!(m.observed, len_i64(len), "{kind}");
            assert_eq!(m.completeness.as_deref(), Some("complete"), "{kind}");
            assert_eq!(
                (m.delivery.as_deref(), m.from),
                (Some("streamed"), Some(0)),
                "{kind}"
            );
        }
    }
}

// ----- backpressure ------------------------------------------------------------------

#[test]
fn a_stalled_client_holds_at_most_one_piece_in_flight_and_slows_the_server() {
    let piece = 16_384;
    let len: u64 = 8 << 20;
    let mut setup = Setup::default();
    setup.streaming.piece = piece;
    let head = ok_head(len);
    let head_in = head.len() as u64;
    let out = scenario(
        "streaming-stalled-client",
        2,
        setup,
        move |_| origin(head, len, false, 32_768).0,
        move |cx, mut stream, net| async move {
            write_all(
                &mut stream,
                b"GET http://192.0.2.10/big HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n",
            )
            .await
            .expect("request");
            // Read nothing for 30 virtual seconds (under the 60 s idle
            // timeout), then look at what the engine holds.
            sleep(cx.now(), secs(30)).await;
            let stalled = engine_counts(&net);
            let (msg, bad) = get(&mut stream, b"", b"GET").await;
            (stalled, msg, bad)
        },
    );
    let ((up_in, client_out, _, _), msg, bad) = out.client;
    assert_eq!((msg.end, msg.body_len, bad), (MsgEnd::Complete, len, 0));
    let head_out = msg.head.len() as u64;
    let in_flight = (up_in - head_in) - (client_out - head_out);
    assert!(
        in_flight <= piece as u64,
        "held {in_flight} body bytes, piece {piece}"
    );
    // The server was slowed: it got only as far as the pipes and one piece.
    assert_eq!(out.origin[0].far.bytes_out, head_in + len, "finished later");
    assert!(
        up_in <= head_in + 2 * PIPE + piece as u64,
        "the engine read {up_in} bytes from the server while the client read nothing"
    );
    assert_eq!(out.flows[0].state, "complete");
}

/// Counts at the moment the origin looked: (the test client's bytes out,
/// the engine's counts).
type Stalled = Arc<Mutex<Option<(u64, (u64, u64, u64, u64))>>>;

#[test]
fn a_stalled_server_slows_the_client_upload() {
    let piece = 16_384;
    let len: u64 = 8 << 20;
    let mut setup = Setup::default();
    setup.streaming.piece = piece;
    let head = format!(
        "PUT http://192.0.2.10/up HTTP/1.1\r\nHost: 192.0.2.10\r\nContent-Length: {len}\r\n\r\n"
    );
    let head_in = head.len() as u64;
    let stalled = Stalled::default();
    let peer_stalled = Arc::clone(&stalled);
    let out = scenario(
        "streaming-stalled-server",
        3,
        setup,
        move |net| {
            let net = net.clone();
            Peer::handler(move |cx, conn: PeerConn| {
                let net = net.clone();
                let stalled = Arc::clone(&peer_stalled);
                async move {
                    let mut stream = conn.stream;
                    // Read the head byte by byte, then no body for 30 s.
                    let mut pending = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !pending.ends_with(b"\r\n\r\n") {
                        if !matches!(read_some(&mut stream, &mut byte).await, Ok(1)) {
                            return;
                        }
                        pending.push(byte[0]);
                    }
                    sleep(cx.now(), secs(30)).await;
                    let client_sent = net
                        .connections()
                        .iter()
                        .filter(|c| c.initiator == Initiator::Client)
                        .map(|c| c.near.bytes_out)
                        .sum();
                    *stalled.lock().expect("lock") = Some((client_sent, engine_counts(&net)));
                    let bad = Arc::new(Mutex::new(0));
                    let mut check = checker(REQ_SALT, Arc::clone(&bad));
                    let reader = MessageReader::requests(Limits::default());
                    let msg = read_msg(&mut stream, reader, &mut pending, &mut check).await;
                    assert_eq!((msg.end, msg.body_len), (MsgEnd::Complete, len));
                    assert_eq!(*bad.lock().expect("lock"), 0, "upload differs");
                    let _ = write_all(&mut stream, b"HTTP/1.1 204 No Content\r\n\r\n").await;
                    drain(&mut stream).await;
                }
            })
        },
        move |_cx, mut stream, _| async move {
            write_all(&mut stream, head.as_bytes()).await.expect("head");
            write_body(&mut stream, len, REQ_SALT, 4_096, false)
                .await
                .expect("body");
            get(&mut stream, b"", b"PUT").await
        },
    );
    assert_eq!(out.client.0.statuses, vec![204]);
    assert_eq!(out.flows[0].state, "complete");
    let (client_sent, (_, _, engine_in, engine_out)) =
        stalled.lock().expect("lock").expect("the origin looked");
    let head_out = out.origin[0].far.bytes_in - len;
    let in_flight = (engine_in - head_in) - (engine_out - head_out);
    // One piece, plus what the client watch may read ahead while the
    // engine waits on the stalled server.
    assert!(
        in_flight <= piece as u64 + READ_AHEAD,
        "held {in_flight} body bytes, piece {piece}"
    );
    // The client was held back: its body fits in the two pipes, the read
    // ahead and the engine's piece.
    assert!(
        client_sent - head_in <= 2 * PIPE + READ_AHEAD + piece as u64,
        "the client wrote {} body bytes into a stalled server",
        client_sent - head_in
    );
}

// ----- bounded memory over a 1 GiB body -------------------------------------------

/// Period of the fast pattern of the 1 GiB test: a prime, so no piece size
/// lines up with it.
const PERIOD: usize = 1_048_573;

fn period_block(salt: u8) -> Arc<Vec<u8>> {
    Arc::new(
        (0..PERIOD as u64 * 2)
            .map(|i| pat(i % PERIOD as u64, salt))
            .collect(),
    )
}

/// Where byte `offset` of the 1 GiB body sits in its period block.
fn in_period(offset: u64) -> usize {
    usize::try_from(offset % PERIOD as u64).expect("below the period")
}

/// The 1 GiB origin: reads the request, writes `head`, then the body in
/// 256 KiB writes from `block`.
fn gib_origin(head: String, len: u64, block: Arc<Vec<u8>>) -> Peer {
    Peer::handler(move |_cx, conn: PeerConn| {
        let head = head.clone();
        let block = Arc::clone(&block);
        async move {
            let mut stream = conn.stream;
            let mut pending = Vec::new();
            let _ = read_msg(
                &mut stream,
                MessageReader::requests(Limits::default()),
                &mut pending,
                &mut |_, _| {},
            )
            .await;
            if write_all(&mut stream, head.as_bytes()).await.is_err() {
                return;
            }
            let mut offset = 0_u64;
            while offset < len {
                let at = in_period(offset);
                let n = usize::try_from((len - offset).min(262_144)).expect("small");
                if write_all(&mut stream, &block[at..at + n]).await.is_err() {
                    return;
                }
                offset += n as u64;
            }
            drain(&mut stream).await;
        }
    })
}

#[test]
fn a_one_gib_download_is_relayed_in_bounded_memory() {
    let piece = 65_536;
    let len: u64 = 1 << 30;
    let mut setup = Setup::default();
    setup.streaming.piece = piece;
    setup.max_steps = 400_000_000;
    setup.trace = 1 << 18;
    let head = ok_head(len);
    let head_in = head.len() as u64;
    let block = period_block(RESP_SALT);
    let origin_block = Arc::clone(&block);
    let out = scenario(
        "streaming-one-gib",
        4,
        setup,
        move |_| gib_origin(head, len, origin_block),
        move |_cx, mut stream, net| async move {
            write_all(
                &mut stream,
                b"GET http://192.0.2.10/huge HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n",
            )
            .await
            .expect("request");
            let mut bad = 0_u64;
            let mut max_raw = 0_i128;
            let mut pieces = 0_u64;
            let mut pending = Vec::new();
            let msg = read_msg(
                &mut stream,
                MessageReader::responses(b"GET", Limits::default()),
                &mut pending,
                &mut |offset, data| {
                    let at = in_period(offset);
                    if data != &block[at..at + data.len()] {
                        bad += 1;
                    }
                    // Sampled: a snapshot of the net copies its byte logs.
                    pieces += 1;
                    if pieces % 64 == 1 {
                        let (up_in, client_out, _, _) = engine_counts(&net);
                        max_raw = max_raw.max(i128::from(up_in) - i128::from(client_out));
                    }
                },
            )
            .await;
            (msg, bad, max_raw, pieces)
        },
    );
    let (msg, bad, max_raw, pieces) = out.client;
    assert_eq!((msg.end, msg.body_len, bad), (MsgEnd::Complete, len, 0));
    assert!(pieces > 1_000, "only {pieces} pieces: too few samples");
    let head_out = i128::from(msg.head.len() as u64);
    let in_flight = max_raw - i128::from(head_in) + head_out;
    assert!(
        in_flight <= i128::from(piece as u64),
        "held up to {in_flight} body bytes, piece {piece}"
    );
    // The capture cap (20 MiB) truncated the record, not the relay; the
    // store kept up, so no capture wait gave up.
    assert_eq!((out.capture.gave_up, out.capture.truncated), (0, 0));
    let cap = BodyLimits::default().capture_cap;
    let flow = &out.flows[0];
    assert_eq!(flow.state, "complete");
    for kind in ["response", "response_sent"] {
        let m = flow.msg(kind);
        assert_eq!(m.captured, len_i64(cap), "{kind}");
        assert_eq!(m.observed, len_i64(len), "{kind}");
        assert_eq!(m.completeness.as_deref(), Some("truncated"), "{kind}");
    }
}

// ----- the cutover -------------------------------------------------------------------

/// One exchange of `n` body bytes each way through a buffering stage, with
/// the given buffer limit: the outcome and what the origin read.
fn run_cutover(
    limit: u64,
    piece: usize,
    n: u64,
    chunked: bool,
    step: usize,
) -> (Outcome<(Msg, u64)>, Msg) {
    let mut setup = Setup::default();
    setup.streaming.limits = BodyLimits {
        buffer_limit: limit,
        capture_cap: 1 << 30,
    };
    setup.streaming.piece = piece;
    setup.streaming.stages = wants_bodies();
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_owned()
    } else {
        format!("Content-Length: {n}")
    };
    let resp_head = format!("HTTP/1.1 200 OK\r\n{framing}\r\n\r\n");
    let seen = Arc::new(Mutex::new(None));
    let origin_seen = Arc::clone(&seen);
    let out = scenario(
        "streaming-cutover",
        5,
        setup,
        move |_| {
            let (peer, seen) = origin(resp_head, n, chunked, step);
            *origin_seen.lock().expect("lock") = Some(seen);
            peer
        },
        move |_cx, mut stream, _| async move {
            let head = format!(
                "POST http://192.0.2.10/c HTTP/1.1\r\nHost: 192.0.2.10\r\n{framing}\r\n\r\n"
            );
            write_all(&mut stream, head.as_bytes()).await.expect("head");
            write_body(&mut stream, n, REQ_SALT, step, chunked)
                .await
                .expect("body");
            get(&mut stream, b"", b"POST").await
        },
    );
    let seen = seen.lock().expect("lock").take().expect("origin");
    let seen = seen.lock().expect("lock").clone().expect("a request");
    (out, seen)
}

#[test]
fn the_cutover_is_exact_at_the_buffer_limit_for_both_framings() {
    // A body piece is at most one read, so the switch lands within one
    // piece of the limit.
    const PIECE: usize = 1_000;
    let limit: u64 = 65_536;
    let step = 333;
    for chunked in [false, true] {
        for n in [limit - 1, limit, limit + 1] {
            let (out, seen) = run_cutover(limit, PIECE, n, chunked, step);
            let label = format!("chunked {chunked}, {n} bytes");
            let (msg, bad) = &out.client;
            // Byte-exact both ways, framing valid on both hops.
            assert_eq!((seen.end, seen.body_len), (MsgEnd::Complete, n), "{label}");
            assert_eq!(
                (msg.end, msg.body_len, *bad),
                (MsgEnd::Complete, n, 0),
                "{label}"
            );
            if chunked && n > limit {
                assert_eq!(
                    header_value(&msg.head, "transfer-encoding").as_deref(),
                    Some("chunked"),
                    "{label}: re-chunked after the switch"
                );
                assert_eq!(header_value(&seen.head, "content-length"), None, "{label}");
            } else {
                // A buffered body is written with its length.
                let length = Some(n.to_string());
                assert_eq!(header_value(&msg.head, "content-length"), length, "{label}");
                assert_eq!(
                    header_value(&seen.head, "content-length"),
                    length,
                    "{label}"
                );
            }
            let flow = &out.flows[0];
            assert_eq!(flow.state, "complete", "{label}");
            for kind in KINDS {
                let m = flow.msg(kind);
                assert_eq!(m.observed, len_i64(n), "{label} {kind}");
                // The prefix was flushed first: every byte captured once.
                assert_eq!(m.captured, len_i64(n), "{label} {kind}");
                assert_eq!(
                    m.completeness.as_deref(),
                    Some("complete"),
                    "{label} {kind}"
                );
                let streamed_from = (m.delivery.as_deref() == Some("streamed")).then_some(m.from);
                match (n > limit, chunked) {
                    (false, _) => {
                        assert_eq!(m.delivery.as_deref(), Some("buffered"), "{label} {kind}");
                    }
                    // Declared over the limit: streamed from the start.
                    (true, false) => assert_eq!(streamed_from, Some(Some(0)), "{label} {kind}"),
                    // Grown past it: switched where the limit was passed.
                    (true, true) => {
                        let from = streamed_from.flatten().expect("streamed");
                        let from = u64::try_from(from).expect("offset");
                        assert!(
                            from <= limit && from + PIECE as u64 > limit,
                            "{label} {kind}: switched at {from}"
                        );
                    }
                }
            }
            let tagged = flow.tags.iter().any(|t| t == BODY_STAGES_SKIPPED_TAG);
            assert_eq!(tagged, n > limit, "{label}: the skipped-stages tag");
        }
    }
}

// ----- capture beside the relay ----------------------------------------------------------

#[test]
fn the_capture_cap_truncates_the_record_and_never_the_relay() {
    let len: u64 = 300_001;
    let cap: u64 = 100_000;
    let mut setup = Setup::default();
    setup.streaming.limits.capture_cap = cap;
    let out = scenario(
        "streaming-capture-cap",
        6,
        setup,
        move |_| origin(ok_head(len), len, false, 7_001).0,
        |_cx, mut stream, _| async move { get(&mut stream, get_request(), b"GET").await },
    );
    assert_eq!(
        (out.client.0.end, out.client.0.body_len, out.client.1),
        (MsgEnd::Complete, len, 0)
    );
    let flow = &out.flows[0];
    assert_eq!(flow.state, "complete");
    for kind in ["response", "response_sent"] {
        let m = flow.msg(kind);
        assert_eq!(m.captured, len_i64(cap), "{kind}");
        assert_eq!(m.observed, len_i64(len), "{kind}");
        assert_eq!(m.completeness.as_deref(), Some("truncated"), "{kind}");
    }
}

/// How the scripted sink misbehaves.
#[derive(Debug, Clone, Copy)]
enum Slow {
    /// The `at`-th body chunk record waits `wait`; everything else is taken
    /// at once.
    Once { at: usize, wait: Duration },
    /// From the `at`-th body chunk record on, nothing is ever taken.
    WedgedFrom { at: usize },
}

#[derive(Debug, Default)]
struct SinkLog {
    kept: Vec<u8>,
    chunk_records: usize,
    bodies: Vec<teapot_store::record::BodyEnd>,
    end: Option<FlowState>,
    wedged: bool,
}

/// A store whose queue is slow or wedged on cue.
#[derive(Clone)]
struct Sink {
    log: Arc<Mutex<SinkLog>>,
    slow: Slow,
}

impl Sink {
    fn lock(&self) -> std::sync::MutexGuard<'_, SinkLog> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl RecordSink for Sink {
    fn start_flow(&self, _: FlowStart) -> impl Future<Output = Result<FlowId, SinkClosed>> + Send {
        std::future::ready(Ok(FlowId(1)))
    }

    async fn send(&self, record: Record) -> Result<(), SinkClosed> {
        let is_chunk = matches!(record, Record::BodyChunk(_));
        let (n, wedged) = {
            let mut log = self.lock();
            if is_chunk {
                log.chunk_records += 1;
            }
            (log.chunk_records, log.wedged)
        };
        match self.slow {
            Slow::Once { at, wait } if is_chunk && n == at => {
                let now = Cx::current().expect("in a task").now();
                sleep(now, wait).await;
            }
            Slow::WedgedFrom { at } if wedged || (is_chunk && n >= at) => {
                self.lock().wedged = true;
                std::future::pending::<()>().await;
            }
            _ => {}
        }
        let mut log = self.lock();
        match record {
            Record::BodyChunk(chunk) => {
                let room = KEEP.saturating_sub(log.kept.len());
                let take = room.min(chunk.bytes.len());
                log.kept.extend_from_slice(&chunk.bytes[..take]);
            }
            Record::Body(body) => log.bodies.push(*body),
            Record::FlowEnd(end) => log.end = Some(end.state),
            _ => {}
        }
        drop(log);
        Ok(())
    }
}

impl Marks for Sink {
    fn mark(&self) -> Option<CommitMark> {
        None
    }

    fn watch(&self, _: &EventBus) {}
}

/// What one flow of a streamed 1 MiB response gives the capture, in order:
/// the start, 64 pieces of 16 KiB, the body's end and the flow's end.
fn streamed_flow_events() -> Vec<CaptureEvent> {
    let at = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
    let piece = 16_384_u64;
    let mut events = vec![CaptureEvent::Start(Box::new(FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: at,
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "192.0.2.10".to_owned(),
            port: 80,
        }),
        connection: Box::default(),
    }))];
    for i in 0..64 {
        let bytes = (i * piece..(i + 1) * piece)
            .map(|j| pat(j, RESP_SALT))
            .collect();
        events.push(CaptureEvent::Chunk(MessageKind::Response, bytes));
    }
    events.push(CaptureEvent::Body(Box::new(BodyRecord {
        kind: MessageKind::Response,
        content: BodyContent::Chunks,
        observed_len: Some(64 * piece),
        completeness: Completeness::Complete,
        delivery: Delivery::Streamed { from: 0 },
        done_at: Some(at),
        trailers: None,
    })));
    events.push(CaptureEvent::End(FlowFinal {
        state: FlowState::Complete,
        ended_at: at,
        error: None,
    }));
    events
}

/// Records [`streamed_flow_events`] through `BodyCapture` into `sink`, each
/// wait bounded by `wait`: the sink's log, the counts and the virtual time
/// it took.
fn capture_through(name: &str, slow: Slow, wait: Duration) -> (SinkLog, CaptureCounts, Duration) {
    let sink = Sink {
        log: Arc::default(),
        slow,
    };
    let run_sink = sink.clone();
    let counters = Arc::new(CaptureCounters::default());
    let run_counters = Arc::clone(&counters);
    let run = Lab::new(name).run(7, move |cx| async move {
        let bus = EventBus::new(BusConfig::default(), Counters::shared());
        let mut capture = FlowCapture::new(Some(run_sink), run_counters, &bus);
        let mut bodies = BodyCapture::default();
        let start = cx.now();
        for event in streamed_flow_events() {
            bodies
                .record(&mut capture, event, sleep(cx.now(), wait))
                .await;
        }
        since(start, cx.now())
    });
    let log = std::mem::take(&mut *sink.lock());
    (log, counters.counts(), run.output)
}

#[test]
fn a_slow_store_truncates_the_body_capture_and_the_flow_goes_on() {
    let wait = secs(30);
    let (log, counts, took) = capture_through(
        "streaming-slow-store",
        Slow::Once {
            at: 5,
            wait: secs(45),
        },
        wait,
    );
    // One body's capture was cut short at the stalled piece; nothing else
    // was lost.
    assert_eq!((counts.truncated, counts.gave_up, counts.lost), (1, 0, 0));
    assert_eq!(
        log.kept,
        body(4 * 16_384, RESP_SALT),
        "the first four pieces"
    );
    let b = &log.bodies[0];
    assert_eq!(
        (b.completeness, b.observed_len),
        (Completeness::Truncated, Some(1 << 20))
    );
    assert_eq!(log.end, Some(FlowState::Complete));
    // The relay waited the bound once, never the store's whole stall.
    assert_eq!(took, wait);
}

#[test]
fn a_wedged_store_holds_the_capture_only_for_its_bound() {
    let wait = secs(30);
    let (log, counts, took) =
        capture_through("streaming-wedged-store", Slow::WedgedFrom { at: 5 }, wait);
    // The piece's wait gave up (the body truncated), then the body end's
    // wait (capture off for the rest of the flow, which is not waited for).
    assert_eq!((counts.truncated, counts.gave_up), (1, 1));
    assert_eq!(log.kept, body(4 * 16_384, RESP_SALT));
    assert!(log.bodies.is_empty() && log.end.is_none());
    assert_eq!(took, wait * 2);
}

// ----- early ends ---------------------------------------------------------------------

/// An origin that reads the request, writes `bytes`, notes when, then closes
/// (or, with `hold`, keeps the connection open, reading, until the engine
/// closes it).
fn scripted(bytes: &'static [u8], hold: bool, last_write: Arc<Mutex<Option<Time>>>) -> Peer {
    Peer::handler(move |cx, conn: PeerConn| {
        let last_write = Arc::clone(&last_write);
        async move {
            let mut stream = conn.stream;
            let mut pending = Vec::new();
            let _ = read_msg(
                &mut stream,
                MessageReader::requests(Limits::default()),
                &mut pending,
                &mut |_, _| {},
            )
            .await;
            if write_all(&mut stream, bytes).await.is_err() {
                return;
            }
            *last_write.lock().expect("lock") = Some(cx.now());
            if hold {
                drain(&mut stream).await;
            }
        }
    })
}

fn partial(head: &str, body_bytes: &[u8]) -> &'static [u8] {
    let mut v = head.as_bytes().to_vec();
    v.extend_from_slice(body_bytes);
    Vec::leak(v)
}

#[test]
fn a_server_that_closes_mid_body_interrupts_and_never_forges_a_complete_response() {
    let part = body(300, RESP_SALT);
    let mut chunked_part = b"12c\r\n".to_vec();
    chunked_part.extend_from_slice(&part);
    chunked_part.extend_from_slice(b"\r\n");
    let until_close = partial("HTTP/1.1 200 OK\r\n\r\n", &part);
    for (name, bytes, reset) in [
        (
            "content-length",
            partial("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n", &part),
            false,
        ),
        (
            "chunked",
            partial(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                &chunked_part,
            ),
            false,
        ),
        ("until-close reset", until_close, true),
    ] {
        let mut setup = Setup::default();
        if reset {
            // The origin's end resets once its answer is out; the engine
            // reads those bytes, then fails `ConnectionReset`.
            setup.origin_plan = Some(
                FaultPlan::new().write(DirPlan::new().ordered_reset_after(bytes.len() as u64)),
            );
        }
        let out = scenario(
            "streaming-cut-mid-body",
            9,
            setup,
            move |_| scripted(bytes, reset, Arc::default()),
            |_cx, mut stream, _| async move {
                let got = get(&mut stream, get_request(), b"GET").await;
                (got, stream.counters().snapshot())
            },
        );
        let ((msg, bad), client_end) = out.client;
        assert_eq!(bad, 0, "{name}");
        assert_eq!(msg.body_len, 300, "{name}");
        // The client connection was closed with the message unfinished.
        assert!(client_end.eof_at.is_some(), "{name}: client not closed");
        if reset {
            // An until-close body cannot show a cut to the client; the flow
            // does.
            assert_eq!(msg.end, MsgEnd::Complete, "{name}");
        } else {
            assert_eq!(msg.end, MsgEnd::Interrupted, "{name}: looked complete");
        }
        assert!(
            !client_end.received.ends_with(b"0\r\n\r\n"),
            "{name}: a last chunk was forged"
        );
        let flow = &out.flows[0];
        assert_eq!(flow.state, "interrupted", "{name}: {flow:?}");
        let m = flow.msg("response");
        assert_eq!(m.completeness.as_deref(), Some("interrupted"), "{name}");
        assert_eq!(m.observed, len_i64(300), "{name}");
    }
}

#[test]
fn an_until_close_body_that_ends_cleanly_is_complete() {
    let part = body(300, RESP_SALT);
    let bytes = partial("HTTP/1.1 200 OK\r\n\r\n", &part);
    let out = scenario(
        "streaming-until-close",
        10,
        Setup::default(),
        move |_| scripted(bytes, false, Arc::default()),
        |_cx, mut stream, _| async move { get(&mut stream, get_request(), b"GET").await },
    );
    assert_eq!(
        (out.client.0.end, out.client.0.body_len),
        (MsgEnd::Complete, 300)
    );
    assert_eq!(out.flows[0].state, "complete");
    assert_eq!(
        out.flows[0].msg("response").completeness.as_deref(),
        Some("complete")
    );
}

#[test]
fn a_server_reset_before_the_head_is_a_502() {
    let setup = Setup {
        origin_plan: Some(FaultPlan::new().write(DirPlan::new().reset_after(0))),
        ..Setup::default()
    };
    let out = scenario(
        "streaming-reset-before-head",
        11,
        setup,
        move |_| scripted(b"H", true, Arc::default()),
        |_cx, mut stream, _| async move { get(&mut stream, get_request(), b"GET").await },
    );
    assert_eq!(out.client.0.statuses, vec![502]);
    assert_eq!(out.client.0.end, MsgEnd::Complete);
    assert_eq!(out.flows[0].state, "error");
}

#[test]
fn an_early_final_response_stops_the_upload() {
    let len: u64 = 1 << 20;
    let origin_got = Arc::new(Mutex::new(0_u64));
    let peer_got = Arc::clone(&origin_got);
    let out = scenario(
        "streaming-early-response",
        12,
        Setup::default(),
        move |_| {
            Peer::handler(move |_cx, conn: PeerConn| {
                let got = Arc::clone(&peer_got);
                async move {
                    let mut stream = conn.stream;
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if !matches!(read_some(&mut stream, &mut byte).await, Ok(1)) {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let _ = write_all(
                        &mut stream,
                        b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                    let mut sink = vec![0_u8; 8192];
                    while let Ok(n) = read_some(&mut stream, &mut sink).await {
                        if n == 0 {
                            break;
                        }
                        *got.lock().expect("lock") += n as u64;
                    }
                }
            })
        },
        move |_cx, mut stream, _| async move {
            let head = format!(
                "POST http://192.0.2.10/u HTTP/1.1\r\nHost: 192.0.2.10\r\nContent-Length: {len}\r\n\r\n"
            );
            write_all(&mut stream, head.as_bytes()).await.expect("head");
            // The engine stops reading the upload; this write fails then.
            let _ = write_body(&mut stream, len, REQ_SALT, 4_096, false).await;
            get(&mut stream, b"", b"POST").await
        },
    );
    assert_eq!(out.client.0.statuses, vec![413]);
    assert_eq!(out.client.0.end, MsgEnd::Complete);
    let flow = &out.flows[0];
    assert_eq!(flow.status, Some(413));
    assert_eq!(
        flow.msg("request").completeness.as_deref(),
        Some("interrupted"),
        "{flow:?}"
    );
    assert!(
        *origin_got.lock().expect("lock") < len,
        "the whole upload was sent anyway"
    );
}

// ----- an early answer while the upload is blocked (bn-22q) ---------------------------

/// What a client that uploads while it reads saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Upload {
    statuses: Vec<u16>,
    /// The final response's head.
    head: Vec<u8>,
    end: MsgEnd,
    /// When the final response head had arrived whole.
    answered_at: Option<Time>,
    /// Bytes written after the request head.
    wrote: u64,
}

/// Takes the response events in `pending`; true once the final response
/// ended (or broke).
fn take_events(
    reader: &mut MessageReader,
    pending: &mut Vec<u8>,
    up: &mut Upload,
    now: Time,
) -> bool {
    loop {
        match reader.feed(pending) {
            Step::Event {
                event, consumed, ..
            } => {
                pending.drain(..consumed);
                match event {
                    Event::Head(head) => {
                        if let Some(line) = head.start.status_line() {
                            up.statuses.push(line.status);
                            if line.status >= 200 {
                                up.answered_at = Some(now);
                                up.head.clone_from(&head.raw);
                            }
                        }
                    }
                    Event::End(_) if up.answered_at.is_some() => {
                        up.end = MsgEnd::Complete;
                        return true;
                    }
                    Event::Interrupted(_) => {
                        up.end = MsgEnd::Interrupted;
                        return true;
                    }
                    Event::Malformed(_) | Event::HeadOverLimit(_) => {
                        up.end = MsgEnd::Malformed;
                        return true;
                    }
                    _ => {}
                }
            }
            Step::NeedMore => {
                pending.clear();
                return false;
            }
            Step::Paused { .. } | Step::Stopped { .. } => return true,
        }
    }
}

/// The next piece of a `len`-byte pattern body from `offset`, in pieces of
/// 4 KiB, chunked or not; `None` once all of it (and the last chunk) is out.
fn next_piece(offset: &mut u64, len: u64, chunked: bool, last_sent: &mut bool) -> Option<Vec<u8>> {
    if *offset < len {
        let n = (len - *offset).min(4_096);
        let mut piece = Vec::new();
        if chunked {
            piece.extend_from_slice(format!("{n:x}\r\n").as_bytes());
        }
        piece.extend((*offset..*offset + n).map(|i| pat(i, REQ_SALT)));
        if chunked {
            piece.extend_from_slice(b"\r\n");
        }
        *offset += n;
        return Some(piece);
    }
    if chunked && !*last_sent {
        *last_sent = true;
        return Some(b"0\r\n\r\n".to_vec());
    }
    None
}

/// Writes `head`, then a `len`-byte pattern body, while reading the response
/// at the same time (a client that reads while it uploads, as browsers and
/// curl do); returns once the final response ended or the stream did.
async fn upload_reading<S: AsyncRead + AsyncWrite + Unpin>(
    cx: &Cx,
    stream: &mut S,
    head: &[u8],
    len: u64,
    chunked: bool,
) -> Upload {
    write_all(stream, head).await.expect("head");
    let mut reader = MessageReader::responses(b"POST", Limits::default());
    let mut up = Upload {
        statuses: Vec::new(),
        head: Vec::new(),
        end: MsgEnd::Nothing,
        answered_at: None,
        wrote: 0,
    };
    let (mut pending, mut buf) = (Vec::new(), vec![0_u8; 8_192]);
    let (mut piece, mut at) = (Vec::<u8>::new(), 0);
    let (mut offset, mut last_sent, mut writing, mut closed) = (0, false, true, false);
    poll_fn(|task| {
        let mut moved = true;
        while moved {
            moved = false;
            if take_events(&mut reader, &mut pending, &mut up, cx.now()) {
                return Poll::Ready(());
            }
            if closed {
                if let Some(Event::End(_)) = reader.close()
                    && up.answered_at.is_some()
                {
                    up.end = MsgEnd::Complete;
                } else if up.answered_at.is_some() {
                    up.end = MsgEnd::Interrupted;
                }
                return Poll::Ready(());
            }
            let mut rb = ReadBuf::new(&mut buf);
            match Pin::new(&mut *stream).poll_read(task, &mut rb) {
                Poll::Ready(Ok(())) if rb.filled().is_empty() => closed = true,
                Poll::Ready(Ok(())) => pending.extend_from_slice(rb.filled()),
                Poll::Ready(Err(_)) => closed = true,
                Poll::Pending => {}
            }
            moved |= closed || !pending.is_empty();
            if writing && at == piece.len() {
                match next_piece(&mut offset, len, chunked, &mut last_sent) {
                    Some(next) => (piece, at) = (next, 0),
                    None => writing = false,
                }
            }
            if writing {
                match Pin::new(&mut *stream).poll_write(task, &piece[at..]) {
                    Poll::Ready(Ok(n)) if n > 0 => {
                        at += n;
                        up.wrote += n as u64;
                        moved = true;
                    }
                    Poll::Ready(_) => {
                        // The engine closed: it wants no more of the upload.
                        writing = false;
                        moved = true;
                    }
                    Poll::Pending => {}
                }
            }
        }
        Poll::Pending
    })
    .await;
    up
}

/// What an early-answering origin saw.
#[derive(Debug, Default)]
struct EarlyLog {
    /// When the answer was written.
    answered_at: Option<Time>,
    /// Body bytes it read before answering.
    read: u64,
}

/// How an early-answering origin behaves.
#[derive(Clone, Copy)]
struct Early {
    /// Send `100 Continue` after the head.
    interim: bool,
    /// Body bytes read before the answer.
    after: u64,
    /// The final answer.
    answer: &'static [u8],
}

/// Reads the request head byte by byte (nothing past it), then as `early`
/// says: the interim answer, `after` raw body bytes, a second of reading
/// nothing (the engine's write blocks on the full pipe), the final answer.
/// Then it reads nothing for ten seconds (the engine must not need it to), and
/// drains to the end.
async fn answer_early<S: AsyncRead + AsyncWrite + Unpin>(
    cx: &Cx,
    stream: &mut S,
    early: Early,
    log: &Mutex<EarlyLog>,
) {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if !matches!(read_some(stream, &mut byte).await, Ok(1)) {
            return;
        }
        head.push(byte[0]);
    }
    if early.interim
        && write_all(stream, b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
    {
        return;
    }
    let mut buf = vec![0_u8; 4_096];
    let mut read = 0;
    while read < early.after {
        let want = usize::try_from(early.after - read).map_or(buf.len(), |w| w.min(buf.len()));
        match read_some(stream, &mut buf[..want]).await {
            Ok(0) | Err(_) => return,
            Ok(n) => read += n as u64,
        }
    }
    // Stop reading and give the engine time to fill the pipe and block in
    // its write: the answer must arrive while the write waits.
    sleep(cx.now(), secs(1)).await;
    if write_all(stream, early.answer).await.is_err() {
        return;
    }
    {
        let mut log = log.lock().expect("lock");
        log.answered_at = Some(cx.now());
        log.read = read;
    }
    sleep(cx.now(), secs(10)).await;
    drain(stream).await;
}

/// The early-answering origin, plain or behind TLS (`pki`).
fn early_origin(early: Early, pki: Option<&Pki>, log: &Arc<Mutex<EarlyLog>>) -> Peer {
    let acceptor = pki.map(|p| {
        p.origin
            .acceptor(ORIGIN_IP, Variant::Valid)
            .expect("acceptor")
    });
    let log = Arc::clone(log);
    Peer::handler(move |cx, conn: PeerConn| {
        let log = Arc::clone(&log);
        let acceptor = acceptor.clone();
        async move {
            match acceptor {
                None => {
                    let mut stream = conn.stream;
                    answer_early(&cx, &mut stream, early, &log).await;
                }
                Some(acceptor) => {
                    let Ok(mut tls) = acceptor.accept(conn.stream).await else {
                        return;
                    };
                    answer_early(&cx, &mut tls, early, &log).await;
                }
            }
        }
    })
}

const ORIGIN_IP: &str = "192.0.2.10";
const ORIGIN_TLS: &str = "192.0.2.10:443";

/// How the client sends its upload.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Plain,
    /// `CONNECT` to the origin's port 443, TLS through teapot's leaf, the
    /// upload inside.
    ConnectTls,
}

/// One early-answer case: what the origin does, how the client uploads.
#[derive(Clone, Copy)]
struct EarlyCase {
    name: &'static str,
    early: Early,
    via: Via,
    chunked: bool,
    expect: bool,
}

/// The upload: large next to every buffer on the way (pipes, read-ahead,
/// one piece), so the engine's write really blocks once the origin stops.
const UPLOAD: u64 = 1 << 20;

fn upload_head(case: &EarlyCase) -> Vec<u8> {
    let framing = if case.chunked {
        "Transfer-Encoding: chunked".to_owned()
    } else {
        format!("Content-Length: {UPLOAD}")
    };
    let expect = if case.expect {
        "Expect: 100-continue\r\n"
    } else {
        ""
    };
    let target = match case.via {
        Via::Plain => format!("http://{ORIGIN_IP}/upload"),
        Via::ConnectTls => "/upload".to_owned(),
    };
    format!("POST {target} HTTP/1.1\r\nHost: {ORIGIN_IP}\r\n{expect}{framing}\r\n\r\n").into_bytes()
}

/// Every timeout a day: only the engine noticing the answer can end the
/// upload in time.
fn day_setup(case: &EarlyCase) -> Setup {
    let day = secs(86_400);
    Setup {
        relay: RelayTimeouts {
            upstream_response: day,
            upstream_idle: day,
            capture_give_up: secs(30),
        },
        idle: day,
        pki: (case.via == Via::ConnectTls).then(|| Pki::new(41)),
        ..Setup::default()
    }
}

/// The client side of one case: plain, or inside `CONNECT` and TLS.
async fn early_client(cx: Cx, mut stream: NetStream, case: EarlyCase, pki: Option<Pki>) -> Upload {
    let head = upload_head(&case);
    match case.via {
        Via::Plain => upload_reading(&cx, &mut stream, &head, UPLOAD, case.chunked).await,
        Via::ConnectTls => {
            let connect = format!("CONNECT {ORIGIN_TLS} HTTP/1.1\r\nHost: {ORIGIN_TLS}\r\n\r\n");
            write_all(&mut stream, connect.as_bytes())
                .await
                .expect("connect");
            let mut reply = Vec::new();
            let mut byte = [0_u8; 1];
            while !reply.ends_with(b"\r\n\r\n") {
                assert!(
                    matches!(read_some(&mut stream, &mut byte).await, Ok(1)),
                    "no connect reply"
                );
                reply.push(byte[0]);
            }
            assert!(
                reply.starts_with(b"HTTP/1.1 200"),
                "{}",
                String::from_utf8_lossy(&reply)
            );
            let config = pki
                .expect("pki")
                .teapot
                .client_config()
                .expect("client config");
            let mut tls = TlsConnector::new(config)
                .connect(ORIGIN_IP, stream)
                .await
                .expect("handshake with teapot's leaf");
            upload_reading(&cx, &mut tls, &head, UPLOAD, case.chunked).await
        }
    }
}

fn origin_addr(via: Via) -> SocketAddr {
    match via {
        Via::Plain => addr(ORIGIN),
        Via::ConnectTls => addr(ORIGIN_TLS),
    }
}

/// Runs one case on the production path and checks every criterion.
fn run_early_case(case: EarlyCase, seed: u64) {
    let name = case.name;
    let setup = day_setup(&case);
    let pki = setup.pki.clone();
    let log = Arc::new(Mutex::new(EarlyLog::default()));
    let peer_log = Arc::clone(&log);
    let peer_pki = pki.clone();
    let at = origin_addr(case.via);
    let out = scenario(
        "early-answer",
        seed,
        setup,
        move |net| {
            let peer = early_origin(case.early, peer_pki.as_ref(), &peer_log);
            if at == addr(ORIGIN) {
                peer
            } else {
                net.peer(at, peer);
                Peer::silent()
            }
        },
        move |cx, stream, net| async move {
            let up = early_client(cx, stream, case, pki).await;
            (up, net.handle(at).connections())
        },
    );
    let (up, origin_conns) = out.client;
    let (answered, read) = {
        let log = log.lock().expect("lock");
        (log.answered_at.expect("the origin answered"), log.read)
    };
    let status = early_status(case.early.answer);
    let mut want = Vec::new();
    if case.early.interim {
        want.push(100);
    }
    want.push(status);
    assert_eq!(up.statuses, want, "{name}");
    assert_eq!(up.end, MsgEnd::Complete, "{name}");
    // The client had the answer at the instant the origin sent it: no
    // timeout (all a day) was involved.
    assert_eq!(up.answered_at, Some(answered), "{name}: answer late");
    assert_eq!(out.counters.flows.timed_out, 0, "{name}");
    // The client connection is not reused: the body was not read.
    assert_eq!(
        header_value(&up.head, "connection").as_deref(),
        Some("close"),
        "{name}"
    );
    // The upstream closed at that instant, with the upload stopped: at most
    // the origin's pipe past what it read (plus TLS records' overhead).
    let conn = origin_conns.first().expect("one origin connection");
    assert_eq!(origin_conns.len(), 1, "{name}");
    assert_eq!(
        conn.near.dropped_at,
        Some(answered),
        "{name}: upstream left open"
    );
    let sent = conn.near.bytes_out;
    let head_len = upload_head(&case).len() as u64;
    assert!(
        sent <= read + head_len + PIPE + 16_384 + 8_192,
        "{name}: sent {sent}"
    );
    assert!(
        up.wrote < UPLOAD,
        "{name}: the client sent its whole upload"
    );
    // The flow: the response, and a request body cut short.
    let flow = out
        .flows
        .iter()
        .find(|f| f.status == Some(i64::from(status)))
        .unwrap_or_else(|| panic!("{name}: no flow with {status}: {:?}", out.flows));
    assert_eq!(flow.state, "complete", "{name}: {flow:?}");
    for kind in ["request", "request_sent"] {
        let m = flow.msg(kind);
        assert_eq!(
            m.completeness.as_deref(),
            Some("interrupted"),
            "{name}: {kind} {m:?}"
        );
        let observed = m.observed.expect("observed");
        assert!(
            observed >= i64::try_from(read).expect("small")
                && observed < len_i64(UPLOAD).expect("len"),
            "{name}: {kind} observed {observed}"
        );
    }
    assert_eq!(
        flow.msg("response").completeness.as_deref(),
        Some("complete"),
        "{name}"
    );
}

fn early_status(answer: &[u8]) -> u16 {
    String::from_utf8_lossy(&answer[9..12])
        .parse()
        .expect("status")
}

const TOO_LARGE: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n";
const FAILED: &[u8] = b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n";

const fn early_case(name: &'static str, via: Via, chunked: bool) -> EarlyCase {
    EarlyCase {
        name,
        early: Early {
            interim: false,
            after: 100_000,
            answer: TOO_LARGE,
        },
        via,
        chunked,
        expect: false,
    }
}

#[test]
fn an_early_413_reaches_the_client_while_the_upload_is_blocked() {
    run_early_case(early_case("content-length", Via::Plain, false), 31);
}

#[test]
fn an_early_413_stops_a_blocked_chunked_upload() {
    run_early_case(early_case("chunked", Via::Plain, true), 32);
}

#[test]
fn an_early_413_stops_a_blocked_upload_inside_connect_and_tls() {
    run_early_case(early_case("connect-tls", Via::ConnectTls, false), 33);
    run_early_case(early_case("connect-tls-chunked", Via::ConnectTls, true), 34);
}

#[test]
fn a_100_continue_then_an_early_answer_stops_the_upload() {
    // 100, part of the body, then 413.
    run_early_case(
        EarlyCase {
            early: Early {
                interim: true,
                after: 100_000,
                answer: TOO_LARGE,
            },
            expect: true,
            ..early_case("100-then-413", Via::Plain, false)
        },
        35,
    );
    // 417 at once to a client that did not wait for the 100.
    run_early_case(
        EarlyCase {
            early: Early {
                interim: false,
                after: 0,
                answer: FAILED,
            },
            expect: true,
            ..early_case("417", Via::Plain, false)
        },
        36,
    );
}

#[test]
fn the_client_connection_closes_in_stages_after_an_early_answer() {
    // RFC 9112 9.6: half-close, read and drop what the client still sends,
    // then close; never a close with the client's upload unread.
    let case = early_case("linger", Via::Plain, false);
    let log = Arc::new(Mutex::new(EarlyLog::default()));
    let peer_log = Arc::clone(&log);
    let out = scenario(
        "early-answer-linger",
        37,
        day_setup(&case),
        move |_| early_origin(case.early, None, &peer_log),
        move |cx, mut stream, net| async move {
            let head = upload_head(&case);
            let up = upload_reading(&cx, &mut stream, &head, UPLOAD, false).await;
            // More of the upload after the answer: the engine still takes it.
            let more = write_all(&mut stream, &body(3 * PIPE, REQ_SALT)).await;
            sleep(cx.now(), secs(2)).await;
            let left = cx.now();
            drop(stream);
            sleep(cx.now(), secs(1)).await;
            let conn = net
                .connections()
                .into_iter()
                .find(|c| c.initiator == Initiator::Client)
                .expect("client connection");
            (up, more.is_ok(), left, conn)
        },
    );
    let (up, more, left, conn) = out.client;
    let answered = log.lock().expect("lock").answered_at.expect("answered");
    assert_eq!(up.answered_at, Some(answered));
    // The engine's end: shut down at the answer, then read on, and dropped
    // only when the client closed.
    assert_eq!(conn.far.shutdown_at, Some(answered));
    assert!(more, "the engine stopped reading the client at the answer");
    assert_eq!(conn.far.dropped_at, Some(left));
}

#[test]
fn an_early_answer_is_deterministic_under_the_seed_loop() {
    let case = EarlyCase {
        early: Early {
            interim: true,
            after: 70_001,
            answer: TOO_LARGE,
        },
        expect: true,
        ..early_case("seeds", Via::Plain, true)
    };
    SeedLoop::new(0..6).check(|seed| {
        let setup = Setup {
            store: false,
            workers: 2,
            ..day_setup(&case)
        };
        let log = Arc::new(Mutex::new(EarlyLog::default()));
        scenario_run(
            "early-answer-seeds",
            seed,
            setup,
            None,
            Arc::default(),
            move |_| early_origin(case.early, None, &log),
            move |cx, stream, _| async move {
                let up = early_client(cx.clone(), stream, case, None).await;
                (up, cx.now())
            },
        )
    });
}

#[test]
fn a_client_leaving_mid_stream_ends_the_exchange_with_no_outside_cancel() {
    for (name, head) in [
        (
            "content-length",
            "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n",
        ),
        (
            "event-stream",
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
    ] {
        let mut bytes = head.as_bytes().to_vec();
        if name == "event-stream" {
            bytes.extend_from_slice(b"d\r\ndata: hello\n\n\r\n");
        } else {
            bytes.extend_from_slice(&body(10_000, RESP_SALT));
        }
        let bytes: &'static [u8] = Vec::leak(bytes);
        // Every timeout a day: only the client leaving can end this.
        let day = secs(86_400);
        let mut setup = Setup {
            relay: RelayTimeouts {
                upstream_response: day,
                upstream_idle: day,
                capture_give_up: secs(30),
            },
            idle: day,
            ..Setup::default()
        };
        setup.streaming.event_stream_idle = None;
        let left = Arc::new(Mutex::new(None));
        let client_left = Arc::clone(&left);
        let out = scenario(
            "streaming-client-leaves",
            13,
            setup,
            move |_| scripted(bytes, true, Arc::default()),
            move |cx, mut stream, _| async move {
                write_all(&mut stream, get_request())
                    .await
                    .expect("request");
                let mut got = 0;
                let mut buf = [0_u8; 4096];
                while got < 90 {
                    let n = read_some(&mut stream, &mut buf).await.expect("read");
                    assert!(n > 0, "the engine closed the client after {got} bytes");
                    got += n;
                }
                sleep(cx.now(), secs(3)).await;
                *client_left.lock().expect("lock") = Some(cx.now());
                drop(stream);
            },
        );
        assert_eq!(
            out.counters.flows.client_gone, 1,
            "{name}: {:?}",
            out.counters
        );
        assert_eq!(out.flows[0].state, "interrupted", "{name}");
        let left = left.lock().expect("lock").expect("left");
        // The engine noticed when the client left and closed the upstream
        // then, not a day later.
        assert_eq!(out.origin[0].far.eof_at, Some(left), "{name}");
    }
}

#[test]
fn expect_100_continue_is_forwarded_and_the_100_relayed() {
    let out = scenario(
        "streaming-expect",
        14,
        Setup::default(),
        |_| {
            Peer::handler(move |_cx, conn: PeerConn| async move {
                let mut stream = conn.stream;
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if !matches!(read_some(&mut stream, &mut byte).await, Ok(1)) {
                        return;
                    }
                    head.push(byte[0]);
                }
                assert_eq!(
                    header_value(&head, "expect").as_deref(),
                    Some("100-continue")
                );
                let _ = write_all(&mut stream, b"HTTP/1.1 100 Continue\r\n\r\n").await;
                let mut body_got = Vec::new();
                let mut buf = [0_u8; 1024];
                while body_got.len() < 5_000 {
                    match read_some(&mut stream, &mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => body_got.extend_from_slice(&buf[..n]),
                    }
                }
                assert_eq!(body_got, body(5_000, REQ_SALT));
                let _ = write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                )
                .await;
                drain(&mut stream).await;
            })
        },
        move |_cx, mut stream, _| async move {
            write_all(
                &mut stream,
                b"PUT http://192.0.2.10/e HTTP/1.1\r\nHost: 192.0.2.10\r\nExpect: 100-continue\r\nContent-Length: 5000\r\n\r\n",
            )
            .await
            .expect("head");
            // The body only after the 100, as a client must.
            let mut interim = Vec::new();
            let mut byte = [0_u8; 1];
            while !interim.ends_with(b"\r\n\r\n") {
                read_some(&mut stream, &mut byte).await.expect("read");
                interim.push(byte[0]);
            }
            write_body(&mut stream, 5_000, REQ_SALT, 999, false)
                .await
                .expect("body");
            let (msg, _) = get(&mut stream, b"", b"PUT").await;
            (interim, msg)
        },
    );
    let (interim, msg) = out.client;
    assert!(
        interim.starts_with(b"HTTP/1.1 100 Continue\r\n"),
        "{}",
        String::from_utf8_lossy(&interim)
    );
    assert_eq!((msg.statuses, msg.body_len), (vec![200], 2));
    assert_eq!(out.flows[0].state, "complete");
}

#[test]
fn no_100_reaches_an_http10_client() {
    let out = scenario(
        "streaming-expect-http10",
        15,
        Setup::default(),
        |_| {
            Peer::handler(move |_cx, conn: PeerConn| async move {
                let mut stream = conn.stream;
                let mut pending = Vec::new();
                let _ = read_msg(
                    &mut stream,
                    MessageReader::requests(Limits::default()),
                    &mut pending,
                    &mut |_, _| {},
                )
                .await;
                let _ = write_all(
                    &mut stream,
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                )
                .await;
                drain(&mut stream).await;
            })
        },
        move |_cx, mut stream, _| async move {
            let got = get(
                &mut stream,
                b"POST http://192.0.2.10/e HTTP/1.0\r\nHost: 192.0.2.10\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
                b"POST",
            )
            .await;
            (got, stream.counters().snapshot().received)
        },
    );
    let ((msg, _), received) = out.client;
    assert_eq!(msg.statuses, vec![200]);
    assert!(
        received.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{}",
        String::from_utf8_lossy(&received)
    );
}

// ----- time --------------------------------------------------------------------------

/// A client that sends a GET, reads the answer, and says when it ended.
async fn timed_get(cx: Cx, mut stream: NetStream) -> (Msg, Time, Time) {
    let sent = cx.now();
    let (msg, _) = get(&mut stream, get_request(), b"GET").await;
    (msg, sent, cx.now())
}

#[test]
fn a_stalled_body_ends_at_the_idle_timeout_in_virtual_time() {
    let idle = secs(7);
    let mut setup = Setup::default();
    setup.relay.upstream_idle = idle;
    let part = body(100, RESP_SALT);
    let bytes = partial("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n", &part);
    let last = Arc::new(Mutex::new(None));
    let origin_last = Arc::clone(&last);
    let out = scenario(
        "streaming-idle",
        16,
        setup,
        move |_| scripted(bytes, true, origin_last),
        |cx, stream, _| timed_get(cx, stream),
    );
    let (msg, _, ended) = out.client;
    let last = last.lock().expect("lock").expect("written");
    assert_eq!(
        since(last, ended),
        idle,
        "ended exactly one idle timeout after the last byte"
    );
    assert_eq!((msg.end, msg.body_len), (MsgEnd::Interrupted, 100));
    assert_eq!(out.counters.flows.timed_out, 1);
    assert_eq!(out.flows[0].state, "interrupted");
}

#[test]
fn no_response_ends_at_the_response_timeout_with_a_504() {
    let wait = secs(11);
    let mut setup = Setup::default();
    setup.relay.upstream_response = wait;
    let out = scenario(
        "streaming-response-timeout",
        17,
        setup,
        |_| scripted(b"", true, Arc::default()),
        |cx, stream, _| timed_get(cx, stream),
    );
    let (msg, sent, ended) = out.client;
    assert_eq!(msg.statuses, vec![504]);
    assert_eq!(since(sent, ended), wait);
    assert_eq!(out.counters.flows.timed_out, 1);
    assert_eq!(out.flows[0].state, "error");
}

/// An event-stream origin: `events` events, one every `every`, then (with
/// `end`) the last chunk; otherwise it goes quiet and holds the connection.
fn event_stream(events: u32, every: Duration, end: bool) -> Peer {
    Peer::handler(move |cx, conn: PeerConn| async move {
        let mut stream = conn.stream;
        let mut pending = Vec::new();
        let _ = read_msg(
            &mut stream,
            MessageReader::requests(Limits::default()),
            &mut pending,
            &mut |_, _| {},
        )
        .await;
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        if write_all(&mut stream, head).await.is_err() {
            return;
        }
        for i in 0..events {
            sleep(cx.now(), every).await;
            let event = format!("data: {i:04}\n\n");
            let chunk = format!("{:x}\r\n{event}\r\n", event.len());
            if write_all(&mut stream, chunk.as_bytes()).await.is_err() {
                return;
            }
        }
        if end {
            let _ = write_all(&mut stream, b"0\r\n\r\n").await;
        }
        drain(&mut stream).await;
    })
}

/// A client that reads an event stream: each piece with when it arrived.
async fn read_events(cx: Cx, mut stream: NetStream) -> (Msg, Vec<(Time, String)>, Time) {
    write_all(&mut stream, get_request())
        .await
        .expect("request");
    let mut arrivals = Vec::new();
    let mut pending = Vec::new();
    let msg = read_msg(
        &mut stream,
        MessageReader::responses(b"GET", Limits::default()),
        &mut pending,
        &mut |_, data| {
            let now = Cx::current().expect("task").now();
            arrivals.push((now, String::from_utf8_lossy(data).into_owned()));
        },
    )
    .await;
    (msg, arrivals, cx.now())
}

/// Upstream idle shorter than the gap between events: an event stream is
/// held to its own idle timeout, not that one.
fn event_stream_setup() -> Setup {
    let mut setup = Setup::default();
    setup.relay.upstream_idle = secs(5);
    setup.streaming.event_stream_idle = Some(secs(30));
    setup
}

#[test]
fn an_endless_event_stream_is_relayed_for_an_hour_event_by_event() {
    let mut setup = event_stream_setup();
    setup.max_steps = 5_000_000;
    let out = scenario(
        "streaming-sse-hour",
        18,
        setup,
        |_| event_stream(360, secs(10), true),
        |cx, stream, _| read_events(cx, stream),
    );
    let (msg, arrivals, _) = out.client;
    assert_eq!(msg.end, MsgEnd::Complete);
    assert_eq!(arrivals.len(), 360, "one piece per event");
    let first = arrivals[0].0;
    for (i, (at, data)) in arrivals.iter().enumerate() {
        // Each event reached the client when it was sent, while the stream
        // was open.
        let i = u32::try_from(i).expect("few");
        assert_eq!(since(first, *at), secs(10) * i, "event {i}");
        assert_eq!(data, &format!("data: {i:04}\n\n"));
    }
    assert_eq!(since(first, arrivals[359].0), secs(3590));
    let flow = &out.flows[0];
    assert_eq!(flow.state, "complete");
    assert_eq!(flow.msg("response").captured, len_i64(360 * 12));
}

#[test]
fn a_quiet_event_stream_ends_at_its_own_idle_timeout() {
    let out = scenario(
        "streaming-sse-quiet",
        19,
        event_stream_setup(),
        |_| event_stream(2, secs(10), false),
        |cx, stream, _| read_events(cx, stream),
    );
    let (msg, arrivals, ended) = out.client;
    assert_eq!(arrivals.len(), 2);
    assert_eq!(msg.end, MsgEnd::Interrupted);
    // The last event, then 30 s of quiet.
    assert_eq!(since(arrivals[1].0, ended), secs(30));
    assert_eq!(out.counters.flows.timed_out, 1);
    assert_eq!(out.flows[0].state, "interrupted");
}

// ----- determinism ---------------------------------------------------------------------

#[test]
fn streaming_is_deterministic_under_the_seed_loop() {
    SeedLoop::new(0..6).check(|seed| {
        let mut setup = Setup {
            store: false,
            workers: 2,
            ..Setup::default()
        };
        setup.streaming.piece = 4_099;
        setup.streaming.limits.buffer_limit = 50_000;
        setup.streaming.stages = wants_bodies();
        scenario_run(
            "streaming-seeds",
            seed,
            setup,
            None,
            Arc::default(),
            |_| {
                origin(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
                    300_000,
                    true,
                    3_001,
                )
                .0
            },
            |cx, mut stream, _| async move {
                write_all(
                    &mut stream,
                    b"POST http://192.0.2.10/s HTTP/1.1\r\nHost: 192.0.2.10\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .expect("head");
                write_body(&mut stream, 200_000, REQ_SALT, 1_013, true)
                    .await
                    .expect("body");
                let got = get(&mut stream, b"", b"POST").await;
                (got, cx.now())
            },
        )
    });
}
