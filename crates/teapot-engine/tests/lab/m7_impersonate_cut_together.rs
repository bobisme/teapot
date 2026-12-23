//! bn-20hlw: one event often ends several requests at once: a job's end, a
//! cancelled `t.http.send_all`, a client's HTTP/2 connection that closes.
//! In the impersonate transport the first to end frees its host's turn, and
//! the next in line, which the same event ends, must not be sent by it.
//!
//! Each test holds the host's one turn with a first request and has a second
//! wait for it. The seam `StreamPauses::before_unsent_cut` holds the second
//! at its own cut, so the first has freed the turn before the second is cut.

#![cfg(feature = "impersonate")]

use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::{TlsConnector, TlsStream};
use serde_json::json;
use teapot_core::flow::{ConnectionFacts, FlowState, Origin};
use teapot_engine::allocator::Allocator;
use teapot_engine::capture::bus::{BusConfig, EventBus, EventKind, FlowTransition, Item};
use teapot_engine::capture::notify::ThreadSubscription;
use teapot_engine::clock::SharedClock;
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, MinterSlot};
use teapot_engine::gate::Gate;
use teapot_engine::gate::window::Window;
use teapot_engine::h2::driver::{AllowAll, Driver, Limits, NoopRecorder};
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{
    JobRecords, JobSpec, JobState, Jobs, JobsParts, MemoryRecords, RecordOp, RequestTarget, RowAck,
};
use teapot_engine::lua::ops::http::send_all;
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::{HTTP_2, Interception};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::impersonate::{DispatchPause, ImpersonateBackend, StreamPauses};
use teapot_engine::upstream::proxy::UpstreamProxy;
use teapot_impersonate::Concurrency;
use teapot_lab::clock::LabClock;
use teapot_lab::pki::LabPki;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_lua::ops::{HttpSend, HttpSendAll, JobId};
use teapot_store::config::jobs::JobLimits;

use super::m6_impersonate::{
    DORMANT_TIME, HOST, backend_choice, exact_scope, tcp_replay_client_with_time, unbound,
};
use super::m7_impersonate_concurrency::{
    HANG_GUARD, LONG_TIME, Shared, h1_lab, h2_lab, lock, open,
};

/// A backend with one turn per host, and the seam at the cut of a request
/// that has not started.
pub fn one_turn() -> (Arc<ImpersonateBackend>, DispatchPause) {
    one_turn_with(StreamPauses::default())
}

/// [`one_turn`] with the other seams of `pauses` too.
fn one_turn_with(pauses: StreamPauses) -> (Arc<ImpersonateBackend>, DispatchPause) {
    let unsent_cut = DispatchPause::default();
    let backend = ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        1024 * 1024,
        Concurrency {
            per_host: 1,
            queue: 4,
        },
        HANG_GUARD,
    )
    .expect("backend")
    .with_stream_pauses_for_test(StreamPauses {
        before_unsent_cut: Some(unsent_cut.clone()),
        ungated: true,
        ..pauses
    });
    (backend, unsent_cut)
}

/// More than one worker: the seam holds the one that cuts the second
/// request, while the first is cut on another.
pub fn on_workers<T>(scenario: impl AsyncFnOnce(Cx) -> T) -> T {
    let runtime = RuntimeBuilder::new()
        .worker_threads(4)
        .build()
        .expect("real runtime");
    runtime.block_on(async move { scenario(Cx::current().expect("runtime context")).await })
}

/// The event has come: waits until the transport has acted on the turn the
/// first request freed, the second still held at its own cut, and says how
/// many requests the host saw. Then the second's cut goes on.
pub async fn seen_once_the_turn_is_free(
    cx: &Cx,
    backend: &ImpersonateBackend,
    lab: &Shared,
    unsent_cut: &DispatchPause,
) -> usize {
    let deadline = Instant::now() + HANG_GUARD;
    // Either the second was started, and the host saw it, or it is at its
    // cut and both have left the transport.
    while lock(lab).seen < 2
        && !(unsent_cut.has_arrived() && backend.wait_until_idle(Duration::ZERO))
    {
        if Instant::now() >= deadline {
            // A request held at the seam would hold up the runtime's end,
            // and so this failure.
            unsent_cut.release();
            open(lab);
            panic!("the requests never ended");
        }
        // The runtime's timer keeps its other workers going while the seam
        // holds one.
        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
    }
    let seen = lock(lab).seen;
    unsent_cut.release();
    open(lab);
    seen
}

pub async fn wait_blocking(cx: &Cx, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    while !ready() {
        assert!(Instant::now() < deadline, "the lab never got there");
        asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
    }
}

pub fn relay_context(
    clock: &SharedClock,
    gate: &Arc<Gate>,
    net: &Arc<VirtualNet>,
    listener: SocketAddr,
    address: SocketAddr,
    backend: &Arc<ImpersonateBackend>,
) -> ConnContext<ScriptedResolver, VirtualNet> {
    relay_context_through(
        clock,
        gate,
        net,
        listener,
        address,
        backend,
        (backend_choice(), None),
        HANG_GUARD,
    )
}

/// [`relay_context`] with these backend choices, teapot sending through the
/// proxy when there is one, and this connect timeout.
#[allow(
    clippy::too_many_arguments,
    reason = "each is one part of the lab, named at the call"
)]
pub fn relay_context_through(
    clock: &SharedClock,
    gate: &Arc<Gate>,
    net: &Arc<VirtualNet>,
    listener: SocketAddr,
    address: SocketAddr,
    backend: &Arc<ImpersonateBackend>,
    (backends, upstream): (Arc<BackendChoice>, Option<UpstreamProxy>),
    connect: Duration,
) -> ConnContext<ScriptedResolver, VirtualNet> {
    gate.scope().replace(exact_scope());
    let resolver = ScriptedResolver::new().script(
        HOST,
        [Step::answer([address.ip()]), Step::answer([address.ip()])],
    );
    let mut relay = RelayParts::new(Arc::clone(gate), vec![listener]);
    relay.backends = backends;
    relay.upstream = upstream;
    relay.impersonate = Some(Arc::clone(backend));
    relay.tls = Some(
        UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("system trust roots"),
    );
    relay.insecure = InsecurePolicy::everywhere();
    let counters = Counters::shared();
    let mut ctx = ConnContext::new(
        clock.clone(),
        Arc::new(resolver),
        Arc::clone(net),
        ConnSettings {
            upstream_timeout: connect,
            ..ConnSettings::new(HANG_GUARD, HANG_GUARD)
        },
    )
    .with_relay(relay);
    ctx.bus = EventBus::new(BusConfig::default(), counters.clone());
    ctx.counters = counters;
    ctx
}

pub fn conn_info(role: ListenerRole) -> ConnInfo {
    ConnInfo {
        facts: ConnectionFacts::default(),
        role,
        first: Vec::new(),
        inside_tunnel: false,
    }
}

/// Every flow transition published since the last call.
pub fn transitions(events: &ThreadSubscription) -> Vec<FlowTransition> {
    let mut published = Vec::new();
    events.drain_into(&mut published, usize::MAX);
    published
        .into_iter()
        .filter_map(|item| match item {
            Item::Event(event) => match event.kind {
                EventKind::Flow(flow) => Some(flow.transition),
                _ => None,
            },
            Item::Gap(_) => None,
        })
        .collect()
}

/// The final states of the flows that ended, in order.
pub fn final_states(events: &ThreadSubscription) -> Vec<FlowState> {
    transitions(events)
        .into_iter()
        .filter_map(|transition| match transition {
            FlowTransition::Finished { state, .. } => Some(state),
            _ => None,
        })
        .collect()
}

/// A cancelled exchange ends `interrupted` when it may have reached the
/// server and `error` when it was never sent. The two end in either order.
fn assert_one_sent_one_not(events: &ThreadSubscription) {
    let states = final_states(events);
    assert_eq!(states.len(), 2, "{states:?}");
    assert!(states.contains(&FlowState::Interrupted), "{states:?}");
    assert!(states.contains(&FlowState::Error), "{states:?}");
}

/// How a job ends with its requests still open.
#[derive(Clone, Copy, Debug)]
enum JobEnd {
    /// `JobHandle::finish`.
    Finished,
    /// The handle is dropped without a result.
    Dropped,
    /// One more request finds the request budget spent. A soft end: what
    /// was admitted is still sent.
    Budget,
    /// The same, and then a stop reaches the job (bn-2yj11).
    BudgetThen(HardStop),
}

/// A stop of a job that already has a soft end.
#[derive(Clone, Copy, Debug)]
enum HardStop {
    /// `jobs stop`.
    Operator,
    /// The pass ceiling is reached.
    Ceiling,
    /// The engine shuts down.
    Shutdown,
}

#[allow(
    clippy::too_many_lines,
    reason = "the job, its two relayed requests and the ending form one witness"
)]
fn job_end_with_a_request_in_line(end: JobEnd) {
    let (address, lab) = h1_lab(usize::MAX);
    let (backend, unsent_cut) = one_turn();
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-job-end-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18091".parse().expect("virtual listener"));
    let mut ctx = relay_context(&clock, &gate, &net, inbound.addr(), address, &backend);
    ctx.stop = Some(stop.clone());
    let events = ctx.bus.subscribe_thread(None);

    let seen = on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(2))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
        let ctx = Arc::new(ctx);
        let mut clients = Vec::new();
        let mut relays = Vec::new();
        for path in ["/first", "/second"] {
            let mut client = net.client(inbound.addr()).expect("job client");
            let (server, _) = inbound.accept().await.expect("accept job client");
            let relay = Arc::clone(&ctx);
            relays.push(
                job.spawn(move |cx| async move {
                    let info = conn_info(ListenerRole::Job(Origin::Crawl));
                    Box::pin(serve_http1(&cx, &relay, server, info)).await
                })
                .expect("a task of the job"),
            );
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {HOST}:{}\r\nConnection: close\r\n\r\n",
                address.port()
            );
            client
                .write_all(request.as_bytes())
                .await
                .expect("write job request");
            clients.push(client);
            if path == "/first" {
                wait_blocking(&cx, || lock(&lab).seen == 1).await;
            } else {
                assert!(
                    backend.wait_until_waiting_for_turn(1, HANG_GUARD),
                    "the second request waits for the host's one turn"
                );
            }
        }

        match end {
            JobEnd::Finished => {
                let outcome = handle.finish(json!({}));
                assert_eq!(outcome.state.as_str(), "completed");
            }
            JobEnd::Dropped => drop(handle),
            JobEnd::Budget | JobEnd::BudgetThen(_) => {
                let target = RequestTarget::new("http", HOST, address.port());
                let third = handle.admit(&cx, "third", &target).await;
                let ended = third.err().and_then(|e| e.ended().map(|e| e.state));
                assert_eq!(ended, Some(JobState::Budget));
                if let JobEnd::BudgetThen(how) = end {
                    let id = job.id();
                    let cut = match how {
                        HardStop::Operator => jobs.stop_job(id, "stop").is_some(),
                        HardStop::Ceiling => stop
                            .stop_job(id, StopReason::CeilingReached, "ceiling")
                            .is_some(),
                        HardStop::Shutdown => jobs.shutdown("stopping") == 1,
                    };
                    // The host answers the first: its turn is free.
                    open(&lab);
                    let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
                    for mut relay in relays {
                        let _ = relay.join(&cx).await;
                    }
                    let outcome = handle.finish(json!({}));
                    drop(clients);
                    peers.stop(&cx).await;
                    assert_eq!(seen, 1, "{how:?}: the stopped job sent the request in line");
                    assert!(cut, "{how:?}: the stop says it cut nothing");
                    assert_eq!(outcome.state, JobState::Budget, "{how:?}");
                    assert_eq!(
                        outcome.reason.as_deref(),
                        Some("budget-requests"),
                        "{how:?}"
                    );
                    // As for a stop with no soft end: the transport had both.
                    assert_eq!(outcome.counters.sent, 2, "{how:?}");
                    return seen;
                }
                unsent_cut.release();
                open(&lab);
                for mut relay in relays {
                    let _ = relay.join(&cx).await;
                }
                let outcome = handle.finish(json!({}));
                assert_eq!(outcome.state, JobState::Budget);
                assert_eq!(outcome.counters.sent, 2, "exactly the budget");
                drop(clients);
                peers.stop(&cx).await;
                return lock(&lab).seen;
            }
        }
        let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
        for mut relay in relays {
            let _ = relay.join(&cx).await;
        }
        drop(clients);
        peers.stop(&cx).await;
        seen
    });
    if matches!(end, JobEnd::Budget) {
        assert_eq!(seen, 2, "an admitted request was not sent");
        assert_eq!(final_states(&events), [FlowState::Complete; 2]);
        return;
    }
    assert_eq!(seen, 1, "{end:?}: the job's end sent the request in line");
    assert_one_sent_one_not(&events);
}

/// bn-20hlw: a job that ends with one request in flight and one waiting for
/// its turn never sends the waiting one.
#[test]
fn a_finished_job_never_starts_its_request_waiting_for_a_turn() {
    job_end_with_a_request_in_line(JobEnd::Finished);
}

/// bn-20hlw: the same for a job whose handle is dropped.
#[test]
fn a_dropped_job_never_starts_its_request_waiting_for_a_turn() {
    job_end_with_a_request_in_line(JobEnd::Dropped);
}

/// bn-20hlw: a job whose request budget is spent still sends the request it
/// admitted that waits for its turn: budget 2 sends exactly 2 (bn-9zzik).
#[test]
fn a_job_out_of_budget_still_sends_its_request_waiting_for_a_turn() {
    job_end_with_a_request_in_line(JobEnd::Budget);
}

/// bn-2yj11: a soft end lets admitted requests finish only until a stop. Then
/// the one waiting for its turn is not sent, also when the host answers the
/// first, and the job keeps its first end.
#[test]
fn a_job_out_of_budget_that_is_stopped_never_sends_its_request_in_line() {
    for how in [HardStop::Operator, HardStop::Ceiling, HardStop::Shutdown] {
        job_end_with_a_request_in_line(JobEnd::BudgetThen(how));
    }
}

/// bn-20hlw: `t.http.send_all` has several requests in flight in one task.
/// When the script's operation is cancelled they end one after the other.
///
/// The batch starts both at once, and one task cuts both, in the order it
/// started them. So the one it starts first must have the turn: if that one
/// waited instead, the seam at its cut would block the very task that has to
/// cut the other, until the lab gave up (bn-hnit1).
#[test]
fn a_cancelled_send_all_never_starts_its_request_waiting_for_a_turn() {
    let (address, lab) = h1_lab(usize::MAX);
    // Holds the batch's task once it has handed over its first request.
    let first_sent = DispatchPause::default();
    let (backend, unsent_cut) = one_turn_with(StreamPauses {
        after_spawn: Some(first_sent.clone()),
        ..StreamPauses::default()
    });
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client_with_time(
        clock.clone(),
        &gate,
        backend_choice(),
        Arc::clone(&backend),
        address,
        LONG_TIME,
    );
    let requests = ["/first", "/second"]
        .map(|path| HttpSend {
            method: "GET".to_owned(),
            url: format!("http://{HOST}:{}{path}", address.port()),
            headers: Vec::new(),
            body: None,
            follow: 0,
            timeout: None,
            script: None,
            session: None,
        })
        .to_vec();

    let seen = on_workers(async |cx| {
        let mut batch = cx
            .spawn(move |cx| async move {
                let batch = HttpSendAll {
                    requests,
                    concurrency: 2,
                };
                send_all(&cx, &replay, &clock, JobId(1), batch).await
            })
            .expect("batch task");
        wait_blocking(&cx, || lock(&lab).seen == 1).await;
        first_sent.release();
        assert!(
            backend.wait_until_waiting_for_turn(1, HANG_GUARD),
            "the second request waits for the host's one turn"
        );
        batch.abort();
        let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
        let _ = batch.join(&cx).await;
        seen
    });
    assert_eq!(seen, 1, "the cancel sent the request in line");
}

/// A client's HTTP/2 connection to `authority` through the intercepting
/// relay at the other end of `client`.
async fn h2_client(
    mut client: NetStream,
    authority: &str,
    pki: &LabPki,
    clock: SharedClock,
) -> Driver<TlsStream<NetStream>, NoopRecorder, AllowAll> {
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .expect("CONNECT");
    let mut established = [0; ESTABLISHED.len()];
    client
        .read_exact(&mut established)
        .await
        .expect("CONNECT reply");
    assert_eq!(&established, ESTABLISHED);
    let mut tls = pki.client_config().expect("client roots");
    tls.alpn_protocols = vec![HTTP_2.to_vec()];
    let tls = TlsConnector::new(tls)
        .connect(HOST, client)
        .await
        .expect("intercepted TLS");
    let mut client = Driver::client(tls, Limits::default(), clock, NoopRecorder, AllowAll);
    client.handshake().await.expect("HTTP/2 handshake");
    client
}

/// The head of a request for `path`.
fn h2_head(method: &str, authority: &str, path: &str) -> Vec<Header> {
    [
        (":method", method),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
    ]
    .map(|(name, value)| Header::new(name, value))
    .to_vec()
}

/// How an intercepted HTTP/2 client connection ends.
#[derive(Clone, Copy, Debug)]
enum H2End {
    /// The client closes it.
    ClientGone,
    /// Its task is cancelled (the listener closes).
    Cancelled,
}

#[allow(
    clippy::too_many_lines,
    reason = "the intercepted client, its two streams and the ending form one witness"
)]
fn h2_client_end_with_a_request_in_line(end: H2End) {
    let (address, lab) = h2_lab(usize::MAX);
    let (backend, unsent_cut) = one_turn();
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let pki = LabPki::new(20, clock.clone()).expect("proxy PKI");
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18092".parse().expect("virtual listener"));
    let mut ctx = relay_context(&clock, &gate, &net, inbound.addr(), address, &backend);
    ctx.minter = Arc::new(MinterSlot::new(pki.minter()));
    ctx.interception = Arc::new(Interception::default().with_http2(Some(Limits::default())));
    let events = ctx.bus.subscribe_thread(None);

    let seen = on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let client = net.client(inbound.addr()).expect("client");
        let (server, _) = inbound.accept().await.expect("accept client");
        let mut relay = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    conn_info(ListenerRole::Main),
                ))
                .await
            })
            .expect("relay task");
        let authority = format!("{HOST}:{}", address.port());
        let mut client = h2_client(client, &authority, &pki, clock).await;
        for path in ["/first", "/second"] {
            client
                .open_stream(h2_head("GET", &authority, path), true)
                .await
                .expect("open stream");
            if path == "/first" {
                wait_blocking(&cx, || lock(&lab).seen == 1).await;
            } else {
                assert!(
                    backend.wait_until_waiting_for_turn(1, HANG_GUARD),
                    "the second stream waits for the host's one turn"
                );
            }
        }

        let kept = match end {
            H2End::ClientGone => {
                drop(client);
                None
            }
            H2End::Cancelled => {
                relay.abort();
                Some(client)
            }
        };
        let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
        let _ = relay.join(&cx).await;
        drop(kept);
        peers.stop(&cx).await;
        seen
    });
    assert_eq!(seen, 1, "{end:?}: the end sent the stream in line");
    match end {
        H2End::ClientGone => assert_eq!(final_states(&events), [FlowState::Interrupted; 2]),
        H2End::Cancelled => assert_one_sent_one_not(&events),
    }
}

/// bn-20hlw: a client that closes its HTTP/2 connection ends every stream
/// at once; the one waiting for a turn is never sent.
#[test]
fn a_closed_h2_client_never_starts_its_stream_waiting_for_a_turn() {
    h2_client_end_with_a_request_in_line(H2End::ClientGone);
}

/// bn-20hlw: the same when the connection's task is cancelled.
#[test]
fn a_cancelled_h2_connection_never_starts_its_stream_waiting_for_a_turn() {
    h2_client_end_with_a_request_in_line(H2End::Cancelled);
}

/// A deadline no test reaches.
const HOUR: Duration = Duration::from_secs(3600);

/// Job rows that hold one job's end row, and with it whoever ends the job:
/// its end is set, and what follows the row has not run.
#[derive(Debug)]
pub struct HeldEnd {
    rows: Arc<MemoryRecords>,
    /// The job, whether its end row came, and whether it may go on.
    state: Mutex<(Option<u64>, bool, bool)>,
    changed: Condvar,
}

impl HeldEnd {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: MemoryRecords::new(),
            state: Mutex::default(),
            changed: Condvar::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, (Option<u64>, bool, bool)> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn hold(&self, job: u64) {
        self.state().0 = Some(job);
    }

    pub fn has_arrived(&self) -> bool {
        self.state().1
    }

    pub fn release(&self) {
        self.state().2 = true;
        self.changed.notify_all();
    }
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard moves into the condition wait"
)]
impl JobRecords for HeldEnd {
    fn ready(&self) -> Result<(), String> {
        self.rows.ready()
    }

    fn write(&self, op: RecordOp) {
        let _ = self.write_acked(op);
    }

    fn write_acked(&self, op: RecordOp) -> RowAck {
        if let RecordOp::Finish { id, .. } = &op {
            let mut state = self.state();
            if state.0 == Some(*id) {
                state.1 = true;
                let (state, waited) = self
                    .changed
                    .wait_timeout_while(state, 3 * HANG_GUARD, |state| !state.2)
                    .unwrap_or_else(PoisonError::into_inner);
                drop(state);
                assert!(!waited.timed_out(), "the end row was never released");
            }
        }
        self.rows.write_acked(op)
    }

    fn flush(&self, within: Duration) -> bool {
        self.rows.flush(within)
    }

    fn failures(&self) -> u64 {
        self.rows.failures()
    }
}

/// How the job whose request waits for the turn ended.
#[derive(Clone, Copy, Debug)]
enum OwnEnd {
    Finished,
    Failed,
    Dropped,
}

/// What ends the other job's request, which frees the turn.
#[derive(Clone, Copy, Debug)]
enum Frees {
    /// The host answers it.
    Answer,
    /// The engine stops every job.
    Shutdown,
}

/// The order of two jobs' ends.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// The waiting job's end is set and held at its row, then the turn is
    /// freed.
    WaitingFirst(OwnEnd, Frees),
    /// The engine stops both and is held at the row of the job that has the
    /// turn, the first it writes.
    ShutdownHeldAtFirst,
}

#[allow(
    clippy::too_many_lines,
    reason = "the two jobs, their requests and the ends form one witness"
)]
fn a_turn_freed_beside_an_ended_job(order: Order) {
    let (address, lab) = h1_lab(usize::MAX);
    let (backend, unsent_cut) = one_turn();
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let rows = HeldEnd::new();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-two-jobs-lab".to_owned(),
        limits: JobLimits::default(),
        records: Arc::clone(&rows) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let net = Arc::new(VirtualNet::new());
    let mut listeners = Vec::new();
    for port in [18093, 18094] {
        let inbound = net.listen(SocketAddr::from(([127, 0, 0, 1], port)));
        let mut ctx = relay_context(&clock, &gate, &net, inbound.addr(), address, &backend);
        ctx.stop = Some(stop.clone());
        // What the client sends ahead fills this, so the relay does not
        // read it any more, and every deadline is far away: only the job's
        // end can end the exchange.
        ctx.settings.max_pipelined = 1;
        // Past the guard below, but not for ever: a stuck exchange holds up
        // the end of the runtime, and so the failure.
        ctx.relay.upstream_response = 3 * HANG_GUARD;
        ctx.relay.upstream_idle = 3 * HANG_GUARD;
        let events = ctx.bus.subscribe_thread(None);
        listeners.push((inbound, ctx, events));
    }

    let (seen, states) = on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let (mut handles, mut relays, mut clients, mut events) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        // The first job's request has the turn, the second's waits for it.
        for (at, (inbound, mut ctx, published)) in listeners.into_iter().enumerate() {
            let handle = jobs
                .start(&cx, JobSpec::new("crawl", json!({})).max_requests(2))
                .await
                .expect("job starts");
            let job = handle.job_ref();
            ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
            let mut client = net.client(inbound.addr()).expect("job client");
            let (server, _) = inbound.accept().await.expect("accept job client");
            relays.push(
                job.spawn(move |cx| async move {
                    let info = conn_info(ListenerRole::Job(Origin::Crawl));
                    Box::pin(serve_http1(&cx, &ctx, server, info)).await
                })
                .expect("a task of the job"),
            );
            let request = format!(
                "GET /{at} HTTP/1.1\r\nHost: {HOST}:{}\r\n\r\nG",
                address.port()
            );
            client
                .write_all(request.as_bytes())
                .await
                .expect("write job request");
            if at == 0 {
                wait_blocking(&cx, || lock(&lab).seen == 1).await;
            } else {
                assert!(
                    backend.wait_until_waiting_for_turn(1, HANG_GUARD),
                    "the second job's request waits for the host's one turn"
                );
            }
            handles.push(handle);
            clients.push(client);
            events.push(published);
        }
        let waiting = handles.pop().expect("the waiting job");
        let first = handles.pop().expect("the job with the turn");

        let ender = match order {
            Order::WaitingFirst(end, _) => {
                rows.hold(waiting.id().0);
                std::thread::spawn(move || match end {
                    OwnEnd::Finished => drop(waiting.finish(json!({}))),
                    OwnEnd::Failed => drop(waiting.fail("lab", "a failure", json!({}))),
                    OwnEnd::Dropped => drop(waiting),
                })
            }
            Order::ShutdownHeldAtFirst => {
                rows.hold(first.id().0);
                let jobs = jobs.clone();
                std::thread::spawn(move || {
                    assert_eq!(jobs.shutdown("the lab stops"), 2);
                    drop(waiting);
                })
            }
        };
        wait_blocking(&cx, || rows.has_arrived()).await;
        match order {
            Order::WaitingFirst(_, Frees::Answer) => open(&lab),
            Order::WaitingFirst(_, Frees::Shutdown) => {
                jobs.shutdown("the lab stops");
            }
            Order::ShutdownHeldAtFirst => {}
        }
        let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
        // th-2dbe5w: the waiting request's exchange ends by itself, its
        // client not read: its job's region is cancelled only after the row,
        // which is still held.
        let mut waiting_relay = relays.pop().expect("the waiting relay");
        let deadline = Instant::now() + HANG_GUARD;
        while seen == 1 && !waiting_relay.is_finished() && Instant::now() < deadline {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        let ended_by_itself = waiting_relay.is_finished();
        rows.release();
        ender.join().expect("the job's end");
        // Before the join: an exchange that waits for its client here would
        // not see its region's cancel either.
        if seen == 1 {
            assert!(ended_by_itself, "{order:?}: its exchange waited");
        }
        let _ = waiting_relay.join(&cx).await;
        for mut relay in relays {
            let _ = relay.join(&cx).await;
        }
        drop((first, clients));
        peers.stop(&cx).await;
        (seen, final_states(&events[1]))
    });
    assert_eq!(seen, 1, "{order:?}: an ended job's request was sent");
    assert_eq!(states, [FlowState::Error], "{order:?}: it was never sent");
}

/// bn-20hlw (th-1lkj9b): from the moment a job has its end, none of its
/// requests starts, whoever frees the turn it waits for.
#[test]
fn a_job_with_an_end_never_starts_its_request_when_a_turn_is_freed() {
    for end in [OwnEnd::Finished, OwnEnd::Failed, OwnEnd::Dropped] {
        a_turn_freed_beside_an_ended_job(Order::WaitingFirst(end, Frees::Answer));
    }
}

/// bn-20hlw (th-1lkj9b): the same when the engine's stop of the other job
/// frees it; the stop itself skips the job that has its end.
#[test]
fn a_shutdown_never_starts_the_request_of_a_job_that_is_ending() {
    for end in [OwnEnd::Finished, OwnEnd::Failed, OwnEnd::Dropped] {
        a_turn_freed_beside_an_ended_job(Order::WaitingFirst(end, Frees::Shutdown));
    }
}

/// bn-20hlw: the engine stops its jobs as one stop: the first gives no turn
/// to a request of the next.
#[test]
fn a_shutdown_never_starts_the_request_of_the_job_it_stops_next() {
    a_turn_freed_beside_an_ended_job(Order::ShutdownHeldAtFirst);
}

/// bn-20hlw (th-2dbe5w): a stream ends with its connection, not at a
/// deadline, also when its client may send only one byte ahead and sent its
/// body in pieces.
///
/// Every deadline is an hour, so only the connection's end can end it. The
/// workers are held before the transport until that end has come. The relay
/// reads the client all along: a streamed upload goes out chunked, so the
/// transport has it only after the client's `END_STREAM`, and nothing comes
/// on the stream after that.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the client, its two streams and the ending form one witness"
)]
fn a_stream_with_the_transport_ends_with_its_connection() {
    let (address, lab) = h2_lab(usize::MAX);
    let worker = DispatchPause::default();
    let backend = ImpersonateBackend::spawn("chrome-149", &[])
        .expect("backend")
        .with_stream_pauses_for_test(StreamPauses {
            worker: Some(worker.clone()),
            ungated: true,
            ..StreamPauses::default()
        });
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let pki = LabPki::new(20, clock.clone()).expect("proxy PKI");
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18095".parse().expect("virtual listener"));
    let mut ctx = relay_context(&clock, &gate, &net, inbound.addr(), address, &backend);
    ctx.settings = ConnSettings::new(HOUR, HOUR);
    ctx.settings.max_pipelined = 1;
    ctx.relay.upstream_response = HOUR;
    ctx.relay.upstream_idle = HOUR;
    ctx.relay.capture_give_up = HOUR;
    ctx.minter = Arc::new(MinterSlot::new(pki.minter()));
    ctx.interception = Arc::new(Interception::default().with_http2(Some(Limits::default())));
    let events = ctx.bus.subscribe_thread(None);

    on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let client = net.client(inbound.addr()).expect("client");
        let (server, _) = inbound.accept().await.expect("accept client");
        let mut relay = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    conn_info(ListenerRole::Main),
                ))
                .await
            })
            .expect("relay task");
        let authority = format!("{HOST}:{}", address.port());
        let mut client = h2_client(client, &authority, &pki, clock).await;

        let head = h2_head("POST", &authority, "/upload");
        let upload = client.open_stream(head, false).await.expect("open stream");
        for (piece, end) in [("a", false), ("b", false), ("", true)] {
            client
                .send_data(upload, Bytes::from_static(piece.as_bytes()), end)
                .await
                .expect("a piece of the body");
        }
        worker.wait_until_arrived();
        client
            .open_stream(h2_head("GET", &authority, "/next"), true)
            .await
            .expect("open stream");
        let mut flows = Vec::new();
        wait_blocking(&cx, || {
            flows.extend(transitions(&events));
            let started = |t: &&FlowTransition| matches!(t, FlowTransition::Started);
            flows.iter().filter(started).count() == 2
        })
        .await;

        drop(client);
        let ended = |flows: &[FlowTransition]| {
            flows
                .iter()
                .filter_map(|t| match t {
                    FlowTransition::Finished { state, .. } => Some(*state),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        wait_blocking(&cx, || {
            flows.extend(transitions(&events));
            !ended(&flows).is_empty()
        })
        .await;
        worker.release();
        wait_blocking(&cx, || relay.is_finished()).await;
        let _ = relay.join(&cx).await;
        flows.extend(transitions(&events));
        assert_eq!(ended(&flows), [FlowState::Interrupted; 2]);
        peers.stop(&cx).await;
    });
    assert_eq!(lock(&lab).seen, 0, "neither was sent");
}
