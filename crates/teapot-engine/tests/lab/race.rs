//! Lab tests of the race engine (`teapot_engine::race`, bn-ubh3): HTTP/1
//! last-byte synchronisation, on the lab's virtual clock and network.
//!
//! The origin is either the testbed's coupons (`POST /app/race/coupon/{id}/redeem`
//! is racy: every request that arrives inside its 200 ms window passes the
//! check; `/app/race/safe-coupon/...` is the control) or a plain HTTP peer
//! that counts. What the engine promises is measured at the peer: bytes
//! received, requests completed, connections closed. The dialer is wrapped
//! (`Wire`) to record every write and to stall or refuse chosen
//! connections, so a test can stand the race still between the staging and
//! the release and look.
//!
//! The units of every coupon test are a fresh coupon id; the testbed's
//! state is one per process, so these tests take the same turn as
//! `testbed_spa.rs`.

#![allow(
    clippy::too_many_lines,
    reason = "a scenario test and the rig that runs it read best in order"
)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::runtime::yield_now;
use asupersync::time::sleep;
use hallpass::StateDir;
use serde_json::json;
use teapot_api::registry::CommandError;
use teapot_core::flow::{
    Destination, Flow, FlowId, Headers, HttpVersion, Origin, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::Challenges;
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{
    GroupError, JobHandle, JobSpec, Jobs, JobsParts, MemoryRecords, RequestTarget,
};
use teapot_engine::obs::counters::Counters;
use teapot_engine::race::{
    ItemState, JOB_KIND, MAX_RACE, RaceEnd, RaceError, RaceResult, RaceSpec, race,
};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, PeerHandle, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::app::race::{racy_coupon, safe_coupon};
use time::OffsetDateTime;

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const MAX_STEPS: u64 = 40_000_000;
/// A fixed time for the request records (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;
/// What a plain peer answers.
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(T0).expect("a time")
}

fn pass_text(ceiling: Option<u64>) -> String {
    use std::fmt::Write as _;
    let mut text = format!(
        r#"format = 1
id = "race-lab"
name = "race lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = 80
"#
    );
    if let Some(ceiling) = ceiling {
        let _ = write!(text, "\n[ceilings]\n{COUNTER} = {ceiling}\n");
    }
    text
}

fn gate(dir: &Path, clock: &SharedClock, ceiling: Option<u64>) -> Gate {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, pass_text(ceiling)).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate = load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    assert_eq!(scope.add(ScopeEntry::parse(APP).expect("entry")), Ok(true));
    gate.scope().replace(scope);
    gate
}

// ---- the wire: every write recorded, chosen connections stalled or refused ---------------

/// Writes of one connection are held back until [`Stall::open`].
#[derive(Debug, Default)]
struct Stall {
    open: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Stall {
    fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// One write that reached a connection's peer end.
#[derive(Debug, Clone, Copy)]
struct Written {
    conn: usize,
    len: usize,
}

/// The test's dialer: the virtual network, with every write logged in
/// order, the Nth dial's writes stalled and the Mth dial refused.
#[derive(Clone)]
struct Wire {
    net: VirtualNet,
    writes: Arc<Mutex<Vec<Written>>>,
    dials: Arc<AtomicUsize>,
    stall: Option<(usize, Arc<Stall>)>,
    refuse: Option<usize>,
    /// bn-1wv04: `scope clear` once this dial is made.
    clear: Option<(usize, Gate)>,
}

impl Wire {
    fn log(&self) -> Vec<Written> {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct Probe {
    inner: NetStream,
    conn: usize,
    writes: Arc<Mutex<Vec<Written>>>,
    stall: Option<Arc<Stall>>,
}

impl AsyncRead for Probe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Probe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some(stall) = &self.stall
            && !stall.open.load(Ordering::SeqCst)
        {
            *stall.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let out = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &out {
            self.writes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Written {
                    conn: self.conn,
                    len: *n,
                });
        }
        out
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Dial for Wire {
    type Stream = Probe;

    async fn dial(&self, cx: &Cx, addr: SocketAddr, timeout: Duration) -> Result<Probe, DialError> {
        let conn = self.dials.fetch_add(1, Ordering::SeqCst);
        if self.refuse == Some(conn) {
            return Err(DialError::Refused { addr });
        }
        let inner = Dial::dial(&self.net, cx, addr, timeout).await?;
        if let Some((n, gate)) = &self.clear
            && *n == conn
        {
            gate.scope().replace(Scope::default());
        }
        Ok(Probe {
            inner,
            conn,
            writes: Arc::clone(&self.writes),
            stall: self
                .stall
                .as_ref()
                .filter(|(n, _)| *n == conn)
                .map(|(_, s)| Arc::clone(s)),
        })
    }
}

// ---- the store ------------------------------------------------------------------------

struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

/// A flow and the job it was sent in.
struct Stored {
    flow: Flow,
    job: Option<u64>,
}

impl Stored {
    fn tagged(&self, tag: &str) -> bool {
        self.flow.annotations.tags.contains(tag)
    }
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("race-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(fixed_time),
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

    fn handle(&self) -> teapot_store::budget::CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    fn finish(mut self) -> Vec<Stored> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let rows: Vec<(i64, Option<i64>)> = conn
            .prepare("SELECT id, job FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        rows.into_iter()
            .map(|(id, job)| Stored {
                flow: reader
                    .get(FlowId(u64::try_from(id).expect("id")))
                    .expect("get")
                    .expect("flow"),
                job: job.map(|j| u64::try_from(j).expect("job")),
            })
            .collect()
    }
}

// ---- the world ------------------------------------------------------------------------

type Sender = SessionSend<ScriptedResolver, Wire>;

/// What a scenario holds.
#[derive(Clone)]
struct Ctl {
    sender: Sender,
    jobs: Jobs,
    records: Arc<MemoryRecords>,
    stop: StopController,
    allocator: Allocator,
    wire: Wire,
    stall: Arc<Stall>,
    /// The peer, when the origin is a lab peer (the testbed has none).
    peer: Option<PeerHandle>,
    net: VirtualNet,
}

impl Ctl {
    async fn job(&self, cx: &Cx) -> JobHandle {
        self.jobs
            .start(cx, JobSpec::new(JOB_KIND, json!({})))
            .await
            .expect("start the race job")
    }

    async fn referenced_job(&self, cx: &Cx, reference: &str) -> JobHandle {
        self.jobs
            .start(
                cx,
                JobSpec::new(JOB_KIND, json!({}))
                    .reference("0123456789abcdef0123456789abcdef", reference),
            )
            .await
            .expect("start the referenced race job")
    }
}

/// What stands at the app's address.
enum At {
    Testbed,
    Peer(Peer),
}

struct Opts {
    ceiling: Option<u64>,
    limits: JobLimits,
    origin: At,
    /// The Nth dial (0 based) has its writes stalled until the test opens it.
    stall_dial: Option<usize>,
    refuse_dial: Option<usize>,
    /// The app leaves the scope once the Nth dial is made.
    clear_dial: Option<usize>,
}

impl Opts {
    fn testbed() -> Self {
        Self {
            ceiling: Some(500),
            limits: JobLimits::default(),
            origin: At::Testbed,
            stall_dial: None,
            refuse_dial: None,
            clear_dial: None,
        }
    }

    fn peer(peer: Peer) -> Self {
        Self {
            origin: At::Peer(peer),
            ..Self::testbed()
        }
    }
}

struct Ran<T> {
    out: T,
    flows: Vec<Stored>,
    /// Units the allocator has left at the end (`None`: not metered).
    left: Option<u64>,
}

fn run<T, F, Fut>(seed: u64, opts: Opts, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let _turn = crate::testbed_spa::turn();
    let net = VirtualNet::new();
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new().script(APP, [Step::answer(ip(APP_IP))]);
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock, opts.ceiling);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let Opts {
        ceiling,
        limits,
        origin,
        stall_dial,
        refuse_dial,
        clear_dial,
    } = opts;
    let stall = Arc::new(Stall::default());
    let wire = Wire {
        net: net.clone(),
        writes: Arc::default(),
        dials: Arc::default(),
        stall: stall_dial.map(|n| (n, Arc::clone(&stall))),
        refuse: refuse_dial,
        clear: clear_dial.map(|n| (n, gate.clone())),
    };
    let lab = Lab::new("race")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let (handle, testbed) = match origin {
                At::Peer(p) => (Some(net.peer(sock(APP_IP, 80), p)), None),
                At::Testbed => {
                    let listener = net.listen(sock(APP_IP, 80));
                    let task = cx
                        .spawn(move |scx| async move {
                            name_task(&scx, "testbed");
                            teapot_testbed::server::serve(
                                scx,
                                listener,
                                None,
                                teapot_testbed::server::Recorder::new(),
                            )
                            .await;
                        })
                        .expect("spawn testbed");
                    (None, Some(task))
                }
            };
            let peers = net.start(&cx).expect("peers");
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = if ceiling.is_some() {
                Allocator::with(
                    &gate,
                    &stop,
                    &clock,
                    Arc::new(StateDirSpender(state_dir)),
                    SpendOn::Caller,
                )
            } else {
                Allocator::off()
            };
            let records = MemoryRecords::new();
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits,
                records: Arc::clone(&records) as _,
                challenge_host_limit: 3,
                challenge_solve: true,
            });
            let connector = RelayParts::new(Arc::new(gate.clone()), Vec::new()).connector(
                &clock,
                &Arc::new(resolver),
                &Arc::new(wire.clone()),
                &ConnSettings {
                    upstream_timeout: TIME.connect,
                    ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                },
            );
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator: allocator.clone(),
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            })
            .with_challenges(Challenges::bundled(ChallengeConfig::default()));
            let sender = SessionSend::new(client, Sessions::new(clock));
            let ctl = Ctl {
                sender: sender.clone(),
                jobs,
                records,
                stop,
                allocator: allocator.clone(),
                wire,
                stall,
                peer: handle,
                net: net.clone(),
            };
            // No `committed()`: the writer commits on a real thread; the
            // store's shutdown (`Store::finish`) drains it.
            let out = scenario(cx.clone(), ctl).await;
            drop(sender);
            if let Some(mut testbed) = testbed {
                testbed.abort();
                let _ = testbed.join(&cx).await;
            }
            peers.stop(&cx).await;
            (out, allocator.left())
        });
    let (out, left) = lab.output;
    let flows = store.finish();
    drop(dir);
    Ran { out, flows, left }
}

// ---- requests -------------------------------------------------------------------------

fn request(method: &str, target: &str) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    headers.push("Accept", "*/*");
    headers.push("Content-Type", "application/json");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(fixed_time()),
    }
}

fn destination() -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: APP.to_owned(),
        port: 80,
    }
}

fn post(target: &str) -> SessionRequest {
    let send = Replay::replay(
        Message::Request {
            request: Box::new(request("POST", target)),
            body: Some(b"{\"coupon\":\"teapot\"}".to_vec()),
        },
        destination(),
        None,
    );
    SessionRequest::new(send, None)
}

fn target() -> RequestTarget {
    RequestTarget::new("http", APP, 80)
}

fn redeem(kind: &str, id: &str) -> String {
    format!("/app/race/{kind}/{id}/redeem")
}

fn statuses(result: &RaceResult) -> Vec<Option<u16>> {
    result.items.iter().map(|i| i.status).collect()
}

fn count(result: &RaceResult, status: u16) -> usize {
    result
        .items
        .iter()
        .filter(|i| i.status == Some(status))
        .count()
}

/// Bytes written so far, per connection (by dial order).
fn per_conn(log: &[Written]) -> std::collections::BTreeMap<usize, usize> {
    let mut by = std::collections::BTreeMap::new();
    for w in log {
        *by.entry(w.conn).or_insert(0) += w.len;
    }
    by
}

/// Bytes the origin has received, over every connection.
fn received(net: &VirtualNet) -> u64 {
    net.connections().iter().map(|c| c.far.bytes_in).sum()
}

/// Hands the scheduler to other tasks until `done` holds.
async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..100_000 {
        if done() {
            return;
        }
        yield_now().await;
    }
    panic!("the condition never came");
}

// ---- the race ---------------------------------------------------------------------------

/// The size of a request on the wire, as the peer sees it: found out from a
/// first plain peer that kept the head.
const POST_TARGET: &str = "/app/race/coupon/unused/redeem";

#[test]
fn twenty_last_bytes_land_in_one_step_and_the_peer_sees_no_complete_request_before() {
    let ran = run(
        1,
        Opts {
            stall_dial: Some(19),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let sender = ctl.sender.clone();
            let allocator = ctl.allocator.clone();
            let mut running = cx
                .spawn(move |rcx| async move {
                    race(
                        &rcx,
                        &sender,
                        &allocator,
                        &jobref,
                        RaceSpec::copies(&post(POST_TARGET), 20, "lab race"),
                    )
                    .await
                })
                .expect("spawn the race");
            let peer = ctl.peer.clone().expect("peer");
            // 19 requests are staged (all but the last byte written); the
            // 20th has written nothing: its writes are stalled.
            until(|| per_conn(&ctl.wire.log()).len() >= 19).await;
            for _ in 0..200 {
                yield_now().await;
            }
            let staged = per_conn(&ctl.wire.log());
            let bytes_while_held = peer.bytes_received();
            let completed_while_held = peer.requests().len();
            let answered_while_held = peer.bytes_sent();
            ctl.stall.open();
            let result = running.join(&cx).await.expect("race");
            let log = ctl.wire.log();
            let requests = peer.requests().len();
            drop(job.finish(json!({})));
            (
                staged,
                bytes_while_held,
                completed_while_held,
                answered_while_held,
                result,
                log,
                requests,
            )
        },
    );
    let (staged, held_bytes, held_complete, held_answers, result, log, requests) = ran.out;
    let result = result.expect("the race ran");
    // While held: 19 connections have everything but the last byte of the
    // head, the same on each, no request is complete at the peer, nothing
    // was answered, and the 20th wrote nothing yet.
    assert_eq!(staged.len(), 19, "{staged:?}");
    let held_each = *staged.values().next().expect("one staged");
    assert!(
        staged.values().all(|n| *n == held_each),
        "19 staged requests of one size: {staged:?}"
    );
    assert_eq!(held_bytes, 19 * held_each as u64);
    assert_eq!(held_complete, 0, "no complete request before the release");
    assert_eq!(held_answers, 0);
    // Released: every last byte in one step of the race's task, and the
    // 20 writes are the last 20 on the wire, one on each connection, back
    // to back with nothing between them.
    assert_eq!(result.end, RaceEnd::Released);
    assert_eq!(result.released, 20);
    assert_eq!(result.release_steps_apart, Some(0), "{result:?}");
    assert_eq!(result.release_spread_ns, Some(0));
    let release = &log[log.len() - 20..];
    let mut conns: Vec<usize> = release.iter().map(|w| w.conn).collect();
    conns.sort_unstable();
    conns.dedup();
    assert_eq!(conns.len(), 20, "one release write on each connection");
    // The same size on each (the last byte of the head and the body), and
    // it is all that was missing: the whole request is there afterwards.
    let tail = release[0].len;
    assert!(release.iter().all(|w| w.len == tail), "{release:?}");
    let all: usize = log.iter().map(|w| w.len).sum();
    assert_eq!(all, 20 * (held_each + tail), "{log:?}");
    assert_eq!(requests, 20);
    assert!(result.items.iter().all(|i| i.state == ItemState::Answered));
    assert!(result.items.iter().all(|i| i.first_byte_at_ns.is_some()));
    assert_eq!(statuses(&result), vec![Some(200); 20]);
    // Origin race, the job's id, 20 units.
    let flows: Vec<&Stored> = ran.flows.iter().collect();
    assert_eq!(flows.len(), 20);
    assert!(flows.iter().all(|f| f.flow.origin == Origin::Race));
    assert!(flows.iter().all(|f| f.job == Some(result.job)));
    assert_eq!(ran.left, Some(500 - 20));
}

#[test]
fn a_racy_coupon_is_redeemed_by_all_twenty_and_a_safe_one_by_exactly_one() {
    let ran = run(2, Opts::testbed(), |cx, ctl| async move {
        let mut out = Vec::new();
        for kind in ["coupon", "safe-coupon"] {
            let id = format!("LAB-{kind}");
            let job = ctl.job(&cx).await;
            let result = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &job.job_ref(),
                RaceSpec::copies(&post(&redeem(kind, &id)), 20, "coupon race"),
            )
            .await
            .expect("race");
            drop(job.finish(json!({})));
            out.push((id, result));
        }
        out
    });
    let (racy_id, racy) = &ran.out[0];
    let (safe_id, safe) = &ran.out[1];
    assert_eq!(racy.end, RaceEnd::Released);
    assert_eq!(count(racy, 200), 20, "{:?}", statuses(racy));
    assert_eq!(racy.successes(), 20);
    assert_eq!(racy_coupon(racy_id).expect("coupon").granted, 20);
    assert_eq!(safe.end, RaceEnd::Released);
    assert_eq!(count(safe, 200), 1, "{:?}", statuses(safe));
    assert_eq!(count(safe, 409), 19);
    assert_eq!(safe_coupon(safe_id).expect("coupon").granted, 1);
    // The grouped table the plan shows: the anomaly reads out of it.
    let groups = safe.groups();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].count, 1);
    assert_eq!(groups[0].status, Some(200));
    assert_eq!(groups[1].count, 19);
    assert_eq!(ran.left, Some(500 - 40));
}

#[test]
fn with_19_units_left_a_race_of_20_is_refused_and_nothing_reaches_the_peer() {
    let ran = run(
        3,
        Opts {
            ceiling: Some(19),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let refused = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), 20, "lab race"),
            )
            .await;
            let counters = jobref.counters();
            // Peer-asserted: nothing was dialled, nothing reached it.
            let peer = ctl.peer.clone().expect("peer");
            peer.assert_untouched();
            ctl.net.assert_no_dials();
            assert_eq!(ctl.wire.dials.load(Ordering::SeqCst), 0);
            // The 19 units are still there (the refused job ended: a job
            // whose ceiling is reached stops): a race of 19 runs in another.
            let again = ctl.job(&cx).await;
            let ok = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &again.job_ref(),
                RaceSpec::copies(&post(POST_TARGET), 19, "lab race"),
            )
            .await;
            drop(again.finish(json!({})));
            drop(job.finish(json!({})));
            (
                refused,
                counters,
                ok,
                peer,
                ctl.wire.dials.load(Ordering::SeqCst),
            )
        },
    );
    let (refused, counters, ok, peer, dials) = ran.out;
    let Err(refused) = refused else {
        panic!("a race of 20 with 19 units was not refused");
    };
    let RaceError::Units { wanted, left, .. } = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!((*wanted, *left), (20, Some(19)));
    let message = refused.to_string();
    assert!(
        message.contains("20") && message.contains("19") && message.contains("nothing was sent"),
        "{message}"
    );
    assert_eq!(CommandError::from(&refused).reason(), "ceiling-reached");
    assert_eq!(counters.sent, 0);
    assert_eq!(counters.units, 0);
    // The refusal sent nothing: the peer was never dialled, then the
    // smaller race ran with all 19.
    let result = ok.expect("19 run");
    assert_eq!(result.released, 19);
    assert_eq!(dials, 19);
    assert_eq!(peer.accepted(), 19);
    assert_eq!(ran.left, Some(0));
}

#[test]
fn a_referenced_race_commits_every_member_as_one_admitted_batch() {
    let ran = run(
        31,
        Opts {
            ceiling: Some(3),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.referenced_job(&cx, "atomic-three").await;
            let id = job.id().0;
            let result = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &job.job_ref(),
                RaceSpec::copies(&post(POST_TARGET), 3, "referenced race"),
            )
            .await
            .expect("the complete referenced batch is admitted");
            drop(job.finish(json!({})));
            let row = ctl.records.get(id).expect("job row");
            (result, row, ctl.wire.dials.load(Ordering::SeqCst))
        },
    );
    let (result, row, dials) = ran.out;
    assert_eq!(result.released, 3);
    assert_eq!(dials, 3);
    assert_eq!(row.charge_next, 3);
    assert_eq!(row.charges.len(), 3);
    assert_eq!(
        row.charges
            .iter()
            .map(|charge| charge.n)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
    assert!(
        row.charges
            .windows(2)
            .all(|pair| pair[1].seq == pair[0].seq + 1),
        "one atomic batch owns a contiguous logical sequence range: {:?}",
        row.charges
    );
    assert_eq!(ran.left, Some(0));
}

#[test]
fn a_referenced_race_over_the_ceiling_charges_zero_and_dials_nothing() {
    let ran = run(
        32,
        Opts {
            ceiling: Some(2),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.referenced_job(&cx, "atomic-refused").await;
            let id = job.id().0;
            let refused = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &job.job_ref(),
                RaceSpec::copies(&post(POST_TARGET), 3, "referenced race"),
            )
            .await
            .expect_err("the whole referenced batch is refused");
            drop(job.finish(json!({})));
            let row = ctl.records.get(id).expect("job row");
            let peer = ctl.peer.expect("peer");
            peer.assert_untouched();
            ctl.net.assert_no_dials();
            (refused, row, ctl.wire.dials.load(Ordering::SeqCst))
        },
    );
    let (refused, row, dials) = ran.out;
    assert!(matches!(refused, RaceError::Units { .. }), "{refused:?}");
    assert_eq!(dials, 0);
    assert_eq!(
        row.charge_next, 3,
        "the durable recovery bound covers the attempted batch"
    );
    assert!(
        row.charges.is_empty(),
        "an atomic refusal records no paid prefix"
    );
    assert_eq!(ran.left, Some(2));
}

#[test]
fn a_referenced_race_rejected_by_group_admission_never_reaches_hallpass() {
    let ran = run(
        33,
        Opts {
            ceiling: Some(3),
            limits: JobLimits {
                max_requests: 2,
                ..JobLimits::default()
            },
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.referenced_job(&cx, "admission-refused").await;
            let id = job.id().0;
            let refused = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &job.job_ref(),
                RaceSpec::copies(&post(POST_TARGET), 3, "referenced race"),
            )
            .await
            .expect_err("the group cannot be admitted");
            drop(job.finish(json!({})));
            (refused, ctl.records.get(id).expect("job row"))
        },
    );
    let (refused, row) = ran.out;
    assert!(matches!(refused, RaceError::Group(_)), "{refused:?}");
    assert_eq!(row.charge_next, 0);
    assert_eq!(row.charges.len(), 0);
    assert_eq!(ran.left, Some(3));
}

#[test]
fn a_race_of_the_wrong_shape_is_refused_before_anything_is_dialled_or_spent() {
    let ran = run(
        4,
        Opts::peer(Peer::http(HttpPeer::new().respond(OK))),
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            // One request of the 20 goes to another host: a race holds one.
            let mut requests = vec![post(POST_TARGET); 19];
            let mut other = post(POST_TARGET);
            "elsewhere.test".clone_into(&mut other.send.destination.host);
            requests.push(other);
            let scope = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::of(requests, "lab race"),
            )
            .await;
            let size = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), 1, "lab race"),
            )
            .await;
            let big = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), MAX_RACE + 1, "lab race"),
            )
            .await;
            let wide = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), 33, "lab race"),
            )
            .await;
            drop(job.finish(json!({})));
            (scope, size, big, wide, ctl.peer.clone().expect("peer"))
        },
    );
    let (scope, size, big, wide, peer) = ran.out;
    assert!(
        matches!(scope, Err(RaceError::MixedHosts { .. })),
        "{scope:?}"
    );
    assert!(matches!(size, Err(RaceError::Size { asked: 1, .. })));
    assert!(matches!(big, Err(RaceError::Size { .. })));
    assert!(
        matches!(
            wide,
            Err(RaceError::Group(GroupError::Concurrency {
                wanted: 33,
                most: 32
            }))
        ),
        "{wide:?}"
    );
    peer.assert_untouched();
    assert_eq!(ran.left, Some(500), "nothing was spent");
}

#[test]
fn a_scope_refusal_of_any_request_refuses_the_race_whole_with_zero_bytes() {
    let ran = run(
        5,
        Opts::peer(Peer::http(HttpPeer::new().respond(OK))),
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            // All 20 go to a host that is not in scope: refused whole by the
            // scope check, before any unit, connection or byte.
            let mut bad = post(POST_TARGET);
            "elsewhere.test".clone_into(&mut bad.send.destination.host);
            let out = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&bad, 20, "lab race"),
            )
            .await;
            let counters = jobref.counters();
            drop(job.finish(json!({})));
            (
                out,
                counters,
                ctl.peer.clone().expect("peer"),
                ctl.net.clone(),
            )
        },
    );
    let (out, counters, peer, net) = ran.out;
    let Err(refused) = out else {
        panic!("an out-of-scope race ran");
    };
    assert!(
        matches!(refused, RaceError::Refused { index: 0, .. }),
        "{refused:?}"
    );
    assert_eq!(CommandError::from(&refused).reason(), "out-of-scope");
    assert_eq!(counters.sent, 0);
    peer.assert_untouched();
    net.assert_no_dials();
    assert_eq!(ran.left, Some(500), "no unit was spent");
}

#[test]
fn teapot_stop_after_the_partial_writes_completes_no_request_and_closes_every_connection() {
    // `teapot stop`, `jobs stop`, and the end of the window coming.
    for (cause, tag) in [
        (0, StopReason::Operator),
        (1, StopReason::Operator),
        (2, StopReason::WindowEnding),
    ] {
        let ran = run(
            6,
            Opts {
                stall_dial: Some(19),
                ..Opts::testbed()
            },
            move |cx, ctl| async move {
                let id = format!("STOP-{cause}");
                let job = ctl.job(&cx).await;
                let jobref = job.job_ref();
                let job_id = jobref.id();
                let sender = ctl.sender.clone();
                let allocator = ctl.allocator.clone();
                let path = redeem("coupon", &id);
                let mut running = cx
                    .spawn(move |rcx| async move {
                        race(
                            &rcx,
                            &sender,
                            &allocator,
                            &jobref,
                            RaceSpec::copies(&post(&path), 20, "lab race"),
                        )
                        .await
                    })
                    .expect("spawn the race");
                until(|| per_conn(&ctl.wire.log()).len() >= 19).await;
                for _ in 0..200 {
                    yield_now().await;
                }
                let staged = per_conn(&ctl.wire.log()).len();
                let held_bytes = received(&ctl.net);
                match cause {
                    1 => {
                        // `jobs stop`.
                        assert!(ctl.jobs.stop_job(job_id, "operator stop").is_some());
                    }
                    2 => {
                        ctl.stop
                            .stop(StopReason::WindowEnding, "the window is ending");
                    }
                    _ => {
                        // `teapot stop`.
                        ctl.stop.stop(StopReason::Operator, "teapot stop");
                    }
                }
                let result = running.join(&cx).await.expect("race");
                // Let the origin see the closes.
                for _ in 0..200 {
                    yield_now().await;
                }
                let lanes = ctl.jobs.lanes().in_flight();
                let counters = ctl.jobs.lanes().status();
                drop(job.finish(json!({})));
                let after = received(&ctl.net);
                (
                    id,
                    staged,
                    result,
                    lanes,
                    counters.in_flight,
                    (held_bytes, after),
                )
            },
        );
        let (id, staged, result, lanes, in_flight, (held_bytes, after)) = ran.out;
        let result = result.expect("the race ran");
        assert_eq!(staged, 19, "19 partial writes before the stop");
        assert!(
            matches!(result.end, RaceEnd::Stopped { .. }),
            "{:?}",
            result.end
        );
        assert_eq!(result.released, 0, "no last byte was written");
        assert!(
            result.items.iter().all(|i| i.state == ItemState::Stopped),
            "{:?}",
            result.items
        );
        // No last byte reached the origin: it received no more after the
        // stop than it had while the race was held.
        assert!(held_bytes > 0);
        assert_eq!(after, held_bytes, "bytes arrived after the stop");
        // The origin acted on none: the coupon was never even created.
        assert!(racy_coupon(&id).is_none(), "the origin saw a request");
        // The host and the lanes are free.
        assert_eq!((lanes, in_flight), (0, 0));
        // Every flow is a partial request, tagged with the stop.
        assert!(!ran.flows.is_empty());
        for f in &ran.flows {
            assert_eq!(f.flow.origin, Origin::Race);
            assert!(f.tagged(tag.tag()), "{:?}", f.flow.annotations.tags);
        }
        assert_eq!(ran.left, Some(500 - 20), "the units were reserved and used");
    }
}

#[test]
fn a_held_connection_that_dies_before_the_release_aborts_the_race_and_is_not_reported_as_sent() {
    // The peer closes the 7th connection as soon as it has read something.
    let seen = Arc::new(AtomicUsize::new(0));
    let peer = {
        let seen = Arc::clone(&seen);
        Peer::handler(move |_cx: Cx, mut conn: teapot_lab::peer::PeerConn| {
            let seen = Arc::clone(&seen);
            async move {
                use asupersync::io::AsyncReadExt as _;
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0_u8; 4096];
                // Read a little (the partial request), then maybe hang up.
                let Ok(read) = conn.stream.read(&mut buf).await else {
                    return;
                };
                if n == 6 || read == 0 {
                    return;
                }
                // The rest wait: read until the client closes.
                while matches!(conn.stream.read(&mut buf).await, Ok(n) if n > 0) {}
            }
        })
    };
    // The 10th connection's writes are stalled, so the other 9 stand staged
    // while the peer hangs up on one of them.
    let ran = run(
        7,
        Opts {
            stall_dial: Some(9),
            ..Opts::peer(peer)
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let (sender, allocator, counted) =
                (ctl.sender.clone(), ctl.allocator.clone(), jobref.clone());
            let mut running = cx
                .spawn(move |rcx| async move {
                    race(
                        &rcx,
                        &sender,
                        &allocator,
                        &counted,
                        RaceSpec::copies(&post(POST_TARGET), 10, "lab race"),
                    )
                    .await
                })
                .expect("spawn the race");
            until(|| per_conn(&ctl.wire.log()).len() >= 9).await;
            for _ in 0..200 {
                yield_now().await;
            }
            ctl.stall.open();
            let result = running.join(&cx).await.expect("race");
            let counters = jobref.counters();
            drop(job.finish(json!({})));
            (result, counters, ctl.wire.log())
        },
    );
    let (result, counters, log) = ran.out;
    let result = result.expect("the race ran");
    assert!(
        matches!(result.end, RaceEnd::Aborted { .. }),
        "{:?}",
        result.end
    );
    assert_eq!(result.released, 0);
    assert!(
        result.items.iter().all(|i| i.state == ItemState::Withheld),
        "{:?}",
        result.items
    );
    // One write on each of the 9 staged connections (the staged part), none
    // on the stalled one, which gave up with the race: no release write.
    assert_eq!(log.len(), 9, "no last byte was written: {log:?}");
    assert_eq!(per_conn(&log).len(), 9, "{log:?}");
    assert_eq!(ran.flows.len(), 10, "every request left a flow");
    // Not sent: the job counts no request, and every flow says it was
    // withheld, never outcome-unknown.
    assert_eq!(counters.sent, 0);
    assert!(!ran.flows.is_empty());
    assert!(ran.flows.iter().all(|f| f.tagged("race-withheld")));
    assert!(ran.flows.iter().all(|f| !f.tagged("outcome-unknown")));
}

/// bn-1wv04: the last connection is made, no first byte is out: not started.
#[test]
fn a_race_whose_host_leaves_the_scope_once_it_is_connected_writes_nothing_and_uses_no_unit() {
    let ran = run(
        9,
        Opts {
            clear_dial: Some(9),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let spec = RaceSpec::copies(&post(POST_TARGET), 10, "lab race");
            let result = race(&cx, &ctl.sender, &ctl.allocator, &jobref, spec).await;
            drop(job.finish(json!({})));
            (result, ctl.net.clone(), ctl.peer.clone().expect("peer"))
        },
    );
    let (result, net, peer) = ran.out;
    let result = result.expect("the race was admitted");
    assert!(
        matches!(result.end, RaceEnd::Aborted { .. }),
        "{:?}",
        result.end
    );
    assert_eq!(result.released, 0);
    assert_eq!(net.dials().len(), 10, "every connection was made");
    assert_eq!(peer.bytes_received(), 0, "not one byte reached the peer");
    assert_eq!(ran.left, Some(500), "no unit was used");
}

#[test]
fn a_refused_connection_aborts_the_race_before_any_byte_is_written() {
    let ran = run(
        8,
        Opts {
            refuse_dial: Some(6),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let result = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), 10, "lab race"),
            )
            .await;
            drop(job.finish(json!({})));
            (result, ctl.peer.clone().expect("peer"))
        },
    );
    let (result, peer) = ran.out;
    let result = result.expect("the race ran");
    assert!(
        matches!(result.end, RaceEnd::Aborted { .. }),
        "{:?}",
        result.end
    );
    assert_eq!(result.released, 0);
    // Every connection that opened was closed with nothing written.
    assert_eq!(peer.bytes_received(), 0, "not one byte reached the peer");
    assert_eq!(peer.requests().len(), 0);
    assert!(
        ran.flows.is_empty(),
        "nothing was written, nothing recorded"
    );
    assert!(
        result.items.iter().all(|i| matches!(
            i.state,
            ItemState::Withheld | ItemState::Failed | ItemState::Refused
        )),
        "{:?}",
        result.items
    );
}

#[test]
fn a_request_whose_answer_never_comes_is_outcome_unknown_and_never_sent_again() {
    // The peer reads the whole request on its 4th connection and hangs up
    // without answering; the others answer.
    let seen = Arc::new(AtomicUsize::new(0));
    let heads = Arc::new(AtomicUsize::new(0));
    let peer = {
        let (seen, heads) = (Arc::clone(&seen), Arc::clone(&heads));
        Peer::handler(move |_cx: Cx, mut conn: teapot_lab::peer::PeerConn| {
            let (seen, heads) = (Arc::clone(&seen), Arc::clone(&heads));
            async move {
                use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                heads.fetch_add(1, Ordering::SeqCst);
                if n == 3 {
                    return;
                }
                let _ = conn.stream.write_all(OK).await;
            }
        })
    };
    let ran = run(9, Opts::peer(peer), |cx, ctl| async move {
        let job = ctl.job(&cx).await;
        let jobref = job.job_ref();
        let result = race(
            &cx,
            &ctl.sender,
            &ctl.allocator,
            &jobref,
            RaceSpec::copies(&post(POST_TARGET), 8, "lab race"),
        )
        .await;
        // Time passes: nothing is sent again.
        sleep(cx.now(), Duration::from_secs(30)).await;
        let counters = jobref.counters();
        drop(job.finish(json!({})));
        (result, counters)
    });
    let (result, counters) = ran.out;
    let result = result.expect("the race ran");
    assert_eq!(result.end, RaceEnd::Released);
    let unknown = result
        .items
        .iter()
        .filter(|i| i.state == ItemState::OutcomeUnknown)
        .count();
    assert_eq!(unknown, 1, "{:?}", result.items);
    assert_eq!(count(&result, 200), 7);
    assert_eq!(
        heads.load(Ordering::SeqCst),
        8,
        "exactly 8 requests, no retry"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 8, "exactly 8 connections");
    assert_eq!(counters.sent, 8, "its last byte was written: it counts");
    assert_eq!(counters.errors, 1);
    let tagged = ran
        .flows
        .iter()
        .filter(|f| f.tagged("outcome-unknown"))
        .count();
    assert_eq!(tagged, 1);
    assert_eq!(ran.flows.len(), 8);
    assert!(ran.flows.iter().all(|f| f.flow.origin == Origin::Race));
}

#[test]
fn a_race_holds_the_host_so_no_other_request_gets_a_turn_until_it_is_over() {
    let ran = run(
        10,
        Opts {
            stall_dial: Some(9),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let other = ctl.job(&cx).await;
            let other_ref = other.job_ref();
            let sender = ctl.sender.clone();
            let allocator = ctl.allocator.clone();
            let mut running = cx
                .spawn(move |rcx| async move {
                    race(
                        &rcx,
                        &sender,
                        &allocator,
                        &jobref,
                        RaceSpec::copies(&post(POST_TARGET), 10, "lab race"),
                    )
                    .await
                })
                .expect("spawn the race");
            until(|| per_conn(&ctl.wire.log()).len() >= 9).await;
            // Another job asks for the host while the race holds it.
            let waiting = cx
                .spawn(move |wcx| async move {
                    let admitted = other_ref.admit(&wcx, "other", &target()).await;
                    let at = wcx.now().as_nanos();
                    drop(admitted);
                    at
                })
                .expect("spawn the other job");
            sleep(cx.now(), Duration::from_secs(1)).await;
            let waiting_after_a_second = !waiting.is_finished();
            let opened_at = cx.now().as_nanos();
            ctl.stall.open();
            let result = running.join(&cx).await.expect("race");
            let mut waiting = waiting;
            let admitted_at = waiting.join(&cx).await.expect("admitted");
            drop(job.finish(json!({})));
            drop(other.finish(json!({})));
            (result, waiting_after_a_second, opened_at, admitted_at)
        },
    );
    let (result, waiting, opened_at, admitted_at) = ran.out;
    let result = result.expect("the race ran");
    assert_eq!(result.end, RaceEnd::Released);
    assert!(waiting, "the other job waited for the host for a second");
    assert!(
        admitted_at >= opened_at,
        "its turn came after the race was released"
    );
}

// ---- more ends of a race ------------------------------------------------------------------

#[test]
fn a_request_budget_with_less_room_than_the_race_needs_refuses_it_whole_and_the_job_goes_on() {
    let ran = run(
        11,
        Opts::peer(Peer::http(HttpPeer::new().respond(OK))),
        |cx, ctl| async move {
            let job = ctl
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})).max_requests(10))
                .await
                .expect("start");
            let jobref = job.job_ref();
            let refused = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), 20, "lab race"),
            )
            .await;
            let ending = jobref.ending();
            // The job is not over: a race of 10 fits.
            let fits = race(
                &cx,
                &ctl.sender,
                &ctl.allocator,
                &jobref,
                RaceSpec::copies(&post(POST_TARGET), 10, "lab race"),
            )
            .await;
            drop(job.finish(json!({})));
            (refused, ending, fits, ctl.peer.clone().expect("peer"))
        },
    );
    let (refused, ending, fits, _peer) = ran.out;
    let Err(refused) = refused else {
        panic!("a race over the request budget ran");
    };
    assert!(
        matches!(
            refused,
            RaceError::Group(GroupError::Budget {
                wanted: 20,
                left: 10
            })
        ),
        "{refused:?}"
    );
    assert_eq!(CommandError::from(&refused).reason(), "race-over-budget");
    assert_eq!(ending, None, "the job goes on");
    assert_eq!(fits.expect("a race of 10").released, 10);
    // The 20 units of the refused race went back: only the 10 were used.
    assert_eq!(ran.left, Some(500 - 10));
}

#[test]
fn relayed_requests_to_the_held_host_are_counted_and_never_held() {
    let ran = run(
        12,
        Opts {
            stall_dial: Some(4),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let (sender, allocator) = (ctl.sender.clone(), ctl.allocator.clone());
            let mut running = cx
                .spawn(move |rcx| async move {
                    race(
                        &rcx,
                        &sender,
                        &allocator,
                        &jobref,
                        RaceSpec::copies(&post(POST_TARGET), 5, "lab race"),
                    )
                    .await
                })
                .expect("spawn the race");
            until(|| per_conn(&ctl.wire.log()).len() >= 4).await;
            // The relay lets a browser's requests through and reports them.
            let counted = (0..3).filter(|_| ctl.jobs.lanes().relayed(APP)).count();
            ctl.stall.open();
            let result = running.join(&cx).await.expect("race");
            drop(job.finish(json!({})));
            (counted, result)
        },
    );
    let (counted, result) = ran.out;
    let result = result.expect("the race ran");
    assert_eq!(counted, 3);
    assert_eq!(result.relayed_during, 3);
    assert_eq!(result.end, RaceEnd::Released);
}

#[test]
fn a_cancelled_race_closes_its_connections_and_lets_the_host_go() {
    let ran = run(
        13,
        Opts {
            stall_dial: Some(7),
            ..Opts::peer(Peer::http(HttpPeer::new().respond(OK)))
        },
        |cx, ctl| async move {
            let job = ctl.job(&cx).await;
            let jobref = job.job_ref();
            let (sender, allocator, held) =
                (ctl.sender.clone(), ctl.allocator.clone(), jobref.clone());
            let running = cx
                .spawn(move |rcx| async move {
                    race(
                        &rcx,
                        &sender,
                        &allocator,
                        &held,
                        RaceSpec::copies(&post(POST_TARGET), 8, "lab race"),
                    )
                    .await
                })
                .expect("spawn the race");
            until(|| per_conn(&ctl.wire.log()).len() >= 7).await;
            for _ in 0..200 {
                yield_now().await;
            }
            let peer = ctl.peer.clone().expect("peer");
            let before = (peer.bytes_received(), peer.requests().len());
            // The task holding the race is cancelled (what a job region
            // does): every future of the race is dropped.
            running.abort();
            drop(running);
            for _ in 0..200 {
                yield_now().await;
            }
            let after = (peer.bytes_received(), peer.requests().len());
            let in_flight = ctl.jobs.lanes().in_flight();
            // The host is free: another admission goes through at once.
            let other = ctl.job(&cx).await;
            let again = other.job_ref().admit(&cx, "after", &target()).await;
            let admitted = again.is_ok();
            drop(again);
            drop(other.finish(json!({})));
            drop(job.finish(json!({})));
            (before, after, in_flight, admitted)
        },
    );
    let (before, after, in_flight, admitted) = ran.out;
    assert_eq!(before.1, 0);
    assert_eq!(after, before, "nothing more reached the peer: no last byte");
    assert_eq!(in_flight, 0);
    assert!(admitted, "the host was released");
}

// ---- on real sockets -----------------------------------------------------------------------

/// Real time, real loopback sockets, the real resolver and dialer, the
/// testbed on a real listener. What can flake is not asserted: only that a
/// wide check-then-use window lets at least two requests through and that
/// the atomic coupon lets exactly one. The window is 800 ms, so the test
/// takes about two seconds (one race each, waiting out the coupon's window).
#[test]
fn on_real_sockets_a_racy_coupon_is_redeemed_more_than_once_and_a_safe_one_exactly_once() {
    use asupersync::runtime::RuntimeBuilder;
    use teapot_engine::clock::SystemClock;
    use teapot_engine::upstream::dial::TcpDialer;
    use teapot_engine::upstream::system_resolver::production;
    use teapot_store::config::hosts::Hosts;

    let _turn = crate::testbed_spa::turn();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let addr = testbed.http_addr();
    assert!(addr.ip().is_loopback());
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    let results = rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        let clock = SystemClock::shared();
        let gate = Gate::unbound(GateSettings::default(), clock.clone());
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse("127.0.0.1").expect("entry")),
            Ok(true)
        );
        gate.scope().replace(scope);
        let stop = StopController::new(gate.clone(), clock.clone());
        let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
        let allocator = Allocator::off();
        let jobs = Jobs::new(JobsParts {
            stop: stop.clone(),
            window: window.clone(),
            allocator: allocator.clone(),
            clock: clock.clone(),
            gate: gate.clone(),
            scope: gate.scope().clone(),
            instance: "wire".to_owned(),
            limits: JobLimits::default(),
            records: MemoryRecords::new() as _,
            challenge_host_limit: 3,
            challenge_solve: true,
        });
        let connector = RelayParts::new(Arc::new(gate.clone()), Vec::new()).connector(
            &clock,
            &Arc::new(production(&Hosts::default())),
            &Arc::new(TcpDialer),
            &ConnSettings {
                upstream_timeout: TIME.connect,
                ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
            },
        );
        let client = ReplayClient::new(ReplayParts {
            connector: Arc::new(connector),
            gate: gate.clone(),
            window,
            allocator: allocator.clone(),
            capture: None,
            bus: EventBus::new(BusConfig::default(), Counters::shared()),
            clock: clock.clone(),
            settings: ReplaySettings::new(TIME),
        });
        let sender = SessionSend::new(client, Sessions::new(clock));
        let mut out = Vec::new();
        for (kind, id) in [("coupon", "WIRE-RACY"), ("safe-coupon", "WIRE-SAFE")] {
            let job = jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})))
                .await
                .expect("start");
            let mut request = post(&format!("{}?window_ms=800", redeem(kind, id)));
            request.send.destination.host = "127.0.0.1".to_owned();
            request.send.destination.port = addr.port();
            if let Message::Request { request: r, .. } = &mut request.send.message {
                r.headers = {
                    let mut h = Headers::default();
                    h.push("Host", format!("127.0.0.1:{}", addr.port()));
                    h.push("Content-Type", "application/json");
                    h
                };
            }
            let result = race(
                &cx,
                &sender,
                &allocator,
                &job.job_ref(),
                RaceSpec::copies(&request, 10, "wire race"),
            )
            .await;
            drop(job.finish(json!({})));
            out.push(result);
        }
        out
    });
    let racy = results[0].as_ref().expect("racy race");
    let safe = results[1].as_ref().expect("safe race");
    assert_eq!(racy.end, RaceEnd::Released);
    assert_eq!(safe.end, RaceEnd::Released);
    assert!(
        count(racy, 200) >= 2,
        "at least two redeemed the racy coupon: {:?}",
        statuses(racy)
    );
    assert_eq!(count(safe, 200), 1, "{:?}", statuses(safe));
    // The measure is reported, whatever its value.
    assert!(racy.release_spread_ns.is_some());
    assert!(racy.items.iter().all(|i| i.first_byte_at_ns.is_some()));
    drop(testbed);
}
