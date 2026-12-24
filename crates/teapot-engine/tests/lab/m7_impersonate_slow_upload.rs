//! bn-ykgl9: a client may take its time over a request body, as on native.
//!
//! Teapot holds the whole body before an impersonated send. While it comes
//! in, only the client's silence is bounded (`[proxy] idle-timeout-secs`),
//! and the request holds no place on its host and no clearance lease. The
//! gate decided before the body came, so whatever ends a request that waits
//! also ends this one, at the latest when it would be handed over, with
//! nothing sent.

#![cfg(feature = "impersonate")]

use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use serde_json::json;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{Destination, Origin, Scheme};
use teapot_core::scope::Scope;
use teapot_core::session::{EgressIdentity, Secret};
use teapot_engine::allocator::Allocator;
use teapot_engine::clearance::{
    AlpnOffer, CapturedClearance, Clearances, FixedEgress, TransportGeneration,
};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::Gate;
use teapot_engine::gate::watch::Recheck;
use teapot_engine::gate::window::Window;
use teapot_engine::intercept::{Intercept, InterceptSet};
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{
    JobCounters, JobRecords, JobRef, JobSpec, Jobs, JobsParts, MemoryRecords,
};
use teapot_engine::pipeline::installed::{self, Installed};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::serve_http1;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::rules::Rules;
use teapot_engine::rules::stage::RulesStage;
use teapot_engine::sessions::stage::SessionStage;
use teapot_engine::sessions::{ListenerUse, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_impersonate::Concurrency;
use teapot_lab::clock::{DEFAULT_BASE, LabClock, ManualClock};
use teapot_lab::resolver::ScriptedResolver;
use teapot_lab::vnet::{NetListener, NetStream, VirtualNet};
use teapot_store::config::jobs::JobLimits;

use super::m6_clearance_containment::{OTHER_NAME, PASS_FILE, assert_expired, gate_at, pass_text};
use super::m6_impersonate::{HOST, backend_choice, unbound};
use super::m7_impersonate_concurrency::{HANG_GUARD, LONG_TIME, h1_lab, h2_lab, lock, open};
use super::m7_impersonate_cut_together::{
    conn_info, on_workers, relay_context_through, wait_blocking,
};

/// The connect timeout, and a client's pause; four are longer than it.
const CONNECT: Duration = Duration::from_secs(2);
const PAUSE: Duration = Duration::from_millis(700);

/// A job's listener in front of one host.
struct Bench {
    clock: SharedClock,
    gate: Arc<Gate>,
    stop: StopController,
    jobs: Jobs,
    net: Arc<VirtualNet>,
    inbound: NetListener,
    ctx: ConnContext<ScriptedResolver, VirtualNet>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
}

/// The bench at work, inside its runtime.
struct Running<'a> {
    cx: &'a Cx,
    job: JobRef,
    jobs: Jobs,
    stop: StopController,
    gate: Arc<Gate>,
    net: Arc<VirtualNet>,
    inbound: NetListener,
    ctx: Arc<ConnContext<ScriptedResolver, VirtualNet>>,
    backend: Arc<ImpersonateBackend>,
    address: SocketAddr,
}

fn backend(per_host: usize, queue: usize, body_limit: u64) -> Arc<ImpersonateBackend> {
    ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        body_limit,
        Concurrency { per_host, queue },
        HANG_GUARD,
    )
    .expect("backend")
}

fn roomy() -> Arc<ImpersonateBackend> {
    backend(4, 64, 1024 * 1024)
}

impl Bench {
    fn new(address: SocketAddr, backend: Arc<ImpersonateBackend>) -> Self {
        let clock = LabClock::default().shared();
        let gate = unbound(clock.clone());
        Self::gated(
            address,
            backend,
            clock,
            gate,
            (backend_choice(), HANG_GUARD),
        )
    }

    fn gated(
        address: SocketAddr,
        backend: Arc<ImpersonateBackend>,
        clock: SharedClock,
        gate: Arc<Gate>,
        (backends, connect): (Arc<BackendChoice>, Duration),
    ) -> Self {
        let stop = StopController::new((*gate).clone(), clock.clone());
        let jobs = Jobs::new(JobsParts {
            stop: stop.clone(),
            window: Window::new((*gate).clone(), stop.clone(), clock.clone(), LONG_TIME),
            allocator: Allocator::off(),
            clock: clock.clone(),
            gate: (*gate).clone(),
            scope: gate.scope().clone(),
            instance: "impersonate-slow-upload-lab".to_owned(),
            limits: JobLimits::default(),
            records: MemoryRecords::new() as Arc<dyn JobRecords>,
            challenge_host_limit: 3,
            challenge_solve: true,
        });
        let net = Arc::new(VirtualNet::new());
        let inbound = net.listen("127.0.0.1:18098".parse().expect("virtual listener"));
        let mut ctx = relay_context_through(
            &clock,
            &gate,
            &net,
            inbound.addr(),
            address,
            &backend,
            (backends, None),
            connect,
        );
        ctx.stop = Some(stop.clone());
        Self {
            clock,
            gate,
            stop,
            jobs,
            net,
            inbound,
            ctx,
            backend,
            address,
        }
    }

    /// The client's idle timeout and the response's.
    fn limits(mut self, idle: Duration, response: Duration) -> Self {
        self.ctx.settings = ConnSettings::new(HANG_GUARD, idle);
        self.ctx.relay = RelayTimeouts {
            upstream_response: response,
            ..RelayTimeouts::default()
        };
        self
    }

    /// The job's requests carry the clearances kept for their host.
    fn clearances(mut self, clearances: &Clearances) -> Self {
        let intercept = Intercept::new(
            InterceptSet::default(),
            self.gate.scope().clone(),
            self.clock.clone(),
            None,
        );
        let sessions = Sessions::new(self.clock.clone());
        sessions.bind_listener(
            self.inbound.addr(),
            teapot_core::session::SessionRef::parse("anon").expect("anon"),
            ListenerUse::Apply,
        );
        self.ctx.streaming.stages = installed::stages(&Installed {
            session: SessionStage::new(sessions).with_clearances(clearances.clone()),
            ..Installed::new(
                RulesStage::new(Rules::default(), self.gate.scope().clone()),
                intercept.stage(),
            )
        });
        self
    }

    /// Runs `scenario` as the job's traffic; the job's counts at its end.
    fn run<T>(self, scenario: impl AsyncFnOnce(&Running<'_>) -> T) -> (T, JobCounters) {
        let Self {
            gate,
            stop,
            jobs,
            net,
            inbound,
            mut ctx,
            backend,
            address,
            ..
        } = self;
        on_workers(async |cx| {
            let peers = net.start(&cx).expect("virtual network");
            let handle = jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("job starts");
            let job = handle.job_ref();
            ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
            let running = Running {
                cx: &cx,
                job,
                jobs: jobs.clone(),
                stop,
                gate,
                net: Arc::clone(&net),
                inbound,
                ctx: Arc::new(ctx),
                backend,
                address,
            };
            let out = scenario(&running).await;
            drop(running);
            let counters = handle.finish(json!({})).counters;
            jobs.shutdown("slow upload lab complete");
            peers.stop(&cx).await;
            (out, counters)
        })
    }
}

impl Running<'_> {
    /// A new connection to the listener that sent `wire` (`HOST` with its
    /// port for `AUTHORITY`).
    async fn send(&self, wire: &str) -> NetStream {
        let mut client = self.net.client(self.inbound.addr()).expect("job client");
        let (server, _) = self.inbound.accept().await.expect("accept job client");
        let relay = Arc::clone(&self.ctx);
        let listener = self.inbound.addr();
        self.job
            .spawn(move |cx| async move {
                let mut info = conn_info(ListenerRole::Job(Origin::Crawl));
                info.facts.listener_addr = Some(listener);
                Box::pin(serve_http1(&cx, &relay, server, info)).await
            })
            .expect("a task of the job");
        let wire = wire.replace("AUTHORITY", &format!("{HOST}:{}", self.address.port()));
        write(&mut client, &wire).await;
        client
    }

    /// Waits until teapot holds `bytes` of bodies still coming in.
    async fn holds(&self, bytes: u64) {
        wait_blocking(self.cx, || self.backend.held_upload_bytes() == bytes).await;
    }
}

async fn write(client: &mut NetStream, wire: &str) {
    client.write_all(wire.as_bytes()).await.expect("write");
}

async fn answer(mut client: NetStream) -> String {
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.expect("read reply");
    String::from_utf8(reply).expect("text reply")
}

/// The head of a POST with a body of `length` bytes.
fn post(length: usize) -> String {
    format!(
        "POST /upload HTTP/1.1\r\nHost: AUTHORITY\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )
}

const GET: &str = "GET /other HTTP/1.1\r\nHost: AUTHORITY\r\nConnection: close\r\n\r\n";

/// Five pieces with a pause between each, longer in all than [`CONNECT`].
async fn steady_upload(running: &Running<'_>, chunked: bool) -> String {
    let mut client = if chunked {
        running
            .send("POST /upload HTTP/1.1\r\nHost: AUTHORITY\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            .await
    } else {
        running.send(&post(20)).await
    };
    for piece in ["aaaa", "bbbb", "cccc", "dddd", "eeee"] {
        if piece != "aaaa" {
            asupersync::time::sleep(running.cx.now(), PAUSE).await;
        }
        if chunked {
            write(&mut client, &format!("4\r\n{piece}\r\n")).await;
        } else {
            write(&mut client, piece).await;
        }
    }
    if chunked {
        write(&mut client, "0\r\n\r\n").await;
    }
    answer(client).await
}

/// The rule impersonate has to match.
#[test]
fn a_steady_upload_outlasts_the_connect_timeout_on_native() {
    let address: SocketAddr = "127.0.0.1:18099".parse().expect("address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let native = Arc::new(BackendChoice::default());
    let bench = Bench::gated(address, roomy(), clock, gate, (native, CONNECT));
    let host = bench.net.listen(address);
    let (reply, _) = bench.run(async |running| {
        let mut serving = running
            .cx
            .spawn(move |_cx| async move {
                let (mut stream, _) = host.accept().await.expect("the native dial");
                let mut read = Vec::new();
                let mut byte = [0_u8; 1];
                while !read.ends_with(b"eeee") {
                    stream.read_exact(&mut byte).await.expect("request");
                    read.push(byte[0]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .expect("answer");
            })
            .expect("native host");
        let reply = steady_upload(running, false).await;
        serving.join(running.cx).await.expect("host ends");
        reply
    });
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}

/// The body arrives whole, after the connect timeout.
#[test]
fn a_steady_upload_outlasts_the_connect_timeout_on_impersonate() {
    for chunked in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind host");
        let address = listener.local_addr().expect("address");
        let host = super::m7_impersonate_bodies::serve(listener, 1);
        let clock = LabClock::default().shared();
        let gate = unbound(clock.clone());
        let route = (backend_choice(), CONNECT);
        let (reply, counters) = Bench::gated(address, roomy(), clock, gate, route)
            .run(async |running| steady_upload(running, chunked).await);
        assert!(reply.starts_with("HTTP/1.1 200"), "{chunked}: {reply}");
        let requests = host.join().expect("host");
        let body = String::from_utf8_lossy(&requests[0].1).into_owned();
        if chunked {
            assert!(body.ends_with("0\r\n\r\n"), "{body}");
        } else {
            assert_eq!(body, "aaaabbbbccccddddeeee");
        }
        assert_eq!((counters.sent, counters.refused), (1, 0));
    }
}

/// A client that stops sending is cut by the client's idle timeout, not by
/// the response timeout of a server that has been sent nothing.
#[test]
fn a_silent_client_is_cut_by_the_idle_timeout_with_nothing_sent() {
    let (address, lab) = h1_lab(usize::MAX);
    let bench =
        Bench::new(address, roomy()).limits(Duration::from_secs(1), Duration::from_millis(200));
    let (reply, counters) = bench.run(async |running| {
        let client = running.send(&(post(20) + "aaaa")).await;
        answer(client).await
    });
    assert!(reply.starts_with("HTTP/1.1 408"), "{reply}");
    assert!(
        reply.contains("the client sent no byte of the request body for 1 s; nothing was sent"),
        "{reply}"
    );
    // A job's client is not told the operator's setting.
    assert!(!reply.contains("timeout-secs"), "{reply}");
    assert_eq!(lock(&lab).seen, 0);
    assert_eq!(counters.sent, 0, "nothing left teapot");
}

/// The host has one turn and no queue: a slow upload takes neither.
#[test]
fn a_slow_upload_holds_no_place_on_its_host() {
    let (address, lab) = h1_lab(usize::MAX);
    open(&lab);
    let (replies, counters) = Bench::new(address, backend(1, 0, 1024)).run(async |running| {
        let mut upload = running.send(&(post(8) + "aaaa")).await;
        running.holds(4).await;
        let other = answer(running.send(GET).await).await;
        assert!(running.backend.wait_until_idle(HANG_GUARD));
        write(&mut upload, "bbbb").await;
        (other, answer(upload).await)
    });
    assert!(replies.0.starts_with("HTTP/1.1 200"), "{}", replies.0);
    assert!(replies.1.starts_with("HTTP/1.1 200"), "{}", replies.1);
    assert_eq!((counters.sent, counters.refused), (2, 0));
}

/// The place is asked for once the body is whole; a queue full by then
/// refuses the request, which was not sent and uses nothing of the job's.
#[test]
fn a_queue_that_filled_during_the_upload_refuses_it_with_nothing_sent() {
    let (address, lab) = h1_lab(usize::MAX);
    let (reply, counters) = Bench::new(address, backend(1, 0, 1024)).run(async |running| {
        let mut upload = running.send(&(post(8) + "aaaa")).await;
        running.holds(4).await;
        let holder = running.send(GET).await;
        wait_blocking(running.cx, || lock(&lab).seen == 1).await;
        write(&mut upload, "bbbb").await;
        let reply = answer(upload).await;
        assert_eq!(lock(&lab).seen, 1, "the upload was sent");
        open(&lab);
        assert!(answer(holder).await.starts_with("HTTP/1.1 200"));
        assert_eq!(running.job.backend_refusals().groups().len(), 1);
        reply
    });
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.contains("queue is full"), "{reply}");
    assert_eq!((counters.sent, counters.refused), (1, 1));
}

/// The bodies held for slow clients share one bound; the memory is given
/// back when one ends.
#[test]
fn the_bodies_still_coming_in_are_bounded_together() {
    let (address, lab) = h1_lab(usize::MAX);
    open(&lab);
    // Room for one body of 16 bytes.
    let (replies, _) = Bench::new(address, backend(4, 1, 16)).run(async |running| {
        let mut first = running.send(&(post(12) + "aaaaaaaaaa")).await;
        running.holds(10).await;
        let second = answer(running.send(&(post(12) + "bbbbbbbbbb")).await).await;
        running.holds(10).await;
        write(&mut first, "aa").await;
        let first = answer(first).await;
        running.holds(0).await;
        (first, second)
    });
    assert!(replies.0.starts_with("HTTP/1.1 200"), "{}", replies.0);
    assert!(replies.1.starts_with("HTTP/1.1 403"), "{}", replies.1);
    assert!(
        replies.1.contains("too many request bodies"),
        "{}",
        replies.1
    );
    assert!(!replies.1.contains("buffer-limit"), "{}", replies.1);
    assert_eq!(lock(&lab).seen, 1);
}

/// th-2i6ot7: one more request than there is room for whole bodies declares
/// the largest body and sends none of it. None is refused, and each is sent
/// when its body comes.
#[test]
fn a_declared_length_refuses_no_other_request() {
    let (address, lab) = h1_lab(usize::MAX);
    open(&lab);
    let ((), counters) = Bench::new(address, backend(4, 2, 16)).run(async |running| {
        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(running.send(&post(16)).await);
        }
        assert_eq!(running.backend.held_upload_bytes(), 0);
        for client in &mut clients {
            write(client, "a").await;
        }
        running.holds(3).await;
        for mut client in clients {
            write(&mut client, "aaaaaaaaaaaaaaa").await;
            let reply = answer(client).await;
            assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        }
        running.holds(0).await;
    });
    assert_eq!((counters.sent, counters.refused), (3, 0));
}

/// What ends a request whose body is still coming in.
#[derive(Clone, Copy, Debug)]
enum Ends {
    /// The scope no longer covers the host.
    Scope,
    /// The pass file says revoked.
    Revoked,
    /// The pass's window is over.
    Expired,
    /// An edit gives the destination to another name.
    Narrowed,
    /// The operator stops all originated traffic.
    Stop,
    /// The operator stops the job.
    JobStop,
}

/// The gate decided before the body came; what it decided no longer holds
/// when the rest comes.
#[test]
fn what_ends_during_the_upload_is_never_sent() {
    for ends in [
        Ends::Scope,
        Ends::Revoked,
        Ends::Expired,
        Ends::Narrowed,
        Ends::Stop,
        Ends::JobStop,
    ] {
        let (address, lab) = h1_lab(usize::MAX);
        open(&lab);
        let clock = ManualClock::new(DEFAULT_BASE);
        let (pass, gate) = gate_at(clock.shared(), address, HOST, true);
        let bench = Bench::gated(
            address,
            roomy(),
            clock.shared(),
            gate,
            (backend_choice(), HANG_GUARD),
        );
        let ((), counters) = bench.run(async |running| {
            let mut client = running.send(&(post(8) + "aaaa")).await;
            running.holds(4).await;
            let path = pass.path().join(PASS_FILE);
            match ends {
                Ends::Scope => drop(running.gate.scope().replace(Scope::default())),
                Ends::Revoked => {
                    let text =
                        pass_text(address, HOST).replace("revoked = false", "revoked = true");
                    std::fs::write(path, text).expect("revoke");
                }
                Ends::Narrowed => {
                    std::fs::write(path, pass_text(address, OTHER_NAME)).expect("narrow");
                }
                Ends::Expired => {
                    clock.advance(Duration::from_hours(2));
                    assert_expired(&running.gate);
                }
                Ends::Stop => {
                    let _ = running.stop.stop(StopReason::Operator, "stop");
                }
                Ends::JobStop => {
                    let _ = running.jobs.stop_job(running.job.id(), "stop");
                }
            }
            if matches!(ends, Ends::Revoked | Ends::Narrowed) {
                assert!(
                    !matches!(running.gate.recheck(), Recheck::Unchanged),
                    "{ends:?}"
                );
            }
            // The relay may have closed the connection already.
            let _ = client.write_all(b"bbbb").await;
            let mut reply = Vec::new();
            let _ = client.read_to_end(&mut reply).await;
            assert!(
                !reply.starts_with(b"HTTP/1.1 200"),
                "{ends:?}: {}",
                String::from_utf8_lossy(&reply)
            );
            running.holds(0).await;
            assert!(running.backend.wait_until_idle(HANG_GUARD));
        });
        assert_eq!(lock(&lab).connections, 0, "{ends:?}: teapot dialled");
        assert_eq!(counters.sent, 0, "{ends:?}");
    }
}

fn clearance(clock: SharedClock, expires_at: Option<time::OffsetDateTime>) -> Clearances {
    let clearances = Clearances::memory(clock);
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
        TransportGeneration::parse(&format!("{:032x}", 1)).expect("generation"),
        UpstreamBackend::Impersonate,
    ))));
    clearances
        .record(
            &Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: 443,
            },
            CapturedClearance {
                cookies: [("cf_clearance".to_owned(), Secret::new("slow-upload"))].into(),
                user_agent: Secret::new("Slow-Upload-Lab/1"),
                client_hints: std::collections::BTreeMap::new(),
                earned_at: DEFAULT_BASE,
                expires_at,
                alpn: AlpnOffer::H2Http1,
            },
        )
        .expect("record clearance");
    clearances
}

/// What becomes of a clearance while the body of its request comes in.
#[derive(Clone, Copy, Debug)]
enum Clearance {
    Kept,
    Revoked,
    Expired,
}

/// A clearance change does not wait for a slow client, and the request
/// carries the clearance only if it still holds at the hand-over.
#[test]
fn a_slow_upload_holds_up_no_clearance_change_and_obeys_it() {
    for change in [Clearance::Kept, Clearance::Revoked, Clearance::Expired] {
        let (address, lab) = h2_lab(usize::MAX);
        open(&lab);
        let clock = ManualClock::new(DEFAULT_BASE);
        let gate = unbound(clock.shared());
        let clearances = clearance(
            clock.shared(),
            Some(DEFAULT_BASE + Duration::from_secs(600)),
        );
        let bench = Bench::gated(
            address,
            roomy(),
            clock.shared(),
            gate,
            (backend_choice(), HANG_GUARD),
        )
        .clearances(&clearances);
        let (reply, counters) = bench.run(async |running| {
            let head = post(8).replace("POST /", "POST https://AUTHORITY/");
            let mut client = running.send(&(head + "aa")).await;
            running.holds(2).await;
            write(&mut client, "aa").await;
            running.holds(4).await;
            match change {
                Clearance::Kept => {}
                Clearance::Revoked => {
                    let (done, revoked) = mpsc::channel();
                    let clearances = clearances.clone();
                    thread::spawn(move || {
                        let _ = done.send(clearances.revoke(HOST).expect("revoke"));
                    });
                    let revoked = revoked.recv_timeout(Duration::from_secs(10));
                    assert_eq!(revoked, Ok(true), "the change waits for a slow client");
                }
                Clearance::Expired => clock.advance(Duration::from_secs(601)),
            }
            write(&mut client, "bbbb").await;
            answer(client).await
        });
        let sent = u64::from(matches!(change, Clearance::Kept));
        let status = if sent == 1 { "200" } else { "403" };
        assert!(
            reply.starts_with(&format!("HTTP/1.1 {status}")),
            "{change:?}: {reply}"
        );
        assert_eq!(lock(&lab).seen as u64, sent, "{change:?}");
        assert_eq!(counters.sent, sent, "{change:?}");
    }
}
