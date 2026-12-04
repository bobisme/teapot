//! Connection cap, timeouts, cancellation on `Interrupted`, client leaving while
//! upstream stalls (bn-1kw).
//!
//! Every scenario runs `listener::serve` with the production `Dispatcher` on a
//! `VirtualTcpListener`, with virtual time. Upstreams are `VirtualTcpListener`s
//! too, reached through [`LabDial`] (bn-2sl's vnet replaces it).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::{
    TcpListenerApi, VirtualConnectionInjector, VirtualTcpListener, VirtualTcpStream,
};
use asupersync::runtime::TaskHandle;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use std::net::ToSocketAddrs;
use teapot_engine::browser::gate::{Census, GateChecked};
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Connection, Dispatcher, Ended, Handler};
use teapot_engine::engine::NoResolver;
use teapot_engine::listener::{
    self, ListenerStats, RegionMode, ServeConfig, ServeError, ServeReport, StatsSnapshot, Stopped,
};
use teapot_engine::stream::ConnStream;
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_engine::upstream::resolve::Resolve;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::seed_loop::SeedLoop;

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(7);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(11);
const GRACE: Duration = Duration::from_secs(3);
/// Relayed to the rig's origin, which answers it and keeps the connection.
const REQUEST: &[u8] = b"GET /x HTTP/1.1\r\nhost: 192.0.2.8\r\n\r\n";
/// The origin's answer to every request.
const ORIGIN_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().expect("ip")
}

fn proxy_addr() -> SocketAddr {
    addr("127.0.0.1:8080")
}

fn upstream_addr() -> SocketAddr {
    addr("192.0.2.9:80")
}

/// The rig's origin (bn-2g9: the proxy loop relays [`REQUEST`] to it).
fn origin_addr() -> SocketAddr {
    addr("192.0.2.8:80")
}

/// Answers every request head on `stream` with [`ORIGIN_REPLY`] until the
/// proxy closes the connection.
async fn serve_origin_conn(mut stream: VirtualTcpStream, origin: Arc<OriginLog>) {
    let _closed = Closed(origin.clone());
    let mut buffered = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        while let Some(end) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            buffered.drain(..end + 4);
            if stream.write_all(ORIGIN_REPLY).await.is_err() {
                return;
            }
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                origin
                    .bytes
                    .lock()
                    .expect("lock")
                    .extend_from_slice(&buf[..n]);
                buffered.extend_from_slice(&buf[..n]);
            }
        }
    }
}

/// What the rig's origin received: every byte, and how many of its
/// connections have ended.
#[derive(Default)]
struct OriginLog {
    bytes: Mutex<Vec<u8>>,
    closed: AtomicUsize,
}

impl OriginLog {
    fn received(&self) -> Vec<u8> {
        self.bytes.lock().expect("lock").clone()
    }
}

struct Closed(Arc<OriginLog>);

impl Drop for Closed {
    fn drop(&mut self) {
        self.0.closed.fetch_add(1, Ordering::SeqCst);
    }
}

/// The production [`Dispatcher`], optionally held until `hold` is set: a
/// connection's task is spawned but does nothing yet (bn-3a3c).
struct MaybeHeld(Option<Arc<AtomicBool>>);

impl Handler for MaybeHeld {
    async fn handle<S, R, D>(&self, cx: &Cx, conn: Connection<S>, ctx: &ConnContext<R, D>) -> Ended
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        if let Some(hold) = &self.0 {
            while !hold.load(Ordering::SeqCst) {
                sleep(cx.now(), Duration::from_millis(1)).await;
            }
        }
        Dispatcher.handle(cx, conn, ctx).await
    }
}

/// Dials lab upstreams: each address is a `VirtualTcpListener` the test serves.
#[derive(Default)]
struct LabDial {
    upstreams: HashMap<SocketAddr, VirtualConnectionInjector>,
    dialed: AtomicUsize,
}

impl LabDial {
    fn connect(&self, addr: SocketAddr) -> Result<VirtualTcpStream, DialError> {
        let Some(injector) = self.upstreams.get(&addr) else {
            return Err(DialError::Refused { addr });
        };
        let n = self.dialed.fetch_add(1, Ordering::SeqCst);
        let local = SocketAddr::new(ip("10.0.0.1"), 40_000 + u16::try_from(n).expect("few"));
        let (near, far) = VirtualTcpStream::pair(local, addr);
        injector.inject(far, local);
        Ok(near)
    }
}

impl Dial for LabDial {
    /// Gate-checked as the production dialer's streams are (bn-3a3c).
    type Stream = GateChecked<VirtualTcpStream>;

    fn dial<'a>(
        &'a self,
        _cx: &'a Cx,
        addr: SocketAddr,
        _timeout: Duration,
    ) -> impl std::future::Future<Output = Result<Self::Stream, DialError>> + Send + 'a {
        std::future::ready(self.connect(addr).map(GateChecked))
    }
}

/// A listener that fails its first `fails` accepts with `EMFILE`.
struct Flaky {
    inner: VirtualTcpListener,
    fails: AtomicUsize,
}

impl TcpListenerApi for Flaky {
    type Stream = VirtualTcpStream;

    fn bind<A: ToSocketAddrs + Send + 'static>(
        _addr: A,
    ) -> impl std::future::Future<Output = io::Result<Self>> + Send {
        std::future::ready(Err(io::Error::other("not used")))
    }

    async fn accept(&self) -> io::Result<(VirtualTcpStream, SocketAddr)> {
        std::future::poll_fn(|task| self.poll_accept(task)).await
    }

    fn poll_accept(
        &self,
        task: &mut Context<'_>,
    ) -> Poll<io::Result<(VirtualTcpStream, SocketAddr)>> {
        if self
            .fails
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Poll::Ready(Err(io::Error::from_raw_os_error(24)));
        }
        self.inner.poll_accept(task)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn set_ttl(&self, _ttl: u32) -> io::Result<()> {
        Ok(())
    }
}

/// A running `serve` and the handles to drive it.
struct Rig {
    injector: VirtualConnectionInjector,
    origin: Arc<OriginLog>,
    stats: Arc<ListenerStats>,
    shutdown: Arc<ShutdownController>,
    serve: TaskHandle<Result<ServeReport, ServeError>>,
    next_client: u16,
}

struct RigConfig {
    max_connections: usize,
    upstream: Option<VirtualTcpListener>,
    fails: usize,
    regions: RegionMode,
    /// bn-3a3c: the browser sandbox gate the listener holds.
    gate: Option<SandboxGate>,
    /// bn-3a3c: hold every connection's handler until this is set.
    hold: Option<Arc<AtomicBool>>,
}

impl Default for RigConfig {
    fn default() -> Self {
        Self {
            max_connections: 16,
            upstream: None,
            fails: 0,
            // The engine's mode.
            regions: RegionMode::Shared,
            gate: None,
            hold: None,
        }
    }
}

impl Rig {
    fn start(cx: &Cx, config: RigConfig) -> (Self, Option<VirtualTcpListener>) {
        let listener = VirtualTcpListener::new(proxy_addr());
        let injector = listener.injector();
        let mut dial = LabDial::default();
        if let Some(upstream) = &config.upstream {
            dial.upstreams.insert(upstream_addr(), upstream.injector());
        }
        let origin = VirtualTcpListener::new(origin_addr());
        dial.upstreams.insert(origin_addr(), origin.injector());
        let mut ctx = ConnContext::new(
            LabClock::default().shared(),
            Arc::new(NoResolver),
            Arc::new(dial),
            ConnSettings {
                upstream_timeout: UPSTREAM_TIMEOUT,
                ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
            },
        );
        ctx.sandbox_gate = config.gate;
        let ctx = Arc::new(ctx);
        let handler = Arc::new(MaybeHeld(config.hold));
        let origin_log = Arc::new(OriginLog::default());
        let log = Arc::clone(&origin_log);
        let serve_config = ServeConfig {
            max_connections: config.max_connections,
            shutdown_grace: GRACE,
            regions: config.regions,
        };
        let stats = Arc::new(ListenerStats::default());
        let shutdown = Arc::new(ShutdownController::new());
        let mut rx = shutdown.subscribe();
        let mut origin_rx = shutdown.subscribe();
        cx.spawn(move |ocx| async move {
            name_task(&ocx, "origin");
            loop {
                let accepted = {
                    let mut accept = std::pin::pin!(origin.accept());
                    let mut stop = std::pin::pin!(origin_rx.wait());
                    std::future::poll_fn(|task| {
                        if stop.as_mut().poll(task).is_ready() {
                            return Poll::Ready(None);
                        }
                        accept.as_mut().poll(task).map(Some)
                    })
                    .await
                };
                let Some(Ok((stream, _))) = accepted else {
                    return;
                };
                let log = Arc::clone(&log);
                let _ = ocx.spawn(move |hcx| async move {
                    name_task(&hcx, "origin conn");
                    serve_origin_conn(stream, log).await;
                });
            }
        })
        .expect("spawn origin");
        let task_stats = Arc::clone(&stats);
        let fails = config.fails;
        let serve = cx
            .spawn(move |scx| async move {
                name_task(&scx, "serve");
                let stop = async move { rx.wait().await };
                if fails == 0 {
                    listener::serve(&scx, listener, handler, ctx, serve_config, task_stats, stop)
                        .await
                } else {
                    let flaky = Flaky {
                        inner: listener,
                        fails: AtomicUsize::new(fails),
                    };
                    listener::serve(&scx, flaky, handler, ctx, serve_config, task_stats, stop).await
                }
            })
            .expect("spawn serve");
        (
            Self {
                injector,
                origin: origin_log,
                stats,
                shutdown,
                serve,
                next_client: 0,
            },
            config.upstream,
        )
    }

    /// A new client connection.
    fn connect(&mut self) -> VirtualTcpStream {
        self.next_client += 1;
        let client = SocketAddr::new(ip("127.0.0.1"), 50_000 + self.next_client);
        let (near, far) = VirtualTcpStream::pair(client, proxy_addr());
        self.injector.inject(far, client);
        near
    }

    /// Shuts down and returns the report and the final counters.
    async fn stop(mut self, cx: &Cx) -> (ServeReport, StatsSnapshot) {
        self.shutdown.shutdown();
        let report = self
            .serve
            .join(cx)
            .await
            .expect("serve task")
            .expect("serve");
        (report, self.stats.snapshot())
    }
}

/// Reads until EOF or until `until` is in what was read.
async fn read_until(stream: &mut VirtualTcpStream, until: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        if !until.is_empty() && got.windows(until.len()).any(|w| w == until) {
            return got;
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return got,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

/// Reads one relayed reply (the origin's, which ends with its body).
async fn read_reply(stream: &mut VirtualTcpStream) -> String {
    let got = read_until(stream, b"\r\n\r\nok").await;
    String::from_utf8(got).expect("utf8")
}

fn secs(cx: &Cx) -> f64 {
    Duration::from_nanos(cx.now().as_nanos()).as_secs_f64()
}

fn connections_are_accepted_and_dispatched_deterministically_in(regions: RegionMode) {
    let lab = Lab::new("dispatch accept").workers(4);
    let summary = SeedLoop::new(0..12).check(|seed| {
        lab.run(seed, move |cx| async move {
            let (mut rig, _) = Rig::start(
                &cx,
                RigConfig {
                    regions,
                    ..RigConfig::default()
                },
            );
            let mut clients = Vec::new();
            for i in 0..3_usize {
                let mut stream = rig.connect();
                clients.push(
                    cx.spawn(move |ccx| async move {
                        name_task(&ccx, format!("client {i}"));
                        let mut replies = Vec::new();
                        for _ in 0..2 {
                            stream.write_all(REQUEST).await.expect("write");
                            let reply = read_reply(&mut stream).await;
                            replies.push(reply.lines().next().unwrap_or_default().to_owned());
                        }
                        ((i, replies, ccx.now().as_nanos()), stream)
                    })
                    .expect("spawn client"),
                );
            }
            let mut trace = Vec::new();
            let mut open = Vec::new();
            for mut client in clients {
                let (line, stream) = client.join(&cx).await.expect("client");
                trace.push(line);
                open.push(stream);
            }
            // All three are kept alive; shutdown cancels them.
            let (report, stats) = rig.stop(&cx).await;
            assert_eq!(report.stopped, Stopped::Shutdown);
            assert!(report.quiescent, "{report:?}");
            assert_eq!(stats.accepted, 3);
            assert_eq!(stats.active, 0);
            assert_eq!(stats.ended_cancelled, 3, "{stats:?}");
            for (_, replies, _) in &trace {
                assert_eq!(replies, &["HTTP/1.1 200 OK"; 2]);
            }
            drop(open);
            trace
        })
    });
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
}

#[test]
fn connections_are_accepted_and_dispatched_deterministically() {
    connections_are_accepted_and_dispatched_deterministically_in(RegionMode::Shared);
}

#[test]
fn connections_are_accepted_and_dispatched_deterministically_per_connection_regions() {
    connections_are_accepted_and_dispatched_deterministically_in(RegionMode::PerConnection);
}

#[test]
fn connections_over_the_cap_get_503() {
    Lab::new("dispatch cap").workers(2).run(1, |cx| async move {
        let (mut rig, _) = Rig::start(
            &cx,
            RigConfig {
                max_connections: 2,
                ..RigConfig::default()
            },
        );
        let mut held = [rig.connect(), rig.connect()];
        for stream in &mut held {
            stream.write_all(REQUEST).await.expect("write");
            assert!(read_reply(stream).await.starts_with("HTTP/1.1 200"));
        }
        let mut third = rig.connect();
        let refused = String::from_utf8(read_until(&mut third, b"").await).expect("utf8");
        assert!(
            refused.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{refused}"
        );
        assert!(refused.contains("connection: close"), "{refused}");
        // A place frees when a connection ends; the next one is served.
        drop(held);
        sleep(cx.now(), Duration::from_millis(10)).await;
        let mut fourth = rig.connect();
        fourth.write_all(REQUEST).await.expect("write");
        assert!(read_reply(&mut fourth).await.starts_with("HTTP/1.1 200"));
        drop(fourth);
        sleep(cx.now(), Duration::from_millis(10)).await;
        let (report, stats) = rig.stop(&cx).await;
        assert!(report.quiescent);
        assert_eq!(stats.accepted, 4);
        assert_eq!(stats.over_cap, 1);
        assert_eq!(stats.ended_clean, 3, "{stats:?}");
    });
}

#[test]
fn header_and_idle_timeouts_fire_at_their_virtual_times() {
    Lab::new("dispatch timeouts")
        .workers(2)
        .run(2, |cx| async move {
            let (mut rig, _) = Rig::start(&cx, RigConfig::default());

            // Silent from the start: closed at the header timeout, no answer.
            let mut silent = rig.connect();
            let t0 = secs(&cx);
            assert_eq!(read_until(&mut silent, b"").await, b"");
            let waited = secs(&cx) - t0;
            assert!(
                (5.0..5.1).contains(&waited),
                "silent closed after {waited} s"
            );

            // A head that never ends: 408 at the header timeout.
            let mut slow = rig.connect();
            let t0 = secs(&cx);
            slow.write_all(b"GET / HTTP/1.1\r\nhost: a")
                .await
                .expect("write");
            let reply = String::from_utf8(read_until(&mut slow, b"").await).expect("utf8");
            let waited = secs(&cx) - t0;
            assert!(reply.starts_with("HTTP/1.1 408"), "{reply}");
            assert!((5.0..5.1).contains(&waited), "408 after {waited} s");

            // A kept-alive connection that sends nothing more: closed at the idle
            // timeout, counted from the reply.
            let mut idle = rig.connect();
            idle.write_all(REQUEST).await.expect("write");
            assert!(read_reply(&mut idle).await.starts_with("HTTP/1.1 200"));
            let t0 = secs(&cx);
            assert_eq!(read_until(&mut idle, b"").await, b"");
            let waited = secs(&cx) - t0;
            assert!((7.0..7.1).contains(&waited), "idle closed after {waited} s");

            let (report, stats) = rig.stop(&cx).await;
            assert!(report.quiescent);
            assert_eq!(stats.ended_timeout, 3, "{stats:?}");
        });
}

fn shutdown_cancels_connections_which_end_on_interrupted_without_retrying_in(regions: RegionMode) {
    let lab = Lab::new("dispatch shutdown").workers(4);
    SeedLoop::new(0..8).check(|seed| {
        lab.run(seed, move |cx| async move {
            let (mut rig, upstream) = Rig::start(
                &cx,
                RigConfig {
                    regions,
                    upstream: Some(VirtualTcpListener::new(upstream_addr())),
                    ..RigConfig::default()
                },
            );
            let upstream = upstream.expect("upstream");
            // Two idle keep-alive connections, one waiting on a silent upstream.
            let mut idle = [rig.connect(), rig.connect()];
            for stream in &mut idle {
                stream.write_all(REQUEST).await.expect("write");
                read_reply(stream).await;
            }
            let mut waiting = rig.connect();
            waiting
                .write_all(b"GET http://192.0.2.9/ HTTP/1.1\r\nhost: 192.0.2.9\r\n\r\n")
                .await
                .expect("write");
            let (mut up, _) = upstream.accept().await.expect("upstream accept");
            let head = read_until(&mut up, b"\r\n\r\n").await;
            // Forwarded in origin form (bn-2g9).
            assert!(head.starts_with(b"GET / HTTP/1.1\r\n"), "{head:?}");

            let asked = cx.now();
            let (report, stats) = rig.stop(&cx).await;
            let took = Duration::from_nanos(cx.now().as_nanos() - asked.as_nanos());
            assert_eq!(report.stopped, Stopped::Shutdown);
            assert!(report.quiescent, "{report:?}");
            assert_eq!(report.stragglers, 0);
            // Ended at once: no retry, no wait for a timeout or the grace.
            assert!(took < Duration::from_millis(10), "shutdown took {took:?}");
            assert_eq!(stats.ended_cancelled, 3, "{stats:?}");
            // The upstream connection was dropped with the cancelled task.
            assert_eq!(read_until(&mut up, b"").await, b"");
            drop((idle, waiting));
            (stats, took)
        })
    });
}

#[test]
fn shutdown_cancels_connections_which_end_on_interrupted_without_retrying() {
    shutdown_cancels_connections_which_end_on_interrupted_without_retrying_in(RegionMode::Shared);
}

#[test]
fn shutdown_cancels_connections_which_end_on_interrupted_without_retrying_per_connection_regions() {
    shutdown_cancels_connections_which_end_on_interrupted_without_retrying_in(
        RegionMode::PerConnection,
    );
}

fn a_client_leaving_mid_body_ends_its_task_and_closes_the_upstream_in(regions: RegionMode) {
    // Spike 4's `stall_mid_body_needs_cancellation`, turned around: the upstream
    // stalls in the middle of the body, the client leaves, and the connection
    // task ends by itself, with no cancel from outside and long before the
    // upstream timeout.
    let lab = Lab::new("dispatch client leaves").workers(4);
    // One task at a time is runnable here, so every seed gives one schedule.
    SeedLoop::new(0..8).min_distinct_schedules(1).check(|seed| {
        lab.run(seed, move |cx| async move {
            let (mut rig, upstream) = Rig::start(
                &cx,
                RigConfig {
                    regions,
                    upstream: Some(VirtualTcpListener::new(upstream_addr())),
                    ..RigConfig::default()
                },
            );
            let upstream = upstream.expect("upstream");
            let mut client = rig.connect();
            client
                .write_all(b"GET http://192.0.2.9:80/big HTTP/1.1\r\nhost: 192.0.2.9\r\n\r\n")
                .await
                .expect("write");
            let (mut up, _) = upstream.accept().await.expect("upstream accept");
            read_until(&mut up, b"\r\n\r\n").await;
            up.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\npart of the bo")
                .await
                .expect("upstream write");
            let got = read_until(&mut client, b"part of the bo").await;
            assert!(got.starts_with(b"HTTP/1.1 200 OK"));
            let left = cx.now();
            drop(client);

            // The upstream sees its connection close: the task dropped it.
            assert_eq!(read_until(&mut up, b"").await, b"");
            let after = Duration::from_nanos(cx.now().as_nanos() - left.as_nanos());
            assert!(
                after < UPSTREAM_TIMEOUT / 10,
                "upstream closed after {after:?}"
            );
            sleep(cx.now(), Duration::from_millis(1)).await;
            let stats = rig.stats.snapshot();
            assert_eq!(stats.ended_client_gone, 1, "{stats:?}");
            assert_eq!(stats.ended_cancelled, 0, "{stats:?}");
            assert_eq!(stats.active, 0);
            let (report, _) = rig.stop(&cx).await;
            assert!(report.quiescent);
            (stats, after)
        })
    });
}

#[test]
fn a_client_leaving_mid_body_ends_its_task_and_closes_the_upstream() {
    a_client_leaving_mid_body_ends_its_task_and_closes_the_upstream_in(RegionMode::Shared);
}

#[test]
fn a_client_leaving_mid_body_ends_its_task_and_closes_the_upstream_per_connection_regions() {
    a_client_leaving_mid_body_ends_its_task_and_closes_the_upstream_in(RegionMode::PerConnection);
}

#[test]
fn a_client_leaving_during_the_dial_wait_cancels_the_upstream_exchange() {
    Lab::new("dispatch client leaves before the response")
        .workers(2)
        .run(3, |cx| async move {
            let (mut rig, upstream) = Rig::start(
                &cx,
                RigConfig {
                    upstream: Some(VirtualTcpListener::new(upstream_addr())),
                    ..RigConfig::default()
                },
            );
            let upstream = upstream.expect("upstream");
            let mut client = rig.connect();
            client
                .write_all(b"GET http://192.0.2.9/ HTTP/1.1\r\nhost: 192.0.2.9\r\n\r\n")
                .await
                .expect("write");
            let (mut up, _) = upstream.accept().await.expect("upstream accept");
            read_until(&mut up, b"\r\n\r\n").await;
            // The upstream never answers; the client gives up.
            drop(client);
            assert_eq!(read_until(&mut up, b"").await, b"");
            assert!(secs(&cx) < 1.0, "closed at {} s", secs(&cx));
            let (_, stats) = rig.stop(&cx).await;
            assert_eq!(stats.ended_client_gone, 1, "{stats:?}");
        });
}

#[test]
fn accept_errors_back_off_on_the_timer_and_the_loop_survives() {
    Lab::new("dispatch emfile").run(4, |cx| async move {
        let (mut rig, _) = Rig::start(
            &cx,
            RigConfig {
                fails: 3,
                ..RigConfig::default()
            },
        );
        let mut stream = rig.connect();
        stream.write_all(REQUEST).await.expect("write");
        assert!(read_reply(&mut stream).await.starts_with("HTTP/1.1 200"));
        // 10 + 20 + 40 ms of back-off before the accept that worked. A loop
        // that spun would hit the lab's step limit instead.
        let at = secs(&cx);
        assert!((0.070..0.080).contains(&at), "served at {at} s");
        drop(stream);
        let (report, stats) = rig.stop(&cx).await;
        assert!(report.quiescent);
        assert_eq!(stats.accept_errors, 3);
        assert_eq!(stats.accepted, 1);
    });
}

#[test]
fn tls_without_connect_is_closed() {
    Lab::new("dispatch tls").run(5, |cx| async move {
        let (mut rig, _) = Rig::start(&cx, RigConfig::default());
        let mut stream = rig.connect();
        stream
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05])
            .await
            .expect("write");
        assert_eq!(read_until(&mut stream, b"").await, b"");
        let (_, stats) = rig.stop(&cx).await;
        assert_eq!(stats.ended_error, 1);
    });
}

// ---- bn-3a3c: the browser sandbox gate, per connection ------------------------------

/// Waits on virtual time until `done` holds (bounded: a stuck rig fails).
async fn until(cx: &Cx, what: &str, done: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if done() {
            return;
        }
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    panic!("never: {what}");
}

/// Bytes that are neither HTTP nor TLS: a `CONNECT` carrying them is a raw
/// tunnel.
const RAW: &[u8] = b"\x01\x02raw tunnel bytes\n";

/// Writes `bytes` (a closed connection may refuse them), then reads to the
/// end of the connection or of one origin reply.
async fn send_after_close(stream: &mut VirtualTcpStream, bytes: &[u8]) -> Vec<u8> {
    let _ = stream.write_all(bytes).await;
    read_until(stream, b"\r\n\r\nok").await
}

fn gated(gate: &SandboxGate) -> RigConfig {
    RigConfig {
        gate: Some(gate.clone()),
        ..RigConfig::default()
    }
}

/// (a) A connection accepted while the gate is closed, whose task has not
/// run yet when the gate opens, never reaches the origin and is closed.
#[test]
fn a_connection_accepted_while_the_gate_is_closed_stays_dead_after_it_opens() {
    Lab::new("gate accept").workers(2).run(3, |cx| async move {
        let gate = SandboxGate::new();
        let hold = Arc::new(AtomicBool::new(false));
        let (mut rig, _) = Rig::start(
            &cx,
            RigConfig {
                hold: Some(Arc::clone(&hold)),
                ..gated(&gate)
            },
        );
        let mut client = rig.connect();
        client.write_all(REQUEST).await.expect("buffered");
        let stats = Arc::clone(&rig.stats);
        until(&cx, "accepted", || stats.snapshot().accepted == 1).await;
        gate.open();
        hold.store(true, Ordering::SeqCst);
        let got = read_until(&mut client, b"\r\n\r\nok").await;
        sleep(cx.now(), Duration::from_millis(50)).await;
        assert_eq!(got, b"", "the connection was answered");
        assert_eq!(rig.origin.received(), b"", "bytes reached the origin");
        // The gate is open: a new connection goes through.
        let mut fresh = rig.connect();
        fresh.write_all(REQUEST).await.expect("write");
        assert!(read_reply(&mut fresh).await.starts_with("HTTP/1.1 200"));
        assert_eq!(rig.origin.received(), REQUEST);
        drop((client, fresh));
        rig.stop(&cx).await;
    });
}

/// (b) A keep-alive connection: a request passes while the gate is open;
/// the close drops the connection, and the next request on it sends
/// nothing upstream.
#[test]
fn a_close_drops_a_keep_alive_connection_before_its_next_request() {
    Lab::new("gate keep-alive")
        .workers(2)
        .run(5, |cx| async move {
            let gate = SandboxGate::new();
            gate.open();
            let (mut rig, _) = Rig::start(&cx, gated(&gate));
            let mut client = rig.connect();
            client.write_all(REQUEST).await.expect("write");
            assert!(read_reply(&mut client).await.starts_with("HTTP/1.1 200"));
            gate.close();
            // The upstream connection went back to the pool idle after the
            // first exchange: it is no side of this connection any more.
            let got = send_after_close(&mut client, REQUEST).await;
            assert_eq!(got, b"", "the second request was answered");
            assert_eq!(rig.origin.received(), REQUEST, "only the first request");
            drop(client);
            rig.stop(&cx).await;
        });
}

/// (c) An established `CONNECT` tunnel: bytes flow while the gate is open;
/// the close tears the tunnel down and nothing more reaches the origin.
#[test]
fn a_close_tears_down_an_established_tunnel() {
    Lab::new("gate tunnel").workers(2).run(7, |cx| async move {
        let gate = SandboxGate::new();
        gate.open();
        let (mut rig, _) = Rig::start(&cx, gated(&gate));
        let mut client = rig.connect();
        client
            .write_all(b"CONNECT 192.0.2.8:80 HTTP/1.1\r\nhost: 192.0.2.8:80\r\n\r\n")
            .await
            .expect("write");
        let head = read_until(&mut client, b"\r\n\r\n").await;
        assert!(
            head.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        // Neither HTTP nor TLS inside: a raw tunnel, copied both ways.
        client.write_all(RAW).await.expect("write");
        let origin = Arc::clone(&rig.origin);
        until(&cx, "the raw bytes reached the origin", || {
            origin.received() == RAW
        })
        .await;
        gate.close();
        let got = send_after_close(&mut client, RAW).await;
        let origin = Arc::clone(&rig.origin);
        until(&cx, "the tunnel's upstream closed", || {
            origin.closed.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(got, b"", "the tunnel still answered");
        assert_eq!(rig.origin.received(), RAW, "bytes after the close");
        drop(client);
        rig.stop(&cx).await;
    });
}

/// (d) Reopening never revives a connection from before the close; a new
/// connection works.
#[test]
fn a_reopen_revives_no_old_connection_and_serves_new_ones() {
    Lab::new("gate reopen").workers(2).run(9, |cx| async move {
        let gate = SandboxGate::new();
        gate.open();
        let (mut rig, _) = Rig::start(&cx, gated(&gate));
        let mut old = rig.connect();
        old.write_all(REQUEST).await.expect("write");
        assert!(read_reply(&mut old).await.starts_with("HTTP/1.1 200"));
        gate.close();
        gate.open();
        let got = send_after_close(&mut old, REQUEST).await;
        assert_eq!(got, b"", "an old connection was answered after the reopen");
        let mut new = rig.connect();
        new.write_all(REQUEST).await.expect("write");
        assert!(read_reply(&mut new).await.starts_with("HTTP/1.1 200"));
        let mut twice = REQUEST.to_vec();
        twice.extend_from_slice(REQUEST);
        assert_eq!(
            rig.origin.received(),
            twice,
            "one request per live connection"
        );
        drop((old, new));
        rig.stop(&cx).await;
    });
}

// ---- bn-3a3c, th-ipnd1r: the renderer census before every gated byte ---------------

/// A census the test decides: `holds` answers it, and every question is
/// counted.
struct TestCensus {
    holds: Box<dyn Fn() -> bool + Send + Sync>,
    asked: AtomicUsize,
}

impl TestCensus {
    fn new(holds: impl Fn() -> bool + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            holds: Box::new(holds),
            asked: AtomicUsize::new(0),
        })
    }
}

impl Census for TestCensus {
    fn holds(&self, _full: bool) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        (self.holds)()
    }
}

/// (e) While the census sees a renderer it has not verified, a request on a
/// connection accepted with the gate open is refused before its first byte
/// goes upstream, and the gate is closed.
#[test]
fn the_census_refuses_a_request_while_a_renderer_is_unverified() {
    Lab::new("census dispatch")
        .workers(2)
        .run(11, |cx| async move {
            let gate = SandboxGate::new();
            let census = TestCensus::new(|| false);
            let as_census: Arc<dyn Census> = census.clone();
            gate.set_census(Some(as_census));
            gate.open();
            let (mut rig, _) = Rig::start(&cx, gated(&gate));
            let mut client = rig.connect();
            let got = send_after_close(&mut client, REQUEST).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            assert_eq!(got, b"", "the request was answered");
            assert_eq!(rig.origin.received(), b"", "bytes reached the origin");
            assert!(census.asked.load(Ordering::SeqCst) >= 1, "never asked");
            assert!(!gate.is_open(), "the census closed nothing");
            drop(client);
            rig.stop(&cx).await;
        });
}

/// (f) A renderer that is not verified by the time the origin's answer
/// comes back: not one byte of the answer reaches the browser, and the
/// gate is closed.
#[test]
fn the_census_refuses_the_response_write_while_a_renderer_is_unverified() {
    Lab::new("census response")
        .workers(2)
        .run(13, |cx| async move {
            let gate = SandboxGate::new();
            let origin_slot: Arc<Mutex<Option<Arc<OriginLog>>>> = Arc::default();
            let seen = Arc::clone(&origin_slot);
            // Verified until the origin has the request: the new renderer
            // shows up while the answer is on its way.
            let census = TestCensus::new(move || {
                seen.lock()
                    .expect("lock")
                    .as_ref()
                    .is_none_or(|origin| origin.received().is_empty())
            });
            let as_census: Arc<dyn Census> = census.clone();
            gate.set_census(Some(as_census));
            gate.open();
            let (mut rig, _) = Rig::start(&cx, gated(&gate));
            *origin_slot.lock().expect("lock") = Some(Arc::clone(&rig.origin));
            let mut client = rig.connect();
            let got = send_after_close(&mut client, REQUEST).await;
            assert_eq!(rig.origin.received(), REQUEST, "the request went up");
            assert_eq!(got, b"", "bytes of the answer reached the browser");
            assert!(!gate.is_open(), "the census closed nothing");
            drop(client);
            rig.stop(&cx).await;
        });
}
