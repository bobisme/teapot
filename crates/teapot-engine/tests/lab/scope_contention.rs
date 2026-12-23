//! bn-1wv04: scope changes against many requests that start at the same time,
//! on real threads and sockets. A request's scope decision and its first
//! write are one poll under the scope's lock; nothing may deadlock on it, also
//! when a browser's census fails in that poll and closes the gate there.
//!
//! Every test runs under [`BOUND`].

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::http::h2::Header;
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::TlsAcceptor;
use teapot_core::flow::Scheme;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::Allocator;
use teapot_engine::browser::census::RendererCensus;
use teapot_engine::browser::gate::{Activation, Census, CloseCause, SandboxGate, gated};
use teapot_engine::browser::sandbox::RendererReader;
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SystemClock;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::obs::counters::Counters;
use teapot_engine::replay::{ReplayClient, ReplayParts, ReplaySettings, SendError};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings};
use teapot_engine::upstream::dial::{Dial, DialError, TcpDialer};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_test_support::sock::bounded;

use super::h2_upstream::{ALLOWED, send};

const BOUND: Duration = Duration::from_secs(60);
const SENDERS: usize = 16;
/// Requests each sender starts; one the scope refuses is tried again.
const EACH: usize = 200;
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(20),
    head: Duration::from_secs(20),
    body_idle: Duration::from_secs(20),
};

/// Dials `0` whatever address is asked for: a real port for the host's 80
/// and 443.
struct To(SocketAddr);

impl Dial for To {
    type Stream = <TcpDialer as Dial>::Stream;

    async fn dial(
        &self,
        cx: &Cx,
        _: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        TcpDialer.dial(cx, self.0, timeout).await
    }
}

/// What the senders saw, what the server did, and the longest `replace`.
#[derive(Debug, Default)]
struct Saw {
    sent: AtomicU64,
    refused: AtomicU64,
    cut: AtomicU64,
    served: AtomicU64,
    changes: AtomicU64,
    longest_micros: AtomicU64,
}

fn get(count: &AtomicU64) -> u64 {
    count.load(Ordering::SeqCst)
}

fn allowed() -> Scope {
    let mut scope = Scope::default();
    let entry = ScopeEntry::parse(ALLOWED).expect("entry");
    assert_eq!(scope.add(entry), Ok(true));
    scope
}

/// A keep-alive HTTP/1.1 server on loopback.
fn serve_http1(saw: &Arc<Saw>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("address");
    let saw = Arc::clone(saw);
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let saw = Arc::clone(&saw);
            std::thread::spawn(move || {
                let mut socket = bounded(socket);
                let (mut head, mut byte) = (Vec::new(), [0; 1]);
                while matches!(socket.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        head.clear();
                        saw.served.fetch_add(1, Ordering::SeqCst);
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                        if socket.write_all(answer).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Runs the senders against a thread that takes their host out of the scope
/// and puts it back, until they are done. With `browser`, each send is a
/// gated task under a ticket of that gate, which is opened again when closed.
#[allow(
    clippy::too_many_lines,
    reason = "the server, the senders and the changes form one witness"
)]
fn contend(
    http2: bool,
    browser: Option<SandboxGate>,
    scope: ScopeSnapshot,
    gate: Gate,
) -> Arc<Saw> {
    let saw = Arc::new(Saw::default());
    let done = Arc::new(AtomicBool::new(false));
    let (ended, wait) = mpsc::channel();
    let (changes_saw, changes_done) = (Arc::clone(&saw), Arc::clone(&done));
    let changes = std::thread::spawn(move || {
        while !changes_done.load(Ordering::SeqCst) {
            for (next, stays) in [(Scope::default(), 200), (allowed(), 2000)] {
                let began = Instant::now();
                scope.replace(next);
                let took = u64::try_from(began.elapsed().as_micros()).expect("short");
                changes_saw.longest_micros.fetch_max(took, Ordering::SeqCst);
                changes_saw.changes.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_micros(stays));
            }
        }
        // Whatever comes last finds its host in the scope.
        scope.replace(allowed());
    });
    let out = Arc::clone(&saw);
    std::thread::spawn(move || {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(4)
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            let cx = Cx::current().expect("cx");
            let clock = SystemClock::shared();
            let pki = LabPki::new(5, clock.clone()).expect("lab PKI");
            let mut server_tls = pki
                .server_config(ALLOWED, Variant::Valid)
                .expect("server TLS");
            server_tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(server_tls);
            let addr = if http2 {
                let listener = asupersync::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind");
                let addr = listener.local_addr().expect("address");
                let (saw, clock) = (Arc::clone(&saw), clock.clone());
                cx.spawn(move |cx: Cx| async move {
                    loop {
                        let (socket, _) = listener.accept().await.expect("accept");
                        let (tls, saw, clock) = (acceptor.clone(), Arc::clone(&saw), clock.clone());
                        cx.spawn(move |_| async move {
                            let tls = tls.accept(socket).await.expect("TLS");
                            let mut driver = Driver::server(
                                tls,
                                Limits::default(),
                                clock,
                                NoopRecorder,
                                AllowAll,
                            );
                            driver.handshake().await.expect("handshake");
                            while let Ok(Some(event)) = driver.next_event().await {
                                if let Event::Head { stream_id, .. } = event {
                                    saw.served.fetch_add(1, Ordering::SeqCst);
                                    let ok = vec![Header::new(":status", "200")];
                                    if driver.send_headers(stream_id, ok, true).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        })
                        .expect("spawn connection");
                    }
                })
                .expect("spawn server");
                addr
            } else {
                serve_http1(&saw)
            };
            let stop = StopController::new(gate.clone(), clock.clone());
            let ip = "192.0.2.36".parse().expect("ip");
            let connector = Connector::new(ConnectorParts {
                resolver: Arc::new(ScriptedResolver::new().script(ALLOWED, [Step::answer([ip])])),
                dialer: Arc::new(To(addr)),
                admit: Arc::new(gate.clone()),
                tls: Some(
                    UpstreamTls::new(
                        clock.clone(),
                        &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
                    )
                    .expect("upstream TLS"),
                ),
                insecure: InsecurePolicy::everywhere(),
                clock: clock.clone(),
                settings: ConnectorSettings {
                    overall_timeout: TIME.connect,
                    attempt_timeout: TIME.connect,
                    ..ConnectorSettings::default()
                },
            });
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                window: Window::new(gate.clone(), stop, clock.clone(), TIME),
                gate,
                allocator: Allocator::off(),
                capture: None,
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            });
            let mut senders = Vec::new();
            for _ in 0..SENDERS {
                let (client, clock, saw) = (client.clone(), clock.clone(), Arc::clone(&saw));
                let browser = browser.clone();
                senders.push(
                    cx.spawn(move |cx: Cx| async move {
                        let mut started = 0;
                        while started < EACH {
                            let mut request = send(ALLOWED, started, clock.now_utc());
                            if !http2 {
                                request.http2 = false;
                                request.destination.scheme = Scheme::Http;
                                request.destination.port = 80;
                            }
                            let ticket = browser.as_ref().map(|browser| {
                                loop {
                                    match browser.ticket() {
                                        Some(ticket) => break ticket,
                                        None => browser.open(),
                                    }
                                }
                            });
                            let outcome = Box::pin(gated(ticket, client.send(&cx, &request))).await;
                            let count = match outcome {
                                Some(Ok(sent))
                                    if sent.last().is_some_and(|hop| hop.status == Some(200)) =>
                                {
                                    &saw.sent
                                }
                                Some(Err(SendError::Gate(_))) => &saw.refused,
                                other => {
                                    assert!(browser.is_some(), "{other:?}");
                                    &saw.cut
                                }
                            };
                            count.fetch_add(1, Ordering::SeqCst);
                            started += usize::from(!std::ptr::eq(count, &raw const saw.refused));
                        }
                    })
                    .expect("spawn sender"),
                );
            }
            for mut sender in senders {
                sender.join(&cx).await.expect("sender");
            }
            let _ = ended.send(());
        });
    });
    let finished = wait.recv_timeout(BOUND);
    done.store(true, Ordering::SeqCst);
    assert!(finished.is_ok(), "a deadlock, or a sender failed: {out:?}");
    changes.join().expect("scope changes");
    let (sent, refused, cut) = (get(&out.sent), get(&out.refused), get(&out.cut));
    println!("{out:?}");
    assert_eq!(sent + cut, (SENDERS * EACH) as u64);
    assert!(sent > 0 && refused > 0, "both came: {out:?}");
    out
}

fn open_gate() -> Gate {
    let settings = GateSettings {
        relay: RelayPolicy::Allow,
        required: false,
    };
    let gate = Gate::unbound(settings, SystemClock::shared());
    gate.scope().replace(allowed());
    gate
}

#[test]
fn many_http1_sends_against_repeated_scope_changes_do_not_deadlock() {
    let gate = open_gate();
    let saw = contend(false, None, gate.scope().clone(), gate);
    assert_eq!(get(&saw.served), get(&saw.sent), "nothing refused was sent");
}

#[test]
fn many_http2_sends_against_repeated_scope_changes_do_not_deadlock() {
    let gate = open_gate();
    let saw = contend(true, None, gate.scope().clone(), gate);
    assert_eq!(get(&saw.served), get(&saw.sent), "nothing refused was sent");
}

/// The product's census of this test's own process, which fails every
/// [`FAILS_EVERY`]th time it is asked.
struct FailingCensus {
    real: RendererCensus,
    asked: AtomicU64,
    /// Changes the scope during the failure and waits a moment for it: it
    /// does not return when the failure is under the scope's guard.
    probe: Option<ScopeSnapshot>,
    under_guard: AtomicU64,
}

const FAILS_EVERY: u64 = 37;

impl Census for FailingCensus {
    fn holds(&self, full: bool) -> bool {
        self.verdict(full).is_ok()
    }

    fn verdict(&self, full: bool) -> Result<(), CloseCause> {
        self.real.verdict(full)?;
        if full || self.asked.fetch_add(1, Ordering::SeqCst) % FAILS_EVERY != FAILS_EVERY - 1 {
            return Ok(());
        }
        if let Some(scope) = self.probe.clone() {
            let (done, returned) = mpsc::channel();
            std::thread::spawn(move || {
                scope.replace(allowed());
                let _ = done.send(());
            });
            if returned.recv_timeout(Duration::from_millis(50)).is_err() {
                self.under_guard.fetch_add(1, Ordering::SeqCst);
            }
        }
        Err(CloseCause::Census("the test's failure".to_owned()))
    }
}

#[derive(Default)]
struct Switched(AtomicU64);

impl Activation for Switched {
    fn activate(&self) {}

    fn deactivate(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Runs [`contend`] behind a browser gate whose census fails now and then,
/// while a watcher reads the process tree in full every 25 ms, as the
/// product's does. Returns what it saw and the failures under the guard.
fn contend_behind_a_failing_census(probe: bool) -> (Arc<Saw>, u64) {
    let gate = open_gate();
    let scope = gate.scope().clone();
    let census = Arc::new(FailingCensus {
        real: RendererCensus::new(RendererReader::proc(), std::process::id()),
        asked: AtomicU64::new(0),
        probe: probe.then(|| scope.clone()),
        under_guard: AtomicU64::new(0),
    });
    let browser = SandboxGate::new();
    browser.set_census(Some(Arc::clone(&census) as Arc<dyn Census>));
    let listener = Arc::new(Switched::default());
    let weak: std::sync::Weak<dyn Activation> =
        Arc::downgrade(&(Arc::clone(&listener) as Arc<dyn Activation>));
    browser.attach(weak);
    browser.open();
    let over = Arc::new(AtomicBool::new(false));
    let (watched, watch_over) = (browser.clone(), Arc::clone(&over));
    let reads = std::thread::spawn(move || {
        while !watch_over.load(Ordering::SeqCst) {
            let _ = watched.renderers_hold(true);
            std::thread::sleep(Duration::from_millis(25));
        }
    });
    let saw = contend(false, Some(browser), scope, gate);
    over.store(true, Ordering::SeqCst);
    reads.join().expect("watcher");
    assert!(get(&listener.0) > 0, "the gate closed: {saw:?}");
    assert!(get(&saw.cut) > 0, "a close cut a request: {saw:?}");
    (saw, get(&census.under_guard))
}

#[test]
fn a_census_that_fails_under_the_scopes_guard_does_not_deadlock_with_a_scope_change() {
    let (saw, under_guard) = contend_behind_a_failing_census(true);
    assert!(under_guard > 0, "none failed under the guard: {saw:?}");
}

/// How long a scope change waits behind a browser's requests is bounded by
/// one census reading or one close of the gate.
#[test]
fn a_scope_change_waits_a_bounded_time_for_a_browsers_requests() {
    let (saw, _) = contend_behind_a_failing_census(false);
    let longest = Duration::from_micros(get(&saw.longest_micros));
    assert!(longest < Duration::from_secs(5), "{longest:?}");
}
