//! Changing virtual resolver, pool reuse rules, checked-address dialing (bn-3as).
//!
//! Every scenario runs the production `Connector` on the lab runtime with
//! virtual time: names come from teapot-lab's `ScriptedResolver` (behind the
//! production `PinnedFirst`), the gate is a test `Admit` that records what it
//! was asked, and [`TestDial`] stands in for the network: per address it
//! accepts (a `VirtualTcpStream::pair`), refuses, hangs, fails with an errno,
//! or runs a TLS server; and it records every dial. bn-2sl's virtual network
//! replaces it for the proxy-level suites.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::runtime::TaskHandle;
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ServerConfig, SupportedProtocolVersion};
use teapot_core::flow::connection::{Scheme, Verification};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_engine::clock::{ClockTimeProvider, SharedClock};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::connector::{
    AttemptOutcome, ConnectError, ConnectErrorKind, Connected, Connector, ConnectorParts,
    ConnectorSettings, Target, UpstreamStream,
};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_engine::upstream::gate_hook::{Admission, Admit, Candidate, CandidateSource};
use teapot_engine::upstream::pool::{HostMatch, PoolLimits};
use teapot_engine::upstream::resolve::{PinTable, PinnedFirst};
use teapot_lab::clock::{DEFAULT_BASE, LabClock};
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use time::OffsetDateTime;

pub fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

fn sock(s: &str) -> SocketAddr {
    s.parse().expect("socket address")
}

fn host(s: &str) -> WireHost {
    canonicalize_authority(s.as_bytes()).expect("host")
}

fn http(h: &str) -> Target {
    Target::new(Scheme::Http, host(h), 80)
}

pub fn https(h: &str) -> Target {
    Target::new(Scheme::Https, host(h), 443)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// ---- the gate --------------------------------------------------------------

/// What the gate was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    addr: SocketAddr,
    name: Option<String>,
    source: CandidateSource,
}

/// Allows the listed addresses (any port), refuses the rest, records every
/// question.
#[derive(Debug, Default)]
pub struct Gate {
    allow: Mutex<Vec<IpAddr>>,
    destination: Mutex<Option<String>>,
    asked: Mutex<Vec<Asked>>,
}

impl Gate {
    pub fn allowing(ips: &[&str]) -> Arc<Self> {
        let gate = Self::default();
        *lock(&gate.allow) = ips.iter().map(|s| ip(s)).collect();
        *lock(&gate.destination) = Some("lab".to_owned());
        Arc::new(gate)
    }

    fn set_destination(&self, label: &str) {
        *lock(&self.destination) = Some(label.to_owned());
    }

    fn asked(&self) -> Vec<Asked> {
        lock(&self.asked).clone()
    }
}

impl Admit for Gate {
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        lock(&self.asked).push(Asked {
            addr: candidate.addr,
            name: candidate.name.map(|n| n.as_str().to_owned()),
            source: candidate.source,
        });
        if lock(&self.allow).contains(&candidate.addr.ip()) {
            Admission::Allow {
                destination: lock(&self.destination).clone(),
            }
        } else {
            Admission::Refuse {
                code: "not-listed".to_owned(),
                message: format!("{} is not in the pass", candidate.addr),
            }
        }
    }
}

// ---- the network -----------------------------------------------------------

/// What an address does when dialled.
#[derive(Clone)]
pub enum Peer {
    /// Accept a plain connection.
    Accept,
    /// Nothing listens (`ECONNREFUSED`).
    Refuse,
    /// Never answers.
    Hang,
    /// Fail with this errno.
    Errno(i32),
    /// Accept and run a TLS server with this config.
    Tls(Arc<ServerConfig>),
}

/// The test network: per-address behaviour, every dial recorded.
#[derive(Default)]
pub struct TestDial {
    peers: Mutex<HashMap<SocketAddr, Peer>>,
    /// Every dial: the address and the virtual time in ms.
    dials: Mutex<Vec<(SocketAddr, u64)>>,
    /// The far ends of accepted plain connections.
    far: Mutex<Vec<(SocketAddr, VirtualTcpStream)>>,
    servers: Mutex<Vec<TaskHandle<()>>>,
    /// bn-3mmjy: the key exchange group of each TLS server's handshake.
    groups: Arc<Mutex<Vec<Option<NamedGroup>>>>,
    /// bn-3mmjy: what the TLS servers read inside TLS.
    received: Arc<Mutex<Vec<u8>>>,
    next_port: AtomicU16,
}

impl TestDial {
    pub fn with(peers: &[(&str, Peer)]) -> Arc<Self> {
        let dial = Self::default();
        *lock(&dial.peers) = peers.iter().map(|(a, p)| (sock(a), p.clone())).collect();
        Arc::new(dial)
    }

    /// What the TLS servers read inside TLS, once [`Self::finish`] is done.
    pub fn received(&self) -> Vec<u8> {
        lock(&self.received).clone()
    }

    fn dialed(&self) -> Vec<SocketAddr> {
        lock(&self.dials).iter().map(|(a, _)| *a).collect()
    }

    fn dial_times(&self) -> Vec<(SocketAddr, u64)> {
        lock(&self.dials).clone()
    }

    /// Peers that saw a connection (plain ones).
    fn peers_reached(&self) -> Vec<SocketAddr> {
        lock(&self.far).iter().map(|(a, _)| *a).collect()
    }

    /// Closes the server side of every plain connection to `addr`.
    fn close_far(&self, addr: &str) {
        lock(&self.far).retain(|(a, _)| *a != sock(addr));
    }

    /// Ends the scenario: closes the far ends and waits for TLS servers.
    pub async fn finish(&self, cx: &Cx) {
        lock(&self.far).clear();
        let servers = std::mem::take(&mut *lock(&self.servers));
        for mut server in servers {
            let _ = server.join(cx).await;
        }
    }

    fn open(&self, cx: &Cx, addr: SocketAddr) -> Result<VirtualTcpStream, DialError> {
        let millis = cx.now().as_nanos() / 1_000_000;
        lock(&self.dials).push((addr, millis));
        let peer = lock(&self.peers)
            .get(&addr)
            .cloned()
            .unwrap_or(Peer::Refuse);
        let port = 40_000 + self.next_port.fetch_add(1, Ordering::SeqCst);
        let local = SocketAddr::new(ip("10.0.0.1"), port);
        match peer {
            Peer::Refuse => Err(DialError::Refused { addr }),
            Peer::Errno(n) => Err(DialError::from_io(addr, io::Error::from_raw_os_error(n))),
            Peer::Hang => unreachable!("handled by dial"),
            Peer::Accept => {
                let (near, far) = VirtualTcpStream::pair(local, addr);
                lock(&self.far).push((addr, far));
                Ok(near)
            }
            Peer::Tls(config) => {
                let (near, far) = VirtualTcpStream::pair(local, addr);
                let acceptor = TlsAcceptor::new((*config).clone());
                let groups = Arc::clone(&self.groups);
                let received = Arc::clone(&self.received);
                let server = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, format!("tls server {addr}"));
                        if let Ok(mut tls) = acceptor.accept(far).await {
                            lock(&groups).push(tls.negotiated_key_exchange_group());
                            let mut buf = [0_u8; 256];
                            while let Ok(n @ 1..) = tls.read(&mut buf).await {
                                lock(&received).extend_from_slice(&buf[..n]);
                            }
                        }
                    })
                    .expect("spawn server");
                lock(&self.servers).push(server);
                Ok(near)
            }
        }
    }
}

impl Dial for TestDial {
    type Stream = VirtualTcpStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        _timeout: Duration,
    ) -> Result<VirtualTcpStream, DialError> {
        let hang = matches!(lock(&self.peers).get(&addr), Some(Peer::Hang));
        if hang {
            lock(&self.dials).push((addr, cx.now().as_nanos() / 1_000_000));
            // The connector's own timeout ends this.
            std::future::pending::<()>().await;
        }
        self.open(cx, addr)
    }
}

// ---- the connector ---------------------------------------------------------

pub type LabConnector = Connector<PinnedFirst<ScriptedResolver>, TestDial>;

pub struct Parts {
    resolver: ScriptedResolver,
    pins: PinTable,
    dial: Arc<TestDial>,
    gate: Arc<Gate>,
    pub tls: Option<UpstreamTls>,
    insecure: InsecurePolicy,
    settings: ConnectorSettings,
}

impl Parts {
    pub fn new(resolver: ScriptedResolver, dial: &Arc<TestDial>, gate: &Arc<Gate>) -> Self {
        Self {
            resolver,
            pins: PinTable::new(),
            dial: Arc::clone(dial),
            gate: Arc::clone(gate),
            tls: None,
            insecure: InsecurePolicy::strict(),
            settings: ConnectorSettings {
                attempt_timeout: secs(2),
                overall_timeout: secs(15),
                ..ConnectorSettings::default()
            },
        }
    }

    pub fn build(self, clock: SharedClock) -> LabConnector {
        let admit: Arc<dyn Admit> = self.gate;
        Connector::new(ConnectorParts {
            resolver: Arc::new(PinnedFirst::new(self.pins, self.resolver)),
            dialer: self.dial,
            admit,
            tls: self.tls,
            insecure: self.insecure,
            clock,
            settings: self.settings,
        })
    }
}

fn outcomes(
    err_or_conn: &Result<Connected<VirtualTcpStream>, ConnectError>,
) -> Vec<(SocketAddr, AttemptOutcome)> {
    let record = match err_or_conn {
        Ok(c) => &c.record,
        Err(e) => &*e.record,
    };
    record
        .attempts
        .iter()
        .map(|a| (a.addr, a.outcome.clone()))
        .collect()
}

// ---- rebinding and the checked address -------------------------------------

#[test]
fn a_rebound_name_is_refused_on_the_next_request_and_reaches_no_peer() {
    let run = Lab::new("rebinding").run(1, |cx| async move {
        let a = "192.0.2.10";
        let b = "127.0.0.1";
        let resolver = ScriptedResolver::new().script(
            "rebind.test",
            [
                Step::answer([ip(a)]),
                Step::answer([ip(b)]),
                Step::answer([ip(a)]),
            ],
        );
        let shared = resolver.clone();
        let dial = TestDial::with(&[
            ("192.0.2.10:80", Peer::Accept),
            ("127.0.0.1:80", Peer::Accept),
        ]);
        let gate = Gate::allowing(&[a]);
        let connector = Parts::new(resolver, &dial, &gate).build(LabClock::default().shared());
        let target = http("rebind.test");

        // Request 1: A, allowed, dialled; then back to the pool.
        let first = connector.connect(&cx, &target).await.expect("first");
        let first_addr = first.addr();
        assert!(!first.record.reused);
        assert!(connector.release(first));

        // Request 2: the name now says B. B is refused; the pooled connection
        // to A is not handed out for it, and nothing is dialled.
        let second = connector.connect(&cx, &target).await.expect_err("rebound");
        let refused: Vec<_> = second
            .record
            .refused()
            .map(|(a, c, _)| (a, c.to_owned()))
            .collect();
        let message = second.to_string();

        // Request 3: A again, so the pooled connection (admitted for A) is
        // reused after a fresh admission.
        let third = connector.connect(&cx, &target).await.expect("third");
        let third_reused = (third.record.reused, third.addr());
        drop(third);
        let queries = shared.queries_for("rebind.test").len();
        let dialed = dial.dialed();
        let reached = dial.peers_reached();
        let asked = gate.asked();
        drop(connector);
        dial.finish(&cx).await;
        (
            first_addr,
            refused,
            message,
            matches!(second.kind, ConnectErrorKind::Refused { .. }),
            third_reused,
            queries,
            dialed,
            reached,
            asked,
        )
    });
    let (first, refused, message, is_refusal, third, queries, dialed, reached, asked) = run.output;
    assert_eq!(first, sock("192.0.2.10:80"));
    assert!(is_refusal);
    assert_eq!(refused, [(sock("127.0.0.1:80"), "not-listed".to_owned())]);
    assert!(message.contains("127.0.0.1:80 not-listed"), "{message}");
    assert!(
        message.contains("owner's DNS changed or the pass is incomplete"),
        "{message}"
    );
    assert_eq!(third, (true, sock("192.0.2.10:80")));
    assert_eq!(queries, 3, "every request resolves again");
    assert_eq!(dialed, [sock("192.0.2.10:80")], "B was never dialled");
    assert_eq!(reached, [sock("192.0.2.10:80")], "B's peer saw nothing");
    let names: Vec<_> = asked
        .iter()
        .map(|q| (q.addr, q.name.clone(), q.source))
        .collect();
    let name = Some("rebind.test".to_owned());
    assert_eq!(
        names,
        [
            (sock("192.0.2.10:80"), name.clone(), CandidateSource::System),
            (sock("127.0.0.1:80"), name.clone(), CandidateSource::System),
            (sock("192.0.2.10:80"), name, CandidateSource::System),
        ]
    );
}

#[test]
fn every_candidate_is_gated_refused_ones_are_never_dialled_and_allowed_ones_are_tried_in_order() {
    let run = Lab::new("fallback order").run(2, |cx| async move {
        let resolver = ScriptedResolver::new().script(
            "multi.test",
            [Step::answer([
                ip("198.51.100.1"),     // refused by the gate
                ip("192.0.2.1"),        // ECONNREFUSED
                ip("::ffff:192.0.2.2"), // mapped: checked and dialled as IPv4
                ip("192.0.2.2"),        // the same address again
                ip("192.0.2.3"),        // EHOSTUNREACH under enforcement
                ip("198.51.100.2"),     // refused by the gate
                ip("192.0.2.4"),        // accepts
                ip("192.0.2.5"),        // would accept; never reached
            ])],
        );
        let dial = TestDial::with(&[
            ("198.51.100.1:80", Peer::Accept),
            ("198.51.100.2:80", Peer::Accept),
            ("192.0.2.1:80", Peer::Refuse),
            ("192.0.2.2:80", Peer::Hang),
            ("192.0.2.3:80", Peer::Errno(113)),
            ("192.0.2.4:80", Peer::Accept),
            ("192.0.2.5:80", Peer::Accept),
        ]);
        let gate = Gate::allowing(&[
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
            "192.0.2.5",
        ]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.settings.enforced = true;
        let connector = parts.build(LabClock::default().shared());
        let got = connector.connect(&cx, &http("multi.test")).await;
        let attempts = outcomes(&got);
        let conn = got.expect("connected");
        let record = conn.record.clone();
        drop(conn);
        let asked = gate.asked();
        let times = dial.dial_times();
        drop(connector);
        dial.finish(&cx).await;
        (record, attempts, asked, times)
    });
    let (record, attempts, asked, times) = run.output;
    let gated: Vec<_> = asked.iter().map(|a| a.addr).collect();
    assert_eq!(
        gated,
        [
            sock("198.51.100.1:80"),
            sock("192.0.2.1:80"),
            sock("192.0.2.2:80"),
            sock("192.0.2.3:80"),
            sock("198.51.100.2:80"),
            sock("192.0.2.4:80"),
            sock("192.0.2.5:80"),
        ],
        "every distinct candidate, mapped IPv6 as IPv4, in order"
    );
    assert_eq!(
        attempts,
        [
            (sock("192.0.2.1:80"), AttemptOutcome::Refused),
            (sock("192.0.2.2:80"), AttemptOutcome::TimedOut),
            (sock("192.0.2.3:80"), AttemptOutcome::EgressBlocked),
            (sock("192.0.2.4:80"), AttemptOutcome::Connected),
        ]
    );
    assert_eq!(record.connected, Some(sock("192.0.2.4:80")));
    assert_eq!(record.destination.as_deref(), Some("lab"));
    assert_eq!(record.refused().count(), 2);
    // The hang cost one attempt timeout (2 s) of virtual time.
    assert_eq!(
        times.iter().map(|t| t.1).collect::<Vec<_>>(),
        [0, 0, 2000, 2000]
    );
    assert_eq!(record.elapsed, secs(2));
    assert!(
        times
            .iter()
            .all(|(a, _)| !a.ip().to_string().starts_with("198.51.100"))
    );
}

#[test]
fn an_ip_literal_is_dialled_as_the_address_it_parsed_to_and_never_resolved() {
    let run = Lab::new("literal").run(3, |cx| async move {
        let resolver = ScriptedResolver::new();
        let shared = resolver.clone();
        let dial = TestDial::with(&[("127.0.0.1:8080", Peer::Accept)]);
        let gate = Gate::allowing(&["127.0.0.1"]);
        let connector = Parts::new(resolver, &dial, &gate).build(LabClock::default().shared());
        // `127.1` is how inet_aton reads 127.0.0.1; names/ reads it the same.
        let target = Target::new(Scheme::Http, host("127.1:8080"), 8080);
        let conn = connector.connect(&cx, &target).await.expect("connected");
        let addr = conn.addr();
        drop(conn);
        let out = (addr, shared.queries().len(), gate.asked(), dial.dialed());
        drop(connector);
        dial.finish(&cx).await;
        out
    });
    let (addr, queries, asked, dialed) = run.output;
    assert_eq!(addr, sock("127.0.0.1:8080"));
    assert_eq!(queries, 0);
    assert_eq!(
        asked,
        [Asked {
            addr: sock("127.0.0.1:8080"),
            name: None,
            source: CandidateSource::Literal
        }]
    );
    assert_eq!(dialed, [sock("127.0.0.1:8080")]);
}

#[test]
fn a_pinned_name_is_answered_from_the_pin_and_the_resolver_is_not_asked() {
    let run = Lab::new("pinned").run(4, |cx| async move {
        let resolver =
            ScriptedResolver::new().script("app.test", [Step::answer([ip("203.0.113.9")])]);
        let shared = resolver.clone();
        let dial = TestDial::with(&[("192.0.2.10:80", Peer::Accept)]);
        let gate = Gate::allowing(&["192.0.2.10"]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.pins.pin("app.test", vec![ip("192.0.2.10")]);
        let connector = parts.build(LabClock::default().shared());
        let conn = connector
            .connect(&cx, &http("app.test"))
            .await
            .expect("connected");
        let out = (conn.record.candidates.clone(), shared.queries().len());
        drop(conn);
        drop(connector);
        dial.finish(&cx).await;
        out
    });
    let (candidates, queries) = run.output;
    assert_eq!(queries, 0);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].addr, sock("192.0.2.10:80"));
    assert_eq!(candidates[0].source, CandidateSource::Pinned);
}

#[test]
fn an_unknown_name_says_pin_it_and_dials_nothing() {
    let run = Lab::new("unknown").run(5, |cx| async move {
        let dial = TestDial::with(&[]);
        let gate = Gate::allowing(&[]);
        let connector =
            Parts::new(ScriptedResolver::new(), &dial, &gate).build(LabClock::default().shared());
        let err = connector
            .connect(&cx, &http("nowhere.test"))
            .await
            .expect_err("no name");
        let out = (
            err.to_string(),
            matches!(err.kind, ConnectErrorKind::Unresolved(_)),
            gate.asked().len(),
            dial.dialed().len(),
        );
        drop(connector);
        dial.finish(&cx).await;
        out
    });
    let (message, unresolved, asked, dialed) = run.output;
    assert!(unresolved);
    assert_eq!(
        message,
        "nowhere.test does not resolve; pin it: teapot hosts add nowhere.test=ADDR"
    );
    assert_eq!((asked, dialed), (0, 0));
}

#[test]
fn sandbox_refusals_are_egress_blocked_only_under_enforcement() {
    let run = Lab::new("egress").run(6, |cx| async move {
        let mut kinds = Vec::new();
        for enforced in [true, false] {
            let dial = TestDial::with(&[
                ("192.0.2.7:80", Peer::Errno(113)),
                ("[2001:db8::7]:80", Peer::Errno(101)),
            ]);
            let gate = Gate::allowing(&["192.0.2.7", "2001:db8::7"]);
            let resolver = ScriptedResolver::new().script(
                "blocked.test",
                [Step::answer([ip("192.0.2.7"), ip("2001:db8::7")])],
            );
            let mut parts = Parts::new(resolver, &dial, &gate);
            parts.settings.enforced = enforced;
            let connector = parts.build(LabClock::default().shared());
            let err = connector
                .connect(&cx, &http("blocked.test"))
                .await
                .expect_err("blocked");
            kinds.push((
                enforced,
                matches!(err.kind, ConnectErrorKind::EgressBlocked { .. }),
                err.to_string(),
            ));
            drop(connector);
            dial.finish(&cx).await;
        }
        kinds
    });
    let [(_, blocked, message), (_, plain, plain_message)] =
        <[_; 2]>::try_from(run.output).expect("two");
    assert!(blocked, "{message}");
    assert!(message.starts_with("egress-blocked"), "{message}");
    assert!(
        message.contains("192.0.2.7:80") && message.contains("[2001:db8::7]:80"),
        "{message}"
    );
    assert!(!plain, "{plain_message}");
    assert!(plain_message.contains("cannot connect"), "{plain_message}");
}

// ---- timeouts under virtual time -------------------------------------------

#[test]
fn per_attempt_and_overall_timeouts_run_on_virtual_time() {
    let run = Lab::new("timeouts").run(7, |cx| async move {
        let dial = TestDial::with(&[
            ("192.0.2.1:80", Peer::Hang),
            ("192.0.2.2:80", Peer::Hang),
            ("192.0.2.3:80", Peer::Hang),
        ]);
        let gate = Gate::allowing(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
        let resolver = ScriptedResolver::new()
            .script(
                "slow.test",
                [Step::answer([
                    ip("192.0.2.1"),
                    ip("192.0.2.2"),
                    ip("192.0.2.3"),
                ])],
            )
            .script(
                "stall.test",
                [Step::answer([ip("192.0.2.1")]).after(secs(60))],
            );
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.settings.attempt_timeout = secs(10);
        parts.settings.overall_timeout = secs(15);
        let connector = parts.build(LabClock::default().shared());

        // Three hanging addresses: 10 s, then the 5 s left, then nothing.
        let start = cx.now();
        let err = connector
            .connect(&cx, &http("slow.test"))
            .await
            .expect_err("hangs");
        let took = cx.now().as_nanos() - start.as_nanos();
        let slow = (
            matches!(err.kind, ConnectErrorKind::TimedOut { .. }),
            outcomes(&Err(err)),
            took,
            dial.dial_times(),
        );

        // A lookup that stalls past the overall timeout.
        let start = cx.now();
        let err = connector
            .connect(&cx, &http("stall.test"))
            .await
            .expect_err("stalls");
        let took = cx.now().as_nanos() - start.as_nanos();
        let stall = (
            matches!(err.kind, ConnectErrorKind::TimedOut { .. }),
            err.record.attempts.len(),
            took,
        );
        drop(connector);
        dial.finish(&cx).await;
        (slow, stall)
    });
    let ((timed_out, attempts, took, times), stall) = run.output;
    assert!(timed_out);
    assert_eq!(
        attempts,
        [
            (sock("192.0.2.1:80"), AttemptOutcome::TimedOut),
            (sock("192.0.2.2:80"), AttemptOutcome::TimedOut),
        ]
    );
    assert_eq!(
        times,
        [(sock("192.0.2.1:80"), 0), (sock("192.0.2.2:80"), 10_000)]
    );
    assert_eq!(took, 15_000_000_000);
    assert_eq!(stall, (true, 0, 15_000_000_000));
}

// ---- the pool --------------------------------------------------------------

#[test]
fn pool_reuses_only_for_the_same_admission_and_is_bounded() {
    let run = Lab::new("pool rules").run(8, |cx| async move {
        let shared_ip = "192.0.2.50";
        let resolver = ScriptedResolver::new()
            .script("a.test", [Step::answer([ip(shared_ip)])])
            .script("b.test", [Step::answer([ip(shared_ip)])]);
        let dial = TestDial::with(&[("192.0.2.50:80", Peer::Accept)]);
        let gate = Gate::allowing(&[shared_ip]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.settings.pool = PoolLimits {
            per_key: 2,
            total: 3,
            idle_timeout: secs(60),
        };
        let connector = parts.build(LabClock::default().shared());
        let mut log = Vec::new();

        // Same name, same address: reused.
        let c = connector.connect(&cx, &http("a.test")).await.expect("a1");
        connector.release(c);
        let c = connector.connect(&cx, &http("a.test")).await.expect("a2");
        log.push(("a again", c.record.reused));
        connector.release(c);

        // Another name on the same address: never the a.test connection.
        let c = connector.connect(&cx, &http("b.test")).await.expect("b");
        log.push(("b on a's address", c.record.reused));
        connector.release(c);

        // The literal address: not a name's connection either.
        let c = connector
            .connect(&cx, &http("192.0.2.50"))
            .await
            .expect("literal");
        log.push(("literal", c.record.reused));
        connector.release(c);

        // Same name, but a different pass destination admits it now.
        gate.set_destination("other");
        let c = connector
            .connect(&cx, &http("a.test"))
            .await
            .expect("a other");
        log.push(("a, other destination", c.record.reused));
        drop(c);

        // Bounds: three open at once for one key, per_key 2, total 3.
        gate.set_destination("lab");
        connector.pool().flush();
        let mut open = Vec::new();
        for _ in 0..3 {
            open.push(connector.connect(&cx, &http("a.test")).await.expect("a"));
        }
        let key = open[0].key().clone();
        for c in open {
            connector.release(c);
        }
        let per_key = connector.pool().len_for(&key);
        let b = connector.connect(&cx, &http("b.test")).await.expect("b");
        let l = connector
            .connect(&cx, &http("192.0.2.50"))
            .await
            .expect("l");
        connector.release(b);
        connector.release(l);
        let total = connector.pool().len();
        let dials = dial.dialed().len();
        drop(connector);
        dial.finish(&cx).await;
        (log, per_key, total, dials)
    });
    let (log, per_key, total, dials) = run.output;
    assert_eq!(
        log,
        [
            ("a again", true),
            ("b on a's address", false),
            ("literal", false),
            ("a, other destination", false),
        ]
    );
    assert_eq!(per_key, 2);
    assert_eq!(total, 3);
    // a1, b, literal, a-other, three a's, b, literal.
    assert_eq!(dials, 9);
}

/// bn-3a3c (review cr-11s8az): an idle HTTP/1 connection is reused only
/// in the sandbox-gate lane it was opened in: never across gated and
/// ungated callers, two gates, or a close and reopen.
#[test]
fn idle_connections_are_reused_only_within_their_sandbox_gate_lane() {
    use teapot_engine::browser::gate::{SandboxGate, Ticket, gated};

    let run = Lab::new("pool lanes").run(8, |cx| async move {
        let resolver = ScriptedResolver::new().script("a.test", [Step::answer([ip("192.0.2.50")])]);
        let dial = TestDial::with(&[("192.0.2.50:80", Peer::Accept)]);
        let gate = Gate::allowing(&["192.0.2.50"]);
        let connector = parts_connector(resolver, &dial, &gate);
        // Connects as a connection holding `ticket` does, releases, and
        // says whether the connection was reused.
        let reused = async |ticket: Option<Ticket>| {
            let c = gated(ticket, connector.connect(&cx, &http("a.test")))
                .await
                .expect("ticket valid")
                .expect("connect");
            let reused = c.record.reused;
            connector.release(c);
            reused
        };
        let browser = SandboxGate::new();
        let other = SandboxGate::new();
        let mut log = vec![
            ("main", reused(None).await),
            ("main again", reused(None).await),
        ];
        browser.open();
        log.push(("browser", reused(browser.ticket()).await));
        log.push(("browser again", reused(browser.ticket()).await));
        other.open();
        log.push(("other browser", reused(other.ticket()).await));
        browser.close();
        browser.open();
        log.push(("browser reopened", reused(browser.ticket()).await));
        log.push(("main last", reused(None).await));
        let dials = dial.dialed().len();
        drop(connector);
        dial.finish(&cx).await;
        (log, dials)
    });
    let (log, dials) = run.output;
    assert_eq!(
        log,
        [
            ("main", false),
            ("main again", true),
            ("browser", false),
            ("browser again", true),
            ("other browser", false),
            ("browser reopened", false),
            ("main last", true),
        ]
    );
    assert_eq!(dials, 4);
}

fn parts_connector(
    resolver: ScriptedResolver,
    dial: &Arc<TestDial>,
    gate: &Arc<Gate>,
) -> LabConnector {
    Parts::new(resolver, dial, gate).build(LabClock::default().shared())
}

#[test]
fn idle_connections_expire_by_the_clock_and_closed_ones_are_not_reused() {
    let run = Lab::new("pool expiry").run(9, |cx| async move {
        let resolver = ScriptedResolver::new().script("a.test", [Step::answer([ip("192.0.2.60")])]);
        let dial = TestDial::with(&[("192.0.2.60:80", Peer::Accept)]);
        let gate = Gate::allowing(&["192.0.2.60"]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.settings.pool.idle_timeout = secs(30);
        let connector = parts.build(LabClock::default().shared());
        let mut log = Vec::new();

        let c = connector.connect(&cx, &http("a.test")).await.expect("1");
        connector.release(c);
        sleep(cx.now(), secs(29)).await;
        let c = connector.connect(&cx, &http("a.test")).await.expect("2");
        log.push(("29 s idle", c.record.reused));
        connector.release(c);
        sleep(cx.now(), secs(30)).await;
        log.push(("30 s idle, pool size", connector.pool().len() == 1));
        let c = connector.connect(&cx, &http("a.test")).await.expect("3");
        log.push(("30 s idle", c.record.reused));
        connector.release(c);

        // The server closes the idle connection: it is noticed, not reused.
        dial.close_far("192.0.2.60:80");
        let c = connector.connect(&cx, &http("a.test")).await.expect("4");
        log.push(("server closed it", c.record.reused));
        drop(c);
        let dials = dial.dialed().len();
        drop(connector);
        dial.finish(&cx).await;
        (log, dials)
    });
    let (log, dials) = run.output;
    assert_eq!(
        log,
        [
            ("29 s idle", true),
            ("30 s idle, pool size", true),
            ("30 s idle", false),
            ("server closed it", false),
        ]
    );
    assert_eq!(dials, 3);
}

#[test]
fn dropping_a_name_or_an_address_closes_its_pooled_connections_and_the_next_request_goes_through_the_gate()
 {
    let run = Lab::new("pool drop").run(10, |cx| async move {
        let resolver = ScriptedResolver::new()
            .script("a.test", [Step::answer([ip("192.0.2.70")])])
            .script("b.test", [Step::answer([ip("192.0.2.71")])]);
        let dial = TestDial::with(&[
            ("192.0.2.70:80", Peer::Accept),
            ("192.0.2.71:80", Peer::Accept),
        ]);
        let gate = Gate::allowing(&["192.0.2.70", "192.0.2.71"]);
        let connector = Parts::new(resolver, &dial, &gate).build(LabClock::default().shared());
        for name in ["a.test", "b.test"] {
            let c = connector.connect(&cx, &http(name)).await.expect("open");
            connector.release(c);
        }
        let mut log = Vec::new();
        let WireHost::Name(a) = host("a.test") else {
            panic!("name")
        };
        log.push(connector.pool().drop_host(&HostMatch::Name(a)));
        log.push(connector.pool().len());
        let asked_before = gate.asked().len();
        let c = connector
            .connect(&cx, &http("a.test"))
            .await
            .expect("a again");
        let a_fresh = !c.record.reused;
        connector.release(c);
        let asked_after = gate.asked().len();
        log.push(
            connector
                .pool()
                .drop_host(&HostMatch::Address(ip("192.0.2.71"))),
        );
        log.push(
            connector
                .pool()
                .flush_where(|k| k.destination.as_deref() == Some("lab")),
        );
        log.push(connector.pool().len());
        let dials = dial.dialed().len();
        drop(connector);
        dial.finish(&cx).await;
        (log, a_fresh, asked_after - asked_before, dials)
    });
    let (log, a_fresh, asked, dials) = run.output;
    assert_eq!(log, [1, 1, 1, 1, 0]);
    assert!(a_fresh);
    assert_eq!(asked, 1, "the next request was admitted again");
    assert_eq!(dials, 3);
}

// ---- TLS -------------------------------------------------------------------

/// A test CA.
pub struct Pki {
    pub der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

pub fn ca(name: &str) -> Pki {
    let key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_before = DEFAULT_BASE - time::Duration::days(1);
    params.not_after = DEFAULT_BASE + time::Duration::days(365);
    let der = params.self_signed(&key).expect("ca").der().to_vec();
    Pki {
        der,
        issuer: Issuer::new(params, key),
    }
}

/// A leaf for `san`, valid from a day before the lab's base date to
/// `not_after`, signed by `pki`; the chain is leaf then CA.
fn leaf(
    pki: &Pki,
    san: SanType,
    not_after: OffsetDateTime,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![san];
    params.is_ca = IsCa::ExplicitNoCa;
    params.not_before = DEFAULT_BASE - time::Duration::days(1);
    params.not_after = not_after;
    let cert = params.signed_by(&key, &pki.issuer).expect("leaf");
    let chain = vec![cert.der().clone(), CertificateDer::from(pki.der.clone())];
    (
        chain,
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

fn dns(name: &str) -> SanType {
    SanType::DnsName(name.try_into().expect("dns name"))
}

fn server(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    clock: &SharedClock,
) -> Arc<ServerConfig> {
    server_with(
        chain,
        key,
        clock,
        teapot_tls::provider(),
        rustls::DEFAULT_VERSIONS,
    )
}

/// As [`server`], with the groups of `provider` and only `versions`.
fn server_with(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    clock: &SharedClock,
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let time = ClockTimeProvider::new(clock.clone()).into_provider();
    let mut config = ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server config");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// What a TLS connect recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSeen {
    ok: bool,
    sni: Option<String>,
    chain_len: usize,
    pub verification: Verification,
    version: Option<String>,
    alpn: Option<Vec<u8>>,
}

pub fn tls_seen(result: &Result<Connected<VirtualTcpStream>, ConnectError>) -> TlsSeen {
    let (ok, record) = match result {
        Ok(c) => (true, &c.record),
        Err(e) => (false, &*e.record),
    };
    let tls = record.tls.clone().expect("a TLS record");
    TlsSeen {
        ok,
        sni: tls.sni,
        chain_len: tls.chain.len(),
        verification: tls.verification,
        version: tls.negotiated.as_ref().map(|n| n.version.clone()),
        alpn: tls.negotiated.and_then(|n| n.alpn).map(|a| a.0),
    }
}

/// One TLS scenario: a server at `192.0.2.80:443` for `server_san`, the
/// client trusting `trusted` (or the server's own CA), with `insecure`.
fn tls_scenario(
    seed: u64,
    name: &'static str,
    target: Target,
    server_san: SanType,
    trust_other_ca: bool,
    insecure: InsecurePolicy,
) -> (TlsSeen, String) {
    let run = Lab::new(name).run(seed, move |cx| async move {
        let clock = LabClock::default().shared();
        let pki = ca("lab ca");
        let (chain, key) = leaf(&pki, server_san, DEFAULT_BASE + time::Duration::days(30));
        let dial = TestDial::with(&[("192.0.2.80:443", Peer::Tls(server(chain, key, &clock)))]);
        let gate = Gate::allowing(&["192.0.2.80"]);
        let resolver =
            ScriptedResolver::new().script("app.test", [Step::answer([ip("192.0.2.80")])]);
        let trusted = if trust_other_ca {
            ca("other ca").der
        } else {
            pki.der.clone()
        };
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.tls = Some(
            UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![trusted])).expect("tls"),
        );
        parts.insecure = insecure;
        let connector = parts.build(clock);
        let result = connector.connect(&cx, &target).await;
        let recorded = tls_seen(&result);
        let message = result
            .as_ref()
            .err()
            .map_or_else(String::new, ToString::to_string);
        drop(result);
        drop(connector);
        dial.finish(&cx).await;
        (recorded, message)
    });
    run.output
}

/// bn-3mmjy: connects to a server whose provider has only `groups` and that
/// speaks only `versions`. The TLS version, and the key exchange group as
/// teapot's end and the server's end each report it.
fn key_exchange(
    seed: u64,
    groups: Vec<NamedGroup>,
    versions: &'static [&'static SupportedProtocolVersion],
) -> (String, Option<NamedGroup>, Option<NamedGroup>) {
    let run = Lab::new("key exchange").run(seed, move |cx| async move {
        let clock = LabClock::default().shared();
        let pki = ca("lab ca");
        let (chain, key) = leaf(
            &pki,
            dns("app.test"),
            DEFAULT_BASE + time::Duration::days(30),
        );
        let mut provider = (*teapot_tls::provider()).clone();
        provider.kx_groups.retain(|g| groups.contains(&g.name()));
        assert_eq!(provider.kx_groups.len(), groups.len(), "every group exists");
        let config = server_with(chain, key, &clock, Arc::new(provider), versions);
        let dial = TestDial::with(&[("192.0.2.80:443", Peer::Tls(config))]);
        let gate = Gate::allowing(&["192.0.2.80"]);
        let resolver =
            ScriptedResolver::new().script("app.test", [Step::answer([ip("192.0.2.80")])]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.tls = Some(
            UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![pki.der.clone()]))
                .expect("tls"),
        );
        let connector = parts.build(clock);
        let connected = connector
            .connect(&cx, &https("app.test"))
            .await
            .expect("the server is reached");
        let UpstreamStream::Tls(mut tls) = connected.stream else {
            panic!("not TLS");
        };
        let ours = tls.negotiated_key_exchange_group();
        let version = tls.protocol_version().map(|v| format!("{v:?}"));
        // A clean end: the server finishes its handshake (its session tickets
        // too) before it sees one.
        tls.shutdown().await.expect("shut down");
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest).await;
        drop(tls);
        drop(connector);
        dial.finish(&cx).await;
        let theirs = lock(&dial.groups).pop().expect("a finished handshake");
        (version.expect("version"), ours, theirs)
    });
    run.output
}

const TLS13: &str = "TLSv1_3";
const TLS12: &str = "TLSv1_2";

/// bn-3mmjy: a native connection to a server that has the post-quantum
/// group uses it, as the user's browser would without teapot.
#[test]
fn a_server_with_the_post_quantum_group_gets_it() {
    let all = vec![
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ];
    for (seed, groups) in [(90, vec![NamedGroup::X25519MLKEM768]), (91, all)] {
        let hybrid = Some(NamedGroup::X25519MLKEM768);
        assert_eq!(
            key_exchange(seed, groups, rustls::DEFAULT_VERSIONS),
            (TLS13.to_owned(), hybrid, hybrid)
        );
    }
}

/// bn-3mmjy: a server without the post-quantum group is still reached: one
/// with a single classical group (X25519 and P-256 through a
/// `HelloRetryRequest`, as teapot's first hello has no share for them), and
/// one that speaks only TLS 1.2.
#[test]
fn servers_with_only_classical_key_exchange_are_still_reached() {
    const ONLY_TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
    for (seed, group) in [
        (92, NamedGroup::X25519),
        (93, NamedGroup::secp256r1),
        (94, NamedGroup::secp384r1),
    ] {
        for (versions, version) in [(rustls::DEFAULT_VERSIONS, TLS13), (ONLY_TLS12, TLS12)] {
            assert_eq!(
                key_exchange(seed, vec![group], versions),
                (version.to_owned(), Some(group), Some(group)),
                "{group:?} over {version}"
            );
        }
    }
}

#[test]
fn tls_verification_success_is_recorded_with_the_chain() {
    let (seen, _) = tls_scenario(
        11,
        "tls ok",
        https("app.test"),
        dns("app.test"),
        false,
        InsecurePolicy::strict(),
    );
    assert_eq!(
        seen,
        TlsSeen {
            ok: true,
            sni: Some("app.test".to_owned()),
            chain_len: 2,
            verification: Verification::Verified,
            version: Some("TLSv1_3".to_owned()),
            alpn: Some(b"http/1.1".to_vec()),
        }
    );
}

#[test]
fn an_ip_literal_sends_no_sni_and_verifies_the_ip_san() {
    let target = Target::new(Scheme::Https, host("192.0.2.80"), 443);
    let (seen, _) = tls_scenario(
        12,
        "tls ip",
        target,
        SanType::IpAddress(ip("192.0.2.80")),
        false,
        InsecurePolicy::strict(),
    );
    assert!(seen.ok);
    assert_eq!(seen.sni, None);
    assert_eq!(seen.verification, Verification::Verified);
}

#[test]
fn a_failed_verification_is_recorded_and_stops_the_connection() {
    let (seen, message) = tls_scenario(
        13,
        "tls fail",
        https("app.test"),
        dns("app.test"),
        true,
        InsecurePolicy::strict(),
    );
    assert!(!seen.ok);
    assert_eq!(
        seen.chain_len, 2,
        "the chain is recorded although the handshake failed"
    );
    assert!(
        matches!(&seen.verification, Verification::Failed { overridden: false, reason } if reason.contains("UnknownIssuer")),
        "{seen:?}"
    );
    assert!(
        message.starts_with("TLS to https://app.test:443 failed"),
        "{message}"
    );
}

#[test]
fn insecure_lets_a_failure_through_and_records_it_as_overridden() {
    let policy = InsecurePolicy::strict().allow_host(host("app.test"));
    let (seen, _) = tls_scenario(
        14,
        "tls insecure",
        https("app.test"),
        dns("app.test"),
        true,
        policy,
    );
    assert!(seen.ok);
    assert_eq!(seen.chain_len, 2);
    assert!(
        matches!(
            &seen.verification,
            Verification::Failed {
                overridden: true,
                ..
            }
        ),
        "{seen:?}"
    );
    // The per-host rule covers only that host: a name mismatch elsewhere fails.
    let policy = InsecurePolicy::strict().allow_host(host("other.test"));
    let (seen, _) = tls_scenario(
        15,
        "tls insecure other",
        https("app.test"),
        dns("app.test"),
        true,
        policy,
    );
    assert!(!seen.ok);
    // `--insecure` covers every host.
    let (seen, _) = tls_scenario(
        16,
        "tls insecure all",
        https("app.test"),
        dns("wrong.test"),
        false,
        InsecurePolicy::everywhere(),
    );
    assert!(seen.ok);
    assert!(
        matches!(&seen.verification, Verification::Failed { overridden: true, reason } if reason.contains("not valid for name")),
        "{seen:?}"
    );
}

#[test]
fn a_certificate_expires_by_the_engine_clock() {
    let run = Lab::new("tls expiry").run(17, |cx| async move {
        let clock = LabClock::default().shared();
        let pki = ca("lab ca");
        let (chain, key) = leaf(
            &pki,
            dns("app.test"),
            DEFAULT_BASE + time::Duration::hours(1),
        );
        let config = server(chain, key, &clock);
        let dial = TestDial::with(&[("192.0.2.80:443", Peer::Tls(Arc::clone(&config)))]);
        let gate = Gate::allowing(&["192.0.2.80"]);
        let resolver =
            ScriptedResolver::new().script("app.test", [Step::answer([ip("192.0.2.80")])]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.tls = Some(
            UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![pki.der.clone()]))
                .expect("tls"),
        );
        let connector = parts.build(clock);
        let first = connector.connect(&cx, &https("app.test")).await;
        let before = tls_seen(&first);
        connector.release(first.expect("first"));
        // A pooled TLS connection is reused, with the TLS record it was made
        // with.
        let again = connector.connect(&cx, &https("app.test")).await;
        let reused = again.as_ref().is_ok_and(|c| c.record.reused) && tls_seen(&again) == before;
        drop(again);
        sleep(cx.now(), secs(2 * 60 * 60)).await;
        let after = connector.connect_fresh(&cx, &https("app.test")).await;
        let after_seen = tls_seen(&after);
        drop(after);
        let dials = dial.dialed().len();
        drop(connector);
        dial.finish(&cx).await;
        (before, reused, after_seen, dials)
    });
    let (before, reused, after, dials) = run.output;
    assert!(reused, "TLS connection reused from the pool");
    assert_eq!(dials, 2);
    assert!(before.ok);
    assert_eq!(before.verification, Verification::Verified);
    assert!(!after.ok);
    assert!(
        matches!(&after.verification, Verification::Failed { reason, overridden: false } if reason.contains("xpired")),
        "{after:?}"
    );
}

#[test]
fn a_non_ca_certificate_given_as_an_anchor_is_used() {
    let run = Lab::new("non-ca anchor").run(18, |cx| async move {
        let clock = LabClock::default().shared();
        // A self-signed leaf, not a CA, trusted directly.
        let key = KeyPair::generate().expect("key");
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![dns("app.test")];
        params.is_ca = IsCa::ExplicitNoCa;
        params.not_before = DEFAULT_BASE - time::Duration::days(1);
        params.not_after = DEFAULT_BASE + time::Duration::days(30);
        let cert = params.self_signed(&key).expect("cert");
        let der = cert.der().to_vec();
        let config = server(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            &clock,
        );
        let dial = TestDial::with(&[("192.0.2.80:443", Peer::Tls(config))]);
        let gate = Gate::allowing(&["192.0.2.80"]);
        let resolver =
            ScriptedResolver::new().script("app.test", [Step::answer([ip("192.0.2.80")])]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        let tls = UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![der])).expect("tls");
        let added = tls.roots().extra_added;
        parts.tls = Some(tls);
        let connector = parts.build(clock);
        let result = connector.connect(&cx, &https("app.test")).await;
        let seen = tls_seen(&result);
        drop(result);
        drop(connector);
        dial.finish(&cx).await;
        (added, seen)
    });
    let (added, seen) = run.output;
    assert_eq!(added, 1, "not dropped");
    assert!(seen.ok, "{seen:?}");
    assert_eq!(seen.verification, Verification::Verified);
}

// ---- determinism -----------------------------------------------------------

#[test]
fn concurrent_connects_are_deterministic_per_seed() {
    let lab = Lab::new("connector seeds").workers(4);
    SeedLoop::new(0..24).check(|seed| {
        lab.run(seed, |cx| async move {
            let resolver = ScriptedResolver::new()
                .script(
                    "a.test",
                    [
                        Step::answer([ip("192.0.2.1"), ip("192.0.2.2")]),
                        Step::answer([ip("192.0.2.9")]),
                    ],
                )
                .script(
                    "b.test",
                    [Step::answer([ip("198.51.100.1"), ip("192.0.2.3")])
                        .after(Duration::from_millis(5))],
                )
                .script("c.test", [Step::answer([ip("192.0.2.4")])]);
            let dial = TestDial::with(&[
                ("192.0.2.1:80", Peer::Refuse),
                ("192.0.2.2:80", Peer::Accept),
                ("192.0.2.3:80", Peer::Accept),
                ("192.0.2.4:80", Peer::Hang),
                ("192.0.2.9:80", Peer::Accept),
            ]);
            let gate = Gate::allowing(&["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]);
            let connector =
                Arc::new(Parts::new(resolver, &dial, &gate).build(LabClock::default().shared()));
            let mut tasks = Vec::new();
            for name in ["a.test", "b.test", "c.test", "a.test"] {
                let connector = Arc::clone(&connector);
                tasks.push(
                    cx.spawn(move |tcx| async move {
                        name_task(&tcx, name);
                        let result = connector.connect(&tcx, &http(name)).await;
                        let attempts = outcomes(&result);
                        let connected = result.as_ref().ok().map(Connected::addr);
                        if let Ok(conn) = result {
                            connector.release(conn);
                        }
                        (name, connected, attempts)
                    })
                    .expect("spawn"),
                );
            }
            let mut trace = Vec::new();
            for mut task in tasks {
                trace.push(task.join(&cx).await.expect("task"));
            }
            let dials = dial.dial_times();
            drop(connector);
            dial.finish(&cx).await;
            (trace, dials)
        })
    });
}
