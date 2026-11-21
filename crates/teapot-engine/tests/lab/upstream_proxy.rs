//! Lab tests of bn-24i0 (M4, notes/m4-layout.md), with a fake CONNECT
//! proxy peer: the CONNECT line names the checked IP; an off-pass target is
//! refused before the proxy is dialled; a proxy 403 fails with no retry;
//! one tunnel per target in the pool; the credential marker in no log.
//!
//! The production `Connector` (and, for the replay case, the production
//! replay client) runs on the lab runtime with virtual time over the
//! virtual network. The proxy is a peer written here ([`proxy`]): it reads
//! the `CONNECT` head, records it, and then either opens the tunnel to the
//! address it was asked for (dialling it on the same virtual network and
//! relaying with the engine's own tunnel relay) or misbehaves as scripted:
//! a status, garbage, an endless header block, a 2xx with early data, a
//! slow drip, silence. Every claim about the wire is read at the peers: the
//! heads the proxy recorded, the dial log, and what the origin parsed
//! (`Host`, TLS server name). Nothing here sleeps on the wall clock.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::lease::Lease;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::watch::{self, Recheck};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, Outcome, ReplayClient, ReplayParts, ReplaySettings, Send};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::tunnel::relay;
use teapot_engine::upstream::connector::{
    ConnectError, ConnectErrorKind, Connected, Connector, ConnectorParts, ConnectorSettings, Target,
};
use teapot_engine::upstream::dial::Dial;
use teapot_engine::upstream::gate_hook::{Admission, Admit, Candidate, CandidateSource};
use teapot_engine::upstream::proxy::{AUTH_ENV, MAX_ANSWER_BYTES, ProxyAuth, UpstreamProxy};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use time::OffsetDateTime;

const APP: &str = "app.example.test";
const OTHER: &str = "other.example.test";
const APP_IP: &str = "192.0.2.10";
const APP_IP2: &str = "192.0.2.11";
const OTHER_IP: &str = "192.0.2.20";
/// Where the name also points, off the pass.
const OFF_IP: &str = "198.51.100.9";
/// The proxy.
const PROXY_IP: &str = "192.0.2.80";
const PROXY_PORT: u16 = 3128;

/// The credential marker: it must reach the proxy, and nothing else.
const MARKER: &str = "proxy-pw-marker-24i0";

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

const MAX_STEPS: u64 = 2_000_000;

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

fn sock(ip_text: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip(ip_text), port)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn host(s: &str) -> WireHost {
    canonicalize_authority(s.as_bytes()).expect("host")
}

fn proxy_addr() -> SocketAddr {
    sock(PROXY_IP, PROXY_PORT)
}

fn credentials() -> ProxyAuth {
    ProxyAuth::parse(OsStr::new(&format!("tester:{MARKER}"))).expect("auth")
}

fn upstream(auth: Option<ProxyAuth>) -> UpstreamProxy {
    UpstreamProxy::new(
        "corp-proxy.example.test",
        PROXY_PORT,
        &[ip(PROXY_IP)],
        CandidateSource::Pinned,
        auth,
    )
    .expect("proxy")
}

// ---- the gate -------------------------------------------------------------------

/// Allows the listed addresses (any port), refuses the rest, records every
/// question: the address and the name.
#[derive(Debug, Default)]
struct TestGate {
    allow: Vec<IpAddr>,
    asked: Mutex<Vec<(SocketAddr, Option<String>)>>,
}

impl TestGate {
    fn allowing(ips: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            allow: ips.iter().map(|s| ip(s)).collect(),
            asked: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<(SocketAddr, Option<String>)> {
        lock(&self.asked).clone()
    }
}

impl Admit for TestGate {
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        lock(&self.asked).push((
            candidate.addr,
            candidate.name.map(|n| n.as_str().to_owned()),
        ));
        if self.allow.contains(&candidate.addr.ip()) {
            Admission::Allow {
                destination: Some("lab".to_owned()),
            }
        } else {
            Admission::Refuse {
                code: "address-not-listed".to_owned(),
                message: format!("{} is not on the pass", candidate.addr),
            }
        }
    }
}

// ---- the proxy ------------------------------------------------------------------

/// What the lab proxy does after it has read a `CONNECT` head.
#[derive(Clone)]
enum Answer {
    /// `200`, then a tunnel to the address asked for, on the same net.
    Tunnel,
    /// This status, with a body teapot must not read.
    Status(u16),
    /// These bytes, then it reads until the other side closes.
    Raw(Vec<u8>),
    /// These bytes one at a time, `every` apart (virtual time).
    Drip(Vec<u8>, Duration),
    /// Nothing at all.
    Silent,
}

/// The `CONNECT` heads the proxy read, in order.
type Heads = Arc<Mutex<Vec<String>>>;

/// Reads a request head, one byte at a time, at most 8 KiB.
async fn read_head(stream: &mut NetStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8 * 1024 {
            return None;
        }
        match stream.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    Some(head)
}

async fn drain(stream: &mut NetStream) {
    let mut buf = [0_u8; 1024];
    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
}

/// The lab's upstream proxy (see the module docs).
fn proxy(net: &VirtualNet, answer: Answer, heads: &Heads) -> Peer {
    let net = net.clone();
    let heads = Arc::clone(heads);
    Peer::handler(move |cx, conn| {
        let net = net.clone();
        let heads = Arc::clone(&heads);
        let answer = answer.clone();
        async move {
            let mut stream = conn.stream;
            let Some(head) = read_head(&mut stream).await else {
                return;
            };
            let text = String::from_utf8_lossy(&head).into_owned();
            let asked = text
                .split_whitespace()
                .nth(1)
                .and_then(|a| a.parse::<SocketAddr>().ok());
            lock(&heads).push(text);
            match answer {
                Answer::Tunnel => {
                    let Some(target) = asked else {
                        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                        return;
                    };
                    match net.dial(&cx, target, secs(5)).await {
                        Ok(mut origin) => {
                            if stream
                                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                                .await
                                .is_ok()
                            {
                                let _ = relay(
                                    &cx,
                                    &mut stream,
                                    &mut origin,
                                    secs(120),
                                    &Lease::never(),
                                )
                                .await;
                            }
                        }
                        Err(_) => {
                            let _ = stream
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n")
                                .await;
                        }
                    }
                }
                Answer::Status(code) => {
                    let answer =
                        format!("HTTP/1.1 {code} No\r\ncontent-length: 11\r\n\r\nnot-trusted");
                    if stream.write_all(answer.as_bytes()).await.is_ok() {
                        drain(&mut stream).await;
                    }
                }
                Answer::Raw(bytes) => {
                    if stream.write_all(&bytes).await.is_ok() {
                        drain(&mut stream).await;
                    }
                }
                Answer::Drip(bytes, every) => {
                    for byte in bytes {
                        sleep(cx.now(), every).await;
                        if stream.write_all(&[byte]).await.is_err() {
                            return;
                        }
                    }
                    drain(&mut stream).await;
                }
                Answer::Silent => drain(&mut stream).await,
            }
        }
    })
}

// ---- the world ------------------------------------------------------------------

/// The origins (plain on 80, TLS on 443 for their names), the proxy, and a
/// resolver: the app's name answers an address off the pass first, then
/// one on it.
fn world(pki: &LabPki, answer: Answer, heads: &Heads) -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    for (addr, name) in [
        (APP_IP, APP),
        (APP_IP2, APP),
        (OTHER_IP, OTHER),
        (OFF_IP, APP),
    ] {
        net.peer(sock(addr, 80), Peer::http(HttpPeer::new().respond(OK)));
        let acceptor = pki.acceptor(name, Variant::Valid).expect("acceptor");
        net.peer(
            sock(addr, 443),
            Peer::http(HttpPeer::new().respond(OK).tls(acceptor)),
        );
    }
    net.peer(proxy_addr(), proxy(&net, answer, heads));
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([ip(OFF_IP), ip(APP_IP), ip(APP_IP2)])])
        .script(OTHER, [Step::answer([ip(OTHER_IP)])])
        .script("off.example.test", [Step::answer([ip(OFF_IP)])]);
    (net, resolver)
}

struct Built {
    connector: Connector<ScriptedResolver, VirtualNet>,
    gate: Arc<TestGate>,
}

fn build(
    net: &VirtualNet,
    resolver: ScriptedResolver,
    pki: &LabPki,
    gate: Arc<TestGate>,
    auth: Option<ProxyAuth>,
    clock: &SharedClock,
) -> Built {
    let admit: Arc<dyn Admit> = Arc::clone(&gate) as Arc<dyn Admit>;
    let tls = UpstreamTls::new(
        clock.clone(),
        &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
    )
    .expect("upstream tls");
    let connector = Connector::new(ConnectorParts {
        resolver: Arc::new(resolver),
        dialer: Arc::new(net.clone()),
        admit,
        tls: Some(tls),
        insecure: InsecurePolicy::strict(),
        clock: clock.clone(),
        settings: ConnectorSettings {
            attempt_timeout: secs(2),
            overall_timeout: secs(15),
            ..ConnectorSettings::default()
        },
    })
    .with_proxy(Some(upstream(auth)));
    Built { connector, gate }
}

fn record(result: &Result<Connected<NetStream>, ConnectError>) -> String {
    match result {
        Ok(c) => format!("{:?}", c.record),
        Err(e) => format!("{e} {:?}", e.record),
    }
}

/// Writes one GET for `name` on the connection and reads the whole answer.
async fn get(conn: &mut Connected<NetStream>, name: &str) -> String {
    let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\nconnection: close\r\n\r\n");
    conn.stream
        .write_all(request.as_bytes())
        .await
        .expect("write");
    let mut got = Vec::new();
    let mut buf = [0_u8; 512];
    loop {
        match conn.stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

// ---- the tests ------------------------------------------------------------------

/// The acceptance case: an HTTPS target whose name answers an address off
/// the pass and one on it. The proxy is asked for the allowed address only,
/// by address, never by name; TLS and `Host` inside the tunnel carry the
/// name; the off-pass address is never reached; the proxy's address was
/// asked about too; the credentials went to the proxy in `CONNECT` and
/// nowhere else.
#[test]
fn connect_names_the_checked_ip_and_tls_and_host_keep_the_name() {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(24, clock.clone()).expect("pki");
    let heads = Heads::default();
    let (net, resolver) = world(&pki, Answer::Tunnel, &heads);
    let gate = TestGate::allowing(&[APP_IP, APP_IP2, PROXY_IP]);
    let built = build(&net, resolver, &pki, gate, Some(credentials()), &clock);
    let lab_net = net.clone();
    let run = Lab::new("upstream connect")
        .max_steps(MAX_STEPS)
        .run(1, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let target = Target::new(Scheme::Https, host(APP), 443);
            let got = built.connector.connect(&cx, &target).await;
            let shown = record(&got);
            let mut conn = got.expect("connected through the proxy");
            let answer = get(&mut conn, APP).await;
            let rec = conn.record.clone();
            drop(conn);
            drop(built.connector);
            peers.stop(&cx).await;
            (answer, rec, shown, built.gate.asked())
        });
    let (answer, rec, shown, asked) = run.output;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("ok"), "{answer}");

    // The proxy was asked for the checked address, by address only.
    let heads = lock(&heads).clone();
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(
        heads[0].starts_with("CONNECT 192.0.2.10:443 HTTP/1.1\r\nHost: 192.0.2.10:443\r\n"),
        "{}",
        heads[0]
    );
    assert!(!heads[0].contains(APP), "{}", heads[0]);
    // The credentials went in CONNECT, as Basic.
    let basic = format!(
        "Proxy-Authorization: Basic {}",
        base64_of(&format!("tester:{MARKER}"))
    );
    assert!(heads[0].contains(&basic), "{}", heads[0]);

    // Inside the tunnel the name is the TLS server name and the Host; the
    // origin never saw a proxy credential.
    let origin = net.handle(sock(APP_IP, 443));
    let conns = origin.connections();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].sni.as_deref(), Some(APP));
    let requests = origin.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].host.as_deref(), Some(APP));
    let head = String::from_utf8_lossy(&requests[0].head).to_ascii_lowercase();
    assert!(!head.contains("proxy-authorization"), "{head}");
    assert!(!head.contains(&MARKER.to_ascii_lowercase()), "{head}");

    // The off-pass address and the second allowed one were never reached.
    net.assert_untouched(sock(OFF_IP, 443));
    net.assert_untouched(sock(APP_IP2, 443));
    // teapot dialled the proxy, and only the proxy; the proxy dialled the
    // address it was asked for.
    let dialled: Vec<SocketAddr> = net.dials().iter().map(|d| d.addr).collect();
    assert_eq!(dialled, [proxy_addr(), sock(APP_IP, 443)]);
    assert_eq!(
        rec.attempts.iter().map(|a| a.addr).collect::<Vec<_>>(),
        [proxy_addr()]
    );
    assert_eq!(rec.connected, Some(sock(APP_IP, 443)));
    let via = rec.via.as_ref().expect("via the proxy");
    assert_eq!(via.used, Some(proxy_addr()));
    assert_eq!(via.status, Some(200));
    assert_eq!(via.proxy, "http://corp-proxy.example.test:3128");

    // The gate was asked about every target address with the name, then
    // about the proxy's address with the proxy's name.
    let name = |s: &str| Some(s.to_owned());
    assert_eq!(
        asked,
        [
            (sock(OFF_IP, 443), name(APP)),
            (sock(APP_IP, 443), name(APP)),
            (sock(APP_IP2, 443), name(APP)),
            (proxy_addr(), name("corp-proxy.example.test")),
        ]
    );
    // No record or message carries the credential.
    assert!(!shown.contains(MARKER), "{shown}");
    assert!(
        !shown.contains(&base64_of(&format!("tester:{MARKER}"))),
        "{shown}"
    );
}

fn base64_of(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
}

#[test]
fn a_target_off_the_pass_is_refused_before_the_proxy_is_dialled() {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(25, clock.clone()).expect("pki");
    let heads = Heads::default();
    let (net, resolver) = world(&pki, Answer::Tunnel, &heads);
    let gate = TestGate::allowing(&[APP_IP, PROXY_IP]);
    let built = build(&net, resolver, &pki, gate, None, &clock);
    let lab_net = net.clone();
    let run = Lab::new("upstream refused")
        .max_steps(MAX_STEPS)
        .run(2, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let mut out = Vec::new();
            for target in [
                Target::new(Scheme::Https, host("off.example.test"), 443),
                Target::new(Scheme::Http, host(OFF_IP), 80),
            ] {
                let err = built
                    .connector
                    .connect(&cx, &target)
                    .await
                    .expect_err("refused");
                out.push((
                    matches!(err.kind, ConnectErrorKind::Refused { .. }),
                    err.record.via.is_none(),
                    err.to_string(),
                ));
            }
            drop(built.connector);
            peers.stop(&cx).await;
            (out, built.gate.asked())
        });
    let (out, asked) = run.output;
    for (refused, proxy_not_asked, message) in out {
        assert!(refused, "{message}");
        assert!(
            proxy_not_asked,
            "the proxy is asked about only after the target passes"
        );
        assert!(message.contains("198.51.100.9"), "{message}");
    }
    net.assert_no_dials();
    net.assert_no_peer_reached();
    assert!(lock(&heads).is_empty());
    assert!(
        asked.iter().all(|(addr, _)| addr.ip() == ip(OFF_IP)),
        "{asked:?}"
    );
}

#[test]
fn a_proxy_address_off_the_pass_is_refused_and_nothing_is_dialled() {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(26, clock.clone()).expect("pki");
    let heads = Heads::default();
    let (net, resolver) = world(&pki, Answer::Tunnel, &heads);
    // The target is on the pass; the proxy is not (a narrowing edit since
    // start-up, say).
    let gate = TestGate::allowing(&[APP_IP, APP_IP2]);
    let built = build(&net, resolver, &pki, gate, None, &clock);
    let lab_net = net.clone();
    let run =
        Lab::new("upstream proxy refused")
            .max_steps(MAX_STEPS)
            .run(3, move |cx| async move {
                let peers = lab_net.start(&cx).expect("peers");
                let target = Target::new(Scheme::Http, host(APP), 80);
                let err = built
                    .connector
                    .connect(&cx, &target)
                    .await
                    .expect_err("refused");
                drop(built.connector);
                peers.stop(&cx).await;
                (
                    matches!(err.kind, ConnectErrorKind::ProxyRefused { .. }),
                    err.to_string(),
                )
            });
    let (is_proxy_refusal, message) = run.output;
    assert!(is_proxy_refusal, "{message}");
    assert!(
        message.contains("192.0.2.80:3128 address-not-listed"),
        "{message}"
    );
    assert!(
        message.contains("must be permitted like any destination"),
        "{message}"
    );
    net.assert_no_dials();
}

/// A 403 (and a 407) is the proxy's answer: the connect fails with the
/// status, and neither the next allowed target address nor anything else is
/// tried. Its body is not read.
#[test]
fn a_proxy_403_fails_with_its_status_and_is_not_retried() {
    for (status, says) in [
        (403_u16, "never falls back to asking by name"),
        (407, AUTH_ENV),
        (502, "answered 502"),
    ] {
        let clock = LabClock::default().shared();
        let pki = LabPki::new(27, clock.clone()).expect("pki");
        let heads = Heads::default();
        let (net, resolver) = world(&pki, Answer::Status(status), &heads);
        let gate = TestGate::allowing(&[APP_IP, APP_IP2, PROXY_IP]);
        let built = build(&net, resolver, &pki, gate, None, &clock);
        let lab_net = net.clone();
        let run = Lab::new("upstream status")
            .max_steps(MAX_STEPS)
            .run(4, move |cx| async move {
                let peers = lab_net.start(&cx).expect("peers");
                let target = Target::new(Scheme::Https, host(APP), 443);
                let err = built
                    .connector
                    .connect(&cx, &target)
                    .await
                    .expect_err("refused");
                drop(built.connector);
                peers.stop(&cx).await;
                err
            });
        let err = run.output;
        let message = err.to_string();
        match &err.kind {
            ConnectErrorKind::Proxy {
                status: got,
                target,
                ..
            } => {
                assert_eq!(*got, Some(status), "{message}");
                assert_eq!(*target, sock(APP_IP, 443));
            }
            other => panic!("{status}: {other:?}"),
        }
        assert!(message.contains(&status.to_string()), "{message}");
        assert!(message.contains(says), "{message}");
        assert!(
            !message.contains("not-trusted"),
            "the body is never read: {message}"
        );
        assert_eq!(lock(&heads).len(), 1, "{status}: one CONNECT, no retry");
        assert_eq!(err.record.attempts.len(), 1);
        assert_eq!(err.record.via.as_ref().and_then(|v| v.status), Some(status));
        net.assert_untouched(sock(APP_IP, 443));
        net.assert_untouched(sock(APP_IP2, 443));
        assert_eq!(net.dials().len(), 1, "only the proxy was dialled");
    }
}

/// Two targets through one proxy are two pooled tunnels, each reused only
/// for its own target.
#[test]
fn two_targets_through_one_proxy_get_separate_pooled_tunnels() {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(28, clock.clone()).expect("pki");
    let heads = Heads::default();
    let (net, resolver) = world(&pki, Answer::Tunnel, &heads);
    let gate = TestGate::allowing(&[APP_IP, APP_IP2, OTHER_IP, PROXY_IP]);
    let built = build(&net, resolver, &pki, gate, None, &clock);
    let lab_net = net.clone();
    let run = Lab::new("upstream pool")
        .max_steps(MAX_STEPS)
        .run(5, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let app = Target::new(Scheme::Http, host(APP), 80);
            let other = Target::new(Scheme::Http, host(OTHER), 80);
            let mut seen = Vec::new();
            for target in [&app, &other, &app, &other] {
                let conn = built.connector.connect(&cx, target).await.expect("connect");
                let hop = conn.key().proxy.as_ref().map(|h| h.addr);
                seen.push((conn.record.reused, conn.addr(), hop));
                assert!(built.connector.release(conn));
            }
            built.connector.pool().flush();
            drop(built.connector);
            peers.stop(&cx).await;
            seen
        });
    let seen = run.output;
    let proxy = Some(proxy_addr());
    assert_eq!(
        seen,
        [
            (false, sock(APP_IP, 80), proxy),
            (false, sock(OTHER_IP, 80), proxy),
            (true, sock(APP_IP, 80), proxy),
            (true, sock(OTHER_IP, 80), proxy),
        ]
    );
    let heads = lock(&heads).clone();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(
        heads[0].starts_with("CONNECT 192.0.2.10:80 "),
        "{}",
        heads[0]
    );
    assert!(
        heads[1].starts_with("CONNECT 192.0.2.20:80 "),
        "{}",
        heads[1]
    );
    assert_eq!(net.handle(proxy_addr()).connections().len(), 2);
}

/// The proxy is hostile input: whatever it sends, the connect ends with a
/// typed error within the attempt's bound (2 s of virtual time), reads at
/// most [`MAX_ANSWER_BYTES`] and never panics.
#[test]
fn a_hostile_proxy_is_bounded_and_never_panics() {
    let mut huge = b"HTTP/1.1 200 OK\r\n".to_vec();
    while huge.len() < 4 * MAX_ANSWER_BYTES {
        huge.extend_from_slice(
            b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
        );
    }
    let cases: Vec<(&str, Answer, &str)> = vec![
        (
            "garbage",
            Answer::Raw(b"SSH-2.0-OpenSSH_9.9\r\n".to_vec()),
            "not an HTTP/1 status line",
        ),
        ("huge", Answer::Raw(huge), "longer than 16384 bytes"),
        (
            "drip",
            Answer::Drip(
                b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
                Duration::from_millis(500),
            ),
            "did not answer CONNECT within",
        ),
        ("silent", Answer::Silent, "did not answer CONNECT within"),
        (
            "closed",
            Answer::Raw(Vec::new()),
            "did not answer CONNECT within",
        ),
        (
            "half",
            Answer::Raw(b"HTTP/1.1 200 OK\r\n".to_vec()),
            "did not answer CONNECT within",
        ),
        // A 2xx followed by bytes the target never sent: they are the
        // tunnel's, and fail the target's TLS verification.
        (
            "early data",
            Answer::Raw(
                b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nfake".to_vec(),
            ),
            "TLS to https://app.example.test:443 failed",
        ),
    ];
    for (what, answer, says) in cases {
        let clock = LabClock::default().shared();
        let pki = LabPki::new(29, clock.clone()).expect("pki");
        let heads = Heads::default();
        let (net, resolver) = world(&pki, answer, &heads);
        let gate = TestGate::allowing(&[APP_IP, PROXY_IP]);
        let built = build(&net, resolver, &pki, gate, None, &clock);
        let lab_net = net.clone();
        let run = Lab::new("hostile proxy")
            .max_steps(MAX_STEPS)
            .run(6, move |cx| async move {
                let peers = lab_net.start(&cx).expect("peers");
                let target = Target::new(Scheme::Https, host(APP), 443);
                let err = built.connector.connect(&cx, &target).await.expect_err(what);
                drop(built.connector);
                peers.stop(&cx).await;
                err
            });
        let err = run.output;
        let message = err.to_string();
        assert!(message.contains(says), "{what}: {message}");
        assert!(
            err.record.elapsed <= secs(2),
            "{what}: {:?}",
            err.record.elapsed
        );
        assert_eq!(lock(&heads).len(), 1, "{what}: one CONNECT, no retry");
        net.assert_untouched(sock(APP_IP, 443));
        if what != "early data" {
            assert!(
                matches!(err.kind, ConnectErrorKind::Proxy { status: None, .. }),
                "{what}: {:?}",
                err.kind
            );
        }
    }
}

/// With plain HTTP the proxy can say anything after its 2xx: the bytes are
/// the tunnel's (teapot never reads past the proxy's blank line), so they
/// read as the target's answer. This is the residual risk of plain HTTP
/// behind any proxy, named in the module docs.
#[test]
fn bytes_after_a_2xx_belong_to_the_tunnel_and_nothing_is_over_read() {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(30, clock.clone()).expect("pki");
    let heads = Heads::default();
    let (net, resolver) = world(
        &pki,
        Answer::Raw(b"HTTP/1.1 200 OK\r\n\r\nEARLY".to_vec()),
        &heads,
    );
    let gate = TestGate::allowing(&[APP_IP, PROXY_IP]);
    let built = build(&net, resolver, &pki, gate, None, &clock);
    let lab_net = net;
    let run = Lab::new("early data plain")
        .max_steps(MAX_STEPS)
        .run(7, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let target = Target::new(Scheme::Http, host(APP), 80);
            let mut conn = built.connector.connect(&cx, &target).await.expect("tunnel");
            let mut buf = [0_u8; 16];
            let n = conn.stream.read(&mut buf).await.expect("read");
            drop(conn);
            drop(built.connector);
            peers.stop(&cx).await;
            buf[..n].to_vec()
        });
    assert_eq!(run.output, b"EARLY");
}

// ---- through the replay client ---------------------------------------------------

/// One request's time: 5 s connect, 10 s head, 10 s body idle.
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

const UNTIL: &str = "2030-01-01T01:00:00Z";

fn write_pass(path: &Path, with_proxy: bool) {
    write_pass_with(path, with_proxy, false);
}

/// The app's destination, the proxy's when `with_proxy`, and the other
/// origin's when `with_other` (a destination an edit can drop that leaves
/// the proxy listed).
fn write_pass_with(path: &Path, with_proxy: bool, with_other: bool) {
    let mut text = format!(
        "format = 1\nid = \"upstream-lab\"\nname = \"upstream lab\"\n\n[approval]\n\
         owner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\n\
         valid_from = \"2029-12-31T00:00:00Z\"\nvalid_until = \"{UNTIL}\"\nrevoked = false\n"
    );
    let _ = write!(
        text,
        "\n[[destination]]\nlabel = \"app\"\naddress = \"{APP_IP}\"\nprotocol = \"tcp\"\nports = 80\nnames = [\"{APP}\"]\n"
    );
    if with_proxy {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"corp-proxy\"\naddress = \"{PROXY_IP}\"\nprotocol = \"tcp\"\nports = {PROXY_PORT}\n"
        );
    }
    if with_other {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"other\"\naddress = \"{OTHER_IP}\"\nprotocol = \"tcp\"\nports = 80\nnames = [\"{OTHER}\"]\n"
        );
    }
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn request_with_client_credential() -> Request {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    headers.push("Proxy-Authorization", "Basic Y2xpZW50OnNlY3JldA==");
    let raw = format!(
        "GET / HTTP/1.1\r\nHost: {APP}\r\nProxy-Authorization: Basic Y2xpZW50OnNlY3JldA==\r\n\r\n"
    );
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    }
}

/// Runs one replay of a GET to the app through the replay client built as
/// the engine builds it, with the real gate over a real pass file (the
/// proxy listed or not), and returns the send's result as text and whether
/// the hop completed with 200.
fn replay_through(seed: u64, with_proxy: bool, heads: &Heads) -> (VirtualNet, String, bool) {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(31, clock.clone()).expect("pki");
    let (net, resolver) = world(&pki, Answer::Tunnel, heads);
    let dir = tempfile::tempdir().expect("tempdir");
    let pass = dir.path().join("engagement.pass.toml");
    write_pass(&pass, with_proxy);
    let gate = load::open(
        Some(&PassLocation {
            path: pass,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    assert_eq!(scope.add(ScopeEntry::parse(APP).expect("scope")), Ok(true));
    gate.scope().replace(scope);
    let state = hallpass::StateDir::new(dir.path().join("state"));
    let lab_net = net.clone();
    let run = Lab::new("upstream replay")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(state)),
                SpendOn::Caller,
            );
            let connector = RelayParts {
                shared: Some(OwnListeners::new(vec![sock("127.0.0.1", 8080)])),
                upstream: Some(upstream(Some(credentials()))),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(
                &clock,
                &Arc::new(resolver),
                &Arc::new(lab_net.clone()),
                &ConnSettings {
                    upstream_timeout: TIME.connect,
                    ..ConnSettings::new(secs(5), secs(60))
                },
            );
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate,
                window,
                allocator,
                capture: None,
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock,
                settings: ReplaySettings::new(TIME),
            });
            let replayed = Send::replay(
                Message::Request {
                    request: Box::new(request_with_client_credential()),
                    body: None,
                },
                Destination {
                    scheme: Scheme::Http,
                    host: APP.to_owned(),
                    port: 80,
                },
                None,
            );
            let sent = client.send(&cx, &replayed).await;
            peers.stop(&cx).await;
            match sent {
                Ok(done) => {
                    let ok = done
                        .hops
                        .first()
                        .is_some_and(|h| h.outcome == Outcome::Complete && h.status == Some(200));
                    (format!("{done:?}"), ok)
                }
                Err(e) => (e.to_string(), false),
            }
        });
    drop(dir);
    let (text, ok) = run.output;
    (net, text, ok)
}

/// Everything teapot originates goes through the same hop: a replay goes
/// through the proxy, by address, with teapot's credentials to the proxy
/// only; the client's own `Proxy-Authorization` reaches no one; and with the
/// proxy off the pass the replay is refused and nothing is dialled.
#[test]
fn a_replayed_flow_goes_through_the_proxy_too() {
    let heads = Heads::default();
    let (net, text, ok) = replay_through(8, true, &heads);
    assert!(ok, "{text}");
    let seen = lock(&heads).clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(
        seen[0].starts_with("CONNECT 192.0.2.10:80 HTTP/1.1\r\n"),
        "{}",
        seen[0]
    );
    assert!(seen[0].contains(&base64_of(&format!("tester:{MARKER}"))));
    assert!(!seen[0].contains("Y2xpZW50OnNlY3JldA=="), "{}", seen[0]);
    let requests = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].host.as_deref(), Some(APP));
    let head = String::from_utf8_lossy(&requests[0].head).to_ascii_lowercase();
    assert!(!head.contains("proxy-authorization"), "{head}");
    assert!(!text.contains(MARKER), "{text}");
    let dialled: Vec<SocketAddr> = net.dials().iter().map(|d| d.addr).collect();
    assert_eq!(dialled, [proxy_addr(), sock(APP_IP, 80)]);

    // The same pass without the proxy's address: refused, nothing dialled.
    let heads = Heads::default();
    let (net, text, ok) = replay_through(9, false, &heads);
    assert!(!ok, "{text}");
    assert!(
        text.contains("upstream proxy http://corp-proxy.example.test:3128"),
        "{text}"
    );
    net.assert_no_dials();
    assert!(lock(&heads).is_empty());
}

// ---- a narrowing pass edit closes pooled tunnels ---------------------------------

/// What one narrowing scenario saw.
#[derive(Debug)]
struct Narrowed {
    /// The pass watch's verdict on the edit.
    recheck: Recheck,
    /// Pooled connections the flush closed.
    flushed: usize,
    /// Pooled connections left after the flush.
    pooled: usize,
    /// The proxy peer saw end of stream on the first tunnel.
    eof: bool,
    /// The next connect: `Ok(reused)` or the error, as text.
    again: Result<bool, (bool, String)>,
}

/// Opens one tunnel through the proxy and pools it, writes `edited` over a
/// pass listing the app, the proxy and the other origin, lets the pass
/// watch judge it (its one entry, `watch::judge_now`, with the engine's
/// flush), then connects again.
fn narrow(seed: u64, edited: fn(&Path)) -> (VirtualNet, Narrowed) {
    let clock = LabClock::default().shared();
    let pki = LabPki::new(33, clock.clone()).expect("pki");
    let heads = Heads::default();
    let (net, resolver) = world(&pki, Answer::Tunnel, &heads);
    let dir = tempfile::tempdir().expect("tempdir");
    let pass = dir.path().join("engagement.pass.toml");
    write_pass_with(&pass, true, true);
    let gate = Gate::bound(
        hallpass::load(&pass).expect("load"),
        GateSettings::default(),
        clock.clone(),
    );
    let connector = Connector::new(ConnectorParts {
        resolver: Arc::new(resolver),
        dialer: Arc::new(net.clone()),
        admit: Arc::new(gate.clone()),
        tls: None,
        insecure: InsecurePolicy::strict(),
        clock,
        settings: ConnectorSettings {
            attempt_timeout: secs(2),
            overall_timeout: secs(15),
            ..ConnectorSettings::default()
        },
    })
    .with_proxy(Some(upstream(None)));
    let lab_net = net.clone();
    let run = Lab::new("narrowing closes tunnels")
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let target = Target::new(Scheme::Http, host(APP), 80);
            let mut conn = connector.connect(&cx, &target).await.expect("tunnel");
            conn.stream
                .write_all(format!("GET / HTTP/1.1\r\nHost: {APP}\r\n\r\n").as_bytes())
                .await
                .expect("write");
            let mut got = Vec::new();
            let mut buf = [0_u8; 256];
            while !got.ends_with(b"ok") {
                match conn.stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            assert!(got.ends_with(b"ok"), "{}", String::from_utf8_lossy(&got));
            assert!(connector.release(conn), "the tunnel is pooled");
            assert_eq!(connector.pool().len(), 1);

            edited(&pass);
            let mut flushed = 0;
            let (recheck, _) = watch::judge_now(&gate, &mut |_| {
                flushed = gate.flush_disallowed(connector.pool());
                std::ops::ControlFlow::Continue(())
            });
            let pooled = connector.pool().len();
            // Virtual time for the proxy peer to read what the flush did.
            sleep(cx.now(), Duration::from_millis(50)).await;
            let eof = lab_net.handle(proxy_addr()).connections()[0]
                .far
                .eof_at
                .is_some();
            let again = match connector.connect(&cx, &target).await {
                Ok(conn) => {
                    let reused = conn.record.reused;
                    drop(conn);
                    Ok(reused)
                }
                Err(e) => Err((
                    matches!(e.kind, ConnectErrorKind::ProxyRefused { .. }),
                    e.to_string(),
                )),
            };
            connector.pool().flush();
            drop(connector);
            peers.stop(&cx).await;
            Narrowed {
                recheck,
                flushed,
                pooled,
                eof,
                again,
            }
        });
    drop(dir);
    (net, run.output)
}

/// M2's rule behind a proxy: an edit that drops the proxy's address closes
/// the pooled tunnel through it (the proxy sees end of stream) although its
/// target is still listed, the next connect is refused for the proxy, and
/// nothing new is dialled.
#[test]
fn a_pass_edit_that_drops_the_proxy_closes_its_pooled_tunnels() {
    let (net, seen) = narrow(10, |pass| write_pass_with(pass, false, true));
    assert!(
        matches!(&seen.recheck, Recheck::Applied { diff, .. } if !diff.narrows.is_empty()),
        "{seen:?}"
    );
    assert_eq!((seen.flushed, seen.pooled), (1, 0), "{seen:?}");
    assert!(seen.eof, "the proxy peer saw the tunnel close: {seen:?}");
    match &seen.again {
        Err((proxy_refused, message)) => {
            assert!(proxy_refused, "{message}");
            assert!(message.contains("192.0.2.80:3128"), "{message}");
            assert!(
                message.contains("must be permitted like any destination"),
                "{message}"
            );
        }
        Ok(reused) => panic!("connected (reused: {reused}) through a proxy off the pass"),
    }
    assert_eq!(net.dials_to(proxy_addr()).len(), 1, "nothing new dialled");
    assert_eq!(net.dials().len(), 2, "the first tunnel's two dials only");
}

/// The control: an edit that narrows something else and leaves the proxy
/// listed keeps the tunnel, and the next connect reuses it.
#[test]
fn a_pass_edit_that_keeps_the_proxy_keeps_its_pooled_tunnel() {
    let (net, seen) = narrow(11, |pass| write_pass_with(pass, true, false));
    assert!(
        matches!(&seen.recheck, Recheck::Applied { diff, .. } if !diff.narrows.is_empty()),
        "{seen:?}"
    );
    assert_eq!((seen.flushed, seen.pooled), (0, 1), "{seen:?}");
    assert!(!seen.eof, "the tunnel stayed open: {seen:?}");
    assert!(matches!(seen.again, Ok(true)), "{seen:?}");
    assert_eq!(net.dials_to(proxy_addr()).len(), 1, "reused, not redialled");
}
