//! `VirtualNet` tests: the ledger, every dial outcome in virtual time, exact
//! byte counts, connection identity, and the engine's own `serve` on the
//! virtual listener.

use std::sync::Arc;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::runtime::yield_now;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use teapot_engine::clock::ClockTimeProvider;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig, Stopped};

use super::*;
use crate::clock::LabClock;
use crate::driver::{Lab, name_task};
use crate::peer::{HttpPeer, Peer, Step};
use crate::seed_loop::SeedLoop;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("test address")
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn at_ms(n: u64) -> Time {
    Time::from_nanos(n * 1_000_000)
}

const ORIGIN: &str = "192.0.2.10:80";
const OTHER: &str = "192.0.2.20:80";
const NOBODY: &str = "192.0.2.99:80";
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);

const ALLOWED: &[u8] = b"GET /first HTTP/1.1\r\nhost: origin.test\r\n\r\n";
const REFUSED: &[u8] =
    b"POST /second HTTP/1.1\r\nhost: origin.test\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

/// Reads until `stream` has delivered something ending in `end`, or EOF.
async fn read_until_end<S: AsyncRead + Unpin>(stream: &mut S, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    while !got.ends_with(end) {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

use asupersync::io::AsyncRead;

/// A toy proxy with a pool of one: refuses a chunked request without
/// dialling; otherwise sends it on the pooled upstream connection, dialling
/// `to` first if there is none, and reads one `OK` response.
async fn toy_send(
    cx: &Cx,
    net: &VirtualNet,
    pooled: &mut Option<NetStream>,
    to: SocketAddr,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    if request
        .windows(b"transfer-encoding".len())
        .any(|w| w == b"transfer-encoding")
    {
        return Err("refused: chunked".into());
    }
    if pooled.is_none() {
        *pooled = Some(
            net.dial(cx, to, DIAL_TIMEOUT)
                .await
                .map_err(|e| e.to_string())?,
        );
    }
    let upstream = pooled.as_mut().ok_or("no upstream")?;
    upstream
        .write_all(request)
        .await
        .map_err(|e| e.to_string())?;
    Ok(read_until_end(upstream, b"ok").await)
}

#[test]
fn a_refused_request_reaches_no_peer() {
    let net = VirtualNet::new();
    let origin = net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
    let other = net.peer(addr(OTHER), Peer::http(HttpPeer::new()));
    let task_net = net.clone();
    let run = Lab::new("refused first").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut pooled = None;
        let got = toy_send(&cx, &task_net, &mut pooled, addr(ORIGIN), REFUSED).await;
        peers.stop(&cx).await;
        got
    });
    assert_eq!(run.output, Err("refused: chunked".to_owned()));
    // No connection attempt anywhere, and every peer counts zero bytes.
    net.assert_no_peer_reached();
    net.assert_untouched(addr(ORIGIN));
    origin.assert_untouched();
    assert_eq!(net.dials(), []);
    for peer in [&origin, &other] {
        assert_eq!(peer.attempts(), 0);
        assert_eq!(peer.connections(), []);
        assert_eq!((peer.bytes_received(), peer.bytes_sent()), (0, 0));
    }
}

#[test]
fn a_refused_request_sent_second_leaves_the_peer_with_exactly_the_first() {
    let net = VirtualNet::new();
    let origin = net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
    let task_net = net;
    let run = Lab::new("refused second").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut pooled = None;
        let first = toy_send(&cx, &task_net, &mut pooled, addr(ORIGIN), ALLOWED).await;
        let second = toy_send(&cx, &task_net, &mut pooled, addr(ORIGIN), REFUSED).await;
        drop(pooled);
        peers.stop(&cx).await;
        (first, second)
    });
    let (first, second) = run.output;
    assert_eq!(first.as_deref(), Ok(OK));
    assert!(second.is_err());
    // The live upstream saw one connection and exactly the first request.
    assert_eq!(origin.attempts(), 1);
    let conns = origin.connections();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].far.received, ALLOWED);
    assert_eq!(origin.bytes_received(), ALLOWED.len() as u64);
    assert_eq!(origin.bytes_sent(), OK.len() as u64);
    let requests = origin.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].bytes(), ALLOWED.len());
    assert_eq!(requests[0].target, "/first");
    assert_eq!(requests[0].host.as_deref(), Some("origin.test"));
}

#[test]
fn a_dial_to_an_unregistered_address_is_logged_and_refused() {
    let net = VirtualNet::new();
    let task_net = net.clone();
    let run = Lab::new("refused").run(1, move |cx| async move {
        sleep(cx.now(), ms(7)).await;
        task_net
            .dial(&cx, addr(NOBODY), DIAL_TIMEOUT)
            .await
            .map(|_| ())
    });
    let err = run.output.expect_err("nothing listens");
    assert!(matches!(err, DialError::Refused { addr: a } if a == addr(NOBODY)));
    let dials = net.dials();
    assert_eq!(
        dials,
        [DialRecord {
            seq: 0,
            addr: addr(NOBODY),
            at: at_ms(7),
            settled_at: Some(at_ms(7)),
            timeout: DIAL_TIMEOUT,
            outcome: DialOutcome::Refused,
        }]
    );
    assert_eq!(net.handle(addr(NOBODY)).attempts(), 1);
    assert_eq!(net.connections(), []);
    // An attempt counts as touching, even with no connection.
    let caught = std::panic::catch_unwind(|| net.assert_untouched(addr(NOBODY)));
    assert!(caught.is_err());
    let caught = std::panic::catch_unwind(|| net.assert_no_peer_reached());
    assert!(caught.is_err());
}

/// What one dial gave: the error kind or the connection, and the virtual
/// time it returned.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    Connected,
    Refused,
    TimedOut,
    Cancelled,
    Io(io::ErrorKind),
}

fn got(result: &Result<NetStream, DialError>) -> Got {
    match result {
        Ok(_) => Got::Connected,
        Err(DialError::Refused { .. }) => Got::Refused,
        Err(DialError::TimedOut { .. }) => Got::TimedOut,
        Err(DialError::Cancelled { .. }) => Got::Cancelled,
        Err(DialError::Io { source, .. }) => Got::Io(source.kind()),
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one scenario, one table of expected outcomes
fn each_dial_outcome_happens_at_its_virtual_time() {
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::silent());
    net.blackhole(addr("198.51.100.1:443"));
    net.unreachable(addr("198.51.100.2:443"));
    net.unreachable_with(addr("[2001:db8::2]:443"), io::ErrorKind::NetworkUnreachable);
    let task_net = net.clone();
    let run = Lab::new("dial outcomes").run(3, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let net = &task_net;
        let mut seen = Vec::new();
        let mut keep = Vec::new();
        for target in [
            ORIGIN,
            NOBODY,
            "198.51.100.2:443",
            "[2001:db8::2]:443",
            "198.51.100.1:443",
        ] {
            let result = net.dial(&cx, addr(target), DIAL_TIMEOUT).await;
            seen.push((target, got(&result), cx.now()));
            keep.extend(result.ok());
        }
        // A blackhole dial whose task is cancelled ends at once.
        let blackhole = addr("198.51.100.1:443");
        let dialer = net.clone();
        let mut task = cx
            .spawn(move |cx| async move {
                name_task(&cx, "cancelled dialer");
                got(&dialer.dial(&cx, blackhole, DIAL_TIMEOUT).await)
            })
            .expect("spawn");
        sleep(cx.now(), ms(500)).await;
        task.abort();
        let cancelled = task.join(&cx).await;
        seen.push(("cancelled", cancelled.unwrap_or(Got::Cancelled), cx.now()));
        // A dial the dialer stops waiting for is marked abandoned.
        let _ =
            asupersync::time::timeout(cx.now(), ms(250), net.dial(&cx, blackhole, DIAL_TIMEOUT))
                .await;
        // A stopped peer refuses.
        drop(keep);
        peers.stop(&cx).await;
        let after = net.dial(&cx, addr(ORIGIN), DIAL_TIMEOUT).await;
        seen.push(("stopped", got(&after), cx.now()));
        seen
    });
    let three = 3_000;
    assert_eq!(
        run.output,
        [
            (ORIGIN, Got::Connected, at_ms(0)),
            (NOBODY, Got::Refused, at_ms(0)),
            (
                "198.51.100.2:443",
                Got::Io(io::ErrorKind::HostUnreachable),
                at_ms(0)
            ),
            (
                "[2001:db8::2]:443",
                Got::Io(io::ErrorKind::NetworkUnreachable),
                at_ms(0)
            ),
            ("198.51.100.1:443", Got::TimedOut, at_ms(three)),
            ("cancelled", Got::Cancelled, at_ms(three + 500)),
            ("stopped", Got::Refused, at_ms(three + 750)),
        ]
    );
    let outcomes: Vec<_> = net
        .dials()
        .into_iter()
        .map(|d| (d.addr, d.outcome, d.at, d.settled_at))
        .collect();
    let hole = addr("198.51.100.1:443");
    assert_eq!(
        outcomes,
        [
            (
                addr(ORIGIN),
                DialOutcome::Connected(ConnId(1)),
                at_ms(0),
                Some(at_ms(0))
            ),
            (addr(NOBODY), DialOutcome::Refused, at_ms(0), Some(at_ms(0))),
            (
                addr("198.51.100.2:443"),
                DialOutcome::Unreachable(io::ErrorKind::HostUnreachable),
                at_ms(0),
                Some(at_ms(0))
            ),
            (
                addr("[2001:db8::2]:443"),
                DialOutcome::Unreachable(io::ErrorKind::NetworkUnreachable),
                at_ms(0),
                Some(at_ms(0))
            ),
            (hole, DialOutcome::TimedOut, at_ms(0), Some(at_ms(three))),
            (
                hole,
                DialOutcome::Cancelled,
                at_ms(three),
                Some(at_ms(three + 500))
            ),
            (
                hole,
                DialOutcome::Abandoned,
                at_ms(three + 500),
                Some(at_ms(three + 750))
            ),
            (
                addr(ORIGIN),
                DialOutcome::Refused,
                at_ms(three + 750),
                Some(at_ms(three + 750))
            ),
        ]
    );
}

#[test]
fn byte_counts_are_exact_for_a_scripted_exchange_with_odd_splits() {
    const REQUEST: &[u8] = b"HELLO\r\nname: lab\r\n\r\ntrailing-17-bytes";
    const REPLY_HEAD: &[u8] = b"WELCOME\r\n";
    const REPLY_TAIL: &[u8] = b"and goodbye, 3 7 11\r\n";
    let net = VirtualNet::new();
    let origin = net.peer(
        addr(ORIGIN),
        Peer::script([
            Step::Read(5),
            Step::read_until(b"\r\n\r\n"),
            Step::Read(17),
            Step::write(REPLY_HEAD),
            Step::Sleep(ms(20)),
            Step::write(REPLY_TAIL),
            Step::Shutdown,
            Step::ReadToEnd,
        ]),
    );
    let task_net = net;
    let run = Lab::new("odd splits").run(5, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let mut up = task_net
            .dial(&cx, addr(ORIGIN), DIAL_TIMEOUT)
            .await
            .expect("dial");
        // Write in odd pieces, yielding between them so the peer reads
        // partial input.
        let mut rest = REQUEST;
        for size in [1, 3, 7, 2, 11, 13, 5].into_iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let (piece, tail) = rest.split_at(size.min(rest.len()));
            up.write_all(piece).await.expect("write");
            rest = tail;
            yield_now().await;
        }
        let mut reply = Vec::new();
        up.read_to_end(&mut reply).await.expect("read");
        sleep(cx.now(), ms(5)).await;
        drop(up);
        peers.stop(&cx).await;
        reply
    });
    let mut expected = REPLY_HEAD.to_vec();
    expected.extend_from_slice(REPLY_TAIL);
    assert_eq!(run.output, expected);
    let conns = origin.connections();
    assert_eq!(conns.len(), 1);
    let c = &conns[0];
    // Both ends agree, byte for byte.
    assert_eq!(c.near.bytes_out, REQUEST.len() as u64);
    assert_eq!(c.near.writes, 6); // 1 + 3 + 7 + 2 + 11 + 13 = 37 bytes
    assert_eq!(c.far.bytes_in, REQUEST.len() as u64);
    assert_eq!(c.far.received, REQUEST);
    assert_eq!(c.far.bytes_out, expected.len() as u64);
    assert_eq!(c.far.writes, 2);
    assert_eq!(c.near.bytes_in, expected.len() as u64);
    assert_eq!(c.near.received, expected);
    // Close times: the peer shut down after its 20 ms sleep; the dialer saw
    // EOF then, waited 5 ms and dropped its end; the peer saw that EOF and
    // ended.
    assert_eq!(c.far.shutdown_at, Some(at_ms(20)));
    assert_eq!(c.near.eof_at, Some(at_ms(20)));
    assert_eq!(c.near.dropped_at, Some(at_ms(25)));
    assert_eq!(c.near.closed_at(), Some(at_ms(25)));
    assert_eq!(c.far.eof_at, Some(at_ms(25)));
    assert!(c.far.dropped);
    assert_eq!(c.far.closed_at(), Some(at_ms(20)));
    assert_eq!(origin.bytes_received(), REQUEST.len() as u64);
    assert_eq!(origin.bytes_sent(), expected.len() as u64);
}

#[test]
fn connections_keep_their_identity_across_dials_and_reuse() {
    let net = VirtualNet::new();
    let a = net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
    let b = net.peer(addr(OTHER), Peer::http(HttpPeer::new()));
    let task_net = net.clone();
    let run = Lab::new("identity").run(2, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        // Two requests on one pooled connection to A, then one to B.
        let mut to_a = None;
        toy_send(&cx, &task_net, &mut to_a, addr(ORIGIN), ALLOWED)
            .await
            .expect("first");
        sleep(cx.now(), ms(10)).await;
        toy_send(&cx, &task_net, &mut to_a, addr(ORIGIN), ALLOWED)
            .await
            .expect("second");
        let mut to_b = None;
        toy_send(&cx, &task_net, &mut to_b, addr(OTHER), ALLOWED)
            .await
            .expect("third");
        drop((to_a, to_b));
        peers.stop(&cx).await;
    });
    drop(run);
    let dials = net.dials();
    assert_eq!(dials.len(), 2);
    assert_eq!(dials[0].outcome, DialOutcome::Connected(ConnId(1)));
    assert_eq!(dials[1].outcome, DialOutcome::Connected(ConnId(2)));
    let conns = net.connections();
    assert_eq!(
        conns
            .iter()
            .map(|c| (c.id, c.addr, c.local, c.initiator))
            .collect::<Vec<_>>(),
        [
            (
                ConnId(1),
                addr(ORIGIN),
                addr("10.0.0.1:10001"),
                Initiator::Engine
            ),
            (
                ConnId(2),
                addr(OTHER),
                addr("10.0.0.1:10002"),
                Initiator::Engine
            ),
        ]
    );
    // Request 2 reused connection 1; request 3 went to B, not A.
    let on_a = a.requests();
    assert_eq!(
        on_a.iter()
            .map(|r| (r.conn, r.index, r.at))
            .collect::<Vec<_>>(),
        [(ConnId(1), 0, at_ms(0)), (ConnId(1), 1, at_ms(10))]
    );
    let on_b = b.requests();
    assert_eq!(on_b.len(), 1);
    assert_eq!(on_b[0].conn, ConnId(2));
    assert_eq!(a.connections().len(), 1);
    assert_eq!(a.accepted(), 1);
    assert_eq!(a.bytes_received(), 2 * ALLOWED.len() as u64);
    assert_eq!(b.bytes_received(), ALLOWED.len() as u64);
    assert_eq!(net.connection(ConnId(2)).map(|c| c.addr), Some(addr(OTHER)));
    assert_eq!(net.connection(ConnId(3)), None);
}

#[test]
fn a_peer_not_started_queues_attempts_but_accepts_nothing() {
    let net = VirtualNet::new();
    let origin = net.peer(addr(ORIGIN), Peer::silent());
    let task_net = net;
    let run = Lab::new("not started").run(1, move |cx| async move {
        task_net
            .dial(&cx, addr(ORIGIN), DIAL_TIMEOUT)
            .await
            .map(|_| ())
            .is_ok()
    });
    assert!(run.output);
    assert_eq!(origin.attempts(), 1);
    assert_eq!(origin.accepted(), 0);
    assert_eq!(origin.bytes_received(), 0);
}

#[test]
fn an_http_peer_over_tls_records_the_server_name_and_host() {
    let provider = Arc::new(ring::default_provider());
    let time = ClockTimeProvider::new(LabClock::default().shared()).into_provider();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(
        ca_params,
        KeyPair::generate_for(&PKCS_ED25519).expect("ca key"),
    )
    .expect("ca");
    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).expect("leaf key");
    let leaf = CertificateParams::new(vec!["origin.test".to_owned()])
        .expect("leaf params")
        .signed_by(&leaf_key, &ca)
        .expect("leaf");
    let server = ServerConfig::builder_with_details(Arc::clone(&provider), Arc::clone(&time))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("server config");
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).expect("root");
    let client = ClientConfig::builder_with_details(provider, time)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let net = VirtualNet::new();
    let origin = net.peer(
        addr("192.0.2.10:443"),
        Peer::http(HttpPeer::new().tls(TlsAcceptor::new(server))),
    );
    let task_net = net;
    let run = Lab::new("tls peer").run(1, move |cx| async move {
        let peers = task_net.start(&cx).expect("start");
        let stream = task_net
            .dial(&cx, addr("192.0.2.10:443"), DIAL_TIMEOUT)
            .await
            .expect("dial");
        let mut tls = TlsConnector::new(client)
            .connect("origin.test", stream)
            .await
            .expect("handshake");
        tls.write_all(ALLOWED).await.expect("write");
        let reply = read_until_end(&mut tls, b"ok").await;
        drop(tls);
        peers.stop(&cx).await;
        reply
    });
    assert_eq!(run.output, OK);
    let conns = origin.connections();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].sni.as_deref(), Some("origin.test"));
    let requests = origin.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].head, ALLOWED);
    // On the wire the peer counted ciphertext, more than the plaintext.
    assert!(origin.bytes_received() > ALLOWED.len() as u64);
}

const PROXY: &str = "127.0.0.1:8080";
const FORWARDED: &[u8] =
    b"GET http://192.0.2.10/a HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: close\r\n\r\n";
/// Conflicting length headers: the proxy loop answers `400` and sends nothing
/// (bn-2g9).
const FORWARD_REFUSED: &[u8] = b"POST http://192.0.2.10/b HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
/// [`FORWARDED`] as the proxy loop sends it: origin form, its own
/// keep-alive.
const FORWARDED_UPSTREAM: &[u8] =
    b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: keep-alive\r\n\r\n";

/// Runs the engine's real `listener::serve` with the production
/// `Dispatcher` on the virtual listener, the net as its dialer, and sends
/// `requests` from one test client each. Returns each reply's status line.
fn engine_run(seed: u64, requests: &'static [&'static [u8]]) -> (VirtualNet, Vec<String>) {
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
    let task_net = net.clone();
    let run = Lab::new("engine on vnet")
        .workers(2)
        .run(seed, move |cx| async move {
            let net = task_net;
            let peers = net.start(&cx).expect("start");
            let listener = net.listen(addr(PROXY));
            let ctx = Arc::new(ConnContext::new(
                LabClock::default().shared(),
                Arc::new(NoResolver),
                Arc::new(net.clone()),
                ConnSettings::new(Duration::from_secs(5), Duration::from_secs(7)),
            ));
            let config = ServeConfig {
                max_connections: 16,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            };
            let stats = Arc::new(ListenerStats::default());
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let serve_stats = Arc::clone(&stats);
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        ctx,
                        config,
                        serve_stats,
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let mut lines = Vec::new();
            for request in requests {
                let mut client = net.client(addr(PROXY)).expect("client");
                client.write_all(request).await.expect("write");
                let mut reply = Vec::new();
                let _ = client.read_to_end(&mut reply).await;
                let reply = String::from_utf8_lossy(&reply).into_owned();
                lines.push(reply.lines().next().unwrap_or_default().to_owned());
            }
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert_eq!(report.stopped, Stopped::Shutdown);
            assert!(report.quiescent, "{report:?}");
            assert_eq!(stats.snapshot().ended(), requests.len() as u64);
            peers.stop(&cx).await;
            lines
        });
    (net, run.output)
}

#[test]
fn the_engine_serves_on_the_virtual_listener_and_dials_through_the_net() {
    static REQUESTS: &[&[u8]] = &[
        b"GET /x HTTP/1.1\r\nhost: example.test\r\nconnection: close\r\n\r\n",
        FORWARDED,
        FORWARD_REFUSED,
    ];
    let (net, lines) = engine_run(1, REQUESTS);
    assert_eq!(
        lines,
        [
            // A name the (absent) resolver does not know.
            "HTTP/1.1 502 Bad Gateway",
            "HTTP/1.1 200 OK",
            "HTTP/1.1 400 Bad Request",
        ]
    );
    // The client connections into the engine, and the engine's one dial.
    let conns = net.connections();
    let kinds: Vec<_> = conns.iter().map(|c| (c.id, c.initiator, c.addr)).collect();
    assert_eq!(
        kinds,
        [
            (ConnId(1), Initiator::Client, addr(PROXY)),
            (ConnId(2), Initiator::Client, addr(PROXY)),
            (ConnId(3), Initiator::Engine, addr(ORIGIN)),
            (ConnId(4), Initiator::Client, addr(PROXY)),
        ]
    );
    // The engine's listener end received each request exactly.
    for (conn, request) in [&conns[0], &conns[1], &conns[3]].into_iter().zip(REQUESTS) {
        assert_eq!(conn.far.received, *request);
    }
    assert_eq!(net.dials().len(), 1);
    let origin = net.handle(addr(ORIGIN));
    // The refused chunked request, sent after a forwarded one on a live
    // upstream, left the origin with exactly the forwarded request's bytes.
    assert_eq!(origin.connections().len(), 1);
    assert_eq!(origin.connections()[0].far.received, FORWARDED_UPSTREAM);
    assert_eq!(origin.bytes_received(), FORWARDED_UPSTREAM.len() as u64);
    assert_eq!(origin.requests().len(), 1);
    assert_eq!(origin.requests()[0].target, "/a");
}

#[test]
fn the_engine_refusing_first_reaches_no_peer() {
    static REQUESTS: &[&[u8]] = &[FORWARD_REFUSED];
    let (net, lines) = engine_run(2, REQUESTS);
    assert_eq!(lines, ["HTTP/1.1 400 Bad Request"]);
    net.assert_no_peer_reached();
    net.assert_untouched(addr(ORIGIN));
}

/// A small scenario with something to interleave: three toy proxies send two
/// requests each, to two peers, concurrently on four virtual workers.
fn small_scenario(seed: u64) -> crate::driver::Run<(Vec<DialRecord>, Vec<ConnInfo>, Vec<String>)> {
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::http(HttpPeer::new()));
    net.peer(addr(OTHER), Peer::http(HttpPeer::new().think(ms(1))));
    Lab::new("vnet seeds")
        .workers(4)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("start");
            let order = Arc::new(Mutex::new(Vec::new()));
            let mut tasks = Vec::new();
            for i in 0..3_u8 {
                let (net, order) = (net.clone(), Arc::clone(&order));
                let to = if i == 1 { addr(OTHER) } else { addr(ORIGIN) };
                tasks.push(
                    cx.spawn(move |cx| async move {
                        name_task(&cx, format!("toy {i}"));
                        let mut pooled = None;
                        for n in 0..2 {
                            let request = format!("GET /{i}/{n} HTTP/1.1\r\nhost: t{i}\r\n\r\n");
                            toy_send(&cx, &net, &mut pooled, to, request.as_bytes())
                                .await
                                .expect("send");
                            order.lock().expect("order").push(format!("{i}/{n}"));
                        }
                    })
                    .expect("spawn"),
                );
            }
            for mut task in tasks {
                task.join(&cx).await.expect("toy");
            }
            peers.stop(&cx).await;
            let order = order.lock().expect("order").clone();
            (net.dials(), net.connections(), order)
        })
}

#[test]
fn a_hundred_seeds_twice_each_are_deterministic() {
    let summary = SeedLoop::new(0..100).check(small_scenario);
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
    assert!(summary.distinct_traces >= 2, "{summary:?}");
}
