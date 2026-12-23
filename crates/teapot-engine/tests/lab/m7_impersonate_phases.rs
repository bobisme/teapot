//! bn-26unk: an impersonated request has three phases, each with its own
//! limit as on native: the wait for a turn (the response timeout, native's
//! limit for a stream of a full HTTP/2 connection), the connect (the connect
//! timeout), and the response head (the response timeout, from the open
//! connection). A replay and a relayed request say which one ran out.
//!
//! What ends a phase besides its limit (a stop, a revocation, a clearance's
//! expiry) is tested in `teapot-impersonate` and the `m6_impersonate` and
//! `m7_impersonate_*` labs.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use teapot_core::flow::{ConnectionFacts, Scheme};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::window::RequestTime;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::replay::outcome::{Hop, Outcome, SendError};
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_impersonate::Concurrency;
use teapot_lab::clock::LabClock;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{
    HOST, backend_choice, on_runtime, replay_client_with_stop_and_time, replay_request, unbound,
};

/// How long a test waits for what its lab has already decided.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// The connect timeout of the replay clients (`replay_client_with_stop_and_time`).
const CONNECT: Duration = Duration::from_secs(2);

/// Longer than [`CONNECT`]: what a slow origin thinks.
const SLOW: Duration = Duration::from_millis(2500);

const fn time(head: Duration) -> RequestTime {
    RequestTime {
        connect: CONNECT,
        head,
        body_idle: HANG_GUARD,
    }
}

/// What a lab host does with each connection, once the request came.
#[derive(Clone, Copy)]
enum Host {
    /// Answers after this long.
    Answers(Duration),
    /// Never answers.
    Silent,
    /// Sends a head and half a body, then nothing: the request keeps its
    /// turn.
    HoldsTheTurn,
}

/// Starts a plain host; each request it read is reported.
fn host(kind: Host) -> (SocketAddr, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind lab host");
    let address = listener.local_addr().expect("lab address");
    let (seen, requests) = mpsc::channel();
    thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let seen = seen.clone();
            thread::spawn(move || serve(stream, kind, &seen));
        }
    });
    (address, requests)
}

fn serve(stream: TcpStream, kind: Host, seen: &mpsc::Sender<()>) {
    let mut stream = bounded_within(stream, HANG_GUARD);
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let _ = seen.send(());
    let answer: &[u8] = match kind {
        Host::Answers(think) => {
            thread::sleep(think);
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        }
        Host::Silent => b"",
        Host::HoldsTheTurn => b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok",
    };
    let _ = stream.write_all(answer);
    // Until the client closes.
    let _ = stream.read(&mut byte);
}

fn backend(per_host: usize) -> Arc<ImpersonateBackend> {
    ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        1024 * 1024,
        Concurrency {
            per_host,
            ..Concurrency::default()
        },
        HANG_GUARD,
    )
    .expect("backend")
}

/// One replay of a GET, on its own thread.
fn replay(
    address: SocketAddr,
    scheme: Scheme,
    backend: &Arc<ImpersonateBackend>,
    time: RequestTime,
) -> mpsc::Receiver<Result<Hop, SendError>> {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (client, _stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        Arc::clone(backend),
        address,
        time,
    );
    let request = replay_request(address, scheme);
    let (done, sent) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let sent = on_runtime(async move |cx| client.send(&cx, &request).await);
        let _ = done.send(sent.map(|sent| sent.hops.into_iter().next().expect("one hop")));
    });
    sent
}

fn connect_error(sent: Result<Hop, SendError>) -> String {
    match sent {
        Err(SendError::Connect(why)) => why,
        other => panic!("not a connection that was never made: {other:?}"),
    }
}

/// A head that comes later than the connect timeout is an answer.
#[test]
fn a_replay_waits_for_a_slow_head_past_the_connect_timeout() {
    let (address, _seen) = host(Host::Answers(SLOW));
    let hop = replay(address, Scheme::Http, &backend(1), time(HANG_GUARD))
        .recv_timeout(HANG_GUARD)
        .expect("the replay ends")
        .expect("an answer");
    assert_eq!(hop.outcome, Outcome::Complete, "{hop:?}");
    assert_eq!(hop.status, Some(200));
}

/// No head within the response timeout: the outcome is unknown, since the
/// request was sent, and says so with the setting.
#[test]
fn a_replay_names_the_response_timeout_when_no_head_comes() {
    let (address, seen) = host(Host::Silent);
    let hop = replay(
        address,
        Scheme::Http,
        &backend(1),
        time(Duration::from_millis(500)),
    )
    .recv_timeout(HANG_GUARD)
    .expect("the replay ends")
    .expect("a recorded outcome");
    let Outcome::Unknown { reason } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert!(
        reason.contains("no response head within 500 ms (`upstream-response-timeout-secs`"),
        "{reason}"
    );
    assert!(!hop.sent_bytes_known, "{hop:?}");
    seen.recv_timeout(HANG_GUARD).expect("the host saw it");
}

/// A host that takes the connection and never does its part of the TLS
/// handshake: nothing was sent, as on a native connect that timed out.
#[test]
fn a_replay_names_the_connect_timeout_and_sent_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind silent host");
    let address = listener.local_addr().expect("address");
    let sent = replay(address, Scheme::Https, &backend(1), time(HANG_GUARD))
        .recv_timeout(HANG_GUARD)
        .expect("the replay ends");
    let why = connect_error(sent);
    assert!(
        why.contains("not open within 2 s (`upstream-connect-timeout-secs`); nothing was sent"),
        "{why}"
    );
}

/// The wait for a turn has the response timeout, and is not the connect.
#[test]
fn a_replay_names_its_wait_for_a_turn_and_sent_nothing() {
    let (address, seen) = host(Host::HoldsTheTurn);
    let backend = backend(1);
    let _first = replay(address, Scheme::Http, &backend, time(HANG_GUARD));
    seen.recv_timeout(HANG_GUARD).expect("the first request");
    let sent = replay(address, Scheme::Http, &backend, time(SLOW))
        .recv_timeout(HANG_GUARD)
        .expect("the second replay ends");
    let why = connect_error(sent);
    assert!(
        why.contains("waited 2500 ms (`upstream-response-timeout-secs`") && why.contains("turn"),
        "{why}"
    );
    assert!(seen.try_recv().is_err(), "the host saw one request");
}

/// Relays one proxied GET to `address` and returns the client's answer.
fn relayed(address: SocketAddr, backend: Arc<ImpersonateBackend>, response: Duration) -> String {
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18090".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut parts = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    parts.backends = backend_choice();
    parts.impersonate = Some(backend);
    let settings = ConnSettings {
        upstream_timeout: Duration::from_secs(1),
        ..ConnSettings::new(HANG_GUARD, HANG_GUARD)
    };
    let mut ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(parts);
    // The idle timeout is shorter than a slow head: it is not a head's.
    ctx.relay = RelayTimeouts {
        upstream_response: response,
        upstream_idle: Duration::from_secs(1),
        ..RelayTimeouts::default()
    };
    on_runtime(move |cx| async move {
        let peers = net.start(&cx).expect("virtual network");
        let mut client = net.client(inbound.addr()).expect("virtual client");
        let (server, _) = inbound.accept().await.expect("accept client");
        let mut relay = cx
            .spawn(move |cx| async move {
                Box::pin(serve_http1(
                    &cx,
                    &ctx,
                    server,
                    ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    },
                ))
                .await
            })
            .expect("relay task");
        let port = address.port();
        let request = format!(
            "GET http://{HOST}:{port}/ HTTP/1.1\r\nHost: {HOST}:{port}\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n",
            "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0"
        );
        client.write_all(request.as_bytes()).await.expect("request");
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.expect("answer");
        relay.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        String::from_utf8_lossy(&answer).into_owned()
    })
}

/// The browser gets the page of a host slower than the connect and idle
/// timeouts.
#[test]
fn the_relay_waits_for_a_slow_head() {
    let (address, _seen) = host(Host::Answers(SLOW));
    let answer = relayed(address, backend(1), HANG_GUARD);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("ok"), "{answer}");
}

#[test]
fn the_relay_answers_504_and_names_the_phase_that_ran_out() {
    let (address, _seen) = host(Host::Silent);
    let answer = relayed(address, backend(1), Duration::from_millis(500));
    assert!(answer.starts_with("HTTP/1.1 504"), "{answer}");
    assert!(
        answer.contains("no response head within 500 ms")
            && answer.contains("upstream-response-timeout-secs"),
        "{answer}"
    );

    // The connect: held before its dial, so the host sees nothing.
    let (address, seen) = host(Host::Silent);
    let (paused, pause) =
        ImpersonateBackend::spawn_wire_paused_for_test("chrome-149").expect("paused backend");
    let answer = relayed(address, paused, HANG_GUARD);
    pause.release();
    assert!(answer.starts_with("HTTP/1.1 504"), "{answer}");
    assert!(
        answer.contains("not open within 1 s")
            && answer.contains("upstream-connect-timeout-secs")
            && answer.contains("nothing was sent"),
        "{answer}"
    );
    assert!(seen.try_recv().is_err(), "nothing reached the host");
}
