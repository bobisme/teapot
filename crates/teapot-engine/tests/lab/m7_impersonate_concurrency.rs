//! bn-8og9q: the impersonate backend runs requests at once, up to the
//! per-host limit (`[jobs] concurrency`), and queues the rest; a stop ends
//! a queued request with nothing sent. Replayed through the engine.

#![cfg(feature = "impersonate")]
#![allow(
    clippy::redundant_pub_crate,
    reason = "the lab hosts are shared with the sibling cut-together tests"
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use teapot_core::flow::{Scheme, WireBytes};
use teapot_engine::gate::window::RequestTime;
use teapot_engine::replay::outcome::Outcome;
use teapot_engine::replay::{Message, Send as Replay};
use teapot_engine::stop::StopReason;
use teapot_engine::upstream::impersonate::{DispatchPause, ImpersonateBackend, StreamPauses};
use teapot_impersonate::Concurrency;
use teapot_lab::clock::LabClock;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{
    DORMANT_TIME, HOST, backend_choice, on_runtime, replay_client_with_stop_and_time,
    replay_request, tcp_replay_client_with_time, unbound,
};

/// How long a test waits for what its lab has already decided.
pub(super) const HANG_GUARD: Duration = Duration::from_secs(30);

/// Every phase long, so a request held at the lab is never cut by a timer.
pub(super) const LONG_TIME: RequestTime = RequestTime {
    connect: HANG_GUARD,
    head: HANG_GUARD,
    body_idle: HANG_GUARD,
};

/// What a lab server saw.
#[derive(Debug, Default)]
pub(super) struct Counts {
    /// Requests read (HTTP/1 heads, HTTP/2 request streams).
    pub(super) seen: usize,
    /// Requests read and not yet answered.
    in_flight: usize,
    /// The most in flight at once.
    most: usize,
    /// Responses written.
    answered: usize,
    /// Held requests may be answered.
    open: bool,
    /// The HTTP/2 lab reads nothing more while it holds a stream, so
    /// [`open`] alone has it answered ([`h2_lab_in_turn`]).
    in_turn: bool,
    /// A held request waited past [`HANG_GUARD`] for the lab to open.
    stuck: bool,
    /// Connections accepted.
    pub(super) connections: usize,
}

pub(super) type Shared = Arc<(Mutex<Counts>, Condvar)>;

pub(super) fn lock(shared: &Shared) -> std::sync::MutexGuard<'_, Counts> {
    shared.0.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits, at most [`HANG_GUARD`], until `done` holds of the counts.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard moves into the condition wait"
)]
pub(super) fn wait_for(shared: &Shared, what: &str, done: impl Fn(&Counts) -> bool) {
    let counts = lock(shared);
    let (counts, waited) = shared
        .1
        .wait_timeout_while(counts, HANG_GUARD, |counts| !done(counts))
        .unwrap_or_else(PoisonError::into_inner);
    drop(counts);
    assert!(!waited.timed_out(), "the lab never saw {what}");
}

/// The counts once every request read is answered and counted: a client
/// can have its whole answer before the host's thread, back from the
/// write, counts it.
fn settled(shared: &Shared) -> Counts {
    wait_for(shared, "every request answered", |counts| {
        counts.in_flight == 0
    });
    std::mem::take(&mut *lock(shared))
}

pub(super) fn open(shared: &Shared) {
    lock(shared).open = true;
    shared.1.notify_all();
}

/// Reads one HTTP/1 request head; `false` at the end of the connection.
fn read_head(stream: &mut impl Read) -> bool {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return false,
        }
    }
    true
}

/// A keep-alive HTTP/1 lab host, one thread per connection. It holds each
/// request until it opens: on its own once `gate` requests are in flight at
/// once, or when the test calls [`open`].
pub(super) fn h1_lab(gate: usize) -> (SocketAddr, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind lab host");
    let address = listener.local_addr().expect("lab address");
    let shared: Shared = Arc::default();
    let state = Arc::clone(&shared);
    // The acceptor and its handlers end with the test process; each read is
    // bounded, and what the test needs is in the shared counts.
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            lock(&state).connections += 1;
            let state = Arc::clone(&state);
            thread::spawn(move || serve_h1(stream, gate, &state));
        }
    });
    (address, shared)
}

fn serve_h1(stream: TcpStream, gate: usize, shared: &Shared) {
    let mut stream = bounded_within(stream, HANG_GUARD);
    while read_head(&mut stream) {
        hold(shared, gate);
        let written = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .is_ok();
        answered(shared, written);
        if !written {
            return;
        }
    }
}

/// Counts one request in, and holds it until the lab opens.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard moves into the condition wait"
)]
fn hold(shared: &Shared, gate: usize) {
    let mut counts = lock(shared);
    counts.seen += 1;
    counts.in_flight += 1;
    counts.most = counts.most.max(counts.in_flight);
    counts.open |= counts.in_flight >= gate;
    shared.1.notify_all();
    let (mut counts, waited) = shared
        .1
        .wait_timeout_while(counts, HANG_GUARD, |counts| !counts.open)
        .unwrap_or_else(PoisonError::into_inner);
    counts.stuck |= waited.timed_out();
}

fn answered(shared: &Shared, written: bool) {
    let mut counts = lock(shared);
    counts.in_flight -= 1;
    counts.answered += usize::from(written);
    drop(counts);
    shared.1.notify_all();
}

pub(super) fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame length");
    let mut frame = len.to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// The `:path` of a request HEADERS frame.
fn request_path(
    decoder: &mut asupersync::http::h2::HpackDecoder,
    flags: u8,
    payload: &[u8],
) -> String {
    request_headers(decoder, flags, payload)
        .into_iter()
        .find(|(name, _)| name == ":path")
        .map_or_else(String::new, |(_, value)| value)
}

/// The fields of a request HEADERS frame (one frame carries the block).
pub(super) fn request_headers(
    decoder: &mut asupersync::http::h2::HpackDecoder,
    flags: u8,
    payload: &[u8],
) -> Vec<(String, String)> {
    assert_ne!(flags & 0x4, 0, "one HEADERS frame carries the block");
    let mut block = payload;
    let pad = if flags & 0x8 == 0 {
        0
    } else {
        let pad = usize::from(block[0]);
        block = &block[1..];
        pad
    };
    if flags & 0x20 != 0 {
        block = &block[5..];
    }
    let mut bytes = asupersync::bytes::Bytes::copy_from_slice(&block[..block.len() - pad]);
    decoder
        .decode(&mut bytes)
        .expect("HPACK header block")
        .into_iter()
        .map(|h| (h.name, h.value))
        .collect()
}

/// An HTTP/2-only TLS lab host for [`HOST`], one connection at a time on
/// its own thread. A stream for `/warm` is answered at once; every other
/// stream is held until `gate` are open at once, then answered, as is
/// every later one.
pub(super) fn h2_lab(gate: usize) -> (SocketAddr, Shared) {
    let server = tls_for_host(b"h2");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind h2 lab");
    let address = listener.local_addr().expect("h2 lab address");
    let shared: Shared = Arc::default();
    let state = Arc::clone(&shared);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            lock(&state).connections += 1;
            let (server, state) = (Arc::clone(&server), Arc::clone(&state));
            thread::spawn(move || serve_h2(stream, server, gate, &state));
        }
    });
    (address, shared)
}

/// A TLS server for [`HOST`] that selects `alpn`.
pub(super) fn tls_for_host(alpn: &[u8]) -> Arc<ServerConfig> {
    let key = KeyPair::generate().expect("origin key");
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("origin certificate");
    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("origin TLS config");
    server.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(server)
}

/// [`h2_lab`] for one stream at a time, held until the test calls [`open`].
pub(super) fn h2_lab_in_turn() -> (SocketAddr, Shared) {
    let (address, shared) = h2_lab(usize::MAX);
    lock(&shared).in_turn = true;
    (address, shared)
}

fn serve_h2(stream: TcpStream, server: Arc<ServerConfig>, gate: usize, shared: &Shared) {
    let stream = bounded_within(stream, HANG_GUARD);
    let connection = ServerConnection::new(server).expect("server connection");
    let mut tls = StreamOwned::new(connection, stream);
    let mut preface = [0_u8; 24];
    if tls.read_exact(&mut preface).is_err() {
        return;
    }
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    tls.write_all(&h2_frame(4, 0, 0, &[]))
        .expect("server SETTINGS");
    let mut decoder = asupersync::http::h2::HpackDecoder::new();
    let mut waiting: Vec<u32> = Vec::new();
    loop {
        let mut header = [0_u8; 9];
        if tls.read_exact(&mut header).is_err() {
            return;
        }
        let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
            .expect("frame length");
        let (kind, flags) = (header[3], header[4]);
        let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let mut payload = vec![0_u8; len];
        if tls.read_exact(&mut payload).is_err() {
            return;
        }
        match kind {
            4 if flags & 1 == 0 => {
                tls.write_all(&h2_frame(4, 1, 0, &[]))
                    .expect("SETTINGS ACK");
            }
            6 if flags & 1 == 0 => {
                tls.write_all(&h2_frame(6, 1, 0, &payload))
                    .expect("PING ACK");
            }
            1 => {
                let warm = request_path(&mut decoder, flags, &payload) == "/warm";
                let mut counts = lock(shared);
                counts.seen += 1;
                if !warm {
                    waiting.push(id);
                    counts.in_flight += 1;
                    counts.most = counts.most.max(counts.in_flight);
                    counts.open |= counts.in_flight >= gate;
                    if counts.in_turn {
                        shared.1.notify_all();
                        counts = shared
                            .1
                            .wait_timeout_while(counts, HANG_GUARD, |counts| !counts.open)
                            .unwrap_or_else(PoisonError::into_inner)
                            .0;
                    }
                }
                let answer: Vec<u32> = if warm {
                    vec![id]
                } else if counts.open {
                    std::mem::take(&mut waiting)
                } else {
                    Vec::new()
                };
                if !warm {
                    counts.in_flight -= answer.len();
                }
                counts.answered += answer.len();
                drop(counts);
                shared.1.notify_all();
                for stream in answer {
                    tls.write_all(&h2_frame(1, 0x4, stream, &[0x88]))
                        .expect("response HEADERS");
                    tls.write_all(&h2_frame(0, 0x1, stream, b"ok"))
                        .expect("response DATA");
                }
                tls.flush().expect("flush responses");
            }
            _ => {}
        }
    }
}

/// A replayed GET of `path` to the lab host over `scheme`.
fn get(address: SocketAddr, scheme: Scheme, path: &str) -> Replay {
    let mut send = replay_request(address, scheme);
    if let Message::Request { request, .. } = &mut send.message
        && let Some(line) = request.line.as_mut()
    {
        line.target = WireBytes::from(path);
    }
    send
}

/// Eight replays at once to one lab host through the backend, at the
/// default per-host limit; each must be answered `200`.
fn eight_at_once(address: SocketAddr, scheme: Scheme) {
    let clock = LabClock::default().shared();
    let replay = Arc::new(tcp_replay_client_with_time(
        clock.clone(),
        &unbound(clock),
        backend_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
        LONG_TIME,
    ));
    if scheme == Scheme::Https {
        // One request alone first: wreq dials once for each request that
        // starts before the host's first handshake has told it the host
        // speaks HTTP/2, then keeps that connection.
        let (replay, warm) = (Arc::clone(&replay), get(address, scheme, "/warm"));
        let sent = on_runtime(async move |cx| replay.send(&cx, &warm).await).expect("warm");
        assert_eq!(sent.hops[0].status, Some(200));
    }
    let senders: Vec<_> = (0..8)
        .map(|_| {
            let (replay, request) = (Arc::clone(&replay), get(address, scheme, "/at-once"));
            thread::spawn(move || {
                on_runtime(async move |cx| replay.send(&cx, &request).await)
                    .map(|sent| sent.hops[0].status)
            })
        })
        .collect();
    for sender in senders {
        assert_eq!(sender.join().expect("sender").expect("a replay"), Some(200));
    }
}

/// bn-8og9q: eight GETs at once to one host over HTTP/1 all succeed, and
/// the host never has more than `[jobs] concurrency` (4) in flight. The lab
/// holds each request until four are in flight, so a backend that ran fewer
/// at once fails too.
#[test]
fn eight_replays_at_once_over_h1_stay_within_the_per_host_limit() {
    let (address, lab) = h1_lab(teapot_impersonate::DEFAULT_PER_HOST);
    eight_at_once(address, Scheme::Http);
    let counts = settled(&lab);
    assert!(!counts.stuck, "never four in flight: {counts:?}");
    assert_eq!((counts.seen, counts.answered), (8, 8), "{counts:?}");
    assert_eq!(
        counts.most,
        teapot_impersonate::DEFAULT_PER_HOST,
        "{counts:?}"
    );
}

/// bn-8og9q: the same over HTTP/2: the eight are streams on the one
/// connection, never more than four open at once.
#[test]
fn eight_replays_at_once_over_h2_share_one_connection_within_the_limit() {
    let (address, lab) = h2_lab(teapot_impersonate::DEFAULT_PER_HOST);
    eight_at_once(address, Scheme::Https);
    let counts = settled(&lab);
    assert_eq!((counts.seen, counts.answered), (9, 9), "{counts:?}");
    assert_eq!(
        counts.most,
        teapot_impersonate::DEFAULT_PER_HOST,
        "{counts:?}"
    );
    assert_eq!(counts.connections, 1, "{counts:?}");
}

/// bn-8og9q: a stop ends a replay waiting for its host's one turn there and
/// then: stopped, exactly nothing sent, and the host never sees it.
#[test]
fn a_stop_ends_a_replay_waiting_for_a_turn_with_nothing_sent() {
    let (address, lab) = h1_lab(usize::MAX);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backend = ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        1024 * 1024,
        Concurrency {
            per_host: 1,
            queue: 4,
        },
        Duration::from_secs(30),
    )
    .expect("backend");
    let (replay, stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        Arc::clone(&backend),
        address,
        DORMANT_TIME,
    );
    let replay = Arc::new(replay);
    let send = |path: &str| {
        let (replay, request) = (Arc::clone(&replay), get(address, Scheme::Http, path));
        let (done, result) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let sent = on_runtime(async move |cx| replay.send(&cx, &request).await);
            done.send(sent).expect("report");
        });
        result
    };
    let first = send("/first");
    wait_for(&lab, "the first request", |counts| counts.seen == 1);
    let second = send("/second");
    assert!(
        backend.wait_until_waiting_for_turn(1, HANG_GUARD),
        "the second replay waits for the host's one turn"
    );

    let stopped = stop.stop(StopReason::Operator, "stop while a replay waits for a turn");
    assert_eq!(stopped.cancelled.len(), 2, "both replays' tickets");
    let second = second
        .recv_timeout(HANG_GUARD)
        .expect("the stop ends the waiting replay")
        .expect("a stop is a recorded outcome");
    let hop = second.hops.first().expect("one hop");
    let Outcome::Stopped { interruption } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert_eq!(interruption.reason, StopReason::Operator);
    assert_eq!(interruption.sent_before_stop, 0);
    assert!(interruption.sent_before_stop_known, "{hop:?}");
    assert_eq!(hop.sent_bytes, 0);
    assert!(hop.sent_bytes_known, "the waiting replay is exactly unsent");
    assert!(backend.wait_until_waiting_for_turn(0, HANG_GUARD));

    open(&lab);
    let _ = first
        .recv_timeout(HANG_GUARD)
        .expect("the first replay ends");
    let counts = settled(&lab);
    assert_eq!((counts.seen, counts.most), (1, 1), "{counts:?}");
}

/// bn-1ek8s: a stop that lands while the engine is inside its poll of the
/// stream also cancels the transport, whose error is then there first. A
/// request not yet started is still reported as stopped, exactly unsent.
#[test]
fn a_stop_inside_the_flush_poll_is_reported_as_the_stop() {
    let (address, lab) = h1_lab(usize::MAX);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (backend, start) = ImpersonateBackend::spawn_start_decision_paused_for_test("chrome-149")
        .expect("start-decision-paused backend");
    let pauses = StreamPauses {
        after_spawn: Some(DispatchPause::default()),
        worker_done: Some(DispatchPause::default()),
        ungated: true,
        ..StreamPauses::default()
    };
    let backend = backend.with_stream_pauses_for_test(pauses.clone());
    let (replay, stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        DORMANT_TIME,
    );
    let request = get(address, Scheme::Http, "/stopped");
    let sender =
        thread::spawn(move || on_runtime(async move |cx| replay.send(&cx, &request).await));

    let in_poll = pauses.after_spawn.expect("seam");
    let transport_ended = pauses.worker_done.expect("seam");
    in_poll.wait_until_arrived();
    start.wait_until_arrived();
    stop.stop(StopReason::Operator, "stop inside the flush's poll");
    start.release();
    transport_ended.wait_until_arrived();
    transport_ended.release();
    in_poll.release();

    let sent = sender.join().expect("sender");
    let sent = sent.expect("a stop is a recorded outcome");
    let hop = sent.hops.first().expect("one hop");
    let Outcome::Stopped { interruption } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert_eq!(interruption.reason, StopReason::Operator);
    assert_eq!(interruption.sent_before_stop, 0);
    assert!(interruption.sent_before_stop_known, "{hop:?}");
    assert!(hop.sent_bytes_known, "{hop:?}");
    assert_eq!(settled(&lab).seen, 0, "the host saw nothing");
}

/// bn-1ek8s: the same inside a read of the response's body: the request was
/// sent and its head came, so it is stopped, its byte count unknown.
#[test]
fn a_stop_inside_a_body_read_poll_is_reported_as_the_stop() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind lab host");
    let address = listener.local_addr().expect("lab address");
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one connection");
        let mut stream = bounded_within(stream, HANG_GUARD);
        assert!(read_head(&mut stream), "one request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok")
            .expect("a head and a part of the body");
        // The stop closes the connection.
        assert!(!read_head(&mut stream), "no second request");
    });
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let pauses = StreamPauses {
        worker_done: Some(DispatchPause::default()),
        empty_read: Some(DispatchPause::default()),
        ungated: true,
        ..StreamPauses::default()
    };
    let backend = ImpersonateBackend::spawn("chrome-149", &[])
        .expect("backend")
        .with_stream_pauses_for_test(pauses.clone());
    let (replay, stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        LONG_TIME,
    );
    let request = get(address, Scheme::Http, "/stopped");
    let sender =
        thread::spawn(move || on_runtime(async move |cx| replay.send(&cx, &request).await));

    let in_poll = pauses.empty_read.expect("seam");
    let transport_ended = pauses.worker_done.expect("seam");
    in_poll.wait_until_arrived();
    stop.stop(StopReason::Operator, "stop inside the body's poll");
    transport_ended.wait_until_arrived();
    transport_ended.release();
    in_poll.release();

    let sent = sender.join().expect("sender").expect("a recorded outcome");
    let hop = sent.hops.first().expect("one hop");
    let Outcome::Stopped { interruption } = &hop.outcome else {
        panic!("{hop:?}");
    };
    assert!(
        interruption.message.contains("stop inside the body's poll"),
        "{interruption:?}"
    );
    assert!(!hop.sent_bytes_known, "{hop:?}");
    peer.join().expect("lab host");
}

/// bn-8og9q: with the host's one turn taken and no room to wait, a replay
/// is refused with the queue's reason, and the host never sees it.
#[test]
fn a_full_queue_refuses_a_replay_with_its_reason_and_nothing_sent() {
    let (address, lab) = h1_lab(usize::MAX);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backend = ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        1024 * 1024,
        Concurrency {
            per_host: 1,
            queue: 0,
        },
        Duration::from_secs(30),
    )
    .expect("backend");
    let replay = Arc::new(tcp_replay_client_with_time(
        clock,
        &gate,
        backend_choice(),
        backend,
        address,
        LONG_TIME,
    ));
    let (first_replay, first_request) = (Arc::clone(&replay), get(address, Scheme::Http, "/first"));
    let (done, first) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let sent = on_runtime(async move |cx| first_replay.send(&cx, &first_request).await)
            .map(|sent| sent.hops[0].status);
        done.send(sent).expect("report");
    });
    wait_for(&lab, "the first request", |counts| counts.seen == 1);

    let second = get(address, Scheme::Http, "/second");
    let error = on_runtime(async move |cx| replay.send(&cx, &second).await)
        .expect_err("the full queue refuses");
    let error = error.to_string();
    assert!(error.contains("queue is full"), "{error}");

    open(&lab);
    assert_eq!(
        first
            .recv_timeout(HANG_GUARD)
            .expect("the first replay ends")
            .expect("the first replay"),
        Some(200)
    );
    let counts = settled(&lab);
    assert_eq!(counts.seen, 1, "{counts:?}");
}
