//! bn-10k0i: the impersonate backend streams a response body to its reader
//! with no limit on the whole exchange. The reader (here a replay) reads it
//! as it reads a native upstream's body: under the idle timeout between
//! reads and the body limits, and a stop ends it. Over HTTP/1 and HTTP/2.
//!
//! No test waits out the old 10 s cap. The cap was the smaller of 10 s and
//! the authorization's deadline, which is the connector's connect deadline:
//! 2 s in these replay clients (`ConnSettings`' upstream timeout). A body
//! that trickles in for longer than that outlived the old cap.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use teapot_core::flow::Scheme;
use teapot_engine::gate::window::RequestTime;
use teapot_engine::replay::outcome::{Hop, Outcome};
use teapot_engine::stop::StopReason;
use teapot_engine::upstream::impersonate::{DispatchPause, ImpersonateBackend, StreamPauses};
use teapot_lab::clock::LabClock;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{
    HOST, backend_choice, on_runtime, replay_client_with_stop_and_time, replay_request, unbound,
};

/// How long a test waits for what its lab has already decided.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// The connector's connect deadline in these replay clients, and so the
/// authorization's: the old whole-exchange cap here.
const OLD_CAP: Duration = Duration::from_secs(2);

/// A body read may wait 2 s for its next byte.
const TIME: RequestTime = RequestTime {
    connect: OLD_CAP,
    head: Duration::from_secs(5),
    body_idle: Duration::from_secs(2),
};

/// The idle timeout never ends a body: only a stop can.
const NO_IDLE: RequestTime = RequestTime {
    connect: OLD_CAP,
    head: Duration::from_secs(5),
    body_idle: Duration::from_secs(120),
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proto {
    H1,
    H2,
}

impl Proto {
    const fn scheme(self) -> Scheme {
        match self {
            Self::H1 => Scheme::Http,
            Self::H2 => Scheme::Https,
        }
    }
}

/// What a lab host sends: a head declaring `declared` body bytes, then
/// `pieces` pieces of `piece`, `gap` apart. When they add up to `declared`
/// the body is whole; otherwise the host holds the exchange open after the
/// last piece and watches for the reader's cut.
#[derive(Clone, Copy)]
struct Plan {
    declared: usize,
    piece: &'static [u8],
    pieces: usize,
    gap: Duration,
    /// How long the host thinks before it sends the head.
    think: Duration,
}

impl Plan {
    const fn whole(&self) -> bool {
        self.piece.len() * self.pieces == self.declared
    }
}

/// What the lab host saw after the pieces of a body it holds open.
#[derive(Debug, PartialEq, Eq)]
enum After {
    /// The body was whole: nothing to watch.
    Whole,
    /// The connection closed (HTTP/1, or HTTP/2 without a reset first).
    Closed,
    /// The client reset the stream (`RST_STREAM`), HTTP/2.
    Reset,
    /// Nothing within [`HANG_GUARD`].
    Nothing,
}

struct Lab {
    address: SocketAddr,
    /// Signalled once every piece was written.
    written: mpsc::Receiver<()>,
    after: mpsc::Receiver<After>,
}

/// A one-connection lab host for [`HOST`] that serves `plan` over `proto`.
fn lab(proto: Proto, plan: Plan) -> Lab {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind lab host");
    let address = listener.local_addr().expect("lab address");
    let (written_tx, written) = mpsc::sync_channel(1);
    let (after_tx, after) = mpsc::sync_channel(1);
    let server = match proto {
        Proto::H1 => None,
        Proto::H2 => Some(h2_server_config()),
    };
    // The host ends with its one exchange; each read is bounded.
    thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let seen = match server {
            None => serve_h1(stream, plan, &written_tx),
            Some(server) => serve_h2(stream, server, plan, &written_tx),
        };
        let _ = after_tx.send(seen);
    });
    Lab {
        address,
        written,
        after,
    }
}

fn serve_h1(stream: TcpStream, plan: Plan, written: &mpsc::SyncSender<()>) -> After {
    let mut stream = bounded_within(stream, HANG_GUARD);
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return After::Nothing,
        }
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n\r\n",
        plan.declared
    );
    thread::sleep(plan.think);
    stream
        .write_all(response.as_bytes())
        .expect("response head");
    for _ in 0..plan.pieces {
        thread::sleep(plan.gap);
        if stream.write_all(plan.piece).is_err() {
            return After::Closed;
        }
    }
    let _ = written.send(());
    if plan.whole() {
        return After::Whole;
    }
    match stream.read(&mut byte) {
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => After::Nothing,
        // The end of the connection, or its reset.
        _ => After::Closed,
    }
}

fn h2_server_config() -> Arc<ServerConfig> {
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
    server.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(server)
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame length");
    let mut frame = len.to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

type Frame = (u8, u8, u32, Vec<u8>);

/// One frame: kind, flags, stream id and payload.
fn read_frame(tls: &mut impl Read) -> std::io::Result<Frame> {
    let mut header = [0_u8; 9];
    tls.read_exact(&mut header)?;
    let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
        .expect("frame length");
    let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
    let mut payload = vec![0_u8; len];
    tls.read_exact(&mut payload)?;
    Ok((header[3], header[4], id, payload))
}

fn serve_h2(
    stream: TcpStream,
    server: Arc<ServerConfig>,
    plan: Plan,
    written: &mpsc::SyncSender<()>,
) -> After {
    let stream = bounded_within(stream, HANG_GUARD);
    let connection = ServerConnection::new(server).expect("server connection");
    let mut tls = StreamOwned::new(connection, stream);
    let mut preface = [0_u8; 24];
    if tls.read_exact(&mut preface).is_err() {
        return After::Nothing;
    }
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    tls.write_all(&h2_frame(4, 0, 0, &[]))
        .expect("server SETTINGS");
    // Up to the request's HEADERS, answering SETTINGS and PING.
    let id = loop {
        let Ok((kind, flags, id, payload)) = read_frame(&mut tls) else {
            return After::Nothing;
        };
        match kind {
            1 => break id,
            4 if flags & 1 == 0 => tls
                .write_all(&h2_frame(4, 1, 0, &[]))
                .expect("SETTINGS ACK"),
            6 if flags & 1 == 0 => tls
                .write_all(&h2_frame(6, 1, 0, &payload))
                .expect("PING ACK"),
            _ => {}
        }
    };
    thread::sleep(plan.think);
    // `:status: 200` (static index 8), then the body as DATA frames.
    tls.write_all(&h2_frame(1, 0x4, id, &[0x88]))
        .expect("response HEADERS");
    tls.flush().expect("flush head");
    for at in 0..plan.pieces {
        thread::sleep(plan.gap);
        let last = plan.whole() && at + 1 == plan.pieces;
        let sent = tls
            .write_all(&h2_frame(0, u8::from(last), id, plan.piece))
            .and_then(|()| tls.flush());
        if sent.is_err() {
            return After::Closed;
        }
    }
    let _ = written.send(());
    if plan.whole() {
        // A close with bytes unread is a reset, which can discard the body:
        // read until the client's answer to this PING.
        let _ = tls
            .write_all(&h2_frame(6, 0, 0, &[7; 8]))
            .and_then(|()| tls.flush());
        while let Ok((kind, flags, ..)) = read_frame(&mut tls) {
            if kind == 6 && flags & 1 != 0 {
                break;
            }
        }
        return After::Whole;
    }
    loop {
        match read_frame(&mut tls) {
            Ok((3, _, stream, _)) if stream == id => return After::Reset,
            Ok((kind, flags, _, payload)) => {
                if kind == 6 && flags & 1 == 0 {
                    let _ = tls.write_all(&h2_frame(6, 1, 0, &payload));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => return After::Nothing,
            Err(_) => return After::Closed,
        }
    }
}

/// One replay of a GET to `lab` through the backend, on its own thread, and
/// the stop that can cut it.
fn replay(
    lab: &Lab,
    proto: Proto,
    backend: &Arc<ImpersonateBackend>,
    time: RequestTime,
    hard_cap: Option<u64>,
) -> (mpsc::Receiver<Hop>, teapot_engine::stop::StopController) {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (client, stop) = replay_client_with_stop_and_time(
        clock,
        &gate,
        backend_choice(),
        Arc::clone(backend),
        lab.address,
        time,
    );
    let client = match hard_cap {
        Some(cap) => client.with_hard_response_cap(cap),
        None => client,
    };
    let request = replay_request(lab.address, proto.scheme());
    let (done, hop) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let sent = on_runtime(async move |cx| client.send(&cx, &request).await)
            .expect("a recorded outcome");
        let _ = done.send(sent.hops.into_iter().next().expect("one hop"));
    });
    (hop, stop)
}

fn backend() -> Arc<ImpersonateBackend> {
    ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend")
}

/// The request's place, its waits and its body are all gone.
fn assert_nothing_left(backend: &ImpersonateBackend, what: &str) {
    assert!(
        backend.wait_until_idle(HANG_GUARD),
        "{what}: the request is still in the transport"
    );
}

/// The body trickles in for longer than the old whole-exchange cap, each
/// gap well inside the idle timeout, and arrives whole.
fn trickle_outlasts_the_old_cap(proto: Proto) {
    let plan = Plan {
        declared: 100,
        piece: b"0123456789",
        pieces: 10,
        gap: Duration::from_millis(300),
        think: Duration::ZERO,
    };
    let lab = lab(proto, plan);
    let backend = backend();
    let started = Instant::now();
    let (hop, _stop) = replay(&lab, proto, &backend, TIME, None);
    let hop = hop.recv_timeout(HANG_GUARD).expect("the replay ends");
    assert!(
        started.elapsed() > OLD_CAP,
        "{proto:?}: the body took longer than the old cap"
    );
    assert_eq!(hop.outcome, Outcome::Complete, "{proto:?}: {hop:?}");
    assert_eq!(hop.status, Some(200), "{proto:?}");
    assert_eq!(hop.length, Some(100), "{proto:?}: every byte arrived");
    assert_eq!(lab.after.recv_timeout(HANG_GUARD), Ok(After::Whole));
    assert_nothing_left(&backend, "after a whole body");
}

#[test]
fn a_body_trickling_past_the_old_cap_arrives_whole_over_h1() {
    trickle_outlasts_the_old_cap(Proto::H1);
}

#[test]
fn a_body_trickling_past_the_old_cap_arrives_whole_over_h2() {
    trickle_outlasts_the_old_cap(Proto::H2);
}

/// bn-26unk: over HTTP/2 too, a head later than the connect timeout is an
/// answer (`m7_impersonate_phases` has HTTP/1).
#[test]
fn a_head_past_the_connect_timeout_arrives_over_h2() {
    let plan = Plan {
        declared: 10,
        piece: b"0123456789",
        pieces: 1,
        gap: Duration::ZERO,
        think: OLD_CAP + Duration::from_millis(500),
    };
    let lab = lab(Proto::H2, plan);
    let backend = backend();
    let (hop, _stop) = replay(&lab, Proto::H2, &backend, TIME, None);
    let hop = hop.recv_timeout(HANG_GUARD).expect("the replay ends");
    assert_eq!(hop.outcome, Outcome::Complete, "{hop:?}");
    assert_eq!(hop.length, Some(10));
    assert_nothing_left(&backend, "after a slow head");
}

/// A host that stops sending mid-body is cut by the idle timeout: the
/// outcome is unknown with the timeout's reason, the flow is not complete,
/// the exchange is cut at the host, and nothing is left in the transport.
fn a_stalled_body_is_cut_by_the_idle_timeout(proto: Proto) {
    let plan = Plan {
        declared: 100,
        piece: b"0123456789",
        pieces: 3,
        gap: Duration::ZERO,
        think: Duration::ZERO,
    };
    let lab = lab(proto, plan);
    let backend = backend();
    let (hop, _stop) = replay(&lab, proto, &backend, TIME, None);
    let hop = hop
        .recv_timeout(HANG_GUARD)
        .expect("the idle timeout ends it");
    let Outcome::Unknown { reason } = &hop.outcome else {
        panic!("{proto:?}: {hop:?}");
    };
    assert!(
        reason.contains("the response body stopped for 2 s"),
        "{proto:?}: {reason}"
    );
    assert_ne!(
        hop.state,
        teapot_core::flow::FlowState::Complete,
        "{proto:?}"
    );
    let expected = match proto {
        Proto::H1 => After::Closed,
        Proto::H2 => After::Reset,
    };
    assert_eq!(
        lab.after.recv_timeout(HANG_GUARD),
        Ok(expected),
        "{proto:?}"
    );
    assert_nothing_left(&backend, "after the idle timeout");
}

#[test]
fn a_stalled_body_is_cut_by_the_idle_timeout_over_h1() {
    a_stalled_body_is_cut_by_the_idle_timeout(Proto::H1);
}

#[test]
fn a_stalled_body_is_cut_by_the_idle_timeout_over_h2() {
    a_stalled_body_is_cut_by_the_idle_timeout(Proto::H2);
}

/// The reader's body limit applies to the impersonate backend's body as to
/// a native upstream's: the read stops past it with the limit's reason, and
/// the exchange is cut.
fn the_body_limit_applies(proto: Proto) {
    let plan = Plan {
        declared: 1000,
        piece: &[b'x'; 100],
        pieces: 10,
        gap: Duration::from_millis(50),
        think: Duration::ZERO,
    };
    let lab = lab(proto, plan);
    let backend = backend();
    let (hop, _stop) = replay(&lab, proto, &backend, NO_IDLE, Some(250));
    let hop = hop.recv_timeout(HANG_GUARD).expect("the limit ends it");
    let Outcome::Unknown { reason } = &hop.outcome else {
        panic!("{proto:?}: {hop:?}");
    };
    assert!(
        reason.contains("exceeded the hard limit of 250 bytes"),
        "{proto:?}: {reason}"
    );
    assert_nothing_left(&backend, "after the body limit");
}

#[test]
fn the_body_limit_applies_over_h1() {
    the_body_limit_applies(Proto::H1);
}

#[test]
fn the_body_limit_applies_over_h2() {
    the_body_limit_applies(Proto::H2);
}

/// A stop while the body streams ends it at once, though the idle timeout
/// is long: stopped, the exchange cut at the host, nothing left waiting.
fn a_stop_ends_a_streaming_body(proto: Proto) {
    let plan = Plan {
        declared: 100,
        piece: b"0123456789",
        pieces: 2,
        gap: Duration::ZERO,
        think: Duration::ZERO,
    };
    let lab = lab(proto, plan);
    // The reader has the head once it waits for more.
    let waits = DispatchPause::default();
    let backend = backend().with_stream_pauses_for_test(StreamPauses {
        empty_read: Some(waits.clone()),
        ungated: true,
        ..StreamPauses::default()
    });
    let (hop, stop) = replay(&lab, proto, &backend, NO_IDLE, None);
    lab.written
        .recv_timeout(HANG_GUARD)
        .expect("the body is streaming");
    waits.wait_until_arrived();
    waits.release();
    let stopped = stop.stop(StopReason::Operator, "stop while a body streams");
    assert_eq!(stopped.cancelled.len(), 1, "{proto:?}: the replay's ticket");
    let hop = hop
        .recv_timeout(HANG_GUARD)
        .expect("the stop ends the streaming body");
    // bn-26unk: the head came, so this is a stop, as on native; how many
    // bytes the request was stays unknown.
    let Outcome::Stopped { interruption } = &hop.outcome else {
        panic!("{proto:?}: {hop:?}");
    };
    assert!(
        interruption.message.contains("stop while a body streams"),
        "{proto:?}: {interruption:?}"
    );
    assert!(!interruption.sent_before_stop_known, "{proto:?}");
    assert!(!hop.sent_bytes_known, "{proto:?}");
    assert_ne!(
        hop.state,
        teapot_core::flow::FlowState::Complete,
        "{proto:?}"
    );
    let expected = match proto {
        Proto::H1 => After::Closed,
        Proto::H2 => After::Reset,
    };
    assert_eq!(
        lab.after.recv_timeout(HANG_GUARD),
        Ok(expected),
        "{proto:?}"
    );
    assert_nothing_left(&backend, "after the stop");
}

#[test]
fn a_stop_ends_a_streaming_body_over_h1() {
    a_stop_ends_a_streaming_body(Proto::H1);
}

#[test]
fn a_stop_ends_a_streaming_body_over_h2() {
    a_stop_ends_a_streaming_body(Proto::H2);
}
