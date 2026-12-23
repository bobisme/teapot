//! bn-1x3zm: the impersonate backend sends request bodies with exact framing,
//! on loopback.
//!
//! - replay (the path of `requests send`, sessions and the active engine)
//!   sends a JSON POST and a 5 MiB PUT, and the peer reads the exact bytes
//!   under the request's own `Content-Length`;
//! - the relay sends a browser's chunked POST chunked, and the peer reads the
//!   same body;
//! - a chunked body that grows past the request-body limit is refused before
//!   any byte reaches the peer (a `Content-Length` one is refused before the
//!   dial: `m6_5_override` and `m6_5_crawl_refusals`);
//! - what the backend cannot send unchanged is refused, never dropped (review
//!   cr-1w4t5x): a chunk extension on any chunk and a trailer section, on the
//!   streamed and the buffered relay path, and a replayed request's trailers.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::window::RequestTime;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::{Message, Send as Replay};
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{HOST, on_runtime, tcp_replay_client_with_time, unbound};

const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
/// A 5 MiB body takes longer than the other labs' 100 ms head timer.
const BODY_TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(2),
    head: Duration::from_secs(20),
    body_idle: Duration::from_secs(20),
};

/// Every request to [`HOST`] goes through the impersonate backend.
fn impersonated() -> Arc<BackendChoice> {
    let backends = Arc::new(BackendChoice::default());
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    backends.set_override(host, Some(UpstreamBackend::Impersonate));
    backends
}

/// One request read whole: its head, then the body its framing header names.
/// Returns the head and the body as it was on the wire.
fn read_request(stream: &mut impl Read) -> (String, Vec<u8>) {
    let mut wire = Vec::new();
    let mut piece = vec![0_u8; 64 * 1024];
    loop {
        if let Some(end) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(wire[..end + 4].to_vec()).expect("ASCII head");
            let lower = head.to_ascii_lowercase();
            let body = &wire[end + 4..];
            let whole = if lower.contains("\r\ntransfer-encoding: chunked\r\n") {
                body.ends_with(b"0\r\n\r\n")
            } else {
                let length = lower
                    .split("\r\n")
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |value| value.parse::<usize>().expect("length"));
                body.len() >= length
            };
            if whole {
                return (head, body.to_vec());
            }
        }
        let read = stream.read(&mut piece).expect("read request");
        assert_ne!(read, 0, "the request ended early");
        wire.extend_from_slice(&piece[..read]);
    }
}

/// Answers `count` requests, one connection each, and returns what each was.
pub fn serve(listener: TcpListener, count: usize) -> thread::JoinHandle<Vec<(String, Vec<u8>)>> {
    thread::spawn(move || {
        (0..count)
            .map(|_| {
                let (stream, address) = listener.accept().expect("checked connection");
                assert!(address.ip().is_loopback());
                let mut stream = bounded_within(stream, Duration::from_secs(20));
                let request = read_request(&mut stream);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .expect("answer");
                request
            })
            .collect()
    })
}

fn replay(port: u16, method: &str, content_type: &str, body: &[u8]) -> Replay {
    let mut headers = Headers::default();
    headers.push("host", format!("{HOST}:{port}").as_bytes());
    headers.push("user-agent", FIREFOX_UA);
    headers.push("content-type", content_type);
    Replay::replay(
        Message::Request {
            request: Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from(method),
                    target: WireBytes::from("/orders"),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: Vec::new(),
                timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
            }),
            body: Some(body.to_vec()),
        },
        Destination {
            scheme: Scheme::Http,
            host: HOST.to_owned(),
            port,
        },
        None,
    )
}

/// 5 MiB that no reordering or loss leaves the same.
fn big_body() -> Vec<u8> {
    (0..5 * 1024 * 1024_u32)
        .map(|i| u8::try_from(i.wrapping_mul(31).wrapping_add(i >> 13) % 251).expect("byte"))
        .collect()
}

#[test]
fn replay_sends_a_json_post_and_a_5_mib_put_with_their_exact_bytes_and_length() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let peer = serve(listener, 2);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let client = tcp_replay_client_with_time(
        clock,
        &gate,
        impersonated(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
        BODY_TIME,
    );
    let json = br#"{"order":{"tea":"sencha","cups":2},"note":"no sugar"}"#.to_vec();
    let big = big_body();
    let sends = [
        replay(address.port(), "POST", "application/json", &json),
        replay(address.port(), "PUT", "application/octet-stream", &big),
    ];
    for send in &sends {
        let sent = on_runtime({
            let client = client.clone();
            move |cx| async move { client.send(&cx, send).await }
        })
        .expect("impersonated send");
        let hop = &sent.hops[0];
        assert_eq!(hop.status, Some(200));
        assert!(
            !hop.sent_bytes_known,
            "the impersonate backend, whose wire bytes are not counted, sent it"
        );
    }
    let seen = peer.join().expect("peer");
    for ((head, body), (method, expected)) in seen.iter().zip([("POST", &json), ("PUT", &big)]) {
        assert!(
            head.starts_with(&format!("{method} /orders HTTP/1.1\r\n")),
            "{head}"
        );
        assert!(
            head.contains(&format!("\r\nContent-Length: {}\r\n", expected.len())),
            "{head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("transfer-encoding"),
            "{head}"
        );
        assert_eq!(body.len(), expected.len(), "{method} length");
        assert!(body == expected, "{method}: the exact body bytes");
    }
}

/// Runs one relayed exchange of `request` and returns the client's answer.
fn relay_once(peer: SocketAddr, backend: Arc<ImpersonateBackend>, request: Vec<u8>) -> Vec<u8> {
    relay_with(peer, backend, request, false)
}

/// A request stage that wants the whole body, so the relay buffers it.
struct WantsBody;

impl Stage for WantsBody {
    fn name(&self) -> &'static str {
        "wants-body"
    }

    fn wants_request_body(&self) -> bool {
        true
    }
}

/// [`relay_once`]; with `buffered`, a body stage makes the relay hold the
/// request body whole before it dials.
fn relay_with(
    peer: SocketAddr,
    backend: Arc<ImpersonateBackend>,
    request: Vec<u8>,
    buffered: bool,
) -> Vec<u8> {
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([peer.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18291".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = impersonated();
    relay.impersonate = Some(backend);
    let settings = ConnSettings::new(Duration::from_secs(10), Duration::from_secs(10));
    let mut ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    if buffered {
        ctx.streaming.stages = Stages::new(vec![(
            StageSlot::Rules,
            Arc::new(WantsBody) as Arc<dyn Stage>,
        )]);
    }
    on_runtime(move |cx| async move {
        let peers = net.start(&cx).expect("virtual network");
        let mut client = net.client(inbound.addr()).expect("virtual client");
        let (server, _) = inbound.accept().await.expect("accept client");
        let mut task = cx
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
        client.write_all(&request).await.expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        task.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        response
    })
}

fn chunked_post(port: u16, chunks: &[&[u8]]) -> Vec<u8> {
    let mut request = format!(
        "POST http://{HOST}:{port}/upload HTTP/1.1\r\nHost: {HOST}:{port}\r\nUser-Agent: {FIREFOX_UA}\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    for chunk in chunks {
        request.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        request.extend_from_slice(chunk);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"0\r\n\r\n");
    request
}

/// The de-chunked content of a chunked body.
fn dechunk(mut wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let line = wire
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("size line");
        let size = usize::from_str_radix(std::str::from_utf8(&wire[..line]).expect("hex"), 16)
            .expect("chunk size");
        wire = &wire[line + 2..];
        if size == 0 {
            assert_eq!(wire, b"\r\n", "no trailers");
            return out;
        }
        out.extend_from_slice(&wire[..size]);
        assert_eq!(&wire[size..size + 2], b"\r\n");
        wire = &wire[size + 2..];
    }
}

#[test]
fn the_relay_sends_a_chunked_post_chunked_with_the_same_body() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let peer = serve(listener, 1);
    let response = relay_once(
        address,
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        chunked_post(address.port(), &[b"first line\n", b"second, longer line\n"]),
    );
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    assert!(response.ends_with(b"\r\n\r\nok"), "{response:?}");
    let seen = peer.join().expect("peer");
    let (head, body) = &seen[0];
    assert!(head.starts_with("POST /upload HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains("\r\nTransfer-Encoding: chunked\r\n"),
        "the request's own framing header: {head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("content-length"),
        "{head}"
    );
    assert_eq!(dechunk(body), b"first line\nsecond, longer line\n");
}

#[test]
fn a_chunked_body_past_the_limit_is_refused_before_the_peer_sees_a_byte() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let response = relay_once(
        address,
        ImpersonateBackend::spawn_with_body_limit("chrome-149", &[], 16).expect("backend"),
        chunked_post(address.port(), &[b"0123456789", b"abcdefghij"]),
    );
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.contains("code: backend-refused"), "{text}");
    assert!(text.contains("request-body limit"), "{text}");
    listener.set_nonblocking(true).expect("nonblocking peer");
    thread::sleep(Duration::from_millis(25));
    assert_eq!(
        listener
            .accept()
            .expect_err("nothing reached the peer")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn chunked_wire(port: u16, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST http://{HOST}:{port}/upload HTTP/1.1\r\nHost: {HOST}:{port}\r\nUser-Agent: {FIREFOX_UA}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

/// Nothing reached `listener`: the backend never dispatched.
fn untouched(listener: &TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking peer");
    thread::sleep(Duration::from_millis(25));
    assert_eq!(
        listener
            .accept()
            .expect_err("nothing reached the peer")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

/// cr-1w4t5x: the relay decodes a chunked body and writes it again, so the
/// bytes the backend reads never show a chunk extension or a trailer. Each
/// must still refuse the request before the peer sees a byte, on the
/// streamed and the buffered path, on the first, a later or the last chunk.
#[test]
fn chunk_extensions_and_trailers_are_refused_on_every_relay_path_never_dropped() {
    let cases: [(&str, &[u8], &str); 5] = [
        (
            "first chunk",
            b"3;sig=1\r\nabc\r\n0\r\n\r\n",
            "chunk extensions",
        ),
        (
            "later chunk",
            b"3\r\nabc\r\n2;a=\"q v\"\r\nde\r\n0\r\n\r\n",
            "chunk extensions",
        ),
        (
            "last chunk",
            b"3\r\nabc\r\n0;end\r\n\r\n",
            "chunk extensions",
        ),
        (
            "trailer",
            b"3\r\nabc\r\n0\r\nX-Approval: yes\r\n\r\n",
            "request trailers",
        ),
        (
            "two trailers",
            b"3\r\nabc\r\n0\r\nA: 1\r\nB: 2\r\n\r\n",
            "request trailers",
        ),
    ];
    let mut wrong = Vec::new();
    for buffered in [false, true] {
        for (case, body, reason) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
            let address = listener.local_addr().expect("peer address");
            let response = relay_with(
                address,
                ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
                chunked_wire(address.port(), body),
                buffered,
            );
            let text = String::from_utf8_lossy(&response);
            let reached = {
                listener.set_nonblocking(true).expect("nonblocking peer");
                thread::sleep(Duration::from_millis(25));
                listener.accept().is_ok()
            };
            if !text.starts_with("HTTP/1.1 403") || !text.contains(reason) || reached {
                let first = text.lines().next().unwrap_or_default().to_owned();
                wrong.push(format!(
                    "{case} (buffered {buffered}): {first}; peer reached: {reached}"
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "not refused before the peer:\n{}",
        wrong.join("\n")
    );
}

/// The same body without an extension or a trailer goes through on both
/// paths: the refusal is about what would be dropped, not about chunking.
#[test]
fn a_plain_chunked_body_is_sent_on_the_streamed_and_the_buffered_path() {
    for buffered in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
        let address = listener.local_addr().expect("peer address");
        let peer = serve(listener, 1);
        let response = relay_with(
            address,
            ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
            chunked_wire(address.port(), b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"),
            buffered,
        );
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
        let (head, body) = &peer.join().expect("peer")[0];
        let content = if head.contains("Transfer-Encoding: chunked") {
            dechunk(body)
        } else {
            body.clone()
        };
        assert_eq!(content, b"abcde", "buffered {buffered}: {head}");
    }
}

/// cr-1w4t5x at the transport gate: replay's HTTP/1 writer sends no
/// trailers, so a replayed request with trailers is refused by the backend
/// before it dials, not sent without them.
#[test]
fn a_replayed_request_with_trailers_is_refused_before_the_dial() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let client = tcp_replay_client_with_time(
        clock,
        &gate,
        impersonated(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
        BODY_TIME,
    );
    let mut send = replay(address.port(), "POST", "text/plain", b"abc");
    if let Message::Request { request, .. } = &mut send.message {
        let mut trailers = Headers::default();
        trailers.push("x-approval", "yes");
        request.trailers = Some(trailers);
    }
    let error = on_runtime(move |cx| async move { client.send(&cx, &send).await })
        .expect_err("refused before the dial");
    assert!(
        error
            .to_string()
            .contains("request trailers cannot be sent"),
        "{error}"
    );
    untouched(&listener);
}
