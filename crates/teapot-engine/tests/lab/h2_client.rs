//! TLS ALPN, stream-local interception, and HTTP/1 upstream translation.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::bytes::Bytes;
use asupersync::http::h2::connection::CLIENT_PREFACE;
use asupersync::http::h2::frame::{DataFrame, HeadersFrame, PingFrame, SettingsFrame};
use asupersync::http::h2::{ErrorCode, Frame, Header};
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::{TlsConnector, TlsStream};
use teapot_core::flow::{Delivery, FlowHttpVersion, FlowId, FlowState, Headers as Fields};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::clearance::Clearances;
use teapot_engine::clearance::capture::ManualCapture;
use teapot_engine::clock::SystemClock;
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::h2::driver::{
    AllowAll, DeadlineKind, Driver, Event, HeaderBlock, Limits, NoopRecorder, StreamEnd,
};
use teapot_engine::h2::raw::{FrameReader, encode};
use teapot_engine::intercept::{Intercept, queue::Decision};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::pipeline::stage::{StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::{HTTP_1_1, HTTP_2, Interception};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::Peer;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::Challenge as ChallengeConfig;
use teapot_store::config::intercept::{Direction, Intercept as InterceptConfig, InterceptRule};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

pub const HOST: &str = "192.0.2.20";
const ORIGIN: &str = "192.0.2.20:443";
const PROXY: &str = "127.0.0.1:8080";
const TIMEOUT: Duration = Duration::from_secs(15);

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("socket address")
}

pub fn headers(method: &str, path: &str) -> Vec<Header> {
    vec![
        Header::new(":method", method),
        Header::new(":scheme", "https"),
        Header::new(":authority", HOST),
        Header::new(":path", path),
    ]
}

#[derive(Default)]
pub struct Origin {
    pub(super) requests: Mutex<Vec<Vec<u8>>>,
    pub(super) uploads: Mutex<Vec<Vec<u8>>>,
    pub(super) h2_fields: Mutex<Fields>,
    pub(super) h2_trailers: Mutex<Fields>,
    pub(super) h2_body_octets: AtomicUsize,
    pub(super) h2_response_ready: AtomicBool,
    pub(super) h2_release_response: AtomicBool,
    head_octets: AtomicUsize,
    first_event_seen: AtomicBool,
}

pub type Client = TlsStream<NetStream>;

async fn serve_h2_origin(
    witness: &Origin,
    tls: TlsStream<NetStream>,
    origin_clock: teapot_engine::clock::SharedClock,
) {
    assert_eq!(tls.alpn_protocol(), Some(HTTP_2));
    let mut server = Driver::server(tls, Limits::default(), origin_clock, NoopRecorder, AllowAll);
    server.handshake().await.expect("upstream SETTINGS");
    let mut wire_fields = veilway_hpack::Decoder::new();
    let mut body = Vec::new();
    let mut head_request = false;
    let mut request_path = String::new();
    let stream_id = loop {
        match server
            .next_event()
            .await
            .expect("upstream event")
            .expect("connection")
        {
            Event::Head {
                stream_id,
                headers,
                raw,
                ..
            } => {
                let path = headers
                    .iter()
                    .find(|h| h.name == ":path")
                    .expect("origin path");
                head_request = headers
                    .iter()
                    .any(|h| h.name == ":method" && h.value == "HEAD");
                request_path.clone_from(&path.value);
                witness
                    .requests
                    .lock()
                    .expect("request list")
                    .push(path.value.as_bytes().to_vec());
                record_wire_fields(&mut wire_fields, &raw, &witness.h2_fields);
                if headers
                    .iter()
                    .any(|h| h.name == "expect" && h.value == "100-continue")
                {
                    for code in ["103", "100"] {
                        server
                            .send_headers(stream_id, vec![Header::new(":status", code)], false)
                            .await
                            .expect("informational response");
                    }
                }
            }
            Event::BodyChunk { bytes, .. } => {
                witness
                    .h2_body_octets
                    .fetch_add(bytes.len(), Ordering::Release);
                body.extend_from_slice(&bytes);
            }
            Event::Trailers { raw, .. } => {
                record_wire_fields(&mut wire_fields, &raw, &witness.h2_trailers);
            }
            Event::End {
                stream_id,
                outcome: StreamEnd::Complete,
            } => break stream_id,
            _ => {}
        }
    };
    let (tls, _, _) = server.into_parts();
    if let Some(case) = request_path.strip_prefix("/http10/") {
        serve_h2_completion(tls, stream_id, case, witness).await;
        return;
    }
    write_h2_origin_response(tls, stream_id, &request_path, head_request, body.len()).await;
    if !head_request && request_path != "/empty" {
        witness.uploads.lock().expect("upload list").push(body);
    }
}

async fn write_h2_origin_response(
    mut tls: Client,
    stream_id: u32,
    request_path: &str,
    head_request: bool,
    upload_len: usize,
) {
    // The peer's native text-valued Header cannot express these opaque octets.
    let mut encoder = veilway_hpack::Encoder::new();
    let empty_response = request_path == "/empty";
    if head_request || empty_response {
        let fields = if empty_response {
            vec![(b":status".as_slice(), b"204".as_slice())]
        } else {
            vec![
                (b":status".as_slice(), b"200".as_slice()),
                (b"content-length", b"42"),
            ]
        };
        let head = Frame::Headers(HeadersFrame::new(
            stream_id,
            Bytes::from(encoder.encode(fields)),
            true,
            true,
        ));
        tls.write_all(encode(&head).expect("wire frame").bytes())
            .await
            .expect("empty response");
        tls.flush().await.expect("flush empty response");
        return;
    }
    let grpc = request_path.starts_with("/rpc?");
    let (response, length) = if grpc {
        (b"\x00\x00\x00\x00\x02OK".as_slice(), b"7".as_slice())
    } else {
        (b"OK".as_slice(), b"2".as_slice())
    };
    let mut fields = vec![
        (b":status".as_slice(), b"200".as_slice()),
        (b"content-length", length),
        (b"x-opaque", b"\xe9"),
        (b"x-utf8", b"\xc3\xa9"),
    ];
    if grpc {
        fields.push((b"content-type", b"application/grpc"));
    }
    let head = encoder.encode(fields);
    let size = upload_len.to_string();
    let mut trailers = vec![
        (b"x-upload-size".as_slice(), size.as_bytes()),
        (b"x-opaque-trailer", b"\xe9"),
        (b"grpc-status", b"0"),
    ];
    if grpc {
        trailers.push((b"proxy-authentication-info", b"hop-local"));
    }
    let trailers = encoder.encode(trailers);
    for frame in [
        Frame::Headers(HeadersFrame::new(stream_id, Bytes::from(head), false, true)),
        Frame::Data(DataFrame::new(
            stream_id,
            Bytes::from_static(response),
            false,
        )),
        Frame::Headers(HeadersFrame::new(
            stream_id,
            Bytes::from(trailers),
            true,
            true,
        )),
    ] {
        tls.write_all(encode(&frame).expect("wire frame").bytes())
            .await
            .expect("origin response");
    }
    tls.flush().await.expect("origin response flush");
}

async fn serve_h2_completion(mut tls: Client, stream_id: u32, case: &str, witness: &Origin) {
    let mut encoder = veilway_hpack::Encoder::new();
    let mut fields = vec![
        (b":status".as_slice(), b"200".as_slice()),
        (b"content-type", b"text/event-stream"),
    ];
    let body = if case.starts_with("fixed-") {
        fields.push((b"content-length", b"6"));
        b"abcdef".as_slice()
    } else if case.starts_with("zero-") {
        fields.push((b"content-length", b"0"));
        b"".as_slice()
    } else if case == "unknown-over-limit" {
        b"abcdef".as_slice()
    } else {
        b"abc".as_slice()
    };
    let head = Frame::Headers(HeadersFrame::new(
        stream_id,
        Bytes::from(encoder.encode(fields)),
        false,
        true,
    ));
    tls.write_all(encode(&head).expect("wire head").bytes())
        .await
        .expect("open response");
    if !body.is_empty() {
        let data = Frame::Data(DataFrame::new(stream_id, Bytes::from_static(body), false));
        tls.write_all(encode(&data).expect("wire DATA").bytes())
            .await
            .expect("response DATA without END_STREAM");
    }
    tls.flush().await.expect("flush open response");
    witness.h2_response_ready.store(true, Ordering::Release);
    let cx = asupersync::Cx::current().expect("lab context");
    while !witness.h2_release_response.load(Ordering::Acquire) {
        sleep(cx.now(), Duration::from_millis(1)).await;
    }
    if case.ends_with("-end") {
        let trailers = encoder.encode([(b"x-complete".as_slice(), b"yes".as_slice())]);
        let end = Frame::Headers(HeadersFrame::new(
            stream_id,
            Bytes::from(trailers),
            true,
            true,
        ));
        tls.write_all(encode(&end).expect("wire trailers").bytes())
            .await
            .expect("successful END_STREAM with trailers");
        tls.flush().await.expect("flush trailers");
    }
    tls.shutdown().await.expect("close upstream connection");
}

fn record_wire_fields(
    decoder: &mut veilway_hpack::Decoder<'_>,
    raw: &HeaderBlock,
    witness: &Mutex<Fields>,
) {
    // The proxy emits unpadded HEADERS without priority. Read their HPACK
    // payload directly so the peer's text header representation is irrelevant.
    let payload: Vec<_> = raw
        .frames()
        .iter()
        .flat_map(|frame| frame.payload().iter().copied())
        .collect();
    let mut fields = witness.lock().expect("HTTP/2 peer fields");
    for (name, value) in decoder.decode(&payload).expect("exact HPACK fields") {
        fields.push(name, value);
    }
}

async fn serve_origin(cx: &asupersync::Cx, witness: &Origin, tls: &mut TlsStream<NetStream>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        if tls.read(&mut b).await.unwrap_or(0) == 0 {
            return;
        }
        witness.head_octets.fetch_add(1, Ordering::Relaxed);
        head.extend(b);
    }
    let sse = head.starts_with(b"GET /events ");
    let large_head = head.starts_with(b"GET /large-head ");
    let large_trailer = head.starts_with(b"GET /large-trailer ");
    let opaque = head.starts_with(b"GET /opaque ");
    let upload = head.starts_with(b"PUT /upload");
    let continue_upload = head.starts_with(b"PUT /upload-continue ");
    witness.requests.lock().expect("requests").push(head);
    if continue_upload {
        tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .expect("interim response");
        tls.flush().await.expect("flush interim");
    }
    if upload {
        let mut wire = Vec::new();
        while !wire.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            if tls.read(&mut b).await.unwrap_or(0) == 0 {
                return;
            }
            wire.extend(b);
        }
        witness.uploads.lock().expect("uploads").push(wire);
    }
    if continue_upload {
        tls.write_all(b"HTTP/1.1 200 OK\r\nConnection: x-drop, close\r\nTransfer-Encoding: chunked\r\nTrailer: grpc-status, x-drop\r\n\r\n2\r\nOK\r\n0\r\ngrpc-status: 0\r\nx-drop: no\r\n\r\n")
            .await.expect("reply with trailers");
    } else if large_head {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nX-Large: {}\r\nContent-Length: 0\r\n\r\n",
            "a".repeat(1100)
        );
        tls.write_all(reply.as_bytes())
            .await
            .expect("large response");
    } else if large_trailer {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\nx-large: {}\r\n\r\n",
            "a".repeat(1100)
        );
        tls.write_all(reply.as_bytes())
            .await
            .expect("large trailer");
    } else if opaque {
        tls.write_all(b"HTTP/1.1 200 OK\r\nX-Opaque: \t\xe9\t \r\nX-Utf8: \xc3\xa9\r\nContent-Length: 0\r\n\r\n").await.expect("opaque response");
    } else if sse {
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\ndata: a\n\n\r\n").await.expect("first event");
        tls.flush().await.expect("flush first event");
        while !witness.first_event_seen.load(Ordering::Acquire) {
            sleep(cx.now(), Duration::from_millis(1)).await;
        }
        tls.write_all(b"9\r\ndata: b\n\n\r\n0\r\n\r\n")
            .await
            .expect("second event");
    } else {
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await
            .expect("reply");
    }
    tls.shutdown().await.expect("origin shutdown");
}

fn proxy_context(
    enabled: bool,
    capture: Option<CaptureHandle>,
    clearance_capture: Option<ManualCapture>,
    proxy_pki: &LabPki,
    origin_pki: &LabPki,
    net: &VirtualNet,
    clock: teapot_engine::clock::SharedClock,
) -> (ConnContext<NoResolver, VirtualNet>, Intercept) {
    let mut scope = Scope::default();
    scope
        .add(ScopeEntry::parse(HOST).expect("scope"))
        .expect("add scope");
    let intercept = Intercept::load(
        &InterceptConfig {
            rules: vec![InterceptRule::new(
                "pause-post",
                Some("method:POST"),
                Direction::Request,
            )],
            ..InterceptConfig::default()
        },
        ScopeSnapshot::new(scope),
        clock.clone(),
        None,
    );
    let mut ctx = ConnContext {
        capture,
        clearance_capture,
        minter: Arc::new(MinterSlot::new(proxy_pki.minter())),
        interception: Arc::new(Interception::default().with_http2(enabled.then(|| Limits {
            max_header_list_bytes: 1024,
            max_resets_per_second: 2,
            ..Limits::default()
        }))),
        ..ConnContext::new(
            clock.clone(),
            Arc::new(NoResolver),
            Arc::new(net.clone()),
            ConnSettings::new(TIMEOUT, TIMEOUT),
        )
    };
    let mut parts = RelayParts::new(Arc::clone(&ctx.gate), vec![addr(PROXY)]);
    parts.tls = Some(
        UpstreamTls::new(
            clock,
            &TrustSettings::only(vec![origin_pki.root().cert_der().to_vec()]),
        )
        .expect("origin trust"),
    );
    ctx = ctx.with_relay(parts);
    ctx.streaming.limits.buffer_limit = 4;
    ctx.streaming.stages = Stages::new(vec![(StageSlot::Intercept, Arc::new(intercept.stage()))]);
    (ctx, intercept)
}

pub fn run<F, Fut>(enabled: bool, capture: Option<CaptureHandle>, scenario: F) -> Arc<Origin>
where
    F: FnOnce(Client, Intercept, Arc<Origin>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_with_origin(enabled, capture, false, scenario)
}

#[allow(
    clippy::too_many_lines,
    reason = "the same fixture serves both upstream protocols"
)]
fn run_with_origin<F, Fut>(
    enabled: bool,
    capture: Option<CaptureHandle>,
    h2_origin: bool,
    scenario: F,
) -> Arc<Origin>
where
    F: FnOnce(Client, Intercept, Arc<Origin>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_with_versions(enabled, capture, h2_origin, false, scenario)
}

#[allow(
    clippy::too_many_lines,
    reason = "one fixture serves both protocol combinations"
)]
pub fn run_with_versions<F, Fut>(
    enabled: bool,
    capture: Option<CaptureHandle>,
    h2_origin: bool,
    h1_client: bool,
    scenario: F,
) -> Arc<Origin>
where
    F: FnOnce(Client, Intercept, Arc<Origin>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_with_versions_and_clearance(enabled, capture, h2_origin, h1_client, None, scenario)
}

#[allow(
    clippy::too_many_lines,
    reason = "one fixture serves both protocol combinations"
)]
fn run_with_versions_and_clearance<F, Fut>(
    enabled: bool,
    capture: Option<CaptureHandle>,
    h2_origin: bool,
    h1_client: bool,
    clearance_capture: Option<ManualCapture>,
    scenario: F,
) -> Arc<Origin>
where
    F: FnOnce(Client, Intercept, Arc<Origin>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let origin = Arc::new(Origin::default());
    let upstream = Arc::clone(&origin);
    let run = Lab::new("h2-client")
        .workers(2)
        .run(77, move |cx| async move {
            let net = VirtualNet::new();
            let clock = LabClock::default().shared();
            let proxy_pki = LabPki::new(7, clock.clone()).expect("proxy PKI");
            let origin_pki = LabPki::new(8, clock.clone()).expect("origin PKI");
            let mut origin_config = origin_pki
                .server_config(HOST, Variant::Valid)
                .expect("origin TLS configuration");
            if h2_origin {
                origin_config.alpn_protocols = vec![HTTP_2.to_vec()];
            }
            let accept = asupersync::tls::TlsAcceptor::new(origin_config);
            let origin_clock = clock.clone();
            let witness = Arc::clone(&upstream);
            net.peer(
                addr(ORIGIN),
                Peer::handler(move |cx, conn| {
                    let origin_clock = origin_clock.clone();
                    let accept = accept.clone();
                    let witness = Arc::clone(&witness);
                    async move {
                        let mut tls = accept.accept(conn.stream).await.expect("origin TLS");
                        if h2_origin {
                            serve_h2_origin(&witness, tls, origin_clock).await;
                        } else {
                            serve_origin(&cx, &witness, &mut tls).await;
                        }
                    }
                }),
            );
            let peers = net.start(&cx).expect("start peers");
            let listener = net.listen(addr(PROXY));
            let (ctx, intercept) = proxy_context(
                enabled,
                capture,
                clearance_capture,
                &proxy_pki,
                &origin_pki,
                &net,
                clock,
            );
            let shutdown = ShutdownController::new();
            let mut stopped = shutdown.subscribe();
            let mut server = cx
                .spawn(move |scx| async move {
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        Arc::new(ctx),
                        ServeConfig {
                            max_connections: 4,
                            shutdown_grace: TIMEOUT,
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { stopped.wait().await },
                    )
                    .await
                })
                .expect("spawn listener");
            let mut client = net.client(addr(PROXY)).expect("proxy socket");
            client
                .write_all(
                    format!("CONNECT {ORIGIN} HTTP/1.1\r\nHost: {ORIGIN}\r\n\r\n").as_bytes(),
                )
                .await
                .expect("CONNECT");
            let mut established = [0; ESTABLISHED.len()];
            client
                .read_exact(&mut established)
                .await
                .expect("CONNECT reply");
            assert_eq!(&established, ESTABLISHED);
            let mut tls = proxy_pki.client_config().expect("client roots");
            tls.alpn_protocols = if h1_client {
                vec![HTTP_1_1.to_vec()]
            } else {
                vec![HTTP_2.to_vec(), HTTP_1_1.to_vec()]
            };
            let client = TlsConnector::new(tls)
                .connect(HOST, client)
                .await
                .expect("intercepted TLS");
            scenario(client, intercept, upstream).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            assert!(
                server
                    .join(&cx)
                    .await
                    .expect("listener task")
                    .expect("listener report")
                    .quiescent
            );
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent);
    origin
}

pub fn h2(client: Client) -> Driver<Client> {
    assert_eq!(client.alpn_protocol(), Some(HTTP_2));
    Driver::client(
        client,
        Limits::default(),
        LabClock::default().shared(),
        NoopRecorder,
        AllowAll,
    )
}

async fn next(driver: &mut Driver<Client>) -> Event {
    driver
        .next_event_before(Some((TIMEOUT, DeadlineKind::Body)))
        .await
        .expect("event")
        .expect("connected")
}

pub fn capture_store() -> (tempfile::TempDir, Acquired, ProjectDir, CaptureSupervisor) {
    let dir = tempfile::tempdir().expect("store directory");
    let project = ProjectDir::new(dir.path());
    let acquired = project.acquire("h2-client-lab").expect("acquire");
    let store = CaptureSupervisor::start(
        SupervisorParts {
            dir: project.clone(),
            writer: WriterConfig::default(),
            blobs: BlobConfig::default(),
            budget: BudgetConfig::default(),
            probes: Arc::new(SystemProbes),
            clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("capture supervisor");
    (dir, acquired, project, store)
}

#[test]
fn private_capture_capability_is_absent_from_h2_origin_and_stored_flow() {
    let (_dir, _acquired, project, store) = capture_store();
    let base = ManualCapture::new(
        Clearances::memory(SystemClock::shared()),
        &ChallengeConfig::default(),
    )
    .expect("capture config");
    let (armed, capability) = base.arm(Duration::ZERO).expect("arm capture");
    let capability = capability.header_value().to_owned();
    let request_capability = capability.clone();
    let origin = run_with_versions_and_clearance(
        true,
        Some(store.handle()),
        true,
        false,
        Some(armed),
        move |client, _, _| async move {
            let mut driver = h2(client);
            driver.handshake().await.expect("handshake");
            let mut request = headers("GET", "/capture-strip");
            request.push(Header::new("x-teapot-capture", request_capability));
            let stream = driver.open_stream(request, true).await.expect("request");
            loop {
                match next(&mut driver).await {
                    Event::End { stream_id, outcome } if stream_id == stream => {
                        assert_eq!(outcome, StreamEnd::Complete);
                        break;
                    }
                    Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                    _ => {}
                }
            }
        },
    );
    let origin_fields = origin.h2_fields.lock().expect("origin H2 fields");
    assert!(!origin_fields.contains(b"x-teapot-capture"));
    assert!(origin_fields.iter().all(|header| {
        !header
            .value()
            .windows(capability.len())
            .any(|window| window == capability.as_bytes())
    }));
    drop(origin_fields);

    store.shutdown().expect("capture committed");
    let flows = stored(&project, true);
    assert_eq!(flows.len(), 1);
    let request = &flows[0].request;
    assert!(!request.headers.contains(b"x-teapot-capture"));
    assert!(
        !request
            .raw_head
            .as_bytes()
            .windows(capability.len())
            .any(|window| window == capability.as_bytes())
    );
}

#[test]
fn multiplexes_twenty_streams_with_one_paused_and_records_both_legs() {
    let (_dir, _acquired, project, store) = capture_store();
    let origin = run(
        true,
        Some(store.handle()),
        |client, intercept, origin| async move {
            let mut driver = h2(client);
            driver.handshake().await.expect("handshake");
            let mut banned = headers("GET", "/banned");
            banned.push(Header::new("connection", "close"));
            let bad = driver
                .open_stream(banned, true)
                .await
                .expect("send invalid header");
            let mut wrong = headers("GET", "/wrong");
            wrong[2] = Header::new(":authority", format!("{HOST}:8443"));
            let wrong = driver
                .open_stream(wrong, true)
                .await
                .expect("send wrong authority");
            let held = driver
                .open_stream(headers("POST", "/paused"), true)
                .await
                .expect("POST");
            let mut ids = BTreeSet::new();
            for i in 0..19 {
                let mut request = headers("GET", &format!("/request/{i}"));
                request.push(Header::new("cookie", "a=1"));
                request.push(Header::new("cookie", "b=2"));
                ids.insert(driver.open_stream(request, true).await.expect("GET"));
            }
            let mut bodies: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let mut resets = BTreeSet::new();
            while !ids.is_empty() || resets.len() != 2 {
                match next(&mut driver).await {
                    Event::BodyChunk { stream_id, bytes } => bodies
                        .entry(stream_id)
                        .or_default()
                        .extend_from_slice(&bytes),
                    Event::End {
                        stream_id,
                        outcome: StreamEnd::Complete,
                    } => {
                        assert!(ids.remove(&stream_id));
                        assert_eq!(bodies[&stream_id], b"OK");
                    }
                    Event::End {
                        stream_id,
                        outcome: StreamEnd::Interrupted { .. },
                    } => {
                        assert!(
                            [bad, wrong].contains(&stream_id),
                            "unexpected reset {stream_id}"
                        );
                        resets.insert(stream_id);
                    }
                    Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                    _ => {}
                }
            }
            assert_eq!(origin.requests.lock().expect("upstream count").len(), 19);
            let holds = intercept.queue().list();
            assert_eq!(holds.len(), 1);
            assert_eq!(holds[0].target.as_deref(), Some("/paused"));
            intercept
                .queue()
                .resume(holds[0].id, Decision::Forward)
                .expect("forward held stream");
            loop {
                match next(&mut driver).await {
                    Event::End {
                        stream_id,
                        outcome: StreamEnd::Complete,
                    } if stream_id == held => break,
                    Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                    _ => {}
                }
            }
        },
    );
    translated_requests(&origin);
    store.shutdown().expect("capture committed");
    captured_flows(&project);
}

fn translated_requests(origin: &Origin) {
    assert!(
        origin
            .requests
            .lock()
            .expect("requests")
            .iter()
            .map(|head| std::str::from_utf8(head).expect("ASCII requests"))
            .filter(|head| head.starts_with("GET "))
            .all(|head| {
                head.contains(" HTTP/1.1\r\n") && head.contains("\r\ncookie: a=1; b=2\r\n")
            })
    );
}

pub fn stored(project: &ProjectDir, h2_client: bool) -> Vec<teapot_core::flow::Flow> {
    let db = open_read(project).expect("open store");
    let mut query = db
        .prepare(
            "SELECT id FROM flows WHERE (h2_stream IS NOT NULL) = ?1 \
             AND method IS NOT 'CONNECT' ORDER BY id",
        )
        .expect("flow ids");
    let reader = FlowReader::open(project).expect("reader");
    query
        .query_map([h2_client], |row| row.get::<_, i64>(0))
        .expect("records")
        .map(|id| {
            reader
                .get(FlowId(u64::try_from(id.expect("id")).expect("positive id")))
                .expect("get")
                .expect("flow")
        })
        .collect()
}

#[test]
fn response_field_limits_settle_only_the_affected_stream() {
    let (_dir, _acquired, project, store) = capture_store();
    run(true, Some(store.handle()), |client, _, _| async move {
        let mut driver = h2(client);
        driver.handshake().await.expect("handshake");
        let mut waiting = BTreeMap::new();
        for path in ["/large-head", "/large-trailer", "/sibling"] {
            let id = driver
                .open_stream(headers("GET", path), true)
                .await
                .expect("open");
            waiting.insert(id, path);
        }
        while !waiting.is_empty() {
            match next(&mut driver).await {
                Event::End { stream_id, outcome } => {
                    let path = waiting.remove(&stream_id).expect("one terminal event");
                    if path == "/sibling" {
                        assert_eq!(outcome, StreamEnd::Complete);
                    } else {
                        assert!(
                            matches!(
                                outcome,
                                StreamEnd::Interrupted {
                                    code: Some(ErrorCode::InternalError),
                                    ..
                                }
                            ),
                            "{path}: {outcome:?}"
                        );
                    }
                }
                Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                _ => {}
            }
        }
    });
    store.shutdown().expect("commit capture");
    let flows = stored(&project, true);
    assert_eq!(flows.len(), 3);
    for flow in flows {
        match flow.request.line.as_ref().expect("line").target.as_bytes() {
            b"/sibling" => assert_eq!(flow.state, FlowState::Complete),
            b"/large-head" => {
                assert_ne!(flow.state, FlowState::Complete);
                assert!(flow.response_sent.is_none());
            }
            b"/large-trailer" => {
                assert_ne!(flow.state, FlowState::Complete);
                assert!(
                    flow.response_sent
                        .expect("head was sent")
                        .trailers
                        .is_none()
                );
            }
            path => panic!("unexpected path {path:?}"),
        }
    }
}

#[test]
fn uploads_with_declared_lengths_preserve_trailers_and_delivery() {
    let (_dir, _acquired, project, store) = capture_store();
    let origin = run(true, Some(store.handle()), |client, _, _| async move {
        let mut driver = h2(client);
        driver.handshake().await.expect("handshake");
        for (path, body) in [("/upload-buffer", "abc"), ("/upload-stream", "abcdef")] {
            let mut request = headers("PUT", path);
            request.push(Header::new("content-length", body.len().to_string()));
            let id = driver.open_stream(request, false).await.expect("open");
            driver
                .send_data(id, Bytes::copy_from_slice(body.as_bytes()), false)
                .await
                .expect("upload");
            driver
                .send_trailers(id, vec![Header::new("x-finish", "sent")])
                .await
                .expect("trailer");
            loop {
                match next(&mut driver).await {
                    Event::End { stream_id, outcome } => {
                        assert_eq!(stream_id, id);
                        assert_eq!(outcome, StreamEnd::Complete);
                        break;
                    }
                    Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                    _ => {}
                }
            }
        }
    });
    assert_eq!(
        *origin.uploads.lock().expect("uploads"),
        [
            b"3\r\nabc\r\n0\r\nx-finish: sent\r\n\r\n".as_slice(),
            b"6\r\nabcdef\r\n0\r\nx-finish: sent\r\n\r\n".as_slice(),
        ]
    );
    store.shutdown().expect("commit capture");
    let flows = stored(&project, true);
    assert_eq!(flows.len(), 2);
    for flow in flows {
        assert_eq!(flow.state, FlowState::Complete);
        let sent = flow.request_sent.expect("upstream leg");
        assert!(flow.request.headers.contains(b"content-length"));
        assert!(!sent.headers.contains(b"content-length"));
        assert_eq!(
            sent.headers.get(b"transfer-encoding"),
            Some(b"chunked".as_slice())
        );
        let reader = FlowReader::open(&project).expect("reader");
        for (kind, message) in [
            (MessageKind::Request, flow.request),
            (MessageKind::RequestSent, sent),
        ] {
            let body = message.body.expect("body");
            let streamed = message.line.expect("line").target.as_bytes() == b"/upload-stream";
            assert_eq!(matches!(body.delivery, Delivery::Streamed { .. }), streamed);
            let expected = if streamed {
                b"abcdef".as_slice()
            } else {
                b"abc"
            };
            assert_eq!(body.observed_len, Some(expected.len() as u64));
            assert_eq!(
                reader
                    .read_body(flow.id, kind, BodyRead::default())
                    .expect("read body")
                    .expect("stored body")
                    .bytes,
                expected
            );
            assert_eq!(
                message.trailers.expect("trailer").get(b"x-finish"),
                Some(b"sent".as_slice())
            );
        }
    }
}

fn captured_flows(project: &ProjectDir) {
    let flows = stored(project, true);
    assert_eq!(flows.len(), 20);
    for flow in flows {
        assert_eq!(flow.state, FlowState::Complete);
        assert_eq!(flow.http_version, Some(FlowHttpVersion::Http2));
        assert_eq!(flow.request.raw_head.as_bytes()[3], 1);
        assert!(
            flow.request_sent
                .expect("sent upstream")
                .raw_head
                .as_bytes()
                .windows(8)
                .any(|p| p == b"HTTP/1.1")
        );
        assert!(
            flow.response
                .expect("upstream response")
                .raw_head
                .as_bytes()
                .starts_with(b"HTTP/1.1")
        );
        assert_eq!(
            flow.response_sent.expect("sent client").raw_head.as_bytes()[3],
            1
        );
    }
}

#[test]
fn adapter_and_core_share_the_peer_reset_budget() {
    let origin = run(true, None, |client, _, _| async move {
        let mut driver = h2(client);
        driver.handshake().await.expect("handshake");
        // A tunnel policy refusal is local and does not consume either slot.
        let mut wrong = headers("GET", "/policy");
        wrong[2] = Header::new(":authority", "192.0.2.20:444");
        let policy = driver
            .open_stream(wrong, true)
            .await
            .expect("policy stream");
        let mut padded = headers("GET", "/invalid-field");
        padded.push(Header::new("x-value", " value"));
        let first = driver
            .open_stream(padded.clone(), true)
            .await
            .expect("field stream");
        let mut invalid = headers("GET", "/invalid-pseudo");
        invalid.push(Header::new(":path", "/extra"));
        let second = driver
            .open_stream(invalid, true)
            .await
            .expect("pseudo stream");
        let _ = driver
            .open_stream(padded, true)
            .await
            .expect("third peer error");
        let mut reset = BTreeSet::new();
        loop {
            match next(&mut driver).await {
                Event::GoAway { code, .. } => {
                    assert_eq!(code, ErrorCode::EnhanceYourCalm);
                    break;
                }
                Event::End {
                    stream_id,
                    outcome: StreamEnd::Interrupted { code, .. },
                } => {
                    if matches!(
                        code,
                        Some(ErrorCode::ProtocolError | ErrorCode::RefusedStream)
                    ) {
                        reset.insert(stream_id);
                    }
                }
                Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                _ => {}
            }
        }
        assert_eq!(reset, BTreeSet::from([policy, first, second]));
    });
    assert_eq!(origin.head_octets.load(Ordering::Relaxed), 0);
}

/// Sends up to 20 requests for `authority`, one after the other: the first with
/// 1000 PINGs, the others with four. Returns the requests that ended and how
/// the connection did.
async fn requests_with_pings(tls: &mut Client, authority: &str) -> (u32, Option<ErrorCode>) {
    let mut start = CLIENT_PREFACE.to_vec();
    let settings = Frame::Settings(SettingsFrame::new(Vec::new()));
    start.extend(encode(&settings).expect("frame").bytes());
    tls.write_all(&start).await.expect("preface");
    let mut encoder = veilway_hpack::Encoder::new();
    let mut reader = FrameReader::new(16384);
    let ping = encode(&Frame::Ping(PingFrame::new([1; 8]))).expect("frame");
    for n in 0..20 {
        let pings = if n == 0 { 1_000 } else { 4 };
        let id = 1 + 2 * n;
        let block = encoder.encode([
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", b"/"),
        ]);
        let head = Frame::Headers(HeadersFrame::new(id, Bytes::from(block), true, true));
        let mut bytes = encode(&head).expect("frame").bytes().to_vec();
        for _ in 0..pings {
            bytes.extend(ping.bytes());
        }
        tls.write_all(&bytes).await.expect("request");
        let (mut acks, mut ended) = (0, false);
        while acks < pings || !ended {
            let read = asupersync::time::timeout(
                asupersync::Cx::current().expect("context").now(),
                TIMEOUT,
                reader.read_from(tls),
            );
            let frame = read.await.expect("in time").expect("read").expect("frame");
            match frame.frame {
                Frame::Ping(ping) if ping.ack => acks += 1,
                Frame::RstStream(reset) => ended |= reset.stream_id == id,
                Frame::Headers(head) => ended |= head.stream_id == id && head.end_stream,
                Frame::Data(data) => ended |= data.stream_id == id && data.end_stream,
                Frame::GoAway(end) => return (n, Some(end.error_code)),
                _ => {}
            }
        }
    }
    (20, None)
}

/// bn-1vpuh, cr-3b6swf: a request for a host that is not the tunnel's is
/// refused, and does not pay for the PINGs that come with it.
#[test]
fn only_requests_the_relay_takes_on_pay_for_pings() {
    run(true, None, |mut client, _, _| async move {
        let (requests, end) = requests_with_pings(&mut client, HOST).await;
        assert_eq!((requests, end), (20, None));
    });
    let origin = run(true, None, |mut client, _, _| async move {
        let (requests, end) = requests_with_pings(&mut client, "other.test").await;
        assert_eq!(end, Some(ErrorCode::EnhanceYourCalm));
        assert_eq!(requests, 7, "1024 pings, and one more");
    });
    assert_eq!(origin.head_octets.load(Ordering::Relaxed), 0);
}

#[test]
fn opaque_and_utf8_octets_survive_indexing_forwarding_and_capture() {
    let (_dir, _acquired, project, store) = capture_store();
    let origin = run(true, Some(store.handle()), |mut tls, _, _| async move {
        tls.write_all(CLIENT_PREFACE).await.expect("preface");
        tls.write_all(
            encode(&Frame::Settings(SettingsFrame::new(Vec::new())))
                .expect("frame")
                .bytes(),
        )
        .await
        .expect("settings");
        let mut encoder = veilway_hpack::Encoder::new();
        let fields = [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme", b"https"),
            (b":authority", HOST.as_bytes()),
            (b":path", b"/opaque"),
            (b"x-opaque", b"\xe9"),
            (b"x-utf8", b"\xc3\xa9"),
        ];
        for stream_id in [1, 3] {
            let block = encoder.encode(fields);
            let frame =
                Frame::Headers(HeadersFrame::new(stream_id, Bytes::from(block), true, true));
            tls.write_all(encode(&frame).expect("wire frame").bytes())
                .await
                .expect("request");
        }
        let mut reader = FrameReader::new(16384);
        let mut decoder = veilway_hpack::Decoder::new();
        let mut seen = BTreeSet::new();
        let mut ended = BTreeSet::new();
        while ended.len() < 2 {
            let frame = reader
                .read_from(&mut tls)
                .await
                .expect("frame read")
                .expect("frame")
                .frame;
            match frame {
                Frame::Headers(head) => {
                    assert!(head.end_headers);
                    let fields: BTreeMap<_, _> = decoder
                        .decode(&head.header_block)
                        .expect("HPACK")
                        .into_iter()
                        .collect();
                    assert_eq!(fields[b"x-opaque".as_slice()], b"\xe9");
                    assert_eq!(fields[b"x-utf8".as_slice()], b"\xc3\xa9");
                    seen.insert(head.stream_id);
                    if head.end_stream {
                        ended.insert(head.stream_id);
                    }
                }
                Frame::Data(data) if data.end_stream => {
                    ended.insert(data.stream_id);
                }
                Frame::RstStream(rst) => panic!("reset {rst:?}"),
                Frame::GoAway(goaway) => panic!("goaway {goaway:?}"),
                _ => {}
            }
        }
        assert_eq!(seen, BTreeSet::from([1, 3]));
    });
    let requests = origin.requests.lock().expect("upstream");
    assert_eq!(requests.len(), 2);
    for head in &*requests {
        for field in [b"x-opaque: \xe9\r\n".as_slice(), b"x-utf8: \xc3\xa9\r\n"] {
            assert!(head.windows(field.len()).any(|w| w == field));
        }
    }
    drop(requests);
    store.shutdown().expect("commit capture");
    let flows = stored(&project, true);
    assert_eq!(flows.len(), 2);
    for flow in flows {
        for fields in [
            flow.request.headers,
            flow.request_sent.expect("upstream leg").headers,
            flow.response_sent.expect("client leg").headers,
        ] {
            assert_eq!(fields.get(b"x-opaque"), Some(b"\xe9".as_slice()));
            assert_eq!(fields.get(b"x-utf8"), Some(b"\xc3\xa9".as_slice()));
        }
    }
}

#[test]
fn streams_events_while_upstream_is_still_open() {
    run(true, None, |client, _intercept, origin| async move {
        let mut driver = h2(client);
        driver.handshake().await.expect("handshake");
        let stream = driver
            .open_stream(headers("GET", "/events"), true)
            .await
            .expect("GET");
        let mut events = Vec::new();
        loop {
            match next(&mut driver).await {
                Event::BodyChunk { stream_id, bytes } if stream_id == stream => {
                    events.extend_from_slice(&bytes);
                    if events == b"data: a\n\n" {
                        origin.first_event_seen.store(true, Ordering::Release);
                    }
                }
                Event::End {
                    stream_id,
                    outcome: StreamEnd::Complete,
                } if stream_id == stream => break,
                Event::ConnectionEnd(outcome) => panic!("connection ended: {outcome:?}"),
                _ => {}
            }
        }
        assert_eq!(events, b"data: a\n\ndata: b\n\n");
    });
}

#[test]
fn can_disable_h2_alpn_and_keep_http1() {
    run(false, None, |mut client, _, _| async move {
        assert_eq!(client.alpn_protocol(), Some(HTTP_1_1));
        client
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .expect("GET");
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.expect("response");
        assert!(bytes.starts_with(b"HTTP/1.1 200"));
        assert!(bytes.ends_with(b"OK"));
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the upstream and downstream wire and store assertions use one capture"
)]
fn upstream_h2_relay_preserves_data_and_trailers() {
    use asupersync::bytes::Bytes;

    let dir = tempfile::tempdir().expect("store directory");
    let project = ProjectDir::new(dir.path());
    let acquired = project.acquire("h2-upstream-relay-lab").expect("acquire");
    let store = CaptureSupervisor::start(
        SupervisorParts {
            dir: project.clone(),
            writer: WriterConfig::default(),
            blobs: BlobConfig::default(),
            budget: BudgetConfig::default(),
            probes: Arc::new(SystemProbes),
            clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("capture supervisor");
    let origin = run_with_origin(
        true,
        Some(store.handle()),
        true,
        |client, _intercept, _origin| async move {
            let mut client = h2(client);
            client.handshake().await.expect("proxy SETTINGS");
            let id = client
                .open_stream(headers("PUT", "/native-h2"), false)
                .await
                .expect("open inbound stream");
            client
                .send_data(id, Bytes::from_static(b"request body"), false)
                .await
                .expect("inbound body");
            client
                .send_trailers(id, vec![Header::new("x-client-trailer", "finished")])
                .await
                .expect("inbound trailers");
            let mut data = Vec::new();
            let mut size = None;
            while let Some(event) = client.next_event().await.expect("inbound HTTP/2 event") {
                match event {
                    Event::Head {
                        stream_id, headers, ..
                    } if stream_id == id => {
                        assert!(
                            headers
                                .iter()
                                .any(|h| h.name == ":status" && h.value == "200"),
                            "{headers:?}"
                        );
                    }
                    Event::BodyChunk { stream_id, bytes } if stream_id == id => {
                        data.extend_from_slice(&bytes);
                    }
                    Event::Trailers {
                        stream_id, headers, ..
                    } if stream_id == id => {
                        size = headers
                            .into_iter()
                            .find(|h| h.name == "x-upload-size")
                            .map(|h| h.value);
                    }
                    Event::End { stream_id, outcome } if stream_id == id => {
                        assert_eq!(outcome, StreamEnd::Complete);
                        break;
                    }
                    _ => {}
                }
            }
            assert_eq!(data, b"OK");
            assert_eq!(size.as_deref(), Some("12"));
        },
    );
    assert_eq!(
        *origin.requests.lock().expect("origin requests"),
        vec![b"/native-h2".to_vec()]
    );
    assert_eq!(
        *origin.uploads.lock().expect("origin upload"),
        vec![b"request body".to_vec()]
    );
    assert_eq!(
        origin
            .h2_trailers
            .lock()
            .expect("origin trailers")
            .get(b"x-client-trailer"),
        Some(b"finished".as_slice())
    );
    store.shutdown().expect("capture committed");
    let reader = FlowReader::open(&project).expect("reader");
    let flow = reader
        .get(FlowId(1))
        .expect("get flow")
        .expect("captured flow");
    assert_eq!(flow.state, FlowState::Complete);
    assert_eq!(flow.h2_stream, Some(1));
    assert_eq!(
        flow.connection
            .server_tls
            .expect("upstream TLS")
            .facts
            .alpn
            .expect("ALPN")
            .as_bytes(),
        b"h2"
    );
    assert!(
        flow.annotations
            .tags
            .iter()
            .any(|tag| tag == "upstream-h2-stream:1")
    );
    assert_eq!(
        flow.request_sent
            .expect("upstream request")
            .raw_head
            .as_bytes()[3],
        1
    );
    let response = flow.response.expect("upstream response");
    assert_eq!(response.raw_head.as_bytes()[3], 1);
    for message in [response, flow.response_sent.expect("client response")] {
        assert_eq!(message.headers.get(b"x-opaque"), Some(b"\xe9".as_slice()));
        assert_eq!(message.headers.get(b"x-utf8"), Some(b"\xc3\xa9".as_slice()));
        let trailers = message.trailers.expect("response trailers");
        assert_eq!(trailers.get(b"x-opaque-trailer"), Some(b"\xe9".as_slice()));
    }
}
