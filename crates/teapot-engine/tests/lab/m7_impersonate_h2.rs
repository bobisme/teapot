//! bn-2xtfq: the impersonate backend offers the profile's ALPN (`h2` first)
//! and the captured flow records the protocol the server chose.

#![cfg(feature = "impersonate")]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, StreamOwned};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{ConnectionFacts, Destination, Scheme, WireBytes};
use teapot_core::session::{Secret, TransportGeneration};
use teapot_engine::allocator::Allocator;
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clearance::{AlpnOffer, CapturedClearance, Clearances, ConfiguredEgress};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::h2::driver::Limits;
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings};
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::dial::TcpDialer;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::upstream::Upstream;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_store::writer::WriterConfig;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{HOST, on_runtime, replay_request, tcp_replay_client, unbound};

const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(5),
    body_idle: Duration::from_secs(5),
};

/// The origin's HTTP/2 stream and connection windows.
const WINDOW: u32 = 16 * 1024 * 1024;

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame length");
    let mut frame = len.to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// What the lab origin saw of its one request.
struct Seen {
    /// The `ClientHello`'s ALPN list, in offered order.
    offered: Vec<Vec<u8>>,
    /// HTTP/2: the request's decoded header block, in order.
    headers: Vec<(String, String)>,
    /// HTTP/2: the request's DATA bytes, up to `END_STREAM`.
    body: Vec<u8>,
}

impl Seen {
    fn field(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// The header block of a HEADERS frame's payload (padding and priority off).
fn header_block(flags: u8, payload: &[u8]) -> &[u8] {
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
    &block[..block.len() - pad]
}

/// The HTTP/2 side of [`origin`]: reads the one request into `seen` and
/// answers `ok` on its stream, then GOAWAY.
fn serve_h2(tls: &mut (impl Read + Write), seen: &mut Seen) {
    let mut preface = [0_u8; 24];
    tls.read_exact(&mut preface).expect("HTTP/2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // INITIAL_WINDOW_SIZE and a connection window of 16 MiB: a
    // request body of a few MiB needs no WINDOW_UPDATE from here.
    let mut settings = 4_u16.to_be_bytes().to_vec();
    settings.extend_from_slice(&WINDOW.to_be_bytes());
    tls.write_all(&h2_frame(4, 0, 0, &settings))
        .expect("SETTINGS");
    tls.write_all(&h2_frame(8, 0, 0, &(WINDOW - 65_535).to_be_bytes()))
        .expect("connection WINDOW_UPDATE");
    let mut decoder = asupersync::http::h2::HpackDecoder::new();
    let mut request_stream = None;
    // Up to the request's END_STREAM, on HEADERS or on DATA.
    let stream_id = loop {
        let mut header = [0_u8; 9];
        tls.read_exact(&mut header).expect("frame header");
        let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
            .expect("frame length");
        let mut payload = vec![0_u8; len];
        tls.read_exact(&mut payload).expect("frame payload");
        let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let flags = header[4];
        match header[3] {
            4 if flags & 1 == 0 => {
                tls.write_all(&h2_frame(4, 1, 0, &[]))
                    .expect("SETTINGS ACK");
            }
            1 => {
                assert_ne!(flags & 0x4, 0, "one HEADERS frame carries the block");
                assert!(
                    request_stream.is_none(),
                    "request trailers reached the origin"
                );
                let mut block =
                    asupersync::bytes::Bytes::copy_from_slice(header_block(flags, &payload));
                seen.headers = decoder
                    .decode(&mut block)
                    .expect("HPACK block")
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect();
                request_stream = Some(id);
                if flags & 0x1 != 0 {
                    break id;
                }
            }
            0 if Some(id) == request_stream => {
                let data = if flags & 0x8 == 0 {
                    &payload[..]
                } else {
                    let pad = usize::from(payload[0]);
                    &payload[1..payload.len() - pad]
                };
                seen.body.extend_from_slice(data);
                if flags & 0x1 != 0 {
                    break id;
                }
            }
            _ => {}
        }
    };
    tls.write_all(&h2_frame(1, 0x4, stream_id, &[0x88]))
        .expect("response HEADERS");
    tls.write_all(&h2_frame(0, 0x1, stream_id, b"ok"))
        .expect("response DATA");
    let mut goaway = stream_id.to_be_bytes().to_vec();
    goaway.extend_from_slice(&[0, 0, 0, 0]);
    tls.write_all(&h2_frame(7, 0, 0, &goaway)).expect("GOAWAY");
}

/// One loopback TLS origin for `HOST` that selects from `alpn` and answers
/// `ok` over HTTP/2 or HTTP/1.1. It returns what it saw of the request.
fn origin(alpn: &'static [u8]) -> (SocketAddr, thread::JoinHandle<Seen>) {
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
    let server = Arc::new(server);
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback origin");
    let address = listener.local_addr().expect("origin address");
    let peer = thread::spawn(move || {
        let (stream, remote) = listener.accept().expect("one checked connection");
        assert!(remote.ip().is_loopback());
        let mut stream = bounded_within(stream, Duration::from_secs(5));
        let mut acceptor = rustls::server::Acceptor::default();
        let accepted = loop {
            acceptor.read_tls(&mut stream).expect("read ClientHello");
            if let Some(accepted) = acceptor.accept().map_err(|(e, _)| e).expect("ClientHello") {
                break accepted;
            }
        };
        let offered = accepted
            .client_hello()
            .alpn()
            .map_or_else(Vec::new, |ids| ids.map(<[u8]>::to_vec).collect());
        let connection = accepted
            .into_connection(server)
            .map_err(|(e, _)| e)
            .expect("TLS connection");
        let mut tls = StreamOwned::new(connection, stream);
        let mut seen = Seen {
            offered,
            headers: Vec::new(),
            body: Vec::new(),
        };
        if alpn == b"h2" {
            serve_h2(&mut tls, &mut seen);
        } else {
            let mut head = Vec::new();
            let mut piece = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = tls.read(&mut piece).expect("request head");
                assert_ne!(read, 0, "request head ended early");
                head.extend_from_slice(&piece[..read]);
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("HTTP/1 response");
        }
        tls.flush().expect("flush response");
        // Close after the client: unread client frames would reset the
        // connection under the response. The bounded socket ends this.
        let mut rest = [0_u8; 1024];
        while matches!(tls.read(&mut rest), Ok(count) if count > 0) {}
        seen
    });
    (address, peer)
}

fn impersonate_choice() -> Arc<BackendChoice> {
    let config = Config::parse_with(
        std::path::Path::new("config.toml"),
        &format!("[upstream.backend]\n\"{HOST}\" = \"impersonate\""),
        SECTIONS,
    )
    .expect("backend config");
    let rules = config
        .section::<Upstream>()
        .expect("upstream section")
        .rules()
        .expect("backend rules");
    Arc::new(BackendChoice::new(rules))
}

/// Sends one GET to the origin through the impersonate backend with capture
/// on, relayed or replayed, and returns the stored flow's connection facts.
#[allow(
    clippy::too_many_lines,
    reason = "one capture, gate and backend fixture"
)]
fn captured(address: SocketAddr, relayed: bool) -> ConnectionFacts {
    let dir = tempfile::tempdir().expect("capture directory");
    let project = ProjectDir::new(dir.path());
    let acquired = project.acquire("impersonate-h2").expect("project lock");
    let capture = CaptureSupervisor::start(
        SupervisorParts {
            dir: project.clone(),
            writer: WriterConfig::default(),
            blobs: BlobConfig::default(),
            budget: BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
                ..BudgetConfig::default()
            },
            probes: Arc::new(SystemProbes),
            clock: Arc::new(time::OffsetDateTime::now_utc),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("capture start");

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut scope = teapot_core::scope::Scope::default();
    scope
        .add(teapot_core::scope::ScopeEntry::parse(HOST).expect("scope entry"))
        .expect("scope add");
    gate.scope().replace(scope);
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let mut parts = RelayParts::new(Arc::clone(&gate), Vec::new());
    parts.backends = impersonate_choice();
    parts.impersonate = Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"));
    parts.tls = Some(UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("trust"));
    parts.insecure = InsecurePolicy::everywhere();
    if relayed {
        let net = Arc::new(VirtualNet::new());
        let inbound = net.listen("127.0.0.1:18092".parse().expect("virtual listener"));
        let mut ctx =
            ConnContext::new(clock, resolver, Arc::clone(&net), settings).with_relay(parts);
        ctx.capture = Some(capture.handle());
        let request = format!(
            "GET https://{HOST}:{port}/relayed HTTP/1.1\r\nHost: {HOST}:{port}\r\nUser-Agent: {FIREFOX_UA}\r\nConnection: close\r\n\r\n",
            port = address.port(),
        );
        let response = on_runtime(move |cx| async move {
            let peers = net.start(&cx).expect("virtual network");
            let mut client = net.client(inbound.addr()).expect("virtual client");
            let (server, _) = inbound.accept().await.expect("accept proxy client");
            let mut relay_task = cx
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
            client
                .write_all(request.as_bytes())
                .await
                .expect("client write");
            let mut response = Vec::new();
            client
                .read_to_end(&mut response)
                .await
                .expect("client read");
            relay_task.join(&cx).await.expect("relay ends");
            peers.stop(&cx).await;
            response
        });
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
        assert!(response.ends_with(b"ok"), "{response:?}");
    } else {
        let connector = parts.connector(&clock, &resolver, &Arc::new(TcpDialer), &settings);
        let stop = StopController::new((*gate).clone(), clock.clone());
        let replay = ReplayClient::new(ReplayParts {
            connector: Arc::new(connector),
            window: Window::new((*gate).clone(), stop, clock.clone(), TIME),
            gate: (*gate).clone(),
            allocator: Allocator::off(),
            capture: Some(capture.handle()),
            bus: EventBus::new(BusConfig::default(), Counters::shared()),
            clock,
            settings: ReplaySettings::new(TIME),
        });
        let request = replay_request(address, Scheme::Https);
        let outcome = on_runtime(move |cx| async move { replay.send(&cx, &request).await })
            .expect("replayed through the impersonate backend");
        assert_eq!(outcome.hops.last().and_then(|hop| hop.status), Some(200));
    }
    capture.shutdown().expect("capture commit");
    let conn = open_read(&project).expect("capture reader");
    let facts: String = conn
        .query_row("SELECT connection FROM flows", [], |row| row.get(0))
        .expect("one flow");
    serde_json::from_str(&facts).expect("connection facts")
}

#[test]
fn the_flow_records_the_protocol_the_profile_alpn_negotiated() {
    for (selected, relayed) in [
        (&b"h2"[..], false),
        (b"http/1.1", false),
        (b"h2", true),
        (b"http/1.1", true),
    ] {
        let (address, origin) = origin(selected);
        let facts = captured(address, relayed);
        let offered = origin.join().expect("origin").offered;
        let label = format!(
            "{} {}",
            if relayed { "relayed" } else { "replayed" },
            String::from_utf8_lossy(selected)
        );
        assert_eq!(
            offered,
            [b"h2".to_vec(), b"http/1.1".to_vec()],
            "{label}: the profile's ALPN, h2 first"
        );
        assert_eq!(facts.upstream_backend, Some(UpstreamBackend::Impersonate));
        assert_eq!(
            facts
                .upstream_alpn
                .as_ref()
                .map(teapot_core::flow::WireBytes::as_bytes),
            Some(selected),
            "{label}: the flow records the negotiated protocol"
        );
    }
}

/// bn-2xtfq: a clearance carries the ALPN offer it was earned with (bn-inr9).
/// On the impersonate backend a clearance earned under `h2` is now sent with
/// the profile's offer, and one earned under `http/1.1` narrows the offer to
/// it, so neither is refused nor burnt by a hello the site did not see.
#[test]
fn an_impersonate_clearance_is_sent_with_the_offer_it_was_earned_with() {
    for (earned, selected) in [
        (AlpnOffer::H2Http1, &b"h2"[..]),
        (AlpnOffer::Http1, b"http/1.1"),
    ] {
        let (address, origin) = origin(selected);
        let clock = LabClock::default().shared();
        let gate = unbound(clock.clone());
        let backends = impersonate_choice();
        let replay = tcp_replay_client(
            clock.clone(),
            &gate,
            Arc::clone(&backends),
            ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
            address,
        );
        let clearances = Clearances::memory(clock.clone());
        clearances.bind_configured_egress(ConfiguredEgress::new(
            TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
            None,
            backends,
        ));
        clearances
            .record(
                &Destination {
                    scheme: Scheme::Https,
                    host: HOST.to_owned(),
                    port: address.port(),
                },
                CapturedClearance {
                    cookies: BTreeMap::from([(
                        "cf_clearance".to_owned(),
                        Secret::new("h2-offer-marker"),
                    )]),
                    user_agent: Secret::new(FIREFOX_UA),
                    client_hints: BTreeMap::new(),
                    earned_at: time::OffsetDateTime::UNIX_EPOCH,
                    expires_at: None,
                    alpn: earned,
                },
            )
            .expect("record clearance");
        let sender = SessionSend::new(replay, Sessions::new(clock)).with_clearances(clearances);
        let sent = on_runtime(move |cx| async move {
            sender
                .send(
                    &cx,
                    SessionRequest::new(replay_request(address, Scheme::Https), None),
                )
                .await
                .expect("the clearance is sent")
        });
        let offered = origin.join().expect("origin").offered;
        assert_eq!(
            offered,
            earned
                .protocols()
                .iter()
                .map(|id| id.to_vec())
                .collect::<Vec<_>>(),
            "{earned:?}: the hello makes the offer the clearance was earned with"
        );
        assert_eq!(
            sent.replayed.hops.last().and_then(|hop| hop.status),
            Some(200),
            "{earned:?}"
        );
    }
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

/// One proxied exchange of `request` (absolute-form `https://HOST:port`)
/// through the relay with `proxy.http2` on, so the relay plans an HTTP/2
/// leg; with `buffered` a body stage makes it hold the body whole first.
/// Returns the client's answer.
fn relay_https(peer: SocketAddr, request: Vec<u8>, buffered: bool) -> Vec<u8> {
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([peer.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18293".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = impersonate_choice();
    relay.impersonate = Some(ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"));
    relay.tls = Some(UpstreamTls::new(clock.clone(), &TrustSettings::system()).expect("trust"));
    relay.insecure = InsecurePolicy::everywhere();
    let settings = ConnSettings::new(Duration::from_secs(10), Duration::from_secs(10));
    let mut ctx = ConnContext {
        interception: Arc::new(Interception::default().with_http2(Some(Limits::default()))),
        ..ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
    }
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

/// A proxied POST head to `HOST:port` over https, its Host field the TLS
/// name and port (so the backend offers `h2`), with `framing` as its framing
/// header; the body bytes follow it as given.
fn https_post(port: u16, framing: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST https://{HOST}:{port}/upload HTTP/1.1\r\nHost: {HOST}:{port}\r\nUser-Agent: {FIREFOX_UA}\r\nContent-Type: text/plain\r\n{framing}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

/// A replayed POST of `body` to `HOST:port` over https.
fn replay_post(port: u16, body: &[u8]) -> teapot_engine::replay::Send {
    let mut send = replay_request(SocketAddr::from(([127, 0, 0, 1], port)), Scheme::Https);
    if let Message::Request {
        request,
        body: given,
    } = &mut send.message
    {
        if let Some(line) = request.line.as_mut() {
            line.method = WireBytes::from("POST");
        }
        request
            .headers
            .push("content-type", "application/octet-stream");
        *given = Some(body.to_vec());
    }
    send
}

/// About 1 MiB that no reordering or loss leaves the same.
fn mib_body() -> Vec<u8> {
    (0..1024 * 1024 + 7_u32)
        .map(|i| u8::try_from(i.wrapping_mul(31).wrapping_add(i >> 11) % 251).expect("byte"))
        .collect()
}

/// The checks a request body sent over HTTP/2 must pass: the method, the
/// whole body as DATA, no connection-specific framing header, and a
/// `content-length`, when there is one, equal to the DATA length.
fn assert_h2_body(seen: &Seen, label: &str, body: &[u8], length: Option<usize>) {
    assert_eq!(
        seen.offered,
        [b"h2".to_vec(), b"http/1.1".to_vec()],
        "{label}"
    );
    assert_eq!(seen.field(":method"), ["POST"], "{label}");
    assert!(
        seen.field("transfer-encoding").is_empty(),
        "{label}: no TE over h2"
    );
    assert!(seen.field("host").is_empty(), "{label}: :authority only");
    let expected = length.map(|n| n.to_string());
    assert_eq!(
        seen.field("content-length"),
        expected.as_deref().into_iter().collect::<Vec<_>>(),
        "{label}: content-length"
    );
    assert_eq!(seen.body.len(), body.len(), "{label}: DATA length");
    assert!(seen.body == body, "{label}: the exact body as DATA");
}

/// bn-2xtfq with bn-1x3zm: a POST body goes to an HTTP/2-only origin as
/// DATA frames. A request with a `Content-Length` keeps it, equal to the
/// DATA sent; a chunked one goes without a length and without
/// `transfer-encoding`, which HTTP/2 forbids. Replayed and relayed,
/// streamed and buffered.
#[test]
fn a_post_body_goes_to_an_h2_origin_as_data_with_a_consistent_length() {
    let big = mib_body();
    let (address, origin_seen) = origin(b"h2");
    let replay = tcp_replay_client(
        LabClock::default().shared(),
        &unbound(LabClock::default().shared()),
        impersonate_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let post = replay_post(address.port(), &big);
    let sent = on_runtime(move |cx| async move { replay.send(&cx, &post).await })
        .expect("replayed POST over h2");
    assert_eq!(sent.hops[0].status, Some(200));
    assert_h2_body(
        &origin_seen.join().expect("origin"),
        "replayed 1 MiB",
        &big,
        Some(big.len()),
    );

    let small = b"tea=sencha&cups=2";
    for buffered in [false, true] {
        let (address, origin_seen) = origin(b"h2");
        let length = format!("Content-Length: {}", small.len());
        let response = relay_https(
            address,
            https_post(address.port(), &length, small),
            buffered,
        );
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
        assert!(response.ends_with(b"ok"), "{response:?}");
        assert_h2_body(
            &origin_seen.join().expect("origin"),
            &format!("relayed length, buffered {buffered}"),
            small,
            Some(small.len()),
        );

        let (address, origin_seen) = origin(b"h2");
        let chunks = b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let response = relay_https(
            address,
            https_post(address.port(), "Transfer-Encoding: chunked", chunks),
            buffered,
        );
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
        // The relay re-frames a buffered body by its length; a streamed one
        // stays chunked and goes without one.
        assert_h2_body(
            &origin_seen.join().expect("origin"),
            &format!("relayed chunked, buffered {buffered}"),
            b"abcde",
            buffered.then_some(5),
        );
    }
}

/// bn-2xtfq (lead, from the bn-1x3zm audit): on an HTTP/2-bound request the
/// backend could carry trailers but does not send request trailers, and a
/// chunk extension has no HTTP/2 form. Both are refused before the origin
/// sees a byte, on the streamed and the buffered path, with `proxy.http2`
/// on; never dropped. The plain chunked body of
/// `a_post_body_goes_to_an_h2_origin_as_data_with_a_consistent_length` shows
/// the same set-up does reach the origin over h2.
#[test]
fn chunk_extensions_and_trailers_bound_for_h2_are_refused_never_dropped() {
    let cases: [(&str, &[u8], &str); 4] = [
        (
            "first chunk",
            b"3;sig=1\r\nabc\r\n0\r\n\r\n",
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
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback origin");
            let address = listener.local_addr().expect("origin address");
            let response = relay_https(
                address,
                https_post(address.port(), "Transfer-Encoding: chunked", body),
                buffered,
            );
            let text = String::from_utf8_lossy(&response);
            listener.set_nonblocking(true).expect("nonblocking origin");
            thread::sleep(Duration::from_millis(25));
            let reached = listener.accept().is_ok();
            if !text.starts_with("HTTP/1.1 403") || !text.contains(reason) || reached {
                let first = text.lines().next().unwrap_or_default().to_owned();
                wrong.push(format!(
                    "{case} (buffered {buffered}): {first}; origin reached: {reached}"
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "not refused before the origin:\n{}",
        wrong.join("\n")
    );
}

/// bn-8og9q (from bn-2xtfq): the replay path has no driver that refuses
/// request trailers first, as the relay's does, so this pins the backend's
/// own refusal (`checked_scope`) on its own. A replayed POST with trailers,
/// bound for an h2-offering https host, is refused before the dial with
/// the scope check's reason, and the origin never sees a connection.
#[test]
fn a_replayed_h2_bound_request_with_trailers_is_refused_by_the_backend_before_the_dial() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback origin");
    let address = listener.local_addr().expect("origin address");
    let clock = LabClock::default().shared();
    let replay = tcp_replay_client(
        clock.clone(),
        &unbound(clock),
        impersonate_choice(),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("backend"),
        address,
    );
    let mut post = replay_post(address.port(), b"abc");
    if let Message::Request { request, .. } = &mut post.message {
        let mut trailers = teapot_core::flow::Headers::default();
        trailers.push("x-approval", "yes");
        request.trailers = Some(trailers);
    }
    let error = on_runtime(move |cx| async move { replay.send(&cx, &post).await })
        .expect_err("refused before the dial");
    let error = error.to_string();
    assert!(
        error.contains("request trailers cannot be sent without changing them"),
        "{error}"
    );
    listener.set_nonblocking(true).expect("nonblocking origin");
    assert_eq!(
        listener
            .accept()
            .expect_err("the origin is never reached")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}
