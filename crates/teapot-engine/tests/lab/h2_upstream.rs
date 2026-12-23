//! Native upstream TLS negotiation, multiplexing and admission through replay.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::tls::TlsAcceptor;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{EgressIdentity, Secret};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clearance::{CapturedClearance, Clearances, FixedEgress, TransportGeneration};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::obs::counters::Counters;
use teapot_engine::replay::{
    Message, Outcome, ReplayClient, ReplayParts, ReplaySettings, Send, SendError,
};
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;

pub const ALLOWED: &str = "allowed.example.test";
const OTHER: &str = "other.example.test";
const DENIED: &str = "denied.example.test";
const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 36));
pub const PEER: SocketAddr = SocketAddr::new(IP, 443);
pub const SHORT: Duration = Duration::from_secs(5);
const TIMING: RequestTime = RequestTime {
    connect: SHORT,
    head: SHORT,
    body_idle: SHORT,
};
pub const PASS: &str = r#"
format = 1
id = "upstream-h2"
name = "upstream h2 lab"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "shared"
address = "192.0.2.36"
protocol = "tcp"
ports = 443
names = ["allowed.example.test", "other.example.test"]

[ceilings]
requests = 100
"#;

#[derive(Clone)]
pub struct FlushPause {
    net: VirtualNet,
    armed: Arc<AtomicBool>,
    waiting: Arc<AtomicBool>,
    block_write: bool,
}

pub struct PausedFlush {
    stream: NetStream,
    pause: FlushPause,
}

impl FlushPause {
    pub fn new(net: VirtualNet) -> Self {
        Self {
            net,
            armed: Arc::new(AtomicBool::new(false)),
            waiting: Arc::new(AtomicBool::new(false)),
            block_write: false,
        }
    }

    pub fn arm(&self) {
        self.armed.store(true, Ordering::Release);
    }

    pub fn waiting(&self) -> bool {
        self.waiting.load(Ordering::Acquire)
    }
}

impl AsyncRead for PausedFlush {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PausedFlush {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.pause.block_write && self.pause.armed.load(Ordering::Acquire) {
            // Model a full send buffer while the peer is parked.
            self.pause.waiting.store(true, Ordering::Release);
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.pause.armed.load(Ordering::Acquire) {
            // The TLS records have been written. Keep the owner's open
            // acknowledgement pending so the peer can cut it precisely here.
            self.pause.waiting.store(true, Ordering::Release);
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Dial for FlushPause {
    type Stream = PausedFlush;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        Ok(PausedFlush {
            stream: self.net.dial(cx, addr, timeout).await?,
            pause: self.clone(),
        })
    }
}

#[derive(Clone, Copy)]
enum OpenCut {
    Queued,
    TimeoutAfterHeaders,
    StopAfterHeaders,
    StopAfterCallerRepoll,
}

#[test]
fn h2_open_deadline_before_dispatch_has_no_peer_request_charge_or_flow() {
    check_h2_open_cut(OpenCut::Queued);
}

#[test]
fn h2_open_deadline_after_headers_persists_the_unknown_request_once() {
    check_h2_open_cut(OpenCut::TimeoutAfterHeaders);
}

#[test]
fn h2_open_stop_after_headers_persists_the_unknown_request_once() {
    check_h2_open_cut(OpenCut::StopAfterHeaders);
}

#[test]
fn h2_open_stop_after_caller_repoll_wakes_the_backpressured_owner() {
    check_h2_open_cut(OpenCut::StopAfterCallerRepoll);
}

#[allow(
    clippy::too_many_lines,
    reason = "the local peer, bound replay and durable witnesses are one fixture"
)]
fn check_h2_open_cut(cut: OpenCut) {
    let fixture = tempfile::tempdir().expect("fixture");
    let pass = fixture.path().join("engagement.toml");
    std::fs::write(&pass, PASS).expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let state = fixture.path().join("ledger");
    std::fs::create_dir(&state).expect("ledger");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("ledger mode");
    let dir = ProjectDir::new(fixture.path().join("project"));
    let acquired = dir.acquire("h2-open-cut").expect("project lock");
    let clock = LabClock::default().shared();
    let capture = CaptureSupervisor::start(
        SupervisorParts {
            dir: dir.clone(),
            writer: WriterConfig {
                batch_window: Duration::from_millis(5),
                ..WriterConfig::default()
            },
            blobs: BlobConfig::default(),
            budget: BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
                check_interval: Duration::from_secs(600),
                ..BudgetConfig::default()
            },
            probes: Arc::new(SystemProbes),
            clock: Arc::new(|| time::OffsetDateTime::UNIX_EPOCH),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("capture supervisor");
    let handle = capture.handle();
    let gate = load::open(
        Some(&PassLocation {
            path: pass,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: true,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    scope
        .add(ScopeEntry::parse(ALLOWED).expect("scope"))
        .expect("scope added");
    gate.scope().replace(scope);
    let before_commit = matches!(cut, OpenCut::Queued);
    let caller_repoll = matches!(cut, OpenCut::StopAfterCallerRepoll);
    let run = Lab::new("h2-open-cut")
        .workers(4)
        .run(11, move |cx| async move {
            use asupersync::net::tcp::TcpListenerApi;

            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(11, clock.clone()).expect("lab PKI");
            let mut server_tls = pki.server_config(ALLOWED, Variant::Valid).expect("TLS");
            server_tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(server_tls);
            let stop = StopController::new(gate.clone(), clock.clone());
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(hallpass::StateDir::new(state))),
                SpendOn::Caller,
            );
            let pause = FlushPause {
                block_write: caller_repoll,
                ..FlushPause::new(net.clone())
            };
            let connector = Connector::new(ConnectorParts {
                resolver: Arc::new(ScriptedResolver::new().script(ALLOWED, [Step::answer([IP])])),
                dialer: Arc::new(pause.clone()),
                admit: Arc::new(gate.clone()),
                tls: Some(
                    UpstreamTls::new(
                        clock.clone(),
                        &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
                    )
                    .expect("TLS trust"),
                ),
                insecure: InsecurePolicy::everywhere(),
                clock: clock.clone(),
                settings: ConnectorSettings {
                    overall_timeout: SHORT,
                    attempt_timeout: SHORT,
                    ..ConnectorSettings::default()
                },
            });
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                window: Window::new(gate.clone(), stop.clone(), clock.clone(), TIMING),
                gate,
                allocator: allocator.clone(),
                capture: Some(handle),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIMING),
            });
            let waiting = pause.waiting.clone();
            let server_clock = clock.clone();
            let peer_stop = stop.clone();
            let (settled, mut resume_peer) = oneshot::channel();
            let mut peer = cx
                .spawn(move |peer_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let tls = acceptor.accept(socket).await.expect("TLS");
                    let limits = Limits {
                        max_concurrent_streams: u32::from(!before_commit),
                        ..Limits::default()
                    };
                    let mut driver =
                        Driver::server(tls, limits, server_clock, NoopRecorder, AllowAll);
                    driver.handshake().await.expect("HTTP/2 handshake");
                    let mut paths = Vec::new();
                    let finished = asupersync::time::timeout(peer_cx.now(), SHORT * 3, async {
                        while let Some(event) = driver.next_event().await.expect("peer event") {
                            let Event::Head {
                                stream_id, headers, ..
                            } = event
                            else {
                                continue;
                            };
                            let path = &headers
                                .iter()
                                .find(|header| header.name == ":path")
                                .expect("path")
                                .value;
                            paths.push(path.clone());
                            if path == "/item/0" {
                                driver
                                    .send_headers(
                                        stream_id,
                                        vec![Header::new(":status", "200")],
                                        true,
                                    )
                                    .await
                                    .expect("warm-up response");
                                if caller_repoll {
                                    resume_peer.recv(&peer_cx).await.expect("open settled");
                                }
                            } else {
                                assert!(headers.iter().any(
                                    |header| header.name == ":method" && header.value == "POST"
                                ));
                                while !waiting.load(Ordering::Acquire) {
                                    asupersync::runtime::yield_now().await;
                                }
                                if matches!(cut, OpenCut::StopAfterHeaders) {
                                    peer_stop
                                        .stop(StopReason::Operator, "test stop after peer HEADERS");
                                }
                            }
                        }
                    })
                    .await;
                    assert_eq!(
                        finished.is_err(),
                        before_commit,
                        "only the queued connection remains open"
                    );
                    paths
                })
                .expect("spawn peer");
            if !before_commit {
                let warmed = client
                    .send(&cx, &send(ALLOWED, 0, clock.now_utc()))
                    .await
                    .expect("warm-up");
                assert!(warmed.hops[0].outcome.is_complete());
                pause.arm();
            }
            let mut request = send(ALLOWED, 1, clock.now_utc());
            let Message::Request { request: head, .. } = &mut request.message else {
                unreachable!()
            };
            head.line.as_mut().expect("line").method = WireBytes::from("POST");
            let result = if caller_repoll {
                let mut send = pin!(client.send(&cx, &request));
                loop {
                    let backpressured = pause.waiting();
                    let polled = poll_fn(|task| Poll::Ready(send.as_mut().poll(task))).await;
                    assert!(
                        polled.is_pending(),
                        "open must still be waiting for the write"
                    );
                    if backpressured {
                        // This poll followed the owner's pending write poll and
                        // registered the caller's waker on the same ticket.
                        break;
                    }
                    asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
                }
                let stopped_at = cx.now();
                stop.stop(StopReason::Operator, "test stop after caller repoll");
                let result = send.await;
                let settled_at = cx.now();
                settled.send(&cx, ()).expect("peer waiting for settlement");
                assert!(
                    settled_at < stopped_at + Duration::from_secs(1),
                    "settlement waited for a timer after the stop: {stopped_at:?} -> {settled_at:?}",
                );
                result
            } else {
                client.send(&cx, &request).await
            };
            let paths = peer.join(&cx).await.expect("peer task");
            let ledger = allocator.status().expect("request ceiling");
            (result, paths, ledger.spent, net.dials_to(PEER).len())
        });
    capture.shutdown().expect("commit capture records");
    let reader = FlowReader::open(&dir).expect("flow reader");
    let (result, paths, spent, dials) = run.output;
    assert_eq!(dials, 1);
    if before_commit {
        assert!(
            matches!(result, Err(SendError::Connect(reason)) if reason.contains("stream open timed out"))
        );
        assert!(paths.is_empty(), "peer received a request: {paths:?}");
        assert_eq!(spent, Some(0));
        assert!(
            reader
                .get(teapot_core::flow::FlowId(1))
                .expect("read absent flow")
                .is_none()
        );
    } else {
        let expected_paths: &[_] = if caller_repoll {
            &["/item/0"]
        } else {
            &["/item/0", "/item/1"]
        };
        assert_eq!(paths, expected_paths);
        assert_eq!(spent, Some(2), "warm-up and POST, once each");
        let replayed = result.expect("the possible send is a replay hop");
        assert_eq!(replayed.hops.len(), 1);
        let hop = &replayed.hops[0];
        assert!(matches!(&hop.outcome, Outcome::Unknown { .. }), "{hop:?}");
        assert!(!hop.sent_bytes_known);
        let id = hop.flow.expect("flow for possible emission");
        let stored = reader.get(id).expect("read flow").expect("persisted flow");
        assert_eq!(stored.state, teapot_core::flow::FlowState::Interrupted);
        assert_eq!(
            stored.http_version,
            Some(teapot_core::flow::FlowHttpVersion::Http2)
        );
        assert!(
            stored
                .annotations
                .tags
                .iter()
                .any(|tag| tag == "outcome-unknown")
        );
        assert_eq!(
            stored
                .request_sent
                .expect("sent head")
                .line
                .expect("line")
                .method
                .as_bytes(),
            b"POST"
        );
    }
}

pub fn send(host: &str, index: usize, now: time::OffsetDateTime) -> Send {
    let mut headers = Headers::default();
    headers.push("Host", host);
    headers.push(b"x-opaque".as_slice(), b"\xe9".as_slice());
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(format!("/item/{index}").as_bytes()),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    };
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        Destination {
            scheme: Scheme::Https,
            host: host.to_owned(),
            port: 443,
        },
        None,
    );
    send.http2 = true;
    send.keep_answer = true;
    send
}

#[allow(clippy::too_many_lines)]
#[test]
fn h2_upstream_multiplexes_and_charges_every_stream_without_coalescing_names() {
    const COUNT: usize = 50;
    let dir = tempfile::tempdir().expect("fixture");
    let pass = dir.path().join("engagement.toml");
    std::fs::write(&pass, PASS).expect("write fixture");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).expect("state directory");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .expect("state permissions");
    let clock = LabClock::default().shared();
    let gate = load::open(
        Some(&PassLocation {
            path: pass,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: true,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    for name in [ALLOWED, OTHER, DENIED] {
        assert_eq!(scope.add(ScopeEntry::parse(name).expect("scope")), Ok(true));
    }
    gate.scope().replace(scope);
    let lab = Lab::new("h2-upstream").workers(4).max_steps(2_000_000);
    let run = lab.run(7, move |cx| async move {
        use asupersync::net::tcp::TcpListenerApi;

        let net = VirtualNet::new();
        let listener = net.listen(PEER);
        let pki = LabPki::new(7, clock.clone()).expect("lab PKI");
        let mut server_tls = pki
            .server_config(ALLOWED, Variant::Valid)
            .expect("server TLS");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::new(server_tls);

        let stop = StopController::new(gate.clone(), clock.clone());
        let allocator = Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(hallpass::StateDir::new(state))),
            SpendOn::Caller,
        );
        let resolver = ScriptedResolver::new()
            .script(ALLOWED, [Step::answer([IP])])
            .script(OTHER, [Step::answer([IP])])
            .script(DENIED, [Step::answer([IP])]);
        let connector = Connector::new(ConnectorParts {
            resolver: Arc::new(resolver),
            dialer: Arc::new(net.clone()),
            admit: Arc::new(gate.clone()),
            tls: Some(
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
                )
                .expect("upstream TLS"),
            ),
            // The same certificate can be accepted for both listed names.
            // Connection isolation must therefore come from the checked pool key.
            insecure: InsecurePolicy::everywhere(),
            clock: clock.clone(),
            settings: ConnectorSettings {
                overall_timeout: SHORT,
                attempt_timeout: SHORT,
                ..ConnectorSettings::default()
            },
        });
        let client = ReplayClient::new(ReplayParts {
            connector: Arc::new(connector),
            window: Window::new(gate.clone(), stop, clock.clone(), TIMING),
            gate,
            allocator: allocator.clone(),
            capture: None,
            bus: EventBus::new(BusConfig::default(), Counters::shared()),
            clock: clock.clone(),
            settings: ReplaySettings::new(TIMING),
        });
        let clearances = Clearances::memory(clock.clone());
        let generation =
            TransportGeneration::parse("00000000000000000000000000000001").expect("generation");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
            generation,
            UpstreamBackend::Native,
        ))));
        clearances
            .record(
                &Destination {
                    scheme: Scheme::Https,
                    host: ALLOWED.to_owned(),
                    port: 443,
                },
                CapturedClearance {
                    cookies: BTreeMap::from([(
                        "cf_clearance".to_owned(),
                        Secret::new("true-h2-clearance"),
                    )]),
                    user_agent: Secret::new("H2-Clearance/1"),
                    client_hints: BTreeMap::new(),
                    earned_at: clock.now_utc(),
                    expires_at: None,
                    // bn-inr9: earned under an h2 offer, so the h2 send keeps it.
                    alpn: teapot_engine::clearance::AlpnOffer::H2Http1,
                },
            )
            .expect("record clearance");
        let sender = SessionSend::new(client.clone(), Sessions::new(clock.clone()))
            .with_clearances(clearances);

        let server_clock = clock.clone();
        let mut server = cx
            .spawn(move |_cx| async move {
                let mut observed = Vec::new();
                let mut open_connections = Vec::new();
                for (expected_name, expected_count) in [(ALLOWED, COUNT), (OTHER, 1)] {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let tls = acceptor.accept(socket).await.expect("TLS");
                    assert_eq!(tls.alpn_protocol(), Some(&b"h2"[..]));
                    let mut driver = Driver::server(
                        tls,
                        Limits::default(),
                        server_clock.clone(),
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("server handshake");
                    let mut opened = Vec::new();
                    while opened.len() < expected_count {
                        if let Event::Head {
                            stream_id,
                            headers,
                            raw,
                            ..
                        } = driver
                            .next_event()
                            .await
                            .expect("stream event")
                            .expect("peer closed before all request headers")
                        {
                            let authority = headers
                                .iter()
                                .find(|h| h.name == ":authority")
                                .expect("authority");
                            assert_eq!(authority.value, expected_name);
                            if expected_name == ALLOWED {
                                assert!(headers.iter().any(|header| {
                                    header.name == "cookie"
                                        && header.value.contains("cf_clearance=true-h2-clearance")
                                }));
                                assert!(headers.iter().any(|header| {
                                    header.name == "user-agent" && header.value == "H2-Clearance/1"
                                }));
                            }
                            // Opaque values use never-indexed literals so their
                            // original octets remain in the captured HEADERS.
                            assert!(raw.frames().iter().any(|frame| {
                                frame.bytes().windows(2).any(|bytes| bytes == b"\x01\xe9")
                            }));
                            opened.push((stream_id, raw.byte_len()));
                        }
                    }
                    for &(stream_id, _) in &opened {
                        driver
                            .send_headers(
                                stream_id,
                                vec![
                                    Header::new(":status", "200"),
                                    Header::new("x-stream-id", stream_id.to_string()),
                                ],
                                true,
                            )
                            .await
                            .expect("send response");
                    }
                    observed.push(opened);
                    open_connections.push(driver);
                }
                assert!(
                    open_connections
                        .iter()
                        .all(|conn| conn.active_streams() == 0)
                );
                let (socket, _) = listener.accept().await.expect("raw sender TLS attempt");
                assert!(
                    acceptor.accept(socket).await.is_err(),
                    "raw send must offer only HTTP/1.1"
                );
                observed
            })
            .expect("spawn server");

        let now = clock.now_utc();
        let mut tasks = Vec::with_capacity(COUNT);
        for index in 0..COUNT {
            let sender = sender.clone();
            tasks.push(
                cx.spawn(move |cx: Cx| async move {
                    sender
                        .send(&cx, SessionRequest::new(send(ALLOWED, index, now), None))
                        .await
                })
                .expect("spawn client stream"),
            );
        }
        let mut ids = Vec::with_capacity(COUNT);
        for mut task in tasks {
            let reply = task.join(&cx).await.expect("stream task").expect("reply");
            let hop = reply.replayed.last().expect("one hop");
            assert!(hop.outcome.is_complete());
            assert_eq!(hop.status, Some(200));
            assert!(hop.sent_bytes > 9);
            let answer = hop.answer.as_ref().expect("retained records");
            assert_eq!(
                answer
                    .request_sent
                    .line
                    .as_ref()
                    .expect("request line")
                    .version
                    .as_bytes(),
                b"HTTP/2"
            );
            let headers = &answer.response.as_ref().expect("response head").headers;
            ids.push(
                String::from_utf8_lossy(headers.get(b"x-stream-id").expect("peer stream ID"))
                    .into_owned(),
            );
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), COUNT);
        assert_eq!(
            allocator.status().expect("request ceiling").spent,
            Some(COUNT as u64)
        );
        assert_eq!(net.dials_to(PEER).len(), 1);

        let peer_bytes = net
            .connections()
            .iter()
            .map(|c| c.far.bytes_in)
            .sum::<u64>();
        let mut different_authority = send(DENIED, 0, now);
        ALLOWED.clone_into(&mut different_authority.destination.host);
        let error = sender
            .send(&cx, SessionRequest::new(different_authority, None))
            .await
            .expect_err("authority and destination disagree");
        assert!(
            error.to_string().contains("destination-disagrees"),
            "{error}"
        );
        let error = sender
            .send(&cx, SessionRequest::new(send(DENIED, 0, now), None))
            .await
            .expect_err("unlisted name");
        assert!(error.to_string().contains("name-not-listed"), "{error}");
        assert_eq!(net.dials_to(PEER).len(), 1);
        assert_eq!(
            net.connections()
                .iter()
                .map(|c| c.far.bytes_in)
                .sum::<u64>(),
            peer_bytes
        );
        assert_eq!(
            allocator.status().expect("request ceiling").spent,
            Some(COUNT as u64)
        );

        let reply = sender
            .send(&cx, SessionRequest::new(send(OTHER, 0, now), None))
            .await
            .expect("listed second name");
        assert_eq!(reply.replayed.last().expect("second hop").status, Some(200));
        assert_eq!(net.dials_to(PEER).len(), 2);
        let mut raw = send(ALLOWED, 0, now);
        raw.message =
            Message::Raw(format!("GET /raw HTTP/1.1\r\nHost: {ALLOWED}\r\n\r\n").into_bytes());
        let error = client
            .send(&cx, &raw)
            .await
            .expect_err("HTTP/1-only raw send");
        assert!(
            error
                .to_string()
                .contains("the peer rejected HTTP/1.1 ALPN and may require HTTP/2"),
            "{error}"
        );
        assert_eq!(net.dials_to(PEER).len(), 3);
        let observed = server.join(&cx).await.expect("server ended");
        assert_eq!(observed[0].len(), COUNT);
        assert_eq!(
            observed[1][0].0, 1,
            "second authority starts a new connection"
        );
        assert!(observed.iter().flatten().all(|(_, bytes)| *bytes > 9));
        drop(sender);
    });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn h2_upstream_goaway_proves_only_streams_above_its_boundary_unprocessed() {
    use asupersync::http::h2::frame::GoAwayFrame;
    use asupersync::http::h2::{ErrorCode, Frame};
    use asupersync::io::AsyncWriteExt;
    use asupersync::net::tcp::VirtualTcpStream;
    use teapot_engine::h2::driver::StreamEnd;
    use teapot_engine::h2::raw;

    Lab::new("h2-upstream-goaway").run(9, |cx| async move {
        let clock = LabClock::default().shared();
        let (client, server) =
            VirtualTcpStream::pair("192.0.2.37:40000".parse().expect("client"), PEER);
        let server_clock = clock.clone();
        let mut peer = cx
            .spawn(move |_cx| async move {
                let mut server = Driver::server(
                    server,
                    Limits::default(),
                    server_clock,
                    NoopRecorder,
                    AllowAll,
                );
                server.handshake().await.expect("server handshake");
                let mut received = Vec::new();
                while received.len() < 2 {
                    if let Event::Head { stream_id, .. } = server
                        .next_event()
                        .await
                        .expect("server event")
                        .expect("peer closed before both requests")
                    {
                        received.push(stream_id);
                    }
                }
                let (mut io, _, _) = server.into_parts();
                let goaway = raw::encode(&Frame::GoAway(GoAwayFrame::new(
                    received[0],
                    ErrorCode::NoError,
                )))
                .expect("encode GOAWAY");
                io.write_all(goaway.bytes()).await.expect("send GOAWAY");
                io.shutdown().await.expect("close origin");
                received
            })
            .expect("spawn origin");
        let mut client = Driver::client(client, Limits::default(), clock, NoopRecorder, AllowAll);
        client.handshake().await.expect("client handshake");
        let headers = vec![
            Header::new(":method", "GET"),
            Header::new(":scheme", "https"),
            Header::new(":authority", ALLOWED),
            Header::new(":path", "/"),
        ];
        let maybe_processed = client
            .open_stream(headers.clone(), true)
            .await
            .expect("first stream");
        let not_processed = client
            .open_stream(headers, true)
            .await
            .expect("second stream");
        assert!(not_processed > maybe_processed);
        let mut last = None;
        let mut seen = Vec::new();
        while let Some(event) = client.next_event().await.expect("client event") {
            match event {
                Event::GoAway { last_stream_id, .. } => last = Some(last_stream_id),
                Event::End { stream_id, outcome } => seen.push((stream_id, outcome)),
                _ => {}
            }
        }
        assert_eq!(last, Some(maybe_processed));
        assert!(seen.contains(&(
            not_processed,
            StreamEnd::Unprocessed {
                last_stream_id: maybe_processed,
                code: ErrorCode::NoError,
            }
        )));
        assert!(
            seen.iter()
                .any(|(stream, outcome)| *stream == maybe_processed
                    && matches!(outcome, StreamEnd::Interrupted { .. }))
        );
        assert_eq!(
            peer.join(&cx).await.expect("origin task"),
            vec![maybe_processed, not_processed]
        );
    });
}
