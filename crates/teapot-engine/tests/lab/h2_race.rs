//! HTTP/2 single-write races at the native driver boundary (bn-sp8v).
//!
//! The deterministic transport proves one application write and the resulting
//! HTTP/2 byte stream; it does not make claims about OS TCP segmentation.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::tcp::TcpListenerApi as _;
use asupersync::runtime::yield_now;
use asupersync::tls::TlsAcceptor;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, RaceProtocol, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder, StreamEnd};
use teapot_engine::jobs::{JobCounters, JobSpec, Jobs, JobsParts, MemoryRecords, RequestTarget};
use teapot_engine::obs::counters::Counters;
use teapot_engine::race::{ItemState, JOB_KIND, RaceEnd, RaceError, RaceSpec, race};
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send};
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_engine::upstream::gate_hook::{Admission, Admit, Candidate};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use time::OffsetDateTime;

const HOST: &str = "race.example.test";
const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 81));
const PEER: SocketAddr = SocketAddr::new(IP, 443);
const SHORT: Duration = Duration::from_secs(5);
const TIME: RequestTime = RequestTime {
    connect: SHORT,
    head: SHORT,
    body_idle: SHORT,
};

fn gate(path: &Path, clock: &teapot_engine::clock::SharedClock, ceiling: u64) -> Gate {
    let pass = path.join("engagement.toml");
    std::fs::write(
        &pass,
        format!(
            r#"format = 1
id = "h2-race-lab"
name = "h2 race lab"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false
[[destination]]
label = "race"
address = "{IP}"
protocol = "tcp"
ports = 443
names = ["{HOST}"]
[ceilings]
{COUNTER} = {ceiling}
"#
        ),
    )
    .expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod pass");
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
    assert_eq!(scope.add(ScopeEntry::parse(HOST).expect("scope")), Ok(true));
    gate.scope().replace(scope);
    gate
}

fn request(now: OffsetDateTime) -> SessionRequest {
    let mut headers = Headers::default();
    headers.push("Host", HOST);
    headers.push("Content-Type", "application/json");
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("POST"),
            target: WireBytes::from("/app/race/coupon/H2-LAB/redeem"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    };
    SessionRequest::new(
        Send::replay(
            Message::Request {
                request: Box::new(request),
                body: Some(br#"{"coupon":"teapot"}"#.to_vec()),
            },
            Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: 443,
            },
            None,
        ),
        None,
    )
}

fn cleartext_request(now: OffsetDateTime, host: &str, port: u16) -> SessionRequest {
    let mut request = request(now);
    request.send.destination = Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port,
    };
    let Message::Request { request: head, .. } = &mut request.send.message else {
        unreachable!("the fixture is an HTTP request")
    };
    head.headers
        .set(b"Host", format!("{host}:{port}").into_bytes());
    request
}

fn large_body_request(now: OffsetDateTime) -> SessionRequest {
    let mut request = request(now);
    let Message::Request { body, .. } = &mut request.send.message else {
        unreachable!("the fixture is an HTTP request")
    };
    *body = Some(vec![b'b'; 96 * 1024]);
    request
}

fn large_request_with_trailers(now: OffsetDateTime) -> SessionRequest {
    let mut request = large_body_request(now);
    let Message::Request { request: head, .. } = &mut request.send.message else {
        unreachable!("the fixture is an HTTP request")
    };
    let mut trailers = Headers::default();
    let trailer_value: Vec<u8> = (0..32 * 1024)
        .map(|index| b'!' + u8::try_from(index % 94).expect("ASCII range"))
        .collect();
    trailers.push("X-Race-Proof", trailer_value);
    head.trailers = Some(trailers);
    request
}

struct World<D: Dial> {
    sender: SessionSend<ScriptedResolver, D>,
    allocator: Allocator,
    jobs: Jobs,
    stop: StopController,
}

fn world(
    dir: &Path,
    clock: &teapot_engine::clock::SharedClock,
    net: &VirtualNet,
    root: Vec<u8>,
    ceiling: u64,
) -> World<VirtualNet> {
    world_with_connector_admit(dir, clock, net, root, ceiling, |gate| {
        Arc::new(gate.clone())
    })
}

fn world_with_connector_admit(
    dir: &Path,
    clock: &teapot_engine::clock::SharedClock,
    net: &VirtualNet,
    root: Vec<u8>,
    ceiling: u64,
    connector_admit: impl FnOnce(&Gate) -> Arc<dyn Admit>,
) -> World<VirtualNet> {
    world_with_dial(
        dir,
        clock,
        Arc::new(net.clone()),
        root,
        ceiling,
        connector_admit,
    )
}

fn world_with_dial<D: Dial>(
    dir: &Path,
    clock: &teapot_engine::clock::SharedClock,
    dialer: Arc<D>,
    root: Vec<u8>,
    ceiling: u64,
    connector_admit: impl FnOnce(&Gate) -> Arc<dyn Admit>,
) -> World<D> {
    let gate = gate(dir, clock, ceiling);
    let connector_admit = connector_admit(&gate);
    let stop = StopController::new(gate.clone(), clock.clone());
    let state = dir.join("state");
    std::fs::create_dir(&state).expect("state");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .expect("state permissions");
    let allocator = Allocator::with(
        &gate,
        &stop,
        clock,
        Arc::new(StateDirSpender(StateDir::new(state))),
        SpendOn::Caller,
    );
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new(gate.clone(), stop.clone(), clock.clone(), TIME),
        allocator: allocator.clone(),
        clock: clock.clone(),
        gate: gate.clone(),
        scope: gate.scope().clone(),
        instance: "h2-race-lab".to_owned(),
        limits: teapot_store::config::jobs::JobLimits::default(),
        records: MemoryRecords::new(),
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let connector = Connector::new(ConnectorParts {
        resolver: Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([IP])])),
        dialer,
        admit: connector_admit,
        tls: Some(
            UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![root]))
                .expect("upstream TLS"),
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
        gate: gate.clone(),
        window: Window::new(gate, stop.clone(), clock.clone(), TIME),
        allocator: allocator.clone(),
        capture: None,
        bus: EventBus::new(BusConfig::default(), Counters::shared()),
        clock: clock.clone(),
        settings: ReplaySettings::new(TIME),
    });
    World {
        sender: SessionSend::new(client, Sessions::new(clock.clone())),
        allocator,
        jobs,
        stop,
    }
}

#[derive(Clone)]
struct TerminalWriteStall {
    net: VirtualNet,
    armed: Arc<AtomicBool>,
    started: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

struct StalledStream {
    inner: NetStream,
    armed: Arc<AtomicBool>,
    started: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl AsyncRead for StalledStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for StalledStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.armed.load(Ordering::SeqCst) {
            self.started.store(true, Ordering::SeqCst);
            *self.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for StalledStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl Dial for TerminalWriteStall {
    type Stream = StalledStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        let inner = self.net.dial(cx, addr, timeout).await?;
        Ok(StalledStream {
            inner,
            armed: Arc::clone(&self.armed),
            started: Arc::clone(&self.started),
            dropped: Arc::clone(&self.dropped),
            waker: Arc::new(Mutex::new(None)),
        })
    }
}

struct RefuseSecondRaceMember {
    gate: Gate,
    request_candidates: Arc<AtomicUsize>,
}

impl Admit for RefuseSecondRaceMember {
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        if candidate.request.is_some()
            && self.request_candidates.fetch_add(1, Ordering::SeqCst) == 1
        {
            Admission::Refuse {
                code: "planted-late-member-refusal".to_owned(),
                message: "the planted second race member was refused".to_owned(),
            }
        } else {
            self.gate.admit(candidate)
        }
    }
}

fn spec(now: OffsetDateTime, n: usize) -> RaceSpec {
    let mut spec = RaceSpec::copies(&request(now), n, "h2 coupon race");
    spec.protocol = RaceProtocol::Http2SinglePacket;
    spec
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the positive acceptance keeps the peer observation and result/accounting assertions together"
)]
fn twenty_stream_coupon_race_completes_only_after_one_twenty_frame_release() {
    let run = Lab::new("h2-race-release")
        .workers(3)
        .max_steps(4_000_000)
        .run(81, |cx| async move {
            use asupersync::net::tcp::TcpListenerApi;

            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(81, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 20);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let mut server = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let mut driver = Driver::server(
                        acceptor.accept(socket).await.expect("TLS"),
                        Limits::default(),
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let mut streams = Vec::new();
                    let mut complete = 0;
                    let mut body_bytes = 0_usize;
                    let mut trailers = 0_usize;
                    while complete < 20 {
                        match driver.next_event().await.expect("event").expect("open") {
                            Event::Head {
                                stream_id, headers, ..
                            } => {
                                assert_eq!(
                                    headers
                                        .iter()
                                        .find(|h| h.name == ":authority")
                                        .expect("authority")
                                        .value,
                                    HOST
                                );
                                streams.push(stream_id);
                                if streams.len() == 20 {
                                    assert_eq!(complete, 0, "no stream ended while heads staged");
                                }
                            }
                            Event::End {
                                outcome: StreamEnd::Complete,
                                ..
                            } => complete += 1,
                            Event::BodyChunk { bytes, .. } => body_bytes += bytes.len(),
                            Event::Trailers { headers, raw, .. } => {
                                assert_eq!(headers.len(), 1);
                                assert_eq!(headers[0].value.len(), 32 * 1024);
                                assert!(
                                    raw.frames().len() > 1,
                                    "the real trailer crossed a CONTINUATION boundary"
                                );
                                trailers += 1;
                            }
                            Event::End { outcome, .. } => {
                                panic!("race stream interrupted: {outcome:?}")
                            }
                            _ => {}
                        }
                    }
                    assert_eq!(streams.len(), 20);
                    assert_eq!(body_bytes, 20 * 96 * 1024);
                    assert_eq!(trailers, 1);
                    for stream_id in streams {
                        driver
                            .send_headers(stream_id, vec![Header::new(":status", "200")], true)
                            .await
                            .expect("response");
                    }
                    complete
                })
                .expect("server task");
            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})).max_requests(20))
                .await
                .expect("job");
            let mut requests = vec![large_request_with_trailers(clock.now_utc())];
            requests.extend((1..20).map(|_| large_body_request(clock.now_utc())));
            let result = race(
                &cx,
                &world.sender,
                &world.allocator,
                &job.job_ref(),
                RaceSpec {
                    requests,
                    label: "h2 large-body trailer race".to_owned(),
                    protocol: RaceProtocol::Http2SinglePacket,
                },
            )
            .await
            .expect("race");
            assert_eq!(server.join(&cx).await.expect("server"), 20);
            assert_eq!(result.protocol, RaceProtocol::Http2SinglePacket);
            assert_eq!(result.end, RaceEnd::Released);
            assert_eq!(result.released, 20);
            assert_eq!(result.final_frames_in_one_write, 20);
            assert_eq!(result.release_spread_ns, Some(0));
            assert_eq!(result.items.len(), 20);
            assert!(
                result
                    .items
                    .iter()
                    .all(|item| item.state == ItemState::Answered)
            );
            assert!(result.items.iter().all(|item| item.status == Some(200)));
            assert!(result.items.iter().all(|item| item.sent_bytes > 0));
            assert_eq!(net.dials_to(PEER).len(), 1, "one gated H2 connection");
            assert_eq!(net.handle(PEER).accepted(), 1);
            let counters = job.job_ref().counters();
            assert_eq!((counters.sent, counters.units), (20, 20));
            assert_eq!(world.allocator.left(), Some(0), "one pass unit per request");
            drop(job.finish(json!({})));
            drop(world.sender);
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[allow(
    clippy::too_many_lines,
    reason = "the controlled TLS peer, owner race, accounting and task-join assertions form one lifecycle witness"
)]
fn terminal_write_owner_is_joined(seed: u64, stop_after_begin: bool) {
    use asupersync::http::h2::Frame;
    use asupersync::http::h2::frame::PingFrame;
    use asupersync::net::tcp::TcpListenerApi;

    let run = Lab::new(if stop_after_begin {
        "h2-race-owner-stop"
    } else {
        "h2-race-owner-timeout"
    })
    .workers(3)
    .max_steps(4_000_000)
    .run(seed, move |cx| async move {
        let dir = tempfile::tempdir().expect("fixture");
        let clock = LabClock::default().shared();
        let net = VirtualNet::new();
        let listener = net.listen(PEER);
        let pki = LabPki::new(seed, clock.clone()).expect("lab PKI");
        let root = pki.root().cert_der().to_vec();
        let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::new(tls);
        let armed = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let dialer = TerminalWriteStall {
            net: net.clone(),
            armed: Arc::clone(&armed),
            started: Arc::clone(&started),
            dropped: Arc::clone(&dropped),
        };
        let world = world_with_dial(dir.path(), &clock, Arc::new(dialer), root, 2, |gate| {
            Arc::new(gate.clone())
        });
        let peers = net.start(&cx).expect("network");
        let server_clock = clock.clone();
        let server_armed = Arc::clone(&armed);
        let mut server = cx
            .spawn(move |_cx| async move {
                let (socket, _) = listener.accept().await.expect("accept");
                let mut driver = Driver::server(
                    acceptor.accept(socket).await.expect("TLS"),
                    Limits::default(),
                    server_clock,
                    NoopRecorder,
                    AllowAll,
                );
                driver.handshake().await.expect("handshake");
                let mut heads = 0;
                while heads < 2 {
                    if matches!(
                        driver.next_event().await.expect("event"),
                        Some(Event::Head { .. })
                    ) {
                        heads += 1;
                    }
                }
                let (mut io, _, _) = driver.into_parts();
                let mut frames = teapot_engine::h2::raw::FrameReader::new(16_384);
                loop {
                    let frame = frames
                        .read_from(&mut io)
                        .await
                        .expect("read client frame")
                        .expect("client remains connected");
                    if let Frame::Ping(ping) = frame.frame
                        && !ping.ack
                    {
                        server_armed.store(true, Ordering::SeqCst);
                        let ack = teapot_engine::h2::raw::encode(&Frame::Ping(PingFrame::ack(
                            ping.opaque_data,
                        )))
                        .expect("encode readiness ACK");
                        io.write_all(ack.bytes()).await.expect("send readiness ACK");
                        io.flush().await.expect("flush readiness ACK");
                        break;
                    }
                }
                let mut byte = [0_u8; 1];
                let _ = io.read(&mut byte).await;
            })
            .expect("server task");
        let job = world
            .jobs
            .start(&cx, JobSpec::new(JOB_KIND, json!({})).rate(1))
            .await
            .expect("job");
        let sender = world.sender.clone();
        let allocator = world.allocator.clone();
        let jobref = job.job_ref();
        let race_spec = spec(clock.now_utc(), 2);
        let mut running = cx
            .spawn(
                move |rcx| async move { race(&rcx, &sender, &allocator, &jobref, race_spec).await },
            )
            .expect("race task");
        while !started.load(Ordering::SeqCst) {
            yield_now().await;
        }
        assert!(
            armed.load(Ordering::SeqCst),
            "the peer ACK armed the terminal seam"
        );
        if stop_after_begin {
            world.stop.stop(
                StopReason::Operator,
                "stop while the H2 owner polls the terminal write",
            );
        }
        let result = running.join(&cx).await.expect("race task").expect("race");
        assert!(
            matches!(result.end, RaceEnd::Uncertain { .. }),
            "{result:?}"
        );
        assert_eq!(result.released, 0);
        assert_eq!(result.release_ambiguous, 2);
        assert_eq!(result.release_bytes_written, None);
        assert!(result.release_bytes_attempted > 0);
        assert_eq!(
            world.allocator.left(),
            Some(0),
            "committed units stay consumed"
        );
        while !dropped.load(Ordering::SeqCst) {
            yield_now().await;
        }
        drop(job.finish(json!({})));
        drop(world.sender);
        server.join(&cx).await.expect("owner close reached peer");
        peers.stop(&cx).await;
    });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn stop_after_owner_begins_terminal_write_is_ambiguous_and_joins_owner() {
    terminal_write_owner_is_joined(88, true);
}

#[test]
fn staging_deadline_after_owner_begins_terminal_write_is_ambiguous_and_joins_owner() {
    terminal_write_owner_is_joined(89, false);
}

#[test]
fn staging_deadline_before_terminal_write_is_definite_zero_and_refunds_rate_turn() {
    use asupersync::net::tcp::TcpListenerApi;

    let run = Lab::new("h2-race-owner-timeout-before-release")
        .workers(3)
        .max_steps(4_000_000)
        .run(90, |cx| async move {
            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(90, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 2);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let terminal_frames = Arc::new(AtomicUsize::new(0));
            let seen_terminals = Arc::clone(&terminal_frames);
            let mut server = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let mut driver = Driver::server(
                        acceptor.accept(socket).await.expect("TLS"),
                        Limits::default(),
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let (mut io, _, _) = driver.into_parts();
                    let mut frames = teapot_engine::h2::raw::FrameReader::new(16_384);
                    while let Ok(Some(frame)) = frames.read_from(&mut io).await {
                        if matches!(frame.raw.frame_type(), 0 | 1) && frame.raw.flags() & 1 != 0 {
                            seen_terminals.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
                .expect("server task");
            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})).rate(1))
                .await
                .expect("job");
            let result = race(
                &cx,
                &world.sender,
                &world.allocator,
                &job.job_ref(),
                RaceSpec {
                    requests: vec![
                        large_body_request(clock.now_utc()),
                        large_body_request(clock.now_utc()),
                    ],
                    label: "H2 pre-release owner deadline".to_owned(),
                    protocol: RaceProtocol::Http2SinglePacket,
                },
            )
            .await
            .expect("race settles");
            assert!(matches!(result.end, RaceEnd::Aborted { .. }), "{result:?}");
            assert_eq!(result.released, 0);
            assert_eq!(result.release_ambiguous, 0);
            assert_eq!(result.final_frames_in_one_write, 0);
            assert_eq!(terminal_frames.load(Ordering::SeqCst), 0);
            assert_eq!(
                world.allocator.left(),
                Some(0),
                "units were committed while staging"
            );
            let settled_at = cx.now();
            let admission = job
                .job_ref()
                .admit(
                    &cx,
                    "after definite pre-release timeout",
                    &RequestTarget::new("https", HOST.to_owned(), 443),
                )
                .await
                .expect("definite zero refunded the shared turn");
            assert_eq!(
                cx.now(),
                settled_at,
                "definite pre-release timeout adds no rate delay"
            );
            drop(admission);
            drop(job.finish(json!({})));
            drop(world.sender);
            server.abort();
            let _ = server.join(&cx).await;
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn stop_after_the_peer_reads_a_request_head_prevents_every_completion() {
    let run = Lab::new("h2-race-stop")
        .workers(3)
        .max_steps(4_000_000)
        .run(82, |cx| async move {
            use asupersync::net::tcp::TcpListenerApi;

            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(82, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 20);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let peer_stop = world.stop.clone();
            let mut server = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let tls = acceptor.accept(socket).await.expect("TLS");
                    let mut driver = Driver::server(
                        tls,
                        Limits::default(),
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let mut heads = 0;
                    let mut completed = 0;
                    while let Some(event) = driver.next_event().await.expect("event") {
                        match event {
                            Event::Head { .. } => {
                                heads += 1;
                                if heads == 1 {
                                    peer_stop
                                        .stop(StopReason::Operator, "stop after staging begins");
                                }
                            }
                            Event::End {
                                outcome: StreamEnd::Complete,
                                ..
                            } => completed += 1,
                            Event::ConnectionEnd(_) => break,
                            _ => {}
                        }
                    }
                    (heads, completed)
                })
                .expect("server task");
            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})))
                .await
                .expect("job");
            let result = race(
                &cx,
                &world.sender,
                &world.allocator,
                &job.job_ref(),
                spec(clock.now_utc(), 20),
            )
            .await
            .expect("race");
            drop(world.sender);
            let (heads, completed) = server.join(&cx).await.expect("server");
            assert!(heads > 0, "the peer reached the stage that triggers stop");
            assert_eq!(completed, 0, "the peer saw no terminal END_STREAM");
            assert!(matches!(result.end, RaceEnd::Stopped { .. }), "{result:?}");
            assert_eq!(result.released, 0);
            assert_eq!(result.final_frames_in_one_write, 0);
            assert!(
                result
                    .items
                    .iter()
                    .all(|item| item.state == ItemState::Stopped)
            );
            assert_eq!(net.handle(PEER).accepted(), 1);
            drop(job.finish(json!({})));
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn peer_concurrent_stream_cap_refuses_the_whole_race_before_headers() {
    let run = Lab::new("h2-race-peer-cap")
        .workers(3)
        .max_steps(4_000_000)
        .run(84, |cx| async move {
            use asupersync::net::tcp::TcpListenerApi;

            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(84, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 20);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let mut server = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let mut driver = Driver::server(
                        acceptor.accept(socket).await.expect("TLS"),
                        Limits {
                            max_concurrent_streams: 10,
                            ..Limits::default()
                        },
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let mut heads = 0;
                    let mut completed = 0;
                    while let Some(event) = driver.next_event().await.expect("event") {
                        match event {
                            Event::Head { .. } => heads += 1,
                            Event::End {
                                outcome: StreamEnd::Complete,
                                ..
                            } => completed += 1,
                            Event::ConnectionEnd(_) => break,
                            _ => {}
                        }
                    }
                    (heads, completed)
                })
                .expect("server task");
            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})))
                .await
                .expect("job");
            let result = race(
                &cx,
                &world.sender,
                &world.allocator,
                &job.job_ref(),
                spec(clock.now_utc(), 20),
            )
            .await
            .expect("race result");
            assert!(
                matches!(&result.end, RaceEnd::Aborted { reason } if reason.contains("race-over-concurrent-streams")),
                "{result:?}"
            );
            assert_eq!(result.released, 0);
            assert_eq!(result.final_frames_in_one_write, 0);
            assert_eq!(world.allocator.left(), Some(20), "no stream was charged");
            drop(job.finish(json!({})));
            drop(world.sender);
            let (heads, completed) = server.join(&cx).await.expect("peer drained to close");
            assert_eq!((heads, completed), (0, 0), "no request reached the peer");
            assert_eq!(net.handle(PEER).accepted(), 1);
            assert_eq!(net.dials_to(PEER).len(), 1, "the group was never split");
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the refusal, peer ledger and available retry budget form one witness"
)]
fn peer_refusal_after_completion_never_retries_a_stream() {
    use asupersync::http::h2::ErrorCode;
    use asupersync::net::tcp::TcpListenerApi;

    let run = Lab::new("h2-race-no-retries")
        .workers(3)
        .max_steps(4_000_000)
        .run(91, |cx| async move {
            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(91, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 4);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let mut peer = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let mut driver = Driver::server(
                        acceptor.accept(socket).await.expect("TLS"),
                        Limits::default(),
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let mut heads = Vec::new();
                    let mut completions = Vec::new();
                    while let Some(event) = driver.next_event().await.expect("event") {
                        match event {
                            Event::Head {
                                stream_id, headers, ..
                            } => {
                                let path =
                                    headers.iter().find(|h| h.name == ":path").expect("path");
                                heads.push((path.value.clone(), stream_id));
                            }
                            Event::End {
                                stream_id,
                                outcome: StreamEnd::Complete,
                            } => {
                                completions.push(stream_id);
                                driver
                                    .reset_stream(stream_id, ErrorCode::RefusedStream)
                                    .await
                                    .expect("refuse stream");
                            }
                            Event::ConnectionEnd(_) => break,
                            _ => {}
                        }
                    }
                    (heads, completions)
                })
                .expect("peer task");

            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})).max_requests(4))
                .await
                .expect("job");
            let mut batch = spec(clock.now_utc(), 2);
            for (request, path) in batch.requests.iter_mut().zip(["/health/a", "/health/b"]) {
                let Message::Request { request, body } = &mut request.send.message else {
                    unreachable!("the fixture is an HTTP request");
                };
                let line = request.line.as_mut().expect("request line");
                line.method = WireBytes::from("GET");
                line.target = WireBytes::from(path);
                *body = None;
            }
            let result = race(&cx, &world.sender, &world.allocator, &job.job_ref(), batch)
                .await
                .expect("race settles");
            assert_eq!(result.released, 2, "{result:?}");
            assert!(
                result
                    .items
                    .iter()
                    .all(|item| item.state == ItemState::OutcomeUnknown),
                "{result:?}"
            );
            assert_eq!(
                world.allocator.left(),
                Some(2),
                "units available for a retry"
            );
            assert_eq!(
                job.job_ref().counters().sent,
                2,
                "job budget also has two spare units"
            );
            drop(job.finish(json!({})));
            drop(world.sender);
            let (mut heads, mut completions) = peer.join(&cx).await.expect("peer drained to close");
            heads.sort_unstable();
            completions.sort_unstable();
            assert_eq!(heads.len(), 2, "{heads:?}");
            assert_eq!(heads[0].0, "/health/a");
            assert_eq!(heads[1].0, "/health/b");
            let mut expected = [heads[0].1, heads[1].1];
            expected.sort_unstable();
            assert_eq!(completions, expected, "each request completed exactly once");
            assert_eq!(
                net.handle(PEER).connections().len(),
                1,
                "no retry connection reached the peer"
            );
            assert_eq!(net.dials_to(PEER).len(), 1, "no retry dial was attempted");
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the planted stale ACK, overhead and refusal stay beside the peer observations"
)]
fn stale_readiness_ack_and_overhead_cannot_hide_reset_before_release() {
    use asupersync::http::h2::Frame;
    use asupersync::http::h2::frame::{PingFrame, RstStreamFrame};
    use asupersync::io::AsyncWriteExt;
    let run = Lab::new("h2-race-peer-reset")
        .workers(3)
        .max_steps(4_000_000)
        .run(85, |cx| async move {
            use asupersync::http::h2::ErrorCode;
            use asupersync::net::tcp::TcpListenerApi;

            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(85, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 20);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_completed = Arc::clone(&completed);
            let mut server = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let mut driver = Driver::server(
                        acceptor.accept(socket).await.expect("TLS"),
                        Limits::default(),
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let mut ids = Vec::new();
                    while let Some(event) = driver.next_event().await.expect("event") {
                        match event {
                            Event::Head { stream_id, .. } => {
                                ids.push(stream_id);
                                if ids.len() == 20 {
                                    break;
                                }
                            }
                            Event::End {
                                outcome: StreamEnd::Complete,
                                ..
                            } => {
                                server_completed.fetch_add(1, Ordering::SeqCst);
                            }
                            Event::ConnectionEnd(_) => break,
                            _ => {}
                        }
                    }
                    let (mut io, _, _) = driver.into_parts();
                    let stale =
                        teapot_engine::h2::raw::encode(&Frame::Ping(PingFrame::ack(*b"tprace01")))
                            .expect("encode stale readiness ACK");
                    io.write_all(stale.bytes())
                        .await
                        .expect("send stale readiness ACK");
                    for index in 0..80_u64 {
                        let ping = teapot_engine::h2::raw::encode(&Frame::Ping(PingFrame::new(
                            index.to_be_bytes(),
                        )))
                        .expect("encode PING");
                        io.write_all(ping.bytes()).await.expect("send PING");
                    }
                    let reset = teapot_engine::h2::raw::encode(&Frame::RstStream(
                        RstStreamFrame::new(ids[0], ErrorCode::RefusedStream),
                    ))
                    .expect("encode RST_STREAM");
                    io.write_all(reset.bytes()).await.expect("send RST_STREAM");
                    io.flush().await.expect("flush planted refusal");
                    true
                })
                .expect("server task");
            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})))
                .await
                .expect("job");
            let result = race(
                &cx,
                &world.sender,
                &world.allocator,
                &job.job_ref(),
                spec(clock.now_utc(), 20),
            )
            .await
            .expect("race result");
            assert!(matches!(result.end, RaceEnd::Aborted { .. }), "{result:?}");
            assert_eq!(result.released, 0);
            assert_eq!(result.final_frames_in_one_write, 0);
            assert_eq!(completed.load(Ordering::SeqCst), 0, "no complete request");
            assert_eq!(net.dials_to(PEER).len(), 1);
            drop(job.finish(json!({})));
            drop(world.sender);
            assert!(server.join(&cx).await.expect("server sent reset"));
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn stale_readiness_ack_and_overhead_cannot_hide_goaway_before_release() {
    use asupersync::http::h2::frame::{GoAwayFrame, PingFrame};
    use asupersync::http::h2::{ErrorCode, Frame};
    use asupersync::io::AsyncWriteExt;
    use asupersync::net::tcp::TcpListenerApi;

    let run = Lab::new("h2-race-overhead-goaway")
        .workers(3)
        .max_steps(4_000_000)
        .run(86, |cx| async move {
            let dir = tempfile::tempdir().expect("fixture");
            let clock = LabClock::default().shared();
            let net = VirtualNet::new();
            let listener = net.listen(PEER);
            let pki = LabPki::new(86, clock.clone()).expect("lab PKI");
            let root = pki.root().cert_der().to_vec();
            let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::new(tls);
            let world = world(dir.path(), &clock, &net, root, 2);
            let peers = net.start(&cx).expect("network");
            let server_clock = clock.clone();
            let mut server = cx
                .spawn(move |_cx| async move {
                    let (socket, _) = listener.accept().await.expect("accept");
                    let mut driver = Driver::server(
                        acceptor.accept(socket).await.expect("TLS"),
                        Limits::default(),
                        server_clock,
                        NoopRecorder,
                        AllowAll,
                    );
                    driver.handshake().await.expect("handshake");
                    let mut heads = 0;
                    while heads < 2 {
                        if matches!(
                            driver.next_event().await.expect("event"),
                            Some(Event::Head { .. })
                        ) {
                            heads += 1;
                        }
                    }
                    let (mut io, _, _) = driver.into_parts();
                    let stale =
                        teapot_engine::h2::raw::encode(&Frame::Ping(PingFrame::ack(*b"tprace01")))
                            .expect("encode stale readiness ACK");
                    io.write_all(stale.bytes())
                        .await
                        .expect("send stale readiness ACK");
                    for index in 0..80_u64 {
                        let ping = teapot_engine::h2::raw::encode(&Frame::Ping(PingFrame::new(
                            index.to_be_bytes(),
                        )))
                        .expect("encode PING");
                        io.write_all(ping.bytes()).await.expect("send PING");
                    }
                    let goaway = teapot_engine::h2::raw::encode(&Frame::GoAway(GoAwayFrame::new(
                        0,
                        ErrorCode::NoError,
                    )))
                    .expect("encode GOAWAY");
                    io.write_all(goaway.bytes()).await.expect("send GOAWAY");
                    io.flush().await.expect("flush planted GOAWAY");
                })
                .expect("server task");
            let job = world
                .jobs
                .start(&cx, JobSpec::new(JOB_KIND, json!({})))
                .await
                .expect("job");
            let result = race(
                &cx,
                &world.sender,
                &world.allocator,
                &job.job_ref(),
                spec(clock.now_utc(), 2),
            )
            .await
            .expect("race result");
            assert!(matches!(result.end, RaceEnd::Aborted { .. }), "{result:?}");
            assert_eq!(result.released, 0);
            assert_eq!(result.release_ambiguous, 0);
            assert_eq!(result.final_frames_in_one_write, 0);
            assert_eq!(net.dials_to(PEER).len(), 1);
            drop(job.finish(json!({})));
            drop(world.sender);
            server.join(&cx).await.expect("server sent GOAWAY");
            peers.stop(&cx).await;
        });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn nineteen_units_refuse_twenty_streams_before_any_connection() {
    let run = Lab::new("h2-race-units").run(83, |cx: Cx| async move {
        let dir = tempfile::tempdir().expect("fixture");
        let clock = LabClock::default().shared();
        let net = VirtualNet::new();
        let _listener = net.listen(PEER);
        let pki = LabPki::new(83, clock.clone()).expect("lab PKI");
        let world = world(dir.path(), &clock, &net, pki.root().cert_der().to_vec(), 19);
        let job = world
            .jobs
            .start(&cx, JobSpec::new(JOB_KIND, json!({})))
            .await
            .expect("job");
        let refused = race(
            &cx,
            &world.sender,
            &world.allocator,
            &job.job_ref(),
            spec(clock.now_utc(), 20),
        )
        .await
        .expect_err("whole-race refusal");
        assert!(
            matches!(
                refused,
                RaceError::Units {
                    wanted: 20,
                    left: Some(19),
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(world.allocator.left(), Some(19));
        net.assert_no_dials();
        net.assert_untouched(PEER);
        drop(job.finish(json!({})));
    });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[test]
fn cleartext_h2_race_refuses_before_units_admissions_or_dial() {
    let run = Lab::new("h2-race-cleartext-refusal").run(89, |cx: Cx| async move {
        let dir = tempfile::tempdir().expect("fixture");
        let clock = LabClock::default().shared();
        let net = VirtualNet::new();
        let pki = LabPki::new(89, clock.clone()).expect("lab PKI");
        let world = world(dir.path(), &clock, &net, pki.root().cert_der().to_vec(), 2);
        let job = world
            .jobs
            .start(&cx, JobSpec::new(JOB_KIND, json!({})).rate(1))
            .await
            .expect("job");
        let jobref = job.job_ref();
        let mut cleartext = RaceSpec::copies(
            &cleartext_request(clock.now_utc(), HOST, 443),
            2,
            "unsupported cleartext h2 race",
        );
        cleartext.protocol = RaceProtocol::Http2SinglePacket;
        let refused = race(&cx, &world.sender, &world.allocator, &jobref, cleartext)
            .await
            .expect_err("h2c is unsupported");
        assert!(
            matches!(
                refused,
                RaceError::UnsupportedTransport {
                    protocol: RaceProtocol::Http2SinglePacket,
                    scheme: Scheme::Http,
                }
            ),
            "{refused:?}"
        );
        assert_eq!(refused.reason(), "race-unsupported-transport");
        assert!(refused.to_string().contains("nothing was sent"));
        assert_eq!(world.allocator.left(), Some(2), "all units remain usable");
        assert_eq!(
            jobref.counters(),
            JobCounters::default(),
            "no admission budget"
        );
        net.assert_no_dials();

        let before = cx.now();
        let admission_after_refusal = jobref
            .admit(
                &cx,
                "after unsupported cleartext h2 race",
                &RequestTarget::new("http", HOST.to_owned(), 443),
            )
            .await
            .expect("the refused race consumed no shared rate turn");
        assert_eq!(
            cx.now(),
            before,
            "the next admission starts without a rate delay"
        );
        drop(admission_after_refusal);
        drop(job.finish(json!({})));
        drop(world.sender);
    });
    assert!(run.report.quiescent, "{:?}", run.report);
}

#[derive(Clone)]
struct CountingTcpDialer {
    dials: Arc<AtomicUsize>,
}

impl Dial for CountingTcpDialer {
    type Stream = <teapot_engine::upstream::dial::TcpDialer as Dial>::Stream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        use teapot_engine::upstream::dial::TcpDialer;

        self.dials.fetch_add(1, Ordering::SeqCst);
        TcpDialer.dial(cx, addr, timeout).await
    }
}

#[test]
fn real_loopback_cleartext_h2_refusal_opens_no_socket_and_sends_no_bytes() {
    use asupersync::runtime::RuntimeBuilder;
    use teapot_engine::clock::SystemClock;

    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback origin");
    listener.set_nonblocking(true).expect("nonblocking origin");
    let origin = listener.local_addr().expect("origin address");
    let dials = Arc::new(AtomicUsize::new(0));
    let dialer = CountingTcpDialer {
        dials: Arc::clone(&dials),
    };
    let runtime = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        let clock = SystemClock::shared();
        let gate = Gate::unbound(GateSettings::default(), clock.clone());
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse("127.0.0.1").expect("scope")),
            Ok(true)
        );
        gate.scope().replace(scope);
        let stop = StopController::new(gate.clone(), clock.clone());
        let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
        let allocator = Allocator::off();
        let jobs = Jobs::new(JobsParts {
            stop: stop.clone(),
            window: window.clone(),
            allocator: allocator.clone(),
            clock: clock.clone(),
            gate: gate.clone(),
            scope: gate.scope().clone(),
            instance: "h2-cleartext-loopback".to_owned(),
            limits: teapot_store::config::jobs::JobLimits::default(),
            records: MemoryRecords::new(),
            challenge_host_limit: 3,
            challenge_solve: true,
        });
        let connector = Connector::new(ConnectorParts {
            resolver: Arc::new(
                ScriptedResolver::new().script("127.0.0.1", [Step::answer([origin.ip()])]),
            ),
            dialer: Arc::new(dialer),
            admit: Arc::new(gate.clone()),
            tls: None,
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
            gate: gate.clone(),
            window,
            allocator: allocator.clone(),
            capture: None,
            bus: EventBus::new(BusConfig::default(), Counters::shared()),
            clock: clock.clone(),
            settings: ReplaySettings::new(TIME),
        });
        let sender = SessionSend::new(client, Sessions::new(clock.clone()));
        let job = jobs
            .start(&cx, JobSpec::new(JOB_KIND, json!({})).rate(1))
            .await
            .expect("job");
        let jobref = job.job_ref();
        let mut spec = RaceSpec::copies(
            &cleartext_request(clock.now_utc(), "127.0.0.1", origin.port()),
            2,
            "real cleartext h2 refusal",
        );
        spec.protocol = RaceProtocol::Http2SinglePacket;
        let refused = race(&cx, &sender, &allocator, &jobref, spec)
            .await
            .expect_err("h2c is unsupported");
        assert!(
            matches!(refused, RaceError::UnsupportedTransport { .. }),
            "{refused:?}"
        );
        assert_eq!(
            jobref.counters(),
            JobCounters::default(),
            "no admission budget"
        );
        drop(job.finish(json!({})));
        drop(sender);
    });
    assert_eq!(dials.load(Ordering::SeqCst), 0, "no TCP dial was attempted");
    let accept = listener.accept();
    assert_eq!(
        accept
            .expect_err("the origin accepted no connection")
            .kind(),
        std::io::ErrorKind::WouldBlock,
        "the real origin received zero connection bytes"
    );
}

#[test]
fn second_members_final_candidate_refusal_preserves_units_and_dials_nothing() {
    let run = Lab::new("h2-race-late-member-refusal").run(87, |cx: Cx| async move {
        let dir = tempfile::tempdir().expect("fixture");
        let clock = LabClock::default().shared();
        let net = VirtualNet::new();
        let _listener = net.listen(PEER);
        let pki = LabPki::new(87, clock.clone()).expect("lab PKI");
        let request_candidates = Arc::new(AtomicUsize::new(0));
        let witness = Arc::clone(&request_candidates);
        let world = world_with_connector_admit(
            dir.path(),
            &clock,
            &net,
            pki.root().cert_der().to_vec(),
            2,
            move |gate| {
                Arc::new(RefuseSecondRaceMember {
                    gate: gate.clone(),
                    request_candidates: witness,
                })
            },
        );
        let job = world
            .jobs
            .start(&cx, JobSpec::new(JOB_KIND, json!({})).rate(1))
            .await
            .expect("job");
        let result = race(
            &cx,
            &world.sender,
            &world.allocator,
            &job.job_ref(),
            spec(clock.now_utc(), 2),
        )
        .await
        .expect("whole race settles as refused");
        assert!(matches!(result.end, RaceEnd::Aborted { .. }), "{result:?}");
        assert_eq!(result.released, 0);
        assert_eq!(result.release_ambiguous, 0);
        assert_eq!(result.final_frames_in_one_write, 0);
        assert_eq!(world.allocator.left(), Some(2), "no unit was consumed");
        assert_eq!(request_candidates.load(Ordering::SeqCst), 2);
        net.assert_no_dials();
        net.assert_untouched(PEER);
        let after_refusal = cx.now();
        let after_refusal_admission = job
            .job_ref()
            .admit(
                &cx,
                "after definitely withheld race",
                &RequestTarget::new("https", HOST.to_owned(), 443),
            )
            .await
            .expect("the unused group turn was refunded");
        assert_eq!(
            cx.now(),
            after_refusal,
            "a definite pre-write refusal leaves no rate delay"
        );
        drop(after_refusal_admission);
        drop(job.finish(json!({})));
    });
    assert!(run.report.quiescent, "{:?}", run.report);
}

/// bn-1wv04: the network, and `scope clear` once a dial is made: after the
/// race's last check before its dial, before its first `HEADERS`.
struct ClearsAtDial {
    net: VirtualNet,
    gate: Arc<Mutex<Option<Gate>>>,
}

impl Dial for ClearsAtDial {
    type Stream = NetStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<NetStream, DialError> {
        let stream = self.net.dial(cx, addr, timeout).await?;
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let gate = gate.expect("the world's gate");
        gate.scope().replace(Scope::default());
        Ok(stream)
    }
}

#[test]
fn a_race_whose_host_leaves_the_scope_once_it_is_connected_opens_no_stream() {
    let run = Lab::new("h2-race-scope-change").run(88, |cx: Cx| async move {
        let dir = tempfile::tempdir().expect("fixture");
        let clock = LabClock::default().shared();
        let net = VirtualNet::new();
        let listener = net.listen(PEER);
        let pki = LabPki::new(88, clock.clone()).expect("lab PKI");
        let mut tls = pki.server_config(HOST, Variant::Valid).expect("server TLS");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::new(tls);
        let server_clock = clock.clone();
        let mut server = cx
            .spawn(move |_cx: Cx| async move {
                let (socket, _) = listener.accept().await.expect("accept");
                let tls = acceptor.accept(socket).await.expect("TLS");
                let mut driver =
                    Driver::server(tls, Limits::default(), server_clock, NoopRecorder, AllowAll);
                driver.handshake().await.expect("server handshake");
                let mut heads = 0;
                while let Ok(Some(event)) = driver.next_event().await {
                    heads += usize::from(matches!(event, Event::Head { .. }));
                }
                heads
            })
            .expect("spawn server");
        let slot = Arc::new(Mutex::new(None));
        let filled = Arc::clone(&slot);
        let world = world_with_dial(
            dir.path(),
            &clock,
            Arc::new(ClearsAtDial {
                net: net.clone(),
                gate: slot,
            }),
            pki.root().cert_der().to_vec(),
            2,
            move |gate| {
                *filled.lock().unwrap_or_else(PoisonError::into_inner) = Some(gate.clone());
                Arc::new(gate.clone())
            },
        );
        let job = world
            .jobs
            .start(&cx, JobSpec::new(JOB_KIND, json!({})))
            .await
            .expect("job");
        let race_spec = spec(clock.now_utc(), 2);
        let result = race(
            &cx,
            &world.sender,
            &world.allocator,
            &job.job_ref(),
            race_spec,
        )
        .await
        .expect("the race was admitted");
        assert!(matches!(result.end, RaceEnd::Aborted { .. }), "{result:?}");
        assert_eq!(result.released, 0);
        assert_eq!(net.dials_to(PEER).len(), 1, "it was connected");
        assert_eq!(world.allocator.left(), Some(2), "no unit was used");
        drop(job.finish(json!({})));
        drop(world);
        assert_eq!(server.join(&cx).await.expect("server"), 0, "no HEADERS");
    });
    drop(run);
}
