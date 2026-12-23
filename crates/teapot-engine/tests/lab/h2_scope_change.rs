//! bn-1wv04: a native request offering HTTP/2 that waits when its host leaves
//! the scope is not sent, on any of its two waits: for a stream of a shared
//! connection at its stream limit, and for another request's dial to the
//! same host. The waits of HTTP/1 are in `scope_suite`.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::time::sleep;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use teapot_api::registry::{CommandError, Exit};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::obs::counters::Counters;
use teapot_engine::replay::{ReplayClient, ReplayParts, ReplaySettings, SendError};
use teapot_engine::stop::StopController;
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

use super::h2_upstream::{ALLOWED, PASS, PEER, SHORT, send};
use super::scope_seam::{WriteSeam, bounded_test};

/// Long enough, in virtual time, for every task to reach its wait.
const SETTLE: Duration = Duration::from_millis(100);

/// The scope of [`ALLOWED`]'s `paths` alone.
fn only(paths: &[&str]) -> Scope {
    let mut scope = Scope::default();
    for path in paths {
        let entry = ScopeEntry::parse(ALLOWED).and_then(|entry| entry.with_path(path));
        assert_eq!(scope.add(entry.expect("scope entry")), Ok(true));
    }
    scope
}

/// What the peer speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Speaks {
    /// HTTP/2 with one stream at a time: the others wait for it.
    OneStream,
    /// HTTP/1.1 only, its first handshake held: the others wait for the
    /// first one's dial.
    Http1,
    /// HTTP/2. The change comes when `/item/1` has its place on the shared
    /// connection and passed its checks, right before its `HEADERS`.
    AtHeaders,
    /// HTTP/2. The change comes while `/item/1`'s `HEADERS` are written.
    InHeaders,
}

/// The gate, which takes `/item/1` out of the scope at the `at`-th address
/// check.
struct LeavesAt {
    gate: Gate,
    at: usize,
    asked: AtomicUsize,
    /// It leaves in the next write instead.
    in_write: Option<Arc<WriteSeam>>,
}

/// The network, whose streams write through the seam.
#[derive(Clone)]
struct SeamNet(VirtualNet, Arc<WriteSeam>);

struct SeamStream(NetStream, Arc<WriteSeam>);

impl Dial for SeamNet {
    type Stream = SeamStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<SeamStream, DialError> {
        let stream = self.0.dial(cx, addr, timeout).await?;
        Ok(SeamStream(stream, Arc::clone(&self.1)))
    }
}

impl AsyncRead for SeamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SeamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let seam = Arc::clone(&self.1);
        seam.write(|| Pin::new(&mut self.0).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Admit for LeavesAt {
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        let admission = self.gate.admit(candidate);
        if self.asked.fetch_add(1, Ordering::SeqCst) + 1 == self.at {
            let (scope, next) = (self.gate.scope(), only(&["/item/0", "/item/2"]));
            match &self.in_write {
                Some(seam) => seam.arm(scope.clone(), next),
                None => drop(scope.replace(next)),
            }
        }
        admission
    }
}

/// Sends `/item/0`, then `/item/1` and `/item/2`, which wait for the first.
/// Then `/item/1` leaves the scope and the first goes on. The paths the peer
/// saw and its connections are asserted.
#[allow(
    clippy::too_many_lines,
    reason = "the peer, the three requests and the change form one witness"
)]
fn one_of_two_waiting_leaves_the_scope(speaks: Speaks) {
    let dir = tempfile::tempdir().expect("fixture");
    let pass = dir.path().join("engagement.toml");
    std::fs::write(&pass, PASS).expect("write fixture");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).expect("state directory");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod");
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
    gate.scope().replace(only(&["/*"]));
    let lab = Lab::new("h2-scope-change").workers(4).max_steps(2_000_000);
    let run = lab.run(11, move |cx| async move {
        let net = VirtualNet::new();
        let listener = net.listen(PEER);
        let pki = LabPki::new(11, clock.clone()).expect("lab PKI");
        let mut server_tls = pki
            .server_config(ALLOWED, Variant::Valid)
            .expect("server TLS");
        server_tls.alpn_protocols = match speaks {
            Speaks::Http1 => vec![b"http/1.1".to_vec()],
            _ => vec![b"h2".to_vec()],
        };
        let acceptor = TlsAcceptor::new(server_tls);
        let stop = StopController::new(gate.clone(), clock.clone());
        let allocator = Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(hallpass::StateDir::new(state))),
            SpendOn::Caller,
        );
        let seam = Arc::<WriteSeam>::default();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 36));
        let connector = Connector::new(ConnectorParts {
            resolver: Arc::new(ScriptedResolver::new().script(ALLOWED, [Step::answer([ip])])),
            dialer: Arc::new(SeamNet(net.clone(), Arc::clone(&seam))),
            admit: match speaks {
                // Each request is asked about at its connect, then at its
                // stream: the fourth is `/item/1`'s stream.
                Speaks::AtHeaders | Speaks::InHeaders => Arc::new(LeavesAt {
                    gate: gate.clone(),
                    at: 4,
                    asked: AtomicUsize::new(0),
                    in_write: (speaks == Speaks::InHeaders).then(|| Arc::clone(&seam)),
                }),
                _ => Arc::new(gate.clone()),
            },
            tls: Some(
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
                )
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
        let time = RequestTime {
            connect: SHORT,
            head: SHORT,
            body_idle: SHORT,
        };
        let client = ReplayClient::new(ReplayParts {
            connector: Arc::new(connector),
            window: Window::new(gate.clone(), stop, clock.clone(), time),
            gate: gate.clone(),
            allocator: allocator.clone(),
            capture: None,
            bus: EventBus::new(BusConfig::default(), Counters::shared()),
            clock: clock.clone(),
            settings: ReplaySettings::new(time),
        });

        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let saw = Arc::clone(&seen);
        let (go, mut gate_opens) = oneshot::channel::<()>();
        let server_clock = clock.clone();
        let mut server = cx
            .spawn(move |cx: Cx| async move {
                let note = |path: &str| {
                    saw.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(path.to_owned());
                };
                let (socket, _) = listener.accept().await.expect("accept");
                if speaks == Speaks::Http1 {
                    gate_opens.recv(&cx).await.expect("the change has come");
                    let mut socket = Some(socket);
                    // `/item/0`, then `/item/2`: a connection each, or one.
                    let mut answered = 0;
                    while answered < 2 {
                        let socket = match socket.take() {
                            Some(socket) => socket,
                            None => listener.accept().await.expect("accept").0,
                        };
                        let mut tls = acceptor.accept(socket).await.expect("TLS");
                        let mut head = Vec::new();
                        let mut byte = [0; 1];
                        while tls.read_exact(&mut byte).await.is_ok() {
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                let text = String::from_utf8_lossy(&head).into_owned();
                                note(text.split(' ').nth(1).expect("path"));
                                head.clear();
                                tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                                    .await
                                    .expect("answer");
                                answered += 1;
                                if answered == 2 {
                                    break;
                                }
                            }
                        }
                    }
                    return;
                }
                let tls = acceptor.accept(socket).await.expect("TLS");
                let limits = Limits {
                    max_concurrent_streams: 1,
                    ..Limits::default()
                };
                let mut driver = Driver::server(tls, limits, server_clock, NoopRecorder, AllowAll);
                driver.handshake().await.expect("server handshake");
                let mut gate_opens = (speaks == Speaks::OneStream).then_some(gate_opens);
                while let Ok(Some(event)) = driver.next_event().await {
                    let Event::Head {
                        stream_id, headers, ..
                    } = event
                    else {
                        continue;
                    };
                    let path = headers.iter().find(|h| h.name == ":path").expect("path");
                    note(&path.value);
                    if let Some(mut gate_opens) = gate_opens.take() {
                        gate_opens.recv(&cx).await.expect("the change has come");
                    }
                    driver
                        .send_headers(stream_id, vec![Header::new(":status", "200")], true)
                        .await
                        .expect("answer");
                }
            })
            .expect("spawn server");

        let now = clock.now_utc();
        let mut tasks = Vec::new();
        for index in 0..3 {
            let client = client.clone();
            tasks.push(
                cx.spawn(move |cx: Cx| async move {
                    client.send(&cx, &send(ALLOWED, index, now)).await
                })
                .expect("spawn request"),
            );
            sleep(cx.now(), SETTLE).await;
        }
        let paths = || seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let started: &[&str] = match speaks {
            Speaks::OneStream => &["/item/0"],
            Speaks::Http1 => &[],
            Speaks::AtHeaders => &["/item/0", "/item/2"],
            Speaks::InHeaders => &["/item/0", "/item/1", "/item/2"],
        };
        assert_eq!(paths(), started, "the others wait");
        assert_eq!(
            net.dials_to(PEER).len(),
            1,
            "for the first one's connection"
        );

        if speaks == Speaks::InHeaders {
            seam.assert_waited();
            for mut task in tasks {
                let sent = task.join(&cx).await.expect("request task");
                let sent = sent.expect("sent before the change");
                assert_eq!(sent.last().expect("one hop").status, Some(200));
            }
            let late = client.send(&cx, &send(ALLOWED, 1, now)).await;
            assert!(matches!(late, Err(SendError::Gate(_))), "{late:?}");
            let units = allocator.status().expect("request ceiling");
            assert_eq!((units.handed, units.spent), (3, Some(3)), "{units:?}");
            drop(client);
            server.abort();
            let _ = server.join(&cx).await;
            return;
        }
        if speaks != Speaks::AtHeaders {
            gate.scope().replace(only(&["/item/0", "/item/2"]));
            go.send(&cx, ()).expect("the peer waits");
        }
        let mut results = Vec::new();
        for mut task in tasks {
            results.push(task.join(&cx).await.expect("request task"));
        }
        assert_eq!(paths(), ["/item/0", "/item/2"], "{speaks:?}");
        let out = results.remove(1).expect_err("out of scope");
        for kept in results {
            let kept = kept.expect("still in scope");
            assert_eq!(kept.last().expect("one hop").status, Some(200));
        }
        assert!(matches!(out, SendError::Gate(_)), "{out:?}");
        let command = CommandError::from(&out);
        assert_eq!(command.exit(), Exit::Refused);
        assert_eq!(command.reason(), "out-of-scope");
        let fix = command.fix().expect("a fix");
        assert!(fix.starts_with("teapot scope add "), "{fix}");

        // The withdrawn one's unit is back in hand; two were used.
        let units = allocator.status().expect("request ceiling");
        assert_eq!((units.handed, units.spent), (2, Some(2)), "{units:?}");
        assert_eq!(units.in_hand + units.handed, units.drawn, "{units:?}");
        assert_eq!(units.left, Some(98), "{units:?}");
        drop(client);
        if speaks == Speaks::Http1 {
            server.join(&cx).await.expect("server ended");
        } else {
            server.abort();
            let _ = server.join(&cx).await;
        }
    });
    drop(run);
}

#[test]
fn a_request_waiting_for_a_stream_is_not_sent_once_its_path_leaves_the_scope() {
    one_of_two_waiting_leaves_the_scope(Speaks::OneStream);
}

#[test]
fn a_request_waiting_for_anothers_dial_is_not_sent_once_its_path_leaves_the_scope() {
    one_of_two_waiting_leaves_the_scope(Speaks::Http1);
}

/// The refused stream's connection goes on: `/item/2` is sent on it.
#[test]
fn a_stream_admitted_on_a_shared_connection_is_not_opened_once_its_path_leaves_the_scope() {
    one_of_two_waiting_leaves_the_scope(Speaks::AtHeaders);
}

/// The change waits for the write of the `HEADERS`; the next request is
/// refused.
#[test]
fn a_scope_change_waits_for_the_write_of_a_streams_headers() {
    bounded_test(|| one_of_two_waiting_leaves_the_scope(Speaks::InHeaders));
}

/// A socket that takes nothing once `1` is set.
struct Blocks(NetStream, Arc<AtomicBool>);

impl AsyncRead for Blocks {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Blocks {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.1.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// th-1azwzb: the TLS stream of every upstream HTTP/2 connection, flushed,
/// with a socket that takes nothing: it still takes a whole `HEADERS` frame of
/// the default largest size, and part of one larger than its buffer. Only a
/// buffer that is full already makes a write wait.
#[test]
fn a_flushed_tls_stream_takes_headers_while_its_socket_takes_nothing() {
    Lab::new("h2-tls-blocked").run(3, |cx| async move {
        let clock = LabClock::default().shared();
        let net = VirtualNet::new();
        let listener = net.listen(PEER);
        let pki = LabPki::new(3, clock.clone()).expect("lab PKI");
        let mut server_tls = pki.server_config(ALLOWED, Variant::Valid).expect("TLS");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let mut server = cx
            .spawn(move |_| async move {
                let (socket, _) = listener.accept().await.expect("accept");
                TlsAcceptor::new(server_tls)
                    .accept(socket)
                    .await
                    .expect("TLS")
            })
            .expect("spawn server");
        let trust = TrustSettings::only(vec![pki.root().cert_der().to_vec()]);
        let upstream = UpstreamTls::new(clock, &trust).expect("upstream TLS");
        let (config, _verified) = upstream.for_connection_with_http2(false, true);
        let blocked = Arc::new(AtomicBool::new(false));
        let socket = Blocks(
            net.dial(&cx, PEER, SHORT).await.expect("dial"),
            blocked.clone(),
        );
        let mut tls = TlsConnector::new(config)
            .connect_with_cx(&cx, ALLOWED, socket)
            .await
            .expect("handshake");
        assert_eq!(tls.alpn_protocol(), Some(&b"h2"[..]));
        let mut write = async |len: usize| {
            let bytes = vec![0_u8; len];
            poll_fn(|task| Poll::Ready(Pin::new(&mut tls).poll_write(task, &bytes))).await
        };
        assert!(matches!(write(1).await, Poll::Ready(Ok(1))));
        blocked.store(true, Ordering::SeqCst);
        let largest = 9 + 16_384;
        let taken = write(largest).await;
        assert!(
            matches!(taken, Poll::Ready(Ok(n)) if n == largest),
            "{taken:?}"
        );
        let beyond = write(100_000).await;
        assert!(
            matches!(beyond, Poll::Ready(Ok(n)) if n > 0 && n < 100_000),
            "{beyond:?}"
        );
        let full = write(largest).await;
        assert!(full.is_pending(), "{full:?}");
        drop(server.join(&cx).await.expect("server"));
    });
}
