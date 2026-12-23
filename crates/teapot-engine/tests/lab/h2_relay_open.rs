//! Relay cancellation after the origin has seen HEADERS but before open acknowledgement.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use asupersync::Cx;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::tls::TlsAcceptor;
use teapot_core::flow::{ConnectionFacts, Destination, FlowId, FlowState, Scheme};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::watch::Recheck;
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::pipeline::stage::{RequestEdit, Stage, StageOutcome, StageSlot, Stages};
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::{OUTCOME_UNKNOWN_TAG, WIRE_UNKNOWN_TAG};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetListener, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;

use super::h2_upstream::{ALLOWED, FlushPause, PASS, PEER, SHORT};

const PROXY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

#[derive(Clone, Copy)]
enum Cut {
    Revoke,
    Disconnect,
    Deadline,
}

pub struct RemapPort;

impl Stage for RemapPort {
    fn name(&self) -> &'static str {
        "h2-relay-open-remap"
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        if edit.destination().port == 8443 {
            teapot_engine::rules::map_remote::apply(
                edit,
                &Destination {
                    scheme: Scheme::Https,
                    host: ALLOWED.to_owned(),
                    port: PEER.port(),
                },
            );
        }
        StageOutcome::Continue
    }
}

#[test]
fn relay_revocation_during_open_records_possible_emission_and_charge() {
    check_relay_open(Cut::Revoke);
}

#[test]
fn relay_client_disconnect_during_open_records_possible_emission_and_charge() {
    check_relay_open(Cut::Disconnect);
}

#[test]
fn relay_open_deadline_records_possible_emission_and_charge() {
    check_relay_open(Cut::Deadline);
}

#[allow(
    clippy::too_many_lines,
    reason = "the pass, peer, relay and durable witnesses use one local fixture"
)]
fn check_relay_open(cut: Cut) {
    let fixture = tempfile::tempdir().expect("fixture");
    let pass = fixture.path().join("engagement.toml");
    std::fs::write(&pass, PASS).expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("pass mode");
    let state = fixture.path().join("ledger");
    std::fs::create_dir(&state).expect("ledger");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("ledger mode");
    let project = ProjectDir::new(fixture.path().join("project"));
    let acquired = project.acquire("h2-relay-open").expect("project lock");
    let capture = CaptureSupervisor::start(
        SupervisorParts {
            dir: project.clone(),
            writer: WriterConfig {
                batch_window: Duration::from_millis(5),
                ..WriterConfig::default()
            },
            blobs: BlobConfig::default(),
            budget: BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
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

    let run = Lab::new("h2-relay-open")
        .workers(4)
        .run(27, move |cx| async move {
            let net = VirtualNet::new();
            let proxy = net.listen(PROXY);
            let origin = net.listen(PEER);
            let clock = LabClock::default().shared();
            let pki = LabPki::new(27, clock.clone()).expect("lab PKI");
            let mut tls = pki
                .server_config(ALLOWED, Variant::Valid)
                .expect("origin TLS");
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let gate = Arc::new(load::open(
                Some(&PassLocation {
                    path: pass.clone(),
                    source: PassSource::Flag,
                }),
                GateSettings {
                    relay: RelayPolicy::Block,
                    required: true,
                },
                clock.clone(),
            ));
            let mut scope = Scope::default();
            scope
                .add(ScopeEntry::parse(ALLOWED).expect("scope"))
                .expect("scope entry");
            gate.scope().replace(scope);
            let stop = StopController::new((*gate).clone(), clock.clone());
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(hallpass::StateDir::new(state))),
                SpendOn::Caller,
            );
            let pause = FlushPause::new(net.clone());
            let mut relay = ConnContext::new(
                clock.clone(),
                Arc::new(ScriptedResolver::new().script(ALLOWED, [Step::answer([PEER.ip()])])),
                Arc::new(pause.clone()),
                ConnSettings::new(SHORT, SHORT),
            );
            let mut parts = RelayParts::new(gate.clone(), vec![PROXY]);
            parts.tls = Some(
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.root().cert_der().to_vec()]),
                )
                .expect("origin trust"),
            );
            relay = relay.with_relay(parts);
            relay.capture = Some(handle);
            relay.allocator = allocator.clone();
            relay.interception =
                Arc::new(Interception::default().with_http2(Some(Limits::default())));
            relay.streaming.stages = Stages::new(vec![(StageSlot::Rules, Arc::new(RemapPort))]);
            relay.relay.upstream_response = SHORT;
            let relay = Arc::new(relay);

            let observed = Arc::new(AtomicBool::new(false));
            let peer_seen = observed.clone();
            let peer_pause = pause.clone();
            let mut peer = cx
                .spawn(move |_pcx| async move {
                    let (socket, _) = origin.accept().await.expect("origin accept");
                    let tls = TlsAcceptor::new(tls)
                        .accept(socket)
                        .await
                        .expect("origin TLS");
                    assert_eq!(tls.alpn_protocol(), Some(&b"h2"[..]));
                    let mut driver =
                        Driver::server(tls, Limits::default(), clock, NoopRecorder, AllowAll);
                    driver.handshake().await.expect("origin SETTINGS");
                    let mut paths = Vec::new();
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
                        assert!(
                            headers
                                .iter()
                                .any(|header| header.name == ":method" && header.value == "GET")
                        );
                        if path == "/warm" {
                            driver
                                .send_headers(stream_id, vec![Header::new(":status", "204")], true)
                                .await
                                .expect("warm response");
                            continue;
                        }
                        while !peer_pause.waiting() {
                            asupersync::runtime::yield_now().await;
                        }
                        peer_seen.store(true, Ordering::Release);
                        if matches!(cut, Cut::Revoke) {
                            std::fs::write(
                                &pass,
                                PASS.replace("revoked = false", "revoked = true"),
                            )
                            .expect("revoke pass");
                            assert!(matches!(gate.recheck(), Recheck::Stopped(_)));
                        }
                    }
                    paths
                })
                .expect("spawn origin");

            let warm = serve_one(&cx, &net, &proxy, relay.clone(), ALLOWED, "/warm", None).await;
            assert!(warm.starts_with(b"HTTP/1.1 204"), "{warm:?}");
            assert_eq!(allocator.status().expect("budget").spent, Some(0));
            pause.arm();
            let started = cx.now();
            let disconnect = matches!(cut, Cut::Disconnect).then_some(&*observed);
            let reply = serve_one(
                &cx,
                &net,
                &proxy,
                relay,
                &format!("{ALLOWED}:8443"),
                "/interrupted",
                disconnect,
            )
            .await;
            let elapsed =
                Duration::from_nanos(cx.now().as_nanos().saturating_sub(started.as_nanos()));
            assert!(
                observed.load(Ordering::Acquire),
                "origin saw HEADERS before interruption"
            );
            assert!(
                reply.is_empty(),
                "a possible emission got a false reply: {reply:?}"
            );
            assert_eq!(
                elapsed >= SHORT,
                matches!(cut, Cut::Deadline),
                "external interruption should wake the owner before its deadline"
            );
            let paths = peer.join(&cx).await.expect("origin task closed");
            assert_eq!(paths, ["/warm", "/interrupted"], "no automatic retry");
            assert_eq!(net.dials_to(PEER).len(), 1, "one pooled TLS connection");
            assert_eq!(
                allocator.status().expect("budget").spent,
                Some(1),
                "one charge for the edited destination"
            );
        });
    assert!(run.report.quiescent);
    capture.shutdown().expect("commit capture");

    let reader = FlowReader::open(&project).expect("reader");
    let flow = reader
        .get(FlowId(2))
        .expect("read attempted request")
        .expect("persisted attempted request");
    assert_eq!(flow.state, FlowState::Interrupted);
    assert_eq!(flow.connection.server_addr, Some(PEER));
    for tag in [
        "upstream-h2-stream:3",
        WIRE_UNKNOWN_TAG,
        OUTCOME_UNKNOWN_TAG,
    ] {
        assert!(
            flow.annotations.tags.iter().any(|t| t == tag),
            "missing {tag}: {flow:?}"
        );
    }
    let cause = match cut {
        Cut::Revoke => "closed by the pass gate",
        Cut::Disconnect => "client disconnected",
        Cut::Deadline => "stream open timed out",
    };
    assert!(
        flow.error
            .as_deref()
            .is_some_and(|error| error.contains(cause)),
        "{flow:?}"
    );
    assert!(flow.response_sent.is_none());
    let sent = flow.request_sent.expect("recorded upstream HEADERS");
    let line = sent.line.expect("sent line");
    assert_eq!(line.version.as_bytes(), b"HTTP/2");
    assert_eq!(line.target.as_bytes(), b"/interrupted");
    assert_eq!(sent.raw_head.as_bytes()[3], 1);
}

async fn serve_one(
    cx: &Cx,
    net: &VirtualNet,
    proxy: &NetListener,
    relay: Arc<ConnContext<ScriptedResolver, FlushPause>>,
    authority: &str,
    path: &str,
    disconnect: Option<&AtomicBool>,
) -> Vec<u8> {
    let mut client = net.client(PROXY).expect("downstream client");
    let (server, _) = proxy.accept().await.expect("accept downstream");
    let mut task = cx
        .spawn(move |cx| async move {
            Box::pin(serve_http1(
                &cx,
                &relay,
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
    client.write_all(format!("GET https://{authority}{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").as_bytes()).await.expect("write downstream request");
    let mut reply = Vec::new();
    if let Some(observed) = disconnect {
        while !observed.load(Ordering::Acquire) {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        drop(client);
    } else {
        client.read_to_end(&mut reply).await.expect("client reply");
    }
    task.join(cx).await.expect("relay finishes");
    reply
}
