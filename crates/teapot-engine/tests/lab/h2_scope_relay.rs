//! bn-2qgic: requests through the proxy that wait for a stream of a full
//! shared HTTP/2 connection when their path leaves the scope: one a rule
//! redirects, and one of a job. The refusal the client gets, the job's list
//! and the units. A replay's are in `h2_scope_change`.
//!
//! Two checks refuse here, and either is enough: the relay asks the gate
//! again once it has the stream, and the connection's owner decides where it
//! opens it (`gate/scope.rs`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::channel::oneshot;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;
use serde_json::json;
use teapot_core::flow::{ConnectionFacts, Origin};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::pipeline::stage::{StageSlot, Stages};
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::stop::StopController;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::jobs::JobLimits;

use super::h2_relay_open::RemapPort;
use super::h2_upstream::{ALLOWED, PASS, PEER, SHORT};

const PROXY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
/// Long enough, in virtual time, for a request to reach its wait.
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

/// `/first` holds the peer's one stream; `/out` and `/kept` wait for it when
/// the scope loses `/out`. With `job` they are a crawl's; without, a rule
/// sends them there from another port. Returns the reply to `/out`.
#[allow(
    clippy::too_many_lines,
    reason = "the peer, the three requests and the change form one witness"
)]
fn out_leaves_the_scope_while_it_waits(job: bool) -> String {
    let dir = tempfile::tempdir().expect("fixture");
    let pass = dir.path().join("engagement.toml");
    std::fs::write(&pass, PASS).expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).expect("state directory");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let clock = LabClock::default().shared();
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path: pass,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: true,
        },
        clock.clone(),
    ));
    gate.scope().replace(only(&["/*"]));
    let lab = Lab::new("h2-scope-relay").workers(4).max_steps(2_000_000);
    lab.run(13, move |cx| async move {
        let net = VirtualNet::new();
        let proxy = net.listen(PROXY);
        let origin = net.listen(PEER);
        let pki = LabPki::new(13, clock.clone()).expect("lab PKI");
        let mut tls = pki.server_config(ALLOWED, Variant::Valid).expect("TLS");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let stop = StopController::new((*gate).clone(), clock.clone());
        let allocator = Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(hallpass::StateDir::new(state))),
            SpendOn::Caller,
        );
        let time = RequestTime {
            connect: SHORT,
            head: SHORT,
            body_idle: SHORT,
        };
        let jobs = Jobs::new(JobsParts {
            stop: stop.clone(),
            window: Window::new((*gate).clone(), stop.clone(), clock.clone(), time),
            allocator: allocator.clone(),
            clock: clock.clone(),
            gate: (*gate).clone(),
            scope: gate.scope().clone(),
            instance: "h2-scope-relay".to_owned(),
            limits: JobLimits::default(),
            records: MemoryRecords::new() as Arc<dyn JobRecords>,
            challenge_host_limit: 3,
            challenge_solve: true,
        });
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job starts");

        let mut parts = RelayParts::new(gate.clone(), vec![PROXY]);
        let trust = TrustSettings::only(vec![pki.root().cert_der().to_vec()]);
        parts.tls = Some(UpstreamTls::new(clock.clone(), &trust).expect("trust"));
        let answers = vec![Step::answer([PEER.ip()]); 8];
        let mut relay = ConnContext::new(
            clock.clone(),
            Arc::new(ScriptedResolver::new().script(ALLOWED, answers)),
            Arc::new(net.clone()),
            ConnSettings::new(SHORT, SHORT),
        )
        .with_relay(parts);
        relay.allocator = allocator.clone();
        relay.stop = Some(stop);
        relay.interception = Arc::new(Interception::default().with_http2(Some(Limits::default())));
        relay.relay.upstream_response = SHORT;
        let role = if job {
            relay.job = Some(Arc::new(JobTraffic::new(handle.job_ref(), Origin::Crawl)));
            ListenerRole::Job(Origin::Crawl)
        } else {
            relay.streaming.stages = Stages::new(vec![(StageSlot::Rules, Arc::new(RemapPort))]);
            ListenerRole::Main
        };
        let relay = Arc::new(relay);

        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let saw = Arc::clone(&seen);
        let (go, mut changed) = oneshot::channel::<()>();
        let mut peer = cx
            .spawn(move |cx| async move {
                let (socket, _) = origin.accept().await.expect("accept");
                let tls = TlsAcceptor::new(tls).accept(socket).await.expect("TLS");
                let limits = Limits {
                    max_concurrent_streams: 1,
                    ..Limits::default()
                };
                let mut driver = Driver::server(tls, limits, clock, NoopRecorder, AllowAll);
                driver.handshake().await.expect("SETTINGS");
                let mut changed = Some(&mut changed);
                while let Ok(Some(event)) = driver.next_event().await {
                    let Event::Head {
                        stream_id, headers, ..
                    } = event
                    else {
                        continue;
                    };
                    let path = headers.iter().find(|h| h.name == ":path").expect("path");
                    saw.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(path.value.clone());
                    if let Some(changed) = changed.take() {
                        changed.recv(&cx).await.expect("the change has come");
                    }
                    driver
                        .send_headers(stream_id, vec![Header::new(":status", "204")], true)
                        .await
                        .expect("answer");
                }
            })
            .expect("spawn peer");
        let paths = || seen.lock().unwrap_or_else(PoisonError::into_inner).clone();

        let authority = if job {
            ALLOWED.to_owned()
        } else {
            format!("{ALLOWED}:8443")
        };
        let mut clients = Vec::new();
        for path in ["/first", "/out", "/kept"] {
            let mut client = net.client(PROXY).expect("client");
            let (server, _) = proxy.accept().await.expect("accept client");
            let relay = Arc::clone(&relay);
            let task = cx
                .spawn(move |cx| async move {
                    let info = ConnInfo {
                        facts: ConnectionFacts::default(),
                        role,
                        first: Vec::new(),
                        inside_tunnel: false,
                    };
                    Box::pin(serve_http1(&cx, &relay, server, info)).await
                })
                .expect("relay task");
            let request = format!(
                "GET https://{authority}{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.expect("request");
            clients.push((client, task));
            sleep(cx.now(), SETTLE).await;
        }
        assert_eq!(paths(), ["/first"], "the others wait");
        assert_eq!(net.dials_to(PEER).len(), 1, "for the one connection");

        gate.scope().replace(only(&["/kept"]));
        go.send(&cx, ()).expect("the peer waits");
        let mut replies = Vec::new();
        for (mut client, mut task) in clients {
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.expect("reply");
            let _ = task.join(&cx).await;
            replies.push(String::from_utf8(reply).expect("UTF-8"));
        }
        // `/first` is not covered any more either, but it had started.
        assert_eq!(paths(), ["/first", "/kept"]);
        assert!(replies[0].starts_with("HTTP/1.1 204"), "{}", replies[0]);
        assert!(replies[2].starts_with("HTTP/1.1 204"), "{}", replies[2]);
        assert_eq!(net.dials_to(PEER).len(), 1, "one connection for both");

        let units = allocator.status().expect("request ceiling");
        assert_eq!((units.handed, units.spent), (2, Some(2)), "{units:?}");
        assert_eq!(units.in_hand + units.handed, units.drawn, "{units:?}");

        let (by_reason, listed) = handle.refusals();
        let counters = handle.finish(json!({})).counters;
        let jobs_part = (counters.sent, counters.units, counters.refused, counters.errors);
        if job {
            assert_eq!(jobs_part, (2, 2, 1, 0), "{counters:?}");
            assert_eq!(by_reason, [("out-of-scope".to_owned(), 1)]);
            assert_eq!(listed.len(), 1, "{listed:?}");
            assert!(format!("{listed:?}").contains("/out"), "{listed:?}");
        } else {
            assert_eq!(jobs_part, (0, 0, 0, 0), "{counters:?}");
        }
        drop(relay);
        peer.abort();
        let _ = peer.join(&cx).await;
        replies.swap_remove(1)
    })
    .output
}

#[test]
fn a_redirected_request_waiting_for_a_stream_is_not_sent_once_its_path_leaves_the_scope() {
    let reply = out_leaves_the_scope_while_it_waits(false);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(reply.contains("code: out-of-scope"), "{reply}");
    assert!(reply.contains("teapot scope add "), "the fix: {reply}");
}

#[test]
fn a_jobs_request_waiting_for_a_stream_is_refused_and_listed_once_its_path_leaves_the_scope() {
    let reply = out_leaves_the_scope_while_it_waits(true);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(reply.contains("code: out-of-scope"), "{reply}");
}
