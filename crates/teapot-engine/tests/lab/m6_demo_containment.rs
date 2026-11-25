//! bn-1dse: deterministic proof of the demo's loopback-only egress boundary.
//!
//! These scenarios use the real resolver/gate/connector sequence on the lab's
//! in-memory network.  The pass gate is deliberately unbound with relay
//! allowed: an untouched browser request to any of these peers would ordinarily
//! go out, so the assertions isolate the lower demo boundary rather than scope
//! or pass behaviour.  Candidate records are inspected before the network
//! ledger to prove refusals are observable before a connect attempt.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use serde_json::json;
use teapot_core::dirs::Env;
use teapot_core::flow::connection::{Scheme, UpstreamBackend};
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Origin, Provenance, Request, RequestLine,
    Timing, WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_core::names::extract::extract_names;
use teapot_engine::demo_containment::{DemoEgressPolicy, REFUSAL_CODE};
use teapot_engine::engine::{self, EngineOptions};
use teapot_engine::gate::{Gate, GateSettings, Permit};
use teapot_engine::jobs::JobSpec;
use teapot_engine::replay::{Message as ReplayMessage, Send, SendError};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::connector::{
    ConnectError, Connector, ConnectorParts, ConnectorSettings, Target,
};
use teapot_engine::upstream::gate_hook::{Admit, CandidateSource};
use teapot_engine::upstream::proxy::UpstreamProxy;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::Peer;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;

const EXTERNAL_V4: &str = "192.0.2.10:80";
const EXTERNAL_V6: &str = "[2001:db8::10]:80";
const LOOPBACK_V4: &str = "127.0.0.1:80";
const LOOPBACK_V6: &str = "[::1]:80";

fn ip(text: &str) -> IpAddr {
    text.parse().expect("IP address")
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("socket address")
}

fn host(text: &str) -> WireHost {
    canonicalize_authority(text.as_bytes()).expect("wire host")
}

fn target(text: &str) -> Target {
    Target::new(Scheme::Http, host(text), 80)
}

fn relayed_permit(gate: &Gate, authority: &str) -> Permit {
    let mut headers = Headers::default();
    headers.push("Host", authority);
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/"),
            version: HttpVersion::from_bytes(b"HTTP/1.1"),
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(
            format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes(),
        ),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    };
    gate.check_request(
        &extract_names(&request, &ConnectionFacts::default()),
        Provenance::Relayed,
    )
    .expect("unbound relayed traffic is ordinarily allowed")
}

type LabConnector = Connector<ScriptedResolver, VirtualNet>;

fn connector(
    resolver: ScriptedResolver,
    net: &VirtualNet,
    gate: &Gate,
    demo_egress: DemoEgressPolicy,
) -> LabConnector {
    let admit: Arc<dyn Admit> = Arc::new(gate.clone());
    Connector::new(ConnectorParts {
        resolver: Arc::new(resolver),
        dialer: Arc::new(net.clone()),
        admit,
        tls: None,
        insecure: InsecurePolicy::strict(),
        clock: LabClock::default().shared(),
        settings: ConnectorSettings {
            demo_egress,
            ..ConnectorSettings::default()
        },
    })
}

fn net_with_all_peers() -> VirtualNet {
    let net = VirtualNet::new();
    for peer in [EXTERNAL_V4, EXTERNAL_V6, LOOPBACK_V4, LOOPBACK_V6] {
        net.peer(addr(peer), Peer::silent());
    }
    net
}

fn refusal_codes(error: &ConnectError) -> Vec<(SocketAddr, String)> {
    error
        .record
        .refused()
        .map(|(candidate, code, _)| (candidate, code.to_owned()))
        .collect()
}

#[test]
fn mixed_dns_keeps_only_loopback_and_audits_external_candidates_before_connect() {
    let run = Lab::new("demo mixed DNS").run(1, |cx| async move {
        let net = net_with_all_peers();
        let peers = net.start(&cx).expect("peers");
        let resolver = ScriptedResolver::new().script(
            "mixed.test",
            [Step::answer([
                ip("192.0.2.10"),
                ip("127.0.0.1"),
                ip("2001:db8::10"),
                ip("::1"),
            ])],
        );
        let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
        let permit = relayed_permit(&gate, "mixed.test");
        let connector = connector(resolver, &net, &gate, DemoEgressPolicy::loopback_only());

        let connected = connector
            .connect_for(&cx, &target("mixed.test"), &permit)
            .await
            .expect("loopback answer remains");
        let record = connected.record.clone();
        drop(connected);
        drop(connector);
        peers.stop(&cx).await;
        (net, record)
    });

    let (net, record) = run.output;
    assert_eq!(record.connected, Some(addr(LOOPBACK_V4)));
    assert_eq!(record.attempts.len(), 1);
    assert_eq!(record.attempts[0].addr, addr(LOOPBACK_V4));
    let refused: Vec<_> = record
        .refused()
        .map(|(candidate, code, _)| (candidate, code.to_owned()))
        .collect();
    assert_eq!(
        refused,
        [
            (addr(EXTERNAL_V4), REFUSAL_CODE.to_owned()),
            (addr(EXTERNAL_V6), REFUSAL_CODE.to_owned()),
        ],
        "both address families are recorded before any dial"
    );
    net.assert_untouched(addr(EXTERNAL_V4));
    net.assert_untouched(addr(EXTERNAL_V6));
    net.assert_untouched(addr(LOOPBACK_V6));
    assert_eq!(net.dials_to(addr(LOOPBACK_V4)).len(), 1);
}

#[test]
fn relayed_literals_and_names_in_both_families_reach_no_external_listener() {
    for (seed, authority, answer) in [
        (2, "192.0.2.10", None),
        (3, "[2001:db8::10]", None),
        (4, "v4.test", Some(ip("192.0.2.10"))),
        (5, "v6.test", Some(ip("2001:db8::10"))),
    ] {
        let run = Lab::new("demo external target").run(seed, move |cx| async move {
            let net = net_with_all_peers();
            let peers = net.start(&cx).expect("peers");
            let resolver = answer.map_or_else(ScriptedResolver::new, |answer| {
                ScriptedResolver::new().script(authority, [Step::answer([answer])])
            });
            let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
            let permit = relayed_permit(&gate, authority);
            let connector = connector(resolver, &net, &gate, DemoEgressPolicy::loopback_only());
            let error = connector
                .connect_for(&cx, &target(authority), &permit)
                .await
                .expect_err("external target is contained");
            let attempts = error.record.attempts.clone();
            let refused = refusal_codes(&error);
            drop(connector);
            peers.stop(&cx).await;
            (net, attempts, refused)
        });
        let (net, attempts, refused) = run.output;
        assert!(attempts.is_empty(), "refusal precedes connect: {authority}");
        assert_eq!(refused.len(), 1, "{authority}");
        assert_eq!(refused[0].1, REFUSAL_CODE, "{authority}");
        net.assert_no_peer_reached();
    }
}

#[test]
fn dns_rebinding_cannot_reuse_the_loopback_pool_for_an_external_answer() {
    let run = Lab::new("demo DNS rebinding").run(6, |cx| async move {
        let net = net_with_all_peers();
        let peers = net.start(&cx).expect("peers");
        let resolver = ScriptedResolver::new().script(
            "rebind.test",
            [
                Step::answer([ip("127.0.0.1")]),
                Step::answer([ip("192.0.2.10")]),
            ],
        );
        let queries = resolver.clone();
        let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
        let permit = relayed_permit(&gate, "rebind.test");
        let connector = connector(resolver, &net, &gate, DemoEgressPolicy::loopback_only());
        let first = connector
            .connect_for(&cx, &target("rebind.test"), &permit)
            .await
            .expect("first loopback answer");
        assert!(connector.release(first));
        let rebound = connector
            .connect_for(&cx, &target("rebind.test"), &permit)
            .await
            .expect_err("rebound external answer");
        let refused = refusal_codes(&rebound);
        let attempts = rebound.record.attempts.clone();
        let query_count = queries.queries_for("rebind.test").len();
        drop(connector);
        peers.stop(&cx).await;
        (net, refused, attempts, query_count)
    });

    let (net, refused, attempts, queries) = run.output;
    assert_eq!(queries, 2, "every request resolves again");
    assert_eq!(refused, [(addr(EXTERNAL_V4), REFUSAL_CODE.to_owned())]);
    assert!(attempts.is_empty(), "the rebound request made no attempt");
    assert_eq!(net.dials_to(addr(LOOPBACK_V4)).len(), 1);
    net.assert_untouched(addr(EXTERNAL_V4));
}

#[test]
fn ordinary_unbound_relay_behaviour_is_unchanged_without_demo_policy() {
    let run = Lab::new("ordinary relay unchanged").run(7, |cx| async move {
        let net = net_with_all_peers();
        let peers = net.start(&cx).expect("peers");
        let resolver =
            ScriptedResolver::new().script("ordinary.test", [Step::answer([ip("192.0.2.10")])]);
        let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
        let permit = relayed_permit(&gate, "ordinary.test");
        let connector = connector(resolver, &net, &gate, DemoEgressPolicy::default());
        let connected = connector
            .connect_for(&cx, &target("ordinary.test"), &permit)
            .await
            .expect("ordinary unbound relay");
        let reached = connected.addr();
        drop(connected);
        drop(connector);
        peers.stop(&cx).await;
        (net, reached)
    });

    let (net, reached) = run.output;
    assert_eq!(reached, addr(EXTERNAL_V4));
    assert_eq!(net.dials_to(addr(EXTERNAL_V4)).len(), 1);
}

#[test]
fn fresh_tunnel_path_is_contained_before_connect() {
    let run = Lab::new("demo fresh tunnel").run(8, |cx| async move {
        let net = net_with_all_peers();
        let peers = net.start(&cx).expect("peers");
        let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
        let permit = relayed_permit(&gate, "192.0.2.10");
        let connector = connector(
            ScriptedResolver::new(),
            &net,
            &gate,
            DemoEgressPolicy::loopback_only(),
        );
        let error = connector
            .connect_fresh_for(&cx, &target("192.0.2.10"), &permit)
            .await
            .expect_err("CONNECT/raw tunnel path is contained");
        let refused = refusal_codes(&error);
        let attempts = error.record.attempts.clone();
        drop(connector);
        peers.stop(&cx).await;
        (net, refused, attempts)
    });

    let (net, refused, attempts) = run.output;
    assert_eq!(refused, [(addr(EXTERNAL_V4), REFUSAL_CODE.to_owned())]);
    assert_eq!(attempts, Vec::new());
    net.assert_no_peer_reached();
}

#[test]
fn configured_proxy_cannot_route_around_target_or_hop_boundary() {
    let run = Lab::new("demo configured proxy").run(9, |cx| async move {
        let net = net_with_all_peers();
        let peers = net.start(&cx).expect("peers");
        let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
        let external_proxy = UpstreamProxy::new(
            "192.0.2.10",
            80,
            &[ip("192.0.2.10")],
            CandidateSource::Literal,
            None,
        )
        .expect("external proxy fixture");
        let external_proxy_connector = connector(
            ScriptedResolver::new(),
            &net,
            &gate,
            DemoEgressPolicy::loopback_only(),
        )
        .with_proxy(Some(external_proxy));
        let permit = relayed_permit(&gate, "127.0.0.1");
        let proxy_error = external_proxy_connector
            .connect_for(&cx, &target("127.0.0.1"), &permit)
            .await
            .expect_err("external proxy hop is contained");
        let proxy_refusals = proxy_error
            .record
            .via
            .as_ref()
            .expect("proxy audit record")
            .candidates
            .iter()
            .filter_map(|candidate| match &candidate.admission {
                teapot_engine::upstream::gate_hook::Admission::Refuse { code, .. } => {
                    Some((candidate.addr, code.clone()))
                }
                teapot_engine::upstream::gate_hook::Admission::Allow { .. } => None,
            })
            .collect::<Vec<_>>();

        let loopback_proxy = UpstreamProxy::new(
            "127.0.0.1",
            80,
            &[ip("127.0.0.1")],
            CandidateSource::Literal,
            None,
        )
        .expect("loopback proxy fixture");
        let loopback_proxy_connector = connector(
            ScriptedResolver::new(),
            &net,
            &gate,
            DemoEgressPolicy::loopback_only(),
        )
        .with_proxy(Some(loopback_proxy));
        let permit = relayed_permit(&gate, "192.0.2.10");
        let target_error = loopback_proxy_connector
            .connect_for(&cx, &target("192.0.2.10"), &permit)
            .await
            .expect_err("external target behind loopback proxy is contained");
        let target_refusals = refusal_codes(&target_error);
        drop(loopback_proxy_connector);
        drop(external_proxy_connector);
        peers.stop(&cx).await;
        (net, proxy_refusals, target_refusals)
    });

    let (net, proxy_refusals, target_refusals) = run.output;
    assert_eq!(
        proxy_refusals,
        [(addr(EXTERNAL_V4), REFUSAL_CODE.to_owned())]
    );
    assert_eq!(
        target_refusals,
        [(addr(EXTERNAL_V4), REFUSAL_CODE.to_owned())]
    );
    net.assert_no_peer_reached();
}

#[test]
fn runtime_backend_override_cannot_weaken_demo_containment() {
    let run = Lab::new("demo backend override").run(10, |cx| async move {
        let net = net_with_all_peers();
        let peers = net.start(&cx).expect("peers");
        let gate = Gate::unbound(GateSettings::default(), LabClock::default().shared());
        let backends = Arc::new(BackendChoice::default());
        let connector = connector(
            ScriptedResolver::new(),
            &net,
            &gate,
            DemoEgressPolicy::loopback_only(),
        )
        .with_backend_choice(Arc::clone(&backends));
        backends.set_override(host("127.0.0.1"), Some(UpstreamBackend::Impersonate));
        let permit = relayed_permit(&gate, "127.0.0.1");
        let error = connector
            .connect_for(&cx, &target("127.0.0.1"), &permit)
            .await
            .expect_err("runtime backend override is locked out");
        let refused = refusal_codes(&error);
        let attempts = error.record.attempts.clone();
        drop(connector);
        peers.stop(&cx).await;
        (net, refused, attempts)
    });

    let (net, refused, attempts) = run.output;
    assert_eq!(refused, [(addr(LOOPBACK_V4), REFUSAL_CODE.to_owned())]);
    assert_eq!(attempts, Vec::new());
    net.assert_no_peer_reached();
}

fn request_engine(listener: SocketAddr, request: &str) -> String {
    let mut stream = std::net::TcpStream::connect(listener).expect("connect to demo engine");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("hang guard");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read reply");
    String::from_utf8_lossy(&reply).into_owned()
}

fn request_socks_engine(listener: SocketAddr) -> [u8; 10] {
    let mut stream = std::net::TcpStream::connect(listener).expect("connect to demo SOCKS engine");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("hang guard");
    stream.write_all(&[5, 1, 0]).expect("SOCKS greeting");
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).expect("SOCKS method reply");
    assert_eq!(method, [5, 0]);

    let host = b"outside.test";
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).expect("short host")];
    request.extend_from_slice(host);
    request.extend_from_slice(&80_u16.to_be_bytes());
    stream.write_all(&request).expect("SOCKS CONNECT");
    let mut reply = [0_u8; 10];
    stream.read_exact(&mut reply).expect("SOCKS CONNECT reply");

    stream
        .write_all(b"raw tunnel bytes")
        .expect("SOCKS tunnel bytes");
    let mut closed = Vec::new();
    stream
        .read_to_end(&mut closed)
        .expect("contained SOCKS tunnel closes");
    assert!(
        closed.is_empty(),
        "contained tunnel returned bytes: {closed:?}"
    );
    reply
}

fn assert_demo_refusal(reply: &str) {
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.contains("code: demo-loopback-only"), "{reply}");
}

fn originated_send(job: Option<teapot_engine::stop::JobId>) -> Send {
    let mut send = Send::replay(
        ReplayMessage::Raw(
            b"GET /originated HTTP/1.1\r\nhost: outside.test\r\nconnection: close\r\n\r\n".to_vec(),
        ),
        Destination {
            scheme: Scheme::Http,
            host: "outside.test".to_owned(),
            port: 80,
        },
        None,
    );
    if job.is_some() {
        send.origin = Origin::Scan;
        send.job = job;
    }
    send
}

fn address_refusal_code(error: SendError) -> &'static str {
    match error {
        SendError::AddressRefused { code, .. } => code,
        other => panic!("expected an audited address refusal, got {other:?}"),
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine lifetime proves every shared outbound path uses the same immutable option"
)]
fn engine_options_contains_relay_websocket_connect_replay_and_job_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let project = temp.path().join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(temp.path().join("run")).expect("runtime dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        r#"[proxy]
port = 0
workers = 2

[hosts]
"outside.test" = "192.0.2.10"

[[scope]]
host = "outside.test"

[[scope]]
host = "127.0.0.1"
"#,
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", temp.path().join("run"))
        .with("XDG_DATA_HOME", temp.path().join("data"))
        .with("XDG_STATE_HOME", temp.path().join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;
    let options = options.with_demo_containment();

    let (started_tx, started_rx) = mpsc::channel();
    let engine_thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            started_tx
                .send(started.clone())
                .expect("send started engine");
        })
    });
    let started = started_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("demo engine started");

    for request in [
        "GET http://outside.test/relay HTTP/1.1\r\nhost: outside.test\r\nconnection: close\r\n\r\n",
        "GET http://outside.test/ws HTTP/1.1\r\nhost: outside.test\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n",
    ] {
        assert_demo_refusal(&request_engine(started.listener, request));
    }
    let connect_reply = request_engine(
        started.listener,
        "CONNECT outside.test:80 HTTP/1.1\r\nhost: outside.test:80\r\n\r\nraw tunnel bytes",
    );
    assert!(
        connect_reply.starts_with("HTTP/1.1 200 Connection Established"),
        "{connect_reply}"
    );

    started
        .engine
        .backends
        .set_override(host("127.0.0.1"), Some(UpstreamBackend::Impersonate));
    assert_demo_refusal(&request_engine(
        started.listener,
        "GET http://127.0.0.1/backend HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n",
    ));

    let engine = Arc::clone(&started.engine);
    let (sent_tx, sent_rx) = mpsc::channel();
    started
        .engine
        .tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let replay_code = address_refusal_code(
                engine
                    .replay
                    .send(&cx, &originated_send(None))
                    .await
                    .expect_err("replay target is contained"),
            );
            let job = engine
                .jobs
                .start(&cx, JobSpec::new("demo-proof", json!({})))
                .await
                .expect("start job");
            let job_code = address_refusal_code(
                engine
                    .replay
                    .send(&cx, &originated_send(Some(job.id())))
                    .await
                    .expect_err("job target is contained"),
            );
            let _outcome = job.finish(json!({}));
            sent_tx
                .send((replay_code, job_code))
                .expect("send originated results");
        })
        .expect("spawn originated sends");
    let (replay_code, job_code) = sent_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("originated sends completed");
    assert_eq!(replay_code, REFUSAL_CODE);
    assert_eq!(job_code, REFUSAL_CODE);
    assert_eq!(started.engine.counters.snapshot().upstream.dials, 0);
    assert_eq!(started.engine.counters.snapshot().flows.refused, 3);

    started.shutdown.request();
    engine_thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}

#[test]
fn engine_options_contains_runtime_socks_path() {
    let temp = tempfile::tempdir().expect("tempdir");
    let project = temp.path().join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(temp.path().join("run")).expect("runtime dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        r#"[proxy]
port = 0
workers = 2

[hosts]
"outside.test" = "192.0.2.10"

[[scope]]
host = "outside.test"
"#,
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", temp.path().join("run"))
        .with("XDG_DATA_HOME", temp.path().join("data"))
        .with("XDG_STATE_HOME", temp.path().join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;
    options.mode = Some("socks5".parse().expect("SOCKS mode"));
    let options = options.with_demo_containment();

    let (started_tx, started_rx) = mpsc::channel();
    let engine_thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            started_tx
                .send(started.clone())
                .expect("send started SOCKS engine");
        })
    });
    let started = match started_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(started) => started,
        Err(error) => panic!(
            "demo SOCKS engine started ({error}): {:?}",
            engine_thread.join()
        ),
    };

    let reply = request_socks_engine(started.listener);
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], 0, "SOCKS reached the shared post-admission path");
    assert_eq!(started.engine.counters.snapshot().upstream.dials, 0);

    started.shutdown.request();
    engine_thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}
