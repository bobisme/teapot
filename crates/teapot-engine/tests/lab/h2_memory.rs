//! bn-2f35r: clients that pause their downloads share an upstream HTTP/2
//! connection with another client. The connection stores a bounded amount, so
//! one paused download gives way, and its flow says why.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::http::h2::Header;
use asupersync::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;
use teapot_core::flow::{ConnectionFacts, Flow, FlowState};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::engine::NoResolver;
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::Peer;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::vnet::VirtualNet;

use super::h2_client::{HOST, capture_store, stored};

const BODY: usize = 10 * 1024 * 1024;
const MINUTE: Duration = Duration::from_secs(60);

/// Reads a chunked response to the end of the connection: whether it is whole.
async fn read_all(client: &mut DuplexStream) -> bool {
    let mut reply = Vec::new();
    let ended = client.read_to_end(&mut reply).await.is_ok();
    // The rest is the head and the chunk sizes.
    let whole = (BODY..BODY + BODY / 100).contains(&reply.len());
    ended && whole && reply.ends_with(b"\r\n0\r\n\r\n")
}

/// One client pauses three downloads of 10 MiB, another then wants a fourth.
/// Returns the flows, in the order of the requests.
#[allow(
    clippy::too_many_lines,
    reason = "the server, the relay and both clients form one witness"
)]
fn two_clients(upstream_idle: Duration, fourth_is_whole: bool) -> Vec<Flow> {
    let (_dir, _acquired, project, store) = capture_store();
    let capture = store.handle();
    let lab = Lab::new("h2-memory").workers(2).max_steps(20_000_000);
    lab.run(5, move |cx| async move {
        let net = VirtualNet::new();
        let clock = LabClock::default().shared();
        let origin: SocketAddr = format!("{HOST}:443").parse().expect("address");
        let pki = LabPki::new(8, clock.clone()).expect("PKI");
        let mut tls = pki.server_config(HOST, Variant::Valid).expect("TLS");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let accept = TlsAcceptor::new(tls);
        let peer_clock = clock.clone();
        net.peer(
            origin,
            Peer::handler(move |_, conn| {
                let (accept, clock) = (accept.clone(), peer_clock.clone());
                async move {
                    let tls = accept.accept(conn.stream).await.expect("TLS");
                    let limits = Limits::default();
                    let mut driver = Driver::server(tls, limits, clock, NoopRecorder, AllowAll);
                    while let Ok(Some(event)) = driver.next_event().await {
                        let Event::Head { stream_id: id, .. } = event else {
                            continue;
                        };
                        let head = vec![
                            Header::new(":status", "200"),
                            Header::new("content-length", BODY.to_string()),
                        ];
                        driver.send_headers(id, head, false).await.expect("head");
                        let pieces = BODY / (16 * 1024);
                        for n in 1..=pieces {
                            let piece = vec![b'x'; 16 * 1024].into();
                            let end = n == pieces;
                            driver.send_data(id, piece, end).await.expect("DATA");
                        }
                    }
                }
            }),
        );
        let peers = net.start(&cx).expect("peers");

        let mut ctx = ConnContext {
            capture: Some(capture),
            interception: Arc::new(Interception::default().with_http2(Some(Limits::default()))),
            ..ConnContext::new(
                clock.clone(),
                Arc::new(NoResolver),
                Arc::new(net.clone()),
                ConnSettings::new(MINUTE, MINUTE),
            )
        };
        let mut parts = RelayParts::new(Arc::clone(&ctx.gate), Vec::new());
        let trust = TrustSettings::only(vec![pki.root().cert_der().to_vec()]);
        parts.tls = Some(UpstreamTls::new(clock, &trust).expect("trust"));
        // Chrome's stream window.
        parts.connector.h2.initial_window_bytes = 6 * 1024 * 1024;
        ctx = ctx.with_relay(parts);
        ctx.relay.upstream_idle = upstream_idle;
        let ctx = Arc::new(ctx);

        let mut clients = Vec::new();
        for n in 0..4 {
            // The client that pauses, and the other.
            let port = if n < 3 { 1111 } else { 2222 };
            let (mut client, server) = duplex(4096);
            let ctx = Arc::clone(&ctx);
            let task = cx
                .spawn(move |cx: Cx| async move {
                    let info = ConnInfo {
                        facts: ConnectionFacts {
                            client_addr: Some(SocketAddr::from(([127, 0, 0, 1], port))),
                            ..ConnectionFacts::default()
                        },
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    };
                    Box::pin(serve_http1(&cx, &ctx, server, info)).await
                })
                .expect("relay task");
            let request = format!(
                "GET https://{HOST}/{n} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.expect("request");
            clients.push((client, task));
            sleep(cx.now(), Duration::from_millis(200)).await;
        }
        let (mut fourth, mut task) = clients.pop().expect("the other client");
        assert_eq!(read_all(&mut fourth).await, fourth_is_whole);
        let _ = task.join(&cx).await;
        if fourth_is_whole {
            let mut whole = 0;
            for (client, task) in &mut clients {
                whole += u32::from(read_all(client).await);
                let _ = task.join(&cx).await;
            }
            assert_eq!(whole, 2, "one gave way");
        }
        drop(clients);
        assert_eq!(net.dials_to(origin).len(), 1, "one connection for all");
        sleep(cx.now(), MINUTE * 3).await;
        drop(ctx);
        peers.stop(&cx).await;
    });
    store.shutdown().expect("commit capture");
    let flows = stored(&project, false);
    assert_eq!(flows.len(), 4);
    flows
}

#[test]
fn one_clients_paused_downloads_do_not_starve_another_client() {
    let flows = two_clients(MINUTE, true);
    let cut: Vec<_> = flows
        .iter()
        .filter(|flow| {
            flow.annotations
                .tags
                .iter()
                .any(|tag| tag == "h2-slow-client")
        })
        .collect();
    assert_eq!(cut.len(), 1);
    assert_ne!(cut[0].id, flows[3].id, "not the one that waited");
    assert_eq!(cut[0].state, FlowState::Interrupted);
    let error = cut[0].error.as_deref().expect("a reason");
    assert!(error.contains("its client read too slowly"), "{error}");
    assert!(!error.contains("the server sent"), "{error}");
    for flow in flows.iter().filter(|flow| flow.id != cut[0].id) {
        assert_eq!(flow.state, FlowState::Complete, "{:?}", flow.error);
    }
}

#[test]
fn a_starved_response_that_gives_up_first_does_not_blame_the_server() {
    let flows = two_clients(Duration::from_secs(5), false);
    let error = flows[3].error.as_deref().expect("a reason");
    assert!(error.contains("read too slowly"), "{error}");
    assert!(!error.contains("the server sent nothing"), "{error}");
    assert_eq!(flows[3].state, FlowState::Interrupted);
}
