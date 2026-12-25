//! bn-2f35r: clients that pause their downloads share an upstream HTTP/2
//! connection with another client. The connection stores a bounded amount, so
//! one paused download gives way, and its flow says why.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h2::frame::{ContinuationFrame, HeadersFrame, SettingsFrame};
use asupersync::http::h2::{ErrorCode, Frame, Header};
use asupersync::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;
use teapot_core::flow::{ConnectionFacts, Flow, FlowState};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::engine::NoResolver;
use teapot_engine::h2::driver::{AllowAll, Driver, Event, Limits, NoopRecorder};
use teapot_engine::h2::raw;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::Peer;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::vnet::VirtualNet;
use teapot_store::budget::CaptureHandle;

use super::h2_client::{Client, HOST, capture_store, stored};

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

/// The relay's context, with a browser's stream window for the server.
fn context(
    net: &VirtualNet,
    clock: &SharedClock,
    pki: &LabPki,
    capture: CaptureHandle,
    upstream_idle: Duration,
) -> Arc<ConnContext<NoResolver, VirtualNet>> {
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
    parts.tls = Some(UpstreamTls::new(clock.clone(), &trust).expect("trust"));
    // Chrome's stream window.
    parts.connector.h2.initial_window_bytes = 6 * 1024 * 1024;
    ctx = ctx.with_relay(parts);
    ctx.relay.upstream_idle = upstream_idle;
    Arc::new(ctx)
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

        let ctx = context(&net, &clock, &pki, capture, upstream_idle);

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

type Serve = fn(Client, SharedClock) -> Pin<Box<dyn Future<Output = ()> + Send>>;

/// One request after the other through the relay to a server that `serve` plays; each
/// client reads only after `pause`. Gives what the clients got, and the flows.
fn one_by_one(
    alpn: &'static [u8],
    requests: Vec<(String, Duration)>,
    response: Duration,
    serve: Serve,
) -> (Vec<String>, Vec<Flow>) {
    let (_dir, _acquired, project, store) = capture_store();
    let capture = store.handle();
    let count = requests.len();
    let replies = Arc::new(Mutex::new(Vec::new()));
    let of_run = replies.clone();
    let lab = Lab::new("h2-interims").workers(2).max_steps(20_000_000);
    lab.run(5, move |cx| async move {
        let net = VirtualNet::new();
        let clock = LabClock::default().shared();
        let origin: SocketAddr = format!("{HOST}:443").parse().expect("address");
        let pki = LabPki::new(8, clock.clone()).expect("PKI");
        let mut tls = pki.server_config(HOST, Variant::Valid).expect("TLS");
        tls.alpn_protocols = vec![alpn.to_vec()];
        let accept = TlsAcceptor::new(tls);
        let peer_clock = clock.clone();
        net.peer(
            origin,
            Peer::handler(move |_, conn| {
                let (accept, clock) = (accept.clone(), peer_clock.clone());
                async move {
                    let tls = accept.accept(conn.stream).await.expect("TLS");
                    serve(tls, clock).await;
                }
            }),
        );
        let peers = net.start(&cx).expect("peers");
        let ctx = context(&net, &clock, &pki, capture, MINUTE);
        let mut ctx = Arc::into_inner(ctx).expect("not shared yet");
        ctx.relay.upstream_response = response;
        let ctx = Arc::new(ctx);
        for (request, pause) in requests {
            let (mut client, server) = duplex(4096);
            let ctx = Arc::clone(&ctx);
            let mut task = cx
                .spawn(move |cx: Cx| async move {
                    let info = ConnInfo {
                        facts: ConnectionFacts::default(),
                        role: ListenerRole::Main,
                        first: Vec::new(),
                        inside_tunnel: false,
                    };
                    Box::pin(serve_http1(&cx, &ctx, server, info)).await
                })
                .expect("relay task");
            client.write_all(request.as_bytes()).await.expect("request");
            sleep(cx.now(), pause).await;
            let mut reply = Vec::new();
            let _ = client.read_to_end(&mut reply).await;
            let reply = String::from_utf8(reply).expect("text");
            of_run.lock().expect("replies").push(reply);
            let _ = task.join(&cx).await;
        }
        drop(ctx);
        peers.stop(&cx).await;
    });
    store.shutdown().expect("commit capture");
    let flows = stored(&project, false);
    assert_eq!(flows.len(), count);
    let replies = std::mem::take(&mut *replies.lock().expect("replies"));
    (replies, flows)
}

fn get(path: &str) -> String {
    format!("GET https://{HOST}{path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n")
}

fn dropped(flow: &Flow) -> bool {
    let mut tags = flow.annotations.tags.iter();
    tags.any(|tag| tag == "h2-1xx-dropped")
}

/// bn-2fg17: a client that reads slowly does not get every `103`, gets its response
/// all the same, and the flow says so. So it does if the server then gives no response.
#[test]
fn a_flow_shows_that_informational_responses_were_dropped() {
    let slow = Duration::from_secs(5);
    let requests = vec![
        (get("/slow"), slow),
        (get("/fast"), Duration::ZERO),
        (get("/reset"), slow),
    ];
    let (replies, flows) = one_by_one(b"h2", requests, MINUTE, |tls, clock| {
        Box::pin(async move {
            let limits = Limits::default();
            let mut driver = Driver::server(tls, limits, clock, NoopRecorder, AllowAll);
            while let Ok(Some(event)) = driver.next_event().await {
                let Event::Head {
                    stream_id: id,
                    headers,
                    ..
                } = event
                else {
                    continue;
                };
                for _ in 0..100 {
                    let hint = vec![
                        Header::new(":status", "103"),
                        Header::new("link", "l".repeat(40_000)),
                    ];
                    driver.send_headers(id, hint, false).await.expect("103");
                }
                if headers.iter().any(|field| field.value == "/reset") {
                    let code = ErrorCode::InternalError;
                    driver.reset_stream(id, code).await.expect("reset");
                    continue;
                }
                let head = vec![Header::new(":status", "200")];
                driver.send_headers(id, head, false).await.expect("head");
                let end = "the end".into();
                driver.send_data(id, end, true).await.expect("DATA");
            }
        })
    });
    for (reply, slow) in replies.iter().zip([true, false]) {
        let hints = reply.matches("HTTP/1.1 103").count();
        assert!(hints > 0 && (hints < 100 || !slow), "{slow}: {hints}");
        assert!(reply.contains("HTTP/1.1 200") && reply.contains("the end"));
    }
    assert!(dropped(&flows[0]) && dropped(&flows[2]));
    for flow in &flows[..2] {
        assert_eq!(flow.state, FlowState::Complete, "{:?}", flow.error);
    }
    assert_ne!(flows[2].state, FlowState::Complete);
    let twice = flows[2].annotations.tags.iter();
    assert_eq!(twice.filter(|tag| *tag == "h2-1xx-dropped").count(), 1);
}

/// A server that sends `103` and nothing else is given up when the time for a response
/// is over, also if the client takes each of them, and during and after an upload.
#[test]
fn endless_informational_responses_are_no_response() {
    let body = "b".repeat(200_000);
    let post = format!(
        "POST https://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let limit = Duration::from_secs(3);
    let requests = || vec![(get("/"), Duration::ZERO), (post.clone(), Duration::ZERO)];
    let over_h2 = one_by_one(b"h2", requests(), limit, |tls, clock| {
        Box::pin(async move {
            let limits = Limits::default();
            let mut driver = Driver::server(tls, limits, clock, NoopRecorder, AllowAll);
            let mut open = Vec::new();
            loop {
                let cx = Cx::current().expect("context");
                let wait = Duration::from_millis(10);
                match asupersync::time::timeout(cx.now(), wait, driver.next_event()).await {
                    Ok(Ok(Some(Event::Head { stream_id, .. }))) => open.push(stream_id),
                    Ok(Ok(Some(_))) => continue,
                    Ok(_) => return,
                    Err(_) => {}
                }
                for id in &open {
                    let hint = vec![Header::new(":status", "103")];
                    // Refused once the client has reset it.
                    let _ = driver.send_headers(*id, hint, false).await;
                }
            }
        })
    });
    let over_http1 = one_by_one(b"http/1.1", requests(), limit, |mut tls, _| {
        Box::pin(async move {
            loop {
                let cx = Cx::current().expect("context");
                let mut taken = [0; 16_384];
                let wait = Duration::from_millis(10);
                let read = tls.read(&mut taken);
                let read = asupersync::time::timeout(cx.now(), wait, read).await;
                if matches!(read, Ok(Ok(0) | Err(_))) {
                    return;
                }
                let hint = b"HTTP/1.1 103 Early Hints\r\n\r\n";
                if tls.write_all(hint).await.is_err() {
                    return;
                }
            }
        })
    });
    for (replies, flows) in [over_h2, over_http1] {
        for (reply, flow) in replies.iter().zip(&flows) {
            assert!(reply.matches("HTTP/1.1 103").count() > 16, "{reply}");
            assert!(reply.contains("HTTP/1.1 504"), "{reply}");
            let error = flow.error.as_deref().expect("a reason");
            assert!(error.contains("no response head within 3 s"), "{error}");
        }
    }
}

/// bn-1j3ob: the flow names teapot's limit and does not blame the server, and the next
/// request goes over the same connection.
#[test]
fn a_flow_shows_that_the_headers_were_more_than_teapot_takes() {
    let requests = vec![
        (get("/large"), Duration::ZERO),
        (get("/small"), Duration::ZERO),
    ];
    let (replies, flows) = one_by_one(b"h2", requests, MINUTE, |mut tls, _| {
        Box::pin(async move {
            let mut out = Vec::new();
            for settings in [SettingsFrame::new(Vec::new()), SettingsFrame::ack()] {
                let raw = raw::encode(&Frame::Settings(settings)).expect("frame");
                out.extend_from_slice(raw.bytes());
            }
            tls.write_all(&out).await.expect("SETTINGS");
            let mut preface = [0; 24];
            tls.read_exact(&mut preface).await.expect("preface");
            loop {
                let mut head = [0; 9];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                let mut payload = vec![0; len as usize];
                tls.read_exact(&mut payload).await.expect("payload");
                if head[3] != 1 {
                    continue;
                }
                let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
                // Five fields of 14,000 bytes for the first request of a connection, so
                // the second shows that it came over the same.
                let mut block = vec![0x88];
                for _ in 0..if id == 1 { 5 } else { 0 } {
                    block.extend([0x00, 1, b'x', 0x7f, 0xb1, 0x6c]);
                    block.resize(block.len() + 14_000, b'v');
                }
                let count = block.len().div_ceil(16_000);
                let mut out = Vec::new();
                for (n, part) in block.chunks(16_000).enumerate() {
                    let part = Bytes::copy_from_slice(part);
                    let last = n + 1 == count;
                    let frame = if n == 0 {
                        Frame::Headers(HeadersFrame::new(id, part, true, last))
                    } else {
                        Frame::Continuation(ContinuationFrame {
                            stream_id: id,
                            header_block: part,
                            end_headers: last,
                        })
                    };
                    out.extend_from_slice(raw::encode(&frame).expect("frame").bytes());
                }
                tls.write_all(&out).await.expect("response");
            }
        })
    });
    assert!(replies[0].contains("HTTP/1.1 502"), "{}", replies[0]);
    assert!(replies[1].contains("HTTP/1.1 200"), "{}", replies[1]);
    let error = flows[0].error.as_deref().expect("a reason");
    let why = "the response had more header bytes than teapot takes over HTTP/2: 70207, and the \
               limit is 65536";
    assert!(error.contains(why), "{error}");
    for wrong in ["compression", "unknown", "protocol", "the server"] {
        assert!(!error.contains(wrong), "{error}");
    }
    assert_eq!(flows[1].state, FlowState::Complete, "{:?}", flows[1].error);
}
