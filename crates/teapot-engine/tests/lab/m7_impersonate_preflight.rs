//! bn-11lrl: a browser's CORS preflight on a host sent with the impersonate
//! backend. The server must see the client's own requests: nothing the
//! browser profile adds, and nothing of the client's lost, moved or changed.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use teapot_core::flow::Origin;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::Allocator;
use teapot_engine::gate::window::Window;
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobCounters, JobRecords, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::serve_http1;
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_store::writer::WriterConfig;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{HOST, unbound};
use super::m7_impersonate_concurrency::{
    HANG_GUARD, LONG_TIME, h2_frame, request_headers, tls_for_host,
};
use super::m7_impersonate_cut_together::{conn_info, on_workers, relay_context};

const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

type Fields = Vec<(String, String)>;

/// One request as the server read it: over HTTP/1 the first field is the
/// request line, with an empty name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    fields: Fields,
    body: Vec<u8>,
}

type Log = Arc<Mutex<Vec<Seen>>>;

fn note(log: &Log, seen: Seen) {
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(seen);
}

/// A TLS server that keeps every request it reads whole. It answers OPTIONS
/// with a 204 without a body, and anything else with `ok`.
fn server(alpn: &'static [u8]) -> (SocketAddr, Log) {
    let tls = tls_for_host(alpn);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind server");
    let address = listener.local_addr().expect("server address");
    let log = Log::default();
    let kept = Arc::clone(&log);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let (tls, log) = (Arc::clone(&tls), Arc::clone(&kept));
            thread::spawn(move || {
                let stream = session(stream, tls);
                if alpn == b"h2" {
                    serve_h2(stream, &log);
                } else {
                    serve_h1(stream, &log);
                }
            });
        }
    });
    (address, log)
}

fn session(stream: TcpStream, tls: Arc<ServerConfig>) -> impl Read + Write {
    let connection = ServerConnection::new(tls).expect("server connection");
    StreamOwned::new(connection, bounded_within(stream, HANG_GUARD))
}

fn serve_h1(mut tls: impl Read + Write, log: &Log) {
    loop {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if !matches!(tls.read(&mut byte), Ok(1)) {
                return;
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).expect("text head");
        let mut lines = head.trim_end().split("\r\n");
        let line = lines.next().expect("request line").to_owned();
        let options = line.starts_with("OPTIONS ");
        let mut fields = vec![(String::new(), line)];
        fields.extend(lines.map(|line| {
            let (name, value) = line.split_once(": ").expect("field");
            (name.to_owned(), value.to_owned())
        }));
        let length = fields
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.parse().expect("length"));
        let mut body = vec![0_u8; length];
        tls.read_exact(&mut body).expect("body");
        note(log, Seen { fields, body });
        let answer: &[u8] = if options {
            b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: https://app.example.test\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        };
        tls.write_all(answer).expect("answer");
        tls.flush().expect("flush");
    }
}

fn serve_h2(mut tls: impl Read + Write, log: &Log) {
    let mut preface = [0_u8; 24];
    if tls.read_exact(&mut preface).is_err() {
        return;
    }
    tls.write_all(&h2_frame(4, 0, 0, &[])).expect("SETTINGS");
    let mut decoder = asupersync::http::h2::HpackDecoder::new();
    let mut open: Option<Seen> = None;
    loop {
        let mut header = [0_u8; 9];
        if tls.read_exact(&mut header).is_err() {
            return;
        }
        let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
            .expect("frame length");
        let (kind, flags) = (header[3], header[4]);
        let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let mut payload = vec![0_u8; len];
        if tls.read_exact(&mut payload).is_err() {
            return;
        }
        match kind {
            4 if flags & 1 == 0 => {
                tls.write_all(&h2_frame(4, 1, 0, &[])).expect("ACK");
            }
            1 => {
                open = Some(Seen {
                    fields: request_headers(&mut decoder, flags, &payload),
                    body: Vec::new(),
                });
            }
            0 => open
                .as_mut()
                .expect("DATA of the open request")
                .body
                .extend_from_slice(&payload),
            _ => continue,
        }
        if kind == 4 || flags & 1 == 0 {
            continue;
        }
        let seen = open.take().expect("a whole request");
        let options = seen.fields.contains(&(":method".into(), "OPTIONS".into()));
        note(log, seen);
        if options {
            // `:status: 204`, one literal field, and the stream's end.
            let mut head = vec![0x89, 0x00, 27];
            head.extend_from_slice(b"access-control-allow-origin");
            head.push(24);
            head.extend_from_slice(b"https://app.example.test");
            tls.write_all(&h2_frame(1, 0x5, id, &head)).expect("204");
        } else {
            tls.write_all(&h2_frame(1, 0x4, id, &[0x88])).expect("200");
            tls.write_all(&h2_frame(0, 0x1, id, b"ok")).expect("ok");
        }
        tls.flush().expect("flush");
    }
}

fn fields(list: &[(&str, &str)]) -> Fields {
    list.iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// What Chrome sends before a cross-origin POST of JSON, without Host.
fn preflight() -> Fields {
    fields(&[
        ("Connection", "keep-alive"),
        ("Accept", "*/*"),
        ("Access-Control-Request-Method", "POST"),
        ("Access-Control-Request-Headers", "content-type,x-csrf"),
        ("Origin", "https://app.example.test"),
        ("User-Agent", UA),
        ("Sec-Fetch-Mode", "cors"),
        ("Sec-Fetch-Site", "same-site"),
        ("Sec-Fetch-Dest", "empty"),
        ("Referer", "https://app.example.test/"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "en-GB,en;q=0.9"),
    ])
}

/// The POST that follows it, as `fetch()` sends it.
fn fetch(method: &str) -> Fields {
    let mut list = fields(&[
        ("Connection", "keep-alive"),
        ("sec-ch-ua-platform", "\"Linux\""),
        ("User-Agent", UA),
        (
            "sec-ch-ua",
            "\"Chromium\";v=\"149\", \"Google Chrome\";v=\"149\", \"Not)A;Brand\";v=\"24\"",
        ),
        ("sec-ch-ua-mobile", "?0"),
        ("Accept", "*/*"),
        ("Origin", "https://app.example.test"),
        ("Sec-Fetch-Site", "same-site"),
        ("Sec-Fetch-Mode", "cors"),
        ("Sec-Fetch-Dest", "empty"),
        ("Referer", "https://app.example.test/"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "en-GB,en;q=0.9"),
    ]);
    if method == "POST" {
        list.insert(1, ("Content-Length".into(), "9".into()));
        list.push(("X-Csrf".into(), "t1".into()));
        list.push(("Content-Type".into(), "application/json".into()));
    }
    list
}

const CLOSE: &str = "\r\nConnection: close\r\n";

const BODY: &str = "{\"cup\":1}";

fn wire(address: SocketAddr, method: &str, target: &str, list: &Fields, body: &str) -> String {
    let port = address.port();
    let mut wire = format!("{method} {target} HTTP/1.1\r\nHost: {HOST}:{port}\r\n");
    for (name, value) in list {
        wire.extend([name, ": ", value, "\r\n"]);
    }
    wire + "\r\n" + body
}

fn url(address: SocketAddr, path: &str) -> String {
    format!("https://{HOST}:{}{path}", address.port())
}

/// One answer: the head, and the body up to the connection's end when the
/// head says that it ends there. A 204 must need no more than its head.
async fn answer(client: &mut NetStream) -> String {
    let mut reply = Vec::new();
    let mut byte = [0_u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.expect("reply head");
        reply.push(byte[0]);
    }
    let head = String::from_utf8(reply).expect("text reply");
    let mut body = Vec::new();
    if head.contains(CLOSE) {
        client.read_to_end(&mut body).await.expect("reply body");
    }
    head + &String::from_utf8(body).expect("text body")
}

/// What happens before the requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Before {
    Nothing,
    /// The scope covers the host's path `/` alone.
    RootOnly,
    /// The scope no longer covers the host.
    OutOfScope,
    /// The operator stops all traffic, the client's connection open.
    Stop,
}

struct Relayed {
    replies: Vec<String>,
    counters: JobCounters,
    /// The recorded flows: method, status and state.
    flows: Vec<(String, Option<u16>, String)>,
}

/// Sends `requests` one after another as a job's client, on one connection
/// for as long as the replies keep it, with capture on.
#[allow(clippy::too_many_lines, reason = "one capture, job and relay fixture")]
fn relayed(address: SocketAddr, requests: &[String], before: Before) -> Relayed {
    let dir = tempfile::tempdir().expect("capture directory");
    let project = ProjectDir::new(dir.path());
    let acquired = project.acquire("impersonate-preflight").expect("lock");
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
    let stop = StopController::new((*gate).clone(), clock.clone());
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), LONG_TIME),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-preflight-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18099".parse().expect("virtual listener"));
    let backend = ImpersonateBackend::spawn("chrome-149", &[]).expect("backend");
    let mut ctx = relay_context(&clock, &gate, &net, inbound.addr(), address, &backend);
    ctx.stop = Some(stop.clone());
    ctx.capture = Some(capture.handle());
    if matches!(before, Before::OutOfScope | Before::RootOnly) {
        let mut scope = Scope::default();
        if before == Before::RootOnly {
            let entry = ScopeEntry::parse(HOST).and_then(|entry| entry.with_path("/"));
            assert_eq!(scope.add(entry.expect("entry")), Ok(true));
        }
        gate.scope().replace(scope);
    }
    let (replies, counters) = on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
        let ctx = Arc::new(ctx);
        let mut replies = Vec::new();
        let mut kept: Option<NetStream> = None;
        for request in requests {
            let mut client = if let Some(client) = kept.take() {
                client
            } else {
                let client = net.client(inbound.addr()).expect("client");
                let (server, _) = inbound.accept().await.expect("accept client");
                let ctx = Arc::clone(&ctx);
                job.spawn(move |cx| async move {
                    let info = conn_info(ListenerRole::Job(Origin::Crawl));
                    Box::pin(serve_http1(&cx, &ctx, server, info)).await
                })
                .expect("a task of the job");
                client
            };
            if before == Before::Stop {
                let _ = stop.stop(StopReason::Operator, "stop");
            }
            let written = client.write_all(request.as_bytes()).await;
            if matches!(before, Before::OutOfScope | Before::Stop) {
                // Refused, or the connection was closed by the stop.
                let mut reply = Vec::new();
                let _ = client.read_to_end(&mut reply).await;
                replies.push(String::from_utf8(reply).expect("text reply"));
                continue;
            }
            written.expect("write");
            let reply = answer(&mut client).await;
            if !reply.contains(CLOSE) {
                kept = Some(client);
            }
            replies.push(reply);
        }
        drop(kept);
        let counters = handle.finish(json!({})).counters;
        jobs.shutdown("preflight lab complete");
        peers.stop(&cx).await;
        (replies, counters)
    });
    capture.shutdown().expect("capture commit");
    let conn = open_read(&project).expect("capture reader");
    let flows = conn
        .prepare("SELECT method, status, state FROM flows ORDER BY id")
        .expect("query")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("flows")
        .map(|row| row.expect("flow"))
        .collect();
    Relayed {
        replies,
        counters,
        flows,
    }
}

/// What the server must have read: the client's fields, whole and in the
/// client's order (bn-2nl0c). HTTP/2 has no Connection.
fn expected(alpn: &[u8], address: SocketAddr, line: (&str, &str), list: &Fields) -> Fields {
    let (method, path) = line;
    let authority = format!("{HOST}:{}", address.port());
    if alpn == b"h2" {
        let mut out = fields(&[
            (":method", method),
            (":authority", &authority),
            (":scheme", "https"),
            (":path", path),
        ]);
        let sent = list.iter().filter(|(name, _)| name != "Connection");
        out.extend(sent.map(|(name, value)| (name.to_ascii_lowercase(), value.clone())));
        return out;
    }
    let line = format!("{method} {path} HTTP/1.1");
    let mut out = fields(&[("", &line), ("Host", &authority)]);
    out.extend(list.iter().cloned());
    out
}

/// bn-2nl0c: a client that is no browser. Its fields go out as it wrote
/// them, none is added, and what its Connection says ends here: `close`
/// becomes keep-alive, as on native, and a field it names is not sent.
#[test]
fn a_plain_clients_fields_keep_their_order_and_connection_ends_at_the_proxy() {
    let cases = [
        // No User-Agent, no Connection.
        (
            fields(&[("X-b", "1"), ("accept", "*/*"), ("X-A", "2")]),
            fields(&[("X-b", "1"), ("accept", "*/*"), ("X-A", "2")]),
        ),
        // curl: its User-Agent names no browser.
        (
            fields(&[("User-Agent", "curl/8.17.0"), ("Accept", "*/*")]),
            fields(&[("User-Agent", "curl/8.17.0"), ("Accept", "*/*")]),
        ),
        (
            fields(&[
                ("X-Hop", "secret"),
                ("Accept", "*/*"),
                ("Connection", "keep-alive, X-Hop"),
                ("Keep-Alive", "timeout=5"),
                // th-xl1jzq: a proxy's fields end here, named or not.
                ("Proxy-Authorization", "Basic c2VjcmV0"),
                ("proxy-authentication-info", "nextnonce=secret"),
                ("User-Agent", UA),
                ("X-Last", "1"),
            ]),
            fields(&[
                ("Accept", "*/*"),
                ("Connection", "keep-alive"),
                ("User-Agent", UA),
                ("X-Last", "1"),
            ]),
        ),
        (
            fields(&[("Accept", "*/*"), ("Connection", "close"), ("X-Last", "1")]),
            fields(&[
                ("Accept", "*/*"),
                ("Connection", "keep-alive"),
                ("X-Last", "1"),
            ]),
        ),
    ];
    for alpn in [&b"http/1.1"[..], b"h2"] {
        for (sent, want) in &cases {
            let (address, log) = server(alpn);
            let request = wire(address, "GET", &url(address, "/"), sent, "");
            let out = relayed(address, &[request], Before::Nothing);
            assert!(
                out.replies[0].starts_with("HTTP/1.1 200"),
                "{:?}",
                out.replies
            );
            let seen = log.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let seen: Vec<Fields> = seen.into_iter().map(|seen| seen.fields).collect();
            assert_eq!(seen, [expected(alpn, address, ("GET", "/"), want)]);
        }
    }
}

/// The preflight, the POST it asks for, a GET, an OPTIONS with a body, and
/// the server-wide `OPTIONS *`, over both protocols.
#[test]
fn a_preflight_and_its_request_reach_the_server_as_the_client_sent_them() {
    const PATH: &str = "/api/cups?x=1";
    let mut with_body = preflight();
    with_body.push(("Content-Length".into(), "9".into()));
    let cases = [
        ("OPTIONS", PATH, preflight(), ""),
        ("POST", PATH, fetch("POST"), BODY),
        ("GET", PATH, fetch("GET"), ""),
        ("OPTIONS", PATH, with_body, BODY),
        ("OPTIONS", "*", preflight(), ""),
    ];
    for alpn in [&b"http/1.1"[..], b"h2"] {
        let (address, log) = server(alpn);
        let requests: Vec<String> = cases
            .iter()
            .map(|(method, path, list, body)| {
                // A URL without a path is how a proxy is asked for `*`.
                let target = url(address, path.trim_end_matches('*'));
                wire(address, method, &target, list, body)
            })
            .collect();
        let out = relayed(address, &requests, Before::Nothing);
        let seen = log.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert_eq!(seen.len(), cases.len());
        for (((method, path, list, body), seen), reply) in cases.iter().zip(&seen).zip(&out.replies)
        {
            assert_eq!(
                seen.fields,
                expected(alpn, address, (method, path), list),
                "{method} {path}"
            );
            assert_eq!(seen.body, body.as_bytes(), "{method} {path}");
            if *method == "OPTIONS" {
                assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");
                // The 204 ends with its head, so the connection stays.
                assert!(!reply.contains(CLOSE), "{reply}");
                assert!(
                    reply
                        .to_ascii_lowercase()
                        .contains("access-control-allow-origin: https://app.example.test"),
                    "{reply}"
                );
            } else {
                assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
                assert!(reply.ends_with("\r\n\r\nok"), "{reply}");
            }
        }
        // Counted and recorded as any request.
        assert_eq!((out.counters.sent, out.counters.refused), (5, 0));
        let recorded: Vec<_> = cases
            .iter()
            .map(|(method, _, _, _)| {
                let status = if *method == "OPTIONS" { 204 } else { 200 };
                ((*method).to_owned(), Some(status), "complete".to_owned())
            })
            .collect();
        assert_eq!(out.flows, recorded);
    }
}

/// th-27kz8k: a scope for the path `/` admits `OPTIONS https://host/` and
/// `GET https://host`, but not `OPTIONS https://host`, which would go out as
/// the server-wide `OPTIONS *`.
#[test]
fn a_scope_for_one_path_does_not_admit_a_server_wide_options() {
    for alpn in [&b"http/1.1"[..], b"h2"] {
        let (address, log) = server(alpn);
        // Refused last: the refusal's body is not read.
        let requests = [
            ("OPTIONS", "/"),
            ("OPTIONS", "?x"),
            ("GET", ""),
            ("OPTIONS", ""),
        ]
        .map(|(method, path)| wire(address, method, &url(address, path), &preflight(), ""));
        let out = relayed(address, &requests, Before::RootOnly);
        assert!(
            out.replies[3].starts_with("HTTP/1.1 403"),
            "{:?}",
            out.replies
        );
        let seen: Vec<Fields> = log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|seen| seen.fields.clone())
            .collect();
        let sent = [("OPTIONS", "/"), ("OPTIONS", "/?x"), ("GET", "/")]
            .map(|line| expected(alpn, address, line, &preflight()));
        assert_eq!(seen, sent);
        assert_eq!((out.counters.sent, out.counters.refused), (3, 1));
    }
}

/// A preflight is under the scope and the stop like any request.
#[test]
fn a_preflight_out_of_scope_or_after_a_stop_is_not_sent() {
    for before in [Before::OutOfScope, Before::Stop] {
        let (address, log) = server(b"http/1.1");
        let target = url(address, "/api/cups");
        let request = wire(address, "OPTIONS", &target, &preflight(), "");
        let out = relayed(address, &[request], before);
        assert!(
            !out.replies[0].starts_with("HTTP/1.1 2"),
            "{:?}",
            out.replies
        );
        let seen = log.lock().unwrap_or_else(PoisonError::into_inner).len();
        assert_eq!((seen, out.counters.sent), (0, 0), "{before:?}");
    }
}
